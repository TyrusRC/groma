// Package discovery finds open TCP ports and grabs any greeting banner a
// service sends unprompted. The TCP-connect scan is the baseline I/O
// primitive groma is built on: it needs no special privileges and runs
// anywhere Go runs (IPv4 and IPv6). The optional raw-socket SYN scanner
// (syn_linux.go) is IPv4/Linux-only and falls back to connect elsewhere; OS
// identification (osfingerprint.go) is a best-effort guess, not nmap -O.
package discovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/sysnet"
)

const (
	defaultConcurrency = 100  // unchanged fallback if the ulimit read fails
	maxGreetingBytes   = 512  // first bytes of an unprompted greeting kept for fingerprinting
	maxConcurrency     = 1000 // a full-range connect scan is still a remote target's connection count, not just a local resource question
)

// PortResult is one port's scan outcome. Checked distinguishes "dialed
// and found closed/refused" from "never actually attempted" — the two
// look identical if a caller only reads Open, which is exactly how a
// timed-out scan used to silently under-report as "mostly closed"
// instead of "mostly unknown". See Scan's doc comment.
type PortResult struct {
	Port    int
	Open    bool
	Checked bool
	// Filtered is true when every dial attempt timed out: the port is
	// dropped/filtered rather than refused. Open=false, Checked=true.
	Filtered bool
	// Err is set (with Checked=false) when the dial failed for a reason that
	// says nothing about the port — DNS failure, unreachable network,
	// exhausted file descriptors or local ports. Status is unknown.
	Err    error  `json:"-"`
	Banner string // first printable line a service sent unprompted, if any
	Raw    []byte // the first bytes it sent, for binary greetings (MySQL) // first line a service sent unprompted, if any (trimmed)
	// Stack is the SYN+ACK's IP/TCP features, for OS fingerprinting. Only
	// the raw-socket SYN scanner sees the SYN+ACK; nil from a connect scan.
	Stack *TCPStack `json:"-"`
}

// ToFinding renders an open port as an informational core.Finding — a
// plain port-open observation, not a vulnerability on its own.
func (r PortResult) ToFinding(host string) *core.Finding {
	f := core.NewFinding("open_port", core.SeverityInfo)
	f.Tool = "groma"
	f.Host, f.Port, f.Protocol = host, r.Port, "tcp"
	f.Title = fmt.Sprintf("Port %d/tcp open", r.Port)
	if r.Banner != "" {
		f.Evidence = "Banner: " + r.Banner
	}
	return f
}

// DefaultPorts is a small, common-service seed list — not exhaustive (that's
// what a full nmap pass is for). Chosen for the seed detection checks this
// package currently supports (Telnet, FTP) plus the usual suspects an
// operator wants a quick signal on.
var DefaultPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 161, 389, 443,
	445, 587, 636, 993, 995, 1433, 1521, 2375, 2376, 3000, 3306,
	3389, 5432, 5672, 5678, 5900, 5984, 6333, 6379, 6443, 8080,
	8443, 8500, 8888, 9000, 9090, 9200, 9443, 11211, 11434, 15672,
	27017,
}

// Scanner runs a concurrent TCP-connect scan against one host.
type Scanner struct {
	DialTimeout time.Duration
	BannerWait  time.Duration
	Concurrency int

	// Retries is the number of EXTRA passes that re-dial ports whose connect
	// timed out (a dropped SYN on a lossy path). Retry passes only run for
	// the timed-out ports, after the whole first pass, within the budget
	// left by the context deadline (see Scan). A refused/reset/
	// unreachable answer is definitive and never retried. Without this a
	// single dropped probe silently reports a genuinely-open port as
	// closed — the "missed port" failure that makes a one-shot scan
	// untrustworthy.
	Retries int

	// Gate, when non-nil, is a shared concurrency budget used INSTEAD of
	// an internal per-host semaphore. The multi-host scan path passes one
	// gate to every per-host Scanner so the total number of in-flight
	// connections is bounded globally, not per host — N hosts each with
	// their own budget would be N× the connection count against the
	// network and can exhaust file descriptors.
	Gate chan struct{}

	// Limiter, when non-nil, caps the rate at which NEW connections are
	// started, spread evenly rather than bursted. It is shared across hosts
	// like Gate. Gate bounds how many connections are in flight at once;
	// Limiter bounds how fast new ones are opened — the distinction that
	// matters against a target whose defenses trip on connections-per-second
	// (a rate-based block) rather than on concurrent count. Off (nil) by
	// default, so a normal scan runs at full speed; set it only for a host
	// that must be probed gently. An adaptive limiter (NewAdaptiveRateLimiter)
	// is also told every probe outcome and paces each host by its own share.
	Limiter *RateLimiter

	// dialFunc replaces the TCP dial in tests.
	dialFunc func(ctx context.Context, addr string) (net.Conn, error)
}

// NewScanner returns a Scanner with sane defaults — concurrency is
// ulimit-aware (see internal/sysnet) rather than a fixed small number,
// because this scanner is groma's exhaustive full-65535-port fallback:
// at a low fixed concurrency, a full sweep against a host or network
// that drops (rather than rejects) unused ports can take many minutes,
// since every one of those ports waits out the full DialTimeout.
//
// NOTE: on a network that drops rather than rejects, the first pass costs
// about ports/Concurrency x DialTimeout (65535/1000 x 3s ≈ 3.3 minutes),
// inside the CLI's 5-minute default --timeout; the retry pass then uses only
// what is left of the budget instead of doubling the cost up front. This is
// a real ceiling of connect-only scanning, not a bug to keep chasing by raising
// Concurrency further. Going faster than this needs either raw-socket SYN
// scanning or accepting more risk of looking like a connection flood against a real remote target — maxConcurrency
// is capped at 1000 deliberately for that reason.
func NewScanner() *Scanner {
	return &Scanner{
		// 3s is the ceiling: a high-latency or SYN-rate-limited host often
		// does not complete the handshake inside 2s. The CLI shortens it from
		// a measured RTT when it has evidence the host is fast. Retries is 2:
		// the first retry re-dials every timed-out port, the second only the
		// well-known ones (see Scan), all inside the time budget.
		DialTimeout: 3 * time.Second,
		BannerWait:  1500 * time.Millisecond,
		Concurrency: sysnet.RecommendedConcurrency(defaultConcurrency, maxConcurrency),
		Retries:     2,
	}
}

// retryReserveFraction is the share of the scan's time budget held back from
// the retry pass so the post-scan work (service probes, TLS/SSH inspection,
// credential checks) still has time to run.
const retryReserveFraction = 4 // reserve 1/4

// Scan connects to each port in ports (DefaultPorts if nil/empty) and
// reports which are open, with any banner grabbed. Results are returned
// in port order regardless of completion order.
//
// It runs in up to 1+Retries passes. Pass 1 dials every port exactly once,
// common ports first, so a full 1-65535 sweep of a host that silently drops
// unused ports costs one DialTimeout per batch instead of (1+Retries)x.
// Later passes re-dial only the ports that timed out (a dropped SYN is
// indistinguishable from a filtered port), again common ports first, and
// stop at a deadline that leaves part of the budget for post-scan work. A
// retry that does not get to run keeps its pass-1 outcome (confirmed
// filtered); it never turns a result into "unknown".
//
// A non-nil error means ctx ended before pass 1 dialed every port, or a
// dial failed for a reason that says nothing about the port (DNS failure,
// unreachable network, ...). The Results slice is still fully populated and
// safe to use, but any entry with Checked=false was never reached: its
// Open=false is "status unknown", not "confirmed closed".
func (s *Scanner) Scan(ctx context.Context, host string, ports []int) ([]PortResult, error) {
	if len(ports) == 0 {
		ports = DefaultPorts
	}
	results := make([]PortResult, len(ports))
	for i, p := range ports {
		results[i].Port = p
	}
	sem := s.Gate
	if sem == nil {
		sem = make(chan struct{}, max(1, s.Concurrency))
	}

	retryCtx, cancelRetry := s.retryContext(ctx)
	defer cancelRetry()

	order := priorityOrder(ports)
	s.runPass(ctx, host, order, results, sem, false)

	for round := 0; round < s.Retries; round++ {
		var pending []int
		for _, i := range order {
			// The first retry covers every timed-out port; further rounds
			// only the well-known ports, where a missed service matters
			// most, so a host that filters most of 1-65535 is not hammered.
			// A port lost to our own resource exhaustion (EMFILE, no local
			// port) was never asked at all: retry it in every round.
			if (results[i].Filtered && (round == 0 || isCommonPort(results[i].Port))) ||
				(!results[i].Checked && IsLocalPressure(results[i].Err)) {
				pending = append(pending, i)
			}
		}
		if len(pending) == 0 || retryCtx.Err() != nil {
			break
		}
		s.runPass(retryCtx, host, pending, results, sem, true)
	}

	unchecked := 0
	var firstErr error
	for _, r := range results {
		if !r.Checked {
			unchecked++
			if firstErr == nil && r.Err != nil {
				firstErr = r.Err
			}
		}
	}
	if firstErr != nil {
		return results, fmt.Errorf("scan incomplete: %d of %d port(s) could not be probed (status unknown, not confirmed closed); first error: %w",
			unchecked, len(results), firstErr)
	}
	if unchecked > 0 {
		return results, fmt.Errorf("scan incomplete: %d of %d port(s) were never reached before the context ended (status unknown, not confirmed closed)",
			unchecked, len(results))
	}
	return results, nil
}

// retryContext bounds the retry passes: when ctx has a deadline, retries stop
// 1/retryReserveFraction of the total budget before it so later phases keep
// some time. Without a deadline retries are unbounded.
func (s *Scanner) retryContext(ctx context.Context) (context.Context, context.CancelFunc) {
	dl, ok := ctx.Deadline()
	if !ok {
		return context.WithCancel(ctx)
	}
	total := time.Until(dl)
	return context.WithDeadline(ctx, dl.Add(-total/retryReserveFraction))
}

// runPass dials the ports at the given indices once each, in order, under
// the shared concurrency gate and rate limiter. With keepOnUnreached, a
// result that did not complete (ctx ended) leaves the previous outcome in
// place instead of overwriting it with "unknown".
func (s *Scanner) runPass(ctx context.Context, host string, indices []int, results []PortResult, sem chan struct{}, keepOnUnreached bool) {
	var wg sync.WaitGroup
	for _, i := range indices {
		// Pace new connections before taking a concurrency slot. On ctx end
		// the remaining ports keep their previous state.
		if err := s.Limiter.WaitHost(ctx, host); err != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			r := s.scanOnce(ctx, host, results[i].Port)
			// Feed the adaptive controller (a no-op on a fixed limiter). In a
			// retry pass an answer is proven loss on the first attempt.
			if o, ok := outcomeOf(r, keepOnUnreached); ok {
				s.Limiter.Observe(host, o)
			}
			if keepOnUnreached && !r.Checked {
				return
			}
			results[i] = r
		}(i)
	}
	wg.Wait()
}

var commonPorts = func() map[int]bool {
	m := make(map[int]bool, len(DefaultPorts))
	for _, p := range DefaultPorts {
		m[p] = true
	}
	return m
}()

func isCommonPort(p int) bool { return commonPorts[p] }

// priorityOrder returns indices into ports with well-known service ports
// first (in DefaultPorts order), then the rest in the order given, so a scan
// cut short by its budget has covered the ports most likely to matter.
func priorityOrder(ports []int) []int {
	rank := make(map[int]int, len(DefaultPorts))
	for r, p := range DefaultPorts {
		rank[p] = r
	}
	var common, rest []int
	for i, p := range ports {
		if _, ok := rank[p]; ok {
			common = append(common, i)
		} else {
			rest = append(rest, i)
		}
	}
	sort.SliceStable(common, func(a, b int) bool { return rank[ports[common[a]]] < rank[ports[common[b]]] })
	return append(common, rest...)
}

func (s *Scanner) dial(ctx context.Context, addr string) (net.Conn, error) {
	if s.dialFunc != nil {
		return s.dialFunc(ctx, addr)
	}
	d := net.Dialer{Timeout: s.DialTimeout}
	return d.DialContext(ctx, "tcp", addr)
}

// scanOnce makes a single dial attempt at one port.
func (s *Scanner) scanOnce(ctx context.Context, host string, port int) PortResult {
	if ctx.Err() != nil {
		// Context ended before the attempt — the port was never actually
		// reached, so its status is unknown, not closed.
		return PortResult{Port: port}
	}
	conn, err := s.dial(ctx, net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err == nil {
		r := PortResult{Port: port, Open: true, Checked: true}
		_ = conn.SetReadDeadline(time.Now().Add(s.BannerWait))
		buf := make([]byte, maxGreetingBytes)
		n, _ := conn.Read(buf)
		r.Raw = buf[:n]
		r.Banner = trimBanner(firstLine(r.Raw))
		conn.Close()
		return r
	}
	if ctx.Err() != nil {
		return PortResult{Port: port}
	}
	// A timeout is the only retryable outcome: on a dropping path a
	// genuinely-open port can swallow one SYN. Report it as filtered so a
	// later pass can re-dial it.
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return PortResult{Port: port, Checked: true, Filtered: true}
	}
	if isDefinitiveClose(err) {
		return PortResult{Port: port, Checked: true}
	}
	// Anything else (DNS failure, network/host unreachable, EMFILE,
	// EADDRNOTAVAIL) is a local or path problem, not an answer from the
	// port. Reporting it as "closed" turned a typo'd hostname into a
	// sub-second "no findings" scan, so mark it unknown instead.
	return PortResult{Port: port, Err: err}
}

// isDefinitiveClose reports whether a dial error is the target itself
// answering "closed" (RST on connect, or reset during the handshake).
func isDefinitiveClose(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET)
}

// firstLine returns the bytes up to the first newline.
func firstLine(b []byte) string {
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// trimBanner reduces a greeting line to printable ASCII, capped in length —
// a banner is a signal, not a blob to store. Dropping control and binary
// bytes keeps a binary greeting (MySQL) from polluting reports with junk.
func trimBanner(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(out) < 256; i++ {
		if c := s[i]; c >= 0x20 && c <= 0x7e {
			out = append(out, c)
		}
	}
	return strings.TrimSpace(string(out))
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
