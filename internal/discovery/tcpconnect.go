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
	// Rejected is set (with Filtered) when a firewall answered for the port
	// with an ICMP unreachable while the host itself kept answering on another
	// port: filtered by policy, not a lost probe.
	Rejected bool `json:",omitempty"`
	// Err is set (with Checked=false) when the dial failed for a reason that
	// says nothing about the port — DNS failure, unreachable network,
	// exhausted file descriptors or local ports. Status is unknown.
	Err    error  `json:"-"`
	Banner string // first printable line a service sent unprompted, if any
	Raw    []byte // the first bytes it sent, for binary greetings (MySQL)
	// Attempts is how many probes the sweep sent to the port (pass 1 plus
	// any re-probes that got an answer or timed out).
	Attempts int `json:"-"`
	// Recovered is set when a re-probe found the port open after an earlier
	// probe timed out: the first pass alone would have missed it.
	Recovered bool `json:"-"`
	// Rechecked is set when a port that had answered was dialed again during
	// or after the re-probes and answered again; Relapsed when it failed twice in a row.
	// They tell steady filtering from throttling (see SweepSummary.SteadyFilter).
	Rechecked bool `json:"-"`
	Relapsed  bool `json:"-"`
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

	// RTT is the measured round-trip time to the targets (0 = unknown). The
	// SYN scanner sizes its reply wait from it; the connect scanner's
	// equivalent is DialTimeout (see DialTimeoutForRTT).
	RTT time.Duration

	// ReprobeCap bounds how many timed-out ports one host's re-probe pass
	// re-dials (0 = DefaultReprobeCap); the highest-priority ports go first.
	ReprobeCap int

	// dialFunc replaces the TCP dial in tests. Its ctx carries the dial's
	// deadline (the pass's connect timeout).
	dialFunc func(ctx context.Context, addr string) (net.Conn, error)
}

// Connect-timeout policy. A connect() whose SYN is lost is retransmitted by
// the kernel after 1 s and again 2 s later (Linux: initial RTO 1 s, doubling),
// so a timeout under ~1 s + RTT gives a port exactly one SYN, and one lost
// packet becomes a silently missed open port.
const (
	// DefaultDialTimeout is used when the RTT is unknown.
	DefaultDialTimeout = 3 * time.Second
	minDialTimeout     = time.Second
	maxDialTimeout     = 6 * time.Second
	// synRetransmitWindow covers three SYNs (sent at 0 s, 1 s and 3 s) plus
	// time for the last one's answer.
	synRetransmitWindow = 3500 * time.Millisecond
	// wanRTT is the RTT above which a path is treated as a lossy WAN: the
	// timeout then spans the whole retransmit window.
	wanRTT               = 100 * time.Millisecond
	rttTimeoutMultiplier = 4
	rttTimeoutMargin     = 250 * time.Millisecond
	maxReprobeTimeout    = 8 * time.Second
	// DefaultReprobeCap is how many timed-out ports a host's re-probe pass
	// re-dials at most; past it, only the highest-priority ones are.
	DefaultReprobeCap = 65535
	// bulkReprobeThreshold is how many timed-out ports make the re-probe a
	// second sweep rather than a second look (see Scan).
	bulkReprobeThreshold = 2000
	// reprobeConcurrencyDivisor: the re-probe runs at a quarter of the
	// sweep's concurrency, so a target that dropped SYNs under the burst
	// sees a gentler second look.
	reprobeConcurrencyDivisor = 4
	// answerWatchInterval (doubled after each use) and maxWatchedPorts pace
	// the re-dials of ports known to answer while a mostly silent host is
	// re-probed.
	answerWatchInterval = 15 * time.Second
	maxWatchedPorts     = 4
)

// DialTimeoutForRTT derives the sweep's connect timeout from a measured RTT:
// 4xRTT plus a margin, at least 1 s, and on a WAN path (RTT over 100 ms) at
// least the 3.5 s SYN retransmit window, capped at 6 s so one very slow host
// cannot consume the whole budget. An unknown RTT (<= 0) gives the 3 s
// default.
func DialTimeoutForRTT(rtt time.Duration) time.Duration {
	if rtt <= 0 {
		return DefaultDialTimeout
	}
	floor := minDialTimeout
	if rtt > wanRTT {
		floor = synRetransmitWindow
	}
	return clampDuration(rttTimeoutMultiplier*rtt+rttTimeoutMargin, floor, maxDialTimeout)
}

// ReprobeTimeout is the connect timeout of the re-probe pass: twice the
// sweep's, at least the SYN retransmit window and at most 8 s. A zero dial
// timeout (no limit) stays zero.
func ReprobeTimeout(dial time.Duration) time.Duration {
	if dial <= 0 {
		return 0
	}
	return clampDuration(2*dial, synRetransmitWindow, maxReprobeTimeout)
}

func clampDuration(d, lo, hi time.Duration) time.Duration {
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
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
		// 3s when the RTT is unknown: a high-latency or SYN-rate-limited host
		// often does not complete the handshake inside 2s. The CLI derives it
		// from a measured RTT (DialTimeoutForRTT). Retries is 2: the first
		// retry patiently re-probes the timed-out ports, the second only the
		// well-known ones (see Scan), all inside the time budget.
		DialTimeout: DefaultDialTimeout,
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
// The re-probe pass then re-dials the ports that timed out (a dropped SYN is
// indistinguishable from a filtered port) with a longer timeout
// (ReprobeTimeout) at a quarter of the concurrency; past ReprobeCap timed-out
// ports only the highest-priority ones are re-probed. Further rounds re-dial
// only the well-known ports still silent. Retries stop at a deadline that
// leaves part of the budget for post-scan work. A retry that does not get to
// run keeps its pass-1 outcome (filtered); it never turns a result into
// "unknown". Attempts and Recovered record what the re-probes did (see
// SummarizeSweep). On a host that stays silent on most ports, ports known to
// answer are re-dialed alongside the re-probes (see watchAnswering). Ports an
// ICMP unreachable came back for are settled last (see settleRejected).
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
	s.runPass(ctx, host, order, results, sem, nil, s.DialTimeout, false)

	for round := 0; round < s.Retries; round++ {
		var pending, pressured []int
		answers := round == 0 && len(answeringPorts(order, results)) > 0
		for _, i := range order {
			switch {
			// The first retry covers the timed-out ports (up to the cap);
			// further rounds only the well-known ports, where a missed
			// service matters most, so a host that filters most of 1-65535
			// is not hammered.
			case results[i].Filtered && (round == 0 || isCommonPort(results[i].Port)):
				pending = append(pending, i)
			// A port lost to our own resource exhaustion (EMFILE, no local
			// port) was never asked at all: retry it in every round.
			case !results[i].Checked && IsLocalPressure(results[i].Err):
				pressured = append(pressured, i)
			// An ICMP unreachable may have been a passing route or ARP failure:
			// one more look, if the host answers at all.
			case answers && !results[i].Checked && IsUnreachable(results[i].Err):
				pending = append(pending, i)
			}
		}
		if limit := s.reprobeCap(); len(pending) > limit {
			pending = pending[:limit] // order is priority order
		}
		pending = append(pending, pressured...)
		if len(pending) == 0 || retryCtx.Err() != nil {
			break
		}
		// A few timed-out ports get a gentle, patient second look. When
		// most of the range timed out (a host that drops by default), a
		// slow second pass would not finish in any budget, and finding
		// every open port is the point: re-probe all of them at the
		// sweep's own concurrency and timeout, so a port whose SYN was lost
		// once is caught unless it is lost again.
		reprobeConc, reprobeTimeout := s.reprobeConcurrency(sem), ReprobeTimeout(s.DialTimeout)
		if len(pending) > bulkReprobeThreshold {
			reprobeConc, reprobeTimeout = s.sweepConcurrency(sem), s.DialTimeout
		}
		stopWatch := func() {}
		if SummarizeSweep(results).DropsByDefault() {
			stopWatch = s.watchAnswering(retryCtx, host, order, results, sem, reprobeTimeout)
		}
		s.runPass(retryCtx, host, pending, results, sem, make(chan struct{}, reprobeConc), reprobeTimeout, true)
		stopWatch()
	}
	s.settleRejected(ctx, host, order, results, sem)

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

// rejectSample is how many rejected ports settleRejected dials again.
const rejectSample = 8

// settleRejected turns the ports an ICMP unreachable came back for into
// filtered ones (Rejected). The same error comes from a failed ARP or a lost
// route, so it is a verdict about the port only when the host answers on
// another port and, with the route proven up, a sample of the ports is still
// rejected; otherwise the ports stay unknown. A sampled port that gives another
// result keeps that result.
func (s *Scanner) settleRejected(ctx context.Context, host string, order []int, results []PortResult, gate chan struct{}) {
	var rejected []int
	for i, r := range results {
		if !r.Checked && IsUnreachable(r.Err) {
			rejected = append(rejected, i)
		}
	}
	known := answeringPorts(order, results)
	timeout := ReprobeTimeout(s.DialTimeout)
	if len(rejected) == 0 || len(known) == 0 || !s.recheckAnswering(ctx, host, &results[known[0]], gate, timeout) {
		return
	}
	n := min(rejectSample, len(rejected))
	sample, all := make([]PortResult, n), make([]int, n)
	at := func(k int) int { return rejected[k*len(rejected)/n] } // spread over the ports
	for k := range sample {
		sample[k].Port, all[k] = results[at(k)].Port, k
	}
	s.runPass(ctx, host, all, sample, gate, nil, timeout, true)
	still, answered := false, false
	for k, r := range sample {
		switch {
		case r.Checked:
			// A timeout is no contradiction: ICMP answers are rate-limited.
			answered = answered || !r.Filtered
			r.Attempts += results[at(k)].Attempts
			results[at(k)] = r
		case IsUnreachable(r.Err):
			still = true
		}
	}
	// The route must have held during the sample too.
	if !still || answered || !s.recheckAnswering(ctx, host, &results[known[0]], gate, timeout) {
		return
	}
	for _, i := range rejected {
		if results[i].Checked {
			continue
		}
		results[i] = PortResult{Port: results[i].Port, Checked: true, Filtered: true, Rejected: true, Attempts: results[i].Attempts + 1}
	}
}

// watchAnswering re-dials ports that already answered (see answeringPorts), one
// at a time in turn, while a re-probe pass runs: at its start, then at doubling
// intervals from answerWatchInterval (a handful of dials even on a long pass,
// so a watched SSH port sees few empty connections), and once more when the
// returned stop is called. stop must be called after the pass; the watched
// ports answered, so the pass itself never re-dials them.
func (s *Scanner) watchAnswering(ctx context.Context, host string, order []int, results []PortResult, gate chan struct{}, timeout time.Duration) (stop func()) {
	watched := answeringPorts(order, results)
	if len(watched) == 0 {
		return func() {}
	}
	next := 0
	redial := func() {
		s.recheckAnswering(ctx, host, &results[watched[next%len(watched)]], gate, timeout)
		next++
	}
	passDone, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		wait := answerWatchInterval
		timer := time.NewTimer(wait)
		defer timer.Stop()
		redial()
		for {
			select {
			case <-timer.C:
				redial()
				wait *= 2
				timer.Reset(wait)
			case <-passDone:
				redial()
				return
			}
		}
	}()
	return func() {
		close(passDone)
		<-finished
	}
}

// answeringPorts returns up to maxWatchedPorts indices, in order, of the ports
// that answered: open ones, or refused ones when none is open.
func answeringPorts(order []int, results []PortResult) []int {
	var open, refused []int
	for _, i := range order {
		switch r := results[i]; {
		case r.Open && len(open) < maxWatchedPorts:
			open = append(open, i)
		case r.Checked && !r.Open && !r.Filtered && len(refused) < maxWatchedPorts:
			refused = append(refused, i)
		}
	}
	if len(open) > 0 {
		return open
	}
	return refused
}

// recheckAnswering dials a port known to answer again and records in known
// whether it still does (Rechecked) or not (Relapsed). One failure can be
// ordinary packet loss, so only a second one right after it counts: that means
// the path is dropping this source's probes and other timeouts prove nothing.
// It returns whether the port answered this time.
func (s *Scanner) recheckAnswering(ctx context.Context, host string, known *PortResult, gate chan struct{}, timeout time.Duration) bool {
	for attempt := 0; attempt < 2; attempt++ {
		again := []PortResult{{Port: known.Port}}
		s.runPass(ctx, host, []int{0}, again, gate, nil, timeout, true)
		r := again[0]
		if !r.Checked {
			return false // the budget ended or a local error: says nothing
		}
		if !r.Filtered && (r.Open || !known.Open) {
			known.Rechecked = true
			return true
		}
	}
	known.Relapsed = true
	return false
}

func (s *Scanner) reprobeCap() int {
	if s.ReprobeCap > 0 {
		return s.ReprobeCap
	}
	return DefaultReprobeCap
}

// reprobeConcurrency is the re-probe pass's per-host in-flight limit: a
// quarter of the sweep's (Concurrency, or the shared gate's size).
func (s *Scanner) reprobeConcurrency(gate chan struct{}) int {
	return max(1, s.sweepConcurrency(gate)/reprobeConcurrencyDivisor)
}

// sweepConcurrency is the sweep's per-host in-flight limit.
func (s *Scanner) sweepConcurrency(gate chan struct{}) int {
	if s.Concurrency > 0 {
		return s.Concurrency
	}
	return max(1, cap(gate))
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
// the shared concurrency gate and rate limiter (and, when non-nil, the extra
// per-pass limit), each dial bounded by timeout (0 = none). In a retry pass
// (retry), a result that did not complete (ctx ended) leaves the previous
// outcome in place instead of overwriting it with "unknown".
func (s *Scanner) runPass(ctx context.Context, host string, indices []int, results []PortResult, gate, limit chan struct{}, timeout time.Duration, retry bool) {
	var wg sync.WaitGroup
	for _, i := range indices {
		// Pace new connections before taking a concurrency slot. On ctx end
		// the remaining ports keep their previous state.
		if err := s.Limiter.WaitHost(ctx, host); err != nil {
			break
		}
		if !acquire(ctx, limit) {
			break
		}
		if !acquire(ctx, gate) {
			release(limit)
			break
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer release(limit)
			defer release(gate)
			prev := results[i]
			r := s.scanOnce(ctx, host, prev.Port, timeout)
			// Feed the adaptive controller (a no-op on a fixed limiter). In a
			// retry pass an answer after a timeout is proven loss.
			if o, ok := outcomeOf(r, retry && prev.Filtered); ok {
				s.Limiter.Observe(host, o)
			}
			if retry && !r.Checked && !IsUnreachable(r.Err) {
				return
			}
			// Firewalls rate-limit their ICMP answers, so silence after one is
			// no news, while one after silence is an answer.
			if retry && r.Filtered && IsUnreachable(prev.Err) {
				return
			}
			r.Attempts = prev.Attempts
			if r.Checked {
				r.Attempts++
			}
			r.Recovered = retry && prev.Filtered && r.Open
			results[i] = r
		}(i)
	}
	wg.Wait()
}

// acquire takes a slot of sem (a nil sem is unlimited); false when ctx ended
// first.
func acquire(ctx context.Context, sem chan struct{}) bool {
	if sem == nil {
		return true
	}
	select {
	case sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func release(sem chan struct{}) {
	if sem != nil {
		<-sem
	}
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
// first (in DefaultPorts order), then the other system ports (below 1024),
// then the rest, each tier in the order given, so a scan or re-probe cut
// short by its budget or cap has covered the ports most likely to matter.
func priorityOrder(ports []int) []int {
	rank := make(map[int]int, len(DefaultPorts))
	for r, p := range DefaultPorts {
		rank[p] = r
	}
	var common, system, rest []int
	for i, p := range ports {
		switch _, ok := rank[p]; {
		case ok:
			common = append(common, i)
		case p < systemPortLimit:
			system = append(system, i)
		default:
			rest = append(rest, i)
		}
	}
	sort.SliceStable(common, func(a, b int) bool { return rank[ports[common[a]]] < rank[ports[common[b]]] })
	return append(append(common, system...), rest...)
}

// systemPortLimit: ports below it are the IANA system (well-known) ports.
const systemPortLimit = 1024

// dial connects to addr within timeout (0 = only ctx bounds it).
func (s *Scanner) dial(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	addr = pinnedAddr(ctx, addr)
	if s.dialFunc != nil {
		return s.dialFunc(ctx, addr)
	}
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", addr)
}

// scanOnce makes a single dial attempt at one port within timeout.
func (s *Scanner) scanOnce(ctx context.Context, host string, port int, timeout time.Duration) PortResult {
	if ctx.Err() != nil {
		// Context ended before the attempt — the port was never actually
		// reached, so its status is unknown, not closed.
		return PortResult{Port: port}
	}
	conn, err := s.dial(ctx, net.JoinHostPort(host, fmt.Sprintf("%d", port)), timeout)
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
