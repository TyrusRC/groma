package cmd

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/compliance"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/discovery"
	"github.com/TyrusRC/groma/internal/tools/naabu"
)

// svcCandidate is an open port paired with the best service-name guess
// groma has for it (naabu's fingerprint, or a well-known-port fallback
// when no fingerprint is available) — enough to decide whether a
// default-credential check applies, without needing full -sV data.
type svcCandidate struct {
	Port     int
	Protocol string // "tcp" | "udp"
	Service  string
}

// guessServiceByPort maps well-known ports to service names for hosts
// scanned without naabu's -sV. Covers every service that has a
// registered default-credential checker in internal/creds, plus common
// services whose port number is unambiguous (modeled after nmap-services).
func guessServiceByPort(port int) string {
	return discovery.FingerprintByPort(port)
}

// hostDiscovery is the per-host result of the port-discovery phase: the
// open ports found, the service observations fed to the CVE engine, the
// (service, port) candidates fed to the default-credential checker, and
// the informational open_port findings.
type hostDiscovery struct {
	findings      core.Findings
	portResults   []discovery.PortResult
	observations  []checks.Observation
	svcCandidates []svcCandidate
}

// scanTargets runs the whole pipeline over every host and returns all
// findings in stable host order (regardless of completion order).
//
// It runs in two phases so each stays correctly resource-bounded:
//  1. Discovery. With naabu installed, ONE process scans every host (its
//     own rate limiter stays authoritative). Without it, the native
//     TCP-connect scanner runs across hosts sharing a single global
//     connection budget, so total in-flight connections never scale with
//     the number of hosts.
//  2. Analysis. Per-host service probing, CVE matching, credential checks
//     and compliance run in a bounded worker pool.
//
// scanTargets runs the whole pipeline and returns every finding in stable
// host order plus an incomplete flag. incomplete is true when discovery
// did not finish for at least one host (a naabu timeout/error, or native
// ports left unreached); the caller fails a CI gate closed on it rather
// than reporting a truncated scan as clean.
func scanTargets(ctx context.Context, hosts []string, checkList []*checks.Check, compliancePolicy *compliance.Policy) (core.Findings, bool) {
	if scanPing {
		live := discovery.FilterAlive(ctx, hosts, 1*time.Second, hostPoolSize(len(hosts)))
		if verbose || len(live) != len(hosts) {
			fmt.Fprintf(os.Stderr, "groma: host discovery: %d/%d host(s) responded\n", len(live), len(hosts))
		}
		hosts = live
		if len(hosts) == 0 {
			return nil, false
		}
	}

	var (
		discovered map[string]*hostDiscovery
		incomplete bool
	)
	// Engine by scan type. The native TCP-connect scanner is the default:
	// it is fully under groma's control, deterministic, and needs no
	// external binary — so a bare `groma scan` never depends on naabu,
	// whose results proved flaky and privilege/PATH-fragile. naabu is used
	// ONLY for an explicit --scan-type syn, the one thing the native
	// connect scanner cannot do; even then its blind spots are verified
	// natively.
	if st := strings.ToLower(scanScanType); st == "syn" || st == "s" {
		if n := naabu.New(); n.IsAvailable() {
			if verbose {
				fmt.Fprintln(os.Stderr, "groma: SYN scan via naabu (with native verification of empty results)")
			}
			discovered, incomplete = discoverWithNaabu(ctx, n, hosts)
			discovered, incomplete = verifyNaabuMisses(ctx, hosts, discovered, incomplete)
		} else {
			// SYN needs naabu (raw sockets); the native scanner is
			// connect-only. Say so loudly rather than silently downgrading.
			fmt.Fprintln(os.Stderr, "groma: WARNING: --scan-type syn needs naabu, which was not found; running the native connect scanner instead. Install naabu or put it on PATH (note: sudo's secure_path drops ~/go/bin).")
			discovered, incomplete = discoverNative(ctx, hosts)
		}
	} else {
		if verbose {
			fmt.Fprintln(os.Stderr, "groma: native TCP-connect scanner")
		}
		discovered, incomplete = discoverNative(ctx, hosts)
	}

	// Phase 2: analysis, bounded across hosts. Results land in a slice
	// indexed by host order so output is deterministic.
	perHost := make([]core.Findings, len(hosts))
	var done int64
	pool := make(chan struct{}, hostPoolSize(len(hosts)))
	var wg sync.WaitGroup
	for i, host := range hosts {
		hd := discovered[host]
		if hd == nil {
			continue
		}
		wg.Add(1)
		pool <- struct{}{}
		go func(i int, host string, hd *hostDiscovery) {
			defer wg.Done()
			defer func() { <-pool }()
			perHost[i] = analyzeHost(ctx, host, hd, checkList, compliancePolicy)
			if n := atomic.AddInt64(&done, 1); len(hosts) > 1 {
				fmt.Fprintf(os.Stderr, "groma: analyzed %d/%d host(s)\r", n, len(hosts))
			}
		}(i, host, hd)
	}
	wg.Wait()
	if len(hosts) > 1 {
		fmt.Fprintln(os.Stderr)
	}

	var all core.Findings
	for _, f := range perHost {
		all = append(all, f...)
	}

	// NVD runs once for the whole scan, not per host: a single client
	// shares one rate-limit budget (the NVD free tier is 5 req/30s), and
	// deduplicating CPEs across every host avoids re-querying a version
	// that appears on many hosts. Running it inside the per-host pool
	// would spin up one unsynchronized client per host and get throttled.
	if scanNVD {
		var allObs []checks.Observation
		for _, host := range hosts {
			if hd := discovered[host]; hd != nil {
				allObs = append(allObs, hd.observations...)
			}
		}
		all = append(all, queryNVD(ctx, allObs)...)
	}

	// Mark version-based findings on distro-packaged hosts as unproven:
	// distros backport security fixes without bumping the upstream version,
	// so a version match there is a lead, not a confirmed vulnerability.
	distroByHost := map[string]string{}
	for host, hd := range discovered {
		distroByHost[host] = detectDistro(hd.portResults)
	}
	for _, f := range all {
		// Credentialed-audit findings (Protocol "local") read the real
		// installed package version, not an unauthenticated banner, so the
		// backport caveat does not apply — leaving them confirmed is exactly
		// how --ssh-audit resolves a host the gate would otherwise skip.
		if f.Protocol == "local" {
			continue
		}
		if distro := distroByHost[f.Host]; distro != "" && isVersionBased(f) {
			markBackportUnproven(f, distro)
		}
	}

	// Collapse the same CVE reported by both a bundled check and NVD.
	return all.Dedup(), incomplete
}

// canonHost returns a stable key for matching a scanner-reported address
// against our target list. IP literals are normalised through netip so
// differing textual forms (IPv6 zero-compression, casing, brackets) still
// match; hostnames pass through unchanged.
func canonHost(s string) string {
	t := strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	if a, err := netip.ParseAddr(t); err == nil {
		return a.String()
	}
	return s
}

// discoverWithNaabu runs one naabu process over every host and groups the
// results back per host. The second return value is true if naabu did not
// finish (timeout or non-zero exit), so the scan is incomplete.
func discoverWithNaabu(ctx context.Context, n *naabu.Naabu, hosts []string) (map[string]*hostDiscovery, bool) {
	// --timeout is a per-host budget. One naabu process scans every host,
	// so the batch gets host-count × that budget — otherwise a subnet
	// scan would silently truncate at one host's worth of time and report
	// unscanned hosts as clean, the exact false-negative a CI gate must
	// never produce.
	timeout := time.Duration(len(hosts)) * scanTimeout
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	opts := naabuOptionsFor()
	// Size the connect timeout to the measured RTT rather than a fixed
	// value: too short drops a slow host's handshakes (missed ports), too
	// long blows this time budget on a drop-heavy host (truncated scan,
	// also missed ports). Only connect scans dial a full handshake; a SYN
	// scan keeps the option default.
	if opts.ScanType == "c" {
		opts.TimeoutMS = adaptiveConnectTimeoutMS(scanCtx, hosts)
		if verbose {
			fmt.Fprintf(os.Stderr, "groma: adaptive connect timeout: %dms\n", opts.TimeoutMS)
		}
	}

	incomplete := false
	results, err := n.ScanTargets(scanCtx, hosts, opts)
	if err != nil {
		// Partial results on timeout/non-zero exit are still usable —
		// surface the incompleteness, don't discard real findings.
		fmt.Fprintf(os.Stderr, "groma: %v\n", err)
		incomplete = true
	}

	// naabu reports the target it was given in the Host field (IP when
	// scanned by IP); fall back to IP so every result lands somewhere.
	byHost := map[string][]naabu.Result{}
	// Match naabu's reported address back to our target spec by canonical
	// form: an IPv6 target expands to netip's canonical text but naabu may
	// echo it bracketed, zero-expanded or upper-cased, and a raw string
	// compare would bucket the result under a key the analysis loop (which
	// ranges over hosts) never reads — silently dropping every port.
	known := make(map[string]string, len(hosts))
	for _, h := range hosts {
		known[canonHost(h)] = h
	}
	for _, r := range results {
		key := r.Host
		if orig, ok := known[canonHost(r.Host)]; ok {
			key = orig
		} else if orig, ok := known[canonHost(r.IP)]; ok {
			key = orig
		}
		byHost[key] = append(byHost[key], r)
	}

	// Build each host's discovery and run its active service/UDP probes in
	// a bounded pool. naabu already found the ports in one process; the
	// per-host probing that follows is network-bound, so running it
	// serially would make a subnet scan take host-count × the probe time —
	// the native path parallelizes the identical work, and so must this.
	out := make(map[string]*hostDiscovery, len(hosts))
	var mu sync.Mutex
	var wg sync.WaitGroup
	pool := make(chan struct{}, hostPoolSize(len(hosts)))
	for _, host := range hosts {
		wg.Add(1)
		pool <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-pool }()

			hd := &hostDiscovery{}
			for _, r := range byHost[host] {
				hd.findings = append(hd.findings, r.ToFinding(host))
				hd.portResults = append(hd.portResults, discovery.PortResult{Port: r.Port, Open: true, Checked: true, Banner: r.Banner})
				svc := strings.ToLower(r.Service)
				if svc == "" {
					svc = guessServiceByPort(r.Port)
				}
				hd.svcCandidates = append(hd.svcCandidates, svcCandidate{Port: r.Port, Protocol: "tcp", Service: svc})
			}
			hd.observations = checks.ObservationsFromNaabu(host, byHost[host])
			enrichWithProbes(scanCtx, host, hd)
			if scanUDP {
				addUDPServices(scanCtx, host, hd)
			}

			mu.Lock()
			out[host] = hd
			mu.Unlock()
		}(host)
	}
	wg.Wait()
	return out, incomplete
}

// adaptiveConnectTimeoutMS probes the target's round-trip time and sizes
// naabu's connect timeout to it. A fixed timeout cannot win: short enough
// to finish a full-range sweep on a drop-heavy host within the budget is
// too short to catch a slow host's handshakes, and long enough for the
// slow host truncates the sweep on the drop-heavy one — both lose ports.
// This is nmap's approach: fast host, short timeout; slow host, long one.
func adaptiveConnectTimeoutMS(ctx context.Context, hosts []string) int {
	return connectTimeoutForRTT(sampleRTT(ctx, hosts))
}

// connectTimeoutForRTT maps a measured RTT to a connect timeout in
// milliseconds: 3x the RTT for handshake headroom, floored at 1s so a
// fast host still tolerates a hiccup and capped at 4s so one slow host
// cannot blow the time budget. A zero RTT (nothing answered the probe)
// yields a conservative 1.5s that keeps a full-range sweep in budget.
func connectTimeoutForRTT(rtt time.Duration) int {
	if rtt <= 0 {
		return 1500
	}
	ms := int(rtt/time.Millisecond) * 3
	if ms < 1000 {
		ms = 1000
	}
	if ms > 4000 {
		ms = 4000
	}
	return ms
}

// sampleRTT returns the fastest successful TCP connect time to a common
// port across a sample of the hosts, or 0 if none answer within the cap.
// The fastest success approximates the base RTT; the connect timeout is
// then scaled off it.
func sampleRTT(ctx context.Context, hosts []string) time.Duration {
	probePorts := []int{443, 80, 22, 8080, 3389, 25}
	sample := hosts
	if len(sample) > 4 {
		sample = sample[:4]
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	best := make(chan time.Duration, 1)
	var wg sync.WaitGroup
	for _, h := range sample {
		for _, p := range probePorts {
			wg.Add(1)
			go func(h string, p int) {
				defer wg.Done()
				start := time.Now()
				var d net.Dialer
				conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(h, strconv.Itoa(p)))
				if err != nil {
					return
				}
				conn.Close()
				select {
				case best <- time.Since(start):
				default:
				}
			}(h, p)
		}
	}
	go func() { wg.Wait(); close(best) }()
	if d, ok := <-best; ok {
		return d
	}
	return 0
}

// verifyNaabuMisses re-scans, with the native connect scanner, any host
// naabu reported no open ports on. naabu is non-deterministic on
// high-latency or SYN-rate-limiting hosts: it can exit 0 having found
// nothing on a host that is actually up (observed live: the same host
// returning 0, then 3, open ports across back-to-back runs), and groma
// would otherwise report that live host as clean — the one false negative
// a security scanner must never produce. The native pass uses a longer
// timeout and retries, so it catches what naabu's faster probes dropped.
//
// It is gated on a liveness probe so a genuinely empty subnet is not
// re-scanned wholesale: only hosts that answer a common-port knock (with
// a generous timeout, so a slow host is not mistaken for dead) are
// re-scanned. NOTE: a host whose only open ports are unusual ones not in
// the liveness set will still be judged down here — the inherent limit of
// knock-based liveness, shared with nmap's default host discovery.
func verifyNaabuMisses(ctx context.Context, hosts []string, discovered map[string]*hostDiscovery, incomplete bool) (map[string]*hostDiscovery, bool) {
	var empty []string
	for _, h := range hosts {
		if hd := discovered[h]; hd == nil || countOpen(hd.portResults) == 0 {
			empty = append(empty, h)
		}
	}
	if len(empty) == 0 {
		return discovered, incomplete
	}
	alive := discovery.FilterAlive(ctx, empty, 3*time.Second, hostPoolSize(len(empty)))
	if len(alive) == 0 {
		return discovered, incomplete
	}
	if verbose {
		fmt.Fprintf(os.Stderr, "groma: naabu found no ports on %d live host(s); verifying with the native scanner\n", len(alive))
	}
	native, ninc := discoverNative(ctx, alive)
	for h, hd := range native {
		if hd != nil && countOpen(hd.portResults) > 0 {
			discovered[h] = hd
		}
	}
	return discovered, incomplete || ninc
}

// countOpen returns how many of results are open ports.
func countOpen(results []discovery.PortResult) int {
	n := 0
	for _, r := range results {
		if r.Open {
			n++
		}
	}
	return n
}

// discoverNative scans every host with the native TCP-connect scanner,
// sharing ONE global connection budget across all hosts so the total
// connection count is bounded regardless of how many hosts are scanned.
// The second return value is true if any host's scan left ports
// unreached (context ended early), so the scan is incomplete.
func discoverNative(ctx context.Context, hosts []string) (map[string]*hostDiscovery, bool) {
	ports, err := nativePortList()
	if err != nil {
		fmt.Fprintf(os.Stderr, "groma: %v\n", err)
		return map[string]*hostDiscovery{}, true
	}

	base := discovery.NewScanner()
	gate := make(chan struct{}, max(1, base.Concurrency))
	// One shared rate cap across every host (nil/unlimited unless --rate set),
	// so the limit is a total connections-per-second budget for the scan, not
	// per host — the same reason the gate is shared.
	limiter := discovery.NewRateLimiter(scanRate)

	out := make(map[string]*hostDiscovery, len(hosts))
	var mu sync.Mutex
	var incomplete bool
	var wg sync.WaitGroup
	pool := make(chan struct{}, hostPoolSize(len(hosts)))
	for _, host := range hosts {
		wg.Add(1)
		pool <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-pool }()

			scanCtx, cancel := context.WithTimeout(ctx, scanTimeout)
			defer cancel()

			// Resolve once up front: a name that does not resolve is a
			// target error, not a host with 65535 closed ports.
			if err := checkResolvable(scanCtx, host); err != nil {
				fmt.Fprintf(os.Stderr, "groma: %s: cannot resolve host: %v\n", host, err)
				mu.Lock()
				incomplete = true
				mu.Unlock()
				return
			}

			sc := &discovery.Scanner{
				DialTimeout: base.DialTimeout,
				BannerWait:  base.BannerWait,
				Retries:     base.Retries,
				Gate:        gate,    // shared global concurrency budget
				Limiter:     limiter, // shared global rate cap (nil = unlimited)
			}
			results, err := sc.Scan(scanCtx, host, ports)
			if err != nil {
				fmt.Fprintf(os.Stderr, "groma: %s: %v\n", host, err)
				mu.Lock()
				incomplete = true
				mu.Unlock()
			}
			hd := &hostDiscovery{portResults: results}
			if warnIfNoResponse(host, results) {
				mu.Lock()
				incomplete = true
				mu.Unlock()
			}
			for _, r := range results {
				if !r.Open {
					continue
				}
				hd.findings = append(hd.findings, r.ToFinding(host))
				svc := ""
				if si := discovery.FingerprintBanner(r.Banner); si != nil {
					svc = strings.ToLower(si.Product)
				}
				if svc == "" {
					svc = guessServiceByPort(r.Port)
				}
				hd.svcCandidates = append(hd.svcCandidates, svcCandidate{Port: r.Port, Protocol: "tcp", Service: svc})
			}
			hd.observations = checks.ObservationsFromBanners(host, results)
			enrichWithProbes(scanCtx, host, hd)
			if scanUDP {
				addUDPServices(scanCtx, host, hd)
			}

			mu.Lock()
			out[host] = hd
			mu.Unlock()
		}(host)
	}
	wg.Wait()
	return out, incomplete
}

// checkResolvable returns an error if host is a name that does not resolve.
// IP literals always pass.
func checkResolvable(ctx context.Context, host string) error {
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	_, err := net.DefaultResolver.LookupHost(ctx, host)
	return err
}

// warnIfNoResponse prints a warning and returns true when every probed port
// timed out and none opened: the host is down, unreachable, or firewalled
// on all ports, which is indistinguishable from "clean" in an empty report.
func warnIfNoResponse(host string, results []discovery.PortResult) bool {
	if len(results) == 0 {
		return false
	}
	for _, r := range results {
		if r.Open || !r.Filtered {
			return false
		}
	}
	fmt.Fprintf(os.Stderr, "groma: WARNING: %s did not answer on any of %d probed port(s) (all timed out) — host may be down, unreachable, or firewalled; verify the target and your network path.\n", host, len(results))
	return true
}

// addUDPServices probes common UDP services and records each one that
// gives a valid protocol reply as an open udp port, feeding it to the
// credential checker too (so e.g. SNMP default-community checks can run).
func addUDPServices(ctx context.Context, host string, hd *hostDiscovery) {
	for _, u := range discovery.ProbeUDP(ctx, host, 2*time.Second, nil) {
		f := core.NewFinding("open_port", core.SeverityInfo)
		f.Tool = "groma"
		f.Host, f.Port, f.Protocol, f.Service = host, u.Port, "udp", u.Service
		f.Title = fmt.Sprintf("Port %d/udp open (%s)", u.Port, u.Service)
		hd.findings = append(hd.findings, f)
		hd.svcCandidates = append(hd.svcCandidates, svcCandidate{Port: u.Port, Protocol: "udp", Service: u.Service})
	}
}

// enrichWithProbes runs active service probes (nmap technique: NULL →
// HTTP → TLS) when discovery found open ports but no service
// observations, and folds the identified services back into the
// observations and credential candidates.
func enrichWithProbes(ctx context.Context, host string, hd *hostDiscovery) {
	if len(hd.observations) != 0 || len(hd.portResults) == 0 {
		return
	}
	open := 0
	for _, r := range hd.portResults {
		if r.Open {
			open++
		}
	}
	if open == 0 {
		return
	}
	if verbose {
		fmt.Fprintf(os.Stderr, "groma: %s: active service probes on %d open port(s)\n", host, open)
	}
	svcMap := discovery.ProbeResults(ctx, host, hd.portResults)
	hd.observations = checks.ObservationsFromProbes(host, hd.portResults, svcMap)
	for i, c := range hd.svcCandidates {
		if si, ok := svcMap[c.Port]; ok && si != nil && si.Product != "" {
			hd.svcCandidates[i].Service = strings.ToLower(si.Product)
		}
	}
}

// hostPoolSize bounds how many hosts are analysed (and, on the native
// path, discovered) concurrently. The native scanner's connection budget
// is gated globally and separately, so this only controls per-host work
// like probing and credential checks.
func hostPoolSize(n int) int {
	if scanHostConcurrency > 0 {
		return scanHostConcurrency
	}
	const auto = 20
	if n < auto {
		return max(1, n)
	}
	return auto
}

func naabuOptionsFor() naabu.Options {
	opts := naabu.FullRangeOptions()
	if scanFast {
		opts = naabu.DefaultOptions()
	}
	if scanPorts != "" {
		opts.Ports = scanPorts
	}
	switch strings.ToLower(scanScanType) {
	case "syn", "s":
		opts.ScanType = "s"
		// SYN retransmits are stateless and cheap (no socket is held, so
		// they do not cost time budget the way connect retries do). On a
		// host that drops probes under load a single try reads a dropped
		// SYN-ACK as "closed" and loses real ports, so retry harder here —
		// the opposite of the connect path, which keeps retries low to
		// finish a full-range sweep in budget.
		opts.Retries = naabu.SynRetries
	case "connect", "c", "":
		opts.ScanType = "c"
	}
	if scanRate > 0 {
		opts.Rate = scanRate
	}
	if scanConcurrency > 0 {
		opts.Concurrency = scanConcurrency
	}
	return opts
}

// nativePortList resolves the port set for the no-naabu fallback path.
// Unlike naabu (which takes an nmap-format port string directly), the
// native scanner needs an explicit []int, so --ports is parsed here.
func nativePortList() ([]int, error) {
	if scanPorts != "" {
		return parsePortSpec(scanPorts)
	}
	if scanFast {
		return nil, nil // native scanner's own DefaultPorts
	}
	ports := make([]int, 0, 65535)
	for p := 1; p <= 65535; p++ {
		ports = append(ports, p)
	}
	return ports, nil
}

// parsePortSpec parses an nmap-format port spec ("80,443", "1-1000",
// "22,80-90,443") into an explicit port list.
func parsePortSpec(spec string) ([]int, error) {
	var ports []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			start, err := strconv.Atoi(strings.TrimSpace(lo))
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q: %w", part, err)
			}
			end, err := strconv.Atoi(strings.TrimSpace(hi))
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q: %w", part, err)
			}
			if start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("invalid port range %q: must be 1-65535 and ascending", part)
			}
			for p := start; p <= end; p++ {
				ports = append(ports, p)
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q: %w", part, err)
		}
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port %d out of range 1-65535", p)
		}
		ports = append(ports, p)
	}
	return ports, nil
}
