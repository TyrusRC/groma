package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/discovery"
	"github.com/TyrusRC/groma/internal/netutil"
	"github.com/TyrusRC/groma/internal/plan"
	"github.com/TyrusRC/groma/internal/reporting"
)

// svcCandidate is an open port paired with the best service-name guess
// groma has for it (its banner/probe fingerprint, or a well-known-port
// fallback when no fingerprint is available) — enough to decide whether a
// default-credential check applies, without needing full -sV data.
type svcCandidate struct {
	Port     int
	Protocol string // "tcp" | "udp"
	Service  string
}

// guessServiceByPort maps well-known ports to service names for hosts
// without a banner fingerprint. Covers every service that has a
// registered default-credential checker in internal/creds, plus common
// services whose port number is unambiguous (modeled after nmap-services).
func guessServiceByPort(port int) string {
	return discovery.FingerprintByPort(port)
}

// credServiceKey picks the default-credential checker key for a port: the
// fingerprint's canonical Service ("ssh" for an OpenSSH banner — never the
// lowercased product, which no checker is registered under), else the
// well-known-port guess. A generic web result defers to a more specific
// port guess, since the credential checkers for web apps (grafana on 3000,
// minio on 9000) are keyed by the application, not by "http".
func credServiceKey(si *discovery.ServiceInfo, port int) string {
	guess := guessServiceByPort(port)
	if si == nil || si.Service == "" {
		return guess
	}
	if isGenericWeb(si.Service) && guess != "" && !isGenericWeb(guess) {
		return guess
	}
	return si.Service
}

func isGenericWeb(service string) bool {
	return service == "http" || service == "https"
}

// scanCoverageGaps is the last scan's coverage gaps across all hosts, in
// stable order, for the report's coverage_gaps array and summary lines.
var scanCoverageGaps []reporting.CoverageGap

// scanBudget is the scan-wide pacing every phase shares: the rate limiter on
// new connections and packets (fixed --rate; the autopilot's adaptive
// controller when --rate and --concurrency are auto; nil = unlimited), and
// the global concurrency gate on connections in flight.
type scanBudget struct {
	limiter *discovery.RateLimiter
	gate    chan struct{}
	// resilience is the retry policy and per-host health record for
	// connections to ports the sweep found open (nil = no retries).
	resilience *discovery.Resilience
}

// newResilience builds the scan's known-open retry policy (a var for tests).
var newResilience = discovery.NewResilience

func newScanBudget() scanBudget {
	return scanBudget{
		limiter:    scanRateLimiter(),
		gate:       make(chan struct{}, max(1, scanConcurrencyLimit())),
		resilience: newResilience(),
	}
}

// scanConcurrencyLimit is the global in-flight connection budget:
// --concurrency when set, else the scanner's ulimit-aware default.
func scanConcurrencyLimit() int {
	if scanConcurrency > 0 {
		return scanConcurrency
	}
	return discovery.NewScanner().Concurrency
}

// paced returns ctx carrying the budget, so every probe, hygiene check,
// legacy-protocol check and default-credential check dialed under it is
// rate- and concurrency-bounded, and a known-open port that stops
// answering is retried with backoff before it is reported as a gap.
func (b scanBudget) paced(ctx context.Context) context.Context {
	return discovery.WithResilience(discovery.WithPacing(ctx, b.limiter, b.gate), b.resilience)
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
	// incomplete marks a host whose port sweep did not finish; it is never
	// checkpointed, so --resume scans it again.
	incomplete bool
	// stillSilent marks a host a staged scan got no answer from at all
	// (triage, firewall retry and UDP); it was not full-range scanned.
	stillSilent bool
	// osGuess is the best-effort OS identification (nil when nothing
	// pointed anywhere); it is also in findings as an os-detected finding.
	osGuess *discovery.OSGuess
	// inventory is the package/product list a credentialed audit read from
	// the host (nil when none ran). It feeds the CycloneDX SBOM only and is
	// kept out of observations, so NVD lookup and JSON findings never see it.
	inventory []checks.Observation
	// coverage collects the checks and probes on this host that could not
	// complete; any entry makes the scan incomplete.
	coverage hostCoverage
}

// scanTargets runs the whole pipeline over every host and returns all
// findings in stable host order (regardless of completion order).
//
// It runs in two phases so each stays correctly resource-bounded:
//  1. Discovery. The native TCP-connect scanner runs across hosts sharing
//     a single global connection budget, so total in-flight connections
//     never scale with the number of hosts.
//  2. Analysis. Per-host service probing, CVE matching, credential checks
//     and compliance run in a bounded worker pool.
//
// scanTargets runs the whole pipeline and returns every finding in stable
// host order plus an incomplete flag. incomplete is true when discovery
// did not finish for at least one host (a host that did not resolve or answer,
// or ports left unreached); the caller fails a CI gate closed on it rather
// than reporting a truncated scan as clean.
func scanTargets(ctx context.Context, hosts []string, checkList []*checks.Check) (core.Findings, bool) {
	// One budget for the whole scan: --rate is a total for host discovery,
	// port discovery AND the post-discovery probes, not a per-phase or
	// per-host allowance.
	budget := newScanBudget()
	scanInventories = nil
	scanCoverageGaps = nil

	if scanPing {
		// Rate only: FilterAlive bounds its own concurrency.
		live := discovery.FilterAlive(discovery.WithPacing(ctx, budget.limiter, nil), hosts, 1*time.Second, hostPoolSize(len(hosts)))
		if verbose || len(live) != len(hosts) {
			fmt.Fprintf(os.Stderr, "groma: host discovery: %d/%d host(s) responded\n", len(live), len(hosts))
		}
		autopilotAdd(plan.StageCounts{Skipped: len(hosts) - len(live)})
		hosts = live
		if len(hosts) == 0 {
			return nil, false
		}
	}

	var (
		discovered map[string]*hostDiscovery
		incomplete bool
	)
	// Engine: the native TCP-connect scanner by default (no privileges, no
	// external binary). --scan-type syn selects the native raw-socket SYN
	// scanner, which needs root/CAP_NET_RAW and an IPv4 target; where it is
	// unavailable each host falls back to connect, with a single warning.
	if verbose {
		if wantSYN() {
			fmt.Fprintln(os.Stderr, "groma: native SYN scanner (falls back to connect when raw sockets are unavailable)")
		} else {
			fmt.Fprintln(os.Stderr, "groma: native TCP-connect scanner")
		}
	}

	// Resume: hosts already finished in a previous (interrupted) run are
	// restored from the checkpoint instead of being scanned again.
	cp, resumed := openScanCheckpoint(hosts)
	if cp != nil {
		defer cp.close()
	}
	toScan := hosts
	if len(resumed) > 0 {
		toScan = toScan[:0:0]
		for _, h := range hosts {
			if _, ok := resumed[h]; !ok {
				toScan = append(toScan, h)
			}
		}
	}
	activeCreds.countUnmatched(hosts)
	if len(toScan) > 0 {
		discovered, incomplete = discoverPlanned(ctx, toScan, budget)
	} else {
		discovered = map[string]*hostDiscovery{}
	}
	for h, rec := range resumed {
		discovered[h] = &hostDiscovery{observations: rec.Observations, portResults: rec.PortResults, inventory: rec.Inventory}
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
		if rec, ok := resumed[host]; ok {
			perHost[i] = rec.Findings
			continue
		}
		wg.Add(1)
		pool <- struct{}{}
		go func(i int, host string, hd *hostDiscovery) {
			defer wg.Done()
			defer func() { <-pool }()
			perHost[i] = analyzeHost(budget.paced(ctx), host, hd, checkList)
			if g, dark := darkHostGap(host, budget.resilience); dark {
				hd.coverage.add(g)
			}
			gaps := hd.coverage.list()
			perHost[i] = append(perHost[i], coverageGapFindings(gaps)...)
			// A host with a coverage gap is not checkpointed: --resume
			// scans it again, like any other unfinished host.
			if cp != nil && !hd.incomplete && len(gaps) == 0 {
				cp.add(host, perHost[i], hd)
			}
			if n := atomic.AddInt64(&done, 1); showProgress(len(hosts)) {
				fmt.Fprintf(os.Stderr, "groma: analyzed %d/%d host(s)\r", n, len(hosts))
			}
		}(i, host, hd)
	}
	wg.Wait()
	if showProgress(len(hosts)) {
		fmt.Fprintln(os.Stderr)
	}

	var all core.Findings
	for _, f := range perHost {
		all = append(all, f...)
	}
	scanInventories = collectInventories(hosts, discovered)
	for _, host := range hosts {
		if hd := discovered[host]; hd != nil {
			scanCoverageGaps = append(scanCoverageGaps, hd.coverage.list()...)
		}
	}
	sortCoverageGaps(scanCoverageGaps)
	// Fail closed: a check that could not complete leaves the report
	// unable to vouch for that port, exactly like an unfinished sweep.
	incomplete = incomplete || len(scanCoverageGaps) > 0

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
		nvdFindings, nvdIncomplete := lookupNVD(ctx, allObs)
		all = append(all, nvdFindings...)
		incomplete = incomplete || nvdIncomplete
	}

	// Settle version-based CVE findings on services whose banner names the
	// exact distro package against the distribution's security tracker,
	// once per scan (it covers bundled-check and NVD findings alike).
	var scanObs []checks.Observation
	for _, host := range hosts {
		if hd := discovered[host]; hd != nil {
			scanObs = append(scanObs, hd.observations...)
		}
	}
	all = applyDistroTracker(ctx, scanObs, all)

	// Collapse the same CVE reported by both a bundled check and NVD.
	return all.Dedup(), incomplete
}

// nativeDialTimeout shortens the default dial timeout to fit a measured RTT.
// With no measurement (rtt <= 0) the default is kept: a host that did not
// answer the probe may just be slow, so there is no evidence to cut it.
func nativeDialTimeout(def, rtt time.Duration) time.Duration {
	if rtt <= 0 {
		return def
	}
	if t := time.Duration(connectTimeoutForRTT(rtt)) * time.Millisecond; t < def {
		return t
	}
	return def
}

// connectTimeoutForRTT maps a measured RTT to a connect timeout in
// milliseconds: 3x the RTT for handshake headroom, floored at 1s so a
// fast host still tolerates a hiccup and capped at 4s so one slow host
// cannot blow the time budget. A zero RTT (nothing answered the probe)
// yields a conservative 1.5s.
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

// sampleRTT returns the fastest TCP connect-or-refuse time to a common
// port across a sample of the hosts, or 0 if none answer within the cap.
// The fastest success approximates the base RTT; the connect timeout is
// then scaled off it.
func sampleRTT(ctx context.Context, hosts []string, limiter *discovery.RateLimiter) time.Duration {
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
				if limiter.Wait(ctx) != nil {
					return
				}
				start := time.Now()
				var d net.Dialer
				conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(h, strconv.Itoa(p)))
				if err == nil {
					conn.Close()
				} else if !errors.Is(err, syscall.ECONNREFUSED) {
					return // a refusal is still an answer, and times the round trip
				}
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

// discoverNative scans every host with the native TCP-connect scanner,
// sharing ONE global connection budget across all hosts so the total
// connection count is bounded regardless of how many hosts are scanned.
// The second return value is true if any host's scan left ports
// unreached (context ended early), so the scan is incomplete.
func discoverNative(ctx context.Context, hosts []string, budget scanBudget) (map[string]*hostDiscovery, bool) {
	d, err := newNativeDiscoverer(ctx, hosts, budget)
	if err != nil {
		fmt.Fprintf(os.Stderr, "groma: %v\n", err)
		return map[string]*hostDiscovery{}, true
	}
	timeout := directHostBudget()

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
			hd := d.discoverHost(ctx, host, timeout)
			mu.Lock()
			defer mu.Unlock()
			if hd == nil || hd.incomplete {
				incomplete = true
			}
			if hd != nil {
				out[host] = hd
			}
		}(host)
	}
	wg.Wait()
	return out, incomplete
}

// nativeDiscoverer is the per-scan state of the native port-discovery
// engine: the port list, the scanner settings every host shares (dial
// timeout sized from the RTT, retries) and the scan-wide budget.
type nativeDiscoverer struct {
	ports  []int
	base   *discovery.Scanner
	budget scanBudget
}

func newNativeDiscoverer(ctx context.Context, hosts []string, budget scanBudget) (*nativeDiscoverer, error) {
	ports, err := nativePortList()
	if err != nil {
		return nil, err
	}
	// Fail closed on a bad operator rule file: scanning without the rules
	// the operator asked for would silently under-identify services.
	if err := discovery.ServicesFileError(); err != nil {
		return nil, err
	}

	base := discovery.NewScanner()
	if scanConcurrency > 0 {
		base.Concurrency = scanConcurrency
	}
	// Size the dial timeout to the measured RTT (nmap's approach: fast host,
	// short timeout; slow host, long one). A fixed timeout either drops a
	// slow host's handshakes or, on a drop-heavy host, spends the whole
	// budget waiting out filtered ports. It only ever shortens the default,
	// and only on evidence: if nothing answers the probe, the default stands.
	// The autopilot already sampled the RTT once for the plan; reuse it.
	rtt, ok := autopilotRTT()
	if !ok {
		rtt = sampleRTT(ctx, hosts, budget.limiter)
	}
	base.DialTimeout = nativeDialTimeout(base.DialTimeout, rtt)
	if verbose {
		fmt.Fprintf(os.Stderr, "groma: dial timeout %v, concurrency %d\n", base.DialTimeout, base.Concurrency)
	}
	return &nativeDiscoverer{ports: ports, base: base, budget: budget}, nil
}

// scanner returns a per-host Scanner sharing the scan-wide gate and rate
// limiter, so both are totals for the scan, not per host.
func (d *nativeDiscoverer) scanner() *discovery.Scanner {
	return &discovery.Scanner{
		DialTimeout: d.base.DialTimeout,
		BannerWait:  d.base.BannerWait,
		Retries:     d.base.Retries,
		Gate:        d.budget.gate,
		Limiter:     d.budget.limiter,
	}
}

// sweep runs the port scan alone (no probes) on host: SYN when asked for and
// available, connect otherwise. A target the SYN scanner cannot handle (IPv6,
// no A record) falls back to connect for that host only; a missing raw-socket
// privilege switches the rest of the scan to connect, with one warning.
func (d *nativeDiscoverer) sweep(ctx context.Context, host string, ports []int) ([]discovery.PortResult, error) {
	sc := d.scanner()
	if !wantSYN() || synDisabled.Load() {
		return sc.Scan(ctx, host, ports)
	}
	results, err := sc.ScanSYN(ctx, host, ports)
	switch {
	case errors.Is(err, discovery.ErrSYNTargetUnsupported):
		if verbose {
			fmt.Fprintf(os.Stderr, "groma: %s: %v; connect scan for this host\n", host, err)
		}
		return sc.Scan(ctx, host, ports)
	case errors.Is(err, discovery.ErrSYNUnavailable):
		if synDisabled.CompareAndSwap(false, true) {
			fmt.Fprintf(os.Stderr, "groma: WARNING: %v; using the connect scanner instead\n", err)
		}
		return sc.Scan(ctx, host, ports)
	}
	return results, err
}

// discoverHost runs the whole discovery pipeline on one host within timeout:
// resolution check, port sweep, banner fingerprints, active service probes,
// SMB, UDP and the OS guess. It returns nil when the host name does not
// resolve (a target error, reported here).
func (d *nativeDiscoverer) discoverHost(ctx context.Context, host string, timeout time.Duration) *hostDiscovery {
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Resolve once up front: a name that does not resolve is a
	// target error, not a host with 65535 closed ports.
	if err := checkResolvable(scanCtx, host); err != nil {
		fmt.Fprintf(os.Stderr, "groma: %s: cannot resolve host: %v\n", host, err)
		return nil
	}

	results, err := d.sweep(scanCtx, host, d.ports)
	hd := &hostDiscovery{portResults: results}
	if err != nil {
		fmt.Fprintf(os.Stderr, "groma: %s: %v\n", host, err)
		hd.incomplete = true
	}
	if warnIfNoResponse(host, results) {
		hd.incomplete = true
	}
	for _, r := range results {
		if !r.Open {
			continue
		}
		hd.findings = append(hd.findings, r.ToFinding(host))
		svc := credServiceKey(bannerServiceInfo(r), r.Port)
		hd.svcCandidates = append(hd.svcCandidates, svcCandidate{Port: r.Port, Protocol: "tcp", Service: svc})
	}
	hd.observations = checks.ObservationsFromBanners(host, results)
	if sweepSawTimeouts(results) {
		// A burst that drew timeouts may have tripped a connection-rate
		// limit; give it a moment to drain before phase 2 reconnects.
		_ = sleepCtx(scanCtx, postSweepSettle)
	}
	probeCtx := withCoverage(d.budget.paced(scanCtx), &hd.coverage)
	if scanSafe {
		probeCtx = discovery.WithoutClientFirstProbes(probeCtx)
	}
	svcMap := enrichWithProbes(probeCtx, host, hd)
	annotateOpenPorts(host, hd, svcMap)
	if !scanSafe {
		addSMBFindings(probeCtx, host, hd)
	}
	if scanUDP {
		addUDPServices(probeCtx, host, hd)
	}
	attachOSGuess(host, hd)
	return hd
}

// postSweepSettle is the pause between a host's port sweep and its phase-2
// probes when the sweep saw timeouts on a host with open ports (a var for
// tests).
var postSweepSettle = 3 * time.Second

// sweepSawTimeouts reports a sweep that found open ports but also timed
// out on some: the pattern of a target that rate-limits or tarpits a
// source after a burst.
func sweepSawTimeouts(results []discovery.PortResult) bool {
	var open, filtered bool
	for _, r := range results {
		open = open || r.Open
		filtered = filtered || r.Filtered
	}
	return open && filtered
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// bannerServiceInfo identifies a port from the scan's passive banner grab:
// the product fingerprint, or failing that the protocol the greeting's
// syntax reveals (an unnamed SSH server is still ssh).
func bannerServiceInfo(r discovery.PortResult) *discovery.ServiceInfo {
	if si := r.Fingerprint(); si != nil {
		return si
	}
	if svc := discovery.ServiceFromBanner(r.Banner); svc != "" {
		return &discovery.ServiceInfo{Service: svc}
	}
	return nil
}

// synDisabled is set once a SYN scan proves unavailable (no raw sockets), so
// the remaining hosts skip straight to connect without repeating the warning.
var synDisabled atomic.Bool

// wantSYN reports whether --scan-type asks for the raw-socket SYN scanner.
func wantSYN() bool {
	st := strings.ToLower(scanScanType)
	return st == "syn" || st == "s"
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
// The probes take their rate limiter and gate from ctx (see scanBudget.paced).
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

// smbInspectTimeout bounds each of the two SMB negotiate exchanges.
const smbInspectTimeout = 5 * time.Second

// addSMBFindings negotiates SMB (no authentication) on an open 445 and
// records the dialect, a signing-not-required weakness and SMB1 support.
func addSMBFindings(ctx context.Context, host string, hd *hostDiscovery) {
	for _, r := range hd.portResults {
		if !r.Open || r.Port != discovery.SMBPort {
			continue
		}
		tctx, tracker := discovery.TrackDials(ctx)
		for _, w := range discovery.InspectSMB(tctx, host, r.Port, smbInspectTimeout) {
			hd.findings = append(hd.findings, weaknessFinding(host, "smb", w))
		}
		recordUnreachable(ctx, tracker, host, r.Port, "smb", "smb-negotiate")
	}
}

// attachOSGuess derives the host's best-effort OS guess from its open TCP
// ports (SYN+ACK stack features when the SYN scanner ran, banners, and the
// products the probes identified) and records it as an informational
// os-detected finding.
func attachOSGuess(host string, hd *hostDiscovery) {
	products := make(map[int]string, len(hd.observations))
	for _, o := range hd.observations {
		if o.Protocol == "tcp" || o.Protocol == "" {
			products[o.Port] = o.Product
		}
	}
	g := discovery.GuessOS(hd.portResults, products)
	if g == nil {
		return
	}
	hd.osGuess = g
	hd.findings = append(hd.findings, g.ToFinding(host))
	if verbose {
		fmt.Fprintf(os.Stderr, "groma: %s: OS guess %s (confidence %d/100)\n", host, g.Name, g.Confidence)
	}
}

// envNoAppProbe disables the web-application version probe, like --no-app-probe.
const envNoAppProbe = "GROMA_NO_APP_PROBE"

func appProbeEnabled() bool {
	return !scanNoAppProbe && os.Getenv(envNoAppProbe) != "1"
}

// enrichWithProbes runs active service probes (nmap technique: NULL →
// port-guided → HTTP → TLS) on every open port whose service the passive
// banner grab did not already identify, and folds the results back into the
// observations and credential candidates. Ports that already have an
// observation are left alone, but never block probing of their neighbours:
// an SSH banner on one port says nothing about the HTTPS server on another.
//
// It returns the probe results by port (nil when nothing was probed) and
// records a coverage gap for every open port no probe could connect to.
func enrichWithProbes(ctx context.Context, host string, hd *hostDiscovery) map[int]*discovery.ServiceInfo {
	identified := make(map[int]bool, len(hd.observations))
	for _, o := range hd.observations {
		identified[o.Port] = true
	}
	open := 0
	for _, r := range hd.portResults {
		if r.Open && !identified[r.Port] {
			open++
		}
	}
	if open == 0 {
		return nil
	}
	if verbose {
		fmt.Fprintf(os.Stderr, "groma: %s: active service probes on %d open port(s)\n", host, open)
	}
	svcMap, unreachable := discovery.ProbeResultsDetailed(ctx, host, hd.portResults, identified)
	for port, err := range unreachable {
		recordFailure(ctx, host, port, "tcp", "", "service-probe", err)
	}
	// Web ports whose Server header names no application: read the app's
	// version from its documented public endpoint (bounded, see apps.yaml).
	if appProbeEnabled() {
		discovery.ProbeApps(ctx, host, hd.portResults, svcMap)
	}
	hd.observations = append(hd.observations, checks.ObservationsFromProbes(host, hd.portResults, svcMap)...)
	for i, c := range hd.svcCandidates {
		if c.Protocol != "tcp" {
			continue
		}
		if si, ok := svcMap[c.Port]; ok && si != nil {
			if svc := credServiceKey(si, c.Port); svc != "" {
				hd.svcCandidates[i].Service = svc
			}
		}
	}
	return svcMap
}

// annotateOpenPorts completes each tcp open_port finding with what the
// banner and the service probes identified: the service, a product only
// when it was observed (not guessed from the port number), and evidence
// naming the service plus, for web ports, the sanitized Server header,
// page title and redirect host. A Redis whose INFO answered without AUTH
// is also reported as redis-no-auth.
func annotateOpenPorts(host string, hd *hostDiscovery, svcMap map[int]*discovery.ServiceInfo) {
	results := make(map[int]discovery.PortResult, len(hd.portResults))
	for _, r := range hd.portResults {
		results[r.Port] = r
	}
	for _, f := range hd.findings {
		if f.Type != "open_port" || f.Protocol != "tcp" {
			continue
		}
		r := results[f.Port]
		si := svcMap[f.Port]
		if si == nil {
			si = bannerServiceInfo(r)
		}
		if si == nil {
			continue
		}
		if f.Service == "" {
			f.Service = si.Service
		}
		if f.Product == "" && productObserved(si) {
			f.Product, f.Version = si.Product, si.Version
		}
		f.Evidence = openPortEvidence(r.Banner, si)
		if si.NoAuth && si.Service == "redis" {
			ev := "INFO server answered without AUTH"
			if si.Version != "" {
				ev += ": redis_version:" + si.Version
			}
			hd.findings = append(hd.findings, noAuthFinding(host, f.Port, "tcp", "redis", ev))
		}
	}
}

// productObserved reports whether si's Product was read from the service
// (a fingerprint with a CPE or version, or a Server header) rather than
// inferred from the port number or the protocol.
func productObserved(si *discovery.ServiceInfo) bool {
	if si.Product == "" || si.Product == si.Service {
		return false
	}
	return len(si.CPEs) > 0 || si.Version != "" || si.HTTPServer != ""
}

// openPortEvidence renders an open port's evidence: the banner as before,
// then the identified service and any web details (all sanitized).
func openPortEvidence(banner string, si *discovery.ServiceInfo) string {
	var parts []string
	if banner != "" {
		parts = append(parts, "Banner: "+banner)
	}
	if si.Service != "" {
		svc := "service " + si.Service
		if si.TLS {
			svc += " (TLS)"
		}
		parts = append(parts, svc)
	}
	if si.HTTPServer != "" && !strings.Contains(banner, si.HTTPServer) {
		parts = append(parts, fmt.Sprintf("Server %q", si.HTTPServer))
	}
	if si.HTTPTitle != "" {
		parts = append(parts, fmt.Sprintf("title %q", si.HTTPTitle))
	}
	if si.RedirectHost != "" {
		parts = append(parts, "redirects to "+si.RedirectHost)
	}
	if si.Note != "" {
		parts = append(parts, netutil.SanitizeText(si.Note, 120))
	}
	return strings.Join(parts, "; ")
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

// nativePortList resolves the port set for the native scanner, which needs an explicit []int,
// so --ports (nmap format) is parsed here.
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
