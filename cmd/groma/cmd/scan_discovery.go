package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"sort"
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
	return newScanBudgetFrom(scanBudget{})
}

// newScanBudgetFrom builds the scan's budget around the pacing the
// pre-discovery steps (--ping, the RTT sample) already used: the same
// concurrency gate and, under a fixed --rate, the same limiter, so those
// steps count against the scan-wide totals too. Zero fields are created.
func newScanBudgetFrom(pre scanBudget) scanBudget {
	b := scanBudget{limiter: pre.limiter, gate: pre.gate, resilience: newResilience()}
	if b.limiter == nil || scanRate <= 0 {
		b.limiter = scanRateLimiter()
	}
	if b.gate == nil {
		b.gate = make(chan struct{}, max(1, scanConcurrencyLimit()))
	}
	return b
}

// preScanBudget is the pacing of the steps that run before the plan is
// final (--ping and the RTT sample): the scan-wide gate (--concurrency) and
// the fixed --rate limiter, if any. The adaptive controller, when the plan
// picks one, is built from the final plan afterwards.
func preScanBudget() scanBudget {
	return scanBudget{limiter: discovery.NewRateLimiter(scanRate), gate: make(chan struct{}, max(1, scanConcurrencyLimit()))}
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
	// tlsPorts are the ports a probe completed (or was refused) a TLS
	// handshake on: known to speak TLS.
	tlsPorts map[int]bool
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
	// pin is the address the host's name resolved to once, for the whole
	// scan of it (zero for a host restored from a checkpoint). Every phase,
	// analysis included, dials it; the name stays the report label.
	pin discovery.Pin
	// address is the scanned address, for the report.
	address string
	// counts tallies the swept ports that are not open; once the sweep has
	// been read, portResults keeps only the open ports (see compact).
	counts portCounts
	// silent records that nothing at all answered the sweep.
	silent bool
}

// portCounts is what a host's sweep found besides its open ports. Only the
// counts are kept: holding a PortResult for each of 65535 closed ports of
// every host until the scan ends costs memory and checkpoint space for no
// later use.
type portCounts struct {
	Closed    int `json:"closed"`
	Filtered  int `json:"filtered"`
	Rejected  int `json:"rejected,omitempty"`
	Unchecked int `json:"unchecked"`
}

// compact keeps only the open ports in hd.portResults and tallies the
// rest. Call it once every reader of the full sweep has run.
func (hd *hostDiscovery) compact() {
	hd.silent = hd.silent || allSilent(hd.portResults)
	open := make([]discovery.PortResult, 0, 8)
	for _, r := range hd.portResults {
		switch {
		case r.Open:
			open = append(open, r)
		case !r.Checked:
			hd.counts.Unchecked++
		case r.Rejected:
			hd.counts.Rejected++
		case r.Filtered:
			hd.counts.Filtered++
		default:
			hd.counts.Closed++
		}
	}
	hd.portResults = slices.Clip(open)
}

// probeable returns the open ports a payload may be sent to (see
// discovery.NoPayloadPort).
func probeable(results []discovery.PortResult) []discovery.PortResult {
	out := make([]discovery.PortResult, 0, len(results))
	for _, r := range results {
		if r.Open && !discovery.NoPayloadPort(r.Port, scanSafe) {
			out = append(out, r)
		}
	}
	return out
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
	scanInventories = nil
	scanCoverageGaps = nil
	scanHosts = nil
	// Each target name is resolved once for the whole scan: liveness, the
	// sweep, the probes and the analysis all reach the same address.
	pins := discovery.NewPinCache()
	pins.Excluded = scanExclusion.ContainsAddr
	ctx = discovery.WithPinCache(ctx, pins)
	// The steps before the final plan share the scan-wide gate and fixed
	// --rate limiter; the budget below keeps both, so --rate and
	// --concurrency are totals for host discovery, port discovery AND the
	// post-discovery probes, not per-phase or per-host allowances.
	pre := preScanBudget()

	if scanPing {
		live := filterAlive(discovery.WithPacing(ctx, pre.limiter, pre.gate), hosts, 1*time.Second, hostPoolSize(len(hosts)))
		dead := pingDeadHosts(hosts, live)
		reportPingDead(len(hosts), dead)
		autopilotAdd(plan.StageCounts{Skipped: len(dead)})
		// A skipped host was not scanned: without a gap its missing ports
		// would read as closed.
		for _, h := range dead {
			scanHosts = append(scanHosts, reporting.HostResult{Host: h, State: reporting.HostNotScanned, Incomplete: true})
			scanCoverageGaps = append(scanCoverageGaps, reporting.CoverageGap{Host: h, Module: pingGapModule, Reason: "no answer to the --ping liveness probe (TCP " + joinPorts(discovery.AlivePorts(), len(discovery.AlivePorts())) + "); not scanned"})
		}
		if len(live) == 0 && len(hosts) > 0 {
			sortCoverageGaps(scanCoverageGaps)
			return nil, true
		}
		hosts = live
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
	// The RTT sample (and with it the final plan) waits until the hosts
	// --ping found dead and the hosts the checkpoint restores are out.
	finalizeAutopilot(ctx, toScan, pre)
	budget := newScanBudgetFrom(pre)
	if len(toScan) > 0 {
		discovered, incomplete = discoverPlanned(ctx, toScan, budget)
	} else {
		discovered = map[string]*hostDiscovery{}
	}
	for h, rec := range resumed {
		hd := &hostDiscovery{observations: rec.Observations, portResults: rec.PortResults, inventory: rec.Inventory, address: rec.Address, osGuess: rec.OS}
		if rec.PortCounts != nil {
			hd.counts = *rec.PortCounts
		}
		discovered[h] = hd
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
			gap := reporting.CoverageGap{Host: host, Module: sweepGapModule, Reason: "host was not scanned (its name did not resolve or resolved to an excluded address, or discovery could not start)"}
			scanCoverageGaps = append(scanCoverageGaps, gap)
			perHost[i] = coverageGapFindings([]reporting.CoverageGap{gap})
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
			// Analysis dials the address discovery pinned, not a fresh lookup.
			perHost[i] = analyzeHost(budget.paced(discovery.WithPin(ctx, hd.pin)), host, hd, checkList)
			if g, dark := darkHostGap(host, budget.resilience); dark {
				hd.coverage.add(g)
			}
			if ctx.Err() != nil {
				hd.coverage.add(reporting.CoverageGap{Host: host, Module: "interrupted", Reason: "the scan was interrupted before every check on this host finished"})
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

	// NVD runs once for the whole scan, not per host: a single client
	// shares one rate-limit budget (the NVD free tier is 5 req/30s), and
	// deduplicating CPEs across every host avoids re-querying a version
	// that appears on many hosts. Running it inside the per-host pool
	// would spin up one unsynchronized client per host and get throttled.
	// An interrupted scan sends no query, but still records what is missing.
	if scanNVD {
		var allObs []checks.Observation
		for _, host := range hosts {
			if hd := discovered[host]; hd != nil {
				allObs = append(allObs, hd.observations...)
			}
		}
		nvdFindings, gaps := lookupNVD(ctx, allObs)
		all = append(all, nvdFindings...)
		for _, g := range gaps {
			if hd := discovered[g.Host]; hd != nil {
				hd.coverage.add(g)
			}
		}
		all = append(all, coverageGapFindings(gaps)...)
	}

	for _, host := range hosts {
		if hd := discovered[host]; hd != nil {
			scanCoverageGaps = append(scanCoverageGaps, hd.coverage.list()...)
		}
	}
	scanHosts = append(scanHosts, hostResults(hosts, discovered)...)
	sortCoverageGaps(scanCoverageGaps)
	// Fail closed: a check that could not complete leaves the report
	// unable to vouch for that port, exactly like an unfinished sweep.
	incomplete = incomplete || len(scanCoverageGaps) > 0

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
	all = settleTerrapin(scanObs, all)

	// Collapse the same CVE reported by both a bundled check and NVD.
	return all.Dedup(), incomplete
}

// scanHosts is the last scan's per-host status, for the report's hosts array.
var scanHosts []reporting.HostResult

// hostResults summarises every scanned host, in host order.
func hostResults(hosts []string, discovered map[string]*hostDiscovery) []reporting.HostResult {
	out := make([]reporting.HostResult, 0, len(hosts))
	for _, host := range hosts {
		hd := discovered[host]
		if hd == nil {
			out = append(out, reporting.HostResult{Host: host, State: reporting.HostNotScanned, Incomplete: true})
			continue
		}
		h := reporting.HostResult{
			Host:       host,
			Address:    hd.address,
			State:      reporting.HostUp,
			Incomplete: hd.incomplete || len(hd.coverage.list()) > 0,
			Ports: reporting.PortCounts{Open: len(hd.portResults), Closed: hd.counts.Closed, Filtered: hd.counts.Filtered,
				Rejected: hd.counts.Rejected, Unchecked: hd.counts.Unchecked},
		}
		// A UDP service is an answer too, even when every TCP port is silent.
		udp := slices.ContainsFunc(hd.svcCandidates, func(c svcCandidate) bool { return c.Protocol == "udp" })
		if h.Ports.Open+h.Ports.Closed == 0 && !udp {
			h.State = reporting.HostNoResponse
		}
		if hd.osGuess != nil {
			h.OS = &reporting.HostOS{Name: hd.osGuess.Name, Confidence: hd.osGuess.Confidence}
		}
		out = append(out, h)
	}
	return out
}

// sampleRTT returns the fastest TCP connect-or-refuse time to a common
// port across a sample of the hosts, or 0 if none answer within the cap.
// The fastest success approximates the base RTT; the connect timeout is
// then scaled off it. Its dials take the rate limiter and concurrency gate
// carried by ctx (see discovery.WithPacing) and reach each host at the
// address its pin cache resolved (see discovery.PinHost).
func sampleRTT(ctx context.Context, hosts []string) time.Duration {
	probePorts := []int{443, 80, 22, 8080, 3389, 25}
	sample := hosts
	if len(sample) > rttSampleHosts {
		sample = sample[:rttSampleHosts]
	}
	ctx, cancel := context.WithTimeout(ctx, rttSampleCap)
	defer cancel()

	best := make(chan time.Duration, 1)
	var wg sync.WaitGroup
	for _, h := range sample {
		hctx, _, err := discovery.PinHost(ctx, h)
		if err != nil {
			continue
		}
		for _, p := range probePorts {
			wg.Add(1)
			go func(h string, p int) {
				defer wg.Done()
				start := time.Now()
				conn, err := discovery.DialTCP(hctx, net.JoinHostPort(h, strconv.Itoa(p)), rttSampleCap)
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

// RTT sample bounds: hosts sampled, and the whole sample's time cap.
const (
	rttSampleHosts = 4
	rttSampleCap   = 4 * time.Second
)

// filterAlive is the --ping liveness pass (a var for tests).
var filterAlive = discovery.FilterAlive

// pingGapModule is the coverage-gap module of a host --ping found dead and
// skipped.
const pingGapModule = "host-discovery"

// pingDeadHosts returns the hosts not in live, in order.
func pingDeadHosts(hosts, live []string) []string {
	up := make(map[string]bool, len(live))
	for _, h := range live {
		up[h] = true
	}
	var dead []string
	for _, h := range hosts {
		if !up[h] {
			dead = append(dead, h)
		}
	}
	return dead
}

// reportPingDead prints how many hosts --ping skipped (always, when any
// were), listing them under -v; when every host is silent it is a warning.
func reportPingDead(total int, dead []string) {
	switch {
	case len(dead) == 0:
		if verbose {
			fmt.Fprintf(os.Stderr, "groma: host discovery: %d/%d host(s) responded\n", total, total)
		}
		return
	case len(dead) == total:
		fmt.Fprintf(os.Stderr, "groma: WARNING: host discovery: none of %d host(s) answered the --ping liveness probe; nothing was scanned and the scan is incomplete (drop --ping to scan them anyway)\n", total)
	default:
		fmt.Fprintf(os.Stderr, "groma: host discovery: %d/%d host(s) responded; %d silent to the --ping probe were skipped (not scanned)\n", total-len(dead), total, len(dead))
	}
	if !verbose {
		return
	}
	for i, h := range dead {
		if i == maxSilentListed {
			fmt.Fprintf(os.Stderr, "groma:   ... and %d more\n", len(dead)-maxSilentListed)
			break
		}
		fmt.Fprintf(os.Stderr, "groma:   no ping answer: %s\n", h)
	}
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
	// short timeout; slow host, long one). On a WAN path it spans the
	// kernel's SYN retransmits, so one lost SYN no longer loses an open port;
	// if nothing answers the probe, the default stands. The autopilot
	// already sampled the RTT once for the plan; reuse it.
	rtt, ok := autopilotRTT()
	if !ok {
		rtt = rttSampler(discovery.WithPacing(ctx, budget.limiter, budget.gate), hosts)
	}
	base.RTT = rtt
	base.DialTimeout = discovery.DialTimeoutForRTT(rtt)
	if verbose {
		fmt.Fprintf(os.Stderr, "groma: dial timeout %v (re-probe %v), concurrency %d\n", base.DialTimeout, discovery.ReprobeTimeout(base.DialTimeout), base.Concurrency)
	}
	return &nativeDiscoverer{ports: ports, base: base, budget: budget}, nil
}

// scanner returns a per-host Scanner sharing the scan-wide gate and rate
// limiter, so both are totals for the scan, not per host.
func (d *nativeDiscoverer) scanner() *discovery.Scanner {
	return &discovery.Scanner{
		DialTimeout: d.base.DialTimeout,
		BannerWait:  d.base.BannerWait,
		Concurrency: d.base.Concurrency,
		Retries:     d.base.Retries,
		RTT:         d.base.RTT,
		Gate:        d.budget.gate,
		Limiter:     d.budget.limiter,
	}
}

// sweep runs the port scan alone (no probes) on host: SYN when asked for and
// available, connect otherwise. A target the SYN scanner cannot handle (IPv6,
// no A record) falls back to connect for that host only; a missing raw-socket
// privilege switches the rest of the scan to connect, with one warning.
//
// The host is dialed at its pinned address (see discovery.PinHost); a name
// that does not resolve is an error and no port is probed.
func (d *nativeDiscoverer) sweep(ctx context.Context, host string, ports []int) ([]discovery.PortResult, error) {
	ctx, _, err := discovery.PinHost(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("cannot resolve host: %w", err)
	}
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
// resolution, port sweep, banner fingerprints, active service probes, SMB,
// UDP and the OS guess. It returns nil when the host name does not resolve
// (a target error, reported here).
//
// The name is resolved once and pinned (see discovery.Pin): the sweep, the
// SYN scanner's confirmation dials, every probe and the later analysis reach
// that address, and the name is kept only as the report label, TLS server
// name and HTTP Host. When the per-host budget runs out before the probe
// phases finish, the host gets a probe-budget coverage gap.
func (d *nativeDiscoverer) discoverHost(ctx context.Context, host string, timeout time.Duration) *hostDiscovery {
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// A name that does not resolve is a target error, not a host with 65535
	// closed ports.
	scanCtx, pin, err := discovery.PinHost(scanCtx, host)
	if err != nil {
		fmt.Fprintf(os.Stderr, "groma: %s: cannot resolve host: %v\n", host, err)
		return nil
	}
	if verbose && pin.Addr().String() != host {
		fmt.Fprintf(os.Stderr, "groma: %s: scanning %s\n", host, pin.Addr())
	}

	results, err := d.sweep(scanCtx, host, d.ports)
	hd := &hostDiscovery{portResults: results, pin: pin, address: pin.Addr().String()}
	if err != nil {
		fmt.Fprintf(os.Stderr, "groma: %s: %v\n", host, err)
		hd.incomplete = true
	}
	if warnIfNoResponse(host, results) {
		hd.incomplete = true
	}
	reportSweepReliability(host, results, &hd.coverage)
	sawTimeouts := sweepSawTimeouts(results)
	// Nothing past this point needs the closed and filtered ports.
	hd.compact()
	for _, r := range hd.portResults {
		f := r.ToFinding(host)
		hd.findings = append(hd.findings, f)
		if discovery.NoPayloadPort(r.Port, scanSafe) {
			f.NotProbed = true
			f.Evidence = strings.TrimPrefix(f.Evidence+"; not probed: printer or industrial-control port, nothing is sent to it", "; ")
			continue // no service probe, no credential check
		}
		svc := credServiceKey(bannerServiceInfo(r), r.Port)
		hd.svcCandidates = append(hd.svcCandidates, svcCandidate{Port: r.Port, Protocol: "tcp", Service: svc})
	}
	hd.observations = checks.ObservationsFromBanners(host, hd.portResults)
	if sawTimeouts {
		// A burst that drew timeouts may have tripped a connection-rate
		// limit; give it a moment to drain before phase 2 reconnects.
		_ = sleepCtx(scanCtx, postSweepSettle)
	}
	probeCtx := withCoverage(d.budget.paced(scanCtx), &hd.coverage)
	if scanSafe {
		probeCtx = discovery.WithoutClientFirstProbes(probeCtx)
	}
	pb := probeBudget{ctx: scanCtx}
	var svcMap map[int]*discovery.ServiceInfo
	pb.run("service probes", true, func() { svcMap = enrichWithProbes(probeCtx, host, hd) })
	annotateOpenPorts(host, hd, svcMap)
	pb.run("SMB negotiate", !scanSafe && hasOpenPort(hd, discovery.SMBPort), func() { addSMBFindings(probeCtx, host, hd) })
	pb.run("UDP probes", scanUDP, func() { addUDPServices(probeCtx, host, hd) })
	if g, ok := pb.gap(host, hd, svcMap, timeout); ok {
		hd.coverage.add(g)
		hd.incomplete = true
	}
	attachOSGuess(host, hd)
	return hd
}

// probeBudgetModule is the coverage-gap module of a host whose per-host
// time budget ran out before its probe phases finished.
const probeBudgetModule = "probe-budget"

// probeBudget runs a host's probe phases under its time budget and records
// which ones the budget cut short or skipped.
type probeBudget struct {
	ctx      context.Context
	cutShort string   // the phase running when the budget ran out
	skipped  []string // phases never started
}

// run runs fn as phase name when enabled and the budget is not spent.
func (b *probeBudget) run(name string, enabled bool, fn func()) {
	if !enabled {
		return
	}
	if b.ctx.Err() != nil {
		b.skipped = append(b.skipped, name)
		return
	}
	fn()
	if b.ctx.Err() != nil && b.cutShort == "" {
		b.cutShort = name
	}
}

// gap returns the probe-budget coverage gap when the budget ran out: how
// many open TCP ports no probe identified and which phases did not run.
func (b *probeBudget) gap(host string, hd *hostDiscovery, svcMap map[int]*discovery.ServiceInfo, budget time.Duration) (reporting.CoverageGap, bool) {
	if b.ctx.Err() == nil {
		return reporting.CoverageGap{}, false
	}
	identified := make(map[int]bool, len(hd.observations))
	for _, o := range hd.observations {
		identified[o.Port] = true
	}
	unprobed := 0
	for _, r := range hd.portResults {
		if r.Open && !identified[r.Port] && svcMap[r.Port] == nil {
			unprobed++
		}
	}
	reason := fmt.Sprintf("per-host time budget (%s) ran out", budget)
	if b.cutShort != "" {
		reason += " during " + b.cutShort
	}
	reason += fmt.Sprintf(": %d open port(s) without a service identification", unprobed)
	if len(b.skipped) > 0 {
		reason += "; skipped: " + strings.Join(b.skipped, ", ")
	}
	if appProbeEnabled() && (b.cutShort == "service probes" || slices.Contains(b.skipped, "service probes")) {
		reason += "; application version probes may not have run"
	}
	return reporting.CoverageGap{Host: host, Protocol: "tcp", Module: probeBudgetModule, Reason: reason}, true
}

// hasOpenPort reports whether port is among hd's open TCP ports.
func hasOpenPort(hd *hostDiscovery, port int) bool {
	for _, r := range hd.portResults {
		if r.Open && r.Port == port {
			return true
		}
	}
	return false
}

// sweepGapModule is the coverage-gap module of a port sweep that left
// ports undetermined.
const sweepGapModule = "port-sweep"

// reportSweepReliability logs what the sweep's re-probes found (-v) and
// records a coverage gap when it left ports the report cannot call closed:
// never probed, or silent and possibly open behind a path that dropped every
// probe. The one exception is a host shown to drop probes by steady policy
// (see discovery.SweepSummary.SteadyFilter): its silent ports are filtered, as
// nmap reports them.
func reportSweepReliability(host string, results []discovery.PortResult, cov *hostCoverage) {
	s := discovery.SummarizeSweep(results)
	if verbose && s.Rejected > 0 {
		fmt.Fprintf(os.Stderr, "groma: %s: sweep: %d port(s) rejected by a firewall (ICMP unreachable); reported as filtered\n", host, s.Rejected)
	}
	if verbose && s.Recovered > 0 {
		fmt.Fprintf(os.Stderr, "groma: %s: sweep: re-probe found %d additional port(s) (%s)\n", host, s.Recovered, joinPorts(s.RecoveredPorts, s.Recovered))
	}
	if s.NotReprobed > 0 && sweepFoundOpen(results) {
		// Also part of the gap below; the note adds what to do about it.
		fmt.Fprintf(os.Stderr, "groma: %s: note: %d port(s) timed out and %d of them were never re-probed (time budget); an open port among them can be missed. Raise --timeout or re-run\n", host, s.TimedOut, s.NotReprobed)
	}
	if len(results) > 0 && s.Undetermined == 0 && s.Unchecked == 0 {
		return
	}
	if s.SteadyFilter() {
		if verbose {
			fmt.Fprintf(os.Stderr, "groma: %s: sweep: %d of %d port(s) filtered (the host drops most probes and its answering ports kept answering; reported as filtered, not as a coverage gap)\n", host, s.Undetermined, s.Checked)
		}
		return
	}
	cov.add(reporting.CoverageGap{Host: host, Protocol: "tcp", Module: sweepGapModule, Reason: sweepGapReason(s)})
}

// sweepGapReason renders a sweep's undetermined ports for its coverage gap.
func sweepGapReason(s discovery.SweepSummary) string {
	if s.Undetermined == 0 {
		if s.Unchecked == 0 {
			return "the port sweep could not run; no port was probed"
		}
		return fmt.Sprintf("%d port(s) could not be probed (status unknown)", s.Unchecked)
	}
	reason := fmt.Sprintf("%d port(s) timed out and %d were re-probed; %d still undetermined (%s)",
		s.TimedOut, s.Reprobed, s.Undetermined, joinPorts(s.UndeterminedPorts, s.Undetermined))
	if s.NotReprobed > 0 {
		reason += fmt.Sprintf("; %d probed only once (time budget)", s.NotReprobed)
	}
	if s.Unchecked > 0 {
		reason += fmt.Sprintf("; %d could not be probed", s.Unchecked)
	}
	if s.DropsByDefault() {
		switch {
		case s.Relapsed > 0:
			reason += fmt.Sprintf("; %d port(s) known to answer stopped answering (rate limit or block suspected)", s.Relapsed)
		case s.LateAnswers > 0:
			reason += fmt.Sprintf("; %d port(s) answered only when re-probed (probes are being dropped)", s.LateAnswers)
		case s.Rechecked == 0:
			reason += "; no answering port confirmed that this is steady filtering"
		}
	}
	return reason
}

// joinPorts lists ports, noting how many more of total were left out.
func joinPorts(ports []int, total int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	out := strings.Join(parts, ", ")
	if more := total - len(ports); more > 0 {
		out += fmt.Sprintf(" and %d more", more)
	}
	return out
}

// postSweepSettle is the pause between a host's port sweep and its phase-2
// probes when the sweep saw timeouts on a host with open ports (a var for
// tests).
var postSweepSettle = 3 * time.Second

// sweepFoundOpen reports whether the sweep found any open port.
func sweepFoundOpen(results []discovery.PortResult) bool {
	for _, r := range results {
		if r.Open {
			return true
		}
	}
	return false
}

// sweepSawTimeouts reports a sweep that found open ports but also timed
// out on some: the pattern of a target that rate-limits or tarpits a
// source after a burst.
func sweepSawTimeouts(results []discovery.PortResult) bool {
	var open, filtered bool
	for _, r := range results {
		open = open || r.Open
		filtered = filtered || (r.Filtered && !r.Rejected)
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
		f.ServiceSource = core.ServiceSourceProbe // a valid protocol reply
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
	for _, r := range hd.portResults {
		if discovery.NoPayloadPort(r.Port, scanSafe) {
			identified[r.Port] = true
		}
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
	hd.tlsPorts = map[int]bool{}
	for port, si := range svcMap {
		hd.tlsPorts[port] = si.TLS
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
		source := core.ServiceSourceBanner
		if si == nil {
			si = bannerServiceInfo(r)
		} else if si.Source != "" {
			source = si.Source
		}
		if si == nil || f.NotProbed {
			continue
		}
		if f.Service == "" && si.Service != "" {
			f.Service, f.ServiceSource = si.Service, source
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
	if si.Product == "" {
		return false
	}
	hasEvidence := len(si.CPEs) > 0 || si.Version != "" || si.HTTPServer != ""
	// A product that merely repeats the service label (the generic "tls" or
	// "ssh" fallback) is no identification, but memcached is both the
	// service and the product, so a CPE or version makes it one.
	return hasEvidence && (si.Product != si.Service || len(si.CPEs) > 0 || si.Version != "")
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
	if len(ports) == 0 {
		return nil, fmt.Errorf("port list %q names no ports", spec)
	}
	// Overlaps ("80,80", "1-100,50-60") would dial and probe a port twice and
	// confuse the SYN scanner's per-port index.
	sort.Ints(ports)
	return slices.Compact(ports), nil
}

// openPort is port as a sweep result, for the filters that take results.
func openPort(port int) []discovery.PortResult {
	return []discovery.PortResult{{Port: port, Open: true}}
}
