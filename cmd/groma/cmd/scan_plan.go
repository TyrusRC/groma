package cmd

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/groma/internal/discovery"
	"github.com/TyrusRC/groma/internal/plan"
	"github.com/TyrusRC/groma/internal/reporting"
)

// The autopilot: groma plans each scan from its context instead of asking
// the operator for timing templates. runScan wires it in two calls:
//
//	prepareAutopilot(ctx, cmd, hosts) // after target expansion: plan, apply, print the plan line
//	... scanTargets(...)              // picks the plan up from activeAutopilot
//	finishAutopilot(os.Stderr)        // one-line summary (+ -v rate events)
//
// With no prepareAutopilot call (tests) activeAutopilot stays nil and every
// helper below reproduces the historical unplanned behaviour exactly.

// autopilot is the plan of the running scan plus what the scan did with it.
type autopilot struct {
	plan plan.Plan
	// in is what the plan was computed from; finalizeAutopilot recomputes
	// it with the measured RTT.
	in         plan.Inputs
	finalized  bool
	rtt        time.Duration
	rttSampled bool

	mu      sync.Mutex
	limiter *discovery.RateLimiter // adaptive limiter, created on first use
	counts  plan.StageCounts
}

// activeAutopilot is the current scan's plan; nil when the scan was not
// planned (tests, or before scan.go is wired).
var activeAutopilot *autopilot

// rawSocketsAvailable and rttSampler are swapped in tests.
var (
	rawSocketsAvailable = discovery.RawSocketsAvailable
	rttSampler          = sampleRTT
)

// ciEnvVars are set by the common CI systems.
var ciEnvVars = []string{
	"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI", "JENKINS_URL",
	"TF_BUILD", "TEAMCITY_VERSION", "BITBUCKET_BUILD_NUMBER", "DRONE", "WOODPECKER_CI",
}

// ciEnvironment reports whether the process runs under CI.
func ciEnvironment(getenv func(string) string) bool {
	for _, k := range ciEnvVars {
		v := strings.TrimSpace(getenv(k))
		if v != "" && !strings.EqualFold(v, "false") && v != "0" {
			return true
		}
	}
	return false
}

// prepareAutopilot computes the scan plan for hosts, applies it (the auto
// scan type) and makes it the active plan. Call it once per scan, after
// target expansion and before scanning. It sends nothing: the RTT sample
// the plan's pacing and budgets need waits for finalizeAutopilot, which
// scanTargets calls once the hosts --ping found dead and those a checkpoint
// restores are out, and which prints the plan line. The scan type does not
// depend on the RTT, so the checkpoint signature is final here.
func prepareAutopilot(ctx context.Context, cmd *cobra.Command, hosts []string) plan.Plan {
	in := planInputs(cmd, hosts, rawSocketsAvailable(), 0, interactiveTerminal(), ciEnvironment(os.Getenv))
	p := plan.Compute(in)
	applyPlan(p)
	activeAutopilot = &autopilot{plan: p, in: in}
	return p
}

// finalizeAutopilot samples the RTT over hosts (the hosts left to scan)
// under the pre-scan pacing, recomputes the active plan with it and prints
// the plan line (with the reasons under -v). A no-op when the scan is not
// planned or the plan is already final.
func finalizeAutopilot(ctx context.Context, hosts []string, pre scanBudget) {
	ap := activeAutopilot
	if ap == nil || ap.finalized {
		return
	}
	var rtt time.Duration
	if len(hosts) > 0 {
		rtt = rttSampler(discovery.WithPacing(ctx, pre.limiter, pre.gate), hosts)
	}
	in := ap.in
	in.RTT = rtt
	p := plan.Compute(in)
	applyPlan(p)
	ap.mu.Lock()
	ap.plan, ap.in, ap.rtt, ap.rttSampled, ap.finalized = p, in, rtt, len(hosts) > 0, true
	ap.mu.Unlock()

	fmt.Fprintf(os.Stderr, "groma: %s\n", p.Explain())
	if verbose {
		for _, n := range p.Notes {
			fmt.Fprintf(os.Stderr, "groma: plan: %s\n", n)
		}
	}
}

// planInputs gathers the plan's inputs. A flag counts as an operator
// choice only when it was explicitly set (cobra's Changed): defaults are
// "auto" and leave the decision to the plan.
func planInputs(cmd *cobra.Command, hosts []string, privileged bool, rtt time.Duration, interactive, ci bool) plan.Inputs {
	changed := func(name string) bool {
		return cmd != nil && cmd.Flags().Lookup(name) != nil && cmd.Flags().Changed(name)
	}
	in := plan.Inputs{
		Hosts:           len(hosts),
		IPv6Hosts:       countIPv6(hosts),
		Privileged:      privileged,
		RTT:             rtt,
		Interactive:     interactive,
		CI:              ci,
		PortsGiven:      scanPorts != "",
		Fast:            scanFast,
		Ping:            scanPing,
		Offline:         scanOffline,
		Credentials:     credentialedAuditRequested(),
		AutoConcurrency: discovery.NewScanner().Concurrency,
	}
	if in.PortsGiven {
		if ports, err := parsePortSpec(scanPorts); err == nil {
			in.PortCount = len(ports)
		}
	} else if in.Fast {
		in.PortCount = len(discovery.DefaultPorts)
	}
	if changed("scan-type") && !strings.EqualFold(scanScanType, "auto") {
		in.ScanType = scanScanType
	}
	if changed("timeout") {
		in.Timeout = scanTimeout
	}
	if changed("concurrency") || scanConcurrency > 0 {
		in.Concurrency = scanConcurrency
	}
	if changed("host-concurrency") || scanHostConcurrency > 0 {
		in.HostConcurrency = scanHostConcurrency
	}
	if changed("rate") || scanRate > 0 {
		in.Rate = scanRate
	}
	return in
}

// applyPlan sets the automatic choices on the scan's settings. Explicit
// flags were already folded into the plan's inputs, so this never
// overrides an operator choice.
func applyPlan(p plan.Plan) {
	scanScanType = string(p.ScanType)
}

func countIPv6(hosts []string) int {
	n := 0
	for _, h := range hosts {
		if a, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil && a.Is6() && !a.Is4In6() {
			n++
		}
	}
	return n
}

// finishAutopilot prints the plan's one-line summary of what happened to
// every host and, under -v, the rate controller's decisions. A no-op when
// the scan was not planned.
func finishAutopilot(w io.Writer) {
	ap := activeAutopilot
	if ap == nil {
		return
	}
	ap.mu.Lock()
	counts, limiter := ap.counts, ap.limiter
	ap.mu.Unlock()
	fmt.Fprintf(w, "groma: %s\n", ap.plan.Summary(counts))

	events, cuts := limiter.RateEvents()
	if cuts > 0 {
		fmt.Fprintf(w, "groma: note: adaptive rate backed off %d time(s) (timeouts/RSTs spiked, packet loss or local resource pressure); results are complete for every host not flagged incomplete\n", cuts)
	}
	if verbose {
		for _, ev := range events {
			fmt.Fprintf(w, "groma: rate: %s\n", ev)
		}
	}
}

// autopilotAdd accumulates per-strategy counts for the summary.
func autopilotAdd(c plan.StageCounts) {
	ap := activeAutopilot
	if ap == nil {
		return
	}
	ap.mu.Lock()
	defer ap.mu.Unlock()
	ap.counts.Hosts += c.Hosts
	ap.counts.Live += c.Live
	ap.counts.TriageCutShort += c.TriageCutShort
	ap.counts.SilentTriage += c.SilentTriage
	ap.counts.Recovered += c.Recovered
	ap.counts.DeepScanned += c.DeepScanned
	ap.counts.StillSilent += c.StillSilent
	ap.counts.Skipped += c.Skipped
	ap.counts.Incomplete += c.Incomplete
}

// autopilotRTT returns the RTT the plan already sampled, if any.
func autopilotRTT() (time.Duration, bool) {
	if ap := activeAutopilot; ap != nil && ap.rttSampled {
		return ap.rtt, true
	}
	return 0, false
}

// scanRateLimiter is the scan-wide limiter: a fixed --rate when set, the
// adaptive AIMD controller when the plan chose adaptive pacing, otherwise
// none (unlimited), as before the autopilot.
func scanRateLimiter() *discovery.RateLimiter {
	ap := activeAutopilot
	if scanRate > 0 || ap == nil || !ap.plan.AdaptiveRate {
		return discovery.NewRateLimiter(scanRate)
	}
	ap.mu.Lock()
	defer ap.mu.Unlock()
	if ap.limiter == nil {
		ap.limiter = discovery.NewAdaptiveRateLimiter(aimdConfigFor(ap.plan))
		if verbose {
			ap.limiter.SetEventHook(func(ev discovery.RateEvent) {
				fmt.Fprintf(os.Stderr, "groma: rate: %s\n", ev)
			})
		}
	}
	return ap.limiter
}

// aimdConfigFor is the controller configuration for p: the discovery
// defaults, with the plan's rates (the plan line explains those numbers).
func aimdConfigFor(p plan.Plan) discovery.AIMDConfig {
	cfg := discovery.DefaultAIMDConfig(scanConcurrencyLimit(), p.RTT, p.ScanType == plan.ScanSYN)
	if p.InitialRate > 0 {
		cfg.Initial = float64(p.InitialRate)
	}
	if p.MinRate > 0 {
		cfg.Min = float64(p.MinRate)
	}
	if p.MaxRate > 0 {
		cfg.Max = float64(p.MaxRate)
		cfg.Step = cfg.Max / 50
	}
	return cfg
}

// directHostBudget is the per-host budget of a direct scan: --timeout as
// before when unplanned or explicit; the plan's cap otherwise (a direct
// sweep knows nothing about the host beforehand, so it gets the full cap).
func directHostBudget() time.Duration {
	if ap := activeAutopilot; ap != nil {
		return ap.plan.HostBudget(-1)
	}
	return scanTimeout
}

// showProgress reports whether to draw the live "analyzed n/m" line: the
// plan decides when present (terminal, not CI), otherwise any multi-host scan.
func showProgress(hosts int) bool {
	if ap := activeAutopilot; ap != nil {
		return ap.plan.Progress && hosts > 1
	}
	return hosts > 1
}

// discoverPlanned runs port discovery with the plan's strategy: staged for
// large full-range scans, direct otherwise (and when unplanned).
func discoverPlanned(ctx context.Context, hosts []string, budget scanBudget) (map[string]*hostDiscovery, bool) {
	ap := activeAutopilot
	if ap == nil || ap.plan.Strategy != plan.Staged {
		out, incomplete := discoverNative(ctx, hosts, budget)
		autopilotAdd(directCounts(hosts, out))
		return out, incomplete
	}
	d, err := newNativeDiscoverer(ctx, hosts, budget)
	if err != nil {
		fmt.Fprintf(os.Stderr, "groma: %v\n", err)
		return map[string]*hostDiscovery{}, true
	}
	eng := stagedEngine{
		sweep: func(ctx context.Context, host string, ports []int) []discovery.PortResult {
			results, _ := d.sweep(ctx, host, ports) // the verdict is read from the results
			return results
		},
		deep: d.discoverHost,
	}
	// The UDP liveness check sends protocol probes (an SNMP "public" GET
	// among them), which --safe rules out.
	if !scanSafe {
		eng.udp = func(ctx context.Context, host string) int {
			ctx, _, err := discovery.PinHost(ctx, host)
			if err != nil {
				return 0
			}
			return len(discovery.ProbeUDP(budget.paced(ctx), host, 2*time.Second, nil))
		}
	}
	out, counts, incomplete := runStaged(ctx, hosts, ap.plan, plan.StealthRetryPorts(discovery.DefaultPorts), hostPoolSize(len(hosts)), eng)
	autopilotAdd(counts)
	reportStillSilent(out, counts)
	return out, incomplete
}

// directCounts summarises a direct scan for the plan summary.
func directCounts(hosts []string, out map[string]*hostDiscovery) plan.StageCounts {
	c := plan.StageCounts{Hosts: len(hosts)}
	for _, h := range hosts {
		hd := out[h]
		if hd == nil {
			c.Incomplete++
			continue
		}
		c.DeepScanned++
		if hd.silent {
			c.StillSilent++
		}
		if hd.incomplete {
			c.Incomplete++
		}
	}
	return c
}

// stagedEngine is what the staged flow needs from the port-discovery
// engine; tests substitute fakes.
type stagedEngine struct {
	// sweep scans ports on host (no probes) and returns per-port results.
	sweep func(ctx context.Context, host string, ports []int) []discovery.PortResult
	// deep runs the full discovery pipeline on host within budget; nil when
	// the host could not be scanned at all (it did not resolve).
	deep func(ctx context.Context, host string, budget time.Duration) *hostDiscovery
	// udp returns how many UDP services on host gave a valid reply.
	udp func(ctx context.Context, host string) int
}

// triageVerdict is what a triage sweep says about a host.
type triageVerdict int

const (
	verdictLive     triageVerdict = iota // something answered: open or RST
	verdictCutShort                      // the sweep did not finish: status unknown
	verdictSilent                        // every port timed out or the path was unreachable
)

// classifyTriage reads a triage sweep. Any open port or RST is live. A port
// that was never asked (budget ended, local error, DNS failure) leaves the
// host unknown, which is promoted to a full scan rather than guessed silent;
// only timeouts and ICMP-unreachable answers count as silence.
func classifyTriage(results []discovery.PortResult) (triageVerdict, int) {
	if len(results) == 0 {
		return verdictCutShort, 0
	}
	open, answered, unknown := 0, false, false
	for _, r := range results {
		switch {
		case r.Open:
			open++
			answered = true
		case r.Checked && !r.Filtered:
			answered = true
		case !r.Checked && !discovery.IsUnreachable(r.Err):
			unknown = true
		}
	}
	switch {
	case answered:
		return verdictLive, open
	case unknown:
		return verdictCutShort, 0
	default:
		return verdictSilent, 0
	}
}

// runStaged is the staged strategy.
//
// Stage 1 triages every host on p.StagedProbePorts within p.TriageBudget,
// many hosts at a time. Stage 2 deep-scans (full range, budget scaled by the
// open ports triage found) every host that answered anything, and every host
// whose triage did not finish. A host silent on the whole triage set is not
// dropped: it gets a short retry on stealthPorts and a UDP check, and any
// answer promotes it to the deep scan. Hosts silent through all of that are
// returned with their retry results, marked incomplete and counted, so the
// summary and the incomplete flag account for every host.
func runStaged(ctx context.Context, hosts []string, p plan.Plan, stealthPorts []int, deepPool int, eng stagedEngine) (map[string]*hostDiscovery, plan.StageCounts, bool) {
	counts := plan.StageCounts{Hosts: len(hosts)}
	verdicts := make([]triageVerdict, len(hosts))
	openSeen := make([]int, len(hosts))

	forEachHost(len(hosts), max(1, p.TriageHostConcurrency), func(i int) {
		tctx, cancel := context.WithTimeout(ctx, p.TriageBudget)
		defer cancel()
		verdicts[i], openSeen[i] = classifyTriage(eng.sweep(tctx, hosts[i], p.StagedProbePorts))
	})
	for _, v := range verdicts {
		switch v {
		case verdictLive:
			counts.Live++
		case verdictCutShort:
			counts.TriageCutShort++
		default:
			counts.SilentTriage++
		}
	}
	if verbose {
		fmt.Fprintf(os.Stderr, "groma: triage: %d live, %d not finished (scanned in full to be safe), %d silent\n", counts.Live, counts.TriageCutShort, counts.SilentTriage)
	}

	// Deep-scan the responsive hosts first: they are where the findings are.
	order := make([]int, 0, len(hosts))
	for pass := 0; pass < 2; pass++ {
		for i, v := range verdicts {
			if (v != verdictSilent) == (pass == 0) {
				order = append(order, i)
			}
		}
	}

	out := make(map[string]*hostDiscovery, len(hosts))
	var mu sync.Mutex
	incomplete := false
	forEachHost(len(order), max(1, deepPool), func(k int) {
		i := order[k]
		host := hosts[i]
		budget := p.HostBudget(openSeen[i])
		recovered := false
		var silentResults []discovery.PortResult
		if verdicts[i] == verdictSilent {
			sctx, cancel := context.WithTimeout(ctx, p.StealthBudget)
			silentResults = eng.sweep(sctx, host, stealthPorts)
			cancel()
			v, open := classifyTriage(silentResults)
			switch {
			case v == verdictLive:
				recovered, budget = true, p.HostBudget(open)
			case eng.udp != nil && eng.udp(ctx, host) > 0:
				recovered = true
			}
		}

		var hd *hostDiscovery
		if verdicts[i] != verdictSilent || recovered {
			hd = eng.deep(ctx, host, budget)
		} else {
			// Silent on the triage set, the well-known ports and UDP: down,
			// unreachable or fully firewalled. Not full-range scanned, so it
			// is flagged like any host that never answered.
			// The analysis still runs on it, so it carries the pinned address
			// too; a name without one (unresolved, or excluded) is not scanned.
			if _, pin, err := discovery.PinHost(ctx, host); err != nil {
				fmt.Fprintf(os.Stderr, "groma: %s: cannot resolve host: %v\n", host, err)
			} else {
				hd = &hostDiscovery{portResults: silentResults, incomplete: true, stillSilent: true, pin: pin, address: pin.Addr().String()}
				hd.coverage.add(reporting.CoverageGap{Host: host, Module: sweepGapModule, Reason: "no answer to the triage sweep or its retry; the requested ports were not all scanned"})
				hd.compact()
			}
		}

		mu.Lock()
		defer mu.Unlock()
		switch {
		case verdicts[i] == verdictSilent && !recovered:
			counts.StillSilent++
		default:
			counts.DeepScanned++
			if recovered {
				counts.Recovered++
			}
		}
		if hd == nil || hd.incomplete {
			incomplete = true
			counts.Incomplete++
		}
		if hd != nil {
			out[host] = hd
		}
	})
	if ctx.Err() != nil {
		incomplete = true
	}
	return out, counts, incomplete
}

// forEachHost runs fn(0..n-1) with at most workers in parallel.
func forEachHost(n, workers int, fn func(i int)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}(i)
	}
	wg.Wait()
}

// maxSilentListed bounds the -v list of silent hosts.
const maxSilentListed = 50

// reportStillSilent prints one aggregated warning for the hosts a staged
// scan could not get any answer from (instead of one line per host), and
// lists them under -v.
func reportStillSilent(out map[string]*hostDiscovery, c plan.StageCounts) {
	if c.StillSilent == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "groma: WARNING: %d host(s) answered nothing on the triage set, the well-known ports or UDP (down, unreachable or fully firewalled); they were not full-range scanned and are counted as incomplete. Scan them separately (%d targets or fewer per run) to force a full sweep.\n", c.StillSilent, plan.StagedMin)
	if !verbose {
		return
	}
	var silent []string
	for h, hd := range out {
		if hd.stillSilent {
			silent = append(silent, h)
		}
	}
	sort.Strings(silent)
	for i, h := range silent {
		if i == maxSilentListed {
			fmt.Fprintf(os.Stderr, "groma:   ... and %d more\n", len(silent)-maxSilentListed)
			break
		}
		fmt.Fprintf(os.Stderr, "groma:   silent: %s\n", h)
	}
}

// allSilent reports whether results are non-empty and nothing answered:
// every port timed out (or was unreachable).
func allSilent(results []discovery.PortResult) bool {
	if len(results) == 0 {
		return false
	}
	v, _ := classifyTriage(results)
	return v == verdictSilent
}

// interactiveTerminal reports whether a person is watching: the live
// progress line is drawn only when both stdout and stderr are terminals
// (a redirected or piped run is treated as unattended).
func interactiveTerminal() bool {
	return isTerminal(os.Stderr) && isTerminal(os.Stdout)
}
