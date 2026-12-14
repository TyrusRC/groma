// Package plan is groma's autopilot: it turns the context of a scan (how
// many hosts, which address families, whether raw sockets are available,
// the measured round-trip time, CI or terminal, which flags the operator
// set) into one execution plan, computed once before the first probe.
//
// There are no timing templates to choose. Every rule is a pure function of
// the inputs, so the plan is table-tested and explained to the operator in
// one line (Explain) plus the reasons behind each choice (Notes). An
// explicit flag always wins over the automatic choice, and no rule ever
// drops a host silently: anything the plan downgrades is counted in the
// final summary.
package plan

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/TyrusRC/groma/internal/discovery"
)

// ScanType is the port-discovery engine.
type ScanType string

const (
	ScanSYN     ScanType = "syn"
	ScanConnect ScanType = "connect"
)

// Strategy is how hosts are swept.
type Strategy string

const (
	// Direct scans every host's full port set at once.
	Direct Strategy = "direct"
	// Staged triages every host on a small high-yield port set first, then
	// deep-scans the hosts that answered and gives silent ones a cheap
	// firewall retry.
	Staged Strategy = "staged"
)

// Scope thresholds (hosts after target expansion).
const (
	// SmallScopeMax: up to this many hosts are scanned directly with no
	// triage: the triage would cost more than it saves.
	SmallScopeMax = 64
	// StagedMin: above this many hosts a full-range scan is staged.
	StagedMin = 256
)

// Budgets.
const (
	// DefaultHostBudget is the per-host cap when --timeout is left at its
	// default; also the historical fixed budget.
	DefaultHostBudget = 5 * time.Minute
	// FullRangeHostBudget is the per-host cap for a full 1-65535 sweep: a
	// host that drops by default needs a first pass and a complete second
	// pass over the silent ports (each about 4 minutes at 1000 in flight on
	// a 200 ms path) before its analysis, so 5 minutes cannot find every
	// open port there.
	FullRangeHostBudget = 15 * time.Minute
	// Triage budget bounds for one host's stage-1 sweep: at least the
	// triage set at the longest dial timeout (6 s) plus two re-probe rounds
	// at the longest re-probe timeout (8 s), inside the scanner's retry
	// deadline (3/4 of the budget); more when many hosts share a small
	// connection budget.
	minTriageBudget = 30 * time.Second
	maxTriageBudget = 2 * time.Minute
	// Stealth-retry budget bounds for a host silent on the triage set
	// (about a thousand well-known ports).
	minStealthBudget = 30 * time.Second
	maxStealthBudget = 3 * time.Minute
	// stealthPortEstimate approximates len(StealthRetryPorts(...)).
	stealthPortEstimate = 1100
	// stageSafety multiplies the stage estimates.
	stageSafety = 2
	// minHostBudget is the floor of an adaptive per-host budget.
	minHostBudget = 90 * time.Second
	// perOpenPortAllowance is the post-sweep time reserved per open port
	// (service probes, TLS/SSH hygiene, app probe, default credentials).
	perOpenPortAllowance = 20 * time.Second
	// unseenOpenPorts is the analysis allowance for open ports a triage
	// could not see.
	unseenOpenPorts = 3
	// credentialAllowance is added when a credentialed audit will run.
	credentialAllowance = 60 * time.Second
	// budgetSafety multiplies the sweep estimate: estimates assume a
	// cooperative path, and running out of budget only ever costs an
	// "incomplete" flag, so err long.
	budgetSafety = 3
)

// Pacing hints (probes per second) for the adaptive controller.
const (
	MinRate        = 50
	MaxRateSYN     = 20000
	MaxRateConnect = 100000
	defaultGate    = 100 // fallback concurrency when the caller has none
	synSettle      = 1500 * time.Millisecond
	sweepRounds    = 3 // first pass plus the two retry rounds
	fullRangePorts = 65535
	defaultHostPar = 20
	maxTriagePool  = 256
	minTriagePool  = 4
)

// TriagePorts is the stage-1 high-yield TCP set: the ports that most often
// answer on real networks (remote access, web, file sharing, mail,
// databases, directory/management). A host with any service at all almost
// always answers on at least one of them, or RSTs them. UDP liveness
// (DNS/NTP/SNMP 161, ...) is checked separately for hosts silent on TCP.
var TriagePorts = []int{
	22, 80, 443, 445, 3389, 53, 21, 25, 110, 143,
	3306, 5432, 6379, 8080, 8443, 1433, 27017, 5900, 23, 9200,
	5985, 135, 139, 993, 995,
}

// StealthRetryPorts is the stage-2 retry set for a host silent on the
// triage set: every well-known port (1-1024) plus the triage set and the
// caller's own common-service list. Not a full sweep: a host silent on all
// of them is counted as silent in the summary, never dropped unreported.
func StealthRetryPorts(extra []int) []int {
	seen := make(map[int]bool, 1100)
	var out []int
	add := func(p int) {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for p := 1; p <= 1024; p++ {
		add(p)
	}
	for _, p := range TriagePorts {
		add(p)
	}
	for _, p := range extra {
		add(p)
	}
	sort.Ints(out)
	return out
}

// Inputs is the scan context the plan is computed from. Fields holding an
// operator choice are the zero value when the flag was left at its default
// ("auto"); a non-zero value is an explicit choice that always wins.
type Inputs struct {
	Hosts     int // targets after expansion (and after --resume restores)
	IPv6Hosts int // IPv6 literals among them (SYN is IPv4-only)

	Privileged  bool          // raw sockets available (root / CAP_NET_RAW)
	RTT         time.Duration // fastest measured connect/refuse time; 0 = none answered
	Interactive bool          // stderr is a terminal
	CI          bool          // running under a CI system

	PortsGiven bool // --ports set
	PortCount  int  // ports per host when PortsGiven/Fast (0 = full range)
	Fast       bool // --fast set
	Ping       bool // --ping set

	Offline     bool // --offline
	Credentials bool // a credentialed audit (--ssh-audit/--winrm-audit/--compliance) is on

	ScanType        string        // explicit --scan-type ("syn"/"connect"); "" or "auto" = auto
	Timeout         time.Duration // explicit --timeout; 0 = auto
	Concurrency     int           // explicit --concurrency; 0 = auto
	HostConcurrency int           // explicit --host-concurrency; 0 = auto
	Rate            int           // explicit --rate; 0 = auto

	// AutoConcurrency is the ulimit-derived connection budget the scanner
	// uses when --concurrency is auto; only used for estimates.
	AutoConcurrency int
}

// Plan is the computed execution plan.
type Plan struct {
	Hosts     int
	IPv6Hosts int

	ScanType  ScanType
	Strategy  Strategy
	FullRange bool
	PortCount int // ports per host in the sweep

	// StagedProbePorts is the stage-1 triage set (nil unless Staged).
	StagedProbePorts []int
	TriageBudget     time.Duration
	StealthBudget    time.Duration

	// PerHostBudget is the per-host cap; HostBudget scales below it unless
	// BudgetExplicit.
	PerHostBudget  time.Duration
	BudgetExplicit bool
	sweepEstimate  time.Duration
	credentials    bool

	// Concurrency is the global in-flight connection budget (0 = auto).
	Concurrency int
	// HostConcurrency is the deep/direct host pool (0 = auto).
	HostConcurrency int
	// TriageHostConcurrency is the stage-1 host pool (Staged only).
	TriageHostConcurrency int

	// AdaptiveRate: pacing is driven by the AIMD controller, starting at
	// InitialRate within [MinRate, MaxRate]. False when --rate or
	// --concurrency was given; Rate is then the fixed --rate (0 = none).
	AdaptiveRate bool
	Rate         int
	InitialRate  int
	MinRate      int
	MaxRate      int
	RTT          time.Duration

	// Progress: show the live progress line (interactive terminal, not CI).
	Progress bool

	// Notes are the human-readable reasons behind each decision.
	Notes []string
}

// Compute builds the plan for in. It is pure: same inputs, same plan.
func Compute(in Inputs) Plan {
	p := Plan{Hosts: in.Hosts, IPv6Hosts: in.IPv6Hosts, RTT: in.RTT}
	p.chooseScanType(in)
	p.chooseStrategy(in)
	p.choosePacing(in)
	p.chooseBudget(in)
	p.chooseOutput(in)
	if in.Offline {
		p.note("offline: discovery is unchanged; NVD lookups are off and exploit intel comes from cache")
	}
	return p
}

func (p *Plan) note(format string, args ...any) {
	p.Notes = append(p.Notes, fmt.Sprintf(format, args...))
}

func (p *Plan) chooseScanType(in Inputs) {
	ipv4Capable := in.Hosts - in.IPv6Hosts
	switch strings.ToLower(strings.TrimSpace(in.ScanType)) {
	case "syn", "s":
		p.ScanType = ScanSYN
		p.note("--scan-type syn: SYN scan by request")
		if !in.Privileged {
			p.note("raw sockets are unavailable (needs root or CAP_NET_RAW): hosts fall back to connect")
		}
	case "connect", "c":
		p.ScanType = ScanConnect
		p.note("--scan-type connect: connect scan by request")
	default:
		switch {
		case !in.Privileged:
			p.ScanType = ScanConnect
			p.note("connect scan: no raw-socket privilege (run as root or grant CAP_NET_RAW for the faster SYN scan)")
		case ipv4Capable <= 0:
			p.ScanType = ScanConnect
			p.note("connect scan: every target is IPv6 and the SYN scanner is IPv4-only")
		default:
			p.ScanType = ScanSYN
			p.note("SYN scan: raw sockets are available (half-open, no socket held per port; open ports are confirmed with a full connect)")
		}
	}
	if p.ScanType == ScanSYN && in.IPv6Hosts > 0 && ipv4Capable > 0 {
		p.note("%d IPv6 host(s) use the connect scanner (SYN is IPv4-only); IPv4 hosts keep SYN", in.IPv6Hosts)
	}
}

func (p *Plan) chooseStrategy(in Inputs) {
	p.FullRange = !in.PortsGiven && !in.Fast
	p.PortCount = in.PortCount
	if p.FullRange || p.PortCount <= 0 {
		p.PortCount = fullRangePorts
	}
	p.Strategy = Direct
	switch {
	case in.Ping:
		p.note("--ping: hosts that answer no quick TCP probe are skipped (counted in the summary); the rest are scanned directly")
	case !p.FullRange:
		what := "--ports"
		if !in.PortsGiven {
			what = "--fast"
		}
		p.note("%s: every host is scanned directly on the chosen %d port(s)", what, p.PortCount)
	case in.Hosts <= SmallScopeMax:
		p.note("%d host(s): direct full-range scan of every host, no host-discovery shortcuts", in.Hosts)
	case in.Hosts <= StagedMin:
		p.note("%d hosts: direct full-range scan with adaptive pacing (staging only pays off above %d hosts)", in.Hosts, StagedMin)
	default:
		p.Strategy = Staged
		p.StagedProbePorts = append([]int(nil), TriagePorts...)
		p.note("%d hosts: staged scan; stage 1 triages %d high-yield ports per host, hosts that answer anything (open or RST) get the full 1-65535 range", in.Hosts, len(TriagePorts))
		p.note("hosts silent on the triage set get a short firewall retry on the well-known ports plus a UDP check; any answer promotes them to the full range, the rest are counted as silent in the summary")
	}
}

func (p *Plan) choosePacing(in Inputs) {
	p.Concurrency = in.Concurrency
	p.HostConcurrency = in.HostConcurrency
	p.Rate = in.Rate
	gate := in.Concurrency
	if gate <= 0 {
		gate = in.AutoConcurrency
	}
	if gate <= 0 {
		gate = defaultGate
	}

	p.MaxRate = MaxRateConnect
	if p.ScanType == ScanSYN {
		p.MaxRate = MaxRateSYN
	}
	p.MinRate = MinRate
	eff := in.RTT
	switch {
	case eff <= 0:
		eff = 100 * time.Millisecond
	case eff < 5*time.Millisecond:
		eff = 5 * time.Millisecond
	}
	p.InitialRate = clampInt(int(float64(gate)/eff.Seconds()), p.MinRate, p.MaxRate)

	switch {
	case in.Rate > 0 && in.Concurrency > 0:
		p.note("--rate %d/s and --concurrency %d: fixed pacing, adaptive rate control off", in.Rate, in.Concurrency)
	case in.Rate > 0:
		p.note("--rate %d/s: fixed pacing, adaptive rate control off", in.Rate)
	case in.Concurrency > 0:
		p.note("--concurrency %d: fixed concurrency, adaptive rate control off", in.Concurrency)
	default:
		p.AdaptiveRate = true
		p.note("adaptive rate: starts at %d/s (from %d concurrent connections and %s), climbs while no loss is seen, halves on timeout/RST spikes or local resource pressure; each host is paced on its own share (floor %d/s, ceiling %d/s)",
			p.InitialRate, gate, rttWords(in.RTT), p.MinRate, p.MaxRate)
	}

	if in.HostConcurrency > 0 {
		p.note("--host-concurrency %d: host pool fixed", in.HostConcurrency)
	}
	hostPar := hostParallelism(in)
	p.sweepEstimate = sweepEstimate(p.ScanType, p.PortCount, gate, p.MaxRate, in.RTT, hostPar)
	if p.Strategy != Staged {
		return
	}
	switch {
	case in.HostConcurrency > 0:
		p.TriageHostConcurrency = in.HostConcurrency
	case p.ScanType == ScanSYN:
		p.TriageHostConcurrency = maxTriagePool
	default:
		// Enough hosts to fill the connection budget with triage dials.
		p.TriageHostConcurrency = clampInt(gate/len(TriagePorts), minTriagePool, maxTriagePool)
	}
	p.TriageHostConcurrency = min(p.TriageHostConcurrency, max(1, in.Hosts))
	triage := sweepEstimate(p.ScanType, len(TriagePorts), gate, p.MaxRate, in.RTT, p.TriageHostConcurrency)
	p.TriageBudget = clampDuration(stageSafety*triage, minTriageBudget, maxTriageBudget)
	stealth := sweepEstimate(p.ScanType, stealthPortEstimate, gate, p.MaxRate, in.RTT, hostPar)
	p.StealthBudget = clampDuration(stageSafety*stealth, minStealthBudget, maxStealthBudget)
	p.note("stage budgets: triage %s per host (%d hosts at a time), firewall retry %s per silent host", p.TriageBudget, p.TriageHostConcurrency, p.StealthBudget)
}

func (p *Plan) chooseBudget(in Inputs) {
	p.credentials = in.Credentials
	if in.Timeout > 0 {
		p.PerHostBudget, p.BudgetExplicit = in.Timeout, true
		p.note("--timeout %s: fixed per-host budget", in.Timeout)
	} else {
		p.PerHostBudget = DefaultHostBudget
		if !in.PortsGiven && !in.Fast {
			p.PerHostBudget = FullRangeHostBudget
		}
		p.note("per-host budget scales with the sweep size and the open ports found, capped at %s", p.PerHostBudget)
	}
	if in.Credentials {
		p.note("credentialed audit requested: each host's budget reserves %s for it", credentialAllowance)
	}
}

func (p *Plan) chooseOutput(in Inputs) {
	switch {
	case in.CI:
		p.note("CI environment: no live progress line; the plan and the final summary are printed once")
	case in.Interactive:
		p.Progress = true
		p.note("interactive terminal: live progress line on stderr")
	default:
		p.note("stderr is not a terminal: no live progress line")
	}
}

// HostBudget is the time budget for one host's full sweep and analysis,
// given the open ports already known for it (from triage, a lower bound;
// pass -1 when nothing is known). An explicit --timeout is returned
// unchanged, and so is the cap when nothing is known. Otherwise it is the
// sweep estimate (with a safety factor) plus an analysis allowance for
// twice the known open ports (triage sees only a sample) and a few more,
// and for a credentialed audit, clamped to [90s, PerHostBudget]. Running
// out of budget marks the host incomplete; it never turns a port "closed".
func (p Plan) HostBudget(openPorts int) time.Duration {
	if p.BudgetExplicit || p.PerHostBudget <= 0 || openPorts < 0 {
		return p.PerHostBudget
	}
	expected := 2*openPorts + unseenOpenPorts
	b := budgetSafety*p.sweepEstimate + time.Duration(expected)*perOpenPortAllowance
	if p.credentials {
		b += credentialAllowance
	}
	if b < minHostBudget {
		b = minHostBudget
	}
	if b > p.PerHostBudget {
		b = p.PerHostBudget
	}
	return b
}

// sweepEstimate is a cooperative-path estimate of one host's port sweep
// when hostPar hosts share the scan-wide budget.
func sweepEstimate(st ScanType, ports, gate, maxRate int, rtt time.Duration, hostPar int) time.Duration {
	if hostPar < 1 {
		hostPar = 1
	}
	if st == ScanSYN {
		perHostRate := float64(maxRate) / float64(hostPar)
		if perHostRate < 1 {
			perHostRate = 1
		}
		round := time.Duration(float64(ports)/perHostRate*float64(time.Second)) + synSettle
		return sweepRounds * round
	}
	dial := discovery.DialTimeoutForRTT(rtt)
	perHostGate := gate / hostPar
	if perHostGate < 1 {
		perHostGate = 1
	}
	batches := (ports + perHostGate - 1) / perHostGate
	// A filtering host costs a dial timeout per batch; the retry rounds only
	// re-dial what timed out and are bounded by the scanner's reserve.
	return time.Duration(batches) * dial * 5 / 4
}

func hostParallelism(in Inputs) int {
	n := in.HostConcurrency
	if n <= 0 {
		n = defaultHostPar
	}
	if in.Hosts > 0 && in.Hosts < n {
		n = in.Hosts
	}
	return n
}

// Explain is the one-line plan summary printed before the scan starts.
func (p Plan) Explain() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d %s → ", p.Hosts, plural(p.Hosts, "host", "hosts"))
	switch {
	case p.Strategy == Staged:
		fmt.Fprintf(&b, "staged scan (triage %d ports, then full range on live hosts)", len(p.StagedProbePorts))
	case p.FullRange:
		b.WriteString("direct full-range scan (1-65535)")
	default:
		fmt.Fprintf(&b, "direct scan of %d %s", p.PortCount, plural(p.PortCount, "port", "ports"))
	}
	if p.ScanType == ScanSYN {
		b.WriteString(", SYN")
	} else {
		b.WriteString(", connect")
	}
	switch {
	case p.AdaptiveRate:
		b.WriteString(", adaptive rate")
	case p.Rate > 0:
		fmt.Fprintf(&b, ", fixed rate %d/s", p.Rate)
	default:
		fmt.Fprintf(&b, ", fixed concurrency %d", p.Concurrency)
	}
	if p.BudgetExplicit {
		fmt.Fprintf(&b, ", %s per host", p.PerHostBudget)
	}
	return b.String()
}

// StageCounts is what a staged (or direct) run did with every host, for
// the final summary. Every host lands in exactly one of DeepScanned or
// StillSilent, or in Skipped (--ping).
type StageCounts struct {
	Hosts          int // hosts the strategy ran on
	Live           int // answered stage-1 triage (open or RST)
	TriageCutShort int // triage did not finish: promoted to a full scan to be safe
	SilentTriage   int // silent (or unreachable) on the whole triage set
	Recovered      int // silent hosts that answered the firewall retry or UDP
	DeepScanned    int // got the full port set
	StillSilent    int // silent after the retry: NOT full-range scanned
	Skipped        int // dropped by --ping host discovery
	Incomplete     int // hosts whose scan did not finish
}

// Summary is the one-line end-of-scan account for p's strategy.
func (p Plan) Summary(c StageCounts) string {
	var b strings.Builder
	if p.Strategy == Staged {
		fmt.Fprintf(&b, "%d %s: %d live, %d silent after triage, %d deep-scanned",
			c.Hosts, plural(c.Hosts, "host", "hosts"), c.Live+c.TriageCutShort, c.SilentTriage, c.DeepScanned)
		if c.Recovered > 0 {
			fmt.Fprintf(&b, " (%d answered the firewall retry)", c.Recovered)
		}
		if c.StillSilent > 0 {
			fmt.Fprintf(&b, ", %d still silent (well-known ports only, not full range)", c.StillSilent)
		}
	} else {
		fmt.Fprintf(&b, "%d %s scanned directly", c.DeepScanned, plural(c.DeepScanned, "host", "hosts"))
		if c.StillSilent > 0 {
			fmt.Fprintf(&b, ", %d silent on every port", c.StillSilent)
		}
	}
	if c.Skipped > 0 {
		fmt.Fprintf(&b, ", %d skipped by --ping", c.Skipped)
	}
	if c.Incomplete > 0 {
		fmt.Fprintf(&b, ", %d incomplete", c.Incomplete)
	}
	return b.String()
}

func rttWords(rtt time.Duration) string {
	if rtt <= 0 {
		return "no RTT sample (assumed WAN)"
	}
	return "RTT " + rtt.Round(100*time.Microsecond).String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampDuration(v, lo, hi time.Duration) time.Duration {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
