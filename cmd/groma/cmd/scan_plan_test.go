package cmd

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/groma/internal/discovery"
	"github.com/TyrusRC/groma/internal/plan"
)

// fakeStagedEngine scripts the staged flow: each host answers the triage
// and firewall-retry sweeps as its behaviour says, and every deep scan is
// recorded with its budget.
type fakeStagedEngine struct {
	mu        sync.Mutex
	behaviour map[string]string // "live", "silent", "retry" (answers only the retry), "udp", "cut", "unreachable", "unresolvable"
	sweeps    map[string][][]int
	deeps     map[string]time.Duration
	udpCalls  map[string]int
}

func newFakeStagedEngine(b map[string]string) *fakeStagedEngine {
	return &fakeStagedEngine{behaviour: b, sweeps: map[string][][]int{}, deeps: map[string]time.Duration{}, udpCalls: map[string]int{}}
}

func (f *fakeStagedEngine) engine() stagedEngine {
	return stagedEngine{
		sweep: func(ctx context.Context, host string, ports []int) []discovery.PortResult {
			f.mu.Lock()
			f.sweeps[host] = append(f.sweeps[host], ports)
			retry := len(f.sweeps[host]) > 1
			f.mu.Unlock()
			out := make([]discovery.PortResult, len(ports))
			for i, p := range ports {
				r := discovery.PortResult{Port: p, Checked: true, Filtered: true}
				switch f.behaviour[host] {
				case "live":
					if p == 22 || p == 443 {
						r = discovery.PortResult{Port: p, Checked: true, Open: true}
					} else {
						r = discovery.PortResult{Port: p, Checked: true}
					}
				case "retry":
					if retry && p == 2222%1024 {
						r = discovery.PortResult{Port: p, Checked: true}
					}
				case "cut":
					if i > 3 {
						r = discovery.PortResult{Port: p} // never reached
					}
				case "unreachable":
					r = discovery.PortResult{Port: p, Err: &net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}}
				}
				out[i] = r
			}
			return out
		},
		deep: func(ctx context.Context, host string, budget time.Duration) *hostDiscovery {
			f.mu.Lock()
			f.deeps[host] = budget
			f.mu.Unlock()
			if f.behaviour[host] == "unresolvable" {
				return nil
			}
			return &hostDiscovery{portResults: []discovery.PortResult{{Port: 22, Checked: true, Open: true}}}
		},
		udp: func(ctx context.Context, host string) int {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.udpCalls[host]++
			if f.behaviour[host] == "udp" {
				return 1
			}
			return 0
		},
	}
}

func TestRunStagedDeepScansLiveAndAccountsForSilent(t *testing.T) {
	behaviour := map[string]string{
		"10.0.0.1": "live",
		"10.0.0.2": "silent",
		"10.0.0.3": "retry",
		"10.0.0.4": "udp",
		"10.0.0.5": "cut",
		"10.0.0.6": "unreachable",
		"10.0.0.7": "unresolvable", // triage cannot resolve either: unknown, promoted
	}
	hosts := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7"}
	p := plan.Compute(plan.Inputs{Hosts: 1000, Privileged: true})
	if p.Strategy != plan.Staged {
		t.Fatal("plan not staged")
	}
	f := newFakeStagedEngine(behaviour)
	// The unresolvable host's triage leaves every port unknown.
	eng := f.engine()
	baseSweep := eng.sweep
	eng.sweep = func(ctx context.Context, host string, ports []int) []discovery.PortResult {
		if host == "10.0.0.7" {
			out := make([]discovery.PortResult, len(ports))
			for i, p := range ports {
				out[i] = discovery.PortResult{Port: p, Err: fmt.Errorf("lookup failed")}
			}
			return out
		}
		return baseSweep(ctx, host, ports)
	}
	stealth := plan.StealthRetryPorts(discovery.DefaultPorts)

	out, counts, incomplete := runStaged(context.Background(), hosts, p, stealth, 4, eng)

	// Live: deep-scanned, with a budget scaled by its 2 triage-open ports.
	if b, ok := f.deeps["10.0.0.1"]; !ok || b != p.HostBudget(2) {
		t.Errorf("live host deep budget %v (ok=%v), want %v", b, ok, p.HostBudget(2))
	}
	if n := len(f.sweeps["10.0.0.1"]); n != 1 {
		t.Errorf("live host swept %d times, want triage only", n)
	}
	// Silent: triage + firewall retry on the stealth set + UDP, then counted.
	if s := f.sweeps["10.0.0.2"]; len(s) != 2 || len(s[1]) != len(stealth) {
		t.Errorf("silent host sweeps %d (retry %d ports)", len(s), len(s[len(s)-1]))
	}
	if _, deep := f.deeps["10.0.0.2"]; deep || f.udpCalls["10.0.0.2"] != 1 {
		t.Errorf("silent host deep=%v udp=%d", deep, f.udpCalls["10.0.0.2"])
	}
	if hd := out["10.0.0.2"]; hd == nil || !hd.incomplete || !hd.stillSilent {
		t.Errorf("silent host must be kept, flagged incomplete and still-silent: %+v", hd)
	}
	// Answered only the retry / only UDP: promoted to the deep scan.
	for _, h := range []string{"10.0.0.3", "10.0.0.4"} {
		if _, ok := f.deeps[h]; !ok {
			t.Errorf("%s answered the retry/UDP but was not deep-scanned", h)
		}
	}
	// Triage cut short: never guessed silent, promoted straight to deep.
	if _, ok := f.deeps["10.0.0.5"]; !ok || len(f.sweeps["10.0.0.5"]) != 1 {
		t.Errorf("cut-short host: deep=%v sweeps=%d", ok, len(f.sweeps["10.0.0.5"]))
	}
	// ICMP unreachable: silence, retried, not promoted.
	if _, ok := f.deeps["10.0.0.6"]; ok || len(f.sweeps["10.0.0.6"]) != 2 {
		t.Errorf("unreachable host: deep=%v sweeps=%d", ok, len(f.sweeps["10.0.0.6"]))
	}
	// Unresolvable: promoted, the deep scan reports it, it is incomplete.
	if _, ok := out["10.0.0.7"]; ok {
		t.Error("unresolvable host should have no discovery entry")
	}

	want := plan.StageCounts{Hosts: 7, Live: 1, TriageCutShort: 2, SilentTriage: 4, Recovered: 2, DeepScanned: 5, StillSilent: 2, Incomplete: 3}
	if counts != want {
		t.Errorf("counts = %+v\nwant     %+v", counts, want)
	}
	if counts.DeepScanned+counts.StillSilent != counts.Hosts {
		t.Error("a host is unaccounted for")
	}
	if !incomplete {
		t.Error("silent and unresolvable hosts must flag the scan incomplete")
	}
	if s := p.Summary(counts); !strings.Contains(s, "7 hosts: 3 live, 4 silent after triage, 5 deep-scanned (2 answered the firewall retry), 2 still silent") {
		t.Errorf("summary %q", s)
	}
}

func TestRunStagedAllLiveIsComplete(t *testing.T) {
	hosts := []string{"10.0.0.1", "10.0.0.2"}
	f := newFakeStagedEngine(map[string]string{"10.0.0.1": "live", "10.0.0.2": "live"})
	p := plan.Compute(plan.Inputs{Hosts: 1000})
	out, counts, incomplete := runStaged(context.Background(), hosts, p, []int{1, 2}, 2, f.engine())
	if incomplete || len(out) != 2 || counts.DeepScanned != 2 || counts.StillSilent != 0 {
		t.Fatalf("incomplete=%v out=%d counts=%+v", incomplete, len(out), counts)
	}
	if len(f.udpCalls) != 0 {
		t.Error("UDP liveness check ran on hosts that answered TCP")
	}
}

func TestClassifyTriage(t *testing.T) {
	unreach := &net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}
	cases := []struct {
		name string
		rs   []discovery.PortResult
		want triageVerdict
		open int
	}{
		{"empty", nil, verdictCutShort, 0},
		{"open", []discovery.PortResult{{Checked: true, Open: true}, {Checked: true, Filtered: true}}, verdictLive, 1},
		{"rst only", []discovery.PortResult{{Checked: true}, {Checked: true, Filtered: true}}, verdictLive, 0},
		{"all filtered", []discovery.PortResult{{Checked: true, Filtered: true}}, verdictSilent, 0},
		{"unreachable", []discovery.PortResult{{Err: unreach}, {Checked: true, Filtered: true}}, verdictSilent, 0},
		{"unreached", []discovery.PortResult{{Checked: true, Filtered: true}, {}}, verdictCutShort, 0},
		{"rst beats unknown", []discovery.PortResult{{Checked: true}, {}}, verdictLive, 0},
	}
	for _, c := range cases {
		v, open := classifyTriage(c.rs)
		if v != c.want || open != c.open {
			t.Errorf("%s: got %v/%d want %v/%d", c.name, v, open, c.want, c.open)
		}
	}
}

func TestCIEnvironment(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if !ciEnvironment(env(map[string]string{"GITHUB_ACTIONS": "true"})) || !ciEnvironment(env(map[string]string{"CI": "1"})) {
		t.Error("CI not detected")
	}
	if ciEnvironment(env(map[string]string{})) || ciEnvironment(env(map[string]string{"CI": "false"})) || ciEnvironment(env(map[string]string{"CI": "0"})) {
		t.Error("CI falsely detected")
	}
}

// saveScanFlags snapshots every global the autopilot reads or writes.
func saveScanFlags(t *testing.T) {
	t.Helper()
	ports, fast, ping, st, to, conc, hconc, rate, offline, verb, ap := scanPorts, scanFast, scanPing, scanScanType, scanTimeout, scanConcurrency, scanHostConcurrency, scanRate, scanOffline, verbose, activeAutopilot
	raw, rtt := rawSocketsAvailable, rttSampler
	t.Cleanup(func() {
		scanPorts, scanFast, scanPing, scanScanType, scanTimeout, scanConcurrency, scanHostConcurrency, scanRate, scanOffline, verbose, activeAutopilot = ports, fast, ping, st, to, conc, hconc, rate, offline, verb, ap
		rawSocketsAvailable, rttSampler = raw, rtt
	})
}

// testScanCommand has the scan flags the autopilot inspects, bound to
// throwaway variables: only Changed is read from it.
func testScanCommand(t *testing.T, set map[string]string) *cobra.Command {
	t.Helper()
	c := &cobra.Command{Use: "scan"}
	var s string
	var d time.Duration
	var n int
	var b bool
	c.Flags().StringVar(&s, "scan-type", "auto", "")
	c.Flags().StringVar(&s, "ports", "", "")
	c.Flags().DurationVar(&d, "timeout", 5*time.Minute, "")
	c.Flags().IntVar(&n, "concurrency", 0, "")
	c.Flags().IntVar(&n, "host-concurrency", 0, "")
	c.Flags().IntVar(&n, "rate", 0, "")
	c.Flags().BoolVar(&b, "fast", false, "")
	c.Flags().BoolVar(&b, "ping", false, "")
	for k, v := range set {
		if err := c.Flags().Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func TestPlanInputsDefaultsAreAuto(t *testing.T) {
	saveScanFlags(t)
	scanPorts, scanFast, scanPing, scanScanType, scanTimeout, scanConcurrency, scanHostConcurrency, scanRate = "", false, false, "connect", 5*time.Minute, 0, 0, 0
	// scan-type reads "connect" (a value applyPlan may have written) but was
	// never set: still auto.
	in := planInputs(testScanCommand(t, nil), []string{"10.0.0.1", "::1"}, true, 3*time.Millisecond, true, false)
	if in.ScanType != "" || in.Timeout != 0 || in.Concurrency != 0 || in.Rate != 0 || in.HostConcurrency != 0 {
		t.Fatalf("defaults leaked as explicit choices: %+v", in)
	}
	if in.Hosts != 2 || in.IPv6Hosts != 1 || !in.Privileged || in.RTT != 3*time.Millisecond || !in.Interactive {
		t.Fatalf("context not captured: %+v", in)
	}
	if p := plan.Compute(in); p.ScanType != plan.ScanSYN || !p.AdaptiveRate {
		t.Fatalf("auto plan: %s adaptive=%v", p.ScanType, p.AdaptiveRate)
	}
}

func TestPlanInputsExplicitFlagsWin(t *testing.T) {
	saveScanFlags(t)
	scanPorts, scanScanType, scanTimeout, scanConcurrency, scanRate, scanHostConcurrency = "80,443", "connect", 30*time.Second, 0, 200, 5
	cmd := testScanCommand(t, map[string]string{"scan-type": "connect", "timeout": "30s", "rate": "200", "host-concurrency": "5", "ports": "80,443"})
	in := planInputs(cmd, make([]string, 1000), true, 0, false, true)
	p := plan.Compute(in)
	if p.ScanType != plan.ScanConnect || p.AdaptiveRate || p.Rate != 200 || p.HostBudget(3) != 30*time.Second || p.Strategy != plan.Direct || p.PortCount != 2 {
		t.Fatalf("explicit flags lost: %s adaptive=%v rate=%d budget=%s strategy=%s ports=%d", p.ScanType, p.AdaptiveRate, p.Rate, p.HostBudget(3), p.Strategy, p.PortCount)
	}
	// Even a flag explicitly set to its default value (--timeout 5m) is the
	// operator's: a fixed budget.
	scanTimeout = 5 * time.Minute
	in = planInputs(testScanCommand(t, map[string]string{"timeout": "5m"}), []string{"h"}, false, 0, false, false)
	if in.Timeout != 5*time.Minute {
		t.Fatalf("explicit --timeout 5m treated as auto: %+v", in)
	}
}

func TestPrepareAndFinishAutopilot(t *testing.T) {
	saveScanFlags(t)
	scanPorts, scanFast, scanPing, scanScanType, scanTimeout, scanConcurrency, scanHostConcurrency, scanRate, verbose = "", false, false, "auto", 5*time.Minute, 0, 0, 0, false
	rawSocketsAvailable = func() bool { return false }
	sampled := 0
	rttSampler = func(context.Context, []string) time.Duration {
		sampled++
		return 2 * time.Millisecond
	}

	hosts := make([]string, 300)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)
	}
	p := prepareAutopilot(context.Background(), testScanCommand(t, nil), hosts)
	if p.Strategy != plan.Staged || scanScanType != "connect" || activeAutopilot == nil || sampled != 0 {
		t.Fatalf("plan=%s type=%s active=%v sampled=%d (prepare must send nothing)", p.Strategy, scanScanType, activeAutopilot != nil, sampled)
	}
	finalizeAutopilot(context.Background(), hosts, scanBudget{})
	if sampled != 1 {
		t.Fatalf("finalize must sample the RTT once, got %d", sampled)
	}
	if rtt, ok := autopilotRTT(); !ok || rtt != 2*time.Millisecond {
		t.Fatalf("RTT not reused: %v %v", rtt, ok)
	}
	lim := scanRateLimiter()
	if !lim.Adaptive() || scanRateLimiter() != lim {
		t.Fatal("auto pacing must yield one shared adaptive limiter")
	}
	if directHostBudget() != p.PerHostBudget {
		t.Errorf("direct budget %s", directHostBudget())
	}

	autopilotAdd(plan.StageCounts{Hosts: 300, Live: 100, SilentTriage: 200, Recovered: 5, DeepScanned: 105, StillSilent: 195, Incomplete: 195})
	lim.Observe("10.0.0.1", discovery.OutcomeLocalPressure)
	var buf bytes.Buffer
	finishAutopilot(&buf)
	out := buf.String()
	for _, want := range []string{"300 hosts: 100 live, 200 silent after triage, 105 deep-scanned", "195 still silent", "backed off 1 time"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary %q lacks %q", out, want)
		}
	}

	// An explicit --rate replaces the controller with the fixed limiter.
	scanRate = 50
	if scanRateLimiter().Adaptive() {
		t.Error("explicit --rate must not be adaptive")
	}
}

func TestUnplannedScanKeepsHistoricalBehaviour(t *testing.T) {
	saveScanFlags(t)
	activeAutopilot = nil
	scanRate, scanTimeout = 0, 7*time.Second
	if scanRateLimiter() != nil {
		t.Error("unplanned scan must stay unlimited")
	}
	if directHostBudget() != 7*time.Second || !showProgress(2) || showProgress(1) {
		t.Error("unplanned budget/progress changed")
	}
	if _, ok := autopilotRTT(); ok {
		t.Error("no RTT without a plan")
	}
	autopilotAdd(plan.StageCounts{Hosts: 1}) // no-op, no panic
	var buf bytes.Buffer
	finishAutopilot(&buf)
	if buf.Len() != 0 {
		t.Errorf("finishAutopilot printed %q without a plan", buf.String())
	}
}

func TestDirectCounts(t *testing.T) {
	out := map[string]*hostDiscovery{
		"a": {portResults: []discovery.PortResult{{Checked: true, Open: true}}},
		"b": {portResults: []discovery.PortResult{{Checked: true, Filtered: true}}, incomplete: true, silent: true},
	}
	c := directCounts([]string{"a", "b", "c"}, out)
	if c.Hosts != 3 || c.DeepScanned != 2 || c.StillSilent != 1 || c.Incomplete != 2 {
		t.Fatalf("%+v", c)
	}
}

// TestDiscoverPlannedDirectOnLoopback drives the planned direct path end to
// end against a loopback listener with the adaptive limiter in place.
func TestDiscoverPlannedDirectOnLoopback(t *testing.T) {
	saveScanFlags(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6p1\r\n"))
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	oldUDP := scanUDP
	t.Cleanup(func() { scanUDP = oldUDP })
	scanUDP, verbose = false, false
	scanPorts, scanScanType, scanRate, scanConcurrency = fmt.Sprintf("%d,%d", port, closedPort(t)), "auto", 0, 0
	rawSocketsAvailable = func() bool { return false }
	rttSampler = func(context.Context, []string) time.Duration { return time.Millisecond }

	hosts := []string{"127.0.0.1"}
	prepareAutopilot(context.Background(), testScanCommand(t, map[string]string{"ports": scanPorts}), hosts)
	budget := newScanBudget()
	if !budget.limiter.Adaptive() {
		t.Fatal("budget limiter is not adaptive")
	}
	out, incomplete := discoverPlanned(context.Background(), hosts, budget)
	hd := out["127.0.0.1"]
	if incomplete || hd == nil || len(hd.findings) == 0 {
		t.Fatalf("incomplete=%v hd=%+v", incomplete, hd)
	}
	if c := activeAutopilot.counts; c.DeepScanned != 1 || c.StillSilent != 0 {
		t.Fatalf("counts %+v", c)
	}
}

// closedPort returns a loopback port with nothing listening.
func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}
