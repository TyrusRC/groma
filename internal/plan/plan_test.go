package plan

import (
	"strings"
	"testing"
	"time"
)

func hasNote(p Plan, sub string) bool {
	for _, n := range p.Notes {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}

func TestComputeStrategyAndScanType(t *testing.T) {
	cases := []struct {
		name      string
		in        Inputs
		strategy  Strategy
		scanType  ScanType
		fullRange bool
		note      string
	}{
		{"single host unprivileged", Inputs{Hosts: 1}, Direct, ScanConnect, true, "no raw-socket privilege"},
		{"64 hosts privileged", Inputs{Hosts: 64, Privileged: true}, Direct, ScanSYN, true, "direct full-range scan of every host"},
		{"65 hosts adaptive direct", Inputs{Hosts: 65, Privileged: true}, Direct, ScanSYN, true, "direct full-range scan with adaptive pacing"},
		{"256 hosts still direct", Inputs{Hosts: 256}, Direct, ScanConnect, true, "adaptive pacing"},
		{"257 hosts staged", Inputs{Hosts: 257}, Staged, ScanConnect, true, "staged scan"},
		{"1024 hosts staged SYN", Inputs{Hosts: 1024, Privileged: true}, Staged, ScanSYN, true, "SYN scan: raw sockets"},
		{"explicit ports stay direct", Inputs{Hosts: 5000, PortsGiven: true, PortCount: 2}, Direct, ScanConnect, false, "--ports"},
		{"fast stays direct", Inputs{Hosts: 5000, Fast: true, PortCount: 45}, Direct, ScanConnect, false, "--fast"},
		{"ping stays direct", Inputs{Hosts: 5000, Ping: true}, Direct, ScanConnect, true, "--ping"},
		{"all IPv6 privileged → connect", Inputs{Hosts: 3, IPv6Hosts: 3, Privileged: true}, Direct, ScanConnect, true, "IPv4-only"},
		{"mixed v4/v6 privileged → SYN with note", Inputs{Hosts: 4, IPv6Hosts: 1, Privileged: true}, Direct, ScanSYN, true, "1 IPv6 host(s) use the connect scanner"},
		{"explicit syn unprivileged", Inputs{Hosts: 1, ScanType: "syn"}, Direct, ScanSYN, true, "fall back to connect"},
		{"explicit connect privileged", Inputs{Hosts: 1, ScanType: "connect", Privileged: true}, Direct, ScanConnect, true, "connect scan by request"},
		{"explicit auto is auto", Inputs{Hosts: 1, ScanType: "auto", Privileged: true}, Direct, ScanSYN, true, "raw sockets are available"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := Compute(c.in)
			if p.Strategy != c.strategy || p.ScanType != c.scanType || p.FullRange != c.fullRange {
				t.Fatalf("got strategy=%s type=%s full=%v, want %s %s %v\nnotes: %q", p.Strategy, p.ScanType, p.FullRange, c.strategy, c.scanType, c.fullRange, p.Notes)
			}
			if !hasNote(p, c.note) {
				t.Errorf("no note containing %q in %q", c.note, p.Notes)
			}
			if (p.Strategy == Staged) != (len(p.StagedProbePorts) > 0) {
				t.Errorf("staged probe ports %v for strategy %s", p.StagedProbePorts, p.Strategy)
			}
		})
	}
}

func TestStagedPlanBudgetsAndPools(t *testing.T) {
	for _, in := range []Inputs{
		{Hosts: 1024, Privileged: true},
		{Hosts: 1024, AutoConcurrency: 1000},
		{Hosts: 1024, AutoConcurrency: 100, RTT: 2 * time.Millisecond},
		{Hosts: 300, HostConcurrency: 7},
	} {
		p := Compute(in)
		if p.Strategy != Staged {
			t.Fatalf("%+v: not staged", in)
		}
		if p.TriageBudget < minTriageBudget || p.TriageBudget > maxTriageBudget {
			t.Errorf("%+v: triage budget %s out of bounds", in, p.TriageBudget)
		}
		if p.StealthBudget < minStealthBudget || p.StealthBudget > maxStealthBudget {
			t.Errorf("%+v: stealth budget %s out of bounds", in, p.StealthBudget)
		}
		if p.TriageHostConcurrency < 1 || p.TriageHostConcurrency > maxTriagePool {
			t.Errorf("%+v: triage pool %d", in, p.TriageHostConcurrency)
		}
		if in.HostConcurrency > 0 && p.TriageHostConcurrency != in.HostConcurrency {
			t.Errorf("explicit --host-concurrency not honoured: %d", p.TriageHostConcurrency)
		}
	}
}

func TestTriagePortsCoverTheRequiredSet(t *testing.T) {
	want := []int{22, 80, 443, 445, 3389, 53, 21, 25, 110, 143, 3306, 5432, 6379, 8080, 8443, 1433, 27017, 5900, 23, 9200, 5985}
	have := map[int]bool{}
	for _, p := range TriagePorts {
		if have[p] {
			t.Errorf("duplicate triage port %d", p)
		}
		have[p] = true
	}
	for _, p := range want {
		if !have[p] {
			t.Errorf("triage set misses %d", p)
		}
	}
	if n := len(TriagePorts); n < 20 || n > 30 {
		t.Errorf("triage set has %d ports, want about 25", n)
	}
}

func TestStealthRetryPorts(t *testing.T) {
	ports := StealthRetryPorts([]int{8080, 27017, 70000, 0, 22})
	seen := map[int]bool{}
	prev := 0
	for _, p := range ports {
		if p <= prev || p < 1 || p > 65535 {
			t.Fatalf("ports not sorted/unique/in range at %d", p)
		}
		prev = p
		seen[p] = true
	}
	for _, p := range []int{1, 1024, 3389, 5985, 27017, 8080} {
		if !seen[p] {
			t.Errorf("missing %d", p)
		}
	}
	if len(ports) > stealthPortEstimate {
		t.Errorf("%d ports exceed the estimate the budget is sized on (%d)", len(ports), stealthPortEstimate)
	}
}

func TestExplicitFlagsOverrideAuto(t *testing.T) {
	p := Compute(Inputs{Hosts: 10, Rate: 100, Timeout: 30 * time.Second, Concurrency: 50, HostConcurrency: 3, ScanType: "connect", Privileged: true})
	if p.AdaptiveRate || p.Rate != 100 || p.Concurrency != 50 || p.HostConcurrency != 3 {
		t.Fatalf("explicit pacing lost: %+v", p)
	}
	if !p.BudgetExplicit || p.PerHostBudget != 30*time.Second {
		t.Fatalf("explicit timeout lost: %v %v", p.BudgetExplicit, p.PerHostBudget)
	}
	for _, open := range []int{-1, 0, 50} {
		if b := p.HostBudget(open); b != 30*time.Second {
			t.Errorf("HostBudget(%d) = %s, want the explicit 30s", open, b)
		}
	}
	if p.ScanType != ScanConnect {
		t.Errorf("explicit connect lost: %s", p.ScanType)
	}
	if !strings.Contains(p.Explain(), "fixed rate 100/s") || !strings.Contains(p.Explain(), "30s per host") {
		t.Errorf("Explain = %q", p.Explain())
	}

	onlyConc := Compute(Inputs{Hosts: 1, Concurrency: 50})
	if onlyConc.AdaptiveRate || !strings.Contains(onlyConc.Explain(), "fixed concurrency 50") {
		t.Errorf("--concurrency alone must disable adaptive pacing: %+v", onlyConc)
	}
}

func TestAutoPacingIsAdaptive(t *testing.T) {
	p := Compute(Inputs{Hosts: 1, AutoConcurrency: 1000, RTT: 50 * time.Millisecond})
	if !p.AdaptiveRate || p.InitialRate != 20000 || p.MinRate != MinRate || p.MaxRate != MaxRateConnect {
		t.Fatalf("pacing %+v", p)
	}
	syn := Compute(Inputs{Hosts: 1, Privileged: true, AutoConcurrency: 1000, RTT: time.Microsecond})
	if syn.MaxRate != MaxRateSYN || syn.InitialRate != MaxRateSYN {
		t.Fatalf("SYN pacing initial=%d max=%d", syn.InitialRate, syn.MaxRate)
	}
	slow := Compute(Inputs{Hosts: 1, AutoConcurrency: 1, RTT: 10 * time.Second})
	if slow.InitialRate != MinRate {
		t.Fatalf("initial rate %d not floored", slow.InitialRate)
	}
}

func TestHostBudgetScalesAndCaps(t *testing.T) {
	syn := Compute(Inputs{Hosts: 1, Privileged: true})
	if got := syn.HostBudget(-1); got != FullRangeHostBudget {
		t.Errorf("unknown open ports: %s, want the cap", got)
	}
	small, large := syn.HostBudget(0), syn.HostBudget(5)
	if small < minHostBudget || small >= large || large > FullRangeHostBudget {
		t.Errorf("SYN budgets: 0 open=%s, 5 open=%s", small, large)
	}
	if got := syn.HostBudget(1000); got != FullRangeHostBudget {
		t.Errorf("many open ports: %s, want the cap", got)
	}
	creds := Compute(Inputs{Hosts: 1, Privileged: true, Credentials: true})
	if creds.HostBudget(0) <= small || !hasNote(creds, "credentialed audit") {
		t.Errorf("credentialed budget %s not above %s", creds.HostBudget(0), small)
	}
	// A full-range connect sweep is long: it gets the whole (full-range) cap.
	conn := Compute(Inputs{Hosts: 300, AutoConcurrency: 1000})
	if got := conn.HostBudget(1); got != FullRangeHostBudget {
		t.Errorf("connect full range budget %s, want cap", got)
	}
}

func TestPartialSweepKeepsTheShortDefaultBudget(t *testing.T) {
	p := Compute(Inputs{Hosts: 1, Privileged: true, PortsGiven: true, PortCount: 100})
	if got := p.HostBudget(-1); got != DefaultHostBudget {
		t.Errorf("a --ports scan budget is %s, want %s", got, DefaultHostBudget)
	}
}

func TestCIAndTTYNotes(t *testing.T) {
	ci := Compute(Inputs{Hosts: 1, CI: true, Interactive: true})
	if ci.Progress || !hasNote(ci, "CI environment") {
		t.Errorf("CI: progress=%v notes=%q", ci.Progress, ci.Notes)
	}
	tty := Compute(Inputs{Hosts: 1, Interactive: true})
	if !tty.Progress || !hasNote(tty, "interactive terminal") {
		t.Errorf("TTY: progress=%v notes=%q", tty.Progress, tty.Notes)
	}
	pipe := Compute(Inputs{Hosts: 1})
	if pipe.Progress || !hasNote(pipe, "not a terminal") {
		t.Errorf("pipe: progress=%v notes=%q", pipe.Progress, pipe.Notes)
	}
	off := Compute(Inputs{Hosts: 1, Offline: true})
	if !hasNote(off, "offline") {
		t.Errorf("offline note missing: %q", off.Notes)
	}
}

func TestExplain(t *testing.T) {
	cases := []struct {
		in   Inputs
		want string
	}{
		{Inputs{Hosts: 1024, Privileged: true}, "1024 hosts → staged scan (triage 25 ports, then full range on live hosts), SYN, adaptive rate"},
		{Inputs{Hosts: 1}, "1 host → direct full-range scan (1-65535), connect, adaptive rate"},
		{Inputs{Hosts: 2, PortsGiven: true, PortCount: 1}, "2 hosts → direct scan of 1 port, connect, adaptive rate"},
	}
	for _, c := range cases {
		if got := Compute(c.in).Explain(); got != c.want {
			t.Errorf("Explain = %q, want %q", got, c.want)
		}
	}
}

func TestSummaryCountsEveryHost(t *testing.T) {
	staged := Compute(Inputs{Hosts: 1000})
	got := staged.Summary(StageCounts{Hosts: 1000, Live: 290, TriageCutShort: 10, SilentTriage: 700, Recovered: 20, DeepScanned: 320, StillSilent: 680, Incomplete: 681})
	for _, want := range []string{"1000 hosts: 300 live, 700 silent after triage, 320 deep-scanned", "20 answered the firewall retry", "680 still silent", "681 incomplete"} {
		if !strings.Contains(got, want) {
			t.Errorf("summary %q lacks %q", got, want)
		}
	}
	direct := Compute(Inputs{Hosts: 3, Ping: true})
	got = direct.Summary(StageCounts{Hosts: 2, DeepScanned: 2, StillSilent: 1, Skipped: 1, Incomplete: 1})
	for _, want := range []string{"2 hosts scanned directly", "1 silent on every port", "1 skipped by --ping", "1 incomplete"} {
		if !strings.Contains(got, want) {
			t.Errorf("summary %q lacks %q", got, want)
		}
	}
}

func TestComputeIsDeterministic(t *testing.T) {
	in := Inputs{Hosts: 500, IPv6Hosts: 3, Privileged: true, RTT: 7 * time.Millisecond, AutoConcurrency: 800}
	a, b := Compute(in), Compute(in)
	if a.Explain() != b.Explain() || strings.Join(a.Notes, "|") != strings.Join(b.Notes, "|") || a.HostBudget(3) != b.HostBudget(3) {
		t.Fatal("Compute is not deterministic")
	}
}
