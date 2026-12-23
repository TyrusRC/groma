package discovery

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestDialTimeoutForRTT(t *testing.T) {
	cases := []struct {
		name string
		rtt  time.Duration
		want time.Duration
	}{
		{"unknown RTT keeps the default", 0, 3 * time.Second},
		{"loopback is floored at 1s", 300 * time.Microsecond, time.Second},
		{"LAN is floored at 1s", 50 * time.Millisecond, time.Second},
		{"100ms is still not WAN", 100 * time.Millisecond, time.Second},
		{"just over 100ms spans the SYN retransmit window", 101 * time.Millisecond, 3500 * time.Millisecond},
		{"the 195ms field case is no longer 1s", 195 * time.Millisecond, 3500 * time.Millisecond},
		{"800ms: 4xRTT+margin still under the window", 800 * time.Millisecond, 3500 * time.Millisecond},
		{"1s RTT scales to 4xRTT+margin", time.Second, 4250 * time.Millisecond},
		{"very slow path is capped", 2 * time.Second, 6 * time.Second},
	}
	for _, c := range cases {
		if got := DialTimeoutForRTT(c.rtt); got != c.want {
			t.Errorf("%s: DialTimeoutForRTT(%v) = %v, want %v", c.name, c.rtt, got, c.want)
		}
	}
}

func TestReprobeTimeout(t *testing.T) {
	cases := []struct{ dial, want time.Duration }{
		{0, 0}, // no limit stays no limit
		{time.Second, 3500 * time.Millisecond},
		{3 * time.Second, 6 * time.Second},
		{3500 * time.Millisecond, 7 * time.Second},
		{6 * time.Second, 8 * time.Second},
	}
	for _, c := range cases {
		if got := ReprobeTimeout(c.dial); got != c.want {
			t.Errorf("ReprobeTimeout(%v) = %v, want %v", c.dial, got, c.want)
		}
	}
}

func refused() error { return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED} }

// dropUntilDeadline models a lost SYN: nothing comes back, so the dial
// waits out its whole timeout.
func dropUntilDeadline(ctx context.Context) error {
	<-ctx.Done()
	return &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}
}

func listenLoopback(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// TestScanReprobeFindsPortWhoseFirstSYNWasLost: a real loopback service
// whose first connection attempt is dropped (the dial times out) is found
// by the re-probe, which runs with the longer re-probe timeout, and the
// result says so.
func TestScanReprobeFindsPortWhoseFirstSYNWasLost(t *testing.T) {
	open := listenLoopback(t)
	var mu sync.Mutex
	attempts := map[int]int{}
	var deadlines []time.Duration
	const dialTimeout = 50 * time.Millisecond
	sc := &Scanner{DialTimeout: dialTimeout, BannerWait: 10 * time.Millisecond, Concurrency: 8, Retries: 2}
	sc.dialFunc = func(ctx context.Context, addr string) (net.Conn, error) {
		_, p, _ := net.SplitHostPort(addr)
		port, _ := strconv.Atoi(p)
		mu.Lock()
		attempts[port]++
		n := attempts[port]
		if dl, ok := ctx.Deadline(); ok && port == open {
			deadlines = append(deadlines, time.Until(dl))
		}
		mu.Unlock()
		if port != open {
			return nil, refused()
		}
		if n == 1 {
			return nil, dropUntilDeadline(ctx)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	results, err := sc.Scan(context.Background(), "127.0.0.1", []int{open, 1, 2})
	if err != nil {
		t.Fatal(err)
	}
	r := results[0]
	if !r.Open || !r.Recovered || r.Attempts != 2 {
		t.Fatalf("lossy port must be found by the re-probe: %+v", r)
	}
	if len(deadlines) != 2 || deadlines[0] > dialTimeout || deadlines[1] <= dialTimeout {
		t.Errorf("re-probe must use the longer timeout: deadlines %v", deadlines)
	}
	if attempts[1] != 1 || attempts[2] != 1 {
		t.Errorf("refused ports are definitive and never re-probed: %v", attempts)
	}
	s := SummarizeSweep(results)
	if s.TimedOut != 1 || s.Recovered != 1 || s.Undetermined != 0 || len(s.RecoveredPorts) != 1 || s.RecoveredPorts[0] != open {
		t.Errorf("summary = %+v", s)
	}
}

// TestScanPermanentTimeoutsStayUndetermined: a port that never answers on a
// host that refuses its other ports is re-probed and then reported as
// undetermined (not closed), and the summary does not mistake the host for
// one that drops by policy.
func TestScanPermanentTimeoutsStayUndetermined(t *testing.T) {
	ports := make([]int, 200)
	for i := range ports {
		ports[i] = 20000 + i
	}
	silent := map[int]bool{20005: true, 20150: true}
	sc := &Scanner{DialTimeout: 20 * time.Millisecond, Concurrency: 16, Retries: 2}
	sc.dialFunc = func(ctx context.Context, addr string) (net.Conn, error) {
		_, p, _ := net.SplitHostPort(addr)
		port, _ := strconv.Atoi(p)
		if silent[port] {
			// Fail fast instead of waiting out the re-probe's seconds.
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}
		}
		return nil, refused()
	}
	results, err := sc.Scan(context.Background(), "h", ports)
	if err != nil {
		t.Fatalf("timeouts are answers, not an incomplete sweep: %v", err)
	}
	s := SummarizeSweep(results)
	if s.TimedOut != 2 || s.Reprobed != 2 || s.Undetermined != 2 || s.NotReprobed != 0 || s.DropsByDefault() {
		t.Fatalf("summary = %+v", s)
	}
	for _, r := range results {
		if silent[r.Port] && (!r.Filtered || r.Open || r.Attempts != 2) {
			t.Errorf("port %d: %+v", r.Port, r)
		}
	}
}

// TestScanReprobeRunsAtLowerConcurrency: the re-probe pass keeps at most a
// quarter of the sweep's concurrency in flight.
func TestScanReprobeRunsAtLowerConcurrency(t *testing.T) {
	ports := make([]int, 40)
	for i := range ports {
		ports[i] = 30000 + i
	}
	var mu sync.Mutex
	attempts := map[string]int{}
	inflight, maxRetryInflight := 0, 0
	sc := &Scanner{DialTimeout: 20 * time.Millisecond, Concurrency: 8, Retries: 1}
	sc.dialFunc = func(ctx context.Context, addr string) (net.Conn, error) {
		mu.Lock()
		attempts[addr]++
		retry := attempts[addr] > 1
		if retry {
			inflight++
			maxRetryInflight = max(maxRetryInflight, inflight)
		}
		mu.Unlock()
		if !retry {
			return nil, dropUntilDeadline(ctx)
		}
		time.Sleep(5 * time.Millisecond) // overlap the re-probes
		mu.Lock()
		inflight--
		mu.Unlock()
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}
	}
	if _, err := sc.Scan(context.Background(), "h", ports); err != nil {
		t.Fatal(err)
	}
	if maxRetryInflight < 1 || maxRetryInflight > 2 {
		t.Errorf("re-probe in flight peaked at %d, want 1..2 (a quarter of 8)", maxRetryInflight)
	}
}

// TestScanReprobeCapPrefersWellKnownPorts: past the cap only the
// highest-priority timed-out ports are re-probed (common, then system, then
// the rest), and the summary counts the others as probed once.
func TestScanReprobeCapPrefersWellKnownPorts(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]int{}
	sc := &Scanner{Concurrency: 4, Retries: 1, ReprobeCap: 3}
	sc.dialFunc = func(_ context.Context, addr string) (net.Conn, error) {
		mu.Lock()
		calls[addr]++
		mu.Unlock()
		return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
	}
	results, err := sc.Scan(context.Background(), "h", []int{40000, 500, 443, 40001, 22, 600})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"h:22", "h:443", "h:500"} {
		if calls[p] != 2 {
			t.Errorf("%s should be re-probed: %v", p, calls)
		}
	}
	for _, p := range []string{"h:600", "h:40000", "h:40001"} {
		if calls[p] != 1 {
			t.Errorf("%s is past the cap: %v", p, calls)
		}
	}
	s := SummarizeSweep(results)
	if s.TimedOut != 6 || s.Reprobed != 3 || s.NotReprobed != 3 || s.Undetermined != 6 {
		t.Errorf("summary = %+v", s)
	}
	if want := "22,443,500,600,40000,40001"; joinInts(s.UndeterminedPorts) != want {
		t.Errorf("undetermined ports in priority order = %v, want %s", s.UndeterminedPorts, want)
	}
}

func joinInts(ps []int) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = strconv.Itoa(p)
	}
	return strings.Join(out, ",")
}

// TestScanTimeoutsReachTheAdaptiveController: the connect scan reports its
// timeouts to the per-host AIMD controller, which cuts that host's rate
// when they jump above the baseline set by refused ports (a host that
// starts dropping SYNs mid-sweep).
func TestScanTimeoutsReachTheAdaptiveController(t *testing.T) {
	var clkMu sync.Mutex
	clk := time.Unix(1_700_000_000, 0)
	now := func() time.Time { // 10ms of controller time per observation
		clkMu.Lock()
		defer clkMu.Unlock()
		clk = clk.Add(10 * time.Millisecond)
		return clk
	}
	rl := newAdaptiveRateLimiter(DefaultAIMDConfig(100, time.Millisecond, false), now)
	ports := make([]int, 2000)
	for i := range ports {
		ports[i] = i + 1
	}
	sc := &Scanner{Concurrency: 1, Retries: 0, Limiter: rl}
	sc.dialFunc = func(_ context.Context, addr string) (net.Conn, error) {
		_, p, _ := net.SplitHostPort(addr)
		port, _ := strconv.Atoi(p)
		if port <= 1000 {
			return nil, refused()
		}
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}
	}
	if _, err := sc.Scan(context.Background(), "h", ports); err != nil {
		t.Fatal(err)
	}
	events, cuts := rl.RateEvents()
	if cuts == 0 {
		t.Fatalf("a timeout spike must cut the host's rate; events %v", events)
	}
	var sawTimeoutCut bool
	for _, ev := range events {
		if ev.Cut && ev.Target == "h" && strings.Contains(ev.Reason, "timeouts jumped") {
			sawTimeoutCut = true
		}
	}
	if !sawTimeoutCut {
		t.Errorf("no per-host timeout cut among %v", events)
	}
}

func TestSweepSummaryDropsByDefault(t *testing.T) {
	mk := func(n, silent int) []PortResult {
		rs := make([]PortResult, n)
		for i := range rs {
			rs[i] = PortResult{Port: i + 1, Checked: true, Filtered: i < silent, Attempts: 2}
		}
		return rs
	}
	if s := SummarizeSweep(mk(1000, 990)); !s.DropsByDefault() {
		t.Errorf("a host silent on 99%% of ports drops by default: %+v", s)
	}
	if s := SummarizeSweep(mk(1000, 3)); s.DropsByDefault() {
		t.Errorf("a host refusing most ports does not: %+v", s)
	}
	if s := SummarizeSweep(mk(45, 44)); s.DropsByDefault() {
		t.Errorf("a small port list says nothing about policy: %+v", s)
	}
}

// TestScanTellsSteadyFilteringFromThrottling: both hosts have 22 and 443 open
// and drop everything else. The throttled one also starts dropping all probes
// once 443's turn comes, so 443 is missed: only the re-dial of 22 shows it.
func TestScanTellsSteadyFilteringFromThrottling(t *testing.T) {
	ports := make([]int, 1000)
	for i := range ports {
		ports[i] = i + 1
	}
	for _, throttled := range []bool{false, true} {
		var mu sync.Mutex
		blocked := false
		sc := &Scanner{Concurrency: 1, Retries: 2}
		sc.dialFunc = func(_ context.Context, addr string) (net.Conn, error) {
			_, p, _ := net.SplitHostPort(addr)
			mu.Lock()
			defer mu.Unlock()
			blocked = blocked || (throttled && p == "443")
			if blocked || (p != "22" && p != "443") {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}
			}
			c, peer := net.Pipe()
			peer.Close()
			return c, nil
		}
		results, err := sc.Scan(context.Background(), "h", ports)
		if err != nil {
			t.Fatal(err)
		}
		s := SummarizeSweep(results)
		if !s.DropsByDefault() || s.SteadyFilter() == throttled || (s.Relapsed > 0) != throttled {
			t.Errorf("throttled=%v: summary %+v", throttled, s)
		}
		if results[442].Open == throttled || !results[21].Open {
			t.Errorf("throttled=%v: 22 %+v, 443 %+v", throttled, results[21], results[442])
		}
	}
}

// TestRecheckAnsweringToleratesOneLostProbe: a single failed re-dial is
// ordinary loss; two in a row mean the port stopped answering.
func TestRecheckAnsweringToleratesOneLostProbe(t *testing.T) {
	for _, open := range []bool{true, false} {
		for lost := 0; lost <= 2; lost++ {
			dials := 0
			sc := &Scanner{}
			sc.dialFunc = func(context.Context, string) (net.Conn, error) {
				dials++
				if dials <= lost {
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}
				}
				if !open {
					return nil, refused()
				}
				c, peer := net.Pipe()
				peer.Close()
				return c, nil
			}
			known := PortResult{Port: 22, Open: open, Checked: true}
			sc.recheckAnswering(context.Background(), "h", &known, nil, 0)
			if known.Relapsed != (lost == 2) || known.Rechecked != (lost < 2) || dials != min(lost+1, 2) {
				t.Errorf("open=%v lost=%d: %+v after %d dial(s)", open, lost, known, dials)
			}
		}
	}
}
