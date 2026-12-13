package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fakeClock is a manually advanced clock for the controller.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_700_000_000, 0)} }

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func testAIMDConfig() AIMDConfig {
	return AIMDConfig{
		Initial: 1000, Min: 100, Max: 2000, Step: 100, Decrease: 0.5,
		Interval: time.Second, MinSamples: 10,
	}
}

// window feeds one evaluation window: n outcomes split as given, then
// advances past the interval and returns the event of the closing outcome.
func window(a *aimd, clk *fakeClock, answered, resets, timeouts, recovered int) (RateEvent, bool) {
	var ev RateEvent
	var fired bool
	feed := func(o Outcome, n int) {
		for i := 0; i < n; i++ {
			if e, ok := a.observe(clk.now(), o); ok {
				ev, fired = e, true
			}
		}
	}
	feed(OutcomeAnswered, answered)
	feed(OutcomeReset, resets)
	feed(OutcomeTimeout, timeouts)
	feed(OutcomeRecovered, recovered)
	clk.advance(time.Second)
	// One more answer closes the window now that the interval has passed.
	if e, ok := a.observe(clk.now(), OutcomeAnswered); ok {
		ev, fired = e, true
	}
	return ev, fired
}

func TestAIMDAdditiveIncreaseUpToCeiling(t *testing.T) {
	clk := newFakeClock()
	a := newAIMD(testAIMDConfig(), true, clk.now())
	window(a, clk, 20, 0, 0, 0)
	if a.rate != 1100 {
		t.Fatalf("after one quiet window rate = %v, want 1100", a.rate)
	}
	for i := 0; i < 50; i++ {
		window(a, clk, 20, 0, 0, 0)
	}
	if a.rate != 2000 {
		t.Fatalf("rate = %v, want ceiling 2000", a.rate)
	}
}

func TestAIMDWindowNeedsMinSamples(t *testing.T) {
	clk := newFakeClock()
	a := newAIMD(testAIMDConfig(), true, clk.now())
	window(a, clk, 3, 0, 0, 0) // 4 samples < MinSamples
	if a.rate != 1000 {
		t.Fatalf("rate changed on a too-small window: %v", a.rate)
	}
}

func TestAIMDLocalPressureCutsAtOnceWithCooldownAndFloor(t *testing.T) {
	clk := newFakeClock()
	a := newAIMD(testAIMDConfig(), false, clk.now())
	ev, ok := a.observe(clk.now(), OutcomeLocalPressure)
	if !ok || !ev.Cut || a.rate != 500 {
		t.Fatalf("first EMFILE: ok=%v ev=%+v rate=%v, want cut to 500", ok, ev, a.rate)
	}
	// A burst of failures inside the cool-down is one decision.
	if _, ok := a.observe(clk.now(), OutcomeLocalPressure); ok || a.rate != 500 {
		t.Fatalf("second EMFILE inside cool-down cut again: rate=%v", a.rate)
	}
	for i := 0; i < 10; i++ {
		clk.advance(time.Second)
		a.observe(clk.now(), OutcomeLocalPressure)
	}
	if a.rate != 100 {
		t.Fatalf("rate = %v, want floor 100", a.rate)
	}
}

func TestAIMDSteadyTimeoutsAreNotASpike(t *testing.T) {
	// A host that filters almost every port times out steadily: that is
	// its baseline, not congestion, and must not throttle the scan.
	clk := newFakeClock()
	a := newAIMD(testAIMDConfig(), true, clk.now())
	for i := 0; i < 10; i++ {
		if ev, ok := window(a, clk, 1, 0, 99, 0); ok && ev.Cut {
			t.Fatalf("window %d: cut on a steady filtering host: %+v", i, ev)
		}
	}
	if a.rate != 2000 {
		t.Fatalf("rate = %v, want ceiling", a.rate)
	}
}

func TestAIMDTimeoutSpikeCuts(t *testing.T) {
	clk := newFakeClock()
	a := newAIMD(testAIMDConfig(), true, clk.now())
	window(a, clk, 0, 95, 5, 0) // baseline: a host that RSTs closed ports
	ev, ok := window(a, clk, 0, 10, 90, 0)
	if !ok || !ev.Cut {
		t.Fatalf("timeout spike not cut: ok=%v ev=%+v", ok, ev)
	}
	if ev.From != 1100 || ev.To != 550 {
		t.Errorf("cut %v -> %v, want 1100 -> 550", ev.From, ev.To)
	}
}

func TestAIMDResetSpikeCuts(t *testing.T) {
	clk := newFakeClock()
	a := newAIMD(testAIMDConfig(), true, clk.now())
	window(a, clk, 10, 5, 85, 0) // filtered host with a few open ports
	ev, ok := window(a, clk, 0, 95, 5, 0)
	if !ok || !ev.Cut {
		t.Fatalf("uniform RSTs after a burst not cut: ok=%v ev=%+v", ok, ev)
	}
}

func TestAIMDProvenLossCuts(t *testing.T) {
	clk := newFakeClock()
	a := newAIMD(testAIMDConfig(), true, clk.now())
	ev, ok := window(a, clk, 10, 0, 10, 5)
	if !ok || !ev.Cut {
		t.Fatalf("retries answering after timeouts not cut: ok=%v ev=%+v", ok, ev)
	}
}

func TestAIMDScanWideIgnoresTargetSignals(t *testing.T) {
	clk := newFakeClock()
	a := newAIMD(testAIMDConfig(), false, clk.now())
	window(a, clk, 0, 95, 5, 0)
	if ev, ok := window(a, clk, 0, 10, 90, 10); ok && ev.Cut {
		t.Fatalf("scan-wide controller cut on a target signal: %+v", ev)
	}
}

func TestAIMDWarmupSuppressesEarlyBaseline(t *testing.T) {
	cfg := testAIMDConfig()
	cfg.Warmup = 3 * time.Second
	clk := newFakeClock()
	a := newAIMD(cfg, true, clk.now())
	// Connect scan start: resets arrive at once, timeouts only after the
	// dial timeout. That transition must not read as a spike.
	window(a, clk, 0, 100, 0, 0)
	window(a, clk, 0, 100, 0, 0)
	window(a, clk, 0, 40, 60, 0) // first window after warm-up: the baseline
	if ev, ok := window(a, clk, 0, 40, 60, 0); ok && ev.Cut {
		t.Fatalf("cut right after warm-up on the steady mix: %+v", ev)
	}
	if ev, ok := window(a, clk, 0, 0, 100, 0); !ok || !ev.Cut {
		t.Fatalf("a real spike after warm-up was not cut: ok=%v ev=%+v", ok, ev)
	}
}

func TestAIMDRecoveryEventAfterCut(t *testing.T) {
	clk := newFakeClock()
	a := newAIMD(testAIMDConfig(), false, clk.now())
	a.observe(clk.now(), OutcomeLocalPressure)
	var raised bool
	for i := 0; i < 30; i++ {
		if ev, ok := window(a, clk, 20, 0, 0, 0); ok && !ev.Cut {
			raised = true
		}
	}
	if !raised || a.rate != 2000 {
		t.Fatalf("no recovery event (raised=%v rate=%v)", raised, a.rate)
	}
}

func TestDefaultAIMDConfigBounds(t *testing.T) {
	for _, tc := range []struct {
		conc int
		rtt  time.Duration
		syn  bool
	}{
		{1000, 0, false}, {1000, 50 * time.Microsecond, false}, {1000, time.Hour, false},
		{1000, 10 * time.Millisecond, true}, {0, 0, true},
	} {
		c := DefaultAIMDConfig(tc.conc, tc.rtt, tc.syn)
		if c.Initial < c.Min || c.Initial > c.Max || c.Min <= 0 || c.Step <= 0 || c.Decrease <= 0 || c.Decrease >= 1 {
			t.Errorf("%+v: bad config %+v", tc, c)
		}
		if tc.syn && (c.Max != defaultSYNRateCeiling || c.Warmup != 0) {
			t.Errorf("SYN config %+v", c)
		}
		if !tc.syn && c.Warmup == 0 {
			t.Errorf("connect config has no warm-up: %+v", c)
		}
	}
}

func TestAdaptiveLimiterIsolatesLossyHost(t *testing.T) {
	clk := newFakeClock()
	rl := newAdaptiveRateLimiter(testAIMDConfig(), clk.now)
	var hooked []RateEvent
	rl.SetEventHook(func(ev RateEvent) { hooked = append(hooked, ev) })

	feed := func(host string, o Outcome, n int) {
		for i := 0; i < n; i++ {
			rl.Observe(host, o)
		}
	}
	// Baseline windows for both hosts.
	feed("10.0.0.1", OutcomeReset, 50)
	feed("10.0.0.2", OutcomeReset, 50)
	clk.advance(time.Second)
	rl.Observe("10.0.0.1", OutcomeReset)
	rl.Observe("10.0.0.2", OutcomeReset)
	// Host 1 starts dropping everything; host 2 stays healthy.
	feed("10.0.0.1", OutcomeTimeout, 50)
	feed("10.0.0.2", OutcomeReset, 50)
	clk.advance(time.Second)
	rl.Observe("10.0.0.1", OutcomeTimeout)
	rl.Observe("10.0.0.2", OutcomeReset)

	lossy, healthy := rl.CurrentRate("10.0.0.1"), rl.CurrentRate("10.0.0.2")
	if lossy >= healthy {
		t.Fatalf("lossy host rate %v not below healthy host rate %v", lossy, healthy)
	}
	if global := rl.CurrentRate(""); global < healthy {
		t.Fatalf("scan-wide rate %v was cut by one host's loss", global)
	}
	events, cuts := rl.RateEvents()
	if cuts != 1 || len(events) != 1 || events[0].Target != "10.0.0.1" || !events[0].Cut {
		t.Fatalf("events=%+v cuts=%d", events, cuts)
	}
	if len(hooked) != 1 {
		t.Fatalf("hook saw %d events, want 1", len(hooked))
	}
	if s := events[0].String(); s == "" {
		t.Error("empty event string")
	}
}

func TestAdaptiveLimiterLocalPressureIsScanWide(t *testing.T) {
	clk := newFakeClock()
	rl := newAdaptiveRateLimiter(testAIMDConfig(), clk.now)
	rl.Observe("10.0.0.1", OutcomeLocalPressure)
	if got := rl.CurrentRate(""); got != 500 {
		t.Fatalf("scan-wide rate %v, want 500 after local pressure", got)
	}
	if got := rl.CurrentRate("10.0.0.9"); got != 1000 {
		t.Fatalf("an untouched host's own share changed: %v", got)
	}
}

func TestRateLimiterNilAndFixedIgnoreAdaptiveCalls(t *testing.T) {
	var nilRL *RateLimiter
	nilRL.Observe("h", OutcomeTimeout)
	nilRL.SetEventHook(func(RateEvent) {})
	if nilRL.WaitHost(context.Background(), "h") != nil || nilRL.Adaptive() || nilRL.CurrentRate("") != 0 {
		t.Fatal("nil limiter is not a no-op")
	}
	fixed := NewRateLimiter(1000)
	fixed.Observe("h", OutcomeTimeout)
	if ev, cuts := fixed.RateEvents(); ev != nil || cuts != 0 || fixed.Adaptive() {
		t.Fatal("fixed limiter recorded adaptive state")
	}
	if err := fixed.WaitHost(context.Background(), "h"); err != nil {
		t.Fatal(err)
	}
}

func TestAdaptiveWaitHostPacesAndHonoursContext(t *testing.T) {
	cfg := testAIMDConfig()
	cfg.Initial, cfg.Min, cfg.Max = 10, 10, 10 // 100ms apart
	rl := NewAdaptiveRateLimiter(cfg)
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 3; i++ {
		if err := rl.WaitHost(ctx, "[::1]:80"); err != nil {
			t.Fatal(err)
		}
	}
	if el := time.Since(start); el < 150*time.Millisecond {
		t.Fatalf("3 waits at 10/s took %v, want >= ~200ms", el)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_ = rl.WaitHost(cctx, "::1") // slot reserved in the future
	if err := rl.WaitHost(cctx, "::1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled wait returned %v", err)
	}
}

func TestHostKeyNormalises(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.1": "10.0.0.1", "10.0.0.1:443": "10.0.0.1", "[::1]:22": "::1",
		"::ffff:10.0.0.1": "10.0.0.1", "Example.COM": "example.com",
	} {
		if got := hostKey(in); got != want {
			t.Errorf("hostKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestErrorClassification(t *testing.T) {
	wrap := func(e error) error { return &net.OpError{Op: "dial", Net: "tcp", Err: e} }
	if !IsLocalPressure(wrap(syscall.EMFILE)) || !IsLocalPressure(errors.New("accept: too many open files")) ||
		!IsLocalPressure(wrap(syscall.ENOBUFS)) || IsLocalPressure(wrap(syscall.ECONNREFUSED)) || IsLocalPressure(nil) {
		t.Error("IsLocalPressure misclassifies")
	}
	if !IsUnreachable(wrap(syscall.EHOSTUNREACH)) || !IsUnreachable(wrap(syscall.ENETUNREACH)) || IsUnreachable(wrap(syscall.ETIMEDOUT)) {
		t.Error("IsUnreachable misclassifies")
	}
	cases := []struct {
		r     PortResult
		retry bool
		want  Outcome
		ok    bool
	}{
		{PortResult{Checked: true, Open: true}, false, OutcomeAnswered, true},
		{PortResult{Checked: true}, false, OutcomeReset, true},
		{PortResult{Checked: true, Filtered: true}, false, OutcomeTimeout, true},
		{PortResult{Checked: true, Filtered: true}, true, OutcomeTimeout, true},
		{PortResult{Checked: true}, true, OutcomeRecovered, true},
		{PortResult{Err: wrap(syscall.EMFILE)}, false, OutcomeLocalPressure, true},
		{PortResult{}, false, 0, false},
	}
	for _, c := range cases {
		got, ok := outcomeOf(c.r, c.retry)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("outcomeOf(%+v, %v) = %v,%v want %v,%v", c.r, c.retry, got, ok, c.want, c.ok)
		}
	}
}

func TestSYNTargetErrorIsUnavailable(t *testing.T) {
	err := fmt.Errorf("%w: ::1 is not an IPv4 address", ErrSYNTargetUnsupported)
	if !errors.Is(err, ErrSYNUnavailable) || !errors.Is(err, ErrSYNTargetUnsupported) {
		t.Fatal("ErrSYNTargetUnsupported must match both sentinels")
	}
	if errors.Is(ErrSYNUnavailable, ErrSYNTargetUnsupported) {
		t.Fatal("a missing privilege must not read as a per-target error")
	}
}

func TestMaySpeakImplicitTLS(t *testing.T) {
	if !MaySpeakImplicitTLS(PortResult{Open: true}) {
		t.Error("silent open port must stay TLS-eligible")
	}
	if MaySpeakImplicitTLS(PortResult{Open: true, Raw: []byte("SSH-2.0-x\r\n")}) {
		t.Error("server-first greeting is not implicit TLS")
	}
	if MaySpeakImplicitTLS(PortResult{}) {
		t.Error("closed port")
	}
}

// TestScanRetriesLocalPressureAndReportsOutcomes: a port whose first dial
// fails with EMFILE is retried (not left unknown) and the adaptive limiter
// sees the pressure.
func TestScanRetriesLocalPressureAndReportsOutcomes(t *testing.T) {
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
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	calls := 0
	rl := NewAdaptiveRateLimiter(DefaultAIMDConfig(100, time.Millisecond, false))
	s := &Scanner{
		DialTimeout: time.Second, BannerWait: 50 * time.Millisecond, Concurrency: 4, Retries: 1,
		Limiter: rl,
		dialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			mu.Lock()
			calls++
			first := calls == 1
			mu.Unlock()
			if first {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.EMFILE}
			}
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
		},
	}
	results, err := s.Scan(context.Background(), "127.0.0.1", []int{port})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if !results[0].Open {
		t.Fatalf("port lost to EMFILE was not retried: %+v", results[0])
	}
	if _, cuts := rl.RateEvents(); cuts != 1 {
		t.Fatalf("cuts = %d, want 1 (local pressure)", cuts)
	}
}
