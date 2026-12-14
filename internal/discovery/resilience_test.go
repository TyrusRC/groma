package discovery

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// freeLoopbackPort returns a loopback port nothing listens on (dials to it
// are refused).
func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func loopbackAddr(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }

// testResilience retries without real waiting; onWait runs at each backoff.
func testResilience(onWait func(retry int)) *Resilience {
	r := NewResilience()
	r.Jitter = 0
	var n int
	r.sleep = func(ctx context.Context, _ time.Duration) error {
		if onWait != nil {
			onWait(n)
		}
		n++
		return ctx.Err()
	}
	return r
}

func listenOn(t *testing.T, port int) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", loopbackAddr(port))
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
	return ln
}

func TestDialTCPRetriesAFlakyKnownOpenPort(t *testing.T) {
	port := freeLoopbackPort(t)
	// The first attempt is refused; the service is back by the first retry.
	res := testResilience(func(int) { listenOn(t, port) })
	ctx := WithResilience(context.Background(), res)

	conn, err := DialTCP(ctx, loopbackAddr(port), time.Second)
	if err != nil {
		t.Fatalf("the retry should have connected: %v", err)
	}
	conn.Close()
	if _, dark := res.DarkHost("127.0.0.1"); dark {
		t.Error("a recovered port must not mark the host dark")
	}
}

func TestDialTCPKnownOpenPermanentFailure(t *testing.T) {
	var waits []int
	res := testResilience(func(n int) { waits = append(waits, n) })
	ctx := WithResilience(context.Background(), res)

	_, err := DialTCP(ctx, loopbackAddr(freeLoopbackPort(t)), time.Second)
	var de *DialError
	if !errors.As(err, &de) || de.Attempts != 3 {
		t.Fatalf("want a DialError after 3 attempts, got %v", err)
	}
	if len(waits) != 2 {
		t.Errorf("want 2 backoff waits, got %d", len(waits))
	}
	reason, attempts := FailureReason(err)
	if reason != "connection refused" || attempts != 3 {
		t.Errorf("FailureReason = %q, %d", reason, attempts)
	}
}

func TestDialTCPWithoutResilienceDoesNotRetry(t *testing.T) {
	_, err := DialTCP(context.Background(), loopbackAddr(freeLoopbackPort(t)), time.Second)
	var de *DialError
	if err == nil || errors.As(err, &de) {
		t.Fatalf("a plain dial fails once, unwrapped: %v", err)
	}
}

func TestBackoffDefaults(t *testing.T) {
	r := NewResilience()
	if r.Retries != 2 || len(r.Backoff) != 2 || r.Backoff[0] != 2*time.Second || r.Backoff[1] != 6*time.Second {
		t.Fatalf("unexpected defaults: %+v", r)
	}
	var got []time.Duration
	r.sleep = func(_ context.Context, d time.Duration) error { got = append(got, d); return nil }
	for i := 0; i < 3; i++ {
		_ = r.wait(context.Background(), i)
	}
	for i, want := range []time.Duration{2 * time.Second, 6 * time.Second, 6 * time.Second} {
		lo, hi := time.Duration(float64(want)*0.75), time.Duration(float64(want)*1.25)
		if got[i] < lo || got[i] > hi {
			t.Errorf("wait %d = %v, want %v ±25%%", i, got[i], want)
		}
	}
}

// A tarpit: the sweep's connection is accepted, then the source is
// blocked — every later connection is refused.
func TestTarpitAfterSweepIsDetectedAsDarkHost(t *testing.T) {
	var accepted atomic.Int32
	tarpit := func() int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
			ln.Close() // blocked from now on
			accepted.Add(1)
		}()
		return ln.Addr().(*net.TCPAddr).Port
	}
	p1, p2, p3 := tarpit(), tarpit(), tarpit()

	sc := NewScanner()
	sc.BannerWait = 50 * time.Millisecond
	results, err := sc.Scan(context.Background(), "127.0.0.1", []int{p1, p2, p3})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if !r.Open {
			t.Fatalf("the sweep must see every tarpit port open: %+v", results)
		}
	}
	// The listener closes asynchronously after the sweep's accept.
	deadline := time.Now().Add(2 * time.Second)
	for accepted.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	res := testResilience(nil)
	ctx := WithResilience(context.Background(), res)
	for _, p := range []int{p1, p2} {
		if _, err := DialTCP(ctx, loopbackAddr(p), time.Second); err == nil {
			t.Fatalf("port %d should be blocked after the sweep", p)
		}
	}
	d, dark := res.DarkHost("127.0.0.1")
	if !dark || len(d.Ports) != 2 || d.Recovered {
		t.Fatalf("two known-open ports failing must mark the host dark: %+v %v", d, dark)
	}
	// Once dark, a check is tried once, not put through the backoff again.
	_, err = DialTCP(ctx, loopbackAddr(p3), time.Second)
	var de *DialError
	if !errors.As(err, &de) || de.Attempts != 1 || !de.HostDark {
		t.Fatalf("a dark host gets one attempt: %v", err)
	}
	if reason, _ := FailureReason(err); reason != "connection refused; host had stopped answering, not retried" {
		t.Errorf("reason = %q", reason)
	}

	// Any connection that works again clears it (and says it recovered).
	addr, _ := listenFunc(t, func(net.Conn) {})
	c, err := DialTCP(ctx, addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if d, _ := res.DarkHost("127.0.0.1"); !d.Recovered {
		t.Error("a later success must mark the host recovered")
	}
}

func TestDialTCPFeedsRetriesToAdaptiveController(t *testing.T) {
	cfg := AIMDConfig{Initial: 1000, Min: 1, Max: 2000, Step: 1, Decrease: 0.5, Interval: time.Nanosecond, MinSamples: 6}
	rl := NewAdaptiveRateLimiter(cfg)
	for i := 0; i < 3; i++ {
		port := freeLoopbackPort(t)
		res := testResilience(func(int) { listenOn(t, port) })
		ctx := WithResilience(WithPacing(context.Background(), rl, nil), res)
		c, err := DialTCP(ctx, loopbackAddr(port), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	events, cuts := rl.RateEvents()
	if cuts == 0 {
		t.Fatalf("three refused-then-recovered dials are loss and must cut the host's rate: %v", events)
	}
	if rl.CurrentRate("127.0.0.1") >= cfg.Initial {
		t.Errorf("host rate not cut: %v", rl.CurrentRate("127.0.0.1"))
	}
}

func TestTrackDialsReportsUnreachable(t *testing.T) {
	ctx, tr := TrackDials(context.Background())
	if _, failed := tr.Unreachable(); failed {
		t.Fatal("no dial yet")
	}
	_, _ = DialTCP(ctx, loopbackAddr(freeLoopbackPort(t)), time.Second)
	if err, failed := tr.Unreachable(); !failed || err == nil {
		t.Fatal("a failed dial with no success is unreachable")
	}
	addr, _ := listenFunc(t, func(net.Conn) {})
	c, err := DialTCP(ctx, addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if _, failed := tr.Unreachable(); failed {
		t.Error("one success means the port was reached")
	}
}

func TestDialUDPHoldsGateSlot(t *testing.T) {
	gate := make(chan struct{}, 1)
	ctx := WithPacing(context.Background(), nil, gate)
	c1, err := DialUDP(ctx, "127.0.0.1:9", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if c2, err := DialUDP(short, "127.0.0.1:9", time.Second); err == nil {
		c2.Close()
		t.Fatal("a second UDP socket must wait for the only gate slot")
	}
	c1.Close()
	if len(gate) != 0 {
		t.Errorf("gate should be empty after Close, has %d", len(gate))
	}
}

func TestDialUDPWaitsOnRateLimiter(t *testing.T) {
	ctx := WithPacing(context.Background(), NewRateLimiter(10), nil)
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c, err := DialUDP(ctx, "127.0.0.1:9", time.Second); err == nil {
				c.Close()
			}
		}()
	}
	wg.Wait()
	if el := time.Since(start); el < 180*time.Millisecond {
		t.Errorf("3 UDP sockets at 10/s took %v, want >= ~200ms", el)
	}
}
