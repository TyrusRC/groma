package discovery

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPortResultToFindingIsInformational(t *testing.T) {
	r := PortResult{Port: 22, Open: true, Banner: "SSH-2.0-OpenSSH_9.6"}
	f := r.ToFinding("10.0.0.5")
	if f.Severity != "info" {
		t.Errorf("a raw open-port observation is recon, not a vulnerability — expected info severity, got %s", f.Severity)
	}
	if f.Host != "10.0.0.5" || f.Port != 22 || f.Protocol != "tcp" {
		t.Errorf("location fields mismapped: %+v", f)
	}
	if f.Evidence != "Banner: SSH-2.0-OpenSSH_9.6" {
		t.Errorf("expected evidence to carry the banner, got %q", f.Evidence)
	}
}

func TestScanUnresolvableHostIsIncompleteNotClosed(t *testing.T) {
	sc := &Scanner{DialTimeout: time.Second, Concurrency: 8}
	results, err := sc.Scan(context.Background(), "nonexistent.invalid", []int{80, 443})
	if err == nil || !strings.Contains(err.Error(), "could not be probed") {
		t.Fatalf("expected an incomplete-scan error for an unresolvable host, got %v", err)
	}
	for _, r := range results {
		if r.Checked {
			t.Errorf("port %d must be unknown, not confirmed closed", r.Port)
		}
	}
}

func TestScanRefusedPortIsConfirmedClosed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close() // nothing listens now: connect is refused

	sc := &Scanner{DialTimeout: time.Second, Concurrency: 1}
	results, err := sc.Scan(context.Background(), "127.0.0.1", []int{port})
	if err != nil {
		t.Fatalf("a refused port is a definitive answer, got error %v", err)
	}
	if !results[0].Checked || results[0].Open || results[0].Filtered {
		t.Errorf("expected checked+closed, got %+v", results[0])
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func openConn() net.Conn {
	c, srv := net.Pipe()
	srv.Close()
	return c
}

func TestScanRetryRecoversDroppedSYN(t *testing.T) {
	var mu sync.Mutex
	attempts := map[string]int{}
	sc := &Scanner{BannerWait: time.Millisecond, Concurrency: 4, Retries: 1}
	sc.dialFunc = func(ctx context.Context, addr string) (net.Conn, error) {
		mu.Lock()
		attempts[addr]++
		n := attempts[addr]
		mu.Unlock()
		if strings.HasSuffix(addr, ":80") && n == 1 {
			return nil, &net.OpError{Op: "dial", Err: timeoutErr{}} // first SYN dropped
		}
		if strings.HasSuffix(addr, ":80") {
			return openConn(), nil
		}
		return nil, &net.OpError{Op: "dial", Err: timeoutErr{}} // genuinely filtered
	}
	results, err := sc.Scan(context.Background(), "h", []int{81, 80})
	if err != nil {
		t.Fatal(err)
	}
	if !results[1].Open {
		t.Errorf("port 80 should be recovered by the retry pass: %+v", results[1])
	}
	if results[0].Open || !results[0].Filtered || !results[0].Checked {
		t.Errorf("port 81 should be confirmed filtered: %+v", results[0])
	}
	if attempts["h:81"] != 2 || attempts["h:80"] != 2 {
		t.Errorf("each timed-out port is dialed once per pass: %v", attempts)
	}
}

func TestScanFirstPassDialsEachPortOnceAndCommonPortsFirst(t *testing.T) {
	var mu sync.Mutex
	var order []string
	sc := &Scanner{Concurrency: 1, Retries: 0}
	sc.dialFunc = func(ctx context.Context, addr string) (net.Conn, error) {
		mu.Lock()
		order = append(order, addr)
		mu.Unlock()
		return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
	}
	if _, err := sc.Scan(context.Background(), "h", []int{9999, 443, 1234, 22}); err != nil {
		t.Fatal(err)
	}
	want := []string{"h:22", "h:443", "h:9999", "h:1234"}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Errorf("dial order = %v, want %v", order, want)
	}
}

func TestScanRetryCutoffKeepsFirstPassResultAndIsNotIncomplete(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]int{}
	sc := &Scanner{Concurrency: 2, Retries: 1}
	sc.dialFunc = func(ctx context.Context, addr string) (net.Conn, error) {
		mu.Lock()
		calls[addr]++
		n := calls[addr]
		mu.Unlock()
		if n == 1 {
			return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
		}
		<-ctx.Done() // retry hangs until the retry deadline cuts it off
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	results, err := sc.Scan(ctx, "h", []int{22})
	if err != nil {
		t.Fatalf("a cut-off retry must not make the scan incomplete: %v", err)
	}
	if !results[0].Checked || !results[0].Filtered {
		t.Errorf("pass-1 outcome must survive an unfinished retry: %+v", results[0])
	}
}

// lossyNet simulates a path that drops a fixed share of SYNs: filtered ports
// never answer, open ports answer unless that particular attempt is dropped.
// The drop decision is a pure function of (port, attempt) so the test is
// deterministic regardless of goroutine scheduling.
type lossyNet struct {
	mu       sync.Mutex
	attempts map[int]int
	open     func(port int) bool
	lossPct  uint32
}

func (n *lossyNet) dropped(port, attempt int) bool {
	h := uint32(port)*2654435761 ^ uint32(attempt)*40503
	h ^= h >> 15
	h *= 2246822519
	h ^= h >> 13
	return h%100 < n.lossPct
}

func (n *lossyNet) dial(_ context.Context, addr string) (net.Conn, error) {
	_, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	n.mu.Lock()
	n.attempts[port]++
	attempt := n.attempts[port]
	n.mu.Unlock()
	if n.open(port) && !n.dropped(port, attempt) {
		return openConn(), nil
	}
	return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
}

// TestScanRecoversOpenPortsUnderPacketLoss pins the accuracy contract: on a
// path losing 30% of SYNs, a single pass misses open ports and the retry
// pass recovers them — each port found exactly when any of its attempts
// survived — while filtered ports are never reported open.
func TestScanRecoversOpenPortsUnderPacketLoss(t *testing.T) {
	const total = 4000
	ports := make([]int, total)
	for i := range ports {
		ports[i] = i + 1
	}
	isOpen := func(p int) bool { return p%40 == 0 } // 100 open ports

	run := func(retries int) (found int) {
		ln := &lossyNet{attempts: map[int]int{}, open: isOpen, lossPct: 30}
		// Re-probe every timed-out port: this test pins exactness, not the cap.
		sc := &Scanner{BannerWait: time.Millisecond, Concurrency: 64, Retries: retries, ReprobeCap: total}
		sc.dialFunc = ln.dial
		results, err := sc.Scan(context.Background(), "h", ports)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range results {
			if r.Open {
				found++
				if !isOpen(r.Port) {
					t.Fatalf("filtered port %d reported open", r.Port)
				}
			}
		}
		// Exactness: a port is found iff one of its first 1+retries attempts survived.
		ref := &lossyNet{lossPct: 30}
		for _, r := range results {
			want := false
			if isOpen(r.Port) {
				for a := 1; a <= 1+retries; a++ {
					if !ref.dropped(r.Port, a) {
						want = true
						break
					}
				}
			}
			if r.Open != want {
				t.Fatalf("retries=%d port %d: open=%v, want %v", retries, r.Port, r.Open, want)
			}
		}
		return found
	}

	single, withRetry := run(0), run(1)
	t.Logf("open ports found of 100 at 30%% SYN loss: single pass=%d, with retry pass=%d", single, withRetry)
	if withRetry <= single {
		t.Errorf("the retry pass must recover ports a single pass missed: %d vs %d", withRetry, single)
	}
}

func BenchmarkScanFilteredFullRange(b *testing.B) {
	ports := make([]int, 65535)
	for i := range ports {
		ports[i] = i + 1
	}
	for i := 0; i < b.N; i++ {
		sc := &Scanner{Concurrency: 1000, Retries: 1}
		sc.dialFunc = func(context.Context, string) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
		}
		if _, err := sc.Scan(context.Background(), "h", ports); err != nil {
			b.Fatal(err)
		}
	}
}

func TestScanSecondRetryOnlyRedialsCommonPorts(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]int{}
	sc := &Scanner{Concurrency: 4, Retries: 2}
	sc.dialFunc = func(_ context.Context, addr string) (net.Conn, error) {
		mu.Lock()
		calls[addr]++
		mu.Unlock()
		return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
	}
	if _, err := sc.Scan(context.Background(), "h", []int{443, 54321}); err != nil {
		t.Fatal(err)
	}
	if calls["h:443"] != 3 || calls["h:54321"] != 2 {
		t.Errorf("common port gets 3 attempts, uncommon 2: %v", calls)
	}
}
