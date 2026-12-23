//go:build linux

package discovery

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// TestScanSYNOnLoopback needs CAP_NET_RAW (root, or `unshare -Urn` with
// `ip link set lo up`); without it the test skips rather than fails.
func TestScanSYNOnLoopback(t *testing.T) {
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
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
			c.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port

	closedLn, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	closedLn.Close()

	sc := NewScanner()
	sc.Retries = 1
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	results, err := sc.ScanSYN(ctx, "127.0.0.1", []int{openPort, closedPort})
	if errors.Is(err, ErrSYNUnavailable) {
		t.Skipf("raw sockets unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if !results[0].Open || results[0].Banner != "SSH-2.0-OpenSSH_9.6" {
		t.Errorf("open port: want open with banner from the confirming handshake, got %+v", results[0])
	}
	if results[1].Open || !results[1].Checked || results[1].Filtered {
		t.Errorf("closed port must be a confirmed RST, not filtered: %+v", results[1])
	}
}

func TestScanSYNRejectsIPv6(t *testing.T) {
	_, err := NewScanner().ScanSYN(context.Background(), "::1", []int{80})
	if !errors.Is(err, ErrSYNUnavailable) {
		t.Errorf("IPv6 must fall back, got %v", err)
	}
}

func TestSendWithBackoffRetriesTransientErrors(t *testing.T) {
	calls := 0
	err := sendWithBackoff(context.Background(), func() error {
		calls++
		if calls < 3 {
			return syscall.ENOBUFS
		}
		return nil
	})
	if err != nil || calls != 3 {
		t.Fatalf("err %v after %d calls", err, calls)
	}

	calls = 0
	err = sendWithBackoff(context.Background(), func() error { calls++; return syscall.EAGAIN })
	if !errors.Is(err, errSendCongested) || calls != sendMaxRetries+1 {
		t.Fatalf("persistent EAGAIN: err %v after %d calls", err, calls)
	}

	calls = 0
	err = sendWithBackoff(context.Background(), func() error { calls++; return syscall.EPERM })
	if !errors.Is(err, syscall.EPERM) || calls != 1 {
		t.Fatalf("a hard error must not be retried: %v after %d calls", err, calls)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sendWithBackoff(ctx, func() error { return syscall.ENOBUFS }); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ctx: %v", err)
	}
}

// TestScanSYNConcurrentHostsShareOneEngine runs two scans at once through
// the shared raw receive socket; each must see only its own host's replies.
// Needs CAP_NET_RAW (see TestScanSYNOnLoopback); skips otherwise.
func TestScanSYNConcurrentHostsShareOneEngine(t *testing.T) {
	listen := func(ip string) int {
		ln, err := net.Listen("tcp", ip+":0")
		if err != nil {
			t.Skipf("cannot listen on %s: %v", ip, err)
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
	portA, portB := listen("127.0.0.1"), listen("127.0.0.2")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	type out struct {
		res []PortResult
		err error
	}
	scan := func(host string, ch chan<- out) {
		sc := NewScanner()
		sc.Retries = 1
		r, err := sc.ScanSYN(ctx, host, []int{portA, portB})
		ch <- out{r, err}
	}
	chA, chB := make(chan out, 1), make(chan out, 1)
	go scan("127.0.0.1", chA)
	go scan("127.0.0.2", chB)
	a, b := <-chA, <-chB
	if errors.Is(a.err, ErrSYNUnavailable) || errors.Is(b.err, ErrSYNUnavailable) {
		t.Skipf("raw sockets unavailable: %v / %v", a.err, b.err)
	}
	if a.err != nil || b.err != nil {
		t.Fatalf("scan errors: %v / %v", a.err, b.err)
	}
	openSet := func(rs []PortResult) map[int]bool {
		m := map[int]bool{}
		for _, r := range rs {
			if r.Open {
				m[r.Port] = true
			}
		}
		return m
	}
	if got := openSet(a.res); !got[portA] || got[portB] {
		t.Errorf("127.0.0.1: open %v, want only %d", got, portA)
	}
	if got := openSet(b.res); !got[portB] || got[portA] {
		t.Errorf("127.0.0.2: open %v, want only %d", got, portB)
	}
	synEngineMu.Lock()
	defer synEngineMu.Unlock()
	if synEngineCur != nil || synEngineRefs != 0 {
		t.Errorf("engine must close with its last user: refs %d", synEngineRefs)
	}
}

func TestSYNSettleFollowsRTT(t *testing.T) {
	cases := []struct {
		rtt   time.Duration
		retry bool
		want  time.Duration
	}{
		{0, false, 1500 * time.Millisecond},
		{0, true, 3 * time.Second},
		{20 * time.Millisecond, false, 1500 * time.Millisecond},
		{500 * time.Millisecond, false, 2250 * time.Millisecond},
		{500 * time.Millisecond, true, 4500 * time.Millisecond},
		{3 * time.Second, false, 6 * time.Second},
		{3 * time.Second, true, 8 * time.Second},
	}
	for _, c := range cases {
		if got := synSettleFor(c.rtt, c.retry); got != c.want {
			t.Errorf("synSettleFor(%v, retry=%v) = %v, want %v", c.rtt, c.retry, got, c.want)
		}
	}
}

// TestRecheckRefusedVouchesForAHostWithoutOpenPorts: a mostly silent host that
// only ever refuses gets its evidence of steady filtering from refused ports.
func TestRecheckRefusedVouchesForAHostWithoutOpenPorts(t *testing.T) {
	for _, throttled := range []bool{false, true} {
		results := make([]PortResult, 200)
		order := make([]int, len(results))
		for i := range results {
			order[i] = i
			results[i] = PortResult{Port: i + 1, Checked: true, Filtered: i >= 10, Attempts: 2}
			if i < 10 {
				results[i].Attempts = 1
			}
		}
		dials := 0
		sc := &Scanner{}
		sc.dialFunc = func(context.Context, string) (net.Conn, error) {
			dials++
			if throttled {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}
			}
			return nil, refused()
		}
		sc.recheckRefused(context.Background(), "h", order, results)
		if s := SummarizeSweep(results); s.SteadyFilter() == throttled || dials == 0 || dials > 2*maxWatchedPorts {
			t.Errorf("throttled=%v: %d dial(s), summary %+v", throttled, dials, s)
		}
	}
}
