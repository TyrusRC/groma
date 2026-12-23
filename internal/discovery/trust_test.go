package discovery

import (
	"bufio"
	"context"
	"net"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"
)

func unreachable() error { return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.EHOSTUNREACH} }

func portOfAddr(addr string) int {
	_, p, _ := net.SplitHostPort(addr)
	n, _ := strconv.Atoi(p)
	return n
}

// A firewall that rejects with ICMP admin/host-prohibited (firewalld's
// default) surfaces as EHOSTUNREACH. On a host that answers on another port
// that is a verdict about the port, as nmap's "filtered" is.
func TestScanICMPRejectedPortsAreDefinitiveOnAnAnsweringHost(t *testing.T) {
	open := listenLoopback(t)
	sc := &Scanner{DialTimeout: 200 * time.Millisecond, BannerWait: 10 * time.Millisecond, Concurrency: 8, Retries: 2}
	sc.dialFunc = func(ctx context.Context, addr string) (net.Conn, error) {
		if portOfAddr(addr) != open {
			return nil, unreachable()
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	results, err := sc.Scan(context.Background(), "127.0.0.1", []int{open, 1, 2, 3})
	if err != nil {
		t.Fatalf("rejected ports must not leave the sweep incomplete: %v", err)
	}
	for _, r := range results[1:] {
		if r.Open || !r.Checked || !r.Filtered {
			t.Errorf("rejected port: want checked and filtered, got %+v", r)
		}
	}
	if s := SummarizeSweep(results); s.Undetermined != 0 || s.Unchecked != 0 {
		t.Errorf("rejected ports are determined: %+v", s)
	}
}

// EHOSTUNREACH is also what a failed ARP or a lost route gives: with no
// answering port, or one that stopped answering, the ports stay unknown.
func TestScanUnreachableStaysUnknownWithoutAnAnsweringPort(t *testing.T) {
	sc := &Scanner{DialTimeout: 50 * time.Millisecond, Concurrency: 8, Retries: 2}
	sc.dialFunc = func(context.Context, string) (net.Conn, error) { return nil, unreachable() }
	results, err := sc.Scan(context.Background(), "127.0.0.1", []int{1, 2})
	if err == nil || results[0].Checked || results[1].Checked {
		t.Errorf("an unreachable host proves nothing: err=%v %+v", err, results)
	}

	calls := 0
	sc = &Scanner{DialTimeout: 50 * time.Millisecond, Concurrency: 1, Retries: 2}
	sc.dialFunc = func(_ context.Context, addr string) (net.Conn, error) {
		if portOfAddr(addr) == 1 {
			if calls++; calls == 1 {
				return nil, refused()
			}
		}
		return nil, unreachable() // the route went away after the first answer
	}
	results, err = sc.Scan(context.Background(), "127.0.0.1", []int{1, 2, 3})
	if err == nil || results[1].Checked || results[2].Checked {
		t.Errorf("a host that stopped answering proves nothing: err=%v %+v", err, results)
	}
}

// infoServer answers every connection's first line with reply.
func infoServer(t *testing.T, reply string) string {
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
			go func() {
				defer c.Close()
				_, _ = bufio.NewReader(c).ReadString('\n')
				_, _ = c.Write([]byte(reply))
			}()
		}
	}()
	return ln.Addr().String()
}

// Valkey keeps redis_version at a frozen compatibility value (7.2.4).
func TestValkeyIsNotReportedAsOldRedis(t *testing.T) {
	probe := func(body string) *ServiceInfo {
		reply := "$" + strconv.Itoa(len(body)) + "\r\n" + body + "\r\n"
		return runPortProbe(context.Background(), infoServer(t, reply), portProbes[0], time.Second)
	}
	si := probe("# Server\r\nredis_version:7.2.4\r\nserver_name:valkey\r\nvalkey_version:8.0.1\r\nredis_mode:standalone\r\n")
	if si == nil || si.Product != "Valkey" || si.Version != "8.0.1" || si.Service != "redis" || !si.NoAuth {
		t.Errorf("Valkey: got %+v", si)
	}
	for _, cpe := range si.CPEs {
		if cpe == "cpe:/a:redis:redis" {
			t.Error("Valkey must not carry the Redis CPE")
		}
	}
	if si := probe("# Server\r\nredis_version:7.4.0\r\ndragonfly_version:df-v1.21.0\r\n"); si == nil || si.Product == "Redis" || len(si.CPEs) != 0 {
		t.Errorf("Dragonfly: got %+v", si)
	}
	if si := probe("# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\n"); si == nil || si.Product != "Redis" || si.Version != "7.2.4" {
		t.Errorf("real Redis: got %+v", si)
	}
}

// A route that drops for the sweep and its retry and then comes back answers
// the known port again: that says nothing about the ports it swallowed.
func TestScanTransientRouteDropDoesNotSettlePorts(t *testing.T) {
	ports := []int{1}
	for p := 100; p < 140; p++ {
		ports = append(ports, p)
	}
	var mu sync.Mutex
	calls := map[int]int{}
	sc := &Scanner{DialTimeout: 50 * time.Millisecond, Concurrency: 8, Retries: 1}
	sc.dialFunc = func(_ context.Context, addr string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		p := portOfAddr(addr)
		if calls[p]++; p != 1 && calls[p] <= 2 {
			return nil, unreachable()
		}
		return nil, refused()
	}
	results, err := sc.Scan(context.Background(), "127.0.0.1", ports)
	if err == nil {
		t.Error("ports the lost route swallowed are unknown: the scan is incomplete")
	}
	closed := 0
	for _, r := range results[1:] {
		if r.Filtered || r.Rejected {
			t.Errorf("port %d settled as filtered: %+v", r.Port, r)
		}
		if r.Checked {
			closed++
		}
	}
	if closed == 0 || closed == len(ports)-1 {
		t.Errorf("want a re-dialed sample to be closed and the rest unknown, got %d closed", closed)
	}
}
