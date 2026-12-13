//go:build linux

package discovery

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// TestScanSYNRecordsStackForOSGuess needs CAP_NET_RAW (root, or
// `unshare -Urn` with `ip link set lo up`); without it the test skips. The
// loopback SYN+ACK comes from this Linux kernel, so the guess must be Linux.
func TestScanSYNRecordsStackForOSGuess(t *testing.T) {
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

	sc := NewScanner()
	sc.Retries = 1
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	results, err := sc.ScanSYN(ctx, "127.0.0.1", []int{port})
	if errors.Is(err, ErrSYNUnavailable) {
		t.Skipf("raw sockets unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	st := results[0].Stack
	if !results[0].Open || st == nil {
		t.Fatalf("open port must keep its SYN+ACK stack through the confirming connect: %+v", results[0])
	}
	if st.InitialTTL() != 64 || !st.SACK || !st.Timestamps || st.WScale < 0 {
		t.Errorf("Linux echoes every option the probe offered: %+v", st)
	}
	if g := GuessOS(results, nil); g == nil || g.Family != "Linux" {
		t.Errorf("guess: %+v (stack %+v)", g, st)
	}
}
