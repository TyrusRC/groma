//go:build linux

package discovery

import (
	"context"
	"errors"
	"net"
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
