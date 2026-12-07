package discovery

import (
	"context"
	"net"
	"strings"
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
