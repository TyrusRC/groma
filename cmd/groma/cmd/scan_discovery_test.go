package cmd

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/discovery"
	"github.com/TyrusRC/groma/internal/targets"
)

// TestDiscoverNativeIPv6EndToEnd drives the real discovery phase against a
// [::1] listener given as a bracketed literal, the way an operator types
// it: target expansion, resolution check, connect scan, banner
// fingerprint, credential candidate and OS guess.
func TestDiscoverNativeIPv6EndToEnd(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"))
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	oldPorts, oldUDP, oldTimeout, oldType := scanPorts, scanUDP, scanTimeout, scanScanType
	defer func() { scanPorts, scanUDP, scanTimeout, scanScanType = oldPorts, oldUDP, oldTimeout, oldType }()
	scanPorts, scanUDP, scanTimeout, scanScanType = strconv.Itoa(port), false, 30*time.Second, "connect"

	hosts, err := targets.Expand([]string{"[::1]"})
	if err != nil || len(hosts) != 1 || hosts[0] != "::1" {
		t.Fatalf("expand: %v %v", hosts, err)
	}
	out, incomplete := discoverNative(context.Background(), hosts, newScanBudget())
	hd := out["::1"]
	if incomplete || hd == nil {
		t.Fatalf("incomplete=%v hd=%+v", incomplete, hd)
	}
	if len(hd.portResults) != 1 || !hd.portResults[0].Open {
		t.Fatalf("port results: %+v", hd.portResults)
	}
	var sawSSH bool
	for _, o := range hd.observations {
		sawSSH = sawSSH || (o.Product == "OpenSSH" && o.Version == "9.6p1")
	}
	if !sawSSH {
		t.Errorf("observations: %+v", hd.observations)
	}
	if len(hd.svcCandidates) != 1 || hd.svcCandidates[0].Service != "ssh" {
		t.Errorf("candidates: %+v", hd.svcCandidates)
	}
	if hd.osGuess == nil || hd.osGuess.Family != "Linux" || !strings.Contains(hd.osGuess.Name, "Ubuntu") {
		t.Errorf("os guess: %+v", hd.osGuess)
	}
	var osFinding *core.Finding
	for _, f := range hd.findings {
		if f.Type == "os-detected" {
			osFinding = f
		}
	}
	if osFinding == nil || osFinding.Severity != core.SeverityInfo || osFinding.Host != "::1" {
		t.Errorf("os-detected finding: %+v", osFinding)
	}
}

func TestAttachOSGuessUsesProbedProducts(t *testing.T) {
	hd := &hostDiscovery{
		portResults:  []discovery.PortResult{{Port: 80, Open: true, Checked: true}},
		observations: []checks.Observation{{Host: "10.0.0.1", Port: 80, Protocol: "tcp", Product: "Microsoft IIS"}},
	}
	attachOSGuess("10.0.0.1", hd)
	if hd.osGuess == nil || hd.osGuess.Family != "Windows" {
		t.Fatalf("guess: %+v", hd.osGuess)
	}
	if len(hd.findings) != 1 || hd.findings[0].Type != "os-detected" {
		t.Errorf("findings: %+v", hd.findings)
	}
}

func TestAttachOSGuessAddsNothingWithoutEvidence(t *testing.T) {
	hd := &hostDiscovery{portResults: []discovery.PortResult{{Port: 8081, Open: true, Checked: true}}}
	attachOSGuess("10.0.0.1", hd)
	if hd.osGuess != nil || len(hd.findings) != 0 {
		t.Errorf("no evidence must mean no guess: %+v %+v", hd.osGuess, hd.findings)
	}
}
