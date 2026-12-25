package cmd

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/discovery"
)

// serveSMTP runs a loopback SMTP server with STARTTLS that greets after
// delay. received counts the bytes clients have sent in cleartext.
func serveSMTP(t *testing.T, delay time.Duration) (port int, received *atomic.Int32) {
	t.Helper()
	received = new(atomic.Int32)
	ts := httptest.NewTLSServer(nil)
	config := &tls.Config{Certificates: ts.TLS.Certificates}
	ts.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				r := bufio.NewReader(c)
				time.Sleep(delay)
				for _, reply := range []string{"220 mail ready\r\n", "250 STARTTLS\r\n", "220 go\r\n"} {
					_, _ = io.WriteString(c, reply)
					if reply == "220 go\r\n" {
						break
					}
					line, err := r.ReadString('\n')
					received.Add(int32(len(line)))
					// Anything but SMTP (a ClientHello) is not answered.
					if err != nil || !strings.HasPrefix(line, "EHLO") && !strings.HasPrefix(line, "STARTTLS") {
						return
					}
				}
				_ = tls.Server(c, config).Handshake()
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, received
}

// hygieneSTARTTLS runs checkHygiene on an SMTP port and reports whether it
// got a TLS finding.
func hygieneSTARTTLS(t *testing.T, port int, raw []byte, safe bool) bool {
	t.Helper()
	oldTLS, oldSSH, oldSafe := scanTLSCheck, scanSSHAlgos, scanSafe
	scanTLSCheck, scanSSHAlgos, scanSafe = true, false, safe
	t.Cleanup(func() { scanTLSCheck, scanSSHAlgos, scanSafe = oldTLS, oldSSH, oldSafe })
	hd := &hostDiscovery{
		portResults:   []discovery.PortResult{{Port: port, Open: true, Raw: raw}},
		svcCandidates: []svcCandidate{{Port: port, Protocol: "tcp", Service: "smtp"}},
	}
	for _, f := range checkHygiene(context.Background(), "127.0.0.1", hd) {
		if f.Type == "tls-info" && f.Port == port {
			return true
		}
	}
	return false
}

// The wiring: a port that greeted in cleartext is upgraded and its
// certificate judged.
func TestCheckHygieneInspectsSTARTTLS(t *testing.T) {
	port, _ := serveSMTP(t, 0)
	if !hygieneSTARTTLS(t, port, []byte("220 mail ready\r\n"), false) {
		t.Fatal("no TLS finding after STARTTLS")
	}
}

// A greeting too late for the sweep leaves Raw empty.
func TestCheckHygieneSTARTTLSSlowGreeting(t *testing.T) {
	port, _ := serveSMTP(t, 300*time.Millisecond)
	if !hygieneSTARTTLS(t, port, nil, false) {
		t.Fatal("no TLS finding after STARTTLS")
	}
}

func TestCheckHygieneSafeSendsNoSTARTTLS(t *testing.T) {
	port, received := serveSMTP(t, 0)
	if hygieneSTARTTLS(t, port, []byte("220 mail ready\r\n"), true) {
		t.Error("TLS finding under --safe")
	}
	time.Sleep(100 * time.Millisecond)
	if n := received.Load(); n != 0 {
		t.Errorf("server received %d bytes under --safe", n)
	}
	if !slices.ContainsFunc(safeModeSkips, func(s string) bool { return strings.HasPrefix(s, "STARTTLS") }) {
		t.Error("STARTTLS missing from safeModeSkips")
	}
}

func TestCheckHygieneSTARTTLSTemporaryIsAGap(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "421 busy\r\n")
			c.Close()
		}
	}()
	var cov hostCoverage
	oldTLS, oldSSH := scanTLSCheck, scanSSHAlgos
	scanTLSCheck, scanSSHAlgos = true, false
	t.Cleanup(func() { scanTLSCheck, scanSSHAlgos = oldTLS, oldSSH })
	port := l.Addr().(*net.TCPAddr).Port
	checkHygiene(withCoverage(context.Background(), &cov), "127.0.0.1", &hostDiscovery{
		portResults:   []discovery.PortResult{{Port: port, Open: true, Raw: []byte("421 busy\r\n")}},
		svcCandidates: []svcCandidate{{Port: port, Protocol: "tcp", Service: "smtp"}},
	})
	if gaps := cov.list(); len(gaps) != 1 || gaps[0].Module != "tls-inspection" {
		t.Fatalf("gaps %+v", gaps)
	}
}
