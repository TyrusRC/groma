package cmd

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/discovery"
)

// The wiring: a port that greeted in cleartext is upgraded and its
// certificate judged.
func TestCheckHygieneInspectsSTARTTLS(t *testing.T) {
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
				for _, reply := range []string{"220 mail ready\r\n", "250 STARTTLS\r\n", "220 go\r\n"} {
					_, _ = io.WriteString(c, reply)
					if reply == "220 go\r\n" {
						break
					}
					if _, err := r.ReadString('\n'); err != nil {
						return
					}
				}
				_ = tls.Server(c, config).Handshake()
			}()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port

	oldTLS, oldSSH := scanTLSCheck, scanSSHAlgos
	scanTLSCheck, scanSSHAlgos = true, false
	t.Cleanup(func() { scanTLSCheck, scanSSHAlgos = oldTLS, oldSSH })
	hd := &hostDiscovery{
		portResults:   []discovery.PortResult{{Port: port, Open: true, Raw: []byte("220 mail ready\r\n")}},
		svcCandidates: []svcCandidate{{Port: port, Protocol: "tcp", Service: "smtp"}},
	}
	for _, f := range checkHygiene(context.Background(), "127.0.0.1", hd) {
		if f.Type == "tls-info" && f.Port == port {
			return
		}
	}
	t.Fatal("no TLS finding after STARTTLS")
}
