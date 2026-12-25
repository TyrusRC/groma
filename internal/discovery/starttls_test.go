package discovery

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// serveLines runs a loopback server that greets, answers each command line
// with the next reply, then (if cert) does a TLS handshake.
func serveLines(t *testing.T, greeting string, replies []string, cert bool) int {
	t.Helper()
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
				_, _ = io.WriteString(c, greeting)
				r := bufio.NewReader(c)
				for _, reply := range replies {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					// Nothing that names a sender or a credential.
					if up := strings.ToUpper(line); strings.HasPrefix(up, "MAIL") || strings.HasPrefix(up, "USER") {
						t.Errorf("unexpected command %q", line)
					}
					_, _ = io.WriteString(c, reply)
				}
				if cert {
					_ = tls.Server(c, config).Handshake()
				}
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	n, _ := strconv.Atoi(port)
	return n
}

func TestInspectSTARTTLS(t *testing.T) {
	cases := map[string]struct {
		greeting string
		replies  []string
	}{
		"smtp": {"220-mail\r\n220 ready\r\n", []string{"250-mail\r\n250 STARTTLS\r\n", "220 go\r\n"}},
		"imap": {"* OK ready\r\n", []string{"a1 OK go\r\n"}},
		"pop3": {"+OK ready\r\n", []string{"+OK go\r\n"}},
		"ftp":  {"220 ready\r\n", []string{"234 go\r\n"}},
	}
	for protocol, c := range cases {
		t.Run(protocol, func(t *testing.T) {
			port := serveLines(t, c.greeting, c.replies, true)
			ws, err := InspectSTARTTLS(context.Background(), "127.0.0.1", port, protocol, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			codes := map[string]bool{}
			for _, w := range ws {
				codes[w.Code] = true
				if !strings.HasPrefix(w.Detail, "after "+strings.ToUpper(protocol)+" STARTTLS: ") {
					t.Errorf("detail %q", w.Detail)
				}
			}
			if !codes["tls-info"] {
				t.Errorf("codes %v", codes)
			}
		})
	}
}

func TestInspectSTARTTLSNotOffered(t *testing.T) {
	port := serveLines(t, "220 ready\r\n", []string{"250 mail\r\n", "502 no\r\n"}, false)
	ws, err := InspectSTARTTLS(context.Background(), "127.0.0.1", port, "smtp", 2*time.Second)
	if err != nil || len(ws) != 0 {
		t.Fatalf("ws %v err %v", ws, err)
	}
}

// serveRDP answers each connection request: it selects the offered protocol
// when allowed, and refuses otherwise.
func serveRDP(t *testing.T, allowed map[byte]bool) int {
	t.Helper()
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
				req := make([]byte, 19)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				kind, value := byte(0x03), byte(5) // HYBRID_REQUIRED_BY_SERVER
				if allowed[req[15]] {
					kind, value = 0x02, req[15]
				}
				_, _ = c.Write([]byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, kind, 0, 8, 0, value, 0, 0, 0})
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	n, _ := strconv.Atoi(port)
	return n
}

func TestInspectRDP(t *testing.T) {
	for name, c := range map[string]struct {
		allowed map[byte]bool
		want    int
	}{
		"nla enforced": {nil, 0},
		"tls only":     {map[byte]bool{rdpProtocolSSL: true}, 1},
		"legacy too":   {map[byte]bool{rdpProtocolSSL: true, rdpProtocolRDP: true}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			ws, err := InspectRDP(context.Background(), "127.0.0.1", serveRDP(t, c.allowed), 2*time.Second)
			if err != nil || len(ws) != c.want {
				t.Fatalf("ws %v err %v", ws, err)
			}
		})
	}
}

func TestWeakHostKey(t *testing.T) {
	ws := weakSSHAlgorithms(22, &SSHAlgos{HostKey: []string{"ssh-ed25519", "rsa-sha2-512", "ssh-rsa"}})
	if len(ws) != 1 || ws[0].Code != "ssh-weak-hostkey" || strings.Contains(ws[0].Detail, "rsa-sha2") {
		t.Fatalf("%v", ws)
	}
}
