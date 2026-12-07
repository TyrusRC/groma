package discovery

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// startTLSServer serves one connection at a time on a loopback TLS
// listener; handle runs per accepted connection.
func startTLSServer(t *testing.T, handle func(net.Conn)) (addr string, port int) {
	t.Helper()
	cert := httptest.NewTLSServer(http.NotFoundHandler()).TLS.Certificates[0]
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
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
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	p := ln.Addr().(*net.TCPAddr).Port
	return ln.Addr().String(), p
}

func TestProbeTLSIdentifiesServerFirstGreeting(t *testing.T) {
	addr, port := startTLSServer(t, func(c net.Conn) {
		_, _ = c.Write([]byte("220 mail.example.com ESMTP Postfix\r\n"))
	})
	r := &PortResult{Port: port, Open: true, Checked: true}
	si := probeTLS(context.Background(), addr, r)
	if si == nil || si.Product != "Postfix" {
		t.Fatalf("a TLS mail greeting must be fingerprinted, not labelled https: %+v", si)
	}
}

func TestProbeTLSUnknownGreetingIsNotHTTPS(t *testing.T) {
	addr, port := startTLSServer(t, func(c net.Conn) {
		_, _ = c.Write([]byte("* OK custom imap ready\r\n"))
	})
	r := &PortResult{Port: port, Open: true, Checked: true}
	si := probeTLS(context.Background(), addr, r)
	if si == nil || si.Product == "https" {
		t.Fatalf("a non-HTTP TLS service must not be labelled https: %+v", si)
	}
}

func TestProbeTLSHTTPServerStillHTTPS(t *testing.T) {
	addr, port := startTLSServer(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		for {
			l, err := br.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"))
	})
	r := &PortResult{Port: port, Open: true, Checked: true}
	si := probeTLS(context.Background(), addr, r)
	if si == nil || si.Product != "https" {
		t.Fatalf("an HTTP-over-TLS server without a Server header should be https: %+v", si)
	}
}

func TestTLSPortLabelUsesWellKnownTLSNames(t *testing.T) {
	for port, want := range map[int]string{465: "smtps", 993: "imaps", 995: "pop3s", 54321: "tls"} {
		if got := tlsPortLabel(port, "tls"); got != want {
			t.Errorf("port %d: got %q, want %q", port, got, want)
		}
	}
}
