package discovery

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// httpReplyServer answers any request with reply after delay, then either
// closes (HTTP/1.0 style) or keeps the connection open.
func httpReplyServer(t *testing.T, reply string, delay time.Duration, keepOpen bool) (string, int) {
	return listenFunc(t, func(c net.Conn) {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.TrimSpace(line) == "" {
				break
			}
		}
		time.Sleep(delay)
		_, _ = c.Write([]byte(reply))
		if keepOpen {
			time.Sleep(5 * time.Second)
		}
	})
}

// probeHTTPOn runs only the HTTP probe against a loopback port.
func probeHTTPOn(port int) *ServiceInfo {
	return probeHTTP(context.Background(), loopbackAddr(port), &PortResult{Port: port, Open: true})
}

// probeOne runs the full probe sequence (NULL, HTTP, TLS, ...) on a port.
func probeOne(t *testing.T, port int) *ServiceInfo {
	t.Helper()
	results := []PortResult{{Port: port, Open: true, Checked: true}}
	svc := ProbeResults(context.Background(), "127.0.0.1", results)
	return svc[port]
}

func TestProbeHTTPWithoutServerHeaderIsHTTP(t *testing.T) {
	_, port := httpReplyServer(t, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head><title>  Router\n Login </title></head></html>", 0, false)
	si := probeHTTPOn(port)
	if si == nil || si.Service != "http" {
		t.Fatalf("a header-less HTTP server is still http: %+v", si)
	}
	if si.HTTPTitle != "Router Login" || si.HTTPServer != "" {
		t.Errorf("title/server = %q/%q", si.HTTPTitle, si.HTTPServer)
	}
}

func TestProbeHTTPRecordsSanitizedWebDetails(t *testing.T) {
	reply := "HTTP/1.1 302 Found\r\nServer: Acme\x1b[31mWeb/1.0\r\n" +
		"Location: https://login.example.com:8443/sso?session=SECRET\r\n\r\n" +
		"<title>" + strings.Repeat("x", 300) + "</title>"
	_, port := httpReplyServer(t, reply, 0, false)
	si := probeHTTPOn(port)
	if si == nil || si.Service != "http" {
		t.Fatalf("got %+v", si)
	}
	if strings.ContainsRune(si.HTTPServer, 0x1b) {
		t.Errorf("control characters must be stripped: %q", si.HTTPServer)
	}
	if len([]rune(si.HTTPTitle)) > maxWebDetail {
		t.Errorf("title not capped: %d runes", len([]rune(si.HTTPTitle)))
	}
	if si.RedirectHost != "login.example.com:8443" {
		t.Errorf("redirect host = %q (paths and query strings must not be kept)", si.RedirectHost)
	}
}

func TestProbeHTTPProxyErrorPagesAreStillHTTP(t *testing.T) {
	for _, reply := range []string{
		"HTTP/1.1 400 Bad Request\r\nServer: cloudflare\r\n\r\n<title>400 Bad Request</title>",
		"HTTP/1.1 403 Forbidden\r\n\r\n",
		"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
	} {
		_, port := httpReplyServer(t, reply, 0, false)
		if si := probeHTTPOn(port); si == nil || si.Service != "http" {
			t.Errorf("%q: want service http, got %+v", strings.SplitN(reply, "\r\n", 2)[0], si)
		}
	}
}

func TestProbeHTTPSlowResponder(t *testing.T) {
	// Slower than the NULL probe's banner wait, within the HTTP timeout.
	_, port := httpReplyServer(t, "HTTP/1.0 200 OK\r\nServer: slowpoke\r\n\r\n", 2500*time.Millisecond, false)
	if si := probeOne(t, port); si == nil || si.Service != "http" || si.HTTPServer != "slowpoke" {
		t.Fatalf("a slow web server must still be identified: %+v", si)
	}
}

func TestProbeHTTPKeepAliveBodyReadIsBounded(t *testing.T) {
	_, port := httpReplyServer(t, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n<p>no title yet", 0, true)
	start := time.Now()
	si := probeHTTPOn(port)
	if si == nil || si.Service != "http" {
		t.Fatalf("got %+v", si)
	}
	if el := time.Since(start); el > probeBodyWait+time.Second {
		t.Errorf("an open keep-alive connection cost %v", el)
	}
}

func tlsTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	return srv.TLS.Certificates[0]
}

func TestProbeTLSRequiringSNIIsStillTLS(t *testing.T) {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{tlsTestCert(t)},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName == "" {
				return nil, errors.New("SNI required")
			}
			return nil, nil
		},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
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
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				_ = c.(*tls.Conn).Handshake()
				buf := make([]byte, 512)
				_, _ = c.Read(buf)
			}()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	si := probeOne(t, port)
	if si == nil || !si.TLS || !strings.Contains(si.Note, "SNI") {
		t.Fatalf("a TLS server refusing a handshake without SNI is still TLS: %+v", si)
	}
}

func TestProbeTLSHTTP2OnlyViaALPN(t *testing.T) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsTestCert(t)},
		NextProtos:   []string{"h2"},
	})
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
				tc := c.(*tls.Conn)
				_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
				if tc.Handshake() != nil {
					return
				}
				// An h2-only server drops anything that is not HTTP/2.
				buf := make([]byte, 512)
				_, _ = tc.Read(buf)
			}()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	r := &PortResult{Port: port, Open: true}
	si := probeTLS(context.Background(), loopbackAddr(port), r)
	if si == nil || si.Service != "https" || !strings.Contains(si.Note, "HTTP/2") {
		t.Fatalf("an h2-only server is https: %+v", si)
	}
}

func TestProbeHTTPLeavesTLSPortToTLSProbe(t *testing.T) {
	// A Go HTTPS server answers a cleartext request with a 400 "Client sent
	// an HTTP request to an HTTPS server": that port is https, not http.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "tls-only")
	}))
	t.Cleanup(srv.Close)
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	r := &PortResult{Port: 1, Open: true}
	if si := probeHTTP(context.Background(), "127.0.0.1:"+portStr, r); si != nil {
		t.Fatalf("plain HTTP to a TLS port must not be called http: %+v", si)
	}
	if r.Banner != "" {
		t.Errorf("banner must stay unset: %q", r.Banner)
	}
}

func TestProbeResultsDetailedReportsUnreachablePorts(t *testing.T) {
	port := freeLoopbackPort(t)
	_, okPort := listenFunc(t, func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n")) })
	ctx := WithResilience(context.Background(), testResilience(nil))
	results := []PortResult{{Port: port, Open: true, Checked: true}, {Port: okPort, Open: true, Checked: true}}
	_, unreachable := ProbeResultsDetailed(ctx, "127.0.0.1", results, nil)
	err, ok := unreachable[port]
	if !ok {
		t.Fatalf("a known-open port no probe could connect to must be reported: %v", unreachable)
	}
	if reason, attempts := FailureReason(err); reason != "connection refused" || attempts != 3 {
		t.Errorf("reason %q after %d attempt(s)", reason, attempts)
	}
	if _, bad := unreachable[okPort]; bad {
		t.Error("a reachable port is not a gap")
	}
}
