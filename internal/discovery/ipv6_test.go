package discovery

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"
)

// listenIPv6Loopback listens on [::1]:0, or skips when the host has no
// IPv6 loopback (some containers and CI runners).
func listenIPv6Loopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func acceptLoop(ln net.Listener, handle func(net.Conn)) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
}

func TestScanIPv6Loopback(t *testing.T) {
	ln := listenIPv6Loopback(t)
	acceptLoop(ln, func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")) })
	port := ln.Addr().(*net.TCPAddr).Port

	results, err := NewScanner().Scan(context.Background(), "::1", []int{port})
	if err != nil {
		t.Fatal(err)
	}
	if !results[0].Open || !strings.HasPrefix(results[0].Banner, "SSH-2.0-OpenSSH_9.6p1") {
		t.Fatalf("got %+v", results[0])
	}
	if si := results[0].Fingerprint(); si == nil || si.Product != "OpenSSH" {
		t.Errorf("fingerprint over IPv6: %+v", si)
	}
}

// resolvesToIPv6 reports whether name resolves (as the dialer sees it) to
// at least one IPv6 address, and whether it also has an IPv4 one.
func resolvesToIPv6(name string) (v6, v4 bool) {
	addrs, err := net.DefaultResolver.LookupIPAddr(context.Background(), name)
	if err != nil {
		return false, false
	}
	for _, a := range addrs {
		if a.IP.To4() == nil {
			v6 = true
		} else {
			v4 = true
		}
	}
	return v6, v4
}

// scanNamedIPv6Listener scans name against a listener on [::1] only.
func scanNamedIPv6Listener(t *testing.T, name string) {
	t.Helper()
	ln := listenIPv6Loopback(t)
	acceptLoop(ln, func(c net.Conn) { _, _ = c.Write([]byte("220 (vsFTPd 3.0.5)\r\n")) })
	port := ln.Addr().(*net.TCPAddr).Port

	results, err := NewScanner().Scan(context.Background(), name, []int{port})
	if err != nil {
		t.Fatal(err)
	}
	if !results[0].Open || results[0].Banner != "220 (vsFTPd 3.0.5)" {
		t.Errorf("%s: got %+v", name, results[0])
	}
}

// A name that resolves only to IPv6 is scanned over IPv6.
func TestScanIPv6OnlyHostname(t *testing.T) {
	for _, name := range []string{"ip6-localhost", "ip6-loopback", "localhost6"} {
		if v6, v4 := resolvesToIPv6(name); v6 && !v4 {
			scanNamedIPv6Listener(t, name)
			return
		}
	}
	t.Skip("no IPv6-only loopback name in this resolver")
}

// A dual-stack name must reach a service that listens on IPv6 only: the
// dialer falls through the refused IPv4 address to the IPv6 one.
func TestScanDualStackHostnameReachesIPv6OnlyListener(t *testing.T) {
	if v6, v4 := resolvesToIPv6("localhost"); !v6 || !v4 {
		t.Skip("localhost is not dual-stack in this resolver")
	}
	scanNamedIPv6Listener(t, "localhost")
}

func TestProbeHTTPBracketsIPv6HostHeader(t *testing.T) {
	ln := listenIPv6Loopback(t)
	hostHeader := make(chan string, 1)
	acceptLoop(ln, func(c net.Conn) {
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		br := bufio.NewReader(c)
		for {
			l, err := br.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
			if strings.HasPrefix(l, "Host:") {
				hostHeader <- strings.TrimSpace(l)
			}
		}
		_, _ = c.Write([]byte("HTTP/1.0 200 OK\r\nServer: nginx/1.24.0\r\n\r\n"))
	})
	port := ln.Addr().(*net.TCPAddr).Port

	r := &PortResult{Port: port, Open: true, Checked: true}
	si := probePort(context.Background(), "::1", r)
	if si == nil || si.Product != "nginx" || si.Version != "1.24.0" {
		t.Fatalf("got %+v", si)
	}
	select {
	case h := <-hostHeader:
		if h != "Host: [::1]" {
			t.Errorf("Host header %q, want an RFC 7230 bracketed literal", h)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no request seen")
	}
}

func TestHTTPProbeRequestHost(t *testing.T) {
	for host, want := range map[string]string{
		"10.0.0.1":     "Host: 10.0.0.1\r\n",
		"example.com":  "Host: example.com\r\n",
		"2001:db8::1":  "Host: [2001:db8::1]\r\n",
		"fe80::1%eth0": "Host: [fe80::1]\r\n",
	} {
		if req := httpProbeRequest(host); !strings.Contains(req, want) {
			t.Errorf("%s: %q", host, req)
		}
	}
}

func TestInspectTLSOverIPv6(t *testing.T) {
	now := time.Now()
	_, tlsCert, _ := makeCert(t, "v6.local", now.AddDate(0, 0, -1), now.AddDate(1, 0, 0), nil, nil)
	ln := listenIPv6Loopback(t)
	tl := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	acceptLoop(tl, func(c net.Conn) { _ = c.(*tls.Conn).Handshake() })
	port := ln.Addr().(*net.TCPAddr).Port

	got := codes(InspectTLS(context.Background(), "::1", port, 3*time.Second))
	if !got["tls-info"] || !got["tls-cert-self-signed"] {
		t.Errorf("got %v", got)
	}
}
