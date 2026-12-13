package discovery

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestFingerprintBannerSetsCanonicalService(t *testing.T) {
	cases := map[string]string{
		"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1":        "ssh",
		"SSH-2.0-dropbear_2022.83":                       "ssh",
		"220 ProFTPD 1.3.5e Server (Debian)":             "ftp",
		"220 (vsFTPd 3.0.3)":                             "ftp",
		"220 mail.example.com ESMTP Postfix":             "smtp",
		"+OK Dovecot ready.":                             "pop3",
		"* OK [CAPABILITY IMAP4rev1] Dovecot ready.":     "imap",
		"* OK [CAPABILITY IMAP4rev1] Courier-IMAP ready": "imap",
		"Server: nginx/1.18.0":                           "http",
		"Server: Apache-Coyote/1.1":                      "tomcat",
	}
	for banner, want := range cases {
		si := FingerprintBanner(banner)
		if si == nil || si.Service != want {
			t.Errorf("%q: got %+v, want service %q", banner, si, want)
		}
	}
	if si := FingerprintRaw(mysqlGreeting("5.5.5-10.6.12-MariaDB")); si == nil || si.Service != "mysql" {
		t.Errorf("MariaDB greeting must map to the mysql checker: %+v", si)
	}
}

func TestServiceFromBannerRecognisesUnnamedImplementations(t *testing.T) {
	cases := map[string]string{
		"SSH-2.0-libssh_0.9.6":         "ssh",
		"220 my.host FTP server ready": "ftp",
		"220 mx.example.com ESMTP":     "smtp",
		"+OK POP3 ready":               "pop3",
		"* OK IMAP4rev1 ready":         "imap",
		"HTTP/1.1 400 Bad Request":     "http",
		"random garbage":               "",
	}
	for banner, want := range cases {
		if got := ServiceFromBanner(banner); got != want {
			t.Errorf("%q: got %q, want %q", banner, got, want)
		}
	}
}

func TestFingerprintBannerVersionIsSanitized(t *testing.T) {
	// Banners reaching FingerprintBanner are normally trimmed already; the
	// version is sanitized again as defence in depth.
	si := FingerprintBanner("Server: nginx/1.18.0\x1b[31m")
	if si == nil || strings.ContainsRune(si.Version, 0x1b) {
		t.Fatalf("version must not carry escape sequences: %+v", si)
	}
}

// listenFunc serves every connection with handle on a loopback listener.
func listenFunc(t *testing.T, handle func(net.Conn)) (addr string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
	return ln.Addr().String(), ln.Addr().(*net.TCPAddr).Port
}

// clientFirstServer answers only a request that starts with trigger, and
// otherwise closes — like a real client-first service on an odd port.
func clientFirstServer(t *testing.T, trigger, reply []byte) (string, int) {
	return listenFunc(t, func(c net.Conn) {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		if bytes.HasPrefix(buf[:n], trigger) {
			_, _ = c.Write(reply)
		}
	})
}

func TestProbePortFindsClientFirstServicesOnNonDefaultPorts(t *testing.T) {
	cases := []struct {
		name, product, service string
		trigger, reply         []byte
	}{
		{"redis on an odd port", "Redis", "redis", []byte("INFO"), []byte("$20\r\nredis_version:7.2.4\r\n")},
		{"postgres on an odd port", "PostgreSQL", "postgres", []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2}, []byte("N")},
	}
	for _, c := range cases {
		addr, port := clientFirstServer(t, c.trigger, c.reply)
		r := &PortResult{Port: port, Open: true, Checked: true}
		si := probePort(context.Background(), hostFromAddr(addr), r)
		if si == nil || si.Product != c.product || si.Service != c.service {
			t.Errorf("%s: got %+v", c.name, si)
		}
	}
}

func TestProbeNullBoundsALineWithoutNewline(t *testing.T) {
	addr, port := listenFunc(t, func(c net.Conn) {
		chunk := bytes.Repeat([]byte("A"), 4096)
		for i := 0; i < 1024; i++ { // 4 MiB, no newline
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	})
	r := &PortResult{Port: port, Open: true, Checked: true}
	_ = probeNull(context.Background(), addr, r)
	if len(r.Banner) > 256 {
		t.Errorf("banner must stay bounded, got %d bytes", len(r.Banner))
	}
}

func TestProbeHTTPStripsEscapesFromServerHeader(t *testing.T) {
	addr, port := listenFunc(t, func(c net.Conn) {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 512)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("HTTP/1.0 200 OK\r\nServer: evil\x1b]0;owned\x07\x1b[2J/1.0\r\n\r\n"))
	})
	r := &PortResult{Port: port, Open: true, Checked: true}
	si := probeHTTP(context.Background(), addr, r)
	if si == nil {
		t.Fatal("expected an HTTP identification")
	}
	for _, s := range []string{si.Product, si.Version, r.Banner} {
		if strings.ContainsAny(s, "\x1b\x07") {
			t.Errorf("control characters leaked: %q", s)
		}
	}
	if si.Service != "http" {
		t.Errorf("service: got %q", si.Service)
	}
}

func TestProbeHTTPWithoutServerHeaderIsStillHTTP(t *testing.T) {
	addr, port := listenFunc(t, func(c net.Conn) {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 512)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"))
	})
	si := probeHTTP(context.Background(), addr, &PortResult{Port: port, Open: true})
	if si == nil || si.Service != "http" {
		t.Errorf("got %+v", si)
	}
}
