package discovery

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestFingerprintBannerVersionCapture(t *testing.T) {
	cases := []struct {
		banner, product, version string
	}{
		{"220 ProFTPD 1.3.5e Server (Debian) [::ffff:10.0.0.1]", "ProFTPD", "1.3.5e"},
		{"220 ProFTPD Server (Debian) [::ffff:10.0.0.1]", "ProFTPD", ""}, // must not capture "Server"
		{"220 mail.example.com ESMTP Exim 4.94.2 Mon, 01 Jan 2024", "Exim", "4.94.2"},
		{"220 mx ESMTP Sendmail 8.15.2/8.15.2; Mon, 1 Jan 2024", "Sendmail", "8.15.2"},
		{"220 FileZilla Server 1.7.3", "FileZilla Server", "1.7.3"},
		{"Server: Apache-Coyote/1.1", "Tomcat", ""},
		{"Server: Apache/2.4.41 (Ubuntu)", "Apache", "2.4.41"},
		{"Server: lighttpd/1.4.59", "lighttpd", "1.4.59"},
		{"Server: Jetty(9.4.43.v20210629)", "Jetty", "9.4.43"},
		{"* OK [CAPABILITY IMAP4rev1] Courier-IMAP ready.", "Courier", ""},
		{"* OK Cyrus IMAP 3.4.1 server ready", "Cyrus IMAP", "3.4.1"},
	}
	for _, c := range cases {
		si := FingerprintBanner(c.banner)
		if si == nil {
			t.Errorf("%q: not identified", c.banner)
			continue
		}
		if si.Product != c.product || si.Version != c.version {
			t.Errorf("%q: got %s %q, want %s %q", c.banner, si.Product, si.Version, c.product, c.version)
		}
	}
}

func mysqlGreeting(version string) []byte {
	body := append([]byte{0x0a}, []byte(version)...)
	body = append(body, 0x00, 0x01, 0x02, 0x03)
	n := len(body)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), 0x00}, body...)
}

func TestFingerprintRawMySQLAndMariaDB(t *testing.T) {
	if si := FingerprintRaw(mysqlGreeting("8.0.35-0ubuntu0.22.04.1")); si == nil || si.Product != "MySQL" || si.Version != "8.0.35" {
		t.Errorf("mysql: %+v", si)
	}
	if si := FingerprintRaw(mysqlGreeting("5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1")); si == nil || si.Product != "MariaDB" || si.Version != "10.6.12" {
		t.Errorf("mariadb: %+v", si)
	}
	if FingerprintRaw([]byte("SSH-2.0-OpenSSH_9.6\r\n")) != nil || FingerprintRaw(nil) != nil {
		t.Error("non-MySQL bytes must not be identified as MySQL")
	}
}

func TestTrimBannerDropsBinaryBytes(t *testing.T) {
	if got := trimBanner("SSH-2.0-OpenSSH_9.6\r\x00\x01"); got != "SSH-2.0-OpenSSH_9.6" {
		t.Errorf("got %q", got)
	}
}

// serve answers each connection with reply after reading one request.
func serve(t *testing.T, reply []byte) (addr string, port int) {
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
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 256)
				_, _ = c.Read(buf)
				_, _ = c.Write(reply)
			}()
		}
	}()
	return ln.Addr().String(), ln.Addr().(*net.TCPAddr).Port
}

func TestPortProbesIdentifyClientFirstServices(t *testing.T) {
	cases := []struct {
		name, product, version string
		wellKnown              int
		reply                  []byte
	}{
		{"redis with version", "Redis", "7.0.5", 6379, []byte("$40\r\n# Server\r\nredis_version:7.0.5\r\nos:Linux\r\n")},
		{"redis behind auth", "Redis", "", 6379, []byte("-NOAUTH Authentication required.\r\n")},
		{"memcached", "memcached", "1.6.9", 11211, []byte("VERSION 1.6.9\r\n")},
		{"postgres", "PostgreSQL", "", 5432, []byte("S")},
		{"rdp", "rdp", "", 3389, []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00}},
	}
	for _, c := range cases {
		addr, _ := serve(t, c.reply)
		// The real port is ephemeral; present it as the well-known one so
		// the port-guided probe is selected, dialing the real address.
		r := &PortResult{Port: c.wellKnown, Open: true, Checked: true}
		si := probeByPort(context.Background(), addr, r)
		if si == nil || si.Product != c.product || si.Version != c.version {
			t.Errorf("%s: got %+v, want %s %q", c.name, si, c.product, c.version)
		}
	}
}

func TestPortProbeRejectsWrongProtocolReply(t *testing.T) {
	addr, _ := serve(t, []byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	r := &PortResult{Port: 11211, Open: true, Checked: true}
	if si := probeByPort(context.Background(), addr, r); si != nil {
		t.Errorf("an HTTP reply on the memcached port must not be called memcached: %+v", si)
	}
}

func TestScanCapturesBinaryGreetingForFingerprint(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = c.Write(mysqlGreeting("8.0.35"))
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	sc := NewScanner()
	results, err := sc.Scan(context.Background(), "127.0.0.1", []int{port})
	if err != nil {
		t.Fatal(err)
	}
	si := results[0].Fingerprint()
	if si == nil || si.Product != "MySQL" || si.Version != "8.0.35" {
		t.Errorf("scan should fingerprint a MySQL greeting from the first bytes: %+v (banner %q)", si, results[0].Banner)
	}
}

func TestFingerprintRawMySQL555LogKeepsVersion(t *testing.T) {
	// Regression (found by FuzzFingerprintRaw): stripping MariaDB's "5.5.5-"
	// prefix blindly left MySQL 5.5.5 with an empty version.
	if si := FingerprintRaw(mysqlGreeting("5.5.5-log")); si == nil || si.Product != "MySQL" || si.Version != "5.5.5" {
		t.Errorf("got %+v", si)
	}
}

// TestClientFirstReplyIsNotABanner: Redis never greets, so the first line of
// its INFO reply (a RESP length prefix such as "$475") must not be recorded
// as the port's banner; the identification carries the product and version.
func TestClientFirstReplyIsNotABanner(t *testing.T) {
	info := "# Server\r\nredis_version:5.0.7\r\nos:Linux\r\n"
	addr, _ := serve(t, []byte("$475\r\n"+info))
	r := &PortResult{Port: 6379, Open: true, Checked: true}
	si := probeByPort(context.Background(), addr, r)
	if si == nil || si.Version != "5.0.7" || !si.NoAuth {
		t.Fatalf("redis not identified: %+v", si)
	}
	if r.Banner != "" {
		t.Errorf("a client-first reply became the banner: %q", r.Banner)
	}
}
