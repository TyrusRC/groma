package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

func TestServiceRulesIdentifyNewBanners(t *testing.T) {
	cases := []struct{ banner, product, version string }{
		{"SSH-2.0-OpenSSH_for_Windows_8.1", "OpenSSH", "8.1"},
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3", "OpenSSH", "9.6p1"},
		{"SSH-2.0-APACHE-SSHD-2.9.2", "Apache MINA SSHD", "2.9.2"},
		{"220 Wing FTP Server v7.4.3 ready", "Wing FTP Server", "7.4.3"},
		{"220 mx.example ESMTP hMailServer", "hMailServer", ""},
		{"+OK Kerio Connect 10.0.2 POP3 server ready", "Kerio Connect", "10.0.2"},
		{"( success ( 2 2 ( ) ( edit-pipeline ) ) ) ", "Subversion", ""},
		{"Server: MiniServ/2.105", "MiniServ", "2.105"},
		{"Server: CUPS/2.4 IPP/2.1", "CUPS", "2.4"},
		{"Server: NetData Embedded HTTP Server v1.44.0", "Netdata", "1.44.0"},
		{"Server: WildFly/26.1.0", "WildFly", "26.1.0"},
		{"Server: cisco-IOS", "Cisco IOS HTTP server", ""},
		{"Title: pve1 - Proxmox Virtual Environment", "Proxmox VE", ""},
		{"Title: pfSense - Login", "pfSense", ""},
		{"Title: RouterOS router configuration page", "MikroTik RouterOS", ""},
	}
	for _, c := range cases {
		si := FingerprintBanner(c.banner)
		if si == nil || si.Product != c.product || si.Version != c.version {
			t.Errorf("%q = %+v, want %s %s", c.banner, si, c.product, c.version)
		}
	}
	for _, banner := range []string{"Title: My blog about Grafana", "Title: Welcome to nginx!", "220 hello"} {
		if si := FingerprintBanner(banner); si != nil {
			t.Errorf("%q must not be identified, got %+v", banner, si)
		}
	}
}

func TestFingerprintTitleKeepsVersionedHeader(t *testing.T) {
	versioned := &ServiceInfo{Product: "nginx", Version: "1.24.0"}
	if got := fingerprintTitle(versioned, "Grafana"); got != versioned {
		t.Errorf("versioned header replaced by %+v", got)
	}
	if got := fingerprintTitle(&ServiceInfo{Product: "nginx"}, "Grafana"); got.Product != "Grafana" {
		t.Errorf("got %+v, want Grafana", got)
	}
}

// replyServer answers every connection's first payload with reply.
func replyServer(t *testing.T, reply []byte) string {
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
				buf := make([]byte, 4096)
				if _, err := c.Read(buf); err == nil {
					_, _ = c.Write(reply)
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestNewClientFirstProbes(t *testing.T) {
	mssql := []byte{0x04, 0x01, 0x00, 0x1a, 0, 0, 1, 0, 0x00, 0x00, 0x06, 0x00, 0x06, 0xff, 15, 0, 0x07, 0xd0, 0, 0}
	ldap := ber(0x30, ber(0x02, []byte{1}), ber(0x64, ber(0x04), ber(0x30,
		ber(0x30, ber(0x04, []byte("objectClass")), ber(0x31, ber(0x04, []byte("OpenLDAProotDSE")))))))
	ds389 := ber(0x30, ber(0x02, []byte{1}), ber(0x64, ber(0x04), ber(0x30,
		ber(0x30, ber(0x04, []byte("vendorName")), ber(0x31, ber(0x04, []byte("389-Directory")))),
		ber(0x30, ber(0x04, []byte("vendorVersion")), ber(0x31, ber(0x04, []byte("389-Directory/2.4.5 B1")))))))
	pptp := make([]byte, 156)
	copy(pptp[4:], pptpCookie)
	binary.BigEndian.PutUint16(pptp[8:], 2)
	copy(pptp[92:], "linux")

	cases := []struct {
		port             int
		reply            []byte
		product, version string
	}{
		{1433, mssql, "Microsoft SQL Server", "15.0.2000"},
		{389, ldap, "OpenLDAP", ""},
		{389, ds389, "389 Directory Server", "2.4.5"},
		{9042, []byte{0x84, 0, 0, 0, 0x06, 0, 0, 0, 2, 0, 0}, "Cassandra", ""},
		{1883, []byte{0x20, 0x02, 0x00, 0x05}, "mqtt", ""},
		{8009, []byte{'A', 'B', 0, 1, 9}, "ajp", ""},
		{1099, []byte{0x4e, 0, 4, 'h', 'o', 's', 't', 0, 0, 1, 2}, "Java RMI", ""},
		{9092, []byte{0, 0, 0, 10, 'g', 'r', 'm', 'a', 0, 0, 0, 0, 0, 0}, "Apache Kafka", ""},
		{1723, pptp, "PPTP", ""},
	}
	for _, c := range cases {
		var probe portProbe
		for _, p := range portProbes {
			if p.port == c.port {
				probe = p
			}
		}
		si := runPortProbe(context.Background(), replyServer(t, c.reply), probe, probeTimeout)
		if si == nil || si.Product != c.product || si.Version != c.version {
			t.Errorf("port %d: got %+v, want %s %s", c.port, si, c.product, c.version)
		}
		// Truncated and hostile replies must not identify or panic.
		for n := range c.reply {
			probe.identify(c.reply[:n])
		}
		if got := probe.identify([]byte(strings.Repeat("\xff", 64))); got != nil {
			t.Errorf("port %d identified garbage: %+v", c.port, got)
		}
	}
}

func TestOpenWireGreeting(t *testing.T) {
	raw := []byte("\x00\x00\x00\xf0\x01ActiveMQ\x00\x00\x00\x0c\x01ProviderVersion\x09\x00\x065.18.3")
	si := FingerprintRaw(raw)
	if si == nil || si.Product != "ActiveMQ" || si.Version != "5.18.3" {
		t.Fatalf("got %+v", si)
	}
}

func TestTitlesThatOnlyMentionAProduct(t *testing.T) {
	for _, title := range []string{
		"phpMyAdmin tutorial - My Blog", "How to harden VMware ESXi - Wiki", "Replacing the iDRAC battery - KB",
		"FortiGate admin guide", "Apache ActiveMQ documentation", "Server: nginx/1.2.3",
	} {
		if got := fingerprintTitle(nil, title); got != nil {
			t.Errorf("title %q identified as %+v", title, got)
		}
	}
	for _, title := range []string{"phpMyAdmin", "FortiGate", "srv1 - iDRAC9 - Login", "Apache ActiveMQ", "BIG-IP\u00ae- Redirect"} {
		if fingerprintTitle(nil, title) == nil {
			t.Errorf("title %q not identified", title)
		}
	}
}

func TestMiniServNamesNeitherWebminNorUsermin(t *testing.T) {
	si := FingerprintBanner("Server: MiniServ/1.820")
	if si == nil || si.Product != "MiniServ" || len(si.CPEs) != 0 {
		t.Fatalf("got %+v, want MiniServ with no CPE", si)
	}
}

func TestIDRACTitleGeneration(t *testing.T) {
	for title, cpe := range map[string]string{
		"iDRAC7 - Login":        "cpe:/o:dell:idrac7_firmware",
		"srv1 - iDRAC8 - Login": "cpe:/o:dell:idrac8_firmware",
		"iDRAC9":                "cpe:/o:dell:idrac9_firmware",
		"iDRAC":                 "",
		"iDRAC6 - Login":        "",
	} {
		si := fingerprintTitle(nil, title)
		if si == nil {
			t.Errorf("title %q not identified", title)
			continue
		}
		if got := strings.Join(si.CPEs, " "); got != cpe {
			t.Errorf("title %q: CPE %q, want %q", title, got, cpe)
		}
	}
}
