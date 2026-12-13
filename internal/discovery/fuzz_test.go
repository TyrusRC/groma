package discovery

import (
	"net/netip"
	"strings"
	"testing"
)

func FuzzParseIPv4TCP(f *testing.F) {
	src := netip.MustParseAddr("192.0.2.7")
	f.Add(rawReply(src, 22, 61000, 1, tcpFlagSYN|tcpFlagACK))
	f.Add(rawReply(src, 80, 61000, 1, tcpFlagRST))
	f.Add([]byte{0x4f, 0, 0, 0, 0, 0, 0, 0, 0, 6}) // IHL 60, truncated
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, pkt []byte) {
		r, ok := parseIPv4TCP(pkt)
		if ok && r.open && r.closed {
			t.Fatalf("a reply cannot be both open and closed: %+v", r)
		}
	})
}

func FuzzParseKexInit(f *testing.F) {
	f.Add(buildKexInitPayload("curve25519-sha256,diffie-hellman-group1-sha1", "ssh-ed25519", "aes128-ctr", "hmac-sha2-256"))
	f.Add([]byte{msgKexInit})
	f.Add(append([]byte{msgKexInit}, make([]byte, 16)...))
	f.Add(append(append([]byte{msgKexInit}, make([]byte, 16)...), 0xff, 0xff, 0xff, 0xff))
	f.Fuzz(func(t *testing.T, payload []byte) {
		a, err := parseKexInit(payload)
		if err == nil && a == nil {
			t.Fatal("nil algorithms without an error")
		}
		if a != nil {
			_ = weakSSHAlgorithms(22, a)
		}
	})
}

func FuzzFingerprintRaw(f *testing.F) {
	f.Add(mysqlGreeting("8.0.35-0ubuntu0.22.04.1"))
	f.Add(mysqlGreeting("5.5.5-10.6.12-MariaDB"))
	f.Add([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
	f.Add([]byte{0, 0, 0, 0, 0x0a, 0, 0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		si := FingerprintRaw(raw)
		if si == nil {
			return
		}
		if si.Service != "mysql" || si.Version == "" {
			t.Fatalf("identified greeting must be mysql with a version: %+v", si)
		}
		if strings.ContainsFunc(si.Version, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
			t.Fatalf("version carries non-printable bytes: %q", si.Version)
		}
	})
}
