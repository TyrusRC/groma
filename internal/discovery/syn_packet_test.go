package discovery

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestBuildSYNHasValidChecksumAndFields(t *testing.T) {
	src, dst := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.7")
	seg := buildSYN(src, dst, 41000, 443, 0xdeadbeef)
	if len(seg) != 40 || seg[12]>>4 != 10 || seg[13] != tcpFlagSYN {
		t.Fatalf("bad header: % x", seg)
	}
	if binary.BigEndian.Uint16(seg[0:]) != 41000 || binary.BigEndian.Uint16(seg[2:]) != 443 || binary.BigEndian.Uint32(seg[4:]) != 0xdeadbeef {
		t.Errorf("ports/seq not encoded: % x", seg)
	}
	// Summing a segment that includes its own checksum must give zero.
	if got := tcpChecksum(src, dst, seg); got != 0 {
		t.Errorf("checksum does not verify: residual %#04x", got)
	}
	seg[5] ^= 0xff
	if tcpChecksum(src, dst, seg) == 0 {
		t.Error("a corrupted segment must fail the checksum")
	}
}

func TestSYNCookieIsStablePerTargetAndSecret(t *testing.T) {
	a := netip.MustParseAddr("10.0.0.1")
	s1, s2 := []byte("secret-one-0000"), []byte("secret-two-0000")
	if synCookie(s1, a, 80) != synCookie(s1, a, 80) {
		t.Error("cookie must be deterministic")
	}
	if synCookie(s1, a, 80) == synCookie(s1, a, 81) || synCookie(s1, a, 80) == synCookie(s2, a, 80) {
		t.Error("cookie must differ by port and by secret")
	}
}

func ipv4TCP(srcIP [4]byte, srcPort, dstPort uint16, ack uint32, flags byte) []byte {
	p := make([]byte, 40)
	p[0] = 0x45
	p[9] = 6
	copy(p[12:16], srcIP[:])
	binary.BigEndian.PutUint16(p[20:], srcPort)
	binary.BigEndian.PutUint16(p[22:], dstPort)
	binary.BigEndian.PutUint32(p[28:], ack)
	p[33] = flags
	return p
}

func TestParseIPv4TCPClassifiesReplies(t *testing.T) {
	ip := [4]byte{198, 51, 100, 7}
	open, ok := parseIPv4TCP(ipv4TCP(ip, 443, 41000, 7, tcpFlagSYN|tcpFlagACK))
	if !ok || !open.open || open.closed || open.srcPort != 443 || open.dstPort != 41000 || open.ack != 7 {
		t.Errorf("syn-ack: %+v ok=%v", open, ok)
	}
	closed, _ := parseIPv4TCP(ipv4TCP(ip, 80, 41000, 7, tcpFlagRST|tcpFlagACK))
	if !closed.closed || closed.open {
		t.Errorf("rst: %+v", closed)
	}
	if _, ok := parseIPv4TCP([]byte{0x45, 0, 0}); ok {
		t.Error("truncated packet must be rejected")
	}
	udp := ipv4TCP(ip, 1, 2, 0, 0)
	udp[9] = 17
	if _, ok := parseIPv4TCP(udp); ok {
		t.Error("non-TCP must be rejected")
	}
}
