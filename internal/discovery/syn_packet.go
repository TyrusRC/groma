package discovery

import (
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
)

// TCP flag bits.
const (
	tcpFlagFIN = 0x01
	tcpFlagSYN = 0x02
	tcpFlagRST = 0x04
	tcpFlagACK = 0x10
)

// synCookie derives the initial sequence number for a probe from a secret
// and the destination, so a reply can be validated statelessly: a genuine
// SYN-ACK acknowledges cookie+1, which an off-path packet cannot guess.
func synCookie(secret []byte, dst netip.Addr, port uint16) uint32 {
	h := sha256.New()
	h.Write(secret)
	b := dst.As4()
	h.Write(b[:])
	h.Write([]byte{byte(port >> 8), byte(port)})
	return binary.BigEndian.Uint32(h.Sum(nil)[:4])
}

// synOptionsLen is the option block every probe SYN carries: MSS,
// SACK-permitted, timestamps, NOP, window scale (Linux's own layout). A
// server only echoes the options the client offered, so a bare-MSS SYN would
// get a bare-MSS SYN-ACK back from every stack and leave nothing to
// fingerprint (see TCPStack); offering the common set also keeps the probe
// from standing out as a minimal scanner SYN.
const synOptionsLen = 20

// buildSYN returns a 40-byte TCP SYN segment (20-byte header plus the
// options above) from src:srcPort to dst:dstPort carrying the given
// sequence number, with a valid checksum over the IPv4 pseudo-header.
func buildSYN(src, dst netip.Addr, srcPort, dstPort uint16, seq uint32) []byte {
	seg := make([]byte, 20+synOptionsLen)
	binary.BigEndian.PutUint16(seg[0:], srcPort)
	binary.BigEndian.PutUint16(seg[2:], dstPort)
	binary.BigEndian.PutUint32(seg[4:], seq)
	seg[12] = byte(len(seg)/4) << 4 // data offset in 32-bit words
	seg[13] = tcpFlagSYN
	binary.BigEndian.PutUint16(seg[14:], 1024) // window
	opt := seg[20:]
	opt[0], opt[1] = tcpOptMSS, 4
	binary.BigEndian.PutUint16(opt[2:], 1460)
	opt[4], opt[5] = tcpOptSACKPerm, 2
	opt[6], opt[7] = tcpOptTimestamp, 10
	binary.BigEndian.PutUint32(opt[8:], seq) // TSval: any value; TSecr stays 0
	opt[16] = tcpOptNOP
	opt[17], opt[18], opt[19] = tcpOptWScale, 3, 7
	binary.BigEndian.PutUint16(seg[16:], tcpChecksum(src, dst, seg))
	return seg
}

// tcpChecksum is the Internet checksum over the IPv4 pseudo-header plus the
// segment (whose checksum field must be zero while computing).
func tcpChecksum(src, dst netip.Addr, seg []byte) uint16 {
	var sum uint32
	s, d := src.As4(), dst.As4()
	sum += uint32(s[0])<<8 | uint32(s[1])
	sum += uint32(s[2])<<8 | uint32(s[3])
	sum += uint32(d[0])<<8 | uint32(d[1])
	sum += uint32(d[2])<<8 | uint32(d[3])
	sum += 6 // protocol TCP
	sum += uint32(len(seg))
	for i := 0; i+1 < len(seg); i += 2 {
		sum += uint32(seg[i])<<8 | uint32(seg[i+1])
	}
	if len(seg)%2 == 1 {
		sum += uint32(seg[len(seg)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// synReply is a parsed TCP reply relevant to a SYN scan.
type synReply struct {
	srcIP   netip.Addr
	srcPort uint16 // the scanned port
	dstPort uint16 // our source port
	ack     uint32
	open    bool // SYN+ACK
	closed  bool // RST
	// stack holds the IP/TCP features of a SYN+ACK, for OS fingerprinting.
	stack TCPStack
}

// parseIPv4TCP parses a raw IPv4 datagram carrying TCP. ok is false for
// anything that is not a well-formed TCP segment.
func parseIPv4TCP(pkt []byte) (r synReply, ok bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return r, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+20 {
		return r, false
	}
	src, _ := netip.AddrFromSlice(pkt[12:16])
	t := pkt[ihl:]
	r.srcIP = src
	r.srcPort = binary.BigEndian.Uint16(t[0:])
	r.dstPort = binary.BigEndian.Uint16(t[2:])
	r.ack = binary.BigEndian.Uint32(t[8:])
	flags := t[13]
	r.open = flags&(tcpFlagSYN|tcpFlagACK) == tcpFlagSYN|tcpFlagACK && flags&tcpFlagRST == 0
	r.closed = flags&tcpFlagRST != 0
	if r.open {
		r.stack = parseStack(pkt[8], pkt[6]&0x40 != 0, t)
	}
	return r, true
}
