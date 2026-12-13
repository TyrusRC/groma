package discovery

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// rawReply builds a minimal IPv4+TCP datagram from src:srcPort to our dstPort.
func rawReply(src netip.Addr, srcPort, dstPort uint16, ack uint32, flags byte) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	pkt[9] = 6
	s := src.As4()
	copy(pkt[12:16], s[:])
	binary.BigEndian.PutUint16(pkt[20:], srcPort)
	binary.BigEndian.PutUint16(pkt[22:], dstPort)
	binary.BigEndian.PutUint32(pkt[28:], ack)
	pkt[33] = flags
	return pkt
}

func TestSYNDemuxRoutesByRemoteAndSourcePort(t *testing.T) {
	d := newSYNDemux()
	a := netip.MustParseAddr("10.0.0.1")
	b := netip.MustParseAddr("10.0.0.2")
	var gotA, gotB []synReply
	if !d.register(a, 61000, func(r synReply) { gotA = append(gotA, r) }) ||
		!d.register(b, 61000, func(r synReply) { gotB = append(gotB, r) }) {
		t.Fatal("distinct hosts may share a source port")
	}
	if d.register(a, 61000, func(synReply) {}) {
		t.Fatal("the same (host, source port) must not be registered twice")
	}

	d.dispatch(rawReply(a, 22, 61000, 1, tcpFlagSYN|tcpFlagACK))
	d.dispatch(rawReply(b, 80, 61000, 1, tcpFlagRST|tcpFlagACK))
	d.dispatch(rawReply(a, 22, 61001, 1, tcpFlagSYN|tcpFlagACK)) // other scan's port
	d.dispatch(rawReply(a, 22, 61000, 1, tcpFlagACK))            // neither open nor closed
	d.dispatch([]byte{0x45, 0x00})                               // garbage

	if len(gotA) != 1 || !gotA[0].open || gotA[0].srcPort != 22 {
		t.Errorf("host a: %+v", gotA)
	}
	if len(gotB) != 1 || !gotB[0].closed {
		t.Errorf("host b: %+v", gotB)
	}

	d.unregister(a, 61000)
	d.dispatch(rawReply(a, 22, 61000, 1, tcpFlagSYN|tcpFlagACK))
	if len(gotA) != 1 {
		t.Error("an unregistered scan must receive nothing")
	}
}

func TestPickSourcePortAvoidsEphemeralRange(t *testing.T) {
	for _, rng := range [][2]int{{32768, 60999}, {1024, 65000}, {10000, 64999}, {20000, 65535}} {
		lo, hi := rng[0], rng[1]
		for _, rnd := range []uint16{0, 1, 4535, 9999, 65535} {
			p := int(pickSourcePort(lo, hi, rnd))
			fallback := p >= 40000 && p < 60000
			outside := p < lo || p > hi
			if !outside && !fallback {
				t.Errorf("range %d-%d rnd %d: port %d inside ephemeral range", lo, hi, rnd, p)
			}
			if p < 1024 {
				t.Errorf("range %d-%d: privileged port %d", lo, hi, p)
			}
		}
	}
	if p := pickSourcePort(32768, 60999, 0); p != 61000 {
		t.Errorf("default range should draw from above it, got %d", p)
	}
	if p := pickSourcePort(32768, 60999, 65535); p < 61000 {
		t.Errorf("got %d", p)
	}
}

func TestParsePortRange(t *testing.T) {
	if lo, hi := parsePortRange("32768\t60999\n"); lo != 32768 || hi != 60999 {
		t.Errorf("got %d-%d", lo, hi)
	}
	for _, bad := range []string{"", "x y", "60999 32768", "0 100", "1 70000"} {
		if lo, hi := parsePortRange(bad); lo != defaultEphemeralLow || hi != defaultEphemeralHigh {
			t.Errorf("%q: want default, got %d-%d", bad, lo, hi)
		}
	}
}
