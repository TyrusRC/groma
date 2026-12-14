package discovery

import (
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
)

// synKey identifies one running SYN scan on the shared raw receive socket:
// replies come FROM the scanned host TO the scan's source port.
type synKey struct {
	remote  netip.Addr
	srcPort uint16
}

// synDemux routes replies read from the single shared raw socket to the
// scan they belong to, so concurrent per-host scans need one receive socket
// (and one kernel buffer) between them instead of one each.
type synDemux struct {
	mu    sync.RWMutex
	scans map[synKey]func(synReply)
}

func newSYNDemux() *synDemux {
	return &synDemux{scans: map[synKey]func(synReply){}}
}

// register claims (remote, srcPort) for handle; false if it is taken by a
// concurrent scan of the same host.
func (d *synDemux) register(remote netip.Addr, srcPort uint16, handle func(synReply)) bool {
	k := synKey{remote.Unmap(), srcPort}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, taken := d.scans[k]; taken {
		return false
	}
	d.scans[k] = handle
	return true
}

// unregister removes a scan. Once it returns, that scan's handler is not
// running and will not be called again.
func (d *synDemux) unregister(remote netip.Addr, srcPort uint16) {
	d.mu.Lock()
	delete(d.scans, synKey{remote.Unmap(), srcPort})
	d.mu.Unlock()
}

// dispatch parses one raw IPv4 datagram and hands a TCP reply to the scan
// that owns its (source address, destination port), if any.
func (d *synDemux) dispatch(pkt []byte) {
	r, ok := parseIPv4TCP(pkt)
	if !ok || (!r.open && !r.closed) {
		return
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if handle := d.scans[synKey{r.srcIP.Unmap(), r.dstPort}]; handle != nil {
		handle(r)
	}
}

// Linux's default net.ipv4.ip_local_port_range, used when /proc is
// unreadable.
const (
	defaultEphemeralLow  = 32768
	defaultEphemeralHigh = 60999
	// minSourcePortSpan is the fewest ports a range needs to be worth
	// drawing scan source ports from.
	minSourcePortSpan = 1000
	// lowestSourcePort keeps scan source ports clear of well-known local
	// services.
	lowestSourcePort = 10000
)

// ephemeralPortRange reads the kernel's ephemeral (auto-assigned) port
// range, falling back to the Linux default.
func ephemeralPortRange() (lo, hi int) {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return defaultEphemeralLow, defaultEphemeralHigh
	}
	return parsePortRange(string(b))
}

func parsePortRange(s string) (lo, hi int) {
	f := strings.Fields(s)
	if len(f) != 2 {
		return defaultEphemeralLow, defaultEphemeralHigh
	}
	lo, err1 := strconv.Atoi(f[0])
	hi, err2 := strconv.Atoi(f[1])
	if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
		return defaultEphemeralLow, defaultEphemeralHigh
	}
	return lo, hi
}

// pickSourcePort chooses a raw-scan source port OUTSIDE the ephemeral range
// [lo,hi], so a reply can never collide with a real kernel connection that
// happened to be assigned the same port. It prefers the ports above the
// range, then those below it (but not below lowestSourcePort); if neither
// side is wide enough it falls back to 40000-59999. rnd selects within the
// chosen span.
func pickSourcePort(lo, hi int, rnd uint16) uint16 {
	if span := 65535 - hi; span >= minSourcePortSpan {
		return uint16(hi + 1 + int(rnd)%span)
	}
	if span := lo - lowestSourcePort; span >= minSourcePortSpan {
		return uint16(lowestSourcePort + int(rnd)%span)
	}
	return 40000 + rnd%20000
}
