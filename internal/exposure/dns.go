package exposure

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TyrusRC/groma/internal/discovery"
)

// RecursionProbeName is the public name asked for to see whether a server
// resolves names it is not authoritative for. It is reserved by IANA for
// documentation use (RFC 2606).
const RecursionProbeName = "example.com."

const (
	maxDNSMessage = 65535
	maxZones      = 6
)

func dnsQuery(name string, qtype dnsmessage.Type, recurse bool) (msg []byte, id uint16, err error) {
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, 0, err
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	id = binary.BigEndian.Uint16(b[:])
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: recurse},
		Questions: []dnsmessage.Question{{Name: n, Type: qtype, Class: dnsmessage.ClassINET}},
	}
	msg, err = m.Pack()
	return msg, id, err
}

// dnsTCP sends one query over TCP and returns the first response message.
func dnsTCP(ctx context.Context, host string, port int, query []byte) ([]byte, error) {
	conn, err := dial(ctx, host, port)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	reply := make([]byte, min(int(binary.BigEndian.Uint16(size[:])), maxDNSMessage))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	return reply, nil
}

// udpExchange sends one datagram and returns the first reply.
func udpExchange(ctx context.Context, host string, port int, req []byte) ([]byte, error) {
	conn, err := discovery.DialUDP(ctx, net.JoinHostPort(host, strconv.Itoa(port)), udpWait)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline(udpWait))
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func parseDNS(reply []byte, id uint16) (*dnsmessage.Parser, dnsmessage.Header, error) {
	var p dnsmessage.Parser
	h, err := p.Start(reply)
	if err != nil || h.ID != id || !h.Response {
		return nil, h, inconclusive("not a DNS response to this query")
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, h, inconclusive("malformed DNS response")
	}
	return &p, h, nil
}

// Recursion reports whether the server resolves RecursionProbeName for us:
// it advertises recursion and answers a name it is not authoritative for.
// network is "udp" or "tcp".
func Recursion(ctx context.Context, host string, port int, network string) (bool, error) {
	query, id, err := dnsQuery(RecursionProbeName, dnsmessage.TypeA, true)
	if err != nil {
		return false, err
	}
	var reply []byte
	if network == "udp" {
		reply, err = udpExchange(ctx, host, port, query)
	} else {
		reply, err = dnsTCP(ctx, host, port, query)
	}
	if err != nil {
		return false, err
	}
	p, h, err := parseDNS(reply, id)
	if err != nil {
		return false, err
	}
	// A truncated datagram (response rate limiting) settles nothing: ask
	// again over TCP.
	if h.Truncated && network == "udp" {
		return Recursion(ctx, host, port, "tcp")
	}
	switch {
	case !h.RecursionAvailable || h.RCode == dnsmessage.RCodeRefused:
		return false, nil
	case h.RCode != dnsmessage.RCodeSuccess:
		return false, inconclusive("DNS server answered %s", h.RCode)
	case h.Authoritative:
		return false, nil
	}
	answers, err := p.AllAnswers()
	if err != nil || (h.Truncated && len(answers) == 0) {
		return false, inconclusive("malformed DNS answer")
	}
	return len(answers) > 0, nil
}

// ZoneTransfer asks for a zone transfer (RFC 5936) and reads only the first
// response message: a leading SOA record proves the server gives the zone
// away. records is how many records that message held.
func ZoneTransfer(ctx context.Context, host string, port int, zone string) (records int, err error) {
	query, id, err := dnsQuery(fqdn(zone), dnsmessage.TypeAXFR, false)
	if err != nil {
		return 0, err
	}
	reply, err := dnsTCP(ctx, host, port, query)
	if err != nil {
		return 0, err
	}
	p, h, err := parseDNS(reply, id)
	if err != nil {
		return 0, err
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeServerFailure:
		return 0, inconclusive("DNS server answered SERVFAIL")
	default: // REFUSED, NOTAUTH, NXDOMAIN, NOTIMP, FORMERR
		return 0, nil
	}
	first, err := p.AnswerHeader()
	if errors.Is(err, dnsmessage.ErrSectionDone) {
		return 0, nil
	}
	if err != nil {
		return 0, inconclusive("malformed DNS answer")
	}
	if first.Type != dnsmessage.TypeSOA {
		return 0, nil
	}
	records = 1
	if err := p.SkipAnswer(); err != nil {
		return records, nil
	}
	for {
		if _, err := p.AnswerHeader(); err != nil {
			return records, nil
		}
		records++
		if err := p.SkipAnswer(); err != nil {
			return records, nil
		}
	}
}

// ReverseName asks the server itself for the PTR name of ip, "" if it has
// none.
func ReverseName(ctx context.Context, host string, port int, ip netip.Addr) string {
	var labels []string
	b := ip.AsSlice()
	suffix := "in-addr.arpa."
	for i := len(b) - 1; i >= 0; i-- {
		if ip.Is4() {
			labels = append(labels, strconv.Itoa(int(b[i])))
			continue
		}
		suffix = "ip6.arpa."
		labels = append(labels, strconv.FormatUint(uint64(b[i]&0x0f), 16), strconv.FormatUint(uint64(b[i]>>4), 16))
	}
	query, id, err := dnsQuery(strings.Join(labels, ".")+"."+suffix, dnsmessage.TypePTR, false)
	if err != nil {
		return ""
	}
	reply, err := dnsTCP(ctx, host, port, query)
	if err != nil {
		return ""
	}
	p, _, err := parseDNS(reply, id)
	if err != nil {
		return ""
	}
	for i := 0; i < 8; i++ {
		h, err := p.AnswerHeader()
		if err != nil {
			return ""
		}
		if h.Type != dnsmessage.TypePTR {
			if p.SkipAnswer() != nil {
				return ""
			}
			continue
		}
		ptr, err := p.PTRResource()
		if err != nil {
			return ""
		}
		return ptr.PTR.String()
	}
	return ""
}

// ZoneCandidates derives the zones worth asking for from host names the
// server may be authoritative for: each name and its parents, never a
// top-level domain or a reverse zone. extra zones come first, as given.
func ZoneCandidates(extra []string, names ...string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(z string) {
		z = strings.ToLower(strings.Trim(strings.TrimSpace(z), "."))
		if z != "" && !seen[z] && len(out) < maxZones {
			seen[z] = true
			out = append(out, z)
		}
	}
	for _, z := range extra {
		add(z)
	}
	for _, name := range names {
		name = strings.Trim(name, ".")
		if _, err := netip.ParseAddr(name); err == nil || strings.HasSuffix(name, ".arpa") {
			continue
		}
		labels := strings.Split(name, ".")
		for i := 0; i+1 < len(labels); i++ {
			add(strings.Join(labels[i:], "."))
		}
	}
	return out
}

func fqdn(z string) string { return strings.TrimSuffix(z, ".") + "." }
