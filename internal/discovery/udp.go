package discovery

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// UDP discovery is deliberately NOT a generic port sweep. UDP has no
// handshake: an open port usually answers a random payload with silence,
// so a blind sweep can't tell "open" from "filtered" and is the classic
// source of UDP false positives. Instead groma sends a real protocol
// probe to each well-known UDP service port and only reports the port
// when it gets a VALID reply for that protocol — accurate and FP-free,
// at the cost of only covering protocols we know how to speak.

// udpProbe is one UDP service: the payload to send and a validator that
// recognises a genuine response for that protocol.
type udpProbe struct {
	port    int
	service string
	payload func() []byte
	valid   func(sent, got []byte) bool
}

var udpProbes = []udpProbe{
	{port: 53, service: "dns", payload: dnsQuery, valid: validDNSResponse},
	{port: 123, service: "ntp", payload: ntpRequest, valid: validNTPResponse},
	{port: 161, service: "snmp", payload: snmpGetPublic, valid: validSNMPResponse},
	{port: 69, service: "tftp", payload: tftpReadRequest, valid: validTFTPResponse},
	{port: 137, service: "netbios-ns", payload: nbstatQuery, valid: validNBSTATResponse},
	{port: 623, service: "ipmi", payload: rmcpPing, valid: validRMCPPong},
	{port: 1194, service: "openvpn", payload: openvpnHardReset, valid: validOpenVPNReset},
	{port: 1900, service: "ssdp", payload: ssdpSearch, valid: validSSDPResponse},
	{port: 5060, service: "sip", payload: sipOptions, valid: validSIPResponse},
	{port: 5353, service: "mdns", payload: mdnsQuery, valid: validDNSResponse},
	{port: 11211, service: "memcached", payload: memcachedUDPVersion, valid: validMemcachedUDP},
}

// UDPResult is one responding UDP service.
type UDPResult struct {
	Port    int
	Service string
}

// ProbeUDP sends each known UDP service probe to host and returns the
// ports that gave a valid protocol response. gate, when non-nil, bounds
// the probe sockets against the shared global budget (otherwise the gate
// carried by ctx, if any, is used); the rate limiter carried by ctx (see
// WithPacing) paces every probe packet.
func ProbeUDP(ctx context.Context, host string, timeout time.Duration, gate chan struct{}) []UDPResult {
	pace := pacingFrom(ctx)
	if gate == nil {
		gate = pace.gate
	}
	results := make([]UDPResult, len(udpProbes))
	var wg sync.WaitGroup
	for i, p := range udpProbes {
		wg.Add(1)
		go func(i int, p udpProbe) {
			defer wg.Done()
			if err := pace.limiter.WaitHost(ctx, host); err != nil {
				return
			}
			if gate != nil {
				select {
				case gate <- struct{}{}:
					defer func() { <-gate }()
				case <-ctx.Done():
					return
				}
			}
			if probeOneUDP(ctx, host, p, timeout) {
				results[i] = UDPResult{Port: p.port, Service: p.service}
			}
		}(i, p)
	}
	wg.Wait()

	out := make([]UDPResult, 0, len(results))
	for _, r := range results {
		if r.Service != "" {
			out = append(out, r)
		}
	}
	return out
}

func probeOneUDP(ctx context.Context, host string, p udpProbe, timeout time.Duration) bool {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", pinnedAddr(ctx, net.JoinHostPort(host, strconv.Itoa(p.port))))
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	sent := p.payload()
	if _, err := conn.Write(sent); err != nil {
		return false
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return false
	}
	return p.valid(sent, buf[:n])
}

// --- DNS: a standard A query; any reply echoing our txid with the
// response bit set proves a DNS server is listening. ---

func dnsQuery() []byte {
	// Fixed txid is fine: the validator checks the reply echoes it, which
	// a non-DNS service won't happen to do.
	msg := []byte{
		0x13, 0x37, // ID
		0x01, 0x00, // flags: recursion desired
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x00, // ANCOUNT
		0x00, 0x00, // NSCOUNT
		0x00, 0x00, // ARCOUNT
	}
	// QNAME "version.bind" is widely answered; fall back value doesn't
	// matter since we only check the header. Encode "a.root-servers.net".
	for _, label := range []string{"a", "root-servers", "net"} {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0x00)       // root
	msg = append(msg, 0x00, 0x01) // QTYPE=A
	msg = append(msg, 0x00, 0x01) // QCLASS=IN
	return msg
}

func validDNSResponse(sent, got []byte) bool {
	if len(got) < 12 || len(sent) < 2 {
		return false
	}
	idMatches := got[0] == sent[0] && got[1] == sent[1]
	isResponse := got[2]&0x80 != 0 // QR bit
	return idMatches && isResponse
}

// --- NTP: a mode-3 client request; a mode-4 server reply of full length
// proves an NTP server. ---

func ntpRequest() []byte {
	pkt := make([]byte, 48)
	pkt[0] = 0x1b // LI=0, VN=3, Mode=3 (client)
	return pkt
}

func validNTPResponse(_, got []byte) bool {
	if len(got) < 48 {
		return false
	}
	mode := got[0] & 0x07
	return mode == 4 // server
}

// --- SNMP: an SNMPv2c GetRequest for sysDescr.0 with community "public";
// any well-formed SNMP response sequence echoing the community proves the
// agent is reachable (an actual auth check is left to internal/creds). ---

func snmpGetPublic() []byte {
	// Minimal SNMPv2c GetRequest, hand-assembled ASN.1/BER.
	return []byte{
		0x30, 0x26, // SEQUENCE, len 38
		0x02, 0x01, 0x01, // version: 1 (v2c)
		0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c', // community "public"
		0xa0, 0x19, // GetRequest PDU, len 25
		0x02, 0x04, 0x13, 0x37, 0x13, 0x37, // request-id
		0x02, 0x01, 0x00, // error-status
		0x02, 0x01, 0x00, // error-index
		0x30, 0x0b, // varbind list
		0x30, 0x09, // varbind
		0x06, 0x05, 0x2b, 0x06, 0x01, 0x02, 0x01, // OID 1.3.6.1.2.1 (mib-2)
		0x05, 0x00, // NULL value
	}
}

func validSNMPResponse(sent, got []byte) bool {
	if len(got) < 2 || got[0] != 0x30 {
		return false
	}
	// Reject a datagram that merely echoes our probe back: an echo/reflect
	// service would otherwise pass (our payload itself is a 0x30 sequence
	// containing "public"), which is the UDP false positive to avoid.
	if bytes.Equal(got, sent) {
		return false
	}
	// A genuine reply is a GetResponse PDU (BER tag 0xa2), not the
	// GetRequest (0xa0) we sent — require it, plus the community echo.
	return bytes.Contains(got, []byte{0xa2}) && strings.Contains(string(got), "public")
}

// --- TFTP: a read request for a file that does not exist. A server answers
// with an ERROR packet (opcode 5, usually "file not found") or DATA
// (opcode 3); either proves TFTP is listening. ---

const tftpProbeFile = "groma-probe-nonexistent"

func tftpReadRequest() []byte {
	b := []byte{0x00, 0x01} // RRQ
	b = append(b, tftpProbeFile...)
	b = append(b, 0x00)
	b = append(b, "octet"...)
	return append(b, 0x00)
}

func validTFTPResponse(sent, got []byte) bool {
	if len(got) < 4 || bytes.Equal(got, sent) {
		return false
	}
	return got[0] == 0x00 && (got[1] == 0x05 || got[1] == 0x03)
}

// --- NetBIOS name service: a node-status (NBSTAT) wildcard query. A reply
// echoes the transaction id with the response bit set. ---

func nbstatQuery() []byte {
	msg := []byte{
		0xa1, 0xb2, // txid
		0x00, 0x00, // flags: query
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x20, // name length 32
	}
	msg = append(msg, "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"...) // encoded "*"
	msg = append(msg, 0x00)
	return append(msg, 0x00, 0x21, 0x00, 0x01) // NBSTAT, IN
}

func validNBSTATResponse(sent, got []byte) bool {
	return len(got) >= 12 && got[0] == sent[0] && got[1] == sent[1] && got[2]&0x80 != 0
}

// --- IPMI/RMCP: an ASF presence ping. A BMC answers with a presence pong
// (message type 0x40). An exposed BMC is a notable finding in itself. ---

func rmcpPing() []byte {
	return []byte{
		0x06, 0x00, 0xff, 0x06, // RMCP header: v1.0, seq, class ASF
		0x00, 0x00, 0x11, 0xbe, // IANA enterprise: ASF
		0x80, 0x00, 0x00, 0x00, // message type: presence ping
	}
}

func validRMCPPong(_, got []byte) bool {
	return len(got) >= 12 && got[0] == 0x06 && got[3] == 0x06 && got[8] == 0x40
}

// --- OpenVPN: a P_CONTROL_HARD_RESET_CLIENT_V2. The server's reset (opcode
// 8) acknowledges our session id, which a non-OpenVPN service cannot
// reproduce. ---

var openvpnSessionID = []byte{0x67, 0x72, 0x6f, 0x6d, 0x61, 0x76, 0x70, 0x6e}

func openvpnHardReset() []byte {
	b := []byte{0x07 << 3}
	b = append(b, openvpnSessionID...)
	b = append(b, 0x00)                      // no acks
	return append(b, 0x00, 0x00, 0x00, 0x00) // packet id 0
}

func validOpenVPNReset(sent, got []byte) bool {
	if len(got) < 14 || bytes.Equal(got, sent) || got[0]>>3 != 8 {
		return false
	}
	return bytes.Contains(got[1:], openvpnSessionID)
}

// --- SSDP/UPnP: a unicast M-SEARCH. ---

func ssdpSearch() []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")
}

func validSSDPResponse(_, got []byte) bool {
	s := strings.ToUpper(string(got))
	return strings.HasPrefix(s, "HTTP/1.1 200") && (strings.Contains(s, "\nST:") || strings.Contains(s, "\nUSN:"))
}

// --- SIP: an OPTIONS request; any SIP status line proves a SIP server. ---

func sipOptions() []byte {
	return []byte("OPTIONS sip:groma@invalid SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP groma.invalid:5060;branch=z9hG4bKgroma\r\n" +
		"Max-Forwards: 70\r\nTo: <sip:groma@invalid>\r\nFrom: <sip:groma@invalid>;tag=groma\r\n" +
		"Call-ID: groma-probe\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
}

func validSIPResponse(_, got []byte) bool {
	return strings.HasPrefix(string(got), "SIP/2.0 ")
}

// --- mDNS: a unicast query for the DNS-SD service list; a responder
// answers a legacy unicast query echoing the id (validated with the DNS
// response check). ---

func mdnsQuery() []byte {
	msg := []byte{0x13, 0x37, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, label := range []string{"_services", "_dns-sd", "_udp", "local"} {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0x00)
	return append(msg, 0x00, 0x0c, 0x00, 0x01) // PTR, IN
}

// --- memcached over UDP: 8-byte frame header then "version". An exposed
// UDP memcached is both a data exposure and a DDoS-amplification risk. ---

func memcachedUDPVersion() []byte {
	return append([]byte{0x13, 0x37, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}, "version\r\n"...)
}

func validMemcachedUDP(sent, got []byte) bool {
	return len(got) > 8 && got[0] == sent[0] && got[1] == sent[1] && bytes.HasPrefix(got[8:], []byte("VERSION "))
}
