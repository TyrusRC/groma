package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"time"
)

// Security protocols of the RDP negotiation request ([MS-RDPBCGR] 2.2.1.1.1).
const (
	rdpProtocolRDP = 0x0 // the legacy RDP security layer
	rdpProtocolSSL = 0x1 // TLS without Network Level Authentication
)

var (
	errNotRDP = errors.New("no RDP connection confirm")
	// errRDPNoNegotiation: the server confirmed the connection without a
	// negotiation structure, so it knows only the legacy layer.
	errRDPNoNegotiation = errors.New("no RDP security negotiation")
)

// InspectRDP asks an RDP server which security layers it accepts without
// Network Level Authentication. It stops at the negotiation: no TLS session,
// logon or credential follows. An error means the server gave no answer to
// judge, which is not a clean result.
func InspectRDP(ctx context.Context, host string, port int, timeout time.Duration) ([]Weakness, error) {
	var w []Weakness
	accepted, err := rdpAccepts(ctx, host, port, rdpProtocolSSL, timeout)
	if errors.Is(err, errRDPNoNegotiation) {
		const detail = "server sent no security negotiation: legacy RDP security layer only"
		return []Weakness{
			{Port: port, Code: "rdp-nla-not-required", Detail: detail},
			{Port: port, Code: "rdp-standard-security", Detail: detail},
		}, nil
	}
	if err != nil {
		return nil, err
	}
	if accepted {
		w = append(w, Weakness{Port: port, Code: "rdp-nla-not-required",
			Detail: "server accepted a TLS-only connection request (no CredSSP)"})
	}
	accepted, err = rdpAccepts(ctx, host, port, rdpProtocolRDP, timeout)
	if accepted {
		w = append(w, Weakness{Port: port, Code: "rdp-standard-security",
			Detail: "server accepted the legacy RDP security layer"})
	}
	return w, err
}

// rdpAccepts reports whether the server selects offered, the only protocol
// the connection request names.
func rdpAccepts(ctx context.Context, host string, port int, offered byte, timeout time.Duration) (bool, error) {
	conn, err := DialTCP(ctx, net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	request := []byte{
		0x03, 0x00, 0x00, 0x13, // TPKT, 19 bytes
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 Connection Request
		0x01, 0x00, 0x08, 0x00, offered, 0x00, 0x00, 0x00, // RDP_NEG_REQ
	}
	if _, err := conn.Write(request); err != nil {
		return false, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return false, err
	}
	length := int(binary.BigEndian.Uint16(head[2:]))
	if head[0] != 0x03 || length < 11 || length > 512 {
		return false, errNotRDP
	}
	body := make([]byte, length-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return false, err
	}
	if body[1]&0xf0 != 0xd0 {
		return false, errNotRDP
	}
	// body[7:] is the negotiation structure: 8 bytes, or none at all.
	const negResponse, negFailure = 0x02, 0x03
	switch {
	case len(body) == 7:
		if offered == rdpProtocolRDP {
			return true, nil
		}
		return false, errRDPNoNegotiation
	case len(body) < 15 || body[7] != negResponse && body[7] != negFailure:
		return false, errNotRDP
	}
	return body[7] == negResponse && body[11] == offered, nil
}
