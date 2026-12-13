package creds

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// SNMPCommunityEnv names the operator-supplied SNMP community list used for
// read-only device identification: a comma-separated list, tried in order.
// The values are secrets: they are never logged or written to a finding
// beyond MaskCommunity's first-character-and-length form.
const SNMPCommunityEnv = "GROMA_SNMP_COMMUNITY"

const (
	// maxEnvCommunities caps how many operator communities are tried per
	// agent: this is identification with known credentials, not guessing.
	maxEnvCommunities = 3
	// maxCommunityLen bounds one community string (RFC 3584 allows 255, but
	// anything near that is not a community an operator types).
	maxCommunityLen = 64
	// snmpSystemAttempts is how many GetRequests one query may send (one
	// retry for a lost datagram); each carries all four OIDs at once.
	snmpSystemAttempts = 2
	// maxSNMPResponseBytes caps the datagram read. sysDescr is at most 255
	// octets by MIB-II, so a full reply fits comfortably; anything larger is
	// truncated by the read and then fails to parse.
	maxSNMPResponseBytes = 2048
	// maxOIDArcs bounds a decoded OBJECT IDENTIFIER value.
	maxOIDArcs = 32
)

// snmpSystemTimeout bounds each GetRequest round trip (a var so tests can
// shorten it).
var snmpSystemTimeout = 2 * time.Second

// The MIB-II system-group scalars queried for identification. Nothing else
// is ever requested, and only with GetRequest: no SET, no walk.
var (
	oidSysDescr    = []uint32{1, 3, 6, 1, 2, 1, 1, 1, 0}
	oidSysObjectID = []uint32{1, 3, 6, 1, 2, 1, 1, 2, 0}
	oidSysUpTime   = []uint32{1, 3, 6, 1, 2, 1, 1, 3, 0}
	oidSysName     = []uint32{1, 3, 6, 1, 2, 1, 1, 5, 0}
)

// SNMPSystemInfo is what an agent reported for the system group. All
// strings are raw agent-controlled values: callers must sanitize them
// before display.
type SNMPSystemInfo struct {
	SysDescr    string
	SysObjectID string // dotted form, "" if absent
	SysName     string
	SysUpTime   time.Duration // 0 if absent
	Community   string        // the community that worked (a secret)
}

// errSNMPNoAnswer means the agent did not answer this community (or sent
// nothing parseable): in SNMP v1/v2c that is how a wrong community looks.
var errSNMPNoAnswer = errors.New("no valid SNMP response")

// SNMPCommunitiesFromEnv returns the operator communities from
// GROMA_SNMP_COMMUNITY: trimmed, de-duplicated, at most maxEnvCommunities,
// and only printable-ASCII values of 1-64 characters (others are dropped).
func SNMPCommunitiesFromEnv() []string {
	return parseCommunities(os.Getenv(SNMPCommunityEnv))
}

func parseCommunities(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, c := range strings.Split(raw, ",") {
		c = strings.TrimSpace(c)
		if !validCommunity(c) || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
		if len(out) == maxEnvCommunities {
			break
		}
	}
	return out
}

func validCommunity(c string) bool {
	if c == "" || len(c) > maxCommunityLen {
		return false
	}
	for i := 0; i < len(c); i++ {
		if c[i] < 0x20 || c[i] > 0x7e {
			return false
		}
	}
	return true
}

// MaskCommunity renders a community string for a report without disclosing
// it: the first character and the length only.
func MaskCommunity(c string) string {
	if c == "" {
		return "(empty)"
	}
	return fmt.Sprintf("%c*** (%d chars)", c[0], len(c))
}

// QuerySNMPSystem reads sysDescr.0, sysObjectID.0, sysUpTime.0 and sysName.0
// from the agent at host:port with one SNMPv2c GetRequest per community
// (plus at most one retry), trying communities in order and stopping at the
// first that answers. It is strictly read-only. A nil, nil result means no
// community was answered.
func QuerySNMPSystem(ctx context.Context, host string, port int, communities []string) (*SNMPSystemInfo, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	for i, community := range communities {
		if !validCommunity(community) {
			continue
		}
		if i > 0 {
			if err := sleepBetweenAttempts(ctx); err != nil {
				return nil, err
			}
		}
		info, err := querySNMPSystemOnce(ctx, addr, community)
		if errors.Is(err, errSNMPNoAnswer) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("creds: snmp %s: %w", addr, err)
		}
		info.Community = community
		return info, nil
	}
	return nil, ctx.Err()
}

func querySNMPSystemOnce(ctx context.Context, addr, community string) (*SNMPSystemInfo, error) {
	dialCtx, cancel := context.WithTimeout(ctx, snmpSystemTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("dialing: %w", err)
	}
	defer conn.Close()

	buf := make([]byte, maxSNMPResponseBytes)
	for attempt := 0; attempt < snmpSystemAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		reqID := newRequestID()
		if _, err := conn.Write(snmpBuildSystemGet(community, reqID)); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(snmpSystemTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		if err := conn.SetReadDeadline(deadline); err != nil {
			return nil, err
		}
		// Read until the deadline: a stray or stale datagram (a reply to a
		// previous attempt) is skipped rather than ending the query.
		for {
			n, err := conn.Read(buf)
			if err != nil {
				break // timeout: retry or give up
			}
			if info, ok := parseSystemResponse(buf[:n], community, reqID); ok {
				return info, nil
			}
		}
	}
	return nil, errSNMPNoAnswer
}

// newRequestID returns a random positive request id, so a reply can be tied
// to the request that asked for it.
func newRequestID() int32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("creds: crypto/rand unavailable: " + err.Error())
	}
	id := int32(binary.BigEndian.Uint32(b[:]) & 0x7fffffff)
	if id == 0 {
		id = 1
	}
	return id
}

// snmpBuildSystemGet builds one SNMPv2c GetRequest carrying the four
// system-group OIDs.
func snmpBuildSystemGet(community string, requestID int32) []byte {
	var varbinds []byte
	for _, oid := range [][]uint32{oidSysDescr, oidSysObjectID, oidSysUpTime, oidSysName} {
		vb := append(berTagLenVal(0x06, encodeOID(oid)), 0x05, 0x00)
		varbinds = append(varbinds, berSequence(vb)...)
	}
	reqIDBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(reqIDBuf, uint32(requestID))

	pdu := berInteger(reqIDBuf)
	pdu = append(pdu, berInteger([]byte{0x00})...) // error-status
	pdu = append(pdu, berInteger([]byte{0x00})...) // error-index
	pdu = append(pdu, berSequence(varbinds)...)

	msg := berInteger([]byte{0x01}) // version: SNMPv2c
	msg = append(msg, berOctetString([]byte(community))...)
	msg = append(msg, berTagLenVal(0xA0, pdu)...)
	return berSequence(msg)
}

// encodeOID BER-encodes an OID whose first two arcs are 1.3 (all the OIDs
// this file sends).
func encodeOID(oid []uint32) []byte {
	out := []byte{byte(oid[0]*40 + oid[1])}
	for _, arc := range oid[2:] {
		var tmp []byte
		tmp = append(tmp, byte(arc&0x7f))
		for arc >>= 7; arc > 0; arc >>= 7 {
			tmp = append(tmp, byte(arc&0x7f)|0x80)
		}
		for i := len(tmp) - 1; i >= 0; i-- {
			out = append(out, tmp[i])
		}
	}
	return out
}

// decodeOID decodes a BER OBJECT IDENTIFIER value to dotted form, or "" if
// it is malformed or longer than maxOIDArcs.
func decodeOID(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	var arcs []string
	first := uint64(b[0])
	switch {
	case first < 40:
		arcs = append(arcs, "0", strconv.FormatUint(first, 10))
	case first < 80:
		arcs = append(arcs, "1", strconv.FormatUint(first-40, 10))
	default:
		if first&0x80 != 0 {
			return "" // multi-byte first sub-identifier: not seen in practice
		}
		arcs = append(arcs, "2", strconv.FormatUint(first-80, 10))
	}
	var v uint64
	octets := 0
	for _, c := range b[1:] {
		octets++
		if octets > 5 { // > 32 bits per arc
			return ""
		}
		v = v<<7 | uint64(c&0x7f)
		if c&0x80 != 0 {
			continue
		}
		arcs = append(arcs, strconv.FormatUint(v, 10))
		if len(arcs) > maxOIDArcs {
			return ""
		}
		v, octets = 0, 0
	}
	if octets != 0 {
		return "" // truncated final arc
	}
	return strings.Join(arcs, ".")
}

// berNext splits the first TLV off data. ok is false on any malformed or
// truncated element.
func berNext(data []byte) (tag byte, content, rest []byte, ok bool) {
	elem, rest := berSkipElement(data)
	if elem == nil {
		return 0, nil, nil, false
	}
	tag, content = berParseTL(elem)
	if content == nil {
		return 0, nil, nil, false
	}
	return tag, content, rest, true
}

// berInt decodes a BER INTEGER of at most 8 octets (two's complement).
func berInt(b []byte) (int64, bool) {
	if len(b) == 0 || len(b) > 8 {
		return 0, false
	}
	v := int64(int8(b[0]))
	for _, c := range b[1:] {
		v = v<<8 | int64(c)
	}
	return v, true
}

// berUint decodes an unsigned application integer (TimeTicks) of at most 5
// octets (a leading zero octet plus 32 bits).
func berUint(b []byte) (uint64, bool) {
	if len(b) == 0 || len(b) > 5 {
		return 0, false
	}
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v, v <= 0xffffffff
}

// parseSystemResponse validates a GetResponse to our request (version 1,
// same community, same request id, error-status 0) and extracts the four
// system values. Per-varbind exceptions (noSuchObject etc.) leave a value
// empty; unknown OIDs in the reply are ignored.
func parseSystemResponse(data []byte, community string, reqID int32) (*SNMPSystemInfo, bool) {
	tag, msg, _, ok := berNext(data)
	if !ok || tag != 0x30 {
		return nil, false
	}
	tag, val, msg, ok := berNext(msg)
	if v, good := berInt(val); !ok || tag != 0x02 || !good || v != 1 {
		return nil, false
	}
	tag, val, msg, ok = berNext(msg)
	if !ok || tag != 0x04 || string(val) != community {
		return nil, false
	}
	tag, pdu, _, ok := berNext(msg)
	if !ok || tag != 0xA2 {
		return nil, false
	}
	tag, val, pdu, ok = berNext(pdu)
	if id, good := berInt(val); !ok || tag != 0x02 || !good || id != int64(reqID) {
		return nil, false
	}
	tag, val, pdu, ok = berNext(pdu)
	if status, good := berInt(val); !ok || tag != 0x02 || !good || status != 0 {
		return nil, false
	}
	if _, _, pdu, ok = berNext(pdu); !ok { // error-index
		return nil, false
	}
	tag, varbinds, _, ok := berNext(pdu)
	if !ok || tag != 0x30 {
		return nil, false
	}

	info := &SNMPSystemInfo{}
	answered := false
	for len(varbinds) > 0 {
		var vb []byte
		tag, vb, varbinds, ok = berNext(varbinds)
		if !ok || tag != 0x30 {
			return nil, false
		}
		oidTag, oidVal, rest, okOID := berNext(vb)
		if !okOID || oidTag != 0x06 {
			return nil, false
		}
		valTag, value, _, okVal := berNext(rest)
		if !okVal {
			return nil, false
		}
		// An exception value (noSuchObject 0x80, noSuchInstance 0x81,
		// endOfMibView 0x82) or any unexpected type falls through the
		// tag checks below and leaves the field empty.
		switch decodeOID(oidVal) {
		case "1.3.6.1.2.1.1.1.0":
			if valTag == 0x04 {
				info.SysDescr, answered = string(value), true
			}
		case "1.3.6.1.2.1.1.2.0":
			if valTag == 0x06 {
				info.SysObjectID, answered = decodeOID(value), true
			}
		case "1.3.6.1.2.1.1.3.0":
			if ticks, good := berUint(value); valTag == 0x43 && good {
				info.SysUpTime, answered = time.Duration(ticks)*10*time.Millisecond, true
			}
		case "1.3.6.1.2.1.1.5.0":
			if valTag == 0x04 {
				info.SysName, answered = string(value), true
			}
		}
	}
	return info, answered
}
