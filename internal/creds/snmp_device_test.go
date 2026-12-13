package creds

import (
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// systemReply describes what the fake agent answers.
type systemReply struct {
	community   string
	sysDescr    string
	sysObjectID []uint32
	upTicks     uint32
	sysName     string
	wrongReqID  bool
	errorStatus byte
}

// buildSystemResponse encodes a GetResponse for the four system OIDs.
func buildSystemResponse(r systemReply, reqID int32) []byte {
	vb := func(oid []uint32, value []byte) []byte {
		return berSequence(append(berTagLenVal(0x06, encodeOID(oid)), value...))
	}
	var varbinds []byte
	varbinds = append(varbinds, vb(oidSysDescr, berOctetString([]byte(r.sysDescr)))...)
	if r.sysObjectID != nil {
		varbinds = append(varbinds, vb(oidSysObjectID, berTagLenVal(0x06, encodeOID(r.sysObjectID)))...)
	} else {
		varbinds = append(varbinds, vb(oidSysObjectID, []byte{0x80, 0x00})...) // noSuchObject
	}
	ticks := make([]byte, 4)
	binary.BigEndian.PutUint32(ticks, r.upTicks)
	varbinds = append(varbinds, vb(oidSysUpTime, berTagLenVal(0x43, ticks))...)
	varbinds = append(varbinds, vb(oidSysName, berOctetString([]byte(r.sysName)))...)

	if r.wrongReqID {
		reqID++
	}
	id := make([]byte, 4)
	binary.BigEndian.PutUint32(id, uint32(reqID))
	pdu := berInteger(id)
	pdu = append(pdu, berInteger([]byte{r.errorStatus})...)
	pdu = append(pdu, berInteger([]byte{0x00})...)
	pdu = append(pdu, berSequence(varbinds)...)
	msg := berInteger([]byte{0x01})
	msg = append(msg, berOctetString([]byte(r.community))...)
	msg = append(msg, berTagLenVal(0xA2, pdu)...)
	return berSequence(msg)
}

// requestIDOf pulls the request id out of a GetRequest.
// It returns -1 for anything that is not a GetRequest.
func requestIDOf(data []byte) int32 {
	_, msg, _, ok := berNext(data)
	if !ok {
		return -1
	}
	_, _, msg, _ = berNext(msg) // version
	_, _, msg, _ = berNext(msg) // community
	tag, pdu, _, ok := berNext(msg)
	if !ok || tag != 0xA0 {
		return -1
	}
	_, idVal, _, _ := berNext(pdu)
	id, ok := berInt(idVal)
	if !ok {
		return -1
	}
	return int32(id)
}

func fakeSystemAgent(t *testing.T, reply systemReply) (host string, port int, requests *int32) {
	t.Helper()
	old := snmpSystemTimeout
	snmpSystemTimeout = 300 * time.Millisecond
	t.Cleanup(func() { snmpSystemTimeout = old })
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	var count int32
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			atomic.AddInt32(&count, 1)
			if extractSNMPCommunity(buf[:n]) != reply.community {
				continue
			}
			pc.WriteTo(buildSystemResponse(reply, requestIDOf(buf[:n])), addr)
		}
	}()
	h, p, _ := net.SplitHostPort(pc.LocalAddr().String())
	portNum, _ := strconv.Atoi(p)
	return h, portNum, &count
}

func TestQuerySNMPSystemReadsSystemGroup(t *testing.T) {
	descr := "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 12.2(55)SE5, RELEASE SOFTWARE (fc1)"
	host, port, _ := fakeSystemAgent(t, systemReply{
		community:   "s3cret",
		sysDescr:    descr,
		sysObjectID: []uint32{1, 3, 6, 1, 4, 1, 9, 1, 1208},
		upTicks:     123456,
		sysName:     "sw1",
	})
	info, err := QuerySNMPSystem(context.Background(), host, port, []string{"s3cret"})
	if err != nil || info == nil {
		t.Fatalf("QuerySNMPSystem = %v, %v", info, err)
	}
	if info.SysDescr != descr || info.SysObjectID != "1.3.6.1.4.1.9.1.1208" || info.SysName != "sw1" {
		t.Errorf("unexpected info %+v", info)
	}
	if info.SysUpTime != 1234560*time.Millisecond {
		t.Errorf("uptime = %v", info.SysUpTime)
	}
	if info.Community != "s3cret" {
		t.Errorf("community = %q", info.Community)
	}
}

func TestQuerySNMPSystemTriesCommunitiesInOrder(t *testing.T) {
	old := attemptDelay
	attemptDelay = time.Millisecond
	t.Cleanup(func() { attemptDelay = old })

	host, port, _ := fakeSystemAgent(t, systemReply{community: "second", sysDescr: "x"})
	info, err := QuerySNMPSystem(context.Background(), host, port, []string{"first", "second"})
	if err != nil || info == nil || info.Community != "second" {
		t.Fatalf("got %+v, %v", info, err)
	}
}

func TestQuerySNMPSystemNoAnswerIsNil(t *testing.T) {
	host, port, requests := fakeSystemAgent(t, systemReply{community: "other", sysDescr: "x"})
	info, err := QuerySNMPSystem(context.Background(), host, port, []string{"wrong"})
	if err != nil || info != nil {
		t.Fatalf("got %+v, %v; want nil, nil", info, err)
	}
	if n := atomic.LoadInt32(requests); n > int32(snmpSystemAttempts) {
		t.Errorf("sent %d requests for one community, cap is %d", n, snmpSystemAttempts)
	}
}

func TestQuerySNMPSystemRejectsMismatchedReplies(t *testing.T) {
	cases := map[string]systemReply{
		"wrong request id": {community: "c", sysDescr: "x", wrongReqID: true},
		"error status":     {community: "c", sysDescr: "x", errorStatus: 2},
	}
	for name, reply := range cases {
		t.Run(name, func(t *testing.T) {
			host, port, _ := fakeSystemAgent(t, reply)
			info, err := QuerySNMPSystem(context.Background(), host, port, []string{"c"})
			if err != nil || info != nil {
				t.Fatalf("got %+v, %v; want nil, nil", info, err)
			}
		})
	}
}

func TestSystemRequestIsGetOnly(t *testing.T) {
	pkt := snmpBuildSystemGet("public", 42)
	_, msg, _, _ := berNext(pkt)
	_, _, msg, _ = berNext(msg)
	_, _, msg, _ = berNext(msg)
	tag, _, _, _ := berNext(msg)
	if tag != 0xA0 {
		t.Fatalf("PDU tag %#x, want GetRequest 0xA0", tag)
	}
	if requestIDOf(pkt) != 42 {
		t.Error("request id not encoded")
	}
}

func TestParseSystemResponseMissingObjectID(t *testing.T) {
	resp := buildSystemResponse(systemReply{community: "c", sysDescr: "d"}, 7)
	info, ok := parseSystemResponse(resp, "c", 7)
	if !ok || info.SysObjectID != "" || info.SysDescr != "d" {
		t.Fatalf("got %+v ok=%v", info, ok)
	}
}

func TestParseSystemResponseRejectsGarbage(t *testing.T) {
	for _, data := range [][]byte{nil, {0x30}, {0x30, 0x05, 0x02}, []byte(strings.Repeat("\x30\x82\xff\xff", 4))} {
		if _, ok := parseSystemResponse(data, "c", 1); ok {
			t.Errorf("accepted garbage %x", data)
		}
	}
}

func TestDecodeOID(t *testing.T) {
	oid := []uint32{1, 3, 6, 1, 4, 1, 2636, 1, 1, 1, 2, 300}
	if got := decodeOID(encodeOID(oid)); got != "1.3.6.1.4.1.2636.1.1.1.2.300" {
		t.Errorf("round trip = %q", got)
	}
	if decodeOID([]byte{0x2b, 0x86}) != "" {
		t.Error("truncated arc accepted")
	}
	if decodeOID([]byte{0x2b, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}) != "" {
		t.Error("oversized arc accepted")
	}
}

func TestParseCommunities(t *testing.T) {
	got := parseCommunities(" public , ,private,public,a\x01b,x,y")
	want := []string{"public", "private", "x"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("parseCommunities = %q, want %q", got, want)
	}
	if len(parseCommunities(strings.Repeat("a", maxCommunityLen+1))) != 0 {
		t.Error("over-long community accepted")
	}
}

func TestMaskCommunity(t *testing.T) {
	if got := MaskCommunity("s3cret"); got != "s*** (6 chars)" {
		t.Errorf("MaskCommunity = %q", got)
	}
	if strings.Contains(MaskCommunity("s3cret"), "3cret") {
		t.Error("mask leaks the secret")
	}
}
