package discovery

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// smb2NegotiateReply builds a NetBIOS-framed SMB2 NEGOTIATE response.
func smb2NegotiateReply(dialect, secMode uint16) []byte {
	le := binary.LittleEndian
	msg := make([]byte, smb2HeaderLen+smb2NegotiateRespLen-1)
	copy(msg, "\xfeSMB")
	le.PutUint16(msg[4:], smb2HeaderLen)
	le.PutUint32(msg[16:], smb2FlagResponse)
	body := msg[smb2HeaderLen:]
	le.PutUint16(body[0:], smb2NegotiateRespLen)
	le.PutUint16(body[2:], secMode)
	le.PutUint16(body[4:], dialect)
	return netbiosFrame(msg)
}

// smb1NegotiateReply builds an NT LM 0.12 SMB1 NEGOTIATE response.
func smb1NegotiateReply(dialectIndex uint16, secMode byte) []byte {
	msg := make([]byte, 32, 32+1+34+2)
	copy(msg, "\xffSMB")
	msg[4] = smb1CmdNegotiate
	msg = append(msg, 17) // WordCount
	words := make([]byte, 34)
	binary.LittleEndian.PutUint16(words, dialectIndex)
	words[2] = secMode
	msg = append(msg, words...)
	msg = append(msg, 0, 0) // ByteCount
	return netbiosFrame(msg)
}

// fakeSMBServer answers each connection's SMB2 or SMB1 negotiate with the
// given reply (nil = close without answering), and checks the requests.
func fakeSMBServer(t *testing.T, smb2Reply, smb1Reply []byte) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var hdr [4]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
				req := make([]byte, n)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				switch string(req[:4]) {
				case "\xfeSMB":
					if binary.LittleEndian.Uint16(req[12:]) != 0 {
						t.Errorf("SMB2 command %d sent, only NEGOTIATE is allowed", binary.LittleEndian.Uint16(req[12:]))
					}
					if smb2Reply != nil {
						_, _ = c.Write(smb2Reply)
					}
				case "\xffSMB":
					if req[4] != smb1CmdNegotiate {
						t.Errorf("SMB1 command 0x%02x sent, only NEGOTIATE is allowed", req[4])
					}
					if smb1Reply != nil {
						_, _ = c.Write(smb1Reply)
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func weaknessCodes(ws []Weakness) map[string]string {
	out := map[string]string{}
	for _, w := range ws {
		out[w.Code] = w.Detail
	}
	return out
}

func TestInspectSMB(t *testing.T) {
	cases := []struct {
		name       string
		smb2, smb1 []byte
		want       []string
		absent     []string
		info       string
	}{
		{"signing required, no smb1", smb2NegotiateReply(0x0311, 0x03), nil,
			[]string{"smb-info"}, []string{"smb-signing-not-required", "smb1-enabled"}, "SMB2 dialect 3.1.1, signing required"},
		{"signing enabled only", smb2NegotiateReply(0x0302, 0x01), nil,
			[]string{"smb-info", "smb-signing-not-required"}, []string{"smb1-enabled"}, "SMB2 dialect 3.0.2, signing not required"},
		{"smb1 accepted", smb2NegotiateReply(0x0210, 0x03), smb1NegotiateReply(0, 0x0f),
			[]string{"smb-info", "smb1-enabled"}, []string{"smb-signing-not-required"}, ""},
		{"smb1 only, unsigned", nil, smb1NegotiateReply(0, 0x03),
			[]string{"smb-info", "smb1-enabled", "smb-signing-not-required"}, nil, ""},
		{"smb1 refused dialect", smb2NegotiateReply(0x0311, 0x03), smb1NegotiateReply(0xffff, 0),
			[]string{"smb-info"}, []string{"smb1-enabled"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			port := fakeSMBServer(t, tc.smb2, tc.smb1)
			got := weaknessCodes(InspectSMB(context.Background(), "127.0.0.1", port, 2*time.Second))
			for _, c := range tc.want {
				if _, ok := got[c]; !ok {
					t.Errorf("missing %s in %v", c, got)
				}
			}
			for _, c := range tc.absent {
				if _, ok := got[c]; ok {
					t.Errorf("unexpected %s in %v", c, got)
				}
			}
			if tc.info != "" && got["smb-info"] != tc.info {
				t.Errorf("smb-info = %q, want %q", got["smb-info"], tc.info)
			}
		})
	}
}

func TestInspectSMBSilentPortIsNotAFinding(t *testing.T) {
	port := fakeSMBServer(t, nil, nil)
	if ws := InspectSMB(context.Background(), "127.0.0.1", port, time.Second); ws != nil {
		t.Errorf("a port that answers no negotiate produced %v", ws)
	}
}

func TestSMB2NegotiateRequestLayout(t *testing.T) {
	req, err := smb2NegotiateRequest()
	if err != nil {
		t.Fatal(err)
	}
	msg := req[4:]
	le := binary.LittleEndian
	if n := int(req[1])<<16 | int(req[2])<<8 | int(req[3]); n != len(msg) {
		t.Fatalf("NetBIOS length %d, message %d", n, len(msg))
	}
	body := msg[smb2HeaderLen:]
	if le.Uint16(body[0:]) != 36 || int(le.Uint16(body[2:])) != len(smb2Dialects) {
		t.Fatal("bad negotiate body header")
	}
	off := int(le.Uint32(body[28:]))
	if off%8 != 0 || le.Uint16(body[32:]) != 2 {
		t.Fatalf("negotiate contexts at %d (count %d)", off, le.Uint16(body[32:]))
	}
	if le.Uint16(msg[off:]) != 1 || le.Uint16(msg[off+2:]) != 38 {
		t.Error("first context must be a 38-byte preauth-integrity context")
	}
	second := off + 8 + 38
	second += (8 - second%8) % 8
	if le.Uint16(msg[second:]) != 2 || second+8+6 != len(msg) {
		t.Error("second context must be the encryption context, ending the message")
	}
}

func TestParseSMBRepliesRejectGarbage(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("\xfeSMB"), make([]byte, 200)} {
		if _, _, ok := parseSMB2Negotiate(b); ok {
			t.Errorf("SMB2 parser accepted %x", b)
		}
		if ok, _ := parseSMB1Negotiate(b); ok {
			t.Errorf("SMB1 parser accepted %x", b)
		}
	}
	// A truncated SMB1 reply claiming 17 words must not be read past its end.
	short := smb1NegotiateReply(0, 0)[4:]
	if ok, _ := parseSMB1Negotiate(short[:36]); ok {
		t.Error("truncated SMB1 reply accepted")
	}
}
