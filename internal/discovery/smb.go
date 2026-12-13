package discovery

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// SMB negotiate inspection: one SMB2 NEGOTIATE (dialect, signing policy)
// and one SMB1 NEGOTIATE offering only "NT LM 0.12" (is SMB1 still on).
// Nothing past NEGOTIATE is sent: no session setup, no authentication.

// SMBPort is the direct-hosted SMB port the inspection targets.
const SMBPort = 445

const (
	smb2HeaderLen        = 64
	smb2NegotiateRespLen = 65 // StructureSize of a NEGOTIATE response
	smbSigningRequired   = 0x02
	smb2FlagResponse     = 0x00000001
	smb1CmdNegotiate     = 0x72
	smb1SecuritySignReq  = 0x08
	// maxSMBReply bounds one NetBIOS-framed reply; a negotiate response is
	// a few hundred bytes plus the server's SPNEGO hint.
	maxSMBReply = 64 << 10
)

var smb2Dialects = []uint16{0x0202, 0x0210, 0x0300, 0x0302, 0x0311}

// smbDialectName renders an SMB2 dialect revision ("3.1.1"), or hex.
func smbDialectName(d uint16) string {
	switch d {
	case 0x0202:
		return "2.0.2"
	case 0x0210:
		return "2.1"
	case 0x0300:
		return "3.0"
	case 0x0302:
		return "3.0.2"
	case 0x0311:
		return "3.1.1"
	}
	return fmt.Sprintf("0x%04x", d)
}

// SMBNegotiation is what the server's NEGOTIATE responses revealed.
type SMBNegotiation struct {
	SMB2            bool   // answered the SMB2 negotiate
	Dialect         string // negotiated SMB2 dialect ("3.1.1")
	SigningRequired bool   // SMB2 SecurityMode has SIGNING_REQUIRED
	SMB1            bool   // accepted an SMB1-only negotiate
	SMB1SigningReq  bool   // SMB1 SecurityMode requires signatures
}

// InspectSMB negotiates SMB on host:port and reports: an informational
// "smb-info" entry, "smb-signing-not-required" when the server accepts
// unsigned sessions, and "smb1-enabled" when it still speaks SMB1. A port
// that answers neither negotiate yields nil.
func InspectSMB(ctx context.Context, host string, port int, timeout time.Duration) []Weakness {
	n := NegotiateSMB(ctx, host, port, timeout)
	if !n.SMB2 && !n.SMB1 {
		return nil
	}
	return n.weaknesses(port)
}

// NegotiateSMB runs both negotiates; each failure only leaves its fields unset.
func NegotiateSMB(ctx context.Context, host string, port int, timeout time.Duration) SMBNegotiation {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	var n SMBNegotiation
	if req, err := smb2NegotiateRequest(); err == nil {
		if reply, err := smbExchange(ctx, addr, req, timeout); err == nil {
			if dialect, signReq, ok := parseSMB2Negotiate(reply); ok {
				n.SMB2, n.Dialect, n.SigningRequired = true, smbDialectName(dialect), signReq
			}
		}
	}
	if reply, err := smbExchange(ctx, addr, smb1NegotiateRequest(), timeout); err == nil {
		n.SMB1, n.SMB1SigningReq = parseSMB1Negotiate(reply)
	}
	return n
}

func (n SMBNegotiation) weaknesses(port int) []Weakness {
	var parts []string
	if n.SMB2 {
		parts = append(parts, "SMB2 dialect "+n.Dialect, "signing "+requiredWord(n.SigningRequired))
	}
	if n.SMB1 {
		parts = append(parts, "SMB1 accepted (signing "+requiredWord(n.SMB1SigningReq)+")")
	}
	out := []Weakness{{Port: port, Code: "smb-info", Detail: strings.Join(parts, ", ")}}
	// SMB2 governs modern clients; an SMB1-only server is judged by SMB1.
	if (n.SMB2 && !n.SigningRequired) || (!n.SMB2 && n.SMB1 && !n.SMB1SigningReq) {
		out = append(out, Weakness{Port: port, Code: "smb-signing-not-required",
			Detail: "the server accepts unsigned SMB sessions, enabling NTLM relay and session tampering"})
	}
	if n.SMB1 {
		out = append(out, Weakness{Port: port, Code: "smb1-enabled",
			Detail: "the server negotiated the SMB1 (NT LM 0.12) dialect"})
	}
	return out
}

func requiredWord(required bool) string {
	if required {
		return "required"
	}
	return "not required"
}

// smbExchange sends one NetBIOS-framed request and reads one framed reply.
func smbExchange(ctx context.Context, addr string, req []byte, timeout time.Duration) ([]byte, error) {
	conn, err := DialTCP(ctx, addr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x00 { // session message
		return nil, fmt.Errorf("smb: unexpected NetBIOS frame type 0x%02x", hdr[0])
	}
	size := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if size == 0 || size > maxSMBReply {
		return nil, fmt.Errorf("smb: reply length %d out of range", size)
	}
	reply := make([]byte, size)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	return reply, nil
}

// netbiosFrame prefixes msg with a NetBIOS session-message header.
func netbiosFrame(msg []byte) []byte {
	out := make([]byte, 4, 4+len(msg))
	out[1], out[2], out[3] = byte(len(msg)>>16), byte(len(msg)>>8), byte(len(msg))
	return append(out, msg...)
}

func pad8(b []byte) []byte {
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	return b
}

// smb2NegotiateRequest builds an SMB2 NEGOTIATE offering 2.0.2 through
// 3.1.1, with the preauth-integrity and encryption contexts 3.1.1 requires.
func smb2NegotiateRequest() ([]byte, error) {
	var guid [16]byte
	var salt [32]byte
	if _, err := rand.Read(guid[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	le := binary.LittleEndian

	msg := make([]byte, smb2HeaderLen, 256)
	copy(msg, "\xfeSMB")
	le.PutUint16(msg[4:], smb2HeaderLen) // StructureSize
	le.PutUint16(msg[12:], 0)            // Command NEGOTIATE
	le.PutUint16(msg[14:], 1)            // CreditRequest

	body := make([]byte, 36)
	le.PutUint16(body[0:], 36)                        // StructureSize
	le.PutUint16(body[2:], uint16(len(smb2Dialects))) // DialectCount
	le.PutUint16(body[4:], 0x0001)                    // SecurityMode: signing enabled
	copy(body[12:28], guid[:])                        // ClientGuid
	msg = append(msg, body...)
	for _, d := range smb2Dialects {
		msg = le.AppendUint16(msg, d)
	}
	msg = pad8(msg)
	ctxOffset := len(msg)
	le.PutUint32(msg[smb2HeaderLen+28:], uint32(ctxOffset)) // NegotiateContextOffset
	le.PutUint16(msg[smb2HeaderLen+32:], 2)                 // NegotiateContextCount

	// SMB2_PREAUTH_INTEGRITY_CAPABILITIES: one hash (SHA-512), 32-byte salt.
	preauth := le.AppendUint16(nil, 1)
	preauth = le.AppendUint16(preauth, 32)
	preauth = le.AppendUint16(preauth, 0x0001)
	preauth = append(preauth, salt[:]...)
	msg = appendNegContext(msg, 0x0001, preauth)
	msg = pad8(msg)
	// SMB2_ENCRYPTION_CAPABILITIES: AES-128-GCM, AES-128-CCM.
	enc := le.AppendUint16(nil, 2)
	enc = le.AppendUint16(enc, 0x0002)
	enc = le.AppendUint16(enc, 0x0001)
	msg = appendNegContext(msg, 0x0002, enc)
	return netbiosFrame(msg), nil
}

func appendNegContext(msg []byte, typ uint16, data []byte) []byte {
	msg = binary.LittleEndian.AppendUint16(msg, typ)
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(data)))
	msg = append(msg, 0, 0, 0, 0)
	return append(msg, data...)
}

// parseSMB2Negotiate reads the dialect and signing policy from a
// successful SMB2 NEGOTIATE response.
func parseSMB2Negotiate(reply []byte) (dialect uint16, signingRequired, ok bool) {
	le := binary.LittleEndian
	if len(reply) < smb2HeaderLen+8 || string(reply[:4]) != "\xfeSMB" {
		return 0, false, false
	}
	status := le.Uint32(reply[8:])
	command := le.Uint16(reply[12:])
	flags := le.Uint32(reply[16:])
	if status != 0 || command != 0 || flags&smb2FlagResponse == 0 {
		return 0, false, false
	}
	body := reply[smb2HeaderLen:]
	if le.Uint16(body[0:]) != smb2NegotiateRespLen {
		return 0, false, false
	}
	secMode := le.Uint16(body[2:])
	dialect = le.Uint16(body[4:])
	if dialect == 0x02ff || dialect < 0x0202 {
		return 0, false, false
	}
	return dialect, secMode&smbSigningRequired != 0, true
}

// smb1NegotiateRequest builds an SMB1 NEGOTIATE offering only NT LM 0.12,
// so a server that has SMB1 disabled cannot upgrade it to SMB2.
func smb1NegotiateRequest() []byte {
	msg := make([]byte, 32)
	copy(msg, "\xffSMB")
	msg[4] = smb1CmdNegotiate
	msg[9] = 0x18                                   // Flags: canonical paths, case-insensitive
	binary.LittleEndian.PutUint16(msg[10:], 0x4001) // Flags2: NT status, long names
	dialects := []byte("\x02NT LM 0.12\x00")
	msg = append(msg, 0) // WordCount
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(dialects)))
	msg = append(msg, dialects...)
	return netbiosFrame(msg)
}

// parseSMB1Negotiate reports whether the reply accepts our only dialect,
// and whether it requires message signing.
func parseSMB1Negotiate(reply []byte) (accepted, signingRequired bool) {
	if len(reply) < 32+1+2 || string(reply[:4]) != "\xffSMB" || reply[4] != smb1CmdNegotiate {
		return false, false
	}
	if binary.LittleEndian.Uint32(reply[5:]) != 0 { // NT status
		return false, false
	}
	wordCount := int(reply[32])
	if wordCount < 1 || len(reply) < 33+2*wordCount {
		return false, false
	}
	if binary.LittleEndian.Uint16(reply[33:]) != 0 { // DialectIndex: 0 = NT LM 0.12
		return false, false
	}
	// NT LM 0.12 replies carry 17 words; SecurityMode is the byte after
	// DialectIndex.
	if wordCount >= 17 {
		signingRequired = reply[35]&smb1SecuritySignReq != 0
	}
	return true, signingRequired
}
