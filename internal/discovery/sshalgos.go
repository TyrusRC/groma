package discovery

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/TyrusRC/groma/internal/netutil"
)

// SSH transport message number for SSH_MSG_KEXINIT (RFC 4253 §12).
const msgKexInit = 20

const (
	// maxSSHPreambleLines and maxSSHLineBytes bound the lines read before
	// the identification string (RFC 4253 §4.2 caps that string at 255
	// bytes; the slack tolerates sloppy servers).
	maxSSHPreambleLines = 32
	maxSSHLineBytes     = 1024
	// maxSSHPacketLen is the RFC 4253 §6.1 recommended maximum packet.
	maxSSHPacketLen = 35000
)

// SSHAlgos is the set of algorithms a server offers in its KEXINIT, the
// one packet it sends before any authentication. Client→server and
// server→server lists are merged (they are near-always identical) and
// de-duplicated.
type SSHAlgos struct {
	Kex     []string
	HostKey []string
	Ciphers []string
	MACs    []string
}

// InspectSSH connects, exchanges SSH identification strings, reads the
// server's KEXINIT, and reports deprecated algorithms. It authenticates
// nothing. If the port is not SSH (no "SSH-" identification line) it
// returns nil — only a real SSH server is ever reported on.
func InspectSSH(ctx context.Context, host string, port int, timeout time.Duration) []Weakness {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := DialTCP(ctx, addr, timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Everything this probe reads — pre-banner lines, the identification
	// string and one KEXINIT packet — fits well inside this cap.
	r := bufio.NewReader(io.LimitReader(conn, maxSSHPreambleLines*maxSSHLineBytes+maxSSHPacketLen+4))
	// Read the server identification string. RFC 4253 allows a few
	// informational lines before the "SSH-" line; cap the lines and their
	// length so a chatty or non-SSH service can't hang us or fill memory.
	sawSSH := false
	for i := 0; i < maxSSHPreambleLines; i++ {
		line, err := netutil.ReadLineLimited(r, maxSSHLineBytes)
		if err != nil {
			return nil
		}
		if strings.HasPrefix(line, "SSH-") {
			sawSSH = true
			break
		}
	}
	if !sawSSH {
		return nil
	}
	if _, err := conn.Write([]byte("SSH-2.0-groma\r\n")); err != nil {
		return nil
	}

	payload, err := readSSHPacket(r)
	if err != nil {
		return nil
	}
	algos, err := parseKexInit(payload)
	if err != nil {
		return nil
	}
	return weakSSHAlgorithms(port, algos)
}

// readSSHPacket reads one unencrypted binary packet (RFC 4253 §6) and
// returns its payload (message type + body), stripping the length and
// random padding.
func readSSHPacket(r *bufio.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	packetLen := binary.BigEndian.Uint32(lenBuf[:])
	// Sanity-bound the length so a hostile/garbage server can't make us
	// allocate huge buffers; 35000 is the RFC-recommended max packet.
	if packetLen < 2 || packetLen > maxSSHPacketLen {
		return nil, fmt.Errorf("ssh: implausible packet length %d", packetLen)
	}
	buf := make([]byte, packetLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	padLen := int(buf[0])
	if padLen+1 > len(buf) {
		return nil, fmt.Errorf("ssh: padding %d exceeds packet", padLen)
	}
	return buf[1 : len(buf)-padLen], nil
}

// parseKexInit extracts the algorithm name-lists from a KEXINIT payload:
// message type, 16-byte cookie, then kex / host-key / enc(c2s) / enc(s2c)
// / mac(c2s) / mac(s2c) name-lists (RFC 4253 §7.1).
// maxSSHAlgoNames bounds how many names of one KEXINIT list are kept.
const maxSSHAlgoNames = 64

func parseKexInit(payload []byte) (*SSHAlgos, error) {
	if len(payload) < 17 || payload[0] != msgKexInit {
		return nil, fmt.Errorf("ssh: not a KEXINIT packet")
	}
	off := 17 // 1 message-type byte + 16-byte cookie

	read := func() ([]string, error) {
		if off+4 > len(payload) {
			return nil, io.ErrUnexpectedEOF
		}
		// Compare in uint64 so a huge attacker-supplied length cannot
		// overflow int on a 32-bit build.
		n64 := uint64(binary.BigEndian.Uint32(payload[off:]))
		off += 4
		if n64 > uint64(len(payload)-off) {
			return nil, io.ErrUnexpectedEOF
		}
		n := int(n64)
		s := string(payload[off : off+n])
		off += n
		if s == "" {
			return nil, nil
		}
		// Names come from the server: sanitise each and cap the list so a
		// hostile server cannot forge report lines or bloat evidence.
		parts := strings.Split(s, ",")
		if len(parts) > maxSSHAlgoNames {
			parts = parts[:maxSSHAlgoNames]
		}
		for i, name := range parts {
			parts[i] = netutil.SanitizeText(name, 64)
		}
		return parts, nil
	}

	kex, err := read()
	if err != nil {
		return nil, err
	}
	hostKey, err := read()
	if err != nil {
		return nil, err
	}
	encC2S, err := read()
	if err != nil {
		return nil, err
	}
	encS2C, err := read()
	if err != nil {
		return nil, err
	}
	macC2S, err := read()
	if err != nil {
		return nil, err
	}
	macS2C, err := read()
	if err != nil {
		return nil, err
	}
	return &SSHAlgos{
		Kex:     kex,
		HostKey: hostKey,
		Ciphers: mergeDedup(encC2S, encS2C),
		MACs:    mergeDedup(macC2S, macS2C),
	}, nil
}

func mergeDedup(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// weakSSHAlgorithms flags deprecated key-exchange, cipher, and MAC
// algorithms. Each category yields at most one finding listing the
// offending algorithms. Membership is decided by explicit rules below;
// anything not matched is left alone, so a modern server reports clean.
func weakSSHAlgorithms(port int, a *SSHAlgos) []Weakness {
	var w []Weakness
	if bad := filter(a.Kex, isWeakKex); len(bad) > 0 {
		w = append(w, Weakness{Port: port, Code: "ssh-weak-kex",
			Detail: "deprecated key-exchange offered: " + strings.Join(bad, ", ")})
	}
	if bad := filter(a.Ciphers, isWeakCipher); len(bad) > 0 {
		w = append(w, Weakness{Port: port, Code: "ssh-weak-cipher",
			Detail: "weak cipher offered: " + strings.Join(bad, ", ")})
	}
	if bad := filter(a.MACs, isWeakMAC); len(bad) > 0 {
		w = append(w, Weakness{Port: port, Code: "ssh-weak-mac",
			Detail: "weak MAC offered: " + strings.Join(bad, ", ")})
	}
	return w
}

func filter(names []string, weak func(string) bool) []string {
	var out []string
	for _, n := range names {
		if weak(n) {
			out = append(out, n)
		}
	}
	return out
}

// isWeakKex flags SHA-1-based and 1024-bit-group key exchanges (incl. the
// classic diffie-hellman-group1-sha1 and group-exchange-sha1).
func isWeakKex(name string) bool {
	return strings.HasSuffix(name, "sha1") ||
		strings.Contains(name, "group1-") ||
		strings.HasPrefix(name, "rsa1024-")
}

// isWeakCipher flags arcfour, single-DES, CAST, Blowfish, 3DES, and all
// CBC-mode ciphers (CBC is vulnerable to well-known plaintext-recovery
// attacks in SSH).
func isWeakCipher(name string) bool {
	switch {
	case strings.HasPrefix(name, "arcfour"),
		strings.HasPrefix(name, "3des"),
		strings.HasPrefix(name, "des-"),
		strings.HasPrefix(name, "blowfish"),
		strings.HasPrefix(name, "cast128"),
		strings.HasPrefix(name, "rijndael"),
		strings.HasSuffix(name, "-cbc"),
		name == "none":
		return true
	}
	return false
}

// isWeakMAC flags MD5-based, 96-bit-truncated, 64-bit, and absent MACs.
func isWeakMAC(name string) bool {
	switch {
	case strings.Contains(name, "md5"),
		strings.HasSuffix(name, "-96"),
		strings.Contains(name, "umac-64"),
		strings.Contains(name, "ripemd160"),
		name == "none":
		return true
	}
	return false
}
