package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"testing"
	"time"
)

func nameList(s string) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(len(s)))
	return append(b, []byte(s)...)
}

func buildKexInitPayload(kex, hostKey, enc, mac string) []byte {
	p := []byte{msgKexInit}
	p = append(p, make([]byte, 16)...) // cookie
	for _, nl := range []string{kex, hostKey, enc, enc, mac, mac, "none", "none", "", ""} {
		p = append(p, nameList(nl)...)
	}
	p = append(p, 0)                  // first_kex_packet_follows
	p = append(p, make([]byte, 4)...) // reserved uint32
	return p
}

func buildSSHPacket(payload []byte) []byte {
	const padLen = 4
	packetLen := 1 + len(payload) + padLen
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, uint32(packetLen))
	out = append(out, byte(padLen))
	out = append(out, payload...)
	out = append(out, make([]byte, padLen)...)
	return out
}

func TestWeakSSHAlgorithms(t *testing.T) {
	// A mix of weak and strong in every category.
	a := &SSHAlgos{
		Kex:     []string{"diffie-hellman-group1-sha1", "curve25519-sha256"},
		Ciphers: []string{"aes128-cbc", "aes256-gcm@openssh.com", "3des-cbc"},
		MACs:    []string{"hmac-md5", "hmac-sha2-256"},
	}
	got := codes(weakSSHAlgorithms(22, a))
	for _, want := range []string{"ssh-weak-kex", "ssh-weak-cipher", "ssh-weak-mac"} {
		if !got[want] {
			t.Errorf("expected %s, got %v", want, got)
		}
	}

	// A modern-only server must report nothing.
	strong := &SSHAlgos{
		Kex:     []string{"curve25519-sha256", "diffie-hellman-group14-sha256"},
		Ciphers: []string{"aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"},
		MACs:    []string{"hmac-sha2-256", "hmac-sha2-512-etm@openssh.com"},
	}
	if ws := weakSSHAlgorithms(22, strong); len(ws) != 0 {
		t.Errorf("modern server should report no weaknesses, got %+v", ws)
	}
}

func TestParseKexInit(t *testing.T) {
	payload := buildKexInitPayload(
		"curve25519-sha256,diffie-hellman-group1-sha1",
		"ssh-ed25519",
		"aes256-gcm@openssh.com,aes128-cbc",
		"hmac-sha2-256,hmac-md5",
	)
	a, err := parseKexInit(payload)
	if err != nil {
		t.Fatalf("parseKexInit: %v", err)
	}
	if len(a.Kex) != 2 || a.Kex[1] != "diffie-hellman-group1-sha1" {
		t.Errorf("kex parse wrong: %v", a.Kex)
	}
	// c2s and s2c are identical here, so merge+dedup leaves 2 ciphers.
	if len(a.Ciphers) != 2 {
		t.Errorf("expected 2 deduped ciphers, got %v", a.Ciphers)
	}

	if _, err := parseKexInit([]byte{1, 2, 3}); err == nil {
		t.Error("expected error for non-KEXINIT payload")
	}
}

func TestInspectSSHWeakServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("SSH-2.0-FakeSSH_1.0\r\n"))
		payload := buildKexInitPayload(
			"diffie-hellman-group1-sha1,curve25519-sha256",
			"ssh-ed25519",
			"aes128-cbc,aes256-gcm@openssh.com",
			"hmac-md5,hmac-sha2-256",
		)
		c.Write(buildSSHPacket(payload))
		// drain the client's identification line so Write above isn't racing a close
		buf := make([]byte, 64)
		c.Read(buf)
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	res, err := InspectSSH(context.Background(), host, port, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ws := res.Weaknesses
	got := codes(ws)
	for _, want := range []string{"ssh-weak-kex", "ssh-weak-cipher", "ssh-weak-mac"} {
		if !got[want] {
			t.Errorf("InspectSSH: expected %s, got %+v", want, ws)
		}
	}
}

func TestInspectSSHNonSSHPortIsSilent(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("220 smtp.example.com ESMTP\r\n")) // not SSH
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	if res, err := InspectSSH(context.Background(), host, port, 2*time.Second); err == nil || res.Weaknesses != nil {
		t.Errorf("non-SSH port must yield no findings, got %+v", res)
	}
}

func TestInspectSSHBoundsPreambleLines(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		chunk := make([]byte, 4096)
		for i := range chunk {
			chunk[i] = 'A'
		}
		for i := 0; i < 4096; i++ { // 16 MiB without a newline
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	start := time.Now()
	if res, err := InspectSSH(context.Background(), "127.0.0.1", port, 3*time.Second); err == nil || res.Weaknesses != nil {
		t.Errorf("non-SSH stream must be silent: %+v", res)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("an overlong line must be rejected promptly, not read to the deadline")
	}
}
