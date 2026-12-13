package creds

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Negative-control regression tests: a peer that accepts any credential
// must never produce a default-credential finding.

func TestVNCAcceptAnyPasswordIsNotAHit(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		c.Write([]byte("RFB 003.008\n"))
		var ver [12]byte
		mongoReadFull(c, ver[:])
		c.Write([]byte{1, 2})
		var sel [1]byte
		mongoReadFull(c, sel[:])
		c.Write([]byte("0123456789ABCDEF"))
		var resp [16]byte
		mongoReadFull(c, resp[:])
		c.Write([]byte{0, 0, 0, 0})
	})
	hit, err := CheckVNC(context.Background(), host, port, []Pair{{"", "password"}})
	if err != nil || hit != nil {
		t.Errorf("accept-anything VNC must yield no hit, got %+v err=%v", hit, err)
	}
}

func TestLDAPAcceptAnyBindIsNotAHit(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		buf := make([]byte, 4096)
		if n, _ := c.Read(buf); n > 0 {
			c.Write(fakeLDAPBuildBindResponse(1, 0))
		}
	})
	hit, err := CheckLDAP(context.Background(), host, port, []Pair{{"cn=admin,dc=example,dc=com", "admin"}})
	if err != nil || hit != nil {
		t.Errorf("accept-anything LDAP must yield no hit, got %+v err=%v", hit, err)
	}
}

// Servers commonly treat an empty-password bind as an anonymous bind that
// succeeds for any DN; that is not a default credential.
func TestLDAPAnonymousBindIsNotADefaultCredential(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		buf := make([]byte, 4096)
		n, _ := c.Read(buf)
		if n == 0 {
			return
		}
		_, pass := fakeLDAPExtractBind(buf[:n])
		code := byte(49)
		if pass == "" {
			code = 0
		}
		c.Write(fakeLDAPBuildBindResponse(1, code))
	})
	hit, err := CheckLDAP(context.Background(), host, port, []Pair{{"cn=admin,dc=example,dc=com", ""}})
	if err != nil || hit != nil {
		t.Errorf("anonymous bind must not be a hit, got %+v err=%v", hit, err)
	}
}

func TestSNMPAnswerEveryCommunityIsNotAHit(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(snmpBuildGetResponse(extractSNMPCommunity(buf[:n]), 1), addr)
		}
	}()
	host, portStr, _ := net.SplitHostPort(pc.LocalAddr().String())
	port := mustAtoi(t, portStr)

	hit, err := CheckSNMP(context.Background(), host, port, []Pair{{"", "public"}})
	if err != nil || hit != nil {
		t.Errorf("device answering every community must yield no hit, got %+v err=%v", hit, err)
	}
}

func TestMSSQLAcceptAnyLoginIsNotAHit(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		var hdr [8]byte
		if _, err := mongoReadFull(c, hdr[:]); err != nil {
			return
		}
		body := make([]byte, int(binary.BigEndian.Uint16(hdr[2:4]))-8)
		mongoReadFull(c, body)
		fakeMSSQLSendLoginAck(c)
	})
	hit, err := CheckMSSQL(context.Background(), host, port, []Pair{{"sa", "sa"}})
	if err != nil || hit != nil {
		t.Errorf("accept-anything MSSQL must yield no hit, got %+v err=%v", hit, err)
	}
}

func TestMemcachedAnswerEverythingIsNotAHit(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		buf := make([]byte, 256)
		if n, _ := c.Read(buf); n > 0 {
			c.Write([]byte("STAT pid 1\r\nEND\r\n"))
		}
	})
	hit, err := CheckMemcached(context.Background(), host, port, nil)
	if err != nil || hit != nil {
		t.Errorf("peer answering STAT to garbage must yield no hit, got %+v err=%v", hit, err)
	}
}

func TestFTPLockoutMessagesStopAttempts(t *testing.T) {
	var connections atomic.Int32
	host, port := serve(t, func(c net.Conn) {
		connections.Add(1)
		r := bufio.NewReader(c)
		c.Write([]byte("220 ready\r\n"))
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "USER"):
				c.Write([]byte("331 need password\r\n"))
			case strings.HasPrefix(line, "PASS"):
				c.Write([]byte("530 Too many failed logins, account locked\r\n"))
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := CheckFTP(ctx, host, port, DefaultPairs["ftp"])
	if !errors.Is(err, ErrLockoutSuspected) {
		t.Fatalf("want ErrLockoutSuspected, got %v", err)
	}
	if got := connections.Load(); got > 1+maxConsecutiveLockoutSignals {
		t.Errorf("kept trying against a locking target: %d connections", got)
	}
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	var n int
	for _, ch := range s {
		n = n*10 + int(ch-'0')
	}
	return n
}
