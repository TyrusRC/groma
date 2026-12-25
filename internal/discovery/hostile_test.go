package discovery

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// serveRaw runs a loopback server that reads want bytes, writes reply and
// hangs up. It returns the port and the number of connections so far.
func serveRaw(t *testing.T, want int, reply []byte) (int, *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var conns atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := io.ReadFull(c, make([]byte, want)); err != nil {
					return
				}
				_, _ = c.Write(reply)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, &conns
}

func TestInspectRDPHostileReplies(t *testing.T) {
	confirm := func(rest ...byte) []byte {
		b := []byte{3, 0, 0, byte(11 + len(rest)), 6, 0xd0, 0, 0, 0, 0, 0}
		return append(b, rest...)
	}
	for name, reply := range map[string][]byte{
		"nothing":             nil,
		"not TPKT":            []byte("HTTP/1.1 400 Bad Request\r\n\r\n"),
		"huge length":         {3, 0, 0xff, 0xff},
		"tiny length":         {3, 0, 0, 4},
		"cut body":            {3, 0, 0, 19, 14, 0xd0},
		"not a confirm":       {3, 0, 0, 11, 6, 0x80, 0, 0, 0, 0, 0},
		"truncated structure": confirm(2, 0, 8),
		"unknown structure":   confirm(9, 0, 8, 0, 0, 0, 0, 0),
	} {
		t.Run(name, func(t *testing.T) {
			port, _ := serveRaw(t, 19, reply)
			ws, err := InspectRDP(context.Background(), "127.0.0.1", port, 2*time.Second)
			if err == nil || len(ws) != 0 {
				t.Fatalf("ws %v err %v", ws, err)
			}
		})
	}
}

func TestInspectRDPNoNegotiation(t *testing.T) {
	port, _ := serveRaw(t, 19, []byte{3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 0, 0})
	ws, err := InspectRDP(context.Background(), "127.0.0.1", port, 2*time.Second)
	if err != nil || len(ws) != 2 || ws[0].Code != "rdp-nla-not-required" || ws[1].Code != "rdp-standard-security" {
		t.Fatalf("ws %v err %v", ws, err)
	}
}

func TestInspectSTARTTLSTemporary(t *testing.T) {
	for name, c := range map[string]struct {
		protocol, greeting string
		replies            []string
	}{
		"smtp greeting": {"smtp", "421 busy\r\n", nil},
		"smtp upgrade":  {"smtp", "220 hi\r\n", []string{"250 ok\r\n", "454 TLS not available\r\n"}},
		"ftp":           {"ftp", "421 too many users\r\n", nil},
		"imap greeting": {"imap", "* BYE overloaded\r\n", nil},
		"imap upgrade":  {"imap", "* OK hi\r\n", []string{"* BYE shutting down\r\n"}},
		"pop3 greeting": {"pop3", "-ERR busy\r\n", nil},
		"pop3 upgrade":  {"pop3", "+OK hi\r\n", []string{"-ERR [SYS/TEMP] later\r\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			port := serveLines(t, c.greeting, c.replies, false)
			ws, err := InspectSTARTTLS(context.Background(), "127.0.0.1", port, c.protocol, 2*time.Second)
			if !errors.Is(err, errSTARTTLSTemporary) || len(ws) != 0 {
				t.Fatalf("ws %v err %v", ws, err)
			}
		})
	}
}

func TestInspectSTARTTLSRetried(t *testing.T) {
	port, conns := serveRaw(t, 0, []byte("421 busy\r\n"))
	_, err := InspectSTARTTLS(context.Background(), "127.0.0.1", port, "smtp", 2*time.Second)
	if !errors.Is(err, errSTARTTLSTemporary) || conns.Load() != 2 {
		t.Fatalf("connections %d err %v", conns.Load(), err)
	}
}

func TestInspectSTARTTLSRefused(t *testing.T) {
	for name, c := range map[string]struct {
		protocol, greeting string
		replies            []string
	}{
		"smtp": {"smtp", "554 go away\r\n", nil},
		"ftp":  {"ftp", "220 hi\r\n", []string{"530 no\r\n"}},
		"imap": {"imap", "* OK hi\r\n", []string{"a1 BAD unknown\r\n"}},
		"pop3": {"pop3", "+OK hi\r\n", []string{"-ERR unknown command\r\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			port := serveLines(t, c.greeting, c.replies, false)
			ws, err := InspectSTARTTLS(context.Background(), "127.0.0.1", port, c.protocol, 2*time.Second)
			if err != nil || len(ws) != 0 {
				t.Fatalf("ws %v err %v", ws, err)
			}
		})
	}
}

// A continuation line with a space in the fourth position does not end the
// reply.
func TestInspectSTARTTLSContinuation(t *testing.T) {
	port := serveLines(t, "220-hi\r\nFYI read this\r\n220 ready\r\n",
		[]string{"250-mail\r\n    indented\r\n250 STARTTLS\r\n", "220 go\r\n"}, true)
	ws, err := InspectSTARTTLS(context.Background(), "127.0.0.1", port, "smtp", 2*time.Second)
	if err != nil || len(ws) == 0 {
		t.Fatalf("ws %v err %v", ws, err)
	}
}

func TestInspectSTARTTLSOversized(t *testing.T) {
	for name, reply := range map[string]string{
		"long line":      "220 " + strings.Repeat("a", 4*maxStartTLSLine) + "\r\n",
		"endless reply":  strings.Repeat("220-more\r\n", 10*maxStartTLSLines),
		"no newline":     strings.Repeat("a", 2*maxStartTLSLine*maxStartTLSLines),
		"long then ends": strings.Repeat("220-"+strings.Repeat("a", 1000)+"\r\n", 100),
	} {
		t.Run(name, func(t *testing.T) {
			port, _ := serveRaw(t, 0, []byte(reply))
			ws, err := InspectSTARTTLS(context.Background(), "127.0.0.1", port, "smtp", 2*time.Second)
			if err == nil || len(ws) != 0 {
				t.Fatalf("ws %v err %v", ws, err)
			}
		})
	}
}

func TestWeakHostKeyForms(t *testing.T) {
	for name, weak := range map[string]bool{
		"ssh-dss":                                  true,
		"ssh-rsa-cert-v01@openssh.com":             true,
		"ssh-dss-cert-v01@openssh.com":             true,
		"rsa-sha2-256-cert-v01@openssh.com":        false,
		"ssh-ed25519-cert-v01@openssh.com":         false,
		"ecdsa-sha2-nistp256-cert-v01@openssh.com": false,
	} {
		if isWeakHostKey(name) != weak {
			t.Errorf("isWeakHostKey(%q) = %v", name, !weak)
		}
	}
}
