package legacyprotocol

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/discovery"
)

// fakeFTP serves a scripted FTP dialogue: greeting first, then one reply
// per command, chosen by the command verb.
func fakeFTP(t *testing.T, greeting string, replies map[string]string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = c.Write([]byte(greeting))
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					verb := strings.Fields(line)[0]
					if verb == "QUIT" {
						return
					}
					_, _ = c.Write([]byte(replies[verb]))
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestFTPAnonymousLoginWithMultiLineGreeting(t *testing.T) {
	// A multi-line greeting used to be read as one line, so every later
	// reply was read one step behind and the 230 was never seen.
	port := fakeFTP(t,
		"220-Welcome to the archive\r\n220-Second line\r\n220 Ready\r\n",
		map[string]string{
			"USER": "331 Please specify the password.\r\n",
			"PASS": "230-Login successful.\r\n230-Have fun.\r\n230 Done\r\n",
		})
	r := discovery.PortResult{Port: port, Open: true, Checked: true, Banner: "220-Welcome to the archive FTP"}
	f := ftpAnonymousLogin(context.Background(), "127.0.0.1", r)
	if f == nil {
		t.Fatal("anonymous login accepted after a multi-line greeting must be reported")
	}
	if !strings.Contains(f.Evidence, "230") || !strings.Contains(f.Evidence, "331") {
		t.Errorf("evidence should quote the replies: %q", f.Evidence)
	}
}

func TestFTPAnonymousLoginRejected(t *testing.T) {
	port := fakeFTP(t, "220 Ready\r\n", map[string]string{
		"USER": "331 Password required\r\n",
		"PASS": "530 Login incorrect.\r\n",
	})
	if f := ftpAnonymousLogin(context.Background(), "127.0.0.1", discovery.PortResult{Port: port, Open: true}); f != nil {
		t.Errorf("530 must not be a finding: %+v", f)
	}
}

func TestFTPEvidenceIsSanitized(t *testing.T) {
	port := fakeFTP(t, "220 Ready\r\n", map[string]string{
		"USER": "331 ok\x1b]0;pwned\x07\r\n",
		"PASS": "230 in\x1b[2J\r\n",
	})
	f := ftpAnonymousLogin(context.Background(), "127.0.0.1", discovery.PortResult{Port: port, Open: true})
	if f == nil {
		t.Fatal("expected a finding")
	}
	if strings.ContainsAny(f.Evidence, "\x1b\x07") {
		t.Errorf("evidence carries terminal escapes: %q", f.Evidence)
	}
}

func TestDetectRunsFTPCheckOnNonStandardFTPPort(t *testing.T) {
	port := fakeFTP(t, "220 ProFTPD 1.3.5 Server\r\n", map[string]string{
		"USER": "331 Password required\r\n",
		"PASS": "230 Anonymous access granted\r\n",
	})
	results := []discovery.PortResult{{Port: port, Open: true, Checked: true, Banner: "220 ProFTPD 1.3.5 Server"}}
	fs := Detect(context.Background(), "127.0.0.1", results)
	if len(fs) != 1 || fs[0].Type != "ftp_anonymous_login" {
		t.Fatalf("FTP fingerprinted on port %d must be checked: %+v", port, fs)
	}
}

func TestIsFTPDoesNotClaimOtherServices(t *testing.T) {
	for _, r := range []discovery.PortResult{
		{Port: 2525, Banner: "220 mx.example.com ESMTP Postfix"},
		{Port: 2222, Banner: "SSH-2.0-OpenSSH_9.6"},
		{Port: 8080},
	} {
		if isFTP(r) {
			t.Errorf("%+v is not FTP", r)
		}
	}
}

func TestReadFTPReply(t *testing.T) {
	cases := []struct {
		in, code, last string
		wantErr        bool
	}{
		{"220 Ready\r\n", "220", "220 Ready", false},
		{"220-a\r\n220-b\r\n 220 indented continuation\r\n220 end\r\nNEXT", "220", "220 end", false},
		{"230\r\n", "230", "230", false},
		{"hello\r\n", "", "", true},
		{"220-never ends\r\n", "", "", true},
		{"220-" + strings.Repeat("A", 5000) + "\r\n", "", "", true},
	}
	for _, c := range cases {
		code, last, err := readFTPReply(bufio.NewReader(strings.NewReader(c.in)))
		if (err != nil) != c.wantErr || code != c.code || last != c.last {
			t.Errorf("%q: got (%q, %q, %v)", c.in, code, last, err)
		}
	}
}
