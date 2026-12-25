package audit

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/TyrusRC/groma/inventory"
)

// inventoryServer is an SSH server on loopback that records everything a
// client does.
type inventoryServer struct {
	ln     net.Listener
	reject bool                 // refuse every key
	serve  func(ch ssh.Channel) // answers the command; the caller then sends exit 0

	mu       sync.Mutex
	conns    int
	auths    int      // authentication requests, "none" included
	keys     int      // public keys offered
	commands []string // exec payloads
	others   []string // any other request or channel type
	sessions int
}

func testSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return toSigner(t, priv, err)
}

func testECDSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return toSigner(t, priv, err)
}

func toSigner(t *testing.T, priv crypto.PrivateKey, err error) ssh.Signer {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func startInventoryServer(t *testing.T, addr string, s *inventoryServer, hostKeys ...ssh.Signer) *inventoryServer {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("cannot listen on %s: %v", addr, err)
	}
	s.ln = ln
	conf := &ssh.ServerConfig{
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.keys++
			if s.reject {
				return nil, errors.New("refused")
			}
			return nil, nil
		},
		AuthLogCallback: func(ssh.ConnMetadata, string, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.auths++
		},
	}
	for _, k := range hostKeys {
		conf.AddHostKey(k)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns++
			s.mu.Unlock()
			wg.Go(func() { s.handle(conn, conf) })
		}
	})
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	return s
}

func (s *inventoryServer) handle(conn net.Conn, conf *ssh.ServerConfig) {
	defer conn.Close()
	_, chans, reqs, err := ssh.NewServerConn(conn, conf)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			s.record(&s.others, "channel "+nc.ChannelType())
			_ = nc.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.sessions++
		s.mu.Unlock()
		for req := range chReqs {
			if req.Type != "exec" {
				s.record(&s.others, req.Type)
				_ = req.Reply(false, nil)
				continue
			}
			var cmd struct{ Command string }
			_ = ssh.Unmarshal(req.Payload, &cmd)
			s.record(&s.commands, cmd.Command)
			_ = req.Reply(true, nil)
			s.serve(ch)
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			ch.Close()
		}
	}
}

func (s *inventoryServer) record(list *[]string, v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	*list = append(*list, v)
}

func (s *inventoryServer) counts() (conns, auths, keys int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns, s.auths, s.keys
}

func (s *inventoryServer) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func sendText(text string) func(ssh.Channel) {
	return func(ch ssh.Channel) { _, _ = io.WriteString(ch, text) }
}

// loadPins writes lines to a known_hosts file and loads it.
func loadPins(t *testing.T, lines ...string) *KnownHosts {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := LoadKnownHosts(path)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pinLine(s *inventoryServer, key ssh.Signer) string {
	return knownhosts.Line([]string{s.ln.Addr().String()}, key.PublicKey())
}

func collect(t *testing.T, c InventoryCollector, hosts ...string) []HostInventory {
	t.Helper()
	if c.Key == nil {
		c.Key = testSigner(t)
	}
	c.User = "audit"
	var addrs []netip.Addr
	for _, h := range hosts {
		addrs = append(addrs, netip.MustParseAddr(h))
	}
	var out []HostInventory
	c.Collect(context.Background(), addrs, func(h HostInventory) { out = append(out, h) })
	return out
}

func TestCollectOK(t *testing.T) {
	hostKey := testSigner(t)
	// The server prints the same text whatever it is asked to run, as an
	// account with the script as its forced command does.
	s := startInventoryServer(t, "127.0.0.1:0", &inventoryServer{serve: sendText(inventoryFixture(t, "debian12"))}, hostKey)
	res := collect(t, InventoryCollector{Known: loadPins(t, pinLine(s, hostKey)), Port: s.port()}, "127.0.0.1", "127.0.0.1", "::ffff:127.0.0.1")

	if len(res) != 1 || res[0].Status != HostOK || res[0].Reason != "" || !res[0].Inventory.Complete || len(res[0].Inventory.Packages) != 8 {
		t.Fatalf("result = %+v", res)
	}
	if k := res[0].HostKey; k == nil || !k.Pinned || k.Fingerprint != ssh.FingerprintSHA256(hostKey.PublicKey()) {
		t.Errorf("host key = %+v", k)
	}
	conns, _, _ := s.counts()
	s.mu.Lock()
	defer s.mu.Unlock()
	if conns != 1 || s.sessions != 1 || !slices.Equal(s.commands, []string{inventory.Script}) || len(s.others) != 0 {
		t.Errorf("want one connection, one session and the exact script; got %d, %d, %d commands, other requests %q", conns, s.sessions, len(s.commands), s.others)
	}
}

func TestCollectRefusesHostKeyBeforeAuthentication(t *testing.T) {
	hostKey, other := testSigner(t), testSigner(t)
	s := startInventoryServer(t, "127.0.0.1:0", &inventoryServer{serve: sendText("")}, hostKey)
	good := pinLine(s, hostKey)
	tests := map[string]struct {
		lines  []string
		reason string
	}{
		"unknown host":        {[]string{knownhosts.Line([]string{"192.0.2.1"}, hostKey.PublicKey())}, "not in known_hosts"},
		"empty file":          {[]string{"# nothing pinned"}, "not in known_hosts"},
		"other port pinned":   {[]string{knownhosts.Line([]string{"127.0.0.1"}, hostKey.PublicKey())}, "not in known_hosts"},
		"changed key":         {[]string{pinLine(s, other)}, "does not match"},
		"other type pinned":   {[]string{pinLine(s, testECDSASigner(t))}, "no host key of a type pinned"},
		"revoked key":         {[]string{good, "@revoked * " + knownhosts.Line([]string{"x"}, hostKey.PublicKey())[2:]}, "revoked"},
		"key pinned as a CA":  {[]string{"@cert-authority " + good}, "host CA"},
		"CA plus another key": {[]string{"@cert-authority " + good, pinLine(s, other)}, "does not match"},
	}
	for name, tt := range tests {
		res := collect(t, InventoryCollector{Known: loadPins(t, tt.lines...), Port: s.port()}, "127.0.0.1")
		if len(res) != 1 || res[0].Status != HostKeyMismatch || !strings.Contains(res[0].Reason, tt.reason) || res[0].Inventory != nil {
			t.Errorf("%s: result = %+v", name, res)
		}
		if k := res[0].HostKey; k != nil && k.Pinned {
			t.Errorf("%s: refused key reported as pinned", name)
		}
	}
	if _, auths, keys := s.counts(); auths != 0 || keys != 0 {
		t.Errorf("authentication was attempted: %d requests, %d keys offered", auths, keys)
	}
}

func TestLoadKnownHostsRejectsUnparsableLines(t *testing.T) {
	good := knownhosts.Line([]string{"192.0.2.1"}, testSigner(t).PublicKey())
	fields := strings.Fields(good)
	path := filepath.Join(t.TempDir(), "known_hosts")
	load := func(line string) error {
		if err := os.WriteFile(path, []byte("# pins\n\n"+good+"\n"+line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadKnownHosts(path)
		return err
	}
	for name, line := range map[string]string{
		"truncated revoked key": "@revoked * " + fields[1] + " " + fields[2][:20],
		"revoked without a key": "@revoked * " + fields[1],
		"mistyped marker":       "@revoke * " + fields[1] + " " + fields[2],
		"two markers":           "@revoked @cert-authority " + good,
		"one word":              "garbage",
		"wrong key type":        "192.0.2.2 ssh-rsa " + fields[2],
	} {
		if err := load(line); err == nil || !strings.Contains(err.Error(), "line 4") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, line := range []string{"  # comment", "@revoked * " + fields[1] + " " + fields[2] + " old key\r"} {
		if err := load(line); err != nil {
			t.Errorf("%q: %v", line, err)
		}
	}
}

func TestCollectPicksThePinnedKeyType(t *testing.T) {
	ed, ec := testSigner(t), testECDSASigner(t)
	s := startInventoryServer(t, "127.0.0.1:0", &inventoryServer{serve: sendText(inventoryFixture(t, "alpine319"))}, ed, ec)
	for _, pinned := range []ssh.Signer{ed, ec} {
		res := collect(t, InventoryCollector{Known: loadPins(t, pinLine(s, pinned)), Port: s.port()}, "127.0.0.1")
		if res[0].Status != HostOK || res[0].HostKey.Type != pinned.PublicKey().Type() {
			t.Errorf("pinned by %s: %+v", pinned.PublicKey().Type(), res[0])
		}
	}
}

func TestCollectLeavesUnlistedHostsAlone(t *testing.T) {
	hostKey := testSigner(t)
	listed := startInventoryServer(t, "127.0.0.1:0", &inventoryServer{serve: sendText(inventoryFixture(t, "debian12"))}, hostKey)
	addr := net.JoinHostPort("127.0.0.2", listed.ln.Addr().String()[len("127.0.0.1:"):])
	unlisted := startInventoryServer(t, addr, &inventoryServer{serve: sendText("")}, hostKey)
	known := loadPins(t, pinLine(listed, hostKey), pinLine(unlisted, hostKey)) // pinned, but not approved
	if res := collect(t, InventoryCollector{Known: known, Port: listed.port()}, "127.0.0.1"); res[0].Status != HostOK {
		t.Fatalf("result = %+v", res)
	}
	if conns, _, _ := unlisted.counts(); conns != 0 {
		t.Errorf("the unlisted host was contacted %d times", conns)
	}
}

func TestCollectLockoutGuard(t *testing.T) {
	hostKey := testSigner(t)
	ok := sendText(inventoryFixture(t, "debian12"))
	run := func(t *testing.T, reject ...bool) ([]string, []*inventoryServer) {
		var servers []*inventoryServer
		var hosts, lines, statuses []string
		port := "0"
		for i, r := range reject {
			host := netip.AddrFrom4([4]byte{127, 0, 0, byte(i + 1)}).String()
			s := startInventoryServer(t, net.JoinHostPort(host, port), &inventoryServer{serve: ok, reject: r}, hostKey)
			_, port, _ = net.SplitHostPort(s.ln.Addr().String())
			servers, hosts, lines = append(servers, s), append(hosts, host), append(lines, pinLine(s, hostKey))
		}
		for _, r := range collect(t, InventoryCollector{Known: loadPins(t, lines...), Port: servers[0].port()}, hosts...) {
			statuses = append(statuses, r.Status)
		}
		return statuses, servers
	}

	t.Run("stops after three in a row", func(t *testing.T) {
		statuses, servers := run(t, true, true, true, false, false)
		if want := []string{HostAuthFailed, HostAuthFailed, HostAuthFailed, HostSkipped, HostSkipped}; !slices.Equal(statuses, want) {
			t.Errorf("statuses = %q", statuses)
		}
		for i, s := range servers {
			conns, _, keys := s.counts()
			if want := map[bool]int{true: 1, false: 0}[i < 3]; conns != want || keys != want {
				t.Errorf("host %d: %d connections, key offered %d times, want %d", i, conns, keys, want)
			}
		}
	})
	t.Run("a login resets the count", func(t *testing.T) {
		statuses, _ := run(t, true, true, false, true, true, false)
		if want := []string{HostAuthFailed, HostAuthFailed, HostOK, HostAuthFailed, HostAuthFailed, HostOK}; !slices.Equal(statuses, want) {
			t.Errorf("statuses = %q", statuses)
		}
	})
}

func TestCollectBoundsTheScript(t *testing.T) {
	hostKey := testSigner(t)
	partial := strings.TrimSuffix(inventoryFixture(t, "debian12"), "== done\n")
	tests := map[string]struct {
		serve  func(ssh.Channel)
		c      InventoryCollector
		reason string
	}{
		"endless output": {func(ch ssh.Channel) {
			_, _ = io.WriteString(ch, partial)
			for {
				if _, err := ch.Write(bytes.Repeat([]byte("x"), 1<<15)); err != nil {
					return
				}
			}
		}, InventoryCollector{maxOutput: 1 << 20}, "exceeded 1048576 bytes"},
		"never finishes": {func(ch ssh.Channel) {
			_, _ = io.WriteString(ch, partial)
			_, _ = io.Copy(io.Discard, ch) // stdin ends at once
			for {                          // until the client hangs up
				if _, err := ch.SendRequest("keepalive", true, nil); err != nil {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}, InventoryCollector{scriptTimeout: 300 * time.Millisecond}, "did not finish within 300ms"},
		"stops early": {sendText(partial), InventoryCollector{}, "stops before the end marker"},
		"other output": {sendText("This account is currently not available.\n"),
			InventoryCollector{}, "not from the groma inventory script"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			s := startInventoryServer(t, "127.0.0.1:0", &inventoryServer{serve: tt.serve}, hostKey)
			tt.c.Known, tt.c.Port = loadPins(t, pinLine(s, hostKey)), s.port()
			start := time.Now()
			res := collect(t, tt.c, "127.0.0.1")
			if res[0].Status != HostIncomplete || !strings.Contains(res[0].Reason, tt.reason) || res[0].Inventory.Complete {
				t.Errorf("status %q, reason %q", res[0].Status, res[0].Reason)
			}
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("took %s", d)
			}
		})
	}
}

func TestCollectUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	defer ln.Close()
	go func() { // accepts, then says nothing
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	c := InventoryCollector{Known: loadPins(t, "# none"), Port: port, handshakeTimeout: 100 * time.Millisecond}
	if res := collect(t, c, "127.0.0.1"); res[0].Status != HostUnreachable {
		t.Errorf("silent host: %+v", res[0])
	}
	ln.Close()
	if res := collect(t, c, "127.0.0.1"); res[0].Status != HostUnreachable {
		t.Errorf("closed port: %+v", res[0])
	}
}

func TestCollectInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := InventoryCollector{User: "audit", Key: testSigner(t), Known: loadPins(t, "# none"), Port: 1}
	c.Collect(ctx, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, func(h HostInventory) {
		if h.Status != HostSkipped || !h.CollectedAt.IsZero() {
			t.Errorf("result = %+v", h)
		}
	})
}

func TestLoadInventoryKey(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	write := func(block *pem.Block, mode os.FileMode) string {
		path := filepath.Join(t.TempDir(), "key")
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	plain, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	locked, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("throwaway"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadInventoryKey(write(plain, 0o600)); err != nil {
		t.Errorf("0600 key: %v", err)
	}
	if _, _, err := LoadInventoryKey(write(locked, 0o600)); err == nil || !strings.Contains(err.Error(), "passphrase") {
		t.Errorf("key with a passphrase: %v", err)
	}
	const canary = "CANARYCANARY"
	_, _, err = LoadInventoryKey(write(&pem.Block{Type: canary, Bytes: []byte(canary)}, 0o600))
	if err == nil || strings.Contains(err.Error(), canary) {
		t.Errorf("a bad key must be refused without quoting it: %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644} {
		if _, _, err := LoadInventoryKey(write(plain, mode)); err == nil || !strings.Contains(err.Error(), "accessible by group or others") {
			t.Errorf("mode %04o: %v", mode, err)
		}
	}
}

func TestLoadInventoryHosts(t *testing.T) {
	load := func(text string) ([]netip.Addr, error) {
		path := filepath.Join(t.TempDir(), "hosts")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadInventoryHosts(path)
	}
	got, err := load("# web\n10.0.0.5\n\n 10.0.0.6  # db\r\n2001:db8::1\n10.0.0.5\n::ffff:10.0.0.6\n")
	want := []netip.Addr{netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("10.0.0.6"), netip.MustParseAddr("2001:db8::1")}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
	for _, bad := range []string{
		"", "# only a comment\n", "10.0.0.0/24", "10.0.0.1-5", "web.example.com", "10.0.0.5:22", "[2001:db8::1]",
		"10.0.0.5 10.0.0.6", "fe80::1%eth0", "0.0.0.0", "::", "224.0.0.1", "255.255.255.255",
	} {
		if hosts, err := load("10.0.0.9\n" + bad); bad != "" && !strings.HasPrefix(bad, "#") && err == nil {
			t.Errorf("%q accepted: %v", bad, hosts)
		}
	}
	for _, empty := range []string{"", "# only a comment\n"} {
		if _, err := load(empty); err == nil {
			t.Errorf("%q: want an error for an empty list", empty)
		}
	}
}
