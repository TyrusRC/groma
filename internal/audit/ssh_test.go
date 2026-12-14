package audit

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParsePackageList(t *testing.T) {
	raw := "openssl\t1.1.1f\nopenssh-server\t8.2p1-4ubuntu0.5\n\nmalformed-line-no-tab\n"
	pkgs := parsePackageList(raw)

	if len(pkgs) != 2 {
		t.Fatalf("expected 2 packages (malformed/blank lines skipped), got %d: %+v", len(pkgs), pkgs)
	}
	if pkgs["openssl"] != "1.1.1f" {
		t.Errorf("expected openssl=1.1.1f, got %q", pkgs["openssl"])
	}
	if pkgs["openssh-server"] != "8.2p1-4ubuntu0.5" {
		t.Errorf("expected openssh-server=8.2p1-4ubuntu0.5, got %q", pkgs["openssh-server"])
	}
}

func TestParseApkList(t *testing.T) {
	// apk info -v: "<name>-<version>-r<rel>", names may contain dashes, and
	// a name may even start with a digit (7zip). The last two dash fields
	// are always version and release.
	raw := "openssl-3.1.4-r5\npy3-requests-2.31.0-r1\n7zip-23.01-r0\n\nmalformed\n"
	pkgs := parseApkList(raw)

	if len(pkgs) != 3 {
		t.Fatalf("expected 3 packages (blank/short lines skipped), got %d: %+v", len(pkgs), pkgs)
	}
	for name, want := range map[string]string{
		"openssl":      "3.1.4-r5",
		"py3-requests": "2.31.0-r1",
		"7zip":         "23.01-r0",
	} {
		if pkgs[name] != want {
			t.Errorf("apk %s: expected %q, got %q", name, want, pkgs[name])
		}
	}
}

func TestParsePacmanList(t *testing.T) {
	// pacman -Q: "<name> <version>", version carries the pkgrel after a dash.
	raw := "openssl 3.1.4-1\nopenssh 9.5p1-1\n\nmalformed_no_version\n"
	pkgs := parsePacmanList(raw)

	if len(pkgs) != 2 {
		t.Fatalf("expected 2 packages (blank/short lines skipped), got %d: %+v", len(pkgs), pkgs)
	}
	if pkgs["openssl"] != "3.1.4-1" {
		t.Errorf("expected openssl=3.1.4-1, got %q", pkgs["openssl"])
	}
	if pkgs["openssh"] != "9.5p1-1" {
		t.Errorf("expected openssh=9.5p1-1, got %q", pkgs["openssh"])
	}
}

func TestAuthMethodsEmptyWithoutCredsOrAgent(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	methods, _, err := authMethods(Credentials{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(methods) != 0 {
		t.Errorf("expected no auth methods with no password/key/agent, got %d", len(methods))
	}
}

func TestAuthMethodsPasswordOnly(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	methods, _, err := authMethods(Credentials{User: "svc", Password: "hunter2"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(methods) != 1 {
		t.Errorf("expected exactly 1 auth method (password), got %d", len(methods))
	}
}

func TestAuthMethodsBadKeyPathErrors(t *testing.T) {
	_, _, err := authMethods(Credentials{User: "svc", PrivateKeyPath: "/nonexistent/path/to/key"})
	if err == nil {
		t.Fatal("expected an error for a private key path that doesn't exist")
	}
}

func TestHostKeyCallbackInsecureOptOutIsExplicit(t *testing.T) {
	cb, err := hostKeyCallback(Options{InsecureSkipHostKeyVerify: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cb == nil {
		t.Fatal("expected a non-nil callback")
	}
}

func TestHostKeyCallbackDefaultsToKnownHostsVerification(t *testing.T) {
	// A bogus known_hosts path should fail to load rather than silently
	// falling back to an insecure callback — fail closed, not fail open.
	_, err := hostKeyCallback(Options{KnownHostsPath: "/nonexistent/known_hosts"})
	if err == nil {
		t.Fatal("expected an error when known_hosts can't be loaded and insecure mode wasn't requested")
	}
}

func TestQueryRejectsMissingUser(t *testing.T) {
	_, err := Query(context.Background(), "127.0.0.1", Credentials{}, Options{InsecureSkipHostKeyVerify: true})
	if err == nil {
		t.Fatal("expected an error when no credentials/user are configured at all")
	}
}

func TestParseDpkgListKeepsOnlyInstalled(t *testing.T) {
	raw := "ii \topenssh-server\t1:9.6p1-3ubuntu13.4\n" +
		"rc \told-removed\t1.0-1\n" +
		"ii \tlibssl3:amd64\t3.0.13-0ubuntu3.4\n" +
		"malformed\n\n"
	pkgs := parseDpkgList(raw)
	if len(pkgs) != 2 {
		t.Fatalf("expected 2 installed packages, got %d: %+v", len(pkgs), pkgs)
	}
	if pkgs["openssh-server"] != "1:9.6p1-3ubuntu13.4" {
		t.Errorf("the epoch must be kept for the dpkg comparator, got %q", pkgs["openssh-server"])
	}
	if _, ok := pkgs["old-removed"]; ok {
		t.Error("a removed package with leftover config (rc) must not be reported as installed")
	}
}

func TestParseOSRelease(t *testing.T) {
	raw := "NAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nID=ubuntu\nID_LIKE=debian\n"
	if got := parseOSRelease(raw); got != "ubuntu:22.04" {
		t.Errorf("got %q, want ubuntu:22.04", got)
	}
	if got := parseOSRelease("ID=arch\n"); got != "arch" {
		t.Errorf("a rolling distro without VERSION_ID: got %q, want arch", got)
	}
	if got := parseOSRelease("ID=\"x;rm -rf /\"\nVERSION_ID=1\n"); strings.ContainsAny(got, "; /") {
		t.Errorf("untrusted os-release values must be sanitized, got %q", got)
	}
}

// fakeSession blocks in Wait until Close, optionally writing output first.
type fakeSession struct {
	out     *limitedBuffer
	write   []byte
	closed  chan struct{}
	once    sync.Once
	waitErr error
}

func newFakeSession(out *limitedBuffer, write []byte, block bool) *fakeSession {
	f := &fakeSession{out: out, write: write, closed: make(chan struct{})}
	if !block {
		f.once.Do(func() { close(f.closed) })
	}
	return f
}

func (f *fakeSession) Start(string) error {
	if f.write != nil {
		if _, err := f.out.Write(f.write); err != nil {
			f.waitErr = err
		}
	}
	return nil
}
func (f *fakeSession) Wait() error  { <-f.closed; return f.waitErr }
func (f *fakeSession) Close() error { f.once.Do(func() { close(f.closed) }); return nil }

func TestWaitSessionHonoursContext(t *testing.T) {
	out := &limitedBuffer{limit: 1024}
	sess := newFakeSession(out, nil, true)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := waitSession(ctx, sess, "sleep forever", out)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected the context error, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("a hung remote command must not outlive the context")
	}
}

func TestWaitSessionCapsOutput(t *testing.T) {
	out := &limitedBuffer{limit: 16}
	sess := newFakeSession(out, []byte(strings.Repeat("x", 17)), false)
	_, err := waitSession(context.Background(), sess, "cat big", out)
	if !errors.Is(err, errOutputTooLarge) {
		t.Fatalf("expected an output-too-large error, got %v", err)
	}
	out = &limitedBuffer{limit: 16}
	sess = newFakeSession(out, []byte("small"), false)
	got, err := waitSession(context.Background(), sess, "cat small", out)
	if err != nil || got != "small" {
		t.Fatalf("output under the cap must pass through, got %q, %v", got, err)
	}
}

func TestAuthMethodsAgentSocketIsClosed(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	defer ln.Close()
	t.Setenv("SSH_AUTH_SOCK", sock)

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	methods, closeAgent, err := authMethods(Credentials{User: "svc"})
	if err != nil || len(methods) != 1 {
		t.Fatalf("expected one agent auth method, got %d, %v", len(methods), err)
	}
	server := <-accepted
	defer server.Close()
	closeAgent()

	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := server.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		t.Fatalf("the agent connection must be closed by the closer (peer should see EOF), got %v", err)
	}
	closeAgent() // idempotent
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// A server that accepts TCP and never speaks SSH must not hang Dial: the
// handshake is bounded by DialTimeout.
func TestDialHandshakeIsBounded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c) // hold open, say nothing
			mu.Unlock()
		}
	}()
	defer func() {
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
	}()
	t.Setenv("SSH_AUTH_SOCK", "")

	port := ln.Addr().(*net.TCPAddr).Port
	start := time.Now()
	_, err = Dial(context.Background(), "127.0.0.1", Credentials{User: "u", Password: "p"},
		Options{Port: port, InsecureSkipHostKeyVerify: true, DialTimeout: 200 * time.Millisecond})
	if err == nil {
		t.Fatal("expected a handshake error against a silent server")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("handshake against a silent server took %v; it must be bounded by DialTimeout", elapsed)
	}
}

func TestDialHonoursContextDuringHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			time.Sleep(5 * time.Second)
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", "")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = Dial(ctx, "127.0.0.1", Credentials{User: "u", Password: "p"},
		Options{Port: ln.Addr().(*net.TCPAddr).Port, InsecureSkipHostKeyVerify: true, DialTimeout: 10 * time.Second})
	if err == nil {
		t.Fatal("expected an error when the context ends mid-handshake")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("Dial ignored context cancellation during the handshake (took %v)", elapsed)
	}
}

// A password must never be offered over a connection whose host key is not
// verified: Dial drops it, so password-only credentials are refused and the dial fails before any connection is made.
func TestDialRefusesPasswordWithoutHostKeyVerification(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	_, err := Dial(context.Background(), "127.0.0.1", Credentials{User: "svc", Password: "hunter2"},
		Options{Port: 1, InsecureSkipHostKeyVerify: true})
	if err == nil || !strings.Contains(err.Error(), "refusing SSH password") {
		t.Fatalf("Dial with password + insecure host key = %v, want no-credentials refusal", err)
	}
}
