package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/reporting"
	"github.com/TyrusRC/groma/internal/targets"
)

// serve runs handle for every connection to a loopback listener on addr
// ("127.0.0.1:0" picks a port) and returns its port. n counts connections
// from 0.
func serve(t *testing.T, addr string, handle func(n int, c net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("cannot listen on %s: %v", addr, err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for n := 0; ; n++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(n int) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				handle(n, c)
			}(n)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// scanLoopback scans the given loopback ports offline under --safe with the
// bundled checks, the way limes runs groma.
func scanLoopback(t *testing.T, ports ...int) (core.Findings, bool) {
	t.Helper()
	resetScanState(t)
	fastResilience(t)
	spec := make([]string, len(ports))
	for i, p := range ports {
		spec[i] = strconv.Itoa(p)
	}
	scanPorts = strings.Join(spec, ",")
	scanSafe, scanOffline = true, true
	applySafeMode()
	applyOfflineMode()
	scanCheckpoint = nil
	set, err := checks.LoadCheckSet(checks.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return scanTargets(context.Background(), []string{"127.0.0.1"}, set.Checks)
}

func findingOf(fs core.Findings, typ string, port int) *core.Finding {
	for _, f := range fs {
		if f.Type == typ && f.Port == port {
			return f
		}
	}
	return nil
}

// jsonField reads one field of a finding the way a consumer does.
func jsonField(t *testing.T, f *core.Finding, name string) any {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m[name]
}

func gapModules(port int) string {
	var out []string
	for _, g := range scanCoverageGaps {
		if g.Port == port {
			out = append(out, g.Module)
		}
	}
	return strings.Join(out, ",")
}

// kexInit is a server KEXINIT packet offering the given lists.
func kexInit(kex, ciphers, macs string) []byte {
	p := append([]byte{20}, make([]byte, 16)...)
	for _, l := range []string{kex, "ssh-ed25519", ciphers, ciphers, macs, macs, "none", "none", "", ""} {
		p = binary.BigEndian.AppendUint32(p, uint32(len(l)))
		p = append(p, l...)
	}
	p = append(p, 0, 0, 0, 0, 0)
	const pad = 4
	out := binary.BigEndian.AppendUint32(nil, uint32(1+len(p)+pad))
	out = append(append(out, pad), p...)
	return append(out, make([]byte, pad)...)
}

func sshServer(banner string, kex []byte) func(int, net.Conn) {
	return func(_ int, c net.Conn) {
		_, _ = io.WriteString(c, banner+"\r\n")
		_, _ = c.Write(kex)
		_, _ = io.Copy(io.Discard, c)
	}
}

const (
	terrapin   = "CVE-2023-48795"
	chacha     = "chacha20-poly1305@openssh.com"
	strictKex  = "curve25519-sha256,kex-strict-s-v00@openssh.com"
	aesGCMOnly = "aes256-gcm@openssh.com"
)

func TestTerrapinIsSettledByTheKexInit(t *testing.T) {
	mitigated := serve(t, "127.0.0.1:0", sshServer("SSH-2.0-OpenSSH_8.7", kexInit(strictKex, chacha, "hmac-sha2-256")))
	vulnerable := serve(t, "127.0.0.1:0", sshServer("SSH-2.0-OpenSSH_8.7", kexInit("curve25519-sha256", chacha, "hmac-sha2-256")))
	noMode := serve(t, "127.0.0.1:0", sshServer("SSH-2.0-OpenSSH_8.7", kexInit("curve25519-sha256", aesGCMOnly, "hmac-sha2-256-etm@openssh.com")))
	etm := serve(t, "127.0.0.1:0", sshServer("SSH-2.0-OpenSSH_8.7", kexInit("curve25519-sha256", "aes128-cbc", "hmac-sha2-256-etm@openssh.com")))
	fs, _ := scanLoopback(t, mitigated, vulnerable, noMode, etm)

	if f := findingOf(fs, terrapin, mitigated); f != nil {
		t.Errorf("strict KEX is the fix: %+v", f)
	}
	if f := findingOf(fs, terrapin, noMode); f != nil {
		t.Errorf("no attackable cipher mode is offered: %+v", f)
	}
	for _, port := range []int{vulnerable, etm} {
		f := findingOf(fs, terrapin, port)
		if f == nil || f.VersionUnconfirmed || !strings.Contains(f.Evidence, "KEXINIT") {
			t.Errorf("a server without strict KEX that offers an attackable mode is proven vulnerable: %+v", f)
		}
	}
	if f := findingOf(fs, "CVE-2024-6387", mitigated); f == nil || !f.VersionUnconfirmed {
		t.Errorf("the other version matches stay, unconfirmed: %+v", f)
	}
}

func TestOpenPortSaysHowItsServiceWasLearned(t *testing.T) {
	hold := func(_ int, c net.Conn) { _, _ = io.Copy(io.Discard, c) }
	guess := serve(t, "127.0.0.1:11211", hold)
	banner := serve(t, "127.0.0.1:0", sshServer("SSH-2.0-OpenSSH_9.9", kexInit(strictKex, aesGCMOnly, "hmac-sha2-256")))
	probe := serve(t, "127.0.0.1:0", func(_ int, c net.Conn) {
		buf := make([]byte, 1024)
		if n, _ := c.Read(buf); bytes.HasPrefix(buf[:n], []byte("GET ")) {
			_, _ = io.WriteString(c, "HTTP/1.0 200 OK\r\nServer: nginx/1.99.0\r\n\r\n")
		}
	})
	fs, _ := scanLoopback(t, guess, banner, probe)
	for port, want := range map[int]string{guess: "port", banner: "banner", probe: "probe"} {
		f := findingOf(fs, "open_port", port)
		if f == nil {
			t.Fatalf("port %d not found open", port)
		}
		if got := jsonField(t, f, "service_source"); got != want {
			t.Errorf("port %d (service %q): service_source = %v, want %q", port, f.Service, got, want)
		}
	}
}

// An sshd that greets the sweep and then drops connections (MaxStartups,
// PerSourcePenalties) was not inspected: that is a gap, not a clean result.
func TestSSHInspectionCutOffIsAGap(t *testing.T) {
	dropped := serve(t, "127.0.0.1:0", func(n int, c net.Conn) {
		if n == 0 {
			_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_9.9\r\n")
			time.Sleep(50 * time.Millisecond)
		}
	})
	refusing := serve(t, "127.0.0.1:0", func(n int, c net.Conn) {
		if n == 0 {
			_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_9.9\r\n")
			return
		}
		_, _ = io.WriteString(c, "Not allowed at this time\r\n")
	})
	weak := kexInit("diffie-hellman-group1-sha1", aesGCMOnly, "hmac-sha2-256")
	once := serve(t, "127.0.0.1:0", func(n int, c net.Conn) {
		if n == 1 {
			return // one dropped connection is retried
		}
		sshServer("SSH-2.0-OpenSSH_9.9", weak)(n, c)
	})
	fs, incomplete := scanLoopback(t, dropped, refusing, once)
	for _, port := range []int{dropped, refusing} {
		if got := gapModules(port); got != "ssh-inspection" {
			t.Errorf("port %d: want an ssh-inspection gap, got %q", port, got)
		}
	}
	if !incomplete {
		t.Error("the scan must be incomplete")
	}
	if got := gapModules(once); got != "" || findingOf(fs, "ssh-weak-kex", once) == nil {
		t.Errorf("one drop must be retried: gaps %q", got)
	}
}

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// replayConn reads from r instead of the connection.
type replayConn struct {
	net.Conn
	r io.Reader
}

func (c replayConn) Read(b []byte) (int, error) { return c.r.Read(b) }

var errPeeked = errors.New("peeked")

// peekHello reads the ClientHello and returns the highest version it offers
// and a connection that replays it.
func peekHello(c net.Conn) (maxVersion uint16, replay net.Conn) {
	var seen bytes.Buffer
	// The failed handshake wants to send an alert: swallow it.
	probe := tls.Server(muteConn{replayConn{Conn: c, r: io.TeeReader(c, &seen)}}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			for _, v := range h.SupportedVersions {
				maxVersion = max(maxVersion, v)
			}
			return nil, errPeeked
		},
	})
	_ = probe.Handshake()
	return maxVersion, replayConn{Conn: c, r: io.MultiReader(&seen, c)}
}

type muteConn struct{ net.Conn }

func (muteConn) Write(b []byte) (int, error) { return len(b), nil }

func TestTLSInspectionCutOffIsAGap(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{testCert(t)}, MinVersion: tls.VersionTLS10}
	modern := cfg.Clone()
	modern.MinVersion = tls.VersionTLS12
	serveTLS := func(c net.Conn, cfg *tls.Config) {
		s := tls.Server(c, cfg)
		if s.Handshake() == nil {
			_, _ = io.Copy(io.Discard, s)
		}
	}
	// Hangs on every hello limited to an old version: whether it speaks it
	// is unknown.
	hangs := serve(t, "127.0.0.1:0", func(_ int, c net.Conn) {
		v, rc := peekHello(c)
		if v < tls.VersionTLS12 {
			_, _ = io.Copy(io.Discard, c)
			return
		}
		serveTLS(rc, modern)
	})
	// Resets old versions, as Schannel does: a refusal, not a gap.
	closes := serve(t, "127.0.0.1:0", func(_ int, c net.Conn) {
		v, rc := peekHello(c)
		if v < tls.VersionTLS12 {
			return
		}
		serveTLS(rc, modern)
	})
	// Drops the first TLS 1.0 hello only: the retry must find the weakness.
	var mu sync.Mutex
	drops := 0
	flaky := serve(t, "127.0.0.1:0", func(_ int, c net.Conn) {
		v, rc := peekHello(c)
		mu.Lock()
		drop := v == tls.VersionTLS10 && drops == 0
		if drop {
			drops++
		}
		mu.Unlock()
		if !drop {
			serveTLS(rc, cfg)
		}
	})
	fs, _ := scanLoopback(t, hangs, closes, flaky)
	if got := gapModules(hangs); got != "tls-inspection" {
		t.Errorf("a TLS 1.0 attempt that timed out is inconclusive: gaps %q", got)
	}
	if got := gapModules(closes); got != "" {
		t.Errorf("a server that closes old versions is not a gap: %q", got)
	}
	if f := findingOf(fs, "tls-weak-protocol", flaky); f == nil || !strings.Contains(f.Evidence, "TLS 1.0") {
		t.Errorf("one dropped handshake must be retried: %+v", f)
	}
}

// JetDirect prints whatever it receives, and ICS stacks are fragile.
func TestNoPayloadIsSentToPrinterAndICSPorts(t *testing.T) {
	var mu sync.Mutex
	got := map[int]int{}
	listen := func(port int) int {
		return serve(t, "127.0.0.1:"+strconv.Itoa(port), func(_ int, c net.Conn) {
			n, _ := io.Copy(io.Discard, c)
			mu.Lock()
			got[port] += int(n)
			mu.Unlock()
		})
	}
	printer, ics := listen(9100), listen(20000)
	fs, _ := scanLoopback(t, printer, ics)
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	for _, port := range []int{printer, ics} {
		if got[port] != 0 {
			t.Errorf("port %d received %d byte(s)", port, got[port])
		}
		f := findingOf(fs, "open_port", port)
		if f == nil || jsonField(t, f, "not_probed") != true {
			t.Errorf("port %d must be reported open and not probed: %+v", port, f)
		}
		if g := gapModules(port); g != "" {
			t.Errorf("port %d: not probing on purpose is no gap: %q", port, g)
		}
	}
}

func TestWriteReportKeepsTheOldFileOnError(t *testing.T) {
	resetScanState(t)
	output = filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(output, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	rep := reporting.NewReport([]string{"h"}, nil, 0)
	if err := writeReport(rep, "bogus"); err == nil {
		t.Fatal("unknown format must fail")
	}
	if b, _ := os.ReadFile(output); string(b) != "old" {
		t.Errorf("a failed write destroyed the previous report: %q", b)
	}
	if err := writeReport(rep, "json"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(output)
	if !json.Valid(b) || bytes.Contains(b, []byte(`"findings": null`)) {
		t.Errorf("want valid JSON with a findings array: %s", b)
	}
	if info, _ := os.Stat(output); info.Mode().Perm() != 0o640 {
		t.Errorf("the file mode changed: %v", info.Mode())
	}
	if entries, _ := os.ReadDir(filepath.Dir(output)); len(entries) != 1 {
		t.Errorf("temporary files left behind: %v", entries)
	}
}

// TestScanHelperProcess is not a test: TestInterruptedScanWritesAPartialReport runs it as
// the scan process.
func TestScanHelperProcess(t *testing.T) {
	args := os.Getenv("GROMA_TEST_SCAN")
	if args == "" {
		t.Skip("helper process")
	}
	rootCmd.SetArgs(strings.Fields(args))
	os.Exit(ExitCode(rootCmd.Execute()))
}

func TestInterruptedScanWritesAPartialReport(t *testing.T) {
	connected := make(chan struct{}, 100)
	port := serve(t, "127.0.0.1:0", func(_ int, c net.Conn) {
		connected <- struct{}{}
		_, _ = io.Copy(io.Discard, c)
	})
	out := filepath.Join(t.TempDir(), "r.json")
	c := exec.Command(os.Args[0], "-test.run=^TestScanHelperProcess$")
	c.Env = append(os.Environ(), "XDG_DATA_HOME="+t.TempDir(), "HOME="+t.TempDir(), "GROMA_NO_HISTORY=1",
		"GROMA_TEST_SCAN=scan --safe --offline -o "+out+" --ports "+strconv.Itoa(port)+" 127.0.0.1 127.0.0.2")
	var stderr bytes.Buffer
	c.Stderr = &stderr
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	<-connected
	_ = c.Process.Signal(syscall.SIGTERM)
	err := c.Wait()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() <= 0 {
		t.Errorf("want a non-zero exit, not death by signal: %v", err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("no report: %v\n%s", err, stderr.String())
	}
	var rep struct {
		Incomplete bool `json:"incomplete"`
		Gaps       []struct {
			Host string `json:"host"`
		} `json:"coverage_gaps"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	hosts := map[string]bool{}
	for _, g := range rep.Gaps {
		hosts[g.Host] = true
	}
	if !rep.Incomplete || !hosts["127.0.0.1"] || !hosts["127.0.0.2"] {
		t.Errorf("the partial report must be incomplete with a gap for every unfinished host: %s", raw)
	}
}

func TestExcludeLeavesTargetsOut(t *testing.T) {
	resetScanState(t)
	old := lookupHost
	t.Cleanup(func() { lookupHost = old })
	lookupHost = func(host string) ([]netip.Addr, error) {
		switch host {
		case "db.test":
			return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil
		case "www.test":
			return []netip.Addr{netip.MustParseAddr("10.0.0.80")}, nil
		}
		return nil, errors.New("no such host")
	}
	prepare := func(exclude string, args ...string) (*scanSetup, error) {
		resetFlag(scanCmd.Flags().Lookup("exclude"))
		if err := scanCmd.Flags().Set("exclude", exclude); err != nil {
			t.Fatal(err)
		}
		return prepareScan(scanCmd, args)
	}
	s, err := prepare("10.0.0.2,10.0.0.8/29", "10.0.0.0/30", "db.test", "www.test", "gone.test")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(s.hosts, " "); got != "10.0.0.0 10.0.0.1 10.0.0.3 www.test gone.test" {
		t.Errorf("hosts = %q", got)
	}
	for _, c := range [][2]string{{"", "empty"}, {"10.0.0.0/24", "no targets"}, {"10.0.0.300", "not an IP"}, {"gone.test", "cannot resolve"}} {
		if _, err := prepare(c[0], "10.0.0.1"); err == nil || !strings.Contains(err.Error(), c[1]) {
			t.Errorf("--exclude %q: want an error naming %q, got %v", c[0], c[1], err)
		}
	}

	// A name that resolves to an excluded address only once the scan runs is
	// refused at dial time.
	port := serve(t, "127.0.0.1:0", func(_ int, c net.Conn) { t.Error("an excluded address was contacted") })
	fastResilience(t)
	scanPorts, scanSafe, scanOffline = strconv.Itoa(port), true, true
	applySafeMode()
	applyOfflineMode()
	if scanExclusion, err = targets.ParseExclusion([]string{"127.0.0.0/8", "::1"}, lookupHost); err != nil {
		t.Fatal(err)
	}
	if _, incomplete := scanTargets(context.Background(), []string{"localhost"}, nil); !incomplete {
		t.Error("a target left unscanned makes the scan incomplete")
	}
}

func TestHostResultsReportCountsAndState(t *testing.T) {
	open := serve(t, "127.0.0.1:0", sshServer("SSH-2.0-OpenSSH_9.9", kexInit(strictKex, aesGCMOnly, "hmac-sha2-256")))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	scanLoopback(t, open, closed)
	if len(scanHosts) != 1 {
		t.Fatalf("hosts = %+v", scanHosts)
	}
	h := scanHosts[0]
	if h.Host != "127.0.0.1" || h.Address != "127.0.0.1" || h.State != reporting.HostUp || h.Incomplete || h.Ports != (reporting.PortCounts{Open: 1, Closed: 1}) {
		t.Errorf("host = %+v", h)
	}
}

func TestUnprovenOnlyCountsWhatTheGateLeavesOut(t *testing.T) {
	high, sure := core.NewFinding("CVE-1", core.SeverityHigh), core.NewFinding("x", core.SeverityHigh)
	high.VersionUnconfirmed = true
	p, err := parseFailOn("high")
	if err != nil {
		t.Fatal(err)
	}
	if n := p.unprovenOnly(core.Findings{high, sure}); n != 1 {
		t.Errorf("unprovenOnly = %d, want 1", n)
	}
	p.includeUnproven = true
	if n := p.unprovenOnly(core.Findings{high, sure}); n != 0 {
		t.Errorf("nothing is left out with the unproven token, got %d", n)
	}
}
