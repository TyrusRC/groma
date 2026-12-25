package cmd

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/discovery"
)

// exposureRecorder is a set of silent local servers that keep the first
// bytes of everything they are sent.
type exposureRecorder struct {
	mu   sync.Mutex
	seen []string
}

func (r *exposureRecorder) add(service string, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, service+":"+string(b))
}

func (r *exposureRecorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.seen...)
}

func (r *exposureRecorder) tcp(t *testing.T, service string) int {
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
			go func() {
				defer c.Close()
				if service == "rsync" { // server speaks first
					_, _ = c.Write([]byte("@RSYNCD: 31.0\n"))
				}
				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				buf := make([]byte, 512)
				if n, _ := c.Read(buf); n > 0 {
					r.add(service, buf[:n])
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func (r *exposureRecorder) udp(t *testing.T, service string) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			r.add(service, buf[:n])
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func exposureHost(t *testing.T) (*hostDiscovery, *exposureRecorder) {
	rec := &exposureRecorder{}
	hd := &hostDiscovery{}
	for _, service := range []string{"rpcbind", "dns", "mqtt", "rsync", "etcd"} {
		port := rec.tcp(t, service)
		hd.portResults = append(hd.portResults, discovery.PortResult{Port: port, Open: true, Checked: true})
		hd.svcCandidates = append(hd.svcCandidates, svcCandidate{Port: port, Protocol: "tcp", Service: service})
	}
	for _, service := range []string{"dns", "ntp"} {
		hd.svcCandidates = append(hd.svcCandidates, svcCandidate{Port: rec.udp(t, "udp-"+service), Protocol: "udp", Service: service})
	}
	return hd, rec
}

// Under --safe the whole analysis of a host running every service the
// exposure checks know sends those servers nothing but a TLS ClientHello.
func TestSafeModeSendsNoExposureRequest(t *testing.T) {
	defer func(safe, creds, udp bool, timeout time.Duration) {
		scanSafe, scanCheckDefaultCreds, scanUDP, scanTimeout = safe, creds, udp, timeout
	}(scanSafe, scanCheckDefaultCreds, scanUDP, scanTimeout)
	scanSafe, scanTimeout = true, time.Minute
	applySafeMode()

	hd, rec := exposureHost(t)
	analyzeHost(context.Background(), "127.0.0.1", hd, nil)
	time.Sleep(700 * time.Millisecond)
	for _, got := range rec.all() {
		_, payload, _ := cutService(got)
		if len(payload) < 2 || payload[0] != 0x16 || payload[1] != 0x03 {
			t.Errorf("--safe sent %q", got)
		}
	}
}

func cutService(s string) (string, string, bool) {
	for i := range s {
		if s[i] == ':' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

// Without --safe every one of those servers is asked, and servers that never
// answer are coverage gaps, not clean results.
func TestExposureChecksRecordGapsForSilentServers(t *testing.T) {
	defer func(safe bool) { scanSafe = safe }(scanSafe)
	scanSafe = false

	hd, rec := exposureHost(t)
	ctx := withCoverage(context.Background(), &hd.coverage)
	if got := checkExposures(ctx, "127.0.0.1", hd, nil); len(got) != 0 {
		t.Errorf("silent servers produced findings: %+v", got)
	}
	asked := map[string]bool{}
	for _, got := range rec.all() {
		service, _, _ := cutService(got)
		asked[service] = true
	}
	for _, service := range []string{"rpcbind", "mqtt", "rsync", "etcd", "udp-dns", "udp-ntp"} {
		if !asked[service] {
			t.Errorf("%s was not asked", service)
		}
	}
	gaps := map[string]bool{}
	for _, g := range hd.coverage.list() {
		gaps[g.Module] = true
	}
	for _, module := range []string{"rpcbind-dump", "mqtt-anonymous", "rsync-modules", "etcd-auth", "dns-recursion", "ntp-readvar"} {
		if !gaps[module] {
			t.Errorf("no coverage gap for %s: %v", module, gaps)
		}
	}
}

func TestExposureMetaIsComplete(t *testing.T) {
	for id := range exposureMeta {
		f := exposureFinding(id, "h", 1, "tcp", "s", "e")
		if f.Title == "" || f.Remediation == "" || len(f.CWE) != 1 || f.Severity == core.Severity("") {
			t.Errorf("%s: incomplete finding metadata", id)
		}
	}
}

// A host whose time budget ran out must not look clean: every question that
// was never asked is a gap.
func TestExposureChecksRecordGapsOnExpiredContext(t *testing.T) {
	defer func(safe bool) { scanSafe = safe }(scanSafe)
	scanSafe = false

	hd, _ := exposureHost(t)
	ctx, cancel := context.WithCancel(withCoverage(context.Background(), &hd.coverage))
	cancel()
	checkExposures(ctx, "127.0.0.1", hd, nil)
	gaps := map[string]bool{}
	for _, g := range hd.coverage.list() {
		gaps[g.Module] = true
	}
	for _, module := range []string{"rpcbind-dump", "mqtt-anonymous", "rsync-modules", "etcd-auth", "dns-recursion", "ntp-readvar"} {
		if !gaps[module] {
			t.Errorf("no coverage gap for %s: %v", module, gaps)
		}
	}
}
