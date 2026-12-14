package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/discovery"
	"github.com/TyrusRC/groma/internal/reporting"
)

// fastResilience swaps the scan's 2 s / 6 s retry backoff for a tiny one.
func fastResilience(t *testing.T) {
	t.Helper()
	orig := newResilience
	newResilience = func() *discovery.Resilience {
		r := discovery.NewResilience()
		r.Backoff = []time.Duration{time.Millisecond}
		r.Jitter = 0
		return r
	}
	t.Cleanup(func() { newResilience = orig })
}

// sshTarpit greets the first connection (the port sweep) like an SSH
// server, then blocks the source: every later connection is refused.
func sshTarpit(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
		time.Sleep(100 * time.Millisecond)
		c.Close()
		ln.Close()
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestScanRecordsCoverageGapsWhenHostGoesDarkAfterSweep(t *testing.T) {
	resetScanState(t)
	fastResilience(t)
	p1, p2 := sshTarpit(t), sshTarpit(t)
	scanPorts = strconv.Itoa(p1) + "," + strconv.Itoa(p2)
	scanUDP, scanNVD, scanIntel, scanTLSCheck, scanSSHAlgos = false, false, false, false, false
	scanCheckDefaultCreds = true
	scanCheckpoint = nil

	findings, incomplete := scanTargets(context.Background(), []string{"127.0.0.1"}, nil)
	if !incomplete {
		t.Fatal("a scan whose credential checks could not run must be incomplete")
	}
	if gateOutcome(failPolicy{severity: core.SeverityCritical}, findings, incomplete, intelStatus{}) == nil {
		t.Error("--fail-on must fail closed on coverage gaps")
	}

	var credGaps, darkGaps int
	for _, g := range scanCoverageGaps {
		switch g.Module {
		case "default-credentials":
			credGaps++
			if g.Service != "ssh" || g.Attempts != 3 || g.Reason != "connection refused" {
				t.Errorf("unexpected gap %+v", g)
			}
		case "host-reachability":
			darkGaps++
			if !strings.Contains(g.Reason, strconv.Itoa(p1)) || !strings.Contains(g.Reason, strconv.Itoa(p2)) {
				t.Errorf("the dark-host gap names the failed ports: %q", g.Reason)
			}
		}
	}
	if credGaps != 2 || darkGaps != 1 {
		t.Fatalf("want 2 credential gaps and 1 dark-host gap, got %+v", scanCoverageGaps)
	}

	gapFindings := 0
	for _, f := range findings {
		if f.Type == coverageGapFindingID {
			gapFindings++
			if f.Severity != core.SeverityInfo || !strings.Contains(f.Evidence, "FAILED") {
				t.Errorf("coverage-gap finding %+v", f)
			}
		}
	}
	if gapFindings != 3 { // one per port, plus the host-level one
		t.Errorf("want 3 coverage-gap findings, got %d", gapFindings)
	}

	var out bytes.Buffer
	printCoverageGaps(&out, scanCoverageGaps)
	want := "groma: coverage: 127.0.0.1: default-credentials ssh/" + strconv.Itoa(min(p1, p2)) + " FAILED after 3 attempts (connection refused)"
	if !strings.Contains(out.String(), want) {
		t.Errorf("summary lines:\n%s\nwant a line %q", out.String(), want)
	}
}

func TestCoverageGapsInJSONReport(t *testing.T) {
	gaps := []reporting.CoverageGap{{Host: "h", Port: 6379, Protocol: "tcp", Service: "redis", Module: "default-credentials", Reason: "timeout", Attempts: 3}}
	r := reporting.NewReport([]string{"h"}, coverageGapFindings(gaps), time.Second)
	r.CoverageGaps = gaps
	var buf bytes.Buffer
	if err := r.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		CoverageGaps []map[string]any `json:"coverage_gaps"`
		Findings     []core.Finding   `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.CoverageGaps) != 1 || doc.CoverageGaps[0]["module"] != "default-credentials" || doc.CoverageGaps[0]["port"] != float64(6379) {
		t.Fatalf("coverage_gaps = %v", doc.CoverageGaps)
	}
	if len(doc.Findings) != 1 || doc.Findings[0].Type != "coverage-gap" {
		t.Fatalf("findings = %+v", doc.Findings)
	}

	buf.Reset()
	if err := r.WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "INCOMPLETE") || !strings.Contains(buf.String(), "coverage: h: default-credentials redis/6379 FAILED after 3 attempts (timeout)") {
		t.Errorf("text report must list the gap:\n%s", buf.String())
	}

	clean := reporting.NewReport([]string{"h"}, nil, time.Second)
	buf.Reset()
	_ = clean.WriteJSON(&buf)
	if strings.Contains(buf.String(), "coverage_gaps") {
		t.Error("a complete report must not carry coverage_gaps")
	}
}

func TestCoverageGapFindingsShareOnePerPort(t *testing.T) {
	gaps := []reporting.CoverageGap{
		{Host: "h", Port: 443, Protocol: "tcp", Module: "service-probe", Reason: "timeout", Attempts: 3},
		{Host: "h", Port: 443, Protocol: "tcp", Module: "tls-inspection", Reason: "timeout"},
		{Host: "h", Port: 22, Protocol: "tcp", Service: "ssh", Module: "default-credentials", Reason: "timeout"},
	}
	fs := coverageGapFindings(gaps)
	if len(fs) != 2 || len(fs.Dedup()) != 2 {
		t.Fatalf("want one finding per port, got %d", len(fs))
	}
	if !strings.Contains(fs[0].Evidence, "service-probe") || !strings.Contains(fs[0].Evidence, "tls-inspection") {
		t.Errorf("both modules must be named: %q", fs[0].Evidence)
	}
}

func TestNoCoverageGapWhenModuleIsDisabled(t *testing.T) {
	resetScanState(t)
	fastResilience(t)
	scanCheckDefaultCreds, scanTLSCheck, scanSSHAlgos = false, false, false
	port := sshTarpit(t)
	// The tarpit is already closed: anything that dialed would fail.
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err == nil {
		c.Close()
	}
	time.Sleep(150 * time.Millisecond)
	hd := openPorts(port)
	hd.svcCandidates = []svcCandidate{{Port: port, Protocol: "tcp", Service: "ssh"}}
	ctx := discovery.WithResilience(context.Background(), newResilience())
	analyzeHost(ctx, "127.0.0.1", hd, nil)
	if gaps := hd.coverage.list(); len(gaps) != 0 {
		t.Fatalf("modules that are switched off (--safe, flags) are not gaps: %+v", gaps)
	}
}

func TestDefaultCredsRedisNoAuthFinding(t *testing.T) {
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
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch strings.Fields(line)[0] {
					case "PING":
						c.Write([]byte("+PONG\r\n"))
					case "INFO":
						info := "# Server\r\nredis_version:6.0.16\r\nos:Linux\r\n"
						c.Write([]byte("$" + strconv.Itoa(len(info)) + "\r\n" + info + "\r\n"))
					}
				}
			}()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	findings, _ := checkDefaultCreds(context.Background(), "127.0.0.1", []svcCandidate{{Port: port, Protocol: "tcp", Service: "redis"}})
	if len(findings) != 1 {
		t.Fatalf("want one finding, got %+v", findings)
	}
	f := findings[0]
	if f.Type != "redis-no-auth" || f.Severity != core.SeverityCritical || len(f.CWE) != 1 || f.CWE[0] != "CWE-306" {
		t.Fatalf("finding = %+v", f)
	}
	if !strings.Contains(f.Evidence, "redis_version:6.0.16") || strings.Contains(f.Evidence, "os:") {
		t.Errorf("evidence = %q", f.Evidence)
	}
}

func TestNewFindingTypesAreRegistered(t *testing.T) {
	for _, id := range []string{"redis-no-auth", "memcached-no-auth", "mongodb-no-auth", "elasticsearch-no-auth", coverageGapFindingID} {
		m, ok := weaknessMeta[id]
		if !ok || m.Title == "" {
			t.Errorf("weaknessMeta[%q] missing", id)
		}
	}
	for svc, id := range noAuthFindingTypes {
		if m := weaknessMeta[id]; m.CWE != "CWE-306" {
			t.Errorf("%s: %s must carry CWE-306", svc, id)
		}
	}
}

func TestAnnotateOpenPortsRecordsWebDetails(t *testing.T) {
	results := []discovery.PortResult{
		{Port: 81, Open: true, Checked: true, Banner: "Server: nginx"},
		{Port: 7001, Open: true, Checked: true},
		{Port: 22, Open: true, Checked: true, Banner: "SSH-2.0-OpenSSH_9.6"},
		{Port: 6379, Open: true, Checked: true},
	}
	hd := &hostDiscovery{portResults: results}
	for _, r := range results {
		hd.findings = append(hd.findings, r.ToFinding("h"))
	}
	svcMap := map[int]*discovery.ServiceInfo{
		81:   {Product: "nginx", Service: "http", CPEs: []string{"cpe:/a:nginx:nginx"}, HTTPServer: "nginx", HTTPTitle: "Welcome", RedirectHost: "portal.example.com"},
		7001: {Product: "https", Service: "https", TLS: true},
		6379: {Product: "Redis", Version: "7.2.4", Service: "redis", NoAuth: true},
	}
	annotateOpenPorts("h", hd, svcMap)

	byPort := map[int]*core.Finding{}
	var noAuth *core.Finding
	for _, f := range hd.findings {
		if f.Type == "open_port" {
			byPort[f.Port] = f
		}
		if f.Type == "redis-no-auth" {
			noAuth = f
		}
	}
	web := byPort[81]
	if web.Service != "http" || web.Product != "nginx" {
		t.Errorf("81: service/product = %q/%q", web.Service, web.Product)
	}
	for _, want := range []string{"Banner: Server: nginx", "service http", `title "Welcome"`, "redirects to portal.example.com"} {
		if !strings.Contains(web.Evidence, want) {
			t.Errorf("81 evidence %q lacks %q", web.Evidence, want)
		}
	}
	if tlsPort := byPort[7001]; tlsPort.Service != "https" || tlsPort.Product != "" || !strings.Contains(tlsPort.Evidence, "service https (TLS)") {
		t.Errorf("7001: a generic https port has a service and no guessed product: %+v", tlsPort)
	}
	if ssh := byPort[22]; ssh.Service != "ssh" || !strings.HasPrefix(ssh.Evidence, "Banner: SSH-2.0") {
		t.Errorf("22: banner-identified port keeps its banner and gets its service: %+v", ssh)
	}
	if noAuth == nil || noAuth.Port != 6379 || !strings.Contains(noAuth.Evidence, "redis_version:7.2.4") {
		t.Errorf("an INFO-answering Redis is redis-no-auth from the probe alone: %+v", noAuth)
	}
}

// A blackhole: the connection is accepted, then nothing ever comes back.
func TestDefaultCredsBlackholeIsACoverageGap(t *testing.T) {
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
			t.Cleanup(func() { c.Close() })
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	var cov hostCoverage
	ctx := withCoverage(context.Background(), &cov)
	findings, _ := checkDefaultCreds(ctx, "127.0.0.1", []svcCandidate{{Port: port, Protocol: "tcp", Service: "redis"}})
	if len(findings) != 0 {
		t.Fatalf("no finding from a silent port: %+v", findings)
	}
	gaps := cov.list()
	if len(gaps) != 1 || gaps[0].Module != "default-credentials" || gaps[0].Reason != "timeout" || gaps[0].Port != port {
		t.Fatalf("a check that never got an answer is a gap: %+v", gaps)
	}
}
