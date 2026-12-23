package cmd

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/discovery"
)

// refusingHost is n refused ports starting at 1000, plus extra.
func refusingHost(n int, extra ...discovery.PortResult) []discovery.PortResult {
	rs := make([]discovery.PortResult, 0, n+len(extra))
	for i := 0; i < n; i++ {
		rs = append(rs, discovery.PortResult{Port: 1000 + i, Checked: true, Attempts: 1})
	}
	return append(rs, extra...)
}

func TestSweepUndeterminedPortsAreACoverageGap(t *testing.T) {
	results := refusingHost(300,
		discovery.PortResult{Port: 443, Checked: true, Filtered: true, Attempts: 3},
		discovery.PortResult{Port: 7001, Checked: true, Filtered: true, Attempts: 2},
		discovery.PortResult{Port: 4280, Open: true, Checked: true, Recovered: true, Attempts: 2},
	)
	var cov hostCoverage
	reportSweepReliability("h", results, &cov)
	gaps := cov.list()
	if len(gaps) != 1 {
		t.Fatalf("want one port-sweep gap, got %+v", gaps)
	}
	g := gaps[0]
	if g.Module != sweepGapModule || g.Host != "h" || g.Port != 0 {
		t.Errorf("gap = %+v", g)
	}
	want := "3 port(s) timed out and 3 were re-probed; 2 still undetermined (443, 7001)"
	if g.Reason != want {
		t.Errorf("reason = %q, want %q", g.Reason, want)
	}

	// The gap is what makes the scan incomplete and prints the summary line.
	var out bytes.Buffer
	printCoverageGaps(&out, gaps)
	if !strings.Contains(out.String(), "groma: coverage: h: port-sweep FAILED (3 port(s) timed out") {
		t.Errorf("summary line: %q", out.String())
	}
	if fs := coverageGapFindings(gaps); len(fs) != 1 || fs[0].Type != coverageGapFindingID {
		t.Errorf("coverage-gap finding: %+v", fs)
	}
}

func TestSweepGapNamesPortsNeverReprobed(t *testing.T) {
	results := refusingHost(300,
		discovery.PortResult{Port: 22, Checked: true, Filtered: true, Attempts: 2},
		discovery.PortResult{Port: 50000, Checked: true, Filtered: true, Attempts: 1},
	)
	var cov hostCoverage
	reportSweepReliability("h", results, &cov)
	gaps := cov.list()
	if len(gaps) != 1 || !strings.Contains(gaps[0].Reason, "1 probed only once (time budget)") {
		t.Fatalf("gaps = %+v", gaps)
	}
}

func TestSweepWithoutUndeterminedPortsOrOnADroppingHostIsNoGap(t *testing.T) {
	var cov hostCoverage
	reportSweepReliability("clean", refusingHost(300,
		discovery.PortResult{Port: 4280, Open: true, Checked: true, Recovered: true, Attempts: 2}), &cov)

	// A host that drops almost everything by policy: its silent ports are
	// filtered, as nmap reports them, not a gap on every firewalled host.
	dropping := make([]discovery.PortResult, 1000)
	for i := range dropping {
		dropping[i] = discovery.PortResult{Port: i + 1, Checked: true, Filtered: true, Attempts: 2}
	}
	dropping[442] = discovery.PortResult{Port: 443, Open: true, Checked: true, Attempts: 1, Rechecked: true}
	reportSweepReliability("firewalled", dropping, &cov)
	if gaps := cov.list(); len(gaps) != 0 {
		t.Errorf("no gap expected: %+v", gaps)
	}
}

// TestMostlySilentHostWithoutSteadyEvidenceIsACoverageGap: a mostly silent
// host is only "filtered" when nothing suggests its probes were throttled.
func TestMostlySilentHostWithoutSteadyEvidenceIsACoverageGap(t *testing.T) {
	cases := []struct {
		name   string
		change func(rs []discovery.PortResult)
		want   string
	}{
		{"open port stopped answering", func(rs []discovery.PortResult) { rs[21].Relapsed = true }, "1 port(s) known to answer stopped answering"},
		{"never re-probed", func(rs []discovery.PortResult) { rs[442].Attempts = 1 }, "1 probed only once (time budget)"},
		{"never probed", func(rs []discovery.PortResult) { rs[900] = discovery.PortResult{Port: 901} }, "1 could not be probed"},
		{"answered only on a re-probe", func(rs []discovery.PortResult) {
			rs[79] = discovery.PortResult{Port: 80, Open: true, Checked: true, Recovered: true, Attempts: 2}
		}, "1 port(s) answered only when re-probed"},
		{"nothing answered", func(rs []discovery.PortResult) { rs[21] = rs[0]; rs[21].Port = 22 }, "no answering port confirmed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rs := make([]discovery.PortResult, 1000)
			for i := range rs {
				rs[i] = discovery.PortResult{Port: i + 1, Checked: true, Filtered: true, Attempts: 2}
			}
			rs[21] = discovery.PortResult{Port: 22, Open: true, Checked: true, Attempts: 1, Rechecked: true}
			c.change(rs)
			var cov hostCoverage
			captureStderr(t, func() { reportSweepReliability("h", rs, &cov) })
			if gaps := cov.list(); len(gaps) != 1 || gaps[0].Host != "h" || !strings.Contains(gaps[0].Reason, c.want) {
				t.Errorf("gaps = %+v, want one containing %q", gaps, c.want)
			}
		})
	}
}

func TestSweepThatProbedNothingIsACoverageGap(t *testing.T) {
	for name, rs := range map[string][]discovery.PortResult{"no results": nil, "unchecked": {{Port: 80}, {Port: 443}}} {
		var cov hostCoverage
		reportSweepReliability("h", rs, &cov)
		if gaps := cov.list(); len(gaps) != 1 {
			t.Errorf("%s: gaps = %+v", name, gaps)
		}
	}
}

func TestSweepVerboseLogsReprobeFinds(t *testing.T) {
	old := verbose
	verbose = true
	t.Cleanup(func() { verbose = old })
	var cov hostCoverage
	stderr := captureStderr(t, func() {
		reportSweepReliability("h", refusingHost(10,
			discovery.PortResult{Port: 4445, Open: true, Checked: true, Recovered: true, Attempts: 2},
			discovery.PortResult{Port: 443, Open: true, Checked: true, Recovered: true, Attempts: 2}), &cov)
	})
	if !strings.Contains(stderr, "groma: h: sweep: re-probe found 2 additional port(s) (443, 4445)") {
		t.Errorf("stderr = %q", stderr)
	}
}

// TestTLSInfoNamesTheServiceLikeOpenPort: a generic HTTPS server on 9000 is
// reported as https by both its open_port and its tls-info finding; the
// credential checker's port guess (minio) does not leak into either.
func TestTLSInfoNamesTheServiceLikeOpenPort(t *testing.T) {
	resetScanState(t)
	scanTLSCheck, scanSSHAlgos = true, false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	r := discovery.PortResult{Port: port, Open: true, Checked: true}
	hd := &hostDiscovery{
		portResults:   []discovery.PortResult{r},
		findings:      core.Findings{r.ToFinding("127.0.0.1")},
		svcCandidates: []svcCandidate{{Port: port, Protocol: "tcp", Service: "minio"}},
	}
	annotateOpenPorts("127.0.0.1", hd, map[int]*discovery.ServiceInfo{port: {Product: "https", Service: "https", TLS: true}})

	var openPort, tlsInfo *core.Finding
	openPort = hd.findings[0]
	for _, f := range checkHygiene(context.Background(), "127.0.0.1", hd) {
		if f.Type == "tls-info" {
			tlsInfo = f
		}
	}
	if tlsInfo == nil {
		t.Fatal("no tls-info finding")
	}
	if openPort.Service != "https" || tlsInfo.Service != openPort.Service {
		t.Errorf("open_port service %q, tls-info service %q: must agree", openPort.Service, tlsInfo.Service)
	}
	if !strings.Contains(openPort.Evidence, "service https (TLS)") {
		t.Errorf("TLS stays an attribute: %q", openPort.Evidence)
	}
}

func TestReportedServicePrefersIdentifiedApplication(t *testing.T) {
	hd := &hostDiscovery{
		findings: core.Findings{
			{Type: "open_port", Protocol: "tcp", Port: 9000, Service: "minio"},
			{Type: "open_port", Protocol: "tcp", Port: 8443},
		},
		svcCandidates: []svcCandidate{
			{Port: 9000, Protocol: "tcp", Service: "minio"},
			{Port: 8443, Protocol: "tcp", Service: "https"},
		},
	}
	got := reportedTCPServices(hd)
	if got[9000] != "minio" || got[8443] != "https" {
		t.Errorf("services = %v", got)
	}
}

// TestFullRangeSweepCutShortOnADroppingHostIsACoverageGap: ports the budget
// left with a single probe are unknown even on a host that otherwise shows
// steady filtering.
func TestFullRangeSweepCutShortOnADroppingHostIsACoverageGap(t *testing.T) {
	rs := make([]discovery.PortResult, 65535)
	for i := range rs {
		rs[i] = discovery.PortResult{Port: i + 1, Checked: true, Filtered: true, Attempts: 2}
		if i >= 40000 {
			rs[i].Attempts = 1
		}
	}
	rs[442] = discovery.PortResult{Port: 443, Open: true, Checked: true, Attempts: 1, Rechecked: true}
	var cov hostCoverage
	captureStderr(t, func() { reportSweepReliability("h", rs, &cov) })
	if gaps := cov.list(); len(gaps) != 1 || !strings.Contains(gaps[0].Reason, "25535 probed only once (time budget)") {
		t.Errorf("gaps = %+v", gaps)
	}
}

// TestPingSkippedHostIsACoverageGapWhenAnotherIsLive: a host --ping skipped was
// not scanned, whether or not the other hosts were. It is never dialed here.
func TestPingSkippedHostIsACoverageGapWhenAnotherIsLive(t *testing.T) {
	resetScanState(t)
	scanPing, scanPorts = true, "1"
	scanUDP, scanNVD, scanIntel, scanCheckDefaultCreds = false, false, false, false
	scanCheckpoint = nil
	orig := filterAlive
	t.Cleanup(func() { filterAlive = orig })
	filterAlive = func(context.Context, []string, time.Duration, int) []string { return []string{"127.0.0.1"} }
	var incomplete bool
	captureStderr(t, func() {
		_, incomplete = scanTargets(context.Background(), []string{"127.0.0.1", "192.0.2.1"}, nil)
	})
	if len(scanCoverageGaps) != 1 || scanCoverageGaps[0].Host != "192.0.2.1" || scanCoverageGaps[0].Module != pingGapModule || !incomplete {
		t.Errorf("incomplete=%v gaps=%+v", incomplete, scanCoverageGaps)
	}
}
