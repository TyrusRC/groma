package reporting

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/core"
)

// intelReport has a medium KEV finding on one host and an un-listed
// critical with a high EPSS on another, so priority order differs from
// plain severity order.
func intelReport() *Report {
	crit := core.NewFinding("CVE-2024-0001", core.SeverityCritical)
	crit.Host, crit.Port, crit.Protocol, crit.Title = "10.0.0.1", 22, "tcp", "critical bug"
	crit.EPSS, crit.EPSSPercentile = 0.004, 0.42

	kev := core.NewFinding("CVE-2021-41773", core.SeverityMedium)
	kev.Host, kev.Port, kev.Protocol, kev.Title = "10.0.0.9", 80, "tcp", "apache traversal"
	kev.KEV, kev.KEVDueDate = true, "2021-11-17"
	kev.EPSS, kev.EPSSPercentile = 0.9432, 0.9991
	kev.ExploitRefs = []string{"https://example.com/advisory"}

	high := core.NewFinding("CVE-2023-0002", core.SeverityCritical)
	high.Host, high.Port, high.Protocol, high.Title = "10.0.0.1", 443, "tcp", "critical likely"
	high.EPSS, high.EPSSPercentile = 0.5, 0.97

	r := NewReport([]string{"10.0.0.0/24"}, core.Findings{crit, kev, high}, time.Second)
	r.KEVChecked = true
	return r
}

func TestNewReportOrdersByPriority(t *testing.T) {
	r := intelReport()
	var got []string
	for _, f := range r.Findings {
		got = append(got, f.Type)
	}
	want := "CVE-2021-41773,CVE-2023-0002,CVE-2024-0001"
	if strings.Join(got, ",") != want {
		t.Errorf("order = %v, want %s (KEV, then severity, then EPSS)", got, want)
	}
}

func TestWriteTextShowsIntelMarkersAndKEVHostFirst(t *testing.T) {
	var buf bytes.Buffer
	if err := intelReport().WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "[MEDIUM] KEV apache traversal") {
		t.Errorf("missing KEV marker on the title line:\n%s", out)
	}
	for _, want := range []string{"CISA KEV due 2021-11-17", "EPSS 0.94 (p99)", "EPSS 0.0040 (p42)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "10.0.0.9") > strings.Index(out, "10.0.0.1\n") {
		t.Errorf("the host with a KEV finding must be listed first:\n%s", out)
	}
}

func TestWriteCSVIntelColumns(t *testing.T) {
	r := intelReport()
	r.Findings[0].KEVDueDate = "=cmd|' /C calc'!A0" // hostile value must be neutralized
	var buf bytes.Buffer
	if err := r.WriteCSV(&buf); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	header := rows[0]
	n := 18 // intel columns end here; the CVSS version column follows
	if strings.Join(header[n-4:n], ",") != "kev,kev_due_date,epss,epss_percentile" {
		t.Fatalf("intel columns must follow the original columns, header = %v", header)
	}
	if strings.Join(header[n:], ",") != "cvss_version" {
		t.Fatalf("CVSS columns must be appended last, header = %v", header)
	}
	if header[0] != "severity" || header[13] != "remediation" {
		t.Errorf("existing column positions moved: %v", header)
	}
	first := rows[1]
	if first[n-4] != "true" || first[n-2] != "0.9432" || first[n-1] != "0.9991" {
		t.Errorf("KEV row intel cells: %v", first[n-4:])
	}
	if !strings.HasPrefix(first[n-3], "'") {
		t.Errorf("formula in kev_due_date not neutralized: %q", first[n-3])
	}
	if last := rows[3]; last[n-4] != "false" {
		t.Errorf("non-KEV row: %v", last[n-4:])
	}
}

func TestWriteSARIFIntelPropertiesAndRank(t *testing.T) {
	var buf bytes.Buffer
	if err := intelReport().WriteSARIF(&buf); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID     string         `json:"ruleId"`
				Rank       *float64       `json:"rank"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	res := doc.Runs[0].Results[0]
	if res.RuleID != "cve-2021-41773" || res.Rank == nil || *res.Rank != 94.3 {
		t.Fatalf("first result rank/rule: %+v", res)
	}
	p := res.Properties
	if p["kev"] != true || p["kev-due-date"] != "2021-11-17" || p["epss"] != 0.9432 || p["epss-percentile"] != 0.9991 {
		t.Errorf("properties: %+v", p)
	}
	if refs, _ := p["exploit-refs"].([]any); len(refs) != 1 {
		t.Errorf("exploit refs: %+v", p["exploit-refs"])
	}
	if _, ok := doc.Runs[0].Results[1].Properties["kev"]; ok {
		t.Error("a non-KEV result must not carry the kev property")
	}
}

func TestWriteSARIFOmitsRankWithoutEPSS(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleReport().WriteSARIF(&buf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), `"rank"`) || strings.Contains(buf.String(), `"epss"`) {
		t.Errorf("un-enriched SARIF must not carry rank/epss:\n%s", buf.String())
	}
}

func TestWriteHTMLIntelBadges(t *testing.T) {
	var buf bytes.Buffer
	if err := intelReport().WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, `<span class="kev" title="CISA Known Exploited Vulnerability; due 2021-11-17">KEV</span>`) {
		t.Errorf("missing KEV badge:\n%s", out)
	}
	if !strings.Contains(out, ">EPSS 0.94</span>") {
		t.Errorf("missing EPSS badge:\n%s", out)
	}
}

func TestJSONRoundTripKeepsIntelAndReadsOldReports(t *testing.T) {
	var buf bytes.Buffer
	if err := intelReport().WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	rep, err := ReadJSON(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.KEVChecked || !rep.Findings[0].KEV || rep.Findings[0].EPSS != 0.9432 || rep.Findings[0].KEVDueDate != "2021-11-17" {
		t.Errorf("intel lost in round trip: %+v %+v", rep, rep.Findings[0])
	}
	old := `{"version":"1.0.0","tool":"groma","findings":[{"id":"x","type":"CVE-2020-0001","severity":"high","host":"h"}]}`
	rep, err = ReadJSON(strings.NewReader(old))
	if err != nil || rep.KEVChecked || rep.Findings[0].KEV {
		t.Fatalf("old report: %v %+v", err, rep)
	}
}

func TestCompareReportsNewlyKEV(t *testing.T) {
	mk := func(kev bool) *core.Finding {
		f := core.NewFinding("CVE-2021-41773", core.SeverityMedium)
		f.Host, f.Port, f.Protocol, f.Title = "h", 80, "tcp", "apache"
		f.KEV = kev
		return f
	}
	prev := NewReport(nil, core.Findings{mk(false)}, 0)
	next := NewReport(nil, core.Findings{mk(true)}, 0)

	// A baseline that was never KEV-checked yields no KEV change.
	next.KEVChecked = true
	if d := Compare(prev, next); len(d.Changed) != 0 || d.Unchanged != 1 {
		t.Fatalf("unchecked baseline must not report newly-KEV: %+v", d)
	}

	prev.KEVChecked = true
	d := Compare(prev, next)
	if len(d.Changed) != 1 || !d.Changed[0].NewlyKEV {
		t.Fatalf("want one newly-KEV change, got %+v", d.Changed)
	}
	if got := d.GateCandidates(); len(got) != 1 || got[0].Type != "CVE-2021-41773" {
		t.Errorf("gate candidates: %+v", got)
	}
	var buf bytes.Buffer
	if err := d.WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "now in CISA KEV") {
		t.Errorf("text diff lacks the KEV change:\n%s", buf.String())
	}
	buf.Reset()
	if err := d.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"newly_kev": true`) {
		t.Errorf("JSON diff lacks newly_kev:\n%s", buf.String())
	}
}
