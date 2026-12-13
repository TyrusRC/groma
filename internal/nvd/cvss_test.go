package nvd

import (
	"strings"
	"testing"

	"github.com/TyrusRC/groma/internal/core"
)

// dualMetricResponse mirrors the NVD API 2.0 shape for a CVE that has a
// CNA (Secondary) v4.0 metric, NVD's own (Primary) v3.1 metric, a CNA
// (Secondary) v3.1 metric that disagrees with NVD, and a legacy v2 metric.
const dualMetricResponse = `{
  "totalResults": 1,
  "vulnerabilities": [{"cve": {
    "id": "CVE-2024-0001",
    "descriptions": [{"lang":"en","value":"dual-scored bug"}],
    "metrics": {
      "cvssMetricV40": [{"source":"cna@example.com","type":"Secondary","cvssData":{"version":"4.0",
        "vectorString":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N","baseScore":9.3,"baseSeverity":"CRITICAL"}}],
      "cvssMetricV31": [
        {"source":"cna@example.com","type":"Secondary","cvssData":{"version":"3.1",
          "vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H","baseScore":7.5,"baseSeverity":"HIGH"}},
        {"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1",
          "vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8,"baseSeverity":"CRITICAL"}}
      ],
      "cvssMetricV2": [{"source":"nvd@nist.gov","type":"Primary","baseSeverity":"HIGH",
        "cvssData":{"version":"2.0","vectorString":"(AV:N/AC:L/Au:N/C:P/I:P/A:P)","baseScore":7.5}}]
    }
  }}]
}`

func TestParseResponseDualV4AndV31(t *testing.T) {
	matches, _, err := parseResponse([]byte(dualMetricResponse))
	if err != nil || len(matches) != 1 {
		t.Fatalf("parseResponse: %v, %d matches", err, len(matches))
	}
	m := matches[0]
	if m.CVSSVersion != "4.0" || m.CVSSScore != 9.3 || m.Severity != "CRITICAL" ||
		m.CVSSVector != "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" {
		t.Errorf("headline = %s %v %s %s, want the v4.0 metric", m.CVSSVersion, m.CVSSScore, m.Severity, m.CVSSVector)
	}
	if m.ReportedScore != 0 || m.ScoreNote != "" {
		t.Errorf("matching scores must not be flagged: %v %q", m.ReportedScore, m.ScoreNote)
	}
	want := []core.CVSSScore{
		{Version: "3.1", Score: 9.8, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, // Primary beats the CNA's 7.5
		{Version: "2.0", Score: 7.5, Vector: "AV:N/AC:L/Au:N/C:P/I:P/A:P"},                   // parentheses normalised away
	}
	if len(m.CVSSAlt) != len(want) {
		t.Fatalf("alternatives = %+v, want %+v", m.CVSSAlt, want)
	}
	for i := range want {
		if m.CVSSAlt[i] != want[i] {
			t.Errorf("alternative %d = %+v, want %+v", i, m.CVSSAlt[i], want[i])
		}
	}

	f := ToFindings("10.0.0.1", 443, "tcp", "https", "Example", "1.0", matches)[0]
	if f.CVSS != 9.3 || f.CVSSVersion != "4.0" || len(f.CVSSAlt) != 2 || f.Severity != core.SeverityCritical {
		t.Errorf("finding CVSS = %v %s %+v %s", f.CVSS, f.CVSSVersion, f.CVSSAlt, f.Severity)
	}
	f.CVSSAlt[0].Score = 0
	if matches[0].CVSSAlt[0].Score != 9.8 {
		t.Error("finding alternatives must not alias the match's slice")
	}
}

func TestParseResponseTrustsComputedScore(t *testing.T) {
	// NVD's baseScore disagrees with its own vector: the computed score
	// wins, the reported one is kept with a note, the CVE is not dropped.
	body := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-0002","metrics":{
	  "cvssMetricV31":[{"type":"Primary","cvssData":{"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":5.0,"baseSeverity":"MEDIUM"}}]}}}]}`
	matches, _, err := parseResponse([]byte(body))
	if err != nil || len(matches) != 1 {
		t.Fatalf("parseResponse: %v", err)
	}
	m := matches[0]
	if m.CVSSScore != 9.8 || m.Severity != "CRITICAL" || m.ReportedScore != 5.0 {
		t.Errorf("score/severity/reported = %v/%s/%v, want 9.8/CRITICAL/5.0", m.CVSSScore, m.Severity, m.ReportedScore)
	}
	for _, s := range []string{"CVE-2024-0002", "5.0", "9.8", "computed"} {
		if !strings.Contains(m.ScoreNote, s) {
			t.Errorf("note %q lacks %q", m.ScoreNote, s)
		}
	}
}

func TestParseResponseV2OnlyUsesV2Bands(t *testing.T) {
	// A v2 10.0 with no baseSeverity is High (v2.0 has no Critical band).
	body := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2008-0001","metrics":{
	  "cvssMetricV2":[{"cvssData":{"vectorString":"AV:N/AC:L/Au:N/C:C/I:C/A:C","baseScore":10.0}}]}}}]}`
	matches, _, err := parseResponse([]byte(body))
	if err != nil || len(matches) != 1 {
		t.Fatalf("parseResponse: %v", err)
	}
	m := matches[0]
	if m.CVSSVersion != "2.0" || m.CVSSScore != 10.0 || m.Severity != "HIGH" || len(m.CVSSAlt) != 0 {
		t.Errorf("v2-only match = %+v", m)
	}
	if got := ToFindings("h", 21, "tcp", "ftp", "p", "1", matches)[0].Severity; got != core.SeverityHigh {
		t.Errorf("severity = %s, want high", got)
	}
}

func TestParseResponseMalformedVectorKeepsFinding(t *testing.T) {
	body := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-0003","metrics":{
	  "cvssMetricV31":[{"cvssData":{"vectorString":"CVSS:3.1/` + strings.Repeat("X", 1000) + `","baseScore":8.8,"baseSeverity":"HIGH"}}]}}}]}`
	matches, _, err := parseResponse([]byte(body))
	if err != nil || len(matches) != 1 {
		t.Fatalf("parseResponse: %v", err)
	}
	m := matches[0]
	if m.CVSSScore != 8.8 || m.Severity != "HIGH" || m.CVSSVersion != "3.1" || m.CVSSVector != "" {
		t.Errorf("malformed metric = %+v; want NVD's score, listed version, oversized vector dropped", m)
	}
}

func TestCacheKeyVersionBumped(t *testing.T) {
	if cacheVersion == "v2" {
		t.Error("CVEMatch changed shape: cache entries written under v2 must not be served")
	}
}
