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

const (
	testV40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	testV31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
)

func cvssReport() *Report {
	dual := core.NewFinding("CVE-2024-0001", core.SeverityCritical)
	dual.Tool, dual.Host, dual.Port, dual.Protocol, dual.Title = "nvd", "10.0.0.1", 443, "tcp", "dual scored"
	dual.CVSS, dual.CVSSVersion, dual.CVSSVector = 9.3, "4.0", testV40
	dual.CVSSAlt = []core.CVSSScore{{Version: "3.1", Score: 9.8, Vector: testV31}}
	// A bundled-check finding: vector but no recorded version.
	legacy := core.NewFinding("CVE-2021-0002", core.SeverityHigh)
	legacy.Host, legacy.Port, legacy.Protocol, legacy.Title = "10.0.0.1", 80, "tcp", "legacy scored"
	legacy.CVSS, legacy.CVSSVector = 7.5, "AV:N/AC:L/Au:N/C:P/I:P/A:P"
	return NewReport([]string{"10.0.0.1"}, core.Findings{dual, legacy}, time.Second)
}

func TestWriteTextShowsCVSSVersionAlternatives(t *testing.T) {
	var buf bytes.Buffer
	if err := cvssReport().WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"CVSS 4.0 9.3 / 3.1 9.8", "CVSS 2.0 7.5"} {
		if !strings.Contains(out, want) {
			t.Errorf("text report lacks %q:\n%s", want, out)
		}
	}
}

func TestWriteJSONCarriesCVSSFields(t *testing.T) {
	var buf bytes.Buffer
	if err := cvssReport().WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"cvss_version": "4.0"`, `"cvss_alt": [`, `"version": "3.1"`} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("JSON lacks %s:\n%s", want, buf.String())
		}
	}
}

func TestWriteSARIFCVSSProperties(t *testing.T) {
	var buf bytes.Buffer
	if err := cvssReport().WriteSARIF(&buf); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	byVersion := map[string]map[string]any{}
	for _, r := range doc.Runs[0].Results {
		byVersion[r.Properties["cvss-version"].(string)] = r.Properties
	}
	v4 := byVersion["4.0"]
	if v4 == nil || v4["security-severity"] != "9.3" || v4["cvss-vector"] != testV40 {
		t.Errorf("v4.0 result properties: %v", v4)
	}
	if v2 := byVersion["2.0"]; v2 == nil || v2["security-severity"] != "7.5" {
		t.Errorf("v2.0 result properties (version derived from the vector): %v", v2)
	}
}

func TestWriteCSVCVSSColumnsLast(t *testing.T) {
	var buf bytes.Buffer
	if err := cvssReport().WriteCSV(&buf); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	n := len(rows[0])
	if rows[0][n-1] != "cvss_version" || rows[0][9] != "cvss" {
		t.Fatalf("header = %v", rows[0])
	}
	got := map[string]string{}
	for _, row := range rows[1:] {
		got[row[9]] = row[n-1]
	}
	if got["9.3"] != "4.0" || got["7.5"] != "2.0" {
		t.Errorf("cvss_version by score: %v", got)
	}
}

func TestWriteHTMLShowsCVSSVersion(t *testing.T) {
	var buf bytes.Buffer
	if err := cvssReport().WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CVSS 4.0 9.3 / 3.1 9.8", "CVSS 2.0 7.5"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("HTML lacks %q", want)
		}
	}
}

func TestCycloneDXRatesEveryCVSSVersion(t *testing.T) {
	report, inventories := cdxFixture()
	doc, _ := decodeCDX(t, report, inventories)
	var vuln map[string]any
	for _, v := range objects(t, doc["vulnerabilities"]) {
		if v["id"] == "CVE-2023-0001" {
			vuln = v
		}
	}
	if vuln == nil {
		t.Fatal("CVE-2023-0001 missing")
	}
	ratings := objects(t, vuln["ratings"])
	type rating struct {
		method, severity, vector string
		score                    float64
	}
	want := []rating{
		{"CVSSv4", "medium", testV40, 9.3}, // headline keeps the finding's (groma) severity
		{"CVSSv31", "critical", testV31, 9.8},
		{"CVSSv2", "high", "AV:N/AC:L/Au:N/C:C/I:C/A:C", 10.0}, // v2.0 bands: no critical
	}
	if len(ratings) != len(want) {
		t.Fatalf("ratings = %v", ratings)
	}
	for i, w := range want {
		r := ratings[i]
		if r["method"] != w.method || r["severity"] != w.severity || r["vector"] != w.vector || r["score"] != w.score {
			t.Errorf("rating %d = %v, want %+v", i, r, w)
		}
	}
}
