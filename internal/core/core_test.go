package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseSeverity(t *testing.T) {
	cases := map[string]Severity{
		"critical": SeverityCritical,
		"HIGH":     SeverityHigh,
		" medium ": SeverityMedium,
		"low":      SeverityLow,
		"info":     SeverityInfo,
	}
	for in, want := range cases {
		got, err := ParseSeverity(in)
		if err != nil || got != want {
			t.Errorf("ParseSeverity(%q) = %q, %v; want %q, nil", in, got, err, want)
		}
	}
	if _, err := ParseSeverity("bogus"); err == nil {
		t.Error("expected an error for an invalid severity string")
	}
}

func TestFilterByMinSeverity(t *testing.T) {
	findings := Findings{
		{Severity: SeverityCritical},
		{Severity: SeverityHigh},
		{Severity: SeverityLow},
		{Severity: SeverityInfo},
	}
	got := findings.FilterByMinSeverity(SeverityHigh)
	if len(got) != 2 {
		t.Fatalf("expected 2 findings at or above high, got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != SeverityCritical && f.Severity != SeverityHigh {
			t.Errorf("filtered result included a below-threshold severity: %s", f.Severity)
		}
	}
}

func TestSortBySeverityWorstFirst(t *testing.T) {
	findings := Findings{
		{Severity: SeverityLow},
		{Severity: SeverityCritical},
		{Severity: SeverityMedium},
	}
	findings.SortBySeverity()
	if findings[0].Severity != SeverityCritical || findings[len(findings)-1].Severity != SeverityLow {
		order := make([]string, len(findings))
		for i, f := range findings {
			order[i] = string(f.Severity)
		}
		t.Errorf("expected worst-first order, got %v", order)
	}
}

func TestFindingsDedupCollapsesSameCVEAtSameLocation(t *testing.T) {
	bundled := NewFinding("CVE-2023-38408", SeverityCritical)
	bundled.Host, bundled.Port, bundled.Protocol = "10.0.0.5", 22, "tcp"
	bundled.Remediation = "Upgrade OpenSSH."

	// Same CVE from NVD, carries CVSS the bundled one lacks.
	fromNVD := NewFinding("CVE-2023-38408", SeverityCritical)
	fromNVD.Host, fromNVD.Port, fromNVD.Protocol = "10.0.0.5", 22, "tcp"
	fromNVD.CVSS = 9.8

	// A different CVE at the same location must survive.
	other := NewFinding("CVE-2024-6387", SeverityCritical)
	other.Host, other.Port, other.Protocol = "10.0.0.5", 22, "tcp"

	out := Findings{bundled, fromNVD, other}.Dedup()
	if len(out) != 2 {
		t.Fatalf("expected 2 findings after dedup, got %d", len(out))
	}
	if out[0].CVSS != 9.8 {
		t.Errorf("merge should fill missing CVSS from the duplicate, got %v", out[0].CVSS)
	}
	if out[0].Remediation == "" {
		t.Errorf("merge should keep the first finding's remediation")
	}
}

func TestFindingsDedupKeepsDistinctTypesAndHosts(t *testing.T) {
	a := NewFinding("open_port", SeverityInfo)
	a.Host, a.Port, a.Protocol = "10.0.0.5", 22, "tcp"
	b := NewFinding("CVE-2024-6387", SeverityCritical)
	b.Host, b.Port, b.Protocol = "10.0.0.5", 22, "tcp"
	c := NewFinding("open_port", SeverityInfo)
	c.Host, c.Port, c.Protocol = "10.0.0.6", 22, "tcp"
	if out := (Findings{a, b, c}).Dedup(); len(out) != 3 {
		t.Errorf("distinct (host,port,type) findings must not be merged, got %d", len(out))
	}
}

func TestFindingsDedupKeepsDistinctLocalPackages(t *testing.T) {
	mk := func(proto, product, version string) *Finding {
		f := NewFinding("cve-2024-0001", SeverityHigh)
		f.Host, f.Protocol, f.Product, f.Version = "10.0.0.1", proto, product, version
		return f
	}
	local := Findings{mk("local", "openssl", "1.0"), mk("local", "curl", "7.0"), mk("local", "openssl", "1.1"), mk("local", "openssl", "1.0")}.Dedup()
	if len(local) != 3 {
		t.Errorf("distinct local packages must survive, exact duplicate must merge: got %d", len(local))
	}
	// Network findings keep the original key: product does not split them.
	net := Findings{mk("tcp", "nginx", "1.0"), mk("tcp", "nginx", "1.1")}.Dedup()
	if len(net) != 1 {
		t.Errorf("network findings dedup by location+type, got %d", len(net))
	}
}

func TestSortByPriorityKEVThenSeverityThenEPSS(t *testing.T) {
	findings := Findings{
		{Type: "crit-low-epss", Severity: SeverityCritical, EPSS: 0.01},
		{Type: "med-kev", Severity: SeverityMedium, KEV: true},
		{Type: "crit-high-epss", Severity: SeverityCritical, EPSS: 0.9},
		{Type: "high", Severity: SeverityHigh},
	}
	findings.SortByPriority()
	want := []string{"med-kev", "crit-high-epss", "crit-low-epss", "high"}
	for i, w := range want {
		if findings[i].Type != w {
			got := make([]string, len(findings))
			for j, f := range findings {
				got[j] = f.Type
			}
			t.Fatalf("priority order = %v, want %v", got, want)
		}
	}
}

func TestDedupMergesIntelFields(t *testing.T) {
	a := NewFinding("CVE-2024-6387", SeverityHigh)
	a.Host, a.Port, a.Protocol = "10.0.0.5", 22, "tcp"
	b := NewFinding("CVE-2024-6387", SeverityHigh)
	b.Host, b.Port, b.Protocol = "10.0.0.5", 22, "tcp"
	b.KEV, b.KEVDueDate, b.EPSS, b.EPSSPercentile = true, "2024-08-01", 0.5, 0.9
	out := Findings{a, b}.Dedup()
	if len(out) != 1 || !out[0].KEV || out[0].KEVDueDate != "2024-08-01" || out[0].EPSS != 0.5 || out[0].EPSSPercentile != 0.9 {
		t.Fatalf("intel fields not merged: %+v", out[0])
	}
}

func TestFindingJSONOmitsUnsetIntelFields(t *testing.T) {
	raw, err := json.Marshal(NewFinding("open_port", SeverityInfo))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"epss", "epss_percentile", "kev", "kev_due_date", "exploit_refs"} {
		if strings.Contains(string(raw), `"`+key+`"`) {
			t.Errorf("un-enriched finding JSON contains %q: %s", key, raw)
		}
	}
	// An old report (no intel keys) still decodes.
	var f Finding
	if err := json.Unmarshal([]byte(`{"id":"x","type":"CVE-2020-0001","severity":"high","host":"h"}`), &f); err != nil || f.KEV || f.EPSS != 0 {
		t.Fatalf("old JSON decode: %v %+v", err, f)
	}
}

func TestOldFindingJSONStillDecodes(t *testing.T) {
	// A finding written before the CVSS version/alt fields (and the removed threat field) existed.
	old := `{"id":"x","type":"CVE-2021-41773","severity":"critical","host":"10.0.0.1","port":80,
		"cvss":9.8,"cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","timestamp":"2024-01-01T00:00:00Z"}`
	var f Finding
	if err := json.Unmarshal([]byte(old), &f); err != nil {
		t.Fatalf("old finding JSON no longer decodes: %v", err)
	}
	if f.CVSS != 9.8 || f.CVSSVersion != "" || f.CVSSAlt != nil {
		t.Errorf("unexpected decode: %+v", f)
	}
	// And the new fields stay out of the JSON when unset.
	out, err := json.Marshal(&f)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"cvss_version", "cvss_alt"} {
		if strings.Contains(string(out), key) {
			t.Errorf("unset %s must be omitted: %s", key, out)
		}
	}
}

func TestFindingJSONIgnoresRemovedCVSSThreat(t *testing.T) {
	old := `{"id":"x","type":"CVE-2024-1","severity":"critical","host":"h","cvss":9.3,"cvss_version":"4.0","cvss_threat":9.3}`
	var f Finding
	if err := json.Unmarshal([]byte(old), &f); err != nil {
		t.Fatalf("JSON with cvss_threat must still decode: %v", err)
	}
	if f.CVSS != 9.3 || f.CVSSVersion != "4.0" {
		t.Errorf("unexpected decode: %+v", f)
	}
}

func TestNewCVSSFieldsRoundTrip(t *testing.T) {
	in := Finding{ID: "x", Type: "CVE-2024-1", Severity: SeverityCritical, Host: "h",
		CVSS: 9.3, CVSSVersion: "4.0", CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		CVSSAlt: []CVSSScore{{Version: "3.1", Score: 9.8, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}}
	data, err := json.Marshal(&in)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"cvss_version":"4.0"`, `"cvss_alt":[{"version":"3.1","score":9.8,`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("JSON %s lacks %s", data, want)
		}
	}
	var out Finding
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	if out.CVSSVersion != "4.0" || len(out.CVSSAlt) != 1 || out.CVSSAlt[0].Score != 9.8 {
		t.Errorf("round trip lost CVSS fields: %+v", out)
	}
}

func TestDedupMergesCVSSFields(t *testing.T) {
	const (
		v31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
		v40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
		v2  = "AV:N/AC:L/Au:N/C:P/I:P/A:P"
	)
	// A bundled check (v3.1 vector, no version set) comes first, the NVD
	// copy (v4.0 headline, v3.1 + v2 alternatives) second.
	check := &Finding{Host: "h", Port: 80, Protocol: "tcp", Type: "CVE-2024-1", CVSS: 9.8, CVSSVector: v31}
	nvd := &Finding{Host: "h", Port: 80, Protocol: "tcp", Type: "CVE-2024-1", CVSS: 9.3, CVSSVector: v40, CVSSVersion: "4.0",
		CVSSAlt: []CVSSScore{{Version: "3.1", Score: 9.8, Vector: v31}, {Version: "2.0", Score: 7.5, Vector: v2}}}
	out := Findings{check, nvd}.Dedup()
	if len(out) != 1 {
		t.Fatalf("expected one merged finding, got %d", len(out))
	}
	f := out[0]
	if f.CVSS != 9.8 || f.CVSSVector != v31 || f.CVSSVersion != "3.1" {
		t.Errorf("the first copy's headline must be kept and versioned: %+v", f)
	}
	got := map[string]float64{}
	for _, a := range f.CVSSAlt {
		got[a.Version] = a.Score
	}
	if len(f.CVSSAlt) != 2 || got["4.0"] != 9.3 || got["2.0"] != 7.5 {
		t.Errorf("alternatives = %+v, want 4.0 and 2.0 once each (3.1 is the headline)", f.CVSSAlt)
	}

	// A copy without any score takes the other's headline whole.
	empty := &Finding{Host: "h", Port: 22, Protocol: "tcp", Type: "CVE-2024-2"}
	scored := &Finding{Host: "h", Port: 22, Protocol: "tcp", Type: "CVE-2024-2", CVSS: 9.3, CVSSVector: v40,
		CVSSVersion: "4.0", CVSSAlt: []CVSSScore{{Version: "3.1", Score: 9.8, Vector: v31}}}
	m := Findings{empty, scored}.Dedup()[0]
	if m.CVSS != 9.3 || m.CVSSVersion != "4.0" || len(m.CVSSAlt) != 1 {
		t.Errorf("headline not taken whole: %+v", m)
	}
	m.CVSSAlt[0].Score = 0
	if scored.CVSSAlt[0].Score != 9.8 {
		t.Error("merged alternatives must not alias the duplicate's slice")
	}
}

func TestSortByPriorityPutsObservedWeaknessBeforeVersionCVEs(t *testing.T) {
	findings := Findings{
		{Type: "CVE-2025-49844", Severity: SeverityCritical, EPSS: 0.4},
		{Type: "redis-no-auth", Severity: SeverityCritical},
		{Type: "CVE-2022-0543", Severity: SeverityCritical, KEV: true},
	}
	findings.SortByPriority()
	want := []string{"CVE-2022-0543", "redis-no-auth", "CVE-2025-49844"}
	for i, w := range want {
		if findings[i].Type != w {
			t.Fatalf("position %d = %s, want order %v (KEV still first)", i, findings[i].Type, want)
		}
	}
}
