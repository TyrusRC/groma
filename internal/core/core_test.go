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
