package reporting

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/core"
)

func localFinding(product, version string) *core.Finding {
	f := core.NewFinding("CVE-2024-0001", core.SeverityHigh)
	f.Host, f.Protocol, f.Product, f.Version = "10.0.0.9", "local", product, version
	return f
}

// Local findings share host/port/protocol/type across packages; the diff
// key must include product+version like core.Dedup, or one is dropped.
func TestCompareKeepsDistinctLocalPackages(t *testing.T) {
	prev := &Report{Tool: toolName, Findings: core.Findings{localFinding("openssl", "1.0")}}
	next := &Report{Tool: toolName, Findings: core.Findings{localFinding("openssl", "1.0"), localFinding("curl", "7.0")}}
	d := Compare(prev, next)
	if len(d.New) != 1 || d.New[0].Product != "curl" {
		t.Fatalf("new curl package finding must be reported as new, got %+v", d.New)
	}
	if d.Unchanged != 1 || len(d.Resolved) != 0 {
		t.Errorf("unchanged=%d resolved=%d, want 1/0", d.Unchanged, len(d.Resolved))
	}
}

func TestSeverityEscalationIsAGateCandidate(t *testing.T) {
	mk := func(sev core.Severity) *core.Finding {
		f := core.NewFinding("weak_tls", sev)
		f.Host, f.Port, f.Protocol = "10.0.0.1", 443, "tcp"
		return f
	}
	up := Compare(&Report{Tool: toolName, Findings: core.Findings{mk(core.SeverityMedium)}},
		&Report{Tool: toolName, Findings: core.Findings{mk(core.SeverityCritical)}})
	if len(up.Changed) != 1 || !up.Changed[0].Escalated {
		t.Fatalf("medium->critical must be an escalated change, got %+v", up.Changed)
	}
	if got := up.GateCandidates(); len(got) != 1 || got[0].Severity != core.SeverityCritical {
		t.Errorf("escalated finding must be a gate candidate, got %+v", got)
	}

	down := Compare(&Report{Tool: toolName, Findings: core.Findings{mk(core.SeverityCritical)}},
		&Report{Tool: toolName, Findings: core.Findings{mk(core.SeverityMedium)}})
	if len(down.Changed) != 1 || down.Changed[0].Escalated {
		t.Fatalf("critical->medium is a change but not an escalation, got %+v", down.Changed)
	}
	if got := down.GateCandidates(); len(got) != 0 {
		t.Errorf("de-escalation must not trip the gate, got %+v", got)
	}
}

func TestSARIFRuleSecuritySeverityAndToolVersion(t *testing.T) {
	a := core.NewFinding("CVE-2021-41773", core.SeverityHigh)
	a.Host, a.Port, a.CVSS = "10.0.0.1", 80, 5.0
	b := core.NewFinding("CVE-2021-41773", core.SeverityCritical)
	b.Host, b.Port, b.CVSS = "10.0.0.2", 80, 9.8
	c := core.NewFinding("open_port", core.SeverityInfo)
	c.Host, c.Port = "10.0.0.1", 80
	d := core.NewFinding("Open Port", core.SeverityInfo) // slugifies to the same id
	d.Host, d.Port = "10.0.0.1", 81

	r := NewReport([]string{"10.0.0.0/24"}, core.Findings{a, b, c, d}, time.Second)
	r.ToolVersion = "v9.9.9"
	var buf bytes.Buffer
	if err := r.WriteSARIF(&buf); err != nil {
		t.Fatal(err)
	}
	var doc sarifLog
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Version != "v9.9.9" {
		t.Errorf("driver version = %q, want tool version", run.Tool.Driver.Version)
	}
	rules := map[string]sarifRule{}
	for _, rule := range run.Tool.Driver.Rules {
		if _, dup := rules[rule.ID]; dup {
			t.Fatalf("duplicate rule id %q", rule.ID)
		}
		rules[rule.ID] = rule
	}
	if len(rules) != 3 {
		t.Fatalf("want 3 distinct rules (one per finding type), got %d: %+v", len(rules), run.Tool.Driver.Rules)
	}
	if got := rules["cve-2021-41773"].Properties["security-severity"]; got != "9.8" {
		t.Errorf("rule security-severity = %v, want max CVSS 9.8", got)
	}
	byType := map[string]string{}
	for _, rule := range run.Tool.Driver.Rules {
		byType[rule.Name] = rule.ID
	}
	for _, res := range run.Results {
		if _, ok := rules[res.RuleID]; !ok {
			t.Errorf("result rule %q has no rule", res.RuleID)
		}
	}
	if byType["open_port"] == byType["Open Port"] {
		t.Errorf("distinct types share rule id %q", byType["open_port"])
	}
}
