package reporting

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/core"
)

func sampleReport() *Report {
	a := core.NewFinding("tls-weak-protocol", core.SeverityMedium)
	a.Host, a.Port, a.Protocol, a.Title = "10.0.0.5", 443, "tcp", "Deprecated TLS"
	a.Evidence = `=HYPERLINK("http://evil","x")`
	b := core.NewFinding("open_port", core.SeverityInfo)
	b.Host, b.Port, b.Protocol, b.Title = "10.0.0.5", 80, "tcp", "Port 80/tcp open"
	c := core.NewFinding("cve", core.SeverityHigh)
	c.Host, c.Title, c.Evidence = "10.0.0.6", "<script>alert(1)</script>", "<img src=x onerror=alert(1)>"
	return NewReport([]string{"10.0.0.0/24"}, core.Findings{a, b, c}, time.Second)
}

func TestWriteCSVNeutralizesFormulaInjection(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleReport().WriteCSV(&buf); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 || rows[0][0] != "severity" {
		t.Fatalf("want header + 3 rows, got %d: %v", len(rows), rows)
	}
	for _, row := range rows[1:] {
		for _, cell := range row {
			if strings.HasPrefix(cell, "=") {
				t.Errorf("formula cell not neutralized: %q", cell)
			}
		}
	}
}

func TestWriteHTMLEscapesUntrustedContent(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleReport().WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "<script>alert(1)</script>") || strings.Contains(out, "<img src=x") {
		t.Errorf("untrusted finding text must be HTML-escaped:\n%s", out)
	}
	if !strings.Contains(out, "&lt;script&gt;") || !strings.Contains(out, "10.0.0.5") {
		t.Errorf("expected escaped title and host grouping:\n%s", out)
	}
}

func TestCompareClassifiesNewResolvedChanged(t *testing.T) {
	mk := func(host string, port int, typ string, sev core.Severity) *core.Finding {
		f := core.NewFinding(typ, sev)
		f.Host, f.Port, f.Protocol, f.Title = host, port, "tcp", typ
		return f
	}
	prev := NewReport(nil, core.Findings{
		mk("h", 22, "cve-a", core.SeverityHigh),
		mk("h", 80, "cve-b", core.SeverityLow),
		mk("h", 443, "tls", core.SeverityMedium),
	}, 0)
	next := NewReport(nil, core.Findings{
		mk("h", 22, "cve-a", core.SeverityHigh),     // unchanged
		mk("h", 80, "cve-b", core.SeverityCritical), // changed
		mk("h", 21, "ftp-anon", core.SeverityHigh),  // new
	}, 0)
	d := Compare(prev, next)
	if len(d.New) != 1 || d.New[0].Type != "ftp-anon" {
		t.Errorf("new: %+v", d.New)
	}
	if len(d.Resolved) != 1 || d.Resolved[0].Type != "tls" {
		t.Errorf("resolved: %+v", d.Resolved)
	}
	if len(d.Changed) != 1 || d.Changed[0].Old.Severity != core.SeverityLow || d.Changed[0].New.Severity != core.SeverityCritical {
		t.Errorf("changed: %+v", d.Changed)
	}
	if d.Unchanged != 1 {
		t.Errorf("unchanged: %d", d.Unchanged)
	}
}

func TestReadJSONRoundTripAndRejectsForeignJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleReport().WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	rep, err := ReadJSON(&buf)
	if err != nil || len(rep.Findings) != 3 {
		t.Fatalf("round trip failed: %v %+v", err, rep)
	}
	if _, err := ReadJSON(strings.NewReader(`{"tool":"other"}`)); err == nil {
		t.Error("a non-groma JSON file must be rejected")
	}
}

func TestNeutralizeFormulaCoversWhitespaceAndFullWidth(t *testing.T) {
	for _, in := range []string{"=1+1", " =1", "\t=1", "\r=1", "\n@x", "  +cmd", "＝1", "＋1", "－1", "＠x", " ＝1", "\t"} {
		if got := neutralizeFormula(in); got != "'"+in {
			t.Errorf("%q not neutralized: %q", in, got)
		}
	}
	for _, in := range []string{"", "plain", "a=b", "10.0.0.1", "日本語"} {
		if got := neutralizeFormula(in); got != in {
			t.Errorf("%q must be unchanged, got %q", in, got)
		}
	}
}
