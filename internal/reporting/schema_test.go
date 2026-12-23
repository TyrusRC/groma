package reporting

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/core"
)

// jsonFields lists every field of t as documented in docs/report-schema.md:
// "findings[].host", "hosts[].tcp_ports.open".
func jsonFields(t reflect.Type, prefix string) []string {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		if t.Kind() == reflect.Slice {
			prefix += "[]"
		}
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || t == reflect.TypeFor[time.Time]() {
		return []string{strings.TrimSuffix(prefix, "[]")}
	}
	var out []string
	if prefix != "" {
		out = append(out, prefix)
		prefix += "."
	}
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "-" {
			out = append(out, jsonFields(t.Field(i).Type, prefix+name)...)
		}
	}
	return out
}

func TestReportSchemaIsDocumented(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "report-schema.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for _, f := range jsonFields(reflect.TypeFor[Report](), "") {
		if n := strings.Count(doc, "| `"+f+"` |"); n != 1 {
			t.Errorf("docs/report-schema.md documents %q %d times, want once", f, n)
		}
	}
	if !strings.Contains(doc, "`"+reportVersion+"`") {
		t.Errorf("docs/report-schema.md does not mention format version %s", reportVersion)
	}
}

// TestReportGolden pins the JSON report other tools parse. A change here is a
// change of the contract: fields may be added (raise the minor version of
// reportVersion and regenerate with GROMA_UPDATE_GOLDEN=1), never renamed,
// retyped or removed.
func TestReportGolden(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	finding := func(id, typ string, sev core.Severity, port int) *core.Finding {
		return &core.Finding{ID: id, Tool: "groma", Type: typ, Severity: sev, Host: "192.0.2.10", Port: port, Protocol: "tcp", Timestamp: at}
	}
	ssh := finding("f1", "open_port", core.SeverityInfo, 22)
	ssh.Service, ssh.ServiceSource, ssh.Product, ssh.Version, ssh.Evidence = "ssh", core.ServiceSourceBanner, "OpenSSH", "8.7", "SSH-2.0-OpenSSH_8.7"
	guess := finding("f2", "open_port", core.SeverityInfo, 5984)
	guess.Service, guess.ServiceSource = "couchdb", core.ServiceSourcePort
	printer := finding("f3", "open_port", core.SeverityInfo, 9100)
	printer.NotProbed = true
	cve := finding("f4", "CVE-2024-6387", core.SeverityHigh, 22)
	cve.Title, cve.Description, cve.Remediation = "regreSSHion", "Signal handler race in sshd.", "Upgrade OpenSSH."
	cve.Service, cve.Product, cve.Version = "ssh", "OpenSSH", "8.7"
	cve.Triage, cve.Confidence, cve.VersionUnconfirmed = "unproven", 0.5, true
	cve.CWE, cve.References, cve.ExploitRefs = []string{"CWE-364"}, []string{"https://example.com/a"}, []string{"https://example.com/b"}
	cve.CVSS, cve.CVSSVector, cve.CVSSVersion = 8.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "3.1"
	cve.CVSSAlt = []core.CVSSScore{{Version: "2.0", Score: 7.6, Vector: "AV:N/AC:H/Au:N/C:C/I:C/A:C"}}
	cve.EPSS, cve.EPSSPercentile, cve.KEV, cve.KEVDueDate = 0.42, 0.97, true, "2026-02-01"

	r := NewReport([]string{"192.0.2.8/29"}, core.Findings{ssh, guess, printer, cve}, 1500*time.Millisecond)
	r.GeneratedAt, r.ToolVersion = at, "v0.0.0-golden"
	r.KEVChecked, r.KEVFetchedAt = true, &at
	r.Incomplete, r.Excluded = true, []string{"192.0.2.9"}
	r.CheckSet = &CheckSetInfo{Version: "2026.01.01", SHA256: "abc123", Checks: 42}
	r.Hosts = []HostResult{
		{Host: "192.0.2.10", Address: "192.0.2.10", State: HostUp, Ports: PortCounts{Open: 3, Closed: 90, Filtered: 5, Rejected: 2}, OS: &HostOS{Name: "Linux", Confidence: 60}},
		{Host: "192.0.2.11", State: HostNotScanned, Incomplete: true},
	}
	r.CoverageGaps = []CoverageGap{{Host: "192.0.2.10", Port: 22, Protocol: "tcp", Service: "ssh", Module: "ssh-inspection", Reason: "timeout", Attempts: 3}}

	var got bytes.Buffer
	if err := r.WriteJSON(&got); err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "report.golden.json")
	if os.Getenv("GROMA_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, got.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")); !bytes.Equal(got.Bytes(), want) {
		t.Errorf("the JSON report format changed:\n%s", got.String())
	}

	// The sample must exercise every field, or the file pins less than it claims.
	var m any
	if err := json.Unmarshal(got.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	present := map[string]bool{}
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch v := v.(type) {
		case map[string]any:
			for k, c := range v {
				walk(c, strings.TrimPrefix(path+"."+k, "."))
			}
		case []any:
			for _, c := range v {
				if _, ok := c.(map[string]any); ok {
					walk(c, path+"[]")
				}
			}
		}
		present[path] = true
	}
	walk(m, "")
	for _, f := range jsonFields(reflect.TypeFor[Report](), "") {
		if !present[f] {
			t.Errorf("the golden report does not contain %q", f)
		}
	}
}

func TestEmptyReportHasAFindingsArray(t *testing.T) {
	var b bytes.Buffer
	if err := NewReport([]string{"h"}, nil, 0).WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"findings": []`, `"incomplete": false`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("want %s in:\n%s", want, b.String())
		}
	}
}
