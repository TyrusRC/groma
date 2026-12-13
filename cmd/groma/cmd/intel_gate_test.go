package cmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/intel"
	"github.com/TyrusRC/groma/internal/reporting"
)

func intelFinding(kev bool, epss float64, unconfirmed bool) *core.Finding {
	f := core.NewFinding("CVE-2021-41773", core.SeverityMedium)
	f.Host = "10.0.0.5"
	f.KEV, f.EPSS, f.VersionUnconfirmed = kev, epss, unconfirmed
	return f
}

func TestFailPolicyKEV(t *testing.T) {
	p := failPolicy{kev: true, epss: -1}
	fail, count, reason := p.evaluate(core.Findings{intelFinding(true, 0, false), intelFinding(false, 0.9, false)})
	if !fail || count != 1 || !strings.Contains(reason, "kev") {
		t.Fatalf("fail=%v count=%d reason=%q", fail, count, reason)
	}
	err := &gateError{Count: count, Reason: reason}
	if ExitCode(err) != gateExitCode || !strings.Contains(err.Error(), "kev") {
		t.Errorf("gate error: %v exit=%d", err, ExitCode(err))
	}
}

func TestFailPolicyIntelExcludesUnprovenUnlessOptedIn(t *testing.T) {
	p := failPolicy{kev: true, epss: 0.5}
	findings := core.Findings{intelFinding(true, 0.9, true)}
	if fail, _, _ := p.evaluate(findings); fail {
		t.Error("an unproven KEV finding must not trip the gate by default")
	}
	p.includeUnproven = true
	if fail, count, _ := p.evaluate(findings); !fail || count != 1 {
		t.Errorf("unproven should count it once, got fail=%v count=%d", fail, count)
	}
}

func TestFailPolicyEPSSThreshold(t *testing.T) {
	p := failPolicy{epss: 0.5}
	findings := core.Findings{intelFinding(false, 0.49, false), intelFinding(false, 0.5, false), intelFinding(false, 0, false)}
	fail, count, reason := p.evaluate(findings)
	if !fail || count != 1 || !strings.Contains(reason, "EPSS") {
		t.Fatalf("fail=%v count=%d reason=%q", fail, count, reason)
	}
	// Threshold 0 must not trip on findings that simply have no EPSS score.
	if fail, _, _ := (failPolicy{epss: 0}).evaluate(core.Findings{intelFinding(false, 0, false)}); fail {
		t.Error("an un-scored finding must not trip epss>=0")
	}
}

func TestFailPolicyDisabled(t *testing.T) {
	if fail, _, _ := noFailPolicy.evaluate(core.Findings{intelFinding(true, 1, false)}); fail {
		t.Error("a disabled gate must never trip")
	}
}

func TestParseEPSSThreshold(t *testing.T) {
	if v, err := parseEPSSThreshold(false, 0); err != nil || v >= 0 {
		t.Errorf("unset flag must disable: %v %v", v, err)
	}
	for _, ok := range []float64{0, 0.5, 1} {
		if v, err := parseEPSSThreshold(true, ok); err != nil || v != ok {
			t.Errorf("%v: %v %v", ok, v, err)
		}
	}
	for _, bad := range []float64{-0.1, 1.01, 50} {
		if _, err := parseEPSSThreshold(true, bad); err == nil {
			t.Errorf("%v must be rejected", bad)
		}
	}
}

func TestResolveFailPolicyRefusesIntelGateWithoutIntel(t *testing.T) {
	saved := []any{scanIntel, scanFailOnKEV, scanFailOnEPSS, scanFailOn, scanFailOnUnproven}
	defer func() {
		scanIntel, scanFailOnKEV, scanFailOnEPSS, scanFailOn, scanFailOnUnproven = saved[0].(bool), saved[1].(bool), saved[2].(float64), saved[3].(string), saved[4].(bool)
	}()
	cmd := &cobra.Command{}
	cmd.Flags().Float64Var(&scanFailOnEPSS, "fail-on-epss", 0, "")
	scanFailOn, scanFailOnUnproven = "", false

	scanIntel, scanFailOnKEV = false, true
	if _, err := resolveFailPolicy(cmd); err == nil {
		t.Error("--fail-on-kev with --intel=false must be refused")
	}
	scanFailOnKEV, scanFailOn = false, "high,kev"
	if _, err := resolveFailPolicy(cmd); err == nil {
		t.Error("--fail-on kev with --intel=false must be refused")
	}
	scanIntel, scanFailOn, scanFailOnKEV = true, "", true
	g, err := resolveFailPolicy(cmd)
	if err != nil || !g.kev || g.epss >= 0 {
		t.Errorf("got %+v %v", g, err)
	}
	if err := cmd.Flags().Set("fail-on-epss", "2"); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveFailPolicy(cmd); err == nil {
		t.Error("--fail-on-epss 2 must be rejected")
	}
}

type stubIntel struct {
	kevErr error
}

func (s stubIntel) KEV(context.Context) (map[string]intel.KEVEntry, bool, error) {
	if s.kevErr != nil {
		return nil, false, s.kevErr
	}
	return map[string]intel.KEVEntry{"CVE-2021-41773": {DueDate: "2021-11-17"}}, false, nil
}

func (s stubIntel) EPSS(context.Context, []string) (map[string]intel.EPSSScore, error) {
	return map[string]intel.EPSSScore{"CVE-2021-41773": {EPSS: 0.94, Percentile: 0.99}}, nil
}

func TestEnrichWithIntelFromIsFailOpen(t *testing.T) {
	f := intelFinding(false, 0, false)
	other := core.NewFinding("open_port", core.SeverityInfo)
	findings := core.Findings{f, other}

	res := enrichWithIntelFrom(context.Background(), stubIntel{kevErr: errors.New("network down")}, findings)
	if len(findings) != 2 || res.KEVComplete || !res.EPSSComplete || f.KEV || f.EPSS != 0.94 {
		t.Fatalf("KEV failure must leave findings intact and still apply EPSS: %+v %+v", res, f)
	}

	res = enrichWithIntelFrom(context.Background(), stubIntel{}, findings)
	if !res.KEVComplete || !f.KEV || f.KEVDueDate != "2021-11-17" || other.KEV {
		t.Fatalf("enrichment: %+v %+v", res, f)
	}
}

func writeReportFile(t *testing.T, dir, name string, r *reporting.Report) string {
	t.Helper()
	path := filepath.Join(dir, name)
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if err := r.WriteJSON(out); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDiffFailOnNewCountsNewlyKEV(t *testing.T) {
	saved := []string{diffFormat, diffFailOnNew}
	defer func() { diffFormat, diffFailOnNew = saved[0], saved[1] }()

	mk := func(kev bool) *reporting.Report {
		f := core.NewFinding("CVE-2021-41773", core.SeverityHigh)
		f.Host, f.Port, f.Protocol = "10.0.0.5", 80, "tcp"
		f.KEV = kev
		r := reporting.NewReport([]string{"10.0.0.5"}, core.Findings{f}, 0)
		r.KEVChecked = true
		return r
	}
	dir := t.TempDir()
	base := writeReportFile(t, dir, "base.json", mk(false))
	next := writeReportFile(t, dir, "next.json", mk(true))

	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	stdout := os.Stdout
	os.Stdout = devNull
	defer func() { os.Stdout = stdout }()

	diffFormat, diffFailOnNew = "text", "high"
	if err := runDiff(nil, []string{base, next}); ExitCode(err) != gateExitCode {
		t.Fatalf("a newly-KEV high finding must trip --fail-on-new high, got %v", err)
	}
	diffFailOnNew = "critical"
	if err := runDiff(nil, []string{base, next}); err != nil {
		t.Fatalf("below threshold must pass, got %v", err)
	}
	diffFailOnNew = "high"
	if err := runDiff(nil, []string{next, next}); err != nil {
		t.Fatalf("no change must pass, got %v", err)
	}
}
