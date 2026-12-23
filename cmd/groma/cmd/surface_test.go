package cmd

import (
	"bytes"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/discovery"
)

// resetFlag puts a flag back to its default and clears Changed.
func resetFlag(f *pflag.Flag) {
	if sv, ok := f.Value.(pflag.SliceValue); ok {
		_ = sv.Replace(nil)
	} else {
		_ = f.Value.Set(f.DefValue)
	}
	f.Changed = false
}

// resetScanState restores every scan flag and the globals derived from them,
// now and after the test.
func resetScanState(t *testing.T) {
	t.Helper()
	creds, cp, ap, csHash, polHash := activeCreds, scanCheckpoint, activeAutopilot, scanCheckSetHash, scanPolicyHash
	reset := func() {
		scanCmd.Flags().VisitAll(resetFlag)
		scanExclusion = nil
		rootCmd.PersistentFlags().VisitAll(resetFlag)
		activeCreds, scanCheckpoint, activeAutopilot, scanCheckSetHash, scanPolicyHash = creds, cp, ap, csHash, polHash
	}
	reset()
	t.Cleanup(reset)
}

func TestScanFlagSurface(t *testing.T) {
	var visible []string
	collect := func(f *pflag.Flag) {
		if !f.Hidden && f.Name != "help" {
			visible = append(visible, f.Name)
		}
	}
	scanCmd.LocalFlags().VisitAll(collect)
	scanCmd.InheritedFlags().VisitAll(collect)
	sort.Strings(visible)
	want := append(append([]string{}, visibleScanFlags...), "output", "verbose")
	sort.Strings(want)
	if strings.Join(visible, ",") != strings.Join(want, ",") {
		t.Fatalf("visible scan flags changed (flag creep guard):\n got  %v\n want %v", visible, want)
	}
	if strings.Join(want, ",") != "auth,compliance,exclude,fail-on,fresh,offline,output,ports,rate,safe,verbose,webhook" {
		t.Fatalf("the allow-list itself changed: %v", want)
	}

	grouped := map[string]bool{}
	for _, g := range scanFlagGroups {
		for _, n := range g.names {
			grouped[n] = true
		}
	}
	for _, n := range visible {
		if !grouped[n] {
			t.Errorf("visible flag --%s is in no help group", n)
		}
	}

	var help bytes.Buffer
	scanCmd.SetOut(&help)
	t.Cleanup(func() { scanCmd.SetOut(nil) })
	if err := scanCmd.Help(); err != nil {
		t.Fatal(err)
	}
	out := help.String()
	for _, hidden := range legacyScanFlags {
		if strings.Contains(out, "--"+hidden+" ") {
			t.Errorf("--help shows the hidden flag --%s", hidden)
		}
	}
	if n := strings.Count(out, "groma scan "); n < 5 {
		t.Errorf("help should carry 5 examples, found %d command lines", n)
	}
}

// legacyScanFlags is every pre-surface-reduction flag; all must keep parsing.
var legacyScanFlags = []string{
	"fast", "checks", "format", "fail-on-unproven", "fail-on-kev", "fail-on-epss", "timeout",
	"concurrency", "host-concurrency", "target-file", "scan-type", "ping", "udp",
	"haruspex", "haruspex-url", "cred-scope", "resume", "no-app-probe", "no-history",
	"history-keep", "allow-incomplete-baseline", "webhook-insecure", "webhook-format",
	"notify-on", "no-triage", "ssh-audit", "ssh-port", "ssh-known-hosts",
	"ssh-insecure-host-key", "winrm-audit", "winrm-http", "winrm-insecure", "winrm-port",
	"check-default-creds", "tls-check", "ssh-algos", "nvd", "nvd-api-key", "nvd-cache",
	"intel", "intel-offline", "intel-cache", "auto-update",
}

func TestLegacyScanFlagsStillParse(t *testing.T) {
	resetScanState(t)
	samples := map[string]string{"int": "7", "float64": "0.5", "duration": "90s", "string": "x", "stringArray": "x"}
	for _, name := range legacyScanFlags {
		f := scanCmd.Flags().Lookup(name)
		if f == nil {
			t.Errorf("legacy flag --%s was removed", name)
			continue
		}
		if !f.Hidden {
			t.Errorf("legacy flag --%s must be hidden", name)
		}
		arg := "--" + name
		if f.Value.Type() != "bool" {
			v, ok := samples[f.Value.Type()]
			if !ok {
				t.Fatalf("no sample for --%s of type %s", name, f.Value.Type())
			}
			arg += "=" + v
		}
		if err := scanCmd.ParseFlags([]string{arg}); err != nil {
			t.Errorf("--%s no longer parses: %v", name, err)
		}
		resetFlag(f)
	}
}

func TestParseFailOn(t *testing.T) {
	cases := []struct {
		expr    string
		want    string // canonical String(); "" = error expected
		enabled bool
	}{
		{"", "none", false},
		{"none", "none", false},
		{"high", "high", true},
		{" CRITICAL ", "critical", true},
		{"info", "info", true},
		{"high,kev", "high,kev", true},
		{"kev", "kev", true},
		{"epss>=0.5", "epss>=0.5", true},
		{"epss>0.5", "epss>=0.5", true},
		{"medium, kev, epss>=0.2, unproven", "medium,kev,epss>=0.2,unproven", true},
		{"unproven", "none", false},
		{"high,high", "high", true},
		{"bogus", "", false},
		{"high,critical", "", false},
		{"epss", "", false},
		{"epss>=2", "", false},
		{"epss>=-0.1", "", false},
		{"epss>=abc", "", false},
		{"epss>=0.1,epss>=0.2", "", false},
		{"high,,kev", "", false},
		{"none,high", "", false},
	}
	for _, c := range cases {
		p, err := parseFailOn(c.expr)
		if c.want == "" {
			if err == nil {
				t.Errorf("%q: expected an error, got %v", c.expr, p)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", c.expr, err)
			continue
		}
		if p.String() != c.want || p.enabled() != c.enabled {
			t.Errorf("%q: got %q enabled=%v, want %q enabled=%v", c.expr, p, p.enabled(), c.want, c.enabled)
		}
	}
}

func TestLegacyFailFlagsMapIntoOnePolicy(t *testing.T) {
	p, _ := parseFailOn("high")
	got, err := mergeLegacyFailFlags(p, true, true, 0.3, true)
	if err != nil || got.String() != "high,kev,epss>=0.3,unproven" {
		t.Fatalf("got %q %v", got, err)
	}
	p, _ = parseFailOn("epss>=0.4")
	if _, err := mergeLegacyFailFlags(p, false, true, 0.3, false); err == nil {
		t.Error("conflicting EPSS thresholds must be an error")
	}
	if same, err := mergeLegacyFailFlags(p, false, true, 0.4, false); err != nil || same.epss != 0.4 {
		t.Errorf("an agreeing threshold is fine: %v %v", same, err)
	}
	if _, err := mergeLegacyFailFlags(noFailPolicy, false, true, 5, false); err == nil {
		t.Error("--fail-on-epss 5 must be rejected")
	}
	if untouched, _ := mergeLegacyFailFlags(noFailPolicy, false, false, 0, false); untouched.enabled() {
		t.Error("no legacy flag set must leave the gate off")
	}
}

func finding(sev core.Severity, kev bool, epss float64, unproven bool) *core.Finding {
	f := core.NewFinding("CVE-2024-0001", sev)
	f.Host, f.KEV, f.EPSS, f.VersionUnconfirmed = "10.0.0.5", kev, epss, unproven
	return f
}

func TestGateOutcome(t *testing.T) {
	complete := intelStatus{kevComplete: true, epssComplete: true}
	high := core.Findings{finding(core.SeverityHigh, false, 0, false)}
	low := core.Findings{finding(core.SeverityLow, false, 0, false)}
	kevLow := core.Findings{finding(core.SeverityLow, true, 0.1, false)}
	unprovenCrit := core.Findings{finding(core.SeverityCritical, true, 0.9, true)}
	pol := func(expr string) failPolicy {
		p, err := parseFailOn(expr)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	// A bare severity keeps its historical message and exit code.
	err := gateOutcome(pol("high"), high, false, complete)
	var ge *gateError
	if !errors.As(err, &ge) || ExitCode(err) != 2 || err.Error() != `fail-on: 1 finding(s) at or above severity "high"` {
		t.Fatalf("bare severity: %v", err)
	}
	if err := gateOutcome(pol("high"), low, false, complete); err != nil {
		t.Errorf("below threshold must pass: %v", err)
	}
	if err := gateOutcome(pol("high,kev"), kevLow, false, complete); ExitCode(err) != 2 || !strings.Contains(err.Error(), "in CISA KEV") {
		t.Errorf("kev token: %v", err)
	}
	if err := gateOutcome(pol("high,kev"), unprovenCrit, false, complete); err != nil {
		t.Errorf("unproven findings are excluded by default: %v", err)
	}
	if err := gateOutcome(pol("high,unproven"), unprovenCrit, false, complete); ExitCode(err) != 2 {
		t.Errorf("unproven token counts them: %v", err)
	}
	// Fail closed (exit 1): an incomplete scan, or intel data missing.
	if err := gateOutcome(pol("high"), low, true, complete); err == nil || ExitCode(err) != 1 {
		t.Errorf("incomplete scan must fail closed: %v", err)
	}
	if err := gateOutcome(pol("kev"), low, false, intelStatus{epssComplete: true}); err == nil || ExitCode(err) != 1 {
		t.Errorf("missing KEV data must fail closed: %v", err)
	}
	if err := gateOutcome(pol("epss>=0.5"), low, false, intelStatus{kevComplete: true}); err == nil || ExitCode(err) != 1 {
		t.Errorf("missing EPSS data must fail closed: %v", err)
	}
	if err := gateOutcome(pol("high"), low, false, intelStatus{}); err != nil {
		t.Errorf("a severity-only gate does not need intel: %v", err)
	}
	// A trip wins over fail-closed: exit 2 is the more specific answer.
	if err := gateOutcome(pol("high"), high, true, intelStatus{}); ExitCode(err) != 2 {
		t.Errorf("trip on incomplete scan: %v", err)
	}
	if err := gateOutcome(noFailPolicy, high, true, intelStatus{}); err != nil {
		t.Errorf("no gate, no failure: %v", err)
	}
}

func TestResolveFormat(t *testing.T) {
	cases := []struct {
		explicit bool
		format   string
		out      string
		want     string
	}{
		{false, "text", "", "text"},
		{false, "text", "out.json", "json"},
		{false, "text", "OUT.JSON", "json"},
		{false, "text", "results.sarif", "sarif"},
		{false, "text", "results.sarif.json", "sarif"},
		{false, "text", "r.csv", "csv"},
		{false, "text", "r.html", "html"},
		{false, "text", "r.htm", "html"},
		{false, "text", "r.txt", "text"},
		{false, "text", "report", "text"},
		{false, "text", "r.xml", "text"},
		{false, "text", "bom.cdx.json", "cyclonedx"},
		{false, "text", "BOM.CDX", "cyclonedx"},
		{false, "text", "host.sbom.json", "cyclonedx"},
		{true, "CycloneDX", "", "cyclonedx"},
		{true, "cyclonedx", "out.json", "cyclonedx"},
		{true, "json", "bom.cdx.json", "json"},
		{true, "json", "", "json"},
		{true, "csv", "out.json", "csv"}, // explicit wins silently
		{true, "TEXT", "out.sarif", "text"},
	}
	for _, c := range cases {
		got, err := resolveFormat(c.explicit, c.format, c.out)
		if err != nil || got != c.want {
			t.Errorf("resolveFormat(%v,%q,%q) = %q,%v want %q", c.explicit, c.format, c.out, got, err, c.want)
		}
	}
	if _, err := resolveFormat(true, "pdf", "x.json"); err == nil {
		t.Error("an unknown explicit format must be rejected before the scan")
	}
}

func TestUseColor(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	if !useColor("", env(), true) {
		t.Error("an interactive stdout gets colour")
	}
	if useColor("", env(), false) || useColor("out.txt", env(), true) {
		t.Error("no colour into a pipe or a file")
	}
	if useColor("", env("NO_COLOR", "1"), true) || useColor("", env("CI", "true"), true) || useColor("", env("GITHUB_ACTIONS", "true"), true) {
		t.Error("NO_COLOR and CI turn colour off")
	}
}

func TestSafeModeFlipsTogglesAndSignature(t *testing.T) {
	resetScanState(t)
	base := scanSignature()
	scanSafe = true
	skips := applySafeMode()
	if scanCheckDefaultCreds || scanUDP || len(skips) == 0 {
		t.Fatalf("--safe must turn default creds and UDP off: creds=%v udp=%v skips=%v", scanCheckDefaultCreds, scanUDP, skips)
	}
	if scanSignature() == base {
		t.Error("--safe changes results, so it must change the resume signature")
	}
	ports := []discovery.PortResult{{Port: 21, Open: true}, {Port: 23, Open: true}, {Port: 2121, Open: true}}
	if got := legacyProtocolPorts(ports); len(got) != 1 || got[0].Port != 23 {
		t.Errorf("--safe keeps only the passive Telnet check, got %v", got)
	}
	scanSafe = false
	if len(legacyProtocolPorts(ports)) != 3 || applySafeMode() != nil {
		t.Error("without --safe nothing is filtered")
	}
}

// executeRoot runs the root command with args and captures stdout.
func executeRoot(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetArgs(args)
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetArgs(nil)
		for _, c := range []*cobra.Command{scanCmd, planCmd} {
			c.SetOut(nil)
		}
	})
	err := rootCmd.Execute()
	return out.String(), err
}
