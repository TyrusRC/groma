package distro

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/core"
)

func unprovenFinding(cve string, sev core.Severity, obs checks.Observation) *core.Finding {
	f := core.NewFinding(cve, sev)
	f.Host, f.Port, f.Protocol = obs.Host, obs.Port, obs.Protocol
	f.Evidence = "Observed OpenSSH 8.4p1 matching NVD CPE record — " + checks.BackportNote(obs.Distro)
	f.VersionUnconfirmed = true
	return f
}

func TestApplyAll(t *testing.T) {
	srv, _ := feedServer(t, loadFixture(t))
	tr := newTestTracker(srv, "")
	obs := bullseyeObs("1:8.4p1-5+deb11u1")
	other := checks.Observation{Host: "10.0.0.5", Port: 80, Protocol: "tcp", Product: "Apache httpd", Version: "2.4.56", Distro: "Debian", Source: checks.SourceBanner}

	findings := core.Findings{
		unprovenFinding("CVE-2023-38408", core.SeverityCritical, obs), // installed < fixed: confirmed
		unprovenFinding("CVE-2023-48795", core.SeverityMedium, obs),   // u1 < u3: confirmed
		unprovenFinding("CVE-2024-6387", core.SeverityHigh, obs),      // not affected: dropped
		unprovenFinding("CVE-2020-15778", core.SeverityHigh, obs),     // fixed before branch: dropped
		unprovenFinding("CVE-2023-51767", core.SeverityHigh, obs),     // open, unimportant: low, confirmed
		unprovenFinding("CVE-2025-26465", core.SeverityMedium, obs),   // undetermined: unchanged
		unprovenFinding("CVE-2023-38408", core.SeverityHigh, other),   // other port, no package: untouched
	}
	hygiene := core.NewFinding("ssh-weak-mac", core.SeverityLow)
	hygiene.Host, hygiene.Port, hygiene.Protocol = obs.Host, obs.Port, obs.Protocol
	findings = append(findings, hygiene)

	out, st, err := ApplyAll(context.Background(), tr, []checks.Observation{obs, other}, findings)
	if err != nil {
		t.Fatal(err)
	}
	want := Stats{Confirmed: 3, Fixed: 1, NotAffected: 1, Minor: 1, Unknown: 1}
	if st != want {
		t.Errorf("stats %+v, want %+v", st, want)
	}
	if len(out) != len(findings)-2 {
		t.Fatalf("got %d findings, want %d", len(out), len(findings)-2)
	}
	if out[0].Type != "CVE-2023-38408" || out[len(out)-1] != hygiene {
		t.Errorf("input order not preserved: first %s, last %s", out[0].Type, out[len(out)-1].Type)
	}
	for _, f := range out {
		switch {
		case f.Port == 80 || f.Type == "ssh-weak-mac":
			if f.Port == 80 && (!f.VersionUnconfirmed || strings.Contains(f.Evidence, "tracker")) {
				t.Errorf("other service altered: %+v", f)
			}
		case f.Type == "CVE-2024-6387" || f.Type == "CVE-2020-15778":
			t.Errorf("%s kept, want dropped", f.Type)
		case f.Type == "CVE-2023-38408":
			if f.VersionUnconfirmed || f.Severity != core.SeverityCritical ||
				!strings.Contains(f.Evidence, "confirmed by the Debian security tracker") ||
				strings.Contains(f.Evidence, "backported the fix without") {
				t.Errorf("confirmed finding: %+v", f)
			}
		case f.Type == "CVE-2023-51767":
			if f.VersionUnconfirmed || f.Severity != core.SeverityLow || !strings.Contains(f.Evidence, "unimportant") {
				t.Errorf("minor finding: %+v", f)
			}
		case f.Type == "CVE-2025-26465":
			if !f.VersionUnconfirmed || f.Severity != core.SeverityMedium || !strings.Contains(f.Evidence, "backported the fix") {
				t.Errorf("undetermined finding changed: %+v", f)
			}
		}
	}
}

// errResolver always fails, as an unreachable tracker does.
type errResolver struct{}

var errTracker = errors.New("tracker down")

func (errResolver) Handles(obs checks.Observation) bool { return Eligible(obs) }

func (errResolver) Verdict(context.Context, checks.Observation, string) (Verdict, error) {
	return Verdict{}, errTracker
}

func (errResolver) Verdicts(context.Context, checks.Observation, []string) (map[string]Verdict, error) {
	return nil, errTracker
}

func TestApplyAllFailsOpen(t *testing.T) {
	obs := bullseyeObs("1:8.4p1-5+deb11u1")
	findings := core.Findings{
		unprovenFinding("CVE-2023-38408", core.SeverityCritical, obs),
		unprovenFinding("CVE-2024-6387", core.SeverityHigh, obs),
	}
	before := []string{findings[0].Evidence, findings[1].Evidence}
	out, st, err := ApplyAll(context.Background(), errResolver{}, []checks.Observation{obs}, findings)
	if !errors.Is(err, errTracker) {
		t.Errorf("error not reported: %v", err)
	}
	if len(out) != 2 || st.Unknown != 2 {
		t.Fatalf("got %d findings, stats %+v", len(out), st)
	}
	for i, f := range out {
		if !f.VersionUnconfirmed || f.Evidence != before[i] {
			t.Errorf("finding changed on tracker failure: %+v", f)
		}
	}
}

func TestApplyIgnoresPackageObservations(t *testing.T) {
	obs := bullseyeObs("1:8.4p1-5+deb11u1")
	obs.Source = checks.SourcePackage
	if Eligible(obs) {
		t.Error("package observation eligible")
	}
	findings := core.Findings{unprovenFinding("CVE-2023-38408", core.SeverityCritical, obs)}
	out, st, err := ApplyAll(context.Background(), errResolver{}, []checks.Observation{obs}, findings)
	if err != nil || len(out) != 1 || st != (Stats{}) {
		t.Errorf("got %d findings, %+v, %v", len(out), st, err)
	}
}

// An observation the tracker cannot answer (Ubuntu, or a Debian banner
// whose revision names no release) never triggers a feed download.
func TestApplyAllSkipsUnhandledObservations(t *testing.T) {
	srv, hits := feedServer(t, loadFixture(t))
	tr := newTestTracker(srv, "")
	ubuntu := bullseyeObs("1:8.9p1-3ubuntu0.10")
	ubuntu.Distro, ubuntu.DistroRelease = "Ubuntu", ""
	noRelease := bullseyeObs("1:8.4p1-5")
	noRelease.Port, noRelease.DistroRelease = 2222, ""
	findings := core.Findings{
		unprovenFinding("CVE-2023-38408", core.SeverityCritical, ubuntu),
		unprovenFinding("CVE-2023-38408", core.SeverityCritical, noRelease),
	}
	out, st, err := ApplyAll(context.Background(), tr, []checks.Observation{ubuntu, noRelease}, findings)
	if err != nil || len(out) != 2 || st != (Stats{}) || hits.Load() != 0 {
		t.Errorf("got %d findings, %+v, %v, %d downloads", len(out), st, err, hits.Load())
	}
}
