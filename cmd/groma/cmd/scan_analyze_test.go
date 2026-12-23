package cmd

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/nvd"
)

type fakeNVD struct {
	results map[string][]nvd.CVEMatch
	fail    map[string]bool
	asked   []string
}

func (f *fakeNVD) QueryByCPE(_ context.Context, name string) ([]nvd.CVEMatch, error) {
	f.asked = append(f.asked, name)
	if f.fail[name] {
		return nil, errors.New("HTTP 503")
	}
	return f.results[name], nil
}

const opensshSplit = "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"
const opensshUnsplit = "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"
const nginxName = "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"

// Regression: an NVD query error was only printed, so a --fail-on gate
// passed a scan whose CVE lookup had silently failed.
func TestLookupNVDErrorMarksIncomplete(t *testing.T) {
	client := &fakeNVD{fail: map[string]bool{opensshSplit: true}}
	obs := []checks.Observation{{Host: "h", Port: 22, Protocol: "tcp", Product: "OpenSSH", Version: "8.9p1", CPEs: []string{"cpe:/a:openbsd:openssh"}}}
	_, gaps := lookupNVDWith(context.Background(), client, obs)
	if len(gaps) != 1 || gaps[0].Module != "nvd" || gaps[0].Port != 22 {
		t.Fatal("a failed NVD query must mark the scan incomplete")
	}
}

func TestLookupNVDCompleteWhenAllQueriesSucceed(t *testing.T) {
	client := &fakeNVD{results: map[string][]nvd.CVEMatch{opensshSplit: {{ID: "CVE-2024-6387", Severity: "HIGH"}}}}
	obs := []checks.Observation{{Host: "h", Port: 22, Protocol: "tcp", Product: "OpenSSH", Version: "8.9p1", CPEs: []string{"cpe:/a:openbsd:openssh"}}}
	findings, gaps := lookupNVDWith(context.Background(), client, obs)
	if len(gaps) > 0 || len(findings) != 1 {
		t.Fatalf("expected 1 finding and a complete lookup, got %d, gaps=%v", len(findings), gaps)
	}
}

func TestLookupNVDFallsBackToUnsplitCPE(t *testing.T) {
	client := &fakeNVD{results: map[string][]nvd.CVEMatch{opensshUnsplit: {{ID: "CVE-X"}}}}
	obs := []checks.Observation{{Host: "h", Port: 22, Protocol: "tcp", Product: "OpenSSH", Version: "8.9p1", CPEs: []string{"cpe:/a:openbsd:openssh"}}}
	findings, _ := lookupNVDWith(context.Background(), client, obs)
	if len(findings) != 1 {
		t.Fatalf("expected the unsplit fallback to find the CVE, asked %v", client.asked)
	}
	if len(client.asked) != 2 || client.asked[0] != opensshSplit {
		t.Errorf("expected split name first then unsplit, asked %v", client.asked)
	}
}

func TestLookupNVDRefusesUnsafeBannerVersion(t *testing.T) {
	client := &fakeNVD{}
	obs := []checks.Observation{{Host: "h", Port: 22, Protocol: "tcp", Product: "OpenSSH", Version: "8.9:*:*", CPEs: []string{"cpe:/a:openbsd:openssh"}}}
	lookupNVDWith(context.Background(), client, obs)
	if len(client.asked) != 0 {
		t.Errorf("a banner version with CPE metacharacters must never reach NVD, asked %v", client.asked)
	}
}

// Regression: the backport caveat was applied per host, so an Ubuntu SSH
// banner on port 22 marked a vanilla nginx on port 80 unproven too.
func TestLookupNVDBackportCaveatIsPerObservation(t *testing.T) {
	client := &fakeNVD{results: map[string][]nvd.CVEMatch{
		opensshSplit: {{ID: "CVE-SSH"}},
		nginxName:    {{ID: "CVE-NGINX"}},
	}}
	obs := []checks.Observation{
		{Host: "h", Port: 22, Protocol: "tcp", Product: "OpenSSH", Version: "8.9p1", CPEs: []string{"cpe:/a:openbsd:openssh"}, Source: checks.SourceBanner, Distro: "Ubuntu"},
		{Host: "h", Port: 80, Protocol: "tcp", Product: "nginx", Version: "1.18.0", CPEs: []string{"cpe:/a:nginx:nginx"}, Source: checks.SourceProbe},
	}
	findings, _ := lookupNVDWith(context.Background(), client, obs)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	for _, f := range findings {
		switch f.Type {
		case "CVE-SSH":
			if !f.VersionUnconfirmed || !strings.Contains(f.Evidence, "Ubuntu") {
				t.Errorf("the Ubuntu-packaged OpenSSH finding must be unconfirmed, got %+v", f)
			}
		case "CVE-NGINX":
			if !f.VersionUnconfirmed || strings.Contains(f.Evidence, "Ubuntu") || !strings.Contains(f.Evidence, checks.NoDistroNote) {
				t.Errorf("nginx with no distro marker is unconfirmed for its own reason, not SSH's: %q", f.Evidence)
			}
		}
	}
}

func TestMarkUnprovenIsIdempotent(t *testing.T) {
	client := &fakeNVD{results: map[string][]nvd.CVEMatch{opensshSplit: {{ID: "CVE-SSH"}}}}
	obs := []checks.Observation{{Host: "h", Port: 22, Protocol: "tcp", Product: "OpenSSH", Version: "8.9p1", CPEs: []string{"cpe:/a:openbsd:openssh"}, Distro: "Ubuntu"}}
	findings, _ := lookupNVDWith(context.Background(), client, obs)
	f := findings[0]
	before := f.Evidence
	markUnproven(f, checks.BackportNote("Ubuntu"))
	if f.Evidence != before {
		t.Errorf("re-marking must not repeat the note: %q", f.Evidence)
	}
}

func TestDistroFromBannerCoversMoreDistros(t *testing.T) {
	for banner, want := range map[string]string{
		"SSH-2.0-OpenSSH_9.3 FreeBSD-20230316":      "FreeBSD",
		"Server: nginx/1.24.0 (Alpine)":             "Alpine",
		"SSH-2.0-OpenSSH_7.9p1 Raspbian-10+deb10u2": "Raspbian",
		"Server: Apache/2.4.49 (Unix) mod_fcgid":    "",
	} {
		if got := distroFromBanner(banner); got != want {
			t.Errorf("distroFromBanner(%q) = %q, want %q", banner, got, want)
		}
	}
}
