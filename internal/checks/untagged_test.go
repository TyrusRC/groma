package checks

import (
	"strings"
	"testing"

	"github.com/TyrusRC/groma/internal/discovery"
)

func bundledChecks(t *testing.T) []*Check {
	t.Helper()
	set, err := LoadCheckSet(LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return set.Checks
}

// A RHEL-family sshd says only "OpenSSH_8.7" and Debian's nginx only
// "nginx/1.18.0": both backport, so a version match on a banner that names no
// distribution proves nothing.
func TestUntaggedPackagedServiceIsUnconfirmed(t *testing.T) {
	list := bundledChecks(t)
	for banner, cve := range map[string]string{
		"SSH-2.0-OpenSSH_8.7":            "CVE-2024-6387",
		"Server: nginx/1.18.0":           "CVE-2021-23017",
		"Server: Apache/2.4.49":          "CVE-2021-41773",
		"220 mx.test ESMTP Exim 4.94":    "CVE-2023-42115",
		"220 (vsFTPd 2.3.4)":             "CVE-2011-2523",
		"Server: Apache/2.4.49 (Unix)":   "CVE-2021-41773",
		"220 ProFTPD 1.3.5 Server ready": "CVE-2019-12815",
	} {
		obs := ObservationsFromBanners("h", []discovery.PortResult{{Port: 1, Open: true, Checked: true, Banner: banner}})
		found := false
		for _, f := range Evaluate(list, obs) {
			if f.Type != cve {
				continue
			}
			found = true
			if !f.VersionUnconfirmed || !strings.Contains(f.Evidence, "names no distribution") {
				t.Errorf("%q: %s must be unconfirmed with its own reason: unconfirmed=%v evidence=%q", banner, cve, f.VersionUnconfirmed, f.Evidence)
			}
		}
		if !found {
			t.Errorf("%q: %s no longer matches at all", banner, cve)
		}
	}
}

// Windows builds have no distribution that could backport a fix, and an
// application version read from the app itself is what the vendor shipped.
func TestVersionMatchStaysConfirmedWithoutABackporter(t *testing.T) {
	list := bundledChecks(t)
	for _, obs := range []Observation{
		ObservationsFromBanners("h", []discovery.PortResult{{Port: 80, Open: true, Checked: true, Banner: "Server: Apache/2.4.49 (Win64)"}})[0],
		{Host: "h", Port: 3000, Protocol: "tcp", Product: "Grafana", Version: "8.2.0", Source: SourceProbe},
	} {
		fs := Evaluate(list, []Observation{obs})
		if len(fs) == 0 {
			t.Errorf("%s %s: no match", obs.Product, obs.Version)
		}
		for _, f := range fs {
			if f.VersionUnconfirmed {
				t.Errorf("%s %s: %s must stay confirmed: %s", obs.Product, obs.Version, f.Type, f.Evidence)
			}
		}
	}
}
