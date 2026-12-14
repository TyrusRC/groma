package cmd

import (
	"context"
	"testing"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/nvd"
)

func TestLookupNVDWithDropsClientSideForRemoteBanner(t *testing.T) {
	matches := []nvd.CVEMatch{
		{ID: "CVE-2023-38408", Severity: "CRITICAL", Description: "The PKCS#11 feature in ssh-agent in OpenSSH before 9.3p2 has an insufficiently trustworthy search path."},
		{ID: "CVE-2021-41617", Severity: "HIGH", Description: "sshd in OpenSSH 6.2 through 8.x before 8.8, when certain non-default configurations are used, allows privilege escalation."},
	}
	client := &fakeNVD{results: map[string][]nvd.CVEMatch{opensshSplit: matches}}
	base := checks.Observation{
		Host: "192.0.2.1", Port: 22, Protocol: "tcp", Product: "OpenSSH", Version: "8.9p1",
		CPEs: []string{"cpe:/a:openbsd:openssh"},
	}
	pkg := base
	pkg.Source = checks.SourcePackage

	ids := func(obs checks.Observation) map[string]bool {
		got, _ := lookupNVDWith(context.Background(), client, []checks.Observation{obs})
		out := map[string]bool{}
		for _, f := range got {
			out[f.Type] = true
		}
		return out
	}

	remote := ids(base)
	if remote["CVE-2023-38408"] || !remote["CVE-2021-41617"] {
		t.Fatalf("remote banner: want only the sshd CVE, got %v", remote)
	}
	if installed := ids(pkg); !installed["CVE-2023-38408"] {
		t.Fatalf("package inventory must keep the ssh-agent CVE, got %v", installed)
	}
}
