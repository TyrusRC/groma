package checks

import (
	"testing"

	"github.com/TyrusRC/groma/internal/discovery"
)

func TestPackageFromBanner(t *testing.T) {
	cases := []struct {
		product, banner       string
		pkg, version, release string
		ok                    bool
	}{
		{"OpenSSH", "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7", "openssh", "1:8.4p1-5+deb11u7", "bullseye", true},
		{"OpenSSH", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n", "openssh", "1:9.2p1-2+deb12u3", "bookworm", true},
		{"OpenSSH", "SSH-2.0-OpenSSH_7.9p1 Raspbian-10+deb10u2", "openssh", "1:7.9p1-10+deb10u2", "buster", true},
		{"OpenSSH", "SSH-2.0-OpenSSH_7.9p1 Raspbian-10+deb10u2+rpt1", "openssh", "1:7.9p1-10+deb10u2+rpt1", "buster", true},
		{"OpenSSH", "SSH-2.0-OpenSSH_8.4p1 Debian-5", "openssh", "1:8.4p1-5", "", true},
		{"OpenSSH", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "openssh", "1:8.9p1-3ubuntu0.10", "", true},
		{"OpenSSH", "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.20.04.1", "openssh", "1:8.2p1-4ubuntu0.20.04.1", "focal", true},
		{"openssh", "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7", "openssh", "1:8.4p1-5+deb11u7", "bullseye", true},
		// No package revision: nothing to derive.
		{"OpenSSH", "SSH-2.0-OpenSSH_9.6", "", "", "", false},
		{"OpenSSH", "SSH-2.0-OpenSSH_9.3 FreeBSD-20230316", "", "", "", false},
		{"Apache httpd", "Server: Apache/2.4.56 (Debian)", "", "", "", false},
		{"nginx", "Server: nginx/1.18.0 (Ubuntu)", "", "", "", false},
		// Wrong product, or hostile/odd revision text.
		{"Dropbear", "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7", "", "", "", false},
		{"OpenSSH", "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7;rm", "", "", "", false},
		{"OpenSSH", "SSH-2.0-OpenSSH_8.4p1 Debian-", "", "", "", false},
	}
	for _, tc := range cases {
		pkg, version, release, ok := PackageFromBanner(tc.product, tc.banner)
		if pkg != tc.pkg || version != tc.version || release != tc.release || ok != tc.ok {
			t.Errorf("%s %q: got (%q, %q, %q, %v), want (%q, %q, %q, %v)", tc.product, tc.banner,
				pkg, version, release, ok, tc.pkg, tc.version, tc.release, tc.ok)
		}
	}
}

func TestObservationsFromBannersSetDistroPackage(t *testing.T) {
	obs := ObservationsFromBanners("10.0.0.5", []discovery.PortResult{
		{Port: 22, Open: true, Banner: "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7"},
	})
	if len(obs) != 1 {
		t.Fatalf("got %d observations", len(obs))
	}
	o := obs[0]
	if o.DistroPackage != "openssh" || o.DistroVersion != "1:8.4p1-5+deb11u7" || o.DistroRelease != "bullseye" || o.Distro != "Debian" {
		t.Errorf("got %+v", o)
	}
}
