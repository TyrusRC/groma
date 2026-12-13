package checks

import (
	"strings"
	"testing"
)

func TestCompareDpkg(t *testing.T) {
	ascending := []string{
		"9.6p1-3ubuntu13",
		"1:9.6p1~rc1-1",
		"1:9.6p1-3",
		"1:9.6p1-3ubuntu13",
		"1:9.6p1-3ubuntu13.4",
		"1:9.7p1-3ubuntu0.10",
		"1:9.7p1+dfsg-1",
		"2:1.0-1",
	}
	assertAscending(t, EcosystemDpkg, ascending)
	if CompareEcosystemVersions(EcosystemDpkg, "1.0~beta1", "1.0") >= 0 {
		t.Error("dpkg: '~' must sort before the end of the string")
	}
	if CompareEcosystemVersions(EcosystemDpkg, "1.0", "1.0-0") != 0 {
		t.Error("dpkg: a missing revision equals revision 0")
	}
}

func TestCompareRPM(t *testing.T) {
	ascending := []string{
		"8.7p1-34.el9",
		"8.7p1-38.el9",
		"8.7p1-38.el9_4.1",
		"8.8p1-1.el9",
		"1:7.0-1",
	}
	assertAscending(t, EcosystemRPM, ascending)
	if CompareEcosystemVersions(EcosystemRPM, "1.0~rc1-1", "1.0-1") >= 0 {
		t.Error("rpm: '~' must sort before the release")
	}
	if CompareEcosystemVersions(EcosystemRPM, "1.0^git1-1", "1.0-1") <= 0 {
		t.Error("rpm: '^' must sort after the bare version")
	}
	if CompareEcosystemVersions(EcosystemRPM, "1.0a-1", "1.0.1-1") >= 0 {
		t.Error("rpm: a numeric segment is newer than an alpha one")
	}
	if CompareEcosystemVersions(EcosystemRPM, "8.7p1-38.el9", "8.7p1") != 0 {
		t.Error("rpm: a release-less bound matches every release of that version")
	}
}

func TestCompareApk(t *testing.T) {
	ascending := []string{
		"9.7_rc1-r0",
		"9.7-r0",
		"9.7-r4",
		"9.7_p1-r0",
		"9.7_p1-r4",
		"9.7_p2-r0",
		"9.8_p1-r0",
		"9.8.1-r0",
	}
	assertAscending(t, EcosystemApk, ascending)
}

func TestComparePacman(t *testing.T) {
	assertAscending(t, EcosystemPacman, []string{"9.7p1-1", "9.7p1-2", "9.8p1-1", "1:1.0-1"})
}

func assertAscending(t *testing.T, eco string, list []string) {
	t.Helper()
	for i := range list {
		for j := range list {
			if got, want := CompareEcosystemVersions(eco, list[i], list[j]), sign(i-j); got != want {
				t.Errorf("%s: compare(%q, %q) = %d, want %d", eco, list[i], list[j], got, want)
			}
		}
	}
}

func TestUpstreamVersion(t *testing.T) {
	cases := []struct{ eco, in, want string }{
		{EcosystemDpkg, "1:9.7p1-3ubuntu0.10", "9.7p1"},
		{EcosystemDpkg, "2.4.52-1ubuntu4.7", "2.4.52"},
		{EcosystemDpkg, "5:6.0.16-1ubuntu1", "6.0.16"},
		{EcosystemDpkg, "1.18.0+dfsg-1", "1.18.0"},
		{EcosystemDpkg, "2.0~rc1-1", "2.0-rc1"},
		{EcosystemRPM, "8.7p1-38.el9", "8.7p1"},
		{EcosystemRPM, "1:2.4.57-5.el9", "2.4.57"},
		{EcosystemApk, "9.7_p1-r4", "9.7p1"},
		{EcosystemPacman, "9.7p1-1", "9.7p1"},
		{"", "9.7p1", "9.7p1"},
	}
	for _, c := range cases {
		if got := UpstreamVersion(c.eco, c.in); got != c.want {
			t.Errorf("UpstreamVersion(%s, %q) = %q, want %q", c.eco, c.in, got, c.want)
		}
	}
}

// Regression: the credentialed audit used to compare "1:9.7p1-3ubuntu0.10"
// with the upstream comparator (epoch read as major version 1, revision
// ignored), so it never matched OpenSSH checks — and the bundled checks
// name "OpenSSH" while the package is "openssh-server", so nothing matched.
func TestPackageObservationMatchesUpstreamRangeButUnconfirmed(t *testing.T) {
	c := &Check{
		ID: "CVE-2024-6387",
		Service: ServiceMatch{
			Product:  "OpenSSH",
			Affected: []AffectedRange{{Introduced: "8.5p1", Fixed: "9.8p1"}},
		},
	}
	obs := Observation{
		Host: "h", Protocol: "local", Product: "openssh-server", Version: "1:9.6p1-3ubuntu13.4",
		Source: SourcePackage, Ecosystem: EcosystemDpkg, Distro: "ubuntu:24.04",
	}
	res := c.Match(obs)
	if !res.Matched {
		t.Fatal("openssh-server 1:9.6p1-... must match the upstream OpenSSH range via the package alias and upstream extraction")
	}
	if !res.Unconfirmed {
		t.Error("a dpkg package matched only on its upstream base must be unconfirmed (the fix may be backported)")
	}
	f := Evaluate([]*Check{c}, []Observation{obs})
	if len(f) != 1 || !f[0].VersionUnconfirmed || !strings.Contains(f[0].Evidence, "dpkg") {
		t.Fatalf("expected one unconfirmed finding naming the ecosystem, got %+v", f)
	}

	patched := obs
	patched.Version = "1:9.8p1-1"
	if c.Matches(patched) {
		t.Error("an upstream base past the fix must not match")
	}
}

func TestPackageObservationDistroRangeIsAuthoritative(t *testing.T) {
	c := &Check{
		ID: "CVE-2024-6387",
		Service: ServiceMatch{
			Product: "OpenSSH",
			Affected: []AffectedRange{
				{Introduced: "8.5p1", Fixed: "9.8p1"},
				{Ecosystem: EcosystemDpkg, Distro: "ubuntu:22.04", Introduced: "1:8.9p1-1", Fixed: "1:8.9p1-3ubuntu0.10"},
			},
		},
	}
	vulnerable := Observation{Protocol: "local", Product: "openssh-server", Version: "1:8.9p1-3ubuntu0.6",
		Source: SourcePackage, Ecosystem: EcosystemDpkg, Distro: "ubuntu:22.04"}
	res := c.Match(vulnerable)
	if !res.Matched || res.Unconfirmed {
		t.Errorf("a version below the distro fix must be a confirmed match, got %+v", res)
	}
	fixed := vulnerable
	fixed.Version = "1:8.9p1-3ubuntu0.10"
	if c.Matches(fixed) {
		t.Error("the distro's fixed package version must not match even though its upstream base 8.9p1 is in the upstream range")
	}
	otherRelease := vulnerable
	otherRelease.Distro = "ubuntu:24.04"
	otherRelease.Version = "1:9.6p1-3ubuntu13.4"
	if res := c.Match(otherRelease); !res.Matched || !res.Unconfirmed {
		t.Errorf("a release without a distro range falls back to the upstream range, unconfirmed; got %+v", res)
	}
}

func TestPacmanPackageMatchIsConfirmed(t *testing.T) {
	c := &Check{Service: ServiceMatch{Product: "OpenSSH", Affected: []AffectedRange{{Fixed: "9.8p1"}}}}
	res := c.Match(Observation{Protocol: "local", Product: "openssh", Version: "9.7p1-1",
		Source: SourcePackage, Ecosystem: EcosystemPacman})
	if !res.Matched || res.Unconfirmed {
		t.Errorf("Arch tracks upstream; a pacman match is confirmed, got %+v", res)
	}
}

func TestProductForPackage(t *testing.T) {
	cases := map[string]string{
		"openssh-server":        "OpenSSH",
		"openssh-clients":       "OpenSSH",
		"apache2":               "Apache",
		"httpd":                 "Apache",
		"nginx-core":            "nginx",
		"redis-server":          "redis",
		"postgresql-14":         "PostgreSQL",
		"postgresql16-server":   "PostgreSQL",
		"postgresql-server":     "PostgreSQL",
		"postgresql16":          "PostgreSQL",
		"postgresql":            "", // Debian metapackage / RHEL client
		"postgresql-client-14":  "",
		"mysql-server-8.0":      "MySQL",
		"mysql-server-core-8.0": "MySQL",
		"proftpd-basic":         "ProFTPD",
		"exim4-daemon-heavy":    "Exim",
		"libssl3:amd64":         "",
		"zlib1g":                "",
	}
	for pkg, want := range cases {
		if got := ProductForPackage(pkg); got != want {
			t.Errorf("ProductForPackage(%q) = %q, want %q", pkg, got, want)
		}
	}
}

func TestPackageAliasOnlyAppliesToPackageObservations(t *testing.T) {
	c := &Check{Service: ServiceMatch{Product: "Apache"}}
	if c.Matches(Observation{Product: "httpd", Protocol: "tcp", Source: SourceBanner}) {
		t.Error("a remote observation must not resolve through the package alias table")
	}
	if !c.Matches(Observation{Product: "httpd", Protocol: "local", Source: SourcePackage}) {
		t.Error("a package observation must resolve through the package alias table")
	}
}
