package checks

import "testing"

func TestCompareVersionsOrdering(t *testing.T) {
	// Each list is strictly ascending.
	ascending := [][]string{
		{"9.3", "9.3p1", "9.3p2", "9.4", "9.4p1"},
		{"2.0dev1", "2.0alpha1", "2.0beta", "2.0beta2", "2.0rc1", "2.0", "2.0p1"},
		{"2.0.0-alpha", "2.0.0-RC1", "2.0.0", "2.0.1"},
		{"16beta1", "16beta3", "16.0", "16.1"},
		{"1.3.5", "1.3.5a", "1.3.5b", "1.3.5e", "1.3.6rc1", "1.3.6", "1.3.6a", "1.3.6b"},
		{"7.9", "7.9p1", "8.0", "8.0p1"},
		{"3.0.9", "3.0.10", "3.0.100"},
		{"1", "99999999999999999999999", "100000000000000000000000"},
	}
	for _, list := range ascending {
		for i := range list {
			for j := range list {
				got := compareVersions(list[i], list[j])
				want := sign(i - j)
				if got != want {
					t.Errorf("compareVersions(%q, %q) = %d, want %d", list[i], list[j], got, want)
				}
			}
		}
	}
}

func TestCompareVersionsCaseInsensitive(t *testing.T) {
	if compareVersions("2.0RC1", "2.0rc1") != 0 {
		t.Error("pre-release tokens must compare case-insensitively")
	}
	if compareVersions("8.9P1", "8.9p1") != 0 {
		t.Error("suffix letters must compare case-insensitively")
	}
}

func TestCompareVersionsTransitiveAcrossTrailingZero(t *testing.T) {
	// The old token comparator had 1.0 == 1.0.0 but 1.0 < 1.0b2 < 1.0.0.
	a, b, c := "1.0", "1.0.0", "1.0b2"
	if compareVersions(a, b) != 0 {
		t.Fatalf("%s must equal %s", a, b)
	}
	if compareVersions(a, c) != compareVersions(b, c) {
		t.Errorf("%s and %s are equal so must order the same against %s", a, b, c)
	}
}

func TestAffectedRangesMultiBranch(t *testing.T) {
	c := &Check{
		ID: "multi",
		Service: ServiceMatch{
			Product: "PostgreSQL",
			Affected: []AffectedRange{
				{Fixed: "11.21"},
				{Introduced: "12.0", Fixed: "12.16"},
				{Introduced: "15.0", Fixed: "15.4"},
				{Introduced: "16.0", LastAffected: "16.2"},
			},
		},
	}
	cases := map[string]bool{
		"10.5": true, "11.20": true, "11.21": false,
		"12.15": true, "12.16": false, "12.20": false,
		"13.5": false, // branch not listed at all
		"15.3": true, "15.4": false,
		"16.2": true, "16.3": false,
		"": false,
	}
	for v, want := range cases {
		if got := c.Matches(Observation{Product: "PostgreSQL", Version: v}); got != want {
			t.Errorf("version %q: got match=%v, want %v", v, got, want)
		}
	}
}

func TestCPEPrefixMatchRequiresComponentBoundary(t *testing.T) {
	c := &Check{Service: ServiceMatch{CPE: "cpe:/a:redis:redis"}}
	if !c.Matches(Observation{CPEs: []string{"cpe:/a:redis:redis:7.0.1"}}) {
		t.Error("a CPE extending the prefix by a component must match")
	}
	if !c.Matches(Observation{CPEs: []string{"cpe:/a:redis:redis"}}) {
		t.Error("an identical CPE must match")
	}
	if c.Matches(Observation{CPEs: []string{"cpe:/a:redis:redis_enterprise:7.0.1"}}) {
		t.Error("a CPE whose product merely starts with the prefix must not match")
	}
}

func TestRemoteObservationWithDistroIsUnconfirmed(t *testing.T) {
	c := apacheCheck()
	plain := c.Match(Observation{Product: "apache", Version: "2.4.49", Source: SourceBanner})
	if !plain.Matched || !plain.Unconfirmed || plain.Reason != NoDistroNote {
		t.Errorf("a packaged product with no distro marker is unconfirmed for its own reason, got %+v", plain)
	}
	tagged := Observation{Product: "apache", Version: "2.4.49", Source: SourceProbe, Distro: "Ubuntu", Protocol: "tcp", Port: 80}
	res := c.Match(tagged)
	if !res.Matched || !res.Unconfirmed {
		t.Fatalf("a distro-tagged banner must match but be unconfirmed, got %+v", res)
	}
	f := Evaluate([]*Check{c}, []Observation{tagged})
	if len(f) != 1 || !f[0].VersionUnconfirmed {
		t.Fatalf("the finding must carry VersionUnconfirmed, got %+v", f)
	}
}

func TestDistroFromBanner(t *testing.T) {
	cases := map[string]string{
		"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10":         "Ubuntu",
		"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3":           "Debian",
		"SSH-2.0-OpenSSH_7.9p1 Raspbian-10+deb10u2":        "Raspbian",
		"Server: Apache/2.4.37 (Red Hat Enterprise Linux)": "Red Hat/CentOS",
		"Server: Apache/2.4.6 (CentOS)":                    "Red Hat/CentOS",
		"SSH-2.0-OpenSSH_7.4p1 x.el7":                      "Red Hat/CentOS",
		"Server: Apache/2.4.58 () OpenSSL/3.0.8 .amzn2023": "Amazon Linux",
		"Server: Apache/2.4.57 (Fedora Linux)":             "Fedora",
		"SSH-2.0-OpenSSH_9.0p1 1.fc37":                     "Fedora",
		"Server: Apache/2.4.51 (Linux/SUSE)":               "SUSE",
		"Server: nginx/1.24.0 (Alpine)":                    "Alpine",
		"SSH-2.0-OpenSSH_9.3 FreeBSD-20230316":             "FreeBSD",
		"SSH-2.0-OpenSSH_9.7":                              "",
		"Server: Apache/2.4.49 (Unix) mod_fcgid/2.3.9":     "", // ".fc" inside "fcgid" is not Fedora
		"220 wireless ftp ready":                           "",
	}
	for banner, want := range cases {
		if got := DistroFromBanner(banner); got != want {
			t.Errorf("DistroFromBanner(%q) = %q, want %q", banner, got, want)
		}
	}
}

func TestCompareVersionsMilestoneSnapshotAndBetaArePreReleases(t *testing.T) {
	ascending := [][]string{
		{"9.0.0.M1", "9.0.0.M26", "9.0.0", "9.0.1"},
		{"11.0.0-M1", "11.0.0-M27", "11.0.0", "11.0.1"},
		{"1.0-alpha1", "1.0-b1", "1.0-b2", "1.0-M1", "1.0-rc1", "1.0-SNAPSHOT", "1.0"},
		{"2.0b4", "2.0rc2", "2.0.0", "2.0.1"},
		// A bare letter is still a post-release patch level.
		{"1.1.1", "1.1.1b", "1.1.1m", "1.1.2"},
	}
	for _, list := range ascending {
		for i := range list {
			for j := range list {
				if got, want := compareVersions(list[i], list[j]), sign(i-j); got != want {
					t.Errorf("compareVersions(%q, %q) = %d, want %d", list[i], list[j], got, want)
				}
			}
		}
	}
}

func TestNonNumericVersionNeverMatchesARange(t *testing.T) {
	ranged := ServiceMatch{Product: "OpenSSH", Affected: []AffectedRange{{Fixed: "9.8p1"}}}
	legacy := ServiceMatch{Product: "OpenSSH", Version: VersionConstraint{Lt: "9.8p1"}}
	for _, v := range []string{"for_Windows_9.5", "Windows", "v", "-1.0"} {
		if ranged.matchesUpstream(v) {
			t.Errorf("affected range matched non-numeric version %q", v)
		}
		if legacy.matchesUpstream(v) {
			t.Errorf("version constraint matched non-numeric version %q", v)
		}
	}
	if !ranged.matchesUpstream("9.5p1") || !legacy.matchesUpstream("9.5p1") {
		t.Error("a numeric version in range must still match")
	}
	if !(VersionConstraint{}).matches("for_Windows_9.5") {
		t.Error("a check with no version constraint matches any version")
	}
}
