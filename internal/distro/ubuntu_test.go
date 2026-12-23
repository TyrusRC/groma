package distro

import (
	"context"
	"testing"

	"github.com/TyrusRC/groma/internal/checks"
)

func ubuntuOpenSSH(version, release string) checks.Observation {
	return checks.Observation{Host: "h", Port: 22, Protocol: "tcp", Product: "OpenSSH", Distro: "Ubuntu",
		DistroPackage: "openssh", DistroVersion: version, DistroRelease: release}
}

// Offline with no cache: the built-in records decide.
func TestUbuntuOfflineVerdicts(t *testing.T) {
	tracker := NewUbuntuTracker("")
	tracker.Offline = true
	for _, tc := range []struct {
		version, release string
		want             State
	}{
		{"1:8.9p1-3ubuntu0.18", "", StateFixed},
		{"1:9.6p1-3ubuntu13.20", "", StateFixed},
		{"1:9.6p1-3ubuntu13.3", "noble", StateFixed},
		{"1:8.9p1-3ubuntu0.9", "", StateVulnerable},
		{"1:9.6p1-3ubuntu13", "", StateVulnerable},
		{"1:9.9p9-1ubuntu1", "", StateUnknown},
		{"1:9.2p1-2ubuntu1", "", StateUnknown},
		{"1:8.9p1-3ubuntu0.18~ppa1", "", StateUnknown},
	} {
		v, err := tracker.Verdict(context.Background(), ubuntuOpenSSH(tc.version, tc.release), "CVE-2024-6387")
		if err != nil || v.State != tc.want {
			t.Errorf("%s %q: got %v (%v), want %v", tc.version, tc.release, v.State, err, tc.want)
		}
	}
}

func TestUbuntuHandlesOnlyUbuntu(t *testing.T) {
	obs := ubuntuOpenSSH("1:8.4p1-5+deb11u7", "bullseye")
	obs.Distro = "Debian"
	if NewUbuntuTracker("").Handles(obs) {
		t.Error("a Debian package is for the Debian tracker")
	}
}

func TestUbuntuOfflineUnknownCVE(t *testing.T) {
	tracker := NewUbuntuTracker("")
	tracker.Offline = true
	v, err := tracker.Verdict(context.Background(), ubuntuOpenSSH("1:8.9p1-3ubuntu0.18", ""), "CVE-2000-0001")
	if v.State != StateUnknown || err == nil {
		t.Errorf("got %v, %v", v.State, err)
	}
}

// noble's fix for this one predates the upstream version noble ships.
func TestUbuntuFixOlderThanTheReleaseUpstream(t *testing.T) {
	tracker := NewUbuntuTracker("")
	tracker.Offline = true
	v, err := tracker.Verdict(context.Background(), ubuntuOpenSSH("1:9.6p1-3ubuntu13.20", ""), "CVE-2023-38408")
	if err != nil || v.State != StateFixed {
		t.Errorf("got %v (%v)", v.State, err)
	}
}
