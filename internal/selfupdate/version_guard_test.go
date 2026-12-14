package selfupdate

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseVersionRejectsPseudoVersions(t *testing.T) {
	for _, s := range []string{
		"v0.0.0-20240101120000-abcdef123456",
		"v1.2.4-0.20240101120000-abcdef123456",
		"v1.2.4-rc.1.0.20240101120000-abcdef123456",
		"v0.0.0-20240101120000-abcdef123456+dirty",
	} {
		if _, err := ParseVersion(s); err == nil {
			t.Errorf("%s: a pseudo-version is a development build and must not parse as a release", s)
		}
	}
	for _, s := range []string{"v1.2.3", "1.2.3-rc.1", "v2.0.0-beta.20240101"} {
		if _, err := ParseVersion(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

// buildVersioned compiles a trivial program with the release -X flag, so
// its build info carries the version exactly as a release binary would.
func buildVersioned(t *testing.T, version string) []byte {
	t.Helper()
	if testing.Short() {
		t.Skip("builds a binary")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not available")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/v\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "bin")
	cmd := exec.Command(goBin, "build", "-o", out, "-ldflags", "-s -w -X "+versionLDFlag+version, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=", "GOWORK=off", "CGO_ENABLED=0")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("cannot build a test binary: %v\n%s", err, msg)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCheckEmbeddedVersionRefusesReplayAndDowngrade(t *testing.T) {
	binary := buildVersioned(t, "1.2.0")
	if v, ok := embeddedVersion(binary); !ok || v.String() != "1.2.0" {
		t.Fatalf("embedded version: %v %v", v, ok)
	}
	mustVersion := func(s string) Version {
		v, err := ParseVersion(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	cur := mustVersion("1.3.0")

	// An old signed binary re-published under a newer tag.
	replay := ApplyOptions{Release: &Release{Tag: "v1.4.0", Version: mustVersion("v1.4.0")}}
	if err := checkEmbeddedVersion(binary, replay); err == nil || !strings.Contains(err.Error(), "tagged") {
		t.Errorf("tag/embedded mismatch must be refused: %v", err)
	}
	// Tag matches but it is older than what runs.
	down := ApplyOptions{Release: &Release{Tag: "v1.2.0", Version: mustVersion("v1.2.0")}, Current: &cur}
	if err := checkEmbeddedVersion(binary, down); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Errorf("downgrade must be refused: %v", err)
	}
	down.AllowDowngrade = true
	if err := checkEmbeddedVersion(binary, down); err != nil {
		t.Errorf("--force must allow the downgrade: %v", err)
	}
	// Unreadable build info: left to the tag-based check.
	if err := checkEmbeddedVersion([]byte("\x7fELF junk"), down); err != nil {
		t.Errorf("no build info: %v", err)
	}
}

func TestFetchErrorsRedactQuery(t *testing.T) {
	err := ValidateURL("http://example.com/x?token=s3cret")
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("must not leak the query: %v", err)
	}
}
