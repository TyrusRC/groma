package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func checkDoc(id, name string) string {
	return "id: " + id + "\ninfo:\n  name: " + name + "\n  severity: low\nservice:\n  product: x\n"
}

func writeCheck(t *testing.T, dir, file, doc string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadCheckSetLayersOverrideByID(t *testing.T) {
	bundled := fstest.MapFS{
		"b/a.yaml": {Data: []byte(checkDoc("A", "bundled-a"))},
		"b/b.yaml": {Data: []byte(checkDoc("B", "bundled-b"))},
	}
	user := t.TempDir()
	writeCheck(t, user, "a.yaml", checkDoc("A", "user-a"))
	writeCheck(t, user, "c.yaml", checkDoc("C", "user-c"))
	if err := os.WriteFile(filepath.Join(user, BundleManifestFile), []byte(`{"version":"2026.12.1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	extra := t.TempDir()
	writeCheck(t, extra, "c.yaml", checkDoc("C", "extra-c"))

	set, err := LoadCheckSet(LoadOptions{Bundled: bundled, BundledRoot: "b", UserDir: user, ExtraDir: extra})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, c := range set.Checks {
		names[c.ID] = c.Info.Name
	}
	want := map[string]string{"A": "user-a", "B": "bundled-b", "C": "extra-c"}
	for id, n := range want {
		if names[id] != n {
			t.Errorf("check %s: got %q, want %q", id, names[id], n)
		}
	}
	if len(set.Checks) != 3 || set.Bundled != 2 || set.User != 2 || set.Extra != 1 || set.Overridden != 2 {
		t.Errorf("counts: %+v", set)
	}
	if set.UserVersion != "2026.12.1" || !strings.Contains(set.Summary(), "bundle 2026.12.1") {
		t.Errorf("version not reported: %q", set.Summary())
	}
}

func TestLoadCheckSetMissingUserDirIsFine(t *testing.T) {
	set, err := LoadCheckSet(LoadOptions{UserDir: filepath.Join(t.TempDir(), "absent")})
	if err != nil {
		t.Fatalf("a missing user dir must not be an error: %v", err)
	}
	if set.Bundled == 0 || len(set.Checks) != set.Bundled {
		t.Errorf("expected only the embedded checks, got %+v", set)
	}
}

func TestLoadCheckSetBrokenUserDirFails(t *testing.T) {
	user := t.TempDir()
	writeCheck(t, user, "bad.yaml", checkDoc("A", "a")+"bogus: 1\n")
	_, err := LoadCheckSet(LoadOptions{UserDir: user})
	if err == nil || !strings.Contains(err.Error(), "--rollback") {
		t.Fatalf("expected a load error pointing at --rollback, got %v", err)
	}
}

func TestContentHashIsOrderIndependentAndContentSensitive(t *testing.T) {
	a, _ := parseCheck([]byte(checkDoc("A", "a")))
	b, _ := parseCheck([]byte(checkDoc("B", "b")))
	b2, _ := parseCheck([]byte(checkDoc("B", "b changed")))
	h1, _ := ContentHash([]*Check{a, b})
	h2, _ := ContentHash([]*Check{b, a})
	h3, _ := ContentHash([]*Check{a, b2})
	if h1 != h2 {
		t.Error("hash must not depend on load order")
	}
	if h1 == h3 {
		t.Error("hash must change when a check changes")
	}
}

func TestUserChecksDirHonoursXDG(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", "/tmp/xdg-test")
	got, err := UserChecksDir()
	if err != nil || got != filepath.Join("/tmp/xdg-test", "groma", "checks") {
		t.Errorf("got %q, %v", got, err)
	}
	t.Setenv("XDG_DATA_HOME", "relative/ignored")
	got, err = UserChecksDir()
	if err != nil || !strings.HasSuffix(got, filepath.Join(".local", "share", "groma", "checks")) {
		t.Errorf("a relative XDG_DATA_HOME must be ignored, got %q, %v", got, err)
	}
}
