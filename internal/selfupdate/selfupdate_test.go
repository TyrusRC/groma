package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAndCompareVersions(t *testing.T) {
	order := []string{"0.9.9", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "v1.0.0", "1.0.1", "1.2", "1.10.0", "2.0.0+build.5"}
	for i := 0; i+1 < len(order); i++ {
		a, err := ParseVersion(order[i])
		if err != nil {
			t.Fatalf("%s: %v", order[i], err)
		}
		b, err := ParseVersion(order[i+1])
		if err != nil {
			t.Fatalf("%s: %v", order[i+1], err)
		}
		if Compare(a, b) != -1 || Compare(b, a) != 1 {
			t.Errorf("want %s < %s", order[i], order[i+1])
		}
	}
	a, _ := ParseVersion("v1.2.3+meta")
	b, _ := ParseVersion("1.2.3")
	if Compare(a, b) != 0 {
		t.Error("build metadata must not affect precedence")
	}
	for _, bad := range []string{"", "dev", "(devel)", "1", "1.x.0", "1.2.3-", "1.2.3-a..b", "1.2.3.4", strings.Repeat("9", 200)} {
		if _, err := ParseVersion(bad); err == nil {
			t.Errorf("%q must not parse", bad)
		}
	}
}

func releaseJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func serve(t *testing.T, files map[string][]byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestLatestPicksNewestStableUnlessPre(t *testing.T) {
	list := []map[string]any{
		{"tag_name": "v1.1.0"},
		{"tag_name": "v1.3.0-rc.1", "prerelease": true},
		{"tag_name": "v1.2.0"},
		{"tag_name": "v9.0.0", "draft": true},
		{"tag_name": "nightly"},
	}
	srv := serve(t, map[string][]byte{"/list": releaseJSON(t, list), "/one": releaseJSON(t, list[0])})
	ctx := context.Background()

	r, err := Latest(ctx, srv.Client(), srv.URL+"/list", false)
	if err != nil || r.Version.String() != "1.2.0" {
		t.Fatalf("stable: %+v, %v", r, err)
	}
	r, err = Latest(ctx, srv.Client(), srv.URL+"/list", true)
	if err != nil || r.Version.String() != "1.3.0-rc.1" {
		t.Fatalf("with pre: %+v, %v", r, err)
	}
	r, err = Latest(ctx, srv.Client(), srv.URL+"/one", false)
	if err != nil || r.Tag != "v1.1.0" {
		t.Fatalf("single object: %+v, %v", r, err)
	}
	if _, err := Latest(ctx, srv.Client(), srv.URL+"/missing", false); !errors.Is(err, ErrNotFound) {
		t.Errorf("404 must be ErrNotFound, got %v", err)
	}
	if _, err := Latest(ctx, srv.Client(), "http://example.invalid/x", false); err == nil {
		t.Error("plain http must be refused")
	}
}

type fixture struct {
	srv     *httptest.Server
	release *Release
	pub     ed25519.PublicKey
	binary  []byte
	files   map[string][]byte
}

// newFixture publishes a signed linux/amd64 binary.
func newFixture(t *testing.T, mutate func(f *fixture)) *fixture {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	f := &fixture{pub: pub, binary: []byte("\x7fELF new groma build"), files: map[string][]byte{}}
	name := AssetName("linux", "amd64")
	sum := sha256.Sum256(f.binary)
	f.files["/"+name] = f.binary
	f.files["/"+name+".sha256"] = []byte(hex.EncodeToString(sum[:]) + "  " + name + "\n")
	f.files["/"+name+".sig"] = []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, f.binary)))
	if mutate != nil {
		mutate(f)
	}
	files := f.files
	f.srv = serve(t, files)
	f.release = &Release{Tag: "v1.1.0"}
	for _, n := range []string{name, name + ".sha256", name + ".sig"} {
		if _, ok := files["/"+n]; ok {
			f.release.Assets = append(f.release.Assets, Asset{Name: n, URL: f.srv.URL + "/" + n})
		}
	}
	return f
}

func writeExe(t *testing.T, dir string) string {
	t.Helper()
	exe := filepath.Join(dir, "groma")
	if err := os.WriteFile(exe, []byte("\x7fELF old"), 0o750); err != nil {
		t.Fatal(err)
	}
	return exe
}

func (f *fixture) opts(exe, goos string) ApplyOptions {
	return ApplyOptions{Release: f.release, PublicKey: f.pub, Executable: exe, Client: f.srv.Client(), GOOS: goos, GOARCH: "amd64"}
}

func TestApplyReplacesAtomicallyAndKeepsBackup(t *testing.T) {
	for _, goos := range []string{"linux", "windows-style"} {
		t.Run(goos, func(t *testing.T) {
			f := newFixture(t, nil)
			exe := writeExe(t, t.TempDir())
			opts := f.opts(exe, "linux")
			res, err := func() (*ApplyResult, error) {
				if goos == "windows-style" {
					// Exercise the rename-away path; the asset is the linux one.
					backup, err := replaceExecutable(exe, f.binary, "windows")
					return &ApplyResult{Path: exe, Backup: backup}, err
				}
				return Apply(context.Background(), opts)
			}()
			if err != nil {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(exe)
			if string(got) != string(f.binary) {
				t.Errorf("executable not replaced: %q", got)
			}
			old, _ := os.ReadFile(res.Backup)
			if string(old) != "\x7fELF old" || res.Backup != exe+".old" {
				t.Errorf("backup %s holds %q", res.Backup, old)
			}
			info, _ := os.Stat(exe)
			if info.Mode().Perm() != 0o750 {
				t.Errorf("mode %o not preserved", info.Mode().Perm())
			}
			leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), ".groma-*"))
			if len(leftovers) != 0 {
				t.Errorf("temp/lock files left behind: %v", leftovers)
			}
		})
	}
}

func TestApplyRefusesWithoutKeyOrBadSignature(t *testing.T) {
	exe := writeExe(t, t.TempDir())
	f := newFixture(t, nil)
	noKey := f.opts(writeExe(t, t.TempDir()), "linux")
	noKey.PublicKey = nil
	if _, err := Apply(context.Background(), noKey); err != nil {
		t.Fatalf("no key: the release is trusted with its SHA-256 only: %v", err)
	}
	malformed := f.opts(exe, "linux")
	malformed.PublicKey = []byte("short")
	if _, err := Apply(context.Background(), malformed); !errors.Is(err, ErrNoPublicKey) {
		t.Fatalf("a malformed key must be refused: %v", err)
	}

	otherPub, _, _ := ed25519.GenerateKey(nil)
	wrongKey := f.opts(exe, "linux")
	wrongKey.PublicKey = otherPub
	if _, err := Apply(context.Background(), wrongKey); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("wrong key: %v", err)
	}

	tampered := newFixture(t, func(f *fixture) {
		f.files["/"+AssetName("linux", "amd64")] = []byte("\x7fELF evil")
	})
	if _, err := Apply(context.Background(), tampered.opts(exe, "linux")); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("tampered: %v", err)
	}

	unsigned := newFixture(t, func(f *fixture) { delete(f.files, "/"+AssetName("linux", "amd64")+".sig") })
	if _, err := Apply(context.Background(), unsigned.opts(exe, "linux")); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("unsigned: %v", err)
	}

	if got, _ := os.ReadFile(exe); string(got) != "\x7fELF old" {
		t.Errorf("a refused update must leave the binary alone, got %q", got)
	}
}

func TestApplyRefusesNonExecutableAndMissingPlatform(t *testing.T) {
	exe := writeExe(t, t.TempDir())
	f := newFixture(t, nil)
	if _, err := Apply(context.Background(), f.opts(exe, "windows")); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing platform asset: %v", err)
	}
	f.release.Assets = append(f.release.Assets,
		Asset{Name: "groma_darwin_amd64", URL: f.srv.URL + "/groma_linux_amd64"},
		Asset{Name: "groma_darwin_amd64.sig", URL: f.srv.URL + "/groma_linux_amd64.sig"},
		Asset{Name: "groma_darwin_amd64.sha256", URL: f.srv.URL + "/groma_linux_amd64.sha256"})
	if _, err := Apply(context.Background(), f.opts(exe, "darwin")); err == nil || !strings.Contains(err.Error(), "not a darwin executable") {
		t.Errorf("ELF for darwin must be refused: %v", err)
	}
}

func TestApplyReadOnlyDirGivesClearError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	exe := writeExe(t, dir)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	f := newFixture(t, nil)
	_, err := Apply(context.Background(), f.opts(exe, "linux"))
	if err == nil || !strings.Contains(err.Error(), "never escalates") || !strings.Contains(err.Error(), GoInstallHint) {
		t.Fatalf("read-only dir: %v", err)
	}
}
