package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TyrusRC/groma/internal/checks"
)

const goodCheck = "id: T-1\ninfo:\n  name: t\n  severity: low\nservice:\n  product: x\n"

type entry struct {
	name     string
	body     string
	typeflag byte
	linkname string
}

func tarGz(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tf, Linkname: e.linkname}
		if tf != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zipOf(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// server serves files by path over TLS on loopback.
func server(t *testing.T, files map[string][]byte) *httptest.Server {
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

func TestUpdateInstallsVerifiedBundleAndRollsBack(t *testing.T) {
	v1 := tarGz(t, []entry{{name: "VERSION", body: "2026.12.1\n"}, {name: "net/a.yaml", body: goodCheck}, {name: "README.md", body: "ignored"}})
	v2 := tarGz(t, []entry{{name: "VERSION", body: "2026.12.2\n"}, {name: "a.yaml", body: goodCheck}, {name: "b.yaml", body: strings.Replace(goodCheck, "T-1", "T-2", 1)}})
	srv := server(t, map[string][]byte{
		"/v1.tar.gz":        v1,
		"/v1.tar.gz.sha256": []byte(digest(v1) + "  v1.tar.gz\n"),
		"/v2.tar.gz":        v2,
	})
	data := t.TempDir()
	ctx := context.Background()

	res, err := Update(ctx, Options{URL: srv.URL + "/v1.tar.gz", DataDir: data, Client: srv.Client(), AllowUnsigned: true})
	if err != nil {
		t.Fatalf("update with sidecar checksum: %v", err)
	}
	if res.Manifest.Version != "2026.12.1" || res.Manifest.Count != 1 {
		t.Errorf("manifest: %+v", res.Manifest)
	}
	if _, err := os.Stat(filepath.Join(res.Dir, "README.md")); err == nil {
		t.Error("non-YAML files must not be installed")
	}

	if _, err := Update(ctx, Options{URL: srv.URL + "/v2.tar.gz", SHA256: digest(v2), DataDir: data, Client: srv.Client(), AllowUnsigned: true}); err != nil {
		t.Fatalf("update with explicit digest: %v", err)
	}
	set, err := checks.LoadCheckSet(checks.LoadOptions{UserDir: filepath.Join(data, "checks")})
	if err != nil {
		t.Fatal(err)
	}
	if set.User != 2 || set.UserVersion != "2026.12.2" {
		t.Errorf("after v2: user=%d version=%q", set.User, set.UserVersion)
	}

	m, err := Rollback(data, nil, true)
	if err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if m == nil || m.Version != "2026.12.1" {
		t.Errorf("rollback must restore v1, got %+v", m)
	}
	m, err = Rollback(data, nil, true)
	if err != nil || m == nil || m.Version != "2026.12.2" {
		t.Errorf("a second rollback must undo the first, got %+v, %v", m, err)
	}
}

func TestUpdateRefusesBadBundles(t *testing.T) {
	good := tarGz(t, []entry{{name: "a.yaml", body: goodCheck}})
	invalid := tarGz(t, []entry{{name: "a.yaml", body: goodCheck + "bogus: 1\n"}})
	empty := tarGz(t, []entry{{name: "README", body: "x"}})
	srv := server(t, map[string][]byte{"/good.tgz": good, "/invalid.tgz": invalid, "/empty.tgz": empty})
	cases := map[string]Options{
		"digest mismatch":     {URL: srv.URL + "/good.tgz", SHA256: strings.Repeat("0", 64)},
		"no sidecar":          {URL: srv.URL + "/good.tgz"},
		"malformed digest":    {URL: srv.URL + "/good.tgz", SHA256: "abc"},
		"strict loader fails": {URL: srv.URL + "/invalid.tgz", SHA256: digest(invalid)},
		"no checks":           {URL: srv.URL + "/empty.tgz", SHA256: digest(empty)},
		"plain http":          {URL: strings.Replace(srv.URL, "https://", "http://", 1) + "/good.tgz", SHA256: digest(good)},
		"url credentials":     {URL: strings.Replace(srv.URL, "https://", "https://u:p@", 1) + "/good.tgz", SHA256: digest(good)},
	}
	for name, opts := range cases {
		data := t.TempDir()
		opts.DataDir = data
		opts.Client = srv.Client()
		opts.AllowUnsigned = true // exercise the other guards, not the key requirement
		if _, err := Update(context.Background(), opts); err == nil {
			t.Errorf("%s: expected an error", name)
		}
		if _, err := os.Stat(filepath.Join(data, "checks")); err == nil {
			t.Errorf("%s: nothing may be installed on failure", name)
		}
		leftovers, _ := filepath.Glob(filepath.Join(data, stagingPrefix+"*"))
		if len(leftovers) != 0 {
			t.Errorf("%s: staging dir left behind: %v", name, leftovers)
		}
	}
}

func TestUpdateKeepsCurrentSetWhenNewBundleFails(t *testing.T) {
	good := tarGz(t, []entry{{name: "a.yaml", body: goodCheck}})
	invalid := tarGz(t, []entry{{name: "a.yaml", body: "id: [\n"}})
	srv := server(t, map[string][]byte{"/good.tgz": good, "/invalid.tgz": invalid})
	data := t.TempDir()
	if _, err := Update(context.Background(), Options{URL: srv.URL + "/good.tgz", SHA256: digest(good), DataDir: data, Client: srv.Client(), AllowUnsigned: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := Update(context.Background(), Options{URL: srv.URL + "/invalid.tgz", SHA256: digest(invalid), DataDir: data, Client: srv.Client(), AllowUnsigned: true}); err == nil {
		t.Fatal("an invalid bundle must be refused")
	}
	if _, err := os.Stat(filepath.Join(data, "checks", "a.yaml")); err != nil {
		t.Errorf("the installed set must survive a failed update: %v", err)
	}
}

func TestUpdateSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	bundle := tarGz(t, []entry{{name: "a.yaml", body: goodCheck}})
	sig := ed25519.Sign(priv, bundle)
	badSig := ed25519.Sign(priv, []byte("something else"))
	srv := server(t, map[string][]byte{
		"/ok.tgz": bundle, "/ok.tgz.sig": []byte(base64.StdEncoding.EncodeToString(sig)),
		"/bad.tgz": bundle, "/bad.tgz.sig": badSig,
		"/nosig.tgz": bundle,
	})
	for name, want := range map[string]bool{"/ok.tgz": true, "/bad.tgz": false, "/nosig.tgz": false} {
		_, err := Update(context.Background(), Options{URL: srv.URL + name, SHA256: digest(bundle), PublicKey: pub, DataDir: t.TempDir(), Client: srv.Client()})
		if (err == nil) != want {
			t.Errorf("%s: err=%v, want success=%v", name, err, want)
		}
	}
	if k, err := ParsePublicKey(hex.EncodeToString(pub)); err != nil || !k.Equal(pub) {
		t.Errorf("hex public key: %v", err)
	}
	if _, err := ParsePublicKey("short"); err == nil {
		t.Error("a malformed public key must be rejected")
	}
}

func TestExtractRejectsUnsafeEntries(t *testing.T) {
	cases := map[string][]byte{
		"dot-dot":       tarGz(t, []entry{{name: "../evil.yaml", body: goodCheck}}),
		"nested escape": tarGz(t, []entry{{name: "a/../../evil.yaml", body: goodCheck}}),
		"absolute":      tarGz(t, []entry{{name: "/etc/evil.yaml", body: goodCheck}}),
		"symlink":       tarGz(t, []entry{{name: "link.yaml", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}}),
		"hardlink":      tarGz(t, []entry{{name: "link.yaml", typeflag: tar.TypeLink, linkname: "a.yaml"}}),
		"oversize":      tarGz(t, []entry{{name: "big.yaml", body: strings.Repeat("#", MaxFileBytes+1)}}),
		"duplicate":     tarGz(t, []entry{{name: "a.yaml", body: goodCheck}, {name: "./a.yaml", body: goodCheck}}),
		"zip escape":    zipOf(t, map[string]string{"../evil.yaml": goodCheck}),
		"backslash":     zipOf(t, map[string]string{`..\evil.yaml`: goodCheck}),
		"not archive":   []byte("hello"),
	}
	for name, archive := range cases {
		dest := t.TempDir()
		if err := extract(archive, dest); err == nil {
			t.Errorf("%s: expected an error", name)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(dest), "evil.yaml")); err == nil {
			t.Fatalf("%s: wrote outside the destination", name)
		}
	}
}

func TestExtractZip(t *testing.T) {
	dest := t.TempDir()
	if err := extract(zipOf(t, map[string]string{"dir/a.yml": goodCheck, "VERSION": "1.0"}), dest); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "dir", "a.yml")); err != nil {
		t.Error(err)
	}
}

func TestExtractCapsEntryCount(t *testing.T) {
	entries := make([]entry, MaxFiles+1)
	for i := range entries {
		entries[i] = entry{name: "d/", typeflag: tar.TypeDir}
	}
	if err := extract(tarGz(t, entries), t.TempDir()); err == nil {
		t.Error("an archive with too many entries must be refused")
	}
}

func TestRedirectToHTTPRefused(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/x.tgz", http.StatusFound)
	}))
	defer srv.Close()
	_, err := Update(context.Background(), Options{URL: srv.URL + "/x.tgz", SHA256: strings.Repeat("a", 64), DataDir: t.TempDir(), Client: srv.Client(), AllowUnsigned: true})
	if err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Errorf("expected a refused non-https redirect, got %v", err)
	}
}

func TestRollbackWithoutPrevious(t *testing.T) {
	if _, err := Rollback(t.TempDir(), nil, true); err == nil {
		t.Error("rollback with no previous set must fail")
	}
}

func TestResolveURL(t *testing.T) {
	t.Setenv(EnvURL, "")
	if got := ResolveURL(""); got != DefaultURL {
		t.Errorf("default: %s", got)
	}
	t.Setenv(EnvURL, "https://example.com/c.tgz")
	if got := ResolveURL(""); got != "https://example.com/c.tgz" {
		t.Errorf("env: %s", got)
	}
	if got := ResolveURL("https://example.org/x.zip"); got != "https://example.org/x.zip" {
		t.Errorf("flag must win: %s", got)
	}
}
