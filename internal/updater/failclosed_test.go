package updater

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestUpdateWithoutKeyInstallsAfterChecksumOnly(t *testing.T) {
	bundle := tarGz(t, []entry{{name: "a.yaml", body: goodCheck}})
	srv := server(t, map[string][]byte{"/b.tgz": bundle})
	data := t.TempDir()
	// No signing key configured: the release is trusted as published
	// over HTTPS, with its SHA-256 still checked.
	if _, err := Update(context.Background(), Options{URL: srv.URL + "/b.tgz", SHA256: digest(bundle), DataDir: data, Client: srv.Client()}); err != nil {
		t.Fatalf("keyless install: %v", err)
	}
	if _, err := os.Stat(filepath.Join(data, currentDirName)); err != nil {
		t.Error("the bundle must be installed")
	}
	other := t.TempDir()
	if _, err := Update(context.Background(), Options{URL: srv.URL + "/b.tgz", SHA256: digest([]byte("other")), DataDir: other, Client: srv.Client()}); err == nil {
		t.Error("a SHA-256 mismatch must still be refused")
	}
}

// naiveOlder compares dotted numeric versions; enough for the test.
func naiveOlder(candidate, installed string) (bool, bool) {
	parse := func(s string) ([]int, bool) {
		var out []int
		for _, p := range strings.Split(s, ".") {
			n, err := strconv.Atoi(p)
			if err != nil {
				return nil, false
			}
			out = append(out, n)
		}
		return out, true
	}
	c, ok1 := parse(candidate)
	i, ok2 := parse(installed)
	if !ok1 || !ok2 || len(c) != len(i) {
		return false, false
	}
	for k := range c {
		if c[k] != i[k] {
			return c[k] < i[k], true
		}
	}
	return false, true
}

func TestUpdateRefusesSignedDowngradeUnlessAllowed(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	newer := tarGz(t, []entry{{name: "VERSION", body: "1.3.0\n"}, {name: "a.yaml", body: goodCheck}})
	older := tarGz(t, []entry{{name: "VERSION", body: "1.2.0\n"}, {name: "a.yaml", body: goodCheck}})
	srv := server(t, map[string][]byte{
		"/new.tgz": newer, "/new.tgz.sig": ed25519.Sign(priv, newer),
		"/old.tgz": older, "/old.tgz.sig": ed25519.Sign(priv, older),
	})
	data := t.TempDir()
	ctx := context.Background()
	opts := func(name string, sum []byte) Options {
		return Options{URL: srv.URL + name, SHA256: digest(sum), PublicKey: pub, DataDir: data, Client: srv.Client(), IsOlder: naiveOlder}
	}
	if _, err := Update(ctx, opts("/new.tgz", newer)); err != nil {
		t.Fatal(err)
	}
	if _, err := Update(ctx, opts("/old.tgz", older)); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("an older signed bundle (replayed) must be refused, got %v", err)
	}
	if m, _ := Rollback(data, pub, false); m != nil {
		t.Fatal("no previous set should exist after the refused downgrade")
	}
	o := opts("/old.tgz", older)
	o.AllowDowngrade = true
	res, err := Update(ctx, o)
	if err != nil || res.Manifest.Version != "1.2.0" {
		t.Fatalf("--force must allow the downgrade: %+v, %v", res, err)
	}
}

func TestRollbackHonoursSigningKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	unsigned := tarGz(t, []entry{{name: "VERSION", body: "1.0.0\n"}, {name: "a.yaml", body: goodCheck}})
	signed := tarGz(t, []entry{{name: "VERSION", body: "1.1.0\n"}, {name: "a.yaml", body: goodCheck}})
	srv := server(t, map[string][]byte{"/u.tgz": unsigned, "/s.tgz": signed, "/s.tgz.sig": ed25519.Sign(priv, signed)})
	data := t.TempDir()
	ctx := context.Background()
	if _, err := Update(ctx, Options{URL: srv.URL + "/u.tgz", SHA256: digest(unsigned), DataDir: data, Client: srv.Client(), AllowUnsigned: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := Update(ctx, Options{URL: srv.URL + "/s.tgz", SHA256: digest(signed), PublicKey: pub, DataDir: data, Client: srv.Client()}); err != nil {
		t.Fatal(err)
	}
	if _, err := Rollback(data, pub, false); err == nil {
		t.Error("rollback to a set not verified with the key must be refused")
	}
	m, err := Rollback(data, pub, true)
	if err != nil || m == nil || m.Version != "1.0.0" {
		t.Fatalf("--allow-unsigned rollback: %+v, %v", m, err)
	}
	// The signed set is now "previous" and carries the signer proof.
	if m, err := Rollback(data, pub, false); err != nil || m.Version != "1.1.0" {
		t.Fatalf("rollback to the verified set: %+v, %v", m, err)
	}
}

func TestErrorsRedactURLQuery(t *testing.T) {
	srv := server(t, map[string][]byte{})
	_, err := Update(context.Background(), Options{URL: srv.URL + "/missing.tgz?token=s3cret#frag", DataDir: t.TempDir(), Client: srv.Client(), AllowUnsigned: true})
	if err == nil || strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "frag") {
		t.Fatalf("error must not leak the URL query: %v", err)
	}
	if _, err := validateURL("http://example.com/b.tgz?token=s3cret"); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("validation error must not leak the URL query: %v", err)
	}
	if got := RedactURL("https://u:pw@h/p?q=1"); strings.Contains(got, "pw") || strings.Contains(got, "q=1") {
		t.Errorf("RedactURL: %q", got)
	}
}
