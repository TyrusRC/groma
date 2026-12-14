package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignWritesVerifiableSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(signingKeyEnv, base64.StdEncoding.EncodeToString(priv))
	t.Setenv(expectedPubKeyEnv, "")
	file := filepath.Join(t.TempDir(), "asset.bin")
	payload := []byte("release bytes")
	if err := os.WriteFile(file, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"sign", file}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || !ed25519.Verify(pub, payload, sig) {
		t.Fatalf("signature does not verify: %v", err)
	}
}

func TestSignRejectsMissingOrBadKey(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a")
	_ = os.WriteFile(file, []byte("x"), 0o600)
	t.Setenv(signingKeyEnv, "")
	if err := run([]string{"sign", file}); err == nil {
		t.Fatal("want error for missing key")
	}
	t.Setenv(signingKeyEnv, base64.StdEncoding.EncodeToString([]byte("short")))
	if err := run([]string{"sign", file}); err == nil {
		t.Fatal("want error for short key")
	}
}

func TestSignRejectsMismatchedPublicHalf(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	bad := append([]byte{}, priv[:ed25519.SeedSize]...)
	bad = append(bad, otherPub...)
	t.Setenv(signingKeyEnv, base64.StdEncoding.EncodeToString(bad))
	file := filepath.Join(t.TempDir(), "a")
	_ = os.WriteFile(file, []byte("x"), 0o600)
	if err := run([]string{"sign", file}); err == nil || !strings.Contains(err.Error(), "public half") {
		t.Fatalf("want public-half mismatch error, got %v", err)
	}
	if _, err := os.Stat(file + ".sig"); !os.IsNotExist(err) {
		t.Fatal("no signature may be written with a mismatched key")
	}
}

func TestSignSkipsChecksumAndSignatureFiles(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	t.Setenv(signingKeyEnv, base64.StdEncoding.EncodeToString(priv))
	t.Setenv(expectedPubKeyEnv, "")
	dir := t.TempDir()
	asset := filepath.Join(dir, "groma_linux_amd64")
	sum := asset + ".sha256"
	oldSig := filepath.Join(dir, "x.sig")
	for _, f := range []string{asset, sum, oldSig} {
		if err := os.WriteFile(f, []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := run([]string{"sign", asset, sum, oldSig}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(asset + ".sig"); err != nil {
		t.Fatal("asset must be signed")
	}
	for _, f := range []string{sum + ".sig", oldSig + ".sig"} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("%s must not exist", f)
		}
	}
	if err := run([]string{"sign", sum}); err == nil {
		t.Fatal("only sidecar files given: want an error")
	}
}

func TestSignChecksExpectedPublicKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	t.Setenv(signingKeyEnv, base64.StdEncoding.EncodeToString(priv))
	t.Setenv(expectedPubKeyEnv, "")
	file := filepath.Join(t.TempDir(), "a")
	_ = os.WriteFile(file, []byte("x"), 0o600)

	t.Setenv(expectedPubKeyEnv, base64.StdEncoding.EncodeToString(otherPub))
	if err := run([]string{"sign", file}); err == nil {
		t.Fatal("want error when the published key differs from the signing key")
	}
	t.Setenv(expectedPubKeyEnv, hex.EncodeToString(pub))
	if err := run([]string{"sign", file}); err != nil {
		t.Fatalf("matching hex key must sign: %v", err)
	}
}
