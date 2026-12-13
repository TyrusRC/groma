package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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
