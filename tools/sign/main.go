// Command sign is the release-pipeline helper that produces the detached
// ed25519 signatures `groma update` verifies. It is not part of the groma
// binary.
//
//	go run ./tools/sign genkey              prints a new key pair (base64)
//	go run ./tools/sign sign <file>...      writes <file>.sig (base64)
//
// Checksum (*.sha256) and signature (*.sig) files are skipped: only the
// release assets themselves are signed. Every signature is verified with the
// key's public half right after it is written, and a key whose embedded
// public half does not match its seed is refused.
//
// The private key is read only from the GROMA_SIGNING_KEY environment
// variable (base64 of the 64-byte ed25519 private key), never from a flag,
// so it cannot leak through process listings or shell history.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

const (
	signingKeyEnv = "GROMA_SIGNING_KEY"
	// expectedPubKeyEnv optionally names the public key users verify with
	// (the one embedded at build time); signing refuses a different key.
	expectedPubKeyEnv = "GROMA_UPDATE_PUBKEY"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: sign genkey | sign sign <file>...")
	}
	switch args[0] {
	case "genkey":
		return genKey()
	case "sign":
		return signFiles(args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func genKey() error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	fmt.Println("public  (set as GROMA_UPDATE_PUBKEY / GROMA_CHECKS_PUBKEY for users):")
	fmt.Println(base64.StdEncoding.EncodeToString(pub))
	fmt.Println("private (store ONLY as the GROMA_SIGNING_KEY repository secret):")
	fmt.Println(base64.StdEncoding.EncodeToString(priv))
	return nil
}

// unsignedSuffixes are sidecar files that must never be signed themselves.
var unsignedSuffixes = []string{".sha256", ".sig"}

func isSidecar(path string) bool {
	for _, suffix := range unsignedSuffixes {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}

func signFiles(paths []string) error {
	priv, err := loadPrivateKey(os.Getenv(signingKeyEnv))
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	if err := checkExpectedPublicKey(pub, os.Getenv(expectedPubKeyEnv)); err != nil {
		return err
	}
	signed := 0
	for _, path := range paths {
		if isSidecar(path) {
			fmt.Fprintf(os.Stderr, "sign: skipping sidecar file %s\n", path)
			continue
		}
		if err := signFile(path, priv, pub); err != nil {
			return err
		}
		signed++
	}
	if signed == 0 {
		return fmt.Errorf("no files to sign")
	}
	return nil
}

// checkExpectedPublicKey refuses to sign when the published key (hex or
// base64) is set and is not the signing key's public half.
func checkExpectedPublicKey(pub ed25519.PublicKey, expected string) error {
	expected = strings.TrimSpace(expected)
	if expected == "" {
		return nil
	}
	raw, err := hex.DecodeString(expected)
	if err != nil {
		raw, err = base64.StdEncoding.DecodeString(expected)
	}
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return fmt.Errorf("%s is not a %d-byte hex or base64 key", expectedPubKeyEnv, ed25519.PublicKeySize)
	}
	if !bytes.Equal(raw, pub) {
		return fmt.Errorf("%s does not match the signing key's public half", expectedPubKeyEnv)
	}
	return nil
}

// signFile writes path.sig and reads it back to prove the published
// signature verifies against the public half users are given.
func signFile(path string, priv ed25519.PrivateKey, pub ed25519.PublicKey) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data))
	if err := os.WriteFile(path+".sig", []byte(sig+"\n"), 0o644); err != nil {
		return err
	}
	written, err := os.ReadFile(path + ".sig")
	if err != nil {
		return err
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(written)))
	if err != nil || !ed25519.Verify(pub, data, decoded) {
		return fmt.Errorf("signature written for %s does not verify", path)
	}
	return nil
}

func loadPrivateKey(encoded string) (ed25519.PrivateKey, error) {
	if encoded == "" {
		return nil, fmt.Errorf("%s is not set", signingKeyEnv)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("%s is not valid base64", signingKeyEnv)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%s must decode to %d bytes", signingKeyEnv, ed25519.PrivateKeySize)
	}
	// An ed25519 private key is seed||public; a corrupted or mismatched
	// public half would produce signatures no published key verifies.
	derived := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
	if !bytes.Equal(derived[ed25519.SeedSize:], raw[ed25519.SeedSize:]) {
		return nil, fmt.Errorf("%s: public half does not match the seed", signingKeyEnv)
	}
	return derived, nil
}
