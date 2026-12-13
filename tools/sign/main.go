// Command sign is the release-pipeline helper that produces the detached
// ed25519 signatures `groma update` verifies. It is not part of the groma
// binary.
//
//	go run ./tools/sign genkey              prints a new key pair (base64)
//	go run ./tools/sign sign <file>...      writes <file>.sig (base64)
//
// The private key is read only from the GROMA_SIGNING_KEY environment
// variable (base64 of the 64-byte ed25519 private key), never from a flag,
// so it cannot leak through process listings or shell history.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
)

const signingKeyEnv = "GROMA_SIGNING_KEY"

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

func signFiles(paths []string) error {
	if len(paths) == 0 {
		return fmt.Errorf("no files to sign")
	}
	priv, err := loadPrivateKey(os.Getenv(signingKeyEnv))
	if err != nil {
		return err
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data))
		if err := os.WriteFile(path+".sig", []byte(sig+"\n"), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func loadPrivateKey(encoded string) (ed25519.PrivateKey, error) {
	if encoded == "" {
		return nil, fmt.Errorf("%s is not set", signingKeyEnv)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%s is not valid base64", signingKeyEnv)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%s must decode to %d bytes", signingKeyEnv, ed25519.PrivateKeySize)
	}
	return ed25519.PrivateKey(raw), nil
}
