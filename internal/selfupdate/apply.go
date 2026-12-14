package selfupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/TyrusRC/groma/internal/updater"
)

const (
	// MaxBinaryBytes caps a downloaded executable.
	MaxBinaryBytes = 256 << 20

	backupSuffix   = ".old"
	tempPattern    = ".groma-update-*"
	lockName       = ".groma-selfupdate.lock"
	lockStaleAfter = 10 * time.Minute
)

// ErrNoPublicKey is returned when --self is asked for without a signing key.
var ErrNoPublicKey = errors.New("refusing to replace the groma binary without signature verification: no public key configured (--pubkey or " + EnvPubKey + "); a same-origin SHA-256 alone does not prove who built the binary. Safe alternative: " + GoInstallHint)

// AssetName is the release asset holding the executable for goos/goarch.
func AssetName(goos, goarch string) string {
	name := "groma_" + goos + "_" + goarch
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

// ApplyOptions configures a binary update.
type ApplyOptions struct {
	Release    *Release
	PublicKey  ed25519.PublicKey // required
	SHA256     string            // optional pinned digest; "" = <asset>.sha256
	Executable string            // file to replace; "" = the running binary
	Client     *http.Client
	GOOS       string // "" = runtime.GOOS (tests exercise the Windows path)
	GOARCH     string // "" = runtime.GOARCH
	// Current is the running version; nil for a development build. A
	// signed binary whose embedded version is older is refused unless
	// AllowDowngrade, so an old signed binary cannot be replayed under a
	// newer release tag.
	Current        *Version
	AllowDowngrade bool
}

// ApplyResult describes an installed binary.
type ApplyResult struct {
	Path   string // the replaced executable
	Backup string // the previous binary, kept for a manual rollback
	Asset  string
	SHA256 string
}

// Apply downloads the release asset for this platform, verifies its
// SHA-256 and ed25519 signature, and atomically replaces the executable,
// keeping the previous one as <exe>.old.
func Apply(ctx context.Context, opts ApplyOptions) (*ApplyResult, error) {
	// A signing key is optional: without one the release is trusted as
	// published over HTTPS by the repository (with its SHA-256 checked);
	// with one, the signature is mandatory.
	if n := len(opts.PublicKey); n != 0 && n != ed25519.PublicKeySize {
		return nil, ErrNoPublicKey
	}
	signed := len(opts.PublicKey) == ed25519.PublicKeySize
	if opts.Release == nil {
		return nil, fmt.Errorf("no release given")
	}
	goos, goarch := opts.GOOS, opts.GOARCH
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	exe, err := resolveExecutable(opts.Executable)
	if err != nil {
		return nil, err
	}
	name := AssetName(goos, goarch)
	asset, ok := opts.Release.Asset(name)
	if !ok {
		return nil, fmt.Errorf("release %s has no asset %s for this platform: %w", opts.Release.Tag, name, ErrNotFound)
	}
	var sigAsset Asset
	if signed {
		sigAsset, ok = opts.Release.Asset(name + ".sig")
		if !ok {
			return nil, fmt.Errorf("release %s publishes no signature %s.sig; refusing an unsigned binary", opts.Release.Tag, name)
		}
	}
	client := NewClient(opts.Client)

	want := opts.SHA256
	if want == "" {
		sumAsset, ok := opts.Release.Asset(name + ".sha256")
		if !ok {
			return nil, fmt.Errorf("release %s publishes no checksum %s.sha256", opts.Release.Tag, name)
		}
		raw, err := fetch(ctx, client, sumAsset.URL, maxSidecarBytes, "")
		if err != nil {
			return nil, err
		}
		want = string(raw)
	}
	wantDigest, err := updater.ParseDigest(want)
	if err != nil {
		return nil, fmt.Errorf("expected SHA-256: %w", err)
	}
	var sig []byte
	if signed {
		sigRaw, err := fetch(ctx, client, sigAsset.URL, maxSidecarBytes, "")
		if err != nil {
			return nil, err
		}
		if sig, err = updater.ParseSignature(sigRaw); err != nil {
			return nil, err
		}
	}
	binary, err := fetch(ctx, client, asset.URL, MaxBinaryBytes, "application/octet-stream")
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(binary)
	gotDigest := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(gotDigest), []byte(wantDigest)) != 1 {
		return nil, fmt.Errorf("SHA-256 mismatch: %s is %s, expected %s", name, gotDigest, wantDigest)
	}
	if signed && !ed25519.Verify(opts.PublicKey, binary, sig) {
		return nil, fmt.Errorf("signature verification failed for %s: refusing to install", name)
	}
	if !looksExecutable(binary, goos) {
		return nil, fmt.Errorf("%s is not a %s executable: refusing to install", name, goos)
	}
	if err := checkEmbeddedVersion(binary, opts); err != nil {
		return nil, err
	}

	backup, err := replaceExecutable(exe, binary, goos)
	if err != nil {
		return nil, err
	}
	return &ApplyResult{Path: exe, Backup: backup, Asset: name, SHA256: gotDigest}, nil
}

// versionLDFlag is the -X target the release build sets (see release.yml).
const versionLDFlag = "github.com/TyrusRC/groma/cmd/groma/cmd.version="

// embeddedVersion reads the version the binary was built with from its Go
// build info (the -ldflags -X value, else a tagged module version). The
// build info is part of the signed bytes, so the version is signed too.
func embeddedVersion(binary []byte) (Version, bool) {
	bi, err := buildinfo.Read(bytes.NewReader(binary))
	if err != nil {
		return Version{}, false
	}
	for _, s := range bi.Settings {
		if s.Key != "-ldflags" {
			continue
		}
		_, rest, found := strings.Cut(s.Value, versionLDFlag)
		if !found {
			continue
		}
		raw, _, _ := strings.Cut(rest, " ")
		if v, err := ParseVersion(strings.Trim(raw, `"'`)); err == nil {
			return v, true
		}
	}
	if v, err := ParseVersion(bi.Main.Version); err == nil {
		return v, true
	}
	return Version{}, false
}

// checkEmbeddedVersion refuses a binary whose signed, embedded version
// disagrees with the release tag or is older than the running version.
// A binary without readable build info is left to the tag-based check.
func checkEmbeddedVersion(binary []byte, opts ApplyOptions) error {
	v, ok := embeddedVersion(binary)
	if !ok {
		return nil
	}
	if Compare(v, opts.Release.Version) != 0 && opts.Release.Version.Raw != "" {
		return fmt.Errorf("the signed binary declares version %s but release %s is tagged %s: refusing to install", v, opts.Release.Tag, opts.Release.Version)
	}
	if opts.Current != nil && Compare(v, *opts.Current) < 0 && !opts.AllowDowngrade {
		return fmt.Errorf("the signed binary is version %s, older than the running %s: refusing to downgrade (pass --force to allow)", v, opts.Current)
	}
	return nil
}

func resolveExecutable(path string) (string, error) {
	if path == "" {
		p, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("locating the running executable: %w", err)
		}
		path = p
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolving %s: %w", path, err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", resolved)
	}
	return resolved, nil
}

// looksExecutable checks the platform's executable magic, so a wrong or
// truncated asset that somehow passed verification is still not installed.
func looksExecutable(b []byte, goos string) bool {
	switch goos {
	case "windows":
		return bytes.HasPrefix(b, []byte("MZ"))
	case "darwin", "ios":
		return len(b) >= 4 && (bytes.HasPrefix(b, []byte{0xcf, 0xfa, 0xed, 0xfe}) ||
			bytes.HasPrefix(b, []byte{0xce, 0xfa, 0xed, 0xfe}) ||
			bytes.HasPrefix(b, []byte{0xca, 0xfe, 0xba, 0xbe}))
	default:
		return bytes.HasPrefix(b, []byte("\x7fELF"))
	}
}

func notWritable(dir string, err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("cannot write to %s (%v): groma never escalates privileges; re-run as the user that owns the install, or reinstall with: %s", dir, err, GoInstallHint)
	}
	return err
}

// replaceExecutable writes data next to exe and swaps it in atomically.
// Unix: hard-link exe to exe.old, then rename the new file over exe — exe
// always exists. Windows: a running .exe cannot be overwritten or deleted
// but can be renamed, so exe moves to exe.old first.
func replaceExecutable(exe string, data []byte, goos string) (string, error) {
	dir := filepath.Dir(exe)
	info, err := os.Stat(exe)
	if err != nil {
		return "", err
	}
	unlock, err := lockDir(dir)
	if err != nil {
		return "", err
	}
	defer unlock()

	tmp, err := os.CreateTemp(dir, tempPattern)
	if err != nil {
		return "", notWritable(dir, err)
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Chmod(tmpName, info.Mode().Perm()); err != nil {
		return "", err
	}

	backup := exe + backupSuffix
	if err := os.Remove(backup); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("removing the old backup %s (is an older groma still running?): %w", backup, notWritable(dir, err))
	}
	if goos == "windows" {
		if err := os.Rename(exe, backup); err != nil {
			return "", notWritable(dir, err)
		}
		if err := os.Rename(tmpName, exe); err != nil {
			_ = os.Rename(backup, exe)
			return "", notWritable(dir, err)
		}
		done = true
		return backup, nil
	}
	if err := os.Link(exe, backup); err != nil {
		if err := copyFile(exe, backup, info.Mode().Perm()); err != nil {
			return "", fmt.Errorf("keeping a backup of %s: %w", exe, notWritable(dir, err))
		}
	}
	if err := os.Rename(tmpName, exe); err != nil {
		return "", notWritable(dir, err)
	}
	done = true
	return backup, nil
}

func copyFile(src, dst string, perm fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

// lockDir takes an exclusive lock file so two self-updates cannot
// interleave their renames.
func lockDir(dir string) (func(), error) {
	p := filepath.Join(dir, lockName)
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			return func() { _ = os.Remove(p) }, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, notWritable(dir, err)
		}
		info, statErr := os.Stat(p)
		if statErr != nil || time.Since(info.ModTime()) < lockStaleAfter {
			return nil, fmt.Errorf("another self-update holds %s (remove it if none is running)", p)
		}
		_ = os.Remove(p)
	}
	return nil, fmt.Errorf("could not take the self-update lock %s", p)
}
