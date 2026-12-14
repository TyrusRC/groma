// Package updater downloads, verifies and installs a groma check bundle
// (a tar.gz or zip of YAML checks) into the per-user check directory,
// keeping the previous set for rollback.
//
// Trust model: the bundle must be fetched over HTTPS and match a SHA-256
// digest — given explicitly (--sha256, the strong form: pin a digest from a
// channel you trust) or read from the sibling "<url>.sha256" file, which
// only guards against corruption since it comes from the same origin. If
// an ed25519 public key is configured, a detached signature
// ("<url>.sig") is required and verified as well; that is what binds the
// bundle to its publisher. Every YAML file then has to pass the strict
// check loader before anything is installed.
package updater

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/TyrusRC/groma/internal/checks"
)

// DefaultURL is the bundle published with each groma release.
const DefaultURL = "https://github.com/TyrusRC/groma/releases/latest/download/groma-checks.tar.gz"

// Environment overrides.
const (
	EnvURL    = "GROMA_CHECKS_URL"
	EnvPubKey = "GROMA_CHECKS_PUBKEY"
)

// Limits on what a bundle may contain.
const (
	MaxArchiveBytes   = 32 << 20 // compressed download
	MaxFileBytes      = 1 << 20  // one extracted file
	MaxTotalBytes     = 64 << 20 // all extracted files together
	MaxFiles          = 5000
	maxSidecarBytes   = 4 << 10
	maxRedirects      = 5
	versionFileName   = "VERSION"
	lockStaleAfter    = 10 * time.Minute
	lockPollInterval  = 100 * time.Millisecond
	dirPerm           = 0o755
	filePerm          = 0o644
	stagingPrefix     = ".checks-staging-"
	previousDirName   = "checks.prev"
	currentDirName    = "checks"
	lockFileName      = ".update-checks.lock"
	rollbackSwapName  = ".checks-rollback-swap"
	downloadUserAgent = "groma-update-checks"
)

// ErrNotFound reports that the bundle (or its checksum file) is not
// published at the URL (HTTP 404). Automatic updates treat it as "no update".
var ErrNotFound = errors.New("not found (HTTP 404)")

// ErrLocked reports that another update holds the install lock.
var ErrLocked = errors.New("another update is in progress")

// ErrUnsigned is returned when no signing key is available and unsigned
// installs were not explicitly allowed: updates fail closed.
var ErrUnsigned = errors.New("refusing to install an unsigned check bundle: no ed25519 signing key is available (--pubkey or " + EnvPubKey + ", or a release build with the key embedded)")

// ErrDowngrade is returned when a bundle's signed VERSION is older than the
// installed one and downgrades were not allowed.
var ErrDowngrade = errors.New("refusing to downgrade the check bundle")

// signerFileName records, inside an installed set, the hex ed25519 key its
// signature was verified against, so SkipIfCurrent never treats a set that
// was installed unsigned as satisfying a signing requirement.
const signerFileName = ".groma-signer"

// Options configures one update.
type Options struct {
	URL       string            // https URL of the bundle; "" = DefaultURL
	SHA256    string            // expected hex digest; "" = fetch <URL>.sha256
	PublicKey ed25519.PublicKey // <URL>.sig must verify; required unless AllowUnsigned
	// AllowUnsigned permits an install without a signing key (an explicit
	// operator opt-in; the default fails closed with ErrUnsigned).
	AllowUnsigned bool
	// IsOlder reports whether bundle version candidate precedes installed.
	// When set and both versions parse, an older bundle is refused with
	// ErrDowngrade unless AllowDowngrade. VERSION lives inside the archive,
	// so with a key it is covered by the signature.
	IsOlder        func(candidate, installed string) (older, comparable bool)
	AllowDowngrade bool
	DataDir        string       // groma data dir; checks go to DataDir/checks
	Client         *http.Client // nil = a client with sane timeouts
	Now            func() time.Time
	// SkipIfCurrent skips the download when the published digest equals
	// the installed set's (and, with a key, that set was verified with the
	// same key); the Result then has Unchanged set.
	SkipIfCurrent bool
}

// Result describes an installed bundle.
type Result struct {
	Dir       string
	Manifest  checks.BundleManifest
	Unchanged bool // SkipIfCurrent: the installed set already matches
}

// ResolveURL picks the bundle URL: flag, then GROMA_CHECKS_URL, then the default.
func ResolveURL(flagURL string) string {
	if flagURL != "" {
		return flagURL
	}
	if env := os.Getenv(EnvURL); env != "" {
		return env
	}
	return DefaultURL
}

// ParsePublicKey decodes an ed25519 public key given as hex or base64.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if raw, err := hex.DecodeString(s); err == nil && len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	if raw, err := base64.StdEncoding.DecodeString(s); err == nil && len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	return nil, fmt.Errorf("public key: want %d bytes as hex or base64", ed25519.PublicKeySize)
}

func validateURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("bundle URL: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("bundle URL %q: only https:// URLs are allowed", RedactURL(raw))
	}
	if u.User != nil {
		return nil, fmt.Errorf("bundle URL: credentials in the URL are not allowed")
	}
	return u, nil
}

func defaultClient() *http.Client {
	return &http.Client{Timeout: 2 * time.Minute}
}

// httpsOnly wraps a client so that redirects may not leave HTTPS (GitHub
// release downloads redirect to a CDN) and are bounded.
func httpsOnly(c *http.Client) *http.Client {
	cp := *c
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("too many redirects")
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("redirect to non-https URL %s refused", req.URL.Redacted())
		}
		return nil
	}
	return &cp
}

func fetch(ctx context.Context, client *http.Client, rawURL string, limit int64) ([]byte, error) {
	if _, err := validateURL(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", downloadUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", RedactURL(rawURL), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("downloading %s: %w", RedactURL(rawURL), ErrNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("downloading %s: HTTP %d", RedactURL(rawURL), resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", RedactURL(rawURL), err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("downloading %s: larger than %d bytes", RedactURL(rawURL), limit)
	}
	return data, nil
}

var sha256Hex = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// parseDigest accepts a bare digest or a sha256sum line ("<hex>  file").
func parseDigest(s string) (string, error) {
	fields := strings.Fields(s)
	if len(fields) == 0 || !sha256Hex.MatchString(fields[0]) {
		return "", fmt.Errorf("not a SHA-256 hex digest")
	}
	return strings.ToLower(fields[0]), nil
}

// parseSignature accepts a raw 64-byte signature or its base64/hex text.
func parseSignature(data []byte) ([]byte, error) {
	if len(data) == ed25519.SignatureSize {
		return data, nil
	}
	text := strings.TrimSpace(string(data))
	if raw, err := base64.StdEncoding.DecodeString(text); err == nil && len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	if raw, err := hex.DecodeString(text); err == nil && len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	return nil, fmt.Errorf("signature: want %d bytes (raw, base64 or hex)", ed25519.SignatureSize)
}

// Update downloads, verifies, validates and installs a bundle.
func Update(ctx context.Context, opts Options) (*Result, error) {
	if opts.DataDir == "" {
		return nil, fmt.Errorf("no data directory")
	}
	bundleURL := opts.URL
	if bundleURL == "" {
		bundleURL = DefaultURL
	}
	if _, err := validateURL(bundleURL); err != nil {
		return nil, err
	}
	if len(opts.PublicKey) == 0 && !opts.AllowUnsigned {
		return nil, ErrUnsigned
	}
	client := opts.Client
	if client == nil {
		client = defaultClient()
	}
	client = httpsOnly(client)
	now := opts.Now
	if now == nil {
		now = time.Now
	}

	wantDigest, err := expectedDigest(ctx, client, bundleURL, opts.SHA256)
	if err != nil {
		return nil, err
	}
	if opts.SkipIfCurrent {
		if m := installedMatching(opts.DataDir, wantDigest, opts.PublicKey); m != nil {
			return &Result{Dir: filepath.Join(opts.DataDir, currentDirName), Manifest: *m, Unchanged: true}, nil
		}
	}

	archive, err := fetch(ctx, client, bundleURL, MaxArchiveBytes)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(archive)
	gotDigest := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(gotDigest), []byte(wantDigest)) != 1 {
		return nil, fmt.Errorf("SHA-256 mismatch: bundle is %s, expected %s", gotDigest, wantDigest)
	}

	if len(opts.PublicKey) > 0 {
		sigData, err := fetch(ctx, client, bundleURL+".sig", maxSidecarBytes)
		if err != nil {
			// %v, not %w: a missing signature is a verification failure,
			// never the "nothing published" ErrNotFound.
			return nil, fmt.Errorf("a signing key is configured but the signature is unavailable: %v", err)
		}
		sig, err := parseSignature(sigData)
		if err != nil {
			return nil, err
		}
		if !ed25519.Verify(opts.PublicKey, archive, sig) {
			return nil, fmt.Errorf("signature verification failed")
		}
	}

	return installArchive(opts.DataDir, archive, checks.BundleManifest{
		SHA256:      gotDigest,
		Source:      RedactURL(bundleURL),
		InstalledAt: now().UTC(),
	}, opts.PublicKey, downgradeGuard(opts))
}

// expectedDigest returns the pinned digest, or the one published in the
// sibling <url>.sha256 file.
func expectedDigest(ctx context.Context, client *http.Client, bundleURL, pinned string) (string, error) {
	want := pinned
	if want == "" {
		sidecar, err := fetch(ctx, client, bundleURL+".sha256", maxSidecarBytes)
		if err != nil {
			return "", fmt.Errorf("no --sha256 given and the checksum file is unavailable: %w", err)
		}
		want = string(sidecar)
	}
	digest, err := parseDigest(want)
	if err != nil {
		return "", fmt.Errorf("expected SHA-256: %w", err)
	}
	return digest, nil
}

// installedMatching returns the installed manifest when its digest is
// digest and, if pub is set, the set was verified against pub.
func installedMatching(dataDir, digest string, pub ed25519.PublicKey) *checks.BundleManifest {
	dir := filepath.Join(dataDir, currentDirName)
	m, err := checks.ReadBundleManifest(dir)
	if err != nil || m == nil || subtle.ConstantTimeCompare([]byte(m.SHA256), []byte(digest)) != 1 {
		return nil
	}
	if len(pub) > 0 && !signedBy(dir, pub) {
		return nil
	}
	return m
}

// signedBy reports whether the installed set in dir records that its
// signature was verified against pub.
func signedBy(dir string, pub ed25519.PublicKey) bool {
	raw, err := os.ReadFile(filepath.Join(dir, signerFileName))
	return err == nil && strings.TrimSpace(string(raw)) == hex.EncodeToString(pub)
}

// Status is the outcome of a dry-run Check.
type Status struct {
	Installed *checks.BundleManifest // nil if no bundle is installed
	Latest    string                 // published (or pinned) SHA-256
	UpToDate  bool
}

// Check reports whether the published bundle differs from the installed
// one, without downloading the bundle or changing anything.
func Check(ctx context.Context, opts Options) (*Status, error) {
	if opts.DataDir == "" {
		return nil, fmt.Errorf("no data directory")
	}
	bundleURL := opts.URL
	if bundleURL == "" {
		bundleURL = DefaultURL
	}
	if _, err := validateURL(bundleURL); err != nil {
		return nil, err
	}
	client := opts.Client
	if client == nil {
		client = defaultClient()
	}
	digest, err := expectedDigest(ctx, httpsOnly(client), bundleURL, opts.SHA256)
	if err != nil {
		return nil, err
	}
	st := &Status{Latest: digest}
	st.Installed, _ = checks.ReadBundleManifest(filepath.Join(opts.DataDir, currentDirName))
	st.UpToDate = installedMatching(opts.DataDir, digest, opts.PublicKey) != nil
	return st, nil
}

// WaitUnlocked waits up to timeout for a running update (another groma
// process) to release the install lock, so a scan loads the finished set
// rather than racing the swap. It reports whether the lock is free.
func WaitUnlocked(dataDir string, timeout time.Duration) bool {
	p := filepath.Join(dataDir, lockFileName)
	deadline := time.Now().Add(timeout)
	for {
		info, err := os.Stat(p)
		if err != nil || time.Since(info.ModTime()) >= lockStaleAfter {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(lockPollInterval)
	}
}

// RedactURL drops the query, fragment and any password from a URL before
// it is shown or stored: a query may carry a token.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid URL>"
	}
	u.RawQuery, u.ForceQuery, u.Fragment = "", false, ""
	return u.Redacted()
}

// downgradeGuard returns the check installArchive applies to the new
// bundle's version against the installed one, or nil.
func downgradeGuard(opts Options) func(dataDir, candidate string) error {
	if opts.IsOlder == nil || opts.AllowDowngrade {
		return nil
	}
	return func(dataDir, candidate string) error {
		m, err := checks.ReadBundleManifest(filepath.Join(dataDir, currentDirName))
		if err != nil || m == nil {
			return nil
		}
		if older, ok := opts.IsOlder(candidate, m.Version); ok && older {
			return fmt.Errorf("%w: bundle %s is older than the installed %s (pass --force to allow)", ErrDowngrade, candidate, m.Version)
		}
		return nil
	}
}

// installArchive extracts into a staging dir, validates, and swaps it in.
func installArchive(dataDir string, archive []byte, manifest checks.BundleManifest, signer ed25519.PublicKey, guard func(dataDir, candidate string) error) (*Result, error) {
	if err := os.MkdirAll(dataDir, dirPerm); err != nil {
		return nil, err
	}
	unlock, err := lock(dataDir)
	if err != nil {
		return nil, err
	}
	defer unlock()

	staging, err := os.MkdirTemp(dataDir, stagingPrefix)
	if err != nil {
		return nil, err
	}
	installed := false
	defer func() {
		if !installed {
			_ = os.RemoveAll(staging)
		}
	}()
	if err := os.Chmod(staging, dirPerm); err != nil {
		return nil, err
	}
	if err := extract(archive, staging); err != nil {
		return nil, fmt.Errorf("extracting bundle: %w", err)
	}

	loaded, err := checks.LoadChecks(staging)
	if err != nil {
		return nil, fmt.Errorf("bundle failed validation, nothing installed: %w", err)
	}
	if len(loaded) == 0 {
		return nil, fmt.Errorf("bundle holds no checks, nothing installed")
	}
	manifest.Count = len(loaded)
	manifest.Version = readVersion(staging, manifest.SHA256)
	if guard != nil {
		if err := guard(dataDir, manifest.Version); err != nil {
			return nil, err
		}
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(staging, checks.BundleManifestFile), raw, filePerm); err != nil {
		return nil, err
	}
	if len(signer) > 0 {
		if err := os.WriteFile(filepath.Join(staging, signerFileName), []byte(hex.EncodeToString(signer)+"\n"), filePerm); err != nil {
			return nil, err
		}
	}

	current := filepath.Join(dataDir, currentDirName)
	previous := filepath.Join(dataDir, previousDirName)
	hadCurrent := false
	if _, err := os.Lstat(current); err == nil {
		hadCurrent = true
		if err := os.RemoveAll(previous); err != nil {
			return nil, err
		}
		if err := os.Rename(current, previous); err != nil {
			return nil, err
		}
	}
	// Each rename is atomic: a concurrent scan sees the old set, then
	// briefly no user set (bundled checks only), then the new set — never
	// a partially written one.
	if err := os.Rename(staging, current); err != nil {
		if hadCurrent {
			_ = os.Rename(previous, current)
		}
		return nil, err
	}
	installed = true
	return &Result{Dir: current, Manifest: manifest}, nil
}

var versionPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)

// readVersion takes the bundle's VERSION file if it is a sane version
// string, else a digest prefix.
func readVersion(dir, digest string) string {
	data, err := os.ReadFile(filepath.Join(dir, versionFileName))
	if err == nil {
		line, _, _ := strings.Cut(string(data), "\n")
		if v := strings.TrimSpace(line); versionPattern.MatchString(v) {
			return v
		}
	}
	if len(digest) >= 12 {
		return "sha256-" + digest[:12]
	}
	return "unknown"
}

// Rollback swaps the installed check set with the previous one.
// When pub is set, the previous set must have been verified against pub
// at install time; a set without that proof is restored only with
// allowUnsigned. Without pub and without allowUnsigned it fails closed.
func Rollback(dataDir string, pub ed25519.PublicKey, allowUnsigned bool) (*checks.BundleManifest, error) {
	unlock, err := lock(dataDir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	current := filepath.Join(dataDir, currentDirName)
	previous := filepath.Join(dataDir, previousDirName)
	swap := filepath.Join(dataDir, rollbackSwapName)
	if _, err := os.Lstat(previous); err != nil {
		return nil, fmt.Errorf("no previous check set to roll back to")
	}
	if !allowUnsigned {
		if len(pub) == 0 {
			return nil, ErrUnsigned
		}
		if !signedBy(previous, pub) {
			return nil, fmt.Errorf("the previous check set was not verified with the configured signing key; refusing to roll back (pass --allow-unsigned to override)")
		}
	}
	if _, err := checks.LoadChecks(previous); err != nil {
		return nil, fmt.Errorf("previous check set no longer loads, refusing to roll back: %w", err)
	}
	_ = os.RemoveAll(swap)
	hadCurrent := false
	if _, err := os.Lstat(current); err == nil {
		hadCurrent = true
		if err := os.Rename(current, swap); err != nil {
			return nil, err
		}
	}
	if err := os.Rename(previous, current); err != nil {
		if hadCurrent {
			_ = os.Rename(swap, current)
		}
		return nil, err
	}
	if hadCurrent {
		// Keep the rolled-back-from set as the new "previous", so a second
		// rollback undoes the first.
		if err := os.Rename(swap, previous); err != nil {
			return nil, err
		}
	}
	return checks.ReadBundleManifest(current)
}

// lock takes an exclusive lock file in dataDir so two updates cannot
// interleave their renames. A lock older than lockStaleAfter is treated as
// left behind by a crashed run.
func lock(dataDir string) (func(), error) {
	if err := os.MkdirAll(dataDir, dirPerm); err != nil {
		return nil, err
	}
	p := filepath.Join(dataDir, lockFileName)
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			return func() { _ = os.Remove(p) }, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		info, statErr := os.Stat(p)
		if statErr != nil || time.Since(info.ModTime()) < lockStaleAfter {
			return nil, fmt.Errorf("%w: %s is held (remove it if no update is running)", ErrLocked, p)
		}
		_ = os.Remove(p)
	}
	return nil, fmt.Errorf("could not take the update lock %s", p)
}

// extract unpacks a tar.gz or zip archive into dest, keeping only YAML
// files and VERSION and refusing anything unsafe.
func extract(archive []byte, dest string) error {
	switch {
	case bytes.HasPrefix(archive, []byte{0x1f, 0x8b}):
		return extractTarGz(archive, dest)
	case bytes.HasPrefix(archive, []byte("PK\x03\x04")):
		return extractZip(archive, dest)
	default:
		return fmt.Errorf("unsupported archive format (want .tar.gz or .zip)")
	}
}

// budget tracks the extraction limits.
type budget struct {
	files int
	bytes int64
}

func (b *budget) addFile() error {
	b.files++
	if b.files > MaxFiles {
		return fmt.Errorf("more than %d entries", MaxFiles)
	}
	return nil
}

// entryPath validates an archive member name and returns its cleaned,
// slash-separated relative path, or "" if the entry should be skipped.
func entryPath(name string) (string, error) {
	if strings.Contains(name, "\\") || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("entry %q: invalid name", name)
	}
	if path.IsAbs(name) || filepath.IsAbs(name) {
		return "", fmt.Errorf("entry %q: absolute path", name)
	}
	clean := path.Clean(name)
	if clean == "." {
		return "", nil
	}
	if !filepath.IsLocal(filepath.FromSlash(clean)) {
		return "", fmt.Errorf("entry %q: escapes the bundle directory", name)
	}
	return clean, nil
}

// wanted reports whether a regular file is installed.
func wanted(rel string) bool {
	if path.Base(rel) == versionFileName {
		return rel == versionFileName
	}
	if strings.HasPrefix(path.Base(rel), ".") {
		return false
	}
	ext := strings.ToLower(path.Ext(rel))
	return ext == ".yaml" || ext == ".yml"
}

func writeEntry(dest, rel string, r io.Reader, b *budget) error {
	target := filepath.Join(dest, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(target), dirPerm); err != nil {
		return err
	}
	f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, filePerm)
	if err != nil {
		return fmt.Errorf("entry %q: %w", rel, err)
	}
	n, copyErr := io.Copy(f, io.LimitReader(r, MaxFileBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		return fmt.Errorf("entry %q: %w", rel, copyErr)
	}
	if closeErr != nil {
		return closeErr
	}
	if n > MaxFileBytes {
		return fmt.Errorf("entry %q: larger than %d bytes", rel, MaxFileBytes)
	}
	b.bytes += n
	if b.bytes > MaxTotalBytes {
		return fmt.Errorf("bundle expands to more than %d bytes", MaxTotalBytes)
	}
	return nil
}

func extractTarGz(archive []byte, dest string) error {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(bufio.NewReader(gz))
	var b budget
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := b.addFile(); err != nil {
			return err
		}
		rel, err := entryPath(hdr.Name)
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
		case tar.TypeXGlobalHeader:
			continue
		default:
			return fmt.Errorf("entry %q: links and special files are not allowed", hdr.Name)
		}
		if rel == "" || !wanted(rel) {
			continue
		}
		if err := writeEntry(dest, rel, tr, &b); err != nil {
			return err
		}
	}
}

func extractZip(archive []byte, dest string) error {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return err
	}
	if len(zr.File) > MaxFiles {
		return fmt.Errorf("more than %d entries", MaxFiles)
	}
	var b budget
	for _, f := range zr.File {
		if err := b.addFile(); err != nil {
			return err
		}
		rel, err := entryPath(f.Name)
		if err != nil {
			return err
		}
		mode := f.Mode()
		if mode.IsDir() {
			continue
		}
		if !mode.IsRegular() {
			return fmt.Errorf("entry %q: links and special files are not allowed", f.Name)
		}
		if rel == "" || !wanted(rel) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("entry %q: %w", f.Name, err)
		}
		err = writeEntry(dest, rel, rc, &b)
		_ = rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// ParseDigest accepts a bare SHA-256 hex digest or a sha256sum line and
// returns the lower-case digest.
func ParseDigest(s string) (string, error) { return parseDigest(s) }

// ParseSignature accepts a raw 64-byte ed25519 signature or its base64/hex
// text.
func ParseSignature(data []byte) ([]byte, error) { return parseSignature(data) }
