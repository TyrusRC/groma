package cmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/intel"
	"github.com/TyrusRC/groma/internal/selfupdate"
	"github.com/TyrusRC/groma/internal/updater"
)

func testBundle(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := "id: U-1\ninfo:\n  name: u\n  severity: low\nservice:\n  product: x\n"
	if err := tw.WriteHeader(&tar.Header{Name: "u.yaml", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte(body))
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func resetUpdateFlags(t *testing.T) {
	oldKey := defaultUpdatePubKey
	defaultUpdatePubKey = "" // tests opt in to a key explicitly
	t.Cleanup(func() {
		defaultUpdatePubKey = oldKey
		updateChecksURL, updateChecksSHA256, updateChecksPubKey = "", "", ""
		updateChecksRollback, updateChecksAllowUnsigned, updateChecksForce = false, false, false
		updateChecksClient = nil
	})
}

func TestUpdateChecksCommandInstallsIntoXDGDataHome(t *testing.T) {
	resetUpdateFlags(t)
	bundle := testBundle(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(bundle) }))
	defer srv.Close()
	data := t.TempDir()
	t.Setenv("XDG_DATA_HOME", data)
	t.Setenv("GROMA_CHECKS_URL", srv.URL+"/b.tgz")
	t.Setenv("GROMA_CHECKS_PUBKEY", "")
	sum := sha256.Sum256(bundle)
	updateChecksSHA256 = hex.EncodeToString(sum[:])
	updateChecksClient = srv.Client()
	updateChecksAllowUnsigned = true

	var out bytes.Buffer
	updateChecksCmd.SetOut(&out)
	if err := runUpdateChecks(updateChecksCmd, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "1 checks") {
		t.Errorf("unexpected output: %q", out.String())
	}
	set, err := checks.LoadCheckSet(checks.LoadOptions{UserDir: filepath.Join(data, "groma", "checks")})
	if err != nil || set.User != 1 {
		t.Fatalf("installed set not loadable: %+v, %v", set, err)
	}

	updateChecksRollback = true
	if err := runUpdateChecks(updateChecksCmd, nil); err == nil {
		t.Error("rollback with no previous set must fail")
	}
}

func TestUpdateChecksCommandRegistered(t *testing.T) {
	found := false
	for _, c := range rootCmd.Commands() {
		if c.Name() == "update-checks" {
			found = true
		}
	}
	if !found {
		t.Error("update-checks must be registered on the root command")
	}
}

func resetGromaUpdateFlags(t *testing.T) {
	t.Helper()
	oldVersion, oldKey := version, defaultUpdatePubKey
	defaultUpdatePubKey = "" // tests opt in to a key explicitly
	t.Cleanup(func() {
		updateAllowUnsig, defaultUpdatePubKey = false, oldKey
		updateChecksOnly, updateIntelOnly, updateDryRun, updateSelf = false, false, false, false
		updateRollback, updateForce, updatePre, updateYes = false, false, false, false
		updateURL, updateSHA256, updatePubKey = "", "", ""
		updateClient, updateExecutable, updateStdin, updateIntelNew, updateIsTTY = nil, "", nil, nil, nil
		autoUpdateClient, autoUpdateLog, autoUpdateNow = nil, nil, time.Now
		version = oldVersion
	})
	for _, env := range []string{"GROMA_CHECKS_URL", "GROMA_CHECKS_PUBKEY", "GROMA_UPDATE_URL", "GROMA_UPDATE_PUBKEY", "GROMA_AUTO_UPDATE", "GROMA_AUTO_UPDATE_INTERVAL"} {
		t.Setenv(env, "")
	}
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	// Intel client pointing at a dead loopback port: never the real network.
	cache := t.TempDir()
	updateIntelNew = func() *intel.Client {
		c := intel.NewClient(cache)
		c.KEVURL = "https://127.0.0.1:1/kev.json"
		c.EPSSURL = "https://127.0.0.1:1/epss"
		return c
	}
}

// releaseServer publishes a check bundle and release metadata over TLS and
// counts requests.
type releaseServer struct {
	srv   *httptest.Server
	files map[string][]byte
	hits  atomic.Int64
}

func newReleaseServer(t *testing.T) *releaseServer {
	t.Helper()
	rs := &releaseServer{files: map[string][]byte{}}
	rs.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.hits.Add(1)
		body, ok := rs.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(rs.srv.Close)
	return rs
}

func (rs *releaseServer) publishBundle(bundle []byte) {
	sum := sha256.Sum256(bundle)
	rs.files["/checks.tgz"] = bundle
	rs.files["/checks.tgz.sha256"] = []byte(hex.EncodeToString(sum[:]))
}

// signBundle publishes <bundle>.sig and returns the hex public key.
func (rs *releaseServer) signBundle(t *testing.T) string {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	rs.files["/checks.tgz.sig"] = ed25519.Sign(priv, rs.files["/checks.tgz"])
	return hex.EncodeToString(pub)
}

func (rs *releaseServer) publishRelease(t *testing.T, tag string, binary []byte, priv ed25519.PrivateKey) {
	t.Helper()
	name := selfupdate.AssetName(runtime.GOOS, runtime.GOARCH)
	sum := sha256.Sum256(binary)
	rs.files["/dl/"+name] = binary
	rs.files["/dl/"+name+".sha256"] = []byte(hex.EncodeToString(sum[:]))
	if priv != nil {
		rs.files["/dl/"+name+".sig"] = ed25519.Sign(priv, binary)
	}
	var assets []map[string]any
	for _, n := range []string{name, name + ".sha256", name + ".sig"} {
		assets = append(assets, map[string]any{"name": n, "browser_download_url": rs.srv.URL + "/dl/" + n})
	}
	raw, _ := json.Marshal(map[string]any{"tag_name": tag, "assets": assets})
	rs.files["/release"] = raw
}

func runUpdateCapture(t *testing.T) (string, error) {
	t.Helper()
	var out bytes.Buffer
	updateCmd.SetOut(&out)
	updateCmd.SetErr(&out)
	err := runUpdate(updateCmd, nil)
	return out.String(), err
}

func TestUpdateCommandReportsEveryItem(t *testing.T) {
	resetGromaUpdateFlags(t)
	rs := newReleaseServer(t)
	rs.publishBundle(testBundle(t))
	t.Setenv("GROMA_CHECKS_PUBKEY", rs.signBundle(t))
	rs.publishRelease(t, "v1.4.0", []byte("unused"), nil)
	t.Setenv("GROMA_CHECKS_URL", rs.srv.URL+"/checks.tgz")
	t.Setenv("GROMA_UPDATE_URL", rs.srv.URL+"/release")
	updateClient = rs.srv.Client()
	version = "1.2.0"

	out, err := runUpdateCapture(t)
	if err != nil {
		t.Fatalf("update must succeed with intel down (fail-open): %v\n%s", err, out)
	}
	for _, want := range []string{"checks", "updated", "intel-kev", "warning", "intel-epss", "nvd", "untouched", "groma", "1.2.0 → 1.4.0"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	// Second run: the same bundle is reported current, not reinstalled.
	out, err = runUpdateCapture(t)
	if err != nil || !strings.Contains(out, "up to date") {
		t.Fatalf("second run: %v\n%s", err, out)
	}
	dataDir, _ := checks.DataDir()
	if st := updater.LoadState(dataDir); st.LastChecksSuccess.IsZero() {
		t.Error("a manual update must record the success time for auto-update")
	}
}

func TestUpdateDryRunChangesNothing(t *testing.T) {
	resetGromaUpdateFlags(t)
	rs := newReleaseServer(t)
	rs.publishBundle(testBundle(t))
	t.Setenv("GROMA_CHECKS_URL", rs.srv.URL+"/checks.tgz")
	updateClient = rs.srv.Client()
	updateChecksOnly, updateDryRun = true, true

	out, err := runUpdateCapture(t)
	if err != nil || !strings.Contains(out, "available") {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	dataDir, _ := checks.DataDir()
	if _, err := os.Stat(filepath.Join(dataDir, "checks")); err == nil {
		t.Error("--check must not install anything")
	}
}

func TestUpdateFailureExitsNonZeroAndDefault404IsSkipped(t *testing.T) {
	resetGromaUpdateFlags(t)
	rs := newReleaseServer(t)
	updateClient = rs.srv.Client()
	updateChecksOnly = true

	// Explicit URL that 404s: a failure.
	updateURL = rs.srv.URL + "/checks.tgz"
	out, err := runUpdateCapture(t)
	if err == nil || ExitCode(err) != 1 || !strings.Contains(out, "FAILED") {
		t.Fatalf("explicit 404 must fail: %v\n%s", err, out)
	}

	// Corrupted bundle (digest mismatch): a failure.
	updateAllowUnsig = true
	rs.publishBundle(testBundle(t))
	rs.files["/checks.tgz"] = append([]byte{}, rs.files["/checks.tgz"]...)
	rs.files["/checks.tgz"][len(rs.files["/checks.tgz"])-1] ^= 0xff
	if out, err := runUpdateCapture(t); err == nil || !strings.Contains(out, "SHA-256 mismatch") {
		t.Fatalf("corrupt bundle must fail: %v\n%s", err, out)
	}
}

func TestUpdateFlagValidation(t *testing.T) {
	resetGromaUpdateFlags(t)
	updateChecksOnly, updateIntelOnly = true, true
	if err := runUpdate(updateCmd, nil); err == nil {
		t.Error("--checks-only with --intel-only must be refused")
	}
	updateChecksOnly, updateIntelOnly = false, false
	updateYes = true
	if err := runUpdate(updateCmd, nil); err == nil {
		t.Error("--yes without --self must be refused")
	}
}

func TestUpdateSelfRequiresKey(t *testing.T) {
	resetGromaUpdateFlags(t)
	updateSelf = true
	err := runUpdate(updateCmd, nil)
	if !errors.Is(err, selfupdate.ErrNoPublicKey) || !strings.Contains(err.Error(), "go install github.com/TyrusRC/groma/cmd/groma@latest") {
		t.Fatalf("--self without a key must refuse with the go install hint: %v", err)
	}
}

func TestUpdateSelfInstallsSignedReleaseAndRefusesDowngrade(t *testing.T) {
	resetGromaUpdateFlags(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	rs := newReleaseServer(t)
	magic := map[string]string{"windows": "MZ", "darwin": "\xcf\xfa\xed\xfe"}[runtime.GOOS]
	if magic == "" {
		magic = "\x7fELF"
	}
	newBinary := []byte(magic + " groma 1.3.0")
	rs.publishBundle(testBundle(t))
	rs.files["/checks.tgz.sig"] = ed25519.Sign(priv, rs.files["/checks.tgz"])
	t.Setenv("GROMA_CHECKS_PUBKEY", hex.EncodeToString(pub))
	rs.publishRelease(t, "v1.3.0", newBinary, priv)
	t.Setenv("GROMA_CHECKS_URL", rs.srv.URL+"/checks.tgz")
	t.Setenv("GROMA_UPDATE_URL", rs.srv.URL+"/release")
	t.Setenv("GROMA_UPDATE_PUBKEY", hex.EncodeToString(pub))
	updateClient = rs.srv.Client()
	exe := filepath.Join(t.TempDir(), "groma")
	if err := os.WriteFile(exe, []byte(magic+" old"), 0o755); err != nil {
		t.Fatal(err)
	}
	updateExecutable = exe
	updateSelf = true

	// Non-interactive without --yes: refused, binary untouched.
	updateIsTTY = func(*os.File) bool { return false }
	version = "1.2.0"
	if out, err := runUpdateCapture(t); err == nil || !strings.Contains(out, "--yes") {
		t.Fatalf("non-interactive --self without --yes must refuse: %v\n%s", err, out)
	}

	// Downgrade: refused without --force.
	updateYes = true
	version = "1.5.0"
	if out, err := runUpdateCapture(t); err != nil || !strings.Contains(out, "newer than the latest release") {
		t.Fatalf("downgrade must be declined: %v\n%s", err, out)
	}
	if got, _ := os.ReadFile(exe); string(got) != magic+" old" {
		t.Fatal("binary must be untouched so far")
	}

	version = "1.2.0"
	out, err := runUpdateCapture(t)
	if err != nil {
		t.Fatalf("self update: %v\n%s", err, out)
	}
	if got, _ := os.ReadFile(exe); string(got) != string(newBinary) {
		t.Errorf("binary not replaced: %q", got)
	}
	if got, _ := os.ReadFile(exe + ".old"); string(got) != magic+" old" {
		t.Errorf("previous binary not kept: %q", got)
	}
}

func TestVersionCommand(t *testing.T) {
	var out bytes.Buffer
	versionCmd.SetOut(&out)
	if err := versionCmd.RunE(versionCmd, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "groma version ") {
		t.Errorf("version output: %q", out.String())
	}
}

// --- automatic updates ------------------------------------------------------

func TestAutoUpdateDisabledReasons(t *testing.T) {
	resetGromaUpdateFlags(t)
	if r := autoUpdateDisabledReason(true, false); r != "" {
		t.Errorf("enabled by default, got %q", r)
	}
	if r := autoUpdateDisabledReason(false, false); r == "" {
		t.Error("--auto-update=false must disable")
	}
	if r := autoUpdateDisabledReason(true, true); r == "" {
		t.Error("offline must disable")
	}
	t.Setenv("GROMA_AUTO_UPDATE", "0")
	if r := autoUpdateDisabledReason(true, false); r == "" {
		t.Error("GROMA_AUTO_UPDATE=0 must disable")
	}
}

func TestAutoUpdateInterval(t *testing.T) {
	resetGromaUpdateFlags(t)
	var log bytes.Buffer
	autoUpdateLog = &log
	cases := map[string]time.Duration{"": 24 * time.Hour, "6h": 6 * time.Hour, "5m": time.Hour, "junk": 24 * time.Hour}
	for raw, want := range cases {
		t.Setenv("GROMA_AUTO_UPDATE_INTERVAL", raw)
		if got := autoUpdateInterval(); got != want {
			t.Errorf("%q: got %s, want %s", raw, got, want)
		}
	}
	if !strings.Contains(log.String(), "junk") {
		t.Error("an invalid interval must be reported")
	}
}

func TestAutoUpdateInstallsThenWaitsForInterval(t *testing.T) {
	resetGromaUpdateFlags(t)
	rs := newReleaseServer(t)
	rs.publishBundle(testBundle(t))
	t.Setenv("GROMA_CHECKS_PUBKEY", rs.signBundle(t))
	t.Setenv("GROMA_CHECKS_URL", rs.srv.URL+"/checks.tgz")
	autoUpdateClient = rs.srv.Client()
	var log bytes.Buffer
	autoUpdateLog = &log
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	autoUpdateNow = func() time.Time { return now }
	dataDir, _ := checks.DataDir()

	o := autoUpdate(context.Background(), dataDir)
	if !o.Ran || !strings.Contains(o.Checks, "installed bundle") {
		t.Fatalf("first run must install: %+v", o)
	}
	set, err := checks.LoadCheckSet(checks.LoadOptions{UserDir: filepath.Join(dataDir, "checks")})
	if err != nil || set.User != 1 {
		t.Fatalf("installed set: %+v, %v", set, err)
	}

	hits := rs.hits.Load()
	now = now.Add(2 * time.Hour)
	if o := autoUpdate(context.Background(), dataDir); o.Ran || rs.hits.Load() != hits {
		t.Fatalf("within the interval no request may be made: %+v", o)
	}
	now = now.Add(23 * time.Hour)
	if o := autoUpdate(context.Background(), dataDir); !o.Ran || !strings.Contains(o.Checks, "up to date") {
		t.Fatalf("after the interval: %+v", o)
	}
	if log.Len() != 0 {
		t.Errorf("a successful auto-update must be silent without -v, got %q", log.String())
	}
	info, err := os.Stat(filepath.Join(dataDir, updater.StateFileName))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("state file: %v, %v", info, err)
	}
}

func TestAutoUpdateFailOpenAndBackoff(t *testing.T) {
	resetGromaUpdateFlags(t)
	rs := newReleaseServer(t)
	rs.publishBundle(testBundle(t))
	t.Setenv("GROMA_CHECKS_PUBKEY", rs.signBundle(t))
	rs.files["/checks.tgz.sha256"] = []byte(strings.Repeat("0", 64)) // digest mismatch
	t.Setenv("GROMA_CHECKS_URL", rs.srv.URL+"/checks.tgz")
	autoUpdateClient = rs.srv.Client()
	var log bytes.Buffer
	autoUpdateLog = &log
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	autoUpdateNow = func() time.Time { return now }
	dataDir, _ := checks.DataDir()

	o := autoUpdate(context.Background(), dataDir)
	if !strings.HasPrefix(o.Checks, "failed") || strings.Count(log.String(), "\n") != 1 {
		t.Fatalf("failure must be one warning line: %+v %q", o, log.String())
	}
	if _, err := os.Stat(filepath.Join(dataDir, "checks")); err == nil {
		t.Error("a failed verification must install nothing")
	}
	hits := rs.hits.Load()
	now = now.Add(10 * time.Minute)
	if o := autoUpdate(context.Background(), dataDir); o.Ran || rs.hits.Load() != hits {
		t.Fatalf("a failed attempt must back off: %+v", o)
	}
}

func TestAutoUpdateSignedRequiresSignature(t *testing.T) {
	resetGromaUpdateFlags(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	rs := newReleaseServer(t)
	rs.publishBundle(testBundle(t)) // no .sig published
	t.Setenv("GROMA_CHECKS_URL", rs.srv.URL+"/checks.tgz")
	t.Setenv("GROMA_CHECKS_PUBKEY", hex.EncodeToString(pub))
	autoUpdateClient = rs.srv.Client()
	var log bytes.Buffer
	autoUpdateLog = &log
	dataDir, _ := checks.DataDir()

	if o := autoUpdate(context.Background(), dataDir); !strings.HasPrefix(o.Checks, "failed") {
		t.Fatalf("missing signature must fail: %+v", o)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "checks")); err == nil {
		t.Error("an unsigned bundle must not be installed when a key is configured")
	}

	t.Setenv("GROMA_CHECKS_PUBKEY", "not-a-key")
	log.Reset()
	autoUpdateNow = func() time.Time { return time.Now().Add(48 * time.Hour) }
	if o := autoUpdate(context.Background(), dataDir); !strings.Contains(o.Checks, "invalid") || log.Len() == 0 {
		t.Fatalf("an invalid key must skip with a warning: %+v %q", o, log.String())
	}
}

func TestAutoUpdate404IsSilentAndVersionNoticeOncePerDay(t *testing.T) {
	resetGromaUpdateFlags(t)
	rs := newReleaseServer(t)
	rs.publishRelease(t, "v2.0.0", []byte("x"), nil)
	pub, _, _ := ed25519.GenerateKey(nil)
	t.Setenv("GROMA_CHECKS_PUBKEY", hex.EncodeToString(pub))
	t.Setenv("GROMA_CHECKS_URL", rs.srv.URL+"/checks.tgz") // not published
	t.Setenv("GROMA_UPDATE_URL", rs.srv.URL+"/release")
	autoUpdateClient = rs.srv.Client()
	version = "1.0.0"
	var log bytes.Buffer
	autoUpdateLog = &log
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	autoUpdateNow = func() time.Time { return now }
	dataDir, _ := checks.DataDir()

	o := autoUpdate(context.Background(), dataDir)
	if !strings.Contains(o.Checks, "404") || !strings.Contains(o.Version, "2.0.0") {
		t.Fatalf("outcome: %+v", o)
	}
	if got := log.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "groma 2.0.0 available") || !strings.Contains(got, "groma update --self") {
		t.Fatalf("want exactly the version notice, got %q", got)
	}
	log.Reset()
	now = now.Add(2 * time.Hour)
	if o := autoUpdate(context.Background(), dataDir); o.Ran || log.Len() != 0 {
		t.Fatalf("notice at most once a day; 404 counts as success: %+v %q", o, log.String())
	}
}

func TestScanFlagsForUpdates(t *testing.T) {
	f := scanCmd.Flags().Lookup("offline")
	if f == nil || f.Hidden {
		t.Fatal("--offline must be a visible scan flag")
	}
	a := scanCmd.Flags().Lookup("auto-update")
	if a == nil || !a.Hidden || a.DefValue != "true" {
		t.Fatal("--auto-update must be hidden and default to true")
	}
	oldOffline, oldNVD, oldIntelOffline := scanOffline, scanNVD, scanIntelOffline
	t.Cleanup(func() { scanOffline, scanNVD, scanIntelOffline = oldOffline, oldNVD, oldIntelOffline })
	scanOffline, scanNVD, scanIntelOffline = true, true, false
	applyOfflineMode()
	if scanNVD || !scanIntelOffline {
		t.Error("--offline must turn NVD off and intel to cache-only")
	}
}

// --- signing is mandatory (fail-closed) --------------------------------------

func TestUpdateRefusesUnsignedBundleWithoutKey(t *testing.T) {
	resetGromaUpdateFlags(t)
	rs := newReleaseServer(t)
	rs.publishBundle(testBundle(t))
	t.Setenv("GROMA_CHECKS_URL", rs.srv.URL+"/checks.tgz")
	updateClient = rs.srv.Client()
	updateChecksOnly = true

	out, err := runUpdateCapture(t)
	if err == nil || !strings.Contains(out, "unsigned") {
		t.Fatalf("no key must refuse the bundle: %v\n%s", err, out)
	}
	dataDir, _ := checks.DataDir()
	if _, err := os.Stat(filepath.Join(dataDir, "checks")); err == nil {
		t.Fatal("nothing may be installed without a signature")
	}
	updateAllowUnsig = true
	if out, err := runUpdateCapture(t); err != nil {
		t.Fatalf("--allow-unsigned is the explicit opt-out: %v\n%s", err, out)
	}
}

func TestAutoUpdateRefusesUnsignedWithClearMessage(t *testing.T) {
	resetGromaUpdateFlags(t)
	rs := newReleaseServer(t)
	rs.publishBundle(testBundle(t))
	t.Setenv("GROMA_CHECKS_URL", rs.srv.URL+"/checks.tgz")
	autoUpdateClient = rs.srv.Client()
	var log bytes.Buffer
	autoUpdateLog = &log
	dataDir, _ := checks.DataDir()

	o := autoUpdate(context.Background(), dataDir)
	if !strings.Contains(o.Checks, "no signing key") || !strings.Contains(log.String(), "unsigned bundles are refused") {
		t.Fatalf("outcome %+v, log %q", o, log.String())
	}
	if _, err := os.Stat(filepath.Join(dataDir, "checks")); err == nil {
		t.Fatal("auto-update must never install an unsigned bundle")
	}
}

func TestEmbeddedDefaultKeyIsUsedAndOverridable(t *testing.T) {
	resetGromaUpdateFlags(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	other, _, _ := ed25519.GenerateKey(nil)
	defaultUpdatePubKey = hex.EncodeToString(pub)
	for name, resolve := range map[string]func(string) (ed25519.PublicKey, error){"checks": checksPublicKey, "binary": binaryPublicKey} {
		if k, err := resolve(""); err != nil || !k.Equal(pub) {
			t.Errorf("%s: embedded key not used: %v", name, err)
		}
		if k, err := resolve(hex.EncodeToString(other)); err != nil || !k.Equal(other) {
			t.Errorf("%s: --pubkey must override: %v", name, err)
		}
	}
	defaultUpdatePubKey = "garbage"
	if _, err := checksPublicKey(""); err == nil {
		t.Error("a malformed embedded key must be an error, not unsigned")
	}
}

func TestUpdateSelfDryRunNeedsNoKey(t *testing.T) {
	resetGromaUpdateFlags(t)
	rs := newReleaseServer(t)
	rs.publishRelease(t, "v1.4.0", []byte("x"), nil)
	t.Setenv("GROMA_UPDATE_URL", rs.srv.URL+"/release")
	t.Setenv("GROMA_CHECKS_URL", rs.srv.URL+"/checks.tgz")
	updateClient = rs.srv.Client()
	updateSelf, updateDryRun = true, true
	version = "1.2.0"

	out, err := runUpdateCapture(t)
	if errors.Is(err, selfupdate.ErrNoPublicKey) {
		t.Fatalf("--self --check is a dry run and must not demand a key: %v", err)
	}
	if !strings.Contains(out, "would replace 1.2.0 with 1.4.0") || !strings.Contains(out, "signing key is required") {
		t.Fatalf("dry run report:\n%s", out)
	}
}

func TestUpdateChecksRollbackRejectsURLAndHonoursKey(t *testing.T) {
	resetUpdateFlags(t)
	resetGromaUpdateFlags(t)
	updateChecksRollback = true
	updateChecksURL = "https://example.invalid/b.tgz"
	if err := runUpdateChecks(updateChecksCmd, nil); err == nil || !strings.Contains(err.Error(), "--url") {
		t.Fatalf("--rollback --url must be refused: %v", err)
	}
	updateChecksURL = ""

	// Two unsigned installs, then a rollback with a key: the previous set
	// was never verified against it, so it is refused.
	rs := newReleaseServer(t)
	rs.publishBundle(testBundle(t))
	updateChecksClient = rs.srv.Client()
	updateChecksRollback, updateChecksAllowUnsigned = false, true
	updateChecksURL = rs.srv.URL + "/checks.tgz"
	for i := 0; i < 2; i++ {
		if err := runUpdateChecks(updateChecksCmd, nil); err != nil {
			t.Fatal(err)
		}
	}
	updateChecksURL, updateChecksAllowUnsigned, updateChecksRollback = "", false, true
	pub, _, _ := ed25519.GenerateKey(nil)
	updateChecksPubKey = hex.EncodeToString(pub)
	if err := runUpdateChecks(updateChecksCmd, nil); err == nil || !strings.Contains(err.Error(), "not verified") {
		t.Fatalf("rollback must honour --pubkey: %v", err)
	}

	// groma update --rollback honours --pubkey and accepts --checks-only.
	updatePubKey, updateRollback, updateChecksOnly = hex.EncodeToString(pub), true, true
	if err := runUpdate(updateCmd, nil); err == nil || !strings.Contains(err.Error(), "not verified") {
		t.Fatalf("update --rollback must honour --pubkey: %v", err)
	}
	updatePubKey = ""
	if err := runUpdate(updateCmd, nil); !errors.Is(err, updater.ErrUnsigned) {
		t.Fatalf("rollback without any key must fail closed: %v", err)
	}
	updateAllowUnsig = true
	if err := runUpdate(updateCmd, nil); err != nil {
		t.Fatalf("--allow-unsigned rollback: %v", err)
	}
}

func TestBundleIsOlder(t *testing.T) {
	if older, ok := bundleIsOlder("1.2.0", "1.3.0"); !ok || !older {
		t.Error("1.2.0 < 1.3.0")
	}
	if older, ok := bundleIsOlder("1.3.0", "1.3.0"); !ok || older {
		t.Error("equal is not older")
	}
	if _, ok := bundleIsOlder("sha256-abcdef012345", "1.3.0"); ok {
		t.Error("a digest-prefix version is not comparable")
	}
}

func TestBuiltInReleaseKeyIsAValidEd25519PublicKey(t *testing.T) {
	if _, err := updater.ParsePublicKey(defaultUpdatePubKey); err != nil {
		t.Fatalf("the key built into the source must parse: %v", err)
	}
}
