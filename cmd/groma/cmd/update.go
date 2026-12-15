package cmd

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/intel"
	"github.com/TyrusRC/groma/internal/selfupdate"
	"github.com/TyrusRC/groma/internal/updater"
)

// defaultUpdatePubKey is the release ed25519 public key (base64). It is a
// public value, so it lives in the source: a `go install` build, which gets
// no -ldflags, verifies releases exactly like a release binary does. A fork
// that signs with its own key overrides it at build time:
//
//	-ldflags "-X github.com/TyrusRC/groma/cmd/groma/cmd.defaultUpdatePubKey=<key>"
//
// It verifies both release binaries and check bundles; --pubkey,
// GROMA_CHECKS_PUBKEY and GROMA_UPDATE_PUBKEY take precedence.
var defaultUpdatePubKey = "gsc3abC5rvg/B6rV32LCrvSUkH5bU+94nJZv+a6hRCI="

var (
	updateChecksURL           string
	updateChecksSHA256        string
	updateChecksPubKey        string
	updateChecksRollback      bool
	updateChecksAllowUnsigned bool
	updateChecksForce         bool

	// updateChecksClient is overridden in tests; nil uses the updater's default.
	updateChecksClient *http.Client
)

var updateChecksCmd = &cobra.Command{
	Use:   "update-checks",
	Short: "Download, verify and install the latest check bundle (see also: groma update)",
	Long: `update-checks downloads a check bundle (.tar.gz or .zip) over HTTPS,
verifies its SHA-256 (--sha256, or the sibling <url>.sha256 file) and its
ed25519 signature (<url>.sig) against the release key (embedded in release
builds, or --pubkey / GROMA_CHECKS_PUBKEY), validates every
YAML check with the strict loader, and installs it atomically into
$XDG_DATA_HOME/groma/checks (default ~/.local/share/groma/checks). The
previous set is kept; --rollback restores it. Without any signing key the
update is refused (fail-closed). A bundle older than the installed one is
refused unless --force.

The scan loads the bundled checks, then this directory (same ID overrides),
then --checks. ` + "`groma update`" + ` does the same and also refreshes the
exploit-intel caches and checks for a newer groma release.

Environment:
  GROMA_CHECKS_URL     bundle URL (overridden by --url)
  GROMA_CHECKS_PUBKEY  ed25519 public key, hex or base64 (overridden by --pubkey)`,
	Args: cobra.NoArgs,
	RunE: runUpdateChecks,
}

func init() {
	f := updateChecksCmd.Flags()
	f.StringVar(&updateChecksURL, "url", "", "bundle URL (https only; default $GROMA_CHECKS_URL or the latest release bundle)")
	f.StringVar(&updateChecksSHA256, "sha256", "", "expected SHA-256 of the bundle (default: read <url>.sha256)")
	f.StringVar(&updateChecksPubKey, "pubkey", "", "ed25519 public key (hex/base64); requires a valid <url>.sig")
	f.BoolVar(&updateChecksRollback, "rollback", false, "restore the previously installed check set")
	f.BoolVar(&updateChecksForce, "force", false, "allow installing a bundle older than the installed one")
	f.BoolVar(&updateChecksAllowUnsigned, "allow-unsigned", false, "install or roll back to a check bundle without signature verification (unsafe)")
	_ = f.MarkHidden("allow-unsigned")
	rootCmd.AddCommand(updateChecksCmd)
}

func runUpdateChecks(cmd *cobra.Command, _ []string) error {
	dataDir, err := checks.DataDir()
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	pub, err := checksPublicKey(updateChecksPubKey)
	if err != nil {
		return err
	}
	if updateChecksRollback {
		if updateChecksURL != "" || updateChecksSHA256 != "" || updateChecksForce {
			return fmt.Errorf("--rollback restores the previous check set and takes no --url, --sha256 or --force")
		}
		return rollbackChecks(out, dataDir, pub, updateChecksAllowUnsigned)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	res, err := updater.Update(ctx, updater.Options{
		URL:            updater.ResolveURL(updateChecksURL),
		SHA256:         updateChecksSHA256,
		PublicKey:      pub,
		AllowUnsigned:  updateChecksAllowUnsigned,
		IsOlder:        bundleIsOlder,
		AllowDowngrade: updateChecksForce,
		DataDir:        dataDir,
		Client:         updateChecksClient,
	})
	if err != nil {
		return fmt.Errorf("update-checks: %w", err)
	}
	recordChecksSuccess(dataDir, time.Now())
	fmt.Fprintf(out, "groma: installed check bundle %s (%d checks, sha256 %s, %s) into %s\n",
		res.Manifest.Version, res.Manifest.Count, res.Manifest.SHA256, signedLabel(pub), res.Dir)
	return nil
}

func rollbackChecks(out io.Writer, dataDir string, pub ed25519.PublicKey, allowUnsigned bool) error {
	m, err := updater.Rollback(dataDir, pub, allowUnsigned)
	if err != nil {
		return fmt.Errorf("rollback: %w", err)
	}
	if m != nil {
		fmt.Fprintf(out, "groma: rolled back to check bundle %s (%d checks)\n", m.Version, m.Count)
	} else {
		fmt.Fprintln(out, "groma: rolled back to the previous check set")
	}
	return nil
}

// checksPublicKey resolves the check-bundle signing key: flag, then
// GROMA_CHECKS_PUBKEY, then the key embedded at build time.
func checksPublicKey(flagValue string) (ed25519.PublicKey, error) {
	return resolvePublicKey(flagValue, updater.EnvPubKey)
}

// binaryPublicKey resolves the release-binary signing key: flag, then
// GROMA_UPDATE_PUBKEY, then the key embedded at build time.
func binaryPublicKey(flagValue string) (ed25519.PublicKey, error) {
	return resolvePublicKey(flagValue, selfupdate.EnvPubKey)
}

func resolvePublicKey(flagValue, env string) (ed25519.PublicKey, error) {
	switch {
	case flagValue != "":
		return updater.ParsePublicKey(flagValue)
	case os.Getenv(env) != "":
		return updater.ParsePublicKey(os.Getenv(env))
	}
	key, err := updater.ParsePublicKey(defaultUpdatePubKey)
	if err != nil {
		return nil, fmt.Errorf("embedded release key: %w", err)
	}
	return key, nil
}

// bundleIsOlder compares check-bundle versions (the signed VERSION file).
// Versions that are not semver (e.g. a digest prefix) are not comparable.
func bundleIsOlder(candidate, installed string) (older, comparable bool) {
	c, err1 := selfupdate.ParseVersion(candidate)
	i, err2 := selfupdate.ParseVersion(installed)
	if err1 != nil || err2 != nil {
		return false, false
	}
	return selfupdate.Compare(c, i) < 0, true
}

func signedLabel(pub ed25519.PublicKey) string {
	if len(pub) > 0 {
		return "signature verified"
	}
	return "unsigned"
}

// recordChecksSuccess notes a successful check-bundle update so the next
// scan's automatic update waits a full interval. Best-effort.
func recordChecksSuccess(dataDir string, now time.Time) {
	st := updater.LoadState(dataDir)
	st.LastChecksSuccess, st.LastChecksAttempt = now, now
	_ = updater.SaveState(dataDir, st)
}

// ---------------------------------------------------------------------------
// groma update

var (
	updateChecksOnly bool
	updateIntelOnly  bool
	updateDryRun     bool
	updateSelf       bool
	updateRollback   bool
	updateForce      bool
	updatePre        bool
	updateYes        bool
	updateURL        string
	updateSHA256     string
	updatePubKey     string
	updateAllowUnsig bool

	// Test hooks.
	updateClient     *http.Client         // nil = default clients
	updateExecutable string               // "" = the running binary
	updateStdin      io.Reader            // nil = os.Stdin
	updateIntelNew   func() *intel.Client // nil = newIntelClient
	updateIsTTY      func(*os.File) bool  // nil = isTerminal
)

// updateBudget bounds the whole `groma update` run.
const updateBudget = 10 * time.Minute

// maxEPSSRefresh bounds how many cached EPSS scores one update re-fetches.
const maxEPSSRefresh = 5000

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Update the check bundle and intel caches, and check for a new groma release",
	Long: `update refreshes everything groma can update, and prints one status line
per item:

  checks   the check bundle (as update-checks: HTTPS, SHA-256, mandatory
           ed25519 signature, strict validation, no downgrade without
           --force, atomic install, previous set kept for --rollback)
  intel    the CISA KEV catalog and cached FIRST EPSS scores (fail-open:
           a failure is a warning and the old cache is kept)
  nvd      the NVD cache is left alone (it is per-CVE and refreshed by scans)
  groma    the latest release is compared with this binary; --self installs
           it, which REQUIRES an ed25519 signing key (embedded in release
           builds, or --pubkey / GROMA_UPDATE_PUBKEY). A SHA-256 published next to the binary comes
           from the same origin, so it is not proof of authenticity; without
           a key, update with: ` + selfupdate.GoInstallHint + `

Scans also update the check bundle automatically (at most once per
GROMA_AUTO_UPDATE_INTERVAL, default 24h); disable with GROMA_AUTO_UPDATE=0 or
groma scan --offline. The binary is never replaced automatically.

Exit status: 0 when everything is up to date or was updated, 1 on failure.

Environment:
  GROMA_CHECKS_URL      check bundle URL (overridden by --url)
  GROMA_CHECKS_PUBKEY   check bundle signing key (overridden by --pubkey)
  GROMA_UPDATE_URL      release metadata URL (default: GitHub releases API)
  GROMA_UPDATE_PUBKEY   release binary signing key (overridden by --pubkey)`,
	Args: cobra.NoArgs,
	RunE: runUpdate,
}

func init() {
	f := updateCmd.Flags()
	f.BoolVar(&updateChecksOnly, "checks-only", false, "update only the check bundle")
	f.BoolVar(&updateIntelOnly, "intel-only", false, "refresh only the KEV/EPSS intel caches")
	f.BoolVar(&updateDryRun, "check", false, "dry run: report what would change, change nothing")
	f.BoolVar(&updateSelf, "self", false, "also replace this groma binary with the latest signed release (needs --pubkey or GROMA_UPDATE_PUBKEY)")
	f.BoolVar(&updateRollback, "rollback", false, "restore the previously installed check set")
	f.BoolVar(&updateForce, "force", false, "allow a check-bundle downgrade; with --self also a binary downgrade, a reinstall, or replacing a development build")
	f.BoolVar(&updatePre, "pre", false, "consider prerelease versions")
	f.BoolVar(&updateYes, "yes", false, "with --self: do not ask for confirmation")
	f.StringVar(&updateURL, "url", "", "check bundle URL (https only; default $GROMA_CHECKS_URL or the latest release bundle)")
	f.StringVar(&updateSHA256, "sha256", "", "expected SHA-256 of the check bundle (default: read <url>.sha256)")
	f.StringVar(&updatePubKey, "pubkey", "", "ed25519 public key (hex/base64) for the check bundle and the release binary; makes signatures mandatory")
	f.BoolVar(&updateAllowUnsig, "allow-unsigned", false, "install or roll back to a check bundle without signature verification (unsafe)")
	_ = f.MarkHidden("pre")
	_ = f.MarkHidden("allow-unsigned")
	rootCmd.AddCommand(updateCmd)
}

// updateItem is one line of the status report.
type updateItem struct {
	Name   string
	State  string // see the state* constants
	Detail string
}

const (
	stateUpdated   = "updated"
	stateCurrent   = "up to date"
	stateAvailable = "available"
	stateSkipped   = "skipped"
	stateWarning   = "warning"
	stateFailed    = "FAILED"
)

func runUpdate(cmd *cobra.Command, _ []string) error {
	if err := validateUpdateFlags(); err != nil {
		return err
	}
	dataDir, err := checks.DataDir()
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	checksKey, err := checksPublicKey(updatePubKey)
	if err != nil {
		return err
	}
	if updateRollback {
		return rollbackChecks(out, dataDir, checksKey, updateAllowUnsig)
	}
	var binKey ed25519.PublicKey
	if updateSelf {
		binKey, err = binaryPublicKey(updatePubKey)
		if err != nil {
			return err
		}
		// A dry run changes nothing, so it does not need the key.
		if len(binKey) == 0 && !updateDryRun {
			return selfupdate.ErrNoPublicKey
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, updateBudget)
	defer cancel()

	var items []updateItem
	all := !updateChecksOnly && !updateIntelOnly
	if !updateIntelOnly {
		items = append(items, updateChecksItem(ctx, dataDir, checksKey))
	}
	if !updateChecksOnly {
		items = append(items, updateIntelItems(ctx)...)
	}
	if all {
		items = append(items, updateItem{Name: "nvd", State: stateSkipped, Detail: "cache untouched (per-CVE, refreshed by scans)"})
		items = append(items, updateBinaryItem(ctx, cmd, binKey))
	}

	writeUpdateReport(out, items)
	failed := 0
	for _, it := range items {
		if it.State == stateFailed {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("update: %d item(s) failed", failed)
	}
	return nil
}

func validateUpdateFlags() error {
	if updateChecksOnly && updateIntelOnly {
		return fmt.Errorf("--checks-only and --intel-only are mutually exclusive")
	}
	if updateSelf && (updateChecksOnly || updateIntelOnly) {
		return fmt.Errorf("--self cannot be combined with --checks-only or --intel-only")
	}
	if updateRollback && (updateSelf || updateDryRun || updateIntelOnly || updateForce || updateYes || updateURL != "" || updateSHA256 != "") {
		return fmt.Errorf("--rollback restores the previous check set and takes no other update flag")
	}
	if updateIntelOnly && (updateURL != "" || updateSHA256 != "") {
		return fmt.Errorf("--url/--sha256 apply to the check bundle; drop --intel-only")
	}
	if updateYes && !updateSelf {
		return fmt.Errorf("--yes only applies to --self")
	}
	if updateForce && updateIntelOnly {
		return fmt.Errorf("--force applies to the check bundle and --self; drop --intel-only")
	}
	if updateAllowUnsig && updateIntelOnly {
		return fmt.Errorf("--allow-unsigned applies to the check bundle; drop --intel-only")
	}
	return nil
}

func writeUpdateReport(out io.Writer, items []updateItem) {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for _, it := range items {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", it.Name, it.State, it.Detail)
	}
	_ = tw.Flush()
}

// bundleURLExplicit reports whether the operator chose the bundle URL; a
// 404 at the default URL only means no bundle has been published yet.
func bundleURLExplicit() bool {
	return updateURL != "" || os.Getenv(updater.EnvURL) != ""
}

func updateChecksItem(ctx context.Context, dataDir string, pub ed25519.PublicKey) updateItem {
	item := updateItem{Name: "checks"}
	opts := updater.Options{
		URL:            updater.ResolveURL(updateURL),
		SHA256:         updateSHA256,
		PublicKey:      pub,
		AllowUnsigned:  updateAllowUnsig,
		IsOlder:        bundleIsOlder,
		AllowDowngrade: updateForce,
		DataDir:        dataDir,
		Client:         updateClient,
		SkipIfCurrent:  true,
	}
	notPublished := func(err error) bool {
		if errors.Is(err, updater.ErrNotFound) && !bundleURLExplicit() {
			item.State, item.Detail = stateSkipped, "no check bundle is published for the latest release yet"
			return true
		}
		return false
	}

	if updateDryRun {
		st, err := updater.Check(ctx, opts)
		if err != nil {
			if !notPublished(err) {
				item.State, item.Detail = stateFailed, err.Error()
			}
			return item
		}
		installed := "none installed"
		if st.Installed != nil {
			installed = "installed " + st.Installed.Version
		}
		if st.UpToDate {
			item.State, item.Detail = stateCurrent, installed
		} else {
			item.State, item.Detail = stateAvailable, fmt.Sprintf("%s; published sha256 %s", installed, shortDigest(st.Latest))
		}
		return item
	}

	res, err := updater.Update(ctx, opts)
	if err != nil {
		if !notPublished(err) {
			item.State, item.Detail = stateFailed, err.Error()
		}
		return item
	}
	recordChecksSuccess(dataDir, time.Now())
	item.State = stateUpdated
	if res.Unchanged {
		item.State = stateCurrent
	}
	item.Detail = fmt.Sprintf("bundle %s (%d checks, sha256 %s, %s)",
		res.Manifest.Version, res.Manifest.Count, shortDigest(res.Manifest.SHA256), signedLabel(pub))
	return item
}

func shortDigest(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

func intelClientForUpdate() *intel.Client {
	if updateIntelNew != nil {
		return updateIntelNew()
	}
	c := newIntelClient()
	c.Offline = false
	return c
}

func updateIntelItems(ctx context.Context) []updateItem {
	c := intelClientForUpdate()
	if updateDryRun {
		return []updateItem{
			intelCacheAge("intel-kev", c, "kev.json", c.KEVTTL),
			intelCacheAge("intel-epss", c, "epss.json", c.EPSSTTL),
		}
	}

	kev := updateItem{Name: "intel-kev"}
	// A TTL of 1ns makes every cached entry stale, forcing a fetch; on
	// failure the client keeps serving the old cache.
	c.KEVTTL, c.EPSSTTL = time.Nanosecond, time.Nanosecond
	entries, _, err := c.KEV(ctx)
	switch {
	case err != nil && entries != nil:
		kev.State, kev.Detail = stateWarning, fmt.Sprintf("refresh failed, keeping the cached catalog (%d entries): %v", len(entries), err)
	case err != nil:
		kev.State, kev.Detail = stateWarning, fmt.Sprintf("refresh failed, no cached catalog: %v", err)
	default:
		kev.State, kev.Detail = stateUpdated, fmt.Sprintf("%d known exploited CVEs", len(entries))
	}

	epss := updateItem{Name: "intel-epss"}
	ids := cachedEPSSIDs(c.CacheDir)
	if len(ids) == 0 {
		epss.State, epss.Detail = stateSkipped, "no cached scores (fetched per CVE during scans)"
		return []updateItem{kev, epss}
	}
	scores, err := c.EPSS(ctx, ids)
	if err != nil {
		epss.State, epss.Detail = stateWarning, fmt.Sprintf("refresh incomplete, stale scores kept: %v", err)
	} else {
		epss.State, epss.Detail = stateUpdated, fmt.Sprintf("%d cached CVE(s) re-scored (%d with a score)", len(ids), len(scores))
	}
	return []updateItem{kev, epss}
}

// cachedEPSSIDs lists the CVE ids in the EPSS cache, so `update` re-scores
// exactly what scans have looked up before. Only the keys are read; the
// intel package validates everything it fetches.
func cachedEPSSIDs(cacheDir string) []string {
	if cacheDir == "" {
		return nil
	}
	f, err := os.Open(filepath.Join(cacheDir, "epss.json"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var cache struct {
		Entries map[string]json.RawMessage `json:"entries"`
	}
	if err := json.NewDecoder(io.LimitReader(f, 64<<20)).Decode(&cache); err != nil {
		return nil
	}
	ids := make([]string, 0, len(cache.Entries))
	for id := range cache.Entries {
		if intel.IsCVE(id) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > maxEPSSRefresh {
		ids = ids[:maxEPSSRefresh]
	}
	return ids
}

func intelCacheAge(name string, c *intel.Client, file string, ttl time.Duration) updateItem {
	item := updateItem{Name: name}
	if c.CacheDir == "" {
		item.State, item.Detail = stateAvailable, "no cache directory; would fetch"
		return item
	}
	info, err := os.Stat(filepath.Join(c.CacheDir, file))
	if err != nil {
		item.State, item.Detail = stateAvailable, "no cache yet; would fetch"
		return item
	}
	age := time.Since(info.ModTime()).Round(time.Minute)
	if age >= ttl {
		item.State, item.Detail = stateAvailable, fmt.Sprintf("cache is %s old; would refresh", age)
	} else {
		item.State, item.Detail = stateCurrent, fmt.Sprintf("cache is %s old (TTL %s); would refresh anyway", age, ttl)
	}
	return item
}

func updateBinaryItem(ctx context.Context, cmd *cobra.Command, pub ed25519.PublicKey) updateItem {
	item := updateItem{Name: "groma"}
	current := currentVersion()
	fail := func(detail string) updateItem {
		item.State, item.Detail = stateWarning, detail
		if updateSelf {
			item.State = stateFailed
		}
		return item
	}

	rel, err := selfupdate.Latest(ctx, updateClient, selfupdate.ResolveURL("", updatePre), updatePre)
	if err != nil {
		if errors.Is(err, selfupdate.ErrNotFound) && !updateSelf {
			item.State, item.Detail = stateSkipped, fmt.Sprintf("%s; no release published", current)
			return item
		}
		return fail(fmt.Sprintf("%s; release check failed: %v", current, err))
	}
	latest := rel.Version.String()

	cur, curErr := selfupdate.ParseVersion(current)
	cmp := 1 // a development build is treated as older than any release
	if curErr == nil {
		cmp = selfupdate.Compare(rel.Version, cur)
	}
	if !updateSelf {
		switch {
		case curErr != nil:
			item.State, item.Detail = stateAvailable, fmt.Sprintf("development build %s; latest release %s", current, latest)
		case cmp > 0:
			item.State, item.Detail = stateAvailable, fmt.Sprintf("%s → %s; run `groma update --self` or: %s", current, latest, selfupdate.GoInstallHint)
		default:
			item.State, item.Detail = stateCurrent, fmt.Sprintf("%s (latest %s)", current, latest)
		}
		return item
	}

	switch {
	case curErr != nil && !updateForce:
		return fail(fmt.Sprintf("running development build %s, version unknown; pass --force to replace it with %s", current, latest))
	case cmp == 0 && !updateForce:
		item.State, item.Detail = stateCurrent, current
		return item
	case cmp < 0 && !updateForce:
		item.State, item.Detail = stateCurrent, fmt.Sprintf("%s is newer than the latest release %s (pass --force to downgrade)", current, latest)
		return item
	}
	if updateDryRun {
		item.State, item.Detail = stateAvailable, fmt.Sprintf("would replace %s with %s (%s)", current, latest, selfupdate.AssetName(runtime.GOOS, runtime.GOARCH))
		if len(pub) == 0 {
			item.Detail += "; a signing key is required to install (--pubkey or " + selfupdate.EnvPubKey + ")"
		}
		return item
	}
	if !confirmSelfUpdate(cmd, current, latest) {
		return fail("not confirmed (pass --yes to update non-interactively)")
	}
	var curPtr *selfupdate.Version
	if curErr == nil {
		curPtr = &cur
	}
	res, err := selfupdate.Apply(ctx, selfupdate.ApplyOptions{
		Release:        rel,
		PublicKey:      pub,
		Executable:     updateExecutable,
		Client:         updateClient,
		Current:        curPtr,
		AllowDowngrade: updateForce,
	})
	if err != nil {
		return fail(err.Error())
	}
	item.State, item.Detail = stateUpdated, fmt.Sprintf("%s → %s at %s (signature verified; previous binary kept as %s)", current, latest, res.Path, res.Backup)
	return item
}

// confirmSelfUpdate asks before replacing the binary. Without a terminal
// on stdin it requires --yes rather than guessing.
func confirmSelfUpdate(cmd *cobra.Command, current, latest string) bool {
	if updateYes {
		return true
	}
	in := updateStdin
	if in == nil {
		isTTY := updateIsTTY
		if isTTY == nil {
			isTTY = isTerminal
		}
		if !isTTY(os.Stdin) {
			return false
		}
		in = os.Stdin
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "Replace groma %s with %s? [y/N] ", current, latest)
	line, _ := bufio.NewReader(in).ReadString('\n')
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes"
}

// ---------------------------------------------------------------------------
// Automatic check-bundle updates (run by `groma scan`)

const (
	envAutoUpdate         = "GROMA_AUTO_UPDATE"
	envAutoUpdateInterval = "GROMA_AUTO_UPDATE_INTERVAL"

	defaultAutoUpdateInterval = 24 * time.Hour
	minAutoUpdateInterval     = time.Hour
	// autoUpdateBudget bounds all automatic-update network work, so it
	// never stalls a scan.
	autoUpdateBudget = 15 * time.Second
	// autoUpdateRetryAfter backs off after a failed attempt (e.g. no
	// network), so every scan does not pay the timeout again.
	autoUpdateRetryAfter = time.Hour
	// versionNoticeInterval bounds the "new release" notice to once a day.
	versionNoticeInterval = 24 * time.Hour
	// lockWaitBudget is how long a scan waits for another process's
	// check-bundle install to finish before loading the checks.
	lockWaitBudget = 15 * time.Second
)

// Test hooks for the automatic update.
var (
	autoUpdateClient *http.Client // nil = a client bounded by autoUpdateBudget
	autoUpdateNow    = time.Now   // clock
	autoUpdateLog    io.Writer    // nil = os.Stderr
)

// autoUpdateOutcome summarises one automatic-update pass for -v output.
type autoUpdateOutcome struct {
	Ran     bool   // a network check was made
	Checks  string // check-bundle outcome
	Version string // release-check outcome ("" = not checked)
}

func autoLog() io.Writer {
	if autoUpdateLog != nil {
		return autoUpdateLog
	}
	return os.Stderr
}

// autoUpdateDisabledReason returns why automatic updates are off, or "".
func autoUpdateDisabledReason(flagEnabled, offline bool) string {
	switch {
	case !flagEnabled:
		return "disabled by --auto-update=false"
	case offline:
		return "disabled in offline mode"
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv(envAutoUpdate))) {
	case "0", "false", "no", "off":
		return "disabled by " + envAutoUpdate
	}
	return ""
}

// autoUpdateInterval reads GROMA_AUTO_UPDATE_INTERVAL (a Go duration, at
// least 1h). A bad value warns and falls back to the default.
func autoUpdateInterval() time.Duration {
	raw := strings.TrimSpace(os.Getenv(envAutoUpdateInterval))
	if raw == "" {
		return defaultAutoUpdateInterval
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		fmt.Fprintf(autoLog(), "groma: auto-update: ignoring %s=%q (want a duration such as 12h); using %s\n", envAutoUpdateInterval, raw, defaultAutoUpdateInterval)
		return defaultAutoUpdateInterval
	}
	if d < minAutoUpdateInterval {
		return minAutoUpdateInterval
	}
	return d
}

// autoUpdate refreshes the check bundle when the interval has elapsed and,
// once a day, looks for a newer groma release. Everything is fail-open and
// bounded by autoUpdateBudget: a failure prints one warning line and the
// scan carries on with what is installed. The binary is never replaced.
func autoUpdate(ctx context.Context, dataDir string) autoUpdateOutcome {
	var out autoUpdateOutcome
	now := autoUpdateNow()
	interval := autoUpdateInterval()
	st := updater.LoadState(dataDir)

	checksDue := now.Sub(st.LastChecksSuccess) >= interval &&
		now.Sub(st.LastChecksAttempt) >= min(autoUpdateRetryAfter, interval)
	cur, curErr := selfupdate.ParseVersion(currentVersion())
	versionDue := curErr == nil && now.Sub(st.LastVersionCheck) >= versionNoticeInterval

	if !checksDue {
		out.Checks = fmt.Sprintf("not due (last success %s ago, interval %s)", ageString(now, st.LastChecksSuccess), interval)
	}
	if !checksDue && !versionDue {
		return out
	}
	out.Ran = true

	ctx, cancel := context.WithTimeout(ctx, autoUpdateBudget)
	defer cancel()
	client := autoUpdateClient
	if client == nil {
		client = &http.Client{Timeout: autoUpdateBudget}
	}

	type versionResult struct {
		outcome string
		notice  string
	}
	versionCh := make(chan versionResult, 1)
	if versionDue {
		go func() {
			rel, err := selfupdate.Latest(ctx, client, selfupdate.ResolveURL("", false), false)
			switch {
			case err != nil:
				versionCh <- versionResult{outcome: "release check failed: " + err.Error()}
			case selfupdate.Compare(rel.Version, cur) > 0:
				versionCh <- versionResult{
					outcome: "newer release " + rel.Version.String(),
					notice:  fmt.Sprintf("groma: groma %s available (running %s); run `groma update --self`", rel.Version, currentVersion()),
				}
			default:
				versionCh <- versionResult{outcome: "running the latest release"}
			}
		}()
	}

	recordAttempt, recordSuccess := false, false
	if checksDue {
		recordAttempt = true
		out.Checks, recordSuccess = autoUpdateChecks(ctx, dataDir, client)
	}

	if versionDue {
		vr := <-versionCh
		out.Version = vr.outcome
		if vr.notice != "" {
			fmt.Fprintln(autoLog(), vr.notice)
		}
	}

	// Re-read before writing: another scan may have updated the state
	// meanwhile; only the fields this run owns are changed.
	latest := updater.LoadState(dataDir)
	if recordAttempt {
		latest.LastChecksAttempt = now
	}
	if recordSuccess {
		latest.LastChecksSuccess = autoUpdateNow()
	}
	if versionDue {
		latest.LastVersionCheck = now
	}
	if err := updater.SaveState(dataDir, latest); err != nil && verbose {
		fmt.Fprintf(autoLog(), "groma: auto-update: %v\n", err)
	}
	return out
}

// autoUpdateChecks runs one check-bundle update with the same integrity
// rules as update-checks. It returns the outcome and whether it counts as
// a success for the interval.
func autoUpdateChecks(ctx context.Context, dataDir string, client *http.Client) (string, bool) {
	pub, err := checksPublicKey("")
	if err != nil {
		// Never fall back to unsigned when signing was asked for.
		fmt.Fprintf(autoLog(), "groma: auto-update: skipped, %s is invalid: %v\n", updater.EnvPubKey, err)
		return "skipped: invalid " + updater.EnvPubKey, false
	}
	if len(pub) == 0 {
		// Fail closed: auto-update never installs an unsigned bundle. Counted
		// as done for the interval so the notice appears once per interval.
		fmt.Fprintf(autoLog(), "groma: auto-update: skipped, no check-bundle signing key (this build embeds none; set %s) and unsigned bundles are refused\n", updater.EnvPubKey)
		return "skipped: no signing key, unsigned bundles are refused", true
	}
	res, err := updater.Update(ctx, updater.Options{
		URL:           updater.ResolveURL(""),
		PublicKey:     pub,
		IsOlder:       bundleIsOlder,
		DataDir:       dataDir,
		Client:        client,
		SkipIfCurrent: true,
	})
	switch {
	case errors.Is(err, updater.ErrNotFound):
		return "no check bundle published (HTTP 404)", true
	case errors.Is(err, updater.ErrLocked):
		return "another groma process is installing a bundle", false
	case err != nil:
		fmt.Fprintf(autoLog(), "groma: auto-update: check bundle update failed, using the installed checks: %v\n", err)
		return "failed: " + err.Error(), false
	case res.Unchanged:
		return fmt.Sprintf("up to date (bundle %s, %s)", res.Manifest.Version, signedLabel(pub)), true
	default:
		return fmt.Sprintf("installed bundle %s (%d checks, sha256 %s, %s)",
			res.Manifest.Version, res.Manifest.Count, shortDigest(res.Manifest.SHA256), signedLabel(pub)), true
	}
}

func ageString(now, t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return now.Sub(t).Round(time.Minute).String()
}

// prepareCheckSet runs the automatic update (unless disabled), then waits
// for any concurrent install to finish so the scan loads a complete set.
func prepareCheckSet(ctx context.Context, autoUpdateFlag, offline bool) {
	dataDir, err := checks.DataDir()
	if err != nil {
		return
	}
	if reason := autoUpdateDisabledReason(autoUpdateFlag, offline); reason != "" {
		if verbose {
			fmt.Fprintf(autoLog(), "groma: auto-update: %s\n", reason)
		}
	} else {
		o := autoUpdate(ctx, dataDir)
		if verbose {
			fmt.Fprintf(autoLog(), "groma: auto-update: check bundle %s\n", o.Checks)
			if o.Version != "" {
				fmt.Fprintf(autoLog(), "groma: auto-update: %s\n", o.Version)
			}
		}
	}
	if !updater.WaitUnlocked(dataDir, lockWaitBudget) {
		fmt.Fprintln(autoLog(), "groma: warning: a check-bundle install is still running in another process; loading the checks as they are")
	}
}
