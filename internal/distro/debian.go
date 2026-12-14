package distro

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/TyrusRC/groma/internal/checks"
)

const (
	// DefaultDebianTrackerURL is the Debian Security Tracker's full JSON
	// export: one object keyed by source package, then by CVE id, with a
	// per-release status (schema documented in debianFeedCVE below).
	DefaultDebianTrackerURL = "https://security-tracker.debian.org/tracker/data/json"

	// defaultMaxFeedBytes caps the feed download. It is ~100 MB today;
	// past this cap the endpoint is broken or hostile, not data.
	defaultMaxFeedBytes = 256 << 20
	defaultTrackerTTL   = 24 * time.Hour
	// defaultFetchTimeout bounds the whole streamed download.
	defaultFetchTimeout = 5 * time.Minute
	maxRedirects        = 3

	// debianSuite is the tracker's name for Debian unstable.
	debianSuite = "sid"
	// cacheFormat is bumped when the cache record's shape changes.
	cacheFormat = 1
)

// ErrOffline is returned when offline mode is on and a package has no
// cached tracker data.
var ErrOffline = errors.New("distro: offline and no cached Debian tracker data")

var (
	// Debian source package names: lower-case alphanumerics and + - .,
	// starting with an alphanumeric (Debian Policy 5.6.1). Also what makes
	// a name safe as a cache file name.
	sourcePackagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,99}$`)
	cvePattern           = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	// The security/point-update suffix of a Debian package revision and
	// everything after it ("+deb11u7", "+deb11u7+rpt1").
	debianUpdateSuffix = regexp.MustCompile(`\+deb\d+u\d+.*$`)
)

// debianFeedCVE is one CVE entry of the tracker's JSON export:
//
//	{"openssh": {"CVE-2023-38408": {
//	    "description": "...", "scope": "remote", "debianbug": 1042460,
//	    "releases": {"bookworm": {
//	        "status": "resolved",               // or "open", "undetermined"
//	        "repositories": {"bookworm": "1:9.2p1-2+deb12u3"},
//	        "fixed_version": "1:9.2p1-2+deb12u1", // "0" = never affected
//	        "urgency": "not yet assigned",      // low|medium|high|unimportant|end-of-life|...
//	        "nodsa": "Minor issue", "nodsa_reason": "postponed"}}}}}
//
// Only the fields a verdict needs are kept.
type debianFeedCVE struct {
	Releases map[string]debianRelease `json:"releases"`
}

type debianRelease struct {
	Status       string `json:"status"`
	FixedVersion string `json:"fixed_version,omitempty"`
	Urgency      string `json:"urgency,omitempty"`
	NoDSA        string `json:"nodsa,omitempty"`
	NoDSAReason  string `json:"nodsa_reason,omitempty"`
}

// debianPackage is one source package's tracker data, as cached on disk.
type debianPackage struct {
	Format    int                      `json:"format"`
	Package   string                   `json:"package"`
	FetchedAt time.Time                `json:"fetched_at"`
	Found     bool                     `json:"found"` // false: package absent from the tracker
	CVEs      map[string]debianFeedCVE `json:"cves,omitempty"`
}

// DebianTracker resolves verdicts from the Debian Security Tracker. It is
// safe for concurrent use. The feed is downloaded at most once per
// tracker, in one streamed pass that extracts the packages missing at that
// moment: call Prefetch with every package of the scan first (ApplyAll
// does). A package first asked for after that pass gets no verdict until
// the next scan. Each package's data is cached on disk for TTL.
type DebianTracker struct {
	URL      string
	CacheDir string // "" disables the disk cache
	TTL      time.Duration
	// Offline consults the disk cache only (any age); never the network.
	Offline  bool
	MaxBytes int64

	http *http.Client
	now  func() time.Time

	mu       sync.Mutex
	pkgs     map[string]*debianPackage
	fetched  bool  // the feed was streamed (or tried) by this tracker
	fetchErr error // why that attempt failed, if it did
}

// NewDebianTracker returns a tracker with the production endpoint.
// cacheDir may be empty (no caching).
func NewDebianTracker(cacheDir string) *DebianTracker {
	return &DebianTracker{
		URL:      DefaultDebianTrackerURL,
		CacheDir: cacheDir,
		TTL:      defaultTrackerTTL,
		MaxBytes: defaultMaxFeedBytes,
		http:     newHTTPClient(nil),
		now:      time.Now,
		pkgs:     map[string]*debianPackage{},
	}
}

// newHTTPClient builds a client that refuses any redirect off HTTPS.
func newHTTPClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Timeout:   defaultFetchTimeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("distro: too many redirects")
			}
			if req.URL.Scheme != "https" {
				return errors.New("distro: refusing redirect to non-HTTPS URL")
			}
			return nil
		},
	}
}

// isDebianFamily reports whether the tracker applies to obs: Debian, or
// Raspbian, which rebuilds Debian's source packages at Debian's versions.
func isDebianFamily(distro string) bool {
	d := strings.ToLower(strings.TrimSpace(distro))
	return d == "debian" || d == "raspbian" || strings.HasPrefix(d, "debian:") || strings.HasPrefix(d, "raspbian:")
}

// Handles implements Resolver: a Debian or Raspbian package whose
// banner revision names the release.
func (t *DebianTracker) Handles(obs checks.Observation) bool {
	return Eligible(obs) && isDebianFamily(obs.Distro) && obs.DistroRelease != ""
}

// Verdict implements Resolver.
func (t *DebianTracker) Verdict(ctx context.Context, obs checks.Observation, cve string) (Verdict, error) {
	vs, err := t.Verdicts(ctx, obs, []string{cve})
	return vs[strings.ToUpper(strings.TrimSpace(cve))], err
}

// Verdicts implements Resolver.
func (t *DebianTracker) Verdicts(ctx context.Context, obs checks.Observation, cves []string) (map[string]Verdict, error) {
	out := make(map[string]Verdict, len(cves))
	if !isDebianFamily(obs.Distro) || obs.DistroPackage == "" || obs.DistroVersion == "" {
		return out, nil
	}
	if obs.DistroRelease == "" {
		for _, c := range cves {
			out[strings.ToUpper(strings.TrimSpace(c))] = Verdict{Reason: "Debian security tracker not consulted: the banner's package revision does not name a release"}
		}
		return out, nil
	}
	pkg, err := t.load(ctx, obs.DistroPackage)
	for _, c := range cves {
		id := strings.ToUpper(strings.TrimSpace(c))
		if pkg == nil {
			out[id] = Verdict{Release: obs.DistroRelease}
			continue
		}
		out[id] = debianVerdict(pkg, obs, id)
	}
	return out, err
}

// debianVerdict decides one CVE from a package's tracker data.
func debianVerdict(pkg *debianPackage, obs checks.Observation, cve string) Verdict {
	release, installed := obs.DistroRelease, obs.DistroVersion
	v := Verdict{Release: release}
	// A backport build (~bpoNN) carries an upstream the release's own
	// package never had, so that release's verdicts say nothing about it.
	if strings.Contains(installed, "~bpo") {
		v.Reason = fmt.Sprintf("installed %s is a backport build, so the %s tracker verdicts do not apply; left unconfirmed", installed, release)
		return v
	}
	if !pkg.Found {
		v.Reason = fmt.Sprintf("Debian security tracker has no source package %q; left unconfirmed", pkg.Package)
		return v
	}
	entry, ok := pkg.CVEs[cve]
	if !ok {
		v.Reason = fmt.Sprintf("Debian security tracker does not list %s for %s; left unconfirmed", cve, pkg.Package)
		return v
	}
	rel, ok := entry.Releases[release]
	if !ok {
		return inferFromUnstable(entry, pkg.Package, release, installed, cve)
	}
	v.Minor = rel.Urgency == "unimportant" || rel.NoDSA != ""
	minor := minorNote(rel)
	switch rel.Status {
	case "resolved":
		v.FixedVersion = rel.FixedVersion
		switch {
		case rel.FixedVersion == "0":
			v.State = StateNotAffected
			v.Reason = fmt.Sprintf("Debian security tracker: %s in %s is not affected by %s", pkg.Package, release, cve)
		case rel.FixedVersion == "":
			v.Reason = fmt.Sprintf("Debian security tracker marks %s resolved in %s without a fixed version; left unconfirmed", cve, release)
		case checks.CompareEcosystemVersions(checks.EcosystemDpkg, installed, rel.FixedVersion) < 0:
			v.State = StateVulnerable
			v.Reason = fmt.Sprintf("confirmed by the Debian security tracker: %s %s (from the banner) is older than %s, the version that fixes %s in %s%s",
				pkg.Package, installed, rel.FixedVersion, cve, release, minor)
		default:
			v.State = StateFixed
			v.Reason = fmt.Sprintf("Debian security tracker: %s is fixed in %s %s for %s; installed %s has the backported fix",
				cve, pkg.Package, rel.FixedVersion, release, installed)
		}
	case "open":
		v.State = StateVulnerable
		v.Reason = fmt.Sprintf("confirmed by the Debian security tracker: %s is open (no fixed package released) for %s in %s; installed %s (from the banner)%s",
			cve, pkg.Package, release, installed, minor)
	default:
		v.Reason = fmt.Sprintf("Debian security tracker status for %s in %s is %q; left unconfirmed", cve, release, rel.Status)
	}
	return v
}

func minorNote(rel debianRelease) string {
	switch {
	case rel.Urgency == "unimportant":
		return " (Debian rates it unimportant)"
	case rel.NoDSA != "":
		note := " (Debian issues no security advisory for it: " + rel.NoDSA
		if rel.NoDSAReason != "" {
			note += ", " + rel.NoDSAReason
		}
		return note + ")"
	default:
		return ""
	}
}

// inferFromUnstable handles a release the tracker no longer covers (an
// end-of-life release such as bullseye after its LTS). Unstable's history
// is linear and every stable release branches from it, so a fix that
// reached unstable at a version not newer than the release's base
// package version (the installed version without its "+debNNuM" update
// suffix) was already in that release. Nothing else is inferred: in
// particular an unstable fix after the branch point says nothing about
// whether the release got a backport, so the finding stays unconfirmed.
func inferFromUnstable(entry debianFeedCVE, pkgName, release, installed, cve string) Verdict {
	v := Verdict{Release: release}
	sid, ok := entry.Releases[debianSuite]
	base := debianUpdateSuffix.ReplaceAllString(installed, "")
	if ok && sid.Status == "resolved" && sid.FixedVersion != "" && sid.FixedVersion != "0" && base != installed &&
		checks.CompareEcosystemVersions(checks.EcosystemDpkg, base, sid.FixedVersion) >= 0 {
		v.State = StateFixed
		v.FixedVersion = sid.FixedVersion
		v.Reason = fmt.Sprintf("Debian security tracker: %s was fixed in unstable at %s %s, before %s branched at %s",
			cve, pkgName, sid.FixedVersion, release, base)
		return v
	}
	v.Reason = fmt.Sprintf("Debian security tracker no longer covers %s (end of life?); left unconfirmed", release)
	return v
}

// Prefetch loads every package in one pass over the feed (or from the
// cache), so later Verdicts calls need no network. Implements Prefetcher.
func (t *DebianTracker) Prefetch(ctx context.Context, packages []string) error {
	_, err := t.loadMany(ctx, packages)
	return err
}

func (t *DebianTracker) load(ctx context.Context, name string) (*debianPackage, error) {
	got, err := t.loadMany(ctx, []string{name})
	return got[name], err
}

// loadMany returns the tracker data of each package it could load from
// memory, the disk cache or (once per tracker) the feed.
func (t *DebianTracker) loadMany(ctx context.Context, names []string) (map[string]*debianPackage, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.pkgs == nil {
		t.pkgs = map[string]*debianPackage{}
	}
	if t.now == nil {
		t.now = time.Now
	}

	got := map[string]*debianPackage{}
	var missing []string
	var firstErr error
	for _, name := range names {
		if !sourcePackagePattern.MatchString(name) {
			if firstErr == nil {
				firstErr = fmt.Errorf("distro: refusing malformed source package name %q", name)
			}
			continue
		}
		if p, ok := t.pkgs[name]; ok {
			got[name] = p
			continue
		}
		if p, ok := t.readCache(name); ok {
			t.pkgs[name] = p
			got[name] = p
			continue
		}
		missing = append(missing, name)
	}
	if len(missing) == 0 {
		return got, firstErr
	}
	if t.Offline {
		return got, errors.Join(firstErr, ErrOffline)
	}
	if t.fetched {
		// One download per tracker: a failed or finished pass is not
		// repeated for every observation of the scan.
		if t.fetchErr != nil {
			return got, errors.Join(firstErr, t.fetchErr)
		}
		return got, firstErr
	}
	t.fetched = true
	loaded, err := t.fetch(ctx, missing)
	if err != nil {
		t.fetchErr = err
		return got, errors.Join(firstErr, err)
	}
	for name, p := range loaded {
		t.pkgs[name] = p
		got[name] = p
		t.writeCache(p)
	}
	return got, firstErr
}

// fetch streams the feed and extracts the wanted packages; a wanted
// package absent from the feed is returned with Found=false.
func (t *DebianTracker) fetch(ctx context.Context, wanted []string) (map[string]*debianPackage, error) {
	if !strings.HasPrefix(t.URL, "https://") {
		return nil, errors.New("distro: refusing non-HTTPS tracker URL")
	}
	client := t.http
	if client == nil {
		client = newHTTPClient(nil)
	}
	limit := t.MaxBytes
	if limit <= 0 {
		limit = defaultMaxFeedBytes
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("distro: building request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "groma-distro")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("distro: Debian tracker request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("distro: Debian tracker returned HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("distro: Debian tracker feed is %d bytes, over the %d-byte cap", resp.ContentLength, limit)
	}
	counter := &countingReader{r: io.LimitReader(resp.Body, limit+1)}
	found, err := extractPackages(counter, wanted)
	if counter.n > limit {
		return nil, fmt.Errorf("distro: Debian tracker feed exceeds the %d-byte cap", limit)
	}
	if err != nil {
		return nil, err
	}
	now := t.now()
	out := make(map[string]*debianPackage, len(wanted))
	for _, name := range wanted {
		p := &debianPackage{Format: cacheFormat, Package: name, FetchedAt: now}
		if cves, ok := found[name]; ok {
			p.Found, p.CVEs = true, cves
		}
		out[name] = p
	}
	return out, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// extractPackages stream-decodes the top-level feed object, decoding only
// the wanted packages' values and skipping the rest; it stops reading as
// soon as every wanted package has been seen.
func extractPackages(r io.Reader, wanted []string) (map[string]map[string]debianFeedCVE, error) {
	want := make(map[string]bool, len(wanted))
	for _, w := range wanted {
		want[w] = true
	}
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("distro: Debian tracker feed is not a JSON object (%v)", err)
	}
	found := map[string]map[string]debianFeedCVE{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("distro: reading Debian tracker feed: %w", err)
		}
		name, ok := tok.(string)
		if !ok {
			return nil, errors.New("distro: malformed Debian tracker feed (non-string key)")
		}
		if !want[name] {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, fmt.Errorf("distro: reading Debian tracker feed: %w", err)
			}
			continue
		}
		var cves map[string]debianFeedCVE
		if err := dec.Decode(&cves); err != nil {
			return nil, fmt.Errorf("distro: decoding Debian tracker entry for %s: %w", name, err)
		}
		found[name] = cves
		if len(found) == len(want) {
			return found, nil
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("distro: truncated Debian tracker feed: %w", err)
	}
	return found, nil
}

func (t *DebianTracker) cachePath(name string) string {
	return filepath.Join(t.CacheDir, "debian-"+name+".json")
}

// readCache returns a package's cached data if it is fresh (any age when
// offline). A missing, malformed or foreign record is a miss.
func (t *DebianTracker) readCache(name string) (*debianPackage, bool) {
	if t.CacheDir == "" {
		return nil, false
	}
	raw, err := os.ReadFile(t.cachePath(name))
	if err != nil {
		return nil, false
	}
	var p debianPackage
	if json.Unmarshal(raw, &p) != nil || p.Format != cacheFormat || p.Package != name {
		return nil, false
	}
	ttl := t.TTL
	if ttl <= 0 {
		ttl = defaultTrackerTTL
	}
	if !t.Offline && t.now().Sub(p.FetchedAt) > ttl {
		return nil, false
	}
	return &p, true
}

// writeCache atomically replaces a package's cache record. Failures are
// ignored: the cache is an optimization.
func (t *DebianTracker) writeCache(p *debianPackage) {
	if t.CacheDir == "" {
		return
	}
	if err := os.MkdirAll(t.CacheDir, 0o700); err != nil {
		return
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(t.CacheDir, "debian-"+p.Package+".*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(raw)
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmpName)
		return
	}
	if err := os.Rename(tmpName, t.cachePath(p.Package)); err != nil {
		_ = os.Remove(tmpName)
	}
}
