package distro

import (
	"context"
	_ "embed"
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

// DefaultUbuntuTrackerURL is the base of the Ubuntu CVE API: one JSON document per CVE at <base><CVE>.json.
const DefaultUbuntuTrackerURL = "https://ubuntu.com/security/cves/"

const maxUbuntuBytes = 2 << 20

// ubuntuBundled holds the tracker's records for the CVEs of the bundled OpenSSH checks, so that an offline scan can
// still tell a backported fix from a vulnerable package. A published fixed version does not change.
//
//go:embed ubuntu_bundled.json
var ubuntuBundled []byte

var cveIDRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

type ubuntuStatus struct {
	Release string `json:"release_codename"`
	Status  string `json:"status"`
	// Description is the fixed package version when Status is "released".
	Description string `json:"description"`
}

type ubuntuCVE struct {
	Packages []struct {
		Name     string         `json:"name"`
		Statuses []ubuntuStatus `json:"statuses"`
	} `json:"packages"`
}

// UbuntuTracker resolves verdicts from Ubuntu's CVE records. A record comes from the disk cache, then the network,
// then the data built into the binary. It is safe for concurrent use.
type UbuntuTracker struct {
	URL      string
	CacheDir string // "" disables the disk cache
	TTL      time.Duration
	// Offline consults the disk cache (any age) and the built-in data only.
	Offline bool

	http    *http.Client
	now     func() time.Time
	bundled map[string]*ubuntuCVE

	mu   sync.Mutex
	seen map[string]*ubuntuCVE
}

// NewUbuntuTracker returns a tracker with the production endpoint. cacheDir may be empty (no caching).
func NewUbuntuTracker(cacheDir string) *UbuntuTracker {
	t := &UbuntuTracker{
		URL:      DefaultUbuntuTrackerURL,
		CacheDir: cacheDir,
		TTL:      defaultTrackerTTL,
		http:     newHTTPClient(nil),
		now:      time.Now,
		seen:     map[string]*ubuntuCVE{},
	}
	_ = json.Unmarshal(ubuntuBundled, &t.bundled) // checked by a test
	return t
}

// Handles implements Resolver.
func (t *UbuntuTracker) Handles(obs checks.Observation) bool {
	d := strings.ToLower(strings.TrimSpace(obs.Distro))
	return Eligible(obs) && (d == "ubuntu" || strings.HasPrefix(d, "ubuntu:"))
}

// Verdict implements Resolver.
func (t *UbuntuTracker) Verdict(ctx context.Context, obs checks.Observation, cve string) (Verdict, error) {
	vs, err := t.Verdicts(ctx, obs, []string{cve})
	return vs[strings.ToUpper(strings.TrimSpace(cve))], err
}

// Verdicts implements Resolver.
func (t *UbuntuTracker) Verdicts(ctx context.Context, obs checks.Observation, cves []string) (map[string]Verdict, error) {
	out := make(map[string]Verdict, len(cves))
	if !t.Handles(obs) {
		return out, nil
	}
	var firstErr error
	for _, c := range cves {
		id := strings.ToUpper(strings.TrimSpace(c))
		record, err := t.load(ctx, id)
		if record != nil {
			out[id] = ubuntuVerdict(record, obs, id)
		} else if firstErr == nil {
			firstErr = err
		}
	}
	return out, firstErr
}

func (t *UbuntuTracker) load(ctx context.Context, cve string) (*ubuntuCVE, error) {
	if !cveIDRe.MatchString(cve) {
		return nil, nil // never put anything else into a URL or a file name
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if record, ok := t.seen[cve]; ok {
		return record, nil
	}
	var path string
	if t.CacheDir != "" {
		path = filepath.Join(t.CacheDir, "ubuntu-"+cve+".json")
		if info, err := os.Stat(path); err == nil && (t.Offline || t.now().Sub(info.ModTime()) <= t.TTL) {
			if raw, err := os.ReadFile(path); err == nil {
				var record ubuntuCVE
				if json.Unmarshal(raw, &record) == nil && len(record.Packages) > 0 {
					t.seen[cve] = &record
					return &record, nil
				}
			}
		}
	}
	var fetchErr error
	if t.Offline {
		fetchErr = ErrOffline
	} else {
		record, raw, err := t.fetch(ctx, cve)
		if err == nil {
			if path != "" && os.MkdirAll(t.CacheDir, 0o700) == nil {
				_ = os.WriteFile(path, raw, 0o600) // the cache is an optimization
			}
			t.seen[cve] = record
			return record, nil
		}
		fetchErr = err
	}
	if record, ok := t.bundled[cve]; ok {
		t.seen[cve] = record
		return record, nil
	}
	return nil, fetchErr
}

func (t *UbuntuTracker) fetch(ctx context.Context, cve string) (*ubuntuCVE, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL+cve+".json", nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("distro: Ubuntu tracker answered %s for %s", resp.Status, cve)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxUbuntuBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(raw) > maxUbuntuBytes {
		return nil, nil, errors.New("distro: Ubuntu tracker record is too large")
	}
	var record ubuntuCVE
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, nil, fmt.Errorf("distro: Ubuntu tracker record for %s: %w", cve, err)
	}
	return &record, raw, nil
}

// upstreamOf strips the epoch and the package revision from a dpkg version.
func upstreamOf(version string) string {
	if _, rest, ok := strings.Cut(version, ":"); ok {
		version = rest
	}
	if i := strings.LastIndex(version, "-"); i >= 0 {
		version = version[:i]
	}
	return version
}

// ubuntuBaseReleases names the release that ships each upstream version of a package. An Ubuntu release keeps its
// upstream version for life, which identifies it when a banner such as "Ubuntu-3ubuntu0.18" names none.
var ubuntuBaseReleases = map[string]map[string]string{
	"openssh": {
		"7.6p1": "bionic", "8.2p1": "focal", "8.9p1": "jammy", "9.6p1": "noble",
		"9.7p1": "oracular", "9.9p1": "plucky", "10.0p1": "questing",
	},
}

// ubuntuVerdict decides one CVE from its record. With no release known, nothing is decided.
func ubuntuVerdict(record *ubuntuCVE, obs checks.Observation, cve string) Verdict {
	installed := obs.DistroVersion
	v := Verdict{Release: obs.DistroRelease}
	// A backport or a PPA build is not the release's own package.
	if strings.Contains(installed, "~") {
		v.Reason = fmt.Sprintf("installed %s is not a release build, so the Ubuntu tracker verdicts do not apply; left unconfirmed", installed)
		return v
	}
	if v.Release == "" {
		v.Release = ubuntuBaseReleases[obs.DistroPackage][upstreamOf(installed)]
	}
	var matches []ubuntuStatus
	for _, pkg := range record.Packages {
		if pkg.Name != obs.DistroPackage {
			continue
		}
		for _, s := range pkg.Statuses {
			if s.Release == v.Release {
				matches = append(matches, s)
			}
		}
	}
	if len(matches) != 1 {
		v.Reason = fmt.Sprintf("the Ubuntu tracker does not settle %s for %s %s; left unconfirmed", cve, obs.DistroPackage, installed)
		return v
	}
	s := matches[0]
	v.Release = s.Release
	switch s.Status {
	case "released":
		v.FixedVersion = s.Description
		if checks.CompareEcosystemVersions(checks.EcosystemDpkg, installed, s.Description) < 0 {
			v.State = StateVulnerable
			v.Reason = fmt.Sprintf("confirmed by the Ubuntu tracker: %s %s (from the banner) is older than %s, the version that fixes %s in %s",
				obs.DistroPackage, installed, s.Description, cve, s.Release)
		} else {
			v.State = StateFixed
			v.Reason = fmt.Sprintf("Ubuntu tracker: %s is fixed in %s %s for %s; installed %s has the backported fix",
				cve, obs.DistroPackage, s.Description, s.Release, installed)
		}
	case "not-affected":
		v.State = StateNotAffected
		v.Reason = fmt.Sprintf("Ubuntu tracker: %s in %s is not affected by %s", obs.DistroPackage, s.Release, cve)
	case "needed", "pending", "deferred":
		v.State = StateVulnerable
		v.Reason = fmt.Sprintf("confirmed by the Ubuntu tracker: no fixed %s package for %s in %s yet", obs.DistroPackage, cve, s.Release)
	default:
		v.Reason = fmt.Sprintf("Ubuntu tracker status for %s in %s is %q; left unconfirmed", cve, s.Release, s.Status)
	}
	return v
}
