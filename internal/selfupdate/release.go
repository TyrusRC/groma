// Package selfupdate checks for and installs new groma releases.
//
// Trust model: release metadata and assets are fetched over HTTPS only
// (redirects may not leave HTTPS), size- and time-bounded. Replacing the
// binary REQUIRES a detached ed25519 signature over the asset, verified
// against a public key the operator configured out of band; a SHA-256 file
// published next to the asset comes from the same origin, so it only
// catches corruption and is never accepted as proof of authenticity.
//
// Release asset contract (what the release pipeline must publish):
//
//	groma_<GOOS>_<GOARCH>[.exe]          the raw executable
//	groma_<GOOS>_<GOARCH>[.exe].sha256   its SHA-256 (hex, sha256sum format ok)
//	groma_<GOOS>_<GOARCH>[.exe].sig      ed25519 signature (raw, hex or base64)
package selfupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Release metadata endpoints (GitHub REST API).
const (
	DefaultLatestURL = "https://api.github.com/repos/TyrusRC/groma/releases/latest"
	DefaultListURL   = "https://api.github.com/repos/TyrusRC/groma/releases?per_page=30"

	// EnvURL overrides the release metadata URL. It may return a single
	// release object or a list of them.
	EnvURL = "GROMA_UPDATE_URL"
	// EnvPubKey holds the ed25519 key release binaries must be signed with.
	EnvPubKey = "GROMA_UPDATE_PUBKEY"

	// GoInstallHint is the safe manual alternative to --self.
	GoInstallHint = "go install github.com/TyrusRC/groma/cmd/groma@latest"
)

const (
	maxMetadataBytes = 4 << 20
	maxSidecarBytes  = 4 << 10
	maxRedirects     = 5
	defaultTimeout   = 30 * time.Second
	userAgent        = "groma-selfupdate"
	maxAssets        = 200
)

// ErrNotFound reports that no release (or asset) is published (HTTP 404).
var ErrNotFound = errors.New("not found (HTTP 404)")

// Asset is one downloadable file of a release.
type Asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

// Release is the subset of the GitHub release object groma uses.
type Release struct {
	Tag        string  `json:"tag_name"`
	Draft      bool    `json:"draft"`
	Prerelease bool    `json:"prerelease"`
	Assets     []Asset `json:"assets"`

	Version Version `json:"-"`
}

// Asset returns the asset with exactly this name.
func (r *Release) Asset(name string) (Asset, bool) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a, true
		}
	}
	return Asset{}, false
}

// ResolveURL picks the metadata URL: flag, then GROMA_UPDATE_URL, then the
// GitHub API (the list endpoint when prereleases are wanted, since
// /releases/latest never returns one).
func ResolveURL(flagURL string, includePre bool) string {
	if flagURL != "" {
		return flagURL
	}
	if env := os.Getenv(EnvURL); env != "" {
		return env
	}
	if includePre {
		return DefaultListURL
	}
	return DefaultLatestURL
}

// ValidateURL accepts only credential-free https:// URLs.
func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("URL: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("URL %q: only https:// URLs are allowed", u.Redacted())
	}
	if u.User != nil {
		return fmt.Errorf("URL: credentials in the URL are not allowed")
	}
	return nil
}

// NewClient returns an HTTP client with a timeout, based on base (tests
// pass an httptest TLS client) or a fresh one.
func NewClient(base *http.Client) *http.Client {
	var c http.Client
	if base != nil {
		c = *base
	}
	if c.Timeout == 0 {
		c.Timeout = defaultTimeout
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("too many redirects")
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("redirect to non-https URL refused")
		}
		return nil
	}
	return &c
}

func fetch(ctx context.Context, client *http.Client, rawURL string, limit int64, accept string) ([]byte, error) {
	if err := ValidateURL(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %w", redact(rawURL), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("fetching %s: %w", redact(rawURL), ErrNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching %s: HTTP %d", redact(rawURL), resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %w", redact(rawURL), err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("fetching %s: larger than %d bytes", redact(rawURL), limit)
	}
	return data, nil
}

func redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid URL>"
	}
	u.RawQuery, u.Fragment = "", ""
	return u.Redacted()
}

// Latest fetches release metadata from metadataURL and returns the newest
// usable release: drafts and unparseable tags are skipped, prereleases
// too unless includePre.
func Latest(ctx context.Context, client *http.Client, metadataURL string, includePre bool) (*Release, error) {
	body, err := fetch(ctx, NewClient(client), metadataURL, maxMetadataBytes, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	releases, err := parseReleases(body)
	if err != nil {
		return nil, err
	}
	var best *Release
	for i := range releases {
		r := &releases[i]
		if r.Draft {
			continue
		}
		v, err := ParseVersion(r.Tag)
		if err != nil {
			continue
		}
		if (r.Prerelease || v.IsPrerelease()) && !includePre {
			continue
		}
		r.Version = v
		if best == nil || Compare(v, best.Version) > 0 {
			best = r
		}
	}
	if best == nil {
		return nil, fmt.Errorf("no usable release in the metadata: %w", ErrNotFound)
	}
	if len(best.Assets) > maxAssets {
		best.Assets = best.Assets[:maxAssets]
	}
	return best, nil
}

// parseReleases accepts a single release object or an array of them.
func parseReleases(body []byte) ([]Release, error) {
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "[") {
		var list []Release
		if err := json.Unmarshal(body, &list); err != nil {
			return nil, fmt.Errorf("release metadata: %w", err)
		}
		return list, nil
	}
	var one Release
	if err := json.Unmarshal(body, &one); err != nil {
		return nil, fmt.Errorf("release metadata: %w", err)
	}
	return []Release{one}, nil
}
