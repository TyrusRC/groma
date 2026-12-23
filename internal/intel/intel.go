// Package intel enriches CVE findings with exploit-likelihood intelligence:
// the CISA Known Exploited Vulnerabilities (KEV) catalog and FIRST's
// Exploit Prediction Scoring System (EPSS). Neither source changes what a
// scan finds; they only help an operator decide what to fix first.
//
// Every lookup is fail-open: a network, parse or cache problem produces a
// warning and leaves findings un-enriched, never drops one. Responses are
// cached on disk (24h by default), fetched over HTTPS only, size-capped and
// validated before use. In offline mode only the cache is consulted, stale
// or not.
package intel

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
	"time"
)

const (
	defaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	defaultEPSSURL = "https://api.first.org/data/v1/epss"

	defaultTimeout = 30 * time.Second
	defaultKEVTTL  = 24 * time.Hour
	defaultEPSSTTL = 24 * time.Hour

	// maxKEVBytes caps the KEV feed download. The full catalog is a few
	// MiB; anything far past that is a broken or hostile endpoint.
	maxKEVBytes = 32 << 20
	// maxEPSSBytes caps one EPSS batch response (≤100 rows, a few KiB).
	maxEPSSBytes = 4 << 20
	// maxEPSSBatch is the FIRST API's per-request row limit.
	maxEPSSBatch = 100
	// maxRedirects bounds redirect chains; each hop must stay on HTTPS.
	maxRedirects = 5

	kevCacheFile  = "kev.json"
	epssCacheFile = "epss.json"
	// cacheVersion is stored in each cache file; a mismatch discards it.
	cacheVersion = 1
)

// cvePattern is the strict CVE identifier grammar. An id must match it
// before it is placed in a request URL or trusted from a feed.
var cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)

// IsCVE reports whether id is a well-formed CVE identifier.
func IsCVE(id string) bool { return cvePattern.MatchString(id) }

// ErrOffline is returned when offline mode is on and the cache has nothing
// usable.
var ErrOffline = errors.New("intel: offline and no cached data")

// Client fetches and caches KEV and EPSS data.
type Client struct {
	KEVURL   string
	EPSSURL  string
	CacheDir string // empty disables the disk cache
	KEVTTL   time.Duration
	EPSSTTL  time.Duration
	Offline  bool // consult the cache only; never touch the network

	http *http.Client
	now  func() time.Time

	kevFetchedAt time.Time // when the catalog KEV last returned was fetched
}

// NewClient returns a client with the production endpoints and TTLs.
// cacheDir may be empty (no caching).
func NewClient(cacheDir string) *Client {
	return &Client{
		KEVURL:   defaultKEVURL,
		EPSSURL:  defaultEPSSURL,
		CacheDir: cacheDir,
		KEVTTL:   defaultKEVTTL,
		EPSSTTL:  defaultEPSSTTL,
		http:     newHTTPClient(nil),
		now:      time.Now,
	}
}

// newHTTPClient builds an HTTP client that refuses any redirect off HTTPS.
// base may supply a transport (tests pass an httptest TLS server's).
func newHTTPClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Timeout:   defaultTimeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("intel: too many redirects")
			}
			if req.URL.Scheme != "https" {
				return fmt.Errorf("intel: refusing redirect to non-HTTPS URL")
			}
			return nil
		},
	}
}

// get fetches rawURL (HTTPS only) and returns at most limit bytes of body.
func (c *Client) get(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	if !strings.HasPrefix(rawURL, "https://") {
		return nil, fmt.Errorf("intel: refusing non-HTTPS URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("intel: building request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "groma-intel")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("intel: request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, fmt.Errorf("intel: %s returned HTTP %d", req.URL.Host, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("intel: reading response: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("intel: response from %s exceeds %d bytes", req.URL.Host, limit)
	}
	return body, nil
}

// readCache decodes a cache file into v. A missing, unreadable or
// malformed file is simply a miss.
func (c *Client) readCache(name string, v any) bool {
	if c.CacheDir == "" {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(c.CacheDir, name))
	if err != nil {
		return false
	}
	return json.Unmarshal(raw, v) == nil
}

// writeCache atomically replaces a cache file (temp file + rename), so a
// crash mid-write never leaves a torn cache for the next run.
func (c *Client) writeCache(name string, v any) error {
	if c.CacheDir == "" {
		return nil
	}
	if err := os.MkdirAll(c.CacheDir, 0o700); err != nil {
		return fmt.Errorf("intel: creating cache dir: %w", err)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("intel: encoding cache: %w", err)
	}
	tmp, err := os.CreateTemp(c.CacheDir, name+".*.tmp")
	if err != nil {
		return fmt.Errorf("intel: writing cache: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("intel: writing cache: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("intel: writing cache: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(c.CacheDir, name)); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("intel: writing cache: %w", err)
	}
	return nil
}
