// Package nvd queries the NIST National Vulnerability Database (NVD)
// API 2.0 for CPE-matched CVEs. This replaces hand-maintained YAML
// check files with a live, authoritative CVE source that covers every
// published vulnerability automatically.
//
// Rate limits: 5 requests / 30 seconds without an API key, 50 / 30s
// with one. The client enforces this with a sliding-window limiter shared
// by every caller, retries a throttled request (403/429/503) with
// backoff, and caches results on disk so repeated scans don't re-hit the
// API.
package nvd

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/cvss"
)

const (
	defaultBaseURL     = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	defaultTimeout     = 30 * time.Second
	defaultCacheTTL    = 24 * time.Hour
	rateWindow         = 30 * time.Second
	rateNoKey          = 5
	rateWithKey        = 50
	maxResultsPerQuery = 2000  // NVD API 2.0 maximum page size
	maxCVEsPerCPE      = 10000 // safety cap on pagination for a single CPE

	// maxResponseBytes caps one API response. A full 2000-CVE page is a
	// few MiB; anything past this is a broken or hostile endpoint, not data.
	maxResponseBytes = 32 << 20

	maxRetries         = 3
	defaultRetryBackof = 6 * time.Second // NVD's own guidance: sleep ~6s between requests
	maxRetryAfter      = 2 * time.Minute
)

// Client queries the NVD API for CPE-matched CVEs.
type Client struct {
	BaseURL  string
	APIKey   string
	CacheDir string
	CacheTTL time.Duration
	http     *http.Client

	// Sliding-window limiter: the start times of the requests issued in
	// the last rateWindow. Guarded by mu.
	mu     sync.Mutex
	issued []time.Time
	limit  int
	window time.Duration

	retryBackoff time.Duration
}

// NewClient creates an NVD client. apiKey is optional (empty = lower
// rate limit). cacheDir is where responses are cached (empty = no caching).
func NewClient(apiKey, cacheDir string) *Client {
	rate := rateNoKey
	if apiKey != "" {
		rate = rateWithKey
	}
	return &Client{
		BaseURL:      defaultBaseURL,
		APIKey:       apiKey,
		CacheDir:     cacheDir,
		CacheTTL:     defaultCacheTTL,
		http:         &http.Client{Timeout: defaultTimeout},
		limit:        rate,
		window:       rateWindow,
		retryBackoff: defaultRetryBackof,
	}
}

// CVEMatch is a CVE found to affect a given CPE. It is also the on-disk
// cache record: bump cacheVersion when its shape changes.
type CVEMatch struct {
	ID          string
	Description string
	// Severity is the headline score's rating under its own CVSS
	// version's bands (upper case, NVD style), or NVD's baseSeverity when
	// the vector could not be scored.
	Severity string
	// CVSSScore/CVSSVector/CVSSVersion are the headline score: the newest
	// CVSS version NVD publishes for the CVE (4.0 > 3.1 > 3.0 > 2.0),
	// preferring the "Primary" (NVD) entry within a version. The score is
	// the one computed from the vector.
	CVSSScore   float64
	CVSSVector  string
	CVSSVersion string
	// CVSSAlt holds the score of every other version present, one each.
	CVSSAlt []core.CVSSScore `json:",omitempty"`
	// ReportedScore is NVD's headline baseScore when it disagreed with the
	// score computed from the vector (ScoreNote says so); 0 otherwise.
	ReportedScore float64 `json:",omitempty"`
	ScoreNote     string  `json:",omitempty"`
	CWEs          []string
	References    []string
}

// QueryByCPE looks up all CVEs that match the given CPE name string,
// paginating until every result is collected (NVD caps a page at 2000;
// an old, widely-vulnerable version easily exceeds that, and stopping at
// one page would silently drop CVEs). Results are cached on disk as a
// complete set when CacheDir is set.
func (c *Client) QueryByCPE(ctx context.Context, cpeName string) ([]CVEMatch, error) {
	if !cpeNamePattern.MatchString(cpeName) {
		return nil, fmt.Errorf("nvd: refusing malformed CPE name %q", cpeName)
	}
	if cached, ok := c.readCache(cpeName); ok {
		return cached, nil
	}

	var all []CVEMatch
	for startIndex := 0; ; {
		matches, total, err := c.fetchPage(ctx, cpeName, startIndex)
		if err != nil {
			return nil, err
		}
		all = append(all, matches...)
		startIndex += len(matches)
		if startIndex >= total {
			break
		}
		// The result is incomplete: an empty page or the per-CPE cap hit
		// before all of NVD's total was read. Returning (and caching) it
		// as complete would hide CVEs, so fail the query instead.
		if len(matches) == 0 || startIndex >= maxCVEsPerCPE {
			return nil, fmt.Errorf("nvd: incomplete result for %s: read %d of %d CVE(s)", cpeName, startIndex, total)
		}
	}

	c.writeCache(cpeName, all)
	return all, nil
}

// errThrottled marks a response the NVD uses for rate limiting (403 and
// 429) or transient overload (503); such a request is retried.
var errThrottled = errors.New("nvd: throttled")

// fetchPage retrieves one page of CVE results and the total count NVD
// reports for the query, retrying a throttled request with exponential
// backoff (or the server's Retry-After, if given).
func (c *Client) fetchPage(ctx context.Context, cpeName string, startIndex int) ([]CVEMatch, int, error) {
	backoff := c.retryBackoff
	for attempt := 0; ; attempt++ {
		matches, total, retryAfter, err := c.fetchPageOnce(ctx, cpeName, startIndex)
		if err == nil || !errors.Is(err, errThrottled) || attempt >= maxRetries {
			return matches, total, err
		}
		wait := backoff
		if retryAfter > 0 {
			wait = retryAfter
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
		backoff *= 2
	}
}

func (c *Client) fetchPageOnce(ctx context.Context, cpeName string, startIndex int) ([]CVEMatch, int, time.Duration, error) {
	if err := c.rateLimit(ctx); err != nil {
		return nil, 0, 0, err
	}

	params := url.Values{}
	params.Set("cpeName", cpeName)
	params.Set("resultsPerPage", strconv.Itoa(maxResultsPerQuery))
	params.Set("startIndex", strconv.Itoa(startIndex))

	// isVulnerable restricts matches to configurations where this CPE is
	// itself the vulnerable component (not, say, the OS a vulnerable app
	// runs on); noRejected drops withdrawn CVEs. Both are value-less flags
	// in the NVD API, so they are appended verbatim rather than encoded as
	// "isVulnerable=".
	reqURL := c.BaseURL + "?" + params.Encode() + "&isVulnerable&noRejected"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("nvd: building request: %w", err)
	}
	if c.APIKey != "" {
		req.Header.Set("apiKey", c.APIKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("nvd: request failed: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, 0, parseRetryAfter(resp.Header.Get("Retry-After")),
			fmt.Errorf("%w (HTTP %d)", errThrottled, resp.StatusCode)
	default:
		return nil, 0, 0, fmt.Errorf("nvd: API returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, 0, 0, fmt.Errorf("nvd: reading response: %w", err)
	}
	if len(body) > maxResponseBytes {
		return nil, 0, 0, fmt.Errorf("nvd: response exceeds %d bytes", maxResponseBytes)
	}
	matches, total, err := parseResponse(body)
	return matches, total, 0, err
}

// parseRetryAfter reads a Retry-After header in delta-seconds form,
// capped so a hostile value can't park the scan.
func parseRetryAfter(v string) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs <= 0 {
		return 0
	}
	d := time.Duration(secs) * time.Second
	if d > maxRetryAfter {
		d = maxRetryAfter
	}
	return d
}

// ToFindings converts NVD CVE matches into groma findings for a
// specific host/port/service observation.
func ToFindings(host string, port int, protocol, service, product, version string, matches []CVEMatch) core.Findings {
	var out core.Findings
	for _, m := range matches {
		sev := mapNVDSeverity(m.Severity, m.CVSSVersion, m.CVSSScore)
		f := core.NewFinding(m.ID, sev)
		f.Tool = "nvd"
		f.Title = fmt.Sprintf("%s — %s", m.ID, truncate(m.Description, 120))
		f.Description = m.Description
		f.Host, f.Port, f.Protocol, f.Service = host, port, protocol, service
		f.Product, f.Version = product, version
		f.Evidence = fmt.Sprintf("Observed %s %s matching NVD CPE record", product, version)
		f.CWE = m.CWEs
		f.CVSS = m.CVSSScore
		f.CVSSVector = m.CVSSVector
		f.CVSSVersion = m.CVSSVersion
		f.CVSSAlt = append([]core.CVSSScore(nil), m.CVSSAlt...)
		f.References = m.References
		f.Remediation = "Upgrade to a version not affected by " + m.ID + "."
		if IsDisputed(m.Description) {
			// Kept (it may be real) but not allowed to rank with uncontested CVEs.
			if f.Severity.Rank() < core.SeverityLow.Rank() {
				f.Severity = core.SeverityLow
			}
			f.Title = "[disputed] " + f.Title
			f.Evidence += " — " + disputedNote
		}
		out = append(out, f)
	}
	return out
}

// --- NVD API response parsing ---

type apiResponse struct {
	TotalResults int             `json:"totalResults"`
	Vulns        []vulnContainer `json:"vulnerabilities"`
}

type vulnContainer struct {
	CVE cveItem `json:"cve"`
}

type cveItem struct {
	ID           string        `json:"id"`
	Descriptions []langString  `json:"descriptions"`
	Metrics      cveMetrics    `json:"metrics"`
	Weaknesses   []cveWeakness `json:"weaknesses"`
	References   []cveRef      `json:"references"`
}

type langString struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type cveMetrics struct {
	V40 []metricEntry   `json:"cvssMetricV40"`
	V31 []metricEntry   `json:"cvssMetricV31"`
	V30 []metricEntry   `json:"cvssMetricV30"`
	V2  []metricEntryV2 `json:"cvssMetricV2"`
}

// metricEntry is one v3.x/v4.0 metric. Type is "Primary" for NVD's own
// assessment and "Secondary" for a CNA's.
type metricEntry struct {
	Source   string `json:"source"`
	Type     string `json:"type"`
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}

// metricEntryV2 is the CVSS v2 metric. Many pre-2016 CVEs (exactly the
// ones that affect the old software versions groma flags) carry only a v2
// score; without this they'd fall through to a 0.0 score and be
// mislabeled "low". In v2 the severity sits on the metric, not in
// cvssData, and there is no "critical" rating.
type metricEntryV2 struct {
	Source       string `json:"source"`
	Type         string `json:"type"`
	BaseSeverity string `json:"baseSeverity"`
	CVSSData     struct {
		BaseScore    float64 `json:"baseScore"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}

type cveWeakness struct {
	Description []langString `json:"description"`
}

type cveRef struct {
	URL string `json:"url"`
}

func parseResponse(body []byte) ([]CVEMatch, int, error) {
	var resp apiResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("nvd: parsing response: %w", err)
	}
	var out []CVEMatch
	for _, v := range resp.Vulns {
		m := CVEMatch{ID: v.CVE.ID}
		for _, d := range v.CVE.Descriptions {
			if d.Lang == "en" {
				m.Description = d.Value
				break
			}
		}
		applyCVSS(&m, v.CVE.Metrics)
		for _, w := range v.CVE.Weaknesses {
			for _, d := range w.Description {
				if d.Lang == "en" && strings.HasPrefix(d.Value, "CWE-") {
					m.CWEs = append(m.CWEs, d.Value)
				}
			}
		}
		for _, r := range v.CVE.References {
			m.References = append(m.References, r.URL)
		}
		out = append(out, m)
	}
	return out, resp.TotalResults, nil
}

// metricCandidate is the entry chosen for one CVSS version.
type metricCandidate struct {
	listedVersion string // version of the cvssMetricVxx array it came from
	score         float64
	severity      string
	vector        string
}

const primaryMetric = "Primary"

// applyCVSS sets m's headline CVSS score and its alternatives from the
// NVD metrics. Within a version the Primary (NVD) entry wins over a
// Secondary (CNA) one, else the first entry; across versions the newest
// wins (4.0 > 3.1 > 3.0 > 2.0), with the version taken from the vector
// itself, not from the array NVD listed it in.
func applyCVSS(m *CVEMatch, metrics cveMetrics) {
	var candidates []metricCandidate
	if e, ok := pickMetric(metrics.V40); ok {
		candidates = append(candidates, metricCandidate{cvss.V40, e.CVSSData.BaseScore, e.CVSSData.BaseSeverity, e.CVSSData.VectorString})
	}
	if e, ok := pickMetric(metrics.V31); ok {
		candidates = append(candidates, metricCandidate{cvss.V31, e.CVSSData.BaseScore, e.CVSSData.BaseSeverity, e.CVSSData.VectorString})
	}
	if e, ok := pickMetric(metrics.V30); ok {
		candidates = append(candidates, metricCandidate{cvss.V30, e.CVSSData.BaseScore, e.CVSSData.BaseSeverity, e.CVSSData.VectorString})
	}
	if e, ok := pickMetricV2(metrics.V2); ok {
		candidates = append(candidates, metricCandidate{cvss.V2, e.CVSSData.BaseScore, e.BaseSeverity, e.CVSSData.VectorString})
	}

	var scored []scoredMetric
	seen := map[string]bool{}
	for _, c := range candidates {
		s := scoreMetric(c)
		if seen[s.version] {
			continue
		}
		seen[s.version] = true
		scored = append(scored, s)
	}
	sort.SliceStable(scored, func(i, j int) bool { return versionRank(scored[i].version) < versionRank(scored[j].version) })
	if len(scored) == 0 {
		return
	}
	head := scored[0]
	m.CVSSScore, m.CVSSVector, m.CVSSVersion, m.Severity = head.score, head.vector, head.version, head.severity
	if head.mismatch {
		m.ReportedScore = head.reported
		m.ScoreNote = fmt.Sprintf("%q: NVD lists CVSS %s score %.1f but its vector %s computes %.1f; using the computed score",
			m.ID, head.version, head.reported, head.vector, head.score)
	}
	for _, s := range scored[1:] {
		m.CVSSAlt = append(m.CVSSAlt, core.CVSSScore{Version: s.version, Score: s.score, Vector: s.vector})
	}
}

type scoredMetric struct {
	version  string
	score    float64
	severity string
	vector   string
	reported float64 // NVD's baseScore
	mismatch bool    // reported disagrees with the vector
}

// scoreMetric scores c's vector. An unparseable vector keeps NVD's score
// and severity (and the vector itself, if it is not oversized) so the
// finding is never dropped over a malformed metric.
func scoreMetric(c metricCandidate) scoredMetric {
	info, err := cvss.Parse(c.vector)
	if err != nil {
		vector := c.vector
		if len(vector) > cvss.MaxVectorLen {
			vector = ""
		}
		return scoredMetric{version: c.listedVersion, score: c.score, severity: strings.ToUpper(c.severity), vector: vector, reported: c.score}
	}
	return scoredMetric{
		version:  info.Version,
		score:    info.Base,
		severity: strings.ToUpper(info.Severity),
		vector:   info.Vector,
		reported: c.score,
		mismatch: !info.Matches(c.score),
	}
}

func pickMetric(entries []metricEntry) (metricEntry, bool) {
	for _, e := range entries {
		if strings.EqualFold(e.Type, primaryMetric) {
			return e, true
		}
	}
	if len(entries) > 0 {
		return entries[0], true
	}
	return metricEntry{}, false
}

func pickMetricV2(entries []metricEntryV2) (metricEntryV2, bool) {
	for _, e := range entries {
		if strings.EqualFold(e.Type, primaryMetric) {
			return e, true
		}
	}
	if len(entries) > 0 {
		return entries[0], true
	}
	return metricEntryV2{}, false
}

// versionRank orders CVSS versions newest first.
func versionRank(version string) int {
	switch version {
	case cvss.V40:
		return 0
	case cvss.V31:
		return 1
	case cvss.V30:
		return 2
	case cvss.V2:
		return 3
	default:
		return 4
	}
}

// mapNVDSeverity maps a match's rating onto groma's scale. Without a
// rating, the score is rated under its own CVSS version's bands (v2.0 has
// no Critical band).
func mapNVDSeverity(nvdSev, version string, score float64) core.Severity {
	if nvdSev == "" {
		// No metrics at all (NVD's analysis backlog) is "unrated", not
		// harmless: medium keeps it above --fail-on and severity filters.
		// An explicit 0.0 score under a known version is a real NONE.
		if version == "" && score == 0 {
			return core.SeverityMedium
		}
		nvdSev = cvss.SeverityFor(version, score)
	}
	switch strings.ToUpper(nvdSev) {
	case "NONE":
		return core.SeverityInfo
	case "CRITICAL":
		return core.SeverityCritical
	case "HIGH":
		return core.SeverityHigh
	case "MEDIUM":
		return core.SeverityMedium
	case "LOW":
		return core.SeverityLow
	default:
		if score >= 9.0 {
			return core.SeverityCritical
		} else if score >= 7.0 {
			return core.SeverityHigh
		} else if score >= 4.0 {
			return core.SeverityMedium
		}
		return core.SeverityLow
	}
}

// --- Rate limiting ---

// rateLimit blocks until a request may be issued without exceeding
// c.limit requests in any c.window-long interval. Unlike a fixed window
// reset (which let a burst at the end of one window and another at the
// start of the next through, and let every waiter refill the bucket on
// wake-up), the sliding log re-checks under the lock after every wait, so
// concurrent callers never over-issue.
func (c *Client) rateLimit(ctx context.Context) error {
	c.mu.Lock()
	for {
		now := time.Now()
		cutoff := now.Add(-c.window)
		kept := c.issued[:0]
		for _, t := range c.issued {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		c.issued = kept
		if len(c.issued) < c.limit {
			c.issued = append(c.issued, now)
			c.mu.Unlock()
			return nil
		}
		wait := c.issued[0].Add(c.window).Sub(now)
		c.mu.Unlock()
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
		c.mu.Lock()
	}
}

// --- Disk cache ---

// cacheVersion is mixed into every cache key; bump it whenever the query
// semantics change (it was bumped when isVulnerable/noRejected were added)
// so stale results computed under the old query are not served.
const cacheVersion = "v3" // v3: CVEMatch carries CVSS version and alternatives

func (c *Client) cacheKey(cpeName string) string {
	h := sha256.Sum256([]byte(cacheVersion + "|" + cpeName))
	return fmt.Sprintf("%x", h[:16])
}

func (c *Client) readCache(cpeName string) ([]CVEMatch, bool) {
	if c.CacheDir == "" {
		return nil, false
	}
	path := filepath.Join(c.CacheDir, c.cacheKey(cpeName)+".json")
	info, err := os.Stat(path)
	if err != nil {
		return nil, false
	}
	if time.Since(info.ModTime()) > c.CacheTTL {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var matches []CVEMatch
	if err := json.Unmarshal(data, &matches); err != nil {
		return nil, false
	}
	return matches, true
}

func (c *Client) writeCache(cpeName string, matches []CVEMatch) {
	if c.CacheDir == "" {
		return
	}
	_ = os.MkdirAll(c.CacheDir, 0o700)
	data, err := json.Marshal(matches)
	if err != nil {
		return
	}
	path := filepath.Join(c.CacheDir, c.cacheKey(cpeName)+".json")
	_ = os.WriteFile(path, data, 0o600)
}

// cpeNamePattern is the character allowlist for a CPE name sent to the
// API: CPE 2.3 (or a 2.2 URI) with plain components and '*' wildcards.
var cpeNamePattern = regexp.MustCompile(`^cpe:[A-Za-z0-9._*:/-]+$`)

// versionPattern is the allowlist for a version spliced into a CPE name.
// The version comes from an untrusted service banner: CPE metacharacters
// (':' field separator, '*'/'?' wildcards, '\' escape, and anything
// else the CPE 2.3 formatted-string binding would need escaped) would let
// a hostile banner rewrite the query or widen it to every version.
var versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// cpeComponentPattern is the allowlist for a CPE 2.2 component taken from
// the fingerprinter's CPE.
var cpeComponentPattern = regexp.MustCompile(`^[a-z0-9._-]*$`)

// suffixUpdateCPEs are the products whose NVD CPE dictionary entries keep
// a release's patch suffix in the update field rather than the version:
// OpenSSH 8.9p1 is cpe:2.3:a:openbsd:openssh:8.9:p1:..., ProFTPD 1.3.5b
// is cpe:2.3:a:proftpd:proftpd:1.3.5:b:... (whereas e.g. OpenSSL keeps
// "1.1.1k" whole in the version field, so it is not listed).
var suffixUpdateCPEs = map[string]*regexp.Regexp{
	"openbsd:openssh": regexp.MustCompile(`^(\d+(?:\.\d+)*)(p\d+)$`),
	"proftpd:proftpd": regexp.MustCompile(`^(\d+(?:\.\d+)*)([a-z]|rc\d+)$`),
	"ntp:ntp":         regexp.MustCompile(`^(\d+(?:\.\d+)*)(p\d+)$`),
}

// CPENames converts a CPE 2.2 URI (as nmap and groma's banner
// fingerprinter produce) to the CPE 2.3 names to query NVD with, best
// first, splicing in version. For a product whose NVD dictionary splits a
// patch suffix into the update field, the split name comes first and the
// unsplit one follows as a fallback (NVD match criteria are not uniform
// across CVEs). An unsafe version is an error, never passed through.
//
//	"cpe:/a:openbsd:openssh", "8.9p1" → [cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*,
//	                                     cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*]
//	"cpe:/a:apache:http_server", "2.4.49" → [cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*]
func CPENames(cpe22, version string) ([]string, error) {
	version = strings.TrimSpace(version)
	if version != "" && !versionPattern.MatchString(version) {
		return nil, fmt.Errorf("nvd: refusing unsafe version %q", version)
	}
	parts, err := cpe23Parts(cpe22)
	if err != nil {
		return nil, err
	}
	if version != "" && (parts[3] == "*" || parts[3] == "") {
		parts[3] = version
	}
	names := cpeNamesFor(parts)
	// NVD files some products under a different vendor than the one the
	// fingerprint (and older CVEs) use; the first non-empty answer wins, so
	// the alternates only matter when the primary name has no CVEs.
	for _, alt := range vendorAliases[parts[1]+":"+parts[2]] {
		v, p, _ := strings.Cut(alt, ":")
		aliased := append([]string(nil), parts...)
		aliased[1], aliased[2] = v, p
		names = append(names, cpeNamesFor(aliased)...)
	}
	return names, nil
}

// vendorAliases maps a fingerprint's vendor:product to the vendor:product
// NVD uses for newer releases: MySQL 5.5+ is oracle:mysql, nginx 1.x
// since F5's acquisition is f5:nginx.
var vendorAliases = map[string][]string{
	"mysql:mysql": {"oracle:mysql"},
	"nginx:nginx": {"f5:nginx"},
}

// cpeNamesFor returns the split-update name (when the product needs one)
// followed by the unsplit name for the CPE 2.3 fields in parts.
func cpeNamesFor(parts []string) []string {
	unsplit := "cpe:2.3:" + strings.Join(parts, ":")
	if re, ok := suffixUpdateCPEs[parts[1]+":"+parts[2]]; ok && (parts[4] == "*" || parts[4] == "") {
		if m := re.FindStringSubmatch(strings.ToLower(parts[3])); m != nil {
			split := append([]string(nil), parts...)
			split[3], split[4] = m[1], m[2]
			return []string{"cpe:2.3:" + strings.Join(split, ":"), unsplit}
		}
	}
	return []string{unsplit}
}

// CPE22to23 returns the preferred NVD CPE 2.3 name for cpe22 at version
// (the first of CPENames).
func CPE22to23(cpe22, version string) (string, error) {
	names, err := CPENames(cpe22, version)
	if err != nil {
		return "", err
	}
	return names[0], nil
}

// cpe23Parts returns the 11 CPE 2.3 fields (part through other) for a CPE
// 2.2 URI, padded with "*". A CPE that is already 2.3 is split as is.
func cpe23Parts(cpe string) ([]string, error) {
	s := strings.ToLower(strings.TrimSpace(cpe))
	switch {
	case strings.HasPrefix(s, "cpe:2.3:"):
		s = strings.TrimPrefix(s, "cpe:2.3:")
	case strings.HasPrefix(s, "cpe:/"):
		s = strings.TrimPrefix(s, "cpe:/")
	default:
		return nil, fmt.Errorf("nvd: %q is not a CPE name", cpe)
	}
	parts := strings.Split(s, ":")
	if len(parts) < 3 || len(parts) > 11 || parts[1] == "" || parts[2] == "" {
		return nil, fmt.Errorf("nvd: %q is not a CPE name with vendor and product", cpe)
	}
	for i, p := range parts {
		if p == "*" || p == "-" {
			continue
		}
		if !cpeComponentPattern.MatchString(p) {
			return nil, fmt.Errorf("nvd: CPE %q has an unsafe component %q", cpe, parts[i])
		}
	}
	for len(parts) < 11 {
		parts = append(parts, "*")
	}
	return parts, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
