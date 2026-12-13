package intel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// EPSSScore is one CVE's EPSS probability and percentile, both in [0,1].
type EPSSScore struct {
	EPSS       float64 `json:"epss"`
	Percentile float64 `json:"percentile"`
}

// epssCacheEntry records a lookup result, including "FIRST has no score
// for this CVE" (Known=false), so a scoreless CVE is not re-queried on
// every scan.
type epssCacheEntry struct {
	Score     EPSSScore `json:"score"`
	Known     bool      `json:"known"`
	FetchedAt time.Time `json:"fetched_at"`
}

type epssCache struct {
	Version int                       `json:"version"`
	Entries map[string]epssCacheEntry `json:"entries"`
}

// epssCacheMaxAge bounds cache growth: entries this old are pruned on write
// (they are long past any TTL and only kept as an offline fallback).
const epssCacheMaxAge = 30 * 24 * time.Hour

// EPSS returns scores for the given CVE ids, keyed by normalized id. Ids
// that are not well-formed CVEs are ignored; CVEs FIRST has no score for
// are absent from the result. Fresh cached scores are reused, the rest are
// fetched in batches of at most 100. A failed batch falls back to stale
// cached scores and is reported in err, alongside whatever did succeed —
// callers should use the returned map even when err is non-nil.
func (c *Client) EPSS(ctx context.Context, ids []string) (map[string]EPSSScore, error) {
	wanted := normalizeCVEs(ids)
	out := make(map[string]EPSSScore, len(wanted))
	if len(wanted) == 0 {
		return out, nil
	}

	cache := epssCache{Version: cacheVersion}
	if !c.readCache(epssCacheFile, &cache) || cache.Version != cacheVersion || cache.Entries == nil {
		cache = epssCache{Version: cacheVersion, Entries: map[string]epssCacheEntry{}}
	}

	now := c.now()
	var need []string
	for _, id := range wanted {
		e, ok := cache.Entries[id]
		if ok && now.Sub(e.FetchedAt) < c.EPSSTTL {
			if e.Known {
				out[id] = e.Score
			}
			continue
		}
		need = append(need, id)
	}
	if len(need) == 0 {
		return out, nil
	}

	useStale := func(ids []string) (missing int) {
		for _, id := range ids {
			e, ok := cache.Entries[id]
			switch {
			case !ok:
				missing++
			case e.Known:
				out[id] = e.Score
			}
		}
		return missing
	}

	if c.Offline {
		if useStale(need) > 0 {
			return out, ErrOffline
		}
		return out, nil
	}

	var errs []error
	updated := false
	for start := 0; start < len(need); start += maxEPSSBatch {
		end := min(start+maxEPSSBatch, len(need))
		batch := need[start:end]
		scores, err := c.fetchEPSS(ctx, batch)
		if err != nil {
			errs = append(errs, err)
			useStale(batch)
			if ctx.Err() != nil {
				useStale(need[end:])
				break
			}
			continue
		}
		fetchedAt := c.now()
		for _, id := range batch {
			s, known := scores[id]
			cache.Entries[id] = epssCacheEntry{Score: s, Known: known, FetchedAt: fetchedAt}
			if known {
				out[id] = s
			}
		}
		updated = true
	}
	if updated {
		pruneEPSSCache(cache.Entries, c.now())
		_ = c.writeCache(epssCacheFile, cache)
	}
	return out, errors.Join(errs...)
}

func pruneEPSSCache(entries map[string]epssCacheEntry, now time.Time) {
	for id, e := range entries {
		if now.Sub(e.FetchedAt) > epssCacheMaxAge {
			delete(entries, id)
		}
	}
}

// normalizeCVEs upper-cases, validates and de-duplicates ids, sorted for
// deterministic batching.
func normalizeCVEs(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	var out []string
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if !IsCVE(id) || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// fetchEPSS queries one batch. Every id has already passed IsCVE, so
// joining them into the query string cannot inject anything.
func (c *Client) fetchEPSS(ctx context.Context, batch []string) (map[string]EPSSScore, error) {
	for _, id := range batch {
		if !IsCVE(id) {
			return nil, fmt.Errorf("intel: refusing malformed CVE id %q", id)
		}
	}
	reqURL := c.EPSSURL + "?cve=" + strings.Join(batch, ",")
	body, err := c.get(ctx, reqURL, maxEPSSBytes)
	if err != nil {
		return nil, err
	}
	return parseEPSS(body, batch)
}

type epssResponse struct {
	Data *[]epssRow `json:"data"`
}

type epssRow struct {
	CVE        string    `json:"cve"`
	EPSS       flexFloat `json:"epss"`
	Percentile flexFloat `json:"percentile"`
}

// parseEPSS validates a response: rows for CVEs not in the request, or with
// a probability outside [0,1], are ignored.
func parseEPSS(body []byte, requested []string) (map[string]EPSSScore, error) {
	var resp epssResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("intel: parsing EPSS response: %w", err)
	}
	if resp.Data == nil {
		return nil, errors.New("intel: EPSS response has no data array")
	}
	asked := make(map[string]bool, len(requested))
	for _, id := range requested {
		asked[id] = true
	}
	out := make(map[string]EPSSScore, len(*resp.Data))
	for _, row := range *resp.Data {
		id := strings.ToUpper(strings.TrimSpace(row.CVE))
		if !asked[id] || !inUnitRange(float64(row.EPSS)) || !inUnitRange(float64(row.Percentile)) {
			continue
		}
		out[id] = EPSSScore{EPSS: float64(row.EPSS), Percentile: float64(row.Percentile)}
	}
	return out, nil
}

func inUnitRange(v float64) bool {
	return !math.IsNaN(v) && v >= 0 && v <= 1
}

// flexFloat accepts a JSON number or a numeric string (FIRST encodes
// scores as strings, e.g. "0.974730000"). An unparseable value decodes to
// NaN so parseEPSS drops that one row instead of failing the whole batch.
type flexFloat float64

func (f *flexFloat) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		b = []byte(s)
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
	if err != nil {
		v = math.NaN()
	}
	*f = flexFloat(v)
	return nil
}
