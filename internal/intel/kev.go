package intel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// KEVEntry is the subset of a CISA KEV catalog record groma reports.
type KEVEntry struct {
	DueDate         string   `json:"due_date,omitempty"`   // YYYY-MM-DD remediation deadline for US federal agencies
	DateAdded       string   `json:"date_added,omitempty"` // YYYY-MM-DD
	KnownRansomware bool     `json:"known_ransomware,omitempty"`
	References      []string `json:"references,omitempty"` // HTTPS links from the record's notes
}

// kevCache is the on-disk form of the parsed catalog.
type kevCache struct {
	Version   int                 `json:"version"`
	FetchedAt time.Time           `json:"fetched_at"`
	Entries   map[string]KEVEntry `json:"entries"`
}

const (
	maxKEVRefs   = 5
	maxRefLength = 2048
)

// KEV returns the catalog keyed by CVE id. A fresh cache is served without
// a request; a failed fetch falls back to a stale cache (with stale=true)
// so a flaky network still yields the last known catalog.
func (c *Client) KEV(ctx context.Context) (entries map[string]KEVEntry, stale bool, err error) {
	var cached kevCache
	haveCache := c.readCache(kevCacheFile, &cached) && cached.Version == cacheVersion && cached.Entries != nil
	c.kevFetchedAt = cached.FetchedAt
	if haveCache && c.now().Sub(cached.FetchedAt) < c.KEVTTL {
		return cached.Entries, false, nil
	}
	if c.Offline {
		if haveCache {
			return cached.Entries, true, nil
		}
		return nil, false, ErrOffline
	}

	fresh, fetchErr := c.fetchKEV(ctx)
	if fetchErr != nil {
		if haveCache {
			return cached.Entries, true, fetchErr
		}
		return nil, false, fetchErr
	}
	c.kevFetchedAt = c.now()
	_ = c.writeCache(kevCacheFile, kevCache{Version: cacheVersion, FetchedAt: c.kevFetchedAt, Entries: fresh})
	return fresh, false, nil
}

// KEVFetchedAt is when the catalog the last KEV call returned was downloaded.
func (c *Client) KEVFetchedAt() time.Time { return c.kevFetchedAt }

func (c *Client) fetchKEV(ctx context.Context) (map[string]KEVEntry, error) {
	body, err := c.get(ctx, c.KEVURL, maxKEVBytes)
	if err != nil {
		return nil, err
	}
	return parseKEV(body)
}

// kevFeed mirrors the CISA KEV JSON schema (only the fields used).
type kevFeed struct {
	Vulnerabilities *[]kevRecord `json:"vulnerabilities"`
}

type kevRecord struct {
	CVEID           string `json:"cveID"`
	DateAdded       string `json:"dateAdded"`
	DueDate         string `json:"dueDate"`
	KnownRansomware string `json:"knownRansomwareCampaignUse"`
	Notes           string `json:"notes"`
}

// parseKEV validates and converts the feed. Records with a malformed CVE id
// are dropped; malformed dates are blanked rather than trusted.
func parseKEV(body []byte) (map[string]KEVEntry, error) {
	var feed kevFeed
	if err := json.Unmarshal(body, &feed); err != nil {
		return nil, fmt.Errorf("intel: parsing KEV feed: %w", err)
	}
	if feed.Vulnerabilities == nil {
		return nil, errors.New("intel: KEV feed has no vulnerabilities array")
	}
	out := make(map[string]KEVEntry, len(*feed.Vulnerabilities))
	for _, rec := range *feed.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(rec.CVEID))
		if !IsCVE(id) {
			continue
		}
		out[id] = KEVEntry{
			DueDate:         validDate(rec.DueDate),
			DateAdded:       validDate(rec.DateAdded),
			KnownRansomware: strings.EqualFold(strings.TrimSpace(rec.KnownRansomware), "known"),
			References:      httpsLinks(rec.Notes, maxKEVRefs),
		}
	}
	if len(out) == 0 {
		return nil, errors.New("intel: KEV feed contained no valid entries")
	}
	return out, nil
}

// validDate returns s if it is a YYYY-MM-DD date, else "".
func validDate(s string) string {
	s = strings.TrimSpace(s)
	if _, err := time.Parse("2006-01-02", s); err != nil {
		return ""
	}
	return s
}

// httpsLinks extracts up to max well-formed HTTPS URLs from free text (the
// KEV "notes" field separates links with spaces and semicolons).
func httpsLinks(text string, max int) []string {
	var out []string
	fields := strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == ';' || r == '\n' || r == '\t' || r == ','
	})
	for _, f := range fields {
		if len(out) >= max {
			break
		}
		if len(f) > maxRefLength || !strings.HasPrefix(f, "https://") {
			continue
		}
		u, err := url.Parse(f)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			continue
		}
		out = append(out, u.String())
	}
	return out
}
