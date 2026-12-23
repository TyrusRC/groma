package intel

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/core"
)

const kevFixture = `{"title":"CISA KEV","count":3,"vulnerabilities":[
 {"cveID":"CVE-2024-6387","dateAdded":"2024-07-10","dueDate":"2024-07-31","knownRansomwareCampaignUse":"Known","notes":"https://example.com/advisory ; javascript:alert(1); http://insecure.example.com/x; https://nvd.nist.gov/vuln/detail/CVE-2024-6387"},
 {"cveID":"cve-2021-41773","dateAdded":"2021-11-03","dueDate":"not-a-date","knownRansomwareCampaignUse":"Unknown","notes":""},
 {"cveID":"CVE-2024-6387&evil=1","dateAdded":"2024-07-10","dueDate":"2024-07-31"}
]}`

// newTestClient returns a client wired to srv (a TLS httptest server) with
// a temp cache dir and a controllable clock.
func newTestClient(t *testing.T, srv *httptest.Server) (*Client, *time.Time) {
	t.Helper()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	c := NewClient(t.TempDir())
	c.KEVURL = srv.URL + "/kev.json"
	c.EPSSURL = srv.URL + "/epss"
	c.http = newHTTPClient(srv.Client().Transport)
	c.now = func() time.Time { return now }
	return c, &now
}

func TestKEVFetchParseAndCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, kevFixture)
	}))
	defer srv.Close()
	c, now := newTestClient(t, srv)

	kev, stale, err := c.KEV(context.Background())
	if err != nil || stale {
		t.Fatalf("KEV: err=%v stale=%v", err, stale)
	}
	if len(kev) != 2 {
		t.Fatalf("want 2 valid entries (malformed id dropped), got %d: %+v", len(kev), kev)
	}
	e := kev["CVE-2024-6387"]
	if e.DueDate != "2024-07-31" || e.DateAdded != "2024-07-10" || !e.KnownRansomware {
		t.Errorf("unexpected entry: %+v", e)
	}
	wantRefs := []string{"https://example.com/advisory", "https://nvd.nist.gov/vuln/detail/CVE-2024-6387"}
	if strings.Join(e.References, " ") != strings.Join(wantRefs, " ") {
		t.Errorf("references = %v, want only HTTPS links %v", e.References, wantRefs)
	}
	if got := kev["CVE-2021-41773"]; got.DueDate != "" {
		t.Errorf("a malformed due date must be blanked, got %q", got.DueDate)
	}

	// Within the TTL the cache answers.
	if _, _, err := c.KEV(context.Background()); err != nil || hits.Load() != 1 {
		t.Fatalf("expected a cache hit, err=%v hits=%d", err, hits.Load())
	}
	// Past the TTL it refetches.
	*now = now.Add(25 * time.Hour)
	if _, _, err := c.KEV(context.Background()); err != nil || hits.Load() != 2 {
		t.Fatalf("expected a refetch after TTL, err=%v hits=%d", err, hits.Load())
	}
}

func TestKEVFallsBackToStaleCacheOnFailure(t *testing.T) {
	var fail atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, kevFixture)
	}))
	defer srv.Close()
	c, now := newTestClient(t, srv)
	if _, _, err := c.KEV(context.Background()); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	*now = now.Add(48 * time.Hour)
	kev, stale, err := c.KEV(context.Background())
	if err == nil || !stale || len(kev) != 2 {
		t.Fatalf("want stale cache + error, got len=%d stale=%v err=%v", len(kev), stale, err)
	}
}

func TestKEVOffline(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, kevFixture)
	}))
	defer srv.Close()
	c, now := newTestClient(t, srv)
	c.Offline = true
	if _, _, err := c.KEV(context.Background()); !errors.Is(err, ErrOffline) {
		t.Fatalf("offline with empty cache: want ErrOffline, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("offline mode touched the network")
	}

	c.Offline = false
	if _, _, err := c.KEV(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.Offline = true
	fetched := *now
	*now = now.Add(30 * 24 * time.Hour)
	kev, stale, err := c.KEV(context.Background())
	if err != nil || !stale || len(kev) != 2 || hits.Load() != 1 {
		t.Fatalf("offline should serve the stale cache: len=%d stale=%v err=%v hits=%d", len(kev), stale, err, hits.Load())
	}
	f := core.NewFinding("CVE-2024-6387", core.SeverityHigh)
	if res := Enrich(context.Background(), c, core.Findings{f}); !f.KEV || !res.KEVFetchedAt.Equal(fetched) {
		t.Errorf("the age of a stale catalog must be reported: fetched at %v, want %v", res.KEVFetchedAt, fetched)
	}
}

func TestKEVRejectsMalformedFeeds(t *testing.T) {
	for name, body := range map[string]string{
		"not json":      `<html>`,
		"no array":      `{"title":"x"}`,
		"no valid rows": `{"vulnerabilities":[{"cveID":"bogus"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, body)
			}))
			defer srv.Close()
			c, _ := newTestClient(t, srv)
			if _, _, err := c.KEV(context.Background()); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestGetEnforcesHTTPSAndSizeLimit(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, kevFixture)
	}))
	defer plain.Close()
	c := NewClient("")
	c.KEVURL = plain.URL
	if _, _, err := c.KEV(context.Background()); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
		t.Fatalf("plain HTTP must be refused, got %v", err)
	}

	big := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("x", 2048))
	}))
	defer big.Close()
	c2, _ := newTestClient(t, big)
	if _, err := c2.get(context.Background(), big.URL, 1024); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized body must be refused, got %v", err)
	}
}

func TestRedirectToHTTPRefused(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, kevFixture)
	}))
	defer plain.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusFound)
	}))
	defer srv.Close()
	c, _ := newTestClient(t, srv)
	if _, _, err := c.KEV(context.Background()); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
		t.Fatalf("a redirect to HTTP must be refused, got %v", err)
	}
}

func TestEPSSBatchingValidationAndCache(t *testing.T) {
	var mu sync.Mutex
	var queries []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("cve")
		mu.Lock()
		queries = append(queries, q)
		mu.Unlock()
		var rows []string
		for _, id := range strings.Split(q, ",") {
			switch id {
			case "CVE-2020-0003":
				continue // FIRST has no score for it
			case "CVE-2020-0004":
				rows = append(rows, `{"cve":"CVE-2020-0004","epss":"1.5","percentile":"0.9"}`) // out of range
			default:
				rows = append(rows, fmt.Sprintf(`{"cve":%q,"epss":"0.25","percentile":0.75}`, id))
			}
		}
		rows = append(rows, `{"cve":"CVE-1999-9999","epss":"0.99","percentile":"0.99"}`) // not requested
		fmt.Fprintf(w, `{"status":"OK","data":[%s]}`, strings.Join(rows, ","))
	}))
	defer srv.Close()
	c, now := newTestClient(t, srv)

	ids := []string{"cve-2020-0001", "CVE-2020-0003", "CVE-2020-0004", "CVE-2020-0001", "not-a-cve", "CVE-2020-0001,CVE-2020-0002"}
	for i := 0; i < 230; i++ {
		ids = append(ids, fmt.Sprintf("CVE-2021-%04d", 1000+i))
	}
	scores, err := c.EPSS(context.Background(), ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(queries) != 3 {
		t.Fatalf("233 distinct ids need 3 batches, got %d", len(queries))
	}
	for _, q := range queries {
		if n := len(strings.Split(q, ",")); n > maxEPSSBatch {
			t.Errorf("batch of %d exceeds %d", n, maxEPSSBatch)
		}
		if strings.Contains(q, "not-a-cve") {
			t.Error("a malformed id reached the request URL")
		}
	}
	if s := scores["CVE-2020-0001"]; s.EPSS != 0.25 || s.Percentile != 0.75 {
		t.Errorf("CVE-2020-0001 = %+v", s)
	}
	for _, id := range []string{"CVE-2020-0003", "CVE-2020-0004", "CVE-1999-9999"} {
		if _, ok := scores[id]; ok {
			t.Errorf("%s must not be scored", id)
		}
	}

	// Everything (including the scoreless CVE) is cached: no new request.
	if _, err := c.EPSS(context.Background(), ids); err != nil || len(queries) != 3 {
		t.Fatalf("expected cache hits, err=%v queries=%d", err, len(queries))
	}
	*now = now.Add(25 * time.Hour)
	if _, err := c.EPSS(context.Background(), []string{"CVE-2020-0001"}); err != nil || len(queries) != 4 {
		t.Fatalf("expected a refetch after TTL, err=%v queries=%d", err, len(queries))
	}
}

func TestEPSSFailureFallsBackAndOffline(t *testing.T) {
	var fail atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "nope", http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, `{"data":[{"cve":"CVE-2020-0001","epss":0.5,"percentile":0.9}]}`)
	}))
	defer srv.Close()
	c, now := newTestClient(t, srv)
	if _, err := c.EPSS(context.Background(), []string{"CVE-2020-0001"}); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	*now = now.Add(48 * time.Hour)
	scores, err := c.EPSS(context.Background(), []string{"CVE-2020-0001", "CVE-2020-0002"})
	if err == nil {
		t.Fatal("expected an error for the failed batch")
	}
	if scores["CVE-2020-0001"].EPSS != 0.5 {
		t.Errorf("stale cached score not used: %+v", scores)
	}

	c.Offline = true
	scores, err = c.EPSS(context.Background(), []string{"CVE-2020-0001", "CVE-2020-0002"})
	if !errors.Is(err, ErrOffline) || scores["CVE-2020-0001"].EPSS != 0.5 {
		t.Fatalf("offline: want cached score + ErrOffline for the uncached id, got %+v %v", scores, err)
	}
}

func TestEPSSRejectsMalformedResponse(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"OK"}`)
	}))
	defer srv.Close()
	c, _ := newTestClient(t, srv)
	if _, err := c.EPSS(context.Background(), []string{"CVE-2020-0001"}); err == nil {
		t.Fatal("a response without a data array must be an error")
	}
}

func TestIsCVE(t *testing.T) {
	for id, want := range map[string]bool{
		"CVE-2024-6387":     true,
		"CVE-2024-1234567":  true,
		"CVE-2024-123":      false,
		"CVE-2024-12345678": false,
		"cve-2024-6387":     false,
		"CVE-2024-6387 ":    false,
		"CVE-2024-6387&x=1": false,
		"open_port":         false,
	} {
		if IsCVE(id) != want {
			t.Errorf("IsCVE(%q) = %v, want %v", id, !want, want)
		}
	}
}

type fakeSource struct {
	kev     map[string]KEVEntry
	kevErr  error
	epss    map[string]EPSSScore
	epssErr error
	asked   []string
}

func (f *fakeSource) KEV(context.Context) (map[string]KEVEntry, bool, error) {
	return f.kev, false, f.kevErr
}

func (f *fakeSource) EPSS(_ context.Context, ids []string) (map[string]EPSSScore, error) {
	f.asked = ids
	return f.epss, f.epssErr
}

func TestEnrichAnnotatesCVEFindingsOnly(t *testing.T) {
	low := core.NewFinding("CVE-2021-41773", core.SeverityMedium)
	low.Remediation = "Upgrade Apache."
	crit := core.NewFinding("CVE-2024-6387", core.SeverityCritical)
	port := core.NewFinding("open_port", core.SeverityInfo)
	src := &fakeSource{
		kev: map[string]KEVEntry{
			"CVE-2021-41773": {DueDate: "2021-11-17", References: []string{"https://example.com/a"}},
			"CVE-2024-6387":  {DueDate: "2024-07-31"},
		},
		epss: map[string]EPSSScore{"CVE-2024-6387": {EPSS: 0.93, Percentile: 0.99}},
	}
	res := Enrich(context.Background(), src, core.Findings{low, crit, port})
	if !res.KEVComplete || !res.EPSSComplete || len(res.Warnings) != 0 || res.CVEs != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if strings.Join(src.asked, ",") != "CVE-2021-41773,CVE-2024-6387" {
		t.Errorf("EPSS asked for %v", src.asked)
	}
	if !crit.KEV || crit.KEVDueDate != "2024-07-31" || crit.EPSS != 0.93 || crit.EPSSPercentile != 0.99 {
		t.Errorf("critical not enriched: %+v", crit)
	}
	if crit.Remediation != "" {
		t.Errorf("a high/critical KEV finding needs no note, got %q", crit.Remediation)
	}
	if !low.KEV || low.Severity != core.SeverityMedium {
		t.Errorf("KEV must not change severity: %+v", low)
	}
	if !strings.Contains(low.Remediation, "Listed in CISA KEV") || !strings.Contains(low.Remediation, "due 2021-11-17") {
		t.Errorf("medium KEV finding lacks the note: %q", low.Remediation)
	}
	if len(low.ExploitRefs) != 1 {
		t.Errorf("exploit refs not copied: %v", low.ExploitRefs)
	}
	before := low.Remediation
	Enrich(context.Background(), src, core.Findings{low})
	if low.Remediation != before {
		t.Errorf("re-enrichment duplicated the note: %q", low.Remediation)
	}
	if port.KEV || port.EPSS != 0 {
		t.Errorf("non-CVE finding was enriched: %+v", port)
	}
}

func TestEnrichFailsOpen(t *testing.T) {
	f := core.NewFinding("CVE-2024-6387", core.SeverityCritical)
	src := &fakeSource{kevErr: errors.New("dns failure"), epssErr: ErrOffline}
	res := Enrich(context.Background(), src, core.Findings{f})
	if res.KEVComplete || res.EPSSComplete || len(res.Warnings) != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if f.KEV || f.EPSS != 0 {
		t.Errorf("finding changed despite failures: %+v", f)
	}
}

func TestEnrichNoCVEsSkipsLookups(t *testing.T) {
	src := &fakeSource{kevErr: errors.New("must not be called")}
	res := Enrich(context.Background(), src, core.Findings{core.NewFinding("open_port", core.SeverityInfo)})
	if !res.KEVComplete || !res.EPSSComplete || len(res.Warnings) != 0 || src.asked != nil {
		t.Fatalf("no CVEs should mean no lookups: %+v", res)
	}
}
