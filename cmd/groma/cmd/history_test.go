package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/history"
	"github.com/TyrusRC/groma/internal/notify"
	"github.com/TyrusRC/groma/internal/reporting"
)

// resetHistoryFlags restores the package-level flag state the tests touch.
func resetHistoryFlags(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv(envNoHistory, "")
	t.Setenv(envWebhookURL, "")
	t.Setenv(envWebhookSecret, "")
	scanNoHistory, scanHistoryKeep, scanAllowIncompleteBaseline = false, history.DefaultKeep, false
	scanWebhooks, scanWebhookInsecure, scanWebhookFormat, scanNotifyOn = nil, false, "generic", "new-high"
	historyFormat, historyFailOnNew, historyAllowIncomplete, historyTrendKey = "text", "", false, ""
	t.Cleanup(func() {
		scanNoHistory, scanHistoryKeep, scanAllowIncompleteBaseline = false, history.DefaultKeep, false
		scanWebhooks, scanWebhookInsecure, scanWebhookFormat, scanNotifyOn = nil, false, "generic", "new-high"
		historyFormat, historyFailOnNew, historyAllowIncomplete, historyTrendKey = "text", "", false, ""
	})
}

func hfinding(port int, typ string, sev core.Severity) *core.Finding {
	f := core.NewFinding(typ, sev)
	f.Host, f.Port, f.Protocol, f.Title = "10.0.0.1", port, "tcp", typ
	return f
}

func hreport(at time.Time, fs ...*core.Finding) *reporting.Report {
	r := reporting.NewReport([]string{"10.0.0.1"}, fs, time.Second)
	r.GeneratedAt = at
	return r
}

type hookCapture struct {
	mu     sync.Mutex
	bodies []notify.Summary
}

func (h *hookCapture) server(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var s notify.Summary
		_ = json.NewDecoder(r.Body).Decode(&s)
		h.mu.Lock()
		h.bodies = append(h.bodies, s)
		h.mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestCmd(out *bytes.Buffer) *cobra.Command {
	c := &cobra.Command{}
	c.SetOut(out)
	c.SetErr(io.Discard)
	return c
}

func TestRecordAndNotifyDiffsAgainstPreviousScan(t *testing.T) {
	resetHistoryFlags(t)
	var hc hookCapture
	srv := hc.server(t)
	scanWebhooks = []string{srv.URL}
	hooks, err := validateNotifyFlags()
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().Add(-time.Hour)
	ctx := context.Background()

	// First scan: no baseline, a high finding counts as new -> notified.
	recordAndNotify(ctx, hreport(base, hfinding(21, "A", core.SeverityHigh)), false, hooks)
	// Second scan: same finding, nothing new -> not notified.
	recordAndNotify(ctx, hreport(base.Add(time.Minute), hfinding(21, "A", core.SeverityHigh)), false, hooks)
	// Third: a new critical appears -> notified with baseline numbers.
	recordAndNotify(ctx, hreport(base.Add(2*time.Minute), hfinding(21, "A", core.SeverityHigh), hfinding(22, "B", core.SeverityCritical)), false, hooks)

	if len(hc.bodies) != 2 {
		t.Fatalf("got %d webhook posts, want 2", len(hc.bodies))
	}
	if hc.bodies[0].HasBaseline || hc.bodies[1].New != 1 || !hc.bodies[1].HasBaseline || hc.bodies[1].NewHighPlus != 1 || hc.bodies[1].ScanID == "" {
		t.Errorf("payloads: %+v", hc.bodies)
	}
	store, _ := history.OpenDefault()
	if all, _ := store.List(); len(all) != 3 {
		t.Errorf("history has %d scans, want 3", len(all))
	}
}

func TestIncompleteScanIsNotABaseline(t *testing.T) {
	resetHistoryFlags(t)
	ctx := context.Background()
	base := time.Now().Add(-time.Hour)
	recordAndNotify(ctx, hreport(base, hfinding(21, "A", core.SeverityHigh)), false, nil)
	recordAndNotify(ctx, hreport(base.Add(time.Minute)), true, nil) // incomplete, empty

	var hc hookCapture
	srv := hc.server(t)
	scanWebhooks, scanNotifyOn = []string{srv.URL}, "always"
	hooks, _ := validateNotifyFlags()
	recordAndNotify(ctx, hreport(base.Add(2*time.Minute), hfinding(21, "A", core.SeverityHigh)), false, hooks)
	if len(hc.bodies) != 1 || hc.bodies[0].New != 0 || hc.bodies[0].Resolved != 0 {
		t.Errorf("baseline should be the complete scan: %+v", hc.bodies)
	}
	store, _ := history.OpenDefault()
	all, _ := store.List()
	if len(all) != 3 || !all[1].Incomplete {
		t.Errorf("incomplete scan must be saved and flagged: %+v", all)
	}
}

func TestNoHistoryFlagAndEnv(t *testing.T) {
	for _, mode := range []string{"flag", "env"} {
		resetHistoryFlags(t)
		if mode == "flag" {
			scanNoHistory = true
		} else {
			t.Setenv(envNoHistory, "1")
		}
		recordAndNotify(context.Background(), hreport(time.Now(), hfinding(21, "A", core.SeverityHigh)), false, nil)
		store, _ := history.OpenDefault()
		if all, _ := store.List(); len(all) != 0 {
			t.Errorf("%s: scan saved despite opt-out", mode)
		}
	}
}

func TestWebhookFailureDoesNotPanicOrBlockHistory(t *testing.T) {
	resetHistoryFlags(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	scanWebhooks = []string{srv.URL}
	hooks, _ := validateNotifyFlags()
	recordAndNotify(context.Background(), hreport(time.Now(), hfinding(21, "A", core.SeverityHigh)), false, hooks)
	store, _ := history.OpenDefault()
	if all, _ := store.List(); len(all) != 1 {
		t.Error("history should still be saved when the webhook fails")
	}
}

func TestValidateNotifyFlags(t *testing.T) {
	resetHistoryFlags(t)
	scanNotifyOn = "sometimes"
	if _, err := validateNotifyFlags(); err == nil {
		t.Error("bad --notify-on accepted")
	}
	scanNotifyOn = "new-high"
	scanWebhooks = []string{"http://example.com/x"}
	if _, err := validateNotifyFlags(); err == nil {
		t.Error("plain http to a non-loopback host accepted")
	}
	scanWebhookInsecure = true
	if _, err := validateNotifyFlags(); err != nil {
		t.Errorf("--webhook-insecure should allow http: %v", err)
	}
	scanWebhookInsecure = false
	scanWebhooks = []string{"https://a.example.com/x"}
	t.Setenv(envWebhookURL, "https://a.example.com/x")
	t.Setenv(envWebhookSecret, "k")
	opts, err := validateNotifyFlags()
	if err != nil || len(opts) != 1 || opts[0].Secret != "k" {
		t.Errorf("env merge/dedupe: %+v, %v", opts, err)
	}
}

func seedHistory(t *testing.T) (ids []string) {
	t.Helper()
	ctx := context.Background()
	base := time.Now().Add(-time.Hour)
	recordAndNotify(ctx, hreport(base, hfinding(21, "A", core.SeverityLow)), false, nil)
	recordAndNotify(ctx, hreport(base.Add(time.Minute), hfinding(21, "A", core.SeverityLow), hfinding(22, "B", core.SeverityHigh)), false, nil)
	store, _ := history.OpenDefault()
	all, _ := store.List()
	for _, e := range all {
		ids = append(ids, e.ID)
	}
	return ids
}

func TestHistoryListShowDiffTrend(t *testing.T) {
	resetHistoryFlags(t)
	ids := seedHistory(t)
	var out bytes.Buffer

	if err := runHistoryList(newTestCmd(&out), nil); err != nil || !strings.Contains(out.String(), ids[0]) || !strings.Contains(out.String(), ids[1]) {
		t.Fatalf("list: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := runHistoryShow(newTestCmd(&out), []string{ids[1]}); err != nil || !strings.Contains(out.String(), ids[1]) {
		t.Fatalf("show: %v\n%s", err, out.String())
	}
	out.Reset()
	historyFormat = "json"
	if err := runHistoryTrend(newTestCmd(&out), nil); err != nil {
		t.Fatal(err)
	}
	var pts []history.TrendPoint
	if err := json.Unmarshal(out.Bytes(), &pts); err != nil || len(pts) != 2 || pts[1].New != 1 || pts[1].Counts.High != 1 {
		t.Fatalf("trend json: %v %+v", err, pts)
	}
	historyFormat = "text"
	out.Reset()
	if err := runHistoryTrend(newTestCmd(&out), nil); err != nil || !strings.Contains(out.String(), "RESOLVED") {
		t.Fatalf("trend text: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := runHistoryDiff(newTestCmd(&out), nil); err != nil || !strings.Contains(out.String(), "1 new") {
		t.Fatalf("diff default pair: %v\n%s", err, out.String())
	}
}

func TestHistoryDiffFailOnNew(t *testing.T) {
	resetHistoryFlags(t)
	seedHistory(t)
	var out bytes.Buffer
	historyFailOnNew = "high"
	err := runHistoryDiff(newTestCmd(&out), nil)
	var ge *gateError
	if !errors.As(err, &ge) || ge.Count != 1 {
		t.Fatalf("want gateError(1), got %v", err)
	}
	historyFailOnNew = "critical"
	if err := runHistoryDiff(newTestCmd(&out), nil); err != nil {
		t.Errorf("no new critical, got %v", err)
	}
	historyFailOnNew = "bogus"
	if err := runHistoryDiff(newTestCmd(&out), nil); err == nil {
		t.Error("invalid --fail-on-new accepted")
	}
}

func TestHistoryDiffNeedsCompleteBaseline(t *testing.T) {
	resetHistoryFlags(t)
	ctx := context.Background()
	base := time.Now().Add(-time.Hour)
	recordAndNotify(ctx, hreport(base, hfinding(21, "A", core.SeverityLow)), true, nil) // incomplete only
	recordAndNotify(ctx, hreport(base.Add(time.Minute), hfinding(21, "A", core.SeverityLow)), false, nil)
	var out bytes.Buffer
	if err := runHistoryDiff(newTestCmd(&out), nil); err == nil {
		t.Error("incomplete scan used as baseline without --allow-incomplete-baseline")
	}
	historyAllowIncomplete = true
	if err := runHistoryDiff(newTestCmd(&out), nil); err != nil {
		t.Errorf("with --allow-incomplete-baseline: %v", err)
	}
}

func TestHistoryPrune(t *testing.T) {
	resetHistoryFlags(t)
	seedHistory(t)
	var out bytes.Buffer
	historyPruneKeep = 1
	if err := runHistoryPrune(newTestCmd(&out), nil); err != nil || !strings.Contains(out.String(), "pruned 1") {
		t.Fatalf("prune: %v %s", err, out.String())
	}
	historyPruneKeep = 0
	if err := runHistoryPrune(newTestCmd(&out), nil); err == nil {
		t.Error("--keep 0 accepted")
	}
	historyPruneKeep = history.DefaultKeep
}

func TestHistoryEmptyStore(t *testing.T) {
	resetHistoryFlags(t)
	var out bytes.Buffer
	if err := runHistoryList(newTestCmd(&out), nil); err != nil || !strings.Contains(out.String(), "no scans recorded yet") {
		t.Errorf("empty list: %v %q", err, out.String())
	}
	if err := runHistoryDiff(newTestCmd(&out), nil); !errors.Is(err, errNoScans) {
		t.Errorf("diff on empty history: %v, want errNoScans", err)
	}
	if err := runHistoryDiff(newTestCmd(&out), []string{"a", "b"}); !errors.Is(err, errNoScans) {
		t.Errorf("diff <a> <b> on empty history: %v, want errNoScans", err)
	}
	out.Reset()
	if err := runHistoryShow(newTestCmd(&out), []string{"20260101"}); err != nil || !strings.Contains(out.String(), "no scans recorded yet") {
		t.Errorf("empty show: %v %q", err, out.String())
	}
	historyFormat = "json"
	out.Reset()
	if err := runHistoryShow(newTestCmd(&out), []string{"x"}); err != nil || strings.TrimSpace(out.String()) != "null" {
		t.Errorf("empty show json: %v %q", err, out.String())
	}
	historyFormat = "text"
	if err := runHistoryTrend(newTestCmd(&out), nil); !errors.Is(err, errNoScans) {
		t.Errorf("trend on empty history: %v", err)
	}
}

func TestHistoryDiffNeedsTwoScans(t *testing.T) {
	resetHistoryFlags(t)
	store, err := history.OpenDefault()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(history.NewEntry(hreport(time.Now()), "", false), 0); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runHistoryDiff(newTestCmd(&out), nil); err == nil || !strings.Contains(err.Error(), "no earlier") {
		t.Errorf("single-scan diff: %v", err)
	}
}

func TestRecordAndNotifyUsesLegacyKeyBaseline(t *testing.T) {
	resetHistoryFlags(t)
	var hc hookCapture
	srv := hc.server(t)
	scanWebhooks, scanWebhookInsecure, scanNotifyOn = []string{srv.URL}, true, "always"
	store, err := history.OpenDefault()
	if err != nil {
		t.Fatal(err)
	}
	targets := []string{"10.0.0.5/24"} // normalizes to 10.0.0.0/24, so its key changed
	// A baseline written by an older version, filed under the as-typed key.
	legacySum := sha256.Sum256([]byte("10.0.0.5/24"))
	old := history.NewEntry(reporting.NewReport(targets, core.Findings{hfinding(22, "ssh", core.SeverityLow)}, time.Second), "", false)
	old.TargetKey = hex.EncodeToString(legacySum[:6])
	old.Timestamp = time.Now().Add(-time.Hour)
	if err := store.Save(old, 0); err != nil {
		t.Fatal(err)
	}
	rep := reporting.NewReport(targets, core.Findings{hfinding(80, "x", core.SeverityHigh)}, time.Second)
	hooks, _ := validateNotifyFlags()
	recordAndNotify(context.Background(), rep, false, hooks)
	if len(hc.bodies) != 1 || !hc.bodies[0].HasBaseline || hc.bodies[0].Resolved != 1 {
		t.Fatalf("legacy-key scan not used as baseline: %+v", hc.bodies)
	}
}

func TestWarnIncomparableFlagsTargetAndOptionMismatch(t *testing.T) {
	at := time.Now()
	a := history.NewEntry(hreport(at), "opts-a", false)
	b := history.NewEntry(hreport(at.Add(time.Minute)), "opts-a", false)
	var buf bytes.Buffer
	warnIncomparable(&buf, a, b)
	if buf.Len() != 0 {
		t.Fatalf("same targets and options must not warn, got %q", buf.String())
	}
	other := reporting.NewReport([]string{"10.0.0.2"}, nil, time.Second)
	c := history.NewEntry(other, "opts-b", false)
	warnIncomparable(&buf, a, c)
	if !strings.Contains(buf.String(), "different targets") || !strings.Contains(buf.String(), "different scan options") {
		t.Fatalf("want target and option warnings, got %q", buf.String())
	}
}
