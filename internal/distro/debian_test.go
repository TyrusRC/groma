package distro

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/checks"
)

func loadFixture(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/tracker.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// feedServer serves body over HTTPS and counts requests.
func feedServer(t *testing.T, body []byte) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func newTestTracker(srv *httptest.Server, cacheDir string) *DebianTracker {
	tr := NewDebianTracker(cacheDir)
	tr.URL = srv.URL
	tr.http = newHTTPClient(srv.Client().Transport)
	return tr
}

func bullseyeObs(version string) checks.Observation {
	return checks.Observation{
		Host: "10.0.0.5", Port: 22, Protocol: "tcp", Product: "OpenSSH", Version: "8.4p1",
		Source: checks.SourceBanner, Distro: "Debian",
		DistroPackage: "openssh", DistroVersion: version, DistroRelease: "bullseye",
	}
}

func TestDebianVerdictTable(t *testing.T) {
	srv, _ := feedServer(t, loadFixture(t))
	tr := newTestTracker(srv, "")
	ctx := context.Background()

	cases := []struct {
		name, installed, cve string
		want                 State
		minor                bool
		reason               string
	}{
		{"older than fixed", "1:8.4p1-5+deb11u1", "CVE-2023-38408", StateVulnerable, false, "older than 1:8.4p1-5+deb11u2"},
		{"equal to fixed", "1:8.4p1-5+deb11u2", "CVE-2023-38408", StateFixed, false, "backported fix"},
		{"newer than fixed", "1:8.4p1-5+deb11u7", "CVE-2023-38408", StateFixed, false, ""},
		// +debNNuM is ordered numerically, not as text: u10 > u3.
		{"u10 vs u3", "1:8.4p1-5+deb11u10", "CVE-2023-48795", StateFixed, false, ""},
		{"u2 vs u3", "1:8.4p1-5+deb11u2", "CVE-2023-48795", StateVulnerable, false, ""},
		// The epoch dominates: a version without the "1:" is older.
		{"missing epoch", "8.4p1-5+deb11u7", "CVE-2023-38408", StateVulnerable, false, ""},
		{"no update suffix", "1:8.4p1-5", "CVE-2023-38408", StateVulnerable, false, ""},
		// Raspbian's rebuild suffix sorts after the Debian version it rebuilds.
		{"raspbian rebuild", "1:8.4p1-5+deb11u2+rpt1", "CVE-2023-38408", StateFixed, false, ""},
		{"not affected", "1:8.4p1-5+deb11u7", "CVE-2024-6387", StateNotAffected, false, "not affected"},
		{"open", "1:8.4p1-5+deb11u7", "CVE-2021-41617", StateVulnerable, false, "is open"},
		{"open unimportant", "1:8.4p1-5+deb11u7", "CVE-2023-51767", StateVulnerable, true, "unimportant"},
		{"open no-dsa", "1:8.4p1-5+deb11u7", "CVE-2016-20012", StateVulnerable, true, "Minor issue, postponed"},
		{"undetermined", "1:8.4p1-5+deb11u7", "CVE-2025-26465", StateUnknown, false, "undetermined"},
		{"cve not tracked", "1:8.4p1-5+deb11u7", "CVE-2099-0001", StateUnknown, false, "does not list"},
		// Release absent from the tracker (end of life): only an unstable
		// fix that predates the release's branch point clears it.
		{"eol, fixed before branch", "1:8.4p1-5+deb11u7", "CVE-2020-15778", StateFixed, false, "before bullseye branched at 1:8.4p1-5"},
		{"eol, fixed after branch", "1:8.4p1-5+deb11u7", "CVE-2023-28531", StateUnknown, false, "no longer covers bullseye"},
	}
	for _, tc := range cases {
		v, err := tr.Verdict(ctx, bullseyeObs(tc.installed), tc.cve)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if v.State != tc.want || v.Minor != tc.minor {
			t.Errorf("%s: got %v minor=%v (%s), want %v minor=%v", tc.name, v.State, v.Minor, v.Reason, tc.want, tc.minor)
		}
		if tc.reason != "" && !strings.Contains(v.Reason, tc.reason) {
			t.Errorf("%s: reason %q lacks %q", tc.name, v.Reason, tc.reason)
		}
	}
}

func TestDebianVerdictsNeedDebianReleaseAndPackage(t *testing.T) {
	srv, hits := feedServer(t, loadFixture(t))
	tr := newTestTracker(srv, "")
	ctx := context.Background()

	ubuntu := bullseyeObs("1:8.9p1-3ubuntu0.10")
	ubuntu.Distro, ubuntu.DistroRelease = "Ubuntu", ""
	noRelease := bullseyeObs("1:8.4p1-5")
	noRelease.DistroRelease = ""
	noPackage := bullseyeObs("")
	for name, obs := range map[string]checks.Observation{"ubuntu": ubuntu, "no release": noRelease, "no package": noPackage} {
		v, err := tr.Verdict(ctx, obs, "CVE-2023-38408")
		if err != nil || v.State != StateUnknown {
			t.Errorf("%s: got %v, %v", name, v.State, err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("feed fetched %d times for observations the tracker cannot answer", hits.Load())
	}

	absent := bullseyeObs("1:1.0-1+deb11u1")
	absent.DistroPackage = "no-such-package"
	v, err := tr.Verdict(ctx, absent, "CVE-2023-38408")
	if err != nil || v.State != StateUnknown || !strings.Contains(v.Reason, "no source package") {
		t.Errorf("absent package: %+v, %v", v, err)
	}

	bad := bullseyeObs("1:8.4p1-5")
	bad.DistroPackage = "../etc"
	if _, err := tr.Verdict(ctx, bad, "CVE-2023-38408"); err == nil {
		t.Error("malformed package name accepted")
	}
}

func TestDebianTrackerCacheTTLAndOffline(t *testing.T) {
	srv, hits := feedServer(t, loadFixture(t))
	dir := t.TempDir()
	ctx := context.Background()
	obs := bullseyeObs("1:8.4p1-5+deb11u1")

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	tr := newTestTracker(srv, dir)
	tr.now = func() time.Time { return now }
	if err := tr.Prefetch(ctx, []string{"openssh", "zlib"}); err != nil {
		t.Fatal(err)
	}
	if v, _ := tr.Verdict(ctx, obs, "CVE-2023-38408"); v.State != StateVulnerable {
		t.Fatalf("got %v", v.State)
	}
	if hits.Load() != 1 {
		t.Fatalf("one prefetch of two packages took %d downloads", hits.Load())
	}

	// A new tracker within the TTL is served from the disk cache.
	tr2 := newTestTracker(srv, dir)
	tr2.now = func() time.Time { return now.Add(23 * time.Hour) }
	if v, err := tr2.Verdict(ctx, obs, "CVE-2023-38408"); err != nil || v.State != StateVulnerable {
		t.Fatalf("cached: %v, %v", v.State, err)
	}
	if hits.Load() != 1 {
		t.Errorf("fresh cache refetched (%d downloads)", hits.Load())
	}

	// Past the TTL it refetches.
	tr3 := newTestTracker(srv, dir)
	tr3.now = func() time.Time { return now.Add(25 * time.Hour) }
	if _, err := tr3.Verdict(ctx, obs, "CVE-2023-38408"); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 2 {
		t.Errorf("stale cache not refetched (%d downloads)", hits.Load())
	}

	// Offline: a cache of any age is used, the network never.
	off := newTestTracker(srv, dir)
	off.Offline = true
	off.now = func() time.Time { return now.Add(30 * 24 * time.Hour) }
	if v, err := off.Verdict(ctx, obs, "CVE-2023-38408"); err != nil || v.State != StateVulnerable {
		t.Errorf("offline cached: %v, %v", v.State, err)
	}
	offEmpty := newTestTracker(srv, t.TempDir())
	offEmpty.Offline = true
	v, err := offEmpty.Verdict(ctx, obs, "CVE-2023-38408")
	if !errors.Is(err, ErrOffline) || v.State != StateUnknown {
		t.Errorf("offline without cache: %v, %v", v.State, err)
	}
	if hits.Load() != 2 {
		t.Errorf("offline mode touched the network (%d downloads)", hits.Load())
	}
}

func TestDebianTrackerSizeCap(t *testing.T) {
	ctx := context.Background()
	obs := bullseyeObs("1:8.4p1-5+deb11u1")

	// Content-Length over the cap is refused before reading.
	srv, _ := feedServer(t, loadFixture(t))
	tr := newTestTracker(srv, "")
	tr.MaxBytes = 100
	v, err := tr.Verdict(ctx, obs, "CVE-2023-38408")
	if err == nil || !strings.Contains(err.Error(), "cap") || v.State != StateUnknown {
		t.Errorf("declared size over cap: %v, %v", v.State, err)
	}

	// A streamed body with no Content-Length is cut at the cap.
	chunked := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"aaa":{"CVE-1":{"releases":{}}},"pad":"`))
		w.(http.Flusher).Flush()
		_, _ = w.Write([]byte(strings.Repeat("x", 4096) + `"}`))
	}))
	defer chunked.Close()
	tr2 := newTestTracker(chunked, "")
	tr2.MaxBytes = 1024
	if _, err := tr2.Verdict(ctx, obs, "CVE-2023-38408"); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Errorf("streamed body over cap: %v", err)
	}
}

// The decoder stops as soon as every wanted package is read: whatever
// follows (here, garbage) is never parsed.
func TestDebianTrackerStopsAfterWantedPackages(t *testing.T) {
	fixture := loadFixture(t)
	cut := strings.Index(string(fixture), `"zlib"`)
	body := append(append([]byte{}, fixture[:cut]...), []byte(`"zlib": not json at all`)...)
	srv, _ := feedServer(t, body)
	tr := newTestTracker(srv, "")
	v, err := tr.Verdict(context.Background(), bullseyeObs("1:8.4p1-5+deb11u1"), "CVE-2023-38408")
	if err != nil || v.State != StateVulnerable {
		t.Errorf("got %v, %v", v.State, err)
	}
}

func TestDebianTrackerFailuresFailOpenAndAreNotRetried(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	tr := newTestTracker(srv, t.TempDir())
	ctx := context.Background()
	for range 3 {
		v, err := tr.Verdict(ctx, bullseyeObs("1:8.4p1-5+deb11u1"), "CVE-2023-38408")
		if err == nil || v.State != StateUnknown {
			t.Errorf("got %v, %v", v.State, err)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("failed download retried %d times within one scan", hits.Load())
	}

	for _, body := range []string{`[]`, `{"openssh": {"CVE-1": `, `{"openssh": 7}`} {
		srv, _ := feedServer(t, []byte(body))
		tr := newTestTracker(srv, "")
		if v, err := tr.Verdict(ctx, bullseyeObs("1:8.4p1-5"), "CVE-1"); err == nil || v.State != StateUnknown {
			t.Errorf("malformed feed %q: %v, %v", body, v.State, err)
		}
	}
}

func TestDebianTrackerRefusesPlainHTTP(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	tr := NewDebianTracker("")
	tr.URL = srv.URL
	if _, err := tr.Verdict(context.Background(), bullseyeObs("1:8.4p1-5"), "CVE-2023-38408"); err == nil {
		t.Error("plain-HTTP tracker URL accepted")
	}

	// Nor may an HTTPS endpoint redirect to plain HTTP.
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL, http.StatusFound)
	}))
	defer redirect.Close()
	tr2 := newTestTracker(redirect, "")
	if _, err := tr2.Verdict(context.Background(), bullseyeObs("1:8.4p1-5"), "CVE-2023-38408"); err == nil {
		t.Error("redirect to plain HTTP followed")
	}
	if hits.Load() != 0 {
		t.Errorf("plain-HTTP server contacted %d times", hits.Load())
	}
}
