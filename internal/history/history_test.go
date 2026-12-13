package history

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/reporting"
)

func finding(host string, port int, typ string, sev core.Severity, kev bool) *core.Finding {
	f := core.NewFinding(typ, sev)
	f.Host, f.Port, f.Protocol, f.Product, f.KEV = host, port, "tcp", "vsftpd", kev
	return f
}

func report(targets []string, at time.Time, fs ...*core.Finding) *reporting.Report {
	r := reporting.NewReport(targets, fs, time.Second)
	r.GeneratedAt = at
	return r
}

func openTemp(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "history"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSaveListLatestRoundTrip(t *testing.T) {
	s := openTemp(t)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := NewEntry(report([]string{"10.0.0.1"}, base, finding("10.0.0.1", 21, "CVE-1", core.SeverityHigh, true)), "opts", false)
	t2 := NewEntry(report([]string{"10.0.0.1"}, base.Add(time.Hour)), "opts", true)
	for _, e := range []*Entry{t1, t2} {
		if err := s.Save(e, 0); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.List()
	if err != nil || len(all) != 2 || all[0].ID != t1.ID {
		t.Fatalf("List = %v, %v", all, err)
	}
	if all[0].Counts.High != 1 || all[0].Counts.KEV != 1 || all[0].Findings[0].Fingerprint == "" {
		t.Errorf("bad entry: %+v", all[0])
	}
	if all[0].Findings[0].Product != "vsftpd" {
		t.Error("core.Finding fields not flattened in storage")
	}
	// Latest skips incomplete scans unless asked.
	got, _ := s.Latest(t1.TargetKey, false)
	if got == nil || got.ID != t1.ID {
		t.Errorf("Latest(complete) = %v", got)
	}
	got, _ = s.Latest(t1.TargetKey, true)
	if got == nil || got.ID != t2.ID {
		t.Errorf("Latest(any) = %v", got)
	}
	if got, _ := s.Latest("abc123", false); got != nil {
		t.Error("expected nil for unknown target set")
	}
}

func TestPermissions(t *testing.T) {
	s := openTemp(t)
	e := NewEntry(report([]string{"a"}, time.Now()), "", false)
	if err := s.Save(e, 0); err != nil {
		t.Fatal(err)
	}
	di, _ := os.Stat(s.dir)
	fi, _ := os.Stat(s.path(e.TargetKey))
	if di.Mode().Perm() != 0o700 || fi.Mode().Perm() != 0o600 {
		t.Errorf("modes dir=%v file=%v", di.Mode().Perm(), fi.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(s.dir, lockName)); err == nil {
		t.Error("lock file left behind")
	}
}

func TestRetentionPerTargetSet(t *testing.T) {
	s := openTemp(t)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var ids []string
	for i := 0; i < 5; i++ {
		e := NewEntry(report([]string{"a"}, base.Add(time.Duration(i)*time.Hour)), "", false)
		ids = append(ids, e.ID)
		if err := s.Save(e, 3); err != nil {
			t.Fatal(err)
		}
	}
	other := NewEntry(report([]string{"b"}, base), "", false)
	if err := s.Save(other, 3); err != nil {
		t.Fatal(err)
	}
	all, _ := s.List()
	if len(all) != 4 {
		t.Fatalf("got %d entries, want 3+1", len(all))
	}
	for _, e := range all {
		if e.ID == ids[0] || e.ID == ids[1] {
			t.Errorf("old entry %s survived retention", e.ID)
		}
	}
	n, err := s.Prune(1)
	if err != nil || n != 2 {
		t.Errorf("Prune = %d, %v; want 2", n, err)
	}
}

func TestCorruptLinesTolerated(t *testing.T) {
	s := openTemp(t)
	e := NewEntry(report([]string{"a"}, time.Now()), "", false)
	if err := s.Save(e, 0); err != nil {
		t.Fatal(err)
	}
	p := s.path(e.TargetKey)
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString("{not json\n{\"id\":\"x\",\"target_key\":\"../../etc\"}\n{\"id\":\"torn")
	f.Close()
	e2 := NewEntry(report([]string{"a"}, time.Now().Add(time.Minute)), "", false)
	if err := s.Save(e2, 0); err != nil {
		t.Fatal(err)
	}
	all, err := s.List()
	if err != nil || len(all) != 2 {
		t.Fatalf("List = %d entries, %v", len(all), err)
	}
}

func TestGetByPrefix(t *testing.T) {
	s := openTemp(t)
	e := NewEntry(report([]string{"a"}, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)), "", false)
	_ = s.Save(e, 0)
	got, err := s.Get("20260304T050607")
	if err != nil || got.ID != e.ID {
		t.Fatalf("Get prefix = %v, %v", got, err)
	}
	if _, err := s.Get("nope"); err == nil {
		t.Error("expected error for unknown id")
	}
}

func TestTargetKeyOrderInsensitive(t *testing.T) {
	if TargetKey([]string{"B", "a", "a"}) != TargetKey([]string{"a", "b"}) {
		t.Error("TargetKey should ignore order, case and duplicates")
	}
	if TargetKey([]string{"a"}) == TargetKey([]string{"b"}) {
		t.Error("different targets must differ")
	}
}

func TestFingerprintStableAndDistinct(t *testing.T) {
	a := finding("h", 1, "t", core.SeverityLow, false)
	b := finding("h", 1, "t", core.SeverityHigh, true) // severity/KEV do not matter
	if Fingerprint(a) != Fingerprint(b) {
		t.Error("fingerprint must ignore severity")
	}
	b.Product = "other"
	if Fingerprint(a) == Fingerprint(b) {
		t.Error("fingerprint must include product")
	}
}

func TestTruncationBound(t *testing.T) {
	fs := make([]*core.Finding, MaxFindingsPerEntry+5)
	for i := range fs {
		fs[i] = finding("h", i+1, "t", core.SeverityLow, false)
	}
	e := NewEntry(report([]string{"a"}, time.Now(), fs...), "", false)
	if !e.Truncated || len(e.Findings) != MaxFindingsPerEntry || e.Counts.Total != len(fs) {
		t.Errorf("truncated=%v stored=%d total=%d", e.Truncated, len(e.Findings), e.Counts.Total)
	}
}

func TestConcurrentSaves(t *testing.T) {
	s := openTemp(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			e := NewEntry(report([]string{"a"}, time.Now().Add(time.Duration(i)*time.Second)), "", false)
			if err := s.Save(e, 100); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	all, err := s.List()
	if err != nil || len(all) != 8 {
		t.Fatalf("got %d entries, %v", len(all), err)
	}
}

func TestStaleLockRecovered(t *testing.T) {
	s := openTemp(t)
	lp := filepath.Join(s.dir, lockName)
	if err := os.WriteFile(lp, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(lp, old, old)
	if err := s.Save(NewEntry(report([]string{"a"}, time.Now()), "", false), 0); err != nil {
		t.Fatalf("stale lock not recovered: %v", err)
	}
}

func TestTrendAndBaseline(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f1 := finding("h", 21, "A", core.SeverityHigh, false)
	f2 := finding("h", 22, "B", core.SeverityLow, false)
	e1 := NewEntry(report([]string{"a"}, base, f1), "", false)
	e2 := NewEntry(report([]string{"a"}, base.Add(time.Hour), f2), "", true) // incomplete
	e3 := NewEntry(report([]string{"a"}, base.Add(2*time.Hour), f1, f2), "", false)
	es := []*Entry{e1, e2, e3}
	pts := Trend(es)
	if pts[0].New != 0 || pts[1].New != 1 || pts[1].Resolved != 1 {
		t.Errorf("points: %+v", pts)
	}
	// e3 is compared against e1 (e2 incomplete): only f2 is new, none resolved.
	if pts[2].New != 1 || pts[2].Resolved != 0 {
		t.Errorf("e3 vs complete baseline: %+v", pts[2])
	}
	if b := Baseline(es, e3, false); b == nil || b.ID != e1.ID {
		t.Errorf("Baseline skipped-incomplete = %v", b)
	}
	if b := Baseline(es, e3, true); b == nil || b.ID != e2.ID {
		t.Errorf("Baseline allow-incomplete = %v", b)
	}
	if Baseline(es, e1, false) != nil {
		t.Error("first scan has no baseline")
	}
}

func TestOversizedLineSkipped(t *testing.T) {
	s := openTemp(t)
	e := NewEntry(report([]string{"a"}, time.Now()), "", false)
	_ = s.Save(e, 0)
	f, _ := os.OpenFile(s.path(e.TargetKey), os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(strings.Repeat("x", 1024) + "\n")
	f.Close()
	if es, skipped, err := readFile(s.path(e.TargetKey)); err != nil || len(es) != 1 || skipped != 1 {
		t.Errorf("entries=%d skipped=%d err=%v", len(es), skipped, err)
	}
}

func TestDefaultDirHonoursXDG(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", "/tmp/xdg-test")
	d, _ := DefaultDir()
	if d != "/tmp/xdg-test/groma/history" {
		t.Errorf("DefaultDir = %s", d)
	}
}
