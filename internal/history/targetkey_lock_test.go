package history

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestTargetKeyNormalization(t *testing.T) {
	same := [][]string{
		{"10.0.0.5/24"}, {"10.0.0.0/24"}, {" 10.0.0.0/24 "},
		{"10.0.0.0/24,10.0.0.0/24"},
	}
	for _, g := range same[1:] {
		if TargetKey(g) != TargetKey(same[0]) {
			t.Errorf("%v should equal %v", g, same[0])
		}
	}
	equal := func(a, b []string) {
		t.Helper()
		if TargetKey(a) != TargetKey(b) {
			t.Errorf("TargetKey(%q) != TargetKey(%q)", a, b)
		}
	}
	equal([]string{"Example.COM, 10.0.0.1\n10.0.0.0/24"}, []string{"10.0.0.0/24", "10.0.0.1", "example.com"})
	equal([]string{"2001:DB8:0:0:0:0:0:1"}, []string{"2001:db8::1"})
	equal([]string{"2001:db8::1/64"}, []string{"2001:db8::/64"})
	equal([]string{"::ffff:10.0.0.1"}, []string{"10.0.0.1"})
	if TargetKey([]string{"10.0.0.1"}) == TargetKey([]string{"10.0.0.1/32"}) {
		t.Error("a single host and its /32 are kept distinct")
	}
	if TargetKey([]string{"10.0.0.0/24"}) == TargetKey([]string{"10.0.1.0/24"}) {
		t.Error("different networks must differ")
	}
}

func TestLatestForFallsBackToLegacyKey(t *testing.T) {
	s := openTemp(t)
	targets := []string{"10.0.0.5/24", "Host.Example"}
	legacy := NewEntry(report(targets, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)), "", false)
	legacy.TargetKey = legacyTargetKey(targets)
	if legacy.TargetKey == TargetKey(targets) {
		t.Fatal("test needs distinct legacy and normalized keys")
	}
	if err := s.Save(legacy, 0); err != nil {
		t.Fatal(err)
	}

	got, err := s.LatestFor(targets, "", false)
	if err != nil || got == nil || got.ID != legacy.ID {
		t.Fatalf("LatestFor = %v, %v; want legacy entry", got, err)
	}

	// A newer scan under the new key wins, and both stay visible together.
	fresh := NewEntry(report(targets, time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)), "", false)
	if err := s.Save(fresh, 0); err != nil {
		t.Fatal(err)
	}
	got, _ = s.LatestFor(targets, "", false)
	if got == nil || got.ID != fresh.ID {
		t.Fatalf("LatestFor = %v, want the new-key entry", got)
	}
	es, _ := s.ForTargets(targets)
	if len(es) != 2 || es[0].ID != legacy.ID {
		t.Fatalf("ForTargets = %d entries, want legacy then new", len(es))
	}
	if base := Baseline(es, fresh, false); base == nil || base.ID != legacy.ID {
		t.Error("legacy scan should serve as baseline")
	}
}

func lockPath(s *Store) string { return filepath.Join(s.dir, lockName) }

func writeLock(t *testing.T, s *Store, content string, age time.Duration) {
	t.Helper()
	if err := os.WriteFile(lockPath(s), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-age)
	if err := os.Chtimes(lockPath(s), old, old); err != nil {
		t.Fatal(err)
	}
}

func saveOnce(s *Store) error {
	return s.Save(NewEntry(report([]string{"a"}, time.Now()), "", false), 0)
}

func TestLockRecordsPIDAndHost(t *testing.T) {
	s := openTemp(t)
	unlock, err := s.lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	data, _ := os.ReadFile(lockPath(s))
	owner, ok := parseLockOwner(data)
	if !ok || owner.pid != os.Getpid() || owner.host != currentHost() {
		t.Errorf("lock content %q parsed as %+v, %v", data, owner, ok)
	}
}

func deadPID(t *testing.T) int {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("pid liveness is unix-only")
	}
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Skipf("cannot run helper process: %v", err)
	}
	pid := cmd.Process.Pid
	if alive, known := pidAlive(pid); !known || alive {
		t.Skip("pid still alive or liveness unknown")
	}
	return pid
}

func TestLockDeadOwnerPIDRecoveredImmediately(t *testing.T) {
	s := openTemp(t)
	writeLock(t, s, fmt.Sprintf("%d %s\n", deadPID(t), currentHost()), 0) // fresh mtime, dead pid
	if err := saveOnce(s); err != nil {
		t.Fatalf("lock of dead pid not recovered: %v", err)
	}
}

func TestLockLiveOwnerNotStale(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("pid liveness is unix-only")
	}
	s := openTemp(t)
	// Our own pid is alive; even an old-ish lock (past the legacy 60s) holds.
	writeLock(t, s, fmt.Sprintf("%d %s\n", os.Getpid(), currentHost()), 5*time.Minute)
	if lockIsStale(lockPath(s)) {
		t.Error("lock held by a live pid must not be stale")
	}
}

func TestLockLivePIDStaleOnlyPastHardCap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("pid liveness is unix-only")
	}
	s := openTemp(t)
	writeLock(t, s, fmt.Sprintf("%d %s\n", os.Getpid(), currentHost()), 2*lockForeignStaleAge)
	if !lockIsStale(lockPath(s)) {
		t.Error("a lock this old is a recycled pid, not a holder")
	}
}

func TestLockForeignHostUsesAge(t *testing.T) {
	s := openTemp(t)
	foreign := fmt.Sprintf("%d some-other-host\n", os.Getpid())
	writeLock(t, s, foreign, 5*time.Minute)
	if lockIsStale(lockPath(s)) {
		t.Error("foreign lock younger than the cap must hold")
	}
	writeLock(t, s, foreign, 11*time.Minute)
	if !lockIsStale(lockPath(s)) {
		t.Error("foreign lock older than 10 minutes must be stale")
	}
	if err := saveOnce(s); err != nil {
		t.Fatalf("old foreign lock not recovered: %v", err)
	}
}

func TestLockUnreadableOwnerUsesLegacyAge(t *testing.T) {
	s := openTemp(t)
	writeLock(t, s, "", 10*time.Second)
	if lockIsStale(lockPath(s)) {
		t.Error("fresh ownerless lock must hold")
	}
	writeLock(t, s, "garbage", 2*time.Minute)
	if !lockIsStale(lockPath(s)) {
		t.Error("old ownerless lock must be stale")
	}
}

func TestLatestForSkipsScansWithOtherOptions(t *testing.T) {
	s := openTemp(t)
	targets := []string{"10.0.0.0/24"}
	same := NewEntry(report(targets, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)), "digest-a", false)
	other := NewEntry(report(targets, time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)), "digest-b", false)
	for _, e := range []*Entry{same, other} {
		if err := s.Save(e, 0); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.LatestFor(targets, "digest-a", false)
	if err != nil || got == nil || got.ID != same.ID {
		t.Fatalf("LatestFor(digest-a) = %v, %v; want the scan run with the same options", got, err)
	}
	if got, _ := s.LatestFor(targets, "digest-c", false); got != nil {
		t.Fatalf("LatestFor(unknown digest) = %v, want nil", got.ID)
	}
	if got, _ := s.LatestFor(targets, "", false); got == nil || got.ID != other.ID {
		t.Fatalf("LatestFor without a digest must return the newest scan")
	}
}
