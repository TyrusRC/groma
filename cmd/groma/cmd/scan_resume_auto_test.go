package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// autoResumeEnv points the data directory at a temp dir.
func autoResumeEnv(t *testing.T) string {
	t.Helper()
	resetScanState(t)
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dir)
	return filepath.Join(dir, "groma", "checkpoints")
}

func TestAutoCheckpointCreateResumeFinish(t *testing.T) {
	cpDir := autoResumeEnv(t)
	hosts := []string{"10.0.0.2", "10.0.0.1", "10.0.0.3"}
	now := time.Now()

	target, err := resolveCheckpoint(hosts, "", false, now)
	if err != nil || target == nil || !target.auto {
		t.Fatalf("multi-host scans get an automatic checkpoint: %+v %v", target, err)
	}
	if filepath.Dir(target.path) != cpDir {
		t.Errorf("checkpoint outside the XDG data dir: %s", target.path)
	}
	info, err := os.Stat(cpDir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("checkpoint dir must be 0700: %v %v", info, err)
	}
	// Same targets in another order, same options: same checkpoint.
	again, _ := resolveCheckpoint([]string{"10.0.0.3", "10.0.0.1", "10.0.0.2"}, "", false, now)
	if again.path != target.path {
		t.Error("the checkpoint name must not depend on target order")
	}
	// Different options: a different checkpoint.
	scanPorts = "22"
	other, _ := resolveCheckpoint(hosts, "", false, now)
	if other.path == target.path {
		t.Error("changing scan options must change the checkpoint")
	}
	scanPorts = ""

	// First run finishes one host, then is interrupted.
	scanCheckpoint = target
	cp, resumed := openScanCheckpoint(hosts)
	if len(resumed) != 0 {
		t.Fatalf("nothing to resume yet: %v", resumed)
	}
	findings, hd := sampleRecord(t)
	cp.add("10.0.0.1", findings, hd)
	cp.close()
	if info, err := os.Stat(target.path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("checkpoint file must be 0600: %v %v", info, err)
	}

	// Re-run: resumes with one line.
	stderr := captureStderr(t, func() {
		cp, resumed = openScanCheckpoint(hosts)
	})
	cp.close()
	if len(resumed) != 1 || resumed["10.0.0.1"] == nil {
		t.Fatalf("restored: %v", resumed)
	}
	if !strings.Contains(stderr, "resuming: 1 of 3 hosts already done") {
		t.Errorf("resume line: %q", stderr)
	}

	// An incomplete run keeps the checkpoint; a finished one deletes it.
	var notes bytes.Buffer
	finishCheckpoint(target, true, &notes)
	if _, err := os.Stat(target.path); err != nil || !strings.Contains(notes.String(), "checkpoint kept") {
		t.Fatalf("incomplete scan must keep its checkpoint: %v %q", err, notes.String())
	}
	finishCheckpoint(target, false, &notes)
	if _, err := os.Stat(target.path); !os.IsNotExist(err) {
		t.Fatalf("a finished scan deletes its checkpoint: %v", err)
	}
}

func TestAutoCheckpointFreshStaleExplicitAndSingleHost(t *testing.T) {
	cpDir := autoResumeEnv(t)
	hosts := []string{"10.0.0.1", "10.0.0.2"}
	now := time.Now()

	target, _ := resolveCheckpoint(hosts, "", false, now)
	if err := os.WriteFile(target.path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveCheckpoint(hosts, "", true, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target.path); !os.IsNotExist(err) {
		t.Error("--fresh must delete the checkpoint")
	}

	stale := filepath.Join(cpDir, "deadbeef.jsonl")
	keep := filepath.Join(cpDir, "cafe.jsonl")
	for _, p := range []string{stale, keep} {
		if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := now.Add(-checkpointMaxAge - time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveCheckpoint(hosts, "", false, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Error("checkpoints older than 14 days are pruned")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Error("recent checkpoints are kept")
	}

	explicit, _ := resolveCheckpoint(hosts, "/tmp/x.resume", false, now)
	if explicit == nil || explicit.auto || explicit.path != "/tmp/x.resume" {
		t.Errorf("--resume takes precedence: %+v", explicit)
	}
	var notes bytes.Buffer
	finishCheckpoint(explicit, false, &notes) // never deletes an explicit file
	if single, _ := resolveCheckpoint([]string{"10.0.0.1"}, "", false, now); single != nil {
		t.Errorf("a single-host scan needs no checkpoint: %+v", single)
	}
}

func TestFreshWithExplicitResumeIsRefused(t *testing.T) {
	resetScanState(t)
	if err := scanCmd.ParseFlags([]string{"--fresh", "--resume", "x.ckpt"}); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareScan(scanCmd, []string{"10.0.0.1"}); err == nil || !strings.Contains(err.Error(), "--fresh") {
		t.Errorf("--fresh with --resume must be refused: %v", err)
	}
}

// captureStderr runs fn with os.Stderr redirected and returns what it wrote.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	done := make(chan string)
	go func() {
		var b bytes.Buffer
		_, _ = b.ReadFrom(r)
		done <- b.String()
	}()
	fn()
	os.Stderr = old
	w.Close()
	return <-done
}
