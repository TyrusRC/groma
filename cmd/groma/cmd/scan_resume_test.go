package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/discovery"
)

func sampleRecord(t *testing.T) (core.Findings, *hostDiscovery) {
	t.Helper()
	f := core.NewFinding("open_port", core.SeverityInfo)
	f.Host, f.Port, f.Protocol = "10.0.0.5", 22, "tcp"
	hd := &hostDiscovery{
		observations: []checks.Observation{{Host: "10.0.0.5", Port: 22, Protocol: "tcp", Product: "OpenSSH", Version: "9.6"}},
		portResults:  []discovery.PortResult{{Port: 22, Open: true, Checked: true, Banner: "SSH-2.0-OpenSSH_9.6", Raw: []byte("SSH-2.0-OpenSSH_9.6\r\n")}},
	}
	return core.Findings{f}, hd
}

func TestCheckpointRoundTripsFinishedHost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cp.jsonl")
	cp, err := openCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	findings, hd := sampleRecord(t)
	cp.add("10.0.0.5", findings, hd)
	cp.close()

	again, err := openCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.close()
	rec := again.done["10.0.0.5"]
	if rec == nil {
		t.Fatal("a finished host must be restored from the checkpoint")
	}
	if len(rec.Findings) != 1 || rec.Findings[0].Port != 22 ||
		len(rec.Observations) != 1 || rec.Observations[0].Version != "9.6" ||
		len(rec.PortResults) != 1 || string(rec.PortResults[0].Raw) != "SSH-2.0-OpenSSH_9.6\r\n" {
		t.Errorf("record did not round-trip: %+v", rec)
	}
}

func TestCheckpointIgnoresDifferentScanOptionsAndTornLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cp.jsonl")
	oldPorts := scanPorts
	defer func() { scanPorts = oldPorts }()

	scanPorts = "1-100"
	cp, _ := openCheckpoint(path)
	findings, hd := sampleRecord(t)
	cp.add("10.0.0.5", findings, hd)
	cp.close()
	// A crash mid-write leaves a torn final line.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(`{"signature":"v1|torn`)
	f.Close()

	scanPorts = "1-65535"
	other, err := openCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	if len(other.done) != 0 {
		t.Errorf("a checkpoint from different scan options must not be reused: %v", other.done)
	}

	scanPorts = "1-100"
	same, err := openCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	defer same.close()
	if same.done["10.0.0.5"] == nil {
		t.Error("same options: the intact record must survive a torn trailing line")
	}
}

func TestCheckpointFileIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cp.jsonl")
	cp, err := openCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	cp.close()
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("checkpoint holds scan results; want 0600, got %v", info.Mode().Perm())
	}
}

func TestCheckpointSignatureCoversCheckSetPolicyAndAuditOptions(t *testing.T) {
	t.Setenv("GROMA_NO_APP_PROBE", "")
	oldHash, oldPolicy, oldPort, oldWinRM, oldDir, oldApp := scanCheckSetHash, scanPolicyHash, scanSSHPort, scanWinRM, scanChecksDir, scanNoAppProbe
	defer func() {
		scanCheckSetHash, scanPolicyHash, scanSSHPort, scanWinRM, scanChecksDir, scanNoAppProbe = oldHash, oldPolicy, oldPort, oldWinRM, oldDir, oldApp
	}()
	base := scanSignature()
	mutations := map[string]func(){
		"check set":  func() { scanCheckSetHash = "abc" },
		"policy":     func() { scanPolicyHash = "def" },
		"ssh port":   func() { scanSSHPort = 2222 },
		"winrm":      func() { scanWinRM = !scanWinRM },
		"checks dir": func() { scanChecksDir = "/x" },
		"app probe":  func() { scanNoAppProbe = !scanNoAppProbe },
	}
	for name, mutate := range mutations {
		scanCheckSetHash, scanPolicyHash, scanSSHPort, scanWinRM, scanChecksDir, scanNoAppProbe = oldHash, oldPolicy, oldPort, oldWinRM, oldDir, oldApp
		mutate()
		if scanSignature() == base {
			t.Errorf("signature must change when %s changes", name)
		}
	}
}

func TestHashCheckSetIsOrderIndependentAndContentSensitive(t *testing.T) {
	a := &checks.Check{ID: "a"}
	b := &checks.Check{ID: "b"}
	h1, _ := hashCheckSet([]*checks.Check{a, b})
	h2, _ := hashCheckSet([]*checks.Check{b, a})
	if h1 != h2 {
		t.Error("load order must not change the hash")
	}
	b2 := &checks.Check{ID: "b"}
	b2.Info.Name = "edited"
	h3, _ := hashCheckSet([]*checks.Check{a, b2})
	if h3 == h1 {
		t.Error("editing a check must change the hash")
	}
}

func TestCheckpointTornLastLineDoesNotCorruptNextRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cp.jsonl")
	if err := os.WriteFile(path, []byte(`{"signature":"v2|torn`), 0o600); err != nil {
		t.Fatal(err)
	}
	cp, err := openCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	findings, hd := sampleRecord(t)
	cp.add("10.0.0.5", findings, hd)
	cp.close()

	raw, _ := os.ReadFile(path)
	if !strings.HasSuffix(string(raw), "\n") || !strings.Contains(string(raw), "\n{\"signature\":\"v5|") {
		t.Fatalf("new record must start on its own line: %q", raw)
	}
	again, err := openCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.close()
	if again.done["10.0.0.5"] == nil {
		t.Error("the record written after a torn line must be readable")
	}
}
