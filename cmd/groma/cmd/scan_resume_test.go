package cmd

import (
	"os"
	"path/filepath"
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
