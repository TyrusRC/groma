package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TyrusRC/groma/internal/audit"
	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/reporting"
)

func dpkgObservations(host string) []checks.Observation {
	return []checks.Observation{
		{Host: host, Protocol: "local", Product: "openssh-server", Version: "1:8.9p1-3", Source: checks.SourcePackage, Ecosystem: checks.EcosystemDpkg, Distro: "ubuntu:22.04"},
		{Host: host, Protocol: "local", Product: "bash", Version: "5.1-6", Source: checks.SourcePackage, Ecosystem: checks.EcosystemDpkg, Distro: "ubuntu:22.04"},
	}
}

func TestInventoryFromObservations(t *testing.T) {
	inv := inventoryFromObservations("h", dpkgObservations("h"))
	if inv.Ecosystem != checks.EcosystemDpkg || inv.Distro != "ubuntu:22.04" || len(inv.Packages) != 2 {
		t.Errorf("dpkg inventory: %+v", inv)
	}
	win := inventoryFromObservations("w", []checks.Observation{{Host: "w", Protocol: "local", Product: "7-zip", Version: "23.01"}})
	if win.Ecosystem != reporting.EcosystemWindows || win.Distro != "" {
		t.Errorf("windows inventory: %+v", win)
	}
}

func TestCredentialedAuditKeepsInventoryOutOfObservations(t *testing.T) {
	stubAudits(t)
	auditSSH = func(_ context.Context, host string, _ audit.Credentials, _ audit.Options) ([]checks.Observation, error) {
		return dpkgObservations(host), nil
	}
	t.Setenv("GROMA_TEST_SSH_PASS", testSecret)
	t.Setenv("GROMA_TEST_WIN_PASS", testSecret)
	scanAuthPath = writeAuthFile(t, authDoc)
	plan, err := resolveCredentials(scanCmd, []string{"10.0.0.5"}, nil, os.Getenv, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	activeCreds = plan
	hd := openPorts(22)
	runCredentialedAudits(context.Background(), "10.0.0.5", hd, activeCreds.forHost("10.0.0.5"), nil)
	if len(hd.inventory) != 2 || len(hd.observations) != 0 {
		t.Fatalf("inventory %d, observations %d", len(hd.inventory), len(hd.observations))
	}

	got := collectInventories([]string{"10.0.0.5", "10.0.0.6"}, map[string]*hostDiscovery{"10.0.0.5": hd, "10.0.0.6": openPorts(22)})
	if len(got) != 1 || got[0].Host != "10.0.0.5" {
		t.Errorf("only the audited host has an inventory: %+v", got)
	}
}

func TestCheckpointPreservesInventoryAndReadsOldRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cp.jsonl")
	cp, err := openCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	findings, hd := sampleRecord(t)
	hd.inventory = dpkgObservations("10.0.0.5")
	cp.add("10.0.0.5", findings, hd)
	plain, plainHD := sampleRecord(t)
	cp.add("10.0.0.6", plain, plainHD)
	cp.close()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if !strings.Contains(lines[0], `"inventory"`) || strings.Contains(lines[1], `"inventory"`) {
		t.Errorf("inventory must be recorded only for audited hosts:\n%s", raw)
	}

	again, err := openCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.close()
	rec := again.done["10.0.0.5"]
	if rec == nil || len(rec.Inventory) != 2 || rec.Inventory[0].Product != "openssh-server" {
		t.Fatalf("resumed record lost its inventory: %+v", rec)
	}
	restored := collectInventories([]string{"10.0.0.5"}, map[string]*hostDiscovery{
		"10.0.0.5": {observations: rec.Observations, portResults: rec.PortResults, inventory: rec.Inventory},
	})
	if len(restored) != 1 || len(restored[0].Packages) != 2 {
		t.Errorf("resumed host must keep its inventory: %+v", restored)
	}

	// A record written before this field existed still parses.
	var old hostRecord
	if err := json.Unmarshal([]byte(`{"signature":"s","host":"h","findings":[],"observations":[],"port_results":[]}`), &old); err != nil || old.Inventory != nil {
		t.Errorf("old checkpoint record: %v %+v", err, old)
	}
}

func TestWriteSBOMNotesMissingInventory(t *testing.T) {
	report := reporting.NewReport(nil, core.Findings{}, 0)
	scanInventories = nil
	var out, note bytes.Buffer
	if err := writeSBOM(&out, &note, report); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(note.String()) != "groma: no package inventory: run with --auth so groma can audit packages" {
		t.Errorf("note: %q", note.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc["bomFormat"] != "CycloneDX" {
		t.Fatalf("not a valid empty SBOM: %v\n%s", err, out.String())
	}

	scanInventories = []reporting.HostInventory{inventoryFromObservations("h", dpkgObservations("h"))}
	t.Cleanup(func() { scanInventories = nil })
	note.Reset()
	if err := writeSBOM(io.Discard, &note, report); err != nil || note.Len() != 0 {
		t.Errorf("no note when an inventory exists: %v %q", err, note.String())
	}
}

func TestPlanMentionsSBOMOutput(t *testing.T) {
	planTestEnv(t)
	t.Setenv("GROMA_TEST_SSH_PASS", testSecret)
	t.Setenv("GROMA_TEST_WIN_PASS", testSecret)
	auth := writeAuthFile(t, authDoc)
	out, err := executeRoot(t, "plan", "--auth", auth, "-o", "host.cdx.json", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Output:   cyclonedx to host.cdx.json") || !strings.Contains(out, "CycloneDX SBOM") {
		t.Errorf("plan output:\n%s", out)
	}
	if strings.Contains(out, "no --auth profile") {
		t.Errorf("--auth was given:\n%s", out)
	}
}
