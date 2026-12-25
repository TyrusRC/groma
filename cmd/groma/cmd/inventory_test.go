package cmd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"golang.org/x/crypto/ssh"

	"github.com/TyrusRC/groma/internal/audit"
	"github.com/TyrusRC/groma/inventory"
)

// inventoryArgs writes the three input files and points the command at a
// closed loopback port, so nothing is ever logged in to.
func inventoryArgs(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"hosts": []byte("127.0.0.1\n"), "key": pem.EncodeToMemory(block), "known": nil}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	oldPort, oldOutput := inventoryPort, output
	t.Cleanup(func() {
		inventoryPort, output = oldPort, oldOutput
		inventoryHostsFile, inventoryKeyFile, inventoryKnownHosts, inventoryUser, inventoryPrintScript = "", "", "", "", false
		inventoryCmd.SetOut(nil)
		inventoryCmd.SetErr(nil)
	})
	inventoryPort = port
	inventoryHostsFile, inventoryKeyFile = filepath.Join(dir, "hosts"), filepath.Join(dir, "key")
	inventoryKnownHosts, inventoryUser = filepath.Join(dir, "known"), "audit"
	output = filepath.Join(dir, "out.json")
	inventoryCmd.SetErr(new(bytes.Buffer))
	return dir
}

func TestInventoryWritesReport(t *testing.T) {
	inventoryArgs(t)
	if err := runInventory(inventoryCmd, nil); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var rep inventoryReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Format != "groma-host-inventory" || rep.Version != 1 || len(rep.Hosts) != 1 ||
		rep.Hosts[0].Address != "127.0.0.1" || rep.Hosts[0].Status != "unreachable" || rep.Hosts[0].Reason == "" {
		t.Errorf("report = %s", raw)
	}
	if info, err := os.Stat(output); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("a new report must be private: %v, %v", info.Mode(), err)
	}
}

func TestInventoryMakesExistingReportPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no mode bits")
	}
	inventoryArgs(t)
	if err := os.WriteFile(output, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(output, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runInventory(inventoryCmd, nil); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(output); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, %v", info.Mode(), err)
	}
}

func TestRetainPackagesCapsTheReport(t *testing.T) {
	old := maxReportPackages
	t.Cleanup(func() { maxReportPackages = old })
	maxReportPackages = 3
	host := func(n int) audit.HostInventory {
		return audit.HostInventory{Status: audit.HostOK, Inventory: &audit.Inventory{Complete: true, Packages: make([]audit.InventoryPackage, n)}}
	}
	kept := 0
	for i, tt := range []struct {
		packages, want int
		status         string
	}{{2, 2, audit.HostOK}, {2, 0, audit.HostIncomplete}, {1, 1, audit.HostOK}, {1, 0, audit.HostIncomplete}} {
		h := host(tt.packages)
		retainPackages(&h, &kept)
		if h.Status != tt.status || len(h.Inventory.Packages) != tt.want || h.Inventory.Complete != (tt.status == audit.HostOK) ||
			(h.Reason == "") != (tt.status == audit.HostOK) {
			t.Errorf("host %d: %q, %d packages, reason %q", i, h.Status, len(h.Inventory.Packages), h.Reason)
		}
	}
	retainPackages(&audit.HostInventory{}, &kept) // a host without an inventory
	if kept != 3 {
		t.Errorf("kept = %d", kept)
	}
}

func TestInventoryRejectsBadInput(t *testing.T) {
	tests := map[string]func(dir string){
		"no hosts file":  func(string) { inventoryHostsFile = "" },
		"no key":         func(string) { inventoryKeyFile = "" },
		"no known_hosts": func(string) { inventoryKnownHosts = "" },
		"no user":        func(string) { inventoryUser = "" },
		"odd user":       func(string) { inventoryUser = "a b" },
		"missing known_hosts file": func(dir string) {
			inventoryKnownHosts = filepath.Join(dir, "absent")
		},
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			change(inventoryArgs(t))
			if err := runInventory(inventoryCmd, nil); err == nil {
				t.Error("want an error")
			}
			if _, err := os.Stat(output); err == nil {
				t.Error("an output file was created")
			}
		})
	}
}

func TestInventoryPrintScript(t *testing.T) {
	inventoryArgs(t)
	var out bytes.Buffer
	inventoryCmd.SetOut(&out)
	inventoryPrintScript = true
	if err := runInventory(inventoryCmd, nil); err != nil || out.String() != inventory.Script {
		t.Errorf("err %v, %d bytes", err, out.Len())
	}
}

func TestInventoryHasNoUnsafeSwitch(t *testing.T) {
	inventoryCmd.Flags().VisitAll(func(f *pflag.Flag) {
		for _, bad := range []string{"pass", "insecure", "trust", "accept"} {
			if strings.Contains(f.Name, bad) {
				t.Errorf("flag --%s", f.Name)
			}
		}
	})
}
