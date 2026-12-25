package audit

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/TyrusRC/groma/inventory"
)

var inventoryFixtures = []string{"debian12", "ubuntu2404", "rocky9", "alpine319"}

func inventoryFixture(t testing.TB, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "inventory", name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func mustComplete(t *testing.T, name string) *Inventory {
	t.Helper()
	inv := parseInventory(inventoryFixture(t, name))
	if !inv.Complete || len(inv.Problems) != 0 {
		t.Fatalf("%s: want complete, got problems %q", name, inv.Problems)
	}
	return inv
}

func hasPackage(inv *Inventory, want InventoryPackage) bool {
	return slices.Contains(inv.Packages, want)
}

func TestParseInventoryDebian(t *testing.T) {
	inv := mustComplete(t, "debian12")
	if inv.Distro != "debian" || inv.Release != "12" || inv.OSName != "Debian GNU/Linux 12 (bookworm)" || inv.PackageManager != "dpkg" {
		t.Errorf("OS = %q %q %q, %s", inv.Distro, inv.Release, inv.OSName, inv.PackageManager)
	}
	if inv.Kernel != "6.1.0-17-amd64" || inv.Machine != "x86_64" || inv.RebootRequired == nil || *inv.RebootRequired {
		t.Errorf("kernel %q machine %q reboot %v", inv.Kernel, inv.Machine, inv.RebootRequired)
	}
	if len(inv.Packages) != 8 { // not the "rc" and "un" lines
		t.Errorf("got %d packages: %+v", len(inv.Packages), inv.Packages)
	}
	for _, want := range []InventoryPackage{
		{Name: "libc6", Version: "2.36-9+deb12u4", Arch: "amd64", Source: "glibc", SourceVersion: "2.36-9+deb12u4"},
		{Name: "libc6", Version: "2.36-9+deb12u4", Arch: "i386", Source: "glibc", SourceVersion: "2.36-9+deb12u4"},
		{Name: "linux-image-6.1.0-17-amd64", Version: "6.1.69-1", Arch: "amd64", Source: "linux-signed-amd64", SourceVersion: "6.1.69+1"},
		{Name: "linux-image-6.1.0-18-amd64", Version: "6.1.76-1", Arch: "amd64", Source: "linux-signed-amd64", SourceVersion: "6.1.76+1"},
		// on hold, but installed
		{Name: "openssh-server", Version: "1:9.2p1-2+deb12u2", Arch: "amd64", Source: "openssh", SourceVersion: "1:9.2p1-2+deb12u2"},
	} {
		if !hasPackage(inv, want) {
			t.Errorf("missing %+v", want)
		}
	}
}

func TestParseInventoryUbuntu(t *testing.T) {
	inv := mustComplete(t, "ubuntu2404")
	if inv.Distro != "ubuntu" || inv.Release != "24.04" || !slices.Equal(inv.DistroLike, []string{"debian"}) {
		t.Errorf("OS = %q %q %q", inv.Distro, inv.Release, inv.DistroLike)
	}
	if inv.RebootRequired == nil || !*inv.RebootRequired ||
		!slices.Equal(inv.RebootPackages, []string{"linux-image-6.8.0-35-generic", "linux-base"}) {
		t.Errorf("reboot %v %q", inv.RebootRequired, inv.RebootPackages)
	}
	if !hasPackage(inv, InventoryPackage{Name: "libssl3t64", Version: "3.0.13-0ubuntu3.1", Arch: "amd64", Source: "openssl", SourceVersion: "3.0.13-0ubuntu3.1"}) {
		t.Errorf("packages = %+v", inv.Packages)
	}
}

func TestParseInventoryRPM(t *testing.T) {
	inv := mustComplete(t, "rocky9")
	if inv.PackageManager != "rpm" || inv.RebootRequired != nil {
		t.Errorf("manager %q, reboot %v", inv.PackageManager, inv.RebootRequired)
	}
	const vendor = "Rocky Enterprise Software Foundation"
	if len(inv.Packages) != 7 { // not gpg-pubkey
		t.Errorf("got %d packages: %+v", len(inv.Packages), inv.Packages)
	}
	for _, want := range []InventoryPackage{
		{Name: "kernel-core", Version: "5.14.0-362.8.1.el9_3", Arch: "x86_64", Source: "kernel", SourceVersion: "5.14.0-362.8.1.el9_3", Vendor: vendor},
		{Name: "kernel-core", Version: "5.14.0-362.24.1.el9_3", Arch: "x86_64", Source: "kernel", SourceVersion: "5.14.0-362.24.1.el9_3", Vendor: vendor},
		{Name: "glibc", Version: "2.34-83.el9_3.7", Arch: "i686", Source: "glibc", SourceVersion: "2.34-83.el9_3.7", Vendor: vendor},
		{Name: "openssl-libs", Version: "1:3.0.7-24.el9", Arch: "x86_64", Source: "openssl", SourceVersion: "3.0.7-24.el9", Vendor: vendor},
		{Name: "nodejs", Version: "1:18.19.0-1.module+el9.3.0+1+abc", Arch: "x86_64", Source: "nodejs", SourceVersion: "18.19.0-1.module+el9.3.0+1+abc", Vendor: vendor, Module: "nodejs:18:9030020240101:abc"},
		{Name: "local-agent", Version: "2.0-1", Arch: "noarch"},
	} {
		if !hasPackage(inv, want) {
			t.Errorf("missing %+v", want)
		}
	}
}

func TestParseInventoryAlpine(t *testing.T) {
	inv := mustComplete(t, "alpine319")
	if len(inv.Packages) != 3 || !hasPackage(inv, InventoryPackage{Name: "libssl3", Version: "3.1.4-r5", Arch: "x86_64", Source: "openssl", SourceVersion: "3.1.4-r5"}) {
		t.Errorf("packages = %+v", inv.Packages)
	}
}

// Output cut at any byte is never complete, and never yields a package the
// full output does not have (such as one with half a version).
func TestParseInventoryTruncatedAnywhere(t *testing.T) {
	for _, name := range inventoryFixtures {
		out := inventoryFixture(t, name)
		full := parseInventory(out)
		for i := range len(out) - 1 { // the last byte is only a newline
			inv := parseInventory(out[:i])
			if inv.Complete {
				t.Fatalf("%s cut at byte %d is reported complete", name, i)
			}
			for _, pkg := range inv.Packages {
				pkg.Module = ""
				if !slices.ContainsFunc(full.Packages, func(p InventoryPackage) bool { p.Module = ""; return p == pkg }) {
					t.Fatalf("%s cut at byte %d invents %+v", name, i, pkg)
				}
			}
		}
	}
}

func TestParseInventoryIncomplete(t *testing.T) {
	deb := inventoryFixture(t, "debian12")
	const tz = "ii \ttzdata\t2024a-0+deb12u1\tall\ttzdata\t2024a-0+deb12u1\n"
	const reboot = "== begin reboot\nno\n\n== end reboot 0\n"
	tests := map[string]string{
		"empty":              "",
		"not our script":     "This account is currently not available.\n",
		"other version":      strings.Replace(deb, "limes-inventory 1", "limes-inventory 2", 1),
		"command failed":     strings.Replace(deb, "== end dpkg 0", "== end dpkg 2", 1),
		"odd exit status":    strings.Replace(deb, "== end dpkg 0", "== end dpkg 0x", 1),
		"no manager":         strings.Replace(deb, "ID=debian", "ID=rhel", 1),
		"no reboot section":  strings.Replace(deb, reboot, "", 1),
		"section repeated":   strings.Replace(deb, reboot, reboot+reboot, 1),
		"second manager":     strings.Replace(deb, reboot, reboot+"== begin apk\nP:a\nV:1\n\n== end apk 0\n", 1),
		"no package list":    strings.Replace(deb, "begin dpkg", "begin snap", 1),
		"text in between":    strings.Replace(deb, reboot, reboot+"hello\n", 1),
		"escape in version":  strings.Replace(deb, tz, strings.Replace(tz, "2024a", "\x1b[2J", 1), 1),
		"markup in name":     strings.Replace(deb, tz, strings.Replace(tz, "tzdata", "<script>", 1), 1),
		"non-ASCII name":     strings.Replace(deb, tz, strings.Replace(tz, "tzdata", "tzd\u0430ta", 1), 1),
		"missing field":      strings.Replace(deb, tz, "ii \ttzdata\t2024a\n", 1),
		"long version":       strings.Replace(deb, tz, strings.Replace(tz, "2024a", strings.Repeat("9", 300), 1), 1),
		"long line":          strings.Replace(deb, tz, strings.Replace(tz, "2024a", strings.Repeat("9", 5000), 1), 1),
		"bad reboot state":   strings.Replace(deb, "\nno\n", "\nmaybe\n", 1),
		"no os id":           strings.Replace(deb, "ID=debian\n", "", 1),
		"bad kernel release": strings.Replace(deb, "\n6.1.0-17-amd64\n", "\n6.1 ;x\n", 1),
	}
	for name, out := range tests {
		if out == deb {
			t.Errorf("%s: the case changes nothing", name)
		}
		inv := parseInventory(out)
		if inv.Complete || len(inv.Problems) == 0 {
			t.Errorf("%s: want incomplete with a problem, got complete=%v problems=%q", name, inv.Complete, inv.Problems)
		}
	}
}

func TestParseInventoryPackageLimit(t *testing.T) {
	var b strings.Builder
	for i := range maxInventoryPackages + 5 {
		n := strconv.Itoa(i)
		b.WriteString("ii \tpkg" + n + "\t1\tall\tpkg" + n + "\t1\n")
	}
	out := strings.Replace(inventoryFixture(t, "debian12"), "== begin dpkg\n", "== begin dpkg\n"+b.String(), 1)
	inv := parseInventory(out)
	if inv.Complete || len(inv.Packages) != maxInventoryPackages {
		t.Fatalf("complete=%v with %d packages", inv.Complete, len(inv.Packages))
	}
}

func FuzzParseInventory(f *testing.F) {
	for _, name := range inventoryFixtures {
		f.Add(inventoryFixture(f, name))
	}
	f.Fuzz(func(t *testing.T, out string) {
		inv := parseInventory(out)
		if inv.Complete && len(inv.Packages) == 0 {
			t.Error("complete without packages")
		}
		for _, p := range inv.Packages {
			if !isName(p.Name, maxNameLen) || !isVersion(p.Version) {
				t.Errorf("unchecked package %+v", p)
			}
		}
	})
}

// The real script, run by the local shell, must parse. Hosts whose release
// this test cannot predict only have to produce the framing.
func TestInventoryScriptRunsLocally(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	out, err := exec.Command(sh, "-c", inventory.Script).Output()
	if err != nil {
		t.Fatal(err)
	}
	inv := parseInventory(string(out))
	if slices.ContainsFunc(inv.Sections, func(s InventorySection) bool {
		return s.Status == SectionMissing || s.Status == SectionTruncated
	}) {
		t.Errorf("sections = %+v", inv.Sections)
	}
	if info, err := os.Stat("/var/lib/dpkg/status"); err == nil && info.Size() > 0 && !inv.Complete {
		t.Errorf("a dpkg host must be complete, problems = %q", inv.Problems)
	}
}

// The rpm branch of the real script, against an rpm that is a shell function.
func TestInventoryScriptFailedQuerytags(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	script := inventory.Script
	for old, repl := range map[string]string{
		"-s /var/lib/dpkg/status":    "-z x",
		"-e /var/lib/rpm/Packages ]": "-d / ]",
	} {
		if strings.Count(script, old) != 1 {
			t.Fatalf("the script no longer has %q", old)
		}
		script = strings.Replace(script, old, repl, 1)
	}
	for querytags, want := range map[string]string{
		"return 1":                       SectionFailed,
		"echo MODULARITYLABEL; return 1": SectionFailed,
		"echo NAME":                      SectionOK,
	} {
		fake := "rpm() { if [ \"$1\" = --querytags ]; then " + querytags + "; fi; }\n"
		out, err := exec.Command(sh, "-c", fake+script).Output()
		if err != nil {
			t.Fatal(err)
		}
		inv := parseInventory(string(out))
		i := slices.IndexFunc(inv.Sections, func(s InventorySection) bool { return s.Name == "rpm-modules" })
		if i < 0 || inv.Sections[i].Status != want {
			t.Errorf("querytags %q: sections = %+v", querytags, inv.Sections)
		}
	}
}
