package reporting

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/core"
)

func TestPackagePURL(t *testing.T) {
	cases := []struct {
		name, ecosystem, distro, pkg, version, want string
	}{
		{"dpkg with epoch", checks.EcosystemDpkg, "ubuntu:22.04", "openssh-server", "1:8.9p1-3ubuntu0.10",
			"pkg:deb/ubuntu/openssh-server@8.9p1-3ubuntu0.10?distro=ubuntu-22.04&epoch=1"},
		{"dpkg plus and tilde", checks.EcosystemDpkg, "debian:12", "libfoo", "2.0+dfsg~rc1-1",
			"pkg:deb/debian/libfoo@2.0%2Bdfsg~rc1-1?distro=debian-12"},
		{"dpkg name with plus", checks.EcosystemDpkg, "debian:12", "libstdc++6", "12.2.0-14",
			"pkg:deb/debian/libstdc%2B%2B6@12.2.0-14?distro=debian-12"},
		{"rpm rhel vendor and epoch", checks.EcosystemRPM, "rhel:9.3", "httpd", "1:2.4.57-5.el9",
			"pkg:rpm/redhat/httpd@2.4.57-5.el9?distro=rhel-9.3&epoch=1"},
		{"rpm no epoch", checks.EcosystemRPM, "fedora:39", "bash", "5.2.26-1.fc39",
			"pkg:rpm/fedora/bash@5.2.26-1.fc39?distro=fedora-39"},
		{"rpm opensuse", checks.EcosystemRPM, "opensuse-leap:15.5", "curl", "8.0-1",
			"pkg:rpm/opensuse/curl@8.0-1?distro=opensuse-leap-15.5"},
		{"apk", checks.EcosystemApk, "alpine:3.19.1", "openssl", "3.1.4-r5",
			"pkg:apk/alpine/openssl@3.1.4-r5?distro=alpine-3.19.1"},
		{"pacman keeps epoch in version", checks.EcosystemPacman, "arch", "glibc", "1:2.39-1",
			"pkg:alpm/arch/glibc@1:2.39-1?distro=arch"},
		{"windows product", EcosystemWindows, "", "7-zip", "23.01",
			"pkg:generic/7-zip@23.01"},
		{"windows name with space", EcosystemWindows, "", "microsoft edge", "120.0.1",
			"pkg:generic/microsoft%20edge@120.0.1"},
		{"unknown distro falls back to generic", checks.EcosystemDpkg, "", "curl", "7.88.1-10",
			"pkg:generic/curl@7.88.1-10"},
		{"slash and at sign are encoded", checks.EcosystemApk, "alpine:3.19", "a/b@c", "1.0",
			"pkg:apk/alpine/a%2Fb%40c@1.0?distro=alpine-3.19"},
	}
	for _, c := range cases {
		if got := packagePURL(c.ecosystem, c.distro, c.pkg, c.version); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func cdxFixture() (*Report, []HostInventory) {
	local := core.NewFinding("CVE-2024-6387", core.SeverityHigh)
	local.Tool, local.Host, local.Protocol, local.Product, local.Version = "groma", "10.0.0.5", "local", "openssh-server", "1:8.9p1-3ubuntu0.1"
	local.CVSS, local.CVSSVector = 8.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
	local.CWE = []string{"CWE-364"}
	local.KEV, local.KEVDueDate, local.EPSS, local.EPSSPercentile = true, "2024-08-01", 0.42, 0.97
	local.Remediation = "Upgrade openssh-server."
	local.References = []string{"https://example.com/advisory", "javascript:alert(1)"}

	banner := core.NewFinding("CVE-2024-6387", core.SeverityHigh)
	banner.Tool, banner.Host, banner.Port, banner.Protocol, banner.Product, banner.Version = "groma", "10.0.0.5", 22, "tcp", "OpenSSH", "8.9p1"
	banner.VersionUnconfirmed = true

	unconfirmed := core.NewFinding("CVE-2023-0001", core.SeverityMedium)
	unconfirmed.Tool, unconfirmed.Host, unconfirmed.Port, unconfirmed.Protocol, unconfirmed.Product, unconfirmed.Version = "nvd", "10.0.0.5", 80, "tcp", "nginx-unknown", "1.2"
	unconfirmed.VersionUnconfirmed = true
	// NVD-style dual scoring: v4.0 headline, v3.1 and v2.0 alternatives, and
	// so the schema checks cover every method.
	unconfirmed.CVSS, unconfirmed.CVSSVersion = 9.3, "4.0"
	unconfirmed.CVSSVector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	unconfirmed.CVSSAlt = []core.CVSSScore{
		{Version: "2.0", Score: 10.0, Vector: "AV:N/AC:L/Au:N/C:C/I:C/A:C"},
		{Version: "3.1", Score: 9.8, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
	}

	notAudited := core.NewFinding("CVE-2022-0002", core.SeverityLow)
	notAudited.Host = "10.0.0.9"
	notCVE := core.NewFinding("tls-weak-protocol", core.SeverityMedium)
	notCVE.Host = "10.0.0.5"

	report := NewReport([]string{"10.0.0.0/24"}, core.Findings{notCVE, notAudited, unconfirmed, banner, local}, time.Second)
	report.ToolVersion = "1.2.3"
	inventories := []HostInventory{
		{Host: "10.0.0.5", Ecosystem: checks.EcosystemDpkg, Distro: "ubuntu:22.04", Packages: []InventoryPackage{
			{Name: "openssh-server", Version: "1:8.9p1-3ubuntu0.1"},
			{Name: "bash", Version: "5.1-6ubuntu1"},
			{Name: "bash", Version: "5.1-6ubuntu1"},
		}},
		{Host: "10.0.0.1", Ecosystem: EcosystemWindows, Packages: []InventoryPackage{{Name: "7-zip", Version: "23.01"}}},
	}
	return report, inventories
}

func decodeCDX(t *testing.T, report *Report, inventories []HostInventory) (map[string]any, string) {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteCycloneDX(&buf, report, inventories); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buf.String())
	}
	return doc, buf.String()
}

func objects(t *testing.T, v any) []map[string]any {
	t.Helper()
	list, _ := v.([]any)
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("not an object: %v", item)
		}
		out = append(out, m)
	}
	return out
}

func TestWriteCycloneDXStructure(t *testing.T) {
	report, inventories := cdxFixture()
	doc, _ := decodeCDX(t, report, inventories)

	if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.5" {
		t.Fatalf("header: %v %v", doc["bomFormat"], doc["specVersion"])
	}
	if s, _ := doc["serialNumber"].(string); !strings.HasPrefix(s, "urn:uuid:") || len(s) != len("urn:uuid:")+36 {
		t.Errorf("serialNumber %q", s)
	}
	meta := doc["metadata"].(map[string]any)
	if _, err := time.Parse(time.RFC3339, meta["timestamp"].(string)); err != nil {
		t.Errorf("timestamp: %v", err)
	}
	tool := objects(t, meta["tools"].(map[string]any)["components"])[0]
	if tool["name"] != "groma" || tool["version"] != "1.2.3" {
		t.Errorf("tool: %v", tool)
	}

	components := objects(t, doc["components"])
	var refs, names []string
	byRef := map[string]map[string]any{}
	for _, c := range components {
		ref := c["bom-ref"].(string)
		refs = append(refs, ref)
		byRef[ref] = c
		names = append(names, c["name"].(string))
	}
	wantRefs := []string{
		"host:10.0.0.1", "10.0.0.1:pkg:generic/7-zip@23.01",
		"host:10.0.0.5",
		"10.0.0.5:pkg:deb/ubuntu/bash@5.1-6ubuntu1?distro=ubuntu-22.04",
		"10.0.0.5:pkg:deb/ubuntu/openssh-server@8.9p1-3ubuntu0.1?distro=ubuntu-22.04&epoch=1",
	}
	if strings.Join(refs, "\n") != strings.Join(wantRefs, "\n") {
		t.Fatalf("component refs (hosts sorted, packages sorted, duplicates dropped):\n%s\nwant\n%s", strings.Join(refs, "\n"), strings.Join(wantRefs, "\n"))
	}
	if byRef["host:10.0.0.5"]["type"] != "device" || byRef["10.0.0.1:pkg:generic/7-zip@23.01"]["type"] != "application" {
		t.Errorf("component types: %v", components)
	}
	if byRef[wantRefs[4]]["purl"] != "pkg:deb/ubuntu/openssh-server@8.9p1-3ubuntu0.1?distro=ubuntu-22.04&epoch=1" {
		t.Errorf("purl: %v", byRef[wantRefs[4]])
	}

	deps := objects(t, doc["dependencies"])
	if len(deps) != 2 || deps[1]["ref"] != "host:10.0.0.5" || len(deps[1]["dependsOn"].([]any)) != 2 {
		t.Errorf("dependencies: %v", deps)
	}

	vulns := objects(t, doc["vulnerabilities"])
	var ids []string
	for _, v := range vulns {
		ids = append(ids, v["id"].(string))
	}
	if strings.Join(ids, ",") != "CVE-2023-0001,CVE-2024-6387" {
		t.Fatalf("vulnerabilities (only CVEs on audited hosts, sorted): %v", ids)
	}

	// CVE-2024-6387: confirmed local + unconfirmed banner, KEV.
	v := vulns[1]
	if v["source"].(map[string]any)["name"] != "groma bundled checks" {
		t.Errorf("source: %v", v["source"])
	}
	rating := objects(t, v["ratings"])[0]
	if rating["score"] != 8.1 || rating["severity"] != "high" || rating["method"] != "CVSSv31" || !strings.HasPrefix(rating["vector"].(string), "CVSS:3.1/") {
		t.Errorf("rating: %v", rating)
	}
	if got := v["cwes"].([]any); len(got) != 1 || got[0] != float64(364) {
		t.Errorf("cwes: %v", got)
	}
	if v["analysis"].(map[string]any)["state"] != "exploitable" {
		t.Errorf("KEV must be exploitable: %v", v["analysis"])
	}
	if v["recommendation"] != "Upgrade openssh-server." {
		t.Errorf("recommendation: %v", v["recommendation"])
	}
	if adv := objects(t, v["advisories"]); len(adv) != 1 || adv[0]["url"] != "https://example.com/advisory" {
		t.Errorf("only http(s) advisories are kept: %v", adv)
	}
	props := map[string]string{}
	for _, p := range objects(t, v["properties"]) {
		props[p["name"].(string)] = p["value"].(string)
	}
	if props["groma:epss"] != "0.42" || props["groma:kev"] != "true" || props["groma:kev-due-date"] != "2024-08-01" {
		t.Errorf("properties: %v", props)
	}
	affects := objects(t, v["affects"])
	if len(affects) != 1 || affects[0]["ref"] != wantRefs[4] {
		t.Fatalf("the exact package and its alias (OpenSSH banner finding) map to one component: %v", affects)
	}
	versions := objects(t, affects[0]["versions"])
	if len(versions) != 1 || versions[0]["status"] != "affected" {
		t.Errorf("versions: %v", versions)
	}

	// CVE-2023-0001: NVD, unconfirmed, no matching package -> host.
	u := vulns[0]
	if u["source"].(map[string]any)["name"] != "NVD" {
		t.Errorf("source: %v", u["source"])
	}
	if u["analysis"].(map[string]any)["state"] != "in_triage" {
		t.Errorf("unconfirmed must be in_triage: %v", u["analysis"])
	}
	if a := objects(t, u["affects"]); len(a) != 1 || a[0]["ref"] != "host:10.0.0.5" {
		t.Errorf("unmapped product must reference the host: %v", a)
	}
}

func TestWriteCycloneDXRefsAreValidAndUnique(t *testing.T) {
	report, inventories := cdxFixture()
	// Names that collide once control characters are stripped.
	inventories[0].Packages = append(inventories[0].Packages,
		InventoryPackage{Name: "x\x00y", Version: "1"}, InventoryPackage{Name: "xy", Version: "1"})
	doc, _ := decodeCDX(t, report, inventories)

	seen := map[string]bool{}
	for _, c := range objects(t, doc["components"]) {
		ref := c["bom-ref"].(string)
		if seen[ref] {
			t.Errorf("duplicate bom-ref %q", ref)
		}
		seen[ref] = true
	}
	for _, v := range objects(t, doc["vulnerabilities"]) {
		for _, a := range objects(t, v["affects"]) {
			if !seen[a["ref"].(string)] {
				t.Errorf("%s affects unknown ref %v", v["id"], a["ref"])
			}
		}
	}
	for _, d := range objects(t, doc["dependencies"]) {
		for _, ref := range append([]any{d["ref"]}, d["dependsOn"].([]any)...) {
			if !seen[ref.(string)] {
				t.Errorf("dependency on unknown ref %v", ref)
			}
		}
	}
}

func TestWriteCycloneDXWithoutInventory(t *testing.T) {
	report, _ := cdxFixture()
	doc, _ := decodeCDX(t, report, nil)
	comps, ok := doc["components"].([]any)
	if !ok || len(comps) != 0 {
		t.Errorf("components must be an empty array: %v", doc["components"])
	}
	if _, has := doc["vulnerabilities"]; has {
		t.Errorf("no audited host means no vulnerabilities: %v", doc["vulnerabilities"])
	}
	if doc["bomFormat"] != "CycloneDX" {
		t.Error("still a valid document")
	}
}

func TestWriteCycloneDXIsDeterministic(t *testing.T) {
	report, inventories := cdxFixture()
	strip := func(m map[string]any) string {
		delete(m, "serialNumber")
		out, _ := json.Marshal(m)
		return string(out)
	}
	a, _ := decodeCDX(t, report, inventories)
	reversed := []HostInventory{inventories[1], inventories[0]}
	sort.Slice(reversed[1].Packages, func(i, j int) bool { return i > j })
	b, _ := decodeCDX(t, report, reversed)
	if strip(a) != strip(b) {
		t.Error("output depends on input order")
	}
}

func TestWriteCycloneDXSanitisesHostileData(t *testing.T) {
	f := core.NewFinding("CVE-2024-1111", core.SeverityHigh)
	f.Host, f.Protocol, f.Product, f.Version = "evil\x1b[31m.example", "local", "pkg\x07\nname", "1.0\x00"
	f.Description = "line1\nline2\x1b[0m\x07"
	f.Remediation = "fix\x00 it"
	report := NewReport(nil, core.Findings{f}, time.Second)
	inventories := []HostInventory{{
		Host: "evil\x1b[31m.example", Ecosystem: checks.EcosystemDpkg, Distro: "ubuntu\x00:22.04",
		Packages: []InventoryPackage{{Name: "pkg\x07\nname", Version: "1.0\x00"}, {Name: "\x00\x01", Version: "2"}},
	}}
	doc, raw := decodeCDX(t, report, inventories)
	for _, bad := range []string{`\u0000`, `\u0007`, `\u001b[0m`} {
		if strings.Contains(raw, bad) {
			t.Errorf("control character %s leaked into the SBOM", bad)
		}
	}
	comps := objects(t, doc["components"])
	if len(comps) != 2 {
		t.Fatalf("a package whose name is only control characters is dropped: %v", comps)
	}
	if purl := comps[1]["purl"].(string); !strings.HasPrefix(purl, "pkg:deb/ubuntu/pkgname@1.0") {
		t.Errorf("purl %q", purl)
	}
	v := objects(t, doc["vulnerabilities"])[0]
	if affects := objects(t, v["affects"]); len(affects) != 1 || affects[0]["ref"] != comps[1]["bom-ref"] {
		t.Errorf("a finding on a hostile package must still map to its component: %v", affects)
	}
	if strings.ContainsAny(v["recommendation"].(string), "\x00") || v["description"] != "line1\nline2[0m" {
		t.Errorf("text: %q / %q", v["description"], v["recommendation"])
	}
}

// TestAdvisoryURLIsValidIRIReference is a regression test for the CycloneDX
// 1.5 schema, which requires advisory urls to be IRI references: raw spaces
// and similar characters made the document invalid.
func TestAdvisoryURLIsValidIRIReference(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"https://example.com/a b", "https://example.com/a%20b", true},
		{"  http://example.com/x?q=<a>&r=\"b\"  ", "http://example.com/x?q=%3Ca%3E&r=%22b%22", true},
		{"https://example.com/\x07ok", "https://example.com/ok", true},
		{"https://example.com/p|q{r}^s", "https://example.com/p%7Cq%7Br%7D%5Es", true},
		{"javascript:alert(1)", "", false},
		{"https:///no-host", "", false},
		{"ftp://example.com/x", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := advisoryURL(c.in)
		if ok != c.ok || got != c.want {
			t.Errorf("advisoryURL(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestCVSSMethodByVectorFamily(t *testing.T) {
	cases := map[string]string{
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N": "CVSSv4",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":                    "CVSSv31",
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":                    "CVSSv3",
		"AV:N/AC:L/Au:N/C:P/I:N/A:N":                                      "CVSSv2",
		"(AV:N/AC:L/Au:N/C:P/I:N/A:N)":                                    "CVSSv2",
		"":                                                                "other",
		"garbage":                                                         "other",
	}
	for vector, want := range cases {
		if got := cvssMethod(vector); got != want {
			t.Errorf("cvssMethod(%q) = %q, want %q", vector, got, want)
		}
	}
}

// TestWriteCycloneDXSchemaConstraints asserts, without a schema validator, the
// structural rules of the official CycloneDX 1.5 JSON schema that the output
// must meet (checked against the real schema with a JSON-Schema validator).
func TestWriteCycloneDXSchemaConstraints(t *testing.T) {
	report, inventories := cdxFixture()
	inventories = append(inventories, HostInventory{Host: "win\x01", Ecosystem: EcosystemWindows,
		Packages: []InventoryPackage{{Name: "7-zip", Version: "23.01"}, {Name: strings.Repeat("n", 3000)}}})
	doc, _ := decodeCDX(t, report, inventories)

	serial, _ := doc["serialNumber"].(string)
	if !regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(serial) {
		t.Errorf("serialNumber %q does not match the schema pattern", serial)
	}
	meta := doc["metadata"].(map[string]any)
	if _, err := time.Parse(time.RFC3339, meta["timestamp"].(string)); err != nil {
		t.Errorf("timestamp is not RFC 3339: %v", err)
	}

	componentTypes := map[string]bool{"application": true, "library": true, "device": true}
	refs := map[string]bool{}
	for _, c := range objects(t, doc["components"]) {
		if !componentTypes[c["type"].(string)] {
			t.Errorf("unexpected component type %v", c["type"])
		}
		if c["name"] == "" {
			t.Error("component with empty name")
		}
		ref, _ := c["bom-ref"].(string)
		if ref == "" || refs[ref] {
			t.Errorf("bom-ref %q is empty or duplicated", ref)
		}
		refs[ref] = true
	}

	severities := map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true, "none": true, "unknown": true}
	methods := map[string]bool{"CVSSv2": true, "CVSSv3": true, "CVSSv31": true, "CVSSv4": true, "OWASP": true, "SSVC": true, "other": true}
	states := map[string]bool{"resolved": true, "resolved_with_pedigree": true, "exploitable": true, "in_triage": true, "false_positive": true, "not_affected": true}
	statuses := map[string]bool{"affected": true, "unaffected": true, "unknown": true}
	for _, v := range objects(t, doc["vulnerabilities"]) {
		for _, rating := range objects(t, v["ratings"]) {
			if !severities[rating["severity"].(string)] {
				t.Errorf("bad rating severity %v", rating["severity"])
			}
			if method, ok := rating["method"]; ok && !methods[method.(string)] {
				t.Errorf("bad rating method %v", method)
			}
		}
		if a, ok := v["analysis"].(map[string]any); ok && !states[a["state"].(string)] {
			t.Errorf("bad analysis state %v", a["state"])
		}
		for _, adv := range objects(t, v["advisories"]) {
			if u := adv["url"].(string); strings.ContainsAny(u, " <>\"\\^`{|}") {
				t.Errorf("advisory url %q has characters invalid in an IRI", u)
			}
		}
		for _, affect := range objects(t, v["affects"]) {
			if !refs[affect["ref"].(string)] {
				t.Errorf("affects ref %v is not a component bom-ref", affect["ref"])
			}
			for _, ver := range objects(t, affect["versions"]) {
				if !statuses[ver["status"].(string)] {
					t.Errorf("bad affects status %v", ver["status"])
				}
			}
		}
	}
}
