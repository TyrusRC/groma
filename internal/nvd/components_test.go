package nvd

import (
	"strings"
	"testing"

	"github.com/TyrusRC/groma/internal/core"
)

const opensshCPE = "cpe:2.3:a:openbsd:openssh:8.4:p1:*:*:*:*:*:*"

// Descriptions as published in the NVD records (lightly abridged where long).
var opensshDescriptions = []struct {
	id   string
	desc string
	want Component
}{
	{"CVE-2023-38408", "The PKCS#11 feature in ssh-agent in OpenSSH before 9.3p2 has an insufficiently trustworthy search path, leading to remote code execution if an agent is forwarded to an attacker-controlled system. (Code in /usr/lib is not necessarily safe for loading into ssh-agent.) NOTE: this issue exists because of an incomplete fix for CVE-2016-10009.", ComponentClientSide},
	{"CVE-2021-28041", "ssh-agent in OpenSSH before 8.5 has a double free that may be relevant in a few less-common scenarios, such as unconstrained agent-socket access on a legacy operating system, or the forwarding of an agent to an attacker-controlled host.", ComponentClientSide},
	{"CVE-2023-28531", "ssh-add in OpenSSH before 9.3 adds smartcard keys to ssh-agent without the intended per-hop destination constraints. The earliest affected version is 8.9.", ComponentClientSide},
	{"CVE-2023-51385", "In ssh in OpenSSH before 9.6, OS command injection might occur if a user name or host name has shell metacharacters, and this name is referenced by an expansion token in certain situations. For example, an untrusted Git repository can have a submodule with shell metacharacters in a user name or host name.", ComponentClientSide},
	{"CVE-2023-51384", "In ssh-agent in OpenSSH before 9.6, certain destination constraints can be incompletely applied. When destination constraints are specified during addition of PKCS#11-hosted private keys, these constraints are only applied to the first key, even if a PKCS#11 token returns multiple keys.", ComponentClientSide},
	{"CVE-2020-15778", "scp in OpenSSH through 8.3p1 allows command injection in the scp.c toremote function, as demonstrated by backtick characters in the destination argument. NOTE: the vendor reportedly has stated that they intentionally omit validation of anomalous argument transfers because that could \"stand a great chance of breaking existing workflows.\"", ComponentClientSide},
	{"CVE-2020-14145", "The client side in OpenSSH 5.7 through 8.4 has an Observable Discrepancy leading to an information leak in the algorithm negotiation. This allows man-in-the-middle attackers to target initial connection attempts (where no host key for the server has been cached by the client).", ComponentClientSide},
	{"CVE-2025-26465", "A vulnerability was found in OpenSSH when the VerifyHostKeyDNS option is enabled. A machine-in-the-middle attack can be performed by a malicious machine impersonating a legit server. This issue occurs due to how OpenSSH mishandles error codes in specific conditions when verifying the host key.", ComponentClientSide},
	{"CVE-2016-10009", "Untrusted search path vulnerability in ssh-agent.c in OpenSSH before 7.4 allows remote attackers to execute arbitrary local PKCS#11 modules by leveraging control over a forwarded agent-socket.", ComponentClientSide},

	// Server-side: must be kept.
	{"CVE-2024-6387", "A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.", ComponentServer},
	{"CVE-2021-41617", "sshd in OpenSSH 6.2 through 8.x before 8.8, when certain non-default configurations are used, allows privilege escalation because supplemental groups are not initialized as expected. Helper programs for AuthorizedKeysCommand and AuthorizedPrincipalsCommand may run with privileges associated with group memberships of the sshd process, if the configuration specifies running the command as a different user.", ComponentServer},
	{"CVE-2025-32728", "In sshd in OpenSSH before 10.0, the DisableForwarding directive does not adhere to the documentation stating that it disables X11 and agent forwarding.", ComponentServer},
	{"CVE-2025-26466", "A flaw was found in the OpenSSH package. For each ping packet the SSH server receives, a pong packet is allocated in a memory buffer and stored in a queue of packages.", ComponentServer},

	// Names no component: kept.
	{"CVE-2023-48795", "The SSH transport protocol with certain OpenSSH extensions, found in OpenSSH before 9.6 and other products, allows remote attackers to bypass integrity checks such that some packets are omitted (from the extension negotiation message), and a client and server may consequently end up with a connection for which some security features have been downgraded or disabled, aka a Terrapin attack.", ComponentUnknown},
	{"CVE-2023-51767", "OpenSSH through 9.6, when common types of DRAM are used, might allow row hammer attacks (for authentication bypass) because the integer value of authenticated in mm_answer_authpassword does not resist flips of a single bit.", ComponentUnknown},
}

func TestClassifyComponentOpenSSH(t *testing.T) {
	for _, tc := range opensshDescriptions {
		if got := ClassifyComponent(opensshCPE, tc.desc); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.id, got, tc.want)
		}
	}
}

func TestClassifyComponentOtherProducts(t *testing.T) {
	cases := []struct {
		cpe, desc string
		want      Component
	}{
		{"cpe:2.3:a:oracle:mysql:8.0.30:*:*:*:*:*:*:*", "Vulnerability in the MySQL Server product of Oracle MySQL (component: Server: Optimizer). Easily exploitable vulnerability allows high privileged attacker with network access via multiple protocols to compromise MySQL Server.", ComponentServer},
		{"cpe:2.3:a:oracle:mysql:8.0.30:*:*:*:*:*:*:*", "Vulnerability in the MySQL Client product of Oracle MySQL (component: C API). Supported versions that are affected are 8.0.30 and prior.", ComponentClientSide},
		{"cpe:/a:postgresql:postgresql:15.2", "Time-of-check Time-of-use (TOCTOU) race condition in pg_dump in PostgreSQL allows an object creator to execute arbitrary SQL functions as the user running pg_dump.", ComponentClientSide},
		{"cpe:/a:postgresql:postgresql:15.2", "Missing authorization in PostgreSQL ALTER USER ... allows a role to bypass row security.", ComponentUnknown},
		{"cpe:/a:samba:samba:4.13.13", "A flaw was found in the way samba implemented SMB1 authentication in smbd.", ComponentServer},
		{"cpe:/a:samba:samba:4.13.13", "An out-of-bounds read in libsmbclient when parsing a server reply.", ComponentClientSide},
		// Not in the table: never filtered.
		{"cpe:2.3:a:redis:redis:5.0.7:*:*:*:*:*:*:*", "redis-cli in Redis before 6.2 has a buffer overflow.", ComponentUnknown},
		// Whole-phrase only: "openscp" is not "scp".
		{opensshCPE, "The openscp wrapper mishandles quoting.", ComponentUnknown},
		// sshd_config mentions are server-side.
		{opensshCPE, "OpenSSH before 9.0 mishandles a sshd_config Match block; ssh-keygen is unaffected.", ComponentServer},
		{"not-a-cpe", "ssh-agent in OpenSSH", ComponentUnknown},
	}
	for _, tc := range cases {
		if got := ClassifyComponent(tc.cpe, tc.desc); got != tc.want {
			t.Errorf("%s / %q: got %v, want %v", tc.cpe, tc.desc, got, tc.want)
		}
	}
}

func TestDropClientSide(t *testing.T) {
	var matches []CVEMatch
	wantKept := map[string]bool{}
	for _, tc := range opensshDescriptions {
		matches = append(matches, CVEMatch{ID: tc.id, Description: tc.desc})
		if tc.want != ComponentClientSide {
			wantKept[tc.id] = true
		}
	}
	kept, suppressed := DropClientSide(opensshCPE, matches)
	if len(kept) != len(wantKept) {
		t.Fatalf("kept %d, want %d", len(kept), len(wantKept))
	}
	for _, m := range kept {
		if !wantKept[m.ID] {
			t.Errorf("%s kept, want suppressed", m.ID)
		}
	}
	if len(suppressed)+len(kept) != len(matches) {
		t.Errorf("suppressed %d + kept %d != %d", len(suppressed), len(kept), len(matches))
	}
}

func TestLoadComponentsStrict(t *testing.T) {
	bad := map[string]string{
		"unknown key":      "products:\n  - cpe: a:b\n    client: [x]\n    typo: [y]\n",
		"bad cpe":          "products:\n  - cpe: OpenSSH\n    client: [x]\n",
		"duplicate":        "products:\n  - cpe: a:b\n    client: [x]\n  - cpe: a:b\n    client: [y]\n",
		"empty client":     "products:\n  - cpe: a:b\n    server: [x]\n",
		"upper-case":       "products:\n  - cpe: a:b\n    client: [SSH]\n",
		"duplicate phrase": "products:\n  - cpe: a:b\n    client: [x, x]\n",
		"no products":      "products: []\n",
		"two documents":    "products:\n  - cpe: a:b\n    client: [x]\n---\nproducts: []\n",
	}
	for name, doc := range bad {
		if _, err := loadComponents([]byte(doc)); err == nil {
			t.Errorf("%s: loaded, want error", name)
		}
	}
	if _, err := loadComponents(componentsYAML); err != nil {
		t.Fatalf("embedded table: %v", err)
	}
}

func TestToFindingsDisputedCappedAtLow(t *testing.T) {
	matches := []CVEMatch{{
		ID:          "CVE-2016-20012",
		Description: "** DISPUTED ** OpenSSH through 8.7 allows remote attackers, who have a credential pair that is valid for some username and public key, to test whether this public key is acceptable for authentication.",
		Severity:    "MEDIUM",
		CVSSScore:   5.3,
	}, {
		ID:          "CVE-2024-6387",
		Description: "A security regression was discovered in OpenSSH's server (sshd).",
		Severity:    "HIGH",
		CVSSScore:   8.1,
	}}
	fs := ToFindings("10.0.0.1", 22, "tcp", "OpenSSH", "OpenSSH", "8.4p1", matches)
	if fs[0].Severity != core.SeverityLow {
		t.Errorf("disputed severity = %s, want low", fs[0].Severity)
	}
	if !strings.HasPrefix(fs[0].Title, "[disputed] ") || !strings.Contains(fs[0].Evidence, "DISPUTED") {
		t.Errorf("disputed label missing: title %q evidence %q", fs[0].Title, fs[0].Evidence)
	}
	if fs[0].CVSS != 5.3 {
		t.Errorf("CVSS changed: %v", fs[0].CVSS)
	}
	if fs[1].Severity != core.SeverityHigh || strings.Contains(fs[1].Title, "disputed") {
		t.Errorf("undisputed finding altered: %s %q", fs[1].Severity, fs[1].Title)
	}
}
