package authprofile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const secretValue = "hunter2-s3cr3t"

func testEnv(t *testing.T) Env {
	t.Helper()
	vars := map[string]string{
		"GROMA_T_PASS":   secretValue,
		"GROMA_T_PHRASE": secretValue + "-phrase",
	}
	return Env{Getenv: func(k string) string { return vars[k] }, HomeDir: t.TempDir()}
}

func writeKey(t *testing.T, env Env) string {
	t.Helper()
	dir := filepath.Join(env.HomeDir, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "audit_key")
	if err := os.WriteFile(p, []byte("not parsed at load time"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseValidFileAndDefaults(t *testing.T) {
	env := testEnv(t)
	key := writeKey(t, env)
	doc := `version: 1
profiles:
  - name: linux
    scope: ["10.0.0.0/24", "*.Prod.Example.com.", "192.0.2.7"]
    ssh:
      user: auditor
      key_file: ~/.ssh/audit_key
      key_passphrase_env: GROMA_T_PHRASE
  - scope: ["10.0.5.0/24"]
    winrm:
      user: 'CORP\auditor'
      password_env: GROMA_T_PASS
  - scope: ["10.0.6.0/24"]
    ssh:
      user: root
      password_env: GROMA_T_PASS
      port: 2222
    winrm:
      user: admin
      password_env: GROMA_T_PASS
      transport: http-sealed
`
	set, err := Parse([]byte(doc), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Profiles) != 3 || set.ContentHash == "" {
		t.Fatalf("profiles=%d hash=%q", len(set.Profiles), set.ContentHash)
	}
	linux := set.Profiles[0]
	if linux.Name != "linux" || linux.SSH.KeyFile != key || linux.SSH.Port != 22 || linux.SSH.PortExplicit {
		t.Errorf("ssh defaults/~ expansion: %+v", linux.SSH)
	}
	if got := strings.Join(linux.Scope, " "); got != "10.0.0.0/24 *.prod.example.com 192.0.2.7" {
		t.Errorf("scope normalisation: %q", got)
	}
	if w := set.Profiles[1].WinRM; w.Transport != TransportHTTPS || w.Port != 5986 {
		t.Errorf("winrm https default: %+v", w)
	}
	third := set.Profiles[2]
	if third.SSH.Port != 2222 || !third.SSH.PortExplicit || third.WinRM.Transport != TransportHTTPSealed || third.WinRM.Port != 5985 {
		t.Errorf("explicit port / http-sealed default port: %+v %+v", third.SSH, third.WinRM)
	}
	if !third.WinRM.Options().HTTP || set.Profiles[1].WinRM.Options().HTTP {
		t.Error("transport must map to the audit's HTTP option")
	}
	c := third.SSH.Credentials(env.Getenv)
	if c.Password != secretValue || c.User != "root" {
		t.Errorf("secrets resolve from the environment at use time: %+v", c)
	}
}

func TestLoadRefusesGroupOrWorldAccessibleFile(t *testing.T) {
	env := testEnv(t)
	p := filepath.Join(t.TempDir(), "auth.yaml")
	doc := "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    winrm: {user: a, password_env: GROMA_T_PASS}\n"
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660, 0o602} {
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p, env); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("mode %04o must be refused, got %v", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p, env); err != nil {
			t.Errorf("mode %04o must load: %v", mode, err)
		}
	}
	if w, err := checkMode("x", 0o644, "windows"); err != nil || w == "" {
		t.Errorf("windows: warn, not fail: %q %v", w, err)
	}
	if _, err := Load(t.TempDir(), env); err == nil {
		t.Error("a directory is not an auth file")
	}
}

func TestParseRejectsLiteralSecretsWithoutEchoingThem(t *testing.T) {
	env := testEnv(t)
	cases := map[string]string{
		"ssh password":      "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    ssh: {user: a, password: " + secretValue + "}\n",
		"winrm password":    "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    winrm:\n      user: a\n      password: " + secretValue + "\n",
		"key passphrase":    "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    ssh: {user: a, passphrase: " + secretValue + "}\n",
		"inline key":        "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    ssh: {user: a, private_key: " + secretValue + "}\n",
		"secret in _env":    "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    winrm: {user: a, password_env: 'p@ss " + secretValue + "'}\n",
		"type error quotes": "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    ssh: {user: a, port: " + secretValue + "}\n",
		"top-level token":   "version: 1\ntoken: " + secretValue + "\nprofiles: []\n",
	}
	for name, doc := range cases {
		_, err := Parse([]byte(doc), env)
		if err == nil {
			t.Errorf("%s: must be rejected", name)
			continue
		}
		if strings.Contains(err.Error(), secretValue) {
			t.Errorf("%s: error echoes the secret: %v", name, err)
		}
	}
}

func TestParseStructuralErrors(t *testing.T) {
	env := testEnv(t)
	cases := map[string]string{
		"empty":            "",
		"no version":       "profiles:\n  - scope: [10.0.0.1]\n    winrm: {user: a, password_env: GROMA_T_PASS}\n",
		"wrong version":    "version: 2\nprofiles:\n  - scope: [10.0.0.1]\n    winrm: {user: a, password_env: GROMA_T_PASS}\n",
		"two documents":    "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    winrm: {user: a, password_env: GROMA_T_PASS}\n---\nversion: 1\n",
		"unknown field":    "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    winrm: {user: a, password_env: GROMA_T_PASS, verify: false}\n",
		"no profiles":      "version: 1\nprofiles: []\n",
		"no scope":         "version: 1\nprofiles:\n  - winrm: {user: a, password_env: GROMA_T_PASS}\n",
		"no section":       "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n",
		"bad cidr":         "version: 1\nprofiles:\n  - scope: [10.0.0.0/33]\n    winrm: {user: a, password_env: GROMA_T_PASS}\n",
		"bad glob":         "version: 1\nprofiles:\n  - scope: ['host:22']\n    winrm: {user: a, password_env: GROMA_T_PASS}\n",
		"env unset":        "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    winrm: {user: a, password_env: GROMA_T_UNSET}\n",
		"winrm no pass":    "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    winrm: {user: a}\n",
		"no user":          "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    ssh: {key_file: /nonexistent}\n",
		"missing key file": "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    ssh: {user: a, key_file: /nonexistent/key}\n",
		"phrase no key":    "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    ssh: {user: a, key_passphrase_env: GROMA_T_PHRASE}\n",
		"bad transport":    "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    winrm: {user: a, password_env: GROMA_T_PASS, transport: http}\n",
		"insecure on http": "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    winrm: {user: a, password_env: GROMA_T_PASS, transport: http-sealed, insecure_tls: true}\n",
		"port range":       "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    ssh: {user: a, port: 70000}\n",
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc), env); err == nil {
			t.Errorf("%s: must be rejected", name)
		}
	}
	_, err := Parse([]byte(cases["env unset"]), env)
	if err == nil || !strings.Contains(err.Error(), "GROMA_T_UNSET") {
		t.Errorf("the error must name the missing variable: %v", err)
	}
}

func TestPasswordWithInsecureHostKeyIsRefused(t *testing.T) {
	env := testEnv(t)
	doc := "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    ssh: {user: a, password_env: GROMA_T_PASS, insecure_host_key: true}\n"
	if _, err := Parse([]byte(doc), env); err == nil || !strings.Contains(err.Error(), "man-in-the-middle") {
		t.Fatalf("password auth without host key verification must be refused: %v", err)
	}
	key := writeKey(t, env)
	doc = "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    ssh: {user: a, key_file: " + key + ", insecure_host_key: true}\n"
	set, err := Parse([]byte(doc), env)
	if err != nil || !set.Profiles[0].SSH.InsecureHostKey {
		t.Fatalf("key auth with insecure_host_key is an explicit opt-in: %v", err)
	}
}

func TestScopeMatching(t *testing.T) {
	env := testEnv(t)
	doc := `version: 1
profiles:
  - name: web
    scope: ["*.web.example.com", "db-*.example.com"]
    winrm: {user: a, password_env: GROMA_T_PASS}
  - name: lan
    scope: ["10.0.0.0/24", "2001:db8::/64", "192.0.2.9"]
    winrm: {user: b, password_env: GROMA_T_PASS}
  - name: overlap
    scope: ["10.0.0.0/16"]
    winrm: {user: c, password_env: GROMA_T_PASS}
`
	set, err := Parse([]byte(doc), env)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		host string
		want string // profile name, "" = none
	}{
		{"10.0.0.7", "lan"},
		{"10.0.1.7", "overlap"}, // first match wins: lan does not contain it
		{"10.1.0.1", ""},        // fail closed
		{"192.0.2.9", "lan"},
		{"192.0.2.10", ""},
		{"::ffff:10.0.0.7", "lan"}, // IPv4-mapped is the IPv4 host
		{"2001:db8::5", "lan"},
		{"[2001:db8::5]", "lan"},
		{"fe80::1%eth0", ""},
		{"a.web.example.com", "web"},
		{"A.WEB.Example.COM.", "web"}, // case and trailing dot
		{"a.b.web.example.com", ""},   // '*' never spans a dot
		{"web.example.com", ""},
		{"db-1.example.com", "web"},
		{"db-12.example.com", "web"},
		{"db.example.com", ""},
		// A hostname never matches a CIDR, even one it might resolve into,
		// and an IP never matches a hostname glob.
		{"10.0.0.7.web.example.com", ""},
		{"localhost", ""},
	}
	for _, c := range cases {
		got := ""
		if p := set.Match(c.host); p != nil {
			got = p.Name
		}
		if got != c.want {
			t.Errorf("Match(%q) = %q, want %q", c.host, got, c.want)
		}
	}
	var nilSet *Set
	if nilSet.Match("10.0.0.1") != nil || nilSet.HasSSH() {
		t.Error("a nil set matches nothing")
	}
}

func TestInMemoryProfiles(t *testing.T) {
	p, err := ForHost("env", "Server.Example.com", nil, &WinRM{User: "u"})
	if err != nil || !p.Matches("server.example.com") || p.Matches("other.example.com") {
		t.Fatalf("ForHost hostname: %v", err)
	}
	p, err = ForHost("env", "10.0.0.5", nil, &WinRM{User: "u"})
	if err != nil || !p.Matches("10.0.0.5") || p.Matches("10.0.0.6") {
		t.Fatalf("ForHost IP: %v", err)
	}
	if _, err := ForHost("env", "*.example.com", nil, nil); err == nil {
		t.Error("ForHost must not accept a wildcard")
	}
	all := AllHosts(&SSH{User: "u"}, nil)
	if !all.Matches("anything.example.com") || !all.Matches("10.9.9.9") {
		t.Error("AllHosts matches every target")
	}
	scoped, err := ForScope("--cred-scope", []string{"10.0.0.0/24"}, &SSH{User: "u"}, nil)
	if err != nil || !scoped.Matches("10.0.0.1") || scoped.Matches("host.example.com") {
		t.Fatalf("ForScope: %v", err)
	}
}

func TestFingerprintAndDescribeNeverHoldSecrets(t *testing.T) {
	env := testEnv(t)
	key := writeKey(t, env)
	doc := "version: 1\nprofiles:\n  - scope: [10.0.0.1]\n    ssh: {user: a, key_file: " + key + ", key_passphrase_env: GROMA_T_PHRASE, password_env: GROMA_T_PASS}\n    winrm: {user: b, password_env: GROMA_T_PASS}\n"
	set, err := Parse([]byte(doc), env)
	if err != nil {
		t.Fatal(err)
	}
	fp := set.Fingerprint()
	p := set.Profiles[0]
	desc := p.SSH.Describe(env.Getenv) + p.WinRM.Describe(env.Getenv)
	for _, s := range []string{fp, desc} {
		if strings.Contains(s, secretValue) {
			t.Fatalf("secret leaked: %q", s)
		}
	}
	if !strings.Contains(desc, "$GROMA_T_PASS") || !strings.Contains(desc, "********") {
		t.Errorf("describe should name the variable and mask the value: %q", desc)
	}
	other, err := Parse([]byte(strings.Replace(doc, "user: b", "user: c", 1)), env)
	if err != nil {
		t.Fatal(err)
	}
	if other.Fingerprint() == fp {
		t.Error("a settings change must change the fingerprint")
	}
	if (&Set{}).Fingerprint() != "" {
		t.Error("an empty set has no fingerprint")
	}
}
