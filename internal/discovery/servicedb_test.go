package discovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltinServiceDataIsValidAndComplete(t *testing.T) {
	db, err := parseServiceData(builtinServicesYAML, "builtin")
	if err != nil {
		t.Fatal(err)
	}
	// 29 rules came over from the Go table; the data file adds at least 40.
	if len(db.rules) < 29+40 {
		t.Errorf("expected at least 69 rules, got %d", len(db.rules))
	}
	if got := db.byPort[22]; got != "ssh" {
		t.Errorf("port table: 22 -> %q", got)
	}
}

// The first rules must stay in the original order: earlier rules shadow
// later ones (Apache-Coyote before Apache), so reordering changes results.
func TestBuiltinRuleOrderPreservesShadowing(t *testing.T) {
	idx := map[string]int{}
	for i, r := range builtinServiceDB.rules {
		idx[r.name] = i
	}
	for _, pair := range [][2]string{
		{"tomcat-coyote", "apache-httpd"},
		{"proftpd-versioned", "proftpd"},
		{"jetty-versioned", "jetty-unversioned"},
		{"filezilla-server", "filezilla-server-unversioned"},
	} {
		if idx[pair[0]] >= idx[pair[1]] {
			t.Errorf("%s must precede %s", pair[0], pair[1])
		}
	}
}

func TestFingerprintBannerNewRules(t *testing.T) {
	cases := []struct {
		banner, product, version, service string
	}{
		{"SSH-2.0-libssh_0.9.6", "libssh", "0.9.6", "ssh"},
		{"SSH-2.0-libssh-0.6.3", "libssh", "0.6.3", "ssh"},
		{"SSH-1.99-Cisco-1.25", "Cisco SSH", "", "ssh"},
		{"SSH-2.0-ROSSSH", "MikroTik RouterOS", "", "ssh"},
		{"SSH-2.0-HUAWEI-1.5", "Huawei VRP", "", "ssh"},
		{"SSH-2.0-9.99 FlowSsh: Bitvise SSH Server (WinSSHD) 9.31", "Bitvise SSH Server", "9.31", "ssh"},
		{"SSH-2.0-paramiko_3.4.0", "Paramiko", "3.4.0", "ssh"},
		{"SSH-2.0-AsyncSSH_2.14.2", "AsyncSSH", "2.14.2", "ssh"},
		{"SSH-2.0-Go", "Go x/crypto/ssh", "", "ssh"},
		{"SSH-2.0-mod_sftp", "ProFTPD mod_sftp", "", "ssh"},
		{"220 MikroTik FTP server (MikroTik 6.48.6) ready", "MikroTik RouterOS", "6.48.6", "ftp"},
		{"220 ftp.example.org FTP server (Version wu-2.6.2(1) Mon Dec 3 2001) ready.", "WU-FTPD", "2.6.2", "ftp"},
		{"220 Serv-U FTP Server v15.1 ready...", "Serv-U", "15.1", "ftp"},
		{"220-FileZilla Server", "FileZilla Server", "", "ftp"},
		{"220 mx.example.org ESMTP OpenSMTPD", "OpenSMTPD", "", "smtp"},
		{"* OK The Microsoft Exchange IMAP4 service is ready.", "Microsoft Exchange", "", "imap"},
		{"+OK The Microsoft Exchange POP3 service is ready.", "Microsoft Exchange", "", "pop3"},
		{"Server: squid/5.7", "Squid", "5.7", "http"},
		{"Server: Varnish", "Varnish", "", "http"},
		{"Server: WebLogic Server 10.3.6.0 Tue Nov 15 08:52:36 PST 2011", "Oracle WebLogic Server", "10.3.6.0", "http"},
		{"Server: Microsoft-HTTPAPI/2.0", "Microsoft HTTPAPI", "2.0", "http"},
		{"Server: Kestrel", "Kestrel", "", "http"},
		{"Server: gunicorn/20.1.0", "gunicorn", "20.1.0", "http"},
		{"Server: gunicorn", "gunicorn", "", "http"},
		{"Server: Werkzeug/2.2.2 Python/3.11.2", "Werkzeug", "2.2.2", "http"},
		{"Server: TornadoServer/6.3.3", "Tornado", "6.3.3", "http"},
		{"Server: SimpleHTTP/0.6 Python/3.10.12", "Python http.server", "3.10.12", "http"},
		{"Server: Cowboy", "Cowboy", "", "http"},
		{"Server: MinIO", "MinIO", "", "minio"},
		{"Server: CouchDB/3.3.2 (Erlang OTP/24)", "CouchDB", "3.3.2", "couchdb"},
		{"Server: Docker/24.0.7 (linux)", "Docker", "24.0.7", "docker"},
		{"Server: envoy", "Envoy", "", "http"},
		{"Server: Tengine/2.3.3", "Tengine", "2.3.3", "http"},
		{"Server: IBM_HTTP_Server", "IBM HTTP Server", "", "http"},
		{"Server: Boa/0.94.14rc21", "Boa", "0.94.14", "http"},
		{"Server: GoAhead-Webs", "GoAhead", "", "http"},
		{"Server: thttpd/2.29 23May2018", "thttpd", "2.29", "http"},
		{"Server: mini_httpd/1.30 26Oct2018", "mini_httpd", "1.30", "http"},
		{"Server: RomPager/4.07 UPnP/1.0", "RomPager", "4.07", "http"},
		{"Server: Splunkd", "Splunk", "", "http"},
		{"Server: Jetty", "Jetty", "", "http"},
		{"Server: cloudflare", "Cloudflare", "", "http"},
		{"X-Powered-By: PHP/8.1.2-1ubuntu2.14", "PHP", "8.1.2", "http"},
		{"X-Powered-By: Express", "Express", "", "http"},
		{"X-Powered-By: ASP.NET", "ASP.NET", "", "http"},
		{"RFB 003.008", "VNC", "", "vnc"},
		{"@RSYNCD: 31.0", "rsync", "", "rsync"},
		{`INFO {"server_id":"NABC","version":"2.10.4","proto":1,"go":"go1.21.5","host":"0.0.0.0","port":4222}`, "NATS Server", "2.10.4", "nats"},
		{"Asterisk Call Manager/7.0.3", "Asterisk Call Manager", "", "asterisk-ami"},
		{"Zookeeper version: 3.8.3-6ad6d364c7c0bcf0de452d54ebefa3058098ab56, built on 2023-10-05 10:34 UTC", "ZooKeeper", "3.8.3", "zookeeper"},
		{"jHost '10.0.0.9' is not allowed to connect to this MySQL server", "MySQL", "", "mysql"},
		{"jHost '10.0.0.9' is not allowed to connect to this MariaDB server", "MariaDB", "", "mysql"},
		{"User Access Verification", "Cisco IOS telnetd", "", "telnet"},
		{"Warning: Telnet is not a secure protocol, and it is recommended to use Stelnet.", "Huawei VRP telnetd", "", "telnet"},
	}
	for _, c := range cases {
		si := FingerprintBanner(c.banner)
		if si == nil {
			t.Errorf("%q: no match", c.banner)
			continue
		}
		if si.Product != c.product || si.Version != c.version || si.Service != c.service {
			t.Errorf("%q: got %s/%q/%s, want %s/%q/%s", c.banner, si.Product, si.Version, si.Service, c.product, c.version, c.service)
		}
	}
}

// Protocol versions must never be reported as product versions.
func TestFingerprintBannerDoesNotCaptureProtocolVersions(t *testing.T) {
	for _, b := range []string{"RFB 003.008", "@RSYNCD: 31.0", "Asterisk Call Manager/7.0.3", "Server: Apache-Coyote/1.1"} {
		if si := FingerprintBanner(b); si == nil || si.Version != "" {
			t.Errorf("%q: %+v", b, si)
		}
	}
}

func TestFingerprintByPortNewEntries(t *testing.T) {
	for port, want := range map[int]string{135: "msrpc", 139: "netbios-ssn", 873: "rsync", 2181: "zookeeper", 4222: "nats"} {
		if got := FingerprintByPort(port); got != want {
			t.Errorf("port %d: %q, want %q", port, got, want)
		}
	}
}

const validRule = `
  - name: acme
    service: http
    product: Acme Server
    regex: 'Server:\s*Acme/(?P<version>\d+\.\d+)'
    cpe: cpe:/a:acme:acme_server
    ports: [8080]
    rarity: 5
`

func TestParseServiceDataRejectsInvalidInput(t *testing.T) {
	cases := map[string]string{
		"unknown top-level key":  "version: 1\nextra: true\nrules:" + validRule,
		"unknown rule key":       "version: 1\nrules:" + validRule + "    color: red\n",
		"wrong schema version":   "version: 2\nrules:" + validRule,
		"bad regex":              "version: 1\nrules:" + strings.Replace(validRule, `(?P<version>\d+\.\d+)`, `(?P<version>\d+`, 1),
		"foreign named group":    "version: 1\nrules:" + strings.Replace(validRule, "(?P<version>", "(?P<v>", 1),
		"versioned cpe":          "version: 1\nrules:" + strings.Replace(validRule, "cpe:/a:acme:acme_server", "cpe:/a:acme:acme_server:1.0", 1),
		"bad cpe":                "version: 1\nrules:" + strings.Replace(validRule, "cpe:/a:acme:acme_server", "acme", 1),
		"bad port":               "version: 1\nrules:" + strings.Replace(validRule, "[8080]", "[70000]", 1),
		"duplicate rule port":    "version: 1\nrules:" + strings.Replace(validRule, "[8080]", "[80, 80]", 1),
		"rarity out of range":    "version: 1\nrules:" + strings.Replace(validRule, "rarity: 5", "rarity: 0", 1),
		"bad name":               "version: 1\nrules:" + strings.Replace(validRule, "name: acme", "name: Acme Rule", 1),
		"bad service":            "version: 1\nrules:" + strings.Replace(validRule, "service: http", "service: HTTP!", 1),
		"empty product":          "version: 1\nrules:" + strings.Replace(validRule, "product: Acme Server", "product: ''", 1),
		"duplicate rule name":    "version: 1\nrules:" + validRule + validRule,
		"duplicate port service": "version: 1\nport_services:\n  - {port: 1, service: a}\n  - {port: 1, service: b}\n",
		"port service bad port":  "version: 1\nport_services:\n  - {port: 0, service: a}\n",
		"two documents":          "version: 1\n---\nversion: 1\n",
		"not yaml":               "{{{",
	}
	for name, data := range cases {
		if _, err := parseServiceData([]byte(data), name); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseServiceData([]byte("version: 1\nrules:"+validRule), "ok"); err != nil {
		t.Errorf("valid rule rejected: %v", err)
	}
}

func writeServicesFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "services.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadServiceDBUserOverlay(t *testing.T) {
	path := writeServicesFile(t, "version: 1\nrules:"+validRule+
		// A user rule that shadows a built-in one: user rules run first.
		"  - name: my-nginx\n    service: http\n    product: Patched nginx\n    regex: 'Server:\\s*nginx'\n    rarity: 1\n"+
		"port_services:\n  - {port: 22, service: sftp}\n  - {port: 6000, service: x11}\n")
	db, err := loadServiceDB(builtinServiceDB, path)
	if err != nil {
		t.Fatal(err)
	}
	if db.rules[0].name != "acme" || len(db.rules) != len(builtinServiceDB.rules)+2 {
		t.Errorf("user rules must be prepended: first %q, %d rules", db.rules[0].name, len(db.rules))
	}
	if db.byPort[22] != "sftp" || db.byPort[6000] != "x11" || db.byPort[80] != "http" {
		t.Errorf("port overlay: %v %v %v", db.byPort[22], db.byPort[6000], db.byPort[80])
	}
	if builtinServiceDB.byPort[22] != "ssh" {
		t.Error("merging must not mutate the built-in table")
	}
}

func TestLoadServiceDBRejectsBadUserFiles(t *testing.T) {
	collide := writeServicesFile(t, "version: 1\nrules:"+strings.Replace(validRule, "name: acme", "name: openssh", 1))
	invalid := writeServicesFile(t, "version: 1\nrules:\n  - name: x\n")
	big := writeServicesFile(t, "version: 1\n#"+strings.Repeat("x", maxServicesFileSize)+"\n")
	for name, path := range map[string]string{
		"name collides with built-in": collide,
		"invalid rule":                invalid,
		"oversized":                   big,
		"directory":                   t.TempDir(),
		"missing":                     filepath.Join(t.TempDir(), "nope.yaml"),
	} {
		db, err := loadServiceDB(builtinServiceDB, path)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), ServicesFileEnv) {
			t.Errorf("%s: error should name %s: %v", name, ServicesFileEnv, err)
		}
		if db != builtinServiceDB {
			t.Errorf("%s: a rejected overlay must leave exactly the built-in rules", name)
		}
	}
}

func TestLoadServiceDBWithoutOverlayIsBuiltin(t *testing.T) {
	if db, err := loadServiceDB(builtinServiceDB, ""); err != nil || db != builtinServiceDB {
		t.Errorf("got %p, %v", db, err)
	}
}
