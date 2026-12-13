package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	embedded "github.com/TyrusRC/groma/checks"
)

// Regression tests for the bundled checks' version ranges: each case is a
// release on a boundary the old single-range / suffix-less bounds got wrong.
func TestBundledCheckBoundaries(t *testing.T) {
	loaded, err := LoadChecksFS(embedded.Examples, "examples")
	if err != nil {
		t.Fatalf("bundled checks must load under the strict loader: %v", err)
	}
	byID := map[string]*Check{}
	for _, c := range loaded {
		byID[c.ID] = c
	}

	cases := []struct {
		id, product, version string
		want                 bool
	}{
		// OpenSSH: portable releases carry a pN suffix.
		{"CVE-2023-38408", "OpenSSH", "9.3p1", true},
		{"CVE-2023-38408", "OpenSSH", "9.3p2", false},
		{"CVE-2019-6111", "OpenSSH", "7.9p1", true},
		{"CVE-2019-6111", "OpenSSH", "8.0p1", false},
		{"CVE-2024-6387", "OpenSSH", "4.3p2", true},
		{"CVE-2024-6387", "OpenSSH", "4.4p1", false},
		{"CVE-2024-6387", "OpenSSH", "8.4p1", false},
		{"CVE-2024-6387", "OpenSSH", "8.5p1", true},
		{"CVE-2024-6387", "OpenSSH", "9.7p1", true},
		{"CVE-2024-6387", "OpenSSH", "9.8p1", false},
		// ProFTPD letter patch levels.
		// Bug 4372 is fixed only in 1.3.6a (ProFTPD NEWS); 1.3.5e predates it.
		{"CVE-2019-12815", "ProFTPD", "1.3.5b", true},
		{"CVE-2019-12815", "ProFTPD", "1.3.5e", true},
		{"CVE-2019-12815", "ProFTPD", "1.3.6rc4", true},
		{"CVE-2019-12815", "ProFTPD", "1.3.6", true},
		{"CVE-2019-12815", "ProFTPD", "1.3.6a", false},
		{"CVE-2019-12815", "ProFTPD", "1.3.6b", false},
		{"CVE-2023-51713", "ProFTPD", "1.3.8", true},
		{"CVE-2023-51713", "ProFTPD", "1.3.8a", false},
		// Multi-branch fixes.
		{"CVE-2023-39417", "PostgreSQL", "14.8", true},
		{"CVE-2023-39417", "PostgreSQL", "14.9", false},
		{"CVE-2023-39417", "PostgreSQL", "13.12", false},
		{"CVE-2023-5868", "PostgreSQL", "15.4", true},
		{"CVE-2023-5868", "PostgreSQL", "15.5", false},
		{"CVE-2023-5868", "PostgreSQL", "11.21", true},
		{"CVE-2023-5869", "PostgreSQL", "12.17", false},
		{"CVE-2024-10978", "PostgreSQL", "16.4", true},
		{"CVE-2024-10978", "PostgreSQL", "16.5", false},
		{"CVE-2024-10978", "PostgreSQL", "12.20", true},
		{"CVE-2023-28856", "redis", "6.2.12", false},
		{"CVE-2023-28856", "redis", "6.2.11", true},
		{"CVE-2023-28856", "redis", "6.0.19", false},
		{"CVE-2024-31449", "redis", "7.2.6", false},
		{"CVE-2024-31449", "redis", "7.2.5", true},
		{"CVE-2024-31449", "redis", "6.2.16", false},
		{"CVE-2024-31449", "redis", "7.4.0", true},
		{"CVE-2023-31419", "Elasticsearch", "8.9.0", true},
		{"CVE-2023-31419", "Elasticsearch", "8.9.1", false},
		{"CVE-2023-31419", "Elasticsearch", "7.17.13", false},
		{"CVE-2023-31419", "Elasticsearch", "7.17.12", true},
		{"CVE-2024-21096", "MySQL", "8.0.36", true},
		{"CVE-2024-21096", "MySQL", "8.0.37", false},
		{"CVE-2024-21096", "MySQL", "8.3.0", true},
		{"CVE-2024-21096", "MySQL", "8.4.0", false},
		// 2024-2025 additions.
		{"CVE-2025-26466", "OpenSSH", "9.4p1", false},
		{"CVE-2025-26466", "OpenSSH", "9.5p1", true},
		{"CVE-2025-26466", "OpenSSH", "9.9p1", true},
		{"CVE-2025-26466", "OpenSSH", "9.9p2", false},
		{"CVE-2024-7347", "nginx", "1.5.12", false},
		{"CVE-2024-7347", "nginx", "1.5.13", true},
		{"CVE-2024-7347", "nginx", "1.26.1", true},
		{"CVE-2024-7347", "nginx", "1.26.2", false},
		{"CVE-2024-7347", "nginx", "1.27.0", true},
		{"CVE-2024-7347", "nginx", "1.27.1", false},
		{"CVE-2025-23419", "nginx", "1.11.3", false},
		{"CVE-2025-23419", "nginx", "1.11.4", true},
		{"CVE-2025-23419", "nginx", "1.26.2", true},
		{"CVE-2025-23419", "nginx", "1.26.3", false},
		{"CVE-2025-23419", "nginx", "1.27.3", true},
		{"CVE-2025-23419", "nginx", "1.27.4", false},
		{"CVE-2024-38474", "Apache", "2.4.59", true},
		{"CVE-2024-38474", "Apache", "2.4.60", false},
		{"CVE-2024-38475", "Apache", "2.4.59", true},
		{"CVE-2024-38475", "Apache", "2.4.60", false},
		{"CVE-2024-38475", "Apache", "2.2.34", false},
		{"CVE-2025-24813", "Tomcat", "8.5.100", true},
		{"CVE-2025-24813", "Tomcat", "9.0.98", true},
		{"CVE-2025-24813", "Tomcat", "9.0.99", false},
		{"CVE-2025-24813", "Tomcat", "9.0.0.M1", true},
		{"CVE-2025-24813", "Tomcat", "10.0.27", false},
		{"CVE-2025-24813", "Tomcat", "10.1.34", true},
		{"CVE-2025-24813", "Tomcat", "10.1.35", false},
		{"CVE-2025-24813", "Tomcat", "11.0.0-M1", true},
		{"CVE-2025-24813", "Tomcat", "11.0.2", true},
		{"CVE-2025-24813", "Tomcat", "11.0.3", false},
		{"CVE-2024-50379", "Tomcat", "9.0.97", true},
		{"CVE-2024-50379", "Tomcat", "9.0.98", false},
		{"CVE-2024-50379", "Tomcat", "10.1.33", true},
		{"CVE-2024-50379", "Tomcat", "10.1.34", false},
		{"CVE-2024-50379", "Tomcat", "11.0.1", true},
		{"CVE-2024-50379", "Tomcat", "11.0.2", false},
		{"CVE-2025-49844", "redis", "6.2.19", true},
		{"CVE-2025-49844", "redis", "6.2.20", false},
		{"CVE-2025-49844", "redis", "7.0.15", true},
		{"CVE-2025-49844", "redis", "7.2.10", true},
		{"CVE-2025-49844", "redis", "7.2.11", false},
		{"CVE-2025-49844", "redis", "7.4.5", true},
		{"CVE-2025-49844", "redis", "7.4.6", false},
		{"CVE-2025-49844", "redis", "8.0.3", true},
		{"CVE-2025-49844", "redis", "8.0.4", false},
		{"CVE-2025-49844", "redis", "8.2.1", true},
		{"CVE-2025-49844", "redis", "8.2.2", false},
		{"CVE-2024-46981", "redis", "6.2.16", true},
		{"CVE-2024-46981", "redis", "6.2.17", false},
		{"CVE-2024-46981", "redis", "7.2.6", true},
		{"CVE-2024-46981", "redis", "7.2.7", false},
		{"CVE-2024-46981", "redis", "7.4.1", true},
		{"CVE-2024-46981", "redis", "7.4.2", false},
		{"CVE-2024-0985", "PostgreSQL", "12.17", true},
		{"CVE-2024-0985", "PostgreSQL", "12.18", false},
		{"CVE-2024-0985", "PostgreSQL", "16.1", true},
		{"CVE-2024-0985", "PostgreSQL", "16.2", false},
		{"CVE-2024-0985", "PostgreSQL", "17.0", false},
		{"CVE-2023-2454", "PostgreSQL", "11.19", true},
		{"CVE-2023-2454", "PostgreSQL", "11.20", false},
		{"CVE-2023-2454", "PostgreSQL", "15.2", true},
		{"CVE-2023-2454", "PostgreSQL", "15.3", false},
		{"CVE-2023-2454", "PostgreSQL", "16.0", false},
		{"CVE-2024-10979", "PostgreSQL", "12.20", true},
		{"CVE-2024-10979", "PostgreSQL", "12.21", false},
		{"CVE-2024-10979", "PostgreSQL", "17.0", true},
		{"CVE-2024-10979", "PostgreSQL", "17.1", false},
		{"CVE-2024-39929", "Exim", "4.97.1", true},
		{"CVE-2024-39929", "Exim", "4.98", false},
		{"CVE-2024-23897", "Jenkins", "1.605", false},
		{"CVE-2024-23897", "Jenkins", "1.606", true},
		{"CVE-2024-23897", "Jenkins", "2.440", true},
		{"CVE-2024-23897", "Jenkins", "2.440.1", false},
		{"CVE-2024-23897", "Jenkins", "2.426.2", true},
		{"CVE-2024-23897", "Jenkins", "2.426.3", false},
		{"CVE-2024-23897", "Jenkins", "2.441", true},
		{"CVE-2024-23897", "Jenkins", "2.442", false},
		{"CVE-2024-43044", "Jenkins", "2.452.3", true},
		{"CVE-2024-43044", "Jenkins", "2.452.4", false},
		{"CVE-2024-43044", "Jenkins", "2.462", true},
		{"CVE-2024-43044", "Jenkins", "2.462.1", false},
		{"CVE-2024-43044", "Jenkins", "2.470", true},
		{"CVE-2024-43044", "Jenkins", "2.471", false},
		// Application versions read by the discovery app probe.
		{"CVE-2021-43798", "Grafana", "7.5.17", false},
		{"CVE-2021-43798", "Grafana", "8.0.0-beta1", true},
		{"CVE-2021-43798", "Grafana", "8.0.6", true},
		{"CVE-2021-43798", "Grafana", "8.0.7", false},
		{"CVE-2021-43798", "Grafana", "8.1.7", true},
		{"CVE-2021-43798", "Grafana", "8.1.8", false},
		{"CVE-2021-43798", "Grafana", "8.2.6", true},
		{"CVE-2021-43798", "Grafana", "8.2.7", false},
		{"CVE-2021-43798", "Grafana", "8.3.0", true},
		{"CVE-2021-43798", "Grafana", "8.3.1", false},
		{"CVE-2021-39226", "Grafana", "2.0.0", false},
		{"CVE-2021-39226", "Grafana", "7.5.10", true},
		{"CVE-2021-39226", "Grafana", "7.5.11", false},
		{"CVE-2021-39226", "Grafana", "8.0.0", true},
		{"CVE-2021-39226", "Grafana", "8.1.5", true},
		{"CVE-2021-39226", "Grafana", "8.1.6", false},
		{"CVE-2018-1002105", "Kubernetes", "1.9.11", true},
		{"CVE-2018-1002105", "Kubernetes", "1.10.10", true},
		{"CVE-2018-1002105", "Kubernetes", "1.10.11", false},
		{"CVE-2018-1002105", "Kubernetes", "1.11.4", true},
		{"CVE-2018-1002105", "Kubernetes", "1.11.5", false},
		{"CVE-2018-1002105", "Kubernetes", "1.12.2-gke.14", true},
		{"CVE-2018-1002105", "Kubernetes", "1.12.3", false},
		{"CVE-2018-1002105", "Kubernetes", "1.27.3+k3s1", false},
		{"CVE-2015-1427", "Elasticsearch", "1.3.7", true},
		{"CVE-2015-1427", "Elasticsearch", "1.3.8", false},
		{"CVE-2015-1427", "Elasticsearch", "1.4.2", true},
		{"CVE-2015-1427", "Elasticsearch", "1.4.3", false},
		{"CVE-2014-3120", "Elasticsearch", "1.1.2", true},
		{"CVE-2014-3120", "Elasticsearch", "1.2.0", false},
		{"CVE-2019-7609", "Kibana", "5.6.14", true},
		{"CVE-2019-7609", "Kibana", "5.6.15", false},
		{"CVE-2019-7609", "Kibana", "6.6.0", true},
		{"CVE-2019-7609", "Kibana", "6.6.1", false},
		{"CVE-2018-17246", "Kibana", "4.6.6", false},
		{"CVE-2018-17246", "Kibana", "5.0.0", true},
		{"CVE-2018-17246", "Kibana", "5.6.12", true},
		{"CVE-2018-17246", "Kibana", "5.6.13", false},
		{"CVE-2018-17246", "Kibana", "6.4.2", true},
		{"CVE-2018-17246", "Kibana", "6.4.3", false},
		{"CVE-2022-30781", "Gitea", "1.16.6", true},
		{"CVE-2022-30781", "Gitea", "1.16.7", false},
		// Ranges re-verified against NVD and the vendor advisories.
		{"CVE-2019-9511", "nginx", "1.9.4", false},
		{"CVE-2019-9511", "nginx", "1.9.5", true},
		{"CVE-2019-9511", "nginx", "1.16.0", true},
		{"CVE-2019-9511", "nginx", "1.16.1", false},
		{"CVE-2019-9511", "nginx", "1.17.0", true},
		{"CVE-2019-9511", "nginx", "1.17.2", true},
		{"CVE-2019-9511", "nginx", "1.17.3", false},
		{"CVE-2019-9513", "nginx", "1.9.4", false},
		{"CVE-2019-9513", "nginx", "1.16.0", true},
		{"CVE-2019-9513", "nginx", "1.16.1", false},
		{"CVE-2019-9513", "nginx", "1.17.2", true},
		{"CVE-2019-9513", "nginx", "1.17.3", false},
		{"CVE-2021-23017", "nginx", "0.6.17", false},
		{"CVE-2021-23017", "nginx", "0.6.18", true},
		{"CVE-2021-23017", "nginx", "1.20.0", true},
		{"CVE-2021-23017", "nginx", "1.20.1", false},
		{"CVE-2021-23017", "nginx", "1.21.0", false},
		{"CVE-2022-41741", "nginx", "1.0.6", false},
		{"CVE-2022-41741", "nginx", "1.0.7", true},
		{"CVE-2022-41741", "nginx", "1.0.15", true},
		{"CVE-2022-41741", "nginx", "1.1.2", false},
		{"CVE-2022-41741", "nginx", "1.1.3", true},
		{"CVE-2022-41741", "nginx", "1.22.0", true},
		{"CVE-2022-41741", "nginx", "1.22.1", false},
		{"CVE-2022-41741", "nginx", "1.23.1", true},
		{"CVE-2022-41741", "nginx", "1.23.2", false},
		{"CVE-2022-41742", "nginx", "1.0.7", true},
		{"CVE-2022-41742", "nginx", "1.1.2", false},
		{"CVE-2022-41742", "nginx", "1.22.0", true},
		{"CVE-2022-41742", "nginx", "1.22.1", false},
		{"CVE-2022-41742", "nginx", "1.23.1", true},
		{"CVE-2022-41742", "nginx", "1.23.2", false},
		{"CVE-2021-41773", "apache", "2.4.48", false},
		{"CVE-2021-41773", "apache", "2.4.49", true},
		{"CVE-2021-41773", "apache", "2.4.50", false},
		{"CVE-2021-44228", "log4j", "2.0-beta8", false},
		{"CVE-2021-44228", "log4j", "2.0-beta9", true},
		{"CVE-2021-44228", "log4j", "2.0", true},
		{"CVE-2021-44228", "log4j", "2.3.0", true},
		{"CVE-2021-44228", "log4j", "2.3.1", false},
		{"CVE-2021-44228", "log4j", "2.3.2", false},
		{"CVE-2021-44228", "log4j", "2.4.0", true},
		{"CVE-2021-44228", "log4j", "2.12.1", true},
		{"CVE-2021-44228", "log4j", "2.12.2", false},
		{"CVE-2021-44228", "log4j", "2.13.0", true},
		{"CVE-2021-44228", "log4j", "2.14.1", true},
		{"CVE-2021-44228", "log4j", "2.15.0", false},
		{"CVE-2023-41056", "redis", "7.0.8", false},
		{"CVE-2023-41056", "redis", "7.0.9", true},
		{"CVE-2023-41056", "redis", "7.0.14", true},
		{"CVE-2023-41056", "redis", "7.0.15", false},
		{"CVE-2023-41056", "redis", "7.2.0", true},
		{"CVE-2023-41056", "redis", "7.2.3", true},
		{"CVE-2023-41056", "redis", "7.2.4", false},
		{"CVE-2024-31449", "redis", "2.8.17", false},
		{"CVE-2024-31449", "redis", "2.8.18", true},
		{"CVE-2023-42114", "Exim", "4.96", true},
		{"CVE-2023-42114", "Exim", "4.96.1", false},
		{"CVE-2023-42115", "Exim", "4.96", true},
		{"CVE-2023-42115", "Exim", "4.96.1", false},
		{"CVE-2023-42116", "Exim", "4.96", true},
		{"CVE-2023-42116", "Exim", "4.96.1", false},
		{"CVE-2023-42117", "Exim", "4.96.1", true},
		{"CVE-2023-42117", "Exim", "4.96.2", false},
		{"CVE-2023-42117", "Exim", "4.97", false},
		{"CVE-2023-46747", "BIG-IP", "13.0.1", false},
		{"CVE-2023-46747", "BIG-IP", "13.1.0", true},
		{"CVE-2023-46747", "BIG-IP", "15.1.10.2", true},
		{"CVE-2023-46747", "BIG-IP", "15.1.10.3", false},
		{"CVE-2023-46747", "BIG-IP", "16.1.0", true},
		{"CVE-2023-46747", "BIG-IP", "16.1.4.1", true},
		{"CVE-2023-46747", "BIG-IP", "16.1.4.2", false},
		{"CVE-2023-46747", "BIG-IP", "17.1.1", true},
		{"CVE-2023-46747", "BIG-IP", "17.1.1.1", false},
		{"CVE-2023-51764", "Postfix", "3.5.22", true},
		{"CVE-2023-51764", "Postfix", "3.5.23", false},
		{"CVE-2023-51764", "Postfix", "3.6.12", true},
		{"CVE-2023-51764", "Postfix", "3.6.13", false},
		{"CVE-2023-51764", "Postfix", "3.7.8", true},
		{"CVE-2023-51764", "Postfix", "3.7.9", false},
		{"CVE-2023-51764", "Postfix", "3.8.3", true},
		{"CVE-2023-51764", "Postfix", "3.8.4", false},
		{"CVE-2023-51764", "Postfix", "3.9.0", false},
		{"CVE-2024-23184", "Dovecot", "2.3.21", true},
		{"CVE-2024-23184", "Dovecot", "2.3.21.1", false},
		{"CVE-2024-23185", "Dovecot", "2.3.21", true},
		{"CVE-2024-23185", "Dovecot", "2.3.21.1", false},
		{"CVE-2024-47176", "cups-browsed", "2.0.1", true},
		{"CVE-2024-47176", "cups-browsed", "2.1.0", false},
		{"CVE-2023-46674", "elasticsearch-hadoop", "7.17.10", true},
		{"CVE-2023-46674", "elasticsearch-hadoop", "7.17.11", false},
		{"CVE-2023-46674", "elasticsearch-hadoop", "8.8.2", true},
		{"CVE-2023-46674", "elasticsearch-hadoop", "8.9.0", false},
		{"CVE-2023-46674", "Elasticsearch", "8.5.0", false}, // server, not the connector
	}
	for _, tc := range cases {
		c := byID[tc.id]
		if c == nil {
			t.Errorf("bundled check %s not found", tc.id)
			continue
		}
		obs := Observation{Product: tc.product, Version: tc.version}
		if c.Service.Source == SourcePackage {
			obs.Source = SourcePackage // client-side/library flaw: visible only in a package inventory
		}
		if got := c.Matches(obs); got != tc.want {
			t.Errorf("%s on %s %s: match=%v, want %v", tc.id, tc.product, tc.version, got, tc.want)
		}
	}
}

// The credentialed audit reports package names, which must reach the
// bundled checks through the alias table.
func TestBundledChecksMatchPackageNames(t *testing.T) {
	loaded, err := LoadChecksFS(embedded.Examples, "examples")
	if err != nil {
		t.Fatal(err)
	}
	obs := []Observation{
		{Host: "h", Protocol: "local", Product: "openssh-server", Version: "1:9.6p1-3ubuntu13.4", Source: SourcePackage, Ecosystem: EcosystemDpkg},
		{Host: "h", Protocol: "local", Product: "httpd", Version: "2.4.57-5.el9", Source: SourcePackage, Ecosystem: EcosystemRPM},
	}
	found := map[string]bool{}
	for _, f := range Evaluate(loaded, obs) {
		found[f.Type+"|"+f.Product] = true
		if !f.VersionUnconfirmed {
			t.Errorf("%s on %s: an upstream-range match on a distro package must be unconfirmed", f.Type, f.Product)
		}
	}
	if !found["CVE-2024-6387|openssh-server"] {
		t.Error("openssh-server 1:9.6p1 must reach the OpenSSH regreSSHion check")
	}
	if !found["CVE-2024-38476|httpd"] {
		t.Error("httpd 2.4.57 must reach the Apache CVE-2024-38476 check")
	}
}

// Client-side and library flaws must never fire from a remote banner: an
// sshd banner says nothing about the installed ssh-agent or scp client.
func TestPackageOnlyChecksIgnoreRemoteBanners(t *testing.T) {
	loaded, err := LoadChecksFS(embedded.Examples, "examples")
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]*Check{}
	for _, c := range loaded {
		byID[c.ID] = c
	}
	cases := []struct{ id, product, vulnerable string }{
		{"CVE-2019-6111", "OpenSSH", "7.9p1"},
		{"CVE-2023-38408", "OpenSSH", "9.3p1"},
		{"CVE-2024-21096", "MySQL", "8.0.36"},
		{"CVE-2023-46674", "elasticsearch-hadoop", "7.17.10"},
	}
	for _, tc := range cases {
		c := byID[tc.id]
		if c == nil {
			t.Errorf("bundled check %s not found", tc.id)
			continue
		}
		if c.Service.Source != SourcePackage {
			t.Errorf("%s must be restricted to source: package", tc.id)
		}
		if c.Matches(Observation{Product: tc.product, Version: tc.vulnerable, Source: SourceBanner}) {
			t.Errorf("%s must not match a banner observation", tc.id)
		}
		if !c.Matches(Observation{Product: tc.product, Version: tc.vulnerable, Source: SourcePackage}) {
			t.Errorf("%s must match a package observation of a vulnerable version", tc.id)
		}
	}
}

func TestLoaderRejectsCVSSScoreVectorMismatchAndBadSource(t *testing.T) {
	base := `id: T-1
info:
  name: t
  severity: high
  classification:
    cvss-score: %s
    cvss-metrics: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
service:
  product: x
  %s
  version:
    lt: "2.0"
`
	load := func(score, extra string) error {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "t.yaml"), []byte(fmt.Sprintf(base, score, extra)), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadChecks(dir)
		return err
	}
	if err := load("9.8", ""); err != nil {
		t.Fatalf("matching score must load: %v", err)
	}
	if err := load("5.0", ""); err == nil {
		t.Fatal("a score that disagrees with its vector must be rejected")
	}
	if err := load("9.8", "source: banner"); err == nil {
		t.Fatal("an unknown service.source must be rejected")
	}
}
