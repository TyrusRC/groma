package checks

import (
	"regexp"
	"strings"
)

// packageProductAliases maps distro package names (lowercased) to the
// product name the bundled checks and the banner fingerprinter use, so a
// credentialed audit's "openssh-server" observation matches a check
// written against "OpenSSH". Only packages that ship the vulnerable
// component itself are listed — a client-only or -common package of a
// server product is not.
var packageProductAliases = map[string]string{
	// OpenSSH. The client packages are included because some bundled
	// checks (scp) are client-side; a server-only CVE will therefore also
	// match a host that has only the client installed — the finding's
	// Product field names the package so that is visible in the report.
	"openssh-server":      "OpenSSH",
	"openssh-client":      "OpenSSH",
	"openssh-clients":     "OpenSSH",
	"openssh":             "OpenSSH",
	"openssh-sftp-server": "OpenSSH",

	"apache2":     "Apache",
	"apache2-bin": "Apache",
	"httpd":       "Apache",

	"nginx":          "nginx",
	"nginx-core":     "nginx",
	"nginx-full":     "nginx",
	"nginx-light":    "nginx",
	"nginx-extras":   "nginx",
	"nginx-mainline": "nginx",

	"redis-server": "redis",
	"redis":        "redis",

	"mysql-server":           "MySQL",
	"mysql-community-server": "MySQL",
	"mariadb-server":         "MariaDB",

	"elasticsearch": "Elasticsearch",

	"proftpd":       "ProFTPD",
	"proftpd-basic": "ProFTPD",
	"proftpd-core":  "ProFTPD",

	"vsftpd": "vsftpd",

	"exim4":              "Exim",
	"exim4-daemon-light": "Exim",
	"exim4-daemon-heavy": "Exim",
	"exim":               "Exim",

	"postfix": "Postfix",

	"dovecot":      "Dovecot",
	"dovecot-core": "Dovecot",

	"sendmail":     "Sendmail",
	"sendmail-bin": "Sendmail",

	"cups-browsed": "cups-browsed",

	"jenkins": "Jenkins",

	"tomcat":   "Tomcat",
	"tomcat9":  "Tomcat",
	"tomcat10": "Tomcat",
	"tomcat11": "Tomcat",

	"liblog4j2-java": "log4j",
	"log4j":          "log4j",
}

// Versioned package names that don't fit a fixed table:
// postgresql-14 (dpkg), postgresql16-server (PGDG rpm), postgresql16
// (apk), postgresql-server (rpm), mysql-server-8.0 / mysql-server-core-8.0
// (dpkg). A bare "postgresql" is deliberately not matched: on Debian it is
// a metapackage versioned "14+238" and on RHEL it is the client.
var (
	postgresServerPkg = regexp.MustCompile(`^postgresql(-?\d+(\.\d+)?(-server)?|-server)$`)
	mysqlServerPkg    = regexp.MustCompile(`^mysql-server(-core)?-\d+(\.\d+)?$`)
)

// ProductForPackage returns the canonical product a package name
// provides, or "" if the package is not a known alias.
func ProductForPackage(pkg string) string {
	p := strings.ToLower(strings.TrimSpace(pkg))
	if i := strings.IndexByte(p, ':'); i > 0 {
		p = p[:i] // dpkg multi-arch qualifier "libfoo:amd64"
	}
	if product, ok := packageProductAliases[p]; ok {
		return product
	}
	switch {
	case postgresServerPkg.MatchString(p):
		return "PostgreSQL"
	case mysqlServerPkg.MatchString(p):
		return "MySQL"
	}
	return ""
}
