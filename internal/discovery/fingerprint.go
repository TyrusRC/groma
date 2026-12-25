package discovery

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/TyrusRC/groma/internal/netutil"
)

// ServiceInfo is a service identified from a TCP banner or well-known port.
//
// Product is the implementation ("OpenSSH", "ProFTPD") used for CVE
// matching; Service is the canonical protocol or application key ("ssh",
// "ftp", "tomcat") that the default-credential checkers are registered
// under. They differ on purpose: lowercasing a product name does not give a
// protocol ("openssh" is not "ssh").
type ServiceInfo struct {
	Product string
	Version string
	CPEs    []string
	Service string
	// Source says how Service was learned: core.ServiceSourceBanner,
	// ServiceSourceProbe or ServiceSourcePort. Set by the service probes.
	Source string
	// TLS is set when the port completed a TLS handshake during probing,
	// so follow-up HTTP requests know to speak HTTPS.
	TLS bool

	// Web details the HTTP probe observed, for the open-port evidence only
	// (sanitized and capped, never used for matching): the Server header,
	// the HTML <title> and the host a redirect Location points to.
	HTTPServer   string
	HTTPTitle    string
	RedirectHost string
	// NoAuth is set when the probe's own read-only command was answered
	// without credentials (Redis INFO server), proving the service runs
	// commands for an unauthenticated client.
	NoAuth bool
	// Note is a short probe remark for the evidence, e.g. that the server
	// refused a TLS handshake without SNI or speaks only HTTP/2.
	Note string
}

// FingerprintBanner matches a banner string against known service patterns
// (modeled after nmap service probes; the rules live in data/services.yaml
// plus any GROMA_SERVICES_FILE overlay) and returns the identified service
// info, or nil if unrecognized. The first matching rule wins.
func FingerprintBanner(banner string) *ServiceInfo {
	return matchRules(banner, "")
}

// matchRules is FingerprintBanner over the rules whose name starts with
// prefix.
func matchRules(banner, prefix string) *ServiceInfo {
	banner = strings.TrimSpace(banner)
	if banner == "" {
		return nil
	}
	for _, rule := range services().rules {
		if !strings.HasPrefix(rule.name, prefix) {
			continue
		}
		m := rule.re.FindStringSubmatch(banner)
		if m == nil {
			continue
		}
		si := &ServiceInfo{Product: rule.product, Service: rule.service}
		if si.Service == "" {
			// Mail products answer on several protocols (Dovecot on IMAP and
			// POP3), so the greeting syntax decides which.
			si.Service = ServiceFromBanner(banner)
		}
		if rule.verIdx > 0 && rule.verIdx < len(m) && m[rule.verIdx] != "" {
			si.Version = netutil.SanitizeText(m[rule.verIdx], 64)
		}
		if rule.cpe != "" {
			si.CPEs = []string{rule.cpe}
		}
		return si
	}
	return nil
}

// protocolRules recognise a protocol from its greeting syntax alone, for
// implementations no bannerRule names. Order matters: the first match wins.
var protocolRules = []struct {
	re      *regexp.Regexp
	service string
}{
	{regexp.MustCompile(`^SSH-\d`), "ssh"},
	{regexp.MustCompile(`(?i)^220[- ].*\bE?SMTP\b`), "smtp"},
	{regexp.MustCompile(`(?i)^220[- ].*\bFTP\b`), "ftp"},
	{regexp.MustCompile(`^\+OK\b`), "pop3"},
	{regexp.MustCompile(`^\* (?:OK|PREAUTH)\b`), "imap"},
	{regexp.MustCompile(`^HTTP/\d`), "http"},
}

// ServiceFromBanner returns the canonical protocol a greeting line belongs
// to ("ssh", "ftp", "smtp", "pop3", "imap", "http"), or "" when the syntax
// is not recognised. It names the protocol only, never a product.
func ServiceFromBanner(banner string) string {
	banner = strings.TrimSpace(banner)
	for _, r := range protocolRules {
		if r.re.MatchString(banner) {
			return r.service
		}
	}
	return ""
}

// FingerprintByPort returns a best-guess service name for well-known ports
// when no banner fingerprint is available. This is the fallback for the
// native scanner — it maps ports to service names so the
// default-credential checker and CVE engine have something to work with.
// Modeled after nmap-services; the table lives in data/services.yaml.
func FingerprintByPort(port int) string {
	return services().byPort[port]
}

// FingerprintRaw identifies a binary, server-first greeting that a text
// banner match cannot read. Today that is the MySQL/MariaDB handshake:
// <3-byte length><seq><protocol 0x0a><NUL-terminated version string>...
func FingerprintRaw(raw []byte) *ServiceInfo {
	if si := identifyOpenWire(raw); si != nil {
		return si
	}
	if len(raw) < 7 || raw[4] != 0x0a {
		return nil
	}
	end := bytes.IndexByte(raw[5:], 0)
	if end < 3 {
		return nil
	}
	version := string(raw[5 : 5+end])
	for _, c := range []byte(version) {
		if c < 0x20 || c > 0x7e {
			return nil
		}
	}
	if m := mysqlVersionRe.FindStringSubmatch(version); m == nil {
		return nil
	}
	// MariaDB prefixes its version with a replication-compat "5.5.5-" string.
	// Strip it only when a real version follows: MySQL 5.5.5 itself sends
	// "5.5.5-log", whose version is the 5.5.5.
	if rest, ok := strings.CutPrefix(version, "5.5.5-"); ok && mysqlVersionRe.MatchString(rest) {
		version = rest
	}
	if strings.Contains(strings.ToLower(version), "mariadb") {
		v := mysqlVersionRe.FindString(version)
		return &ServiceInfo{Product: "MariaDB", Version: v, CPEs: []string{"cpe:/a:mariadb:mariadb"}, Service: "mysql"}
	}
	return &ServiceInfo{Product: "MySQL", Version: mysqlVersionRe.FindString(version), CPEs: []string{"cpe:/a:mysql:mysql"}, Service: "mysql"}
}

var mysqlVersionRe = regexp.MustCompile(`^\d+\.\d+\.\d+`)

// Fingerprint identifies the service behind an open port from what the
// scan grabbed unprompted: the text banner first, then a binary greeting.
func (r PortResult) Fingerprint() *ServiceInfo {
	if si := FingerprintBanner(r.Banner); si != nil {
		return si
	}
	return FingerprintRaw(r.Raw)
}
