package checks

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/TyrusRC/groma/internal/discovery"
)

// Distro markers in a service banner. Each regex is matched against the
// lowercased banner; order matters where one distro's banner contains
// another's marker (a Raspbian OpenSSH banner carries "+deb10u2", an
// Amazon Linux one carries no ".el" but an Oracle/Rocky one may).
var distroBannerRules = []struct {
	re     *regexp.Regexp
	distro string
}{
	{regexp.MustCompile(`raspbian|\+rpi\d`), "Raspbian"},
	{regexp.MustCompile(`ubuntu`), "Ubuntu"},
	{regexp.MustCompile(`debian|\+deb\d`), "Debian"},
	{regexp.MustCompile(`amazon linux|\.amzn\d`), "Amazon Linux"},
	{regexp.MustCompile(`red hat|centos|rocky|almalinux|oracle linux|\.el\d+`), "Red Hat/CentOS"},
	{regexp.MustCompile(`fedora|\.fc\d{1,3}([^0-9a-z]|$)`), "Fedora"},
	{regexp.MustCompile(`suse|\bsles\b`), "SUSE"},
	{regexp.MustCompile(`alpine`), "Alpine"},
	{regexp.MustCompile(`freebsd`), "FreeBSD"},
}

// DistroFromBanner returns the OS distribution that packaged the service
// behind banner ("Apache/2.4.52 (Ubuntu)", "SSH-2.0-OpenSSH_8.9p1
// Ubuntu-3ubuntu0.10", "OpenSSH_9.3 FreeBSD-20230316"), or "" if the
// banner names none. A distro-packaged service may carry a backported
// security fix its version string does not show.
func DistroFromBanner(banner string) string {
	b := strings.ToLower(banner)
	if b == "" {
		return ""
	}
	for _, rule := range distroBannerRules {
		if rule.re.MatchString(b) {
			return rule.distro
		}
	}
	return ""
}

// BackportNote explains why a version-based match on a distro-packaged
// remote service is unconfirmed.
func BackportNote(distro string) string {
	return fmt.Sprintf("version-based match on a %s-packaged service; the distro may have backported the fix without changing the version — confirm with --ssh-audit", distro)
}

// NoDistroNote explains why a version-based match on a commonly packaged
// service whose banner names no distribution is unconfirmed.
const NoDistroNote = "version-based match; the banner names no distribution, and distributions package this product with backported fixes that do not change the version (RHEL's sshd, Debian's nginx); confirm with a credentialed audit (--auth)"

// packagedProducts are the server products (lowercase, as service rules and
// probes name them) that Linux distributions ship and patch in place, often
// without saying so in the banner. Vendor-shipped applications (Grafana,
// Jenkins, Elasticsearch, ...) are not in it: their version is what it says.
var packagedProducts = map[string]bool{
	"apache": true, "nginx": true, "lighttpd": true, "tomcat": true, "php": true,
	"squid": true, "varnish": true, "python http.server": true,
	"openssh": true, "dropbear ssh": true, "libssh": true,
	"exim": true, "postfix": true, "sendmail": true, "opensmtpd": true,
	"dovecot": true, "courier": true, "cyrus imap": true,
	"vsftpd": true, "proftpd": true, "proftpd mod_sftp": true, "pure-ftpd": true,
	"mysql": true, "mariadb": true, "postgresql": true,
	"redis": true, "valkey": true, "memcached": true, "rabbitmq": true,
	"rsync": true, "samba": true, "zookeeper": true, "asterisk call manager": true,
	"cups": true, "cups-browsed": true, "bind": true, "dnsmasq": true,
}

// UnconfirmedReason returns why a version seen on the remote service obs does
// not prove a missing fix, or "" when it does (or obs is not a remote
// version).
func UnconfirmedReason(obs Observation) string {
	switch {
	case obs.Source == SourcePackage || obs.Protocol == "local":
		return ""
	case obs.Distro != "":
		return BackportNote(obs.Distro)
	case packagedProducts[strings.ToLower(strings.TrimSpace(obs.Product))] && !obs.VendorBuild:
		return NoDistroNote
	}
	return ""
}

// vendorBuildRe matches the platform a Windows build puts in its banner
// ("Apache/2.4.49 (Win64)").
var vendorBuildRe = regexp.MustCompile(`(?i)\(win(?:32|64)\)|for_windows`)

// bannerPackageRule derives a distro package version from a banner that
// carries the package revision. Only OpenSSH does so among common
// services: Apache, nginx, ProFTPD and the like say "(Debian)" or
// "(Ubuntu)" but not which package revision, so they stay unconfirmed.
type bannerPackageRule struct {
	product string         // Observation.Product this rule applies to
	source  string         // distro source package name
	epoch   string         // package epoch the banner omits ("" = none)
	re      *regexp.Regexp // captures: upstream version, distro, revision
}

var bannerPackageRules = []bannerPackageRule{
	{
		product: "OpenSSH",
		source:  "openssh",
		epoch:   "1",
		re:      regexp.MustCompile(`^SSH-[\d.]+-OpenSSH_([0-9][0-9A-Za-z.]{0,15})[ \t]+(Debian|Raspbian|Ubuntu)-([0-9][0-9A-Za-z.+~]{0,39})(?:[ \t\r\n]|$)`),
	},
}

// PackageFromBanner derives the distribution source package, its full
// package version and the release codename from a service banner that
// carries the package revision, e.g. for product "OpenSSH" and banner
// "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7" it returns ("openssh",
// "1:8.4p1-5+deb11u7", "bullseye"). release is "" when the revision does
// not name one (Ubuntu's usual "3ubuntu0.10"). ok is false when the
// banner carries no package revision.
func PackageFromBanner(product, banner string) (pkg, version, release string, ok bool) {
	for _, rule := range bannerPackageRules {
		if !strings.EqualFold(product, rule.product) {
			continue
		}
		m := rule.re.FindStringSubmatch(banner)
		if m == nil {
			continue
		}
		version = m[1] + "-" + m[3]
		if rule.epoch != "" {
			version = rule.epoch + ":" + version
		}
		switch m[2] {
		case "Ubuntu":
			if v := discovery.UbuntuReleaseFromBanner(m[3]); v != "" {
				release = discovery.UbuntuCodename(v)
			}
		default:
			if n := discovery.DebianReleaseFromBanner(m[3]); n != 0 {
				release = discovery.DebianCodename(n)
			}
		}
		return rule.source, version, release, true
	}
	return "", "", "", false
}

// withDistroPackage fills the fields that say who built the service from
// banner.
func (o Observation) withDistroPackage(banner string) Observation {
	o.VendorBuild = vendorBuildRe.MatchString(banner)
	if pkg, version, release, ok := PackageFromBanner(o.Product, banner); ok {
		o.DistroPackage, o.DistroVersion, o.DistroRelease = pkg, version, release
	}
	return o
}
