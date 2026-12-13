package checks

import (
	"fmt"
	"regexp"
	"strings"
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
