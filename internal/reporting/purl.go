package reporting

import (
	"sort"
	"strings"

	"github.com/TyrusRC/groma/internal/checks"
)

// EcosystemWindows marks an inventory of Windows products (WinRM audit); the
// package-manager ecosystems are the checks.Ecosystem* names.
const EcosystemWindows = "windows"

// rpmVendors maps an os-release ID to the purl "vendor" namespace of rpm
// packages where the two differ.
var rpmVendors = map[string]string{
	"rhel":     "redhat",
	"amzn":     "amazon",
	"ol":       "oraclelinux",
	"sles":     "suse",
	"sled":     "suse",
	"sles_sap": "suse",
}

// packagePURL builds the Package URL of one installed package, or a
// pkg:generic one where the distribution is unknown or the package comes
// from Windows: a guessed namespace would mislead vulnerability matchers
// more than a generic type does.
func packagePURL(ecosystem, distro, name, version string) string {
	distroID, distroVersion, _ := strings.Cut(distro, ":")
	distroQualifier := distroID
	if distroVersion != "" {
		distroQualifier = distroID + "-" + distroVersion
	}

	switch {
	case distroID == "":
		return genericPURL(name, version)
	case ecosystem == checks.EcosystemDpkg:
		epoch, rest := splitPURLEpoch(version)
		return buildPURL("deb", distroID, name, rest, map[string]string{"distro": distroQualifier, "epoch": epoch})
	case ecosystem == checks.EcosystemRPM:
		epoch, rest := splitPURLEpoch(version)
		vendor := distroID
		if mapped, ok := rpmVendors[distroID]; ok {
			vendor = mapped
		} else if strings.HasPrefix(distroID, "opensuse") {
			vendor = "opensuse"
		}
		return buildPURL("rpm", vendor, name, rest, map[string]string{"distro": distroQualifier, "epoch": epoch})
	case ecosystem == checks.EcosystemApk:
		return buildPURL("apk", distroID, name, version, map[string]string{"distro": distroQualifier})
	case ecosystem == checks.EcosystemPacman:
		return buildPURL("alpm", distroID, name, version, map[string]string{"distro": distroQualifier})
	default:
		return genericPURL(name, version)
	}
}

func genericPURL(name, version string) string {
	return buildPURL("generic", "", name, version, nil)
}

// splitPURLEpoch splits "[epoch:]rest" the way dpkg and rpm write a version.
// purl carries the epoch as a qualifier, not inside the version.
func splitPURLEpoch(version string) (epoch, rest string) {
	i := strings.IndexByte(version, ':')
	if i <= 0 {
		return "", version
	}
	for _, r := range version[:i] {
		if r < '0' || r > '9' {
			return "", version
		}
	}
	return version[:i], version[i+1:]
}

// buildPURL assembles pkg:<type>/<namespace>/<name>@<version>?<qualifiers>.
// Qualifiers with an empty value are dropped and the rest are sorted by key,
// as the purl specification requires.
func buildPURL(purlType, namespace, name, version string, qualifiers map[string]string) string {
	var b strings.Builder
	b.WriteString("pkg:" + purlType + "/")
	if namespace != "" {
		b.WriteString(purlEscape(namespace) + "/")
	}
	b.WriteString(purlEscape(name))
	if version != "" {
		b.WriteString("@" + purlEscape(version))
	}
	keys := make([]string, 0, len(qualifiers))
	for k, v := range qualifiers {
		if v != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for i, k := range keys {
		sep := "&"
		if i == 0 {
			sep = "?"
		}
		b.WriteString(sep + k + "=" + purlEscape(qualifiers[k]))
	}
	return b.String()
}

// purlEscape percent-encodes everything except the unreserved characters
// (letters, digits, '.', '-', '_', '~') and ':', which purl leaves literal
// in names, versions and qualifier values. '/' and '+' are encoded.
func purlEscape(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '-', c == '_', c == '~', c == ':':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xf])
		}
	}
	return b.String()
}
