package checks

import (
	"strings"
)

// Ecosystems: the versioning scheme a package version is written in. An
// Observation with no ecosystem carries an upstream (vendor) version.
const (
	EcosystemDpkg   = "dpkg"   // Debian, Ubuntu, Raspbian: [epoch:]upstream[-revision]
	EcosystemRPM    = "rpm"    // RHEL, CentOS, Fedora, SUSE, Amazon Linux: [epoch:]version-release
	EcosystemApk    = "apk"    // Alpine: version[_suffix]-rN
	EcosystemPacman = "pacman" // Arch: [epoch:]pkgver-pkgrel
)

// knownEcosystems is the allowlist for the `ecosystem` field of an
// affected range.
var knownEcosystems = map[string]bool{
	EcosystemDpkg: true, EcosystemRPM: true, EcosystemApk: true, EcosystemPacman: true,
}

// backportingEcosystems are the package ecosystems whose distributions
// routinely patch security fixes into an old upstream version without
// bumping it. A package version from one of these, matched against an
// upstream range, proves only that the upstream base is in range — not
// that the fix is absent. (Arch/pacman tracks upstream releases and
// rarely backports, so it is not in this set.)
var backportingEcosystems = map[string]bool{
	EcosystemDpkg: true, EcosystemRPM: true, EcosystemApk: true,
}

// CompareEcosystemVersions compares two full package versions using the
// comparator of the given ecosystem, falling back to the upstream
// comparator for an unknown or empty ecosystem.
func CompareEcosystemVersions(ecosystem, a, b string) int {
	switch ecosystem {
	case EcosystemDpkg:
		return compareDpkg(a, b)
	case EcosystemRPM:
		return compareRPM(a, b)
	case EcosystemPacman:
		return comparePacman(a, b)
	case EcosystemApk:
		return compareApk(a, b)
	default:
		return compareVersions(a, b)
	}
}

// UpstreamVersion strips the packaging parts of a distro package version
// (epoch, Debian revision / RPM release / apk -rN, repack markers) and
// returns the upstream version it was built from, in a form the upstream
// comparator orders correctly:
//
//	dpkg  "1:9.7p1-3ubuntu0.10"  → "9.7p1"
//	rpm   "8.7p1-38.el9"         → "8.7p1"
//	apk   "9.7_p1-r4"            → "9.7p1"
func UpstreamVersion(ecosystem, v string) string {
	v = strings.TrimSpace(v)
	switch ecosystem {
	case EcosystemDpkg:
		_, upstream, _ := splitEVR(v)
		if i := strings.Index(upstream, "+really"); i >= 0 {
			// "1.2+really1.1" is a downgrade repack whose real upstream is 1.1.
			upstream = upstream[i+len("+really"):]
		} else if i := strings.IndexByte(upstream, '+'); i > 0 {
			upstream = upstream[:i] // "+dfsg", "+ds1", "+deb12u1" are repack/distro markers
		}
		return strings.ReplaceAll(upstream, "~", "-")
	case EcosystemRPM, EcosystemPacman:
		_, upstream, _ := splitEVR(v)
		return strings.ReplaceAll(upstream, "~", "-")
	case EcosystemApk:
		base, _ := splitApkRevision(v)
		if i := strings.IndexByte(base, '~'); i > 0 {
			base = base[:i] // "~<commit hash>"
		}
		return dropUnderscoreBeforeLetters(base)
	default:
		return v
	}
}

// splitEVR splits "[epoch:]version[-release]". The epoch is everything
// before the first ':' when it is all digits; the release is everything
// after the last '-'.
func splitEVR(v string) (epoch, version, release string) {
	version = v
	if i := strings.IndexByte(version, ':'); i > 0 && isAllDigits(version[:i]) {
		epoch, version = version[:i], version[i+1:]
	}
	if i := strings.LastIndexByte(version, '-'); i >= 0 {
		version, release = version[:i], version[i+1:]
	}
	return epoch, version, release
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isDigitByte(s[i]) {
			return false
		}
	}
	return s != ""
}

// --- dpkg (Debian policy 5.6.12) ---

func compareDpkg(a, b string) int {
	ea, ua, ra := splitEVR(strings.TrimSpace(a))
	eb, ub, rb := splitEVR(strings.TrimSpace(b))
	if c := compareDigitStrings(stripLeadingZeros(ea), stripLeadingZeros(eb)); c != 0 {
		return c
	}
	if c := dpkgVerRevCmp(ua, ub); c != 0 {
		return c
	}
	return dpkgVerRevCmp(ra, rb)
}

// dpkgOrder is dpkg's character weight: '~' sorts before everything (even
// the end of the string), letters before non-letters.
func dpkgOrder(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	switch {
	case isDigitByte(c):
		return 0
	case isAlphaByte(c):
		return int(c)
	case c == '~':
		return -1
	default:
		return int(c) + 256
	}
}

// dpkgVerRevCmp is a port of dpkg's verrevcmp.
func dpkgVerRevCmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigitByte(a[i])) || (j < len(b) && !isDigitByte(b[j])) {
			ac, bc := dpkgOrder(a, i), dpkgOrder(b, j)
			if ac != bc {
				return sign(ac - bc)
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		firstDiff := 0
		for i < len(a) && isDigitByte(a[i]) && j < len(b) && isDigitByte(b[j]) {
			if firstDiff == 0 {
				firstDiff = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isDigitByte(a[i]) {
			return 1
		}
		if j < len(b) && isDigitByte(b[j]) {
			return -1
		}
		if firstDiff != 0 {
			return sign(firstDiff)
		}
	}
	return 0
}

// --- rpm / pacman ---

func compareRPM(a, b string) int {
	ea, va, ra := splitEVR(strings.TrimSpace(a))
	eb, vb, rb := splitEVR(strings.TrimSpace(b))
	if c := compareDigitStrings(stripLeadingZeros(ea), stripLeadingZeros(eb)); c != 0 {
		return c
	}
	if c := rpmVerCmp(va, vb); c != 0 {
		return c
	}
	// A bound written without a release ("8.7p1") matches every release of
	// that version, as rpm itself treats a release-less dependency.
	if ra == "" || rb == "" {
		return 0
	}
	return rpmVerCmp(ra, rb)
}

// comparePacman follows alpm_pkg_vercmp: epoch, then rpmvercmp on pkgver
// and pkgrel.
func comparePacman(a, b string) int {
	return compareRPM(a, b)
}

// rpmVerCmp is a port of rpm's rpmvercmp, including '~' (sorts before
// anything, even the end) and '^' (sorts after the end, before anything
// else).
func rpmVerCmp(a, b string) int {
	if a == b {
		return 0
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !isAlnumByte(a[i]) && a[i] != '~' && a[i] != '^' {
			i++
		}
		for j < len(b) && !isAlnumByte(b[j]) && b[j] != '~' && b[j] != '^' {
			j++
		}
		aTilde, bTilde := i < len(a) && a[i] == '~', j < len(b) && b[j] == '~'
		if aTilde || bTilde {
			if !aTilde {
				return 1
			}
			if !bTilde {
				return -1
			}
			i++
			j++
			continue
		}
		aCaret, bCaret := i < len(a) && a[i] == '^', j < len(b) && b[j] == '^'
		if aCaret || bCaret {
			if i >= len(a) {
				return -1
			}
			if j >= len(b) {
				return 1
			}
			if !aCaret {
				return 1
			}
			if !bCaret {
				return -1
			}
			i++
			j++
			continue
		}
		if i >= len(a) || j >= len(b) {
			break
		}
		numeric := isDigitByte(a[i])
		si, sj := i, j
		for i < len(a) && isAlnumByte(a[i]) && isDigitByte(a[i]) == numeric {
			i++
		}
		for j < len(b) && isAlnumByte(b[j]) && isDigitByte(b[j]) == numeric {
			j++
		}
		segA, segB := a[si:i], b[sj:j]
		if segB == "" {
			// Different segment types: numeric is newer than alpha.
			if numeric {
				return 1
			}
			return -1
		}
		var c int
		if numeric {
			c = compareDigitStrings(stripLeadingZeros(segA), stripLeadingZeros(segB))
		} else {
			c = strings.Compare(segA, segB)
		}
		if c != 0 {
			return c
		}
	}
	switch {
	case i >= len(a) && j >= len(b):
		return 0
	case i < len(a):
		return 1
	default:
		return -1
	}
}

func isAlnumByte(c byte) bool { return isDigitByte(c) || isAlphaByte(c) }

// --- apk (Alpine) ---

// apkSuffixRank orders apk's version suffixes: pre-release suffixes sort
// below the bare version, post-release ones above.
var apkSuffixRank = map[string]int{
	"alpha": 0, "beta": 1, "pre": 2, "rc": 3,
	"":    4, // no suffix
	"cvs": 5, "svn": 6, "git": 7, "hg": 8, "p": 9,
}

type apkVersion struct {
	nums     []string // dotted numeric components, leading zeros stripped
	letter   string   // optional single trailing letter
	suffixes [][2]string
	rev      string
	ok       bool
}

func splitApkRevision(v string) (base, rev string) {
	if i := strings.LastIndex(v, "-r"); i >= 0 && isAllDigits(v[i+2:]) {
		return v[:i], v[i+2:]
	}
	return v, ""
}

func parseApk(v string) apkVersion {
	base, rev := splitApkRevision(strings.TrimSpace(v))
	if i := strings.IndexByte(base, '~'); i >= 0 {
		base = base[:i]
	}
	out := apkVersion{rev: stripLeadingZeros(rev)}
	main, rest, _ := strings.Cut(base, "_")
	for _, part := range strings.Split(main, ".") {
		i := 0
		for i < len(part) && isDigitByte(part[i]) {
			i++
		}
		if i == 0 {
			return apkVersion{}
		}
		out.nums = append(out.nums, stripLeadingZeros(part[:i]))
		if i < len(part) {
			// Only the last component may carry a single letter.
			if i+1 != len(part) || !isAlphaByte(part[i]) {
				return apkVersion{}
			}
			out.letter = part[i:]
		}
	}
	if rest != "" {
		for _, s := range strings.Split(rest, "_") {
			i := 0
			for i < len(s) && isAlphaByte(s[i]) {
				i++
			}
			name := s[:i]
			if _, known := apkSuffixRank[name]; !known || name == "" || !isAllDigitsOrEmpty(s[i:]) {
				return apkVersion{}
			}
			out.suffixes = append(out.suffixes, [2]string{name, stripLeadingZeros(s[i:])})
		}
	}
	out.ok = true
	return out
}

func isAllDigitsOrEmpty(s string) bool { return s == "" || isAllDigits(s) }

func compareApk(a, b string) int {
	va, vb := parseApk(a), parseApk(b)
	if !va.ok || !vb.ok {
		return compareRPM(a, b) // unparseable: fall back to the generic rpm-style segment compare
	}
	for i := 0; i < len(va.nums) || i < len(vb.nums); i++ {
		if i >= len(va.nums) {
			return -1
		}
		if i >= len(vb.nums) {
			return 1
		}
		if c := compareDigitStrings(va.nums[i], vb.nums[i]); c != 0 {
			return c
		}
	}
	if c := strings.Compare(va.letter, vb.letter); c != 0 {
		return c
	}
	for i := 0; i < len(va.suffixes) || i < len(vb.suffixes); i++ {
		x, y := [2]string{"", ""}, [2]string{"", ""}
		if i < len(va.suffixes) {
			x = va.suffixes[i]
		}
		if i < len(vb.suffixes) {
			y = vb.suffixes[i]
		}
		if c := sign(apkSuffixRank[x[0]] - apkSuffixRank[y[0]]); c != 0 {
			return c
		}
		if c := compareDigitStrings(x[1], y[1]); c != 0 {
			return c
		}
	}
	return compareDigitStrings(va.rev, vb.rev)
}

// dropUnderscoreBeforeLetters turns apk's "9.7_p1" / "1.0_rc1" into the
// upstream spelling "9.7p1" / "1.0rc1".
func dropUnderscoreBeforeLetters(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '_' && i+1 < len(v) && isAlphaByte(v[i+1]) {
			continue
		}
		b.WriteByte(v[i])
	}
	return b.String()
}
