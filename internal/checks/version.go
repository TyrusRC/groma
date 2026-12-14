package checks

import (
	"strings"
)

// compareVersions compares two upstream (vendor) version strings and
// returns -1, 0, or 1. It is the comparator for banner/probe versions and
// for the upstream ranges a check declares; distro package versions go
// through the per-ecosystem comparators in ecosystem.go instead.
//
// The model: a version is a sequence of components separated by any
// non-alphanumeric rune ('.', '-', '_', ...). Each component is a leading
// number followed by an optional suffix, so "9.3p1" is [9, 3+"p1"] and
// "2.0.0-rc1" is [2, 0, 0, 0+"rc1"]. Components compare by number first,
// then by suffix class:
//
//	pre-release (dev < alpha < beta, bN < pre/preview, MN < rc < snapshot)  <  none  <  any other suffix
//
// so 2.0rc1 < 2.0 < 2.0p1 < 2.0p2 < 2.1, and 1.3.5 < 1.3.5a < 1.3.5e. A
// missing component equals "0" with no suffix, so 2.4 == 2.4.0. Comparison
// is case-insensitive. Because each component maps to a tuple with a total
// order and versions compare lexicographically over those tuples, the
// ordering is transitive (the earlier token-based comparator was not).
func compareVersions(a, b string) int {
	ca, cb := parseUpstream(a), parseUpstream(b)
	for i := 0; i < len(ca) || i < len(cb); i++ {
		x, y := zeroComponent, zeroComponent
		if i < len(ca) {
			x = ca[i]
		}
		if i < len(cb) {
			y = cb[i]
		}
		if c := compareComponent(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// versionComponent is one separator-delimited piece of an upstream version.
type versionComponent struct {
	num    string   // leading decimal digits with leading zeros stripped ("" = 0)
	suffix []string // remaining alternating letter/digit runs, lowercased
	// pre marks a pre-release suffix; preRank orders it among pre-releases.
	pre     bool
	preRank int
}

var zeroComponent = versionComponent{}

// Suffix classes, in sort order.
const (
	classPre = iota
	classRelease
	classPost
)

// preReleaseRank orders the pre-release words; every one sorts below the
// bare release (Maven order: a SNAPSHOT is the build just before the
// release). A bare single letter ("a", "b", "m") is deliberately NOT here:
// in the products this format targets (ProFTPD 1.3.5b, OpenSSL 1.1.1m) a
// single letter is a post-release patch level, not alpha/beta. Only a
// letter followed by a number is a pre-release: see letterPreReleaseRank.
var preReleaseRank = map[string]int{
	"dev":      0,
	"alpha":    1,
	"beta":     2,
	"pre":      3,
	"preview":  3,
	"rc":       4,
	"snapshot": 5,
}

// letterPreReleaseRank are the single letters that mean a pre-release
// when a number follows them: a milestone ("9.0.0.M1", "11.0.0-M1", Tomcat)
// or a beta ("2.0b1"). Cisco train notation ("15.2(4)M1") reuses the
// letter M for a post-release rebuild, so it is exempt (see parseUpstream).
var letterPreReleaseRank = map[string]int{
	"b": 2,
	"m": 3,
}

func parseUpstream(v string) []versionComponent {
	v = strings.ToLower(strings.TrimSpace(v))
	trainNotation := strings.ContainsAny(v, "()")
	var out []versionComponent
	for _, piece := range strings.FieldsFunc(v, func(r rune) bool { return !isAlnum(r) }) {
		i := 0
		for i < len(piece) && isDigitByte(piece[i]) {
			i++
		}
		c := versionComponent{
			num:    stripLeadingZeros(piece[:i]),
			suffix: splitAlnumRuns(piece[i:]),
		}
		c.pre, c.preRank = preRelease(c.suffix, trainNotation)
		out = append(out, c)
	}
	return out
}

// preRelease reports whether suffix starts with a pre-release marker and
// its rank among pre-releases.
func preRelease(suffix []string, trainNotation bool) (bool, int) {
	if len(suffix) == 0 {
		return false, 0
	}
	if rank, ok := preReleaseRank[suffix[0]]; ok {
		return true, rank
	}
	if rank, ok := letterPreReleaseRank[suffix[0]]; ok && !trainNotation && len(suffix) > 1 && isDigitByte(suffix[1][0]) {
		return true, rank
	}
	return false, 0
}

func (c versionComponent) class() int {
	switch {
	case len(c.suffix) == 0:
		return classRelease
	case c.pre:
		return classPre
	default:
		return classPost
	}
}

func compareComponent(x, y versionComponent) int {
	if c := compareDigitStrings(x.num, y.num); c != 0 {
		return c
	}
	cx, cy := x.class(), y.class()
	if cx != cy {
		return sign(cx - cy)
	}
	switch cx {
	case classRelease:
		return 0
	case classPre:
		if c := sign(x.preRank - y.preRank); c != 0 {
			return c
		}
		return compareRuns(x.suffix[1:], y.suffix[1:])
	default:
		return compareRuns(x.suffix, y.suffix)
	}
}

// compareRuns compares two suffix run lists token by token. A missing
// token is treated as numeric zero ("p" == "p0" < "p1"); a numeric run
// sorts after a letter run (the rpm convention).
func compareRuns(a, b []string) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		x, y := "0", "0"
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		xNum, yNum := isDigitByte(x[0]), isDigitByte(y[0])
		switch {
		case xNum && yNum:
			if c := compareDigitStrings(stripLeadingZeros(x), stripLeadingZeros(y)); c != 0 {
				return c
			}
		case xNum:
			return 1
		case yNum:
			return -1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	return 0
}

// splitAlnumRuns splits an alphanumeric string into maximal letter runs
// and digit runs.
func splitAlnumRuns(s string) []string {
	var out []string
	start := 0
	for i := 1; i <= len(s); i++ {
		if i == len(s) || isDigitByte(s[i]) != isDigitByte(s[i-1]) {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i
		}
	}
	return out
}

// compareDigitStrings compares two decimal digit strings without leading
// zeros numerically, with no overflow limit ("" is zero).
func compareDigitStrings(a, b string) int {
	if len(a) != len(b) {
		return sign(len(a) - len(b))
	}
	return strings.Compare(a, b)
}

func stripLeadingZeros(s string) string {
	return strings.TrimLeft(s, "0")
}

func isAlnum(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }

func isAlphaByte(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	default:
		return 0
	}
}
