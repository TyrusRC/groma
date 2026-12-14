package selfupdate

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Version is a parsed semantic version (MAJOR.MINOR.PATCH[-PRERELEASE]).
// Build metadata ("+...") is accepted and ignored, as semver requires.
type Version struct {
	Major, Minor, Patch int
	Pre                 []string // dot-separated prerelease identifiers
	Raw                 string
}

// IsPrerelease reports whether v carries a prerelease suffix.
func (v Version) IsPrerelease() bool { return len(v.Pre) > 0 }

func (v Version) String() string {
	s := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if len(v.Pre) > 0 {
		s += "-" + strings.Join(v.Pre, ".")
	}
	return s
}

const maxVersionLen = 128

// ParseVersion parses "v1.2.3", "1.2.3-rc.1", "1.2" (patch 0) and the like.
// Pseudo-versions and other non-release strings ("dev", "(devel)") are
// rejected, so a development build is never mistaken for a release.
func ParseVersion(s string) (Version, error) {
	raw := s
	s = strings.TrimSpace(s)
	if len(s) == 0 || len(s) > maxVersionLen {
		return Version{}, fmt.Errorf("version %q: empty or too long", raw)
	}
	s = strings.TrimPrefix(s, "v")
	s, _, _ = strings.Cut(s, "+")
	core, pre, hasPre := strings.Cut(s, "-")
	if hasPre && pseudoVersionSuffix.MatchString(pre) {
		return Version{}, fmt.Errorf("version %q: Go pseudo-version (development build), not a release", raw)
	}
	parts := strings.Split(core, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return Version{}, fmt.Errorf("version %q: want MAJOR.MINOR[.PATCH]", raw)
	}
	nums := [3]int{}
	for i, p := range parts {
		n, err := parseNumeric(p)
		if err != nil {
			return Version{}, fmt.Errorf("version %q: %w", raw, err)
		}
		nums[i] = n
	}
	v := Version{Major: nums[0], Minor: nums[1], Patch: nums[2], Raw: raw}
	if hasPre {
		if pre == "" {
			return Version{}, fmt.Errorf("version %q: empty prerelease", raw)
		}
		for _, id := range strings.Split(pre, ".") {
			if id == "" || !isAlnumHyphen(id) {
				return Version{}, fmt.Errorf("version %q: bad prerelease identifier", raw)
			}
			v.Pre = append(v.Pre, id)
		}
	}
	return v, nil
}

// pseudoVersionSuffix matches the prerelease part of a Go module
// pseudo-version ("v0.0.0-20240101120000-abcdef123456" and the
// "vX.Y.Z-pre.0.<timestamp>-<rev>" forms), which `go install` of an untagged
// commit records: such a build is a development build, never a release.
var pseudoVersionSuffix = regexp.MustCompile(`(^|\.)[0-9]{14}-[0-9a-f]{12}$`)

func parseNumeric(p string) (int, error) {
	if p == "" || len(p) > 9 {
		return 0, fmt.Errorf("bad numeric component %q", p)
	}
	for _, r := range p {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("bad numeric component %q", p)
		}
	}
	return strconv.Atoi(p)
}

func isAlnumHyphen(s string) bool {
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-') {
			return false
		}
	}
	return true
}

// Compare returns -1, 0 or +1 as a is older than, equal to or newer than b,
// following semver precedence (a prerelease sorts before its release).
func Compare(a, b Version) int {
	for _, d := range [3]int{a.Major - b.Major, a.Minor - b.Minor, a.Patch - b.Patch} {
		if d != 0 {
			return sign(d)
		}
	}
	switch {
	case len(a.Pre) == 0 && len(b.Pre) == 0:
		return 0
	case len(a.Pre) == 0:
		return 1
	case len(b.Pre) == 0:
		return -1
	}
	for i := 0; i < len(a.Pre) && i < len(b.Pre); i++ {
		if c := comparePreIdent(a.Pre[i], b.Pre[i]); c != 0 {
			return c
		}
	}
	return sign(len(a.Pre) - len(b.Pre))
}

func comparePreIdent(a, b string) int {
	an, aErr := strconv.Atoi(a)
	bn, bErr := strconv.Atoi(b)
	switch {
	case aErr == nil && bErr == nil:
		return sign(an - bn)
	case aErr == nil:
		return -1 // numeric identifiers sort before alphanumeric ones
	case bErr == nil:
		return 1
	}
	return strings.Compare(a, b)
}

func sign(d int) int {
	switch {
	case d < 0:
		return -1
	case d > 0:
		return 1
	}
	return 0
}
