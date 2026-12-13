package reporting

import (
	"fmt"
	"strings"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/cvss"
)

// cvssVersion returns the CVSS version of f's headline score: the recorded
// version when it is a known one, else the version parsed from the vector
// (bundled checks and older reports carry a vector but no version), else "".
func cvssVersion(f *core.Finding) string {
	if knownCVSSVersion(f.CVSSVersion) {
		return f.CVSSVersion
	}
	return cvss.VersionOf(f.CVSSVector)
}

func knownCVSSVersion(v string) bool {
	switch v {
	case cvss.V2, cvss.V30, cvss.V31, cvss.V40:
		return true
	}
	return false
}

// cvssLabel renders the headline score and every alternative, e.g.
// "CVSS 4.0 9.3 / 3.1 9.8", or "" when the finding has no score.
func cvssLabel(f *core.Finding) string {
	if f.CVSS <= 0 {
		return ""
	}
	parts := []string{scoreLabel(cvssVersion(f), f.CVSS)}
	for _, alt := range f.CVSSAlt {
		if knownCVSSVersion(alt.Version) && alt.Score > 0 {
			parts = append(parts, scoreLabel(alt.Version, alt.Score))
		}
	}
	return "CVSS " + strings.Join(parts, " / ")
}

func scoreLabel(version string, score float64) string {
	if version == "" {
		return fmt.Sprintf("%.1f", score)
	}
	return fmt.Sprintf("%s %.1f", version, score)
}

// cvssRank orders CVSS versions newest first.
func cvssRank(version string) int {
	switch version {
	case cvss.V40:
		return 0
	case cvss.V31:
		return 1
	case cvss.V30:
		return 2
	case cvss.V2:
		return 3
	default:
		return 4
	}
}
