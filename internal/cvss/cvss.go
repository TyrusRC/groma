// Package cvss parses and scores CVSS vectors (v2.0, v3.0, v3.1 and
// v4.0). It is groma's only door to the scoring library
// (github.com/pandatix/go-cvss): the rest of the code base imports this
// package, never the library, so the library can be swapped or pinned
// without touching callers.
//
// Every entry point treats its input as untrusted (vectors come from the
// NVD API and from operator-written check files): input is length-capped,
// the library is shielded by a panic guard, and an error is returned for
// anything that is not a well-formed vector.
package cvss

import (
	"errors"
	"fmt"
	"math"
	"strings"

	gocvss20 "github.com/pandatix/go-cvss/20"
	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"
)

// CVSS versions, as reported in Info.Version and in findings.
const (
	V2  = "2.0"
	V30 = "3.0"
	V31 = "3.1"
	V40 = "4.0"
)

// Qualitative severity ratings. v2 has no None or Critical band.
const (
	SeverityNone     = "None"
	SeverityLow      = "Low"
	SeverityMedium   = "Medium"
	SeverityHigh     = "High"
	SeverityCritical = "Critical"
)

// Exploit maturity (CVSS v4.0 threat metric E) values for
// WithExploitMaturity.
const (
	MaturityAttacked       = "A" // attacks reported / actively exploited (e.g. CISA KEV)
	MaturityProofOfConcept = "P" // public proof-of-concept, no known attacks
	MaturityUnreported     = "U" // no public PoC and no known attacks
)

const (
	// MaxVectorLen caps the input accepted by Parse. A v4.0 vector with
	// every base, threat, environmental and supplemental metric set is
	// about 250 bytes.
	MaxVectorLen = 512

	// ScoreTolerance is how far a claimed score may sit from the computed
	// one (scores are published to one decimal place).
	ScoreTolerance = 0.05

	// floatSlack absorbs binary floating-point error in the tolerance
	// comparison (9.85 - 9.8 is 0.0500000000000007, not 0.05).
	floatSlack = 1e-9

	v4Prefix  = "CVSS:4.0/"
	v31Prefix = "CVSS:3.1/"
	v30Prefix = "CVSS:3.0/"
	v2Prefix  = "CVSS:2.0/"

	v4ExploitMaturity = "E"
	notDefined        = "X"
)

// v4 environmental metrics: reset to X when computing a base (CVSS-B) or
// base+threat (CVSS-BT) score from a vector that carries them.
var v4EnvironmentalMetrics = []string{
	"CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI",
	"MVC", "MVI", "MVA", "MSC", "MSI", "MSA",
}

// ErrInvalidVector is wrapped by every parse failure.
var ErrInvalidVector = errors.New("cvss: invalid vector")

// Info is a parsed, scored vector.
type Info struct {
	Version  string  // V2, V30, V31 or V40
	Base     float64 // base score computed from the vector (CVSS-B for v4.0)
	Score    float64 // score of the vector exactly as written: equals Base except for a v4.0 vector carrying threat/environmental metrics (CVSS-BT/BE/BTE)
	Severity string  // rating of Base under the version's own bands
	Vector   string  // normalised vector (v2.0 without prefix or parentheses)

	// Threat is the v4.0 CVSS-BT score (base + exploit maturity) when the
	// vector sets E to something other than X; nil otherwise and for
	// every other version.
	Threat *float64

	// Metrics maps each metric abbreviation present in the normalised
	// vector to its value (e.g. "AV" -> "N").
	Metrics map[string]string
}

// Parse parses and scores a CVSS vector. Accepted forms:
//
//	CVSS:4.0/AV:N/...          (v4.0, metrics in specification order)
//	CVSS:3.1/AV:N/...          (v3.1)
//	CVSS:3.0/AV:N/...          (v3.0)
//	AV:N/AC:L/Au:N/C:P/I:P/A:P (v2.0, as NVD publishes it)
//	(AV:N/AC:L/Au:N/...)       (legacy parenthesised v2.0)
//	CVSS:2.0/AV:N/...          (non-standard but seen in the wild)
//
// A bare v3 vector without its CVSS:3.x prefix is rejected: v3.0 and v3.1
// score differently and the version cannot be inferred.
func Parse(vector string) (info Info, err error) {
	defer func() {
		// The scoring library is fuzzed upstream, but a vector reaching it
		// is attacker-influenced: a library panic must become an error, not
		// a crashed scan.
		if r := recover(); r != nil {
			info, err = Info{}, fmt.Errorf("%w: scoring failed", ErrInvalidVector)
		}
	}()
	vector = strings.TrimSpace(vector)
	if vector == "" {
		return Info{}, fmt.Errorf("%w: empty", ErrInvalidVector)
	}
	if len(vector) > MaxVectorLen {
		return Info{}, fmt.Errorf("%w: longer than %d bytes", ErrInvalidVector, MaxVectorLen)
	}
	switch {
	case strings.HasPrefix(vector, v4Prefix):
		return parseV40(vector)
	case strings.HasPrefix(vector, v31Prefix):
		return parseV31(vector)
	case strings.HasPrefix(vector, v30Prefix):
		return parseV30(vector)
	case strings.HasPrefix(vector, v2Prefix):
		return parseV2(strings.TrimPrefix(vector, v2Prefix))
	case strings.HasPrefix(vector, "(") && strings.HasSuffix(vector, ")"):
		return parseV2(vector[1 : len(vector)-1])
	case strings.Contains(vector, "Au:"):
		return parseV2(vector)
	}
	return Info{}, fmt.Errorf("%w: unrecognised version prefix", ErrInvalidVector)
}

// Validate returns nil when claimedScore equals the score computed from
// vector (within ScoreTolerance), and a descriptive error otherwise,
// including when the vector itself does not parse. For a v4.0 vector that
// carries threat or environmental metrics, either its base score (CVSS-B)
// or the score of the vector as written (CVSS-BT/BE/BTE) is accepted:
// publishers label both as "the" score.
func Validate(vector string, claimedScore float64) error {
	info, err := Parse(vector)
	if err != nil {
		return err
	}
	if info.Matches(claimedScore) {
		return nil
	}
	if info.Score != info.Base {
		return fmt.Errorf("cvss: score %.1f does not match vector %s (computed CVSS %s base score %.1f, full-vector score %.1f)",
			claimedScore, info.Vector, info.Version, info.Base, info.Score)
	}
	return fmt.Errorf("cvss: score %.1f does not match vector %s (computed CVSS %s base score %.1f)",
		claimedScore, info.Vector, info.Version, info.Base)
}

// Matches reports whether score equals info's base score, or the score of
// the vector as written, within ScoreTolerance.
func (info Info) Matches(score float64) bool {
	return within(info.Base, score) || within(info.Score, score)
}

func within(computed, claimed float64) bool {
	return !math.IsNaN(claimed) && math.Abs(computed-claimed) <= ScoreTolerance+floatSlack
}

// Severity rates a v3.x/v4.0 score: 0 None, 0.1-3.9 Low, 4.0-6.9 Medium,
// 7.0-8.9 High, 9.0-10.0 Critical. It returns "" for a score outside
// 0-10 (or NaN).
func Severity(score float64) string {
	return SeverityFor(V40, score)
}

// SeverityFor rates score under version's bands. v2.0 uses NVD's bands
// (0-3.9 Low, 4.0-6.9 Medium, 7.0-10.0 High: no None or Critical); every
// other version uses the v3/v4 bands of Severity. It returns "" for a
// score outside 0-10 (or NaN).
func SeverityFor(version string, score float64) string {
	if math.IsNaN(score) || score < 0 || score > 10 {
		return ""
	}
	if version == V2 {
		switch {
		case score >= 7.0:
			return SeverityHigh
		case score >= 4.0:
			return SeverityMedium
		default:
			return SeverityLow
		}
	}
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	default:
		return SeverityNone
	}
}

// VersionOf returns the CVSS version of vector (V2, V30, V31 or V40), or
// "" when it does not parse.
func VersionOf(vector string) string {
	info, err := Parse(vector)
	if err != nil {
		return ""
	}
	return info.Version
}

// WithExploitMaturity returns the v4.0 CVSS-BT score of vector with its
// exploit maturity (E) set to maturity (MaturityAttacked,
// MaturityProofOfConcept or MaturityUnreported). Any E and environmental
// metrics already in the vector are replaced/ignored, so the result is
// always base+threat. Only v4.0 is supported: v3.x temporal "E" has no
// "attacked" value. Note that E:A equals the base score, because an unset
// E is already scored as Attacked in v4.0; groma therefore does not
// currently derive a threat score from it (e.g. for CISA KEV findings).
func WithExploitMaturity(vector, maturity string) (score float64, err error) {
	switch maturity {
	case MaturityAttacked, MaturityProofOfConcept, MaturityUnreported:
	default:
		return 0, fmt.Errorf("cvss: exploit maturity %q is not one of A, P, U", maturity)
	}
	info, err := Parse(vector)
	if err != nil {
		return 0, err
	}
	if info.Version != V40 {
		return 0, fmt.Errorf("cvss: exploit maturity scoring needs a v4.0 vector, got CVSS %s", info.Version)
	}
	defer func() {
		if r := recover(); r != nil {
			score, err = 0, fmt.Errorf("%w: scoring failed", ErrInvalidVector)
		}
	}()
	v, err := gocvss40.ParseVector(info.Vector)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalidVector, err)
	}
	if err := resetV4Environmental(v); err != nil {
		return 0, err
	}
	if err := v.Set(v4ExploitMaturity, maturity); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalidVector, err)
	}
	return v.Score(), nil
}

func parseV40(vector string) (Info, error) {
	v, err := gocvss40.ParseVector(vector)
	if err != nil {
		return Info{}, fmt.Errorf("%w: %v", ErrInvalidVector, err)
	}
	normalised := v.Vector()
	full := *v // CVSS40 is a plain value (bit-packed fields): copies are independent
	fullScore := full.Score()

	// CVSS-B: the score with threat and environmental metrics unset.
	base := *v
	if err := resetV4Environmental(&base); err != nil {
		return Info{}, err
	}
	if err := base.Set(v4ExploitMaturity, notDefined); err != nil {
		return Info{}, fmt.Errorf("%w: %v", ErrInvalidVector, err)
	}
	info := newInfo(V40, base.Score(), normalised)
	info.Score = fullScore

	if e, _ := v.Get(v4ExploitMaturity); e != "" && e != notDefined {
		threat := *v
		if err := resetV4Environmental(&threat); err != nil {
			return Info{}, err
		}
		bt := threat.Score()
		info.Threat = &bt
	}
	return info, nil
}

func resetV4Environmental(v *gocvss40.CVSS40) error {
	for _, m := range v4EnvironmentalMetrics {
		if err := v.Set(m, notDefined); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidVector, err)
		}
	}
	return nil
}

func parseV31(vector string) (Info, error) {
	v, err := gocvss31.ParseVector(vector)
	if err != nil {
		return Info{}, fmt.Errorf("%w: %v", ErrInvalidVector, err)
	}
	return newInfo(V31, v.BaseScore(), v.Vector()), nil
}

func parseV30(vector string) (Info, error) {
	v, err := gocvss30.ParseVector(vector)
	if err != nil {
		return Info{}, fmt.Errorf("%w: %v", ErrInvalidVector, err)
	}
	return newInfo(V30, v.BaseScore(), v.Vector()), nil
}

func parseV2(vector string) (Info, error) {
	v, err := gocvss20.ParseVector(vector)
	if err != nil {
		return Info{}, fmt.Errorf("%w: %v", ErrInvalidVector, err)
	}
	return newInfo(V2, v.BaseScore(), v.Vector()), nil
}

func newInfo(version string, base float64, normalised string) Info {
	return Info{
		Version:  version,
		Base:     base,
		Score:    base,
		Severity: SeverityFor(version, base),
		Vector:   normalised,
		Metrics:  metricsOf(normalised),
	}
}

// metricsOf splits a normalised (library-produced) vector into its
// metrics, skipping the "CVSS:x.y" version header.
func metricsOf(normalised string) map[string]string {
	parts := strings.Split(normalised, "/")
	metrics := make(map[string]string, len(parts))
	for _, p := range parts {
		k, v, ok := strings.Cut(p, ":")
		if !ok || k == "CVSS" {
			continue
		}
		metrics[k] = v
	}
	return metrics
}
