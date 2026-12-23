package core

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/TyrusRC/groma/internal/cvss"
)

// Finding represents a discovered network/infrastructure issue. Shaped like
// vigil's core.Finding (same Severity/CWE/CVSS/remediation fields) so a
// consumer that already understands one understands the other, but the
// location fields are network-native (Host/Port/Protocol/Service) instead
// of (URL/Parameter).
type Finding struct {
	ID   string `json:"id"`
	Tool string `json:"tool,omitempty"`

	Type     string   `json:"type"`
	Severity Severity `json:"severity"`

	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`

	Host     string `json:"host"`
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"` // tcp | udp
	Service  string `json:"service,omitempty"`  // e.g. "ftp", "telnet" (from banner/port)
	// ServiceSource says how Service was learned, on open_port findings:
	// ServiceSourceBanner, ServiceSourceProbe or ServiceSourcePort (a guess
	// from the port number alone: the service is NOT identified).
	ServiceSource string `json:"service_source,omitempty"`
	Product       string `json:"product,omitempty"` // e.g. "vsftpd" (fingerprinted product; empty if unidentified)
	Version       string `json:"version,omitempty"`

	// NotProbed marks an open port groma deliberately sent nothing to
	// (printer and industrial-control ports).
	NotProbed bool `json:"not_probed,omitempty"`

	Evidence string `json:"evidence,omitempty"` // what was actually observed, never destructive proof

	// Triage/Confidence are set by internal/haruspex when a Haruspex decision
	// server is reachable; empty/zero means "not triaged" (server absent or
	// errored), never "ruled out" — Haruspex never removes a candidate.
	Triage     string  `json:"triage,omitempty"`     // "confirmed" | "likely_noise" | "unproven" | "" (not triaged)
	Confidence float64 `json:"confidence,omitempty"` // Haruspex P(yes) this is a real, reportable finding

	// VersionUnconfirmed marks a finding derived purely from a service's
	// reported version where that version can't be trusted — a distro that
	// backports fixes without bumping the version. It is independent of
	// Haruspex's Triage (which the triage step may overwrite): the CI gate
	// keys off this field, so an unconfirmed backport-suspect CVE never
	// trips --fail-on unless --fail-on-unproven is set. Cleared only by a
	// credentialed audit that reads the real installed version.
	VersionUnconfirmed bool `json:"version_unconfirmed,omitempty"`

	CWE        []string `json:"cwe,omitempty"`
	CVSS       float64  `json:"cvss,omitempty"`        // headline CVSS base score
	CVSSVector string   `json:"cvss_vector,omitempty"` // vector of the headline score
	// CVSSVersion is the CVSS version of CVSSVector ("2.0", "3.0", "3.1",
	// "4.0"); empty when unknown (e.g. a finding decoded from an older
	// report).
	CVSSVersion string `json:"cvss_version,omitempty"`
	// CVSSAlt carries the scores published under the other CVSS versions
	// (e.g. the v3.1 vector next to a v4.0 headline), one per version.
	CVSSAlt []CVSSScore `json:"cvss_alt,omitempty"`

	Remediation string   `json:"remediation,omitempty"`
	References  []string `json:"references,omitempty"`

	// Exploit intelligence, set by internal/intel for CVE findings only.
	// Zero values mean "not enriched" (intel disabled, offline with no
	// cache, or the source has no record) — never "not exploited".
	EPSS           float64  `json:"epss,omitempty"`            // FIRST EPSS probability of exploitation in the next 30 days, 0-1
	EPSSPercentile float64  `json:"epss_percentile,omitempty"` // rank of EPSS among all scored CVEs, 0-1
	KEV            bool     `json:"kev,omitempty"`             // listed in the CISA Known Exploited Vulnerabilities catalog
	KEVDueDate     string   `json:"kev_due_date,omitempty"`    // CISA remediation due date (YYYY-MM-DD)
	ExploitRefs    []string `json:"exploit_refs,omitempty"`    // HTTPS references from the KEV record

	Timestamp time.Time `json:"timestamp"`
}

// Values of Finding.ServiceSource.
const (
	ServiceSourceBanner = "banner" // the service's own unprompted greeting
	ServiceSourceProbe  = "probe"  // its answer to a probe
	ServiceSourcePort   = "port"   // the port number only
)

// CVSSScore is one CVSS score published for a finding's vulnerability.
type CVSSScore struct {
	Version string  `json:"version"`
	Score   float64 `json:"score"`
	Vector  string  `json:"vector,omitempty"`
}

// NewFinding creates a Finding with a generated ID and the current timestamp.
func NewFinding(findingType string, severity Severity) *Finding {
	return &Finding{
		ID:        uuid.New().String(),
		Type:      findingType,
		Severity:  severity,
		Timestamp: time.Now(),
	}
}

// Validate checks the finding has the fields a report needs to be useful.
func (f *Finding) Validate() error {
	if f.ID == "" {
		return errors.New("finding ID is required")
	}
	if f.Type == "" {
		return errors.New("finding type is required")
	}
	if !f.Severity.IsValid() {
		return errors.New("invalid severity")
	}
	if f.Host == "" {
		return errors.New("finding host is required")
	}
	return nil
}

// Findings is a slice of Finding with report-building helpers.
type Findings []*Finding

// SortBySeverity sorts findings worst-first (critical, then high, ...).
func (f Findings) SortBySeverity() {
	sort.SliceStable(f, func(i, j int) bool {
		return f[i].Severity.Rank() < f[j].Severity.Rank()
	})
}

// Dedup collapses findings that describe the same issue at the same
// location — same (Host, Port, Protocol, Type) — into one, so a CVE
// reported by both a bundled check and the live NVD lookup appears once.
// The first occurrence is kept and any field it is missing is filled from
// a later duplicate, so no evidence, remediation, or score is lost to
// whichever copy happened to come first. Order is preserved.
func (f Findings) Dedup() Findings {
	seen := make(map[string]*Finding, len(f))
	out := make(Findings, 0, len(f))
	for _, finding := range f {
		key := finding.dedupKey()
		if first, ok := seen[key]; ok {
			first.mergeFrom(finding)
			continue
		}
		seen[key] = finding
		out = append(out, finding)
	}
	return out
}

// dedupKey identifies the location+issue. Local (credentialed-audit)
// findings have no port, so Product and Version are part of the key:
// otherwise the same CVE type in two different installed packages would
// collapse into one.
func (f *Finding) dedupKey() string {
	key := fmt.Sprintf("%s|%d|%s|%s", f.Host, f.Port, f.Protocol, f.Type)
	if f.Protocol == "local" {
		key += "|" + f.Product + "|" + f.Version
	}
	return key
}

// mergeFrom fills fields empty on f from other.
func (f *Finding) mergeFrom(other *Finding) {
	if f.Description == "" {
		f.Description = other.Description
	}
	if f.Evidence == "" {
		f.Evidence = other.Evidence
	}
	if f.Remediation == "" {
		f.Remediation = other.Remediation
	}
	if len(f.CWE) == 0 {
		f.CWE = other.CWE
	}
	f.mergeCVSS(other)
	if len(f.References) == 0 {
		f.References = other.References
	}
	if other.KEV {
		f.KEV = true
		if f.KEVDueDate == "" {
			f.KEVDueDate = other.KEVDueDate
		}
	}
	if other.EPSS > f.EPSS {
		f.EPSS, f.EPSSPercentile = other.EPSS, other.EPSSPercentile
	}
	if len(f.ExploitRefs) == 0 {
		f.ExploitRefs = other.ExploitRefs
	}
	// The same CVE seen twice: a copy that was confirmed (a bundled check
	// or the distro tracker) outweighs one that is only version-matched.
	f.VersionUnconfirmed = f.VersionUnconfirmed && other.VersionUnconfirmed
}

// mergeCVSS fills f's CVSS fields from other. The headline is taken whole
// (score, vector, version) only when f has none; otherwise any
// version f does not carry yet, headline or alternative, is added to
// CVSSAlt so no published vector is lost.
func (f *Finding) mergeCVSS(other *Finding) {
	if f.CVSS == 0 && f.CVSSVector == "" {
		f.CVSS, f.CVSSVector, f.CVSSVersion = other.CVSS, other.CVSSVector, versionOf(other.CVSSVersion, other.CVSSVector)
		f.CVSSAlt = append([]CVSSScore(nil), other.CVSSAlt...)
		return
	}
	f.CVSSVersion = versionOf(f.CVSSVersion, f.CVSSVector)
	candidates := append([]CVSSScore{{Version: other.CVSSVersion, Score: other.CVSS, Vector: other.CVSSVector}}, other.CVSSAlt...)
	for _, c := range candidates {
		c.Version = versionOf(c.Version, c.Vector)
		if c.Version == "" || c.Version == f.CVSSVersion || f.hasAltVersion(c.Version) {
			continue
		}
		f.CVSSAlt = append(f.CVSSAlt, c)
	}
}

// versionOf returns version, or the CVSS version parsed from vector when
// version is unset (findings from bundled checks and older reports carry a
// vector but no version).
func versionOf(version, vector string) string {
	if version != "" || vector == "" {
		return version
	}
	return cvss.VersionOf(vector)
}

func (f *Finding) hasAltVersion(version string) bool {
	for _, a := range f.CVSSAlt {
		if a.Version == version {
			return true
		}
	}
	return false
}

// SortByPriority orders findings for remediation: KEV-listed (known
// exploited) first, then by severity; within a severity a weakness the scan
// observed directly (an unauthenticated Redis, a default credential) comes
// before a CVE matched from a version string, then by EPSS probability,
// highest first. Without intel data the CVE findings keep their order.
func (f Findings) SortByPriority() {
	sort.SliceStable(f, func(i, j int) bool {
		a, b := f[i], f[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if ra, rb := a.Severity.Rank(), b.Severity.Rank(); ra != rb {
			return ra < rb
		}
		if ca, cb := a.isCVE(), b.isCVE(); ca != cb {
			return cb
		}
		return a.EPSS > b.EPSS
	})
}

// isCVE reports a finding keyed by a CVE identifier: a version-matched
// vulnerability, as opposed to a directly observed weakness.
func (f *Finding) isCVE() bool { return strings.HasPrefix(f.Type, "CVE-") }

// FilterByMinSeverity returns findings at or above minSeverity (critical is
// the highest rank, so "at or above" means Rank() <= minSeverity.Rank()).
func (f Findings) FilterByMinSeverity(minSeverity Severity) Findings {
	threshold := minSeverity.Rank()
	result := make(Findings, 0)
	for _, finding := range f {
		if finding.Severity.Rank() <= threshold {
			result = append(result, finding)
		}
	}
	return result
}
