package core

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"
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
	Product  string `json:"product,omitempty"`  // e.g. "vsftpd" (fingerprinted product; empty if unidentified)
	Version  string `json:"version,omitempty"`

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
	CVSS       float64  `json:"cvss,omitempty"`
	CVSSVector string   `json:"cvss_vector,omitempty"`

	Remediation string   `json:"remediation,omitempty"`
	References  []string `json:"references,omitempty"`

	Timestamp time.Time `json:"timestamp"`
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
		key := fmt.Sprintf("%s|%d|%s|%s", finding.Host, finding.Port, finding.Protocol, finding.Type)
		if first, ok := seen[key]; ok {
			first.mergeFrom(finding)
			continue
		}
		seen[key] = finding
		out = append(out, finding)
	}
	return out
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
	if f.CVSS == 0 {
		f.CVSS = other.CVSS
		f.CVSSVector = other.CVSSVector
	}
	if len(f.References) == 0 {
		f.References = other.References
	}
	// Unconfirmed is a safety flag: if either copy is unconfirmed, the
	// merged finding is too.
	if other.VersionUnconfirmed {
		f.VersionUnconfirmed = true
	}
}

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
