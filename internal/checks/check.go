// Package checks implements groma's declarative vulnerability-check
// format: one YAML file per check, matched against an Observation (a
// host's identified service — product/version/CPE, however it was
// discovered: a banner fingerprint, an active probe, or
// anything else). This mirrors vigil's nuclei-compatible YAML templates
// in spirit and in the info/classification field names, so an operator
// who already writes vigil templates recognizes the shape immediately.
//
// It is deliberately NOT a NASL-VM reimplementation: there is no
// scripting language, no knowledge base, no execution-phase scheduler.
// A check is pure data — a service match (product/CPE) plus a version
// range — because that is the shape of a remote version-to-CVE mapping,
// which is what this format exists to express. Credentialed/local
// checks (the other half of what makes Nessus "Nessus": SSH/WinRM into
// the host, audit installed packages) need real session and command
// execution and are a deliberately separate, larger build — not
// shoehorned into this format.
package checks

import (
	"fmt"
	"strings"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/discovery"
)

// Check is one declarative vulnerability check, loaded from YAML.
type Check struct {
	ID   string `yaml:"id"`
	Info Info   `yaml:"info"`

	Service ServiceMatch `yaml:"service"`

	// Probe, if set, makes this an active check: it is run against the
	// live service by RunProbes and never matches passively in Evaluate.
	Probe *Probe `yaml:"probe,omitempty"`
}

// Info mirrors vigil's template Info block (same field names) so the
// two YAML formats read the same way to someone maintaining both.
type Info struct {
	Name           string         `yaml:"name"`
	Author         string         `yaml:"author,omitempty"`
	Severity       core.Severity  `yaml:"severity"`
	Description    string         `yaml:"description,omitempty"`
	Reference      []string       `yaml:"reference,omitempty"`
	Remediation    string         `yaml:"remediation,omitempty"`
	Classification Classification `yaml:"classification,omitempty"`
	// Safe declares that the check only reads (no writes, no exploitation,
	// nothing that could crash a service). Required for probe checks.
	Safe bool `yaml:"safe,omitempty"`
}

// Classification mirrors vigil's Classification block.
type Classification struct {
	CVEID       string  `yaml:"cve-id,omitempty"`
	CWEID       string  `yaml:"cwe-id,omitempty"`
	CVSSScore   float64 `yaml:"cvss-score,omitempty"`
	CVSSMetrics string  `yaml:"cvss-metrics,omitempty"`
}

// ServiceMatch is what must be true about a discovered service for this
// check to apply. Product and CPE are alternatives: either matching is
// enough on its own (an operator may know only one reliably).
//
// The vulnerable versions are given EITHER as one legacy `version`
// constraint (eq/lt/lte/gt/gte, all ANDed) OR as an OSV-style `affected`
// list of ranges (ORed), which is what a CVE fixed on several maintained
// branches needs. Setting both is a load error.
type ServiceMatch struct {
	Product  string            `yaml:"product,omitempty"` // case-insensitive exact match (package names resolve through ProductForPackage)
	Source   string            `yaml:"source,omitempty"`  // "package": match only credentialed package inventory (client-side or library flaws a server banner cannot show)
	CPE      string            `yaml:"cpe,omitempty"`     // CPE 2.2 URI prefix, matched on a ':' boundary
	Version  VersionConstraint `yaml:"version,omitempty"`
	Affected []AffectedRange   `yaml:"affected,omitempty"`
}

// VersionConstraint bounds the vulnerable version range. Any subset of
// fields may be set ("" = unset, not checked); all set fields must hold
// for a match.
type VersionConstraint struct {
	Eq  string `yaml:"eq,omitempty"`
	Lt  string `yaml:"lt,omitempty"`
	Lte string `yaml:"lte,omitempty"`
	Gt  string `yaml:"gt,omitempty"`
	Gte string `yaml:"gte,omitempty"`
}

func (v VersionConstraint) isSet() bool {
	return v.Eq != "" || v.Lt != "" || v.Lte != "" || v.Gt != "" || v.Gte != ""
}

// AffectedRange is one OSV-style affected range: introduced <= v < fixed,
// or introduced <= v <= last_affected. An omitted introduced means "from
// the beginning"; omitting both fixed and last_affected means "no fix yet".
//
// Ecosystem "" (the default) is an upstream range, compared with the
// upstream comparator against banner/probe versions and against the
// upstream part of a package version. Ecosystem dpkg/rpm/apk/pacman is a
// distro-package range, compared with that ecosystem's comparator against
// the full installed package version — the only way a credentialed audit
// can confirm (rather than merely suspect) a distro package. Distro, if
// set, restricts an ecosystem range to one distribution release
// ("ubuntu:22.04", or "debian" for every Debian release), since fixed
// package versions differ per release.
type AffectedRange struct {
	Introduced   string `yaml:"introduced,omitempty"`
	Fixed        string `yaml:"fixed,omitempty"`
	LastAffected string `yaml:"last_affected,omitempty"`
	Ecosystem    string `yaml:"ecosystem,omitempty"`
	Distro       string `yaml:"distro,omitempty"`
}

// Observation sources (provenance).
const (
	SourceBanner  = "banner"  // passive banner grab
	SourceProbe   = "probe"   // active service probe
	SourcePackage = "package" // credentialed package inventory
)

// Observation is a discovered service — the thing a Check is matched
// against. It is a neutral shape, not a scanner's raw result type, so any
// future source of product/version/CPE data can feed the same check
// engine: see banner_bridge.go, probe_bridge.go and internal/audit.
type Observation struct {
	Host     string
	Port     int
	Protocol string
	Product  string
	Version  string
	CPEs     []string

	// Source is how the version was learned: SourceBanner, SourceProbe or
	// SourcePackage ("" = unknown, treated as a remote observation).
	Source string `json:",omitempty"`
	// Ecosystem is the package versioning scheme of Version for a
	// package observation (EcosystemDpkg, ...); "" means Version is an
	// upstream version.
	Ecosystem string `json:",omitempty"`
	// Distro is the distribution that packaged the service: from the
	// service's own banner for a remote observation ("Ubuntu"), from
	// /etc/os-release for a package one ("ubuntu:22.04"). "" = none evident.
	Distro string `json:",omitempty"`
	// DistroPackage, DistroVersion and DistroRelease identify the exact
	// distribution package behind a remote service when its banner states
	// the package revision (OpenSSH's "Debian-5+deb11u7"): the source
	// package ("openssh"), its full package version ("1:8.4p1-5+deb11u7")
	// and the release codename ("bullseye", "" when the revision does not
	// name one). Set by PackageFromBanner; empty otherwise.
	DistroPackage string `json:",omitempty"`
	DistroVersion string `json:",omitempty"`
	DistroRelease string `json:",omitempty"`
	// VendorBuild is set when the banner names a platform whose builds come
	// from the vendor, never from a backporting distribution (Windows).
	VendorBuild bool `json:",omitempty"`
	// Terrapin is what the SSH server's own KEXINIT says about
	// CVE-2023-48795 (TerrapinMitigated or TerrapinVulnerable; "" = not read).
	Terrapin string `json:",omitempty"`
}

// Values of Observation.Terrapin.
const (
	TerrapinMitigated  = discovery.TerrapinMitigated
	TerrapinVulnerable = discovery.TerrapinVulnerable
)

// MatchResult is the outcome of matching one check against one
// observation. Unconfirmed is set on a match that proves only that the
// upstream version is in range, not that the fix is absent (a distro may
// have backported it); Reason says why.
type MatchResult struct {
	Matched     bool
	Unconfirmed bool
	Reason      string
}

// Matches reports whether obs satisfies this check's service match and
// version constraints (confirmed or not).
func (c *Check) Matches(obs Observation) bool {
	return c.Match(obs).Matched
}

// Match evaluates the check against obs. A probe check never matches
// passively: its verdict needs the live exchange in RunProbes.
func (c *Check) Match(obs Observation) MatchResult {
	if c.Probe != nil {
		return MatchResult{}
	}
	return c.matchPassive(obs)
}

// matchPassive evaluates the service selector and version constraints.
func (c *Check) matchPassive(obs Observation) MatchResult {
	if !c.Service.matchesService(obs) {
		return MatchResult{}
	}
	version := strings.TrimSpace(obs.Version)

	if obs.Ecosystem != "" {
		// A distro-package range for this ecosystem/distro is authoritative:
		// it is written in the package's own version scheme.
		if ranges := c.Service.ecosystemRanges(obs.Ecosystem, obs.Distro); len(ranges) > 0 {
			cmp := func(a, b string) int { return CompareEcosystemVersions(obs.Ecosystem, a, b) }
			return MatchResult{Matched: version != "" && anyRangeMatches(ranges, version, cmp)}
		}
		upstream := UpstreamVersion(obs.Ecosystem, version)
		if !c.Service.matchesUpstream(upstream) {
			return MatchResult{}
		}
		res := MatchResult{Matched: true}
		if backportingEcosystems[obs.Ecosystem] && c.Service.hasVersionConstraint() {
			res.Unconfirmed = true
			res.Reason = fmt.Sprintf("installed %s package version %s has upstream base %s, which is in the vulnerable upstream range; the distribution may have backported the fix without changing the upstream version — confirm against the distro security tracker",
				obs.Ecosystem, version, upstream)
		}
		return res
	}

	if !c.Service.matchesUpstream(version) {
		return MatchResult{}
	}
	res := MatchResult{Matched: true}
	if c.Service.hasVersionConstraint() {
		res.Reason = UnconfirmedReason(obs)
		res.Unconfirmed = res.Reason != ""
	}
	return res
}

func (s ServiceMatch) matchesService(obs Observation) bool {
	if s.Product == "" && s.CPE == "" {
		return false // a check with no service match was never meant to fire
	}
	if s.Source == SourcePackage && obs.Source != SourcePackage && obs.Protocol != "local" {
		return false // flaw is not visible from a remote banner
	}
	if s.Product != "" {
		want := strings.TrimSpace(s.Product)
		if strings.EqualFold(want, strings.TrimSpace(obs.Product)) {
			return true
		}
		if obs.Source == SourcePackage || obs.Protocol == "local" {
			if alias := ProductForPackage(obs.Product); alias != "" && strings.EqualFold(want, alias) {
				return true
			}
		}
	}
	if s.CPE != "" {
		for _, cpe := range obs.CPEs {
			if cpeHasPrefix(cpe, s.CPE) {
				return true
			}
		}
	}
	return false
}

// cpeHasPrefix reports whether cpe starts with prefix on a component
// boundary: "cpe:/a:redis:redis" matches "cpe:/a:redis:redis:7.0.1" but
// not "cpe:/a:redis:redis_enterprise".
func cpeHasPrefix(cpe, prefix string) bool {
	cpe, prefix = strings.ToLower(cpe), strings.ToLower(prefix)
	if !strings.HasPrefix(cpe, prefix) {
		return false
	}
	return len(cpe) == len(prefix) || cpe[len(prefix)] == ':'
}

func (s ServiceMatch) hasVersionConstraint() bool {
	return len(s.Affected) > 0 || s.Version.isSet()
}

// upstreamRanges returns the affected ranges that apply to an upstream
// version (no ecosystem).
func (s ServiceMatch) upstreamRanges() []AffectedRange {
	var out []AffectedRange
	for _, r := range s.Affected {
		if r.Ecosystem == "" {
			out = append(out, r)
		}
	}
	return out
}

// ecosystemRanges returns the distro-package ranges for ecosystem that
// apply to distro.
func (s ServiceMatch) ecosystemRanges(ecosystem, distro string) []AffectedRange {
	var out []AffectedRange
	for _, r := range s.Affected {
		if r.Ecosystem != ecosystem {
			continue
		}
		if r.Distro != "" && !distroMatches(r.Distro, distro) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// distroMatches: "debian" matches "debian:12"; "ubuntu:22.04" matches only
// itself.
func distroMatches(want, have string) bool {
	want, have = strings.ToLower(strings.TrimSpace(want)), strings.ToLower(strings.TrimSpace(have))
	return want == have || strings.HasPrefix(have, want+":")
}

// matchesUpstream evaluates the check's upstream constraint (the legacy
// `version` block or the upstream `affected` ranges) against an upstream
// version. A check with no version constraint at all matches any version,
// including an unknown one. A version that does not start with a digit
// ("for_Windows_9.5") is not an upstream version the ranges are written
// in, so it never matches a bounded check.
func (s ServiceMatch) matchesUpstream(version string) bool {
	if len(s.Affected) > 0 {
		ranges := s.upstreamRanges()
		if !startsWithDigit(version) || len(ranges) == 0 {
			return false
		}
		return anyRangeMatches(ranges, version, compareVersions)
	}
	return s.Version.matches(version)
}

// startsWithDigit reports whether version begins like an upstream version.
func startsWithDigit(version string) bool {
	return version != "" && isDigitByte(version[0])
}

func anyRangeMatches(ranges []AffectedRange, version string, cmp func(a, b string) int) bool {
	for _, r := range ranges {
		if r.contains(version, cmp) {
			return true
		}
	}
	return false
}

func (r AffectedRange) contains(version string, cmp func(a, b string) int) bool {
	if r.Introduced != "" && r.Introduced != "0" && cmp(version, r.Introduced) < 0 {
		return false
	}
	if r.Fixed != "" && cmp(version, r.Fixed) >= 0 {
		return false
	}
	if r.LastAffected != "" && cmp(version, r.LastAffected) > 0 {
		return false
	}
	return true
}

func (v VersionConstraint) matches(version string) bool {
	if !v.isSet() {
		return true
	}
	if !startsWithDigit(version) {
		// No observed version (or one that is not numeric) means a
		// version-bounded check cannot be evaluated — that is "no match",
		// never a free pass through an unverifiable constraint.
		return false
	}
	if v.Eq != "" && compareVersions(version, v.Eq) != 0 {
		return false
	}
	if v.Lt != "" && compareVersions(version, v.Lt) >= 0 {
		return false
	}
	if v.Lte != "" && compareVersions(version, v.Lte) > 0 {
		return false
	}
	if v.Gt != "" && compareVersions(version, v.Gt) <= 0 {
		return false
	}
	if v.Gte != "" && compareVersions(version, v.Gte) < 0 {
		return false
	}
	return true
}

// ToFinding renders a check matched against obs as a core.Finding. A
// match that is only version-suggestive (see MatchResult.Unconfirmed) is
// flagged VersionUnconfirmed so the CI gate does not trip on it by default.
func (c *Check) ToFinding(obs Observation) *core.Finding {
	return c.toFinding(obs, c.Match(obs))
}

func (c *Check) toFinding(obs Observation, res MatchResult) *core.Finding {
	f := core.NewFinding(c.ID, c.Info.Severity)
	f.Tool = "groma"
	f.Title = c.Info.Name
	f.Description = c.Info.Description
	f.Host, f.Port, f.Protocol = obs.Host, obs.Port, obs.Protocol
	f.Product, f.Version = obs.Product, obs.Version
	f.Remediation = c.Info.Remediation
	f.References = c.Info.Reference
	if c.Info.Classification.CWEID != "" {
		f.CWE = []string{c.Info.Classification.CWEID}
	}
	f.CVSS = c.Info.Classification.CVSSScore
	f.CVSSVector = c.Info.Classification.CVSSMetrics
	switch {
	case obs.Protocol == "local" && obs.Ecosystem != "":
		f.Evidence = fmt.Sprintf("Installed %s package %s %s (credentialed local check)", obs.Ecosystem, obs.Product, obs.Version)
	case obs.Protocol == "local":
		f.Evidence = fmt.Sprintf("Installed package %s %s (credentialed local check)", obs.Product, obs.Version)
	default:
		f.Evidence = fmt.Sprintf("Observed %s %s on port %d/%s", obs.Product, obs.Version, obs.Port, obs.Protocol)
	}
	if res.Unconfirmed {
		f.VersionUnconfirmed = true
		f.Evidence += " — " + res.Reason
	}
	return f
}

// Evaluate matches every check against every observation and returns a
// Finding for each (check, observation) pair that matches.
func Evaluate(checkList []*Check, observations []Observation) []*core.Finding {
	var out []*core.Finding
	for _, c := range checkList {
		for _, obs := range observations {
			if res := c.Match(obs); res.Matched {
				out = append(out, c.toFinding(obs, res))
			}
		}
	}
	return out
}
