// Package distro turns a version-based CVE match on a distribution-
// packaged remote service into a verdict from the distribution's own
// security tracker.
//
// A banner such as "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7" names the
// exact Debian package (openssh 1:8.4p1-5+deb11u7 for bullseye). Debian
// backports fixes without changing the upstream version, so "8.4p1 is in
// the vulnerable range" proves nothing; the tracker's fixed version for
// that release does. Comparing the installed package version against it
// either confirms the CVE (installed < fixed, or no fix released) or
// clears it (installed >= fixed: the fix was backported).
//
// Everything here fails open: no tracker data (offline, network error,
// release no longer tracked, CVE unknown to the tracker) leaves a finding
// exactly as it was — unproven — never silently dropped.
package distro

import (
	"context"
	"fmt"
	"strings"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/core"
)

// State is the tracker's answer for one (package, release, CVE).
type State int

const (
	// StateUnknown: no usable tracker data; the finding stays as it is.
	StateUnknown State = iota
	// StateVulnerable: the installed package is older than the release's
	// fixed version, or no fix has been released for that release.
	StateVulnerable
	// StateFixed: the installed package is at or past the fixed version
	// (a backported fix).
	StateFixed
	// StateNotAffected: the tracker says the release's package was never
	// affected.
	StateNotAffected
)

func (s State) String() string {
	switch s {
	case StateVulnerable:
		return "vulnerable"
	case StateFixed:
		return "fixed"
	case StateNotAffected:
		return "not-affected"
	default:
		return "unknown"
	}
}

// Verdict is the tracker's answer for one CVE on one observed package.
type Verdict struct {
	State        State
	Release      string // release codename the verdict is for
	FixedVersion string // the release's fixed package version, if any
	// Minor is set when the distribution rates the issue as not worth a
	// security update (Debian urgency "unimportant", or a no-DSA note).
	Minor bool
	// Reason is the evidence sentence, citing the tracker.
	Reason string
}

// Resolver answers CVE verdicts for an observed distribution package.
// Verdict and Verdicts never fail closed: on error the verdicts are
// StateUnknown and the error explains why (for -v output).
type Resolver interface {
	// Handles reports whether the resolver can answer for obs (its
	// distribution, a named release); ApplyAll consults no tracker for
	// any other observation.
	Handles(obs checks.Observation) bool
	Verdict(ctx context.Context, obs checks.Observation, cve string) (Verdict, error)
	// Verdicts answers many CVEs for one observation with one package
	// load.
	Verdicts(ctx context.Context, obs checks.Observation, cves []string) (map[string]Verdict, error)
}

// Prefetcher is implemented by resolvers that can load several packages
// in one pass (the Debian tracker feed is one large document).
type Prefetcher interface {
	Prefetch(ctx context.Context, packages []string) error
}

// Stats counts what Apply did, for -v output.
type Stats struct {
	Confirmed   int // marked confirmed (VersionUnconfirmed cleared)
	Fixed       int // dropped: backported fix present
	NotAffected int // dropped: release never affected
	Minor       int // kept, capped at low: distribution rates it minor
	Unknown     int // kept unchanged: no tracker verdict
}

func (s *Stats) add(o Stats) {
	s.Confirmed += o.Confirmed
	s.Fixed += o.Fixed
	s.NotAffected += o.NotAffected
	s.Minor += o.Minor
	s.Unknown += o.Unknown
}

// Eligible reports whether obs names a distribution package a tracker
// can be asked about: a remote observation whose banner carried the
// package revision.
func Eligible(obs checks.Observation) bool {
	return obs.DistroPackage != "" && obs.DistroVersion != "" &&
		obs.Source != checks.SourcePackage && obs.Protocol != "local"
}

// ApplyAll resolves every CVE finding against the observation of the
// same host/port/protocol, loading each distribution package at most
// once. Findings that are not CVEs, or whose service has no eligible
// observation, pass through untouched. On a resolver error the affected
// findings are kept unchanged and the first error is returned (for a -v
// warning; it is never a reason to fail the scan).
func ApplyAll(ctx context.Context, r Resolver, observations []checks.Observation, findings core.Findings) (core.Findings, Stats, error) {
	type location struct {
		host, protocol string
		port           int
	}
	byLoc := map[location]checks.Observation{}
	var packages []string
	seenPkg := map[string]bool{}
	for _, obs := range observations {
		if !Eligible(obs) || !r.Handles(obs) {
			continue
		}
		loc := location{obs.Host, obs.Protocol, obs.Port}
		if _, dup := byLoc[loc]; !dup {
			byLoc[loc] = obs
		}
		if !seenPkg[obs.DistroPackage] {
			seenPkg[obs.DistroPackage] = true
			packages = append(packages, obs.DistroPackage)
		}
	}
	if len(byLoc) == 0 {
		return findings, Stats{}, nil
	}

	var firstErr error
	if p, ok := r.(Prefetcher); ok {
		firstErr = p.Prefetch(ctx, packages)
	}

	groups := map[location]core.Findings{}
	var order []location
	for _, f := range findings {
		loc := location{f.Host, f.Protocol, f.Port}
		if _, ok := byLoc[loc]; !ok || cveID(f) == "" {
			continue
		}
		if _, ok := groups[loc]; !ok {
			order = append(order, loc)
		}
		groups[loc] = append(groups[loc], f)
	}

	var total Stats
	dropped := map[*core.Finding]bool{}
	for _, loc := range order {
		kept, st, err := Apply(ctx, r, byLoc[loc], groups[loc])
		if err != nil && firstErr == nil {
			firstErr = err
		}
		total.add(st)
		keep := make(map[*core.Finding]bool, len(kept))
		for _, f := range kept {
			keep[f] = true
		}
		for _, f := range groups[loc] {
			if !keep[f] {
				dropped[f] = true
			}
		}
	}
	// Input order is preserved: Apply edits findings in place.
	out := make(core.Findings, 0, len(findings))
	for _, f := range findings {
		if !dropped[f] {
			out = append(out, f)
		}
	}
	return out, total, firstErr
}

// Apply resolves the CVE findings of one observation: a confirmed CVE
// loses its "unproven" flag and cites the tracker; a fixed or
// not-affected one is dropped; one the distribution rates minor is
// capped at low; anything else is kept unchanged.
func Apply(ctx context.Context, r Resolver, obs checks.Observation, findings core.Findings) (core.Findings, Stats, error) {
	var st Stats
	if !Eligible(obs) || !r.Handles(obs) {
		return findings, st, nil
	}
	var cves []string
	for _, f := range findings {
		if id := cveID(f); id != "" {
			cves = append(cves, id)
		}
	}
	if len(cves) == 0 {
		return findings, st, nil
	}
	verdicts, err := r.Verdicts(ctx, obs, cves)

	out := make(core.Findings, 0, len(findings))
	for _, f := range findings {
		id := cveID(f)
		if id == "" {
			out = append(out, f)
			continue
		}
		v := verdicts[id]
		switch v.State {
		case StateFixed:
			st.Fixed++
			continue
		case StateNotAffected:
			st.NotAffected++
			continue
		case StateVulnerable:
			st.Confirmed++
			f.VersionUnconfirmed = false
			if obs.Distro != "" {
				f.Evidence = removeNote(f.Evidence, checks.BackportNote(obs.Distro))
			}
			if v.Minor {
				st.Minor++
				if f.Severity.Rank() < core.SeverityLow.Rank() {
					f.Severity = core.SeverityLow
				}
			}
		default:
			st.Unknown++
		}
		if v.Reason != "" {
			f.Evidence = appendNote(f.Evidence, v.Reason)
		}
		out = append(out, f)
	}
	return out, st, err
}

func appendNote(evidence, note string) string {
	if strings.Contains(evidence, note) {
		return evidence
	}
	if evidence == "" {
		return note
	}
	return evidence + " — " + note
}

func removeNote(evidence, note string) string {
	evidence = strings.Replace(evidence, " — "+note, "", 1)
	if evidence == note {
		return ""
	}
	return evidence
}

// cveID returns the finding's CVE id (bundled checks and NVD findings both
// use the CVE id as Type), or "".
func cveID(f *core.Finding) string {
	id := strings.ToUpper(strings.TrimSpace(f.Type))
	if !cvePattern.MatchString(id) {
		return ""
	}
	return id
}

// String renders a verdict for logs.
func (v Verdict) String() string {
	return fmt.Sprintf("%s (%s, fixed %q)", v.State, v.Release, v.FixedVersion)
}
