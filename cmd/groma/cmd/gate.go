package cmd

import (
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/TyrusRC/groma/internal/core"
)

// gateExitCode is returned when --fail-on is triggered, kept distinct
// from 1 (operational error) so CI can tell a vulnerable-but-healthy
// scan apart from a crashed one.
const gateExitCode = 2

// gateError signals that findings met or exceeded a gate threshold
// (--fail-on, --fail-on-kev or --fail-on-epss).
type gateError struct {
	Threshold core.Severity
	Count     int
	// Reason, when set, names a non-severity gate (e.g. "fail-on-kev")
	// and replaces the severity wording in the message.
	Reason string
}

func (e *gateError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("%s: %d finding(s)", e.Reason, e.Count)
	}
	return fmt.Sprintf("fail-on: %d finding(s) at or above severity %q", e.Count, e.Threshold)
}

// ExitCode maps a command error to a process exit code: 0 for success,
// gateExitCode when a --fail-on threshold was met, 1 for any other error.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var ge *gateError
	if errors.As(err, &ge) {
		return gateExitCode
	}
	return 1
}

// evaluateGate reports whether findings should fail the run given the
// --fail-on threshold. An empty value or "none" disables gating.
//
// Unless includeUnproven is set, findings triaged "unproven" (version-
// based matches on distro-packaged hosts, which the distro may have
// already backport-patched) do NOT trip the gate: a CI gate should fail
// on confirmed issues, not on leads that still need --ssh-audit to prove.
func evaluateGate(findings core.Findings, failOn string, includeUnproven bool) (fail bool, count int, err error) {
	v := strings.ToLower(strings.TrimSpace(failOn))
	if v == "" || v == "none" {
		return false, 0, nil
	}
	threshold, err := core.ParseSeverity(v)
	if err != nil {
		return false, 0, fmt.Errorf("invalid --fail-on value: %w", err)
	}
	for _, f := range findings.FilterByMinSeverity(threshold) {
		if !includeUnproven && f.VersionUnconfirmed {
			continue
		}
		count++
	}
	return count > 0, count, nil
}

// intelGate is the exploit-intelligence gate: --fail-on-kev and
// --fail-on-epss. epssThreshold < 0 disables the EPSS check.
type intelGate struct {
	failOnKEV     bool
	epssThreshold float64
}

func (g intelGate) enabled() bool { return g.failOnKEV || g.epssThreshold >= 0 }

// parseEPSSThreshold validates --fail-on-epss. An unset flag returns -1
// (disabled); a set flag must be a probability in [0,1].
func parseEPSSThreshold(set bool, v float64) (float64, error) {
	if !set {
		return -1, nil
	}
	if math.IsNaN(v) || v < 0 || v > 1 {
		return -1, fmt.Errorf("invalid --fail-on-epss %v: want a probability between 0 and 1", v)
	}
	return v, nil
}

// evaluateIntelGate counts findings that trip the intel gate: any
// CISA-KEV-listed finding (--fail-on-kev) or any finding whose EPSS is at
// or above the threshold (--fail-on-epss). As with --fail-on, unproven
// version-based findings are excluded unless includeUnproven is set.
func evaluateIntelGate(findings core.Findings, g intelGate, includeUnproven bool) (fail bool, count int, reason string) {
	if !g.enabled() {
		return false, 0, ""
	}
	var kevHits, epssHits int
	for _, f := range findings {
		if !includeUnproven && f.VersionUnconfirmed {
			continue
		}
		kevHit := g.failOnKEV && f.KEV
		epssHit := g.epssThreshold >= 0 && f.EPSS > 0 && f.EPSS >= g.epssThreshold
		if kevHit {
			kevHits++
		}
		if epssHit {
			epssHits++
		}
		if kevHit || epssHit {
			count++
		}
	}
	var reasons []string
	if kevHits > 0 {
		reasons = append(reasons, "fail-on-kev")
	}
	if epssHits > 0 {
		reasons = append(reasons, fmt.Sprintf("fail-on-epss %.2f", g.epssThreshold))
	}
	return count > 0, count, strings.Join(reasons, ", ")
}
