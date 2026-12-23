package cmd

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/TyrusRC/groma/internal/core"
)

// gateExitCode is returned when --fail-on is triggered, kept distinct
// from 1 (operational error) so CI can tell a vulnerable-but-healthy
// scan apart from a crashed one.
const gateExitCode = 2

// gateError signals that findings met or exceeded a gate threshold.
type gateError struct {
	Threshold core.Severity
	Count     int
	// Reason, when set, names the criteria that tripped (e.g. "fail-on
	// high,kev") and replaces the severity wording in the message.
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

// failPolicy is the parsed --fail-on expression: the scan exits
// gateExitCode when any counted finding meets ANY of the criteria.
// Unproven (version-based, possibly backport-patched) findings are not
// counted unless includeUnproven.
type failPolicy struct {
	severity        core.Severity // "" = no severity criterion
	kev             bool
	epss            float64 // < 0 = no EPSS criterion
	includeUnproven bool
}

// noFailPolicy is the disabled gate.
var noFailPolicy = failPolicy{epss: -1}

// enabled reports whether any criterion is set (includeUnproven alone
// gates nothing).
func (p failPolicy) enabled() bool {
	return p.severity != "" || p.kev || p.epss >= 0
}

// needsIntel reports whether a criterion depends on KEV/EPSS data.
func (p failPolicy) needsIntel() bool { return p.kev || p.epss >= 0 }

// isBareSeverity reports whether the policy is exactly the historical
// `--fail-on <severity>` gate (no intel criteria), whose error message is
// kept byte-for-byte.
func (p failPolicy) isBareSeverity() bool {
	return p.severity != "" && !p.needsIntel()
}

// String renders the effective expression in canonical token order.
func (p failPolicy) String() string {
	if !p.enabled() {
		return "none"
	}
	var t []string
	if p.severity != "" {
		t = append(t, string(p.severity))
	}
	if p.kev {
		t = append(t, "kev")
	}
	if p.epss >= 0 {
		t = append(t, "epss>="+strconv.FormatFloat(p.epss, 'f', -1, 64))
	}
	if p.includeUnproven {
		t = append(t, "unproven")
	}
	return strings.Join(t, ",")
}

// parseFailOn parses a --fail-on expression: comma-separated tokens
//
//	low|medium|high|critical (also info)  severity at or above
//	kev                                    listed in CISA KEV
//	epss>=0.5 (or epss>0.5)                EPSS probability at or above
//	unproven                               also count version-unconfirmed findings
//
// "" and "none" disable the gate. A bare severity word behaves exactly as
// before.
func parseFailOn(expr string) (failPolicy, error) {
	p := noFailPolicy
	v := strings.ToLower(strings.TrimSpace(expr))
	if v == "" || v == "none" {
		return p, nil
	}
	seen := map[string]bool{}
	for _, raw := range strings.Split(v, ",") {
		tok := strings.TrimSpace(raw)
		switch {
		case tok == "":
			return noFailPolicy, fmt.Errorf("invalid --fail-on %q: empty token", expr)
		case tok == "none":
			return noFailPolicy, fmt.Errorf("invalid --fail-on %q: \"none\" cannot be combined with other tokens", expr)
		case tok == "kev":
			p.kev = true
		case tok == "unproven":
			p.includeUnproven = true
		case strings.HasPrefix(tok, "epss"):
			if seen["epss"] {
				return noFailPolicy, fmt.Errorf("invalid --fail-on %q: more than one epss threshold", expr)
			}
			seen["epss"] = true
			th, err := parseEPSSToken(tok)
			if err != nil {
				return noFailPolicy, fmt.Errorf("invalid --fail-on %q: %w", expr, err)
			}
			p.epss = th
		default:
			sev, err := core.ParseSeverity(tok)
			if err != nil {
				return noFailPolicy, fmt.Errorf("invalid --fail-on value: %w (want low, medium, high, critical, kev, epss>=<0-1> or unproven, comma-separated)", err)
			}
			if p.severity != "" && p.severity != sev {
				return noFailPolicy, fmt.Errorf("invalid --fail-on %q: more than one severity (the gate is \"at or above\" one level)", expr)
			}
			p.severity = sev
		}
	}
	return p, nil
}

// parseEPSSToken parses "epss>=0.5" or "epss>0.5" (both mean "at or above":
// EPSS is published with limited precision, so the distinction would only
// surprise). The value must be a probability in [0,1].
func parseEPSSToken(tok string) (float64, error) {
	rest := strings.TrimPrefix(tok, "epss")
	switch {
	case strings.HasPrefix(rest, ">="):
		rest = rest[2:]
	case strings.HasPrefix(rest, ">"):
		rest = rest[1:]
	default:
		return -1, fmt.Errorf("epss needs a threshold, e.g. epss>=0.5")
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(rest), 64)
	if err != nil {
		return -1, fmt.Errorf("epss threshold %q is not a number", rest)
	}
	return parseEPSSThreshold(true, v)
}

// parseEPSSThreshold validates an EPSS threshold. An unset value returns
// -1 (disabled); a set one must be a probability in [0,1].
func parseEPSSThreshold(set bool, v float64) (float64, error) {
	if !set {
		return -1, nil
	}
	if math.IsNaN(v) || v < 0 || v > 1 {
		return -1, fmt.Errorf("invalid EPSS threshold %v: want a probability between 0 and 1", v)
	}
	return v, nil
}

// mergeLegacyFailFlags folds the hidden --fail-on-kev, --fail-on-epss and
// --fail-on-unproven flags into p, so both spellings share one evaluator.
// A threshold given both ways must agree.
func mergeLegacyFailFlags(p failPolicy, kev, epssSet bool, epss float64, unproven bool) (failPolicy, error) {
	p.kev = p.kev || kev
	p.includeUnproven = p.includeUnproven || unproven
	if epssSet {
		th, err := parseEPSSThreshold(true, epss)
		if err != nil {
			return noFailPolicy, fmt.Errorf("--fail-on-epss: %w", err)
		}
		if p.epss >= 0 && p.epss != th {
			return noFailPolicy, fmt.Errorf("conflicting EPSS thresholds: --fail-on has epss>=%v, --fail-on-epss %v", p.epss, th)
		}
		p.epss = th
	}
	return p, nil
}

// evaluate counts the findings that trip the policy (each finding once,
// whichever criteria it meets) and names the criteria that tripped.
func (p failPolicy) evaluate(findings core.Findings) (fail bool, count int, reason string) {
	if !p.enabled() {
		return false, 0, ""
	}
	var sevHits, kevHits, epssHits int
	for _, f := range findings {
		if !p.includeUnproven && f.VersionUnconfirmed {
			continue
		}
		sevHit := p.severity != "" && f.Severity.Rank() <= p.severity.Rank()
		kevHit := p.kev && f.KEV
		epssHit := p.epss >= 0 && f.EPSS > 0 && f.EPSS >= p.epss
		if sevHit {
			sevHits++
		}
		if kevHit {
			kevHits++
		}
		if epssHit {
			epssHits++
		}
		if sevHit || kevHit || epssHit {
			count++
		}
	}
	if count == 0 {
		return false, 0, ""
	}
	if p.isBareSeverity() {
		return true, count, ""
	}
	var parts []string
	if sevHits > 0 {
		parts = append(parts, fmt.Sprintf("%d at or above %s", sevHits, p.severity))
	}
	if kevHits > 0 {
		parts = append(parts, fmt.Sprintf("%d in CISA KEV", kevHits))
	}
	if epssHits > 0 {
		parts = append(parts, fmt.Sprintf("%d with EPSS >= %v", epssHits, p.epss))
	}
	return true, count, fmt.Sprintf("fail-on %s (%s)", p, strings.Join(parts, "; "))
}

// unprovenOnly counts the findings that would trip the policy but are left out
// because they are unproven.
func (p failPolicy) unprovenOnly(findings core.Findings) int {
	if p.includeUnproven {
		return 0
	}
	_, counted, _ := p.evaluate(findings)
	p.includeUnproven = true
	_, all, _ := p.evaluate(findings)
	return all - counted
}

// evaluateGate is the severity-only gate of `groma diff --fail-on-new` and
// `groma history diff --fail-on-new`: findings at or above failOn. An empty
// value or "none" disables it. It shares the scan gate's evaluator.
//
// Unless includeUnproven is set, findings triaged "unproven" (version-
// based matches on distro-packaged hosts, which the distro may have
// already backport-patched) do NOT trip the gate: a CI gate should fail
// on confirmed issues, not on leads that still need a credentialed audit.
func evaluateGate(findings core.Findings, failOn string, includeUnproven bool) (fail bool, count int, err error) {
	v := strings.ToLower(strings.TrimSpace(failOn))
	if v == "" || v == "none" {
		return false, 0, nil
	}
	threshold, err := core.ParseSeverity(v)
	if err != nil {
		return false, 0, fmt.Errorf("invalid --fail-on value: %w", err)
	}
	p := failPolicy{severity: threshold, epss: -1, includeUnproven: includeUnproven}
	fail, count, _ = p.evaluate(findings)
	return fail, count, nil
}

// intelStatus is what the KEV/EPSS enrichment managed to fetch.
type intelStatus struct {
	kevComplete  bool
	epssComplete bool
}

// gateOutcome applies the policy to a finished scan: a tripped gate is a
// *gateError (exit 2); otherwise the gate fails closed (exit 1) when its
// verdict cannot be trusted: the scan was incomplete, or a KEV/EPSS
// criterion lacked the data to decide. nil means the gate passed (or none
// is set).
func gateOutcome(p failPolicy, findings core.Findings, incomplete bool, st intelStatus) error {
	if !p.enabled() {
		return nil
	}
	if fail, count, reason := p.evaluate(findings); fail {
		return &gateError{Threshold: p.severity, Count: count, Reason: reason}
	}
	// Fail closed: if the scan did not finish, a clean gate result is not
	// trustworthy: an unscanned host could be the one with a critical
	// finding.
	if incomplete {
		return fmt.Errorf("scan incomplete: results may be missing, failing the gate closed (raise --timeout or narrow the scan)")
	}
	// Likewise an intel criterion cannot pass on data never received: "not
	// in KEV" is only meaningful if the catalog was actually consulted.
	if p.kev && !st.kevComplete {
		return fmt.Errorf("--fail-on kev: CISA KEV data unavailable, failing the gate closed (check network access, or warm the cache with `groma update` before an --offline scan)")
	}
	if p.epss >= 0 && !st.epssComplete {
		return fmt.Errorf("--fail-on epss: EPSS data unavailable for some findings, failing the gate closed")
	}
	return nil
}
