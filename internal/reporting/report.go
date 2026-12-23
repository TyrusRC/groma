// Package reporting renders a completed scan as JSON, human-readable
// text, or SARIF (for CI code-scanning integration).
package reporting

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TyrusRC/groma/internal/core"
)

const (
	// reportVersion is the JSON report format's version (docs/report-schema.md):
	// the minor number grows when fields are added.
	reportVersion = "1.1.0"
	toolName      = "groma"
)

// Summary is the per-severity finding count.
type Summary struct {
	TotalFindings int `json:"total_findings"`
	Critical      int `json:"critical"`
	High          int `json:"high"`
	Medium        int `json:"medium"`
	Low           int `json:"low"`
	Info          int `json:"info"`
}

// Report is the top-level scan result.
type Report struct {
	Version     string        `json:"version"`
	Tool        string        `json:"tool"`
	GeneratedAt time.Time     `json:"generated_at"`
	Targets     []string      `json:"targets"`
	DurationMS  int64         `json:"duration_ms"`
	Findings    core.Findings `json:"findings"`
	Summary     Summary       `json:"summary"`

	// KEVChecked records that every CVE finding was checked against the
	// CISA KEV catalog. diff uses it to tell "newly added to KEV" apart
	// from "the baseline was never checked". False in reports from older
	// groma versions or scans run with --intel=false.
	KEVChecked bool `json:"kev_checked,omitempty"`
	// KEVFetchedAt is when the KEV catalog used was downloaded. Offline, a
	// cached one of any age is used, so check this before trusting an absent
	// kev flag. Nil when no catalog was needed or available.
	KEVFetchedAt *time.Time `json:"kev_fetched_at,omitempty"`

	// Incomplete is true when any part of the scan did not finish, for any
	// reason: absence of a finding then proves nothing for the hosts marked
	// incomplete. Always present, so a consumer can tell false from unknown.
	Incomplete bool `json:"incomplete"`

	// Hosts is every target host after expansion and exclusion, with what
	// the port sweep found. Empty in reports rebuilt from the history.
	Hosts []HostResult `json:"hosts,omitempty"`

	// Excluded is the --exclude list the scan ran with.
	Excluded []string `json:"excluded,omitempty"`

	// CheckSet identifies the checks the scan matched against.
	CheckSet *CheckSetInfo `json:"check_set,omitempty"`

	// CoverageGaps lists every check or probe that could not complete (a
	// known-open port that stopped answering, a credential check whose
	// connection failed, an inspection that never got a handshake). A scan
	// with gaps is incomplete: absence of a finding there proves nothing.
	// Omitted when empty, so complete reports are unchanged.
	CoverageGaps []CoverageGap `json:"coverage_gaps,omitempty"`

	// ToolVersion is the groma build version.
	ToolVersion string `json:"tool_version,omitempty"`

	// Color enables ANSI color in WriteText. The caller sets it only when
	// the destination is an interactive terminal (never a file or a pipe),
	// so colour codes never leak into redirected output. Not serialized.
	Color bool `json:"-"`
}

// CheckSetInfo identifies a loaded check set.
type CheckSetInfo struct {
	// Version is the installed check bundle's version, or the groma version
	// when only the checks built into it were loaded.
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Checks  int    `json:"checks"`
}

// Host states.
const (
	HostUp         = "up"          // answered at least one probe
	HostNoResponse = "no-response" // scanned, but nothing answered
	HostNotScanned = "not-scanned" // name not resolved, or skipped by --ping
)

// HostResult is one target host's scan status.
type HostResult struct {
	Host       string `json:"host"`
	Address    string `json:"address,omitempty"` // the address scanned
	State      string `json:"state"`
	Incomplete bool   `json:"incomplete"`
	// Ports counts the TCP ports swept, by result.
	Ports PortCounts `json:"tcp_ports"`
	OS    *HostOS    `json:"os,omitempty"`
}

// PortCounts tallies a host's swept TCP ports.
type PortCounts struct {
	Open     int `json:"open"`
	Closed   int `json:"closed"`   // refused
	Filtered int `json:"filtered"` // no answer
	Rejected int `json:"rejected"` // a firewall answered with an ICMP unreachable
	// Unchecked ports have no result: not reached, or a local or path error.
	Unchecked int `json:"unchecked"`
}

// HostOS is the best-effort OS guess of the os-detected finding.
type HostOS struct {
	Name       string `json:"name"`
	Confidence int    `json:"confidence"` // 0-100
}

// CoverageGap is one check or probe that could not complete.
type CoverageGap struct {
	Host     string `json:"host"`
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Service  string `json:"service,omitempty"`
	// Module names the check: default-credentials, service-probe,
	// tls-inspection, ssh-inspection, smb-negotiate, port-sweep,
	// probe-budget, host-discovery, host-reachability, interrupted,
	// nvd, snmp-device-identification, ssh-audit, winrm-audit or compliance.
	Module string `json:"module"`
	Reason string `json:"reason"`
	// Attempts is how many connection attempts were made, when known.
	Attempts int `json:"attempts,omitempty"`
}

// String renders the gap on one line, e.g.
// "default-credentials ssh/4445 FAILED after 3 attempts (timeout)".
func (g CoverageGap) String() string {
	target := ""
	switch {
	case g.Port > 0 && g.Service != "":
		target = fmt.Sprintf(" %s/%d", g.Service, g.Port)
	case g.Port > 0:
		proto := g.Protocol
		if proto == "" {
			proto = "tcp"
		}
		target = fmt.Sprintf(" %d/%s", g.Port, proto)
	}
	tries := ""
	if g.Attempts > 1 {
		tries = fmt.Sprintf(" after %d attempts", g.Attempts)
	}
	return fmt.Sprintf("%s%s FAILED%s (%s)", g.Module, target, tries, g.Reason)
}

// NewReport builds a Report from a scan's findings in remediation order:
// known-exploited (KEV) first, then worst severity, then highest EPSS.
func NewReport(targets []string, findings core.Findings, duration time.Duration) *Report {
	if findings == nil {
		findings = core.Findings{} // "findings": [], never null
	}
	findings.SortByPriority()
	return &Report{
		Version:     reportVersion,
		Tool:        toolName,
		GeneratedAt: time.Now(),
		Targets:     targets,
		DurationMS:  duration.Milliseconds(),
		Findings:    findings,
		Summary:     summarize(findings),
	}
}

func summarize(findings core.Findings) Summary {
	s := Summary{TotalFindings: len(findings)}
	for _, f := range findings {
		switch f.Severity {
		case core.SeverityCritical:
			s.Critical++
		case core.SeverityHigh:
			s.High++
		case core.SeverityMedium:
			s.Medium++
		case core.SeverityLow:
			s.Low++
		default:
			s.Info++
		}
	}
	return s
}

// WriteJSON writes the report as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText writes the report as human-readable text, grouped by host.
// Hosts are ordered worst-severity-first so the host that needs attention
// is at the top; within each host the open ports are collapsed onto one
// line and only real findings (anything that isn't a bare open port) are
// expanded, so a genuine critical is never buried under port-open noise.
func (r *Report) WriteText(w io.Writer) error {
	c := palette(r.Color)

	fmt.Fprintf(w, "%sgroma scan%s · %d target(s) · %s · %s\n",
		c.bold, c.reset, len(r.Targets), formatDuration(r.DurationMS), r.GeneratedAt.Format(time.RFC3339))
	fmt.Fprintln(w, r.summaryLine(c))
	if len(r.CoverageGaps) > 0 {
		fmt.Fprintf(w, "  %sINCOMPLETE: %d check(s) could not complete%s\n", c.medium, len(r.CoverageGaps), c.reset)
		for _, g := range r.CoverageGaps {
			fmt.Fprintf(w, "  coverage: %s: %s\n", sanitizeInline(g.Host), sanitizeText(g.String()))
		}
	}

	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "\nNo findings.")
		return nil
	}

	for _, g := range r.groupByHost() {
		fmt.Fprintf(w, "\n%s%s%s", c.bold, sanitizeInline(g.host), c.reset)
		if len(g.openPorts) > 0 {
			fmt.Fprintf(w, "  %s%s%s", c.dim, openPortsLine(g.openPorts), c.reset)
		}
		fmt.Fprintln(w)

		for _, f := range g.findings {
			loc := ""
			if f.Protocol == "local" {
				loc = " (credentialed)"
			} else if f.Port > 0 {
				loc = fmt.Sprintf(" (%d/%s)", f.Port, f.Protocol)
			}
			label := severityLabel(f.Severity)
			marker := ""
			if f.KEV {
				marker = c.critical + "KEV" + c.reset + " "
			}
			fmt.Fprintf(w, "  %s[%s]%s %s%s%s\n", c.sev(f.Severity), label, c.reset, marker, sanitizeInline(f.Title), loc)
			if f.Product != "" {
				fmt.Fprintf(w, "      %s %s\n", sanitizeInline(f.Product), sanitizeInline(f.Version))
			}
			if f.Description != "" {
				fmt.Fprintf(w, "      %s\n", sanitizeText(f.Description))
			}
			if f.Evidence != "" {
				fmt.Fprintf(w, "      evidence: %s\n", sanitizeText(f.Evidence))
			}
			meta := []string{}
			if f.VersionUnconfirmed {
				meta = append(meta, "unconfirmed (version-based)")
			}
			if len(f.CWE) > 0 {
				meta = append(meta, sanitizeInline(strings.Join(f.CWE, ", ")))
			}
			if label := cvssLabel(f); label != "" {
				meta = append(meta, label)
			}
			if f.KEV {
				kev := "CISA KEV"
				if f.KEVDueDate != "" {
					kev += " due " + sanitizeInline(f.KEVDueDate)
				}
				meta = append(meta, kev)
			}
			if f.EPSS > 0 {
				meta = append(meta, "EPSS "+formatEPSS(f.EPSS)+percentileSuffix(f.EPSSPercentile))
			}
			if f.Triage != "" {
				meta = append(meta, fmt.Sprintf("triage %s %.2f", sanitizeInline(f.Triage), f.Confidence))
			}
			if len(meta) > 0 {
				fmt.Fprintf(w, "      %s\n", strings.Join(meta, "  ·  "))
			}
			if f.Remediation != "" {
				fmt.Fprintf(w, "      fix: %s\n", sanitizeText(f.Remediation))
			}
		}
	}
	return nil
}

// hostGroup collects one host's findings, splitting bare open-port
// observations from real findings.
type hostGroup struct {
	host      string
	hasKEV    bool
	worst     int
	openPorts []*core.Finding
	findings  []*core.Finding
}

// groupByHost buckets findings by host and orders the hosts worst-first —
// a host with a known-exploited (KEV) finding before any other, then by
// worst severity, ties broken by host string for stable output.
// r.Findings is already priority-sorted by NewReport, so each bucket
// stays in that order.
func (r *Report) groupByHost() []*hostGroup {
	groups := map[string]*hostGroup{}
	var order []*hostGroup
	for _, f := range r.Findings {
		g := groups[f.Host]
		if g == nil {
			g = &hostGroup{host: f.Host, worst: f.Severity.Rank()}
			groups[f.Host] = g
			order = append(order, g)
		}
		if f.Severity.Rank() < g.worst {
			g.worst = f.Severity.Rank()
		}
		if f.KEV {
			g.hasKEV = true
		}
		if f.Type == "open_port" {
			g.openPorts = append(g.openPorts, f)
		} else {
			g.findings = append(g.findings, f)
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		if order[i].hasKEV != order[j].hasKEV {
			return order[i].hasKEV
		}
		if order[i].worst != order[j].worst {
			return order[i].worst < order[j].worst
		}
		return order[i].host < order[j].host
	})
	return order
}

// summaryLine renders the per-severity counts on one colored line,
// omitting the zero buckets so the important ones stand out.
func (r *Report) summaryLine(c colors) string {
	parts := []string{}
	add := func(n int, label string, col string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%s%d %s%s", col, n, label, c.reset))
		}
	}
	add(r.Summary.Critical, "critical", c.critical)
	add(r.Summary.High, "high", c.high)
	add(r.Summary.Medium, "medium", c.medium)
	add(r.Summary.Low, "low", c.low)
	add(r.Summary.Info, "info", c.info)
	if len(parts) == 0 {
		return "  no findings"
	}
	return "  " + strings.Join(parts, "   ")
}

// openPortsLine renders a host's open ports compactly on one line.
func openPortsLine(ports []*core.Finding) string {
	sort.SliceStable(ports, func(i, j int) bool { return ports[i].Port < ports[j].Port })
	items := make([]string, 0, len(ports))
	for _, f := range ports {
		s := fmt.Sprintf("%d/%s", f.Port, f.Protocol)
		switch {
		case f.Product != "":
			s += " " + strings.TrimSpace(f.Product+" "+f.Version)
		case f.Service != "":
			s += " " + f.Service
		}
		items = append(items, s)
	}
	return fmt.Sprintf("%d open: %s", len(ports), strings.Join(items, ", "))
}

// formatEPSS renders an EPSS probability concisely: two decimals, or four
// for the long tail of tiny scores that would otherwise all print "0.00".
func formatEPSS(v float64) string {
	if v > 0 && v < 0.01 {
		return strconv.FormatFloat(v, 'f', 4, 64)
	}
	return strconv.FormatFloat(v, 'f', 2, 64)
}

// percentileSuffix renders an EPSS percentile as " (p97)", or "" if unset.
func percentileSuffix(p float64) string {
	if p <= 0 {
		return ""
	}
	return fmt.Sprintf(" (p%d)", int(p*100+1e-9)) // epsilon: 0.29*100 is 28.999…
}

func formatDuration(ms int64) string {
	return (time.Duration(ms) * time.Millisecond).Round(time.Millisecond).String()
}

func severityLabel(s core.Severity) string {
	switch s {
	case core.SeverityCritical:
		return "CRITICAL"
	case core.SeverityHigh:
		return "HIGH"
	case core.SeverityMedium:
		return "MEDIUM"
	case core.SeverityLow:
		return "LOW"
	default:
		return "INFO"
	}
}

// colors holds the ANSI escape codes WriteText uses. When color is
// disabled every field is the empty string, so the same rendering code
// produces clean plain text — no escape codes leak into a file or pipe.
type colors struct {
	bold, dim, reset                  string
	critical, high, medium, low, info string
}

func (c colors) sev(s core.Severity) string {
	switch s {
	case core.SeverityCritical:
		return c.critical
	case core.SeverityHigh:
		return c.high
	case core.SeverityMedium:
		return c.medium
	case core.SeverityLow:
		return c.low
	case core.SeverityInfo:
		return c.info
	default:
		return c.dim
	}
}

func palette(enabled bool) colors {
	if !enabled {
		return colors{}
	}
	return colors{
		bold:     "\x1b[1m",
		dim:      "\x1b[90m",
		reset:    "\x1b[0m",
		critical: "\x1b[1;91m", // bold red
		high:     "\x1b[91m",   // red
		medium:   "\x1b[93m",   // yellow
		low:      "\x1b[94m",   // blue
		info:     "\x1b[90m",   // grey
	}
}

// sanitizeInline replaces every control character (C0, DEL, C1) with a
// space. Scanned hosts control banners, titles and evidence, and an
// embedded ESC sequence or newline could rewrite the operator's terminal or
// forge extra report lines.
func sanitizeInline(s string) string {
	return strings.Map(func(r rune) rune {
		if isControl(r) {
			return ' '
		}
		return r
	}, s)
}

// sanitizeText is sanitizeInline for multi-line fields: it keeps \n and \t
// and drops every other control character.
func sanitizeText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if isControl(r) {
			return -1
		}
		return r
	}, s)
}

func isControl(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f)
}
