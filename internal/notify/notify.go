// Package notify posts a compact scan summary to webhooks. It is best-effort
// by design: callers warn on failure and never let it change a scan's result.
package notify

import (
	"fmt"
	"strings"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/reporting"
)

const (
	// TopFindings is how many findings a summary lists.
	TopFindings = 10

	// OnNewHigh, OnNew and OnAlways are the --notify-on modes.
	OnNewHigh = "new-high"
	OnNew     = "new"
	OnAlways  = "always"
)

// Counts are per-severity totals.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Total    int `json:"total"`
	KEV      int `json:"kev"`
}

// Top is one listed finding.
type Top struct {
	Severity string  `json:"severity"`
	KEV      bool    `json:"kev,omitempty"`
	EPSS     float64 `json:"epss,omitempty"`
	Host     string  `json:"host"`
	Port     int     `json:"port,omitempty"`
	Protocol string  `json:"protocol,omitempty"`
	Title    string  `json:"title"`
	New      bool    `json:"new,omitempty"`
}

// Summary is the webhook payload (generic format).
type Summary struct {
	Tool       string   `json:"tool"`
	ScanID     string   `json:"scan_id,omitempty"`
	Targets    []string `json:"targets"`
	Incomplete bool     `json:"incomplete"`
	Counts     Counts   `json:"counts"`
	// HasBaseline is false for a first scan (or with history disabled); then
	// every finding counts as new.
	HasBaseline bool  `json:"has_baseline"`
	New         int   `json:"new"`
	NewHighPlus int   `json:"new_high_or_critical"`
	NewKEV      int   `json:"new_kev"`
	Resolved    int   `json:"resolved"`
	Top         []Top `json:"top_findings"`
}

// BuildSummary summarises findings against an optional diff to the previous
// scan (nil = no baseline, everything is new).
func BuildSummary(scanID string, targets []string, incomplete bool, findings core.Findings, d *reporting.Diff) Summary {
	sorted := append(core.Findings{}, findings...)
	sorted.SortByPriority()
	s := Summary{Tool: "groma", ScanID: scanID, Targets: targets, Incomplete: incomplete, HasBaseline: d != nil}
	for _, f := range sorted {
		s.Counts.Total++
		if f.KEV {
			s.Counts.KEV++
		}
		switch f.Severity {
		case core.SeverityCritical:
			s.Counts.Critical++
		case core.SeverityHigh:
			s.Counts.High++
		case core.SeverityMedium:
			s.Counts.Medium++
		case core.SeverityLow:
			s.Counts.Low++
		default:
			s.Counts.Info++
		}
	}

	newSet := map[*core.Finding]bool{}
	candidates := sorted // no baseline: everything is new
	if d != nil {
		candidates = d.GateCandidates()
		s.New, s.Resolved = len(d.New), len(d.Resolved)
		for _, f := range d.New {
			newSet[f] = true
		}
	} else {
		s.New = len(sorted)
		for _, f := range sorted {
			newSet[f] = true
		}
	}
	for _, f := range candidates {
		if f.KEV {
			s.NewKEV++
		}
		if f.Severity.Rank() <= core.SeverityHigh.Rank() {
			s.NewHighPlus++
		}
	}

	for _, f := range sorted {
		if len(s.Top) >= TopFindings {
			break
		}
		s.Top = append(s.Top, Top{
			Severity: f.Severity.String(), KEV: f.KEV, EPSS: f.EPSS,
			Host: f.Host, Port: f.Port, Protocol: f.Protocol,
			Title: truncate(oneLine(f.Title, f.Type), 200), New: newSet[f],
		})
	}
	if s.Top == nil {
		s.Top = []Top{}
	}
	return s
}

// ShouldNotify applies a --notify-on mode. new-high: a new high/critical or
// newly-KEV finding; new: any new finding or newly-KEV; always: every scan.
func ShouldNotify(mode string, s Summary) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case OnNewHigh, "":
		return s.NewHighPlus > 0 || s.NewKEV > 0, nil
	case OnNew:
		return s.New > 0 || s.NewKEV > 0, nil
	case OnAlways:
		return true, nil
	}
	return false, fmt.Errorf("invalid --notify-on %q (want new-high, new or always)", mode)
}

// oneLine collapses control characters so a hostile banner-derived title
// cannot inject lines or markup separators into a chat message.
func oneLine(title, fallback string) string {
	if title == "" {
		title = fallback
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, title)
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

// SlackText renders the summary as Slack mrkdwn text.
func (s Summary) SlackText() string {
	var b strings.Builder
	state := ""
	if s.Incomplete {
		state = " (INCOMPLETE scan)"
	}
	fmt.Fprintf(&b, "*groma scan*%s: %d finding(s) - %d critical, %d high, %d medium, %d low, %d KEV\n",
		state, s.Counts.Total, s.Counts.Critical, s.Counts.High, s.Counts.Medium, s.Counts.Low, s.Counts.KEV)
	if s.HasBaseline {
		fmt.Fprintf(&b, "vs previous scan: %d new (%d high/critical, %d KEV), %d resolved\n", s.New, s.NewHighPlus, s.NewKEV, s.Resolved)
	} else {
		fmt.Fprintf(&b, "no previous scan to compare against: all %d finding(s) are new\n", s.New)
	}
	for _, t := range s.Top {
		loc := t.Host
		if t.Port > 0 {
			loc = fmt.Sprintf("%s:%d/%s", t.Host, t.Port, t.Protocol)
		}
		kev := ""
		if t.KEV {
			kev = " KEV"
		}
		fmt.Fprintf(&b, "- [%s%s] %s: %s\n", t.Severity, kev, slackEscape(loc), slackEscape(t.Title))
	}
	if s.ScanID != "" {
		fmt.Fprintf(&b, "scan id: %s", s.ScanID)
	}
	return strings.TrimRight(b.String(), "\n")
}

// slackEscape neutralises Slack control sequences (links, mentions).
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}
