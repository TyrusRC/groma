package reporting

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/TyrusRC/groma/internal/core"
)

// ReadJSON loads a report previously written by WriteJSON.
func ReadJSON(r io.Reader) (*Report, error) {
	var rep Report
	if err := json.NewDecoder(r).Decode(&rep); err != nil {
		return nil, fmt.Errorf("decoding report: %w", err)
	}
	if rep.Tool != toolName {
		return nil, fmt.Errorf("not a groma JSON report (tool=%q)", rep.Tool)
	}
	return &rep, nil
}

// Change is a finding present in both scans whose severity changed, or
// that has since been listed in the CISA KEV catalog.
type Change struct {
	Old, New *core.Finding
	// NewlyKEV marks a finding that was not KEV-listed in the baseline and
	// is now: exploitation in the wild was confirmed since the last scan.
	NewlyKEV bool `json:"newly_kev,omitempty"`
	// Escalated marks a finding whose severity rose since the baseline
	// (e.g. Medium -> Critical). It is treated as new by --fail-on-new and
	// the new-high webhook trigger: a worse risk is a new risk.
	Escalated bool `json:"escalated,omitempty"`
}

// Diff is the difference between a baseline scan and a newer one.
type Diff struct {
	New       core.Findings `json:"new"`
	Resolved  core.Findings `json:"resolved"`
	Changed   []Change      `json:"changed,omitempty"`
	Unchanged int           `json:"unchanged"`
}

// findingKey identifies "the same issue at the same place" across scans.
// It must match core's Dedup key: banner/evidence text is excluded so a
// version bump of a network finding does not read as one resolved plus one
// new, but local (credentialed-audit) findings have no port, so Product and
// Version are part of the key — otherwise two installed packages sharing a
// finding type would collapse and one would be silently dropped.
func findingKey(f *core.Finding) string {
	key := fmt.Sprintf("%s|%d|%s|%s", f.Host, f.Port, f.Protocol, f.Type)
	if f.Protocol == "local" {
		key += "|" + f.Product + "|" + f.Version
	}
	return key
}

// Compare diffs two reports: findings only in next are New, only in prev
// are Resolved, present in both with a different severity — or newly
// listed in CISA KEV — are Changed. Newly-KEV is only reported when both
// reports were KEV-checked; otherwise every KEV finding in the first
// intel-enabled scan would read as a change.
func Compare(prev, next *Report) *Diff {
	kevComparable := prev.KEVChecked && next.KEVChecked
	old := make(map[string]*core.Finding, len(prev.Findings))
	for _, f := range prev.Findings {
		old[findingKey(f)] = f
	}
	d := &Diff{}
	seen := make(map[string]bool, len(next.Findings))
	for _, f := range next.Findings {
		k := findingKey(f)
		seen[k] = true
		o, ok := old[k]
		if !ok {
			d.New = append(d.New, f)
			continue
		}
		newlyKEV := kevComparable && f.KEV && !o.KEV
		escalated := f.Severity.Rank() < o.Severity.Rank()
		switch {
		case o.Severity != f.Severity || newlyKEV:
			d.Changed = append(d.Changed, Change{Old: o, New: f, NewlyKEV: newlyKEV, Escalated: escalated})
		default:
			d.Unchanged++
		}
	}
	for _, f := range prev.Findings {
		if !seen[findingKey(f)] {
			d.Resolved = append(d.Resolved, f)
		}
	}
	d.New.SortByPriority()
	d.Resolved.SortByPriority()
	sort.SliceStable(d.Changed, func(i, j int) bool {
		a, b := d.Changed[i], d.Changed[j]
		if a.NewlyKEV != b.NewlyKEV {
			return a.NewlyKEV
		}
		return a.New.Severity.Rank() < b.New.Severity.Rank()
	})
	return d
}

// GateCandidates returns the findings --fail-on-new and the webhook triggers
// should consider: every new finding plus every finding newly listed in
// CISA KEV or whose severity escalated since the baseline.
func (d *Diff) GateCandidates() core.Findings {
	out := append(core.Findings{}, d.New...)
	for _, c := range d.Changed {
		if c.NewlyKEV || c.Escalated {
			out = append(out, c.New)
		}
	}
	return out
}

// WriteText prints the diff, new findings first.
func (d *Diff) WriteText(w io.Writer) error {
	fmt.Fprintf(w, "diff: %d new, %d resolved, %d changed, %d unchanged\n", len(d.New), len(d.Resolved), len(d.Changed), d.Unchanged)
	section := func(title string, fs core.Findings) {
		if len(fs) == 0 {
			return
		}
		fmt.Fprintf(w, "\n%s\n", title)
		for _, f := range fs {
			loc := f.Host
			if f.Port > 0 {
				loc = fmt.Sprintf("%s:%d/%s", f.Host, f.Port, f.Protocol)
			}
			kev := ""
			if f.KEV {
				kev = "KEV "
			}
			fmt.Fprintf(w, "  [%s] %s%s  %s\n", severityLabel(f.Severity), kev, sanitizeInline(loc), sanitizeInline(f.Title))
		}
	}
	section("NEW", d.New)
	section("RESOLVED", d.Resolved)
	if len(d.Changed) > 0 {
		fmt.Fprintln(w, "\nCHANGED")
		for _, c := range d.Changed {
			kev := ""
			if c.NewlyKEV {
				kev = "  [now in CISA KEV]"
			}
			if c.Escalated {
				kev += "  [escalated]"
			}
			fmt.Fprintf(w, "  %s:%d  %s -> %s  %s%s\n", sanitizeInline(c.New.Host), c.New.Port, severityLabel(c.Old.Severity), severityLabel(c.New.Severity), sanitizeInline(c.New.Title), kev)
		}
	}
	return nil
}

// WriteJSON prints the diff as indented JSON.
func (d *Diff) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}
