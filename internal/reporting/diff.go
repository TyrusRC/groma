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

// Change is a finding whose severity differs between two scans.
type Change struct {
	Old, New *core.Finding
}

// Diff is the difference between a baseline scan and a newer one.
type Diff struct {
	New       core.Findings `json:"new"`
	Resolved  core.Findings `json:"resolved"`
	Changed   []Change      `json:"changed,omitempty"`
	Unchanged int           `json:"unchanged"`
}

// findingKey identifies "the same issue at the same place" across scans.
// Banner/evidence text is deliberately excluded so a version bump of the
// same finding does not read as one resolved plus one new.
func findingKey(f *core.Finding) string {
	return fmt.Sprintf("%s|%d|%s|%s", f.Host, f.Port, f.Protocol, f.Type)
}

// Compare diffs two reports: findings only in next are New, only in prev
// are Resolved, present in both with a different severity are Changed.
func Compare(prev, next *Report) *Diff {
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
		switch {
		case !ok:
			d.New = append(d.New, f)
		case o.Severity != f.Severity:
			d.Changed = append(d.Changed, Change{Old: o, New: f})
		default:
			d.Unchanged++
		}
	}
	for _, f := range prev.Findings {
		if !seen[findingKey(f)] {
			d.Resolved = append(d.Resolved, f)
		}
	}
	d.New.SortBySeverity()
	d.Resolved.SortBySeverity()
	sort.SliceStable(d.Changed, func(i, j int) bool {
		return d.Changed[i].New.Severity.Rank() < d.Changed[j].New.Severity.Rank()
	})
	return d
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
			fmt.Fprintf(w, "  [%s] %s  %s\n", severityLabel(f.Severity), loc, f.Title)
		}
	}
	section("NEW", d.New)
	section("RESOLVED", d.Resolved)
	if len(d.Changed) > 0 {
		fmt.Fprintln(w, "\nCHANGED")
		for _, c := range d.Changed {
			fmt.Fprintf(w, "  %s:%d  %s -> %s  %s\n", c.New.Host, c.New.Port, severityLabel(c.Old.Severity), severityLabel(c.New.Severity), c.New.Title)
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
