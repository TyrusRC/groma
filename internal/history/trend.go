package history

import "github.com/TyrusRC/groma/internal/reporting"

// TrendPoint is one scan in a trend: its counts plus the change against the
// previous complete scan of the same target set.
type TrendPoint struct {
	ID         string `json:"id"`
	Timestamp  string `json:"timestamp"`
	Incomplete bool   `json:"incomplete,omitempty"`
	Counts     Counts `json:"counts"`
	New        int    `json:"new"`
	Resolved   int    `json:"resolved"`
}

// Trend computes per-scan counts and new/resolved against the previous
// complete scan. es must be one target set, oldest first. The first scan
// (no baseline) reports zero new/resolved.
func Trend(es []*Entry) []TrendPoint {
	points := make([]TrendPoint, 0, len(es))
	var baseline *Entry
	for _, e := range es {
		p := TrendPoint{ID: e.ID, Timestamp: e.Timestamp.Format("2006-01-02 15:04:05"), Incomplete: e.Incomplete, Counts: e.Counts}
		if baseline != nil {
			d := reporting.Compare(baseline.Report(), e.Report())
			p.New, p.Resolved = len(d.New), len(d.Resolved)
		}
		points = append(points, p)
		if !e.Incomplete {
			baseline = e
		}
	}
	return points
}

// Baseline returns the newest complete (or, with allowIncomplete, any) scan
// strictly older than e in es (oldest first), or nil.
func Baseline(es []*Entry, e *Entry, allowIncomplete bool) *Entry {
	idx := -1
	for i, x := range es {
		if x.ID == e.ID {
			idx = i
			break
		}
	}
	for i := idx - 1; i >= 0; i-- {
		if allowIncomplete || !es[i].Incomplete {
			return es[i]
		}
	}
	return nil
}
