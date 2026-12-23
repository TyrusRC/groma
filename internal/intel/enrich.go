package intel

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/TyrusRC/groma/internal/core"
)

// Source is the lookup interface Enrich needs; *Client implements it.
type Source interface {
	KEV(ctx context.Context) (map[string]KEVEntry, bool, error)
	EPSS(ctx context.Context, ids []string) (map[string]EPSSScore, error)
}

// Result summarizes an enrichment pass.
type Result struct {
	// KEVComplete / EPSSComplete are true when that source answered for
	// every CVE (from the network or a fresh/stale cache). A CI gate keyed
	// on a source must not treat an incomplete answer as "not exploited".
	KEVComplete  bool
	EPSSComplete bool
	// KEVFetchedAt is when the KEV catalog used was downloaded (zero when none
	// was): offline, a cache of any age counts as complete.
	KEVFetchedAt time.Time
	CVEs         int      // distinct CVE ids looked up
	Warnings     []string // human-readable, one per failed source
}

// kevNoteMarker is how a KEV annotation is recognised, so re-enriching a
// finding (e.g. from a resumed checkpoint) never appends it twice.
const kevNoteMarker = "Listed in CISA KEV"

// Enrich annotates every CVE finding (Type is a CVE id) with EPSS and KEV
// data. It never removes a finding and never changes a severity; a KEV
// finding rated below high gets a remediation note instead, so the
// operator sees why it outranks its CVSS. Failures are fail-open: they are
// returned as warnings and the findings are left as they were.
func Enrich(ctx context.Context, src Source, findings core.Findings) Result {
	var ids []string
	for _, f := range findings {
		if id := cveID(f); id != "" {
			ids = append(ids, id)
		}
	}
	ids = normalizeCVEs(ids)
	res := Result{CVEs: len(ids)}
	if len(ids) == 0 {
		res.KEVComplete, res.EPSSComplete = true, true
		return res
	}

	kev, stale, kevErr := src.KEV(ctx)
	switch {
	case kevErr == nil:
		res.KEVComplete = true
		if stale {
			res.Warnings = append(res.Warnings, "KEV: using stale cached catalog (offline)")
		}
	case kev != nil:
		res.KEVComplete = true
		res.Warnings = append(res.Warnings, fmt.Sprintf("KEV: fetch failed, using stale cached catalog: %v", kevErr))
	default:
		res.Warnings = append(res.Warnings, fmt.Sprintf("KEV: unavailable, findings not KEV-annotated: %v", describe(kevErr)))
	}

	if s, ok := src.(interface{ KEVFetchedAt() time.Time }); ok && res.KEVComplete {
		res.KEVFetchedAt = s.KEVFetchedAt()
	}

	epss, epssErr := src.EPSS(ctx, ids)
	if epssErr == nil {
		res.EPSSComplete = true
	} else {
		res.Warnings = append(res.Warnings, fmt.Sprintf("EPSS: some scores unavailable: %v", describe(epssErr)))
	}

	for _, f := range findings {
		id := cveID(f)
		if id == "" {
			continue
		}
		if s, ok := epss[id]; ok {
			f.EPSS, f.EPSSPercentile = s.EPSS, s.Percentile
		}
		if e, ok := kev[id]; ok {
			f.KEV = true
			f.KEVDueDate = e.DueDate
			if len(e.References) > 0 {
				f.ExploitRefs = append([]string(nil), e.References...)
			}
			annotateKEV(f)
		}
	}
	return res
}

// cveID returns the finding's normalized CVE id, or "" if its Type is not
// a well-formed CVE.
func cveID(f *core.Finding) string {
	id := strings.ToUpper(strings.TrimSpace(f.Type))
	if !strings.HasPrefix(id, "CVE-") || !IsCVE(id) {
		return ""
	}
	return id
}

// annotateKEV appends a KEV note to the remediation of a KEV finding whose
// severity is below high. Severity itself is left alone: it is the CVSS-
// derived rating the rest of the report and the gate are built on.
func annotateKEV(f *core.Finding) {
	if f.Severity.Rank() <= core.SeverityHigh.Rank() || strings.Contains(f.Remediation, kevNoteMarker) {
		return
	}
	note := kevNoteMarker + " (known exploited in the wild)"
	if f.KEVDueDate != "" {
		note += "; due " + f.KEVDueDate
	}
	note += ": prioritise above its " + string(f.Severity) + " severity."
	if f.Remediation == "" {
		f.Remediation = note
	} else {
		f.Remediation += " " + note
	}
}

func describe(err error) string {
	if errors.Is(err, ErrOffline) {
		return "offline mode and no cached data"
	}
	return err.Error()
}
