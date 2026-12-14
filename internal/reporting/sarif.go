package reporting

import (
	"encoding/json"
	"io"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/TyrusRC/groma/internal/core"
)

const (
	sarifSchema    = "https://json.schemastore.org/sarif-2.1.0.json"
	informationURI = "https://github.com/TyrusRC/groma"

	sarifLevelError   = "error"
	sarifLevelWarning = "warning"
	sarifLevelNote    = "note"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  *sarifText     `json:"fullDescription,omitempty"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Rank       *float64        `json:"rank,omitempty"` // SARIF 0-100 priority; from EPSS when known
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifText struct {
	Text string `json:"text"`
}

// WriteSARIF writes the report as a SARIF 2.1.0 log suitable for GitHub
// code scanning and other SARIF consumers. There is no source file for
// a network finding, so the artifact URI is a synthetic
// "network://host:port" location — SARIF only requires a URI string,
// not a real repository path.
func (r *Report) WriteSARIF(w io.Writer) error {
	ids := sarifRuleIDs(r.Findings)
	ruleIndex := make(map[string]int)
	maxCVSS := make(map[string]float64)
	rules := make([]sarifRule, 0)
	results := make([]sarifResult, 0, len(r.Findings))

	for _, f := range r.Findings {
		id := ids[f.Type]
		if _, ok := ruleIndex[id]; !ok {
			ruleIndex[id] = len(rules)
			rules = append(rules, newSARIFRule(id, f))
		}
		if f.CVSS > maxCVSS[id] {
			maxCVSS[id] = f.CVSS
		}
		results = append(results, newSARIFResult(id, f))
	}
	// GitHub code scanning reads security-severity from the rule, not the
	// result: use the worst CVSS seen for the rule so its alert severity
	// reflects the most severe instance.
	for id, score := range maxCVSS {
		rule := &rules[ruleIndex[id]]
		if rule.Properties == nil {
			rule.Properties = map[string]any{}
		}
		rule.Properties["security-severity"] = strconv.FormatFloat(score, 'f', 1, 64)
	}

	version := r.ToolVersion
	if version == "" {
		version = reportVersion
	}
	doc := sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           toolName,
				Version:        version,
				InformationURI: informationURI,
				Rules:          rules,
			}},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// sarifRuleIDs maps each distinct finding type to a SARIF rule id. ruleID
// is lossy ("open_port" and "Open Port" both slugify to "open-port"), so a
// type whose slug is already taken by a different type gets a numeric
// suffix: one rule id always means exactly one finding type. Types are
// assigned in sorted order so ids are stable across runs.
func sarifRuleIDs(findings core.Findings) map[string]string {
	types := make([]string, 0)
	seenType := make(map[string]bool)
	for _, f := range findings {
		if !seenType[f.Type] {
			seenType[f.Type] = true
			types = append(types, f.Type)
		}
	}
	sort.Strings(types)
	ids := make(map[string]string, len(types))
	taken := make(map[string]bool, len(types))
	for _, t := range types {
		base := ruleID(t)
		id := base
		for n := 2; taken[id]; n++ {
			id = base + "-" + strconv.Itoa(n)
		}
		taken[id] = true
		ids[t] = id
	}
	return ids
}

func newSARIFRule(id string, f *core.Finding) sarifRule {
	rule := sarifRule{
		ID:               id,
		Name:             f.Type,
		ShortDescription: sarifText{Text: f.Title},
	}
	if f.Description != "" {
		rule.FullDescription = &sarifText{Text: f.Description}
	}
	if len(f.References) > 0 {
		rule.HelpURI = f.References[0]
	}
	props := map[string]any{}
	if len(f.CWE) > 0 {
		props["cwe"] = f.CWE
	}
	if len(props) > 0 {
		rule.Properties = props
	}
	return rule
}

func newSARIFResult(id string, f *core.Finding) sarifResult {
	msg := f.Title
	if f.Description != "" {
		msg = f.Description
	}
	props := map[string]any{}
	if f.CVSS > 0 {
		// GitHub code scanning reads security-severity as a string score.
		props["security-severity"] = strconv.FormatFloat(f.CVSS, 'f', 1, 64)
		if version := cvssVersion(f); version != "" {
			props["cvss-version"] = version
		}
	}
	if f.CVSSVector != "" {
		props["cvss-vector"] = f.CVSSVector
	}
	if f.Evidence != "" {
		props["evidence"] = f.Evidence
	}
	if f.Service != "" {
		props["service"] = f.Service
	}
	var rank *float64
	if f.EPSS > 0 {
		props["epss"] = f.EPSS
		props["epss-percentile"] = f.EPSSPercentile
		r := math.Round(f.EPSS*1000) / 10 // 0-100, one decimal
		rank = &r
	}
	if f.KEV {
		props["kev"] = true
		if f.KEVDueDate != "" {
			props["kev-due-date"] = f.KEVDueDate
		}
		if len(f.ExploitRefs) > 0 {
			props["exploit-refs"] = f.ExploitRefs
		}
		props["tags"] = []string{"kev"}
	}
	return sarifResult{
		RuleID:  id,
		Level:   sarifLevel(f.Severity),
		Rank:    rank,
		Message: sarifText{Text: msg},
		Locations: []sarifLocation{{
			PhysicalLocation: sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: networkURI(f)},
			},
		}},
		Properties: props,
	}
}

func networkURI(f *core.Finding) string {
	if f.Port == 0 {
		return "network://" + bracketIPv6(f.Host)
	}
	return "network://" + net.JoinHostPort(f.Host, strconv.Itoa(f.Port))
}

func sarifLevel(s core.Severity) string {
	switch s {
	case core.SeverityCritical, core.SeverityHigh:
		return sarifLevelError
	case core.SeverityMedium:
		return sarifLevelWarning
	default:
		return sarifLevelNote
	}
}

// ruleID derives a stable, SARIF-safe rule identifier from a finding
// type, e.g. "open_port" -> "open-port".
func ruleID(findingType string) string {
	var b strings.Builder
	prevHyphen := false
	for _, r := range strings.ToLower(findingType) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevHyphen = false
		default:
			if !prevHyphen && b.Len() > 0 {
				b.WriteRune('-')
				prevHyphen = true
			}
		}
	}
	out := strings.TrimRight(b.String(), "-")
	if out == "" {
		return "finding"
	}
	return out
}

// bracketIPv6 wraps a bare IPv6 literal in brackets so it is a valid URI host.
func bracketIPv6(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}
