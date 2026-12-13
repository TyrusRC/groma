package reporting

import (
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/cvss"
)

const (
	cycloneDXSchema  = "http://cyclonedx.org/schema/bom-1.5.schema.json"
	cycloneDXSpec    = "1.5"
	nvdDetailURL     = "https://nvd.nist.gov/vuln/detail/"
	nvdSourceName    = "NVD"
	bundledSource    = "groma bundled checks"
	hostRefPrefix    = "host:"
	toolSourceNVD    = "nvd"
	stateExploitable = "exploitable"
	stateInTriage    = "in_triage"
)

var (
	cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	cweIDPattern = regexp.MustCompile(`^(?i)CWE-(\d+)$`)
	cvssV2Vector = regexp.MustCompile(`^\(?AV:[LAN]/AC:[HML]/Au:[MSN]/C:[NPC]/I:[NPC]/A:[NPC]`)
)

// InventoryPackage is one installed package or product found by a
// credentialed audit.
type InventoryPackage struct {
	Name    string
	Version string
}

// HostInventory is what a credentialed audit (SSH or WinRM) found installed
// on one host. Ecosystem is a checks.Ecosystem* name or EcosystemWindows;
// Distro is the os-release "<id>:<version>" of an SSH-audited host.
type HostInventory struct {
	Host      string
	Ecosystem string
	Distro    string
	Packages  []InventoryPackage
}

type cdxDocument struct {
	Schema          string             `json:"$schema"`
	BOMFormat       string             `json:"bomFormat"`
	SpecVersion     string             `json:"specVersion"`
	SerialNumber    string             `json:"serialNumber"`
	Version         int                `json:"version"`
	Metadata        cdxMetadata        `json:"metadata"`
	Components      []cdxComponent     `json:"components"`
	Dependencies    []cdxDependency    `json:"dependencies,omitempty"`
	Vulnerabilities []cdxVulnerability `json:"vulnerabilities,omitempty"`
}

type cdxMetadata struct {
	Timestamp string   `json:"timestamp"`
	Tools     cdxTools `json:"tools"`
}

type cdxTools struct {
	Components []cdxComponent `json:"components"`
}

type cdxComponent struct {
	Type       string        `json:"type"`
	BOMRef     string        `json:"bom-ref,omitempty"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type cdxVulnerability struct {
	ID             string        `json:"id"`
	Source         cdxSource     `json:"source"`
	Ratings        []cdxRating   `json:"ratings,omitempty"`
	CWEs           []int         `json:"cwes,omitempty"`
	Description    string        `json:"description,omitempty"`
	Recommendation string        `json:"recommendation,omitempty"`
	Advisories     []cdxAdvisory `json:"advisories,omitempty"`
	Analysis       *cdxAnalysis  `json:"analysis,omitempty"`
	Affects        []cdxAffects  `json:"affects"`
	Properties     []cdxProperty `json:"properties,omitempty"`
}

type cdxSource struct {
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

type cdxRating struct {
	Source   cdxSource `json:"source"`
	Score    float64   `json:"score,omitempty"`
	Severity string    `json:"severity"`
	Method   string    `json:"method,omitempty"`
	Vector   string    `json:"vector,omitempty"`
}

type cdxAdvisory struct {
	URL string `json:"url"`
}

type cdxAnalysis struct {
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

type cdxAffects struct {
	Ref      string       `json:"ref"`
	Versions []cdxVersion `json:"versions,omitempty"`
}

type cdxVersion struct {
	Version string `json:"version"`
	Status  string `json:"status"`
}

// cdxPackage is a package component and the data needed to map findings
// onto it.
type cdxPackage struct {
	ref, name, version, product string
}

type cdxHost struct {
	ref      string
	packages []cdxPackage
}

// WriteCycloneDX writes a CycloneDX 1.5 JSON SBOM: one device component per
// audited host, one component per inventoried package with a purl, and a
// vulnerabilities array built from the report's CVE findings on those
// hosts. A host with no inventory is not in the SBOM (it was not audited), so
// no inventories yields a valid document with zero components. Output is
// deterministic apart from the serial number and timestamp.
func WriteCycloneDX(w io.Writer, r *Report, inventories []HostInventory) error {
	merged := mergeInventories(inventories)
	hosts := make(map[string]*cdxHost, len(merged))
	usedRefs := map[string]bool{}

	doc := cdxDocument{
		Schema:       cycloneDXSchema,
		BOMFormat:    "CycloneDX",
		SpecVersion:  cycloneDXSpec,
		SerialNumber: "urn:uuid:" + uuid.NewString(),
		Version:      1,
		Components:   []cdxComponent{},
	}
	generated := time.Now()
	toolVersion := ""
	if r != nil {
		generated, toolVersion = r.GeneratedAt, r.ToolVersion
	}
	doc.Metadata = cdxMetadata{
		Timestamp: generated.UTC().Format(time.RFC3339),
		Tools: cdxTools{Components: []cdxComponent{{
			Type: "application", Name: toolName, Version: toolVersion,
		}}},
	}

	for _, inv := range merged {
		host := &cdxHost{ref: uniqueRef(hostRefPrefix+inv.Host, usedRefs)}
		hosts[inv.Host] = host
		hostComponent := cdxComponent{
			Type:   "device",
			BOMRef: host.ref,
			Name:   inv.Host,
			Properties: nonEmptyProperties(
				cdxProperty{"groma:package-manager", inv.Ecosystem},
				cdxProperty{"groma:distro", inv.Distro},
			),
		}
		doc.Components = append(doc.Components, hostComponent)

		dependsOn := make([]string, 0, len(inv.Packages))
		componentType := "library"
		if inv.Ecosystem == EcosystemWindows {
			componentType = "application"
		}
		for _, pkg := range inv.Packages {
			purl := packagePURL(inv.Ecosystem, inv.Distro, pkg.Name, pkg.Version)
			ref := uniqueRef(inv.Host+":"+purl, usedRefs)
			doc.Components = append(doc.Components, cdxComponent{
				Type: componentType, BOMRef: ref, Name: pkg.Name, Version: pkg.Version, PURL: purl,
			})
			host.packages = append(host.packages, cdxPackage{ref: ref, name: pkg.Name, version: pkg.Version, product: checks.ProductForPackage(pkg.Name)})
			dependsOn = append(dependsOn, ref)
		}
		if len(dependsOn) > 0 {
			doc.Dependencies = append(doc.Dependencies, cdxDependency{Ref: host.ref, DependsOn: dependsOn})
		}
	}

	if r != nil {
		doc.Vulnerabilities = buildVulnerabilities(r.Findings, hosts)
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// mergeInventories sanitises names, drops empty or duplicate packages, merges
// repeated hosts and returns hosts and packages in sorted order.
func mergeInventories(inventories []HostInventory) []HostInventory {
	byHost := map[string]*HostInventory{}
	seen := map[string]map[InventoryPackage]bool{}
	for _, inv := range inventories {
		host := stripControl(inv.Host)
		if host == "" {
			continue
		}
		cur := byHost[host]
		if cur == nil {
			cur = &HostInventory{Host: host, Ecosystem: stripControl(inv.Ecosystem), Distro: stripControl(inv.Distro)}
			byHost[host] = cur
			seen[host] = map[InventoryPackage]bool{}
		}
		for _, pkg := range inv.Packages {
			clean := InventoryPackage{Name: stripControl(pkg.Name), Version: stripControl(pkg.Version)}
			if clean.Name == "" || seen[host][clean] {
				continue
			}
			seen[host][clean] = true
			cur.Packages = append(cur.Packages, clean)
		}
	}
	out := make([]HostInventory, 0, len(byHost))
	for _, inv := range byHost {
		sort.Slice(inv.Packages, func(i, j int) bool {
			if inv.Packages[i].Name != inv.Packages[j].Name {
				return inv.Packages[i].Name < inv.Packages[j].Name
			}
			return inv.Packages[i].Version < inv.Packages[j].Version
		})
		out = append(out, *inv)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// uniqueRef returns ref, suffixed when needed so every bom-ref is unique.
func uniqueRef(ref string, used map[string]bool) string {
	candidate := ref
	for n := 2; used[candidate]; n++ {
		candidate = ref + "#" + strconv.Itoa(n)
	}
	used[candidate] = true
	return candidate
}

func nonEmptyProperties(props ...cdxProperty) []cdxProperty {
	var out []cdxProperty
	for _, p := range props {
		if p.Value != "" {
			out = append(out, p)
		}
	}
	return out
}

// stripControl removes control characters from untrusted host data and trims
// surrounding space.
func stripControl(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if isControl(r) {
			return -1
		}
		return r
	}, s))
}

// vulnBuilder accumulates every finding of one CVE.
type vulnBuilder struct {
	id             string
	nvd            bool
	severity       core.Severity // worst severity across the CVE's findings
	description    string
	remediation    string
	cvss           float64
	vector         string
	cvssVersion    string
	cvssScores     map[string]core.CVSSScore // every version seen, first per version wins
	kev            bool
	kevDue         string
	epss           float64
	epssPercentile float64
	anyConfirmed   bool
	cwes           map[int]bool
	advisories     map[string]bool
	affects        map[string]map[string]string // ref -> version -> status
}

func buildVulnerabilities(findings core.Findings, hosts map[string]*cdxHost) []cdxVulnerability {
	sorted := append(core.Findings{}, findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if a.Product != b.Product {
			return a.Product < b.Product
		}
		return a.Version < b.Version
	})

	builders := map[string]*vulnBuilder{}
	for _, f := range sorted {
		id := strings.ToUpper(strings.TrimSpace(f.Type))
		host := hosts[stripControl(f.Host)]
		if host == nil || !cveIDPattern.MatchString(id) {
			continue
		}
		b := builders[id]
		if b == nil {
			b = &vulnBuilder{id: id, cwes: map[int]bool{}, advisories: map[string]bool{}, affects: map[string]map[string]string{}, cvssScores: map[string]core.CVSSScore{}}
			builders[id] = b
		}
		b.add(f, host)
	}

	ids := make([]string, 0, len(builders))
	for id := range builders {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]cdxVulnerability, 0, len(ids))
	for _, id := range ids {
		out = append(out, builders[id].build())
	}
	return out
}

func (b *vulnBuilder) add(f *core.Finding, host *cdxHost) {
	if b.severity == "" || f.Severity.Rank() < b.severity.Rank() {
		b.severity = f.Severity
	}
	// Text comes from the first finding that has any (findings are sorted).
	if b.description == "" {
		b.description = firstNonEmpty(f.Description, f.Title)
	}
	if b.remediation == "" {
		b.remediation = f.Remediation
	}
	b.nvd = b.nvd || strings.EqualFold(f.Tool, toolSourceNVD)
	version := cvssVersion(f)
	if f.CVSS > b.cvss {
		b.cvss, b.vector, b.cvssVersion = f.CVSS, f.CVSSVector, version
	}
	if f.CVSS > 0 && version != "" {
		b.addScore(core.CVSSScore{Version: version, Score: f.CVSS, Vector: f.CVSSVector})
	}
	for _, alt := range f.CVSSAlt {
		if knownCVSSVersion(alt.Version) && alt.Score > 0 {
			b.addScore(alt)
		}
	}
	if f.KEV {
		b.kev = true
		if due := stripControl(f.KEVDueDate); due != "" && (b.kevDue == "" || due < b.kevDue) {
			b.kevDue = due
		}
	}
	if f.EPSS > b.epss {
		b.epss, b.epssPercentile = f.EPSS, f.EPSSPercentile
	}
	if !f.VersionUnconfirmed {
		b.anyConfirmed = true
	}
	for _, cwe := range f.CWE {
		if m := cweIDPattern.FindStringSubmatch(strings.TrimSpace(cwe)); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil {
				b.cwes[n] = true
			}
		}
	}
	for _, ref := range f.References {
		if advisory, ok := advisoryURL(ref); ok {
			b.advisories[advisory] = true
		}
	}

	status := "affected"
	if f.VersionUnconfirmed {
		status = "unknown"
	}
	for _, target := range affectedTargets(f, host) {
		versions := b.affects[target.ref]
		if versions == nil {
			versions = map[string]string{}
			b.affects[target.ref] = versions
		}
		if prev, ok := versions[target.version]; !ok || status == "affected" || prev == "" {
			versions[target.version] = status
		}
	}
}

func (b *vulnBuilder) addScore(s core.CVSSScore) {
	if _, ok := b.cvssScores[s.Version]; !ok {
		b.cvssScores[s.Version] = s
	}
}

// altRatings returns a rating per CVSS version other than the headline's,
// newest version first, each rated under its own version's bands.
func (b *vulnBuilder) altRatings(source cdxSource) []cdxRating {
	versions := make([]string, 0, len(b.cvssScores))
	for v := range b.cvssScores {
		if v != b.cvssVersion {
			versions = append(versions, v)
		}
	}
	sort.Slice(versions, func(i, j int) bool { return cvssRank(versions[i]) < cvssRank(versions[j]) })
	out := make([]cdxRating, 0, len(versions))
	for _, v := range versions {
		s := b.cvssScores[v]
		severity := strings.ToLower(cvss.SeverityFor(v, s.Score))
		if severity == "" {
			severity = "unknown"
		}
		out = append(out, cdxRating{
			Source: source, Score: s.Score, Severity: severity,
			Method: cvssMethodFor(v, stripControl(s.Vector)), Vector: stripControl(s.Vector),
		})
	}
	return out
}

type affectTarget struct{ ref, version string }

// affectedTargets maps a finding onto the host's components: the exact
// package for a credentialed local finding, else every package that provides
// the finding's product (existing alias table), else the host itself.
func affectedTargets(f *core.Finding, host *cdxHost) []affectTarget {
	product := stripControl(f.Product)
	version := stripControl(f.Version)
	if product != "" {
		if f.Protocol == "local" {
			for _, p := range host.packages {
				if p.name == product && p.version == version {
					return []affectTarget{{p.ref, p.version}}
				}
			}
		}
		var out []affectTarget
		for _, p := range host.packages {
			if strings.EqualFold(p.name, product) || (p.product != "" && strings.EqualFold(p.product, product)) {
				out = append(out, affectTarget{p.ref, p.version})
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return []affectTarget{{host.ref, version}}
}

func (b *vulnBuilder) build() cdxVulnerability {
	v := cdxVulnerability{
		ID:             b.id,
		Description:    sanitizeText(strings.TrimSpace(b.description)),
		Recommendation: sanitizeText(strings.TrimSpace(b.remediation)),
	}

	ratingSource := cdxSource{Name: toolName}
	v.Source = cdxSource{Name: bundledSource}
	if b.nvd {
		v.Source = cdxSource{Name: nvdSourceName, URL: nvdDetailURL + b.id}
		ratingSource = cdxSource{Name: nvdSourceName}
	}
	vector := stripControl(b.vector)
	if b.cvss > 0 || vector != "" {
		v.Ratings = []cdxRating{{
			Source: ratingSource, Score: b.cvss, Severity: cdxSeverity(b.severity),
			Method: cvssMethodFor(b.cvssVersion, vector), Vector: vector,
		}}
	} else {
		v.Ratings = []cdxRating{{Source: ratingSource, Severity: cdxSeverity(b.severity)}}
	}
	v.Ratings = append(v.Ratings, b.altRatings(ratingSource)...)

	for n := range b.cwes {
		v.CWEs = append(v.CWEs, n)
	}
	sort.Ints(v.CWEs)
	for url := range b.advisories {
		v.Advisories = append(v.Advisories, cdxAdvisory{URL: url})
	}
	sort.Slice(v.Advisories, func(i, j int) bool { return v.Advisories[i].URL < v.Advisories[j].URL })

	switch {
	case b.kev:
		detail := "Listed in the CISA Known Exploited Vulnerabilities catalog."
		if !b.anyConfirmed {
			detail += " The installed version is not confirmed vulnerable (distribution backport possible)."
		}
		v.Analysis = &cdxAnalysis{State: stateExploitable, Detail: detail}
	case !b.anyConfirmed:
		v.Analysis = &cdxAnalysis{State: stateInTriage, Detail: "Matched on the upstream version only; the distribution may have backported the fix."}
	}

	refs := make([]string, 0, len(b.affects))
	for ref := range b.affects {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	v.Affects = make([]cdxAffects, 0, len(refs))
	for _, ref := range refs {
		a := cdxAffects{Ref: ref}
		for version, status := range b.affects[ref] {
			if version != "" {
				a.Versions = append(a.Versions, cdxVersion{Version: version, Status: status})
			}
		}
		sort.Slice(a.Versions, func(i, j int) bool { return a.Versions[i].Version < a.Versions[j].Version })
		v.Affects = append(v.Affects, a)
	}

	props := []cdxProperty{}
	if b.epss > 0 {
		props = append(props,
			cdxProperty{"groma:epss", strconv.FormatFloat(b.epss, 'f', -1, 64)},
			cdxProperty{"groma:epss-percentile", strconv.FormatFloat(b.epssPercentile, 'f', -1, 64)})
	}
	if b.kev {
		props = append(props, cdxProperty{"groma:kev", "true"})
		if b.kevDue != "" {
			props = append(props, cdxProperty{"groma:kev-due-date", b.kevDue})
		}
	}
	if len(props) > 0 {
		v.Properties = props
	}
	return v
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// cdxSeverity maps a groma severity onto the CycloneDX severity enum.
func cdxSeverity(s core.Severity) string {
	switch s {
	case core.SeverityCritical, core.SeverityHigh, core.SeverityMedium, core.SeverityLow, core.SeverityInfo:
		return s.String()
	default:
		return "unknown"
	}
}

// advisoryURL returns ref as an absolute http(s) IRI reference safe for the
// CycloneDX advisory url field, or false when ref is not an http(s) URL with
// a host. Characters the IRI grammar forbids (spaces, quotes, angle brackets,
// ...) are percent-encoded rather than emitted raw.
func advisoryURL(ref string) (string, bool) {
	parsed, err := url.Parse(stripControl(ref))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", false
	}
	const (
		hex          = "0123456789ABCDEF"
		iriForbidden = "\"<>\\^`{|}"
	)
	var b strings.Builder
	raw := parsed.String()
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c == 0x7f || strings.IndexByte(iriForbidden, c) >= 0 {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xf])
			continue
		}
		b.WriteByte(c)
	}
	return b.String(), true
}

// cvssMethodFor names the CycloneDX rating method for a CVSS version,
// falling back to the vector's own form when the version is unknown.
func cvssMethodFor(version, vector string) string {
	switch version {
	case cvss.V40:
		return "CVSSv4"
	case cvss.V31:
		return "CVSSv31"
	case cvss.V30:
		return "CVSSv3"
	case cvss.V2:
		return "CVSSv2"
	}
	return cvssMethod(vector)
}

// cvssMethod names the CVSS version a vector string is written in.
func cvssMethod(vector string) string {
	switch {
	case strings.HasPrefix(vector, "CVSS:4.0/"):
		return "CVSSv4"
	case strings.HasPrefix(vector, "CVSS:3.1/"):
		return "CVSSv31"
	case strings.HasPrefix(vector, "CVSS:3.0/"):
		return "CVSSv3"
	case cvssV2Vector.MatchString(vector):
		return "CVSSv2"
	default:
		return "other"
	}
}
