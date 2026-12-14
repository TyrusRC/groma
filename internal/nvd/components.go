package nvd

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Component is the part of a product a CVE description says is affected.
type Component int

const (
	// ComponentUnknown: the description names no known component; the CVE
	// is kept (the conservative default).
	ComponentUnknown Component = iota
	// ComponentServer: the description names a server component.
	ComponentServer
	// ComponentClientSide: the description names only a client program
	// or a local tool, which a remote server banner cannot reveal.
	ComponentClientSide
)

func (c Component) String() string {
	switch c {
	case ComponentServer:
		return "server"
	case ComponentClientSide:
		return "client-side"
	default:
		return "unknown"
	}
}

//go:embed components.yaml
var componentsYAML []byte

type componentFile struct {
	Products []componentProduct `yaml:"products"`
}

type componentProduct struct {
	CPE    string   `yaml:"cpe"`
	Server []string `yaml:"server"`
	Client []string `yaml:"client"`
}

type componentRules struct {
	server, client []*regexp.Regexp
}

// componentTable maps a CPE "vendor:product" to its keyword rules. The
// embedded table is validated at init: a malformed one is a build defect.
var componentTable = mustLoadComponents(componentsYAML)

func mustLoadComponents(data []byte) map[string]componentRules {
	table, err := loadComponents(data)
	if err != nil {
		panic(fmt.Sprintf("nvd: embedded components.yaml: %v", err))
	}
	return table
}

var (
	cpeVendorProductPattern = regexp.MustCompile(`^[a-z0-9._-]+:[a-z0-9._-]+$`)
	componentPhrasePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9 ._#'()/-]{0,63}$`)
)

// loadComponents parses the component table strictly: unknown keys, a
// duplicate product, an empty client list or a malformed phrase is an
// error, so a typo cannot silently disable (or widen) the filter.
func loadComponents(data []byte) (map[string]componentRules, error) {
	var file componentFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil {
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("must hold exactly one YAML document")
	}
	if len(file.Products) == 0 {
		return nil, errors.New("no products")
	}
	table := make(map[string]componentRules, len(file.Products))
	for i, p := range file.Products {
		if !cpeVendorProductPattern.MatchString(p.CPE) {
			return nil, fmt.Errorf("product %d: cpe %q is not a lower-case vendor:product pair", i, p.CPE)
		}
		if _, dup := table[p.CPE]; dup {
			return nil, fmt.Errorf("product %q listed twice", p.CPE)
		}
		if len(p.Client) == 0 {
			return nil, fmt.Errorf("product %q: empty client list", p.CPE)
		}
		server, err := compilePhrases(p.CPE, "server", p.Server)
		if err != nil {
			return nil, err
		}
		client, err := compilePhrases(p.CPE, "client", p.Client)
		if err != nil {
			return nil, err
		}
		table[p.CPE] = componentRules{server: server, client: client}
	}
	return table, nil
}

func compilePhrases(cpe, field string, phrases []string) ([]*regexp.Regexp, error) {
	seen := map[string]bool{}
	out := make([]*regexp.Regexp, 0, len(phrases))
	for _, phrase := range phrases {
		if !componentPhrasePattern.MatchString(phrase) {
			return nil, fmt.Errorf("product %q: %s phrase %q must be lower-case letters, digits, spaces or ._#'()/-", cpe, field, phrase)
		}
		if seen[phrase] {
			return nil, fmt.Errorf("product %q: %s phrase %q listed twice", cpe, field, phrase)
		}
		seen[phrase] = true
		// Whole-phrase match: no letter or digit may touch either end, so
		// "scp" does not match "openscp" and "sshd" still matches
		// "sshd_config".
		out = append(out, regexp.MustCompile(`(?i)(?:^|[^a-z0-9])`+regexp.QuoteMeta(phrase)+`(?:[^a-z0-9]|$)`))
	}
	return out, nil
}

// cpeVendorProduct extracts "vendor:product" from a CPE 2.3 name
// ("cpe:2.3:a:openbsd:openssh:8.4:p1:...") or 2.2 URI
// ("cpe:/a:openbsd:openssh:8.4p1"); "" if it is neither.
func cpeVendorProduct(cpe string) string {
	cpe = strings.ToLower(strings.TrimSpace(cpe))
	var parts []string
	switch {
	case strings.HasPrefix(cpe, "cpe:2.3:"):
		parts = strings.Split(strings.TrimPrefix(cpe, "cpe:2.3:"), ":")
	case strings.HasPrefix(cpe, "cpe:/"):
		parts = strings.Split(strings.TrimPrefix(cpe, "cpe:/"), ":")
	default:
		return ""
	}
	if len(parts) < 3 || parts[1] == "" || parts[2] == "" {
		return ""
	}
	return parts[1] + ":" + parts[2]
}

// ClassifyComponent reports which component of the product named by cpe
// the CVE description says is affected. A product absent from the table,
// or a description naming no listed phrase, is ComponentUnknown; any
// server phrase wins over client phrases (the CVE may affect both).
func ClassifyComponent(cpe, description string) Component {
	rules, ok := componentTable[cpeVendorProduct(cpe)]
	if !ok {
		return ComponentUnknown
	}
	for _, re := range rules.server {
		if re.MatchString(description) {
			return ComponentServer
		}
	}
	for _, re := range rules.client {
		if re.MatchString(description) {
			return ComponentClientSide
		}
	}
	return ComponentUnknown
}

// DropClientSide partitions matches for a REMOTE observation (banner or
// probe) of the product named by cpe: CVEs whose description names only a
// client program or a local tool are removed, since a server banner
// cannot show that program is present or used. It returns the kept
// matches and the IDs of the suppressed ones. Never apply it to a
// credentialed package observation: an installed client package is
// exactly what such a CVE is about.
func DropClientSide(cpe string, matches []CVEMatch) (kept []CVEMatch, suppressed []string) {
	kept = make([]CVEMatch, 0, len(matches))
	for _, m := range matches {
		if ClassifyComponent(cpe, m.Description) == ComponentClientSide {
			suppressed = append(suppressed, m.ID)
			continue
		}
		kept = append(kept, m)
	}
	return kept, suppressed
}

// disputedMarker is the prefix CVE records carry when the vendor or
// others contest that the issue is a vulnerability.
const disputedMarker = "** DISPUTED **"

// IsDisputed reports whether a CVE description is marked DISPUTED.
func IsDisputed(description string) bool {
	return strings.Contains(strings.ToUpper(description), disputedMarker)
}

// disputedNote is appended to the evidence of a disputed CVE finding.
const disputedNote = "the CVE record is marked DISPUTED (the vendor or others contest that it is a vulnerability); severity capped at low"
