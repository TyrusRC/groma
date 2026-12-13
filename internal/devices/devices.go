// Package devices identifies network devices (routers, switches, firewalls,
// printers, UPS cards) from the MIB-II system group an SNMP agent reports,
// using a strict, data-driven signature table (data/signatures.yaml). It
// turns a sysDescr/sysObjectID pair into a vendor, product, version and
// base CPE so devices can take part in version-based CVE matching.
//
// Everything it is given is attacker-controlled text: inputs are sanitized
// and length-capped here, and a captured version is kept only if it passes
// a strict allowlist.
package devices

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/TyrusRC/groma/internal/netutil"
)

const (
	signatureDataVersion = 1
	maxSignatures        = 500
	maxRegexLen          = 1024
	maxNameLen           = 64
	maxLabelLen          = 64
	versionGroupName     = "version"
	// MaxDescrRunes caps a sanitized sysDescr (MIB-II: at most 255 octets).
	MaxDescrRunes = 255
	// MaxNameRunes caps a sanitized sysName.
	MaxNameRunes = 64
	// enterprisesPrefix is iso.org.dod.internet.private.enterprises.
	enterprisesPrefix = "1.3.6.1.4.1."
)

//go:embed data/signatures.yaml
var builtinSignaturesYAML []byte

var (
	nameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)
	labelRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ()/.,&+_-]*$`)
	baseCPERe = regexp.MustCompile(`^cpe:/[aho]:[a-z0-9_.\-]+:[a-z0-9_.\-]+$`)
	// versionRe is the allowlist for a captured version. Parentheses are
	// allowed for Cisco train notation ("12.2(55)SE5"); everything that
	// could break a CPE or a report line is not.
	versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._()-]{0,63}$`)
	oidRe     = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,31}$`)

	families = map[string]bool{
		"router": true, "switch": true, "firewall": true, "printer": true,
		"ups": true, "storage": true, "os": true, "wireless": true,
		"load-balancer": true, "network": true,
	}
)

type signatureFile struct {
	Version    int             `yaml:"version"`
	Signatures []signatureSpec `yaml:"signatures"`
}

type signatureSpec struct {
	Name       string `yaml:"name"`
	Vendor     string `yaml:"vendor"`
	Product    string `yaml:"product"`
	Family     string `yaml:"family"`
	Descr      string `yaml:"descr"`
	Enterprise int    `yaml:"enterprise"`
	CPE        string `yaml:"cpe"`
}

type signature struct {
	name       string
	vendor     string
	product    string
	family     string
	descr      *regexp.Regexp // nil = not checked
	verIdx     int            // submatch index of the version group, 0 = none
	enterprise int            // 0 = not checked
	cpe        string
}

// Identity is what a signature concluded about a device.
type Identity struct {
	Signature  string // signature name
	Vendor     string
	Product    string // "" for an enterprise-only match
	Family     string
	Version    string // "" when not captured or refused by the allowlist
	CPE        string // base CPE 2.2 URI, "" when the signature has none
	Enterprise int    // sysObjectID enterprise number, 0 if unknown
}

// parseSignatures decodes and strictly validates a signature file.
func parseSignatures(data []byte, source string) ([]signature, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var f signatureFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: exactly one YAML document expected", source)
	}
	if f.Version != signatureDataVersion {
		return nil, fmt.Errorf("%s: unsupported version %d (want %d)", source, f.Version, signatureDataVersion)
	}
	if len(f.Signatures) == 0 || len(f.Signatures) > maxSignatures {
		return nil, fmt.Errorf("%s: %d signatures, want 1-%d", source, len(f.Signatures), maxSignatures)
	}
	out := make([]signature, 0, len(f.Signatures))
	names := make(map[string]bool, len(f.Signatures))
	for i, spec := range f.Signatures {
		sig, err := validateSignature(spec)
		if err != nil {
			return nil, fmt.Errorf("%s: signature %d (%q): %w", source, i+1, spec.Name, err)
		}
		if names[sig.name] {
			return nil, fmt.Errorf("%s: duplicate signature name %q", source, sig.name)
		}
		names[sig.name] = true
		out = append(out, sig)
	}
	return out, nil
}

func validateSignature(spec signatureSpec) (signature, error) {
	if len(spec.Name) > maxNameLen || !nameRe.MatchString(spec.Name) {
		return signature{}, errors.New("name must be 1-64 chars of [a-z0-9_.-]")
	}
	if len(spec.Vendor) > maxLabelLen || !labelRe.MatchString(spec.Vendor) {
		return signature{}, fmt.Errorf("invalid vendor %q", spec.Vendor)
	}
	if spec.Product != "" && (len(spec.Product) > maxLabelLen || !labelRe.MatchString(spec.Product)) {
		return signature{}, fmt.Errorf("invalid product %q", spec.Product)
	}
	if !families[spec.Family] {
		return signature{}, fmt.Errorf("unknown family %q", spec.Family)
	}
	if spec.Enterprise < 0 {
		return signature{}, fmt.Errorf("invalid enterprise %d", spec.Enterprise)
	}
	if spec.Descr == "" && spec.Enterprise == 0 {
		return signature{}, errors.New("descr or enterprise is required")
	}
	if spec.CPE != "" {
		if !baseCPERe.MatchString(spec.CPE) {
			return signature{}, fmt.Errorf("cpe %q must be a base CPE 2.2 URI (cpe:/part:vendor:product)", spec.CPE)
		}
		if spec.Product == "" {
			return signature{}, errors.New("a cpe needs a product")
		}
	}
	sig := signature{
		name:       spec.Name,
		vendor:     spec.Vendor,
		product:    spec.Product,
		family:     spec.Family,
		enterprise: spec.Enterprise,
		cpe:        spec.CPE,
	}
	if spec.Descr != "" {
		if len(spec.Descr) > maxRegexLen {
			return signature{}, fmt.Errorf("descr regex longer than %d", maxRegexLen)
		}
		re, err := regexp.Compile(spec.Descr)
		if err != nil {
			return signature{}, fmt.Errorf("descr regex: %w", err)
		}
		sig.descr = re
		sig.verIdx = re.SubexpIndex(versionGroupName)
		if sig.verIdx < 0 {
			sig.verIdx = 0
		}
	}
	if sig.cpe != "" && sig.verIdx == 0 {
		return signature{}, errors.New("a cpe needs a descr with a (?P<version>...) group")
	}
	return sig, nil
}

var (
	builtinOnce sync.Once
	builtinSigs []signature
	builtinErr  error
)

func builtin() ([]signature, error) {
	builtinOnce.Do(func() {
		builtinSigs, builtinErr = parseSignatures(builtinSignaturesYAML, "devices/data/signatures.yaml")
	})
	return builtinSigs, builtinErr
}

// Validate reports whether the built-in signature table loads; a broken
// table is a build defect, surfaced at startup and by tests.
func Validate() error {
	_, err := builtin()
	return err
}

// SanitizeDescr normalizes an agent-supplied sysDescr for matching and
// display: line breaks and tabs become spaces (sysDescr is often
// multi-line), control and bidi characters are dropped, runs of spaces are
// collapsed and the result is capped at MaxDescrRunes.
func SanitizeDescr(s string) string {
	return sanitize(s, MaxDescrRunes)
}

// SanitizeName normalizes an agent-supplied sysName like SanitizeDescr,
// capped at MaxNameRunes.
func SanitizeName(s string) string {
	return sanitize(s, MaxNameRunes)
}

func sanitize(s string, maxRunes int) string {
	// Bound the work before any transformation: a datagram is small, but
	// this is a public function.
	if len(s) > 4*maxRunes {
		s = s[:4*maxRunes]
	}
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(netutil.SanitizeText(s, maxRunes)), " ")
}

// EnterpriseOf returns the IANA enterprise number of a sysObjectID under
// 1.3.6.1.4.1, or 0 if the OID is not a well-formed enterprise OID.
func EnterpriseOf(sysObjectID string) int {
	if !oidRe.MatchString(sysObjectID) || !strings.HasPrefix(sysObjectID, enterprisesPrefix) {
		return 0
	}
	rest := strings.TrimPrefix(sysObjectID, enterprisesPrefix)
	if i := strings.IndexByte(rest, '.'); i >= 0 {
		rest = rest[:i]
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n <= 0 || n > 1<<31-1 {
		return 0
	}
	return n
}

// Identify matches an agent's sysDescr and sysObjectID against the
// built-in signatures. ok is false when nothing matched or the table did
// not load. The inputs are sanitized here; callers may pass raw values.
func Identify(sysDescr, sysObjectID string) (Identity, bool) {
	sigs, err := builtin()
	if err != nil {
		return Identity{}, false
	}
	return identify(sigs, SanitizeDescr(sysDescr), EnterpriseOf(sysObjectID))
}

func identify(sigs []signature, descr string, enterprise int) (Identity, bool) {
	for _, sig := range sigs {
		if sig.enterprise != 0 && sig.enterprise != enterprise {
			continue
		}
		var version string
		if sig.descr != nil {
			m := sig.descr.FindStringSubmatch(descr)
			if m == nil {
				continue
			}
			if sig.verIdx > 0 {
				version = m[sig.verIdx]
			}
		}
		if !versionRe.MatchString(version) {
			version = ""
		}
		id := Identity{
			Signature:  sig.name,
			Vendor:     sig.vendor,
			Product:    sig.product,
			Family:     sig.family,
			Version:    version,
			Enterprise: enterprise,
		}
		if version != "" {
			id.CPE = sig.cpe
		}
		return id, true
	}
	return Identity{}, false
}

// HasTrainNotation reports whether a version uses Cisco's parenthesised
// train notation ("15.2(4)M"), which the NVD CPE path does not accept.
func HasTrainNotation(version string) bool {
	return strings.ContainsAny(version, "()")
}
