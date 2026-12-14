package discovery

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"unicode"

	"gopkg.in/yaml.v3"
)

// ServicesFileEnv names an optional operator-supplied service-rule file
// (same schema as data/services.yaml). Its rules are tried before the
// built-in ones and its port_services override the built-in port guesses.
const ServicesFileEnv = "GROMA_SERVICES_FILE"

const (
	serviceDataVersion  = 1
	maxServicesFileSize = 1 << 20 // 1 MiB: a rule file, not a dataset
	maxServiceRules     = 2000
	maxRuleRegexLen     = 1024
	maxRulePorts        = 64
	maxRuleNameLen      = 64
	maxProductLen       = 64
	versionGroupName    = "version"
)

//go:embed data/services.yaml
var builtinServicesYAML []byte

var (
	ruleNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)
	serviceNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	// A base CPE 2.2 URI: part, vendor and product only. The version is
	// appended downstream, so a rule must not pin one.
	baseCPERe = regexp.MustCompile(`^cpe:/[aho]:[a-z0-9_.\-]+:[a-z0-9_.\-]+$`)
)

// serviceFile is the on-disk schema.
type serviceFile struct {
	Version      int               `yaml:"version"`
	Rules        []serviceRuleSpec `yaml:"rules"`
	PortServices []portServiceSpec `yaml:"port_services"`
}

type serviceRuleSpec struct {
	Name    string `yaml:"name"`
	Service string `yaml:"service"`
	Product string `yaml:"product"`
	Regex   string `yaml:"regex"`
	CPE     string `yaml:"cpe"`
	Ports   []int  `yaml:"ports"`
	Rarity  int    `yaml:"rarity"`
}

type portServiceSpec struct {
	Port    int    `yaml:"port"`
	Service string `yaml:"service"`
}

// bannerRule is one validated regex-based banner -> service mapping,
// modeled after nmap-service-probes match lines.
type bannerRule struct {
	name    string
	re      *regexp.Regexp
	product string
	service string // canonical protocol key, see ServiceInfo.Service; "" = from greeting syntax
	verIdx  int    // submatch index of the "version" group, 0 = none
	cpe     string
	ports   []int
	rarity  int
}

// serviceDB is the parsed rule set: banner rules in match order and the
// port -> service fallback table.
type serviceDB struct {
	rules  []bannerRule
	byPort map[int]string
}

// parseServiceData decodes and strictly validates one services file.
// Unknown keys, a wrong schema version, an invalid regex, CPE, port or
// name, and duplicate rule names or ports are all errors.
func parseServiceData(data []byte, source string) (*serviceDB, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var f serviceFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: exactly one YAML document expected", source)
	}
	if f.Version != serviceDataVersion {
		return nil, fmt.Errorf("%s: unsupported version %d (want %d)", source, f.Version, serviceDataVersion)
	}
	if len(f.Rules) > maxServiceRules {
		return nil, fmt.Errorf("%s: %d rules exceeds the limit of %d", source, len(f.Rules), maxServiceRules)
	}

	db := &serviceDB{byPort: make(map[int]string, len(f.PortServices))}
	names := make(map[string]bool, len(f.Rules))
	for i, spec := range f.Rules {
		rule, err := validateRule(spec)
		if err != nil {
			return nil, fmt.Errorf("%s: rule %d (%q): %w", source, i+1, spec.Name, err)
		}
		if names[rule.name] {
			return nil, fmt.Errorf("%s: duplicate rule name %q", source, rule.name)
		}
		names[rule.name] = true
		db.rules = append(db.rules, rule)
	}
	for i, ps := range f.PortServices {
		if !validPort(ps.Port) {
			return nil, fmt.Errorf("%s: port_services entry %d: port %d out of range 1-65535", source, i+1, ps.Port)
		}
		if !serviceNameRe.MatchString(ps.Service) {
			return nil, fmt.Errorf("%s: port_services entry %d: invalid service %q", source, i+1, ps.Service)
		}
		if _, dup := db.byPort[ps.Port]; dup {
			return nil, fmt.Errorf("%s: duplicate port_services entry for port %d", source, ps.Port)
		}
		db.byPort[ps.Port] = ps.Service
	}
	return db, nil
}

func validateRule(spec serviceRuleSpec) (bannerRule, error) {
	if len(spec.Name) > maxRuleNameLen || !ruleNameRe.MatchString(spec.Name) {
		return bannerRule{}, errors.New("name must be 1-64 chars of [a-z0-9_.-]")
	}
	if spec.Service != "" && !serviceNameRe.MatchString(spec.Service) {
		return bannerRule{}, fmt.Errorf("invalid service %q", spec.Service)
	}
	if spec.Product == "" || len(spec.Product) > maxProductLen || !isPrintableText(spec.Product) {
		return bannerRule{}, errors.New("product must be 1-64 printable characters")
	}
	if spec.Regex == "" || len(spec.Regex) > maxRuleRegexLen {
		return bannerRule{}, fmt.Errorf("regex must be 1-%d characters", maxRuleRegexLen)
	}
	re, err := regexp.Compile(spec.Regex)
	if err != nil {
		return bannerRule{}, fmt.Errorf("regex: %w", err)
	}
	verIdx := 0
	for i, n := range re.SubexpNames() {
		switch n {
		case "":
		case versionGroupName:
			verIdx = i
		default:
			return bannerRule{}, fmt.Errorf("regex: only the named group %q is allowed, found %q", versionGroupName, n)
		}
	}
	if spec.CPE != "" && !baseCPERe.MatchString(spec.CPE) {
		return bannerRule{}, fmt.Errorf("cpe %q must be a base CPE 2.2 URI (cpe:/part:vendor:product, no version)", spec.CPE)
	}
	if len(spec.Ports) > maxRulePorts {
		return bannerRule{}, fmt.Errorf("at most %d ports", maxRulePorts)
	}
	seen := make(map[int]bool, len(spec.Ports))
	for _, p := range spec.Ports {
		if !validPort(p) || seen[p] {
			return bannerRule{}, fmt.Errorf("invalid or duplicate port %d", p)
		}
		seen[p] = true
	}
	if spec.Rarity < 1 || spec.Rarity > 9 {
		return bannerRule{}, fmt.Errorf("rarity %d must be 1-9", spec.Rarity)
	}
	return bannerRule{
		name:    spec.Name,
		re:      re,
		product: spec.Product,
		service: spec.Service,
		verIdx:  verIdx,
		cpe:     spec.CPE,
		ports:   append([]int(nil), spec.Ports...),
		rarity:  spec.Rarity,
	}, nil
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

func isPrintableText(s string) bool {
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// mergeServiceDB layers an operator file over the built-in set: its rules
// run first, its port guesses win. A user rule may not reuse a built-in
// rule's name, so a report can always tell which file a match came from.
func mergeServiceDB(builtin, user *serviceDB) (*serviceDB, error) {
	names := make(map[string]bool, len(builtin.rules))
	for _, r := range builtin.rules {
		names[r.name] = true
	}
	for _, r := range user.rules {
		if names[r.name] {
			return nil, fmt.Errorf("rule name %q collides with a built-in rule", r.name)
		}
	}
	if len(builtin.rules)+len(user.rules) > maxServiceRules {
		return nil, fmt.Errorf("built-in plus user rules exceed the limit of %d", maxServiceRules)
	}
	merged := &serviceDB{
		rules:  append(append(make([]bannerRule, 0, len(user.rules)+len(builtin.rules)), user.rules...), builtin.rules...),
		byPort: make(map[int]string, len(builtin.byPort)+len(user.byPort)),
	}
	for p, s := range builtin.byPort {
		merged.byPort[p] = s
	}
	for p, s := range user.byPort {
		merged.byPort[p] = s
	}
	return merged, nil
}

// readServicesFile reads an operator rule file: a regular file no larger
// than maxServicesFileSize.
func readServicesFile(path string) ([]byte, error) {
	path = filepath.Clean(path)
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > maxServicesFileSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxServicesFileSize)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxServicesFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxServicesFileSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxServicesFileSize)
	}
	return data, nil
}

// loadServiceDB builds the active rule set from the built-in data plus the
// file named by userPath, if any.
func loadServiceDB(builtin *serviceDB, userPath string) (*serviceDB, error) {
	if userPath == "" {
		return builtin, nil
	}
	data, err := readServicesFile(userPath)
	if err != nil {
		return builtin, fmt.Errorf("%s: %w", ServicesFileEnv, err)
	}
	user, err := parseServiceData(data, userPath)
	if err != nil {
		return builtin, fmt.Errorf("%s: %w", ServicesFileEnv, err)
	}
	merged, err := mergeServiceDB(builtin, user)
	if err != nil {
		return builtin, fmt.Errorf("%s: %s: %w", ServicesFileEnv, userPath, err)
	}
	return merged, nil
}

// builtinServiceDB is the embedded rule set. It ships with the binary and
// is covered by tests, so a parse failure is a build defect: fail loudly.
var builtinServiceDB = func() *serviceDB {
	db, err := parseServiceData(builtinServicesYAML, "data/services.yaml")
	if err != nil {
		panic("discovery: embedded service data is invalid: " + err.Error())
	}
	return db
}()

var (
	activeDBOnce sync.Once
	activeDB     *serviceDB
	activeDBErr  error
)

// services returns the rule set in effect: the built-in data plus the
// GROMA_SERVICES_FILE overlay, read once. An invalid overlay is never
// half-applied: the built-in set is used and ServicesFileError reports why.
func services() *serviceDB {
	activeDBOnce.Do(func() {
		activeDB, activeDBErr = loadServiceDB(builtinServiceDB, os.Getenv(ServicesFileEnv))
	})
	return activeDB
}

// ServicesFileError reports why the GROMA_SERVICES_FILE overlay could not
// be used (nil when it is unset or valid). A scan should refuse to run on
// an error rather than silently scan without the operator's rules.
func ServicesFileError() error {
	services()
	return activeDBErr
}

// RuleDataHash is a hex SHA-256 over the rule data that decides how services
// and applications are identified: the embedded services.yaml and apps.yaml,
// and the GROMA_SERVICES_FILE overlay's content (or a marker when it is
// unset, unreadable or over the size limit). A resume checkpoint written
// under other rules must not be reused.
func RuleDataHash() string {
	h := sha256.New()
	for _, part := range [][]byte{builtinServicesYAML, builtinAppsYAML} {
		fmt.Fprintf(h, "%d\x00", len(part))
		h.Write(part)
	}
	switch path := os.Getenv(ServicesFileEnv); {
	case path == "":
		h.Write([]byte("overlay:none"))
	default:
		data, err := readLimited(path, maxServicesFileSize)
		if err != nil {
			fmt.Fprintf(h, "overlay:unreadable:%s", path)
			break
		}
		fmt.Fprintf(h, "overlay:%d\x00", len(data))
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// readLimited reads at most limit bytes of path; a larger file is an error.
func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, limit)
	}
	return data, nil
}
