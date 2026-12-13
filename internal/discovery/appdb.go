package discovery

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

// Application version signatures: the data the app probe (appprobe.go)
// runs from. Same strictness as servicedb.go: the embedded file is a build
// input, so anything invalid is a defect and fails loudly.

const (
	appDataVersion       = 1
	maxAppSignatures     = 200
	maxAppRequests       = 3
	maxAppPathLen        = 128
	maxAppJSONKeys       = 8
	maxAppJSONPathLen    = 128
	maxAppHeaderNameLen  = 64
	appExtractFromJSON   = "json"
	appExtractFromHeader = "header"
	appExtractFromBody   = "body"
	appRootPath          = "/"
)

//go:embed data/apps.yaml
var builtinAppsYAML []byte

var (
	// A request path is a fixed, plain absolute path: no query, no escapes,
	// no dot segments (checked separately), nothing a server could read as
	// anything but a resource name.
	appPathRe       = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
	appJSONPathRe   = regexp.MustCompile(`^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$`)
	appHeaderNameRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
)

type appFile struct {
	Version int          `yaml:"version"`
	Apps    []appSigSpec `yaml:"apps"`
}

type appSigSpec struct {
	Name     string           `yaml:"name"`
	Product  string           `yaml:"product"`
	Service  string           `yaml:"service"`
	CPE      string           `yaml:"cpe"`
	Trigger  appTriggerSpec   `yaml:"trigger"`
	Requests []appRequestSpec `yaml:"requests"`
}

type appTriggerSpec struct {
	Ports       []int  `yaml:"ports"`
	Identified  string `yaml:"identified"`
	Header      string `yaml:"header"`
	HeaderRegex string `yaml:"header_regex"`
	Body        string `yaml:"body"`
}

type appRequestSpec struct {
	Path    string         `yaml:"path"`
	Extract appExtractSpec `yaml:"extract"`
	Confirm appConfirmSpec `yaml:"confirm"`
}

type appExtractSpec struct {
	From  string `yaml:"from"`
	Key   string `yaml:"key"`
	Regex string `yaml:"regex"`
}

type appConfirmSpec struct {
	JSONKeys []string `yaml:"json_keys"`
	Body     string   `yaml:"body"`
}

// appSignature is one validated application signature.
type appSignature struct {
	name     string
	product  string
	service  string
	cpe      string
	trigger  appTrigger
	requests []appRequest
}

type appTrigger struct {
	ports       map[int]bool
	identified  *regexp.Regexp
	header      string
	headerRegex *regexp.Regexp
	body        *regexp.Regexp
}

type appRequest struct {
	path        string
	from        string
	key         string
	re          *regexp.Regexp // nil = the whole extracted value
	verIdx      int
	confirmKeys []string
	confirmBody *regexp.Regexp
}

// parseAppData decodes and strictly validates an app-signature file.
func parseAppData(data []byte, source string) ([]appSignature, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var f appFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: exactly one YAML document expected", source)
	}
	if f.Version != appDataVersion {
		return nil, fmt.Errorf("%s: unsupported version %d (want %d)", source, f.Version, appDataVersion)
	}
	if len(f.Apps) == 0 || len(f.Apps) > maxAppSignatures {
		return nil, fmt.Errorf("%s: want 1-%d app signatures, got %d", source, maxAppSignatures, len(f.Apps))
	}
	out := make([]appSignature, 0, len(f.Apps))
	names := make(map[string]bool, len(f.Apps))
	for i, spec := range f.Apps {
		sig, err := validateAppSig(spec)
		if err != nil {
			return nil, fmt.Errorf("%s: app %d (%q): %w", source, i+1, spec.Name, err)
		}
		if names[sig.name] {
			return nil, fmt.Errorf("%s: duplicate app name %q", source, sig.name)
		}
		names[sig.name] = true
		out = append(out, sig)
	}
	return out, nil
}

func validateAppSig(spec appSigSpec) (appSignature, error) {
	if len(spec.Name) > maxRuleNameLen || !ruleNameRe.MatchString(spec.Name) {
		return appSignature{}, errors.New("name must be 1-64 chars of [a-z0-9_.-]")
	}
	if spec.Product == "" || len(spec.Product) > maxProductLen || !isPrintableText(spec.Product) {
		return appSignature{}, errors.New("product must be 1-64 printable characters")
	}
	if !serviceNameRe.MatchString(spec.Service) {
		return appSignature{}, fmt.Errorf("invalid service %q", spec.Service)
	}
	if !baseCPERe.MatchString(spec.CPE) {
		return appSignature{}, fmt.Errorf("cpe %q must be a base CPE 2.2 URI (cpe:/part:vendor:product, no version)", spec.CPE)
	}
	trig, err := validateAppTrigger(spec.Trigger)
	if err != nil {
		return appSignature{}, fmt.Errorf("trigger: %w", err)
	}
	if len(spec.Requests) == 0 || len(spec.Requests) > maxAppRequests {
		return appSignature{}, fmt.Errorf("want 1-%d requests, got %d", maxAppRequests, len(spec.Requests))
	}
	sig := appSignature{name: spec.Name, product: spec.Product, service: spec.Service, cpe: spec.CPE, trigger: trig}
	for i, rs := range spec.Requests {
		req, err := validateAppRequest(rs)
		if err != nil {
			return appSignature{}, fmt.Errorf("request %d: %w", i+1, err)
		}
		sig.requests = append(sig.requests, req)
	}
	return sig, nil
}

func validateAppTrigger(spec appTriggerSpec) (appTrigger, error) {
	t := appTrigger{ports: make(map[int]bool, len(spec.Ports))}
	if len(spec.Ports) > maxRulePorts {
		return t, fmt.Errorf("at most %d ports", maxRulePorts)
	}
	for _, p := range spec.Ports {
		if !validPort(p) || t.ports[p] {
			return t, fmt.Errorf("invalid or duplicate port %d", p)
		}
		t.ports[p] = true
	}
	var err error
	if t.identified, err = compileOptional(spec.Identified, "identified"); err != nil {
		return t, err
	}
	if t.body, err = compileOptional(spec.Body, "body"); err != nil {
		return t, err
	}
	if t.headerRegex, err = compileOptional(spec.HeaderRegex, "header_regex"); err != nil {
		return t, err
	}
	if spec.Header != "" {
		if len(spec.Header) > maxAppHeaderNameLen || !appHeaderNameRe.MatchString(spec.Header) {
			return t, fmt.Errorf("invalid header name %q", spec.Header)
		}
		t.header = spec.Header
	} else if t.headerRegex != nil {
		return t, errors.New("header_regex needs header")
	}
	// No trigger means the signature would be tried on every web port,
	// which is exactly the path spraying the trigger exists to prevent.
	if len(t.ports) == 0 && t.identified == nil && t.header == "" && t.body == nil {
		return t, errors.New("at least one of ports, identified, header or body is required")
	}
	return t, nil
}

func validateAppRequest(spec appRequestSpec) (appRequest, error) {
	if len(spec.Path) > maxAppPathLen || !appPathRe.MatchString(spec.Path) || hasDotSegment(spec.Path) {
		return appRequest{}, fmt.Errorf("path %q must be a plain absolute path of [A-Za-z0-9._~/-], no dot segments", spec.Path)
	}
	req := appRequest{path: spec.Path, from: spec.Extract.From, key: spec.Extract.Key}
	switch spec.Extract.From {
	case appExtractFromJSON:
		if len(req.key) > maxAppJSONPathLen || !appJSONPathRe.MatchString(req.key) {
			return appRequest{}, fmt.Errorf("extract.key %q must be a dotted JSON path", req.key)
		}
	case appExtractFromHeader:
		if len(req.key) > maxAppHeaderNameLen || !appHeaderNameRe.MatchString(req.key) {
			return appRequest{}, fmt.Errorf("extract.key %q must be a header name", req.key)
		}
	case appExtractFromBody:
		if req.key != "" {
			return appRequest{}, errors.New("extract.key is not used with from: body")
		}
		if spec.Extract.Regex == "" {
			return appRequest{}, errors.New("extract.regex is required with from: body")
		}
	default:
		return appRequest{}, fmt.Errorf("extract.from %q must be json, header or body", spec.Extract.From)
	}
	if spec.Extract.Regex != "" {
		re, err := compileOptional(spec.Extract.Regex, "extract.regex")
		if err != nil {
			return appRequest{}, err
		}
		for i, n := range re.SubexpNames() {
			switch n {
			case "":
			case versionGroupName:
				req.verIdx = i
			default:
				return appRequest{}, fmt.Errorf("extract.regex: only the named group %q is allowed, found %q", versionGroupName, n)
			}
		}
		if req.verIdx == 0 {
			return appRequest{}, fmt.Errorf("extract.regex must capture (?P<%s>...)", versionGroupName)
		}
		req.re = re
	}
	if len(spec.Confirm.JSONKeys) > maxAppJSONKeys {
		return appRequest{}, fmt.Errorf("at most %d confirm.json_keys", maxAppJSONKeys)
	}
	for _, k := range spec.Confirm.JSONKeys {
		if len(k) > maxAppJSONPathLen || !appJSONPathRe.MatchString(k) {
			return appRequest{}, fmt.Errorf("confirm.json_keys entry %q must be a dotted JSON path", k)
		}
	}
	req.confirmKeys = append([]string(nil), spec.Confirm.JSONKeys...)
	var err error
	if req.confirmBody, err = compileOptional(spec.Confirm.Body, "confirm.body"); err != nil {
		return appRequest{}, err
	}
	return req, nil
}

// hasDotSegment reports a "." or ".." path segment.
func hasDotSegment(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// compileOptional compiles a bounded regex, or returns nil for "".
func compileOptional(expr, field string) (*regexp.Regexp, error) {
	if expr == "" {
		return nil, nil
	}
	if len(expr) > maxRuleRegexLen {
		return nil, fmt.Errorf("%s: regex longer than %d characters", field, maxRuleRegexLen)
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	return re, nil
}

// builtinApps is the embedded signature set; a parse failure is a build
// defect (the file is covered by tests), so fail loudly.
var builtinApps = func() []appSignature {
	sigs, err := parseAppData(builtinAppsYAML, "data/apps.yaml")
	if err != nil {
		panic("discovery: embedded app data is invalid: " + err.Error())
	}
	return sigs
}()
