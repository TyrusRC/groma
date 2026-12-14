package checks

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Probe is a check's optional active part: one bounded request/response
// exchange with a TCP service and matchers over what came back. It exists
// to confirm a misconfiguration the service itself admits to (an
// unauthenticated API answering a read-only query), the way a Nuclei
// network template does — but deliberately smaller and SAFE by
// construction:
//
//   - a probe check must declare info.safe: true, and the loader rejects a
//     payload that looks state-changing (HTTP methods other than
//     GET/HEAD/OPTIONS, Redis/memcached write or admin commands, ...);
//   - one connection, one optional payload, one bounded read (<= 64 KiB)
//     under a per-check timeout (<= 30 s), paced by the scan-wide rate
//     limiter and concurrency gate;
//   - no scripting, no multi-step flows, no exploitation. A check proves
//     exposure with a read-only request; it must never exploit, write,
//     delete, or crash anything.
type Probe struct {
	// Ports and Services select the targets: an open port listed here, or
	// whose identified service name is listed here. A check that also has
	// a service: selector needs both to hold; a check with only a service:
	// selector probes every port whose observation it matches.
	Ports    []int    `yaml:"ports,omitempty"`
	Services []string `yaml:"services,omitempty"`

	TLS     bool   `yaml:"tls,omitempty"`
	Timeout string `yaml:"timeout,omitempty"` // Go duration, default 5s, max 30s

	// Send is the payload, with {{Host}}, {{Port}} and {{Hostname}}
	// (host:port) substituted; SendHex is a raw hex payload. Neither set
	// means "read the greeting only".
	Send    string `yaml:"send,omitempty"`
	SendHex string `yaml:"send_hex,omitempty"`

	// ReadUntil stops reading once this string has been seen; ReadBytes
	// caps the read (default 8 KiB, max 64 KiB). Reading also stops at EOF
	// or the timeout — whatever arrived by then is matched.
	ReadUntil string `yaml:"read_until,omitempty"`
	ReadBytes int    `yaml:"read_bytes,omitempty"`

	// MatchersCondition combines the matchers: "and" (default) or "or".
	MatchersCondition string    `yaml:"matchers-condition,omitempty"`
	Matchers          []Matcher `yaml:"matchers"`

	payload []byte
	timeout time.Duration
}

// Matcher is one test over the probe response.
type Matcher struct {
	Type   string   `yaml:"type"` // word | regex | status
	Words  []string `yaml:"words,omitempty"`
	Regex  []string `yaml:"regex,omitempty"`
	Status []int    `yaml:"status,omitempty"` // HTTP status code of an "HTTP/x.y NNN" response

	// Condition combines this matcher's values: "or" (default) or "and".
	Condition       string `yaml:"condition,omitempty"`
	Negative        bool   `yaml:"negative,omitempty"`
	CaseInsensitive bool   `yaml:"case-insensitive,omitempty"`

	compiled []*regexp.Regexp
}

// Probe limits.
const (
	DefaultProbeReadBytes = 8 << 10
	MaxProbeReadBytes     = 64 << 10
	DefaultProbeTimeout   = 5 * time.Second
	MaxProbeTimeout       = 30 * time.Second
	maxProbePayload       = 4 << 10
	maxProbePorts         = 64
	maxProbeMatchers      = 16
	maxMatcherValues      = 32
	maxMatcherValueLen    = 512
)

const (
	matcherWord   = "word"
	matcherRegex  = "regex"
	matcherStatus = "status"
	conditionAnd  = "and"
	conditionOr   = "or"
)

// httpRequestLine recognizes an HTTP/1.x request line at the start of a payload.
var httpRequestLine = regexp.MustCompile(`^([A-Za-z]+) \S+ HTTP/1\.[01]\r?\n`)

// safeHTTPMethods are the only request methods a probe may send.
var safeHTTPMethods = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true}

// unsafePayload matches tokens that change or destroy state on common
// services (Redis, memcached, SQL, shells) or run code. It is a guardrail
// against an obviously destructive check, not a proof of safety — that is
// what review and info.safe are for.
var unsafePayload = regexp.MustCompile(`(?i)\b(flushall|flushdb|shutdown|config\s+set|config\s+rewrite|slaveof|replicaof|module\s+load|debug|eval|evalsha|script\s+load|function\s+load|flush_all|del|set|delete|incr|decr|append|prepend|cas|touch|drop|truncate|insert|update|alter|rm\s+-|mkfs|reboot|kill|hset|hdel|sadd|srem|lpush|rpush|lpop|rpop|setex|psetex|setnx|mset|expire|pexpire|rename|save|bgsave|bgrewriteaof|migrate|acl\s+setuser|config\s+resetstat|crst|srst|restore|swapdb|replace|add)\b`)

// httpRequestLines matches every request line of a payload, so a second
// pipelined request (POST/DELETE after a GET) cannot hide behind the first.
var httpRequestLines = regexp.MustCompile(`(?m)^([A-Za-z]+) \S+ HTTP/1\.[01]\r?$`)

// probeTemplateToken matches a {{...}} placeholder in Send.
var probeTemplateToken = regexp.MustCompile(`\{\{[^}]*\}\}`)

var knownProbeTokens = map[string]bool{"{{Host}}": true, "{{Port}}": true, "{{Hostname}}": true}

func validateProbe(c *Check) error {
	p := c.Probe
	if !c.Info.Safe {
		return fmt.Errorf("a probe check must declare info.safe: true (probe checks must be read-only and must never exploit)")
	}
	if len(p.Ports) == 0 && len(p.Services) == 0 && c.Service.Product == "" && c.Service.CPE == "" {
		return fmt.Errorf("probe: needs ports, services, or a service: selector to choose its targets")
	}
	if c.Service.Product == "" && c.Service.CPE == "" && c.Service.hasVersionConstraint() {
		return fmt.Errorf("service: a version constraint needs service.product or service.cpe")
	}
	if len(p.Ports) > maxProbePorts {
		return fmt.Errorf("probe.ports: at most %d ports", maxProbePorts)
	}
	for _, port := range p.Ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("probe.ports: %d is not a TCP port", port)
		}
	}
	for i, s := range p.Services {
		p.Services[i] = strings.ToLower(strings.TrimSpace(s))
		if p.Services[i] == "" {
			return fmt.Errorf("probe.services[%d]: empty service name", i)
		}
	}
	if err := p.resolveTimeout(); err != nil {
		return err
	}
	switch {
	case p.ReadBytes == 0:
		p.ReadBytes = DefaultProbeReadBytes
	case p.ReadBytes < 0 || p.ReadBytes > MaxProbeReadBytes:
		return fmt.Errorf("probe.read_bytes: %d out of range 1..%d", p.ReadBytes, MaxProbeReadBytes)
	}
	if len(p.ReadUntil) > maxMatcherValueLen {
		return fmt.Errorf("probe.read_until: longer than %d bytes", maxMatcherValueLen)
	}
	if err := p.resolvePayload(); err != nil {
		return err
	}
	cond, err := normalizeCondition("probe.matchers-condition", p.MatchersCondition, conditionAnd)
	if err != nil {
		return err
	}
	p.MatchersCondition = cond
	if len(p.Matchers) == 0 {
		return fmt.Errorf("probe.matchers: at least one matcher is required")
	}
	if len(p.Matchers) > maxProbeMatchers {
		return fmt.Errorf("probe.matchers: at most %d matchers", maxProbeMatchers)
	}
	for i := range p.Matchers {
		if err := p.Matchers[i].validate(); err != nil {
			return fmt.Errorf("probe.matchers[%d]: %w", i, err)
		}
	}
	return nil
}

func (p *Probe) resolveTimeout() error {
	if p.Timeout == "" {
		p.timeout = DefaultProbeTimeout
		return nil
	}
	d, err := time.ParseDuration(p.Timeout)
	if err != nil {
		return fmt.Errorf("probe.timeout: %w", err)
	}
	if d <= 0 || d > MaxProbeTimeout {
		return fmt.Errorf("probe.timeout: %s out of range (0, %s]", d, MaxProbeTimeout)
	}
	p.timeout = d
	return nil
}

// resolvePayload decodes the payload and applies the safety rules.
func (p *Probe) resolvePayload() error {
	if p.Send != "" && p.SendHex != "" {
		return fmt.Errorf("probe.send and probe.send_hex are mutually exclusive")
	}
	if p.SendHex != "" {
		raw, err := hex.DecodeString(strings.Join(strings.Fields(p.SendHex), ""))
		if err != nil {
			return fmt.Errorf("probe.send_hex: %w", err)
		}
		p.payload = raw
	} else {
		for _, tok := range probeTemplateToken.FindAllString(p.Send, -1) {
			if !knownProbeTokens[tok] {
				return fmt.Errorf("probe.send: unknown placeholder %s (want {{Host}}, {{Port}} or {{Hostname}})", tok)
			}
		}
		p.payload = []byte(p.Send)
	}
	if len(p.payload) > maxProbePayload {
		return fmt.Errorf("probe payload: larger than %d bytes", maxProbePayload)
	}
	return checkPayloadSafe(string(p.payload))
}

// checkPayloadSafe rejects payloads that would change state on the target.
func checkPayloadSafe(payload string) error {
	if httpRequestLine.MatchString(payload) {
		for _, m := range httpRequestLines.FindAllStringSubmatch(payload, -1) {
			if !safeHTTPMethods[m[1]] {
				return fmt.Errorf("probe payload: HTTP method %s is not allowed (only GET, HEAD, OPTIONS)", m[1])
			}
		}
		// Request headers and path are free text (a path such as
		// /v1/agent/self must not trip the command denylist); only the
		// method decides whether an HTTP request changes state.
		return nil
	}
	if tok := unsafePayload.FindString(payload); tok != "" {
		return fmt.Errorf("probe payload: %q looks state-changing; probe checks must be read-only", tok)
	}
	return nil
}

func normalizeCondition(field, v, def string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return def, nil
	case conditionAnd:
		return conditionAnd, nil
	case conditionOr:
		return conditionOr, nil
	default:
		return "", fmt.Errorf("%s: %q (want and or or)", field, v)
	}
}

func (m *Matcher) validate() error {
	cond, err := normalizeCondition("condition", m.Condition, conditionOr)
	if err != nil {
		return err
	}
	m.Condition = cond
	var values int
	switch m.Type {
	case matcherWord:
		if len(m.Regex) > 0 || len(m.Status) > 0 {
			return fmt.Errorf("a word matcher takes only words")
		}
		values = len(m.Words)
		for _, w := range m.Words {
			if w == "" || len(w) > maxMatcherValueLen {
				return fmt.Errorf("words: empty or longer than %d bytes", maxMatcherValueLen)
			}
		}
	case matcherRegex:
		if len(m.Words) > 0 || len(m.Status) > 0 {
			return fmt.Errorf("a regex matcher takes only regex")
		}
		values = len(m.Regex)
		m.compiled = m.compiled[:0]
		for _, expr := range m.Regex {
			if len(expr) > maxMatcherValueLen {
				return fmt.Errorf("regex: longer than %d bytes", maxMatcherValueLen)
			}
			if m.CaseInsensitive {
				expr = "(?i)" + expr
			}
			// RE2: matching is linear in the input, so a check cannot
			// stall the scanner with a catastrophic-backtracking pattern.
			re, err := regexp.Compile(expr)
			if err != nil {
				return fmt.Errorf("regex: %w", err)
			}
			m.compiled = append(m.compiled, re)
		}
	case matcherStatus:
		if len(m.Words) > 0 || len(m.Regex) > 0 {
			return fmt.Errorf("a status matcher takes only status")
		}
		values = len(m.Status)
		for _, s := range m.Status {
			if s < 100 || s > 599 {
				return fmt.Errorf("status: %d is not an HTTP status code", s)
			}
		}
	default:
		return fmt.Errorf("type %q (want word, regex or status)", m.Type)
	}
	if values == 0 {
		return fmt.Errorf("a %s matcher needs at least one value", m.Type)
	}
	if values > maxMatcherValues {
		return fmt.Errorf("at most %d values per matcher", maxMatcherValues)
	}
	return nil
}

// httpStatusLine extracts the status code of an HTTP/1.x or HTTP/2 status line.
var httpStatusLine = regexp.MustCompile(`^HTTP/\d(?:\.\d)? (\d{3})`)

// match evaluates the matcher against resp and returns whether it holds
// and, for a positive match, a short description of what matched.
func (m *Matcher) match(resp []byte) (bool, string) {
	results := make([]bool, 0, maxMatcherValues)
	var hit string
	record := func(ok bool, what string) {
		results = append(results, ok)
		if ok && hit == "" {
			hit = what
		}
	}
	switch m.Type {
	case matcherWord:
		hay := string(resp)
		if m.CaseInsensitive {
			hay = strings.ToLower(hay)
		}
		for _, w := range m.Words {
			needle := w
			if m.CaseInsensitive {
				needle = strings.ToLower(w)
			}
			record(strings.Contains(hay, needle), fmt.Sprintf("word %q", w))
		}
	case matcherRegex:
		for _, re := range m.compiled {
			loc := re.Find(resp)
			record(loc != nil, fmt.Sprintf("regex %q", string(loc)))
		}
	case matcherStatus:
		code := ""
		if sm := httpStatusLine.FindSubmatch(resp); sm != nil {
			code = string(sm[1])
		}
		for _, s := range m.Status {
			record(code == fmt.Sprint(s), "status "+code)
		}
	}
	ok := combine(m.Condition, results)
	if m.Negative {
		return !ok, fmt.Sprintf("no %s match", m.Type)
	}
	return ok, hit
}

func combine(condition string, results []bool) bool {
	if len(results) == 0 {
		return false
	}
	for _, r := range results {
		if condition == conditionAnd && !r {
			return false
		}
		if condition == conditionOr && r {
			return true
		}
	}
	return condition == conditionAnd
}

// matchResponse evaluates every matcher under MatchersCondition. It
// returns the descriptions of the matchers that held.
func (p *Probe) matchResponse(resp []byte) (bool, []string) {
	results := make([]bool, 0, len(p.Matchers))
	var hits []string
	for i := range p.Matchers {
		ok, what := p.Matchers[i].match(resp)
		results = append(results, ok)
		if ok {
			hits = append(hits, what)
		}
	}
	return combine(p.MatchersCondition, results), hits
}
