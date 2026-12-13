// Package authprofile loads groma's credential profile file (`--auth`): which
// credentials may be offered to which hosts.
//
// The file is strict YAML: one document, unknown keys rejected, `version: 1`.
//
//	version: 1
//	profiles:
//	  - name: linux
//	    scope: ["10.0.0.0/24", "*.prod.example.com"]
//	    ssh:
//	      user: auditor
//	      key_file: ~/.ssh/groma_audit
//	      key_passphrase_env: GROMA_AUDIT_KEY_PASSPHRASE
//	  - scope: ["10.0.5.0/24"]
//	    winrm:
//	      user: CORP\auditor
//	      password_env: GROMA_AUDIT_WINRM_PASSWORD
//
// Security rules, all enforced at load time so nothing reaches a host on a
// bad file:
//   - no secret is ever written in the file: only *_env references (names of
//     environment variables) and key_file paths; a password/passphrase key is
//     an error, and the error never quotes the value;
//   - on unix the file must not be accessible by group or others (0600 or
//     stricter);
//   - profiles are tried in order and the first whose scope matches wins; a
//     host no profile matches gets no credentials at all (fail closed);
//   - an IP target only matches CIDR/IP scope entries and a hostname target
//     only matches hostname-glob entries: a name is never resolved to decide
//     whether credentials may be sent to it;
//   - SSH password authentication with insecure_host_key is refused.
package authprofile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/TyrusRC/groma/internal/audit"
)

// Version is the only file format version this package reads.
const Version = 1

// WinRM transports.
const (
	TransportHTTPS      = "https"
	TransportHTTPSealed = "http-sealed"
)

// Default ports.
const (
	DefaultSSHPort        = 22
	DefaultWinRMHTTPSPort = 5986
	DefaultWinRMHTTPPort  = 5985
)

// maxFileBytes bounds the auth file; a real one is a few hundred bytes.
const maxFileBytes = 1 << 20

// SSH is a profile's SSH credential reference. It never holds a secret:
// PasswordEnv and KeyPassphraseEnv name environment variables.
type SSH struct {
	User             string
	KeyFile          string // absolute path ("" = none)
	PasswordEnv      string // env var name ("" = none)
	KeyPassphraseEnv string // env var name ("" = none)
	Port             int
	// PortExplicit is false when the port was left at its default; the
	// scan may then use another port the host identifies as SSH.
	PortExplicit    bool
	KnownHosts      string // "" = ~/.ssh/known_hosts
	InsecureHostKey bool
}

// WinRM is a profile's WinRM credential reference.
type WinRM struct {
	User        string
	PasswordEnv string
	Transport   string // TransportHTTPS or TransportHTTPSealed
	Port        int    // effective port (defaulted from the transport)
	InsecureTLS bool
}

// Profile binds credentials to a host scope.
type Profile struct {
	Name  string
	Scope []string // as written (normalised)
	SSH   *SSH
	WinRM *WinRM

	prefixes []netip.Prefix
	globs    []string
	allHosts bool
}

// Set is an ordered list of profiles: the first match wins.
type Set struct {
	Profiles []*Profile
	// ContentHash is the SHA-256 of the auth file ("" for an in-memory set).
	ContentHash string
	// Warnings are non-fatal problems found while loading (printed by the
	// caller), e.g. an unenforceable file mode on Windows.
	Warnings []string
}

// Env is what loading needs from the process environment; tests substitute it.
type Env struct {
	Getenv  func(string) string
	HomeDir string
}

// ProcessEnv is the real environment.
func ProcessEnv() Env {
	home, _ := os.UserHomeDir()
	return Env{Getenv: os.Getenv, HomeDir: home}
}

// Load reads, permission-checks and parses the auth file at p.
func Load(p string, env Env) (*Set, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("auth file: %w", err)
	}
	defer f.Close()
	// Stat the open file, not the path: the checked file is the read file.
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("auth file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("auth file %s: not a regular file", p)
	}
	var warnings []string
	if w, err := checkMode(p, info.Mode(), runtime.GOOS); err != nil {
		return nil, err
	} else if w != "" {
		warnings = append(warnings, w)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("auth file %s: %w", p, err)
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("auth file %s: larger than %d bytes", p, maxFileBytes)
	}
	set, err := Parse(data, env)
	if err != nil {
		return nil, fmt.Errorf("auth file %s: %w", p, err)
	}
	set.Warnings = append(warnings, set.Warnings...)
	return set, nil
}

// checkMode refuses a file group or others can access on unix; elsewhere
// (Windows ACLs are not mode bits) it returns a warning instead.
func checkMode(p string, mode fs.FileMode, goos string) (warning string, err error) {
	if goos == "windows" {
		return fmt.Sprintf("auth file %s: file permissions cannot be verified on Windows; make sure only your account can read it", p), nil
	}
	if perm := mode.Perm(); perm&0o077 != 0 {
		return "", fmt.Errorf("auth file %s is accessible by group or others (mode %04o): run `chmod 600 %s`", p, perm, p)
	}
	return "", nil
}

// rawFile mirrors the YAML document.
type rawFile struct {
	Version  int          `yaml:"version"`
	Profiles []rawProfile `yaml:"profiles"`
}

type rawProfile struct {
	Name  string    `yaml:"name"`
	Scope []string  `yaml:"scope"`
	SSH   *rawSSH   `yaml:"ssh"`
	WinRM *rawWinRM `yaml:"winrm"`
}

type rawSSH struct {
	User             string `yaml:"user"`
	KeyFile          string `yaml:"key_file"`
	PasswordEnv      string `yaml:"password_env"`
	KeyPassphraseEnv string `yaml:"key_passphrase_env"`
	Port             *int   `yaml:"port"`
	KnownHosts       string `yaml:"known_hosts"`
	InsecureHostKey  bool   `yaml:"insecure_host_key"`
}

type rawWinRM struct {
	User        string `yaml:"user"`
	PasswordEnv string `yaml:"password_env"`
	Transport   string `yaml:"transport"`
	Port        *int   `yaml:"port"`
	InsecureTLS bool   `yaml:"insecure_tls"`
}

// secretKeys are keys that would hold a literal secret. They are rejected
// with a pointer to the *_env form before the strict decode would report
// them as merely unknown.
var secretKeys = map[string]string{
	"password":       "password_env",
	"passwd":         "password_env",
	"passphrase":     "key_passphrase_env",
	"key_passphrase": "key_passphrase_env",
	"secret":         "password_env",
	"token":          "password_env",
	"private_key":    "key_file",
	"key":            "key_file",
}

var (
	envNameRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	backtickRe  = regexp.MustCompile("`[^`]*`")
	hostLabelRe = regexp.MustCompile(`^[a-z0-9_*-]+$`)
)

// Parse parses and validates an auth file's content.
func Parse(data []byte, env Env) (*Set, error) {
	var root yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("empty file")
		}
		return nil, redactYAMLError(err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("the file must hold exactly one YAML document")
	}
	if err := rejectLiteralSecrets(&root); err != nil {
		return nil, err
	}

	var raw rawFile
	strict := yaml.NewDecoder(bytes.NewReader(data))
	strict.KnownFields(true)
	if err := strict.Decode(&raw); err != nil {
		return nil, redactYAMLError(err)
	}
	if raw.Version != Version {
		return nil, fmt.Errorf("version: want %d (got %d)", Version, raw.Version)
	}
	if len(raw.Profiles) == 0 {
		return nil, fmt.Errorf("profiles: at least one profile is required")
	}
	set := &Set{ContentHash: hashHex(data)}
	for i, rp := range raw.Profiles {
		p, err := buildProfile(rp, env)
		if err != nil {
			label := fmt.Sprintf("profiles[%d]", i)
			if rp.Name != "" {
				label += fmt.Sprintf(" (%s)", sanitize(rp.Name))
			}
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		set.Profiles = append(set.Profiles, p)
	}
	return set, nil
}

// redactYAMLError drops any quoted value from a YAML error (a type error
// quotes the offending scalar, which could be a secret typed in the wrong
// place) and keeps the line numbers.
func redactYAMLError(err error) error {
	return errors.New(backtickRe.ReplaceAllString(err.Error(), "`<redacted>`"))
}

// rejectLiteralSecrets walks every mapping and refuses a secret-holding key.
func rejectLiteralSecrets(n *yaml.Node) error {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if use, bad := secretKeys[strings.ToLower(strings.TrimSpace(k.Value))]; bad {
				return fmt.Errorf("line %d: %q would hold a literal secret; secrets are never stored in the auth file: use %s instead", k.Line, k.Value, use)
			}
		}
	}
	for _, c := range n.Content {
		if err := rejectLiteralSecrets(c); err != nil {
			return err
		}
	}
	return nil
}

func buildProfile(rp rawProfile, env Env) (*Profile, error) {
	p := &Profile{Name: sanitize(rp.Name)}
	if len(rp.Scope) == 0 {
		return nil, fmt.Errorf("scope: at least one CIDR, IP or hostname glob is required")
	}
	for _, s := range rp.Scope {
		if err := p.addScope(s); err != nil {
			return nil, err
		}
	}
	if rp.SSH == nil && rp.WinRM == nil {
		return nil, fmt.Errorf("an ssh or winrm section is required")
	}
	if rp.SSH != nil {
		s, err := buildSSH(*rp.SSH, env)
		if err != nil {
			return nil, fmt.Errorf("ssh: %w", err)
		}
		p.SSH = s
	}
	if rp.WinRM != nil {
		w, err := buildWinRM(*rp.WinRM, env)
		if err != nil {
			return nil, fmt.Errorf("winrm: %w", err)
		}
		p.WinRM = w
	}
	return p, nil
}

func buildSSH(r rawSSH, env Env) (*SSH, error) {
	s := &SSH{
		User:             strings.TrimSpace(r.User),
		PasswordEnv:      strings.TrimSpace(r.PasswordEnv),
		KeyPassphraseEnv: strings.TrimSpace(r.KeyPassphraseEnv),
		Port:             DefaultSSHPort,
		InsecureHostKey:  r.InsecureHostKey,
	}
	if err := validUser(s.User); err != nil {
		return nil, err
	}
	if r.Port != nil {
		if *r.Port < 1 || *r.Port > 65535 {
			return nil, fmt.Errorf("port %d out of range 1-65535", *r.Port)
		}
		s.Port, s.PortExplicit = *r.Port, true
	}
	if err := requireEnv("password_env", s.PasswordEnv, env); err != nil {
		return nil, err
	}
	if err := requireEnv("key_passphrase_env", s.KeyPassphraseEnv, env); err != nil {
		return nil, err
	}
	if kf := strings.TrimSpace(r.KeyFile); kf != "" {
		path, err := regularFile("key_file", kf, env)
		if err != nil {
			return nil, err
		}
		s.KeyFile = path
	}
	if s.KeyPassphraseEnv != "" && s.KeyFile == "" {
		return nil, fmt.Errorf("key_passphrase_env needs a key_file")
	}
	if s.InsecureHostKey && s.PasswordEnv != "" {
		return nil, fmt.Errorf("password authentication with insecure_host_key is refused: a man-in-the-middle would capture the password; use key_file (or an ssh-agent) or verify host keys")
	}
	if kh := strings.TrimSpace(r.KnownHosts); kh != "" {
		if s.InsecureHostKey {
			return nil, fmt.Errorf("known_hosts and insecure_host_key contradict each other")
		}
		path, err := regularFile("known_hosts", kh, env)
		if err != nil {
			return nil, err
		}
		s.KnownHosts = path
	}
	return s, nil
}

func buildWinRM(r rawWinRM, env Env) (*WinRM, error) {
	w := &WinRM{
		User:        strings.TrimSpace(r.User),
		PasswordEnv: strings.TrimSpace(r.PasswordEnv),
		Transport:   strings.ToLower(strings.TrimSpace(r.Transport)),
		InsecureTLS: r.InsecureTLS,
	}
	if err := validUser(w.User); err != nil {
		return nil, err
	}
	if w.PasswordEnv == "" {
		return nil, fmt.Errorf("password_env is required (WinRM uses NTLM password authentication)")
	}
	if err := requireEnv("password_env", w.PasswordEnv, env); err != nil {
		return nil, err
	}
	switch w.Transport {
	case "":
		w.Transport = TransportHTTPS
	case TransportHTTPS, TransportHTTPSealed:
	default:
		return nil, fmt.Errorf("transport %q: want %s or %s", sanitize(w.Transport), TransportHTTPS, TransportHTTPSealed)
	}
	if w.InsecureTLS && w.Transport != TransportHTTPS {
		return nil, fmt.Errorf("insecure_tls only applies to transport %s", TransportHTTPS)
	}
	w.Port = DefaultWinRMHTTPSPort
	if w.Transport == TransportHTTPSealed {
		w.Port = DefaultWinRMHTTPPort
	}
	if r.Port != nil {
		if *r.Port < 1 || *r.Port > 65535 {
			return nil, fmt.Errorf("port %d out of range 1-65535", *r.Port)
		}
		w.Port = *r.Port
	}
	return w, nil
}

func validUser(u string) error {
	if u == "" {
		return fmt.Errorf("user is required")
	}
	if len(u) > 256 || strings.ContainsFunc(u, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf("user contains control characters or is too long")
	}
	return nil
}

// requireEnv checks an *_env reference: a valid variable name that is set.
// The message names the variable, never its value; a value that is not a
// valid name (likely a secret pasted in the wrong place) is not quoted.
func requireEnv(field, name string, env Env) error {
	if name == "" {
		return nil
	}
	if !envNameRe.MatchString(name) {
		return fmt.Errorf("%s must name an environment variable (letters, digits and underscores; not the secret itself)", field)
	}
	if env.Getenv == nil || env.Getenv(name) == "" {
		return fmt.Errorf("%s: environment variable %s is not set", field, name)
	}
	return nil
}

// regularFile expands ~ and checks that the path is an existing regular file.
func regularFile(field, p string, env Env) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if env.HomeDir == "" {
			return "", fmt.Errorf("%s: cannot expand ~ (no home directory)", field)
		}
		p = filepath.Join(env.HomeDir, strings.TrimPrefix(p, "~"))
	}
	info, err := os.Stat(p)
	if err != nil {
		return "", fmt.Errorf("%s: %w", field, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s %s: not a regular file", field, p)
	}
	return p, nil
}

// addScope parses one scope entry: a CIDR, an IP address, or a hostname
// glob ('*' matches within one DNS label).
func (p *Profile) addScope(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("scope: empty entry")
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("scope %q: not a valid CIDR", sanitize(s))
		}
		pfx = unmapPrefix(pfx.Masked())
		p.prefixes = append(p.prefixes, pfx)
		p.Scope = append(p.Scope, pfx.String())
		return nil
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		a = a.WithZone("").Unmap()
		p.prefixes = append(p.prefixes, netip.PrefixFrom(a, a.BitLen()))
		p.Scope = append(p.Scope, a.String())
		return nil
	}
	g := strings.TrimSuffix(strings.ToLower(s), ".")
	for _, label := range strings.Split(g, ".") {
		if !hostLabelRe.MatchString(label) {
			return fmt.Errorf("scope %q: not a CIDR, IP address or hostname glob", sanitize(s))
		}
	}
	p.globs = append(p.globs, g)
	p.Scope = append(p.Scope, g)
	return nil
}

// unmapPrefix turns an IPv4-mapped IPv6 prefix into its IPv4 form, so it
// matches the plain IPv4 targets the scanner works with.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p
}

// Matches reports whether host is inside the profile's scope. An IP target
// is compared against CIDR/IP entries only and a hostname against hostname
// globs only.
func (p *Profile) Matches(host string) bool {
	if p.allHosts {
		return true
	}
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		a = a.WithZone("").Unmap()
		for _, pfx := range p.prefixes {
			if pfx.Contains(a) {
				return true
			}
		}
		return false
	}
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if name == "" {
		return false
	}
	for _, g := range p.globs {
		if globMatch(g, name) {
			return true
		}
	}
	return false
}

// globMatch matches label by label, so '*' never spans a dot:
// "*.example.com" matches "a.example.com" but not "a.b.example.com".
func globMatch(pattern, name string) bool {
	pl, nl := strings.Split(pattern, "."), strings.Split(name, ".")
	if len(pl) != len(nl) {
		return false
	}
	for i := range pl {
		if ok, err := path.Match(pl[i], nl[i]); err != nil || !ok {
			return false
		}
	}
	return true
}

// Match returns the first profile whose scope contains host, or nil: a host
// no profile matches gets no credentials.
func (s *Set) Match(host string) *Profile {
	if s == nil {
		return nil
	}
	for _, p := range s.Profiles {
		if p.Matches(host) {
			return p
		}
	}
	return nil
}

// HasSSH reports whether any profile carries SSH credentials.
func (s *Set) HasSSH() bool {
	if s == nil {
		return false
	}
	for _, p := range s.Profiles {
		if p.SSH != nil {
			return true
		}
	}
	return false
}

// Fingerprint is a digest of the file content and every profile's settings
// (never a secret value: only the names of the variables that hold them),
// for the resume checkpoint signature.
func (s *Set) Fingerprint() string {
	if s == nil || len(s.Profiles) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "content=%s", s.ContentHash)
	for _, p := range s.Profiles {
		fmt.Fprintf(&b, "|scope=%s,all=%t", strings.Join(p.Scope, ","), p.allHosts)
		if p.SSH != nil {
			s := p.SSH
			fmt.Fprintf(&b, "|ssh=%s,%s,%s,%s,%d,%t,%s,%t", s.User, s.KeyFile, s.PasswordEnv, s.KeyPassphraseEnv, s.Port, s.PortExplicit, s.KnownHosts, s.InsecureHostKey)
		}
		if p.WinRM != nil {
			w := p.WinRM
			fmt.Fprintf(&b, "|winrm=%s,%s,%s,%d,%t", w.User, w.PasswordEnv, w.Transport, w.Port, w.InsecureTLS)
		}
	}
	return hashHex([]byte(b.String()))
}

// AllHosts returns an in-memory profile that matches every target (the
// legacy --ssh-audit/--winrm-audit behaviour without --cred-scope).
func AllHosts(ssh *SSH, winrm *WinRM) *Profile {
	return &Profile{Name: "all targets", Scope: []string{"*"}, SSH: ssh, WinRM: winrm, allHosts: true}
}

// ForScope returns an in-memory profile for scope entries (CIDRs, IPs or
// hostname globs), with the same matching rules as the file.
func ForScope(name string, scope []string, ssh *SSH, winrm *WinRM) (*Profile, error) {
	p := &Profile{Name: name, SSH: ssh, WinRM: winrm}
	for _, s := range scope {
		if err := p.addScope(s); err != nil {
			return nil, err
		}
	}
	if len(p.Scope) == 0 {
		return nil, fmt.Errorf("scope: at least one entry is required")
	}
	return p, nil
}

// ForHost returns an in-memory profile matching exactly one target as
// given: an IP literal by address, a hostname by exact (case-insensitive)
// name, never by a wildcard.
func ForHost(name, host string, ssh *SSH, winrm *WinRM) (*Profile, error) {
	p := &Profile{Name: name, SSH: ssh, WinRM: winrm}
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		a = a.WithZone("").Unmap()
		p.prefixes = []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}
		p.Scope = []string{a.String()}
		return p, nil
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || strings.Contains(h, "*") {
		return nil, fmt.Errorf("invalid host %q", sanitize(host))
	}
	p.globs = []string{h}
	p.Scope = []string{h}
	return p, nil
}

// Credentials resolves the SSH secrets from the environment at use time.
func (s *SSH) Credentials(getenv func(string) string) audit.Credentials {
	c := audit.Credentials{User: s.User, PrivateKeyPath: s.KeyFile}
	if s.PasswordEnv != "" {
		c.Password = getenv(s.PasswordEnv)
	}
	if s.KeyPassphraseEnv != "" {
		c.PrivateKeyPassphrase = getenv(s.KeyPassphraseEnv)
	}
	return c
}

// Options is the SSH audit configuration for port.
func (s *SSH) Options(port int) audit.Options {
	return audit.Options{Port: port, KnownHostsPath: s.KnownHosts, InsecureSkipHostKeyVerify: s.InsecureHostKey}
}

// Credentials resolves the WinRM password from the environment at use time.
func (w *WinRM) Credentials(getenv func(string) string) audit.WinCredentials {
	return audit.WinCredentials{User: w.User, Password: getenv(w.PasswordEnv)}
}

// Options is the WinRM audit configuration.
func (w *WinRM) Options() audit.WinOptions {
	return audit.WinOptions{HTTP: w.Transport == TransportHTTPSealed, Port: w.Port, InsecureSkipVerify: w.InsecureTLS}
}

// Describe is a one-line, secret-free description of the SSH reference:
// secrets appear only as the name of the variable that holds them and
// whether it is set.
func (s *SSH) Describe(getenv func(string) string) string {
	parts := []string{"user " + sanitize(s.User), fmt.Sprintf("port %d", s.Port)}
	if !s.PortExplicit {
		parts[1] += " (or the port identified as SSH)"
	}
	var auth []string
	if s.KeyFile != "" {
		k := "key " + s.KeyFile
		if s.KeyPassphraseEnv != "" {
			k += " (passphrase " + envRef(s.KeyPassphraseEnv, getenv) + ")"
		}
		auth = append(auth, k)
	}
	if s.PasswordEnv != "" {
		auth = append(auth, "password "+envRef(s.PasswordEnv, getenv))
	}
	auth = append(auth, "ssh-agent if running")
	parts = append(parts, "auth: "+strings.Join(auth, ", "))
	if s.InsecureHostKey {
		parts = append(parts, "host key NOT verified")
	} else if s.KnownHosts != "" {
		parts = append(parts, "known_hosts "+s.KnownHosts)
	} else {
		parts = append(parts, "known_hosts ~/.ssh/known_hosts")
	}
	return strings.Join(parts, ", ")
}

// Describe is a one-line, secret-free description of the WinRM reference.
func (w *WinRM) Describe(getenv func(string) string) string {
	parts := []string{"user " + sanitize(w.User), "transport " + w.Transport, fmt.Sprintf("port %d", w.Port), "password " + envRef(w.PasswordEnv, getenv)}
	if w.InsecureTLS {
		parts = append(parts, "TLS certificate NOT verified")
	}
	return strings.Join(parts, ", ")
}

// envRef renders a secret reference as "******** from $NAME" or "$NAME
// (not set)"; the value itself is never shown.
func envRef(name string, getenv func(string) string) string {
	if getenv != nil && getenv(name) != "" {
		return "******** from $" + name
	}
	return "$" + name + " (not set)"
}

// sanitize strips control characters from file-supplied text before it is
// printed.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func hashHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
