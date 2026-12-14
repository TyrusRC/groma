package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/groma/internal/audit"
	"github.com/TyrusRC/groma/internal/authprofile"
	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/compliance"
	"github.com/TyrusRC/groma/internal/core"
)

// credMode is where the scan's credentials come from.
type credMode int

const (
	credNone     credMode = iota
	credAuthFile          // --auth profiles
	credLegacy            // --ssh-audit / --winrm-audit / --cred-scope (and multi-host --compliance) as before
	credEnv               // GROMA_SSH_* / GROMA_WINRM_* for a single-target scan
)

func (m credMode) String() string {
	switch m {
	case credAuthFile:
		return "--auth profiles"
	case credLegacy:
		return "legacy flags (GROMA_SSH_*/GROMA_WINRM_* credentials)"
	case credEnv:
		return "environment (single target)"
	default:
		return "none"
	}
}

// credentialPlan decides, per host, which credentials (if any) a scan may
// offer. Hosts no profile matches get none.
type credentialPlan struct {
	mode credMode
	set  *authprofile.Set
	// sshAudit runs the package audit over a matching SSH profile. Only the
	// legacy compliance-only mode (--compliance without --ssh-audit) has an
	// SSH profile without it.
	sshAudit bool
	// portGated runs an SSH audit only where an SSH port is open; false in
	// legacy mode, which tried every in-scope host as before.
	portGated bool
	policy    *compliance.Policy

	statsMu sync.Mutex
	stats   credentialStats
}

// credentialStats counts what the credentialed passes did, for the closing
// summary: a profile that matched but could not run is never silent.
type credentialStats struct {
	sshAudited, sshNoPort, sshFailed       int
	winrmAudited, winrmNoPort, winrmFailed int
	complianceRun, complianceFailed        int
	noProfile                              int
}

// activeCreds is the running scan's credential plan (nil = none).
var activeCreds *credentialPlan

// Audit entry points, swapped in tests so no real SSH/WinRM is needed.
var (
	auditSSH      = audit.Query
	auditWinRM    = audit.QueryWindows
	runCompliance = runCompliancePolicy
)

func (c *credentialPlan) active() bool {
	return c != nil && c.set != nil && len(c.set.Profiles) > 0
}

// forHost returns the first profile whose scope contains host, or nil.
func (c *credentialPlan) forHost(host string) *authprofile.Profile {
	if !c.active() {
		return nil
	}
	return c.set.Match(host)
}

// fingerprint identifies the plan for the checkpoint signature: the auth
// file content and every profile's settings, never a secret.
func (c *credentialPlan) fingerprint() string {
	if !c.active() {
		return "none"
	}
	return fmt.Sprintf("%d:%t:%t:%s", c.mode, c.sshAudit, c.portGated, c.set.Fingerprint())
}

// credentialedAuditRequested reports whether the scan may send credentials
// to any host (the plan reserves time for it).
func credentialedAuditRequested() bool { return activeCreds.active() }

// legacyCredFlags are the pre---auth credential flags; with --auth their
// settings belong in the profile file.
var legacyCredFlags = []string{
	"ssh-audit", "winrm-audit", "cred-scope", "ssh-port", "ssh-known-hosts",
	"ssh-insecure-host-key", "winrm-http", "winrm-insecure", "winrm-port",
}

// resolveCredentials builds the credential plan:
//
//   - --auth: the profile file, nothing else (legacy credential flags are refused);
//   - --ssh-audit / --winrm-audit / --cred-scope, or --compliance on several
//     hosts: exactly the historical behaviour, translated to one in-memory
//     profile (scope --cred-scope, or every target with a warning);
//   - otherwise GROMA_SSH_* / GROMA_WINRM_* in the environment apply to a
//     single-target scan only; on a multi-host scan they are ignored with a
//     note, never offered to a whole range.
func resolveCredentials(cmd *cobra.Command, hosts []string, policy *compliance.Policy, getenv func(string) string, notes io.Writer) (*credentialPlan, error) {
	changed := func(name string) bool {
		return cmd != nil && cmd.Flags().Lookup(name) != nil && cmd.Flags().Changed(name)
	}
	if scanAuthPath != "" {
		for _, n := range legacyCredFlags {
			if changed(n) {
				return nil, fmt.Errorf("--auth replaces --%s: put that setting in the auth file's profiles", n)
			}
		}
		set, err := authprofile.Load(scanAuthPath, authprofile.Env{Getenv: getenv, HomeDir: homeDir()})
		if err != nil {
			return nil, err
		}
		for _, w := range set.Warnings {
			fmt.Fprintf(notes, "groma: WARNING: %s\n", w)
		}
		if policy != nil && !set.HasSSH() {
			return nil, fmt.Errorf("--compliance runs over SSH, but no profile in %s has an ssh section", scanAuthPath)
		}
		warnInsecureProfiles(set, notes)
		return &credentialPlan{mode: credAuthFile, set: set, sshAudit: true, portGated: true, policy: policy}, nil
	}

	if scanSSHAudit || scanWinRM || scanCredScope != "" || (policy != nil && len(hosts) > 1) {
		return legacyCredentials(changed, hosts, policy, getenv, notes)
	}

	sshUser, winUser := getenv("GROMA_SSH_USER"), getenv("GROMA_WINRM_USER")
	if sshUser == "" && winUser == "" {
		if policy != nil {
			return nil, fmt.Errorf("--compliance needs SSH credentials: use --auth, or set GROMA_SSH_USER (with GROMA_SSH_KEY, GROMA_SSH_PASSWORD or an ssh-agent) for a single target")
		}
		return &credentialPlan{mode: credNone}, nil
	}
	if len(hosts) != 1 {
		fmt.Fprintln(notes, "groma: note: credentials in environment ignored for multi-host scans; use --auth")
		return &credentialPlan{mode: credNone}, nil
	}
	var ssh *authprofile.SSH
	if sshUser != "" {
		ssh = envSSH(changed, getenv)
		if ssh.InsecureHostKey && getenv("GROMA_SSH_PASSWORD") != "" {
			return nil, fmt.Errorf("refusing SSH password authentication with --ssh-insecure-host-key: a man-in-the-middle would capture the password; unset GROMA_SSH_PASSWORD and use key authentication (GROMA_SSH_KEY) or verify host keys")
		}
	}
	if policy != nil && ssh == nil {
		return nil, fmt.Errorf("--compliance needs SSH credentials: set GROMA_SSH_USER or use --auth")
	}
	var win *authprofile.WinRM
	if winUser != "" {
		win = envWinRM(getenv)
	}
	p, err := authprofile.ForHost("environment", hosts[0], ssh, win)
	if err != nil {
		return nil, err
	}
	set := &authprofile.Set{Profiles: []*authprofile.Profile{p}}
	warnInsecureProfiles(set, notes)
	fmt.Fprintf(notes, "groma: credentialed audit: using credentials from the environment for the single target %s\n", hosts[0])
	return &credentialPlan{mode: credEnv, set: set, sshAudit: true, portGated: true, policy: policy}, nil
}

// legacyCredentials translates the hidden pre---auth flags into one
// in-memory profile with exactly their historical behaviour.
func legacyCredentials(changed func(string) bool, hosts []string, policy *compliance.Policy, getenv func(string) string, notes io.Writer) (*credentialPlan, error) {
	var ssh *authprofile.SSH
	if scanSSHAudit || policy != nil {
		ssh = envSSH(changed, getenv)
	}
	var win *authprofile.WinRM
	if scanWinRM {
		win = envWinRM(getenv)
	}
	if ssh == nil && win == nil {
		return &credentialPlan{mode: credNone}, nil // --cred-scope alone sends nothing
	}
	nets, err := parseCredScope(scanCredScope)
	if err != nil {
		return nil, err
	}
	if err := validateCredentialPolicy(len(hosts), len(nets) > 0, getenv, notes); err != nil {
		return nil, err
	}
	var p *authprofile.Profile
	if len(nets) == 0 {
		p = authprofile.AllHosts(ssh, win)
	} else {
		scope := make([]string, 0, len(nets))
		for _, n := range nets {
			scope = append(scope, n.String())
		}
		if p, err = authprofile.ForScope("--cred-scope", scope, ssh, win); err != nil {
			return nil, err
		}
		_, out := splitByCredScope(hosts, nets)
		if len(out) > 0 {
			fmt.Fprintf(notes, "groma: --cred-scope: %d host(s) outside the scope are scanned without credentials\n", len(out))
		}
	}
	return &credentialPlan{
		mode:     credLegacy,
		set:      &authprofile.Set{Profiles: []*authprofile.Profile{p}},
		sshAudit: scanSSHAudit,
		policy:   policy,
	}, nil
}

// envSSH is the SSH reference built from GROMA_SSH_* and the --ssh-* flags.
// The key path and user are read now; the password and passphrase stay in
// the environment and are read at use time.
func envSSH(changed func(string) bool, getenv func(string) string) *authprofile.SSH {
	return &authprofile.SSH{
		User:             getenv("GROMA_SSH_USER"),
		KeyFile:          getenv("GROMA_SSH_KEY"),
		PasswordEnv:      "GROMA_SSH_PASSWORD",
		KeyPassphraseEnv: "GROMA_SSH_KEY_PASSPHRASE",
		Port:             scanSSHPort,
		PortExplicit:     changed("ssh-port"),
		KnownHosts:       scanSSHKnownHosts,
		InsecureHostKey:  scanSSHInsecureHostKey,
	}
}

// envWinRM is the WinRM reference built from GROMA_WINRM_* and --winrm-*.
func envWinRM(getenv func(string) string) *authprofile.WinRM {
	w := &authprofile.WinRM{
		User:        getenv("GROMA_WINRM_USER"),
		PasswordEnv: "GROMA_WINRM_PASSWORD",
		Transport:   authprofile.TransportHTTPS,
		Port:        authprofile.DefaultWinRMHTTPSPort,
		InsecureTLS: scanWinRMInsecure,
	}
	if scanWinRMHTTP {
		w.Transport, w.Port = authprofile.TransportHTTPSealed, authprofile.DefaultWinRMHTTPPort
	}
	if scanWinRMPort > 0 {
		w.Port = scanWinRMPort
	}
	return w
}

// validateCredentialPolicy refuses or warns about unsafe legacy credentialed
// audit combinations before any credential leaves the machine.
func validateCredentialPolicy(hostCount int, hasScope bool, getenv func(string) string, notes io.Writer) error {
	sshUsed := scanSSHAudit || scanCompliancePath != ""
	if sshUsed && scanSSHInsecureHostKey {
		if getenv("GROMA_SSH_PASSWORD") != "" {
			return fmt.Errorf("refusing SSH password authentication with --ssh-insecure-host-key: a man-in-the-middle would capture the password; unset GROMA_SSH_PASSWORD and use key authentication (GROMA_SSH_KEY) or verify host keys")
		}
		fmt.Fprintln(notes, "groma: WARNING: SSH host key verification is disabled (--ssh-insecure-host-key); the session is open to man-in-the-middle")
	}
	if scanWinRM && scanWinRMInsecure {
		fmt.Fprintln(notes, "groma: WARNING: WinRM TLS certificate verification is disabled (--winrm-insecure); the NTLM exchange is open to man-in-the-middle")
	}
	if hostCount > 1 && !hasScope {
		fmt.Fprintf(notes, "groma: WARNING: credentialed audit will offer your credentials to all %d target hosts; restrict it with --auth profiles\n", hostCount)
	}
	return nil
}

// warnInsecureProfiles prints one warning per profile that skips transport
// verification.
func warnInsecureProfiles(set *authprofile.Set, notes io.Writer) {
	for _, p := range set.Profiles {
		label := profileLabel(p)
		if p.SSH != nil && p.SSH.InsecureHostKey {
			fmt.Fprintf(notes, "groma: WARNING: %s: SSH host key verification is disabled; the session is open to man-in-the-middle\n", label)
		}
		if p.WinRM != nil && p.WinRM.InsecureTLS {
			fmt.Fprintf(notes, "groma: WARNING: %s: WinRM TLS certificate verification is disabled; the NTLM exchange is open to man-in-the-middle\n", label)
		}
	}
}

func profileLabel(p *authprofile.Profile) string {
	if p.Name != "" {
		return fmt.Sprintf("profile %q", p.Name)
	}
	return "profile [" + strings.Join(p.Scope, ", ") + "]"
}

func homeDir() string {
	h, _ := os.UserHomeDir()
	return h
}

// runCredentialedAudits runs the audits prof allows on host: the SSH package
// audit and compliance where an SSH port is open (any in legacy mode), and
// the WinRM inventory where its port is open. Failures warn and never drop
// the unauthenticated findings (fail open for findings, counted for the
// summary).
func runCredentialedAudits(ctx context.Context, host string, hd *hostDiscovery, prof *authprofile.Profile, checkList []*checks.Check) core.Findings {
	c := activeCreds
	var out core.Findings
	if prof.SSH != nil && (c.sshAudit || c.policy != nil) {
		port, ok := sshAuditPort(hd, prof.SSH, c.portGated)
		if !ok {
			c.count(func(s *credentialStats) { s.sshNoPort++ })
			if verbose {
				fmt.Fprintf(os.Stderr, "groma: %s: %s matches but no SSH port is open; SSH audit skipped\n", host, profileLabel(prof))
			}
		} else {
			creds, opts := prof.SSH.Credentials(os.Getenv), prof.SSH.Options(port)
			if c.sshAudit {
				obs, err := auditSSH(ctx, host, creds, opts)
				if err != nil {
					c.count(func(s *credentialStats) { s.sshFailed++ })
					fmt.Fprintf(os.Stderr, "groma: %s: credentialed audit skipped: %v\n", host, err)
					recordFailure(ctx, host, port, "tcp", "ssh", "ssh-audit", err)
				} else {
					c.count(func(s *credentialStats) { s.sshAudited++ })
					hd.inventory = append(hd.inventory, obs...)
					out = append(out, checks.Evaluate(checkList, obs)...)
				}
			}
			if c.policy != nil {
				fs, err := runCompliance(ctx, host, c.policy, creds, opts)
				if err != nil {
					c.count(func(s *credentialStats) { s.complianceFailed++ })
					fmt.Fprintf(os.Stderr, "groma: %s: compliance check skipped: %v\n", host, err)
					recordFailure(ctx, host, port, "tcp", "ssh", "compliance", err)
				} else {
					c.count(func(s *credentialStats) { s.complianceRun++ })
					out = append(out, fs...)
				}
			}
		}
	}
	if prof.WinRM != nil {
		if !winrmReady(hd, prof.WinRM, c.mode) {
			c.count(func(s *credentialStats) { s.winrmNoPort++ })
			if verbose {
				fmt.Fprintf(os.Stderr, "groma: %s: %s matches but WinRM port %d is not open; WinRM audit skipped\n", host, profileLabel(prof), prof.WinRM.Port)
			}
		} else {
			obs, err := auditWinRM(ctx, host, prof.WinRM.Credentials(os.Getenv), prof.WinRM.Options())
			if err != nil {
				c.count(func(s *credentialStats) { s.winrmFailed++ })
				fmt.Fprintf(os.Stderr, "groma: %s: WinRM audit skipped: %v\n", host, err)
				recordFailure(ctx, host, prof.WinRM.Port, "tcp", "winrm", "winrm-audit", err)
			} else {
				c.count(func(s *credentialStats) { s.winrmAudited++ })
				hd.inventory = append(hd.inventory, obs...)
				out = append(out, checks.Evaluate(checkList, obs)...)
			}
		}
	}
	return out
}

func (c *credentialPlan) count(fn func(*credentialStats)) {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	fn(&c.stats)
}

// sshAuditPort picks the port for the SSH audit: the profile's port when it
// is open; with the port left at its default, the first open port the
// fingerprint calls SSH. Ungated (legacy) mode always uses the configured
// port, as before.
func sshAuditPort(hd *hostDiscovery, s *authprofile.SSH, gated bool) (int, bool) {
	if !gated {
		return s.Port, true
	}
	svc := map[int]string{}
	for _, c := range hd.svcCandidates {
		if c.Protocol == "tcp" {
			svc[c.Port] = c.Service
		}
	}
	open := map[int]bool{}
	for _, r := range hd.portResults {
		if r.Open {
			open[r.Port] = true
		}
	}
	if open[s.Port] {
		return s.Port, true
	}
	if s.PortExplicit {
		return 0, false
	}
	results := append(hd.portResults[:0:0], hd.portResults...)
	sort.Slice(results, func(i, j int) bool { return results[i].Port < results[j].Port })
	for _, r := range results {
		if r.Open && (strings.Contains(strings.ToLower(svc[r.Port]), "ssh") || strings.HasPrefix(r.Banner, "SSH-")) {
			return r.Port, true
		}
	}
	return 0, false
}

// winrmReady reports whether the WinRM audit can run: legacy mode keeps the
// historical rule (5985 or 5986 open, or --winrm-port); a profile needs its
// own transport's port open (never a silent switch to the other transport).
func winrmReady(hd *hostDiscovery, w *authprofile.WinRM, mode credMode) bool {
	if mode == credLegacy {
		return hasWinRMPort(hd)
	}
	for _, r := range hd.portResults {
		if r.Open && r.Port == w.Port {
			return true
		}
	}
	return false
}

// countUnmatched records hosts with no profile, for the summary.
func (c *credentialPlan) countUnmatched(hosts []string) {
	if !c.active() {
		return
	}
	n := 0
	for _, h := range hosts {
		if c.set.Match(h) == nil {
			n++
		}
	}
	c.count(func(s *credentialStats) { s.noProfile = n })
}

// reportCredentialStats prints one closing line accounting for every
// credentialed pass, so an audit that could not run is visible.
func reportCredentialStats(w io.Writer) {
	c := activeCreds
	if !c.active() {
		return
	}
	c.statsMu.Lock()
	s := c.stats
	c.statsMu.Unlock()
	var parts []string
	if s.sshAudited+s.sshNoPort+s.sshFailed > 0 && c.sshAudit {
		parts = append(parts, fmt.Sprintf("SSH %d audited, %d failed, %d without an open SSH port", s.sshAudited, s.sshFailed, s.sshNoPort))
	}
	if c.policy != nil {
		parts = append(parts, fmt.Sprintf("compliance %d assessed, %d failed", s.complianceRun, s.complianceFailed))
	}
	if s.winrmAudited+s.winrmNoPort+s.winrmFailed > 0 {
		parts = append(parts, fmt.Sprintf("WinRM %d audited, %d failed, %d without the WinRM port open", s.winrmAudited, s.winrmFailed, s.winrmNoPort))
	}
	if s.noProfile > 0 {
		parts = append(parts, fmt.Sprintf("%d host(s) matched no profile (no credentials sent)", s.noProfile))
	}
	if len(parts) == 0 {
		return
	}
	fmt.Fprintf(w, "groma: credentialed audit (%s): %s\n", c.mode, strings.Join(parts, "; "))
}

// runCompliancePolicy opens its own SSH connection (same credential and
// host-key policy as the package audit) and evaluates the policy over it.
func runCompliancePolicy(ctx context.Context, host string, policy *compliance.Policy, creds audit.Credentials, opts audit.Options) (core.Findings, error) {
	client, err := audit.Dial(ctx, host, creds, opts)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	results, err := compliance.Evaluate(ctx, policy, &compliance.SSHExecutor{Client: client})
	if err != nil {
		return nil, fmt.Errorf("evaluating compliance policy: %w", err)
	}
	findings, unsupported, errored := compliance.ToFindings(host, results)
	if verbose {
		for _, r := range unsupported {
			fmt.Fprintf(os.Stderr, "groma: %s: compliance check %q (%s) not implemented, not scored\n", host, r.Item.Description, r.Item.Type)
		}
		for _, r := range errored {
			fmt.Fprintf(os.Stderr, "groma: %s: compliance check %q errored: %v\n", host, r.Item.Description, r.Err)
		}
	}
	if gap := complianceGap(len(errored), len(unsupported)); gap != nil {
		// An unscored check is unverified, not passed: one line always, the
		// per-check detail under -v, and a coverage gap so the gate fails closed.
		fmt.Fprintf(os.Stderr, "groma: %s: %v (-v lists them)\n", host, gap)
		recordFailure(ctx, host, opts.Port, "tcp", "ssh", "compliance", gap)
	}
	return findings, nil
}

// complianceGap describes the compliance checks that could not be scored,
// or nil when every check produced a result.
func complianceGap(errored, unsupported int) error {
	if errored == 0 && unsupported == 0 {
		return nil
	}
	return fmt.Errorf("compliance: %d check(s) errored and %d unsupported, not scored", errored, unsupported)
}
