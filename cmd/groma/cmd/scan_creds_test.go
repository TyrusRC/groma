package cmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/TyrusRC/groma/internal/audit"
	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/compliance"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/discovery"
)

const testSecret = "s3cr3t-value-never-printed"

// auditCalls records the stubbed credentialed audits.
type auditCalls struct {
	mu         sync.Mutex
	ssh        []string // host:port user password
	winrm      []string // host:port http user
	compliance []string
}

// stubAudits replaces the SSH/WinRM/compliance entry points for the test.
func stubAudits(t *testing.T) *auditCalls {
	t.Helper()
	calls := &auditCalls{}
	oldSSH, oldWin, oldComp := auditSSH, auditWinRM, runCompliance
	t.Cleanup(func() { auditSSH, auditWinRM, runCompliance = oldSSH, oldWin, oldComp })
	auditSSH = func(_ context.Context, host string, c audit.Credentials, o audit.Options) ([]checks.Observation, error) {
		calls.mu.Lock()
		defer calls.mu.Unlock()
		calls.ssh = append(calls.ssh, host+":"+strconv.Itoa(o.Port)+" "+c.User+" "+c.Password)
		return nil, nil
	}
	auditWinRM = func(_ context.Context, host string, c audit.WinCredentials, o audit.WinOptions) ([]checks.Observation, error) {
		calls.mu.Lock()
		defer calls.mu.Unlock()
		mode := "https"
		if o.HTTP {
			mode = "http"
		}
		calls.winrm = append(calls.winrm, host+":"+strconv.Itoa(o.Port)+" "+mode+" "+c.User)
		return nil, nil
	}
	runCompliance = func(_ context.Context, host string, _ *compliance.Policy, _ audit.Credentials, o audit.Options) (core.Findings, error) {
		calls.mu.Lock()
		defer calls.mu.Unlock()
		calls.compliance = append(calls.compliance, host+":"+strconv.Itoa(o.Port))
		return nil, nil
	}
	return calls
}

// writeAuthFile writes a 0600 auth file and points --auth at it.
func writeAuthFile(t *testing.T, doc string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "auth.yaml")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func openPorts(ports ...int) *hostDiscovery {
	hd := &hostDiscovery{}
	for _, p := range ports {
		hd.portResults = append(hd.portResults, discovery.PortResult{Port: p, Open: true, Checked: true})
	}
	return hd
}

func envMap(kv map[string]string) func(string) string {
	return func(k string) string { return kv[k] }
}

const authDoc = `version: 1
profiles:
  - name: linux
    scope: ["10.0.0.0/24"]
    ssh:
      user: auditor
      password_env: GROMA_TEST_SSH_PASS
  - name: windows
    scope: ["10.0.1.0/24", "*.corp.example.com"]
    winrm:
      user: CORP\auditor
      password_env: GROMA_TEST_WIN_PASS
`

func TestAuthProfileAuditsRunAutomaticallyWherePortIsOpen(t *testing.T) {
	resetScanState(t)
	calls := stubAudits(t)
	t.Setenv("GROMA_TEST_SSH_PASS", testSecret)
	t.Setenv("GROMA_TEST_WIN_PASS", testSecret)
	scanAuthPath = writeAuthFile(t, authDoc)
	hosts := []string{"10.0.0.5", "10.0.0.6", "10.0.1.9", "10.0.1.10", "app.corp.example.com", "10.9.9.9"}
	var notes bytes.Buffer
	plan, err := resolveCredentials(scanCmd, hosts, nil, os.Getenv, &notes)
	if err != nil {
		t.Fatal(err)
	}
	activeCreds = plan
	if plan.mode != credAuthFile || !plan.portGated || !credentialedAuditRequested() {
		t.Fatalf("plan: %+v", plan)
	}

	sshBanner := openPorts(2222)
	sshBanner.portResults[0].Banner = "SSH-2.0-OpenSSH_9.6"
	cases := map[string]*hostDiscovery{
		"10.0.0.5":             openPorts(22, 80), // SSH audit on 22
		"10.0.0.6":             sshBanner,         // default port closed, SSH identified on 2222
		"10.0.1.9":             openPorts(5986),   // WinRM over HTTPS
		"10.0.1.10":            openPorts(5985),   // only HTTP open: https profile does not switch
		"app.corp.example.com": openPorts(5986),   // hostname glob
		"10.9.9.9":             openPorts(22, 5986),
	}
	for _, h := range hosts {
		if p := activeCreds.forHost(h); p != nil {
			runCredentialedAudits(context.Background(), h, cases[h], p, nil)
		}
	}
	wantSSH := "10.0.0.5:22 auditor " + testSecret + ",10.0.0.6:2222 auditor " + testSecret
	if got := strings.Join(calls.ssh, ","); got != wantSSH {
		t.Errorf("ssh audits: %q, want %q", got, wantSSH)
	}
	wantWin := "10.0.1.9:5986 https CORP\\auditor,app.corp.example.com:5986 https CORP\\auditor"
	if got := strings.Join(calls.winrm, ","); got != wantWin {
		t.Errorf("winrm audits: %q, want %q", got, wantWin)
	}
	activeCreds.countUnmatched(hosts)
	var summary bytes.Buffer
	reportCredentialStats(&summary)
	for _, want := range []string{"SSH 2 audited", "WinRM 2 audited", "1 without the WinRM port open", "1 host(s) matched no profile"} {
		if !strings.Contains(summary.String(), want) {
			t.Errorf("summary %q lacks %q", summary.String(), want)
		}
	}
	if strings.Contains(notes.String()+summary.String(), testSecret) {
		t.Error("a secret reached the output")
	}
}

func TestAnalyzeHostNeverOffersCredentialsOutsideScope(t *testing.T) {
	resetScanState(t)
	calls := stubAudits(t)
	t.Setenv("GROMA_TEST_SSH_PASS", testSecret)
	t.Setenv("GROMA_TEST_WIN_PASS", testSecret)
	scanAuthPath = writeAuthFile(t, authDoc)
	plan, err := resolveCredentials(scanCmd, []string{"192.0.2.1", "10.0.0.5"}, nil, os.Getenv, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	activeCreds = plan
	scanTLSCheck, scanSSHAlgos, scanCheckDefaultCreds = false, false, false
	analyzeHost(context.Background(), "192.0.2.1", openPorts(22, 5986), nil)
	if len(calls.ssh)+len(calls.winrm) != 0 {
		t.Fatalf("a host outside every scope got credentials: %v %v", calls.ssh, calls.winrm)
	}
	analyzeHost(context.Background(), "10.0.0.5", openPorts(22), nil)
	if len(calls.ssh) != 1 {
		t.Fatalf("the in-scope host must be audited from analyzeHost: %v", calls.ssh)
	}
}

func TestComplianceRunsOnSSHProfileHosts(t *testing.T) {
	resetScanState(t)
	calls := stubAudits(t)
	t.Setenv("GROMA_TEST_SSH_PASS", testSecret)
	t.Setenv("GROMA_TEST_WIN_PASS", testSecret)
	scanAuthPath = writeAuthFile(t, authDoc)
	policy := &compliance.Policy{}
	plan, err := resolveCredentials(scanCmd, []string{"10.0.0.5", "10.0.1.9"}, policy, os.Getenv, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	activeCreds = plan
	for h, hd := range map[string]*hostDiscovery{"10.0.0.5": openPorts(22), "10.0.1.9": openPorts(22, 5986)} {
		runCredentialedAudits(context.Background(), h, hd, activeCreds.forHost(h), nil)
	}
	if got := strings.Join(calls.compliance, ","); got != "10.0.0.5:22" {
		t.Errorf("compliance must run only where an SSH profile matches: %q", got)
	}

	winOnly := "version: 1\nprofiles:\n  - scope: [10.0.1.0/24]\n    winrm: {user: a, password_env: GROMA_TEST_WIN_PASS}\n"
	scanAuthPath = writeAuthFile(t, winOnly)
	if _, err := resolveCredentials(scanCmd, []string{"10.0.1.9"}, policy, os.Getenv, io.Discard); err == nil {
		t.Error("--compliance with no SSH profile must be refused up front")
	}
}

func TestAuthRefusesLegacyCredentialFlags(t *testing.T) {
	resetScanState(t)
	t.Setenv("GROMA_TEST_SSH_PASS", testSecret)
	t.Setenv("GROMA_TEST_WIN_PASS", testSecret)
	if err := scanCmd.ParseFlags([]string{"--auth", writeAuthFile(t, authDoc), "--ssh-audit"}); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveCredentials(scanCmd, []string{"10.0.0.5"}, nil, os.Getenv, io.Discard); err == nil || !strings.Contains(err.Error(), "--ssh-audit") {
		t.Errorf("--auth with --ssh-audit must be refused: %v", err)
	}
}

func TestAuthFileModeIsEnforced(t *testing.T) {
	resetScanState(t)
	t.Setenv("GROMA_TEST_SSH_PASS", testSecret)
	t.Setenv("GROMA_TEST_WIN_PASS", testSecret)
	scanAuthPath = writeAuthFile(t, authDoc)
	if err := os.Chmod(scanAuthPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveCredentials(scanCmd, []string{"10.0.0.5"}, nil, os.Getenv, io.Discard); err == nil {
		t.Error("a world-readable auth file must be refused")
	}
}

func TestEnvironmentCredentialsOnlyForASingleTarget(t *testing.T) {
	resetScanState(t)
	calls := stubAudits(t)
	env := envMap(map[string]string{"GROMA_SSH_USER": "admin", "GROMA_SSH_PASSWORD": testSecret, "GROMA_WINRM_USER": "w", "GROMA_WINRM_PASSWORD": testSecret})

	var notes bytes.Buffer
	plan, err := resolveCredentials(scanCmd, []string{"10.0.0.5", "10.0.0.6"}, nil, env, &notes)
	if err != nil || plan.active() {
		t.Fatalf("multi-host: environment credentials must be ignored: %+v %v", plan, err)
	}
	if !strings.Contains(notes.String(), "credentials in environment ignored for multi-host scans; use --auth") {
		t.Errorf("missing note: %q", notes.String())
	}

	plan, err = resolveCredentials(scanCmd, []string{"10.0.0.5"}, nil, env, io.Discard)
	if err != nil || plan.mode != credEnv || !plan.portGated {
		t.Fatalf("single host: %+v %v", plan, err)
	}
	activeCreds = plan
	if activeCreds.forHost("10.0.0.6") != nil {
		t.Error("the environment profile is bound to the one target")
	}
	runCredentialedAudits(context.Background(), "10.0.0.5", openPorts(80), activeCreds.forHost("10.0.0.5"), nil)
	if len(calls.ssh)+len(calls.winrm) != 0 {
		t.Errorf("no audit without an open SSH/WinRM port: %v %v", calls.ssh, calls.winrm)
	}
	runCredentialedAudits(context.Background(), "10.0.0.5", openPorts(22, 5986), activeCreds.forHost("10.0.0.5"), nil)
	if len(calls.ssh) != 1 || len(calls.winrm) != 1 {
		t.Errorf("both audits run on the open ports: %v %v", calls.ssh, calls.winrm)
	}

	plan, err = resolveCredentials(scanCmd, []string{"10.0.0.5"}, nil, envMap(nil), io.Discard)
	if err != nil || plan.active() {
		t.Errorf("no environment, no credentials: %+v %v", plan, err)
	}
	if _, err := resolveCredentials(scanCmd, []string{"10.0.0.5"}, &compliance.Policy{}, envMap(nil), io.Discard); err == nil {
		t.Error("--compliance without any SSH credentials must be an error, not a silent skip")
	}
}

func TestLegacyFlagsKeepHistoricalBehaviour(t *testing.T) {
	resetScanState(t)
	calls := stubAudits(t)
	env := envMap(map[string]string{"GROMA_SSH_USER": "admin", "GROMA_SSH_KEY": "/k"})
	scanSSHAudit, scanCredScope = true, "10.0.0.0/24"

	var notes bytes.Buffer
	hosts := []string{"10.0.0.5", "10.0.1.5", "host.example.com"}
	plan, err := resolveCredentials(scanCmd, hosts, nil, env, &notes)
	if err != nil || plan.mode != credLegacy || plan.portGated {
		t.Fatalf("legacy plan: %+v %v", plan, err)
	}
	activeCreds = plan
	if activeCreds.forHost("10.0.1.5") != nil || activeCreds.forHost("host.example.com") != nil {
		t.Error("--cred-scope: hosts outside it (and hostnames) get no credentials")
	}
	if !strings.Contains(notes.String(), "2 host(s) outside the scope") {
		t.Errorf("scope note: %q", notes.String())
	}
	// Legacy SSH audit is attempted regardless of discovered ports, as before.
	runCredentialedAudits(context.Background(), "10.0.0.5", openPorts(80), activeCreds.forHost("10.0.0.5"), nil)
	if got := strings.Join(calls.ssh, ","); got != "10.0.0.5:22 admin " {
		t.Errorf("legacy ssh audit: %q", got)
	}

	// Without a scope every target gets the credentials, with a warning.
	scanCredScope = ""
	notes.Reset()
	if plan, err = resolveCredentials(scanCmd, hosts, nil, env, &notes); err != nil || plan.forHost("host.example.com") == nil {
		t.Fatalf("unscoped legacy: %v", err)
	}
	if !strings.Contains(notes.String(), "offer your credentials to all 3 target hosts") {
		t.Errorf("unscoped warning: %q", notes.String())
	}

	// --ssh-insecure-host-key with a password and no key is refused.
	scanSSHInsecureHostKey = true
	pwEnv := envMap(map[string]string{"GROMA_SSH_USER": "admin", "GROMA_SSH_PASSWORD": testSecret})
	if _, err := resolveCredentials(scanCmd, hosts, nil, pwEnv, io.Discard); err == nil {
		t.Error("password + insecure host key must be refused")
	}
	// ...and so is a password alongside a key: the password would still be
	// offered to whoever answers.
	pwKeyEnv := envMap(map[string]string{"GROMA_SSH_USER": "admin", "GROMA_SSH_PASSWORD": testSecret, "GROMA_SSH_KEY": "/k"})
	if _, err := resolveCredentials(scanCmd, hosts, nil, pwKeyEnv, io.Discard); err == nil {
		t.Error("password + key + insecure host key must be refused (legacy)")
	}
	scanSSHAudit, scanCredScope = false, ""
	if _, err := resolveCredentials(scanCmd, []string{"10.0.0.5"}, nil, pwKeyEnv, io.Discard); err == nil {
		t.Error("password + key + insecure host key must be refused (environment)")
	}
	scanSSHAudit = true

	// Legacy WinRM keeps the either-port rule.
	scanSSHInsecureHostKey, scanSSHAudit, scanWinRM = false, false, true
	winEnv := envMap(map[string]string{"GROMA_WINRM_USER": "w", "GROMA_WINRM_PASSWORD": testSecret})
	if activeCreds, err = resolveCredentials(scanCmd, []string{"10.0.0.5"}, nil, winEnv, io.Discard); err != nil {
		t.Fatal(err)
	}
	runCredentialedAudits(context.Background(), "10.0.0.5", openPorts(5985), activeCreds.forHost("10.0.0.5"), nil)
	if got := strings.Join(calls.winrm, ","); got != "10.0.0.5:5986 https w" {
		t.Errorf("legacy winrm: %q", got)
	}
}

func TestCredentialFingerprintIsInTheResumeSignature(t *testing.T) {
	resetScanState(t)
	t.Setenv("GROMA_TEST_SSH_PASS", testSecret)
	t.Setenv("GROMA_TEST_WIN_PASS", testSecret)
	activeCreds = nil
	base := scanSignature()
	scanAuthPath = writeAuthFile(t, authDoc)
	plan, err := resolveCredentials(scanCmd, []string{"10.0.0.5"}, nil, os.Getenv, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	activeCreds = plan
	withAuth := scanSignature()
	if withAuth == base || strings.Contains(withAuth, testSecret) {
		t.Fatalf("signature must change with --auth and never hold a secret: %q", withAuth)
	}
	scanAuthPath = writeAuthFile(t, strings.Replace(authDoc, "user: auditor", "user: other", 1))
	if activeCreds, err = resolveCredentials(scanCmd, []string{"10.0.0.5"}, nil, os.Getenv, io.Discard); err != nil {
		t.Fatal(err)
	}
	if scanSignature() == withAuth {
		t.Error("an auth file edit must change the signature")
	}
}

// A credentialed audit or compliance pass that fails is a coverage gap (the
// gate fails closed on it), never just a warning.
func TestCredentialedAuditFailuresAreCoverageGaps(t *testing.T) {
	resetScanState(t)
	stubAudits(t)
	t.Setenv("GROMA_TEST_SSH_PASS", testSecret)
	t.Setenv("GROMA_TEST_WIN_PASS", testSecret)
	scanAuthPath = writeAuthFile(t, authDoc)
	plan, err := resolveCredentials(scanCmd, []string{"10.0.0.5", "10.0.1.9"}, &compliance.Policy{}, os.Getenv, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	activeCreds = plan
	fail := errors.New("authentication failed")
	auditSSH = func(context.Context, string, audit.Credentials, audit.Options) ([]checks.Observation, error) {
		return nil, fail
	}
	auditWinRM = func(context.Context, string, audit.WinCredentials, audit.WinOptions) ([]checks.Observation, error) {
		return nil, fail
	}
	runCompliance = func(context.Context, string, *compliance.Policy, audit.Credentials, audit.Options) (core.Findings, error) {
		return nil, fail
	}
	var cov hostCoverage
	ctx := withCoverage(context.Background(), &cov)
	runCredentialedAudits(ctx, "10.0.0.5", openPorts(22), activeCreds.forHost("10.0.0.5"), nil)
	runCredentialedAudits(ctx, "10.0.1.9", openPorts(5986), activeCreds.forHost("10.0.1.9"), nil)
	var modules []string
	for _, g := range cov.list() {
		modules = append(modules, g.Module)
	}
	if got := strings.Join(modules, ","); got != "ssh-audit,compliance,winrm-audit" {
		t.Errorf("coverage gaps: %q, want ssh-audit,compliance,winrm-audit", got)
	}
}

func TestComplianceGapCountsUnscoredChecks(t *testing.T) {
	if complianceGap(0, 0) != nil {
		t.Error("every check scored: no gap")
	}
	if g := complianceGap(2, 1); g == nil || !strings.Contains(g.Error(), "2 check(s) errored and 1 unsupported") {
		t.Errorf("gap = %v", g)
	}
}
