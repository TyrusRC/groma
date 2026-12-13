package cmd

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/groma/internal/audit"
	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/compliance"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/haruspex"
	"github.com/TyrusRC/groma/internal/history"
	"github.com/TyrusRC/groma/internal/intel"
	"github.com/TyrusRC/groma/internal/reporting"
	"github.com/TyrusRC/groma/internal/targets"
	"github.com/TyrusRC/groma/internal/updater"
)

var (
	scanPorts           string
	scanFast            bool
	scanChecksDir       string
	scanFormat          string
	scanFailOn          string
	scanFailOnUnproven  bool
	scanScanType        string
	scanPing            bool
	scanUDP             bool
	scanTimeout         time.Duration
	scanConcurrency     int
	scanHostConcurrency int
	scanTargetFile      string
	scanRate            int
	scanHaruspexURL     string
	scanHaruspex        bool
	scanCredScope       string
	scanNoTriage        bool
	scanResume          string

	scanSSHAudit           bool
	scanSSHPort            int
	scanSSHKnownHosts      string
	scanSSHInsecureHostKey bool

	scanWinRM         bool
	scanWinRMHTTP     bool
	scanWinRMInsecure bool
	scanWinRMPort     int

	scanCheckDefaultCreds bool

	scanTLSCheck bool
	scanSSHAlgos bool

	scanCompliancePath string

	scanNVD      bool
	scanNVDKey   string // resolved from the environment in runScan, never from a flag
	scanNVDCache string

	scanIntel        bool
	scanIntelOffline bool
	scanIntelCache   string
	scanFailOnKEV    bool
	scanFailOnEPSS   float64

	scanNoAppProbe bool
	scanOffline    bool
	scanAutoUpdate bool
)

var scanCmd = &cobra.Command{
	Use:   "scan <host|CIDR|range> [target...]",
	Short: "Scan hosts, subnets (CIDR), or IP ranges for open ports, services, and known vulnerabilities",
	Args:  cobra.ArbitraryArgs,
	RunE:  runScan,
}

func init() {
	scanCmd.Flags().StringVar(&scanPorts, "ports", "", "explicit port list/range (nmap format, e.g. \"80,443\" or \"1-1000\"); overrides --fast")
	scanCmd.Flags().BoolVar(&scanFast, "fast", false, "scan only a top-N ports subset instead of the full 1-65535 default (quicker, NOT exhaustive)")
	scanCmd.Flags().StringVar(&scanChecksDir, "checks", "", "extra directory of check YAML files, added to the bundled and installed checks (overrides by id)")
	scanCmd.Flags().StringVar(&scanFormat, "format", "text", "output format: text, json, sarif, csv, html")
	scanCmd.Flags().StringVar(&scanFailOn, "fail-on", "", "exit code 2 if a finding at or above this severity is found (none|low|medium|high|critical); unproven version-based findings are excluded unless --fail-on-unproven")
	scanCmd.Flags().BoolVar(&scanFailOnUnproven, "fail-on-unproven", false, "also count unproven (version-based, possibly backport-patched) findings toward --fail-on")
	scanCmd.Flags().DurationVar(&scanTimeout, "timeout", 5*time.Minute, "scan timeout budget per host")
	scanCmd.Flags().IntVar(&scanConcurrency, "concurrency", 0, "max in-flight connections across the whole scan (0 = auto, ulimit-aware)")
	scanCmd.Flags().IntVar(&scanHostConcurrency, "host-concurrency", 0, "how many hosts to analyse in parallel (0 = auto); the native scanner's connection budget is bounded globally and separately")
	scanCmd.Flags().StringVar(&scanTargetFile, "target-file", "", "read additional targets (one host/CIDR/range per line; '-' reads stdin) in addition to any given as arguments")
	scanCmd.Flags().StringVar(&scanScanType, "scan-type", "auto", "scan type: auto/connect (TCP-connect, no privileges) or syn (raw-socket half-open scan: Linux, IPv4, needs root/CAP_NET_RAW; falls back to connect otherwise)")
	scanCmd.Flags().BoolVar(&scanPing, "ping", false, "host discovery: skip targets that don't answer a quick TCP probe (faster on sparse subnets; a host firewalled on all common ports will be skipped, so off by default)")
	scanCmd.Flags().BoolVar(&scanUDP, "udp", true, "probe common UDP services (DNS, NTP, SNMP) with protocol-specific probes (on by default; only ports that give a valid reply are reported — no blind UDP sweep)")
	scanCmd.Flags().IntVar(&scanRate, "rate", 0, "max new connections/sec, spread evenly (0 = unlimited). Set it to scan a host gently enough not to trip a rate-based block.")
	scanCmd.Flags().BoolVar(&scanHaruspex, "haruspex", false, "opt in to Haruspex triage: send findings to a Haruspex decision server and annotate them (off by default; also enabled by GROMA_HARUSPEX=1 or --haruspex-url)")
	scanCmd.Flags().StringVar(&scanHaruspexURL, "haruspex-url", "", "Haruspex decision server base URL (implies --haruspex; default: http://127.0.0.1:3000, or GROMA_HARUSPEX_URL)")
	scanCmd.Flags().StringVar(&scanCredScope, "cred-scope", "", "comma-separated CIDRs/IPs: credentialed audits (--ssh-audit, --winrm-audit, --compliance) run only on hosts inside this list; other hosts are scanned without credentials")
	scanCmd.Flags().StringVar(&scanResume, "resume", "", "checkpoint file: finished hosts are appended as they complete, and hosts already in it are skipped on re-run (an interrupted large scan continues instead of restarting)")
	scanCmd.Flags().BoolVar(&scanNoAppProbe, "no-app-probe", false, "skip the web-application version probe (up to 4 extra GETs per web port; also GROMA_NO_APP_PROBE=1)")
	scanCmd.Flags().BoolVar(&scanNoHistory, "no-history", false, "do not save this scan to the local history (also GROMA_NO_HISTORY=1)")
	scanCmd.Flags().IntVar(&scanHistoryKeep, "history-keep", history.DefaultKeep, "scans to keep in the history per target set")
	scanCmd.Flags().BoolVar(&scanAllowIncompleteBaseline, "allow-incomplete-baseline", false, "allow an incomplete earlier scan as the baseline for webhook new/resolved counts")
	scanCmd.Flags().StringArrayVar(&scanWebhooks, "webhook", nil, "POST a JSON scan summary to this URL (repeatable; also GROMA_WEBHOOK_URL; https only unless loopback or --webhook-insecure; sign with GROMA_WEBHOOK_SECRET)")
	scanCmd.Flags().BoolVar(&scanWebhookInsecure, "webhook-insecure", false, "allow plain http:// webhooks to non-loopback hosts")
	scanCmd.Flags().StringVar(&scanWebhookFormat, "webhook-format", "generic", "webhook payload: generic or slack")
	scanCmd.Flags().StringVar(&scanNotifyOn, "notify-on", "new-high", "when to post webhooks: new-high (new high/critical or newly-KEV findings), new (any new finding), always")
	scanCmd.Flags().BoolVar(&scanNoTriage, "no-triage", false, "deprecated no-op unless Haruspex is opted in: forces triage off")
	scanCmd.Flags().BoolVar(&scanSSHAudit, "ssh-audit", false, "credentialed local check: SSH into the host and version-match its installed packages (needs GROMA_SSH_USER + GROMA_SSH_PASSWORD/GROMA_SSH_KEY env vars, or a running ssh-agent; never auto-enabled by the environment)")
	scanCmd.Flags().IntVar(&scanSSHPort, "ssh-port", 22, "SSH port for --ssh-audit")
	scanCmd.Flags().StringVar(&scanSSHKnownHosts, "ssh-known-hosts", "", "known_hosts path for --ssh-audit host key verification (default: ~/.ssh/known_hosts)")
	scanCmd.Flags().BoolVar(&scanSSHInsecureHostKey, "ssh-insecure-host-key", false, "skip SSH host key verification for --ssh-audit (opt-in, lab/first-connect targets only — vulnerable to MITM)")
	scanCmd.Flags().BoolVar(&scanWinRM, "winrm-audit", false, "credentialed Windows check: inventory installed products over WinRM and version-match them (needs GROMA_WINRM_USER + GROMA_WINRM_PASSWORD env vars; runs only on hosts with 5985/5986 open)")
	scanCmd.Flags().BoolVar(&scanWinRMHTTP, "winrm-http", false, "use plaintext WinRM on 5985 (NTLM-sealed) instead of HTTPS on 5986")
	scanCmd.Flags().BoolVar(&scanWinRMInsecure, "winrm-insecure", false, "skip WinRM HTTPS certificate verification (opt-in, lab targets only — vulnerable to MITM)")
	scanCmd.Flags().IntVar(&scanWinRMPort, "winrm-port", 0, "WinRM port for --winrm-audit (default 5986, or 5985 with --winrm-http)")
	scanCmd.Flags().BoolVar(&scanCheckDefaultCreds, "check-default-creds", true, "bounded default-credential check for discovered services (on by default; --check-default-creds=false to skip); well-known vendor defaults only, stops on first hit, never sprays")
	scanCmd.Flags().BoolVar(&scanTLSCheck, "tls-check", true, "inspect TLS ports for expired/self-signed certificates and deprecated protocols (TLS 1.0/1.1); on by default, actively-proven findings only")
	scanCmd.Flags().BoolVar(&scanSSHAlgos, "ssh-algos", true, "inspect SSH servers for deprecated key-exchange/cipher/MAC algorithms via a pre-auth KEXINIT read; on by default")
	scanCmd.Flags().StringVar(&scanCompliancePath, "compliance", "", "path to a Tenable .audit CIS/DISA-STIG compliance policy to run over SSH (needs the same GROMA_SSH_* credentials as --ssh-audit; CMD_EXEC and FILE_CHECK only — see internal/compliance)")
	scanCmd.Flags().BoolVar(&scanNVD, "nvd", true, "query the NIST NVD API for CVEs matching discovered service CPEs (on by default, fail-open and cached; --nvd=false to skip for a fully offline scan; set the NVD_API_KEY environment variable for higher rate limits)")
	// Deprecated: a flag value leaks into the process list and shell history.
	scanCmd.Flags().String("nvd-api-key", "", "removed: set the NVD_API_KEY environment variable instead")
	scanCmd.Flags().StringVar(&scanNVDCache, "nvd-cache", "", "directory to cache NVD responses (default: $HOME/.cache/groma/nvd)")
	scanCmd.Flags().BoolVar(&scanIntel, "intel", true, "enrich CVE findings with CISA KEV (known exploited) and FIRST EPSS (exploit probability) data and rank by them (on by default, fail-open and cached 24h; --intel=false to skip)")
	scanCmd.Flags().BoolVar(&scanIntelOffline, "intel-offline", false, "use only cached KEV/EPSS data (any age), never fetch")
	scanCmd.Flags().StringVar(&scanIntelCache, "intel-cache", "", "directory to cache KEV/EPSS data (default: $HOME/.cache/groma/intel)")
	scanCmd.Flags().BoolVar(&scanFailOnKEV, "fail-on-kev", false, "exit code 2 if any finding is listed in the CISA Known Exploited Vulnerabilities catalog (unproven findings excluded unless --fail-on-unproven)")
	scanCmd.Flags().BoolVar(&scanOffline, "offline", false, "make no update or lookup network calls: no NVD queries, KEV/EPSS from cache only, no automatic check-bundle update (webhooks and Haruspex still run if you configure them)")
	scanCmd.Flags().BoolVar(&scanAutoUpdate, "auto-update", true, "refresh the check bundle before scanning when the last update is older than GROMA_AUTO_UPDATE_INTERVAL (default 24h); fail-open, at most 15s (also GROMA_AUTO_UPDATE=0)")
	scanCmd.Flags().Float64Var(&scanFailOnEPSS, "fail-on-epss", 0, "exit code 2 if any finding's EPSS exploit probability is at or above this value (0-1, e.g. 0.5; unproven findings excluded unless --fail-on-unproven)")

	// Keep `groma scan --help` short. Everything groma does — port +
	// service discovery, bundled CVE checks, NVD, default-credential
	// checks and UDP probing — runs automatically from just a target.
	// Credentialed audits and Haruspex triage are opt-in. The flags below are
	// overrides for advanced use; they still work, they're just hidden
	// from the default help so a new user never has to read them.
	for _, hidden := range []string{
		"scan-type", "udp", "nvd", "check-default-creds",
		"tls-check", "ssh-algos",
		"winrm-audit", "winrm-http", "winrm-insecure", "winrm-port",
		"ssh-audit", "ssh-port", "ssh-known-hosts", "ssh-insecure-host-key",
		"checks", "concurrency", "host-concurrency", "rate", "timeout",
		"nvd-api-key", "nvd-cache", "haruspex-url", "no-triage",
		"history-keep", "allow-incomplete-baseline", "webhook-insecure", "webhook-format",
		"fail-on-unproven", "intel", "intel-offline", "intel-cache",
		"auto-update",
	} {
		_ = scanCmd.Flags().MarkHidden(hidden)
	}
	rootCmd.AddCommand(scanCmd)
}

func runScan(cmd *cobra.Command, args []string) error {
	ctx := context.Background()
	resolveAutoDefaults(cmd)
	applyOfflineMode()
	if err := resolveNVDKey(cmd); err != nil {
		return err
	}
	scanNets, err := parseCredScope(scanCredScope)
	if err != nil {
		return err
	}
	intelGateCfg, err := resolveIntelGate(cmd)
	if err != nil {
		return err
	}
	webhooks, err := validateNotifyFlags()
	if err != nil {
		return err
	}

	var compliancePolicy *compliance.Policy
	if scanCompliancePath != "" {
		raw, err := os.ReadFile(scanCompliancePath)
		if err != nil {
			return fmt.Errorf("reading --compliance policy %s: %w", scanCompliancePath, err)
		}
		scanPolicyHash = hashBytes(raw)
		compliancePolicy, err = compliance.Parse(string(raw))
		if err != nil {
			return fmt.Errorf("parsing --compliance policy %s: %w", scanCompliancePath, err)
		}
	}

	specs := append([]string{}, args...)
	if scanTargetFile != "" {
		fileSpecs, err := readTargetFile(scanTargetFile)
		if err != nil {
			return err
		}
		specs = append(specs, fileSpecs...)
	}
	if len(specs) == 0 {
		return fmt.Errorf("no targets given: pass a host/CIDR/range argument or --target-file")
	}

	hosts, err := targets.Expand(specs)
	if err != nil {
		return fmt.Errorf("resolving targets: %w", err)
	}
	if len(hosts) == 0 {
		return fmt.Errorf("no targets to scan")
	}

	// Auto-update (fail-open, bounded) once the targets are known and
	// before loading, so this scan already uses the refreshed set. Only
	// check data is updated, never the binary.
	prepareCheckSet(ctx, scanAutoUpdate, scanOffline || scanIntelOffline)
	checkSet, err := loadScanCheckSet()
	if err != nil {
		return err
	}
	checkList := checkSet.Checks
	scanCheckSetHash = checkSet.Hash
	if verbose {
		fmt.Fprintf(os.Stderr, "groma: loaded %s\n", checkSet.Summary())
	}
	if verbose || len(hosts) > 1 {
		fmt.Fprintf(os.Stderr, "groma: %d host(s) to scan\n", len(hosts))
	}

	if err := validateCredentialPolicy(len(hosts), len(scanNets) > 0); err != nil {
		return err
	}

	start := time.Now()
	allFindings, incomplete := scanWithCredScope(ctx, hosts, scanNets, checkList, compliancePolicy)
	duration := time.Since(start)

	// Exploit intelligence never marks the scan incomplete: a KEV/EPSS
	// outage only costs ranking, not findings (see internal/intel).
	var intelResult intel.Result
	if scanIntel {
		intelResult = enrichWithIntel(ctx, allFindings)
	}

	if haruspexEnabled() {
		// Fail-open: a single /health probe decides whether to spend any
		// further network calls at all (internal/haruspex.Ping) — an absent
		// server costs one short probe, not a timeout per finding, and never
		// removes a finding from the report (see package doc).
		haruspex.TriageFindings(ctx, haruspex.NewClient(scanHaruspexURL), allFindings)
	}

	report := reporting.NewReport(specs, allFindings, duration)
	report.KEVChecked = scanIntel && intelResult.KEVComplete
	if err := writeReport(report); err != nil {
		return err
	}
	// Best-effort: saving history and posting webhooks warn but never fail
	// the scan or change its exit code.
	recordAndNotify(ctx, report, incomplete, webhooks)

	// Always warn on an incomplete scan, not only under a gate: a run that
	// hit the --timeout budget or was rate-limited/dropped by the target
	// produces a report indistinguishable from a genuinely clean host, and
	// silently presenting "no open ports" for a scan that never finished is
	// the one false negative a scanner must never hand the user unflagged.
	if incomplete {
		fmt.Fprintln(os.Stderr, "groma: WARNING: scan did not complete — results may be partial. A host exceeded the --timeout budget, did not resolve or answer, or the target rate-limited/dropped probes; treat an empty or small result as unverified. Re-run with a higher --timeout or fewer targets at once.")
	}

	fail, count, err := evaluateGate(allFindings, scanFailOn, scanFailOnUnproven)
	if err != nil {
		return err
	}
	if fail {
		threshold, _ := core.ParseSeverity(scanFailOn)
		return &gateError{Threshold: threshold, Count: count}
	}
	if fail, count, reason := evaluateIntelGate(allFindings, intelGateCfg, scanFailOnUnproven); fail {
		return &gateError{Count: count, Reason: reason}
	}
	// Fail closed: if the scan did not finish, a clean gate result is not
	// trustworthy — an unscanned host could be the one with a critical
	// finding. Only matters when a gate is actually in use.
	if incomplete && (scanFailOn != "" || intelGateCfg.enabled()) {
		return fmt.Errorf("scan incomplete: results may be missing, failing the gate closed (raise --timeout or narrow the scan)")
	}
	// Likewise an intel gate cannot pass on data it never received: "not in
	// KEV" is only meaningful if the catalog was actually consulted.
	if intelGateCfg.failOnKEV && !intelResult.KEVComplete {
		return fmt.Errorf("--fail-on-kev: CISA KEV data unavailable, failing the gate closed (check network access, or warm the cache before using --intel-offline)")
	}
	if intelGateCfg.epssThreshold >= 0 && !intelResult.EPSSComplete {
		return fmt.Errorf("--fail-on-epss: EPSS data unavailable for some findings, failing the gate closed")
	}
	return nil
}

// applyOfflineMode makes --offline imply no NVD queries and cache-only
// exploit intel; the automatic update checks scanOffline itself.
func applyOfflineMode() {
	if !scanOffline {
		return
	}
	scanNVD = false
	scanIntelOffline = true
	if verbose {
		fmt.Fprintln(os.Stderr, "groma: offline: NVD lookups off, KEV/EPSS from cache only, no automatic updates")
	}
}

// loadScanCheckSet loads bundled + installed + --checks. A load that races
// a concurrent install (the set directory renamed mid-read) is retried
// once after the install lock clears.
func loadScanCheckSet() (*checks.CheckSet, error) {
	userDir, _ := checks.UserChecksDir()
	opts := checks.LoadOptions{UserDir: userDir, ExtraDir: scanChecksDir}
	set, err := checks.LoadCheckSet(opts)
	if err == nil {
		return set, nil
	}
	if dataDir, dirErr := checks.DataDir(); dirErr == nil {
		updater.WaitUnlocked(dataDir, lockWaitBudget)
	}
	if retry, retryErr := checks.LoadCheckSet(opts); retryErr == nil {
		return retry, nil
	}
	return nil, err
}

// resolveIntelGate validates --fail-on-kev / --fail-on-epss up front, so a
// bad value or an impossible combination fails before any host is scanned.
func resolveIntelGate(cmd *cobra.Command) (intelGate, error) {
	threshold, err := parseEPSSThreshold(cmd.Flags().Changed("fail-on-epss"), scanFailOnEPSS)
	if err != nil {
		return intelGate{}, err
	}
	g := intelGate{failOnKEV: scanFailOnKEV, epssThreshold: threshold}
	if g.enabled() && !scanIntel {
		return intelGate{}, fmt.Errorf("--fail-on-kev / --fail-on-epss need exploit intelligence: drop --intel=false")
	}
	return g, nil
}

func writeReport(report *reporting.Report) error {
	w := os.Stdout
	if output != "" {
		f, err := os.Create(output)
		if err != nil {
			return fmt.Errorf("creating output file %s: %w", output, err)
		}
		defer f.Close()
		w = f
	}

	// Color only when writing to an interactive terminal (not a file or a
	// pipe) and the operator hasn't opted out via NO_COLOR.
	report.Color = output == "" && os.Getenv("NO_COLOR") == "" && isTerminal(os.Stdout)

	var writeErr error
	switch strings.ToLower(scanFormat) {
	case "json":
		writeErr = report.WriteJSON(w)
	case "sarif":
		writeErr = report.WriteSARIF(w)
	case "csv":
		writeErr = report.WriteCSV(w)
	case "html":
		writeErr = report.WriteHTML(w)
	case "text", "":
		writeErr = report.WriteText(w)
	default:
		return fmt.Errorf("unknown --format %q (want text, json, sarif, csv, or html)", scanFormat)
	}
	if writeErr != nil {
		return fmt.Errorf("writing report: %w", writeErr)
	}
	return nil
}

// resolveAutoDefaults adapts the scan to its environment so a bare
// `groma scan <target>` does the right thing with no flags: default to the
// native connect scanner, and run the credentialed
// audit automatically when SSH credentials are present in the environment.
func resolveAutoDefaults(cmd *cobra.Command) {
	if strings.EqualFold(scanScanType, "auto") {
		scanScanType = "connect"
		if verbose {
			fmt.Fprintln(os.Stderr, "groma: scan-type auto → connect (native)")
		}
	}

	// Credentials in the environment do NOT enable a credentialed audit:
	// that would silently offer them to every host in the range. The
	// operator must pass --ssh-audit / --winrm-audit explicitly (and may
	// bound the blast radius with --cred-scope).
	if !scanSSHAudit && os.Getenv("GROMA_SSH_USER") != "" {
		fmt.Fprintln(os.Stderr, "groma: note: GROMA_SSH_USER is set but credentialed SSH audit is off; pass --ssh-audit (optionally with --cred-scope) to enable it")
	}
	if !scanWinRM && os.Getenv("GROMA_WINRM_USER") != "" {
		fmt.Fprintln(os.Stderr, "groma: note: GROMA_WINRM_USER is set but credentialed WinRM audit is off; pass --winrm-audit (optionally with --cred-scope) to enable it")
	}
}

// resolveNVDKey reads the NVD API key from the environment only; the old
// --nvd-api-key flag put the secret in the process list and shell history.
func resolveNVDKey(cmd *cobra.Command) error {
	if cmd.Flags().Changed("nvd-api-key") {
		return fmt.Errorf("--nvd-api-key was removed because command-line secrets leak via the process list and shell history: set the NVD_API_KEY environment variable instead")
	}
	scanNVDKey = os.Getenv("NVD_API_KEY")
	if scanNVDKey == "" {
		scanNVDKey = os.Getenv("GROMA_NVD_API_KEY")
	}
	return nil
}

// haruspexEnabled reports whether Haruspex triage was opted into. Triage
// sends every finding (host, evidence) to a decision server, so it is never
// on by default.
func haruspexEnabled() bool {
	if scanNoTriage {
		return false
	}
	if scanHaruspexURL == "" {
		scanHaruspexURL = os.Getenv("GROMA_HARUSPEX_URL")
	}
	return scanHaruspex || scanHaruspexURL != "" || os.Getenv("GROMA_HARUSPEX") == "1"
}

// parseCredScope parses a comma-separated list of CIDRs and bare IPs.
func parseCredScope(spec string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if ip := net.ParseIP(part); ip != nil {
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("invalid --cred-scope entry %q: want a CIDR or IP address", part)
		}
		nets = append(nets, n)
	}
	if strings.TrimSpace(spec) != "" && len(nets) == 0 {
		return nil, fmt.Errorf("--cred-scope %q contains no CIDR or IP", spec)
	}
	return nets, nil
}

// splitByCredScope partitions hosts into those inside the scope and the
// rest. A host that is not an IP literal (a hostname) is out of scope:
// fail closed rather than guess where it resolves.
func splitByCredScope(hosts []string, nets []*net.IPNet) (inScope, outOfScope []string) {
	for _, h := range hosts {
		ip := net.ParseIP(h)
		in := false
		if ip != nil {
			for _, n := range nets {
				if n.Contains(ip) {
					in = true
					break
				}
			}
		}
		if in {
			inScope = append(inScope, h)
		} else {
			outOfScope = append(outOfScope, h)
		}
	}
	return inScope, outOfScope
}

// credentialedAuditRequested reports whether any option would send
// credentials to a scanned host.
func credentialedAuditRequested() bool {
	return scanSSHAudit || scanWinRM || scanCompliancePath != ""
}

// validateCredentialPolicy refuses or warns about unsafe credentialed
// audit combinations before any credential leaves the machine.
func validateCredentialPolicy(hostCount int, hasScope bool) error {
	if !credentialedAuditRequested() {
		return nil
	}
	sshUsed := scanSSHAudit || scanCompliancePath != ""
	if sshUsed && scanSSHInsecureHostKey {
		creds := audit.CredentialsFromEnv()
		if creds.Password != "" && creds.PrivateKeyPath == "" {
			return fmt.Errorf("refusing SSH password authentication with --ssh-insecure-host-key: a man-in-the-middle would capture the password; use key authentication (GROMA_SSH_KEY) or verify host keys")
		}
		fmt.Fprintln(os.Stderr, "groma: WARNING: SSH host key verification is disabled (--ssh-insecure-host-key); the session is open to man-in-the-middle")
	}
	if scanWinRM && scanWinRMInsecure {
		fmt.Fprintln(os.Stderr, "groma: WARNING: WinRM TLS certificate verification is disabled (--winrm-insecure); the NTLM exchange is open to man-in-the-middle")
	}
	if hostCount > 1 && !hasScope {
		fmt.Fprintf(os.Stderr, "groma: WARNING: credentialed audit will offer your credentials to all %d target hosts; restrict it with --cred-scope <cidr,...>\n", hostCount)
	}
	return nil
}

// scanWithCredScope runs the scan. Without a scope it is a single
// scanTargets call. With one, hosts outside it are scanned in a second pass
// with every credentialed option switched off, so no credential is ever
// offered to them.
func scanWithCredScope(ctx context.Context, hosts []string, nets []*net.IPNet, checkList []*checks.Check, policy *compliance.Policy) (core.Findings, bool) {
	if len(nets) == 0 || !credentialedAuditRequested() {
		return scanTargets(ctx, hosts, checkList, policy)
	}
	inScope, outOfScope := splitByCredScope(hosts, nets)
	if len(outOfScope) > 0 {
		fmt.Fprintf(os.Stderr, "groma: --cred-scope: %d host(s) outside the scope are scanned without credentials\n", len(outOfScope))
	}
	var all core.Findings
	incomplete := false
	if len(inScope) > 0 {
		f, inc := scanTargets(ctx, inScope, checkList, policy)
		all, incomplete = append(all, f...), inc
	}
	if len(outOfScope) > 0 {
		savedSSH, savedWinRM, savedPolicyPath := scanSSHAudit, scanWinRM, scanCompliancePath
		scanSSHAudit, scanWinRM, scanCompliancePath = false, false, ""
		f, inc := scanTargets(ctx, outOfScope, checkList, nil)
		scanSSHAudit, scanWinRM, scanCompliancePath = savedSSH, savedWinRM, savedPolicyPath
		all, incomplete = append(all, f...), incomplete || inc
	}
	return all, incomplete
}

// isTerminal reports whether f is an interactive terminal (a character
// device), using only the standard library so groma keeps no extra
// dependency just to decide whether to emit color.
func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// readTargetFile reads target specs (one per line) from a file, or from
// stdin when path is "-". Blank lines and '#' comments are ignored.
func readTargetFile(path string) ([]string, error) {
	f := os.Stdin
	if path != "-" {
		var err error
		f, err = os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("reading --target-file %s: %w", path, err)
		}
		defer f.Close()
	}
	var specs []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		specs = append(specs, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading --target-file %s: %w", path, err)
	}
	return specs, nil
}
