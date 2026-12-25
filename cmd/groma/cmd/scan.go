package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/compliance"
	"github.com/TyrusRC/groma/internal/haruspex"
	"github.com/TyrusRC/groma/internal/history"
	"github.com/TyrusRC/groma/internal/intel"
	"github.com/TyrusRC/groma/internal/notify"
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
	scanNoDistro   bool
	scanAutoUpdate bool

	scanSafe     bool
	scanAuthPath string
	scanFresh    bool

	scanExclude []string
	// scanExclusion is scanExclude parsed by prepareScan (nil = nothing).
	scanExclusion *targets.Exclusion
)

// visibleScanFlags is the whole user-facing surface of `groma scan` (plus
// the global -o/-v). Everything else is derived from context; every older
// flag still works but is hidden. TestScanFlagSurface guards this list.
var visibleScanFlags = []string{"ports", "exclude", "rate", "safe", "auth", "compliance", "fail-on", "offline", "webhook", "fresh"}

// scanFlagGroups orders the visible flags in `groma scan --help`.
var scanFlagGroups = []flagGroup{
	{"What to scan", []string{"ports", "exclude"}},
	{"How to scan", []string{"safe", "rate", "offline", "fresh"}},
	{"Credentials", []string{"auth", "compliance"}},
	{"Results", []string{"output", "fail-on", "webhook"}},
	{"Global", []string{"verbose", "help"}},
}

const scanLong = `Scan hosts, subnets or ranges for open ports, services and known
vulnerabilities. Give it a target: groma plans the rest from context (SYN or
connect scan, pacing, staging of large ranges, which checks apply, output
format from the -o extension, automatic resume of multi-host scans).
Run ` + "`groma plan <target>`" + ` to see what it would do without sending anything.

Examples:
  # one host, every TCP port
  groma scan 10.0.0.5

  # a subnet (resumes automatically if interrupted; --fresh starts over)
  groma scan 10.0.0.0/24

  # CI gate: SARIF output, exit 2 on a high/critical or CISA KEV finding
  groma scan --fail-on high,kev -o results.sarif 10.0.0.5

  # credentialed audit: profiles map scopes to credentials (secrets stay in env vars)
  groma scan --auth groma-auth.yaml 10.0.0.0/24

  # production-friendly: no credential guessing, no protocol hellos
  groma scan --safe --rate 200 --exclude 10.0.0.7,10.0.0.128/25 10.0.0.0/24`

var scanCmd = &cobra.Command{
	Use:   "scan <host|CIDR|range> [target...]",
	Short: "Scan hosts, subnets (CIDR), or IP ranges for open ports, services, and known vulnerabilities",
	Long:  scanLong,
	Args:  cobra.ArbitraryArgs,
	RunE:  runScan,
}

func init() {
	f := scanCmd.Flags()
	// Visible.
	f.StringVar(&scanPorts, "ports", "", "`ports` to scan, nmap format (\"80,443\", \"1-1000\"); default every TCP port 1-65535")
	f.StringSliceVar(&scanExclude, "exclude", nil, "`targets` never to contact: hosts, CIDRs or ranges, comma-separated (repeatable)")
	f.IntVar(&scanRate, "rate", 0, "at most `n` new connections per second over the whole scan (0 = adaptive)")
	f.BoolVar(&scanSafe, "safe", false, "production-friendly: no default-credential or SNMP community guessing, no active YAML probes, no client-first protocol hellos (banner read, HTTP GET, TLS handshake only), nothing sent to industrial-control ports; --auth audits still run")
	f.StringVar(&scanAuthPath, "auth", "", "credential profile `file` (YAML, mode 0600) mapping scopes to SSH/WinRM credentials; secrets stay in env vars; audits run where a profile matches and the port is open")
	f.StringVar(&scanCompliancePath, "compliance", "", "Tenable .audit CIS/DISA-STIG policy `file`, run over SSH on hosts with an SSH credential profile")
	f.StringVar(&scanFailOn, "fail-on", "", "exit 2 when a finding matches the `expr`: comma-separated low|medium|high|critical (at or above), kev, epss>=<0-1>, unproven (count version-unconfirmed findings too); e.g. high,kev")
	f.BoolVar(&scanOffline, "offline", false, "no update or lookup network calls: no NVD queries, KEV/EPSS from cache only, no check update (webhooks still run)")
	f.StringArrayVar(&scanWebhooks, "webhook", nil, "POST a JSON scan summary to this `url` (repeatable; also GROMA_WEBHOOK_URL; https only unless loopback; signed with GROMA_WEBHOOK_SECRET)")
	f.BoolVar(&scanFresh, "fresh", false, "discard this scan's automatic resume checkpoint and start over")

	// Hidden: older flags and advanced overrides. They keep working exactly
	// as before so existing scripts do not break.
	f.BoolVar(&scanFast, "fast", false, "scan only a top-N ports subset instead of the full 1-65535 default (quicker, NOT exhaustive)")
	f.StringVar(&scanChecksDir, "checks", "", "extra directory of check YAML files, added to the bundled and installed checks (overrides by id)")
	f.StringVar(&scanFormat, "format", "text", "output format: text, json, sarif, csv, html, cyclonedx (SBOM; needs --auth) (default: from the -o extension)")
	f.BoolVar(&scanFailOnUnproven, "fail-on-unproven", false, "same as the --fail-on token unproven")
	f.DurationVar(&scanTimeout, "timeout", 5*time.Minute, "scan timeout budget per host")
	f.IntVar(&scanConcurrency, "concurrency", 0, "max in-flight connections across the whole scan (0 = auto, ulimit-aware)")
	f.IntVar(&scanHostConcurrency, "host-concurrency", 0, "how many hosts to analyse in parallel (0 = auto)")
	f.StringVar(&scanTargetFile, "target-file", "", "read additional targets (one host/CIDR/range per line; '-' reads stdin)")
	f.StringVar(&scanScanType, "scan-type", "auto", "scan type: auto, connect, or syn (raw sockets: Linux, IPv4, root/CAP_NET_RAW; falls back to connect)")
	f.BoolVar(&scanPing, "ping", false, "host discovery: skip targets that don't answer a quick TCP probe")
	f.BoolVar(&scanUDP, "udp", true, "probe common UDP services (DNS, NTP, SNMP, ...) with protocol-specific probes")
	f.BoolVar(&scanHaruspex, "haruspex", false, "opt in to Haruspex triage (also GROMA_HARUSPEX=1 or --haruspex-url)")
	f.StringVar(&scanHaruspexURL, "haruspex-url", "", "Haruspex decision server base URL (implies --haruspex; or GROMA_HARUSPEX_URL)")
	f.StringVar(&scanCredScope, "cred-scope", "", "legacy: comma-separated CIDRs/IPs that --ssh-audit/--winrm-audit/--compliance may send credentials to (use --auth)")
	f.StringVar(&scanResume, "resume", "", "explicit checkpoint file (overrides the automatic one): finished hosts are recorded and skipped on re-run")
	f.BoolVar(&scanNoAppProbe, "no-app-probe", false, "skip the web-application version probe (also GROMA_NO_APP_PROBE=1)")
	f.BoolVar(&scanNoHistory, "no-history", false, "do not save this scan to the local history (also GROMA_NO_HISTORY=1)")
	f.IntVar(&scanHistoryKeep, "history-keep", history.DefaultKeep, "scans to keep in the history per target set")
	f.BoolVar(&scanAllowIncompleteBaseline, "allow-incomplete-baseline", false, "allow an incomplete earlier scan as the baseline for webhook new/resolved counts")
	f.BoolVar(&scanWebhookInsecure, "webhook-insecure", false, "allow plain http:// webhooks to non-loopback hosts")
	f.StringVar(&scanWebhookFormat, "webhook-format", "generic", "webhook payload: generic or slack")
	f.StringVar(&scanNotifyOn, "notify-on", "new-high", "when to post webhooks: new-high, new, always")
	f.BoolVar(&scanNoTriage, "no-triage", false, "deprecated no-op unless Haruspex is opted in: forces triage off")
	f.BoolVar(&scanSSHAudit, "ssh-audit", false, "legacy: credentialed SSH package audit with GROMA_SSH_* credentials on every target (or --cred-scope); use --auth")
	f.IntVar(&scanSSHPort, "ssh-port", 22, "SSH port for the credentialed audit")
	f.StringVar(&scanSSHKnownHosts, "ssh-known-hosts", "", "known_hosts path for SSH host key verification (default: ~/.ssh/known_hosts)")
	f.BoolVar(&scanSSHInsecureHostKey, "ssh-insecure-host-key", false, "skip SSH host key verification (lab targets only; vulnerable to MITM)")
	f.BoolVar(&scanWinRM, "winrm-audit", false, "legacy: credentialed WinRM audit with GROMA_WINRM_* credentials (hosts with 5985/5986 open); use --auth")
	f.BoolVar(&scanWinRMHTTP, "winrm-http", false, "use NTLM-sealed WinRM over HTTP (5985) instead of HTTPS (5986)")
	f.BoolVar(&scanWinRMInsecure, "winrm-insecure", false, "skip WinRM HTTPS certificate verification (lab targets only; vulnerable to MITM)")
	f.IntVar(&scanWinRMPort, "winrm-port", 0, "WinRM port (default 5986, or 5985 with --winrm-http)")
	f.BoolVar(&scanCheckDefaultCreds, "check-default-creds", true, "bounded default-credential check for discovered services (well-known vendor defaults only)")
	f.BoolVar(&scanTLSCheck, "tls-check", true, "inspect TLS ports for certificate problems and deprecated protocols")
	f.BoolVar(&scanSSHAlgos, "ssh-algos", true, "inspect SSH servers for deprecated algorithms via a pre-auth KEXINIT read")
	f.BoolVar(&scanNVD, "nvd", true, "query the NIST NVD API for CVEs matching discovered service CPEs (NVD_API_KEY env for higher limits)")
	// Deprecated: a flag value leaks into the process list and shell history.
	f.String("nvd-api-key", "", "removed: set the NVD_API_KEY environment variable instead")
	f.StringVar(&scanNVDCache, "nvd-cache", "", "directory to cache NVD responses (default: $HOME/.cache/groma/nvd)")
	f.BoolVar(&scanIntel, "intel", true, "enrich CVE findings with CISA KEV and FIRST EPSS data")
	f.BoolVar(&scanNoDistro, "no-distro-tracker", false, "do not use the Debian and Ubuntu security trackers to settle distro-packaged version matches (also GROMA_NO_DISTRO_TRACKER=1)")
	f.BoolVar(&scanIntelOffline, "intel-offline", false, "use only cached KEV/EPSS data (any age), never fetch")
	f.StringVar(&scanIntelCache, "intel-cache", "", "directory to cache KEV/EPSS data (default: $HOME/.cache/groma/intel)")
	f.BoolVar(&scanFailOnKEV, "fail-on-kev", false, "same as the --fail-on token kev")
	f.Float64Var(&scanFailOnEPSS, "fail-on-epss", 0, "same as the --fail-on token epss>=<value>")
	f.BoolVar(&scanAutoUpdate, "auto-update", true, "refresh the check bundle before scanning when due (GROMA_AUTO_UPDATE_INTERVAL, default 24h; also GROMA_AUTO_UPDATE=0)")

	visible := map[string]bool{}
	for _, n := range visibleScanFlags {
		visible[n] = true
	}
	f.VisitAll(func(fl *pflag.Flag) {
		if !visible[fl.Name] {
			fl.Hidden = true
		}
	})
	scanCmd.SetUsageFunc(groupedUsage(scanFlagGroups))

	// `groma plan` takes exactly the scan's flags, so a plan is always the
	// plan of the scan command line it was given.
	planCmd.Flags().AddFlagSet(scanCmd.Flags())
	planCmd.SetUsageFunc(groupedUsage(scanFlagGroups))
	rootCmd.AddCommand(scanCmd)
}

// scanSetup is everything resolved from the command line before any packet
// is sent: shared by `groma scan` and `groma plan`.
type scanSetup struct {
	specs    []string
	hosts    []string
	policy   *compliance.Policy
	creds    *credentialPlan
	gate     failPolicy
	webhooks []notify.Options
	format   string
	safeSkip []string
}

// prepareScan validates every option and resolves the targets and the
// credential plan. It sends nothing to any target.
func prepareScan(cmd *cobra.Command, args []string) (*scanSetup, error) {
	s := &scanSetup{}
	if cmd.Flags().Changed("fresh") && scanResume != "" {
		return nil, fmt.Errorf("--fresh applies to the automatic checkpoint; to start over with --resume, delete %s", scanResume)
	}
	s.safeSkip = applySafeMode()
	applyOfflineMode()
	if err := resolveNVDKey(cmd); err != nil {
		return nil, err
	}
	var err error
	if s.gate, err = resolveFailPolicy(cmd); err != nil {
		return nil, err
	}
	if s.webhooks, err = validateNotifyFlags(); err != nil {
		return nil, err
	}
	if s.format, err = resolveFormat(cmd.Flags().Changed("format"), scanFormat, output); err != nil {
		return nil, err
	}
	if _, err := parseCredScope(scanCredScope); err != nil {
		return nil, err
	}

	if scanCompliancePath != "" {
		raw, err := os.ReadFile(scanCompliancePath)
		if err != nil {
			return nil, fmt.Errorf("reading --compliance policy %s: %w", scanCompliancePath, err)
		}
		scanPolicyHash = hashBytes(raw)
		s.policy, err = compliance.Parse(string(raw))
		if err != nil {
			return nil, fmt.Errorf("parsing --compliance policy %s: %w", scanCompliancePath, err)
		}
	}

	s.specs = append([]string{}, args...)
	if scanTargetFile != "" {
		fileSpecs, err := readTargetFile(scanTargetFile)
		if err != nil {
			return nil, err
		}
		s.specs = append(s.specs, fileSpecs...)
	}
	if len(s.specs) == 0 {
		return nil, fmt.Errorf("no targets given: pass a host/CIDR/range argument or --target-file")
	}
	if s.hosts, err = targets.Expand(s.specs); err != nil {
		return nil, fmt.Errorf("resolving targets: %w", err)
	}
	if len(s.hosts) == 0 {
		return nil, fmt.Errorf("no targets to scan")
	}
	scanExclusion = nil
	if cmd.Flags().Changed("exclude") {
		if len(scanExclude) == 0 {
			return nil, fmt.Errorf("--exclude is empty")
		}
		if scanExclusion, err = targets.ParseExclusion(scanExclude, lookupHost); err != nil {
			return nil, fmt.Errorf("--exclude: %w", err)
		}
		before := len(s.hosts)
		if s.hosts = excludeHosts(s.hosts, scanExclusion, lookupHost); len(s.hosts) == 0 {
			return nil, fmt.Errorf("--exclude leaves no targets to scan")
		}
		fmt.Fprintf(os.Stderr, "groma: --exclude: %d of %d target(s) left out\n", before-len(s.hosts), before)
	}
	if s.creds, err = resolveCredentials(cmd, s.hosts, s.policy, os.Getenv, os.Stderr); err != nil {
		return nil, err
	}
	activeCreds = s.creds
	return s, nil
}

// lookupHost resolves a host name (a var for tests).
var lookupHost = func(host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// excludeHosts drops the hosts in ex, including names with an excluded
// address. A name that does not resolve stays: the scan reports it, and
// refuses it should it resolve to an excluded address by then.
func excludeHosts(hosts []string, ex *targets.Exclusion, lookup func(string) ([]netip.Addr, error)) []string {
	drop := make([]bool, len(hosts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for i, h := range hosts {
		if drop[i] = ex.ContainsHost(h); drop[i] {
			continue
		}
		if _, err := netip.ParseAddr(h); err == nil {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			addrs, _ := lookup(h)
			drop[i] = slices.ContainsFunc(addrs, ex.ContainsAddr)
		}()
	}
	wg.Wait()
	kept := make([]string, 0, len(hosts))
	for i, h := range hosts {
		if !drop[i] {
			kept = append(kept, h)
		}
	}
	return kept
}

func runScan(cmd *cobra.Command, args []string) error {
	// The first SIGINT/SIGTERM ends the scan and writes what was found so
	// far; the second one kills the process as usual.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop)
	setup, err := prepareScan(cmd, args)
	if err != nil {
		return err
	}
	hosts := setup.hosts
	if len(setup.safeSkip) > 0 {
		fmt.Fprintf(os.Stderr, "groma: --safe: skipping %s; credentialed audits from --auth still run\n", strings.Join(setup.safeSkip, ", "))
	}

	// Auto-update (fail-open, bounded) once the targets are known and
	// before loading, so this scan already uses the refreshed set. Only
	// check data is updated, never the binary.
	prepareCheckSet(ctx, scanAutoUpdate, scanOffline || scanIntelOffline)
	checkSet, err := loadScanCheckSet()
	if err != nil {
		return err
	}
	scanCheckSetHash = checkSet.Hash
	if verbose {
		fmt.Fprintf(os.Stderr, "groma: loaded %s\n", checkSet.Summary())
	}
	if verbose || len(hosts) > 1 {
		fmt.Fprintf(os.Stderr, "groma: %d host(s) to scan\n", len(hosts))
	}

	prepareAutopilot(ctx, cmd, hosts)
	cp, err := resolveCheckpoint(hosts, scanResume, scanFresh, time.Now())
	if err != nil {
		return err
	}
	scanCheckpoint = cp

	start := time.Now()
	allFindings, incomplete := scanTargets(ctx, hosts, checkSet.Checks)
	duration := time.Since(start)
	interrupted := ctx.Err() != nil
	if interrupted {
		incomplete = true
		fmt.Fprintln(os.Stderr, "groma: interrupted: writing a partial report (interrupt again to quit now)")
	}
	// What is left is short and bounded, and must not fail on the signal.
	ctx = context.WithoutCancel(ctx)
	finishAutopilot(os.Stderr)
	reportCredentialStats(os.Stderr)
	finishCheckpoint(cp, incomplete, os.Stderr)

	// Exploit intelligence never marks the scan incomplete: a KEV/EPSS
	// outage only costs ranking, not findings (see internal/intel).
	var intelResult intel.Result
	if scanIntel {
		client := newIntelClient()
		client.Offline = client.Offline || interrupted // no downloads on the way out
		intelResult = enrichWithIntelFrom(ctx, client, allFindings)
	}

	if haruspexEnabled() && !interrupted {
		// Fail-open: a single /health probe decides whether to spend any
		// further network calls at all (internal/haruspex.Ping) — an absent
		// server costs one short probe, not a timeout per finding, and never
		// removes a finding from the report (see package doc).
		haruspex.TriageFindings(ctx, haruspex.NewClient(scanHaruspexURL), allFindings)
	}

	report := reporting.NewReport(setup.specs, allFindings, duration)
	report.KEVChecked = scanIntel && intelResult.KEVComplete
	report.CoverageGaps = scanCoverageGaps
	if !intelResult.KEVFetchedAt.IsZero() {
		at := intelResult.KEVFetchedAt.UTC()
		report.KEVFetchedAt = &at
	}
	report.Incomplete = incomplete
	report.Hosts = scanHosts
	report.Excluded = scanExclusion.Specs()
	report.ToolVersion = currentVersion()
	report.CheckSet = &reporting.CheckSetInfo{Version: checkSet.UserVersion, SHA256: checkSet.Hash, Checks: len(checkSet.Checks)}
	if report.CheckSet.Version == "" {
		report.CheckSet.Version = report.ToolVersion
	}
	if err := writeReport(report, setup.format); err != nil {
		return err
	}
	// Best-effort: saving history and posting webhooks warn but never fail
	// the scan or change its exit code.
	recordAndNotify(ctx, report, incomplete, setup.webhooks)

	// Always warn on an incomplete scan, not only under a gate: a run that
	// hit its time budget or was rate-limited/dropped by the target
	// produces a report indistinguishable from a genuinely clean host, and
	// silently presenting "no open ports" for a scan that never finished is
	// the one false negative a scanner must never hand the user unflagged.
	printCoverageGaps(os.Stderr, scanCoverageGaps)
	if incomplete {
		fmt.Fprintln(os.Stderr, "groma: WARNING: scan did not complete — results may be partial. A host exceeded its time budget, did not resolve or answer, or the target rate-limited/dropped probes; treat an empty or small result as unverified. Re-run the same command to retry the unfinished hosts.")
	}

	err = gateOutcome(setup.gate, allFindings, incomplete, intelStatus{
		kevComplete:  intelResult.KEVComplete,
		epssComplete: intelResult.EPSSComplete,
	})
	if n := setup.gate.unprovenOnly(allFindings); n > 0 {
		fmt.Fprintf(os.Stderr, "groma: --fail-on: %d matching finding(s) not counted because they are unproven (version-based); add the token unproven to count them\n", n)
	}
	if err == nil && interrupted {
		err = errors.New("scan interrupted: the report is partial")
	}
	return err
}

// safeModeSkips names what --safe turns off, in the order it is reported.
var safeModeSkips = []string{
	"default-credential checks",
	"SNMP community guessing and the other UDP probes",
	"active YAML probe checks",
	"client-first service probes (Redis, PostgreSQL, RDP, MongoDB, AMQP, ZooKeeper, memcached, SQL Server, LDAP, Cassandra, MQTT, AJP, RMI, Kafka, PPTP)",
	"SMB negotiate",
	"anonymous-access checks (rpcbind/NFS, DNS zone transfer and recursion, MQTT, NTP mode 6, rsync, etcd)",
	"STARTTLS upgrades (SMTP, IMAP, POP3, FTP)",
	"FTP anonymous-login check",
	"every probe on industrial-control ports (102, 502, 20000, 44818)",
}

// applySafeMode implements --safe by switching the existing toggles off.
// --safe wins over the hidden per-module flags: it is a safety switch. What
// still runs: the TCP sweep and passive banner read, HTTP GETs (service and
// app-version probes), TLS handshakes (TLS inspection), the SSH
// identification + KEXINIT read every SSH client performs (algorithm
// inspection, no authentication), operator-supplied SNMP communities, and
// credentialed audits the operator configured.
func applySafeMode() []string {
	if !scanSafe {
		return nil
	}
	scanCheckDefaultCreds = false
	scanUDP = false
	return safeModeSkips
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

// resolveFailPolicy parses --fail-on and folds the hidden --fail-on-kev,
// --fail-on-epss and --fail-on-unproven into it, before any host is scanned.
func resolveFailPolicy(cmd *cobra.Command) (failPolicy, error) {
	p, err := parseFailOn(scanFailOn)
	if err != nil {
		return noFailPolicy, err
	}
	p, err = mergeLegacyFailFlags(p, scanFailOnKEV, cmd.Flags().Changed("fail-on-epss"), scanFailOnEPSS, scanFailOnUnproven)
	if err != nil {
		return noFailPolicy, err
	}
	if p.needsIntel() && !scanIntel {
		return noFailPolicy, fmt.Errorf("--fail-on kev / epss need exploit intelligence: drop --intel=false")
	}
	return p, nil
}

// reportFormats are the accepted output formats.
var reportFormats = map[string]bool{"text": true, "json": true, "sarif": true, "csv": true, "html": true, "cyclonedx": true}

// resolveFormat picks the report format: an explicit --format always wins
// (even over a conflicting -o extension); otherwise the -o extension decides
// and anything unrecognised (or stdout) is text.
func resolveFormat(explicit bool, format, outPath string) (string, error) {
	if explicit {
		f := strings.ToLower(strings.TrimSpace(format))
		if f == "" {
			f = "text"
		}
		if !reportFormats[f] {
			return "", fmt.Errorf("unknown --format %q (want text, json, sarif, csv, html, or cyclonedx)", format)
		}
		return f, nil
	}
	return formatFromPath(outPath), nil
}

// formatFromPath infers the format from an output file name.
func formatFromPath(p string) string {
	l := strings.ToLower(p)
	switch {
	case strings.HasSuffix(l, ".sarif"), strings.HasSuffix(l, ".sarif.json"):
		return "sarif"
	case strings.HasSuffix(l, ".cdx.json"), strings.HasSuffix(l, ".cdx"), strings.HasSuffix(l, ".sbom.json"):
		return "cyclonedx"
	case strings.HasSuffix(l, ".json"):
		return "json"
	case strings.HasSuffix(l, ".csv"):
		return "csv"
	case strings.HasSuffix(l, ".html"), strings.HasSuffix(l, ".htm"):
		return "html"
	default:
		return "text"
	}
}

// useColor reports whether the text report gets ANSI colour: only on an
// interactive stdout, never under CI or with NO_COLOR set.
func useColor(outPath string, getenv func(string) string, stdoutIsTTY bool) bool {
	return outPath == "" && getenv("NO_COLOR") == "" && !ciEnvironment(getenv) && stdoutIsTTY
}

func writeReport(report *reporting.Report, format string) error {
	if output == "" {
		return writeReportTo(os.Stdout, report, format)
	}
	return replaceFile(output, func(w io.Writer) error { return writeReportTo(w, report, format) })
}

// replaceFile writes path through a temporary file next to it, so an error or
// a kill while writing leaves the old file, never half a new one. Where that
// cannot work (a device or pipe, a directory that takes no new files) it
// writes in place.
func replaceFile(path string, write func(io.Writer) error) error {
	inPlace := func() error {
		f, err := os.Create(path)
		if err != nil {
			return fmt.Errorf("creating output file %s: %w", path, err)
		}
		if err := write(f); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	}
	target := path
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		target = resolved
	} else if _, err := os.Lstat(path); err == nil {
		return inPlace() // a dangling link: create what it points to
	}
	info, statErr := os.Stat(target)
	if statErr == nil {
		if !info.Mode().IsRegular() {
			return inPlace()
		}
		f, err := os.OpenFile(target, os.O_WRONLY, 0) // a read-only file stays an error
		if err != nil {
			return fmt.Errorf("creating output file %s: %w", path, err)
		}
		f.Close()
	}
	tmp := fmt.Sprintf("%s.%d.tmp", target, os.Getpid())
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return inPlace()
	}
	defer os.Remove(tmp) // gone after the rename
	if statErr == nil {
		_ = f.Chmod(info.Mode().Perm())
	}
	err = write(f)
	if cerr := f.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("writing report: %w", cerr)
	}
	if err != nil {
		return err
	}
	if os.Rename(tmp, target) != nil {
		return inPlace()
	}
	return nil
}

func writeReportTo(w io.Writer, report *reporting.Report, format string) error {
	report.Color = useColor(output, os.Getenv, isTerminal(os.Stdout))

	var writeErr error
	switch format {
	case "json":
		writeErr = report.WriteJSON(w)
	case "sarif":
		writeErr = report.WriteSARIF(w)
	case "csv":
		writeErr = report.WriteCSV(w)
	case "html":
		writeErr = report.WriteHTML(w)
	case "cyclonedx":
		writeErr = writeSBOM(w, os.Stderr, report)
	case "text", "":
		writeErr = report.WriteText(w)
	default:
		return fmt.Errorf("unknown --format %q (want text, json, sarif, csv, html, or cyclonedx)", format)
	}
	if writeErr != nil {
		return fmt.Errorf("writing report: %w", writeErr)
	}
	return nil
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
