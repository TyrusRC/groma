package cmd

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	embeddedchecks "github.com/TyrusRC/groma/checks"
	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/compliance"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/haruspex"
	"github.com/TyrusRC/groma/internal/reporting"
	"github.com/TyrusRC/groma/internal/targets"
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
	scanNVDKey   string
	scanNVDCache string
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
	scanCmd.Flags().StringVar(&scanChecksDir, "checks", "", "directory of check YAML files to load and match (default: none — port/service discovery only)")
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
	scanCmd.Flags().StringVar(&scanHaruspexURL, "haruspex-url", "", "Haruspex decision server base URL for finding triage (default: http://127.0.0.1:3000)")
	scanCmd.Flags().StringVar(&scanResume, "resume", "", "checkpoint file: finished hosts are appended as they complete, and hosts already in it are skipped on re-run (an interrupted large scan continues instead of restarting)")
	scanCmd.Flags().BoolVar(&scanNoTriage, "no-triage", false, "skip Haruspex triage even if a server is reachable")
	scanCmd.Flags().BoolVar(&scanSSHAudit, "ssh-audit", false, "credentialed local check: SSH into the host and version-match its installed packages (needs GROMA_SSH_USER + GROMA_SSH_PASSWORD/GROMA_SSH_KEY env vars, or a running ssh-agent)")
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
	scanCmd.Flags().BoolVar(&scanNVD, "nvd", true, "query the NIST NVD API for CVEs matching discovered service CPEs (on by default, fail-open and cached; --nvd=false to skip for a fully offline scan; set GROMA_NVD_API_KEY for higher rate limits)")
	scanCmd.Flags().StringVar(&scanNVDKey, "nvd-api-key", "", "NVD API key for higher rate limits (50 req/30s vs 5); also reads GROMA_NVD_API_KEY env var")
	scanCmd.Flags().StringVar(&scanNVDCache, "nvd-cache", "", "directory to cache NVD responses (default: $HOME/.cache/groma/nvd)")

	// Keep `groma scan --help` short. Everything groma does — port +
	// service discovery, bundled CVE checks, NVD, default-credential
	// checks, UDP probing, and a credentialed audit when GROMA_SSH_* is
	// set — runs automatically from just a target. The flags below are
	// overrides for advanced use; they still work, they're just hidden
	// from the default help so a new user never has to read them.
	for _, hidden := range []string{
		"scan-type", "udp", "nvd", "check-default-creds",
		"tls-check", "ssh-algos",
		"winrm-audit", "winrm-http", "winrm-insecure", "winrm-port",
		"ssh-audit", "ssh-port", "ssh-known-hosts", "ssh-insecure-host-key",
		"checks", "concurrency", "host-concurrency", "rate", "timeout",
		"nvd-api-key", "nvd-cache", "haruspex-url", "no-triage",
		"fail-on-unproven",
	} {
		_ = scanCmd.Flags().MarkHidden(hidden)
	}
	rootCmd.AddCommand(scanCmd)
}

func runScan(cmd *cobra.Command, args []string) error {
	ctx := context.Background()
	resolveAutoDefaults(cmd)

	var checkList []*checks.Check
	if scanChecksDir != "" {
		loaded, err := checks.LoadChecks(scanChecksDir)
		if err != nil {
			return fmt.Errorf("loading checks from %s: %w", scanChecksDir, err)
		}
		checkList = loaded
		if verbose {
			fmt.Fprintf(os.Stderr, "groma: loaded %d check(s) from %s\n", len(checkList), scanChecksDir)
		}
	} else {
		// No --checks given: use the CVE checks bundled into the binary so
		// a bare `groma scan <target>` still matches known vulnerabilities
		// with zero setup.
		loaded, err := checks.LoadChecksFS(embeddedchecks.Examples, "examples")
		if err != nil {
			return fmt.Errorf("loading bundled checks: %w", err)
		}
		checkList = loaded
		if verbose {
			fmt.Fprintf(os.Stderr, "groma: loaded %d bundled check(s)\n", len(checkList))
		}
	}

	var compliancePolicy *compliance.Policy
	if scanCompliancePath != "" {
		raw, err := os.ReadFile(scanCompliancePath)
		if err != nil {
			return fmt.Errorf("reading --compliance policy %s: %w", scanCompliancePath, err)
		}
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
	if verbose || len(hosts) > 1 {
		fmt.Fprintf(os.Stderr, "groma: %d host(s) to scan\n", len(hosts))
	}

	start := time.Now()
	allFindings, incomplete := scanTargets(ctx, hosts, checkList, compliancePolicy)
	duration := time.Since(start)

	if !scanNoTriage {
		// Fail-open: a single /health probe decides whether to spend any
		// further network calls at all (internal/haruspex.Ping) — an absent
		// server costs one short probe, not a timeout per finding, and never
		// removes a finding from the report (see package doc).
		haruspex.TriageFindings(ctx, haruspex.NewClient(scanHaruspexURL), allFindings)
	}

	report := reporting.NewReport(specs, allFindings, duration)
	if err := writeReport(report); err != nil {
		return err
	}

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
	// Fail closed: if the scan did not finish, a clean gate result is not
	// trustworthy — an unscanned host could be the one with a critical
	// finding. Only matters when a gate is actually in use (--fail-on).
	if incomplete && scanFailOn != "" {
		return fmt.Errorf("scan incomplete: results may be missing, failing the gate closed (raise --timeout or narrow the scan)")
	}
	return nil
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

	// A GROMA_SSH_USER in the environment is a clear signal the operator
	// wants a credentialed audit; enable it automatically (it also
	// confirms version-based findings against real package versions,
	// resolving the "unproven" ones) unless they set the flag themselves.
	if !cmd.Flags().Changed("winrm-audit") && os.Getenv("GROMA_WINRM_USER") != "" {
		scanWinRM = true
		if verbose {
			fmt.Fprintln(os.Stderr, "groma: GROMA_WINRM_USER set → running credentialed WinRM audit on Windows hosts")
		}
	}
	if !cmd.Flags().Changed("ssh-audit") && os.Getenv("GROMA_SSH_USER") != "" {
		scanSSHAudit = true
		if verbose {
			fmt.Fprintln(os.Stderr, "groma: GROMA_SSH_USER set → running credentialed SSH audit")
		}
	}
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
