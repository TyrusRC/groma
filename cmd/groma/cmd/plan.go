package cmd

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/TyrusRC/groma/internal/authprofile"
	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/plan"
	"github.com/TyrusRC/groma/internal/updater"
)

var planCmd = &cobra.Command{
	Use:   "plan <host|CIDR|range> [target...]",
	Short: "Show what `groma scan` would do with these targets and flags, without scanning",
	Long: `Dry run of ` + "`groma scan`" + `: takes the same targets and flags and prints the
plan (scan type, strategy, pacing), which modules would run or be skipped
and why, which credential profile applies to which hosts (secrets masked),
the check-set update status, the resume checkpoint and the effective
--fail-on gate. Nothing is sent to any target: no port is probed and the
round-trip time, measured at the start of a real scan, is not sampled.

Example:
  groma plan --auth groma-auth.yaml --fail-on high,kev 10.0.0.0/24`,
	Args: cobra.ArbitraryArgs,
	RunE: runPlan,
}

func init() {
	// The flags are the scan's own; scan.go shares them in its init.
	rootCmd.AddCommand(planCmd)
}

func runPlan(cmd *cobra.Command, args []string) error {
	setup, err := prepareScan(cmd, args)
	if err != nil {
		return err
	}
	checkSet, err := loadScanCheckSet()
	if err != nil {
		return err
	}
	scanCheckSetHash = checkSet.Hash
	in := planInputs(cmd, setup.hosts, rawSocketsAvailable(), 0, interactiveTerminal(), ciEnvironment(os.Getenv))
	p := plan.Compute(in)
	applyPlan(p) // the scan type is part of the checkpoint signature
	return writePlan(cmd.OutOrStdout(), setup, checkSet, p, time.Now())
}

// maxPlanHosts bounds the hosts listed per credential profile.
const maxPlanHosts = 5

// writePlan prints the dry-run report. It names no secret: credentials are
// shown as the variable that holds them and whether it is set.
func writePlan(w io.Writer, s *scanSetup, set *checks.CheckSet, p plan.Plan, now time.Time) error {
	b := &strings.Builder{}
	fmt.Fprintln(b, "groma plan: dry run, nothing is sent to any target")
	fmt.Fprintln(b)
	fmt.Fprintf(b, "Targets:  %d host(s) from %s\n", len(s.hosts), strings.Join(s.specs, " "))
	if ex := scanExclusion.Specs(); len(ex) > 0 {
		fmt.Fprintf(b, "Excluded: %s\n", strings.Join(ex, " "))
	}
	fmt.Fprintf(b, "Plan:     %s\n", p.Explain())
	for _, n := range p.Notes {
		fmt.Fprintf(b, "          - %s\n", n)
	}
	fmt.Fprintln(b, "          - the RTT is measured when the scan starts and tunes pacing and dial timeouts; this plan assumes none")

	fmt.Fprintln(b)
	fmt.Fprintln(b, "Modules:")
	for _, m := range scanModules(set, s) {
		state := "on "
		if !m.on {
			state = "off"
		}
		line := fmt.Sprintf("  %s  %s", state, m.name)
		if !m.on && m.why != "" {
			line += "  (" + m.why + ")"
		}
		fmt.Fprintln(b, line)
	}
	if len(s.safeSkip) > 0 {
		fmt.Fprintln(b, "  --safe skips: "+strings.Join(s.safeSkip, "; "))
	}

	fmt.Fprintln(b)
	writePlanCredentials(b, s)

	fmt.Fprintln(b)
	fmt.Fprintf(b, "Checks:   %s; auto-update: %s\n", set.Summary(), autoUpdateStatus(now))
	fmt.Fprintf(b, "Resume:   %s\n", resumeStatus(s.hosts))
	dest := "stdout"
	if output != "" {
		dest = output
	}
	fmt.Fprintf(b, "Output:   %s to %s\n", s.format, dest)
	if s.format == "cyclonedx" {
		note := "CycloneDX SBOM of the packages a credentialed audit finds"
		if !s.creds.active() {
			note += " (empty: no --auth profile, so no host would be audited)"
		}
		fmt.Fprintln(b, "          "+note)
	}
	fmt.Fprintf(b, "Fail-on:  %s\n", failOnStatus(s.gate))
	_, err := io.WriteString(w, b.String())
	return err
}

// moduleState is one scan module and whether it would run.
type moduleState struct {
	on   bool
	name string
	why  string // why it is off (or a qualifier when on)
}

// scanModules is the module list of the current settings.
func scanModules(set *checks.CheckSet, s *scanSetup) []moduleState {
	probeChecks := 0
	for _, c := range set.Checks {
		if c.Probe != nil {
			probeChecks++
		}
	}
	safe := func(on bool, other string) string {
		switch {
		case on:
			return ""
		case scanSafe:
			return "--safe"
		default:
			return other
		}
	}
	intelName := "exploit intel (CISA KEV, FIRST EPSS)"
	if scanIntel && scanIntelOffline {
		intelName += ", from cache only"
	}
	hooks := make([]string, 0, len(s.webhooks))
	for _, o := range s.webhooks {
		hooks = append(hooks, webhookHost(o.URL))
	}
	webhookName := "webhooks"
	if len(hooks) > 0 {
		webhookName += ": " + strings.Join(hooks, ", ")
	}
	nvdWhy := "--nvd=false"
	if scanOffline {
		nvdWhy = "--offline"
	}
	return []moduleState{
		{true, "TCP port discovery and passive banner read", ""},
		{!scanPing, "every target scanned, none skipped by a liveness probe", "--ping skips hosts that answer no quick TCP probe"},
		{true, "service identification (banner, HTTP GET, TLS handshake)", ""},
		{!scanSafe, "client-first service probes (Redis, PostgreSQL, RDP, MongoDB, AMQP, ZooKeeper, memcached)", safe(!scanSafe, "")},
		{appProbeEnabled(), "web-app version probe (at most 4 GETs per web port)", "--no-app-probe or GROMA_NO_APP_PROBE=1"},
		{scanUDP, "UDP service probes (DNS, NTP, SNMP, ...)", safe(scanUDP, "--udp=false")},
		{!scanSafe, "probes on industrial-control ports (102, 502, 20000, 44818); printer ports 9100-9107 are never probed", safe(!scanSafe, "")},
		{!scanSafe, "SMB negotiate on 445", safe(!scanSafe, "")},
		{scanCheckDefaultCreds, "default-credential checks (vendor defaults, stop on first hit)", safe(scanCheckDefaultCreds, "--check-default-creds=false")},
		{!scanSafe, "FTP anonymous-login check", safe(!scanSafe, "")},
		{!scanSafe && probeChecks > 0, fmt.Sprintf("active YAML probe checks (%d)", probeChecks), safe(!scanSafe, "none loaded")},
		{scanTLSCheck, "TLS inspection (open ports that sent no cleartext greeting)", "--tls-check=false"},
		{scanSSHAlgos, "SSH algorithm inspection (identification and KEXINIT read, no login)", "--ssh-algos=false"},
		{true, fmt.Sprintf("CVE checks (%d loaded)", len(set.Checks)), ""},
		{scanNVD, "NVD CVE lookup", nvdWhy},
		{scanIntel, intelName, "--intel=false"},
		{activeCreds.active(), "credentialed audits", "no credentials apply, see below"},
		{haruspexEnabled(), "Haruspex triage", "opt-in"},
		{historyEnabled(), "local scan history", "--no-history or GROMA_NO_HISTORY=1"},
		{len(hooks) > 0, webhookName, "none configured"},
	}
}

// webhookHost shows only scheme and host: webhook URLs often embed a token.
func webhookHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(invalid URL)"
	}
	return u.Scheme + "://" + u.Host
}

// writePlanCredentials lists every profile with the hosts it matches.
func writePlanCredentials(b *strings.Builder, s *scanSetup) {
	c := s.creds
	if !c.active() {
		fmt.Fprintln(b, "Credentials: none; every host is scanned without credentials")
		return
	}
	fmt.Fprintf(b, "Credentials: %s\n", c.mode)
	matched := map[*authprofile.Profile][]string{}
	var order []*authprofile.Profile
	unmatched := 0
	for _, h := range s.hosts {
		p := c.forHost(h)
		if p == nil {
			unmatched++
			continue
		}
		if _, ok := matched[p]; !ok {
			order = append(order, p)
		}
		matched[p] = append(matched[p], h)
	}
	for _, p := range c.set.Profiles {
		if _, ok := matched[p]; !ok {
			fmt.Fprintf(b, "  %s: matches none of the targets\n", profileLabel(p))
		}
	}
	for _, p := range order {
		hosts := matched[p]
		list := hosts
		more := ""
		if len(list) > maxPlanHosts {
			list, more = list[:maxPlanHosts], fmt.Sprintf(" and %d more", len(hosts)-maxPlanHosts)
		}
		fmt.Fprintf(b, "  %s: %d host(s) (%s%s)\n", profileLabel(p), len(hosts), strings.Join(list, ", "), more)
		if p.SSH != nil {
			if what := sshAuditLabel(c); what != "" {
				fmt.Fprintf(b, "    ssh (%s): %s\n", what, p.SSH.Describe(os.Getenv))
			}
		}
		if p.WinRM != nil {
			fmt.Fprintf(b, "    winrm (inventory): %s\n", p.WinRM.Describe(os.Getenv))
		}
	}
	if c.portGated {
		fmt.Fprintln(b, "  audits run on a matching host only when its SSH/WinRM port is found open during the scan")
	} else {
		fmt.Fprintln(b, "  legacy mode: the SSH audit is attempted on every matching host, as before")
	}
	if unmatched > 0 {
		fmt.Fprintf(b, "  %d host(s) match no profile: scanned without credentials\n", unmatched)
	}
}

// sshAuditLabel names what runs over a matching SSH profile.
func sshAuditLabel(c *credentialPlan) string {
	switch {
	case c.policy != nil && c.sshAudit:
		return "package audit + compliance"
	case c.policy != nil:
		return "compliance"
	case c.sshAudit:
		return "package audit"
	default:
		return ""
	}
}

// autoUpdateStatus says whether a scan would refresh the check bundle first.
func autoUpdateStatus(now time.Time) string {
	if reason := autoUpdateDisabledReason(scanAutoUpdate, scanOffline || scanIntelOffline); reason != "" {
		return "off, " + reason
	}
	dataDir, err := checks.DataDir()
	if err != nil {
		return "unavailable: " + err.Error()
	}
	interval := autoUpdateInterval()
	st := updater.LoadState(dataDir)
	last := "never"
	if !st.LastChecksSuccess.IsZero() {
		last = ageString(now, st.LastChecksSuccess) + " ago"
	}
	if now.Sub(st.LastChecksSuccess) >= interval && now.Sub(st.LastChecksAttempt) >= min(autoUpdateRetryAfter, interval) {
		return fmt.Sprintf("due, the scan refreshes the check bundle first (last success %s, interval %s)", last, interval)
	}
	return fmt.Sprintf("not due (last success %s, interval %s)", last, interval)
}

// resumeStatus describes the checkpoint the scan would use, read-only.
func resumeStatus(hosts []string) string {
	if scanResume != "" {
		done, _, err := readCheckpoint(scanResume, scanSignature())
		if err != nil {
			return "explicit --resume " + scanResume + ": " + err.Error()
		}
		return fmt.Sprintf("explicit --resume %s (%d of %d hosts already done)", scanResume, countDone(done, hosts), len(hosts))
	}
	if len(hosts) < 2 {
		return "none (single host)"
	}
	dir, err := checkpointDir()
	if err != nil {
		return "automatic resume unavailable: " + err.Error()
	}
	path := filepath.Join(dir, autoCheckpointName(hosts, scanSignature()))
	info, statErr := os.Stat(path)
	if statErr != nil || time.Since(info.ModTime()) > checkpointMaxAge {
		return "automatic checkpoint " + path + " (none yet; the scan creates it and deletes it when finished)"
	}
	if scanFresh {
		return "automatic checkpoint " + path + " exists; --fresh discards it"
	}
	done, _, err := readCheckpoint(path, scanSignature())
	if err != nil {
		return "automatic checkpoint " + path + ": " + err.Error()
	}
	return fmt.Sprintf("automatic checkpoint %s: resumes, %d of %d hosts already done (--fresh starts over)", path, countDone(done, hosts), len(hosts))
}

func countDone(done map[string]*hostRecord, hosts []string) int {
	n := 0
	for _, h := range hosts {
		if _, ok := done[h]; ok {
			n++
		}
	}
	return n
}

// failOnStatus renders the effective gate.
func failOnStatus(p failPolicy) string {
	if !p.enabled() {
		return "none (exit 0 unless groma itself fails)"
	}
	s := p.String() + ": exit 2 when a finding matches"
	if !p.includeUnproven {
		s += " (version-unconfirmed findings excluded; add unproven to count them)"
	}
	s += "; exit 1 (fail closed) if the scan is incomplete"
	if p.needsIntel() {
		s += " or KEV/EPSS data is unavailable"
	}
	return s
}

// flagGroup is one titled block of flags in a command's usage text.
type flagGroup struct {
	title string
	names []string
}

// groupedUsage prints the visible flags in titled groups instead of one
// alphabetical list. Hidden flags stay hidden.
func groupedUsage(groups []flagGroup) func(*cobra.Command) error {
	return func(c *cobra.Command) error {
		w := c.OutOrStderr()
		fmt.Fprintf(w, "Usage:\n  %s\n", c.UseLine())
		for _, g := range groups {
			fs := pflag.NewFlagSet(g.title, pflag.ContinueOnError)
			for _, n := range g.names {
				if f := c.Flag(n); f != nil && !f.Hidden {
					fs.AddFlag(f)
				}
			}
			if !fs.HasFlags() {
				continue
			}
			fmt.Fprintf(w, "\n%s:\n%s", g.title, fs.FlagUsages())
		}
		fmt.Fprintln(w, "\nOlder flags (--fast, --format, --ssh-audit, --cred-scope, ...) still work; see \"Legacy flags\" in the README.")
		return nil
	}
}
