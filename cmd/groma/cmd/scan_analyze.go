package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/TyrusRC/groma/internal/audit"
	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/compliance"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/creds"
	"github.com/TyrusRC/groma/internal/detection/legacyprotocol"
	"github.com/TyrusRC/groma/internal/devices"
	"github.com/TyrusRC/groma/internal/discovery"
	"github.com/TyrusRC/groma/internal/intel"
	"github.com/TyrusRC/groma/internal/nvd"
)

// hygieneTimeout bounds each TLS/SSH inspection handshake. Short on
// purpose: these are extra per-port probes, not the main scan budget.
const hygieneTimeout = 4 * time.Second

// analyzeHost runs the post-discovery pipeline for one host: legacy
// protocol checks, YAML CVE matching, optional NVD lookup, default-
// credential checks, credentialed SSH audit and compliance.
func analyzeHost(ctx context.Context, host string, hd *hostDiscovery, checkList []*checks.Check, compliancePolicy *compliance.Policy) core.Findings {
	scanCtx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()

	findings := append(core.Findings{}, hd.findings...)
	findings = append(findings, legacyprotocol.Detect(scanCtx, host, hd.portResults)...)
	findings = append(findings, checks.Evaluate(checkList, hd.observations)...)
	if checks.HasProbeChecks(checkList) {
		serviceByPort := map[int]string{}
		for _, candidate := range hd.svcCandidates {
			if candidate.Protocol == "tcp" {
				serviceByPort[candidate.Port] = candidate.Service
			}
		}
		findings = append(findings, checks.RunProbes(scanCtx, host, checks.ProbeTargetsFromPorts(hd.portResults, serviceByPort), hd.observations, checkList)...)
	}

	// NVD is deliberately NOT run here — it runs once for the whole scan
	// in scanTargets so one rate-limit budget covers every host.

	var snmpFound map[int]string
	if scanCheckDefaultCreds {
		var credFindings core.Findings
		credFindings, snmpFound = checkDefaultCreds(scanCtx, host, hd.svcCandidates)
		findings = append(findings, credFindings...)
	}

	deviceFindings, deviceObs := identifySNMPDevices(scanCtx, host, hd.svcCandidates, snmpFound, creds.SNMPCommunitiesFromEnv())
	findings = append(findings, deviceFindings...)
	if len(deviceObs) > 0 {
		findings = append(findings, checks.Evaluate(checkList, deviceObs)...)
		// Appended to the host's observations so the scan-wide NVD pass
		// (run after every analyzeHost returns) and the --resume
		// checkpoint both see the device identity.
		hd.observations = append(hd.observations, deviceObs...)
	}

	if scanSSHAudit {
		localObs, err := audit.Query(scanCtx, host, audit.CredentialsFromEnv(), audit.Options{
			Port:                      scanSSHPort,
			KnownHostsPath:            scanSSHKnownHosts,
			InsecureSkipHostKeyVerify: scanSSHInsecureHostKey,
		})
		if err != nil {
			// Fail open: a credential/network problem on the credentialed
			// pass must never drop the unauthenticated findings above.
			fmt.Fprintf(os.Stderr, "groma: %s: credentialed audit skipped: %v\n", host, err)
		} else {
			findings = append(findings, checks.Evaluate(checkList, localObs)...)
		}
	}

	if scanWinRM && hasWinRMPort(hd) {
		winObs, err := audit.QueryWindows(scanCtx, host, audit.WinCredentialsFromEnv(), audit.WinOptions{
			HTTP:               scanWinRMHTTP,
			Port:               scanWinRMPort,
			InsecureSkipVerify: scanWinRMInsecure,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "groma: %s: WinRM audit skipped: %v\n", host, err)
		} else {
			findings = append(findings, checks.Evaluate(checkList, winObs)...)
		}
	}

	if compliancePolicy != nil {
		complianceFindings, err := runCompliance(scanCtx, host, compliancePolicy)
		if err != nil {
			fmt.Fprintf(os.Stderr, "groma: %s: compliance check skipped: %v\n", host, err)
		} else {
			findings = append(findings, complianceFindings...)
		}
	}

	if scanTLSCheck || scanSSHAlgos {
		findings = append(findings, checkHygiene(scanCtx, host, hd)...)
	}

	return findings
}

// weaknessMeta maps a discovery.Weakness Code to the finding metadata the
// probe layer deliberately doesn't carry (severity, title, CWE,
// remediation), keeping that policy here in the scan layer.
var weaknessMeta = map[string]struct {
	Sev         core.Severity
	Title       string
	CWE         string
	Remediation string
}{
	"tls-cert-expired":           {core.SeverityMedium, "Expired TLS certificate", "CWE-298", "Reissue the certificate and automate renewal before expiry."},
	"tls-cert-not-yet-valid":     {core.SeverityLow, "TLS certificate not yet valid", "CWE-298", "Check the certificate's validity window and the host clock."},
	"tls-cert-self-signed":       {core.SeverityLow, "Self-signed TLS certificate", "CWE-295", "Replace with a certificate from a trusted CA, or add it to the trust store if the self-signing is intentional."},
	"tls-weak-cipher":            {core.SeverityMedium, "Weak TLS cipher suite accepted", "CWE-327", "Disable RC4, 3DES and other legacy suites; prefer AEAD suites (AES-GCM, ChaCha20-Poly1305)."},
	"tls-cert-hostname-mismatch": {core.SeverityLow, "TLS certificate does not match hostname", "CWE-297", "Reissue the certificate with the correct subject alternative names."},
	"tls-info":                   {core.SeverityInfo, "TLS service details", "", ""},
	"tls-cert-weak-key":          {core.SeverityMedium, "Weak TLS certificate key", "CWE-326", "Reissue the certificate with an RSA key of at least 2048 bits or an ECDSA P-256+ key."},
	"tls-cert-weak-signature":    {core.SeverityMedium, "TLS certificate signed with a weak hash", "CWE-328", "Reissue the certificate signed with SHA-256 or stronger."},
	"smb-info":                   {core.SeverityInfo, "SMB service details", "", ""},
	"smb-signing-not-required":   {core.SeverityLow, "SMB signing not required", "CWE-347", "Require SMB signing: on Windows enable 'Microsoft network server: Digitally sign communications (always)' (RequireSecuritySignature=1); on Samba set 'server signing = mandatory'."},
	"smb1-enabled":               {core.SeverityMedium, "SMBv1 protocol enabled", "CWE-327", "Disable SMB1: on Windows run 'Set-SmbServerConfiguration -EnableSMB1Protocol $false' (and remove the SMB1 feature); on Samba set 'server min protocol = SMB2_02'."},
	"tls-weak-protocol":          {core.SeverityMedium, "Deprecated TLS protocol supported", "CWE-326", "Disable TLS 1.0 and 1.1; require TLS 1.2 or newer."},
	"ssh-weak-kex":               {core.SeverityMedium, "Weak SSH key exchange offered", "CWE-326", "Disable SHA-1 and 1024-bit-group key exchanges; prefer curve25519-sha256."},
	"ssh-weak-cipher":            {core.SeverityMedium, "Weak SSH cipher offered", "CWE-327", "Disable arcfour, CBC-mode and 3DES ciphers; prefer AES-GCM or chacha20-poly1305."},
	"ssh-weak-mac":               {core.SeverityLow, "Weak SSH MAC offered", "CWE-328", "Disable MD5-based and 96-bit MACs; prefer the hmac-sha2-*-etm algorithms."},
	snmpDeviceFindingID:          {core.SeverityInfo, "Network device identified via SNMP", "", "Restrict SNMP to management networks, prefer SNMPv3 with authPriv, and replace default or guessable community strings."},
}

// checkHygiene runs the actively-proven TLS and SSH configuration probes
// over a host's open TCP ports and turns each observed weakness into a
// finding. Every weakness here is something the server actually did (an
// expired cert it served, a deprecated protocol it negotiated, a weak
// algorithm it offered) — never version-inferred — so none carries
// false-positive risk.
func checkHygiene(ctx context.Context, host string, hd *hostDiscovery) core.Findings {
	svcByPort := make(map[int]string, len(hd.svcCandidates))
	for _, c := range hd.svcCandidates {
		if c.Protocol == "tcp" {
			svcByPort[c.Port] = c.Service
		}
	}

	var out core.Findings
	for _, r := range hd.portResults {
		if !r.Open {
			continue
		}
		if scanTLSCheck {
			for _, w := range discovery.InspectTLS(ctx, host, r.Port, hygieneTimeout) {
				out = append(out, weaknessFinding(host, svcByPort[r.Port], w))
			}
		}
		if scanSSHAlgos && looksSSH(r.Port, svcByPort[r.Port], r.Banner) {
			for _, w := range discovery.InspectSSH(ctx, host, r.Port, hygieneTimeout) {
				out = append(out, weaknessFinding(host, "ssh", w))
			}
		}
	}
	return out
}

// looksSSH decides whether a port is worth an SSH-transport probe: the
// default port, a banner that opens with the SSH identification string, or
// a service the fingerprinter already called ssh. (InspectSSH is itself
// silent on a non-SSH port, so this just avoids a wasted connection.)
func looksSSH(port int, service, banner string) bool {
	return port == 22 ||
		strings.Contains(strings.ToLower(service), "ssh") ||
		strings.HasPrefix(banner, "SSH-")
}

func weaknessFinding(host, service string, w discovery.Weakness) *core.Finding {
	m := weaknessMeta[w.Code]
	f := core.NewFinding(w.Code, m.Sev)
	f.Tool = "groma"
	f.Host, f.Port, f.Protocol, f.Service = host, w.Port, "tcp", service
	f.Title = m.Title
	f.Evidence = w.Detail
	if m.CWE != "" {
		f.CWE = []string{m.CWE}
	}
	f.Remediation = m.Remediation
	return f
}

// runCompliance opens its own SSH connection (sharing the same
// GROMA_SSH_* credential/host-key policy as --ssh-audit, but not the
// same TCP connection, since --ssh-audit may target a different port or
// not be enabled at all) and evaluates the compliance policy over it.
func runCompliance(ctx context.Context, host string, policy *compliance.Policy) (core.Findings, error) {
	client, err := audit.Dial(ctx, host, audit.CredentialsFromEnv(), audit.Options{
		Port:                      scanSSHPort,
		KnownHostsPath:            scanSSHKnownHosts,
		InsecureSkipHostKeyVerify: scanSSHInsecureHostKey,
	})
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
	return findings, nil
}

// checkDefaultCreds runs the bounded default-credential check (Rule-6-
// style: well-known vendor defaults only, stop on first hit, never a
// spray) against every distinct (port, service) candidate that has a
// registered checker. Unsupported services are silently skipped — see
// internal/creds.Checkers. snmpCommunities maps each SNMP port to the
// default community it accepted, for read-only device identification.
func checkDefaultCreds(ctx context.Context, host string, candidates []svcCandidate) (findings core.Findings, snmpCommunities map[int]string) {
	seen := make(map[string]bool)
	for _, c := range candidates {
		if c.Service == "" {
			continue
		}
		proto := c.Protocol
		if proto == "" {
			proto = "tcp"
		}
		// Key on protocol too: the same service on the same port over tcp and
		// udp (e.g. a tcp/udp 161 pair) are distinct targets to check.
		key := fmt.Sprintf("%s:%d/%s", c.Service, c.Port, proto)
		if seen[key] {
			continue
		}
		seen[key] = true

		hit, err := creds.Check(ctx, c.Service, host, c.Port)
		if err != nil {
			fmt.Fprintf(os.Stderr, "groma: %s: default-credential check on %s/%d: %v\n", host, c.Service, c.Port, err)
			continue
		}
		if hit == nil {
			continue
		}
		f := core.NewFinding("default-credentials-"+hit.Service, core.SeverityCritical)
		f.Tool = "groma"
		f.Host, f.Port, f.Protocol, f.Service = host, c.Port, proto, hit.Service
		f.Title = fmt.Sprintf("Default credentials accepted on %s", hit.Service)
		f.Description = fmt.Sprintf("The %s service accepted a well-known default credential. "+
			"An attacker with network access can authenticate using this publicly known pair.", hit.Service)
		f.Evidence = fmt.Sprintf("login %q with a well-known default password was accepted", hit.User)
		f.CWE = []string{"CWE-798"}
		f.Remediation = "Change the default credentials immediately and disable any default accounts that are not required."
		findings = append(findings, f)
		if hit.Service == "snmp" {
			if snmpCommunities == nil {
				snmpCommunities = map[int]string{}
			}
			snmpCommunities[c.Port] = hit.Password
		}
	}
	return findings, snmpCommunities
}

// markBackportUnproven flags a version-based finding as unconfirmed and
// records why, without removing it — the fix may genuinely be absent. It
// sets the dedicated VersionUnconfirmed field (which the gate keys off)
// rather than Triage, because the Haruspex triage step runs afterwards
// and would overwrite Triage, silently re-arming the gate. Idempotent.
func markBackportUnproven(f *core.Finding, distro string) {
	note := checks.BackportNote(distro)
	f.VersionUnconfirmed = true
	switch {
	case strings.Contains(f.Evidence, note):
	case f.Evidence == "":
		f.Evidence = note
	default:
		f.Evidence += " — " + note
	}
}

func distroFromBanner(banner string) string {
	return checks.DistroFromBanner(banner)
}

// nvdQuerier is the part of *nvd.Client lookupNVD needs.
type nvdQuerier interface {
	QueryByCPE(ctx context.Context, cpeName string) ([]nvd.CVEMatch, error)
}

func newNVDClient() *nvd.Client {
	apiKey := scanNVDKey
	if apiKey == "" {
		apiKey = os.Getenv("GROMA_NVD_API_KEY")
	}
	cacheDir := scanNVDCache
	if cacheDir == "" {
		home, _ := os.UserHomeDir()
		if home != "" {
			cacheDir = home + "/.cache/groma/nvd"
		}
	}
	return nvd.NewClient(apiKey, cacheDir)
}

// lookupNVD looks up CVEs from the NIST NVD API for each observation that
// has a CPE and a version, deduplicating by CPE so a service version seen
// on many ports/hosts is queried once. incomplete is true when any lookup
// failed: the report may be missing CVEs, and the caller must treat the
// scan as incomplete (fail a CI gate closed), not as clean.
func lookupNVD(ctx context.Context, observations []checks.Observation) (core.Findings, bool) {
	return lookupNVDWith(ctx, newNVDClient(), observations)
}

func lookupNVDWith(ctx context.Context, client nvdQuerier, observations []checks.Observation) (core.Findings, bool) {
	type cpeObs struct {
		names []string // NVD CPE names to try, best first
		obs   []checks.Observation
	}
	seen := map[string]*cpeObs{}
	trainNoted := map[string]bool{}
	var order []string
	for _, obs := range observations {
		// Without a concrete version the CPE collapses to a product
		// wildcard, which makes NVD return every CVE ever filed against
		// that product regardless of version — pure false positives. A
		// version is required before we assert any CVE.
		if strings.TrimSpace(obs.Version) == "" {
			if verbose {
				fmt.Fprintf(os.Stderr, "groma: nvd: skipping %s on %s:%d (no version identified)\n", obs.Product, obs.Host, obs.Port)
			}
			continue
		}
		if devices.HasTrainNotation(obs.Version) {
			// Cisco train notation ("15.2(4)M") has no safe CPE 2.3 form on
			// the NVD path (parentheses are refused by its version
			// allowlist); say so once instead of sending a malformed name.
			note := obs.Product + " " + obs.Version
			if !trainNoted[note] {
				trainNoted[note] = true
				fmt.Fprintf(os.Stderr, "groma: nvd: skipping %s %s: parenthesised (train-notation) versions are not supported for NVD CPE matching; only bundled checks apply\n", obs.Product, obs.Version)
			}
			continue
		}
		for _, cpe := range obs.CPEs {
			// Convert the fingerprint's CPE 2.2 URI to the CPE 2.3 name(s)
			// NVD API 2.0 requires, splicing in the observed version. The
			// version comes from an untrusted banner and is refused if it
			// carries CPE metacharacters.
			names, err := nvd.CPENames(cpe, obs.Version)
			if err != nil {
				fmt.Fprintf(os.Stderr, "groma: nvd: skipping %s on %s:%d: %v\n", obs.Product, obs.Host, obs.Port, err)
				continue
			}
			key := names[0]
			if _, ok := seen[key]; !ok {
				seen[key] = &cpeObs{names: names}
				order = append(order, key)
			}
			seen[key].obs = append(seen[key].obs, obs)
		}
	}

	var findings core.Findings
	incomplete := false
	for _, key := range order {
		co := seen[key]
		matches, used, err := queryFirstNonEmpty(ctx, client, co.names)
		if err != nil {
			fmt.Fprintf(os.Stderr, "groma: nvd query for %s: %v\n", used, err)
			incomplete = true
			continue
		}
		if verbose && len(matches) > 0 {
			fmt.Fprintf(os.Stderr, "groma: nvd: %d CVE(s) for %s\n", len(matches), used)
		}
		for _, obs := range co.obs {
			fs := nvd.ToFindings(obs.Host, obs.Port, obs.Protocol, obs.Product, obs.Product, obs.Version, matches)
			// Per observation, from this port's own banner: the distro
			// backport caveat applies to this service, not the whole host.
			if obs.Distro != "" && obs.Source != checks.SourcePackage {
				for _, f := range fs {
					markBackportUnproven(f, obs.Distro)
				}
			}
			findings = append(findings, fs...)
		}
	}
	return findings, incomplete
}

// queryFirstNonEmpty queries each CPE name in turn and returns the first
// non-empty result (the NVD's match criteria use the split
// version/update form for some CVEs and the unsplit one for others). An
// error on any attempt is returned, never masked by a later empty result.
func queryFirstNonEmpty(ctx context.Context, client nvdQuerier, names []string) ([]nvd.CVEMatch, string, error) {
	for _, name := range names {
		matches, err := client.QueryByCPE(ctx, name)
		if err != nil {
			return nil, name, err
		}
		if len(matches) > 0 {
			return matches, name, nil
		}
	}
	return nil, names[len(names)-1], nil
}

// hasWinRMPort reports whether the host exposes a WinRM listener, so the
// credentialed audit is attempted only where it can work.
func hasWinRMPort(hd *hostDiscovery) bool {
	want := map[int]bool{5985: true, 5986: true}
	if scanWinRMPort > 0 {
		want = map[int]bool{scanWinRMPort: true}
	}
	for _, r := range hd.portResults {
		if r.Open && want[r.Port] {
			return true
		}
	}
	return false
}

// intelBudget bounds the whole KEV + EPSS enrichment pass, so a slow intel
// endpoint delays the report by at most this much.
const intelBudget = 2 * time.Minute

func newIntelClient() *intel.Client {
	cacheDir := scanIntelCache
	if cacheDir == "" {
		if home, _ := os.UserHomeDir(); home != "" {
			cacheDir = filepath.Join(home, ".cache", "groma", "intel")
		}
	}
	c := intel.NewClient(cacheDir)
	c.Offline = scanIntelOffline
	return c
}

// enrichWithIntel annotates CVE findings with KEV/EPSS data. Fail-open:
// problems are printed as warnings and the findings are reported as they
// are.
func enrichWithIntel(ctx context.Context, findings core.Findings) intel.Result {
	return enrichWithIntelFrom(ctx, newIntelClient(), findings)
}

func enrichWithIntelFrom(ctx context.Context, src intel.Source, findings core.Findings) intel.Result {
	ctx, cancel := context.WithTimeout(ctx, intelBudget)
	defer cancel()
	res := intel.Enrich(ctx, src, findings)
	for _, w := range res.Warnings {
		fmt.Fprintf(os.Stderr, "groma: intel: %s\n", w)
	}
	if verbose && res.CVEs > 0 {
		kev := 0
		for _, f := range findings {
			if f.KEV {
				kev++
			}
		}
		fmt.Fprintf(os.Stderr, "groma: intel: %d distinct CVE(s) checked, %d finding(s) in CISA KEV\n", res.CVEs, kev)
	}
	return res
}

// snmpDeviceFindingID is the informational finding for an SNMP-identified
// network device.
const snmpDeviceFindingID = "snmp-device-identified"

// snmpDefaultPort is where operator-supplied communities are tried when
// discovery saw no SNMP agent: discovery's UDP probe only speaks "public",
// so a device with a private community is otherwise invisible.
const snmpDefaultPort = 161

// querySNMPSystem is the read-only system-group query (a var for tests).
var querySNMPSystem = creds.QuerySNMPSystem

// identifySNMPDevices reads the SNMP system group (sysDescr, sysObjectID,
// sysName, sysUpTime — GetRequest only) from each SNMP port it has a
// community for: one the default-credential check confirmed (found, by
// port) or one the operator supplied in GROMA_SNMP_COMMUNITY. Each
// answering agent yields an informational finding and, when a device
// signature captured a CPE-backed version, an Observation for the check
// engine and NVD.
func identifySNMPDevices(ctx context.Context, host string, candidates []svcCandidate, found map[int]string, envCommunities []string) (core.Findings, []checks.Observation) {
	ports := snmpPorts(candidates, found, len(envCommunities) > 0)
	var findings core.Findings
	var observations []checks.Observation
	for _, port := range ports {
		communities := orderedCommunities(found[port], envCommunities)
		if len(communities) == 0 {
			continue
		}
		info, err := querySNMPSystem(ctx, host, port, communities)
		if err != nil {
			fmt.Fprintf(os.Stderr, "groma: %s: SNMP device identification on udp/%d: %v\n", host, port, err)
			continue
		}
		if info == nil {
			continue
		}
		f, obs := snmpDeviceResult(host, port, info)
		findings = append(findings, f)
		if obs != nil {
			observations = append(observations, *obs)
		}
	}
	return findings, observations
}

// snmpPorts returns, ascending and de-duplicated, the SNMP ports to query:
// every port with a confirmed community, and — only when the operator
// supplied communities — every SNMP candidate port plus the default port.
func snmpPorts(candidates []svcCandidate, found map[int]string, haveEnv bool) []int {
	set := map[int]bool{}
	for port := range found {
		set[port] = true
	}
	if haveEnv {
		set[snmpDefaultPort] = true
		for _, c := range candidates {
			if c.Service == "snmp" && c.Protocol != "tcp" {
				set[c.Port] = true
			}
		}
	}
	ports := make([]int, 0, len(set))
	for port := range set {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	return ports
}

// orderedCommunities puts a confirmed community first, then the operator's,
// without duplicates.
func orderedCommunities(confirmed string, env []string) []string {
	var out []string
	if confirmed != "" {
		out = append(out, confirmed)
	}
	for _, c := range env {
		if c != confirmed {
			out = append(out, c)
		}
	}
	return out
}

// snmpDeviceResult renders one agent's system group as a finding and, when
// a device signature produced a CPE-backed version, an observation. Every
// agent-supplied string is sanitized and capped; the community is masked.
func snmpDeviceResult(host string, port int, info *creds.SNMPSystemInfo) (*core.Finding, *checks.Observation) {
	descr := devices.SanitizeDescr(info.SysDescr)
	name := devices.SanitizeName(info.SysName)
	objectID := devices.SanitizeName(info.SysObjectID)
	id, identified := devices.Identify(info.SysDescr, info.SysObjectID)

	m := weaknessMeta[snmpDeviceFindingID]
	f := core.NewFinding(snmpDeviceFindingID, m.Sev)
	f.Tool = "groma"
	f.Host, f.Port, f.Protocol, f.Service = host, port, "udp", "snmp"
	f.Title = m.Title
	f.Remediation = m.Remediation

	label := "an unrecognised device"
	if identified {
		label = strings.TrimSpace(id.Vendor + " " + strings.TrimPrefix(id.Product, id.Vendor+" "))
		if id.Product != "" {
			f.Product = id.Product
		} else {
			f.Product = id.Vendor
		}
		f.Version = id.Version
		f.Title = fmt.Sprintf("%s: %s", m.Title, label)
	}
	f.Description = fmt.Sprintf("A read-only SNMP query of the system group identified %s.", label)
	if identified && id.Version != "" {
		f.Description += fmt.Sprintf(" Reported software version %s (as the agent states it; sysDescr can be altered by the device owner).", id.Version)
	}
	if identified && devices.HasTrainNotation(id.Version) {
		f.Description += " NVD lookup is not supported for this train-notation version; only bundled checks are matched."
	}

	evidence := []string{fmt.Sprintf("sysDescr %q", descr)}
	if objectID != "" {
		evidence = append(evidence, "sysObjectID "+objectID)
	}
	if name != "" {
		evidence = append(evidence, fmt.Sprintf("sysName %q", name))
	}
	if info.SysUpTime > 0 {
		evidence = append(evidence, "sysUpTime "+info.SysUpTime.Truncate(time.Second).String())
	}
	if identified {
		evidence = append(evidence, "signature "+id.Signature+" ("+id.Family+")")
	}
	evidence = append(evidence, "community "+creds.MaskCommunity(info.Community))
	f.Evidence = strings.Join(evidence, "; ")

	if !identified || id.CPE == "" || id.Version == "" {
		return f, nil
	}
	return f, &checks.Observation{
		Host:     host,
		Port:     port,
		Protocol: "udp",
		Product:  id.Product,
		Version:  id.Version,
		CPEs:     []string{id.CPE},
		Source:   checks.SourceSNMP,
	}
}
