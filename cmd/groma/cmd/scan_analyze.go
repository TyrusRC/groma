package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/creds"
	"github.com/TyrusRC/groma/internal/detection/legacyprotocol"
	"github.com/TyrusRC/groma/internal/devices"
	"github.com/TyrusRC/groma/internal/discovery"
	"github.com/TyrusRC/groma/internal/distro"
	"github.com/TyrusRC/groma/internal/intel"
	"github.com/TyrusRC/groma/internal/netutil"
	"github.com/TyrusRC/groma/internal/nvd"
	"github.com/TyrusRC/groma/internal/reporting"
)

// hygieneTimeout bounds each TLS/SSH inspection handshake. Short on
// purpose: these are extra per-port probes, not the main scan budget.
const hygieneTimeout = 4 * time.Second

// analyzeHost runs the post-discovery pipeline for one host: legacy
// protocol checks, YAML CVE matching, default-credential checks, SNMP
// device identification, the credentialed audits its profile allows
// (package audit, compliance, WinRM) and TLS/SSH hygiene.
func analyzeHost(ctx context.Context, host string, hd *hostDiscovery, checkList []*checks.Check) core.Findings {
	scanCtx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()
	scanCtx = withCoverage(scanCtx, &hd.coverage)

	findings := append(core.Findings{}, hd.findings...)
	findings = append(findings, legacyprotocol.Detect(scanCtx, host, legacyProtocolPorts(probeable(hd.portResults)))...)
	findings = append(findings, checks.Evaluate(checkList, hd.observations)...)
	if !scanSafe && checks.HasProbeChecks(checkList) {
		serviceByPort := map[int]string{}
		for _, candidate := range hd.svcCandidates {
			if candidate.Protocol == "tcp" {
				serviceByPort[candidate.Port] = candidate.Service
			}
		}
		findings = append(findings, checks.RunProbes(scanCtx, host, checks.ProbeTargetsFromPorts(probeable(hd.portResults), serviceByPort), hd.observations, checkList)...)
	}

	findings = append(findings, checkExposures(scanCtx, host, hd, checkList)...)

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
		// (run after every analyzeHost returns) and the resume
		// checkpoint both see the device identity.
		hd.observations = append(hd.observations, deviceObs...)
	}

	// Credentialed audits run only where a profile's scope contains the
	// host: a host no profile matches is never offered a credential.
	if prof := activeCreds.forHost(host); prof != nil {
		findings = append(findings, runCredentialedAudits(scanCtx, host, hd, prof, checkList)...)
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
	"ssh-weak-hostkey":           {core.SeverityLow, "Weak SSH host-key algorithm offered", "CWE-327", "Remove ssh-dss and SHA-1 ssh-rsa from HostKeyAlgorithms; use ed25519 or rsa-sha2-*."},
	"rdp-nla-not-required":       {core.SeverityMedium, "RDP Network Level Authentication not required", "CWE-306", "Require Network Level Authentication for Remote Desktop connections."},
	"rdp-standard-security":      {core.SeverityMedium, "Legacy RDP security layer accepted", "CWE-327", "Set the RDP security layer to TLS and require Network Level Authentication."},
	"ssh-weak-cipher":            {core.SeverityMedium, "Weak SSH cipher offered", "CWE-327", "Disable arcfour, CBC-mode and 3DES ciphers; prefer AES-GCM or chacha20-poly1305."},
	"ssh-weak-mac":               {core.SeverityLow, "Weak SSH MAC offered", "CWE-328", "Disable MD5-based and 96-bit MACs; prefer the hmac-sha2-*-etm algorithms."},
	snmpDeviceFindingID:          {core.SeverityInfo, "Network device identified via SNMP", "", "Restrict SNMP to management networks, prefer SNMPv3 with authPriv, and replace default or guessable community strings."},
	"redis-no-auth":              {core.SeverityCritical, "Redis accepts commands without authentication", "CWE-306", "Require authentication (requirepass, or ACL users with strong passwords), keep protected-mode on, bind Redis to internal interfaces only and block port 6379 from untrusted networks."},
	"memcached-no-auth":          {core.SeverityCritical, "Memcached accepts commands without authentication", "CWE-306", "Bind memcached to internal interfaces only (-l), enable SASL if it must be reachable, and block its port from untrusted networks."},
	"mongodb-no-auth":            {core.SeverityCritical, "MongoDB accepts commands without authentication", "CWE-306", "Enable authorization (security.authorization: enabled), create admin users with strong passwords, bind to internal interfaces and block port 27017 from untrusted networks."},
	"elasticsearch-no-auth":      {core.SeverityCritical, "Elasticsearch API accessible without authentication", "CWE-306", "Enable Elasticsearch security (xpack.security.enabled) with strong credentials, and keep the HTTP API off untrusted networks."},
	coverageGapFindingID:         {core.SeverityInfo, "Coverage gap: a check could not complete", "", "Re-run the scan for this host, ideally from a source the target does not rate-limit, or with a lower --rate; until then treat the absence of findings on these ports as unverified."},
}

// noAuthFindingTypes maps a credential checker's service to the dedicated
// finding a NoAuth hit becomes; services not listed keep the generic
// default-credentials-<service> type.
var noAuthFindingTypes = map[string]string{
	"redis":         "redis-no-auth",
	"memcached":     "memcached-no-auth",
	"mongodb":       "mongodb-no-auth",
	"elasticsearch": "elasticsearch-no-auth",
}

// noAuthFinding reports a service that answered an unauthenticated,
// read-only request. evidence must already be sanitized.
func noAuthFinding(host string, port int, proto, service, evidence string) *core.Finding {
	id := noAuthFindingTypes[service]
	m := weaknessMeta[id]
	f := core.NewFinding(id, m.Sev)
	f.Tool = "groma"
	f.Host, f.Port, f.Protocol, f.Service = host, port, proto, service
	f.Title = m.Title
	f.Description = fmt.Sprintf("The %s service on this port answered without any credentials, so anyone who can reach it from the scan source can use it.", service)
	f.Evidence = evidence
	f.CWE = []string{m.CWE}
	f.Remediation = m.Remediation
	return f
}

// checkHygiene runs the actively-proven TLS and SSH configuration probes
// over a host's open TCP ports and turns each observed weakness into a
// finding. Every weakness here is something the server actually did (an
// expired cert it served, a deprecated protocol it negotiated, a weak
// algorithm it offered) — never version-inferred — so none carries
// false-positive risk.
func checkHygiene(ctx context.Context, host string, hd *hostDiscovery) core.Findings {
	svcByPort := reportedTCPServices(hd)

	var out core.Findings
	for _, r := range probeable(hd.portResults) {
		// Only ports that may speak implicit TLS: a server that sent a
		// cleartext greeting first cannot be an implicit-TLS listener.
		implicitTLS := false
		if scanTLSCheck && discovery.MaySpeakImplicitTLS(r) {
			tctx, tracker := discovery.TrackDials(ctx)
			ws, err := discovery.InspectTLS(tctx, host, r.Port, hygieneTimeout, hd.tlsPorts[r.Port])
			for _, w := range ws {
				out = append(out, weaknessFinding(host, svcByPort[r.Port], w))
			}
			// A silent port the probes never saw speak TLS is just not a TLS
			// port; on one that does, a cut-off handshake leaves a check undone.
			if len(ws) == 0 && !hd.tlsPorts[r.Port] {
				err = nil
			}
			implicitTLS = len(ws) > 0 || hd.tlsPorts[r.Port]
			recordInconclusive(ctx, tracker, host, r.Port, svcByPort[r.Port], "tls-inspection", err)
		}
		// A service that greeted in cleartext may still upgrade to TLS. So
		// may an identified one whose greeting came too late for the sweep.
		// The upgrade sends protocol commands, so never under --safe.
		proto := discovery.STARTTLSProtocol(svcByPort[r.Port], r.Port)
		lateGreeting := !implicitTLS && discovery.STARTTLSProtocol(svcByPort[r.Port], 0) != ""
		if scanTLSCheck && !scanSafe && proto != "" && (!discovery.MaySpeakImplicitTLS(r) || lateGreeting) {
			tctx, tracker := discovery.TrackDials(ctx)
			ws, err := discovery.InspectSTARTTLS(tctx, host, r.Port, proto, hygieneTimeout)
			for _, w := range ws {
				out = append(out, weaknessFinding(host, svcByPort[r.Port], w))
			}
			recordInconclusive(ctx, tracker, host, r.Port, svcByPort[r.Port], "tls-inspection", err)
		}
		// Client-first, so never under --safe.
		if scanTLSCheck && !scanSafe && (svcByPort[r.Port] == "rdp" || r.Port == 3389) {
			tctx, tracker := discovery.TrackDials(ctx)
			ws, err := discovery.InspectRDP(tctx, host, r.Port, hygieneTimeout)
			for _, w := range ws {
				out = append(out, weaknessFinding(host, "rdp", w))
			}
			// A port that is not known to be RDP has nothing left undone.
			if svcByPort[r.Port] == "rdp" {
				recordInconclusive(ctx, tracker, host, r.Port, "rdp", "rdp-inspection", err)
			}
		}
		if scanSSHAlgos && looksSSH(r.Port, svcByPort[r.Port], r.Banner) {
			tctx, tracker := discovery.TrackDials(ctx)
			res, err := inspectSSH(tctx, host, r.Port, expectSSH(hd, r))
			for _, w := range res.Weaknesses {
				out = append(out, weaknessFinding(host, "ssh", w))
			}
			matched := false
			for i := range hd.observations {
				if o := &hd.observations[i]; o.Port == r.Port && o.Protocol == "tcp" {
					o.Terrapin, matched = res.Terrapin, true
				}
			}
			if si := discovery.FingerprintBanner(res.Ident); err == nil && !matched && si != nil && si.Version != "" {
				recordFailure(ctx, host, r.Port, "tcp", "ssh", "service-probe", errLateBanner)
			}
			recordInconclusive(ctx, tracker, host, r.Port, "ssh", "ssh-inspection", err)
		}
	}
	return out
}

// errLateBanner: the version checks already ran without this server's banner.
var errLateBanner = errors.New("the SSH version banner did not arrive in time for the version checks")

// inspectRetryWait is the pause before an inspection the server cut off is
// tried again (a var for tests).
var inspectRetryWait = time.Second

// inspectSSH runs the SSH inspection, once more when a port expected to be
// SSH cut it off (MaxStartups drops connections at random). The error is
// always nil on a port that is not expected to be SSH.
func inspectSSH(ctx context.Context, host string, port int, expected bool) (discovery.SSHInspection, error) {
	res, err := discovery.InspectSSH(ctx, host, port, hygieneTimeout)
	if err == nil || !expected {
		return res, nil
	}
	if sleepCtx(ctx, inspectRetryWait) != nil {
		return res, err
	}
	return discovery.InspectSSH(ctx, host, port, hygieneTimeout)
}

// expectSSH reports whether r is known to be an SSH server: it greeted as
// one, or a probe named it one. Port 22 is expected to be one too when
// nothing said otherwise, because an sshd that drops connections shows no
// banner at all.
func expectSSH(hd *hostDiscovery, r discovery.PortResult) bool {
	if discovery.ServiceFromBanner(r.Banner) == "ssh" {
		return true
	}
	for _, f := range hd.findings {
		if f.Type == "open_port" && f.Protocol == "tcp" && f.Port == r.Port {
			guessed := f.ServiceSource == "" || f.ServiceSource == core.ServiceSourcePort
			return f.Service == "ssh" && !guessed || r.Port == 22 && guessed
		}
	}
	return false
}

// reportedTCPServices is the service name each open TCP port is reported
// under. The open_port finding's service (what the banner and probes
// identified, set by annotateOpenPorts) is the one source of truth, so a
// port's TLS, SSH and other findings name it exactly as its open_port
// finding does; the credential checker's key (which may be a port-number
// guess such as minio on 9000) is only the fallback for a port the probes
// could not name.
func reportedTCPServices(hd *hostDiscovery) map[int]string {
	svc := make(map[int]string, len(hd.svcCandidates))
	for _, c := range hd.svcCandidates {
		if c.Protocol == "tcp" {
			svc[c.Port] = c.Service
		}
	}
	for _, f := range hd.findings {
		if f.Type == "open_port" && f.Protocol == "tcp" && f.Service != "" {
			svc[f.Port] = f.Service
		}
	}
	return svc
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

// legacyProtocolPorts is what the seed legacy-protocol checks may touch:
// every open port, or under --safe only the Telnet exposure check (which
// sends nothing) and not the FTP anonymous-login attempt.
func legacyProtocolPorts(results []discovery.PortResult) []discovery.PortResult {
	if !scanSafe {
		return results
	}
	var out []discovery.PortResult
	for _, r := range results {
		if r.Port == 23 {
			out = append(out, r)
		}
	}
	return out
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
			recordFailure(ctx, host, c.Port, proto, c.Service, "default-credentials", err)
			continue
		}
		if hit == nil {
			continue
		}
		if hit.NoAuth && noAuthFindingTypes[hit.Service] != "" {
			findings = append(findings, noAuthFinding(host, c.Port, proto, hit.Service, netutil.SanitizeText(hit.Evidence, 200)))
			continue
		}
		f := core.NewFinding("default-credentials-"+hit.Service, core.SeverityCritical)
		f.Tool = "groma"
		f.Host, f.Port, f.Protocol, f.Service = host, c.Port, proto, hit.Service
		f.Title = fmt.Sprintf("Default credentials accepted on %s", hit.Service)
		f.Description = fmt.Sprintf("The %s service accepted a well-known default credential. "+
			"An attacker with network access can authenticate using this publicly known pair.", hit.Service)
		f.Evidence = fmt.Sprintf("login %q with a well-known default password was accepted", hit.User)
		if hit.NoAuth {
			f.Evidence = "no authentication required: " + netutil.SanitizeText(hit.Evidence, 200)
		}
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

// markUnproven flags a version-based finding as unconfirmed and records note
// as the reason, without removing it — the fix may genuinely be absent. It
// sets the dedicated VersionUnconfirmed field (which the gate keys off)
// rather than Triage, because the Haruspex triage step runs afterwards
// and would overwrite Triage, silently re-arming the gate. Idempotent.
func markUnproven(f *core.Finding, note string) {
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

// nvdGapModule is the coverage-gap module of a CVE lookup that did not finish.
const nvdGapModule = "nvd"

// newNVDQuerier is a var for tests.
var newNVDQuerier = func() nvdQuerier { return newNVDClient() }

// lookupNVD looks up CVEs from the NIST NVD API for each observation that
// has a CPE and a version, deduplicating by CPE so a service version seen
// on many ports/hosts is queried once. Every service whose lookup failed, or
// did not run because ctx ended, gets a coverage gap: the report may be missing
// CVEs there, and the caller must treat the host as incomplete, not as clean.
func lookupNVD(ctx context.Context, observations []checks.Observation) (core.Findings, []reporting.CoverageGap) {
	return lookupNVDWith(ctx, newNVDQuerier(), observations)
}

func lookupNVDWith(ctx context.Context, client nvdQuerier, observations []checks.Observation) (core.Findings, []reporting.CoverageGap) {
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
	var gaps []reporting.CoverageGap
	gapAt := map[string]bool{}
	missed := func(obs []checks.Observation, reason string) {
		for _, o := range obs {
			// One gap per location: a package inventory has hundreds.
			at := fmt.Sprintf("%s|%d|%s", o.Host, o.Port, o.Protocol)
			if !gapAt[at] {
				gapAt[at] = true
				gaps = append(gaps, reporting.CoverageGap{Host: o.Host, Port: o.Port, Protocol: o.Protocol, Module: nvdGapModule, Reason: reason})
			}
		}
	}
	suppressedClientSide := 0
	for _, key := range order {
		co := seen[key]
		if ctx.Err() != nil {
			missed(co.obs, "the scan was interrupted before the NVD lookup; only the loaded checks were applied")
			continue
		}
		matches, used, err := queryFirstNonEmpty(ctx, client, co.names)
		if err != nil {
			fmt.Fprintf(os.Stderr, "groma: nvd query for %s: %v\n", used, err)
			missed(co.obs, "the NVD lookup failed; only the loaded checks were applied")
			continue
		}
		if verbose && len(matches) > 0 {
			fmt.Fprintf(os.Stderr, "groma: nvd: %d CVE(s) for %s\n", len(matches), used)
			for _, m := range matches {
				if m.ScoreNote != "" {
					fmt.Fprintf(os.Stderr, "groma: nvd: %s\n", m.ScoreNote)
				}
			}
		}
		// A server banner cannot show the ssh client, ssh-agent, scp & co.
		// on the host: CVEs whose description names only such a component
		// are not reported against a remote observation (kept for a
		// credentialed package inventory).
		remoteMatches, clientSide := nvd.DropClientSide(used, matches)
		if verbose && len(clientSide) > 0 {
			fmt.Fprintf(os.Stderr, "groma: nvd: %s: suppressed %d client-side CVE(s) a server banner cannot show: %s\n", used, len(clientSide), strings.Join(clientSide, ", "))
		}
		for _, obs := range co.obs {
			obsMatches := matches
			if obs.Source != checks.SourcePackage && obs.Protocol != "local" {
				obsMatches = remoteMatches
				suppressedClientSide += len(clientSide)
			}
			fs := nvd.ToFindings(obs.Host, obs.Port, obs.Protocol, obs.Product, obs.Product, obs.Version, obsMatches)
			// Per observation, from this port's own banner: the backport
			// caveat applies to this service, not the whole host.
			if note := checks.UnconfirmedReason(obs); note != "" {
				for _, f := range fs {
					markUnproven(f, note)
				}
			}
			findings = append(findings, fs...)
		}
	}
	if verbose && suppressedClientSide > 0 {
		fmt.Fprintf(os.Stderr, "groma: nvd: suppressed %d client-side CVE finding(s) in total (remote banners only)\n", suppressedClientSide)
	}
	return findings, gaps
}

const distroBudget = 5 * time.Minute

// newDistroResolver builds the distribution tracker client (a var so tests
// can substitute an offline fake).
var newDistroResolver = func() distro.Resolver {
	cacheDir := ""
	if home, _ := os.UserHomeDir(); home != "" {
		cacheDir = filepath.Join(home, ".cache", "groma", "distro")
	}
	tracker := distro.NewDebianTracker(cacheDir)
	tracker.Offline = scanOffline || scanIntelOffline
	return tracker
}

// newUbuntuResolver is the Ubuntu counterpart of newDistroResolver. It carries the records of the bundled checks,
// so it settles those offline too.
var newUbuntuResolver = func() distro.Resolver {
	cacheDir := ""
	if home, _ := os.UserHomeDir(); home != "" {
		cacheDir = filepath.Join(home, ".cache", "groma", "distro")
	}
	tracker := distro.NewUbuntuTracker(cacheDir)
	tracker.Offline = scanOffline || scanIntelOffline
	return tracker
}

// applyDistroTracker settles version-based CVE findings on services whose
// banner names the exact distribution package against the Debian and Ubuntu
// security trackers. Fail-open: without the tracker they stay unproven.
func applyDistroTracker(ctx context.Context, observations []checks.Observation, findings core.Findings) core.Findings {
	if scanNoDistro || os.Getenv("GROMA_NO_DISTRO_TRACKER") == "1" {
		return findings
	}
	ctx, cancel := context.WithTimeout(ctx, distroBudget)
	defer cancel()
	// Each tracker answers only for its own distribution and passes everything else through.
	for _, t := range []struct {
		name     string
		resolver distro.Resolver
	}{{"Debian", newDistroResolver()}, {"Ubuntu", newUbuntuResolver()}} {
		out, st, err := distro.ApplyAll(ctx, t.resolver, observations, findings)
		findings = out
		switch {
		case err == nil:
		case errors.Is(err, distro.ErrOffline):
			if verbose {
				fmt.Fprintf(os.Stderr, "groma: distro: %v; distro-packaged matches stay unproven\n", err)
			}
		default:
			fmt.Fprintf(os.Stderr, "groma: distro: %s security tracker unavailable (%v); distro-packaged matches stay unproven\n", t.name, err)
		}
		if verbose && st != (distro.Stats{}) {
			fmt.Fprintf(os.Stderr, "groma: distro: %s tracker: %d confirmed (%d rated minor, capped at low), %d dropped as backported, %d dropped as not affected, %d left unproven\n",
				t.name, st.Confirmed, st.Minor, st.Fixed, st.NotAffected, st.Unknown)
		}
	}
	return findings
}

// settleTerrapin replaces the version guess of CVE-2023-48795 with what each
// SSH server's KEXINIT proved: the finding is dropped when the server offers
// strict key exchange (or no attackable cipher mode), confirmed when it does
// not. A server whose KEXINIT was not read keeps its version-based finding.
func settleTerrapin(observations []checks.Observation, findings core.Findings) core.Findings {
	type service struct {
		host string
		port int
	}
	proven := map[service]string{}
	for _, o := range observations {
		if o.Terrapin != "" && o.Protocol == "tcp" {
			proven[service{o.Host, o.Port}] = o.Terrapin
		}
	}
	out := findings[:0:0]
	for _, f := range findings {
		if f.Type == "CVE-2023-48795" && f.Protocol == "tcp" {
			switch proven[service{f.Host, f.Port}] {
			case checks.TerrapinMitigated:
				continue
			case checks.TerrapinVulnerable:
				f.VersionUnconfirmed = false
				f.Evidence = "The server's KEXINIT offers ChaCha20-Poly1305 or CBC with encrypt-then-MAC and no strict key exchange (kex-strict-s-v00@openssh.com)"
			}
		}
		out = append(out, f)
	}
	return out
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
			recordFailure(ctx, host, port, "udp", "snmp", "snmp-device-identification", err)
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

// coverageGapFindingID is the informational finding for a check or probe
// that could not complete on a port (or host).
const coverageGapFindingID = "coverage-gap"

// hostCoverage collects one host's coverage gaps. It is shared by the
// discovery and analysis phases of that host, whose probes run
// concurrently, hence the lock.
type hostCoverage struct {
	mu   sync.Mutex
	gaps []reporting.CoverageGap
}

func (c *hostCoverage) add(g reporting.CoverageGap) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gaps = append(c.gaps, g)
}

func (c *hostCoverage) list() []reporting.CoverageGap {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]reporting.CoverageGap(nil), c.gaps...)
}

type coverageKey struct{}

// withCoverage returns ctx carrying the host's gap collector.
func withCoverage(ctx context.Context, c *hostCoverage) context.Context {
	return context.WithValue(ctx, coverageKey{}, c)
}

func coverageFrom(ctx context.Context) *hostCoverage {
	c, _ := ctx.Value(coverageKey{}).(*hostCoverage)
	return c
}

// recordFailure records that module could not complete on host/port
// because of err. A no-op on a context without a collector.
func recordFailure(ctx context.Context, host string, port int, proto, service, module string, err error) {
	c := coverageFrom(ctx)
	if c == nil || err == nil {
		return
	}
	reason, attempts := discovery.FailureReason(err)
	if errors.Is(err, creds.ErrLockoutSuspected) {
		reason = "stopped: target signalled lockout or throttling"
	}
	if proto == "" {
		proto = "tcp"
	}
	c.add(reporting.CoverageGap{Host: host, Port: port, Protocol: proto, Service: service, Module: module, Reason: reason, Attempts: attempts})
}

// recordInconclusive records a gap when an inspection under tracker never got
// a connection to the port, or got one but was cut off (err).
func recordInconclusive(ctx context.Context, tracker *discovery.DialTracker, host string, port int, service, module string, err error) {
	if dialErr, failed := tracker.Unreachable(); failed {
		err = dialErr
	}
	recordFailure(ctx, host, port, "tcp", service, module, err)
}

// recordUnreachable records a gap when an inspection under tracker never
// got a single connection to the port.
func recordUnreachable(ctx context.Context, tracker *discovery.DialTracker, host string, port int, service, module string) {
	if err, failed := tracker.Unreachable(); failed {
		recordFailure(ctx, host, port, "tcp", service, module, err)
	}
}

// darkHostGap reports a host that stopped answering on its known-open
// ports after the sweep, if it did.
func darkHostGap(host string, res *discovery.Resilience) (reporting.CoverageGap, bool) {
	d, ok := res.DarkHost(host)
	if !ok {
		return reporting.CoverageGap{}, false
	}
	ports := make([]string, len(d.Ports))
	for i, p := range d.Ports {
		ports[i] = strconv.Itoa(p)
	}
	reason := fmt.Sprintf("host stopped answering on known-open port(s) %s after the port sweep (rate limit, tarpit or block suspected)", strings.Join(ports, ", "))
	if d.Recovered {
		reason += "; it answered again later"
	}
	return reporting.CoverageGap{Host: host, Module: "host-reachability", Reason: reason}, true
}

// sortCoverageGaps orders gaps by host, port, then module.
func sortCoverageGaps(gaps []reporting.CoverageGap) {
	sort.SliceStable(gaps, func(i, j int) bool {
		a, b := gaps[i], gaps[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Module < b.Module
	})
}

// coverageGapFindings renders gaps as informational coverage-gap findings,
// one per host/port/protocol (findings are de-duplicated on that location,
// so several modules failing on one port share one finding that names
// them all).
func coverageGapFindings(gaps []reporting.CoverageGap) core.Findings {
	m := weaknessMeta[coverageGapFindingID]
	byLoc := map[string]*core.Finding{}
	var out core.Findings
	for _, g := range gaps {
		key := fmt.Sprintf("%s|%d|%s", g.Host, g.Port, g.Protocol)
		f := byLoc[key]
		if f == nil {
			f = core.NewFinding(coverageGapFindingID, m.Sev)
			f.Tool = "groma"
			f.Host, f.Port, f.Protocol, f.Service = g.Host, g.Port, g.Protocol, g.Service
			f.Title = m.Title
			f.Description = "A check or probe could not complete here, so the scan is incomplete: the absence of a finding on this target is unverified."
			f.Remediation = m.Remediation
			byLoc[key] = f
			out = append(out, f)
			f.Evidence = g.String()
			continue
		}
		f.Evidence += "; " + g.String()
	}
	return out
}

// printCoverageGaps writes one summary line per gap.
func printCoverageGaps(w io.Writer, gaps []reporting.CoverageGap) {
	for _, g := range gaps {
		fmt.Fprintf(w, "groma: coverage: %s: %s\n", netutil.SanitizeText(g.Host, 0), g.String())
	}
}
