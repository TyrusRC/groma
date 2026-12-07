package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/TyrusRC/groma/internal/audit"
	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/compliance"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/creds"
	"github.com/TyrusRC/groma/internal/detection/legacyprotocol"
	"github.com/TyrusRC/groma/internal/discovery"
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

	// NVD is deliberately NOT run here — it runs once for the whole scan
	// in scanTargets so one rate-limit budget covers every host.

	if scanCheckDefaultCreds {
		findings = append(findings, checkDefaultCreds(scanCtx, host, hd.svcCandidates)...)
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
	"tls-cert-expired":       {core.SeverityMedium, "Expired TLS certificate", "CWE-298", "Reissue the certificate and automate renewal before expiry."},
	"tls-cert-not-yet-valid": {core.SeverityLow, "TLS certificate not yet valid", "CWE-298", "Check the certificate's validity window and the host clock."},
	"tls-cert-self-signed":   {core.SeverityLow, "Self-signed TLS certificate", "CWE-295", "Replace with a certificate from a trusted CA, or add it to the trust store if the self-signing is intentional."},
	"tls-weak-protocol":      {core.SeverityMedium, "Deprecated TLS protocol supported", "CWE-326", "Disable TLS 1.0 and 1.1; require TLS 1.2 or newer."},
	"ssh-weak-kex":           {core.SeverityMedium, "Weak SSH key exchange offered", "CWE-326", "Disable SHA-1 and 1024-bit-group key exchanges; prefer curve25519-sha256."},
	"ssh-weak-cipher":        {core.SeverityMedium, "Weak SSH cipher offered", "CWE-327", "Disable arcfour, CBC-mode and 3DES ciphers; prefer AES-GCM or chacha20-poly1305."},
	"ssh-weak-mac":           {core.SeverityLow, "Weak SSH MAC offered", "CWE-328", "Disable MD5-based and 96-bit MACs; prefer the hmac-sha2-*-etm algorithms."},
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
// internal/creds.Checkers.
func checkDefaultCreds(ctx context.Context, host string, candidates []svcCandidate) core.Findings {
	var findings core.Findings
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
	}
	return findings
}

// isVersionBased reports whether a finding was derived purely from a
// service's reported version (a bundled CVE check or an NVD CPE match),
// as opposed to an actively proven issue (open port, accepted default
// credential). Only version-based findings are subject to the distro
// backport caveat.
func isVersionBased(f *core.Finding) bool {
	return f.Tool == "nvd" || strings.HasPrefix(strings.ToUpper(f.Type), "CVE")
}

// markBackportUnproven flags a version-based finding as unconfirmed and
// records why, without removing it — the fix may genuinely be absent. It
// sets the dedicated VersionUnconfirmed field (which the gate keys off)
// rather than Triage, because the Haruspex triage step runs afterwards
// and would overwrite Triage, silently re-arming the gate.
func markBackportUnproven(f *core.Finding, distro string) {
	f.VersionUnconfirmed = true
	note := fmt.Sprintf("version-based match on a %s-packaged service; the distro may have backported the fix without changing the version — confirm with --ssh-audit", distro)
	if f.Evidence == "" {
		f.Evidence = note
	} else {
		f.Evidence += " — " + note
	}
}

// detectDistro returns the OS distribution a host's services appear to be
// packaged by (from banners like "Apache/2.4.7 (Ubuntu)" or
// "OpenSSH_6.6.1p1 Ubuntu-..."), or "" if none is evident.
func detectDistro(results []discovery.PortResult) string {
	for _, r := range results {
		if d := distroFromBanner(r.Banner); d != "" {
			return d
		}
	}
	return ""
}

func distroFromBanner(banner string) string {
	b := strings.ToLower(banner)
	switch {
	case strings.Contains(b, "ubuntu"):
		return "Ubuntu"
	case strings.Contains(b, "debian"), strings.Contains(b, "+deb"):
		return "Debian"
	case strings.Contains(b, "(red hat)"), strings.Contains(b, "centos"),
		strings.Contains(b, ".el6"), strings.Contains(b, ".el7"),
		strings.Contains(b, ".el8"), strings.Contains(b, ".el9"):
		return "Red Hat/CentOS"
	case strings.Contains(b, "fedora"), strings.Contains(b, ".fc"):
		return "Fedora"
	default:
		return ""
	}
}

// queryNVD looks up CVEs from the NIST NVD API for each observation
// that has a CPE. Deduplicates by CPE so the same service version is
// queried only once regardless of how many ports it appears on.
func queryNVD(ctx context.Context, observations []checks.Observation) core.Findings {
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
	client := nvd.NewClient(apiKey, cacheDir)

	type cpeObs struct {
		cpe string
		obs []checks.Observation
	}
	seen := map[string]*cpeObs{}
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
		for _, cpe := range obs.CPEs {
			// Convert CPE 2.2 URI (from the banner fingerprint) to CPE
			// 2.3 format that NVD API 2.0 requires, splicing in the
			// observed version.
			cpe23 := nvd.CPE22to23(cpe, obs.Version)
			if _, ok := seen[cpe23]; !ok {
				seen[cpe23] = &cpeObs{cpe: cpe23}
			}
			seen[cpe23].obs = append(seen[cpe23].obs, obs)
		}
	}

	var findings core.Findings
	for _, co := range seen {
		matches, err := client.QueryByCPE(ctx, co.cpe)
		if err != nil {
			fmt.Fprintf(os.Stderr, "groma: nvd query for %s: %v\n", co.cpe, err)
			continue
		}
		if verbose && len(matches) > 0 {
			fmt.Fprintf(os.Stderr, "groma: nvd: %d CVE(s) for %s\n", len(matches), co.cpe)
		}
		for _, obs := range co.obs {
			findings = append(findings, nvd.ToFindings(
				obs.Host, obs.Port, obs.Protocol,
				obs.Product, obs.Product, obs.Version, matches,
			)...)
		}
	}
	return findings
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
