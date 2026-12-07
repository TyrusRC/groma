# groma

Network vulnerability scanner. Discovers open ports, fingerprints services, checks for default credentials, and matches versions against CVEs. The network-lane counterpart to [vigil](https://github.com/TyrusRC/vigil) (web/DAST) — vigil targets Acunetix's job, groma targets Nessus/OpenVAS.

## Features

- **Targets** — hosts, URLs (reduced to their hostname), CIDR blocks, and IP ranges; `--target-file` (or stdin) for lists. Hosts scan in parallel under one global connection budget.
- **Full range by default** — all 65535 TCP ports, not a top-N sample.
- **Native engines** — groma's own TCP-connect scanner runs every scan by default (no external scanner, no root). `--scan-type syn` selects a native raw-socket half-open SYN scanner (Linux, IPv4, needs root or `CAP_NET_RAW`): replies are validated with a per-scan sequence cookie, silent ports are re-probed, and every SYN-open port is confirmed and banner-grabbed with a real handshake. Without privileges or on IPv6 it warns once and uses connect.
- **Accurate, not sprayed** — every open port is confirmed with a real handshake; the connect timeout adapts to the target's measured RTT, so slow hosts aren't missed and fast ones aren't slowed; a full-range sweep dials every port once (common ports first), then re-dials only the timed-out ones within the remaining time budget, so a firewall that drops unused ports neither stalls the scan nor hides open ports behind a lost SYN; duplicates are collapsed. A scan that can't finish in its budget, a hostname that doesn't resolve, or a host that never answers on any port is flagged **incomplete** with a warning rather than reported as a clean host.
- **Gentle when it needs to be** — full speed by default, but `--rate` caps new connections/sec (spread evenly, no burst) so a scan can stay under a defended host's rate-based block instead of getting the source IP banned.
- **Service fingerprinting** — active NULL → port-guided (Redis, memcached, PostgreSQL, RDP) → HTTP → TLS probing with nmap-style banner matching, including binary MySQL/MariaDB greetings. A TLS mail port (SMTPS/IMAPS/POP3S) is identified by its greeting, not mislabelled `https`; one identified port never stops its neighbours from being probed.
- **UDP** — protocol-specific probes for DNS, NTP, SNMP, TFTP, NetBIOS, IPMI/RMCP, OpenVPN, SSDP, SIP, mDNS and memcached (`--udp`); a port is reported only on a valid, protocol-correct reply (an echo of the probe is rejected), never a blind UDP sweep.
- **CVE matching** — built-in YAML checks plus live NVD lookup with CPE matching and on-disk caching (`--nvd`). Fewer false positives: a CVE is never emitted without a concrete version, duplicates across sources are collapsed, and version-based matches on distro-packaged hosts are flagged *unproven* (distros backport fixes) — `--ssh-audit` confirms against real package versions.
- **Default credentials** — wire protocols and common HTTP services, vendor defaults only ([SecLists](https://github.com/danielmiessler/SecLists)).
- **Credentialed audit** — SSH in and match installed `dpkg`/`rpm` versions through the same CVE engine.
- **Windows credentialed audit** — WinRM (NTLM; HTTPS by default, or NTLM-sealed HTTP) inventories the OS build and installed products and matches them through the same check engine. Set `GROMA_WINRM_USER` / `GROMA_WINRM_PASSWORD`; it runs only on hosts with 5985/5986 open. Verified against fixed-script parsing and an unreachable endpoint; not yet exercised against a live Windows host.
- **Compliance** — Tenable `.audit` CIS/DISA-STIG policies over SSH.
- **Triage** — optional [Haruspex](https://github.com/TyrusRC/haruspex) confidence scoring, fail-open.
- **Output** — text (grouped by host, worst-first, color in a terminal), JSON, SARIF 2.1.0, CSV (formula-injection safe) and a self-contained HTML page.
- **Resume** — `--resume scan.ckpt` records each finished host as it completes; re-running the same command skips them, so an interrupted subnet scan continues instead of restarting. Hosts whose sweep was incomplete are re-scanned, and a checkpoint made with different scan options is ignored.
- **Diff** — `groma diff old.json new.json` lists what is new, resolved, or changed in severity between two scans; `--fail-on-new <sev>` gates CI on regressions only.

## Install

```sh
go install -v github.com/TyrusRC/groma/cmd/groma@latest
```

Or build from source:

```sh
git clone https://github.com/TyrusRC/groma.git
cd groma
go build -o groma ./cmd/groma
```

Re-run the `go install` line (or rebuild) to pick up fixes; an older binary may still use the removed naabu path.

No external scanner is needed.

## Usage

Give it a target. Everything runs automatically — port and service
discovery, the bundled CVE checks, the live NVD lookup, default-credential
checks, and UDP service probing. There are no flags to learn for a normal
scan.

```sh
# a host, a subnet, a range, or a file of targets — all the same
./groma scan 10.0.0.5
./groma scan 10.0.0.0/24
./groma scan 10.0.0.1-50
./groma scan https://example.com/   # a URL is scanned as its hostname
./groma scan --target-file targets.txt
```

It adapts to its environment on its own:

- **Default** → the native connect scanner: reliable, deterministic, no
  external binary and no root. `--scan-type syn` (as root) swaps in the SYN scanner. The round-trip time to the target sizes the
  dial timeout automatically.
- **`GROMA_SSH_*` set** → runs the credentialed package audit too, which
  confirms version-based findings against the real installed versions.

```sh
export GROMA_SSH_USER=admin
export GROMA_SSH_KEY=~/.ssh/id_ed25519
./groma scan 10.0.0.5            # credentialed audit now runs automatically
```

### Flags

The common ones — most scans need none of them:

```
--ports <spec>          port list/range (nmap format, default 1-65535)
--fast                  top-N ports only
--ping                  skip targets that don't answer a quick TCP probe (sparse subnets)
--resume <file>         checkpoint file: skip hosts already finished in a previous run
--target-file <file>    read targets (one host/CIDR/range per line; '-' = stdin)
--compliance <file>     run a Tenable .audit CIS/DISA-STIG policy over SSH
--fail-on <sev>         exit 2 on a confirmed finding at/above severity (low|medium|high|critical)
--format <fmt>          text | json | sarif | csv | html
-o, --output <file>     output file
-v, --verbose           verbose output
```

Advanced overrides exist but are hidden from `--help` to keep it simple —
e.g. `--nvd=false` / `--check-default-creds=false` / `--udp=false` for a
lean or offline scan, `--scan-type`, `--fail-on-unproven`, and the tuning
flags (`--concurrency`, `--rate`, `--timeout`, …). `--rate` caps new
connections/sec, spread evenly — set it to probe a host gently enough not to
trip a rate-based block.

### Writing a check

```yaml
id: CVE-2024-6387
info:
  name: "OpenSSH regreSSHion RCE"
  severity: critical
  classification:
    cve-id: CVE-2024-6387
    cwe-id: CWE-362
    cvss-score: 8.1
  remediation: "Upgrade to OpenSSH >= 9.8p1."
service:
  product: OpenSSH
  cpe: "cpe:/a:openbsd:openssh"
  version:
    gte: "8.5"
    lt: "9.8"
```

## Architecture

```
cmd/groma/              CLI (Cobra)
internal/
  core/                 Finding, Severity, Target
  discovery/            TCP-connect scanner, active service prober, banner fingerprinting
  detection/            legacy protocol checks (Telnet, FTP anon)
  checks/               YAML CVE check engine + observation bridges
  creds/                default-credential checkers (wire + HTTP)
  nvd/                  NVD API client with CPE 2.2→2.3 conversion + caching
  audit/                SSH credentialed package audit
  compliance/           .audit CIS/DISA-STIG parser + evaluator
  haruspex/             finding triage client
  reporting/            text / JSON / SARIF output
  sysnet/               ulimit-aware concurrency
checks/examples/        example CVE YAML checks
```

## License

Apache-2.0
