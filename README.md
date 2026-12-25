# groma

Network vulnerability scanner. Discovers open ports, fingerprints services, checks for default credentials, and matches versions against CVEs. The network-lane counterpart to [vigil](https://github.com/TyrusRC/vigil) (web/DAST) — vigil targets Acunetix's job, groma targets Nessus/OpenVAS.

## Features

- **Targets** — hosts, URLs (reduced to their hostname), CIDR blocks, and IP ranges. Hosts scan in parallel under one global connection budget.
- **Full range by default** — all 65535 TCP ports, not a top-N sample.
- **Native engines** — groma's own scanners, no external binary: a raw-socket half-open SYN scanner when it has root or `CAP_NET_RAW` (Linux, IPv4), the TCP-connect scanner otherwise (no privileges needed). In SYN mode replies are validated with a per-scan sequence cookie, silent ports are re-probed, and every SYN-open port is confirmed and banner-grabbed with a real handshake. Without privileges it warns once and uses connect; IPv6 targets use connect while IPv4 hosts in the same scan keep SYN.
- **Accurate, not sprayed** — every open port is confirmed with a real handshake; the connect timeout adapts to the target's measured RTT, so slow hosts aren't missed and fast ones aren't slowed; a full-range sweep dials every port once (common ports first), then re-dials only the timed-out ones within the remaining time budget, so a firewall that drops unused ports neither stalls the scan nor hides open ports behind a lost SYN; duplicates are collapsed. A scan that can't finish in its budget, a hostname that doesn't resolve, or a host that never answers on any port is flagged **incomplete** with a warning rather than reported as a clean host.
- **Gentle when it needs to be** — adaptive pacing backs off when timeouts or RSTs spike, and `--safe` limits the scan to banner reads, HTTP GETs and TLS handshakes for production systems.
- **OS detection** — best-effort guess from the SYN-ACK TCP/IP stack (TTL, window, option order), banners and Windows/Linux port hints, reported as an informational `os-detected` finding with an honest confidence (TTL alone is low). A load balancer or NAT can make it describe the wrong device. `GROMA_SERVICES_FILE` adds operator-defined banner rules (validated; an invalid file stops the scan).
- **Service fingerprinting** — active NULL → port-guided (Redis, memcached, PostgreSQL, RDP) → HTTP → TLS probing with nmap-style banner matching, including binary MySQL/MariaDB greetings. SQL Server, LDAP, Cassandra, MQTT, AJP, Java RMI, Kafka and PPTP are asked on their well-known ports only. Admin interfaces that name themselves only in the page title are identified without a version. A TLS mail port (SMTPS/IMAPS/POP3S) is identified by its greeting, not mislabelled `https`; one identified port never stops its neighbours from being probed. Each open port's `service` is recorded on its `open_port` finding; for web ports the evidence also carries the sanitized `Server` header, page `<title>` and redirect host (never a path or query). A web server with no `Server` header is still `http`/`https`; a TLS port that refuses a handshake without SNI, answers cleartext with "speak HTTPS", or speaks only HTTP/2 (ALPN `h2`) is still identified as TLS/https.
- **Application versions** — on ports identified as HTTP(S), a bounded app probe (at most 4 GETs per port, unauthenticated, same-origin only, 256 KiB per response) reads versions from documented public endpoints so version-range CVE checks can fire: Jenkins (`X-Jenkins`), Elasticsearch (`/`), Kibana (`/api/status`), Grafana (`/api/health`), Gitea, Prometheus, Consul, Vault, etcd, Kubernetes, Docker, SonarQube, Argo CD, Tomcat's default pages, OpenSearch, Solr, Loki, Alertmanager, NATS, Traefik, Jupyter, Neo4j, Couchbase, Flink, Kafka Connect, Portainer, Rancher, Hadoop YARN, Weaviate and Ollama. Signatures live in `internal/discovery/data/apps.yaml` and only run when the port, product, headers or root page point at the application.
- **Transport security** — TLS ports and services that upgrade in cleartext (SMTP, IMAP, POP3, FTP via STARTTLS / `AUTH TLS`; no credential, sender or recipient is sent; skipped under `--safe`) get certificate, protocol and cipher checks; SSH servers get key-exchange, host-key, cipher and MAC checks; RDP gets a negotiation-only check for whether Network Level Authentication is required (skipped under `--safe`).
- **SMB** — an unauthenticated SMB2/SMB1 negotiate on 445 reports the dialect, `smb-signing-not-required` and `smb1-enabled`.
- **UDP** — protocol-specific probes for DNS, NTP, SNMP, TFTP, NetBIOS, IPMI/RMCP, OpenVPN, SSDP, SIP, mDNS and memcached ; a port is reported only on a valid, protocol-correct reply (an echo of the probe is rejected), never a blind UDP sweep.
- **Anonymous access** — asks rpcbind/NFS, DNS, MQTT, NTP, rsync and etcd what they give a client with no credentials; skipped under `--safe` (see [Anonymous-access checks](#anonymous-access-checks)).
- **CVE matching** — built-in YAML checks plus live NVD lookup with CPE matching and on-disk caching. Fewer false positives: a CVE is never emitted without a concrete version, duplicates across sources are collapsed, and version-based matches on distro-packaged hosts are flagged *unproven* (distros backport fixes). A credentialed audit (`--auth`) reads the exact installed versions, but does not settle those matches either (see [Credentialed audits](#credentialed-audits---auth)).
- **Default credentials** — wire protocols and common HTTP services, vendor defaults only ([SecLists](https://github.com/danielmiessler/SecLists)). Each check first tries a random credential as a negative control and reports nothing if the service accepts it (catch-all web apps, honeypots, accept-anything servers); HTTP checks do not follow redirects. A service that answers with no credential at all is reported as its own finding (`redis-no-auth`, `mongodb-no-auth`, `memcached-no-auth`, `elasticsearch-no-auth`; critical, CWE-306): for Redis that is an unauthenticated `PING` answered `+PONG` (or `INFO` answered), and the evidence is the `redis_version` line only. Only `PING`, `INFO server` and `AUTH` are ever sent to Redis.
- **Network devices (SNMP)** — when the default-credential check finds an SNMP community, or you supply communities in `GROMA_SNMP_COMMUNITY` (comma-separated, at most 3; also tried on udp/161 when discovery saw no agent), one read-only SNMPv2c GetRequest (plus one retry) reads `sysDescr`, `sysObjectID`, `sysName` and `sysUpTime` — no SET, no walk. Signatures in `internal/devices/data/signatures.yaml` identify Cisco IOS / IOS XE / NX-OS, Junos, MikroTik, HPE ProCurve, APC, Windows, Linux and ~30 vendors by enterprise OID; the result is an informational `snmp-device-identified` finding (community masked to first character and length), and a version-bearing CPE identity feeds the check engine and NVD. Cisco train-notation versions (`15.2(4)M`) are matched by bundled checks only; NVD is skipped for them.
- **Credentialed audit** — SSH in and match installed `dpkg`/`rpm` versions through the same CVE engine.
- **Windows credentialed audit** — WinRM (NTLM; HTTPS by default, or NTLM-sealed HTTP) inventories the OS build and installed products and matches them through the same check engine. It runs on hosts an `--auth` profile with a `winrm` section matches, when the transport's port (5986 or 5985) is open. Verified against fixed-script parsing and an unreachable endpoint; not yet exercised against a live Windows host.
- **Host inventory** — `groma inventory` logs in to approved Linux hosts with an SSH key and writes their package lists as JSON, for a system that matches vendor advisories (see [Host inventory](#host-inventory-groma-inventory)).
- **Compliance** — Tenable `.audit` CIS/DISA-STIG policies over SSH.
- **Triage** — optional, **off by default**: `GROMA_HARUSPEX=1` (or `GROMA_HARUSPEX_URL`, or the hidden `--haruspex`) sends findings to a [Haruspex](https://github.com/TyrusRC/haruspex) decision server for confidence scoring, fail-open. Nothing is sent to it unless you opt in.
- **Exploit intelligence** — CVE findings are enriched with the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog (known exploited in the wild, with CISA's due date) and [FIRST EPSS](https://www.first.org/epss/) (probability of exploitation in the next 30 days). Reports rank KEV first, then severity, then EPSS. Severity is never changed: a KEV finding rated below high gets a remediation note instead. On by default; data is cached for 24h under `~/.cache/groma/intel`, fetched over HTTPS only, and fail-open — an outage prints a warning and never drops a finding or marks the scan incomplete. `--offline` uses only the cache (any age).
- **Output** — text (grouped by host, worst-first, color in a terminal; control characters in scanned-host data are stripped), JSON, SARIF 2.1.0, CSV (formula-injection safe) and a self-contained HTML page. A CycloneDX 1.5 JSON SBOM (`--format cyclonedx`, or an `-o` ending in `.cdx.json`, `.cdx` or `.sbom.json`) lists the packages and products a credentialed audit (`--auth`, SSH or WinRM) inventoried on each host, with a purl per package, and the scan's CVE findings on those hosts as `vulnerabilities` (affected component, CVSS, KEV/EPSS properties, `in_triage` for version-unconfirmed matches, `exploitable` for KEV). Without `--auth` no host is audited, so the SBOM has no components and groma says so on stderr.
- **Resume** — multi-host scans checkpoint each finished host automatically; re-running the same command continues where it stopped (see [How groma decides](#how-groma-decides)). Hosts whose sweep was incomplete are re-scanned, a checkpoint made with different scan options is never reused, and a torn last line from a crash is tolerated.
- **Diff** — `groma diff old.json new.json` lists what is new, resolved, or changed in severity between two scans, and findings newly listed in CISA KEV (when both reports were KEV-checked); `--fail-on-new <sev>` gates CI on regressions only, counting newly-KEV findings as new.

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

Building needs Go 1.26 or newer (the CVSS and crypto dependencies require it). Re-run the `go install` line (or rebuild) to pick up fixes; an older binary may still use the removed naabu path. `groma update` tells you when a newer release is out (see [Updating](#updating)).

No external scanner is needed.

## Usage

Give it a target. Everything else is decided from context: port and
service discovery, the bundled CVE checks, the live NVD lookup, exploit
intelligence, default-credential checks and UDP service probing all run
automatically, and the scan type, pacing and strategy are planned per run.

```sh
groma scan 10.0.0.5                                      # one host, every TCP port
groma scan 10.0.0.0/24                                   # a subnet (resumes automatically)
groma scan --fail-on high,kev -o results.sarif 10.0.0.5  # CI gate with SARIF output
groma scan --auth groma-auth.yaml 10.0.0.0/24            # credentialed audit
groma scan --safe 10.0.0.0/24                            # production-friendly scan
groma plan 10.0.0.0/24                                   # dry run: what would the scan do?
```

Targets can be hosts, URLs (scanned as their hostname), CIDR blocks and
ranges (`10.0.0.1-50`, `10.0.0.1-10.0.0.50`), several per command.

### Flags

These are all the flags `groma scan --help` shows:

| Flag | What it does |
|---|---|
| `--ports <spec>` | Ports to scan, nmap format (`80,443`, `1-1000`). Default: every TCP port, 1-65535. |
| `--exclude <targets>` | Hosts, CIDRs or ranges never to contact, comma-separated and repeatable. A host name excludes its addresses too, and a target name that resolves to an excluded address is left out. An entry that cannot be parsed or resolved stops the scan. |
| `--rate <n>` | At most `n` new connections per second over the whole scan, credentialed audits included (a WinRM audit over plain HTTP counts as one). Default: adaptive. |
| `--safe` | Production-friendly scanning (see [Safe mode](#safe-mode)). |
| `--auth <file>` | Credential profile file: which credentials may go to which hosts (see [Credentialed audits](#credentialed-audits---auth)). |
| `--compliance <file>` | Tenable `.audit` CIS/DISA-STIG policy, run over SSH on hosts with an SSH profile. |
| `--fail-on <expr>` | Exit code 2 when a finding matches (see [CI gating](#ci-gating---fail-on)). |
| `--offline` | No update or lookup network calls: no NVD, KEV/EPSS from cache only, no automatic check update. Webhooks still run. |
| `--webhook <url>` | POST a JSON summary of the scan (repeatable; see [History, diffs and alerts](#history-diffs-and-alerts)). |
| `--fresh` | Discard this scan's automatic resume checkpoint and start over. |
| `-o, --output <file>` | Write the report to a file; the format follows the extension. |
| `-v, --verbose` | Print every decision and its reason. |

`groma plan <targets> [flags]` takes the same flags and prints what the scan
would do, without sending anything to the targets.

### How groma decides

Before the first probe groma plans the run from its context and prints one
line, e.g. `groma: 1024 hosts → staged scan (triage 25 ports, then full range
on live hosts), SYN, adaptive rate`; `-v` (or `groma plan`) adds the reason
behind every choice. The rules:

- **Scan type.** SYN (half-open, IPv4) when raw sockets are available (root
  or `CAP_NET_RAW`), otherwise the TCP-connect scanner. IPv6 targets always
  use connect. Every open port is confirmed with a real handshake.
- **Strategy.** Up to 256 hosts are scanned directly over the full port
  range. Above that the scan is staged: every host is triaged on 25
  high-yield ports, and hosts that answer anything (open or RST) get the full
  1-65535 range. Hosts silent on the triage set get a short retry on the
  well-known ports plus a UDP check; any answer promotes them to the full
  range. Hosts that stay silent are counted in the closing summary and the
  scan is flagged incomplete, never dropped without a trace.
- **Pacing.** Adaptive: the rate starts from the measured round-trip time and
  connection budget, climbs while no loss is seen and halves when timeouts or
  RSTs spike or local resources run short. Each host is paced on its own
  share. The dial timeout follows the measured RTT: 4x RTT plus a margin, at
  least 1 s, and at least 3.5 s on a path slower than 100 ms so the kernel's
  SYN retransmits fit inside it (6 s cap; 3 s when the RTT is unknown). The
  same limiter and connection budget cover everything after the sweep too:
  service probes, TLS/SSH/SMB inspection and default-credential checks (TCP
  and SNMP).
- **Known-open ports that stop answering.** Some targets rate-limit or
  tarpit a source after the sweep's burst. A connection to a port the sweep
  found open that times out, is refused or is reset is retried twice (after
  ~2 s and ~6 s, with jitter) and counted as loss by the rate controller;
  after a sweep that saw timeouts, phase 2 waits 3 s before reconnecting. When
  two known-open ports fail every attempt the host is recorded as gone dark,
  and later checks on it are tried once.
- **Silent ports.** Every port whose dial timed out is re-probed after the
  sweep, well-known ports first, so an open port is missed only if its SYN is
  lost twice. Up to 2000 timed-out ports the second pass is gentle (twice the
  timeout, a quarter of the concurrency); beyond that, as on a host that drops
  most probes, it reuses the sweep's own timeout and concurrency. `-v` reports
  ports a re-probe found. If the time budget ends first, groma prints a
  `note:`. Ports still silent, or never probed, are a `port-sweep` coverage
  gap. The exception is a host that drops most probes as steady policy: its
  silent ports are simply filtered. That needs evidence: every silent port was
  probed at least twice, no port answered only on a re-probe, and ports known
  to answer were re-dialed and kept answering (one lost re-dial is tolerated,
  two in a row are not). A throttled host, or one that never answered at all,
  is a gap. So is a full 1-65535 sweep of a host that drops everything when the
  budget ends before every silent port is re-probed, which is common: a port
  probed once is unknown, not closed. Scan fewer ports with `--ports` or raise
  `--timeout` to settle it. A target that drops packets at random, or only on
  some ports, can still hide a port: 100% cannot be promised on a lossy path.
- **Re-dials of answering ports.** On a host that drops most probes, up to 4
  open ports (refused ones when none is open) are re-dialed in turn during each
  re-probe pass: at its start, after 15 s, then at doubling intervals, and at
  its end. Each is a plain connect and close, also under `--safe`, so an SSH
  server may log a few connections without a login. A strict fail2ban rule
  that counts those can still trip.
- **Hosts skipped by `--ping`.** Each one is a `host-discovery` coverage gap:
  it was not scanned.
- **Coverage gaps.** Any check that could not complete (a credential check
  whose connection failed, a port no service probe could reach, a TLS/SSH/SMB
  inspection that never connected or was cut off, a host that went dark, ports the sweep
  could not settle, an NVD lookup that failed) is printed as
  `groma: coverage: <host>: default-credentials ssh/4445 FAILED after 3
  attempts (timeout)`, listed in the text report and the JSON report's
  `coverage_gaps` array (`host`, `port`, `module`, `reason`, ...), reported as
  an informational `coverage-gap` finding per port, and marks the scan
  incomplete, so `--fail-on` fails closed. Modules switched off on purpose
  (`--safe`, `--check-default-creds=false`, ...) are not gaps.
- **Firewall rejects.** A port answered with an ICMP unreachable is reported
  as filtered (and counted as `rejected`) when the host itself keeps answering
  on another port and a sample of the ports is still rejected on a second
  look. When nothing else answers, the same error can be a routing
  or ARP failure, so the port stays unknown and the scan is incomplete.
- **Printer ports.** Nothing is ever sent to TCP 9100-9107: a JetDirect
  printer prints whatever arrives. They are reported open and "not probed".
  node_exporter also defaults to 9100, so it is not identified there.
- **Interrupting.** Ctrl-C or SIGTERM stops the scan and writes a report of
  what was found so far, marked incomplete with an `interrupted` gap for every
  unfinished host; the exit code is not 0. A second signal quits at once.
- **Time budget.** Per host, scaled with the sweep size and the open ports
  found, capped at 5 minutes (15 minutes for a full 1-65535 sweep, which runs
  two passes). A host that runs out of budget is reported
  incomplete, never "clean".
- **Output.** The report format follows the `-o` extension (`.json`,
  `.sarif` or `.sarif.json`, `.csv`, `.html`, `.cdx.json`, `.cdx` or
  `.sbom.json` for a CycloneDX SBOM; anything else and stdout are text). Colour and the live progress line appear only on an interactive
  terminal, never under CI (`CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, ...) or with
  `NO_COLOR` set. A report file is replaced only once the new one is
  complete. The JSON format is described in
  [docs/report-schema.md](docs/report-schema.md).
- **Resume.** Every scan of more than one host records each finished host in
  a checkpoint under `$XDG_DATA_HOME/groma/checkpoints` (default
  `~/.local/share/groma/checkpoints`; directory 0700, files 0600), named by
  a hash of the sorted target list and the scan options. Re-running the same
  command after an interruption prints `resuming: N of M hosts already done`
  and scans only the rest. A scan that finishes every host deletes its
  checkpoint; after an incomplete scan it is kept, so the same command retries
  just the unfinished hosts. Checkpoints untouched for 14 days are ignored and
  pruned; `--fresh` deletes the current one. Changing any option that affects
  results (ports, scan type, safe mode, the check set or policy content, the
  auth file content or profile settings, ...) starts a new checkpoint.
- **Credentials.** Audits run per host, automatically, when a credential
  profile matches the host and the matching port is open (see below).
- **Updates.** The check bundle is refreshed before a scan when the last
  update is older than 24h (`GROMA_AUTO_UPDATE_INTERVAL`), fail-open and
  bounded to 15s; `--offline` skips it.
- **History and alerts.** Every scan is saved to the local history, and
  webhooks fire on new high/critical or newly-KEV findings (see below).

### CI gating (`--fail-on`)

`--fail-on` takes comma-separated tokens; the scan exits 2 when any finding
matches any of them:

| Token | Matches |
|---|---|
| `low`, `medium`, `high`, `critical` | a finding at or above that severity |
| `kev` | a finding listed in the CISA Known Exploited Vulnerabilities catalog |
| `epss>=0.5` (or `epss>0.5`) | a finding whose EPSS exploit probability is at or above the value (0-1) |
| `unproven` | also count version-based findings that are not confirmed (by default they are excluded: a distro may have backported the fix; a note on stderr says how many were left out) |

Example: `--fail-on high,kev`. A bad expression is rejected before the scan
starts. The gate fails closed (exit 1) when its verdict cannot be trusted:
the scan was incomplete, or a `kev`/`epss` token was used and the KEV/EPSS
data could not be obtained (no network and no cache). A bare severity
(`--fail-on high`) behaves exactly as before.

Text output marks KEV findings with `KEV` and shows `EPSS 0.94 (p99)`; CSV
appends `kev`, `kev_due_date`, `epss`, `epss_percentile` columns; JSON
carries `kev`, `kev_due_date`, `epss`, `epss_percentile`, `exploit_refs`;
SARIF results carry them as properties with `rank` = EPSS × 100.

CVSS scores are parsed and recomputed from their vectors (v2.0, v3.0, v3.1
and v4.0; [go-cvss](https://github.com/pandatix/go-cvss), MIT). For an NVD
match the headline score is the newest version NVD publishes (4.0 > 3.1 >
3.0 > 2.0, NVD's own "Primary" entry first within a version); the other
versions travel along. If NVD's listed score disagrees with its vector, the
computed score is used and `-v` says so. Severity follows each version's own
rating bands (v2.0 has no Critical). Text shows
`CVSS 4.0 9.3 / 3.1 9.8`; JSON adds `cvss_version`, `cvss_alt`; CSV appends
`cvss_version`; SARIF adds `cvss-version`, `cvss-vector`; CycloneDX rates
every version with its own method.

### Safe mode

`--safe` is the one switch for scanning production systems. It skips:

- default-credential checks (no login attempts of any kind);
- SNMP community guessing and the other UDP probes (DNS, NTP, SNMP, ...);
- active YAML `probe:` checks;
- client-first service probes that send a protocol hello (Redis `INFO`,
  PostgreSQL SSLRequest, RDP X.224, MongoDB, AMQP, ZooKeeper, memcached, SQL
  Server, LDAP, Cassandra, MQTT, AJP, Java RMI, Kafka, PPTP);
- the SMB negotiate on 445 and the FTP anonymous-login check;
- the [anonymous-access checks](#anonymous-access-checks) (rpcbind/NFS, DNS
  zone transfer and recursion, MQTT, NTP mode 6, rsync, etcd);
- STARTTLS / `AUTH TLS` upgrades on SMTP, IMAP, POP3 and FTP (they send
  protocol commands), so those certificates are not inspected;
- the UDP liveness check of staged scans;
- every probe on the industrial-control ports 102 (S7), 502 (Modbus), 20000
  (DNP3) and 44818 (EtherNet/IP); they are reported open and "not probed".

What still runs: the TCP sweep and passive banner read, HTTP GETs (service
identification and the web-app version probe), TLS handshakes (TLS
inspection), the SSH identification and `KEXINIT` read every SSH client
performs (algorithm inspection, no login), SNMP communities you supply in
`GROMA_SNMP_COMMUNITY`, and credentialed audits configured with `--auth`
(they are authorised reads). The scan prints one line listing what it
skipped, and `--safe` is part of the resume signature.

### Anonymous-access checks

Without `--safe`, groma asks these services what they give a client with no
credentials. Nothing is written, subscribed, transferred or guessed. A
refusal is a clean result; silence, a temporary refusal (SERVFAIL, "server
unavailable", a connection limit) or a reply that does not parse is a
coverage gap.

| Service | Request | Finding |
|---|---|---|
| rpcbind (111/tcp) | portmapper `DUMP`, then `EXPORT` on the mount daemon's TCP port | registrations, export list, exports open to any client |
| DNS | a recursive query for `example.com` (the server may forward it); `AXFR` of zones derived from the target's name and its own PTR record, plus `GROMA_DNS_ZONES` (comma-separated); only the first transfer message is read | open recursion, zone transfer |
| MQTT (1883, 8883) | `CONNECT` without credentials, then `DISCONNECT` | anonymous clients accepted |
| NTP (123/udp) | mode 6 `readvar` of association 0 | control queries answered; the ntpd version feeds CVE matching |
| rsync (873) | module list, then each of the first 10 modules by name, disconnecting at the server's verdict | listed modules, modules with no password |
| etcd (2379) | a count-only range over the v3 gateway (returns no key or value) | reads without authentication |

A zone transfer is only tried for a zone name groma can derive or was given,
so a clean result does not cover other zones. rsync and MQTT servers log
these connections.

These checks and the newer service probes are tested against loopback test
servers only; they have not been tried against real services.

### Credentialed audits (`--auth`)

A credentialed audit logs in and matches the real installed package
versions (SSH: `dpkg`/`rpm`/`apk`/`pacman`; WinRM: the Windows uninstall
registry) through the same check engine and its built-in checks. It does not
confirm or clear the version-based *unproven* findings of the network scan:
the Debian and Ubuntu tracker lookup skips package inventories, so a match on
a distribution package against an upstream version range stays *unproven*.
Credentials are bound to hosts by a profile file:

```yaml
# groma-auth.yaml  (chmod 600: groma refuses a file group or others can read)
version: 1
profiles:
  - name: linux-servers
    scope: ["10.0.0.0/24", "*.prod.example.com"]
    ssh:
      user: auditor
      key_file: ~/.ssh/groma_audit             # a path, not the key
      key_passphrase_env: GROMA_AUDIT_KEY_PASS # the NAME of an env var
      # port: 22                     default; if 22 is closed, a port identified as SSH is used
      # known_hosts: ~/.ssh/known_hosts   default; unknown host keys are refused
      # insecure_host_key: false
  - name: windows
    scope: ["10.0.5.0/24"]
    winrm:
      user: 'CORP\auditor'
      password_env: GROMA_AUDIT_WINRM_PASS
      # transport: https             default (5986, certificate verified); or http-sealed (5985, NTLM-sealed)
      # port: 5986
      # insecure_tls: false
```

```sh
export GROMA_AUDIT_KEY_PASS=...  GROMA_AUDIT_WINRM_PASS=...
groma scan --auth groma-auth.yaml 10.0.0.0/22
```

Rules, enforced when the file is loaded, before anything is sent:

- Secrets are never written in the file: a `password:`/`passphrase:` key is
  an error. Use `*_env` (the name of an environment variable, which must be
  set) or a `key_file` path. Error messages never quote a value from the file.
- The file must be mode 0600 or stricter on Unix (a warning on Windows).
  Strict YAML: one document, `version: 1`, unknown keys rejected.
- Profiles are tried in order; the first whose scope contains the host wins.
  A host no profile matches gets no credentials at all.
- An IP target only matches CIDR/IP scope entries; a hostname target only
  matches hostname globs (`*` matches within one label: `*.example.com`
  matches `a.example.com`, not `a.b.example.com`). Names are never resolved to
  decide whether credentials may be sent.
- SSH password authentication with `insecure_host_key: true` is refused.
- The SSH audit runs on a matching host when the profile's port is open (or,
  with the port left at its default, a port identified as SSH); the WinRM
  audit when the transport's port is open. `--compliance` runs on hosts with
  an SSH profile. One closing line counts audited, failed and skipped hosts.

Without `--auth`, `GROMA_SSH_*` / `GROMA_WINRM_*` credentials in the
environment are used only when the scan has exactly one target host; for a
multi-host scan groma ignores them and says so.

### Host inventory (`groma inventory`)

```sh
groma inventory --hosts-file hosts.txt --key-file audit_key \
  --known-hosts known_hosts --user limes-audit -o inventory.json
```

It logs in to each listed Linux host over SSH (port 22), runs one fixed read-only
script and writes the OS release, running kernel, reboot flag and every
installed `dpkg`, `rpm` or `apk` package. No port scan, no CVE matching. The
format is described in [docs/inventory-format.md](docs/inventory-format.md).
It is tested against a loopback SSH server and recorded script output; it has
not been tried against real hosts.

- `--hosts-file` holds one exact IP address per line (`#` starts a comment, at
  most 1024 hosts). Names, ranges and ports are errors.
- `--key-file` must be mode 0600 or stricter and have no passphrase. No
  password, ssh-agent or environment variable is used.
- `--known-hosts` must pin each host's own key. An unknown, changed or revoked
  key is refused before authentication, and no switch turns that off. Host CAs
  (`@cert-authority`) are not supported. A file with any line that cannot be
  parsed is rejected.
- Pin each host in `known_hosts` by IP address, as listed in the hosts file, not
  by name. An entry without a port means port 22.
- Hosts are visited one at a time, with one login attempt each. After 3 hosts in
  a row refuse the key, the rest are skipped.
- The script gets 60 seconds and 8 MiB of output. Anything cut off, failed or
  malformed is reported as `incomplete`, never as a clean host.
- The exit code is 0 when the report was written, even if hosts failed: read
  each host's `status`. The output file is set to mode 0600, also when it
  already exists.
- One report holds at most 1,000,000 packages. A host that would pass that is
  `incomplete` and its packages are dropped.

The account needs no root and no sudo. The script runs under the account's login
shell, so that shell must be a POSIX shell (not csh or fish) unless the script
is the key's forced command. To let the key do nothing else, install
the script ([inventory/groma-inventory.sh](inventory/groma-inventory.sh), or
`groma inventory --print-script`) on the host, root-owned and mode 0755, and
force it in `authorized_keys`:

```
from="<worker ip>",restrict,command="/usr/local/libexec/groma-inventory" ssh-ed25519 AAAA...
```

### Environment variables

| Variable | Purpose |
|---|---|
| `GROMA_SSH_USER`, `GROMA_SSH_KEY`, `GROMA_SSH_PASSWORD`, `GROMA_SSH_KEY_PASSPHRASE` | SSH credentials for a single-target scan (or the legacy `--ssh-audit`); an ssh-agent (`SSH_AUTH_SOCK`) is also offered |
| `GROMA_WINRM_USER`, `GROMA_WINRM_PASSWORD` | WinRM credentials for a single-target scan (or the legacy `--winrm-audit`) |
| `GROMA_SNMP_COMMUNITY` | up to 3 SNMP communities (comma-separated) for read-only device identification |
| `GROMA_DNS_ZONES` | zones (comma-separated) to request a transfer of, see [anonymous-access checks](#anonymous-access-checks) |
| `NVD_API_KEY` | NVD API key for higher rate limits (never a flag) |
| `GROMA_WEBHOOK_URL`, `GROMA_WEBHOOK_SECRET` | a webhook URL; the HMAC-SHA256 signing secret |
| `GROMA_NO_HISTORY=1` | do not save scans to the local history |
| `GROMA_NO_APP_PROBE=1` | skip the web-app version probe |
| `GROMA_AUTO_UPDATE=0`, `GROMA_AUTO_UPDATE_INTERVAL` | turn off / tune the automatic check-bundle refresh |
| `GROMA_HARUSPEX=1`, `GROMA_HARUSPEX_URL` | opt in to Haruspex triage |
| `GROMA_SERVICES_FILE` | extra operator banner rules |
| `XDG_DATA_HOME` | base of the history, checks and checkpoint directories |
| `NO_COLOR`, `CI` | no colour; CI also turns off the progress line |

### Legacy flags

Every flag groma had before is still accepted, hidden from `--help`, with
unchanged behaviour, so existing scripts keep working: `--fast`, `--checks`,
`--format` (overrides the `-o` extension), `--fail-on-kev`,
`--fail-on-epss <v>`, `--fail-on-unproven` (the same as the `kev`, `epss>=v`
and `unproven` tokens, evaluated by the same gate), `--timeout`,
`--concurrency`, `--host-concurrency`, `--scan-type`, `--ping`,
`--udp`, `--target-file`, `--resume <file>` (an explicit checkpoint; takes
precedence over the automatic one), `--no-app-probe`, `--no-history`,
`--history-keep`, `--allow-incomplete-baseline`, `--notify-on`,
`--webhook-format`, `--webhook-insecure`, `--haruspex`, `--haruspex-url`,
`--no-triage`, `--check-default-creds`, `--tls-check`, `--ssh-algos`,
`--nvd`, `--nvd-cache`, `--intel`, `--intel-offline`, `--intel-cache`,
`--auto-update`, and the pre-`--auth` credential flags `--ssh-audit`,
`--ssh-port`, `--ssh-known-hosts`, `--ssh-insecure-host-key`,
`--winrm-audit`, `--winrm-http`, `--winrm-insecure`, `--winrm-port` and
`--cred-scope`. The credential flags keep their old semantics (credentials
from `GROMA_SSH_*`/`GROMA_WINRM_*`, offered to every target or to
`--cred-scope`, with the same warnings and refusals); they cannot be combined
with `--auth`. `--nvd-api-key` is an error: use `NVD_API_KEY`.

### History, diffs and alerts

Every completed scan is saved to `$XDG_DATA_HOME/groma/history` (default
`~/.local/share/groma/history`; directory 0700, files 0600) as an append-only
JSON-lines file per target set, keeping the newest 50 per target set
Opt out with `GROMA_NO_HISTORY=1`.
A failure to save only warns; it never fails the scan. Scans that did not
complete are saved and flagged `INCOMPLETE`, and are never used as a diff
baseline.

```sh
groma history list                      # saved scans (id, time, target key, counts)
groma history show <id>                 # one scan; an id prefix is enough
groma history diff                      # latest vs the previous complete scan of the same targets
groma history diff <idA> <idB> --fail-on-new high   # exit 2 on a new high/critical or newly-KEV finding
groma history trend [--format json]     # per scan: counts by severity, new/resolved, KEV
groma history prune --keep 20           # trim every target set
```

Webhooks (`--webhook <url>`, repeatable, or `GROMA_WEBHOOK_URL`) post a compact
JSON summary: counts by severity, new/resolved against the previous scan, the
top 10 findings by priority (KEV first), the scan id and an `incomplete` flag.
Webhooks post only when a new high/critical or a newly-KEV finding appeared
(the hidden `--notify-on new|always` and `--webhook-format slack` change
that). With no earlier scan (first run, or history off) every finding counts
as new. A webhook failure only warns and never changes the exit code.

Webhook safety: HTTPS is required (plain `http://` only to loopback). Addresses are checked after DNS resolution and on every
redirect: link-local/cloud-metadata (169.254.0.0/16, fe80::/10), ULA
(fc00::/7) and multicast are refused, loopback only when the URL itself names
a loopback host. Redirects to another host are refused; the timeout is 10s and
the response body is capped. Set `GROMA_WEBHOOK_SECRET` (never a flag) to sign
the body: the `X-Groma-Signature: sha256=<hex>` header is an HMAC-SHA256 of the
raw request body. Webhook URLs often embed a secret, so only scheme and host
appear in warnings.

#### Scheduled scans

groma has no daemon; use cron or a systemd timer. The automatic checkpoint
lets an interrupted run continue per host, history supplies the baseline,
and the webhook alerts on what changed:

```sh
# /etc/groma/env (chmod 600): GROMA_WEBHOOK_URL=https://hooks.example.com/...
#                             GROMA_WEBHOOK_SECRET=...
# cron: every night at 02:30
30 2 * * *  . /etc/groma/env; groma scan 10.0.0.0/22 192.168.10.0/24 -o /var/lib/groma/latest.json
```

```ini
# /etc/systemd/system/groma-scan.service
[Service]
Type=oneshot
EnvironmentFile=/etc/groma/env
ExecStart=/usr/local/bin/groma scan 10.0.0.0/22 192.168.10.0/24 -o /var/lib/groma/latest.json
# /etc/systemd/system/groma-scan.timer
[Timer]
OnCalendar=*-*-* 02:30:00
Persistent=true
[Install]
WantedBy=timers.target
```

A finished run deletes its checkpoint, so the next night scans every host
again; run `groma history prune` occasionally to bound disk use.

By default the scan sends at most 4 extra GET requests per web port to read
an application's version from its documented public endpoint (for example
Grafana's `/api/health`). Set `GROMA_NO_APP_PROBE=1` to skip it; apps whose
Server header names no product then go unidentified.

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

## Checks

### Check sources and precedence

A scan's check set is built from three layers; a check in a later layer
replaces an earlier one with the same `id`:

1. the checks bundled into the binary (`checks/examples/`);
2. the installed bundle in `$XDG_DATA_HOME/groma/checks` (default
   `~/.local/share/groma/checks`), written by `groma update` /
   `groma update-checks` and refreshed automatically by scans;
3. an explicit `--checks <dir>`.

Every file in every layer goes through the strict loader (unknown keys,
non-version bounds, empty ranges and duplicate IDs are errors). With `-v`
the scan logs the set's size, the installed bundle version and a content
hash; the same hash is part of the resume signature, so a changed check set re-scans hosts.

### Package-only checks

Some flaws live in a client or library (an `ssh-agent`, `scp` or `mysqldump`
client, a connector library) that a server banner says nothing about. Such a
check sets `service.source: package`, so it matches only a credentialed
package inventory (`--auth`) and never a remote banner. The loader also
rejects a check whose `cvss-score` disagrees with its `cvss-metrics` vector.

The live NVD path applies the same rule from the CVE text: for a remote
banner or probe, a CVE whose description names only a client program or a
local tool (`ssh in OpenSSH`, `ssh-agent`, `scp`, the `MySQL Client
product`, `pg_dump`, ...) and no server component (`sshd`, `SSH server`,
`MySQL Server product`, ...) is suppressed (`-v` prints the count and IDs);
it is kept for a credentialed package inventory. The keyword table is
`internal/nvd/components.yaml`. A CVE marked `** DISPUTED **` is kept but
capped at low and labelled disputed.

### Version ranges

Prefer OSV-style `affected` ranges, one per maintained branch, over the
legacy `version` block. `fixed` is exclusive, `last_affected` inclusive, and
an omitted `introduced` means "from the beginning":

```yaml
service:
  product: redis
  cpe: "cpe:/a:redis:redis"
  affected:
    - fixed: "6.2.20"
    - introduced: "7.0.0"
      fixed: "7.2.11"
```

Version-only matches are evidence, not proof. For server software that Linux
distributions package (OpenSSH, Apache, nginx, Exim, MySQL, PHP, ...) they are
reported as *unproven*, because a backported fix does not change the version.
That includes banners that name no distribution: RHEL's sshd says only
`OpenSSH_8.7`. A Windows build (`Apache/2.4.49 (Win64)`) and applications
shipped by their vendor (Grafana, Jenkins, ...) stay *confirmed*. Many CVEs
also need a non-default configuration, which the check's description should
say.

Terrapin (CVE-2023-48795) is settled by the server's own `KEXINIT`: dropped
when it offers strict key exchange or no attackable cipher mode, *confirmed*
otherwise. If the `KEXINIT` could not be read it stays *unproven*.

Valkey, Dragonfly, KeyDB and Garnet answer as Redis 7.2.x for compatibility;
they are reported under their own name and not matched against Redis CVEs.

When a banner names the exact Debian package — OpenSSH's
`Debian-5+deb11u7` is package `openssh` `1:8.4p1-5+deb11u7` for bullseye
(Raspbian likewise) — the match is settled against the
[Debian Security Tracker](https://security-tracker.debian.org/tracker/data/json):
installed older than the release's fixed version, or no fix released, is
*confirmed*; installed at or past it (a backported fix) or "not affected"
is dropped; an issue Debian rates unimportant or no-DSA is capped at low.
The feed (~100 MB) is streamed once, only the needed packages are kept,
cached 24 h under `~/.cache/groma/distro` (cache only with `--offline`),
HTTPS only, capped at 256 MiB. Fail-open: no data leaves the finding
*unproven*. Releases the tracker no longer covers (bullseye after its LTS
ended) are only cleared when unstable fixed the CVE before the release
branched. Apache/nginx `(Debian)` banners carry no package revision, so
those stay *unproven*.

Ubuntu packages (OpenSSH's `Ubuntu-3ubuntu13.20`) are settled the same
way against Ubuntu's per-CVE records
(`https://ubuntu.com/security/cves/<CVE>.json`). The release comes from
the upstream version it ships (8.9p1 is jammy, 9.6p1 is noble). The
records for the bundled OpenSSH checks are built into the binary, so
those are settled with `--offline` too.

### Safe active probes

A check may carry a `probe:` block: one connection, one optional payload,
one bounded read, then matchers over the response. Probes run after
service discovery, under the scan's rate limit and connection budget;
`--safe` turns them off.

```yaml
id: groma-docker-api-unauth
info:
  name: "Docker Engine API exposed without authentication"
  severity: critical
  safe: true                 # required for every probe check
probe:
  ports: [2375]              # and/or services: [docker]
  tls: false
  timeout: 5s                # max 30s
  send: "GET /version HTTP/1.0\r\nHost: {{Hostname}}\r\nConnection: close\r\n\r\n"
  read_bytes: 16384          # max 64 KiB; read_until: "<delim>" stops early
  matchers-condition: and    # combine matchers: and (default) | or
  matchers:
    - type: status           # HTTP status of an "HTTP/x.y NNN" reply
      status: [200]
    - type: word             # also: type: regex (RE2), negative: true,
      condition: and         #   case-insensitive: true; condition among values
      words: ['"ApiVersion"', '"GoVersion"']
```

- `send` supports `{{Host}}`, `{{Port}}` and `{{Hostname}}` (host:port);
  `send_hex` sends raw bytes instead. No `send` reads the greeting only.
- Targets: listed `ports`, ports whose identified service is in `services`,
  or — with a `service:` product/version selector — ports whose observation
  matches it. If a check has both a selector and `ports`/`services`, both
  must hold.
- A probe check never matches passively; a silent, closed or non-matching
  service produces no finding.

**Probe checks must not exploit.** They may only read: no writes, no
state changes, no payloads that could crash a service, no credential
guessing. `info.safe: true` is mandatory, and the loader rejects HTTP
methods other than `GET`/`HEAD`/`OPTIONS` and payloads containing
state-changing commands (Redis `FLUSHALL`/`CONFIG SET`/`SET`/`EVAL`,
memcached `set`/`delete`/`flush_all`, SQL DDL/DML, ...). That denylist is a
guardrail, not a proof — review third-party probe checks before
installing them.

Bundled probe checks: Docker Engine API without auth (2375), Kubernetes
kubelet read-only port (10255), anonymous kubelet API (10250), anonymous
namespace listing on the Kubernetes API (6443), Hadoop YARN ResourceManager REST API
(8088), etcd client API over plaintext HTTP (2379), ZooKeeper `srvr`
(2181) and Apache Solr admin API (8983). Redis, MongoDB, memcached,
Elasticsearch and Consul unauthenticated access are already covered by the
default-credential checks.

### Updating

```sh
groma update                  # checks + KEV/EPSS caches + "is there a newer groma?"
groma update --check          # dry run: report what would change
groma update --checks-only    # or --intel-only
groma update --rollback       # restore the previous check set
groma update --self           # also replace the binary (signed releases only)
groma update-checks           # check bundle only (same as --checks-only)
groma update-checks --url https://example.com/checks.tar.gz --sha256 <hex>
```

`groma update` prints one status line per item (`checks`, `intel-kev`,
`intel-epss`, `nvd`, `groma`) and exits 0 when everything is current or was
updated, 1 when an item failed. A KEV/EPSS refresh failure is only a warning
(the old cache is kept); the NVD cache is left alone (it is per-CVE and
refreshed by scans). `--url`, `--sha256` and `--pubkey` apply to the check
bundle as below; `--pubkey` also sets the binary signing key. `--rollback`
honours the signing key too: it restores the previous set only if that set
was verified against the key (`--rollback` takes no `--url`/`--sha256`).
`--self --check` is a dry run and works without a key.

**Automatic updates.** `groma scan` refreshes the check bundle before loading
checks when the last successful update is older than 24h (set
`GROMA_AUTO_UPDATE_INTERVAL`, e.g. `12h`, minimum `1h`; after a failure it
retries after 1h). It applies the same verification as `update-checks`
(SHA-256 and the mandatory signature). A build whose release key was removed
and without `GROMA_CHECKS_PUBKEY` refuses unsigned bundles: auto-update
then prints one line (once per interval) and installs nothing. It is
fail-open — a network or verification failure prints one warning line and
the scan uses the installed/bundled checks — and is capped at 15 seconds. A
missing release bundle (HTTP 404) counts as "no update". Once a day it also
checks for a newer groma release and prints a one-line notice; the binary is
**never** replaced automatically. `-v` prints what the auto-update did and the
check set (bundle version, set SHA-256) the scan loaded. Bookkeeping lives in
`~/.local/share/groma/auto-update.json` (mode 0600). It stays on in CI; turn
it off with `GROMA_AUTO_UPDATE=0` or `--offline`.
Concurrent scans and updates share the install lock: an install is a
directory rename, and a scan waits for a running install to finish before
loading, so it never sees a half-installed set.

**Binary updates (`--self`).** groma downloads the release asset for its
platform (`groma_<GOOS>_<GOARCH>`, `.exe` on Windows), checks its SHA-256
(`<asset>.sha256`) and **requires** a valid ed25519 signature
(`<asset>.sig`) against the release key built into groma (release and `go install` builds alike), or a key
you configure with `--pubkey` or `GROMA_UPDATE_PUBKEY`. The version recorded
in the signed binary's build info must match the release tag and may not be
older than the running version (no downgrade without `--force`); Go
pseudo-versions (`v0.0.0-<timestamp>-<rev>`) count as development builds.
A build with its key removed refuses: a checksum published next
to the binary comes from the same place as the binary, so it only detects
corruption, not a compromised release — use
`go install github.com/TyrusRC/groma/cmd/groma@latest` instead. Prereleases
are ignored unless `--pre`; downgrades, reinstalls and replacing a `dev`
build need `--force`; without a terminal it needs `--yes`. The new binary is
written next to the old one and renamed into place (mode kept); the previous
binary stays as `groma.old` (restore it with `mv groma.old groma`). On
Windows the running `groma.exe` is renamed to `groma.exe.old` first. A
read-only install directory is an error — groma never uses sudo. Release
metadata comes from the GitHub releases API (override:
`GROMA_UPDATE_URL`, https only). Build with
`-ldflags "-X github.com/TyrusRC/groma/cmd/groma/cmd.version=X.Y.Z"` (or
`go install …@vX.Y.Z`) so `groma version` knows what it is.

#### Check bundle verification

- The bundle (`.tar.gz` or `.zip`) must come over HTTPS (redirects may not
  leave HTTPS). Default URL: the `groma-checks.tar.gz` asset of the latest
  GitHub release; override with `--url` or `GROMA_CHECKS_URL`.
- Integrity: the SHA-256 from `--sha256`, or else the sibling
  `<url>.sha256` file. The sibling comes from the same origin, so it only
  catches corruption; pin `--sha256` from a trusted channel, or configure a
  signing key.
- Authenticity (mandatory, fail-closed): a valid detached ed25519 signature
  `<url>.sig` (raw, hex or base64, over the archive bytes) against the key
  built into the source (a fork overrides it at build time with
  `-X github.com/TyrusRC/groma/cmd/groma/cmd.defaultUpdatePubKey=<key>`),
  or `--pubkey` / `GROMA_CHECKS_PUBKEY` (hex or base64), which override it.
  Without any key, bundle updates are refused with a
  clear message; the hidden `--allow-unsigned` flag is the explicit, unsafe
  opt-out.
- No downgrade: the bundle's `VERSION` (inside the signed archive) may not
  be older than the installed set's unless `--force`, so an old signed
  bundle cannot be replayed.
- Extraction refuses absolute paths, `..`, symlinks, hard links and special
  files, and caps the archive (32 MiB), each file (1 MiB), the total
  (64 MiB) and the entry count (5000). Only `*.yaml`/`*.yml` and a top-level
  `VERSION` are kept.
- Every check must pass the strict loader before anything is installed.
  The new set replaces the old one by directory rename (a concurrent scan
  sees the old set or the new one, never a partial one); the old set is
  kept for `--rollback`, and a second `--rollback` undoes the first.

## Releasing

`.github/workflows/release.yml` builds, signs and publishes the assets `groma update` expects when a `v*` tag is pushed.

1. Generate a signing key pair once: `go run ./tools/sign genkey`.
2. Store the **private** key only as the repository secret `GROMA_SIGNING_KEY` (it is used by the `sign` job alone; build jobs never see it).
3. Publish the **public** key to users; they set `GROMA_UPDATE_PUBKEY` (binary) and `GROMA_CHECKS_PUBKEY` (check bundle) so updates are verified against it. Also store it as the repository **variable** `GROMA_UPDATE_PUBKEY`: release builds embed it as the default update key, and the `sign` job refuses a signing key whose public half differs.
4. Create a protected `release` environment (Settings → Environments) holding `GROMA_SIGNING_KEY`, limited to `v*` tags and with required reviewers, and add a tag ruleset protecting `v*` so only maintainers can create, move or delete release tags. The `sign` job also refuses a tag whose commit is not on `main`.
5. Push a tag: `git tag v1.0.0 && git push origin v1.0.0`. A tag containing `-` (`v1.1.0-rc.1`) is published as a prerelease.

Assets: `groma_<GOOS>_<GOARCH>[.exe]` and `groma-checks.tar.gz`, each with `.sha256` and a detached ed25519 `.sig` over the raw bytes (`tools/sign` never signs `.sha256`/`.sig` files, checks the key's public half and verifies every signature it writes). Actions are pinned to commit SHAs.

## Architecture

```
cmd/groma/              CLI (Cobra)
internal/
  core/                 Finding, Severity, Target
  discovery/            TCP-connect scanner, active service prober, banner fingerprinting
  exposure/             anonymous-access checks (rpcbind/NFS, DNS, MQTT, NTP, rsync, etcd)
  detection/            legacy protocol checks (Telnet, FTP anon)
  checks/               YAML CVE check engine + observation bridges
  creds/                default-credential checkers (wire + HTTP), read-only SNMP system query
  devices/              SNMP device signatures (sysDescr / sysObjectID → vendor, product, version, CPE)
  nvd/                  NVD API client with CPE 2.2→2.3 conversion + caching, client-side CVE classifier
  distro/               Debian and Ubuntu tracker verdicts for banner-identified distro packages
  audit/                SSH/WinRM credentialed audits, host inventory collector
  authprofile/          --auth credential profile file (scopes, env-var secret references)
  plan/                 the autopilot: scan plan from context
  compliance/           .audit CIS/DISA-STIG parser + evaluator
  intel/                CISA KEV + FIRST EPSS clients (cached, fail-open) and finding enrichment
  haruspex/             finding triage client
  reporting/            text / JSON / SARIF / CSV / HTML / CycloneDX output, report diff
  sysnet/               ulimit-aware concurrency
checks/examples/        example CVE YAML checks
inventory/              the script `groma inventory` runs on hosts
```

## License

Apache-2.0
