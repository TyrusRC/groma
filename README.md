# groma

Network vulnerability scanner. Discovers open ports, fingerprints services, checks for default credentials, and matches versions against CVEs. The network-lane counterpart to [vigil](https://github.com/TyrusRC/vigil) (web/DAST) — vigil targets Acunetix's job, groma targets Nessus/OpenVAS.

## Features

- **Targets** — hosts, URLs (reduced to their hostname), CIDR blocks, and IP ranges; `--target-file` (or stdin) for lists. Hosts scan in parallel under one global connection budget.
- **Full range by default** — all 65535 TCP ports, not a top-N sample.
- **Native engines** — groma's own TCP-connect scanner runs every scan by default (no external scanner, no root). `--scan-type syn` selects a native raw-socket half-open SYN scanner (Linux, IPv4, needs root or `CAP_NET_RAW`): replies are validated with a per-scan sequence cookie, silent ports are re-probed, and every SYN-open port is confirmed and banner-grabbed with a real handshake. Without privileges it warns once and uses connect; IPv6 targets use connect while IPv4 hosts in the same scan keep SYN.
- **Accurate, not sprayed** — every open port is confirmed with a real handshake; the connect timeout adapts to the target's measured RTT, so slow hosts aren't missed and fast ones aren't slowed; a full-range sweep dials every port once (common ports first), then re-dials only the timed-out ones within the remaining time budget, so a firewall that drops unused ports neither stalls the scan nor hides open ports behind a lost SYN; duplicates are collapsed. A scan that can't finish in its budget, a hostname that doesn't resolve, or a host that never answers on any port is flagged **incomplete** with a warning rather than reported as a clean host.
- **Gentle when it needs to be** — full speed by default, but `--rate` caps new connections/sec (spread evenly, no burst) so a scan can stay under a defended host's rate-based block instead of getting the source IP banned.
- **OS detection** — best-effort guess from the SYN-ACK TCP/IP stack (TTL, window, option order), banners and Windows/Linux port hints, reported as an informational `os-detected` finding with an honest confidence (TTL alone is low). A load balancer or NAT can make it describe the wrong device. `GROMA_SERVICES_FILE` adds operator-defined banner rules (validated; an invalid file stops the scan).
- **Service fingerprinting** — active NULL → port-guided (Redis, memcached, PostgreSQL, RDP) → HTTP → TLS probing with nmap-style banner matching, including binary MySQL/MariaDB greetings. A TLS mail port (SMTPS/IMAPS/POP3S) is identified by its greeting, not mislabelled `https`; one identified port never stops its neighbours from being probed.
- **Application versions** — on ports identified as HTTP(S), a bounded app probe (at most 4 GETs per port, unauthenticated, same-origin only, 256 KiB per response) reads versions from documented public endpoints so version-range CVE checks can fire: Jenkins (`X-Jenkins`), Elasticsearch (`/`), Kibana (`/api/status`), Grafana (`/api/health`), Gitea, Prometheus, Consul, Vault, etcd, Kubernetes, Docker, SonarQube, Argo CD and Tomcat's default pages. Signatures live in `internal/discovery/data/apps.yaml` and only run when the port, product, headers or root page point at the application.
- **SMB** — an unauthenticated SMB2/SMB1 negotiate on 445 reports the dialect, `smb-signing-not-required` and `smb1-enabled`.
- **UDP** — protocol-specific probes for DNS, NTP, SNMP, TFTP, NetBIOS, IPMI/RMCP, OpenVPN, SSDP, SIP, mDNS and memcached (`--udp`); a port is reported only on a valid, protocol-correct reply (an echo of the probe is rejected), never a blind UDP sweep.
- **CVE matching** — built-in YAML checks plus live NVD lookup with CPE matching and on-disk caching (`--nvd`). Fewer false positives: a CVE is never emitted without a concrete version, duplicates across sources are collapsed, and version-based matches on distro-packaged hosts are flagged *unproven* (distros backport fixes) — `--ssh-audit` confirms against real package versions.
- **Default credentials** — wire protocols and common HTTP services, vendor defaults only ([SecLists](https://github.com/danielmiessler/SecLists)). Each check first tries a random credential as a negative control and reports nothing if the service accepts it (catch-all web apps, honeypots, accept-anything servers); HTTP checks do not follow redirects.
- **Network devices (SNMP)** — when the default-credential check finds an SNMP community, or you supply communities in `GROMA_SNMP_COMMUNITY` (comma-separated, at most 3; also tried on udp/161 when discovery saw no agent), one read-only SNMPv2c GetRequest (plus one retry) reads `sysDescr`, `sysObjectID`, `sysName` and `sysUpTime` — no SET, no walk. Signatures in `internal/devices/data/signatures.yaml` identify Cisco IOS / IOS XE / NX-OS, Junos, MikroTik, HPE ProCurve, APC, Windows, Linux and ~30 vendors by enterprise OID; the result is an informational `snmp-device-identified` finding (community masked to first character and length), and a version-bearing CPE identity feeds the check engine and NVD. Cisco train-notation versions (`15.2(4)M`) are matched by bundled checks only; NVD is skipped for them.
- **Credentialed audit** — SSH in and match installed `dpkg`/`rpm` versions through the same CVE engine.
- **Windows credentialed audit** — WinRM (NTLM; HTTPS by default, or NTLM-sealed HTTP) inventories the OS build and installed products and matches them through the same check engine. Set `GROMA_WINRM_USER` / `GROMA_WINRM_PASSWORD`; it runs only on hosts with 5985/5986 open and must be enabled explicitly with `--winrm-audit`. Verified against fixed-script parsing and an unreachable endpoint; not yet exercised against a live Windows host.
- **Compliance** — Tenable `.audit` CIS/DISA-STIG policies over SSH.
- **Triage** — optional, **off by default**: `--haruspex` (or `GROMA_HARUSPEX=1`, or `--haruspex-url`) sends findings to a [Haruspex](https://github.com/TyrusRC/haruspex) decision server for confidence scoring, fail-open. Nothing is sent to it unless you opt in.
- **Exploit intelligence** — CVE findings are enriched with the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog (known exploited in the wild, with CISA's due date) and [FIRST EPSS](https://www.first.org/epss/) (probability of exploitation in the next 30 days). Reports rank KEV first, then severity, then EPSS. Severity is never changed: a KEV finding rated below high gets a remediation note instead. On by default (`--intel=false` to skip); data is cached for 24h under `~/.cache/groma/intel`, fetched over HTTPS only, and fail-open — an outage prints a warning and never drops a finding or marks the scan incomplete. `--intel-offline` uses only the cache (any age).
- **Output** — text (grouped by host, worst-first, color in a terminal; control characters in scanned-host data are stripped), JSON, SARIF 2.1.0, CSV (formula-injection safe) and a self-contained HTML page.
- **Resume** — `--resume scan.ckpt` records each finished host as it completes; re-running the same command skips them, so an interrupted subnet scan continues instead of restarting. Hosts whose sweep was incomplete are re-scanned, and a checkpoint made with different scan options (ports, scan type, loaded check set and compliance policy content, SSH/WinRM audit options, `--cred-scope`, …) is ignored. A torn last line from a crash is tolerated.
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

Re-run the `go install` line (or rebuild) to pick up fixes; an older binary may still use the removed naabu path. `groma update` tells you when a newer release is out (see [Updating](#updating)).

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
- **Autopilot, no timing templates.** Before the first probe groma plans the
  run from its context and prints one line, e.g.
  `groma: 1024 hosts → staged scan (triage 25 ports, then full range on live hosts), SYN, adaptive rate`
  (`-v` adds the reason behind every choice). Up to 256 hosts are scanned
  directly over the full range. Above that, the scan is staged: every host is
  first triaged on 25 high-yield ports, and hosts that answer anything (open
  or RST) get the full 1-65535 range. Hosts silent on the triage set get a
  short retry on the well-known ports plus a UDP check, and any answer
  promotes them to the full range. Hosts that stay silent are never dropped
  without a trace: they are counted in the closing summary line
  (`N hosts: A live, B silent after triage, C deep-scanned, D still silent`)
  and the scan is flagged incomplete. Pacing is adaptive: the rate climbs
  while no loss is seen and halves when timeouts or RSTs spike, packets are
  lost, or local resources run short (too many open files, send buffer
  full). Each host is paced on its own share, so one lossy or rate-limiting
  host does not slow the rest. Raw-socket privileges select SYN on IPv4.
  Any explicit `--scan-type`, `--rate`, `--concurrency`, `--host-concurrency`,
  `--timeout`, `--ports`, `--fast` or `--ping` overrides the automatic choice.
- **Credentialed audits are opt-in.** Setting `GROMA_SSH_USER` or
  `GROMA_WINRM_USER` does *not* enable them (that would offer the credentials
  to every host in the range); pass `--ssh-audit` / `--winrm-audit` (or
  `--compliance`). The audit confirms version-based findings against the
  real installed versions. Use `--cred-scope <cidr,ip,...>` to restrict it:
  hosts outside the scope (and hostnames, which are not resolved for scoping)
  are scanned without credentials. Without a scope and with more than one
  target, groma warns that credentials go to every host.

```sh
export GROMA_SSH_USER=admin
export GROMA_SSH_KEY=~/.ssh/id_ed25519
./groma scan --ssh-audit --cred-scope 10.0.0.5/32 10.0.0.0/24
```

Safety rules: SSH password authentication is refused when host-key
verification is disabled (`--ssh-insecure-host-key`) — use key auth or a
known_hosts entry. `--winrm-insecure` (no TLS certificate verification)
prints a warning; WinRM over HTTP (`--winrm-http`) uses NTLM message
sealing. The NVD API key is read from the `NVD_API_KEY` environment variable
only (the `--nvd-api-key` flag was removed because flag values leak into the
process list and shell history).

### Flags

The common ones — most scans need none of them:

```
--ports <spec>          port list/range (nmap format, default 1-65535)
--fast                  top-N ports only
--ping                  skip targets that don't answer a quick TCP probe (sparse subnets)
--resume <file>         checkpoint file: skip hosts already finished in a previous run
--target-file <file>    read targets (one host/CIDR/range per line; '-' = stdin)
--compliance <file>     run a Tenable .audit CIS/DISA-STIG policy over SSH
--cred-scope <cidrs>    restrict credentialed audits (--ssh-audit/--winrm-audit/--compliance) to these CIDRs/IPs
--haruspex              opt in to Haruspex triage (off by default)
--fail-on <sev>         exit 2 on a confirmed finding at/above severity (low|medium|high|critical)
--fail-on-kev           exit 2 on a confirmed finding listed in CISA KEV
--fail-on-epss <0-1>    exit 2 on a confirmed finding with EPSS at/above this probability
--format <fmt>          text | json | sarif | csv | html
--no-history           do not save this scan to the local history
--no-app-probe          skip the web-app version probe (also GROMA_NO_APP_PROBE=1)
--webhook <url>         POST a JSON scan summary (repeatable; see History, diffs and alerts)
--notify-on <mode>      new-high (default) | new | always
-o, --output <file>     output file
-v, --verbose           verbose output
```

The KEV/EPSS gates fail closed: if the intel data could not be obtained
(no network and no cache), `--fail-on-kev` / `--fail-on-epss` exit 1 rather
than pass. Like `--fail-on`, they ignore unproven version-based findings
unless `--fail-on-unproven` is set. Text output marks KEV findings with
`KEV` and shows `EPSS 0.94 (p99)`; CSV appends `kev`, `kev_due_date`,
`epss`, `epss_percentile` columns; JSON carries `kev`, `kev_due_date`,
`epss`, `epss_percentile`, `exploit_refs`; SARIF results carry them as
properties with `rank` = EPSS × 100.

### History, diffs and alerts

Every completed scan is saved to `$XDG_DATA_HOME/groma/history` (default
`~/.local/share/groma/history`; directory 0700, files 0600) as an append-only
JSON-lines file per target set, keeping the newest 50 per target set
(`--history-keep N`). Opt out with `--no-history` or `GROMA_NO_HISTORY=1`.
A failure to save only warns; it never fails the scan. Scans that did not
complete are saved and flagged `INCOMPLETE`, and are never used as a diff
baseline unless `--allow-incomplete-baseline` is given.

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
`--webhook-format slack` sends a Slack-compatible `{"text": ...}` message.
`--notify-on new-high` (default) posts only when a new high/critical or a
newly-KEV finding appeared; `new` posts on any new finding; `always` on every
scan. With no earlier scan (first run, or `--no-history`) every finding counts
as new. A webhook failure only warns and never changes the exit code.

Webhook safety: HTTPS is required (plain `http://` only to loopback, or with
`--webhook-insecure`). Addresses are checked after DNS resolution and on every
redirect: link-local/cloud-metadata (169.254.0.0/16, fe80::/10), ULA
(fc00::/7) and multicast are refused, loopback only when the URL itself names
a loopback host. Redirects to another host are refused; the timeout is 10s and
the response body is capped. Set `GROMA_WEBHOOK_SECRET` (never a flag) to sign
the body: the `X-Groma-Signature: sha256=<hex>` header is an HMAC-SHA256 of the
raw request body. Webhook URLs often embed a secret, so only scheme and host
appear in warnings.

#### Scheduled scans

groma has no daemon; use cron or a systemd timer. `--resume` lets an
interrupted run continue per host, history supplies the baseline, and the
webhook alerts on what changed:

```sh
# /etc/groma/env (chmod 600): GROMA_WEBHOOK_URL=https://hooks.example.com/...
#                             GROMA_WEBHOOK_SECRET=...
# cron: every night at 02:30
30 2 * * *  . /etc/groma/env; groma scan --target-file /etc/groma/targets.txt --resume /var/lib/groma/nightly.resume -o /var/lib/groma/latest.json --format json
```

```ini
# /etc/systemd/system/groma-scan.service
[Service]
Type=oneshot
EnvironmentFile=/etc/groma/env
ExecStart=/usr/local/bin/groma scan --target-file /etc/groma/targets.txt --resume /var/lib/groma/nightly.resume --notify-on new-high -o /var/lib/groma/latest.json --format json
# /etc/systemd/system/groma-scan.timer
[Timer]
OnCalendar=*-*-* 02:30:00
Persistent=true
[Install]
WantedBy=timers.target
```

Delete the `--resume` file once a run finishes cleanly if you want the next
run to rescan every host; run `groma history prune` occasionally to bound disk use.

By default the scan sends at most 4 extra GET requests per web port to read
an application's version from its documented public endpoint (for example
Grafana's `/api/health`). Use `--no-app-probe` (or `GROMA_NO_APP_PROBE=1`) to
skip it entirely; apps whose Server header names no product then go
unidentified. The flag is part of the `--resume` signature, so a checkpoint
made with a different setting is ignored.

Advanced overrides exist but are hidden from `--help` to keep it simple —
e.g. `--nvd=false` / `--check-default-creds=false` / `--udp=false` for a
lean or offline scan (or the visible `--offline`, which turns off NVD
lookups, makes KEV/EPSS cache-only and skips the automatic check update; plus
`--intel=false` or `--intel-offline` for the
KEV/EPSS lookup, and `--intel-cache <dir>`), `--scan-type`, `--fail-on-unproven`, and the tuning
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
hash; the same hash keys `--resume`, so a changed check set re-scans hosts.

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

Version-only matches are evidence, not proof: on distro-packaged hosts
they are reported as *unproven* (backports), and many CVEs also need a
non-default configuration, which the check's description should say.

### Safe active probes

A check may carry a `probe:` block: one connection, one optional payload,
one bounded read, then matchers over the response. Probes run after
service discovery, under the scan's `--rate` limit and connection budget.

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
kubelet read-only port (10255), Hadoop YARN ResourceManager REST API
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
groma update --self --pubkey <ed25519-hex>   # also replace the binary (signed releases only)
groma update-checks           # check bundle only (same as --checks-only)
groma update-checks --url https://example.com/checks.tar.gz --sha256 <hex>
```

`groma update` prints one status line per item (`checks`, `intel-kev`,
`intel-epss`, `nvd`, `groma`) and exits 0 when everything is current or was
updated, 1 when an item failed. A KEV/EPSS refresh failure is only a warning
(the old cache is kept); the NVD cache is left alone (it is per-CVE and
refreshed by scans). `--url`, `--sha256` and `--pubkey` apply to the check
bundle as below; `--pubkey` also sets the binary signing key.

**Automatic updates.** `groma scan` refreshes the check bundle before loading
checks when the last successful update is older than 24h (set
`GROMA_AUTO_UPDATE_INTERVAL`, e.g. `12h`, minimum `1h`; after a failure it
retries after 1h). It applies the same verification as `update-checks`
(SHA-256, plus the signature when `GROMA_CHECKS_PUBKEY` is set), is
fail-open — a network or verification failure prints one warning line and
the scan uses the installed/bundled checks — and is capped at 15 seconds. A
missing release bundle (HTTP 404) counts as "no update". Once a day it also
checks for a newer groma release and prints a one-line notice; the binary is
**never** replaced automatically. `-v` prints what the auto-update did and the
check set (bundle version, set SHA-256) the scan loaded. Bookkeeping lives in
`~/.local/share/groma/auto-update.json` (mode 0600). It stays on in CI; turn
it off with `GROMA_AUTO_UPDATE=0`, `--offline`, or `--intel-offline`.
Concurrent scans and updates share the install lock: an install is a
directory rename, and a scan waits for a running install to finish before
loading, so it never sees a half-installed set.

**Binary updates (`--self`).** groma downloads the release asset for its
platform (`groma_<GOOS>_<GOARCH>`, `.exe` on Windows), checks its SHA-256
(`<asset>.sha256`) and **requires** a valid ed25519 signature
(`<asset>.sig`) against a key you configure with `--pubkey` or
`GROMA_UPDATE_PUBKEY`. Without a key it refuses: a checksum published next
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
- Authenticity: set `--pubkey` or `GROMA_CHECKS_PUBKEY` (ed25519, hex or
  base64) and a valid detached signature `<url>.sig` (raw, hex or base64,
  over the archive bytes) becomes mandatory.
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
3. Publish the **public** key to users; they set `GROMA_UPDATE_PUBKEY` (binary) and `GROMA_CHECKS_PUBKEY` (check bundle) so updates are verified against it.
4. Push a tag: `git tag v1.0.0 && git push origin v1.0.0`.

Assets: `groma_<GOOS>_<GOARCH>[.exe]` and `groma-checks.tar.gz`, each with `.sha256` and a detached ed25519 `.sig` over the raw bytes. Pin the third-party actions to commit SHAs before using this for production releases.

## Architecture

```
cmd/groma/              CLI (Cobra)
internal/
  core/                 Finding, Severity, Target
  discovery/            TCP-connect scanner, active service prober, banner fingerprinting
  detection/            legacy protocol checks (Telnet, FTP anon)
  checks/               YAML CVE check engine + observation bridges
  creds/                default-credential checkers (wire + HTTP), read-only SNMP system query
  devices/              SNMP device signatures (sysDescr / sysObjectID → vendor, product, version, CPE)
  nvd/                  NVD API client with CPE 2.2→2.3 conversion + caching
  audit/                SSH credentialed package audit
  compliance/           .audit CIS/DISA-STIG parser + evaluator
  intel/                CISA KEV + FIRST EPSS clients (cached, fail-open) and finding enrichment
  haruspex/             finding triage client
  reporting/            text / JSON / SARIF / CSV / HTML output, report diff
  sysnet/               ulimit-aware concurrency
checks/examples/        example CVE YAML checks
```

## License

Apache-2.0
