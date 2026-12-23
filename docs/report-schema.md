# JSON report format

`groma scan -o report.json` (or `--format json`) writes one JSON object. This
page describes format version `1.1.0`, the value of the `version` field.

**Compatibility.** Within major version 1, fields are only added, never
renamed, retyped or removed, and each addition raises the minor number. Ignore
fields and enum values you do not know. "Optional" fields are left out when
they have no value. `internal/reporting/testdata/report.golden.json` is a full
example, and a test keeps it and this page in step with the code.

## Reading a report safely

- **No findings is not the same as clean.** Check `incomplete` first, then
  `hosts[].incomplete` for the host you care about. `coverage_gaps` says what
  did not finish and why.
- **A service name may be a guess.** `findings[].service_source` is `port` when
  the name comes from the port number alone. Treat that service as not
  identified.
- **A version match is not proof.** `findings[].version_unconfirmed` is true
  when the version was read remotely and a distribution may have backported the
  fix.
- **A missing `kev` flag** means "not in the catalog" only when `kev_checked`
  is true, and only as of `kev_fetched_at`.

## Report

| Field | Type | Meaning |
|---|---|---|
| `version` | string | Format version |
| `tool` | string | Always `groma` |
| `tool_version` | string, optional | groma version (since 1.1.0) |
| `generated_at` | RFC 3339 time | When the report was written |
| `targets` | array of strings | The targets as given on the command line |
| `excluded` | array of strings, optional | The `--exclude` entries (since 1.1.0) |
| `duration_ms` | integer | Scan time |
| `incomplete` | boolean | True when any part of the scan did not finish, including an interrupted one (since 1.1.0) |
| `kev_checked` | boolean, optional | Every CVE finding was checked against the CISA KEV catalog |
| `kev_fetched_at` | RFC 3339 time, optional | When the KEV catalog used was downloaded; offline scans use a cached one of any age (since 1.1.0) |
| `check_set` | object, optional | The checks used (since 1.1.0) |
| `check_set.version` | string | Installed check bundle version, or the groma version when only the built-in checks were used |
| `check_set.sha256` | string | Hash of the loaded checks |
| `check_set.checks` | integer | Number of loaded checks |

## Hosts

One entry per target host after expansion and exclusion (since 1.1.0).

| Field | Type | Meaning |
|---|---|---|
| `hosts[]` | object, optional | A target host |
| `hosts[].host` | string | Address or name, as in `findings[].host` |
| `hosts[].address` | string, optional | The address that was scanned |
| `hosts[].state` | string | `up` (answered), `no-response` (scanned, nothing answered) or `not-scanned` (name not resolved, resolved to an excluded address, or skipped by `--ping`) |
| `hosts[].incomplete` | boolean | Some check on this host did not finish |
| `hosts[].tcp_ports` | object | Swept TCP ports by result |
| `hosts[].tcp_ports.open` | integer | Accepted a connection |
| `hosts[].tcp_ports.closed` | integer | Refused |
| `hosts[].tcp_ports.filtered` | integer | No answer |
| `hosts[].tcp_ports.rejected` | integer | A firewall answered with an ICMP unreachable |
| `hosts[].tcp_ports.unchecked` | integer | No result: not reached, or a local or network error |
| `hosts[].os` | object, optional | Best-effort OS guess |
| `hosts[].os.name` | string | OS name |
| `hosts[].os.confidence` | integer | 0-100, a heuristic score |

## Findings

Always an array, sorted by remediation priority. Open ports are findings of
type `open_port`.

| Field | Type | Meaning |
|---|---|---|
| `findings[]` | object | A finding |
| `findings[].id` | string | Unique per report, not stable across scans |
| `findings[].tool` | string, optional | Always `groma` |
| `findings[].type` | string | `open_port`, a CVE id, or a check id such as `ssh-weak-kex` |
| `findings[].severity` | string | `critical`, `high`, `medium`, `low` or `info` |
| `findings[].title` | string, optional | One line |
| `findings[].description` | string, optional | Details |
| `findings[].host` | string | The host |
| `findings[].port` | integer, optional | Absent for host-level findings |
| `findings[].protocol` | string, optional | `tcp`, `udp`, or `local` for a credentialed audit |
| `findings[].service` | string, optional | Service name, e.g. `ssh` |
| `findings[].service_source` | string, optional | On `open_port`: how `service` was learned. `banner` (the service's greeting), `probe` (its answer to a probe) or `port` (the port number only, not identified) (since 1.1.0) |
| `findings[].product` | string, optional | Identified product; never guessed from the port |
| `findings[].version` | string, optional | Its version |
| `findings[].not_probed` | boolean, optional | On `open_port`: groma sent nothing to this port on purpose, a printer or industrial-control port. Do not probe it with another tool either (since 1.1.0) |
| `findings[].evidence` | string, optional | What was observed |
| `findings[].triage` | string, optional | Haruspex verdict: `confirmed`, `likely_noise` or `unproven` |
| `findings[].confidence` | number, optional | Haruspex probability, 0-1 |
| `findings[].version_unconfirmed` | boolean, optional | Based on a remotely read version that does not prove the fix is missing; not counted by `--fail-on` unless `unproven` is given |
| `findings[].cwe` | array of strings, optional | CWE ids |
| `findings[].cvss` | number, optional | Headline CVSS base score |
| `findings[].cvss_vector` | string, optional | Its vector |
| `findings[].cvss_version` | string, optional | `2.0`, `3.0`, `3.1` or `4.0` |
| `findings[].cvss_alt[]` | object, optional | A score under another CVSS version |
| `findings[].cvss_alt[].version` | string | CVSS version |
| `findings[].cvss_alt[].score` | number | Base score |
| `findings[].cvss_alt[].vector` | string, optional | Vector |
| `findings[].remediation` | string, optional | What to do |
| `findings[].references` | array of strings, optional | URLs |
| `findings[].epss` | number, optional | FIRST EPSS probability, 0-1 |
| `findings[].epss_percentile` | number, optional | EPSS rank, 0-1 |
| `findings[].kev` | boolean, optional | In the CISA KEV catalog |
| `findings[].kev_due_date` | string, optional | CISA due date, `YYYY-MM-DD` |
| `findings[].exploit_refs` | array of strings, optional | URLs from the KEV record |
| `findings[].timestamp` | RFC 3339 time | When it was found |

## Summary

| Field | Type | Meaning |
|---|---|---|
| `summary` | object | Finding counts |
| `summary.total_findings` | integer | All findings, open ports included |
| `summary.critical` | integer | Critical |
| `summary.high` | integer | High |
| `summary.medium` | integer | Medium |
| `summary.low` | integer | Low |
| `summary.info` | integer | Info |

## Coverage gaps

| Field | Type | Meaning |
|---|---|---|
| `coverage_gaps[]` | object, optional | A check that could not finish |
| `coverage_gaps[].host` | string | The host |
| `coverage_gaps[].port` | integer, optional | The port; absent for a host-level gap |
| `coverage_gaps[].protocol` | string, optional | `tcp`, `udp`, or `local` for a credentialed audit |
| `coverage_gaps[].service` | string, optional | Service name |
| `coverage_gaps[].module` | string | The check, e.g. `port-sweep`, `service-probe`, `tls-inspection`, `ssh-inspection`, `default-credentials`, `host-reachability`, `nvd` (CVE lookup), `interrupted` |
| `coverage_gaps[].reason` | string | Why |
| `coverage_gaps[].attempts` | integer, optional | Connection attempts made |
