# Changelog

## Unreleased

Both additions below are tested with loopback test servers and fixture output
only. Neither has been tried against real hosts or services.

### Added

- `groma inventory`: logs in to approved Linux hosts over SSH with a key, runs
  one fixed read-only script and writes the installed `dpkg`, `rpm` or `apk`
  packages, OS release and running kernel as JSON
  ([format](docs/inventory-format.md)). Host keys must be pinned by IP address
  in `known_hosts`. The account needs a POSIX login shell, or the script as its
  forced command.
- Anonymous-access checks: rpcbind/NFS exports, DNS recursion and zone
  transfer, MQTT anonymous connect, NTP mode 6, rsync modules and etcd reads.
  Off under `--safe`. `GROMA_DNS_ZONES` adds zones to try.
- Probe checks for the anonymous kubelet API (10250) and anonymous namespace
  listing on the Kubernetes API (6443).
- Identification of more exposed services: banner, `Server` header and page
  title rules, probes for SQL Server, LDAP, Cassandra, MQTT, AJP, Java RMI,
  Kafka and PPTP on their well-known ports, and more public version endpoints.

### Fixed

- README: `--auth` does not confirm or clear unproven findings.
