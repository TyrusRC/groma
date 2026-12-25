# Host inventory format

`groma inventory -o inventory.json` writes one JSON object. This page describes
version `1` of the format `groma-host-inventory`. Fields may be added within a
version; ignore the ones you do not know. A renamed, retyped or removed field
raises `version`. Field names inside `inventory` follow limes' host inventory.

**Do not read a failed or incomplete host as clean.** Only
`status: "ok"` (the same as `inventory.is_complete: true`) means the whole
package list arrived.

## Report

| Field | Type | Meaning |
|---|---|---|
| `format` | string | Always `groma-host-inventory` |
| `version` | number | Format version, `1` |
| `generator` | string | groma version |
| `started_at`, `finished_at` | string | RFC 3339, UTC |
| `hosts` | array | One entry per address in the hosts file |

## `hosts[]`

| Field | Type | Meaning |
|---|---|---|
| `address` | string | IP address |
| `status` | string | See below |
| `reason` | string | Why the status is not `ok`; for people, wording may change |
| `collected_at` | string | When the visit ended; absent for `skipped` |
| `host_key` | object | `type`, `fingerprint` (`SHA256:...`) and `pinned`. The key the host proved it holds. With `pinned: false` it was refused and is shown for comparison only. Absent if the host never showed an acceptable key |
| `inventory` | object | Present when the login succeeded, even if the result is incomplete |

| `status` | Meaning |
|---|---|
| `ok` | Complete inventory |
| `unreachable` | No connection, or the SSH handshake failed before the host key was checked |
| `host_key_mismatch` | The key is unknown, changed or revoked, or no usable key is pinned. No authentication was attempted |
| `auth_failed` | The host key was right but the login did not succeed (a connection lost during login included) |
| `incomplete` | Logged in, but the inventory is cut off, timed out, too large or malformed; the report's package limit was reached; or the run was interrupted on this host |
| `skipped` | Never contacted: three hosts in a row had refused the key, or the run was interrupted |

## `inventory`

| Field | Type | Meaning |
|---|---|---|
| `is_complete` | bool | Every section arrived and ended without an error |
| `problems` | array | Why it is not complete, for people |
| `distro`, `release`, `os_name` | string | `ID`, `VERSION_ID`, `PRETTY_NAME` of `/etc/os-release` |
| `distro_like` | array | `ID_LIKE`; optional |
| `kernel`, `machine` | string | `uname -r` (the running kernel), `uname -m` |
| `reboot_required` | bool or null | Debian and Ubuntu: whether `/var/run/reboot-required` exists. `false` is weak evidence, because Debian sets the flag only with extra packages installed. `null` on rpm and apk systems: compare `kernel` with the installed kernels |
| `reboot_packages` | array | Packages that asked for the restart; optional, at most 200 |
| `sections` | array | `name`, `status` (`ok`, `failed`, `truncated`, `malformed`, `missing`) and an optional `detail` for each part of the script output |
| `package_manager` | string | `dpkg`, `rpm` or `apk`; decides how versions are ordered |
| `packages` | array | A list, not a map: a name repeats for several versions or architectures. At most 20,000 per host and 1,000,000 per report |

## `packages[]`

| Field | Type | Meaning |
|---|---|---|
| `name`, `arch` | string | Binary package |
| `version` | string | Full version. rpm: `[epoch:]version-release` |
| `source`, `source_version` | string | Source package (apk: origin). rpm: taken from the source rpm's file name, which has no epoch; empty if the package names none |
| `vendor` | string | rpm only, optional |
| `module` | string | rpm only, optional: the module label, such as `nodejs:18:...` |

Names use only letters, digits and `+-._~` (at most 128 characters), versions
and module labels also `^:` (at most 256). A line that breaks these rules is
dropped and makes its section `malformed`. `os_name`, `vendor` and `reason` are
free text without control characters: escape them on display.

## Example

```json
{
  "format": "groma-host-inventory",
  "version": 1,
  "generator": "groma 0.3.0",
  "started_at": "2026-12-25T10:00:00Z",
  "finished_at": "2026-12-25T10:00:03Z",
  "hosts": [
    {
      "address": "10.0.0.5",
      "status": "ok",
      "collected_at": "2026-12-25T10:00:02Z",
      "host_key": {
        "type": "ssh-ed25519",
        "fingerprint": "SHA256:...",
        "pinned": true
      },
      "inventory": {
        "is_complete": true,
        "distro": "debian",
        "release": "12",
        "os_name": "Debian GNU/Linux 12 (bookworm)",
        "kernel": "6.1.0-17-amd64",
        "machine": "x86_64",
        "reboot_required": false,
        "sections": [
          { "name": "os-release", "status": "ok" },
          { "name": "kernel", "status": "ok" },
          { "name": "dpkg", "status": "ok" },
          { "name": "reboot", "status": "ok" }
        ],
        "package_manager": "dpkg",
        "packages": [
          {
            "name": "libssl3",
            "version": "3.0.11-1~deb12u2",
            "arch": "amd64",
            "source": "openssl",
            "source_version": "3.0.11-1~deb12u2"
          }
        ]
      }
    },
    {
      "address": "10.0.0.6",
      "status": "host_key_mismatch",
      "reason": "the host key does not match known_hosts; refused before authentication",
      "collected_at": "2026-12-25T10:00:03Z",
      "host_key": {
        "type": "ssh-ed25519",
        "fingerprint": "SHA256:...",
        "pinned": false
      }
    }
  ]
}
```

## Script output

The script's own output is text: a `limes-inventory 1` line, then sections
between `== begin <name>` and `== end <name> <exit status>`, then `== done`.
On Debian and Ubuntu it has the sections `os-release`, `kernel`, `dpkg` and
`reboot`, which is the file limes accepts as an upload. On rpm systems `rpm` and
`rpm-modules`, and on Alpine `apk`, take the place of the last two.
