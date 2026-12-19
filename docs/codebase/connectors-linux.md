# Connector: linux (linux-1.x / `linux-ssh`)

## Overview

`linux-ssh` is a typed, SSH-transport connector for **generic
systemd-Linux hosts** — the governed surface for reading a file, tailing a
log, checking a service, and inspecting firewall / mounts / kernel
parameters on any IP-reachable Linux host through the same
`call_operation` / `preview_operation` dispatch every other connector
rides (auth + policy + audit + broadcast + JSONFlux).

It is **branch (b)** of the guest-operations design fork (#3100): the tier
for hosts VMware Tools cannot reach — Tools-less appliances,
non-VMware-hypervisor guests, bare metal, or any host no vCenter target
fronts. It is complementary to the `vmware.composite.vm.guest.*` family
(branch (a), #3255), not a replacement; the two coexist by target
fingerprint (see `connectors-vmware-rest-guest-ops.md`,
in the private connectors repository).

This page documents the read floor (T1): the connector skeleton,
transport, probe / fingerprint, the `safe` read verbs and the
`linux.about` identity canary. It also documents the governed write
surface (T2, § *The write surface*) and the day-0 verification recipe
(T3, § *Day-0 verification recipe*).

The motivating failure T1 retires: a provisioning run stands up a
services/router VM and returns `configured` on deploy + power-on alone,
while the guest's `set -euo pipefail` first-boot script aborts closed (a
missing NIC, an unresolvable package mirror, a red config-validate). The
script writes a completion sentinel and a first-boot log that **nothing
reads**. Three T1 reads — `file.read` of the sentinel, `log.tail` of the
log, `service.status` of each declared unit — catch that at the moment the
run declares ready, over a governed, audited channel instead of an
operator's unaudited SSH session.

## Identity & registration

- **Registry v2 triple:** `(product="linux", version="1.x",
  impl_id="linux-ssh")`, registered synchronously at import in
  `connectors/linux/__init__.py` via `register_connector_v2`, plus the
  wildcard `(product="linux", version="", impl_id="")` fallback so a fresh
  or unfingerprinted `product="linux"` target (the common distro-agnostic
  case) resolves through the resolver's `versioned_over_wildcard` step
  rather than 501-ing with `no_connector`. The versioned entry always wins
  when both match.
- **Separator-free product token.** `linux` carries no hyphen or
  underscore, so `connector_id="linux-ssh-1.x"` round-trips through
  `parse_connector_id` (product = the first hyphen-segment of `impl_id`)
  and the registry's `_assert_product_impl_id_round_trips` boot guard
  passes — the `windns` / `winsrv` precedent.
- **No v1 `register_connector`.** Like rke2 / windows_dns, this connector
  has no chassis-route history; only the v2 triple advertises the class.
- **Typed-op upserts** run at lifespan startup via the module-level
  `register_linux_typed_operations(*, embedding_service=None)`
  (accept-and-discard the kwarg) queued onto `register_typed_op_registrar`,
  which walks `LINUX_OPS` through `register_typed_operation`. Registration
  fails closed with `ValueError` if a declared `group_key` lacks a curated
  `LINUX_WHEN_TO_USE_BY_GROUP` blurb.

One implementation serves the whole systemd-Linux family using portable
primitives (`systemctl`, `cat`, `nft` / `iptables`, `sysctl`); the
distro / version is surfaced in the fingerprint for the resolver, not
split into per-distro impls. A genuine per-distro command dialect would
land as a *second* impl resolved by fingerprint (the versioned dual-impl
policy), not a rewrite.

The class sets no `supported_version_range`. It sets `version_range_reason`
instead: any systemd host fits, so a rule for the distribution applies, not a
version range.

## Target form declarations

`LinuxSshConnector` declares `credential_ways` with two ways: `key`
(`username`, `ssh_private_key` on several lines, `known_hosts` on several
lines) and `password` (`username`, `password`, `known_hosts` on several
lines). `known_hosts` is required in both ways: the SSH adapter refuses a host
whose key it cannot check. `username` is optional; without it the adapter logs
in as `root`. They are the field names `SshConnector._auth_config` reads. The
test read is `linux.identity.show`. The declaration is on this class only,
not on the shared `SshConnector`. See
[connector-target-form.md](connector-target-form.md).

## Transport & auth

`LinuxSshConnector` subclasses the shared `SshConnector` adapter and
**inherits** the asyncssh connection pool (keyed on the tenant-unique
`(tenant_id, id)` cache key plus the caller's kind and `sub`, so each
caller logs in once after their own Vault read, and neither a Sensor run
by the check runner under a person's `sub` nor a runbook verification
without a token under that `sub` gets that person's login;
5-minute idle TTL; one handshake lock per key), the per-command timeout,
the one-flight-recorder-span-per-command
seam, the 16 MiB cap on the output of one command (`run_capped`), the
address check at connect time (it dials only an address it checked,
`connect_checked`), and `aclose()`. It overrides only `fingerprint` / `probe` /
`execute` and adds `about` plus the per-op bound-method handler shims. It
does **not** override `_auth_config`; it therefore inherits the base
adapter's fail-closed host-key contract (#270) unchanged — a target
whose Vault secret carries no `known_hosts` pin and no
`known_hosts_insecure` opt-out is refused before the SSH connection
opens (see `connectors-shared-vault-creds.md § SSH host-key trust`).

**Credentials are per target — and that is exactly right here.** Because
the Linux host *is* the target (a 1:1 target↔host mapping), "one
credential per target" avoids the guest-ops one-cred-per-vCenter-target
limitation. Resolution reuses the base seam unchanged: `target.secret_ref`
(a Vault KV-v2 path **string**, not an embedded dict) →
`load_vault_secret_data` under the operator's identity → key auth
preferred (`ssh_private_key`, or `private_key` when it is absent →
`client_keys`), password fallback
(`password`), default username `root`; every field through
`strip_credential_value`. Operator-less callers (probe / readiness) fall
back to the synthesised system operator, which live Vault rejects —
fail-closed.

## Fingerprint & probe

`fingerprint(target, operator=None)` runs **one fixed round-trip** (no
operator input interpolated) reading hostname + `/etc/os-release` +
`uname -r` + init-system detection, and returns:

| Field | Source |
|---|---|
| `vendor` | the distro ID family — `ID_LIKE`'s first token, else `ID`, else `linux` |
| `product` | always `linux` |
| `version` | `/etc/os-release` `VERSION_ID` (or `null`) |
| `build` | kernel release (`uname -r`) |
| `extras` | `hostname`, `os_pretty` (`PRETTY_NAME`), `kernel`, `init_system`, `distro_id` |

`probe_method` is `"ssh: cat /etc/os-release"`. Any transport or
credential failure (`OSError`, `asyncssh.Error`, `ValueError`,
`VaultClientError`, `CredentialsReadError`) maps to `reachable=False` +
`extras["error"]` — never an unhandled raise (the #986 discipline).
`about` wraps `fingerprint` and calls the shared `_assert_reachable`, so an
unreachable host surfaces as a `ConnectorUnreachableError` the dispatcher
reports as a non-ok result rather than a hollow `status="ok"` envelope of
`None` fields.

`probe(target)` is read-only, runs under the system operator, fails
closed, and surfaces a fixed **five-reason matrix**:

| `reason` | Condition |
|---|---|
| `tcp_unreachable` | the SSH TCP socket cannot connect (host down, firewall, wrong port) |
| `ssh_auth_failed` | credentials rejected, a non-auth handshake failure, or a failed Vault credential read |
| `command_failed` | the handshake succeeded but a post-connect command dropped or timed out |
| `os_release_unreadable` | `cat /etc/os-release` exited non-zero or returned empty |
| `systemd_absent` | a reachable host with **no** systemd — load-bearing, since the service verbs depend on `systemctl` |

## The read surface (T1)

Every T1 op is `safe`, `requires_approval=False`, and read-only. Handlers
return **plain dicts** — a flat dict for scalars, `{rows, total}` for sets
— and never build `OperationResult` or result handles themselves; the
dispatch path's `JsonFluxReducer` wraps set-shaped results.

| op_id | group | Params | Returns |
|---|---|---|---|
| `linux.about` | `system` | — | `{vendor, product, version, kernel, os_pretty, hostname, init_system, uptime_seconds, load_1m, load_5m, load_15m}` |
| `linux.file.read` | `file` | `path`, `max_bytes?` | `{path, content, truncated, size_bytes, exists, zero_length}` |
| `linux.log.tail` | `log` | `path`, `lines?` | `{rows, total, path}` |
| `linux.service.status` | `service` | `unit` | `{unit, active, enabled, sub_state}` |
| `linux.sysctl.read` | `system` | `key` | `{key, value}` |
| `linux.dns.lookup` | `network` | `name` | `{name, found, addresses, exit_code}` |
| `linux.firewall.show` | `firewall` | — | `{rows, total, backend}` |
| `linux.mount.list` | `storage` | — | `{rows, total}` (each row `kind` = `mount` / `export`) |
| `linux.journal.tail` | `log` | `unit?`, `since?`, `until?`, `priority?`, `lines?` | `{rows, total, truncated}` (+ `warning?`); row = `{ts, unit, priority, message, message_truncated}` |
| `linux.logs.read` | `logs` | `source`, `since?`, `until?`, `lines?`, `filter?` | `{rows, total, truncated, covered, continuation}`; row = `{time, line, line_truncated}` (see "Shared log read") |
| `linux.fs.usage` | `storage` | `path` | `{path, filesystem, fstype, size_bytes, used_bytes, avail_bytes, inodes_total, inodes_used}` |
| `linux.dir.list` | `file` | `path`, `depth?`, `include_hidden?` | `{rows, total, path, exists, truncated, incomplete}`; row = `{name, type, size_bytes, mtime, mode, owner}` |
| `linux.tool.which` | `system` | `names` (1 to 20 program names) | `{tools: [{name, found, path}]}` |
| `linux.identity.show` | `system` | — | `{user, uid, gid, groups, is_root, sudo_installed, sudo_passwordless, sudo_exit_code}` |
| `linux.http.head` | `network` | `url` | `{url, reachable, status_code, status_line, headers, curl_exit_code, error}` — `dangerous` + approval (see below) |
| `linux.user.password_status` | `system` | `user` | `{user, last_change, expires, inactive, account_expires, min_days, max_days, warn_days, must_change, days_until_expiry, expired}` |
| `linux.packages.installed` | `packages` | — | `{rows, total, manager}`; row = `{name, version, arch, manager}` (see "OS patching") |
| `linux.packages.updates` | `packages` | — | `{rows, total, manager, security_known, reboot_required}`; row = `{name, arch, current_version, candidate_version, security, advisory}` |

`linux.about` is the identity canary (its handler wraps `fingerprint`).
`linux.firewall.show` reads the rules as root. When the login is not root,
it runs the read under sudo through `_sudo.py`, with the `sudo_password`
(or `password`) of the target's secret. When the secret holds no password,
it sends an empty one: a login that may use sudo without a password still
reads, and any other login gets `permission_denied`. It checks the exit status and keeps the error text. A
read that fails is an error that starts with `permission_denied` or
`read_failed`, never `rows: []`. `backend: none` means only that the host
has neither `nft` nor `iptables-save`.
`linux.mount.list` inspects the mount table (`findmnt` / `mount`) plus NFS
exports (`exportfs -s` / `showmount -e`); each row carries a `kind`
discriminator. Block topology (`lsblk`) is out of scope.

`linux.about` also returns `uptime_seconds` and the 1, 5 and 15 minute load
(`load_1m`, `load_5m`, `load_15m`). They come from `/proc/uptime` and
`/proc/loadavg`, read in the same fixed round-trip as the identity; a value
the host does not answer is `null`.

`linux.file.read` sets `zero_length: true` when a `/proc` or `/sys` file read
back with no content. Those files always report size 0, so empty content is
the kernel's empty answer, not an empty file. An empty regular file has
`size_bytes: 0` and `zero_length: false`.

A file the login may not read, a folder, and a read that fails after the
open are errors, not empty content. `linux.file.read` raises
`LinuxFileReadError`. Its text starts with `permission_denied`,
`not_a_file` (a folder) or `read_failed`, and ends with the host's error
line, cut to 200 characters. When the open fails, the command asks the
host why with `head -c 0` in the C locale, so the reason does not depend
on the language of the host. A failed read returns no part of the content.

A missing file answers `exists=false`. The read command says "missing"
only when the host's own answer is "No such file or directory" (also for
a symlink whose target is gone). Every other answer is an error with the
host's line: a folder the login may not search is `permission_denied`;
a name that is too long or a part of the path that is not a folder is
`read_failed`.

### Shared log read (`ops_logs_read.py`)

`linux.logs.read` (group `logs`, risk level `safe`) is the log read with
the parameters and the answer that every connector shares
(`connectors/log_read.py`). `linux.log.tail` and `linux.journal.tail`
stay, with their own names and parameters.

- `source` is an absolute path (a file, confined like `log.tail`),
  `journal` (the whole systemd journal) or a systemd unit name.
- A file has no times. `since` and `until` on a file raise an error
  instead of being ignored. A file that is missing, cannot be opened, or
  gives no content although it is not empty raises an error too. Only an
  empty file gives an empty answer.
- For the journal and a unit, `since` is a span (`15m`) or an RFC 3339
  time, and `until` an RFC 3339 time. Both reach `journalctl` as exact
  UTC times with microseconds, the precision of the journal. A `since`
  with nanoseconds is rounded up, an `until` down.
- With `since` the journal is read forward and the oldest `lines`
  (default 200, at most 5000) stay. Without it, the newest stay.
  `logs_journal.py` counts the lines itself: what `journalctl -n` means
  together with `--since` differs between systemd versions.
- `continuation` is the journal's own cursor at the end of the page. Pass
  it as `since` after a read with `since`, and as `until` after a read
  without it. `truncated` says whether there is more to read: the read
  saw more. Reaching a limit alone does not make it true. The entry of
  the cursor is not repeated and takes nothing from the byte limit of the
  page. When the journal does not give that entry any more, the read
  fails and does not start again somewhere else.
- `filter` is a plain text match, case counts. With a filter the handler
  reads up to 10000 lines (the cap of the older ops) and filters them.
- The answer: `rows` of `{time, line, line_truncated}` (oldest first;
  `time` is `null` for a file), `total`, `truncated`, `covered` and
  `continuation` (`null` for a file), and `warning` when `journalctl`
  printed one. `covered` is the time span (`{from, to}`) of all entries
  the read looked at, also when none matches; `null` without times.
- A line is returned up to 4096 characters. A longer one is cut around
  the match, and `line_truncated` is true. The filter looks at the whole
  line. One read returns at most 8 MiB of the journal or of the file. The
  rest stays for another read of the journal; a file read keeps the newest
  lines. A single entry or last line that is larger raises an error.
- Secrets in the lines are hidden before the filter and the line limit
  run. The lines go through the redaction of the result boundary as one
  text (`redact_entries` in `connectors/log_read.py`), so a private key
  over many lines is found whole. The read also takes up to 256 lines from
  before the first line, because a page or a time window can start inside
  a key. They are only for the redaction and are never
  returned. The host sends long ones cut short, with the last `BEGIN` or
  `END` mark in them, so they do not fill the output limit of SSH.
- The file is read in one pass (`logs_file.py`). The journal takes a
  second command for the lines before the page (`logs_journal.py`).
- A key whose first lines are not there is found by its `END` line.
- The output of SSH is read as UTF-8. In a line of a file that is not
  UTF-8, the host puts `?` for each byte that is not ASCII.
- The filter never matches a value that the answer hides. The result
  boundary still redacts the answer (`docs/codebase/redaction.md`).
- The handler builds no result handle. The normal result reduction
  makes one when the rows are many.

### Journal, filesystem usage and directory listing (`ops_inspect.py`)

Three reads for storage and NFS diagnosis, in `ops_inspect.py` (handlers
and checks) and `ops_inspect_ops.py` (op rows).

- `linux.journal.tail` runs `journalctl -o json --all --no-pager -n <lines>`
  (default 200, same cap as `log.tail`). `--all` keeps fields over 4096
  bytes; without it `journalctl` prints them as `null`. `unit` uses the
  unit-name check of `service.status`; `since` / `until` allow letters,
  digits, space and `: + . _ -` (max 64 characters) and are passed as
  `--since=<quoted>`; `priority` is `0`-`7` or a syslog level name.
  The command prints the exit code of `journalctl` after its output,
  because a pipe returns only the exit code of its last command. The
  output is cut at 8 MiB (`head` keeps one byte more, so a cut right
  after a line break is still seen), and then `awk` (in the C locale, so
  it counts bytes) keeps only the lines that fit the cap whole, so a cut
  never splits a UTF-8 character. The rows are oldest first, so a cut
  drops the newest rows. A cut ends with a cut marker and sets
  `truncated`. A
  message over 4096 characters is cut and its row has
  `message_truncated: true`. No `journalctl` (exit 127), a `journalctl`
  exit code other than 0, an output with neither the exit code nor the
  cut marker, or no rows with text on stderr (for example no permission
  to read the journal) is an error, never an empty list. Rows with
  stderr text carry a `warning`.
- `linux.fs.usage` runs `df -B1 --output=source,fstype,size,used,avail,itotal,iused`
  for one path. `/` itself is allowed here only. A `-` inode count is
  `null`. A df failure or an answer that cannot be read is an error.
- `linux.dir.list` runs one command: it changes into the directory with
  `cd -P`, prints the real path, then `find -mindepth 1 -maxdepth <depth>`
  with NUL-ended records. `depth` is 1 or 2. Hidden names are left out
  unless `include_hidden`. At most 5000 rows; more sets `truncated`.
  `incomplete` is true when `find` exited non-zero (part of the tree could
  not be read). A missing directory is `exists: false`. The real path the
  host reports goes through the same allow-list check as the typed path.

The paths of `fs.usage` and `dir.list` must lie under the **directory
allow-list**: `LINUX_READ_ROOTS` plus `/srv`, `/mnt`, `/media`, `/data`,
`/export`, `/exports`, `/opt`, plus any absolute roots in the
`LINUX_DIR_LIST_ROOTS` environment variable of the backplane (separated by
`:`; `/` is refused and a wrong entry raises an error). The key and
password deny list of `file.read` applies too. Overlap with the host
readiness reads: `linux.fs.usage` is the one `df` read.

### Password expiry of a local user (`linux.user.password_status`)

`linux.user.password_status` answers: how many days are left until a local
user's password expires? It runs `LC_ALL=C chage -l -- <user>`. `chage -l`
prints dates and day counts only, never the hash. The op never reads
`/etc/shadow`; the `shadow*` read deny list stays.

- **Input.** `user` is checked against `^[A-Za-z_][A-Za-z0-9_-]{0,31}$`
  before any command is built. A space, `;`, `$(`, a quote or a leading `-`
  is refused with a `ValueError` and never reaches the host.
- **Who runs it.** When the login of the target is root or the same user,
  `chage` runs directly, so a host without sudo still answers. Any other login reads through sudo, the same way as
  `linux.firewall.show` (an empty sudo password when the secret holds none).
- **Output.** `last_change`, `expires`, `inactive`, `account_expires` are ISO
  dates, `never`, or (`last_change`, `expires`) `password must be changed`.
  `min_days`, `max_days`, `warn_days` are numbers. `days_until_expiry` is the
  number of days from today (UTC) to `expires`: `null` for `never`, `0` when
  the password must be changed now. `expired` is true when the date has
  passed (a negative number) or the password must be changed. `must_change`
  says which of the two.
- **Errors.** An unknown user (`unknown_user`), a refused sudo
  (`permission_denied`) and any other failed read (`read_failed`) raise an
  error. Partial or odd `chage` output also raises. The error text names the
  user and the kind only, never host output.
- **Sensor.** Use `$.days_until_expiry` with a `threshold` compare, `lt`,
  `degraded: 14`, `critical: 3`. A `never` password gives `null`, which the
  sensor reads as unknown.

### DNS lookup on the host (`linux.dns.lookup`)

`linux.dns.lookup` answers one question: can this host resolve a name
through its **own** resolver? It runs `getent ahosts '<name>'` on the host,
so the lookup goes through the host's name-service switch (on Ubuntu that
is `systemd-resolved`) and the answer is what programs on that host see.
This is different from `net.dns_lookup`, which resolves from MEHO's side
and cannot show that a host's resolver is broken.

- **Input.** `name` is checked against `^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`
  (letters, digits, `-`, `.`; must start with a letter or digit; at most
  253 characters) **before** any command is built. A name with a space,
  `;`, `$`, `` ` ``, `|`, `>`, a quote, or a leading `-` is refused with a
  `ValueError` and never reaches the host. Because the charset admits no
  quote character, the builder wraps the name in single quotes itself and
  the command is always literally `getent ahosts '<name>'`.
- **Output.** `{name, found, addresses, exit_code}`. The parser collects
  the first token of every `getent` line (one line per socket type, so
  each address appears three times) and de-duplicates in first-seen
  order. `getent` exit `2` ("key not found") is a **lookup verdict**:
  `found=false`, `addresses=[]`, no error. Any other non-zero exit
  (`127` when `getent` is missing, `1` for a bad invocation) raises
  `LinuxDnsLookupProbeError`, so a probe failure is never reported as
  "not found".
- **Timeout.** The SSH command runs with a 15-second cap
  (`DNS_LOOKUP_TIMEOUT_S`). The host's resolver applies its own per-query
  timeouts underneath; the cap stops a hung resolver from holding the
  command open. A timeout surfaces as a connector error, not as
  `found=false`.
- **Sensors.** The op is `safe` with no approval, so a sensor can watch a
  host's DNS on a schedule — for example `select $.found`, compare
  `{"type": "bool", "expect": true}` — and alert when the host's resolver
  stops answering. `resolvectl query` (which DNS server answered) is not
  part of this op.

### Host-readiness checks (`ops_diagnose.py`)

Use these before `linux.script.run` for a routine readiness check. A script
waits for a person once per run, and the person must read a shell script.
These ops are fixed commands with checked inputs, so there is nothing to
read but the few values.

| Question | Op |
|---|---|
| Is a program installed? | `linux.tool.which` |
| Which user is the login, and does `sudo` work without a password? | `linux.identity.show` |
| Is there free space on the filesystem of a path? | `linux.fs.usage` |
| Can the host reach a URL? | `linux.http.head` |
| Can the host resolve a name? | `linux.dns.lookup` |
| Is the expected export mounted? | `linux.mount.list` |

- **`linux.tool.which`.** `names` is a list of 1 to 20 distinct program
  names, each checked against `^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$` (no path,
  no option, no shell character) before any command is built. The command
  is a `command -v` loop. A name with no answer in the output raises an
  error, so a loop that stopped early is never read as "not installed".
  `path` is `null` for a shell builtin.
- **`linux.identity.show`.** No parameters. It runs `id` and one constant
  `sudo -n true`. `sudo_passwordless` is true only when that exits 0.
  It checks only sudo without a password. A change that needs root can
  still work with a stored sudo password, so `false` does not mean it fails.
  `sudo_installed` is false when the host has no `sudo`. An unreadable
  user or uid raises an error.
- **`linux.http.head`.** `url` must be a plain `http` or `https` URL (host
  name or bracketed IPv6, optional port, path and query). No user name or
  password, no `&`, no `#`, no quote, no space. `curl` sends one HEAD
  request (`curl -q -sS -I -g --proto '=http,https'`), follows no redirect and
  stops after 15 seconds. `-q` comes first, so `curl` does not read the
  login's `.curlrc`, and that file cannot change the request. Any HTTP
  status gives `reachable: true`. A network
  failure (no DNS answer, refused, timeout, TLS) gives `reachable: false`
  with `curl_exit_code` and `error`. A missing `curl` or a request `curl`
  cannot make (exit 1 to 4) raises an error. `Set-Cookie` headers are
  removed, at most 64 headers are returned, and each value is cut at 512
  characters.
- **Approval for `linux.http.head`.** The URL is an address the host
  connects to. MEHO's address floor
  (`operations/caller_address.py`) and the rule table make the op
  `dangerous` with approval, so a person approves each probe. The other two ops are `safe`.
  Disk usage is the existing `linux.fs.usage`.

### Path confinement

The operator-named paths (`file.read`, `log.tail`) are confined with the
bind9 `ensure_path_under_root` mold, generalised to an **allow-list of read
roots** (`LINUX_READ_ROOTS`): `/etc`, `/var/log`, `/var/lib`, `/run`. A path
must equal or descend one of these roots, or be one of a few **named single
files** (`LINUX_READ_FILES`), mostly under `/proc` and `/sys`:
`/proc/meminfo`, `/proc/partitions`, `/proc/cpuinfo`, `/proc/cmdline`,
`/proc/loadavg`, `/proc/uptime`, `/proc/version`,
`/sys/devices/system/cpu/online`, `/sys/firmware/efi`, the DMI identity
files (`product_uuid`, `sys_vendor`, `product_name`, under both
`/sys/class/dmi/id` and its real path `/sys/devices/virtual/dmi/id`), and
`/usr/lib/os-release` (the real path of `/etc/os-release` on most systemd
hosts). The rest of `/proc` and `/sys` is not readable; kernel parameters
have `linux.sysctl.read`.

`..` traversal is collapsed with `posixpath.normpath` and rejected if it
escapes, a trailing-slash sentinel stops `/etc-evil` matching `/etc`,
control bytes are refused, and a non-absolute path is rejected.

**Key and password files are refused** even under an allowed root
(`LINUX_READ_DENY`, `fnmatch` patterns on the full path): `/etc/shadow`,
`/etc/gshadow` and their `-` backups, `/etc/security/opasswd`, SSH host
private keys, `/etc/ssl/private`,
`/etc/pki/tls/private`, `/etc/letsencrypt`, kubeconfigs and PKI under
`/etc/kubernetes`, `/etc/rancher`, the RKE2 / K3s server tokens,
credentials, TLS and database under `/var/lib/rancher/*/server`, the
agent kubeconfigs under `/var/lib/rancher/*/agent`, `/var/lib/kubelet/pki`,
the kubelet kubeconfig, the pod volumes under
`/var/lib/kubelet/pods` (mounted Kubernetes Secrets and service account
tokens), the etcd data under `/var/lib/etcd`, the Docker container config
files (`/var/lib/docker/containers/*/config.v2.json`), NetworkManager
connection files, `/etc/wireguard`, `/etc/ipsec.secrets`,
`/etc/ipsec.d/private`, `/etc/sssd/sssd.conf`, `/var/lib/sss/secrets`,
`/run/secrets`, any `*.key`, `*.keytab`, `*.p12`, `*.pfx`, `id_rsa`, `id_dsa`,
`id_ecdsa`, `id_ed25519` or `.pgpass` file, every Ceph keyring (`*.keyring`
and the bare `keyring` file of a monitor or OSD directory), DNSSEC
`*.private` keys, the Postfix `sasl_passwd` file and its map, the cloud-init
user and vendor data (`*user-data*`, `*vendor-data*`, the combined
`cloud-config.txt`, `obj.pkl` under `/var/lib/cloud`, and
`instance-data-sensitive.json`), `wpa_supplicant` files, `htpasswd` files,
`.netrc`, everything under `/etc/openvpn` (configs, keys and password
files), the nslcd LDAP client config `/etc/nslcd.conf` (bind password),
the Vault config under `/etc/vault.d` and its data under `/var/lib/vault`,
the MySQL maintenance login `/etc/mysql/debian.cnf`, the container
`config.json` files under `/run/containerd/io.containerd.runtime.v2.task`
and `/run/k3s/containerd` (container environment), the APT repository
logins `/etc/apt/auth.conf` and under `/etc/apt/auth.conf.d`, the systemd
credentials under `/etc/credstore` and `/run/credstore`, the RabbitMQ `/var/lib/rabbitmq/.erlang.cookie`, the
kubelet registry logins `/var/lib/kubelet/config.json`, every backup of
`shadow` and `gshadow` (`shadow-`, `shadow.bak`, `shadow~`), and every path
that contains `secret` or `credential`. The match ignores upper and lower
case. Public files next to them (`/etc/passwd`, `*.pub`, `/etc/ssl/certs`,
`/etc/ceph/ceph.conf`, `/var/log/secure`, RKE2 agent logs, pod logs under
`/var/log/pods`, Docker container logs) stay readable. A Ceph key inside a
readable file (`/etc/ceph/ceph.conf`, a log) is hidden by the `ceph_key`
redaction rule of the default policy (`redaction.md`). A `bindpw` or
`rootpw` line in a readable file (for example a copy of an LDAP client
config) has its value hidden by the `api_key` rule.

The check runs twice:

1. On the typed path, **before any SSH command is constructed**. A refused
   path never reaches the host.
2. On the **path of the file the host opened**. The read is one command
   (`build_file_read_command` / `build_log_tail_command`): the shell opens
   the file once (`3<<path>`), prints the path the kernel reports for that
   open file (`readlink /proc/self/fd/3`, every symlink followed) as one
   line of hex digits (`od -An -v -tx1`) and its size, then reads from
   the same open file (`head -c` or `tail -n` on `<&3`). The hex line
   keeps a path with line breaks or marker text in it on one line, so
   such a path cannot pose as the size line, the marker or the content;
   the handler decodes it whole and refuses a path with a control
   character. The handler runs `confine_read_path` on the reported path and
   returns the content only when it passes. Path and content come from
   one open file, so a change of the path or of a parent directory after
   the open cannot swap in another file, and a file swapped in before the
   open is reported under its own path. So a symlink under `/var/lib`
   that points at `/root/...`, at a `/proc/<pid>` file or at
   `/etc/shadow` is refused. A file deleted while open (the kernel marks
   its path `(deleted)`), an error exit and an unclear answer (no
   reported path, more than one line, a path that is not clean hex) are
   refused too. A missing file
   gives `exists=false` (`file.read`) or no rows (`log.tail`). For
   `file.read`, the reported path is checked first; then a folder, a file
   that cannot be opened and a read that fails are errors
   (`LinuxFileReadError`, with the host's error line). `log.tail` gives
   no rows for a file that cannot be opened.

Every refusal raises `PathConfinementError`. A root that is itself a
symlink on a host (for example `/var/log` pointing elsewhere) is refused
too, because the real path is outside the list. `file.read` caps content
itself (`head -c`, default 64 KiB, hard cap 1 MiB) with a `truncated`
flag, because a flat scalar dict is never JSONFlux-reduced. The default
redaction policy also hides private key blocks and password hashes in
any result (`docs/codebase/redaction.md`).

### Injection safety

Every operator-supplied value is quoted into a **fixed** command
(`shlex.quote` for paths, units and keys; explicit single quotes for the
DNS `name`, whose charset excludes the quote character). `unit`, `key` and
`name` are additionally re-validated against a strict charset before
command construction (the schema `pattern` is advisory, the handler
re-check authoritative — the proxmox method-allow-list mold); the charset
admits no shell metacharacters, so quoting is defence in depth.
Unit tests decode each constructed command and assert both the quoting and
the confinement.

### JSONFlux for set-shaped results

`log.tail`, `firewall.show`, and `mount.list` return `{rows, total}`. The
reducer detects `rows` as the single real list-valued collection (`total`
is preserved as a scalar sibling) and, above the 50-row / 4 KB threshold,
spills the set to a result handle the agent pages with
`result_query(handle_id, offset, limit)`. Below threshold the envelope
passes through unchanged.

### Secret hygiene

No op declares a `password` / `secret` parameter (a schema-pinned test
guards this; the `sysctl.read` `key` param is a kernel-parameter name, not
a secret). The read floor never reads secret material into an operation
parameter, an `OperationResult`, an audit row, a broadcast event, or a log
line; the shared SSH seam logs only command length + exit code, and hands
the command + output to the fail-closed redaction engine.

The multi-step read `linux.migration.inventory` (group `migration`,
`safe`) returns the host as one server record in the common migration
inventory shape. It only calls `linux.about` and `linux.file.read`. It lives
in `connectors/inventory/source_hosts.py`; see `connectors-inventory.md`.

## The write surface (T2)

The governed day-2 configuration + remediation tier. It turns the
state-changing moves an operator performs today over unaudited bare SSH
into governed operations that flow through the same policy / approval /
audit / broadcast / preview path every other write does. The handlers live
in `ops_write.py`; the root-elevation primitive lives in `_sudo.py`.

| op_id | group | Tier | Params | Returns |
|---|---|---|---|---|
| `linux.file.write` | `file` | `dangerous` + approval | `path`, `content`, `validate_command?`, `backup?` | `{written, path, backup_path, validated, rolled_back}` |
| `linux.service.control` | `service` | `dangerous` + approval | `action`, `unit`, `daemon_reload?` | `{unit, action, daemon_reload, ok}` |
| `linux.script.run` | `exec` | `dangerous` + approval | `script`, `interpreter?`, `arguments?`, `working_directory?`, `env?`, `secret_env?`, `timeout_seconds?`, `use_sudo?`, `script_ref?`, `expected_sha256?` | `{stdout, total, stderr, exit_code, interpreter, used_sudo}` |
| `linux.sysctl.write` | `system` | `dangerous` + approval | `key`, `value` | `{key, value, applied, dropin_path}` |
| `linux.firewall.load` | `firewall` | `dangerous` + approval | `ruleset`, `backend?`, `rollback_after_seconds?` | `{applied, backend, validated}`, plus `{rollback_id, rollback_due_at}` with the timer |
| `linux.firewall.confirm` | `firewall` | `dangerous` + approval | `rollback_id`, `install_path?` | `{confirmed, rollback_id, installed, install_path}` |

### Tier rationale

`service.control` is `dangerous` + `requires_approval=True`: a systemd action
(start / stop / restart / reload / enable / disable) is audited and
broadcast, and it declares `cannot_be_undone`: stopping the SSH service cuts
MEHO's own way into the host, and MEHO cannot start it again. The other four
are `dangerous` + `requires_approval=True` too: they write config, run arbitrary
code, change a kernel parameter, or replace a firewall ruleset — a botched
one wedges the host, so a human approves first. **None of these six is
`destructive`**: none of them deletes an irreplaceable object, so the destructive-tier
blast-radius builder gate (which refuses to park a `destructive` op without
a bound blast-radius preview) does not apply here — `file.write` is
`dangerous`, not `destructive`. The package upgrade is `destructive`; see
"OS patching".

`sysctl.write` of a key or a value that can make the kernel run a program
or write a file is a credential call: it counts at least as `dangerous`. Since release 0.50, a standing grant or a run approval covers it by its risk level in force, up to `dangerous` ([policy.md](policy.md), "The decision of a call").
A key that MEHO cannot read as a plain parameter name waits too.
`connectors/linux/op_classes.py` tells these calls apart from the params
(`sysctl_write_can_run_a_program`, registered with
`declare_credential_check`). The key check that runs before any command
(`validate_sysctl_key` in `connectors/linux/ops_host.py`) also refuses, with
a message, a key that `sysctl` would not read as a parameter name, on both
`sysctl.read` and `sysctl.write`: a key that starts with `-`, and a key with
an empty part when split at `.` and `/` (a `..` step, a repeated separator,
a separator at the start or end). `sysctl` turns the key into a path under
`/proc/sys`, so `../../etc/shadow` would read or write a file outside it. The published key schema of the two
operations stays the same. A plain tuning key with a number keeps the
rules of the op: a standing grant still covers it. The approval card shows
the key and the value (the generic params echo).

`script.run` is the **intentional arbitrary-code surface** — a typed verb
governed by approval, not an interactive shell. It exists so the aborted
first-boot script can be re-run (or a multi-step fix applied) *through* the
backplane rather than around it. It returns `stdout` as a list of lines so
a large output spills to a `result_query` handle through the JSONFlux
reducer rather than flooding agent context; `stderr` is capped inline.

`script.run` sends a fixed command over SSH, and that command holds no
value. Without sudo it is always `bash -s`; with sudo it is the fixed
`_sudo.py` command (see "Root elevation"). Everything else goes on stdin,
with and without sudo: the script, every `env` and `secret_env` value, and
the `arguments`. The interpreter gets the `arguments` as its own arguments.
The host's process list shows `bash -s` for a call without sudo, and a
script that reads stdin gets end-of-file.

### Firewall changes with a timed way back

A rule with good syntax can still cut the SSH path to the host. Then only
a console login can fix it. So `linux.firewall.load` takes an optional
`rollback_after_seconds` (60 to 1800). Without it, the load works as
before. With it, one root script (`ops_firewall_rollback.py`) runs these
steps in this order:

1. Take the host lock (`flock` on `/var/lib/meho/firewall-rollback/.lock`).
   Refuse when another timed change still waits for its confirm or its
   timer. Only one timed change can wait at a time. To tell, the script
   asks systemd whether the other timer still waits or its restore runs,
   and it also checks the saved end time. So a change of the host clock
   does not let a second change start.
2. Save the live rules to `/var/lib/meho/firewall-rollback/<rollback_id>/`
   (a root-only folder) and check the syntax of the saved file. The nft
   copy starts with `flush ruleset`, so loading it replaces the rules. For
   iptables, each table that the new rules use but the live rules do not
   goes into the saved copy as an empty table. So loading the saved copy
   also clears a table that the new rules added.
3. Check the syntax of the new rules.
4. Start a timer with `systemd-run --on-active=<seconds>`. When it ends, it
   takes the lock, loads the saved rules and writes a `restored` mark.
   It waits for the lock as long as a load or a confirm holds it, and it
   loads nothing without the lock.
5. Load the new rules.

If the save or the timer fails, the script stops before any change and the
call is an error. A host without systemd or `flock` is refused. If the load
itself fails (iptables can stop after some tables are in), the script loads
the saved rules at once. Only when that works does it stop the timer. If it
does not work, the timer stays and tries again when it ends. The answer
adds `rollback_id` and `rollback_due_at` (UTC, from the host clock).

`linux.firewall.confirm` keeps the new rules:

- It opens a **new** SSH connection, not one from the pool. A pooled
  connection stays open under the new rules, so it proves nothing.
- It holds the same lock as the load and the timer, so it never runs at
  the same time as the restore.
- It refuses an unknown `rollback_id`, a timer that already ran, and a
  timer that ends in less than 20 seconds. It checks the time left again
  right before it stops the timer. The error says whether the old rules
  are back or coming back.
- It writes a `keep` mark, then stops the timer. The restore does nothing
  when it finds `keep`, so a restore that started just before the stop
  cannot undo the confirm. With `install_path` it first checks the new
  rules, then writes them to that file, so they survive a reboot. The path
  must be inside the write roots of `linux.file.write`. An existing file
  keeps its mode.

`linux.firewall.confirm` is `dangerous` with `requires_approval=true`, so
a person approves the confirm too. Pick a timer long enough for
the checks and for that approval. If the approval comes too late, the
confirm refuses and the old rules come back by themselves.

### File mode and owner (`file.write`)

`file.write` writes the new content to a temp file in the same folder,
then renames it over the old file. The temp file starts as `0600`. When the
file already exists, the script copies the old file's mode and owner onto
the temp file before the rename. So a `0644 root:root` file stays
`0644 root:root`, and a daemon that reads it as a non-root user can still
read it. If the copy fails, the script stops before the rename: the old
file stays as it was and the op returns `written: false`. A new file is
created `0600` and owned by root. If a non-root service must read a new
file, change its mode afterwards.

`linux.file.write` writes regular files only. A write whose path is a link
(of any kind: to a file, to a folder, or to nothing), a folder, a device
or another thing that is not a regular file is refused. The script looks
at the name in the real folder (see below) before any copy, backup or
rename. The op ends as an error with a fixed sentence: the path is not a
regular file, and nothing was changed. A path where nothing is there is
written as a new file. So a backup is always a copy of a regular file.

**One write per host at a time.** The script first takes the lock of the
host, with `flock`, and holds it until its last step. So two
`linux.file.write` calls to one host never run at the same time, with or
without a `validate_command`.

- The lock file is `/root/.meho-file-write.lock`. The script runs as root,
  opens the file for writing and gives it mode 0600. The file is outside
  every write root, so no `linux.file.write` can name it. It stays on the
  host after the write. No file is made next to the written file.
- The script itself holds the lock until it ends, also when MEHO's call has
  ended or timed out. A write that died holds no lock.
- Two writes to different folders of one host run one after the other. A
  second write waits for up to 5 seconds. Then it is refused, and the file
  is not changed: the error says that another `linux.file.write` to this
  host is running, and its `remediation` says to send the same call again.
  A call that is sent again is a new call and waits for approval again.
- The target host needs the tool `flock` (in util-linux and in busybox). A
  host without it is refused with a fixed sentence, and the file is not
  changed.
- When the lock file cannot be opened for writing (for example on a
  read-only root file system), the write is refused with a fixed sentence,
  and the file is not changed.
- The `validate_command` does not get the lock. A process that it leaves
  running does not hold it.
- MEHO keeps its own `linux.file.write` calls apart.

**The real folder of the file.** Right after the script has the lock, it
finds the real folder of the file one time: the folder of the path, with
every link resolved (`cd -P`). The script stays in that folder. Every later
step works on that folder and the file name in it: the new file, the saved
copy, the rename, the check, the rollback and a removal. No later step reads
the path text of the call again. So a link in the path that points somewhere
else during the write changes nothing: no file outside the real folder is
changed or removed.

- The script reads the real path of the folder, and of each write root,
  with every byte. When one of them holds a line break or another control
  sign, the write is refused with a fixed sentence. Nothing is changed.
- MEHO passes the write roots to the script. The real folder must be inside
  one of them. Each root is resolved the same way, and the compare keeps the
  folder boundary. A write whose real folder is outside the write roots is
  refused with a fixed sentence, also when a link inside a write root points
  there. Nothing is changed. The check of the path text in MEHO, before any
  SSH command, stays as it is.
- A path that leads to the lock file, or to a file in the folder of the lock
  file, is refused with a fixed sentence. Nothing is changed, and the lock
  file stays the same file.
- The `validate_command` gets the real path of the file as `MEHO_FILE`. It
  runs in the folder where the script started.
- The answer says `rolled_back: true` only when the old state is back in
  the real folder.
- A message that says where the old content is says "the folder where the
  write started". It names no folder that the script read on the host.

Every move in the script names the exact file (`mv -T`). So a file is never
moved into a folder that is at its destination.

**The old file during a check.** With a `validate_command`, the script first
copies the old file to a name of its own in the same folder
(`.meho-keep.XXXXXX`, made by `mktemp`). It does this also with
`backup: false`. Each write has its own name, so two writes to one file
never use each other's copy.

- The check fails: the kept copy is moved back to the exact name of the
  file in the real folder, and only then the answer says
  `rolled_back: true`. A new file is removed.
- The check passes: with `backup: true` the kept copy is moved to
  `<file>.meho.bak`. With `backup: false` it is removed, and the script
  checks that it is gone, so no extra file stays.

Without a `validate_command`, a backup is copied to a new name of its own in
the real folder (`.meho-keep.XXXXXX`) and then renamed to `<file>.meho.bak`,
before the write. The rename replaces what has the backup name, a link
too. So the copy never writes through a link at the backup name.

`backup_path` names the backup only when it is on the host after the call:
the script prints a status line after the backup is in its place, and the
handler looks for that whole line. A new file has no backup, so
`backup_path` is `null`. With `backup: false` it is `null` too. After a
failed validation the write made no backup, so `backup_path` is `null` then
as well.

When the old file cannot be copied (for the backup or for the check), or
the backup path is a folder, the script stops before the new content is
written. The op ends as an error with a fixed sentence of MEHO: the file
was not changed. The sentence holds no text from the host, so the caller
sees it although `file.write` hides host text.

The script says what happened only after the step has worked. So these
cases end as an error with a fixed sentence, never as `rolled_back: true`
or as a named backup:

- The check fails and the kept copy cannot be moved back: the error says
  what has the name of the file now, as far as the script can tell (a
  folder, nothing, or a file whose content MEHO has not checked). It also
  says that in the folder where the write started, a file whose name starts
  with `.meho-keep.` holds the old content. When the script does not find
  that copy any more, the error says that the copy is gone. The kept copy is
  never moved into a folder that has the name of the file.
- The check fails and the new file cannot be removed: the error says that
  a folder has the name of the file now, or that MEHO has not checked what
  the file holds.
- The check passes and the kept copy cannot be moved to the backup name:
  the new content is written, and the error says that in the folder where
  the write started, a file whose name starts with `.meho-keep.` holds the
  old content.
- The check passes, no backup was asked, and the kept copy cannot be
  removed: the new content is in place, and the error says that in the
  folder where the write started, a file whose name starts with
  `.meho-keep.` holds the old content.

The sentences never name the file or a folder, so no file name from the
request and no folder name from the host reaches the answer or the audit
row.

The validate command writes to stderr. So nothing it prints can look like a
status line of the script.

### Put a secret in a file (`secret.move` to `linux:`)

`linux.file.write` takes the file content as a parameter, so the caller must
know it. It is the wrong tool for a secret. The secret broker has a `linux`
store for this (write side only): `secret.move --to
'linux:<target>/<absolute path>#<owner>'`. It writes only inside the home
directory of `<owner>` (MEHO reads it from the host), and only as the owner:
`<owner>` is a normal user, never `root` and never a system user (a user id
below the host's first normal user id). The file gets mode 0600, and a missing parent
directory gets mode 0700. The value goes over the SSH channel's standard
input through the same sudo helper as `file.write`, and never appears in a
result, an audit row, a preview, a log line or an error. It refuses places
outside a home (`/etc`, `/run`, `/usr`, `/var/lib`, `/opt`, `/srv` and the
system folders), places in a home that the system runs or reads for logins
(for example a `.ssh` folder, `.config/systemd` or `.bashrc`, compared in
lower case), a home that does not exist, a link in
any folder of the path below the home, and a target that is not a
`linux-ssh` target. A person approves each move. The approval card names the
target, its host and its port, and the approved run writes only to that
target, host and port. The ref
grammar and the full rules are in
[connectors-secret-broker.md](connectors-secret-broker.md), "The `linux:`
store".
Code: `connectors/linux/secret_endpoint.py` and
`connectors/linux/secret_sink_target.py`.

### Root elevation

Every write that needs root funnels through `_sudo.py`'s
`run_remote_bash_with_sudo`, a **byte-identical copy** of the rke2 safe-sudo
primitive (only the module docstring and the family-scoped structlog event
name are adapted; the rendered wire shape must not drift between families).
The sudo password is streamed as the last stdin line after the exact script
bytes — `head -c <N>` consumes exactly the script, so `sudo -S` reads only
the password line and it never lands in the remote `argv`, the shell
history, `ApprovalRequest.params`, the audit row, a broadcast event, or a
log line. A `sudo_password` containing a control character (`\n` / `\r` /
`\x00`) is rejected **before** the connection opens. The password resolves
from the target's Vault secret (`sudo_password`, then `password`); the
copied sudo path records no flight-recorder span (it logs lengths + exit
code only).

### Split preview posture

The two credential-bearing writes and the two non-secret writes preview
differently, by design:

- `linux.file.write` (`content`) and `linux.script.run` (`arguments` /
  `env`) can carry secret material in their params, so they are declared
  `credential_write` in `linux/op_classes.py` —
  the broadcast collapses their params to aggregate-only — and
  `preview_operation` returns `preview_unavailable` for them (the
  credential-class exclusion in `_is_previewable`), because the request-time
  preview's `redacted_body` slot cannot scrub a structured secret. Their
  reviewer preview is instead a **bespoke park-time `proposed_effect`**
  (`register_preview_builder`, fail-soft). For `file.write` it shows the
  path + backup path + validate command and **the new file body** (see
  "What the approver of `file.write` reads" below). For `script.run` it
  shows interpreter + the argument words +
  each `env` name **with its value** + the `secret_env` **reference mapping**
  (`ENV → <vault-path>#<field>`, the non-secret Vault pointers) + working
  directory + sudo intent + timeout, and **the script itself** (see "What the
  approver of `script.run` reads" below) — never the resolved `secret_env`
  values.
- `linux.sysctl.write` and `linux.firewall.load` carry no secret, so they
  register **no** bespoke builder and stay previewable via
  `preview_operation` on the generic params-echo default. For
  `firewall.load` this is the point: the reviewer sees the full ruleset
  before approving.

### What the approver of `file.write` reads

The file body is the change that waits for approval, so the card shows it
(`content_preview_fields` in `linux/script_preview.py`). The fields are the
script fields under `content*` names: `content`, `content_bytes`,
`content_pages`, `content_sha256`, `content_values_hidden`,
`content_truncated` and `content_unavailable`. The same two hiding passes
run as for a script. A config file often holds `password: x` or
`requirepass x`, which those passes keep, so a third pass runs first: on a
line `name: value`, `name = value` or `name value` (the name may be quoted
or follow `export` or a YAML list `- `) whose name looks like a secret
name, the whole value is hidden, also when it holds the marker text. A
value that goes on over more lines is hidden whole, and its other lines are
left out: the lines indented more than the name's line (a YAML block
`password: |`, a value on the next line, a nested map), the lines up to a
closing quote when the value opens one (to the end of the body when none
closes it), and the lines after a line that ends with `\`. A
body that is not valid UTF-8 shows `content_unavailable`. `content` is person-only (`register_person_only_preview_keys`): the
agent's own `preview_operation` answer and every read of the stored request
by an agent or a token keep the size, page count and hash, not the text.
The card holds page 1 (64 KiB); a longer body is marked
`content_truncated`.

### What the approver of `script.run` reads

For `script.run` the script body is the change that waits for approval, so
the approver reads it. `linux/script_preview.py` builds these preview fields:

| Field | What it holds |
|---|---|
| `script` | The script text. Values that look like secrets are replaced by a marker, in two passes. First the shell-aware command-line hider that the `k8s.job.create` preview uses (`redaction/command_line.py`, `hide_shell_script`): the value of a `NAME=VALUE` whose name holds a secret word (`PGPASSWORD=...`, `export AWS_SECRET_ACCESS_KEY=...`), the value after a secret flag (`--password x`), the password in `curl -u user:password` and in a URL, tokens with a known vendor prefix. In a script, `-p` is a secret flag only for `sshpass`, `mysql*`, `mariadb*`, `mongo*` (`mongosh`, `mongodump`) and a command with the word `login` (`docker login`, `podman login`, `helm registry login`), also with the value glued (`mysql -pVALUE`), so `mkdir -p`, `cp -p`, `ssh -p 22` and `docker run -p 8080:80` stay as they are. This list is narrower than the `k8s.job.create` rule, where `-p` is a secret flag after any program. A password glued to `-u` (`curl -uuser:password`) is hidden in a script too. A new line ends a command, but a line continuation (a `\` at the end of a line) does not: the value of a flag may be on the next line. Then the packaged default redaction policy (`docs/codebase/redaction.md`): a bearer token, a JWT, a private key block, a quoted `"password": "..."` pair. Any change counts as hidden. The hidden text is cut into pages of 64 KiB, so a secret that crosses a page border is still hidden; the preview holds page 1. |
| `script_pages` | How many pages the shown text has. |
| `script_bytes` | The size of the full script in UTF-8 bytes. |
| `script_sha256` | The SHA-256 of the full script as it runs, to compare with a reviewed copy. Left out when values were hidden: with the rest of the text in view, the hash would let a reader test guesses of the hidden value. |
| `script_values_hidden`, `script_truncated` | `true` when the shown text differs from the script that runs. `script_truncated` means the text has more than one page. |
| `script_unavailable` | Set, with no text and no hash, when the redaction pass fails. |
| `script_ref` | The optional `script_ref` param: where the reviewed copy lives. |
| `script_check` | `matches` or `does not match`, when the caller sent the optional `expected_sha256` param. |

The hiding pass runs in a worker thread (`asyncio.to_thread`), so the backend
keeps answering other requests while it works. In `preview_operation`
with the `PREVIEW_TYPED_WRITES` switch on, the preview builder of a credential
write runs only for a caller whom the policy does not refuse.

Next to the script fields, `ops_write.py` (`_linux_script_run_preview`) adds:

| Field | What it holds |
|---|---|
| `env_var_names` | The `env` names, sorted. |
| `env` | Each `env` name with its value, sorted by name, each value as the handler exports it. An `env` value can change which code the script runs (for example `TAR_OPTIONS` or `GIT_SSH_COMMAND`), so the approver reads every one. Person-only (see below). |
| `env_note` | One line: the approver sees every env value; put secrets in `secret_env`, not in `env`. Person-only (see below). |
| `secret_env` | The `ENV → <vault-path>#<field>` references, never a value. |
| `arguments` | The words the interpreter gets after the script path: `arguments` split at spaces, tabs and line breaks (the wrapper expands `$args` unquoted), each word quoted for the shell and joined by one space. A word of printable characters gets `shlex.quote`; a word with a control character or an invisible format character (a right-to-left mark) gets bash `$'...'` quoting with that character as an escape (`\x1b`, `\u202e`), so it cannot change how the card looks. `\xNN` is one byte in bash, so a character from 0x80 up is always a `\u` escape. Values that look like secrets are replaced by a marker (the script pass). |
| `argument_bytes`, `argument_count` | The size of `arguments` in UTF-8 bytes and the number of words. |
| `arguments_values_hidden` | `true` when a value in the words was replaced. |
| `arguments_note` | One line when a word holds `*`, `?` or `[`: the host may replace it with matching file names. |
| `arguments_unavailable` | Set, with no words, when the redaction pass fails. |

The params check (`_check_script_size`) refuses `arguments` over 64 KiB
(`ARGUMENTS_MAX_BYTES`) or with a lone surrogate (no UTF-8 form), before
the call can wait, so the card always holds every word. `arguments` with a
NUL byte are refused before the wait (`_refuse_nul_byte`) and by the run:
bash drops a NUL byte, so `--pass\x00word` would run as `--password` and
pass the secret check.

A call whose `arguments` hold a value that looks like a secret is refused
before it waits for approval (`_refuse_secret_in_arguments`, the same rules
as the script text), as is an `env` value with a secret shape: the approver
reads every argument. The check and the card read the words the interpreter
gets, each quoted for the shell (`arguments_have_secret_shape`): a line
break between `--password` and its value is a space, and `;` or `|` in a
word is plain text, not a new command.

The params hash of the approval request covers `env`, so the approved run
uses the `env` values on the card: an approval or a run with other values is
refused (`ParamsMismatchError`).

**Who sees the `env` values.** `env` and `env_note` are person-only card
fields (`register_person_only_preview_keys`, always on for this op). A
person who opens the request in the console approval window sees every
value, and so does `meho approvals show` with a person's sign-in. The MCP
approval tools (`meho_approvals_get`, `meho_approvals_list`) read the
stored request through `proposed_effect_for_agent`, which drops these two
keys: an agent gets `env_var_names` only, also for a request another
principal sent. The REST approval list and detail follow the same rule
for `linux.script.run`: a person's login gets the values, and a read by an
agent or a token (an agent, service or runner login) shows the names only.
The agent's own `preview_operation` answer (with `PREVIEW_TYPED_WRITES` on)
has `env_var_names` only too: the builder adds `env` and `env_note` only
when `ctx.agent_preview` is false.

**The script gets the card's value.** The wrapper
(`build_script_run_wrapper`) decodes each `env` and `secret_env` value with
a command substitution, which drops line breaks at the end. Right after it,
the wrapper adds the same number of line breaks back as `$'\n'`. No
pattern is matched, so the host's locale (also a multibyte one such as
`zh_CN.GBK`) cannot change the bytes: the script gets each value byte for
byte as the card shows it, also a value that ends in line breaks or is
empty. A value cannot hold a NUL byte. A call with an `env` value or a
`secret_env` reference that holds one gets the bad-input answer of every
call (`invalid_params`, see `error-message-shape.md`) before it can wait.
The op's own check before the wait (`_refuse_nul_byte`) refuses such a
value too, and the run refuses a value read from Vault with one, before
the script starts.

**No secret in `env`.** The card shows every `env` value, so the op's check
before the wait for approval (`_refuse_before_wait`, registered with
`register_park_check`; its part `_refuse_secret_in_env`) refuses a call when an `env` name holds a secret
word (the command-line rule `is_secret_shaped_name`: `PASS`, `PWD`,
`SECRET`, `TOKEN`, `KEY`, `CREDENTIAL`, `AUTH`, also inside a longer name)
or an `env` value has a secret shape (`has_secret_shape`, the rules that
hide secrets in the script text: a password in a URL, a JWT, a bearer
token, a private key block, a token with a known vendor prefix, a secret
on a command line). The answer is `refused_before_approval`; it names the
`env` name, never the value, and asks for `secret_env`. No approval request
is stored. A plain value such as `TAR_OPTIONS=x` still waits.

When `expected_sha256` is set and the script does not match it, the handler
refuses to run the script. The preview lives only in the approval row's
`proposed_effect`; the audit row keeps only the params hash, and the
broadcast stays aggregate-only for this `credential_write` op.

The console approval modal shows the text as code in a "Script to run"
block (`ui/templates/approvals/_script.html`), with the hash, the reviewed
copy and the check. `meho approvals show` and the `meho approvals approve`
prompt print the same block, one line per script line
(`cli/internal/cmd/approvals/script.go`). The `env` values show in the
preview fields: the console table renders them as JSON, and the CLI prints
the preview as JSON made safe for the terminal (`output.SafeLines`), so a
control character in a value shows as a visible escape (`\u001b`). The MCP
approval tools return the card without `env` and `env_note` (see above).

**Longer than one page.** `linux.script.run` accepts a script of at most
1,048,576 bytes (1 MiB, `SCRIPT_MAX_BYTES`): a larger one is refused when
the request is made, before it waits for approval, by a params check
(`_check_script_size`) with a plain text. The schema has `maxLength` too, so
a client sees the limit. It counts characters and the check counts bytes.
When both fail, the plain text replaces the schema error
(`operations/_validate.py`, `params_errors`). While the request waits, the
approver reads every page: `GET /api/v1/approvals/{id}/script?page=N`
(same access as `GET /api/v1/approvals/{id}`), `meho approvals show <id>
--script-page N`, and the "previous page" / "next page" links of the console
block. All three use `operations/approval_script.py`, which decrypts the
stored script without deleting it (`approval_handoff.read`; only the
approved run uses `consume`), hides secret values over the whole script and
then cuts pages (`shown_script`). The redaction pass runs once per request,
in a worker thread and not in the event loop. Its result holds no secret
values; the last 8 are kept in memory, so reading the other pages does not
run it again. The checksum is of the whole script and is the same on every
page; with hidden values no page shows one. After the decision MEHO no
longer keeps the script: the REST read answers 410 with a plain sentence,
the console block has no page links and says that only page 1 is shown, and
a page link of a modal opened before the decision shows that sentence. A
stored script that MEHO cannot decrypt gives 409 (REST) or a plain sentence
(console), not a server error. A script that is not valid UTF-8 (a lone
surrogate) is refused when the request is made, with a plain text. The
console shows control and format characters of the script (an escape code,
a right-to-left override, a zero-width space) as visible marks such as
`\u202e`, the same set the CLI escapes (`ui/templating.py`,
`visible_marks`). There is no MCP tool for it.

`meho approvals approve <id>` with one id shows a short block first: the
size, the SHA-256, the reviewed copy, the check, and where to read the
script. It then asks "Type yes, or the script's SHA-256, to approve."
`yes` approves from a terminal only; on a pipe only the matching SHA-256
approves. A wrapper script of a person can pass the reviewed copy's
SHA-256: `printf '%s\n' "$REVIEWED_SHA256" | meho approvals approve <id>`.
There is no `--yes` flag (`approve_script_check.go`). A request that
runs a script is approved on its own, with one id: with several ids and
with `--in-order`, approve does not ask about it and sends no decision
for it.

### Approval + secret hygiene

No approval logic lives in any handler: the dispatcher parks a `dangerous`
+ `requires_approval` op and the handler body runs only on the
`_approved=True` resume path. Approval is a human-only decision — there is
no MCP decision path for it. No op declares a `password` / `secret`
parameter. Every operator-supplied value is `shlex.quote`d or base64-carried
into a fixed command, and `file.write` confines its `path` under its
own write-root allow-list (`/etc`, `/var/lib`, `/run`, `/opt`, `/srv`,
`/usr/local`) — `/proc` / `/sys` (the sysctl op's job) and `/var/log` are
deliberately not writable here.

**Operator rule (shared-machinery caveat):** do not put a bare secret in
`content` / `arguments` / `env`. Both ops are credential writes: MEHO keeps
their params encrypted, for the one approved run (the custody row of
`approval_handoff.py`), and leaves `ApprovalRequest.params` empty. The row
is deleted when the request runs or ends without a run. The `script.run`
approval card shows every `env` value to the approver, and a secret-looking
`env` name or value is refused (see above). For `script.run`, pass the credential by
reference via `secret_env` (below) — the backplane resolves it server-side at
run time, so the value never touches the params.

### Server-side secret injection (`secret_env`)

`script.run` is `safety_level=dangerous`, `requires_approval=True`, and pinned
`credential_write`: its `script` / `arguments` / `env` are base64-carried on
the wire, and the params of the waiting call are kept encrypted for the one
approved run (not in `ApprovalRequest.params`). But the approval card shows
the script and every `env` value, so a script must not *receive* a
credential through `arguments` / `env`. The only server-side secret resolution the
connector otherwise performs is the sudo password (`_resolve_sudo_password`,
read from the target's own Vault secret) and the SSH auth material.

The anti-pattern this replaces: passing a non-secret Vault *path* as an
argument and resolving it **on the host** — which requires a Vault CLI and a
Vault token to be present on the target (a live credential parked on a third
host), exactly the un-governed footgun this connector exists to retire.

`secret_env` closes that gap. It is an optional object mapping
`ENV_NAME → "<vault-path>#<field>"`:

- **Reference shape.** `<vault-path>` is a logical KV-v2 path under the
  `secret` mount — the same convention `load_vault_secret_data` accepts for the
  connector (**not** an API-path-shaped `secret/data/…`). The path must sit
  under the caller's tenant path (`tenants/<tenant_id>/` with the default
  `VAULT_KV_TENANT_SCOPE_PREFIX`); `check_param_secret_ref` refuses any
  other path before the Vault read, and the call answers
  `vault_credentials_read_error`. `#<field>` names the field within that
  secret. Each
  `ENV_NAME` must be a valid POSIX identifier, must not start with a digit,
  must not be a reserved name (see "Reserved env names" below) or a name
  already declared in `env`, and the mapping is bounded (≤ 32 entries).
- **Checked before the call waits for approval.** The `secret_env` schema
  carries `propertyNames` (the POSIX name pattern and a `not` rule for the
  reserved names) and `maxProperties: 32`.
  The dispatcher checks the schema before the policy gate, so a bad or
  reserved name or too many entries fail at once with `invalid_params`, and
  no approval is asked for. The pattern ends with `(?![\s\S])`, not `$`, so a
  name with a trailing newline also fails here. The handler
  (`_validate_secret_env`) still checks every rule at run time. The clash
  with `env` and the reference shape are checked only there.
- **Resolution at execution time only.** The value is resolved when the handler
  runs — the `_approved=True` resume path (or a non-parking dispatch) — never at
  park time. Each field is read through the connector's single Vault seam
  (`_resolve_secret` → `load_vault_secret_data`, reused, not forked) under the
  **dispatching operator's** identity / tenant scope — the same scoping the
  sudo-password resolution uses — then injected into the remote wrapper as an
  env var exactly like `env` (base64-carried, `umask 077` temp handling).
  Reads are de-duplicated per path.
- **Never persisted.** `ApprovalRequest.params`, the audit params, and the
  broadcast payload carry only the `ENV → <vault-path>#<field>` mapping; the
  resolved value never enters params, the `OperationResult`, the park-time
  preview, or a log line. The park-time bespoke preview echoes the reference
  mapping (a non-secret pointer) so the reviewer can see *which* credential each
  env var will receive, but no value exists at park to leak.
- **Fail closed.** A missing field, a forbidden / API-path-shaped path, or any
  Vault resolution error raises a structured error **before** any remote
  command is built or run (no partial execution). The error names the `ENV`
  and the `<vault-path>#<field>` reference — never a resolved value.

`secret_env` is `script.run`-scoped; the connector has no `command.run` verb
to extend it to.

### Reserved env names (`env` and `secret_env`)

The approver of `script.run` sees the script and each `env` name with its
value, but never a `secret_env` value: MEHO reads it from Vault only at run
time. So a `secret_env` value must not change which code runs. `env` and
`secret_env` refuse the same reserved names:

- the wrapper's own shell variables: `tmp`, `args`, `f`;
- names that control how a shell starts or splits words: `ENV`,
  `SHELLOPTS`, `BASHOPTS`, `PS4`, `IFS`, `GLOBIGNORE`, `CDPATH`,
  `PROMPT_COMMAND`, `ZDOTDIR`, `HOME`;
- bash variables whose assigned value bash evaluates as arithmetic:
  `HISTCMD`, `OPTIND`, `RANDOM`, `SRANDOM`. An arithmetic value can run a
  command, so the wrapper's own `export` line would run it;
- names that control where commands and libraries are found: `PATH`,
  `GCONV_PATH`;
- Java start options: `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`,
  `_JAVA_OPTIONS`;
- every name that starts with `BASH_` (for example `BASH_ENV`), `LD_` (the
  dynamic loader, for example `LD_PRELOAD`), `PYTHON`, `PERL`, `RUBY` or
  `NODE_`.

Names are case-sensitive, so `TMP` or `bash_env` stay allowed. Both schemas
carry the list under `propertyNames` → `not`, so the dispatcher refuses a
reserved name with `invalid_params` before the call waits for approval. The
handler (`_check_env_name`, used by `_validate_env` and
`_validate_secret_env`) checks the same list again at run time. The list
lives in `_RESERVED_ENV_NAMES` and `_RESERVED_ENV_PREFIXES` in
`connectors/linux/ops_write.py`. A script that needs one of these names sets
it in its own body, where the approver reads it.

## OS patching (`ops_packages.py`, `ops_packages_write.py`, `ops_power.py`)

Four ops patch a host with its own package manager. One implementation
serves `apt` (Debian, Ubuntu), `dnf` (Fedora, the EL family) and `zypper`
(SUSE). A fixed script finds the manager by the commands on the host, in
that order. A host with none of the three is an error (`unsupported`), never
an empty list. The scripts and parsers are in `packages_parse.py`.

| op_id | group | Level | Params | Returns |
|---|---|---|---|---|
| `linux.packages.installed` | `packages` | `safe` | — | `{rows, total, manager}` |
| `linux.packages.updates` | `packages` | `safe` | — | `{rows, total, manager, security_known, reboot_required}` |
| `linux.packages.upgrade` | `packages` | `destructive` + approval | `security_only?`, `packages?` | `{target, manager, security_only, upgraded, not_pending, ok, reboot_required, reboot_note, output_tail}` |
| `linux.power.reboot` | `power` | `dangerous` + approval | `delay_minutes?` (1–60, default 1), `reason?` | `{target, scheduled, delay_minutes, reason}` |

**The reads** run as the login user, with no sudo, and use the host's
package cache; they do not refresh it (`apt list --upgradable`,
`zypper list-updates`). `dnf repoquery --upgrades` may fetch repository data
into the login's own cache when it is out of date. Installed packages come
from `dpkg-query` or `rpm -qa`. Every line must have the shape the manager
writes, and a name, version and architecture must match a strict character
set; any other line, a missing section, or a non-zero exit is an error
(`malformed` or `read_failed`). An empty list of installed packages is an
error too. Large lists spill through JSONFlux.

- `security`: `apt` names the suite of each update; a `-security` suite
  means `true`. `dnf` reads `dnf updateinfo list --updates` (the `dnf` 4 and
  `dnf` 5 layouts): `true` for a security advisory, `false` for another
  advisory, `null` when no advisory names the package. `zypper`'s update
  list does not say, so it is `null` there. `security_known` is `false`
  when the host gives no security data at all. A `dnf` host with nothing
  pending lists no advisory, so it is `true` there; a `zypper` host is
  always `false`.
- `reboot_required`: `apt` hosts: `true` when `/var/run/reboot-required`
  is there, `false` only when `update-notifier` (which writes that file) is
  installed. `dnf` hosts: `needs-restarting -r` (exit 1 or 0), only when the
  command is there. `zypper` hosts: `zypper needs-rebooting` (exit 102 or 0).
  Anything else is `null`: MEHO never guesses `false`.

**The upgrade** declares all nine facts. An upgrade replaces package files
and keeps no copy, and `dnf` or `zypper` may remove a package that a new one
replaces: `deletes` and `cannot_be_undone` are true, and `interrupts_service`
is true (packages restart services). So the rule table gives `destructive`,
and MEHO's rules for that level apply: the caller passes the `preview_hash`
of `preview_operation`, and every call waits for a person.

Its preview builder (`blast_radius=True`) reads the pending updates the
same way as `linux.packages.updates`, applies `security_only` and
`packages`, and lists each package with its current and new version in the
"what else is affected" block. The object of the block holds the sorted
exact-version words (`name:arch=version`). Right before the approved run
MEHO builds the card again and refuses the run when that list changed
(`object_changed_since_approval`). The run then installs exactly the versions
on the card (`approved_preview`), with no read of its own:

- `apt`: `apt-get install -y --only-upgrade name:arch=version` (no
  architecture for `all`), with `DEBIAN_FRONTEND=noninteractive`, the old
  config files kept, and a two-minute wait for the package lock;
- `dnf`: `dnf -y upgrade name-version.arch`;
- `zypper`: `zypper --non-interactive install --no-recommends name.arch=version`.

`security_only` on a host that does not mark security updates (`zypper`,
or `dnf` with pending updates but no advisory data) is refused instead of
guessed. On a fully patched `dnf` host it installs nothing. A package
name must match `PACKAGE_NAME_PATTERN` (a letter or digit first, then
letters, digits and `+ . _ -`), so no name can carry a shell sign or be
read as an option; every word is also `shlex.quote`d. The command runs under
sudo through `_sudo.py`, with stdin closed, and its exit code is read from a
marker line. A non-zero exit, a missing marker or an SSH timeout (30
minutes) is an error, never `ok=false`; on a timeout the host may still be
installing. The answer gives the reboot check run after the install. **The
upgrade never reboots the host**; its preview and answer say so
(`reboot_note`).

**The reboot** runs `shutdown -r +<minutes> [reason]` under sudo. The
command returns at once and the host goes down later, so the answer arrives
before the SSH connection drops (the `winsrv.power.reboot` way). A
`shutdown` that exits non-zero is an error: no reboot is scheduled. The
reason is plain text (a letter or digit first, then letters, digits, spaces
and `. , : ; _ ( ) / + -`). It is `dangerous`: the host comes back, so it
is not `cannot_be_undone`; it interrupts running work.

Both writes are declared root shells (`declare_root_shell`): a run
approval never covers them.

## Key types

- `LinuxSshConnector` (`connectors/linux/connector.py`) — the connector
  class; `fingerprint` / `probe` / `about` / `execute` /
  `register_operations` plus the per-op bound-method shims, and the
  `parse_os_release` / `parse_fingerprint_output` / `_derive_vendor`
  parse helpers.
- `LinuxOp` (`connectors/linux/ops.py`) — the frozen op-metadata
  dataclass mirroring `Rke2Op`; `LINUX_OPS` is the merged registration
  tuple, `LINUX_WHEN_TO_USE_BY_GROUP` the curated group blurbs,
  `normalise_json_rows` the `{rows, total}` envelope helper, and
  `ensure_path_under_root` / `confine_read_path` / `LINUX_READ_ROOTS` /
  `LINUX_READ_FILES` / `LINUX_READ_DENY` / `PathConfinementError` the
  confinement primitives.
- Per-domain op modules: `ops_file.py` (file.read / log.tail),
  `ops_host.py` (service.status / sysctl.read / dns.lookup),
  `ops_diagnose.py` (tool.which / identity.show / http.head),
  `ops_user.py` (user.password_status),
  `ops_firewall.py` (firewall.show), `ops_storage.py` (mount.list) — each
  ships its handler, command builder, output parser, and `LinuxOp` rows.
- `ops_firewall_rollback.py` — the timed load of `firewall.load` and the
  `firewall.confirm` op (`FIREWALL_ROLLBACK_OPS`).
- `ops_write.py` — the five write verbs (`WRITE_OPS`), `LINUX_WRITE_ROOTS`
  / `confine_write_path`, the `secret_env` checks and the two park-time
  preview builders (`register_linux_write_previews`).
- `ops_packages.py` / `packages_parse.py` — the two package reads, the fixed
  scripts and the parsers (`read_pending_updates`, shared with the upgrade).
- `ops_packages_write.py` — `linux.packages.upgrade` and its preview
  builder; `ops_power.py` — `linux.power.reboot`.
- `_sudo.py` — `run_remote_bash_with_sudo`, the root-elevation primitive.
- `op_classes.py` — declares `linux.file.write` and `linux.script.run` as
  `credential_write` for the broadcast classifier.

## Control flow

1. `_eager_import_connectors` imports `connectors/linux/`, which registers
   the v2 triple + wildcard synchronously and queues
   `register_linux_typed_operations`.
2. At lifespan startup, `run_typed_op_registrars` invokes the registrar →
   `LinuxSshConnector.register_operations()` upserts every `LINUX_OPS` row
   into `endpoint_descriptor` (idempotent across restarts), resolving each
   op's `when_to_use` from `LINUX_WHEN_TO_USE_BY_GROUP` (fail-closed).
3. `call_operation(connector_id, op_id, target, params)` resolves the
   connector by the target fingerprint, applies auth + policy + audit +
   broadcast, invokes the bound-method handler (the dispatcher threads
   `operator` when the handler declares it), and runs the returned dict
   through the JSONFlux reducer.
4. The operator-less `execute` shim exists for chassis parity
   (windows_dns / rke2 precedent) and has no policy / audit / broadcast.

## Dependencies

- `connectors/adapters/ssh.py` — the `SshConnector` base (pool, auth,
  timeout, flight-recorder span, `_assert_reachable`).
- `connectors/_shared/vault_creds.py` — `load_vault_secret_data` /
  `strip_credential_value`.
- `operations/typed_register.py` — `register_typed_operation` /
  `register_typed_op_registrar`.
- `operations/jsonflux_reducer.py` — the 50-row / 4 KB reducer.
- `connectors/registry.py` — `register_connector_v2` + the round-trip
  boot guard.

## Known issues / follow-ups

- **`connectors-vmware-rest-guest-ops.md`** (in the private connectors repository) still names tier (b) as
  deferred; that pointer is updated to reference this built connector as
  part of the initiative wrap-up (T3), not T1.
- **Host-key verification** is inherited from the base adapter, which is
  now fail-closed (#270): a Linux target's Vault secret must carry a
  `known_hosts` pin (or the audited `known_hosts_insecure` opt-out) or
  dispatch is refused before connecting. This connector sets no host-key
  policy of its own beyond that inherited default.
- **The deny list of `file.read` and `log.tail` is a list of names.** A
  secret file with a name that is on no pattern (no `secret`, `credential`,
  `key` or `keyring` in it) under an allowed root is still readable. An
  allow list with approval for everything else would be the stronger
  design; it is not built.

- **OS patching was checked against the documented output shapes, not a live
  host.** The parsers follow the output of `apt` (Ubuntu 22.04), `dnf` 4
  (EL 9), `dnf` 5 (Fedora) and `zypper` (SUSE); a run on a sandbox host of
  each family is still to do.
- **`zypper` hosts give no security marks**, so `security_only` is refused
  there. Reading `zypper list-patches --category security` would add them.

## References

- Initiative #3359 (the `linux-ssh` family); Task #3360 (this keystone).
- Fork: #3100 / #3255 / #3298 (guest-ops branches (a) and (b)).
- Base + shared substrate: #243 / #223 (`SshConnector`), #2155
  (`secret_ref` adapter), #697 (sudo stdio hardening), #1682 (tenant cache
  key), #986 (unreachable-target discipline).
- Molds: `connectors-bind9.md`, `connectors-rke2.md`,
  `connectors-windows-dns.md`.
- v0.1-spec §3 / §4 / §6 / §7.

## Day-0 verification recipe

Readiness is an **observation, not an inference from power-on**. A
provisioning run that deploys a services host, powers it on, and applies a
couple of perimeter reach ops has proven only that the VM is *running* —
not that its in-guest day-0 configuration succeeded. For a Tools-less host
(outside the VMware-Tools guest-ops path — see
`connectors-vmware-rest-guest-ops.md`, in the private connectors repository),
this connector is the only governed channel that can look inside. This
recipe is the ordered sequence of T1 read ops a run (or an operator) issues
**at the moment it would declare readiness**, so a silently-aborted
first-boot is caught by a governed, audited read instead of an unaudited
SSH session.

It ships **no new ops** — every step is an already-shipped `safe` T1 read
verb (§ *The read surface (T1)*), or, for the functional probe, an op on
the existing `net` diagnostics connector
([`connectors-net-diagnostics.md`](connectors-net-diagnostics.md)). The
recipe is a documented contract over those verbs, not code.

Each step runs through the ordinary dispatch path (`call_operation` on the
agent surface, `meho operation call linux-ssh-1.x <op_id> --target <host>
--params '{…}'` on the CLI), so every readiness check is auth-scoped,
policy-gated, audited, and broadcast — the property an out-of-band SSH
session cannot offer.

### The ordered sequence

Cheapest-and-most-decisive first. The caller supplies the environment
specifics (the sentinel path, the first-boot log path, the unit list, the
kernel-parameter keys, the probe targets); the op ids and their decisions
are the fixed part.

| # | op (`connector_id`) | Caller params | The decision it drives |
|---|---|---|---|
| 1 | `linux.file.read` (`linux-ssh-1.x`) | `path` (completion sentinel), `max_bytes?` | Present ⇒ first-boot ran to its last line; **absent ⇒ it failed or is still running**. The cheapest decisive signal. A never-written sentinel returns `exists=false` (a legible signal, not an error). |
| 2 | `linux.log.tail` (`linux-ssh-1.x`) | `path` (first-boot log), `lines?` | The terminal "complete" line, or — when step 1 says *absent* — the `set -euo pipefail` **abort reason**: a missing NIC, an unresolvable package mirror, a red config-validate. |
| 3 | `linux.service.status` (`linux-ssh-1.x`) | `unit` (once per declared unit: DNS, DHCP, NTP, the firewall unit, NFS) | `is-active` / `is-enabled` per unit. **Any inactive ⇒ that subsystem is down even if the sentinel exists.** |
| 4 | `linux.sysctl.read` (`linux-ssh-1.x`) | `key` (e.g. `net.ipv4.ip_forward`) | The **live** value of each kernel parameter the day-0 config set — did first-boot actually enable IP forwarding, or only write a `.conf` that never took effect? |
| 5 | `linux.firewall.show` (`linux-ssh-1.x`) | — | The live ruleset (`nft list ruleset` / `iptables-save`). Confirm the **default-deny base + reach block are actually loaded**, not merely that a rules file validated. |
| 6 | `linux.mount.list` (`linux-ssh-1.x`) | — | The mount table + NFS exports (`findmnt` + `exportfs -s` / `showmount -e`). Confirm the **base NFS export the dependent hosts need is live** and the expected mount is present. |
| 7 | `net.dns_lookup` / `net.ntp_check` (`net-probe-1.x`) | dns: `name`, `type?`, `resolver?`; ntp: `host`, `port?` | **Cross-connector functional probe.** A unit being `active` (step 3) is not proof the service *answers* — resolve a name against the host's resolver, read the NTP peer — closing the gap between "unit active" and "service correct." Served by the existing `net` connector, referenced not duplicated. |

Steps 1–6 use six T1 read verbs of this connector; step 7 is a
functional probe on the `net` diagnostics connector, **not** a Linux verb.
To check name lookup from the host's own side, `linux.dns.lookup` asks
the host's resolver (§ *DNS lookup on the host*). The `net` probe
destinations must be inside
`MEHO_NETDIAG_PROBE_ALLOWLIST` or the probe is refused before any packet is
sent. `net` ships no DHCP-lease probe today; a lease-liveness functional
check would be a separate `net`-connector follow-up.

### Steps 1–3 catch the motivating failure

The failure this recipe retires: a run declared a Tools-less services host
"configured" on deploy + power-on + perimeter reach, while the host's
entire in-guest day-0 config had aborted silently — the first-boot script
wrote a completion sentinel and a log that **nothing ever read**.

- **Step 1** (`file.read` of the sentinel) reports `exists=false` — the
  single decisive signal that first-boot did not finish.
- **Step 2** (`log.tail` of the first-boot log) surfaces *why* it aborted.
- **Step 3** (`service.status` per declared unit) confirms which
  subsystems never came up.

Any one of these three, run as a governed op at the moment the run declared
readiness, would have caught the failure immediately. Steps 4–7 harden the
check beyond "did it start" into "is the configuration correct and does the
service answer." Running the recipe **retires the unaudited-SSH diagnosis
path** for the services-host case: the diagnosis that previously required an
operator to open a hand SSH session is now an ordered sequence of audited
reads any caller — human or automation — can issue.
