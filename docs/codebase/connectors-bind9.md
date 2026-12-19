# Connector: bind9 (bind9-9.x / `bind9-ssh`)

## Overview

The `bind9` connector is the typed `Connector` subclass that dispatches
operator-facing ISC bind9 operations over SSH. It is registered under
the `(product="bind9", version="9.x", impl_id="bind9-ssh")` registry
triple and is the first tier-1 child of the `SshConnector` adapter
(G0.2-T4 #243). The connector declares the range `>=9.18,<9.21`. It
covers ISC bind9 9.18 (end of life in June 2026) and 9.20 (current
Stable Release); CI runs the connector against both (Debian bookworm
and Debian trixie containers). Both expose `named -v` and `named-checkconf -p` with the same flags
and the same banner format.

The connector replaces the operator's `scripts/bind9-dns.sh` wrapper
(~700 LoC, the heaviest SSH wrapper in the inventory). The G3.4-T1
(#587) skeleton ships only the `bind9.about` canary op, the safe-sudo
primitive, the fingerprint, and the probe; T2 (#588) adds the read
op group, T3 (#589) adds the atomic-apply primitive plus
`bind9.record.add` / `bind9.record.remove`, T4 (#590) adds the
config-write group, and T5 (#591) ships the CLI verbs + E2E
acceptance suite + onboarding doc.

Source: `backend/src/meho_backplane/connectors/bind9/`.

## Key types

- **`Bind9Connector`** (`connector.py`) -- `SshConnector` subclass.
  Class attributes: `product="bind9"`, `version="9.x"`,
  `impl_id="bind9-ssh"`. It sets `supported_version_range=">=9.18,<9.21"` and keeps
  the default `priority` of 0. Inherits the asyncssh connection
  pool (one login per caller and target), the key-or-password auth
  selection, and `aclose()` from the adapter; overrides `fingerprint`, `probe`, `execute`, and adds the
  `about` op handler.
- **`_remote_bash_with_sudo()`** -- the load-bearing safety
  primitive. The only sudo-shell-construction path in the connector
  layer. The remote command is a fixed template built by
  `_build_sudo_bash_remote_cmd` (`connector.py`). Its only variable
  part is the byte count of the script:
  `set -e; umask 077; f=$(mktemp); trap "rm -f $f" EXIT; head -c <N> > "$f"; sudo -S -p "" bash "$f"`.
  Stdin carries the script bytes first, then the sudo password and a
  newline. `head -c <N>` copies the script into a private temp file,
  `sudo -S` reads the password from the rest of stdin, and `bash`
  runs the temp file. The caller passes `script` and
  `sudo_password` as separate arguments and cannot express a
  mis-ordered payload because the helper builds the stdin string
  itself. A password with a newline, carriage return or NUL is
  refused with `ValueError` before any connection opens. The
  password never appears in the remote argv, the remote
  shell-history file, or any local structured-log event. The output
  is read through the SSH adapter's `run_capped`, so a command whose
  output passes 16 MiB fails with `SshOutputTooLargeError`.
- **Op metadata** (`ops.py`) -- the `Bind9Op` dataclass plus the
  `BIND9_OPS` tuple the connector's `register_operations` walks at
  startup. T1 shipped a single-element tuple with `bind9.about`;
  T2 added the read op group via a `_bind9_ops()` composition
  function (mirrors K8s `_kubernetes_ops()`) that splats per-area
  tuples from `ops_zone.py`, `ops_record.py`, and `ops_config.py`.
  T4's config writes use the same shape (`CONFIG_OPS` in
  `ops_config.py`).
- **`ops_zone.py`** -- T2 zone-read ops module. Pure parsers
  (`parse_named_checkconf_zones`, `parse_zonefile`), bound-method
  handler functions (`bind9_zone_list`, `bind9_zone_read`), and the
  `ZONE_OPS` registration table.
- **`ops_record.py`** -- T2 record-read + T3 record-write op module.
  Pure parser (`parse_dig_answer`), read handler (`bind9_record_get`),
  T3 (#589) write handlers (`bind9_record_add`, `bind9_record_remove`)
  with split-horizon-aware zone resolution (`resolve_zone_target`, an
  optional `view` param disambiguating multi-view zones -- #2897) +
  pure dnspython zonefile transforms + view-aware verify predicate
  builders, and the `RECORD_OPS` registration table.
- **`_atomic.py`** -- T3 (#589) atomic-apply primitive. One async
  `atomic_apply()` helper that runs the seven-step bash pipeline
  (snapshot, capture state_before, stage, validate, rndc reload,
  caller-supplied verify predicate, on-failure snapshot rollback)
  in a single `_remote_bash_with_sudo` invocation. T4 (#590)
  generalised the validate step from hardcoded `named-checkzone` to
  a caller-supplied `BIND9_VALIDATE_CMD` env var (default still
  `named-checkzone "$ZONE_NAME" "$AUDIT_SLICE_PATH"` for record
  writes) and added a multi-file tar staging shape
  (`staged_tar_bytes`) so `config.apply_views` can deposit a whole
  views subtree atomically. Returns `AtomicApplyResult(state_before,
  state_after, audit_slice_path)`; raises `AtomicApplyError(step,
  detail)` on any failure -- by the time the helper returns, the
  remote `/etc/bind/` tree is either fully-staged-and-verified or
  byte-identical to the pre-op snapshot.
- **`ops_config.py`** -- T2 config-read + T4 config-write op module.
  Pure path-safety filter (`ensure_path_under_root`), read handler
  (`bind9_config_show`), and the four T4 write handlers:
  `bind9_config_apply_file` (single-fragment write, atomic-apply
  single-file mode), `bind9_config_apply_views` (multi-file tree
  write, atomic-apply tar mode -- `primary_path` is validated to
  reference one of the staged files so the primitive's success-path
  audit-slice capture cannot hit a missing file after a successful
  reload, which would otherwise force a double-apply on retry),
  `bind9_config_backup` (`tar -czf` of `/etc/bind/` to
  `/var/backups/meho-bind9/<timestamp>[-<tag>]-<hex>.tar.gz` with a
  JSON listing of existing backups; the 24-bit hex suffix breaks
  same-second + same-tag collisions), and `bind9_config_reload`
  (`rndc reload` with structured success/failure envelope). The
  pure `pack_views_tar` helper builds the multi-file archive
  client-side. The `CONFIG_OPS` registration table carries all five
  ops.
- **`parse_named_version()`** / **`parse_os_release()`**
  (`connector.py`) -- pure helpers. `parse_named_version` recovers
  the `<X.Y.Z>` version triple from a `BIND <X.Y.Z>-<distro-suffix>`
  banner; `parse_os_release` reads the `ID` and `VERSION_ID` keys
  from `/etc/os-release`'s key=value content and returns
  `"<id> <version_id>"` (e.g. `"debian 12"`). Pure-function shapes
  keep the unit suite assertions tight without booting any IO.

## Safe-sudo primitive (`_remote_bash_with_sudo`)

The primitive is **the only way to invoke sudo** in the connector
layer. The wrapper this connector replaces leaked the sudo password
into the remote shell-history file twice in seven days (2026-05-04
and 2026-05-05) because its `remote_bash()` shape let callers
construct the heredoc themselves and put the password line in the
wrong position. The replacement encodes safety by construction:

| Property | How the API enforces it |
| -------- | ----------------------- |
| Password not in remote argv | The remote command is a fixed template; its only variable part is the script's byte count. Script and password stream via stdin |
| Password not in shell history | `bash` runs the script from a private temp file (`umask 077`, removed on exit); nothing is typed into an interactive shell |
| Password is one line | A password with `\n`, `\r` or `\x00` is refused with `ValueError` before the connection opens |
| Password not in local logs | The structured log event binds `cmd_len` / `script_len` / `exit_code` only |
| Caller cannot mis-order the payload | `script` and `sudo_password` are separate arguments; the helper assembles the stdin string |
| `sudo_password` cannot be passed positionally | The parameter is keyword-only (signature uses `*,` separator) |

The primitive is mandatory for every sudo-requiring op. T3 (#589)'s
atomic-apply primitive (`_atomic.py`) layers on top of it -- the
whole seven-step pipeline (snapshot, stage, validate, reload,
verify, rollback) runs as one bash body fed to
`_remote_bash_with_sudo`, so the snapshot and the rollback always
share an interpreter on the target. T4 (#590)'s
`bind9.config.apply_file` / `bind9.config.apply_views` route through
the same atomic-apply primitive; `bind9.config.backup` and
`bind9.config.reload` bypass the atomic shape (additive / single
command) but still route their sudo through this helper.

## `fingerprint(target)`

Two `_run_command` calls in sequence (the SSH adapter's pool ensures
both share one connection):

1. `named -v` -- the BIND version banner, e.g.
   `BIND 9.18.24-1+deb12u2-Debian (Extended Support Version) <id:>`.
   The `<X.Y.Z>` triple parsed via `parse_named_version` lands in
   `FingerprintResult.version`; the full banner lands in
   `FingerprintResult.build`. Only a whole banner line counts
   (`BIND <X.Y.Z><suffix>`, an optional release label in brackets from a
   closed list of the labels BIND uses in that line, `Extended Support Version`,
   `Stable Release`, `Development Release` or `release`,
   and an optional `<id:...>` with nothing or only hex digits in it); any other answer, also one that holds a version inside a
   sentence, stores neither, so no other text of the system is stored.
2. `cat /etc/os-release` -- key=value file parsed via
   `parse_os_release` and surfaced under `extras["os"]`. Falls back
   to `cat /etc/debian_version` when `/etc/os-release` is missing
   (older Debian releases); the bare version string from
   `/etc/debian_version` is prefixed with `"debian "` (note the
   trailing space) for consistency with the os-release shape. Only one
   version word is kept (for example `12.5` or `bookworm/sid`).

`probe_method` is the fixed string `"ssh: named -v"`.
`extras["named_conf_path"]` carries the Debian-family default
(`/etc/bind/named.conf`); the connector has no RHEL-family detection
(`connector.py`, `fingerprint`).

The `_run_command` calls are wrapped in a `(OSError, asyncssh.Error)`
guard so a connection drop, an `asyncssh.Error`, or a timeout
mid-fingerprint returns `reachable=False` + `extras["error"]` rather than
propagating (mirrors the pfsense sibling). This is what lets the shared
`SshConnector._assert_reachable` guard surface the failure consistently
from `about` (#986).

## `probe(target)`

Six distinct failure-reason values:

| Reason | Trigger |
| ------ | ------- |
| `tcp_unreachable` | `OSError` raised by `asyncssh.connect()` (host down, firewall, wrong port) |
| `ssh_handshake_failed` | `asyncssh.DisconnectError` (host-key mismatch under a future pinning regime, protocol mismatch) |
| `auth_failed` | `asyncssh.PermissionDenied` (credentials rejected), or the credential read fails (`ValueError` / `VaultClientError` / `CredentialsReadError`) |
| `named_not_running` | `pgrep -x named` exited non-zero |
| `named_config_invalid` | `named-checkconf -p > /dev/null` exited non-zero |
| `command_failed` | a post-connect command (`pgrep` / `named-checkconf`) raised after a successful connect (drop / `asyncssh.Error` / timeout) |

The post-connect commands are wrapped in a `(OSError, asyncssh.Error)`
guard so a mid-probe failure maps to `command_failed` rather than escaping
`probe()` as an unhandled exception (#986). `TimeoutError` is an `OSError`
subclass, so the command-timeout case is covered by the same tuple.

`about` reuses `fingerprint` and calls the shared
`SshConnector._assert_reachable(result)` guard, which raises
`ConnectorUnreachableError` when the fingerprint is not reachable; the
dispatcher maps it to a `connector_error` `OperationResult`
(`status="error"`) rather than reporting empty identity fields as a
successful op (#986).

The probe is read-only and does not require a writable filesystem.
`named-checkconf -p` parses the active config and emits its
canonicalised form on stdout (which we discard); the exit code is
the parse-success signal. Ordering of the exception clauses puts
the most-specific class first (`PermissionDenied` is a subclass of
`DisconnectError` in asyncssh) so the dispatch maps to the right
reason.

## Shipped op surface (T1 + T2 + T3 + T4 + #3231 = 12 ops)

| Op id | Handler | Safety | Description |
| ----- | ------- | ------ | ----------- |
| `bind9.about` | `Bind9Connector.about` | `safe` | Operator-facing wrapper around fingerprint; returns vendor / product / version / build / os / named_conf_path |
| `bind9.zone.list` | `Bind9Connector.bind9_zone_list` | `safe` | Parse `named-checkconf -p` into zone rows: `{name, file, type, view}` per declared zone (`view` is the enclosing `view "<name>"` block, or `null` outside any view — disambiguates split-horizon) |
| `bind9.zone.read` | `Bind9Connector.bind9_zone_read` | `safe` | Resolve zonefile via `named-checkconf -p`, read + parse via dnspython; row per rrset member `{name, ttl, class, type, rdata}` |
| `bind9.record.get` | `Bind9Connector.bind9_record_get` | `safe` | `dig @localhost <fqdn> <type>` parsed into structured rows; defaults to A; supports A / AAAA / CNAME / MX / TXT |
| `bind9.record.add` | `Bind9Connector.bind9_record_add` | `caution` | Atomic A/AAAA record write with snapshot rollback; it adds one record line and raises the SOA serial, and every other line of the zone file stays byte for byte, so the records already at the name keep their TTL and comments (the new record takes the TTL of the records of the same name and type); a zone file whose SOA record is not written in the usual form (the word `SOA`, then names and numbers; not `TYPE6` and not hex data), or that has more than one SOA record, is refused with a sentence that says how to fix it, and nothing is staged; so is an edit whose parsed zone is not the zone before plus the record with the serial raised once; a name outside the zone is refused the same way; resolves owning zone via longest-suffix match when `zone` omitted; optional `view` disambiguates split-horizon zones (#2897); verify predicate = `dig` returns the new IP, or `rndc zonestatus` serial-match when a `view` is given |
| `bind9.record.remove` | `Bind9Connector.bind9_record_remove` | `destructive` | Governed whole-name clear (#3247): atomic remove of **every** A + AAAA at the given FQDN with snapshot rollback; same `view` disambiguation as `record.add`; verify predicate = `dig` no longer resolves the FQDN, or `rndc zonestatus` serial-match when a `view` is given. Promoted from `caution` by the #3247 operator ruling — as the broadest DNS removal it rides the same governed gate as `record.delete`: mandatory human approval + preview-hash binding + whole-name blast-radius (the name + every A/AAAA value that dies) |
| `bind9.record.delete` | `Bind9Connector.bind9_record_delete` | `destructive` | Governed-delete tier (#3231): deletes exactly ONE record scoped by `(zone, name, type, rdata?)` — never zone-wide, never a whole-rrset sweep. Mandatory human approval + preview-hash binding + blast-radius (the exact record + its siblings). Fail-closed structured refusals `not_found` / `ambiguous` (candidates named) / `unmanaged_zone`; verify predicate confirms the single deleted value is gone (view → `rndc zonestatus`) |
| `bind9.config.show` | `Bind9Connector.bind9_config_show` | `safe` | Read one config file under the bind config root: `named.conf`, `named.conf.*` or `*.conf`. Runs at once, without approval (#5132), so a session can read a file before `bind9.config.apply_file` changes it. Key files (`rndc.key`, `*.key`, `*.private`), zone files (use `bind9.zone.read`) and paths outside the root are refused with `ConfigPathRejectedError` and no content. Declared `credential_read` in `bind9/op_classes.py` (summary-only broadcast, no body in the flight recorder), because a config file can hold TSIG / rndc key secrets; the value of every `secret` and `cookie-secret` line, with or without quotes, also in a commented-out key block, comes back as `[REDACTED:bind_key_secret]`; the rule reads BIND comments and quoted strings the way BIND does, so a `secret` word in a comment can never hide a real key (#4617, #5342 review) |
| `bind9.config.apply_file` | `Bind9Connector.bind9_config_apply_file` | `dangerous` | Atomic single-fragment write via T3's primitive; validate = `named-checkconf -p`; verify = config still parses after live reload |
| `bind9.config.apply_views` | `Bind9Connector.bind9_config_apply_views` | `dangerous` | Atomic multi-file tree write (tar mode of T3's primitive); validate = `named-checkconf -p`; verify = parse check, then for every staged file that a configured zone uses, `rndc zonestatus` per view must show the serial that `named-checkzone` reads from the file (`_served_check.py`; a staged zone file that no zone uses fails), then the optional caller-supplied `dig` of `verify_fqdn`, sent from `verify_source` when given so it reaches one view; staged files carry the apply time, because BIND skips a zone whose file is not newer than its last load |
| `bind9.config.backup` | `Bind9Connector.bind9_config_backup` | `caution` | `tar -czf` of `/etc/bind/` under `/var/backups/meho-bind9/`; returns backup ID + listing of existing backups |
| `bind9.config.reload` | `Bind9Connector.bind9_config_reload` | `dangerous` | `rndc reload` with structured success/failure envelope; captures `rndc status` before/after for audit |

The `dangerous` safety tier is reserved for T4's apply ops -- a bad
views file can dark the whole resolver. The production-path gate
(G7/G10) keys on `safety_level`, so the apply ops carry an additional
warning in their `description` + `llm_instructions` that any agent
proposing the write sees.

### Governed single-record delete (`bind9.record.delete`, #3231)

`bind9.record.delete` is the bind9 arm of the governed-delete tier
(decision `docs/decisions/governed-delete-operations.md`, first modeled by
`vmware.composite.vm.destroy` / #3198) — and the **first
`safety_level="destructive"` op on a typed SSH connector**. It rides the
hardest gate MEHO has: mandatory human approval (no agent path, no standing
grant, no self-approval even under break-glass), a mandatory preview-hash
binding, and a mandatory blast-radius statement. It folds into the
delete-shaped classifier via the **single source** — its
`safety_level="destructive"` (not a re-declared pattern list, per the #3213
fail-open lesson); `ServicePrincipalGrantService.create` refuses it even with
the op-id glob patterns blanked.

It is deliberately **narrower** than `bind9.record.remove`: `remove` clears
every A + AAAA at a name in one write (a whole-name clear), while `delete`
removes **exactly one** record scoped by `(zone, name, type, rdata?)`. `type`
is required; `rdata` is required only to disambiguate a name that carries more
than one value of that type. Both now sit on the destructive tier (see
[Governed whole-name clear](#governed-whole-name-clear-bind9recordremove-3247)
below) — `delete` is the scalpel, `remove` the whole-name shear.

Layout mirrors the record write ops:

* **Handler** `ops_record.bind9_record_delete` — a fail-closed re-read at
  dispatch time (post-approval, like `vm.destroy`'s power-state re-read):
  resolves the owning zone (`unmanaged_zone` refusal on a
  `ZoneResolutionError`), reads the zonefile, and resolves the target via the
  pure `_resolve_delete_target` — `not_found` (no silent success),
  `ambiguous` (candidates named), or a single value. On a unique target it
  removes that one value via the T3 atomic-apply primitive
  (`_delete_one_record_from_zonefile` keeps siblings), with a verify predicate
  (`_dig_value_absent_verify`, or the view-precise `rndc zonestatus`) that
  confirms the deleted value is gone — `deleted=True` only then.
* **Preview builder** `ops_record_delete_preview._bind9_record_delete_preview`
  — read-only; wired onto the `_preview` hook (mirroring
  `argocd.ops_write_preview`) via a side-effect import in `bind9/__init__.py`.
  Builds the `blast_radius` block (object = the exact record; children = its
  current sibling values; `irreversibility="recreatable"` — a DNS record can
  be re-added from the captured rdata). It reads the zone file the way the
  delete does: with sudo, under the server lock. When the zone is unmanaged,
  the zone file cannot be read or parsed, or the params are not a record the
  delete accepts, it raises: the park is refused `blast_radius_required` and
  the reason names the cause (`the preview builder failed: ...`). It returns
  no block only when there is no connector or target to read.

All refusal envelopes carry `status` / `deleted=False` / `guidance` — the
`vm.destroy` structured-refusal shape. See the approvals-plane note in
`approvals.md`.

Right before an approved run of `record.delete` or `record.remove`, MEHO
builds the preview card again against the nameserver and compares the
record fields and the record values on it with the approved card
(`operations/approval_object_check.py`). A delete with a pinned `rdata`
compares only that value. If the fields or the values differ, if records
appeared under a name the approved card showed as empty, or if the card
does not build, the run is refused with `object_changed_since_approval`
and nothing is changed on the nameserver.

### Governed whole-name clear (`bind9.record.remove`, #3247)

`bind9.record.remove` clears **every** A + AAAA record at a name in one write
— the broadest DNS removal MEHO exposes. It shipped caution-tier and
approval-free, which meant an agent could clear a whole name un-governed while
a human had to approve the *narrower* single-record `record.delete`. The
[#3247](https://github.com/evoila/meho/issues/3247) operator ruling (Option A,
2026-09-01) closed that bypass by promoting it onto the same governed-delete
tier: `safety_level="destructive"` + `requires_approval=True`, tagged
`delete` / `destructive`.

The promotion is **single-sourced** — flipping the op registration's
`safety_level` + tags is the only change. Every downstream classifier reads
it from there: the satellite ladder (`runner/satellite_tier.py`) excludes
`destructive` → EXCLUDED (never runner-minted); the service-grant guard and
the flight-recorder body-exclusion (`redaction/flight_recorder/families.py`,
which keys on the `destructive` tag) fold it in without a re-declared list.
Broadcast/audit payload sensitivity (`broadcast.events.classify_op`) is
orthogonal — `record.remove` stays `write` there, the same class as
`record.delete`.

* **Handler** `ops_record.bind9_record_remove` — unchanged behaviour (atomic
  clear of both families with snapshot rollback). It now only runs post-approval
  via `resume_dispatch_after_approval`; the tier change is metadata, not a code
  path in the handler.
* **Preview builder** `ops_record_delete_preview._bind9_record_remove_preview`
  — read-only, wired onto the `_preview` hook alongside the delete builder and
  sharing the `_resolve_zone_and_read` preamble. Builds the whole-name
  `blast_radius` block (object = the `dns_name`; children = every current A and
  AAAA value; `irreversibility="recreatable"`; `match_count` = total values
  that die). Reads and fails like the delete builder above.

An agent wanting to retire a *single* record (one value, not the whole name)
is directed to `record.delete` by the op's `llm_instructions`.

## Atomic-apply primitive (T3 #589)

`_atomic.py` exposes one async `atomic_apply()` helper used by the
record writes (`record.add`, `record.remove`, `record.delete`) and the
two config apply ops (`config.apply_file`, `config.apply_views`). The
discipline is the load-bearing safety contract Initiative #367 calls
WI5 -- DNS is global; a half-applied zone change wedges every
consumer of this nameserver. The primitive runs a fixed seven-step
pipeline inside one `_remote_bash_with_sudo` invocation:

1. **Snapshot.** `tar -czf` the bind config root to a per-call
   `/tmp/meho-bind9-snapshot-<token>.tar.gz`. Captures every file
   under the bind root, not just the affected zonefile -- callbacks
   may transitively edit `named.conf.local` or fragment files.
2. **Capture state_before.** `cat` the caller-supplied audit-slice
   path with sentinel framing so the Python side can split the
   slice content out of the script's progress output.
3. **Stage.** Write the caller's `staged_bytes` to the audit-slice
   path (or extract the tar of `config.apply_views`). Staged bytes
   arrive base64-encoded via env var so arbitrary bytes (control
   characters, embedded NULs) round-trip unchanged. A file that
   exists keeps its mode and owner: the script reads them with
   `stat` before the write (`save_modes`) and sets them back after
   it (`restore_modes`). A new file gets mode 640 and owner
   `root:bind`. A failed `chown` or `chmod` fails the stage, and the
   write rolls back. The single-file write runs under `umask 077`, so a
   new file is readable only by root until its final mode is set. The
   tar of `config.apply_views` is unpacked in a private folder (mode
   700) in the bind root; the script sets the final mode and owner of
   each file there and only then moves it to its live path. A missing
   folder on the way gets mode 750 and owner `root:bind`, so named can
   reach the file in it. The member
   names are read with `tar --quoting-style=literal`, so they are the
   exact file names.
4. **Validate.** Run the caller-supplied `BIND9_VALIDATE_CMD`. Record
   writes use the default, `named-checkzone <zone> <file>` against the
   staged file; the config apply ops pass `named-checkconf -p`.
   Non-zero exit -> rollback + raise `AtomicApplyError("checkconf",
   detail)`. (Per-zone for record writes, so the validation gate
   matches the blast-radius of the operator's change.)
5. **Reload.** `rndc reload`. Non-zero exit -> rollback + raise
   `AtomicApplyError("reload", detail)`.
6. **Verify.** Run the caller-supplied verify command (e.g.
   `dig @localhost <fqdn> +short A | grep -qxF <expected-ip>`).
   Non-zero exit -> rollback + raise `AtomicApplyError("verify",
   detail)`. The rollback restores the pre-op tree and reloads named
   back to it, so the operator-visible state post-rollback is
   identical to pre-op.
7. **Success.** Capture state_after; delete the snapshot tar.

The integration suite asserts byte-identical-tree rollback via
`find /etc/bind -type f | xargs sha256sum | sha256sum` before / after
each failure scenario (checkzone-fail + verify-fail both covered).

### Reads as the SSH login, without sudo

These reads run as the SSH login, without sudo:
`bind9.config.show` (`realpath`, then `cat`); `bind9.zone.list`
(`named-checkconf -p`); `bind9.zone.read` (`named-checkconf -p`, then
`cat`); the zone lookup of `bind9.record.add`, `bind9.record.remove`
and `bind9.record.delete` (`named-checkconf -p`); the topology read (`named-checkconf
-p`, then `cat` of each zone file); and the health check
(`named-checkconf -p`). A file that MEHO creates has mode 640 and owner
`root:bind`, so these reads need the SSH login to be in the group
`bind`. The previews of `bind9.record.delete` and `bind9.record.remove`
read the zone file with sudo under the server lock, like the writes, so a
delete can wait for approval even when the SSH login is not in `bind`.

### Two writes at the same time

Zone writes on one server never overlap, and a write never lands on a
file it did not read. Two parts do this:

- **A lock on the server.** The script takes an exclusive `flock` on
  `/run/meho-bind9/apply.lock` before step 1 and holds it until the
  script ends. Only root can change that folder: the script makes it with
  mode 0700, and it refuses to go on (error step `lock`, nothing written)
  when the folder or the lock file is a link, is not a plain folder or
  file, or another user owns or can write to the folder. The snapshot, the write, the reload, the verify and a
  rollback of one apply all finish before the next apply starts. So a
  rollback can never restore the snapshot over a change that another
  apply made in between. The lock covers every caller of
  `atomic_apply`: `record.add`, `record.remove`, `record.delete`,
  `config.apply_file` and `config.apply_views`. If the lock is not free
  within 45 seconds, nothing is written and the error step is `lock`.
- **A read that holds the lock.** The record ops read the zonefile
  with `read_file_locked`, under a shared `flock` on the same lock file.
  The write step cuts the file to zero length before it writes, and a
  rollback deletes and restores it. A plain `cat` at that moment would
  see an empty or half-written file. The locked read waits until the
  write is done. Reads do not wait for each other.
- **A check that the file did not change.** The record ops pass
  `expected_sha256`, the hash of the zonefile text they read. Once the
  lock is held, the script hashes the file again. If the hash differs,
  nothing is written and the error step is `conflict`. The config apply
  ops pass no hash: they replace the whole file on purpose.

When a record op gets `conflict`, `_apply_zone_change` reads the zonefile
again, works out the change again on the new content, and retries (up to
6 retries). So two writes at the same time both land, and the serial goes
up once for each. A `record.delete` that finds its record already gone on
the new content answers `not_found`, as it does on any other read. After
the last retry the `conflict` error is raised.

### Why one bash script vs N round-trips

A 7-call pipeline would pay sudo's TTY-less-cache cost seven times,
write seven structured-log rows, and could leave the staged file in
place if the network blipped between stage and validate. Bundling
into one remote bash keeps the pipeline atomic from the target's
POV; the bash body is generated entirely by `_atomic.py` (no
caller-supplied substring lands in shell), so the safe-sudo
helper's invariants extend uninjured.

### Zone resolution + split-horizon views (#2897)

`bind9.record.add` / `bind9.record.remove` accept optional `zone` and
`view` parameters. The pure `resolve_zone_target(rows, fqdn,
explicit_zone, explicit_view)` (in `ops_record.py`) walks the
`{name, file, type, view}` rows T2's `parse_named_checkconf_zones`
emits and returns `(zone_name, zonefile_path, view)`:

* **Zone name** -- `explicit_zone` when it names a zone this server
  serves; otherwise (no `explicit_zone`, **or** an `explicit_zone` this
  server does not serve) longest-suffix match (`resolve_zone_for_fqdn`)
  over the **distinct** zone names. The FQDN's label sequence must end
  with the zone's (`api.example.test` matches `example.test`, not `le.test`); the
  root zone (`.`) is excluded. Walking on an unserved `explicit_zone`
  (rather than refusing it verbatim) lets a record that lives flat in a
  configured ancestor's zonefile -- e.g. `host.sub.example.test` written into
  the `example.test` zone, where `sub.example.test` is not itself a zone --
  resolve to that ancestor instead of failing closed (#3304); the FQDN is
  authoritative for a record op, so the walk can only land on a zone the
  FQDN belongs to. A genuinely-configured subzone still wins by longest
  suffix.
* **View** -- the candidate rows are the zone's rows that carry a `file`
  directive:
  * `view` given -> restrict to that view; no match raises
    `ZoneResolutionError(reason="view_not_found", candidates=[views])`.
  * `view` omitted and the zone lives in one view (or none) -> that row;
    the returned `view` is the enclosing view name, or `None` outside
    any view.
  * `view` omitted and the zone lives in **>1 view** -> raises
    `ZoneResolutionError(reason="ambiguous_view", candidates=[views])`.
    This is the #2897 fix: pre-#2897 the flat zone-name list made the
    same zone tie with itself and report the opaque `ambiguous`; now the
    error names the views and tells the caller to pass `view`.
* No suffix match / no writable `file` -> `reason="unresolvable"`.

`ZoneResolutionError` renders a human-actionable `str(exc)` (not the
bare reason code) so the surfaced `exception_message` says what to do.
All flavours raise **before** any staging, so the dispatcher's
`invalid_params` envelope reports the rejection with zero side effects
on the remote tree.

### View-aware verify (#2897)

The atomic-apply verify command is built by the handler (§ primitive
step 6). `dig @localhost` is **view-blind**: on a split-horizon server
it is answered by whichever `view` matches the loopback source address,
which need not be the view whose zonefile we staged -- so a targeted
write into a non-loopback view failed verify and rolled back even though
the edit was correct. The handler therefore switches predicate on
whether the caller passed `view`:

* **`view` given** (`_zonestatus_serial_verify`) -- polls
  `rndc zonestatus <zone> IN <view>` and asserts the served serial
  equals the staged (SOA-bumped) serial. This names the view explicitly,
  so it confirms named loaded our revision into *that* view;
  `named-checkzone` (validate step) already proved the record is in the
  file.
* **`view` omitted** (`_dig_add_verify` / `_dig_remove_verify` /
  `_dig_value_absent_verify`) -- the record-level `dig @localhost`
  check for no-views / single-view targets.

All predicates **poll before they fail** (`_poll_verify`, #4205). The
commit-path `rndc reload` is asynchronous -- the ISC rndc manual says
"if no zone is specified, the reloading happens asynchronously" -- so
`named` can still serve the old zone when the first `dig` runs. A
single check then rolled back a correct write with exit code 12. Every
predicate now retries up to `_VERIFY_POLL_ATTEMPTS` (10) times,
`_VERIFY_POLL_INTERVAL_SECONDS` (0.3 s) apart, about 3 s in total. Each
`dig` call is bounded with `+timeout=1 +tries=1` so a resolver that stops
answering cannot push the poll past the 90 s SSH budget of the apply. A
record that never appears still fails, rolls back, and exits 12.

The two absence checks (`_dig_remove_verify`, `_dig_value_absent_verify`)
only accept "the record is gone" when `dig` exited 0 (`_dig_observe`
stores the exit status next to the answer). `dig` exits 0 for every real
DNS answer, including NXDOMAIN, and non-zero when no server replied. A
lookup that got no reply prints error text without the value, which must
not pass as absence: the poll retries it and, if the server never
answers, fails and rolls back.

All predicates **echo their last observed state on failure** so the
`AtomicApplyError` detail is diagnosable -- the pre-#2897 silent
`grep -q` / `[ -z … ]` predicates surfaced an empty `exception_message`.

The commit-path reload is a whole-server `rndc reload`, which reloads
every view from disk and is unchanged by #2897 (a full reload was the
consumer's working workaround); the multi-view fix is in resolution and
verify, not the reload.

### Audit integration

The record write handlers (`record.add`, `record.remove`,
`record.delete`) and the two config apply ops emit `op_class="write"` plus
`result_state_before` / `result_state_after` (the full pre/post-op
text of the changed file, captured by `atomic_apply`). These power the G8.2
audit-replay path; the broadcast classifier's `_WRITE_SUFFIXES`
tuple is extended to include `.add` / `.remove` so a future
broadcast leak via `classify_op` falling through to `other` cannot
surface the rdata.

## Read op group (T2 #588)

### Pure parsers vs handler thin layer

Each read handler is a thin SSH-call + parse + shape layer over a
pure parser that takes captured stdout / file text. The unit suite
pins the parsers directly without booting an event loop:

| Parser | Source module | Input | Output |
| ------ | ------------- | ----- | ------ |
| `parse_named_checkconf_zones` | `ops_zone.py` | `named-checkconf -p` stdout | list of `{name, file, type, view}` rows (`view` = enclosing `view "<name>"`, `null` outside any view) |
| `parse_zonefile` | `ops_zone.py` | zonefile text + origin | list of `{name, ttl, class, type, rdata}` rows via `dns.zone.from_text` |
| `parse_dig_answer` | `ops_record.py` | `dig` stdout (`+noall +answer` or default) | list of `{name, ttl, class, type, rdata}` rows |
| `ensure_path_under_root` | `ops_config.py` | requested path + allowed root | canonical absolute path under root, or `ConfigPathRejectedError` |

### JSONFlux handle pattern -- deferred to the reducer

Issue #588's acceptance language ("JSONFlux handle when the parsed
record list exceeds ~20 rows / 4 KB") was patterned on Issue #322's
identical clause for the K8s connector. The K8s landing
(`ops_core.py`) deliberately did **not** implement per-handler
threshold logic; the bind9 read group adopts the same posture and the
rationale is documented in
[`ops_zone.py`'s module docstring](../../backend/src/meho_backplane/connectors/bind9/ops_zone.py):

* `OperationResult.handle` is populated by the dispatcher's reducer
  slot, not by individual connectors.
* The G3.1-T4 (#304) `HandleStore` Task was closed as superseded; no
  shared substrate exists today that per-handler emission could
  delegate to.
* Coupling every connector to the reducer's threshold calibration
  doubles the spill-path implementation and locks the threshold at
  the connector boundary.

The handlers ship raw row lists plus a `total` count. The dispatcher's
JSONFlux reducer (`operations/jsonflux_reducer.py`, installed at startup
in `main.py`) turns a payload above 50 rows or 4 KB into a summary plus
a result handle, which the agent pages with `result_query`. The
`bind9.zone.read` `llm_instructions` tell the agent that large zones
come back as a handle.

### Path-safety filter (`bind9.config.show`)

`ensure_path_under_root` is the load-bearing safety primitive for
`bind9.config.show`. It encodes the scoping the consumer wrapper's
hand-coded paths only achieved by convention:

* The handler reads the bind config root from
  `fingerprint().extras["named_conf_path"]` (the *directory* of the
  fingerprint's named.conf path -- Debian default `/etc/bind/`).
* The filter accepts absolute paths lexically under the root, and
  relative paths that resolve under the root after
  `posixpath.normpath` collapses `..`/`.` segments.
* Rejections raise `ConfigPathRejectedError` (a `ValueError`
  subclass) before any wire IO, so the dispatcher's
  `connector_error` envelope carries no file content. The
  integration test asserts this explicitly against a real container.
* Control characters (`\n`, `\r`, `\x00`) in the requested path are
  rejected outright -- the path goes through `shlex.quote` before
  the SSH command line, but a NUL/newline would survive quoting in
  some shells and is easier to refuse at the API boundary.

`ensure_path_under_root` itself is lexical. `bind9.config.show` runs
without approval since #5132, so the read has two more checks:

* **File-name rule** (`ensure_config_file_name`). The read takes only
  config files: `named.conf`, names that start with `named.conf.`,
  and names that end in `.conf` (for example view files). It refuses
  every other file with the same `ConfigPathRejectedError` and no
  content: `rndc.key`, any `*.key` or `*.private` file (also when the
  rest of the name matches), `bind.keys`, and zone files. Zone files
  have their own read, `bind9.zone.read`.
* **Real path.** The rule runs on the normalised path, so a `..` or
  `.` segment cannot hide the file name. Then the handler runs
  `realpath -- <root> <path>` on the nameserver and runs both checks
  again on the real path, before `cat`. A symlink inside the root
  that points to a key file, or to a file outside the root, is
  refused; the file is never read. If `realpath` fails, the read is
  refused too.

`bind9.config.apply_file` and `bind9.config.apply_views` also check
the real path, before anything is written:

* **Real path of a write.** The handler runs
  `realpath -m -- <root> <path> [<path> ...]` on the nameserver, with
  every file it will write (`-m`, so a file or folder the write makes
  still gets a real path). When the real path of a file is outside the
  real root, the write is refused with `ConfigPathRejectedError`, and
  no write command is sent. If `realpath` fails, the write is refused
  too. The writes do not use the file-name rule of the read. This check
  runs as the SSH login and is an early refusal only.
* **Real path in the write script.** The two config writes switch on
  one more step of the write script (`check_real_paths=True` of
  `atomic_apply`). It runs as root, after the write lock and before the
  script reads or changes a file (also before the conflict check and
  the snapshot). It runs `realpath -e` on the bind root and
  `realpath -m` on each file the write changes (for `apply_views`, each
  member of the tar). When a real path is outside the real root, or
  cannot be found, the script stops with the failed step `path`, writes
  nothing, and the handler raises `ConfigPathRejectedError`. This step
  decides. The snapshot, the write and the rollback then use the real
  root, so a bind root that is a symlink is still saved and restored.
  Record writes do not have this step: their zone file can be outside
  the bind folder.
* **No space or tab at the end.** `ensure_path_under_root` refuses a
  path that ends in a space or a tab (also after `normpath` took off a
  final `/`), for `config.show`, `config.apply_file` and
  `config.apply_views`. The write script reads back
  `<mode> <owner> <path>` lines with `read`, which drops such a
  character, so the mode is always set back on the same file.

## DNS name rule

Every BIND9 parameter that goes on a `dig` command line as a DNS name
(`fqdn` of `bind9.record.get`, `record.add`, `record.remove` and
`record.delete`, and `verify_fqdn` of `bind9.config.apply_views`)
follows one rule, in `_dns_name.py`: the name holds only letters,
digits, `-`, `_`, `.` and `*`, and does not start with `-`. A trailing
`.` is allowed. So `dig` reads the value as the name to look up, never
as a server (`@...`) or an option (`-...`). Every `dig` command puts the
name right after `-q`, so a one-label name that is a class or type word
(`IN`, `CH`, `A`) is read as the name too.

The rule refuses two normal DNS forms: a reverse name with a `/` (a
classless reverse zone such as `0/26.2.0.192.in-addr.arpa`), and an IDN
in its Unicode form. Write an IDN in its `xn--` form (for example
`xn--bcher-kva.test`).

* The rule is the `pattern` of the schema property
  (`dns_name_property`), so the dispatcher refuses another value with
  `invalid_params` before it sends a command or stores an approval
  request. The pattern ends in `$(?!\n)`, so it matches only at the
  true end of the value (Python's `re.search` also lets `$` match
  before a final newline). The schema check accepts exactly the values
  the handler check accepts.
* The handlers check it again (`ensure_dns_name`, with
  `re.fullmatch`), so a direct call is refused before the SSH command
  is built.

## Registration

Two phases, mirroring the `connectors/vault/__init__.py` and
`connectors/kubernetes/__init__.py` patterns:

1. **Synchronous (import time)** -- `register_connector_v2(product="bind9",
   version="9.x", impl_id="bind9-ssh", cls=Bind9Connector)` runs at
   `connectors/bind9/__init__.py` import time. A second entry
   (`version=""`, `impl_id=""`) is the wildcard fallback, so a target
   with no version yet still resolves to `Bind9Connector`; the
   versioned entry wins when both match.
2. **Asynchronous (lifespan startup)** --
   `register_typed_op_registrar(register_bind9_typed_operations)`
   queues the typed-op upsert onto the lifespan-driven registrar
   list; `run_typed_op_registrars` invokes it after
   `_eager_import_connectors` has walked every connector subpackage.

The connector does **not** call the v1 `register_connector` because
bind9 has no v1 chassis history -- the deprecated chassis route was
removed by G0.6-T11 (#412) and bind9 has never shipped behind it.

## CLI

`meho bind9` (`cli/internal/cmd/bind9/`, mounted in
`cli/internal/cmd/root.go`) has one verb per op, except
`bind9.record.delete`, which has no CLI verb (call it with
`call_operation`):

- `meho bind9 about`
- `meho bind9 zone list`, `meho bind9 zone read <zone>`
- `meho bind9 record get <fqdn>`, `record add <fqdn> <ip>`,
  `record remove <fqdn>`
- `meho bind9 config show <file>`, `config apply-file <name> <local-src>`,
  `config apply-views <local-views.conf> <zones-dir>`, `config backup`,
  `config reload`

`record remove` sends a preview first and then the call with the
`preview_hash`, so the call then waits for approval.
If the preview fails, the command stops and sends nothing
(`record.go`, `PreviewAndCall`). The operator guide is
[`docs/cross-repo/bind9-onboarding.md`](../cross-repo/bind9-onboarding.md).

## Topology map

`Bind9Connector.discover_topology` (code: `bind9/topology.py`, snapshot
builder: `_shared/dns_topology.py`) puts the A, AAAA and CNAME records on
the topology map. It runs the reads of `bind9.zone.list` and
`bind9.zone.read` (`named-checkconf -p`, then `cat` of each zone file)
with their parsers, not the operations, so no result limit shortens a
zone. Only reads run; no sudo (see
[Reads as the SSH login, without sudo](#reads-as-the-ssh-login-without-sudo)).

- **Zones.** Type `master` / `primary` / `slave` / `secondary` with a
  `file`, not reverse (`in-addr.arpa`, `ip6.arpa`). Each view is read
  on its own; the view is on each record. A relative `file` path is
  read under the `directory` of the `options` block, where BIND
  resolves it (`cat` over SSH runs from the login directory). Without
  a `directory` option the path is read as it is.
- **Skipped, not failed.** A zone file the SSH user may not read
  (`Permission denied`) is skipped with reason `not_allowed`; a missing
  file with `file_missing`; a file that is not a text zone file (for
  example the `raw` format of a secondary zone) with `not_text`. An
  answer that is not UTF-8 text has no exit status from the SSH helper,
  so MEHO reads the exit status of the same `cat` alone (its output goes
  to `/dev/null`): `0` gives `not_text`, any other status `read_failed`.
- **Failed.** A failed `named-checkconf -p`, any other `cat` error or an
  SSH error raises. The refresh then stores nothing.
- **Known records of a skipped zone stay.** The refresh keeps every
  `dns-record` node of this target that has a record of a zone in
  `zones_skipped` (same zone and view): it is not marked as removed, and
  it and its edges are left as they are. A name that the refresh read in
  another zone or view keeps the records of the skipped one too. So a
  zone that was not read never looks like a zone with no records. A zone
  that was read and has lost a name, and a zone that is gone from the
  configuration, lose their names.
- **Nodes.** The DNS server's own `target` node carries `dns_source`,
  `zones_read` and `zones_skipped` (zone, reason). Each DNS name becomes
  one `dns-record` node (lower case, no trailing dot) with `source` and
  `records` (type, value, zone, view). It is linked to the target with
  `belongs-to`. A CNAME to a name the server also holds gets a
  `resolves-to` edge to that name. Wildcard names and other record types
  are left out.
- **Links.** Each name asks the refresh for a `resolves-to` edge to an
  existing `vm`, `host` or `node`: by the same full name, else by the
  same address, else by the same first label (`matched_on` on the
  edge). The first step that matches anything decides. Only a single
  match links; several matches link nothing and the weaker steps are
  not tried, so a name never gets two edges and no system node is ever
  created. See `topology.md`, "Links to nodes of other targets".
- **Time and source.** The map stores when a refresh first and last saw
  each row; the target that found it is the row's target.
- **Scheduled refresh.** As for Kubernetes: the scheduled refresh has no
  person's login, so it cannot read an SSH secret kept in Vault. A
  refresh that a logged-in operator runs works.

Tests: `tests/test_connectors_dns_topology.py`.

## Tests

- `backend/tests/test_connectors_bind9.py` -- T1 unit suite. Covers the
  registry-v2 class attrs, the package-import registration shape, the
  parse helpers, the safe-sudo primitive's argv / stdin / log-shape
  contracts, the fingerprint version-and-OS parsing, the six probe
  reason values, the register_operations upsert + idempotency loop,
  and the execute() dispatcher shim's unknown / valid / invalid
  branches.
- `backend/tests/cross/test_connectors_sudo_argv_gate.py` -- scans every
  connector folder for `sudo` command lines outside the safe-sudo
  primitives. Kept out of the bind9 suite so the one-connector unit run
  can run it for any connector.
- `backend/tests/test_connectors_bind9_reads.py` -- T2 unit suite.
  Pure-parser tests for `parse_named_checkconf_zones`,
  `parse_zonefile`, `parse_dig_answer` (both shapes), and
  `ensure_path_under_root` (accepts + rejects matrix); handler-shim
  tests against mocked `_run_command` covering quoted-path
  invocations, missing-zone errors, NXDOMAIN-as-empty-rows, and the
  path-rejection-leaks-no-content invariant through the dispatcher
  seam.
- `backend/tests/test_connectors_bind9_write_lock.py` -- the server lock (with
  unsafe lock folders and links refused), the locked read during a write, and the
  "file changed since it was read" check, run on the real bash pipeline, and the
  record ops redoing a change after a conflict. The real-server test for two
  parallel adds is in `backend/tests/integration/test_connectors_bind9_container.py`.
- `backend/tests/test_connectors_bind9_dns_name_rule.py` -- the DNS name
  rule through the real dispatcher: a refused `fqdn` or `verify_fqdn` gives
  `invalid_params`, sends no command and stores no approval request; plain
  names (also with a trailing `.` or a `*`) run `dig`; the schema
  accepts exactly what the handler accepts; the record write handlers
  refuse a bad name before any command; every `dig` has the name after
  `-q`.
- `backend/tests/test_connectors_bind9_write_script.py` -- the write
  script run for real under bash in a temp folder: modes and owners of
  written files, the private stage folder of an archive write, a failed
  `chown` rolling back, the real-path step of a config write (a file or
  its folder outside the bind root, or a folder at a file's place, is
  refused), the mode and owner set back on exactly the named file, new
  folders with mode 750 and `root:bind`, and a failed write through a
  symlinked bind root restoring the old bytes.
- `backend/tests/test_connectors_bind9_atomic.py` -- T3 unit suite.
  Covers (1) the longest-suffix `resolve_zone_for_fqdn` resolver
  including label-boundary, root-zone-excluded, ambiguous, and
  unresolvable cases; (2) the pure dnspython zonefile transforms
  (`_add_record_to_zonefile` / `_remove_record_from_zonefile`) with
  SOA-serial bump assertions; (3) the `_build_pipeline_script`
  shlex-quote contract and `_parse_pipeline_output` sentinel
  framing; (4) `atomic_apply` success + every rollback branch
  (`checkconf`, `reload`, `verify`, plus the unparseable-output
  fallback that narrows to `snapshot`); (5) the `bind9_record_add` /
  `bind9_record_remove` handlers' happy path, zone-omitted
  longest-suffix resolution, invalid-IP / type-family-mismatch /
  unsupported-type / missing-sudo-password rejection branches; (6)
  the registration metadata (`record.add` `safety_level=caution`;
  `record.remove` `safety_level=destructive` since #3247 — see
  `test_connectors_bind9_record_remove.py`; write-warning in description +
  `llm_instructions`, `additionalProperties=False`).
- `backend/tests/test_connectors_bind9_config.py` -- T4 unit suite.
  Covers (1) `pack_views_tar` pure builder (absolute member names,
  traversal rejection, member mode 640, UTF-8 round-trip); (2)
  `_parse_reload_output` sentinel parser; (3) `bind9_config_apply_file`
  and `bind9_config_apply_views` route through `atomic_apply` with
  the expected validate command + staging shape (asserted by mocking
  the primitive and inspecting the call kwargs -- the load-bearing
  T4 constraint that no rollback logic is duplicated in
  `ops_config.py`); (4) `bind9_config_apply_file` rejects traversal
  paths pre-stage with no atomic-apply invocation; (5)
  `bind9_config_backup` shapes the create + list script correctly,
  parses the JSON listing into rows, emits `op_class=write` +
  `state_after` only (no `state_before`); (6) `bind9_config_reload`
  structured envelope distinguishing success from rndc failure
  without raising on non-zero rndc exit; (7) registration metadata
  for the four T4 ops (safety levels, global-atomic warnings,
  `additionalProperties=False`, handler-attr resolution).
- `backend/tests/integration/test_connectors_bind9_container.py` --
  containerised smoke test against a Debian-bookworm image with
  `bind9 bind9-host bind9utils dnsutils openssh-server` installed.
  Builds the image inline from a Dockerfile fixture (T2 seeds a
  test zone with each supported record type so the read-op
  tests assert against a real container). T3 extended with end-to-end
  add / remove tests, longest-suffix zone resolution against a real
  `named-checkconf -p`, and the two byte-identical-tree rollback
  assertions (checkzone failure + verify failure) gated on a
  pre/post-op `sha256sum` of the bind config root. T4 extends with
  end-to-end `config.reload` / `config.backup` / `config.apply_file`
  / `config.apply_views` tests plus two byte-identical-tree rollback
  assertions for the apply ops (invalid fragment / invalid views
  tree both refuse via `named-checkconf -p` and roll back cleanly).
  Skip-on-no-Docker matches the rest of `tests/integration/`.
- `backend/tests/test_connectors_bind9_record_delete.py` and
  `backend/tests/test_connectors_bind9_record_remove.py` -- the
  governed `record.delete` and `record.remove`: registration metadata,
  the refusals, the preview builders, and the check of the object
  right before an approved run.
- `backend/tests/integration/test_g3_4_bind9_e2e.py` -- end-to-end
  acceptance suite for the connector.

## What a target needs

`Bind9Connector` declares what a target of this product needs. The core only reads it; no login code changed.

- Default port: 22.
- Extra settings: none. The code reads no key of the target's `extras`.
- Login: Two ways. `key`: `username` (optional), `ssh_private_key` (several lines), `known_hosts` (several lines), and `sudo_password` (optional; the write operations read it before `password`). `password`: `username` (optional), `password`, `known_hosts` (several lines), and `sudo_password` (optional, as in the key way). `SshConnector._auth_config` also accepts `private_key` in place of `ssh_private_key`; the form shows the main name. `known_hosts` is required because the adapter refuses a host whose key it cannot check.
- Test read: none. The two `safe` reads that need no input, `bind9.about` and `bind9.zone.list`, do not fail the call when their command fails, so a failed login could look like a working server.

The declaration is on this class only. See [connector-target-form.md](connector-target-form.md).

## References

- Parent Initiative: [#367 G3.4 bind9-9.x typed-SSH connector](https://github.com/evoila/meho/issues/367)
- Skeleton task: [#587 G3.4-T1 Bind9Connector skeleton](https://github.com/evoila/meho/issues/587)
- Read op group: [#588 G3.4-T2 bind9 read op group](https://github.com/evoila/meho/issues/588)
- Atomic-apply + record-writes: [#589 G3.4-T3 bind9 atomic-apply primitive + record.add / record.remove](https://github.com/evoila/meho/issues/589)
- Config-write op group: [#590 G3.4-T4 bind9 config-write op group](https://github.com/evoila/meho/issues/590)
- Adapter inherited: [#243 G0.2-T4 SshConnector adapter](https://github.com/evoila/meho/issues/243)
- Registration substrate: [#395 G0.6-T4 register_typed_operation()](https://github.com/evoila/meho/issues/395)
- Sibling skeleton precedent: [#321 G3.2-T1 KubernetesConnector skeleton](https://github.com/evoila/meho/issues/321) + `backend/src/meho_backplane/connectors/kubernetes/connector.py`
- Two-phase registration precedent: `backend/src/meho_backplane/connectors/vault/__init__.py`
- Consumer wrapper replaced: scripts/bind9-dns.sh
- ISC bind9 9.18 docs: <https://bind9.readthedocs.io/en/v9.18/>
- asyncssh: <https://asyncssh.readthedocs.io/>
