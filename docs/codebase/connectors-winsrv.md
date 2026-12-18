# Connector: winsrv (winsrv-2022.x / `winsrv-ssh`)

## Overview

The `winsrv` connector is the typed `Connector` subclass that manages **Windows
Server core** — system facts, service and feature management, reboot/shutdown,
local users, disk / iSCSI-initiator storage, hardware facts and the NTP time
source — over SSH → PowerShell (the
built-in Windows PowerShell 5.1 cmdlets). It is registered under the
`(product="winsrv", version="2022.x", impl_id="winsrv-ssh")` registry triple
plus the `("winsrv", "", "")` wildcard fallback row, and is a child of the
shared `SshConnector` adapter (`connectors/adapters/ssh.py`) — the same
transport base as `WindowsDnsConnector`, `WsfcConnector`, and
`Rke2SshConnector`.

Windows Server core management exposes **no unified REST API**; before this
connector, feature installs and reboots ran through raw guest commands outside
MEHO's approval and audit path. The
connector is a structural sibling of `windows_dns` (identity canary + per-domain
op groups on the `SshConnector` base) built on the PowerShell-over-SSH transport
`_shared/pwsh` (base64 UTF-16LE `-EncodedCommand` + stdlib `json` parse). It
adopts the `rke2` approval-parked-write mold for its destructive ops.

`winsrv` is also the **estate mold**: `msad` (#3262), `wsfc` (#3263), and
`hyperv` (#3265) are structured copies of this package with different cmdlet
modules — see "Building the next estate connector" below.

Registry-triple rationale: `product="winsrv"` is a short, separator-free token
because `parse_connector_id` derives the product from the first hyphen-segment
of `impl_id`, so `connector_id="winsrv-ssh-2022.x"` round-trips (a
hyphen/underscore in the product token breaks the registry's round-trip guard at
boot — the reason `vcf_logs` retired its `vcf-logs` token). `version="2022.x"`
marks the cmdlet surface (stable across Windows Server 2019 → 2025).
`impl_id="winsrv-ssh"` leaves room for a future `winsrv-winrm` sibling.

Source: `backend/src/meho_backplane/connectors/winsrv/`.

## Op surface (26 ops across seven groups, plus one multi-step read)

Safety tier is a reach decision per the Initiative #3259 satellite table: reads
= `safe` (ride satellite runners); writes = `caution` (satellite-
executable only through the Stage-3 composed write gate, #2901) or
`dangerous` where their declared facts give it (satellite-EXCLUDED); destructive =
`dangerous` + `requires_approval` (satellite-EXCLUDED by the tier ladder,
central-dial / on-site only).

A call made with a token (MCP, the command line, REST) runs only `safe` ops at
once. A `caution` op without its own approval flag then waits for an approval
click; in the web interface it runs at once (`_person_park_reason` in
`operations/_validate.py`). An agent's call of any op that is not `safe` waits
for a person (`auth/permissions.py`). An op with a caller-address field
(`winsrv.storage.iscsi.connect`) counts by its risk level. Since release 0.50, a standing grant or a run approval covers it by its risk level in force, up to `dangerous` ([policy.md](policy.md), "The decision of a call").

| op | safety | approval | cmdlet(s) |
| --- | --- | --- | --- |
| `winsrv.about` | safe | no | `Get-CimInstance Win32_OperatingSystem` + `$PSVersionTable` |
| `winsrv.system.os-info` | safe | no | `Get-CimInstance Win32_OperatingSystem` |
| `winsrv.system.uptime` | safe | no | `Win32_OperatingSystem.LastBootUpTime` |
| `winsrv.system.pending-reboot` | safe | no | CBS / WU / Session-Manager marker registry keys |
| `winsrv.system.hardware` | safe | no | `Win32_ComputerSystem` + `Win32_ComputerSystemProduct.UUID` + `Get-ComputerInfo -Property BiosFirmwareType` + `Confirm-SecureBootUEFI` |
| `winsrv.service.list` | safe | no | `Get-Service` |
| `winsrv.service.get` | safe | no | `Get-Service -Name` |
| `winsrv.service.start` | caution | no | `Start-Service` |
| `winsrv.service.stop` | dangerous | **yes** | `Stop-Service` |
| `winsrv.service.restart` | dangerous | no | `Restart-Service` |
| `winsrv.feature.list` | safe | no | `Get-WindowsFeature` |
| `winsrv.feature.install` | caution | no | `Install-WindowsFeature` |
| `winsrv.feature.remove` | **dangerous** | **yes** | `Uninstall-WindowsFeature` |
| `winsrv.power.reboot` | **dangerous** | **yes** | `shutdown.exe /r /t <delay>` |
| `winsrv.power.shutdown` | **dangerous** | **yes** | `shutdown.exe /s /t <delay>` |
| `winsrv.localuser.list` | safe | no | `Get-LocalUser` (+ `PasswordLastSet` / `PasswordExpires` as ISO 8601 text) |
| `winsrv.localuser.create` | dangerous | no | `New-LocalUser -NoPassword` |
| `winsrv.localuser.set` | dangerous | **yes** | `Set-LocalUser` + `Enable-`/`Disable-LocalUser` |
| `winsrv.localuser.delete` | **dangerous** | **yes** | `Remove-LocalUser` |
| `winsrv.storage.disk.list` | safe | no | `Get-Disk` |
| `winsrv.storage.volume.list` | safe | no | `Get-Volume` |
| `winsrv.storage.iscsi.list` | safe | no | `Get-IscsiTarget` |
| `winsrv.storage.iscsi.connect` | dangerous | **yes** | `Connect-IscsiTarget` (the host connects to `target_portal_address`, a caller address: the field carries the caller-address marker) |
| `winsrv.storage.disk.format` | dangerous | **yes** | `Initialize-Disk` + `New-Partition` + `Format-Volume` |
| `winsrv.time.get` | safe | no | W32Time registry (`NtpServer`, `Type`, `AnnounceFlags`) + `w32tm /query /source` |
| `winsrv.time.set` | dangerous | **yes** | `w32tm /config /manualpeerlist:<peers> /syncfromflags:manual [/reliable:yes\|no] /update` |

### Time source (`time` group)

`winsrv.time.set` sets the NTP servers a server takes its time from. On the
first domain controller of a forest this is the time source of the whole
domain, so a build sets it, usually with `reliable: true`. The call waits for a
person to approve it and is safe to run twice. Each peer must be a host name or
IPv4 address with an optional `,0x<flags>` suffix (for example `,0x8`), so no
peer can hold a space, a quote or a PowerShell sign. `w32tm` is a program, not
a cmdlet: the script checks `$LASTEXITCODE` and throws when it is not 0. Both
ops return the settings read from the registry, the peers as a list, a
`reliable` flag (AnnounceFlags bit `0x4`) and the current source. The source
can take a minute to change after a set.

`peers` is an address from the caller: the server takes its time from those
hosts. Since release 0.50, a standing grant or a run approval covers it by its risk level in force, up to `dangerous` ([policy.md](policy.md), "The decision of a call").

The four `dangerous` ops (`power.reboot`, `power.shutdown`, `localuser.delete`,
`feature.remove`) are `requires_approval=True` — a dispatch parks at
`needs-approval` for a human decision (the rke2 write mold; no bespoke
`proposed_effect` builder is registered — the generic params-echo default
(#1856) surfaces the target / params redaction-safely to the reviewer).
`feature.remove` was promoted from `caution` by the #3288 operator ruling:
uninstalling a role is disruptive enough to demand a human, but it is
deliberately **not** `destructive`, so no blast-radius preview is required at the `dangerous` tier (unlike the
destructive `windns.record.remove` / `harbor.robot.delete` governed under
#3288). The **agent-principal ceiling** therefore applies: an agent session
cannot self-approve these — approval is a human decision (v0.1-spec §7), so a
`winsrv.power.*` / `localuser.delete` / `feature.remove` dispatch from an agent
floors at the approval queue until an operator approves in the console / CLI.

`feature.remove` declares `cannot_be_undone`: removing the Windows PowerShell
feature cuts the way MEHO runs every call, so MEHO cannot install it again.
`service.stop` declares `cannot_be_undone` too: stopping the SSH service cuts
MEHO's own way into the host. `service.start` and `service.restart` can be
undone. `service.get` and the three lifecycle writes take one exact `name`
(in the schema and in the handler): 1 to 256 characters, not blank, no `*`,
`?`, `[` or `]`, and no control, line-break or format characters. The cmdlets
read `-Name` as a wildcard pattern, so `Stop-Service -Name '*'` would stop
every service. The handler checks the name before it builds the script, and
its error states the rule, never the name. Real names such as
`MSSQL$SQLEXPRESS` pass.
Reads ride satellite runners; the `dangerous` ops are excluded from satellites
by the tier ladder.

`winsrv.system.hardware` gives the machine facts a migration inventory needs:
logical processors, memory in bytes, the SMBIOS product UUID, maker and model,
`Uefi` or `Bios`, and Secure Boot. A part that fails (Secure Boot needs admin
rights and a UEFI machine) is `null`; the read still answers.

The multi-step read `winsrv.migration.inventory` (group `migration`, `safe`)
returns the host as one server record in the common migration inventory
shape. It lives in `connectors/inventory/source_hosts.py`; see
`connectors-inventory.md`.

## Key types

- **`WinsrvConnector`** (`connector.py`) — `SshConnector` subclass. Class
  attributes: `product="winsrv"`, `version="2022.x"`, `impl_id="winsrv-ssh"`,
  `POWERSHELL_EXECUTABLE="powershell"`. Ships `fingerprint`, `probe`, `about`,
  the 25 bound-method op shims, `register_operations`, and the operator-less
  `execute` dispatcher shim. Inherits the asyncssh connection pool (one login per caller and target),
  `_auth_config`, `_run_command`, `_assert_reachable`, and `aclose()` from the
  adapter.
- **Shared pwsh transport** (`_shared/pwsh.py`, #3260) — `pwsh_run` (the single
  seam every handler routes its script through), `ps_single_quote` (the
  `shlex.quote` analogue), `encode_pwsh_command`, `strip_clixml`, `PwshRunError`.
  Per-connector wire variation rides three class-level seams:
  `POWERSHELL_EXECUTABLE` (`powershell` here), `POWERSHELL_SCRIPT_PREFIX` (the
  `$ProgressPreference` guard), `POWERSHELL_LOG_EVENT` (`winsrv_pwsh_executed`).
- **Op metadata** (`ops.py`) — `WinsrvOp` frozen dataclass (mirrors `WindowsDnsOp`
  / `Rke2Op`), `WINSRV_OPS` (`about` + the eight per-domain tuples: system, hardware,
  services, features, power, localusers, storage, time),
  `WINSRV_WHEN_TO_USE_BY_GROUP` (curated per-group blurbs, imported into the
  connector — the rke2 `RKE2_WHEN_TO_USE_WRITE_BY_GROUP` precedent), and
  `normalise_json_rows` (collapses `ConvertTo-Json`'s dict / list / null shapes
  to `list[dict]`).
- **Per-domain op modules** — `ops_system.py`, `ops_services.py`,
  `ops_features.py`, `ops_power.py`, `ops_localusers.py`, `ops_storage.py`,
  `ops_hardware.py`, `ops_time.py`. Each
  owns its handlers + op tuple, imports `WinsrvOp` from `ops.py`, and (for
  parameterized scripts) `ps_single_quote` from `_shared/pwsh`.
- **Registration** (`__init__.py`) — two-phase, mirroring windows_dns / rke2:
  synchronous `register_connector_v2` at import time (versioned triple + wildcard
  row); async `register_winsrv_typed_operations` queued onto the lifespan
  registrar list. No v1 `register_connector` — no chassis history.

## Transport: PowerShell-over-SSH

Every op runs `powershell -NoProfile -NonInteractive -EncodedCommand <base64>`
over the pooled SSH connection:

- **`powershell` (Windows PowerShell 5.1), not `pwsh` (PS7).** A Windows Server
  host ships 5.1; PS7 is a separate optional install absent by default. The
  connector sets `POWERSHELL_EXECUTABLE="powershell"` explicitly.
- **`-EncodedCommand` wire shape** — the script is UTF-16LE-encoded and base64'd
  (no BOM). The shell never parses the script text, so there is no `sh -c`
  quoting layer; only the PowerShell parser sees it.
- **`$ProgressPreference = 'SilentlyContinue'` guard** — prepended to every
  script so the ServerManager / CIM modules' first-use progress stream never
  serialises CLIXML noise onto the streams.
- **JSON out** — handlers pipe through `ConvertTo-Json` (explicit `-Depth`) and
  `pwsh_run` parses stdout with stdlib `json`.
- **Hashtable envelope for list reads** — `ConvertTo-Json` emits *nothing* on a
  zero-object pipeline (which trips `pwsh_run`'s empty-stdout guard), so every
  list read wraps its result in `@{ rows = $x; total = $x.Count }` and runs under
  `$ErrorActionPreference = 'Stop'` (a cmdlet error must surface as a real
  `PwshRunError`, not read as a false-empty inventory). The `{rows, total}`
  envelope is what the dispatcher's JSONFlux reducer keys on to spill a
  set-shaped result to a `result_query` handle.
- **`shutdown.exe` for power ops** — a bare `Restart-Computer -Force` tears down
  the SSH channel before the JSON ack flushes (`pwsh_run` would raise on the
  truncated read, reporting failure on a reboot that succeeded). The power ops
  instead *schedule* the reboot/shutdown with `shutdown.exe /r|/s /t <delay>`
  (default 15s), so the ack flushes cleanly and the host goes down after the
  delay. `$LASTEXITCODE` is checked so a rejected schedule surfaces as a real
  `PwshRunError`.
- **Secret hygiene** — logging emits `script_len` / `encoded_len` /
  `exit_status` only; `PwshRunError` never retains the script or the encoded
  payload. The SSH credential is the only secret and it never reaches the script
  text.

### Injection safety

Operator-supplied strings (service / feature / user names, iSCSI IQN, volume
label, reboot message, NTP peers) are interpolated only inside **single-quoted** PowerShell
literals via `ps_single_quote` (every single-quote character PowerShell accepts —
`'` and the typographic quotes U+2018 to U+201B — is doubled, which is complete
escaping inside a single-quoted PowerShell string). Integers (delay, disk number, iSCSI port) are
validated to `int` before interpolation; `filesystem` and `drive_letter` are
validated against a bounded enum / `^[A-Za-z]$`; booleans render as fixed
`$true` / `$false` literals, never as interpolated operator text.

The power `message` is also a `shutdown.exe` argument, so the parameter schema
and the handler both enforce one rule: at most 512 characters; no double
quotes, backslashes or control characters; and it must not start with whitespace,
`/` or `-`. The agent hint for `message` states the same rule.

### No plaintext secret on the wire (deliberate)

The `-EncodedCommand` payload lands on the remote process argv and the script
body is visible to a privileged remote observer, so the shared transport's safety
contract **forbids credential material in the script**. Two consequences:

- **`localuser.list` shows when each local password was last set and when it
  expires.** Its rows carry `PasswordLastSet` and `PasswordExpires` as ISO 8601
  text (`.ToString('o')`, the `system.os-info` way); both are null when Windows
  has no value, and `PasswordExpires` is null when the password never expires.
  The domain-account counterpart is `msad.user.password-expiry`
  (`docs/codebase/connectors-msad.md`).
- **`localuser.create` is passwordless** (`New-LocalUser -NoPassword`) and
  `localuser.set` never touches the password. Provisioning a password is a
  deferred follow-up (the rke2 `token.rotate` mint-and-stash-in-Vault mold, so no
  secret enters the script) — until then set it out of band or via the domain
  (msad, #3262).
- **`iscsi.connect` has no CHAP** — `Connect-IscsiTarget` supports
  `-ChapUsername` / `-ChapSecret`, but the secret would land in the script. CHAP
  is out of scope for this cut (connect against a trusted fabric); a
  Vault-brokered CHAP flow is a follow-up.

A unit test (`test_no_write_op_exposes_a_secret_value_field`) pins this at the
schema level: no op declares a `password` / `secret` / CHAP parameter.

## `fingerprint(target)` / `probe(target)`

`fingerprint` runs one `-EncodedCommand` round-trip reading the hostname +
`Win32_OperatingSystem` (caption / version / build) + PowerShell version; returns
`vendor="microsoft"`, `product="windows-server"`, `version=<OS version>`,
`build=<build number>`, with `extras={hostname, os_caption, powershell_version}`.
Any transport / credential failure (`OSError`, `asyncssh.Error`, `ValueError`,
`VaultClientError`, `CredentialsReadError`, `PwshRunError`) maps to
`reachable=False` + `extras["error"]` — never an unhandled exception (#986).
`about` (`winsrv.about`) wraps `fingerprint` + `_assert_reachable`.

`probe` surfaces five distinct `ProbeResult.reason` values:

| reason | meaning |
| --- | --- |
| `tcp_unreachable` | the SSH TCP socket cannot connect |
| `ssh_auth_failed` | credentials rejected / handshake failed / Vault credential unresolvable |
| `powershell_unavailable` | SSH succeeded but the PowerShell reachability script failed |
| `command_failed` | post-connect transport failure (connection drop / timeout / socket error) after a successful handshake (the #986 post-connect guard) |
| `os_query_failed` | PowerShell runs but `Win32_OperatingSystem` is not readable (not a healthy Windows host, or WMI/CIM broken) |

## Auth

Uses the base `SshConnector._auth_config` **unchanged** — a Vault secret with
`ssh_private_key` prefers key auth, otherwise password auth runs. Credentials
resolve via `_shared/vault_creds` from the Vault KV-v2 path string in
`target.secret_ref`. The secret also holds a `known_hosts` line for the host
(the safe `net.ssh_keyscan` op reads it) or `known_hosts_insecure: true`;
without either the connect fails closed and `probe` reports `ssh_auth_failed`.
The transport prerequisite is an **OpenSSH server on the
Windows target** (same as windows_dns), with `powershell` reachable as the login
shell or via the default shell. Server-side setup:

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Start-Service sshd; Set-Service -Name sshd -StartupType Automatic
# Optionally make PowerShell the default SSH shell:
New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell `
  -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -PropertyType String -Force
```

`probe()` carries no operator, so its Vault read runs under the synthesised
system operator and fails closed to `ssh_auth_failed`.

## Control flow

1. **Boot** — `_eager_import_connectors()` imports the `winsrv` subpackage;
   `__init__.py` registers the v2 triple + wildcard synchronously and queues the
   typed-op registrar.
2. **Lifespan startup** — `run_typed_op_registrars()` →
   `register_winsrv_typed_operations` → `WinsrvConnector.register_operations`,
   which upserts each `WINSRV_OPS` entry into `endpoint_descriptor` (idempotent
   across restarts) with the curated per-group `when_to_use`. The op rows come
   from **runtime registration, not an alembic migration** — there is no schema
   change.
3. **Dispatch** — `POST /api/v1/operations/call` resolves
   `connector_id="winsrv-ssh-2022.x"` + the target and invokes the bound handler
   through the policy/audit path. `dangerous` + `requires_approval` ops park at
   `needs-approval` first. The CLI reaches the same path via `meho operation call
   winsrv-ssh-2022.x <op_id> --target <name> --params '{...}'` (no dedicated `meho winsrv`
   verb package — the windows_dns / rke2 precedent for SSH-typed connectors).

## Building the next estate connector

`winsrv` is the mold for `msad` / `wsfc` / `hyperv`. When copying this package,
**the single most important footgun**:

> The shared transport's `POWERSHELL_EXECUTABLE` fallback is **`pwsh` (PS7)**,
> which a Windows Server host does NOT ship. A connector that forgets to set the
> class attribute gets a silent `pwsh -EncodedCommand`, which fails confusingly
> ("`pwsh` is not recognized") on every 5.1-only Windows host. **Every
> Windows-estate connector MUST set `POWERSHELL_EXECUTABLE = "powershell"`
> explicitly** (as `winsrv` and `windows_dns` do). The transport keeps the `pwsh`
> default (`_DEFAULT_PS_EXECUTABLE` in `_shared/pwsh.py`); the estate connectors
> override it, so the default is never hit in production.

Other copy points: set `POWERSHELL_SCRIPT_PREFIX` to the `$ProgressPreference`
guard if the connector's cmdlet module emits first-use progress; give
`POWERSHELL_LOG_EVENT` a connector-scoped name; keep the `{rows, total}` envelope
under `$ErrorActionPreference = 'Stop'` for list reads; interpolate every
operator string through `ps_single_quote`; never embed credential material in a
script; and put destructive ops on the `dangerous` + `requires_approval` tier
(the rke2 mold).

## Tests

`backend/tests/test_connectors_winsrv.py` — mirrors the windows_dns harness
(`_StubTarget`, `_completed_process`, `patch.object(connector, "_run_command",
AsyncMock(...))`); assertions decode the `-EncodedCommand` base64 back to the
script text. Covers the transport (`powershell` + `$ProgressPreference`), the
registry-triple round-trip, the 26-op surface + safety-tier + group-coverage
invariants, every op group's script construction, the injection-safety escape on
every parameterized script (service / feature / user name, iSCSI IQN, volume
label, reboot message — single-quote doubling), the secret-hygiene invariant (no
secret-value parameter on any op; passwordless create/set), the `disk.format`
RAW-disk guard + `force` override + input validation, the `about` fingerprint
mapping, and the probe reason matrix. **No spec-reconcile lane** — the cmdlet
surface ships no OpenAPI (the confirmed convention for SSH-typed connectors);
drift protection is this ordinary unit suite.
`backend/tests/test_connectors_winsrv_feature_remove.py` pins the `dangerous` +
approval tier of `feature.remove`, and
`backend/tests/test_connectors_windows_dc_build_ops.py` covers `time.get` /
`time.set`.

## CLI

No dedicated `meho winsrv` verb package (the windows_dns / rke2 precedent for
SSH-typed connectors). CLI parity is the generic dispatch path — `meho operation
call winsrv-ssh-2022.x <op_id> --target <name> --params '{...}'` — plus the `winsrv` product
token added to the OpenAPI `TargetCreate.product` enum (regenerated from the live
registry, so `meho targets create --product winsrv ...` validates and the
generated Go client knows the token).

## Known issues / scope

- **Local-user passwords** are not provisioned (create is `-NoPassword`); a
  Vault-minted-password flow (rke2 `token.rotate` mold) is a follow-up.
- **iSCSI CHAP** is not supported (`iscsi.connect` connects against a trusted
  fabric); a Vault-brokered CHAP flow is a follow-up.
- **`disk.format`** is non-destructive by construction: it `Initialize-Disk`s
  only a `RAW` disk and `New-Partition -UseMaximumSize` only allocates
  **unallocated** space, so it never removes an existing partition or its data.
  It refuses a non-`RAW` disk unless `force=true`; `force=true` then only
  provisions the disk's free space (a full disk fails at `New-Partition`) — it
  does **not** wipe. A true data-destroying wipe (`Clear-Disk -RemoveData`) is
  deliberately not offered on this `caution` op: per the #3259 tier doctrine a
  wipe belongs to a separate `dangerous` op with its own ticket.
- **No live proof against a Windows Server host yet.** The probe,
  feature-install and service ops are checked by the unit tests only.
- Host-key checking is on for the whole SSH family. The target's Vault secret
  holds a `known_hosts` pin for the host, or `known_hosts_insecure: true` to
  turn the check off for that one target. A secret with neither stops the
  connection before any credential is sent (`SshHostKeyUnpinnedError` in
  `connectors/adapters/ssh.py`).

## What a target needs

`WinsrvConnector` declares what a target of this product needs. The core only reads it; no login code changed.

- Default port: 22.
- Extra settings: none. The code reads no key of the target's `extras`.
- Login: Two ways. `key`: `username` (optional), `ssh_private_key` (several lines), `known_hosts` (several lines). `password`: `username` (optional), `password`, `known_hosts` (several lines). `SshConnector._auth_config` also accepts `private_key` in place of `ssh_private_key`; the form shows the main name. `known_hosts` is required because the adapter refuses a host whose key it cannot check. On a Windows host set `username`: without it the adapter logs in as `root`.
- Test read: `winsrv.system.os-info` (a `safe` read that needs no input).

The declaration is on this class only. See [connector-target-form.md](connector-target-form.md).

## References

- Task #3261 (connector); Initiative #3259 (Microsoft estate); prerequisite
  #3260 / PR #3268 (shared `_shared/pwsh` transport hoist).
- Molds: `docs/codebase/connectors-windows-dns.md` (structure + probe #986
  discipline + PowerShell-over-SSH transport), `docs/codebase/connectors-rke2.md`
  (approval-parked-write mold).
- Cmdlet references (Windows Server 2022 / PowerShell 5.1):
  <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/>,
  <https://learn.microsoft.com/en-us/powershell/module/servermanager/>,
  <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.localaccounts/>,
  <https://learn.microsoft.com/en-us/powershell/module/storage/>,
  <https://learn.microsoft.com/en-us/powershell/module/iscsi/>.
