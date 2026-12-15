# Connector: msad (msad-2022.x / `msad-ssh`)

## Overview

The `msad` connector is the typed `Connector` subclass that manages **Active
Directory** — domain / forest / DC topology facts, and day-2 reads plus guarded
writes over users, groups, computers, and organizational units — through the
`ActiveDirectory` PowerShell module (Windows PowerShell 5.1) run on a **domain
controller** over SSH. It is registered under the `(product="msad",
version="2022.x", impl_id="msad-ssh")` registry triple plus the `("msad", "",
"")` wildcard fallback row, and is a child of the shared `SshConnector` adapter
(`connectors/adapters/ssh.py`) — the same transport base as `WindowsDnsConnector`
and `WinsrvConnector`.

AD exposes **no unified REST API** for these operations; without this connector
day-2 AD tasks run through raw guest commands and hand-run PowerShell, outside
MEHO's approval and audit path. The connector is a structural copy of the `winsrv` **estate
mold** (#3261): identity canary + per-domain op groups on the `SshConnector` base,
the PowerShell-over-SSH transport `_shared/pwsh` (base64 UTF-16LE
`-EncodedCommand` + stdlib `json` parse), the `{rows, total}` JSONFlux envelope
for list reads, and the `rke2` approval-parked-write mold for destructive ops. It
complements — not duplicates — `windows_dns` (DNS records) on the same DC.

Registry-triple rationale: `product="msad"` is a short, **separator-free** token
because `parse_connector_id` derives the product from the first hyphen-segment of
`impl_id`, so `connector_id="msad-ssh-2022.x"` round-trips (a hyphen/underscore in
the product token breaks the registry's round-trip guard at boot).
`version="2022.x"` marks the cmdlet surface (stable across Windows Server 2019 →
2025 DCs). `impl_id="msad-ssh"` leaves room for a future `msad-winrm` sibling.

Source: `backend/src/meho_backplane/connectors/msad/`.

## In-task decisions (on the record)

### DC-targeting: the SSH target host IS the domain controller

Every AD cmdlet runs on the SSH target **without** an explicit `-Server` — the
`ActiveDirectory` module contacts the local DC by default. The default and **only
supported topology is "the SSH target host IS a domain controller."** A jump-host
pattern — where the SSH host is not the DC and the cmdlets carry `-Server
<other-dc>` plus a second `-Credential` secret to reach the DC — is **explicitly
deferred**: it needs a second credential brokered from Vault (the connector's
single Vault secret is the SSH credential), and no consumer needs it yet. When a
consumer does, the follow-up adds an optional `-Server` + Vault-brokered
`-Credential` seam; until then, point `msad` targets directly at a DC.

### Passwords: never in a parameter, never in the script

The shared pwsh transport puts the script on the remote command line
(`-EncodedCommand`). A privileged person on the server can see it there (see
`_shared/pwsh`). So no password may be part of a script.

- **`user.create` creates a disabled account without a password.** Per
  `New-ADUser`, an account created without `-AccountPassword` is disabled and
  "cannot be enabled until a password is set."
- **`user.set` never touches the password.**
- **`msad.user.set-password` sets the password** (see the section below). It
  takes a reference into the secret store, not the password. The value goes to
  PowerShell on standard input, not on the command line.

A unit test (`test_no_op_exposes_a_secret_value_field`) checks the schemas: no
op has a `password` / `secret` / `credential` parameter. The only op id that
sets a password is `msad.user.set-password`, and its one secret-related
parameter is the reference `password_ref` (`test_password_op_ids`).

## Op surface (35 ops across six groups)

Safety tier is a reach decision per the Initiative #3259 satellite table: reads =
`safe` (ride satellite runners); writes = `caution` (satellite-
executable only through the Stage-3 composed write gate, #2901) or
`dangerous` where their declared facts give it (satellite-EXCLUDED); destructive =
`dangerous` + `requires_approval` (satellite-EXCLUDED by the tier ladder,
central-dial / on-site only).

| op | safety | approval | cmdlet(s) |
| --- | --- | --- | --- |
| `msad.about` | safe | no | `Get-ADDomain` (minimal) + AD module version |
| `msad.domain.info` | safe | no | `Get-ADDomain` (FSMO PDC/RID/Infra, mode) |
| `msad.domain.forest` | safe | no | `Get-ADForest` (FSMO schema/naming, mode) |
| `msad.domain.controllers` | safe | no | `Get-ADDomainController -Filter *` |
| `msad.domain.replication` | safe | no | `Get-ADReplicationPartnerMetadata -Scope Domain` |
| `msad.user.list` | safe | no | `Get-ADUser -Filter *` (capped) |
| `msad.user.get` | safe | no | `Get-ADUser -Identity` |
| `msad.user.search` | safe | no | `Get-ADUser -Filter {name/sam -like}` (capped) |
| `msad.user.password-expiry` | safe | no | `Get-ADUser -Identity -Properties pwdLastSet, PasswordNeverExpires, PasswordExpired, msDS-UserPasswordExpiryTimeComputed` |
| `msad.user.set-password` | dangerous | **yes** | `Set-ADAccountPassword -Reset` + `Enable-ADAccount` (password from the secret store, over standard input) |
| `msad.user.create` | dangerous | no | `New-ADUser` (disabled, no password) |
| `msad.user.set` | caution | no | `Set-ADUser` (never a password) |
| `msad.user.enable` | dangerous | no | `Enable-ADAccount` |
| `msad.user.disable` | dangerous | **yes** | `Disable-ADAccount` |
| `msad.user.delete` | **dangerous** | **yes** | `Remove-ADUser -Confirm:$false` |
| `msad.group.list` | safe | no | `Get-ADGroup -Filter *` (capped) |
| `msad.group.get` | safe | no | `Get-ADGroup -Identity` |
| `msad.group.members` | safe | no | `Get-ADGroupMember -Identity` |
| `msad.group.add-member` | dangerous | **yes** | `Add-ADGroupMember -Confirm:$false` |
| `msad.group.remove-member` | dangerous | **yes** | `Remove-ADGroupMember -Confirm:$false` |
| `msad.group.delete` | **dangerous** | **yes** | `Remove-ADGroup -Confirm:$false` |
| `msad.computer.list` | safe | no | `Get-ADComputer -Filter *` (capped) |
| `msad.computer.get` | safe | no | `Get-ADComputer -Identity` |
| `msad.computer.join-prestage` | dangerous | no | `New-ADComputer` |
| `msad.computer.unjoin` | dangerous | **yes** | `Disable-ADAccount` |
| `msad.computer.delete` | **dangerous** | **yes** | `Remove-ADComputer -Confirm:$false` |
| `msad.ou.list` | safe | no | `Get-ADOrganizationalUnit -Filter *` (capped) |
| `msad.ou.create` | caution | no | `New-ADOrganizationalUnit` |
| `msad.ou.move` | dangerous | no | `Move-ADObject` |
| `msad.group.create` | dangerous | **yes** | `New-ADGroup` (returns an existing group with `created: false`) |
| `msad.ou.grant-create-child` | dangerous | **yes** | `Get-Acl` / `Set-Acl` on `AD:\<dn>` with an `ActiveDirectoryAccessRule` (like `dsacls /I:T /G group:CC;<class>`) |
| `msad.ou.revoke-create-child` | dangerous | **yes** | removes that rule again |
| `msad.domain.settings` | safe | no | `Get-ADDefaultDomainPasswordPolicy` + `ms-DS-MachineAccountQuota` |
| `msad.domain.password-policy.set` | dangerous | **yes** | `Set-ADDefaultDomainPasswordPolicy` |
| `msad.domain.machine-account-quota.set` | dangerous | **yes** | `Set-ADDomain -Replace @{'ms-DS-MachineAccountQuota' = <n>}` |

A call made with a token (MCP, the command line, REST) runs only `safe` ops at
once. A `caution` op without its own approval flag then waits for an approval
click; in the web interface it runs at once (`_person_park_reason` in
`operations/_validate.py`).

`group.add-member` and `group.remove-member` always wait for a person to
approve them, also in the web interface. A group membership gives rights in
the domain: one call can add an account to Domain Admins. So these two get the
same approval as `group.create`, and as the group membership writes of the
Keycloak connector. MEHO does not keep a list of admin groups for
this: a group can be named by name, DN, GUID or SID, and groups can be nested,
so such a list would miss cases.

A person approves each call of these two. The connector marks them with
`declare_per_call_approval` (`connectors/msad/op_classes.py`), Since release 0.50 that mark no longer decides for them: they are
`dangerous`, so a person's call waits, and a standing grant or a run approval covers it by its risk level, up to `dangerous` ([policy.md](policy.md), "The decision of a call").

`ou.move` is `dangerous` and declares `changes_rights=True`. The object
takes the rights it inherits from its new parent, so a move changes who has
access to it. Its approval flag stays off, like `user.create`. A person's
call in the web interface waits for an approval click, as for every
`dangerous` op. A call made with a token waits too. Since release 0.50, a standing grant or a run approval covers it by its risk level, up to `dangerous` ([policy.md](policy.md), "The decision of a call"); on a
target marked high risk the move is `destructive` and always waits. A
satellite runner does not run it.

The three `dangerous` ops (`user.delete`, `group.delete`, `computer.delete`) are
`requires_approval=True` — a dispatch parks at `needs-approval` for a human
decision (the rke2 write mold; the generic params-echo default (#1856) surfaces
target / params redaction-safely to the reviewer). The **agent-principal ceiling**
therefore applies: an agent session cannot self-approve these — approval is a
human decision (v0.1-spec §7), so an agent dispatch floors at the approval queue
until an operator approves in the console / CLI. Reads ride satellite runners; the
`dangerous` ops are excluded from satellites by the tier ladder.

`-Confirm:$false` on the delete / remove-member ops suppresses the AD cmdlets'
own interactive confirmation prompt (they carry a High `ConfirmImpact` and would
otherwise hang over the non-interactive `-EncodedCommand` transport) — the
governance gate is MEHO's `requires_approval`, not AD's `-Confirm`.

### "unjoin" is a disable, not a delete

`computer.unjoin` runs `Disable-ADAccount` — the inverse of a live domain join
from the directory side: the machine can no longer authenticate to the domain,
but its account object is retained. A full object removal is the separate
`dangerous` `computer.delete`.

`computer.unjoin`, `user.disable` and `group.remove-member` still declare
`cannot_be_undone`. Any identity is accepted, so a call can disable MEHO's own
account, or remove it from the group that lets it sign in. Then MEHO cannot
undo the change.

## Building a new domain (`domain-config` group, group create, OU access rules)

These ops cover the AD steps of a domain controller build. Every change waits
for a person to approve it, reads the result back, and is safe to run twice.

- **`msad.domain.settings`** returns the default password rules and the join
  limit (how many computers a normal user may join) in one answer. DNS
  settings come from the `windns` connector (`windns.zone.get`,
  `windns.forwarder.list`) and the time source from `winsrv.time.get`,
  because those run against their own targets.
- **`msad.domain.password-policy.set`** changes only the rules you give:
  `min_length`, `history_count`, `max_age_days` (0 = never expires),
  `min_age_days`, `complexity_enabled`, `lockout_threshold`,
  `lockout_duration_minutes`, `lockout_window_minutes`. Every value is a
  checked integer or boolean, so no operator text reaches the script.
  Reversible password encryption is not offered on purpose. The op sets rules;
  it never takes or returns a password.
- **`msad.domain.machine-account-quota.set`** sets the join limit (0 to 1000).
  With 0, give a group the right to create computers with
  `msad.ou.grant-create-child`, or prestage accounts with
  `msad.computer.join-prestage`.
- **`msad.group.create`** looks the sAMAccountName up first (a script-block
  filter binds it as a variable) and runs `New-ADGroup` only when it is
  missing. An existing group is returned with `created: false` and is not
  changed. `msad.group.delete` is the undo.
- **`msad.ou.grant-create-child`** adds an "allow create child" rule for one
  class (`computer`, `user` or `group`) to an OU or container, for that object
  and everything below it. It is the fixed form of `dsacls "<OU>" /I:T /G
  "<group>:CC;computer"`. The class's schema GUID is read from the schema
  partition. A rule counts as "the same" only when its whole scope matches:
  group, class GUID, allow, inherit to all objects below, and no inherited
  object type (a rule that reaches only one child type is narrower and is
  left alone). The rule is added only when no such rule already holds the
  right (`changed: false` otherwise). **`msad.ou.revoke-create-child`** takes
  only the "create child" right away from the rules with that scope. A rule
  that also holds other rights (for example "delete child") is written back
  without the "create child" bit, so the other rights stay. Every other rule
  stays as it is. Both ops read the permissions back after the save, fail when
  the saved state is not what they set, and return it as `rule_present`.
  Tests check the PowerShell text the ops build; there is no Windows server
  in the test run.

Code: `ops_domain_config.py`, `ops_groups.py`, `ops_ou_access.py`. Tests:
`backend/tests/test_connectors_windows_dc_build_ops.py`.

### Steps of a build that are not here yet

- **Making the server the first DC of a new forest** (`Install-ADDSForest`).
  It needs the recovery-mode password. The password can now travel on
  standard input (`pwsh_run(stdin=...)`, as `msad.user.set-password` does).
  What is still missing is the multi-step part: check the prerequisites,
  promote, wait for the restart, check the domain.
- **A certificate for LDAP on port 636.** A self-signed certificate is only
  useful when the clients trust it, and how the DC picks it up could not be
  checked without a Windows server. It needs its own decision.

## Set a password (`msad.user.set-password`)

Sets a new password on one account and, by default, enables it. This is the
step after `msad.user.create`, which makes a disabled account without a
password. It also resets a password.

| Parameter | Meaning |
|---|---|
| `identity` | The account: sAMAccountName, DN, GUID or SID. |
| `password_ref` | Where the password is in the secret store: `"<vault-path>#<field>"`, the same form as `secret_env` of `linux.script.run`. Never the password itself. |
| `enable` | Run `Enable-ADAccount` after the password is set. Default `true`. |

How the password travels:

1. The call waits for a person to approve it. The approval row, the audit row
   and the broadcast hold only `password_ref`. The op is pinned as a
   credential write (declared in `msad/op_classes.py`), so the
   approval input is stored encrypted and the broadcast shows no params. Its
   own preview shows the approver the account, the reference and `enable`.
2. Before the read, MEHO checks the path against the caller's tenant
   (`check_param_secret_ref`); a path outside the tenant's scope is refused.
   When the approved call runs, the handler reads the value from Vault under
   the operator's identity, through `SshConnector._resolve_secret` (the one
   Vault seam of the SSH connectors). A missing path or field stops the op
   before anything runs on the server. The error names the reference, never a
   value.
3. The value is base64-encoded and sent on standard input
   (`pwsh_run(stdin=...)` -> `SshConnector._run_command(stdin=...)`). Base64
   keeps non-ASCII characters safe from the server's console code page. The
   value is not on the command line, not in a log line and not in the flight
   recorder span (the span records only the command and the result).
4. The fixed script reads the line with `$input`, makes a `SecureString` and
   runs `Set-ADAccountPassword -Reset`, then `Enable-ADAccount`, then reads the
   account back.

The result is `{identity, sam_account_name, enabled, password_last_set,
op_class: "write"}`. It holds no password. An admin reset does not check the
password history or minimum age, so the same call can run twice with the same
result. The password must still meet the domain's password rules; if it does
not, the cmdlet fails and the op returns the error.

Code: `ops_password.py`. Tests: `backend/tests/test_connectors_msad_set_password.py`.

## Password age and expiry (`msad.user.password-expiry`)

MEHO logs in to Windows hosts over SSH with a domain account. Windows warns a
person who signs in that the password is about to expire. It does not warn a
service account that logs in over SSH; the login just stops working one day (by
default a domain password expires after 42 days). This read shows when that will
happen, for one account at a time. It is `safe`, needs no approval, changes
nothing, and returns no password or hash.

One parameter: `identity` (the same as `msad.user.get`: sAMAccountName, DN, GUID
or SID). The script runs `Get-ADUser -Identity <id> -Properties pwdLastSet,
PasswordNeverExpires, PasswordExpired, msDS-UserPasswordExpiryTimeComputed` and
returns the raw numbers; the date math runs in Python
(`ops_password.py::password_expiry_fields`) so the special values below are
unit-tested. The domain controller computes
`msDS-UserPasswordExpiryTimeComputed` itself, with the password rule that applies
to the account (the domain rule or a fine-grained password policy). Service
accounts are normal user objects, so the read covers them too.

It returns one flat object (not a list), so a sensor can point at it:

| Field | Type | Meaning |
| --- | --- | --- |
| `identity` | string | The identity you asked for. |
| `sam_account_name` | string | The account name. |
| `enabled` | bool | The account is enabled. |
| `password_last_set` | string or null | When the password was last set (ISO 8601 UTC). Null when it must be changed at the next logon. |
| `password_age_days` | integer or null | Whole days since then. |
| `password_never_expires` | bool | The "password never expires" flag is set. |
| `password_expired` | bool | The password has expired. |
| `password_expires_at` | string or null | When the password expires (ISO 8601 UTC). Null when it never expires. |
| `days_to_expiry` | integer or null | Whole days left, rounded down. Below 0 once expired. Null when it never expires. |

Both timestamps are FILETIME values (100-nanosecond intervals since 1601-01-01
UTC). The computed attribute has two special values
([MS-ADTS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/f9e9b7e2-c7ac-4db6-ba38-71d9696981e9)),
checked before any date conversion — `0x7FFFFFFFFFFFFFFF` lies after the year
9999 and would overflow a naive conversion:

| Value | Meaning | `password_expires_at` | `days_to_expiry` |
| --- | --- | --- | --- |
| `0x7FFFFFFFFFFFFFFF` | Never expires: the flag is set, a smart card is required, or the rule has no maximum age. | null | null |
| `0` | `pwdLastSet` is 0: the password must be changed at the next logon. | null | 0 |

### Sensor pin recipe: warn before a login password expires

Add one sensor for each account that MEHO logs in with. Point a threshold
assertion at `$.days_to_expiry` (the same field name `net.tls_inspect` uses for
certificates). Use it only for an account whose password can expire: for a
"never expires" account `days_to_expiry` is null and the sensor shows `unknown`.

```json
{"select": {"path": "$.days_to_expiry"},
 "compare": {"type": "threshold", "op": "lt", "degraded": 7, "critical": 1}}
```

```bash
meho sensor create --name ad-login-password-expiry \
  --connector-id msad-ssh-2022.x --op-id msad.user.password-expiry \
  --target '{"name": "<domain controller target>"}' \
  --params '{"identity": "<account name>"}' \
  --assertion '{"select":{"path":"$.days_to_expiry"},"compare":{"type":"threshold","op":"lt","degraded":7,"critical":1}}' \
  --cadence-kind interval --interval-seconds 21600 --severity critical
```

- 7 days or more left: `ok`.
- Fewer than 7 days left: `degraded` (a warning).
- Less than 1 day left, or already expired: `critical`.
- The check runs every 6 hours.

Member servers have the same gap for local accounts: `winsrv.localuser.list` rows
carry `PasswordLastSet` and `PasswordExpires` as ISO 8601 text (see
`docs/codebase/connectors-winsrv.md`).

## Key types

- **`MsadConnector`** (`connector.py`) — `SshConnector` subclass. Class
  attributes: `product="msad"`, `version="2022.x"`, `impl_id="msad-ssh"`,
  `POWERSHELL_EXECUTABLE="powershell"`, `POWERSHELL_SCRIPT_PREFIX` (the
  `$ProgressPreference` guard), `POWERSHELL_LOG_EVENT="msad_pwsh_executed"`. Ships
  `fingerprint`, `probe`, `about`, the 34 bound-method op shims,
  `register_operations`, and the operator-less `execute` dispatcher shim.
- **Shared pwsh transport** (`_shared/pwsh.py`, #3260) — `pwsh_run`,
  `ps_single_quote` (the `shlex.quote` analogue), `encode_pwsh_command`,
  `strip_clixml`, `PwshRunError`.
- **Op metadata** (`ops.py`) — `MsadOp` frozen dataclass (mirrors `WinsrvOp`),
  `MSAD_OPS` (`about` + the eight per-module tuples), `MSAD_WHEN_TO_USE_BY_GROUP`
  (curated per-group blurbs, registration fails closed without them),
  `normalise_json_rows`, `validate_limit`, and `ad_list_read` (the shared
  read-under-`'Stop'` helper that builds the `{rows, total}` envelope).
- **Per-domain op modules** — `ops_domain.py`, `ops_users.py`, `ops_password.py`
  (the password-expiry read, its date math and `msad.user.set-password`),
  `ops_groups.py`, `ops_computers.py`, `ops_ou.py`, `ops_ou_access.py`,
  `ops_domain_config.py`.
- **Registration** (`__init__.py`) — two-phase, mirroring winsrv: synchronous
  `register_connector_v2` at import time (versioned triple + wildcard row); async
  `register_msad_typed_operations` queued onto the lifespan registrar list. No v1
  `register_connector` — no chassis history.

## Transport: PowerShell-over-SSH

Every op runs `powershell -NoProfile -NonInteractive -EncodedCommand <base64>`
over the pooled SSH connection (one login per caller and target):

- **`powershell` (Windows PowerShell 5.1), not `pwsh` (PS7).** A Windows DC ships
  5.1; PS7 is absent by default. The connector sets
  `POWERSHELL_EXECUTABLE="powershell"` explicitly — **the load-bearing estate
  trap:** the shared transport's fallback is `pwsh`, so a connector that forgets
  this attribute silently emits `pwsh -EncodedCommand` and fails confusingly on
  every 5.1-only host.
- **`-EncodedCommand` wire shape** — the script is UTF-16LE-encoded and base64'd
  (no BOM). The shell never parses the script text; only the PowerShell parser
  does.
- **`$ProgressPreference = 'SilentlyContinue'` guard** — prepended so the
  ActiveDirectory module's first-use progress / import warning never CLIXML-
  serialises onto the streams.
- **JSON out** — reads pipe through `ConvertTo-Json` (explicit `-Depth`) and
  `pwsh_run` parses stdout with stdlib `json`. Rich AD objects are projected to a
  bounded scalar subset via `Select-Object` (or an explicit hashtable projection
  for the FSMO-bearing domain / forest reads) so the JSON stays stable and small.
- **`{rows, total}` envelope for list reads** — `ConvertTo-Json` emits *nothing*
  on a zero-object pipeline (which trips `pwsh_run`'s empty-stdout guard), so
  every list read wraps its result in `@{ rows = $x; total = $x.Count }` under
  `$ErrorActionPreference = 'Stop'` (a cmdlet error must surface as a real
  `PwshRunError`, not read as a false-empty inventory). The envelope is what the
  dispatcher's JSONFlux reducer keys on to spill a set-shaped result to a
  `result_query` handle. `-Filter *` reads carry a `-ResultSetSize` cap (default
  500, operator-overridable via `limit`) so a large domain can't blow the payload.

### Injection safety

Operator-supplied identities, attribute values, member identities, and DNs are
interpolated only inside **single-quoted** PowerShell literals via
`ps_single_quote` (every single-quote character PowerShell accepts — `'` and the
typographic quotes U+2018 to U+201B — is doubled, which is complete escaping
inside a single-quoted PowerShell string). The `limit` cap is Python-validated to a positive `int` before
interpolation; the `protected` toggle renders as a fixed `$true` / `$false`
literal.

The **`user.search`** query is the one non-`-Identity` operator input on a
filter. It is bound the documented injection-safe way: the query is wrapped in
`*…*`, assigned to `$q` as a single-quoted literal, and passed through a
**script-block** `-Filter {(Name -like $q) -or (SamAccountName -like $q)}`. Per
the `about_ActiveDirectory_Filter` guidance, the AD filter engine binds the
session variable's *value* as a data operand rather than re-parsing an
interpolated string — so a value containing a quote can't break out of the filter.

## `fingerprint(target)` / `probe(target)`

`fingerprint` runs one `-EncodedCommand` round-trip reading `Get-ADDomain` (DNS
root / NetBIOS / forest / domain mode / PDC emulator) + the ActiveDirectory module
version; returns `vendor="microsoft"`, `product="active-directory"`,
`version=<domain functional level>`, with `extras={dns_root, netbios_name, forest,
pdc_emulator, ad_module_version}`. Any transport / credential / non-DC failure
maps to `reachable=False` + `extras["error"]` — never an unhandled exception
(#986). `about` (`msad.about`) wraps `fingerprint` + `_assert_reachable`.

`probe` surfaces six distinct `ProbeResult.reason` values:

| reason | meaning |
| --- | --- |
| `tcp_unreachable` | the SSH TCP socket cannot connect |
| `ssh_auth_failed` | credentials rejected / handshake failed / Vault credential unresolvable |
| `powershell_unavailable` | SSH succeeded but the PowerShell reachability script failed |
| `command_failed` | post-connect transport failure (drop / timeout / socket error) after a successful handshake (the #986 guard) |
| `ad_module_unavailable` | PowerShell runs but the `ActiveDirectory` module is not installed (target is not a DC / lacks RSAT-AD) |
| `domain_unreachable` | the module is present but `Get-ADDomain` fails (directory services down / not a DC) |

The probe script checks module presence + domain readability in one round-trip and
always emits JSON (the `Get-ADDomain` failure is caught inside the script), so a
`PwshRunError` unambiguously means `powershell_unavailable`.

## Auth

Uses the base `SshConnector._auth_config` **unchanged** — a Vault secret with
`ssh_private_key` prefers key auth, otherwise password auth runs. Credentials
resolve via `_shared/vault_creds` from the Vault KV-v2 path in
`target.secret_ref`. The secret also holds a `known_hosts` line for the host or
`known_hosts_insecure: true`. The transport prerequisite is an **OpenSSH server on the
domain controller** with `powershell` reachable, plus the `RSAT-AD-PowerShell` /
AD DS role installed (present by default on a DC). `probe()` carries no operator,
so its Vault read runs under the synthesised system operator and fails closed to
`ssh_auth_failed`.

## Control flow

1. **Boot** — `_eager_import_connectors()` imports the `msad` subpackage;
   `__init__.py` registers the v2 triple + wildcard synchronously and queues the
   typed-op registrar.
2. **Lifespan startup** — `run_typed_op_registrars()` →
   `register_msad_typed_operations` → `MsadConnector.register_operations`, which
   upserts each `MSAD_OPS` entry into `endpoint_descriptor` (idempotent across
   restarts) with the curated per-group `when_to_use`. The op rows come from
   **runtime registration, not an alembic migration** — there is no schema change.
3. **Dispatch** — `POST /api/v1/operations/call` resolves
   `connector_id="msad-ssh-2022.x"` + the target and invokes the bound handler
   through the policy/audit path. `dangerous` + `requires_approval` ops park at
   `needs-approval` first. The CLI reaches the same path via `meho operation call
   msad-ssh-2022.x <op_id> --target <name> --params '{...}'`.

## Building on the estate mold

`msad` copies the `winsrv` package (see `docs/codebase/connectors-winsrv.md` →
"Building the next estate connector"). The single most important footgun is the
`POWERSHELL_EXECUTABLE = "powershell"` override (documented above). Other copy
points honoured here: the `$ProgressPreference` prefix; a connector-scoped
`POWERSHELL_LOG_EVENT`; the `{rows, total}` envelope under `$ErrorActionPreference
= 'Stop'` for list reads; `ps_single_quote` on every operator string; no
credential material in any script; and destructive ops on the `dangerous` +
`requires_approval` tier.

## Tests

`backend/tests/test_connectors_msad.py` — mirrors the winsrv harness
(`_StubTarget`, `_completed_process`, `patch.object(connector, "_run_command",
AsyncMock(...))`); assertions decode the `-EncodedCommand` base64 back to the
script text. Covers the transport (`powershell` + `$ProgressPreference`), the
registry-triple round-trip, the 35-op surface + safety-tier + group-coverage
invariants, every op group's script construction, the injection-safety escape on
every parameterized script (identity / member / search query / OU DN —
single-quote doubling), the `user.search` script-block filter form, the
`limit`/`-ResultSetSize` validation, the password-expiry date math (both special
values, an expired password, missing values), the secret-hygiene invariant (no
secret-value parameter on any op; passwordless create; the password set takes only a reference),
the `about` fingerprint mapping, and the full six-reason probe matrix. The global
`test_flight_recorder_typed_spans.py` conformance sweep lists `msad-ssh` in
`_EXPECTED_TYPED_IMPLS`. **No spec-reconcile lane** — the cmdlet surface ships no
OpenAPI (the confirmed convention for SSH-typed connectors); drift protection is
this ordinary unit suite.

## CLI

No dedicated `meho msad` verb package (the windows_dns / winsrv / rke2 precedent
for SSH-typed connectors). CLI parity is the generic dispatch path — `meho
operation call msad-ssh-2022.x <op_id> --target <name> --params '{...}'` — plus the `msad`
product token added to the OpenAPI `TargetCreate.product` enum (regenerated from
the live registry, so `meho targets create --product msad ...` validates and the
generated Go client knows the token).

## Known issues / scope

- **Jump-host / `-Server` targeting** is deferred — the SSH target must itself be
  a domain controller. See the in-task decision above.
- **OU deletion** is out of scope for this cut; it is a natural follow-up when a
  consumer needs it.
- **No live proof against a domain controller yet.** The probe and the writes
  (for example group-member add) are checked by the unit tests only.
- Host-key checking is on for the whole SSH family. The target's Vault secret
  holds a `known_hosts` pin for the host, or `known_hosts_insecure: true` to
  turn the check off for that one target. A secret with neither stops the
  connection before any credential is sent (`SshHostKeyUnpinnedError` in
  `connectors/adapters/ssh.py`).

## What a target needs

`MsadConnector` declares what a target of this product needs. The core only reads it; no login code changed.

- Default port: 22.
- Extra settings: none. The code reads no key of the target's `extras`.
- Login: Two ways. `key`: `username` (optional), `ssh_private_key` (several lines), `known_hosts` (several lines). `password`: `username` (optional), `password`, `known_hosts` (several lines). `SshConnector._auth_config` also accepts `private_key` in place of `ssh_private_key`; the form shows the main name. `known_hosts` is required because the adapter refuses a host whose key it cannot check. On a Windows host set `username`: without it the adapter logs in as `root`.
- Test read: `msad.domain.info` (a `safe` read that needs no input).

The declaration is on this class only. See [connector-target-form.md](connector-target-form.md).

## References

- Task #3262 (connector); Initiative #3259 (Microsoft estate); prerequisites
  #3260 (shared `_shared/pwsh` transport hoist) and #3261 (`winsrv` estate mold).
- Molds: `docs/codebase/connectors-winsrv.md` (structure + probe #986 discipline +
  PowerShell-over-SSH transport + the `POWERSHELL_EXECUTABLE` trap),
  `docs/codebase/connectors-windows-dns.md`, `docs/codebase/connectors-rke2.md`
  (approval-parked-write mold).
- Cmdlet references (ActiveDirectory module, Windows Server 2022 / PowerShell
  5.1): <https://learn.microsoft.com/en-us/powershell/module/activedirectory/>
  (`Get-ADDomain` / `Get-ADForest` / `Get-ADUser` / `New-ADUser` / `Set-ADUser` /
  `*-ADAccount` / `Get-ADGroup` / `Add-ADGroupMember` / `Get-ADComputer` /
  `New-ADComputer` / `Get-ADOrganizationalUnit` / `Move-ADObject` /
  `Get-ADReplicationPartnerMetadata`), and `about_ActiveDirectory_Filter` for the
  safe script-block filter form.
