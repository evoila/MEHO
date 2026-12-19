# Connector: windows_dns (windns-2016.x / `windns-ssh`)

## Overview

The `windows_dns` connector is the typed `Connector` subclass that manages
**Windows AD-DNS records** (the Windows `DnsServer` PowerShell module) over
SSH → PowerShell. It is registered under the
`(product="windns", version="2016.x", impl_id="windns-ssh")` registry triple
plus the `("windns", "", "")` wildcard fallback row, and is a child of the
shared `SshConnector` adapter (`connectors/adapters/ssh.py`) — the same
transport base as `Bind9Connector`, `PfSenseConnector`, `Rke2SshConnector`,
`MsadConnector` and `WinsrvConnector`.

Windows AD-DNS exposes **no record-management REST API**; before this
connector the only path was manual `ssh <dc> powershell
Add-DnsServerResourceRecord…`, which bypasses MEHO's audit/approval plane
entirely. The connector is a structural sibling of bind9 (it mirrors bind9's
identity + zone + record op surface and safety levels) built on the
shared PowerShell-over-SSH transport `_shared/pwsh.py` (base64
UTF-16LE `-EncodedCommand` + stdlib `json` parse). Zone creation/deletion is
out of scope, matching bind9 — the write surface is record-scoped.

Registry-triple rationale: `product="windns"` is a short, separator-free
token because `parse_connector_id` derives the product from the first
hyphen-segment of `impl_id`, so `connector_id="windns-ssh-2016.x"`
round-trips (a hyphen/underscore in the product token breaks the registry's
round-trip guard at boot — the reason `vcf_logs` retired its `vcf-logs`
token). `version="2016.x"` marks the DnsServer cmdlet surface, stable across
Windows Server 2016 → 2025. `impl_id="windns-ssh"` leaves room for a future
`windns-winrm` sibling.

Source: `backend/src/meho_backplane/connectors/windows_dns/`.

## Op surface (9 ops)

| op | safety | approval | cmdlet(s) |
| --- | --- | --- | --- |
| `windns.about` | safe | no | `Get-Module -ListAvailable DnsServer` + `[System.Net.Dns]::GetHostName()` |
| `windns.zone.list` | safe | no | `Get-DnsServerZone` |
| `windns.record.get` | safe | no | `Get-DnsServerResourceRecord -ZoneName [-Name] [-RRType]` |
| `windns.record.add` | caution | no | `Add-DnsServerResourceRecordA -IPv4Address` (A) / `Add-DnsServerResourceRecordCName -HostNameAlias` (CNAME), optional `-TimeToLive (New-TimeSpan -Seconds <ttl>)` |
| `windns.record.remove` | **destructive** | **yes** | `Remove-DnsServerResourceRecord -ZoneName -Name -RRType -Force` |
| `windns.zone.get` | safe | no | `Get-DnsServerZone -Name` + the zone's SOA record |
| `windns.zone.set` | dangerous | **yes** | `Set-DnsServerPrimaryZone -DynamicUpdate` and/or SOA minimum TTL via `Set-DnsServerResourceRecord` |
| `windns.forwarder.list` | safe | no | `Get-DnsServerForwarder` |
| `windns.forwarder.set` | dangerous | **yes** | `Set-DnsServerForwarder -IPAddress @(...) [-UseRootHint]` |

`record.add` is `safety_level="caution"` (a DNS change is global — no
per-caller scoping), mirroring bind9's `record.add`; `requires_approval=false`.
Still, a call made with a token (MCP, the command line, REST) runs only `safe` ops at
once. A `caution` op without its own approval flag then waits for an approval
click; in the web interface it runs at once (`_person_park_reason` in
`operations/_validate.py`).
`record.remove` was promoted to the governed destructive tier by the #3288
operator ruling (mirroring #3247 for `bind9.record.remove`):
`safety_level="destructive"` + `requires_approval=True`, tagged
`delete`/`destructive`. As the `-Force` RRset clear removes **every** value of
an RRType at a name in one write, it rides the same governed-delete gate as
`bind9.record.remove` — preview → park → distinct-human approval → audited
resume. A bare dispatch is refused `preview_binding_required`; a park without a
resolvable blast radius is refused `blast_radius_required`. The park-time
blast-radius preview (`ops_record_remove_preview._windns_record_remove_preview`,
a read-only `Get-DnsServerResourceRecord` projection) names the
`(zone, name, type)` record-set and enumerates every value that dies
(`irreversibility="recreatable"`, `match_count`). The read stops on any
error: only "name does not exist" (`WIN32 9714`) counts as no record. A missing
zone, missing rights or a stopped DNS service makes the preview decline, so the
park is refused instead of showing `match_count: 0`. It also declines when
the answer has no `rows`, a `total` that does not match the row count, or a
row without a text `rdata`. `record.get` supports
A/AAAA/CNAME/MX/TXT/PTR/NS/SRV/SOA as `-RRType` filters; `record.remove`
the same set minus SOA; `record.add` is A + CNAME only (the bind9
write-surface mirror). `record.remove` deletes **all** records matching
`(zone, name, RRType)` — the cmdlet default when `-RecordData` is omitted; a
surgical single-value `windns.record.delete` sibling (bind9-style, with
`-RecordData` disambiguation) is a documented follow-up (see #3288 PR body),
deferred because `record.remove` is already `(name, type)`-scoped and adding a
new op meaningfully expands surface beyond this posture sweep.

## Key types

- **`WindowsDnsConnector`** (`connector.py`) — `SshConnector` subclass.
  Class attributes: `product="windns"`, `version="2016.x"`,
  `impl_id="windns-ssh"`, `POWERSHELL_EXECUTABLE="powershell"`. Ships
  `fingerprint`, `probe`, `about`, the bound-method op shims
  (`windows_dns_zone_list`, `windows_dns_zone_get` / `_set`,
  `windows_dns_record_get` / `_add` / `_remove`, `windows_dns_forwarder_list` /
  `_set`),
  `register_operations`, and the operator-less `execute` dispatcher shim
  (same shape as bind9). Inherits the asyncssh connection pool (one login
  per caller and target), `_auth_config`, `_run_command`, `_assert_reachable`,
  and `aclose()` from the adapter.
- **Shared pwsh transport** (`_shared/pwsh.py`) — `pwsh_run` (the single
  seam every handler routes its script through), `encode_pwsh_command`
  (the base64/UTF-16LE encoder), `ps_single_quote` (the `shlex.quote`
  analogue), `strip_clixml` (the CLIXML-warning net), `PwshRunError`
  (structured failure carrying `exit_status` + truncated `stderr`, never
  the script body or auth material), `PWSH_DEFAULT_DEPTH` (=4). Hoisted
  out of the former package-local `windows_dns/_pwsh` + `holodeck/_pwsh`
  copies (#3260, executing the #2759 note) once the Microsoft-estate
  program (#3259) pushed the consumer count past the ≥3 sharing
  threshold. Per-connector wire variation is three class-level seams on
  the connector: `POWERSHELL_EXECUTABLE` (`powershell` here),
  `POWERSHELL_SCRIPT_PREFIX` (the `$ProgressPreference` guard here),
  `POWERSHELL_LOG_EVENT` (`windows_dns_pwsh_executed`).
- **Op metadata** (`ops.py`) — `WindowsDnsOp` frozen dataclass (mirrors
  `Bind9Op`) and `WINDOWS_DNS_OPS` (`about` + `ZONE_OPS` +
  `ZONE_SETTINGS_OPS` + `RECORD_OPS` + `FORWARDER_OPS`).
- **Zone read** (`ops_zone.py`) — `windows_dns_zone_list` and
  `normalise_json_rows` (collapses `ConvertTo-Json`'s dict / list / null
  shapes to `list[dict]`).
- **Record ops** (`ops_record.py`) — `windows_dns_record_get` / `_add` /
  `_remove` and the supported-`RRType` frozensets. `ps_single_quote` (the
  PowerShell analogue of `shlex.quote`) is imported from `_shared/pwsh`.
- **Registration** (`__init__.py`) — two-phase, mirroring bind9:
  synchronous `register_connector_v2` at import time (versioned triple +
  wildcard row); async `register_windows_dns_typed_operations` queued onto
  the lifespan registrar list. No v1 `register_connector` — no chassis
  history.

## Transport: PowerShell-over-SSH

Every op runs `powershell -NoProfile -NonInteractive -EncodedCommand
<base64>` over the pooled SSH connection:

- **`powershell` (Windows PowerShell 5.1), not `pwsh` (PS7).** A Windows
  Server AD-DNS host ships 5.1; PS7 is a separate optional install that is
  absent by default on a domain controller (verified 2026-08-03 against a
  live WS2022 DC: `pwsh` → "not recognized"; `powershell` → DnsServer
  module 2.0.0.0). A future PS7 target overrides the
  `POWERSHELL_EXECUTABLE` class attr.
- **`-EncodedCommand` wire shape** — the script is UTF-16LE-encoded and
  base64'd (no BOM). The shell never parses the script text, so there is no
  `sh -c` quoting layer; only the PowerShell parser sees it.
- **`$ProgressPreference = 'SilentlyContinue'` guard** — prepended to every
  script so the DnsServer module's first-use progress stream never
  serialises CLIXML noise onto stderr.
- **JSON out** — handlers pipe through `ConvertTo-Json` (explicit
  `-Depth 4`; the PowerShell default of 2 silently truncates nested
  `RecordData`) and `pwsh_run` parses stdout with stdlib `json`.
- **Hashtable envelope for reads** — `ConvertTo-Json` emits *nothing* on a
  zero-object pipeline, which would trip `pwsh_run`'s empty-stdout guard,
  so both list reads (`zone.list`, `record.get`) wrap their result:
  `ConvertTo-Json -Depth 4 -InputObject @{ rows = $x; total = $x.Count }`.
  `record.get` runs under `$ErrorActionPreference = 'SilentlyContinue'`
  (a missing zone / no-match read is a legitimate empty result);
  `zone.list` runs under `'Stop'` (it takes no narrowing parameters, so a
  cmdlet error — DNS service stopped, insufficient rights — must exit
  non-zero and surface the real stderr via `PwshRunError`, not read as a
  false empty inventory). Writes also run under `'Stop'` with a
  `@{ ok = $true }` JSON tail.
- **Secret hygiene** — logging emits `script_len` / `encoded_len` /
  `exit_status` only; `PwshRunError` never retains the script or the
  encoded payload. The SSH credential is the only secret and it never
  reaches the script text.

### Injection safety

Operator-supplied strings (zone / name / IP / CNAME target) are
interpolated only inside **single-quoted** PowerShell literals via
`ps_single_quote` (inside a single-quoted PowerShell string the only
metacharacters are the single-quote characters — `'` and the typographic
quotes U+2018 to U+201B — so doubling each of them is complete escaping). TTL is validated as a non-negative `int` before interpolation;
A-record IPs must parse as `ipaddress.IPv4Address` before reaching the wire.

## `fingerprint(target)` / `probe(target)`

`fingerprint` runs one `-EncodedCommand` round-trip reading the hostname +
DnsServer module presence/version; returns `vendor="microsoft"`,
`product="windows-dns"`, `version=<module version>`, with
`extras={hostname, dnsserver_module_present}`. Any transport / credential
failure (`OSError`, `asyncssh.Error`, `ValueError`, `VaultClientError`,
`CredentialsReadError`, `PwshRunError`) maps to `reachable=False` +
`extras["error"]` — never an unhandled exception (#986). `about`
(`windns.about`) wraps `fingerprint` + `_assert_reachable`.

`probe` surfaces five distinct `ProbeResult.reason` values:

| reason | meaning |
| --- | --- |
| `tcp_unreachable` | the SSH TCP socket cannot connect |
| `ssh_auth_failed` | credentials rejected / handshake failed / Vault credential unresolvable |
| `pwsh_unavailable` | SSH succeeded but the PowerShell reachability script failed |
| `command_failed` | post-connect transport failure — connection drop (`asyncssh.Error`) or command timeout / socket error (`OSError`) after a successful handshake (the #986 post-connect guard bind9 documents) |
| `dnsserver_module_missing` | PowerShell runs but the `DnsServer` module is not installed |

## Auth

Uses the base `SshConnector._auth_config` **unchanged** — a Vault secret
with `ssh_private_key` prefers key auth, otherwise password auth runs.
The secret also holds a `known_hosts` line for the host or
`known_hosts_insecure: true`. Credentials resolve via
`_shared/vault_creds` from the Vault KV-v2 path string in
`target.secret_ref` (the #2155 either/or shape). `probe()` carries no
operator, so its Vault read runs under the synthesised system operator and
fails closed to `ssh_auth_failed`.

## Control flow

1. **Boot** — `_eager_import_connectors()` imports the `windows_dns`
   subpackage; `__init__.py` registers the v2 triple + wildcard
   synchronously and queues the typed-op registrar.
2. **Lifespan startup** — `run_typed_op_registrars()` →
   `register_windows_dns_typed_operations` →
   `WindowsDnsConnector.register_operations`, which upserts each
   `WINDOWS_DNS_OPS` entry into `endpoint_descriptor` (idempotent across
   restarts) with the curated per-group `when_to_use`
   (`identity` / `zone` / `record` / `forwarder` groups).
3. **Dispatch** — `POST /api/v1/operations/call` resolves
   `connector_id="windns-ssh-2016.x"` + the target and invokes the bound
   handler through the policy/audit path. Transport/auth failures propagate
   to the dispatcher's `connector_error` branch.

## Topology map

`WindowsDnsConnector.discover_topology` (code: `windows_dns/topology.py`,
snapshot builder: `_shared/dns_topology.py`) puts the A, AAAA and CNAME
records on the topology map. The zone list comes from the
`windns.zone.list` handler. Each zone is read with
`Get-DnsServerResourceRecord` (the cmdlet of `windns.record.get`) without
a name, one PowerShell run per zone (timeout 120 seconds). Only reads
run.

- **Zones.** Forward `Primary` and `Secondary` zones that Windows did not
  create by itself (`IsAutoCreated`).
- **Skipped, not failed.** The read stops on an error. When the error is
  access denied (category `PermissionDenied`, an
  `UnauthorizedAccessException`, `0x80070005` or the CIM code
  `AccessDenied`), the zone is skipped with reason `not_allowed`. The
  script returns the error category only, never the error text.
- **Failed.** Any other error, a failed zone list or an SSH error raises.
  The refresh then stores nothing, so a failed read never looks like an
  empty zone. (`windns.record.get` itself returns an empty list on an
  error; the map read does not.)
- **Known records of a skipped zone stay.** The refresh keeps the
  `dns-record` nodes of a zone in `zones_skipped`, and their edges, as
  they are (the same rule as for bind9).
- **Nodes.** The DNS server's own `target` node carries `dns_source`,
  `zones_read` and `zones_skipped` (zone, reason). Each DNS name becomes
  one `dns-record` node (lower case, no trailing dot) with `source` and
  `records` (type, value, zone). It is linked to the target with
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

`backend/tests/test_connectors_windows_dns.py` — mirrors the bind9-reads +
Holodeck-pwsh harness (`_StubTarget`, `_completed_process`,
`patch.object(connector, "_run_command", AsyncMock(...))`); assertions
decode the `-EncodedCommand` base64 back to the script text. Covers the
encode round-trip, `ps_single_quote`, the zone.list envelope (incl. the
zone-less server case), record.get filters / empty-match /
single-quote-injection, record.add A + CNAME + TTL + validation rejects,
record.remove `-Force`, `about` mapping, the probe post-connect
`command_failed` guard (parametrized over `OSError` /
`asyncssh.ConnectionLost` / `TimeoutError`), and the registry-triple
round-trip + safety-level invariants.
`backend/tests/test_connectors_windows_dns_record_remove.py` covers the
`record.remove` preview, approval and blast radius.

## Server settings for a new DNS server

Two settings ops and two reads cover the DNS steps of a domain controller
build. Both changes wait for a person to approve them, because they change how
the whole server answers. Both read the result back and return it, and both
are safe to run twice.

- **`windns.zone.get`** returns one zone's type and storage, who may update
  names (`dynamic_update`) and the SOA timers. `soa_minimum_ttl_seconds` is
  how long resolvers keep a "name does not exist" answer (RFC 2308).
- **`windns.zone.set`** takes `zone` plus `dynamic_update` (`None`, `Secure`,
  `NonsecureAndSecure`), `soa_minimum_ttl_seconds` (0 to 86400), or both.
  The TTL change follows the documented pattern: read the SOA record, copy
  it with `[ciminstance]::new`, change the copy, and pass old and new to
  `Set-DnsServerResourceRecord`.
  Only a primary zone can be changed; `Secure` needs a zone stored in AD.
- **`windns.forwarder.list`** returns the forwarders in order, the root-hint
  flag, the timeout and the reordering flag.
- **`windns.forwarder.set`** replaces the whole list with 1 to 8 addresses
  and can set the root-hint flag. Each address is checked with Python's
  `ipaddress` and written back in its normal form, so a host name or any
  other text is refused before the script runs. Clearing the list is not
  offered.
  `ip_addresses` is an address from the caller: the server sends queries
  there. Since release 0.50, a standing grant or a run approval covers it by its risk level, up to `dangerous` ([policy.md](policy.md), "The decision of a call").

Code: `ops_zone_settings.py`, `ops_forwarder.py`. Tests:
`backend/tests/test_connectors_windows_dc_build_ops.py`.

## Known issues / scope

- `windns.record.remove` deletes **all** records matching
  `(zone, name, RRType)` and is governed at the destructive tier (#3288:
  approval-gated, preview-hash-bound, blast-radius-previewed). A surgical
  single-value `windns.record.delete` sibling (bind9-style, `-RecordData`
  disambiguation) was evaluated and **deferred** in the #3288 posture sweep —
  it is a new op with its own schema/preview/tests, and `record.remove` is
  already `(name, type)`-scoped, so the marginal value is lower than for
  bind9's whole-name `record.remove`. Tracked as an explicit follow-up.
- `record.add` supports A + CNAME only (the deliberate bind9
  write-surface mirror); zone create/delete is out of scope.
- The record writes were live-checked against a WS2022 AD-DNS DC via
  `-WhatIf` (2026-08-03). The zone and forwarder settings writes are checked
  by the unit tests only. Cmdlet surfaces are cross-checked against Microsoft
  Learn.
- Host-key checking is on for the whole SSH family. The target's Vault secret
  holds a `known_hosts` pin for the host, or `known_hosts_insecure: true` to
  turn the check off for that one target. A secret with neither stops the
  connection before any credential is sent (`SshHostKeyUnpinnedError` in
  `connectors/adapters/ssh.py`).
- The transport helper was hoisted from the package-local `_pwsh.py` to
  the shared `_shared/pwsh.py` (#3260, executing the #2759 note) — one
  copy serves windows_dns and the Microsoft-estate connectors (`winsrv`,
  `msad`, `wsfc`, `hyperv`; #3259). Per-connector wire differences ride three
  class-level seams (`POWERSHELL_EXECUTABLE` / `POWERSHELL_SCRIPT_PREFIX`
  / `POWERSHELL_LOG_EVENT`).

## What a target needs

`WindowsDnsConnector` declares what a target of this product needs. The core only reads it; no login code changed.

- Default port: 22.
- Extra settings: none. The code reads no key of the target's `extras`.
- Login: Two ways. `key`: `username` (optional), `ssh_private_key` (several lines), `known_hosts` (several lines). `password`: `username` (optional), `password`, `known_hosts` (several lines). `SshConnector._auth_config` also accepts `private_key` in place of `ssh_private_key`; the form shows the main name. `known_hosts` is required because the adapter refuses a host whose key it cannot check. On a Windows host set `username`: without it the adapter logs in as `root`.
- Test read: `windns.zone.list` (a `safe` read that needs no input).

The declaration is on this class only. See [connector-target-form.md](connector-target-form.md).

## References

- Task #2759 (connector); PR #2760.
- Molds: `docs/codebase/connectors-bind9.md` (op-surface mirror + #986
  probe discipline), `docs/codebase/connectors-holodeck.md`
  (in the private connectors repository; PowerShell-over-SSH transport), `docs/codebase/connectors-rke2.md`
  (SSH-family doc shape).
- DnsServer module cmdlet reference:
  <https://learn.microsoft.com/en-us/powershell/module/dnsserver/>
- `about_powershell_exe` (`-EncodedCommand`, PowerShell 5.1):
  <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1>
