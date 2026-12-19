# Connector: pfsense (pfsense-2.7 / `pfsense-ssh`)

## Overview

The `pfsense` connector is the typed `Connector` subclass that dispatches
operator-facing pfSense operations over SSH. It is registered under the
`(product="pfsense", version="2.7", impl_id="pfsense-ssh")` registry triple
and is the second typed-SSH tier child of the `SshConnector` adapter (G0.2-T4
#243), after `Bind9Connector`. The label `2.7` stays so the connector id
`pfsense-ssh-2.7` does not change. The connector declares the range
`>=2.7,<2.10`: pfSense CE 2.7.x, 2.8.x and 2.9.x. The vendor's supported
releases are 2.8.1 and 2.9.0.

The connector replaces the operator's `scripts/pfsense.sh` wrapper in the
consumer repository. The G3.7-T1 (#844) skeleton ships
only the `pfsense.about` canary op, the key-only auth enforcement, the
fingerprint, and the probe. G3.7-T2 (#847) adds the 7 read ops
(`pfctl`/config.xml parsed); G3.7-T3 (#850) ships the CLI verbs + E2E
acceptance suite + onboarding doc. #2849 adds `pfsense.dhcp.leases`. #3090
adds the first two write ops (`pfsense.gateway.add`,
`pfsense.route.static.add`) via the `pfSsh.php playback` config-mutation
idiom. #3232 adds the first two **governed destructive deletes**
(`pfsense.nat.delete`, `pfsense.alias.delete`) — `safety_level="destructive"`
on the governed-delete tier (`docs/decisions/governed-delete-operations.md`).
#3313 adds the three **teardown-inverse** governed deletes
(`pfsense.route.static.delete`, `pfsense.gateway.delete`,
`pfsense.alias.member.remove`) that reverse a governed bring-up — retire a
static route, retire a gateway (fail-closed on any live referrer), and trim
ONE member out of a *shared* alias without deleting it. #3954 adds two safe
reads, `pfsense.user.list` and `pfsense.route.static.list`. They return only a
short list of fields, so nobody needs `pfsense.config.show` (the whole file)
just to check a user or a static route. #3850 adds `pfsense.filter.rule.add` and
`pfsense.filter.rule.delete`: add or remove ONE firewall rule by a stable id.
The delete always needs a human approval. The add needs a human approval,
unless an operator gave a standing grant for it. #3937 adds
`pfsense.user.disable` and `pfsense.user.enable`: they turn one local user off
or on again, and a second person must approve each call. #3965 adds an
optional `descr` to `pfsense.gateway.add` and `pfsense.route.static.add`, and
the read `pfsense.diag.ping`: a short ping that runs on the firewall, from
one of the firewall's own addresses, to prove that a route carries traffic.
#4131 puts the firewall's subnets and active DHCP leases on the topology map
(see "Topology map" below). #4093 adds two reads for OpenVPN sessions:
`pfsense.openvpn.clients` (who is connected now) and `pfsense.openvpn.log` (the
log lines of one user in a time window, with an event type for each).

Source: `backend/src/meho_backplane/connectors/pfsense/`.

## Key types

- **`PfSenseConnector`** (`connector.py`) — `SshConnector` subclass. Class
  attributes: `product="pfsense"`, `version="2.7"`, `impl_id="pfsense-ssh"`.
  Inherits the asyncssh connection pool (one login per caller and target) and `aclose()` from the
  adapter; overrides `_auth_config` to reject password auth, plus `fingerprint`,
  `probe`, `execute`, `about`, the read-op bound-method shims (the 7 T2 ops
  plus `dhcp_leases`, #2849), the write-op bound-method shims (`gateway_add`,
  `route_static_add`, #3090), the destructive-delete bound-method shims
  (`nat_delete`, `alias_delete`, #3232; `route_static_delete`, `gateway_delete`,
  `alias_member_remove`, #3313), the allow-listed config-read shims
  (`user_list`, `route_static_list`, #3954), the filter-rule shims
  (`filter_rule_add`, `filter_rule_delete`, #3850), and the user-write shims
  (`user_disable`, `user_enable`, #3937).

- **`_auth_config()` override** — the load-bearing auth constraint. Requires
  `ssh_private_key` in the target's **Vault secret** (`target.secret_ref` is a
  KV-v2 path string resolved via the base adapter's `_resolve_secret`, #2155);
  raises `ValueError` with a message
  naming the WebGUI break-glass credential when the key is absent. The
  `password` field in the Vault secret is the pfSense WebGUI break-glass
  credential and must never be used for SSH auth — pfSense's `admin` account
  connected via SSH with a password opens the console menu (an interactive PHP
  REPL) instead of a POSIX shell, causing any subsequent command to hang.

- **Op metadata** (`ops.py`) — the `PfSenseOp` dataclass, the `_pfsense_ops()`
  composition function, and the `PFSENSE_OPS` tuple (31 ops total). T1 shipped
  `pfsense.about`; T2 (#847) adds 7 read ops via the `ops_read` module; #2849
  appends `pfsense.dhcp.leases`; #3090 appends the two write ops via the
  `ops_write` module; #3232 appends the first two destructive deletes and #3313
  the three teardown-inverse deletes, both via the `ops_delete` module;
  a later change appends the parameterized management-plane flow classifier
  `pfsense.mgmt_flow.summary` via the `ops_mgmt_flow` module; #3954 appends
  `pfsense.user.list` and `pfsense.route.static.list` via the
  `ops_config_reads` module; #3850 appends `pfsense.filter.rule.add` and
  `pfsense.filter.rule.delete` via the `ops_filter_rule` module; #3937
  appends `pfsense.user.disable` and `pfsense.user.enable` via the
  `ops_user_write` module; #3965 appends `pfsense.diag.ping` via the
  `ops_diag` module; #4093 appends `pfsense.openvpn.clients` and
  `pfsense.openvpn.log` via the `ops_openvpn_meta` module; #3993 appends
  the five VPN onboarding ops via the `ops_openvpn_csc`, `ops_openvpn_user`
  and `ops_openvpn_rule` modules.

- **OpenVPN reads** (`ops_openvpn.py` handlers, `ops_openvpn_meta.py`
  schemas and `OPENVPN_OPS`, #4093) — see "OpenVPN reads" below.

- **Diagnostics** (`ops_diag.py`, #3965) — the handler `pfsense_diag_ping`,
  the input checks (`_validate_host`, `_validate_source`, `_validate_count`),
  `firewall_addresses` (every `inet` / `inet6` address in `ifconfig -a`,
  including the point-to-point form OpenVPN interfaces use) and
  `parse_ping_summary` (the FreeBSD `ping` summary lines).

- **Filter-rule ops** (`ops_filter_rule.py`, #3850) — the parser
  `parse_filter_rules_xml`, the input checks (`_validate_rule_params`,
  `_validate_ridentifier`), the management-path guard
  (`parse_ssh_connection`, `rule_matches_mgmt_flow`, `_mgmt_guard`), the
  `pfSsh.php playback` fragments (`_build_rule_add_playback`,
  `_build_rule_delete_playback`), the handlers `pfsense_filter_rule_add` /
  `pfsense_filter_rule_delete`, the delete's blast-radius preview builder, and
  the `FILTER_RULE_OPS` tuple. See "Filter-rule ops" below.

- **Allow-listed config reads** (`ops_config_reads.py`, #3954) — the pure
  parsers `list_local_users` and `list_static_routes`, the strict root parser
  `_parse_config_root` (raises `PfSenseConfigParseError` with a fixed message),
  the one text reader `_text_or_none` (own text only, then the
  `looks_like_secret` shape check), the handlers `pfsense_user_list` / `pfsense_route_static_list`, the row-key
  allow-lists `USER_ROW_FIELDS` / `ROUTE_ROW_FIELDS`, and the `CONFIG_READ_OPS`
  tuple. See "`pfsense.user.list` and `pfsense.route.static.list`" below.

- **Config change history** (`ops_config_history.py` and
  `ops_config_history_meta.py`, #4989) — the listing parser
  `parse_history_listing`, the section comparison `compare_revisions`, the
  handler `pfsense_config_history`, and the `CONFIG_HISTORY_OPS` tuple. See
  "`pfsense.config.history`" below.

- **Destructive-delete handlers** (`ops_delete.py`, #3232 + #3313) — the
  connector's `safety_level="destructive"` ops. Config parsers
  (`parse_nat_port_forwards_xml` / `parse_aliases_xml`), the fail-closed
  reference scans (`find_alias_references` — nested aliases + filter / NAT
  port-forward / outbound / 1:1 rules; `find_gateway_references` — static
  routes + gateway groups + default-gateway setting + filter rules that
  policy-route out the gateway + interface `<gateway>` / `<gatewayv6>`
  bindings), the canonical route
  matcher (`_match_static_routes_canonical`) and member-token split
  (`_alias_members`), the delete/remove-by-identity `pfSsh.php playback`
  fragment builders (`_build_nat_delete_playback` / `_build_alias_delete_playback`
  / `_build_route_delete_playback` / `_build_gateway_delete_playback` /
  `_build_alias_member_remove_playback`, each persisting only on a single
  clean removal), the handlers (`pfsense_nat_delete` / `pfsense_alias_delete` /
  `pfsense_route_static_delete` / `pfsense_gateway_delete` /
  `pfsense_alias_member_remove`), the mandatory blast-radius preview builders
  (one per op, registered at import via
  `register_pfsense_delete_preview_builders`), and the `DELETE_OPS` tuple. All
  fold into the destructive-tier service-grant refusal (safety_level;
  `alias.member.remove`, whose op-id does not end in
  `.delete`, is refused via the tier rather than the `*.delete` glob) with no
  new pattern list.

- **Write op handlers** (`ops_write.py`, #3090) — input validators
  (`_validate_gateway_name` / `_validate_interface` / `_validate_gateway_ip` /
  `_validate_network_cidr`; `_validate_gateway_ip` refuses an IPv6 zone
  (`%...`) and spaces, like the filter-rule address check, and the
  `gateway` schema has a pattern for the same rule), the
  `parse_static_routes_xml` config parser, the
  `pfSsh.php playback` fragment builders (`_build_gateway_playback` /
  `_build_route_playback`), the stage/playback/cleanup helper (`_apply_playback`),
  and the handler functions `pfsense_gateway_add` / `pfsense_route_static_add`
  plus the `WRITE_OPS` tuple.

- **Read op parsers** (`ops_read.py`) — pure parsers for pfctl, config.xml, and
  the ISC dhcpd lease DB, plus the handler functions and the `READ_OPS` tuple:
  - `parse_pfctl_rules` / `parse_pfctl_states` / `parse_pfctl_nat` — pfctl
    output parsers. `parse_pfctl_states` reads the real `pfctl -ss` field
    order — **interface first, protocol second** (`<if> <proto> <ep1>
    <-|-> <ep2>  <state>`, pfSense 2.7 / pf state format, redmine #2121);
    `pfsense.firewall.state` and `pfsense.mgmt_flow.summary` both use
    this parser. A NAT-translated first endpoint (`addr:port (xlate:port)`) does
    not match and is returned unparsed (`proto=None`) rather than misparsed.
  - `parse_ifconfig` / `_netmask_to_cidr` — ifconfig output parser.
  - `parse_gateways_xml` — XML parser for the `<gateways>` block.
  - `parse_dhcp_leases` (#2849) — parses `/var/dhcpd/var/db/dhcpd.leases`
    (log-structured ISC dhcpd lease DB) into de-duplicated lease rows; an
    `active` lease whose `ends` is past reads as `expired`.
  - `parse_gateway_status` / `_parse_metric` — parser for the live
    `pfSsh.php playback gatewaystatus` (dpinger) table, keyed by gateway
    name.
  - Handler functions: `pfsense_version`, `pfsense_firewall_rules`,
    `pfsense_firewall_state`, `pfsense_nat_rules`, `pfsense_interface_list`,
    `pfsense_gateway_list`, `pfsense_config_show`, `pfsense_dhcp_leases`.
- **Op classes** (`op_classes.py`) — declares `pfsense.user.disable` and
  `pfsense.user.enable` as `write` for the broadcast classifier. Their names
  do not end in a write suffix, so the pattern rules alone would not see
  them as writes.
- **Config secret removal** (`redaction.py`, with `redaction_names.py` and
  `redaction_shapes.py`) — `redact_config_xml` (returns the cleaned text and
  `redacted_count`), `redact_config_sections` (the same scan, which also
  returns each top-level element of the cleaned text as a `ConfigSection`),
  the name rule `is_secret_name` and its lists
  (`redaction_names.py`), the value-shape rule `looks_like_secret`
  (`redaction_shapes.py`), the marker `REDACTED` (`***REDACTED***`), the
  depth limit `MAX_DEPTH` and `ConfigRedactionError`. Used only by
  `pfsense_config_show`; see "`pfsense.config.show` — secret removal" below.
- **Config answer** (`config_sections.py`) — `config_answer` builds the
  answer of `pfsense.config.show` from the cleaned text: the whole
  configuration, one top-level element (`section`), or the list of the
  elements when the whole does not fit one answer. See "The reads of config
  text wait for a person" below.

## Control flow

### Auth

`_auth_config(target, operator)` is called by the `SshConnector._connect`
method before opening any TCP connection. It resolves `target.secret_ref`
(a Vault KV-v2 path string) to the secret's data dict via the base
adapter's `_resolve_secret` (operator-context Vault read, #2155), then:

1. `ssh_private_key` present → parse via `asyncssh.import_private_key`, return
   `{username, known_hosts, client_keys=[key]}`. `known_hosts` comes from
   the shared SSH adapter helper `_known_hosts_from_secret`: the secret's
   `known_hosts` pin, or no check when the secret sets
   `known_hosts_insecure: true`. This host-key step runs first, also when
   the key is missing: a secret with neither raises
   `SshHostKeyUnpinnedError` (a `ValueError`) before any connection opens.
2. No `ssh_private_key` (even if `password` is present) → `ValueError` naming
   the WebGUI break-glass credential. No password auth is attempted.

### Fingerprint (`cat /etc/version`)

`fingerprint()` runs a single `_run_command("cat /etc/version")` call. The
`/etc/version` file ships on every pfSense release and contains:

- Line 1: pfSense release string, e.g. `2.7.2-RELEASE (amd64)`.
- Line 2: build timestamp, e.g. `built on Fri Jan 12 18:00:00 UTC 2024`.
- Line 3: FreeBSD kernel, e.g. `FreeBSD 14.1-RELEASE-p5 #1 releng/14.1`.

`parse_pfsense_version()` extracts `version` (e.g. `"2.7.2-RELEASE"`), `build`
(the full first line, only when the whole line is a version line such as
`2.7.2-RELEASE (amd64)`, with an architecture in brackets only from a
closed list of FreeBSD architecture names, `amd64`, `arm64`, `aarch64`,
`armv7` or `i386`; else neither `version` nor `build`, so no other
text of the system is stored), and `kernel` (the first `FreeBSD <token>` fragment).
`fingerprint()` stores the version without the `-RELEASE` suffix (`2.7.2`),
because the resolver compares it with the range as a PEP 440 version. The
full first line stays in `build`.
Unreachable targets (`OSError` or `asyncssh.Error` from `_run_command`), and
credential failures (`ValueError`, `VaultClientError`, `CredentialsReadError`), return
`reachable=False` with a `reason` and `extras["error"]` holding the exception's class name and the reason (see `docs/codebase/targets.md`, "Why a probe failed").

### Probe (shell-access assertion)

`probe()` attempts the SSH connection via `_connect`, then runs
`cat /etc/version` and checks that stdout is non-empty. Failure modes:

| Condition | `ok` | `reason` |
|---|---|---|
| TCP socket refused / unreachable | `False` | `tcp_unreachable` |
| SSH handshake failed (protocol error) | `False` | `ssh_handshake_failed` |
| SSH auth rejected | `False` | `auth_failed` |
| `ValueError` from `_auth_config` (missing key or missing host-key pin), `VaultClientError`, `CredentialsReadError` | `False` | `auth_failed` |
| `cat /etc/version` raises after a successful connect (drop / `asyncssh.Error` / timeout) | `False` | `command_failed` |
| `cat /etc/version` stdout empty or non-zero exit | `False` | `no_shell_access` |
| SSH connects + `/etc/version` returns content | `True` | `None` |

The post-connect `cat /etc/version` is wrapped in a `(OSError,
asyncssh.Error)` guard so a connection drop, an `asyncssh.Error`, or a
timeout after the handshake maps to `command_failed` rather than escaping
`probe()` as an unhandled exception (#986). `TimeoutError` is an `OSError`
subclass, so the command-timeout case is covered by the same tuple.

The `no_shell_access` reason targets the console-menu trap: pfSense's
default `admin` SSH session may land in the pfSense console menu (a PHP REPL)
rather than a POSIX shell if the account is not configured with a forced
command or if SSH key auth is not properly wired. In that scenario, `cat`
returns no output; the probe correctly reports the shell is inaccessible.

### About (`pfsense.about`) — unreachability surfacing

`about()` reuses `fingerprint()`, which returns `reachable=False` (rather
than raising) on a connection failure. `about()` calls the shared
`SshConnector._assert_reachable(result)` guard immediately after, which
raises `ConnectorUnreachableError` when the fingerprint is not reachable.
Without this check `about()` would return a dict of empty/None identity
fields that the dispatcher reports as a successful (`status="ok"`) op,
masking the failure (#986). The raised error is caught by the dispatcher
shim and mapped to a `connector_error` `OperationResult` (`status="error"`).

### Dispatcher shim (`execute`)

`execute()` calls the shared `run_without_dispatcher` in
`connectors/_shared/execute_shim.py`, like `Bind9Connector.execute`: it reads the
`endpoint_descriptor` table for the `(pfsense, 2.7, pfsense-ssh, op_id)` row,
validates params against the descriptor's JSON Schema, resolves the
`handler_ref` dotted path, and dispatches. Unknown ops return the `unknown_op`
envelope; invalid params return `invalid_params`; handler exceptions return
`connector_error`.

## Registration

Two-phase registration, identical to the bind9 pattern:

1. **Import-time (synchronous)**: `connectors/pfsense/__init__.py` calls
   `register_connector_v2(product="pfsense", version="2.7",
   impl_id="pfsense-ssh", cls=PfSenseConnector)`. It also registers a
   wildcard entry (`version=""`, `impl_id=""`), so a target with no version
   yet still resolves to this connector. The versioned entry wins when both
   match.
2. **Lifespan-time (asynchronous)**: `register_pfsense_typed_operations` is
   queued via `register_typed_op_registrar` and called by
   `run_typed_op_registrars` after `_eager_import_connectors`. It delegates to
   `PfSenseConnector.register_operations()`, which walks `PFSENSE_OPS` and
   calls `register_typed_operation()` per op. Idempotent.

## Dependencies

- **asyncssh ≥ 2.18, < 3.0** — SSH transport (pinned in `pyproject.toml`).
  No `py.typed` marker; mypy uses `ignore_missing_imports` per the existing
  project-wide mypy config.
- **`SshConnector`** (`connectors/adapters/ssh.py`) — parent class providing
  the connection pool (one login per caller and target), `_connect`, `_run_command`, and `aclose`.
  `_connect` checks the target address again when it connects
  (`connect_checked` in `connectors/_shared/dial_guard.py`).
- **`register_connector_v2`** / **`register_typed_op_registrar`**
  (`connectors/registry.py`, `operations/typed_register.py`) — registration
  infrastructure.

## Op surface (26 ops)

| Op ID | Command | Group | Safety |
|---|---|---|---|
| `pfsense.about` | `cat /etc/version` | `identity` | `safe` |
| `pfsense.mgmt_flow.summary` | `pfctl -ss` (classified in-op by source vs `sanctioned_src` / `baseline_src` and dst vs `mgmt_nets` / `mgmt_ports`) | `firewall` | `safe` |
| `pfsense.version` | `cat /etc/version` | `config` | `safe` |
| `pfsense.firewall.rules` | `pfctl -sr` | `firewall` | `safe` |
| `pfsense.firewall.state` | `pfctl -ss` | `firewall` | `safe` |
| `pfsense.nat.rules` | `pfctl -sn` | `nat` | `safe` |
| `pfsense.interface.list` | `ifconfig -a` | `network` | `safe` |
| `pfsense.gateway.list` | `cat /cf/conf/config.xml` (gateways block) + `pfSsh.php playback gatewaystatus` (live dpinger status) | `network` | `safe` |
| `pfsense.config.show` | `cat /cf/conf/config.xml` (full file, known secret fields and shapes replaced) | `config` | `dangerous` |
| `pfsense.dhcp.leases` | `cat /var/dhcpd/var/db/dhcpd.leases` (ISC dhcpd lease DB) | `dhcp` | `safe` |
| `pfsense.user.list` | `cat /cf/conf/config.xml` (`<system><user>` + `<system><group>`, allow-listed fields only) | `users` | `safe` |
| `pfsense.route.static.list` | `cat /cf/conf/config.xml` (`<staticroutes><route>`, allow-listed fields only) | `routing` | `safe` |
| `pfsense.config.history` | one `sh` loop that reads only the `<revision>` block of `/cf/conf/config.xml` and each `/cf/conf/backup/config-<time>.xml`; with `revision`: `cat` of two revision files | `config` | `dangerous` |
| `pfsense.gateway.add` | `cat /cf/conf/config.xml` guard + `pfSsh.php playback` fragment (append `gateway_item` + `write_config()`) | `routing` | `caution` |
| `pfsense.route.static.add` | `cat /cf/conf/config.xml` guard + `pfSsh.php playback` fragment (append `staticroutes/route` + `write_config()` + `system_routing_configure()`) | `routing` | `dangerous` |
| `pfsense.nat.delete` | `cat /cf/conf/config.xml` guard (match one `<nat><rule>` by `<tracker>`) + `pfSsh.php playback` fragment (delete-by-tracker + `write_config()` + `filter_configure()`) + read-back verify | `nat` | `destructive` |
| `pfsense.alias.delete` | `cat /cf/conf/config.xml` guard (match one `<aliases><alias>` by name + fail-closed reference scan) + `pfSsh.php playback` fragment (delete-by-name + `write_config()` + `filter_configure()`) + read-back verify | `alias` | `destructive` |
| `pfsense.route.static.delete` | `cat /cf/conf/config.xml` guard (canonical-match one `<staticroutes><route>` by network) + `pfSsh.php playback` fragment (delete-by-network + `write_config()` + `system_routing_configure()`) + read-back verify | `routing` | `destructive` |
| `pfsense.gateway.delete` | `cat /cf/conf/config.xml` guard (match one `<gateways><gateway_item>` by name + fail-closed reference scan) + `pfSsh.php playback` fragment (delete-by-name + `write_config()` + `system_routing_configure()`) + read-back verify | `routing` | `destructive` |
| `pfsense.filter.rule.add` | `cat /cf/conf/config.xml` guard (id, interface) + `echo "$SSH_CONNECTION"` (block rules) + `pfSsh.php playback` fragment (insert top/bottom + `write_config()` + `filter_configure()`) + read-back verify | `firewall` | `dangerous` |
| `pfsense.filter.rule.delete` | `cat /cf/conf/config.xml` guard (match one `<filter><rule>` by `<tracker>`) + `echo "$SSH_CONNECTION"` (enabled pass rules) + `pfSsh.php playback` fragment (delete-by-tracker + `write_config()` + `filter_configure()`) + read-back verify | `firewall` | `destructive` |
| `pfsense.alias.member.remove` | `cat /cf/conf/config.xml` guard (match one `<aliases><alias>` by name + locate the member token) + `pfSsh.php playback` fragment (read-modify-write `<address>`/`<detail>` + `write_config()` + `filter_configure()`) + read-back verify | `alias` | `destructive` |
| `pfsense.user.disable` | `cat /cf/conf/config.xml` guard (match one `<system><user>` by name, refuse the admin account) + `pfSsh.php playback` fragment (set `disabled` + `local_user_set()` + `write_config()`) + read-back verify | `users` | `dangerous` |
| `pfsense.user.enable` | same as `pfsense.user.disable`, but clears `disabled` | `users` | `dangerous` |
| `pfsense.diag.ping` | `ifconfig -a` (the source must be one of these addresses) + `ping -4\|-6 -n -c <1-5> -W 1000 -t <count+2> -S <source> <host>` | `diagnostics` | `dangerous` |
| `pfsense.openvpn.clients` | for each `/var/etc/openvpn/server*` with a socket: `grep` of `proto` / `port` in `config.ovpn` + `nc -U` to the management socket (`status 3`) | `openvpn` | `safe` |
| `pfsense.openvpn.log` | `date` + `{ grep -E <whole common_name> /var/log/openvpn.log; echo <grep status>; } \| tail -n 5001` | `openvpn` | `safe` |

Ten read / identity ops plus the `pfsense.mgmt_flow.summary` classifier
are `safety_level="safe"`. The two reads of config text,
`pfsense.config.show` and `pfsense.config.history`, are
`safety_level="dangerous"` / `requires_approval=True`, see "The reads of
config text wait for a person" below. `pfsense.diag.ping` is `safety_level="dangerous"` /
`requires_approval=True`, see "Diagnostics" below.
`gateway.add` is `safety_level="caution"` / `requires_approval=False`, and
it can be undone. A person's call made with a token (MCP, the command line,
REST) waits for an approval click for a `caution` op; in the web
interface it runs at once. `route.static.add` is `safety_level="dangerous"` /
`requires_approval=True`: it declares `cannot_be_undone`, because a route
works at once, so it can send MEHO's own SSH answers away, and then MEHO
cannot remove it. Every call waits for a person's approval. `pfsense.filter.rule.add` is
`safety_level="dangerous"` / `requires_approval=True`: a firewall rule changes
what traffic the whole firewall lets through, so every add waits for a human
approval, unless an operator gave a standing grant for this op.
The 6 destructive ops (#3232 nat/alias; #3313 the three teardown-inverse ops;
#3850 `filter.rule.delete`) are `safety_level="destructive"` /
`requires_approval=True` — the governed-delete tier: mandatory human approval
(no agent path, no standing grant, no self-approval even under
break-glass, no
satellite mint), a #3197 preview-hash binding, and a mandatory blast-radius
statement naming the exact object. Each acts on exactly one object by stable
identity (`<tracker>` for a NAT rule, exact name for an alias / gateway,
canonical network for a route, exact member token for an alias member — never
by position). A missing identity (`not_found`) is a normal `ok` answer: the
wanted state is already true. A duplicated identity (`ambiguous`) or a live
reference (`referenced`, naming every referrer, for `alias.delete` and
`gateway.delete`) is a refusal. A refusal changes nothing and **fails the
call** (#5138): it raises `PfSenseRefusedError`, so the call gets
`status: error`, the audit record says it failed, and an approved request shows
`result_state: failed`. The message reads
`pfsense.alias.delete refused (<code>): <why>`. MEHO cuts that message to 256
characters, so the error's `remediation` field carries the whole text, up to
2048 characters. For `referenced` it lists every referrer; when the list is
longer than that, it names the first ones and says how many more there are,
and tells the caller to search the `config_xml` of `pfsense.config.show` for
the name to find every one. The text says that this read waits for a person
with the shipped policy. Each delete is read-back-verified. `pfsense.alias.member.remove` is the odd one out: it is a
**read-modify-write on a shared object**, not a delete — it removes ONE member
from the alias's `<address>` (and its positionally-aligned `<detail>`) while
keeping the alias and every other member. `member_not_found` (the member is
already gone) stays `ok`. `last_member` and `ambiguous` fail the call (never
empties a shared alias into deletion — that is `alias.delete`'s job). It verifies the member is gone, the alias is retained,
and the residual members survive. The 2 user writes (#3937) are
`safety_level="dangerous"` / `requires_approval=True`: every call waits until a
second person approves. See "User writes" below.

`pfsense.firewall.state` and `pfsense.dhcp.leases` both return `{rows, total}`
and are the JSONFlux reduction candidates: connection-state tables and busy
DHCP pools can each carry many rows. `pfsense.user.list` and
`pfsense.route.static.list` return `{rows, total}` too, so a long user or
route list also comes back as a handle. The dispatcher's default JSONFlux
reducer (`JsonFluxReducer`) wraps the payload in a `ResultHandle` when the set
exceeds its threshold; smaller payloads pass through inline. Handle-vs-inline
is the reducer's job, not the connector's — every handler returns rows inline.

`pfsense.dhcp.leases` reads the live ISC dhcpd lease database (pfSense chroots
`dhcpd` under `/var/dhcpd`). The file is log-structured, so the parser
de-duplicates to the last block per IP; timestamps are UTC; an `active` lease
whose `ends` has passed is reported as `expired`. DHCPv6 (`dhcpd6.leases`) and
pool-exhaustion percentage math (correlating against the `config.xml` `<range>`)
are out of scope — follow-ups.

`pfsense.gateway.list` runs **two** SSH commands and merges them (mirroring
`bind9.zone.read`): `cat /cf/conf/config.xml` for the static `<gateways>`
block, then `pfSsh.php playback gatewaystatus` for pfSense's live `dpinger`
view. The live state is keyed by gateway name and overlaid onto each config
row as `status` (`online`/`down`), `delay_ms`, `stddev_ms`, `loss_pct`, and
`substatus`. `config.xml` alone only answers "what gateways are configured";
the second command answers "is this gateway degraded right now". A gateway
present in `config.xml` but absent from the live view (e.g. on a down
interface `dpinger` is not monitoring) keeps its row with all five health
fields `null`; a failure of the status command degrades the whole set to
`null` health rather than failing the op.

### `pfsense.config.show` — secret removal

`config.xml` holds the firewall's secrets next to its normal settings: user
password hashes, certificate and CA private keys (`<prv>`), OpenVPN shared and
TLS keys, IPsec pre-shared keys, RADIUS / LDAP / sync passwords, notification
tokens and package secrets. The handler
replaces **known secret fields and known secret shapes** **before** the result
leaves it (`redaction.redact_config_sections`, the scan of
`redact_config_xml` that also cuts the top-level elements). The audit row's `raw_payload`, the
flight-recorder trace, a stored result and the broadcast feed therefore only
see the cleaned text.

- **Use the small reads first.** To check local users or static routes, call
  `pfsense.user.list` or `pfsense.route.static.list`. They return only a
  short list of fields and never read secret fields. The op's description and
  `when_to_use` say this too.
- **The limit.** This is a list of known fields and known shapes, not a proof.
  Free-text fields (descriptions, notes, cron or shell commands, custom config
  text, URLs) can still hold secrets that someone typed in. The Notes package
  `notes` field is one of them: it is free text, so only a secret shape or a
  secret word inside it (see rule 5) removes it.
- **What is removed.** A value goes when any of these rules fires:
  1. *Known names* (`SECRET_ELEMENT_NAMES`), checked against the pfSense 2.7.2
     source and the pfSense package sources: pfSense's own "sanitized config"
     list (`$filtered_tags` in `status_output.inc`) minus `authorizedkeys`,
     plus `keydata`, `omapi_key`, `trapstring`, `vouchersyncpass`, `apikey`,
     `userkey`, `api`, `radiuskey*`, `simpin` (SIM card PIN), the `sshdata`
     block (backed-up SSH host keys), the generic `hash` and `pin`, and package
     text fields that hold whole config files: NUT `upsd_users`, Telegraf
     `telegraf_raw_config`, BIND `bind_custom_options`, Squid
     `custom_options*_squid3`, Zabbix `userparams` / `advancedparams`, snmptt
     `snmptt_configfile`, syslog-ng `objectparameters`.
  2. *Context rules* (a name that is secret only below a given element):
     `<username>` below `<pppoes>` (PPPoE users with base64 passwords);
     `filedata` below `<dnsseckeys>` (BIND DNSSEC private key backups) and
     below `<filer>`; `frr`, `frrrunning`, `zebra`, `bgpd`, `ospfd`, `ospf6d`,
     `ripd`, `bfdd` below `<frrglobalraw>` (saved and running FRR configs);
     `advanced`, `advanced_backend` and `content` below `<haproxy>`;
     `custom_options` below `<netsnmp>` / `<netsnmptrapd>`; `custom_config`
     below `<ntopng>`. Below `<acme>`, **every** `dns_*` element (the ACME
     DNS-provider settings): many are API keys and passwords whose names do not
     say so (`dns_ovhovh_as`, `dns_lala_sk`), so the few non-secret ones go
     too.
  3. *Name patterns* (`is_secret_name`): names containing `password`,
     `passwd`, `passwort`, `passphrase`, `passcode`, `pswd`, `secret`, `psk`,
     `bindpw`, `prv`, `shared_key`, `api_key`, `private_key`, `credential`,
     `creds`, `authdata`, `community`, `token` or `bearer`; names ending in
     `pass` (not `bypass`), `pwd`, `pw` or `key`; a `-hash` / `_hash` suffix;
     the ACME `dns_*key|password|secret|token|pwd|pw` fields. Every part of a
     namespaced name (`ns:name`) counts. A bare "contains hash" rule and a
     `pin` ending are deliberately not used: they would hide the IPsec
     `hash-algorithm` choices, the LAGG `lagghash` policy, the `pwhash`
     algorithm name and the FRR `routemap_in` setting.
  4. *Value shapes* (`looks_like_secret`), checked on every text value and
     CDATA section: a PEM private key, an OpenVPN key, a DNSSEC private key file
     (`Private-key-format:` / `PrivateKey:`), crypt password hashes (`$1$`,
     `$2a$`/`$2b$`/`$2y$`, `$5$`, `$6$`, ...), a password in a URL
     (`scheme://user:password@host`) or a query parameter whose name holds
     `token`, `key`, `pass`, `pwd`, `secret` or `auth`, a run of 256 or more
     hex digits (key size), and base64 that decodes (or decodes and inflates)
     to a key or to a DER private key (PKCS#1, PKCS#8, SEC1, encrypted
     PKCS#8). Base64 is checked as a whole value, as runs inside the text,
     with the whitespace removed (any line width) and at all four alignments
     (text glued in front). A compressed value that inflates to more than
     4 KiB cannot be checked in full, so it is removed.
  5. *Base64 text*: when a whole value is base64 that decodes to text, the
     decoded text gets the shape checks above plus a secret-word check: the
     name parts from rule 3, and words ending in `pw`, `pwd` or `pass` (not
     the bare word `pass`, a firewall rule keyword). PEM blocks and long
     base64 runs are dropped before the word check, so the random letters in
     a public certificate cannot spell a word. On a hit, the whole value goes.
  Everything below a secret element is secret too.
- **What stays.** Every other byte, unchanged: tags, whitespace, CDATA
  wrappers, entity references. Public certificates (`<crt>`), CSRs, SSH public
  keys (`authorizedkeys`) and WireGuard public keys stay. Plain free text is
  not checked for words, so a description that says "password" stays.
- **The shared name rule.** A name that the shared rule of the other places
  hides (`is_secret_param_name` in `broadcast/events.py`, see
  `redaction.md`) is hidden here too, before the lists of this connector.
  So this connector hides at least the names that every other place hides.
  Only two plain settings skip it, by their exact lowercased name:
  FRR `password_type` and WireGuard `hide_secrets`.
- **Names that only look secret** (`_NOT_SECRET_NAMES` in
  `redaction_names.py`), checked against the package sources: the FRR
  route-map settings `community_set` / `community_match` / `community_action`
  / `community_additive`, FRR `password_type` and `passwordencrypt`, Suricata
  `snortcommunityrules` and `eve_log_files_hash`, the OpenVPN client export
  `usepass` / `usetoken` / `useproxypass`, WireGuard `hide_secrets`, sudo
  `nopasswd`, pfBlockerNG `pfb_dnsvip_skew`, FreeRADIUS
  `varsettingsmotptokenlength`, and, for the `key` ending, `publickey` /
  `pubkey` / `public_key`, `widgetkey`, `eve_redis_key`, `prefetchkey`, the
  Wi-Fi `wpa_*_rekey` settings, the IPsec `mobilekey` list (each entry's key is
  still checked) and the OpenVPN wizard `dhkey`. A name we are not sure about
  stays redacted. Below a secret element, these names are removed too.
- **What pfSense never writes.** pfSense's own writer (`dump_xml_config` in
  `xmlparse.inc`) writes a leading `<?xml version="1.0"?>`, then elements, each
  value as one text or CDATA piece, and nothing else. So every attribute value
  and every comment is replaced, whatever it holds, and the scan fails closed
  on any other processing instruction, on text outside the root element and
  on a value split into several text / CDATA pieces.
- **No XML parser.** The file is scanned as text with regular expressions, so
  no entity is expanded and the output is the input with only the secret
  values swapped. `defusedxml` (already a dependency, used by
  `parse_gateways_xml`) was not used here because parsing and re-serialising
  would not keep the rest of the file byte for byte (CDATA, attribute quoting,
  whitespace).
- **Fail closed.** The scan raises `ConfigRedactionError` on markup it does
  not recognise (for example a `<!DOCTYPE`, which pfSense never writes), a
  mismatched or unclosed element, elements nested deeper than `MAX_DEPTH`
  (64; a real file is about 10 deep), one of the "never written" cases above,
  or a key / hash shape that survives in the output. The error message is a
  fixed reason plus a character offset (for example
  `mismatched end tag at offset 812`); it never quotes the file. The handler
  turns any exception into `config_xml: null` plus an `error`, and logs only
  that fixed reason; the raw file is never returned.
- **Speed.** The scan runs in a worker thread (`asyncio.to_thread`), so a
  large file never blocks the event loop. Every regular expression stays
  linear, the open element names are kept in a running count (no per-tag
  rebuild), and the depth limit stops a deeply nested file at once. A 600 KB
  config takes about 0.1 s on a laptop.
- **Result shape.** `{config_xml, length, redacted_count}`; `length` is the
  length of the returned (cleaned) text and `redacted_count` is the number of
  values replaced. The output is not a restorable backup.
- **Traces.** The raw `cat` output still passes through the shared SSH
  transport span (`SshConnector._run_command`), but that span hands it to the
  flight-recorder redaction engine as plain text, which drops it
  (`[MEHO-OMITTED:redaction-uncertain]`) — pinned by
  `test_ssh_span_never_keeps_raw_pfsense_config_stdout`.

### `pfsense.user.list` and `pfsense.route.static.list` — safe reads with an allow-list (#3954)

Two `safe` reads, with no approval. Each reads `config.xml` once and returns
`{rows, total}`.

- **`pfsense.user.list`** returns one row per `<system><user>` with these keys
  only: `name`, `descr` (full name), `scope`, `disabled`, `expires`, `uid` and
  `groups`. `groups` lists the names of every `<system><group>` whose
  `<member>` list holds the user's uid, sorted. pfSense keeps membership on
  the group, not on the user. The built-in `all` group can appear.
- **`pfsense.route.static.list`** returns one row per
  `<staticroutes><route>` with these keys only: `network`, `gateway` (the
  gateway name), `descr` and `disabled`.
- **From list to delete.** This works for a route whose destination is a CIDR
  network: `pfsense.route.static.delete` finds the route by `network`, so an
  operator can list the routes and then delete one with a row's `network`
  value. A route stored with host bits set still matches, because the delete
  op compares the canonical network; IPv6 works too. pfSense also allows an
  alias as the destination. The list shows the alias name, but the delete op
  rejects it ("network must be a valid CIDR"). This limit is in the delete
  op, not in the list.
- **Secret fields are never read.** Each row is built from a fixed set of
  child elements. Only each element's own text is read: no other child, no
  attribute, and no text of an element nested inside an allowed one. So
  password hashes, the IPsec pre-shared key, SSH authorized keys, OTP data and
  certificate references are never read, also for secret fields a future
  pfSense version adds.
- **Secret shapes are replaced.** An allowed field can still hold a secret that
  someone put there, most likely the free-text `descr`. So every returned
  string (also `name`, `uid`, group names, `gateway` and `network`) goes
  through `looks_like_secret()`, the same value-shape check
  `pfsense.config.show` uses (`redaction_shapes.py`). A value with a known
  secret shape (a private key, a crypt password hash, a password in a URL, a
  long hex run, or base64 that hides one of these) comes back as
  `***REDACTED***`. Normal names, dates, uids, gateway and alias names and
  IPv4 / IPv6 networks never match.
- **The limit.** A secret typed in plain words (for example a password written
  into `descr`) can still show. This is the same limit as
  `pfsense.config.show`.
- **Flags.** `disabled` is `true` when a `<disabled>` child is there, whatever
  it holds (pfSense checks `isset`). `expires` is the stored date text
  (`MM/DD/YYYY`), or `null` when empty. Other text fields are `null` when the
  element is missing or empty.
- **Only direct children.** Users are read from `<pfsense><system>` and routes
  from `<pfsense><staticroutes>`. A `<user>` or `<staticroutes>` inside a
  package section is not listed.
- **Fail with a clear error.** The file is parsed with `defusedxml`, like
  `parse_gateways_xml`, with `forbid_dtd=True` (pfSense never writes a
  DOCTYPE). Unlike that parser, an empty file, a file that is not
  well-formed, a file with a DTD or entity, or a root other than `<pfsense>`
  raises `PfSenseConfigParseError`. A failed `cat` raises `RuntimeError`. Both
  messages are fixed text: they never quote the file, and the parser's own
  exception is not chained. The call then fails with `connector_error`, so a
  broken read never looks like "no users".
- **CLI.** `meho pfsense user list` and `meho pfsense route list`.

### The reads of config text wait for a person

`pfsense.config.show` and `pfsense.config.history` return text of
`config.xml`. What each one returns and hides:

| Op | Returns | Hides |
|---|---|---|
| `pfsense.config.show` | the whole live file as text, its length and `redacted_count` | every value of a known secret field name, every value with a known secret shape, every attribute value and every comment (the rules under "`pfsense.config.show` — secret removal") |
| `pfsense.config.history` | without `revision`: time, user, description and size of each kept revision; with `revision`: the changed sections and a diff of two revision files | in the two files of a diff: the same as `pfsense.config.show`; in a description: a value with a known secret shape |

Free text is returned as it is: a description, a note, a cron or shell
command, custom config text, a URL, and the description of a revision. A
person can type a secret into such a field, and no field name tells MEHO
that. So both ops declare what their answer can hold:

- the credential fact `credential="read"`, which gives `dangerous` in the
  rule table (`operations/attribute_rules.py`);
- the class `credential_read` (`op_classes.py` of the connector), with no
  `declare_no_secret_value` mark.

What follows from the two declarations: with the shipped policy a call waits
for a person, unless a standing grant or a run approval that a person gave
for this operation covers it. Who gets which answer
(`tests/test_config_text_reads_who_runs_them.py`):

| Caller | Answer | Rule |
|---|---|---|
| a person (web console, command line, token) | waits | `model:waits_for_person` |
| a service login with no cover | waits; the handler runs no command | `model:waits_for_person` |
| a service login with a live, matching standing grant | runs | `model:standing_grant_runs` |
| a service login in a run with a live run approval for the operation | runs | `model:run_approval_runs` |
| an agent login with a grant | waits | `model:waits_for_person` |
| an agent login with no grant | refused | `agent_no_grant` |

Both ops declare all nine facts, so their level decides what a cover reaches
(`operations/run_approval_gate.py`, `operations/service_grants.py`): a
standing grant and a run approval cover a `dangerous` call and never a
`destructive` one. The flight recorder stores no body for the call, and the
broadcast and the approval request show no detail of it. A sensor runs only
`safe` ops, so it cannot use these two.

**A large answer.** For a credential read, a reduced answer keeps only the
fields the op names.

- `pfsense.config.history` names every field next to its list
  (`result_scalars`): the counts of the list and the fields of a diff ride
  inline, and a long `diff` is stored with the rows, where `result_query`
  reads it. The op returns a diff of at most 100,000 characters; a longer one
  is left out, and the caller asks for one changed section with `section`.
- `pfsense.config.show` has no list. MEHO keeps no result handle for this
  answer, so it must fit one answer; an approved request keeps its answer.
  One answer is the delivery limit of one call
  (`RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES`, 262,144 bytes by default), less
  the bytes kept free for the fields around the result: 8,192, and never
  more than half of the limit. The limit counts the answer as it is sent,
  once as text and once as structured content
  (`operations/delivery_budget.py`, `measure_delivered_wire_bytes`). So the
  XML that fits is about half of it: at the default limit a configuration
  of up to 126,916 characters comes back whole, when none of its characters
  is escaped. A line break or a tab counts 5 bytes and a `"` counts 6, where
  another ASCII character counts 2, so a file with many lines is whole up to
  a smaller size. `connectors/pfsense/config_sections.py` builds one of
  three answers:
    - the whole configuration, when it fits;
    - with no `section`, when it does not fit: no XML, `sections` (each
      top-level element with its length in characters) and a `note` that says
      to call again with `section`;
    - with `section` (the name of one top-level element, such as `filter`):
      that element only, with `section` in the answer. `length` and
      `redacted_count` are then about that element. When the name occurs
      more than once, the answer holds each of these elements. A name the
      configuration does not have ends the call as an error that lists the
      names. An element that does not fit by itself comes back with no XML
      and a `note` with its size and the bytes that fit. Elements with the
      same name count together.

  The parts are cut from the cleaned text in the pass that cleans the whole
  file (`redaction.redact_config_sections`), so a part hides exactly what the
  whole answer hides at that place
  (`tests/test_pfsense_config_show_parts.py`).

**Reading the result of a call that waited.** The call answers
`awaiting_approval` with `extras.approval_request_id`. After the approval
MEHO runs the read and keeps the answer on the request. The one who asked
reads it with `meho approvals result <id> --json`
(`GET /api/v1/approvals/{id}/result`): the XML is in
`result.result.config_xml`.

For a question about users, routes or gateways, use `pfsense.user.list`,
`pfsense.route.static.list` or `pfsense.gateway.list`: they return a short
list of fields and run at once.

### `pfsense.config.history` — who changed the configuration, and what (#4989)

pfSense keeps every saved configuration as a revision: the live
`/cf/conf/config.xml` plus one file per older revision,
`/cf/conf/backup/config-<unix time>.xml`. Each file has a top-level
`<revision>` block with `time`, `description` and `username`. The firewall
keeps `<system><backupcount>` backups (30 when it is not set).
`pfsense.config.show` cannot answer "who changed this": it returns only the
live file, so it has no older revisions to compare with.

- **List (no `revision`).** One fixed `sh` loop prints, for each file, its
  name, a read status (`0` when the file was read), its size and its first
  `<revision>` block, then the read status and the stored `backupcount`.
  Each read is checked by itself. A failed read of any file or of the backup
  count, or an answer that stops before the backup count line, raises an
  error. So a failed read never looks like a file without a `<revision>`
  block. The answer is `{rows, total, kept, backup_count,
  backup_count_is_default}`; each row is `{time, time_utc, user, description,
  size, current}`, newest first, `current` true for the live file. `since` (a
  unix time) keeps only revisions from that time on; `kept` still counts all
  of them. A long list goes behind a result handle like any `rows` answer. A
  file without a `<revision>` block takes its time from its name. When two
  files have the same time, the live file wins. An empty or failed listing
  raises; it is never an empty history. `user` and `description` go through
  the same secret-shape check as the other config reads.
- **Diff (`revision` = the `time` of a row).** The op reads that revision and
  the next older one with `cat`, removes the known secrets from both with
  `redact_config_xml` (the same rules as `pfsense.config.show`), and compares
  them top-level section by section (`filter`, `system`, ...; the
  `<revision>` block is left out). A section is changed when its raw text
  differs, but its diff text is made from the cleaned text. So a changed
  password does not show. A section that changed only in hidden values is
  listed with `only_hidden_values_changed: true` and no diff lines. The raw
  text is never returned. The answer is `{revision, user, description,
  previous_revision, changed_sections: [{section, added, removed,
  only_hidden_values_changed}], changed_total, diff, diff_omitted, note}`.
  When the diff text is longer than 100000 characters, `diff` is `null` and
  `diff_omitted` is true; the caller asks again with `section` for the diff of
  one changed section (if that one is also longer, it is left out too).
  The oldest kept revision has no previous one and says so.
- **A save during the read.** Each file that is read must still hold the
  revision the listing named (its `<revision><time>`). pfSense saves the old
  live file as `backup/config-<its time>.xml` before it writes a new one. So
  when the live file holds a newer revision, the op reads that backup
  instead. Any other change raises an error that asks the caller to list
  the history again. A diff is never labelled with the wrong revision or
  user.
- **Checks.** `revision`, `since` are whole unix times, `section` matches
  `[A-Za-z0-9_.:#-]{1,64}` and needs `revision`; the file name that reaches
  `cat` is one the listing printed and matches a fixed pattern. A failed read,
  a file that cannot be parsed, and a failed secret removal raise an error
  with fixed text that never quotes the file.
- **The limit.** Only known secret fields and known secret shapes are
  removed, the same as in `pfsense.config.show`. Free-text fields
  (descriptions, notes, cron or shell commands, custom config text) can
  still hold a secret that someone typed in. An older revision can still
  hold such text after it was removed from the live file. `user` holds the
  admin's name and source address (`admin@<address> (Local Database)`).
  The op text, its `output_shape` and the `note` of a diff say this too.
- **Not covered.** The created and updated stamps of single rules belong in a
  rule-list read. There is no named CLI verb yet; call it through `call_operation`.

### `pfsense.mgmt_flow.summary` — management-plane flow classifier

The enabling read op for the **alert** stage of a management-plane
lockdown. It runs `pfctl -ss`
and classifies every live TCP connection state whose *server* side (resolved
from the `pfctl -ss` direction arrow, then required to carry a management
port) sits in a caller-supplied management network into **sanctioned** vs
**non-sanctioned** by source, and flags **unexpected**
sources — non-sanctioned AND not in a caller-supplied baseline. It returns a
compact per-leg summary (open-state counts + coverage %) plus the distinct
`non_sanctioned_sources` (capped) and `unexpected_sources` (complete) as
`{src, leg, ports, states}` rows and the exact `*_source_count` scalars. The
pure classifier `classify_mgmt_flows` (`ops_mgmt_flow.py`) is tested against
fixture text; the handler is the thin `pfctl -ss` + `parse_pfctl_states` +
classify layer.

Why it exists as a governed op rather than a raw-state Sensor: a Sensor's
bounded assertion (one dotted path + at most one aggregate + one comparator,
`docs/codebase/sensor.md`) cannot itself filter a state table by source-set
membership, and `pfsense.firewall.state` reduces to a JSONFlux handle on a busy
box — neither is assertable. This op collapses the state table to a small,
inline, pre-classified summary a Sensor can pin: assert
`$.unexpected_source_count <= 0`, or aggregate `count` over
`$.unexpected_sources` so the breach evidence (offender sample, #2976) names
each new source, leg, and port class.

Design notes:

- **Lab-agnostic.** No CIDRs or hostnames are baked in. `sanctioned_src` and
  `mgmt_nets` (a list of `{cidr, leg}`) are **required** params; `mgmt_ports`
  defaults to the vendor-generic 443/22/902/5480 class; `baseline_src` is
  optional. The domain-specific values live in the pinning Sensor's `params`.
- **`baseline_src` takes two kinds of entries in one list.** A string
  (address or CIDR) marks the source as known for every management network and
  port. An object `{"src", "dst", "ports"}` marks the source as known only for
  connections to `dst`, on those `ports` (without `ports`, every management
  port on `dst`). `src` and `dst` are required. The check runs per open
  connection. A source that matches an object entry stays non-sanctioned, so
  only `unexpected_sources` changes: its `ports` list the ports that no entry
  covers. An entry that cannot be read (bad address, bad or empty `ports`)
  hides nothing. Example:

  ```json
  "baseline_src": [
    "203.0.113.0/24",
    {"src": "192.0.2.10/32", "dst": "198.51.100.20/32", "ports": [443]}
  ]
  ```

  With this list, `192.0.2.10` to `198.51.100.20` on 443 is known. The same
  source to `198.51.100.20` on 22, or to `198.51.100.21` on 443, is
  unexpected. Any source in `203.0.113.0/24` is known everywhere.
- **Zero firewall change.** It classifies the live state table (the same
  zero-change source as the stage-1 report's `states` mode), so no counting /
  logging rule is required. The trade-off is snapshot semantics — a flow that
  opens and closes between reads is not captured; a cumulative logged-counter
  source is a separate, firewall-changing decision, out of scope here.
- **Failed read raises.** A non-zero `pfctl -ss` exit with no output raises so
  the dispatch fails and a pinned Sensor evaluates `unknown` rather than a
  false all-clear (the sensor contract: a refusal must fail the dispatch, not
  return a reading). An empty (exit 0) state table classifies to zeros.
- **Unparsed lines are counted, not dropped.** A *successful* read whose lines
  the parser cannot structure (a truncated/unknown form, or a NAT-translated
  first endpoint `addr:port (xlate:port) <dir> ...` — out of scope for this
  port-based classifier) is counted in the result's `unparsed_lines` scalar and
  never classified. A Sensor pins `$.unparsed_lines <= 0` alongside the source
  assertion so an unrecognised state cannot be silently absorbed into a clean
  summary.
- **Server side is resolved from the direction arrow (#3471).** The `pfctl -ss`
  arrow points from the connection initiator (client) to the listener
  (server): `->` puts the server on the `dst` endpoint, `<-` on the `src`.
  `_server_client_split` honours it and tests only the arrow-resolved server
  side for a management port, so an **outbound** connection whose local client
  ephemeral source port coincidentally lands in the management-port set is not
  inverted into a phantom inbound management-port hit (a false `unexpected`
  source). The port heuristic (server = whichever endpoint carries a management
  port, `dst` first) survives only as a fallback for the bidirectional `<->` /
  missing-arrow form, which real `pfctl -ss` TCP states do not emit.
- **Same-subnet caveat.** A pfSense only sees flows it routes between two of
  its segments; same-subnet flows are invisible. The op echoes this on every
  result's `caveat` field.

## Write ops (#3090)

`pfsense.gateway.add` and `pfsense.route.static.add` are the connector's first
mutating ops. pfSense CE 2.7 has no REST surface, so the mutation runs through
the **`pfSsh.php playback` idiom** — the same mechanism the `pfsense.gateway.list`
read op already uses (`pfSsh.php playback gatewaystatus`). Because
`pfSsh.php playback <name>` resolves its argument through `basename()` against
`/etc/phpshellsessions/` (and piped stdin does not drive the interactive `exec`
loop reliably), each write:

1. reads `/cf/conf/config.xml` and parses the relevant block (the guard);
2. if the entry is absent, stages a raw-PHP fragment into
   `/etc/phpshellsessions/<script>` via a **quoted-delimiter heredoc** (no shell
   expansion), plays it back with `pfSsh.php playback <script>`, and removes the
   file in a `finally`;
3. reads `config.xml` back and confirms the entry landed.

The fragment carries no `<?php` tag and no trailing `exec`, and opens with
`global $config;` — `playback_text` prepends `require_once` of the pfSense
config libraries and `eval`s the text inside a function scope, so the config
libraries populate the `$config` global and the fragment must pull it into
scope (mirroring the shipped `gatewaystatus` script's `global $argv;`).

**Guarded + idempotent.** A gateway whose `name` already exists with the same
`interface` and address, or a route whose canonical `network` already exists
with the same gateway, is reported as
`{existed_before: true, applied: false, existing: <row>}` and stages **no**
playback — never a duplicate. When the existing gateway or route has other
settings, the wanted state is not true: the add raises `PfSenseRefusedError`
with code `conflict`, changes nothing, and the call fails (#5138). `pfsense.route.static.add` additionally requires
the referenced gateway to already exist (pre-stage it with
`pfsense.gateway.add`, whose `monitor_disable` flag suits a gateway whose
upstream device is not up yet). A non-zero playback exit, or a silent
`write_config` failure that leaves the entry absent on read-back, raises rather
than reporting success.

**Description (`descr`).** Both ops take an optional `descr`: one line of
text, 1 to 200 characters, no control characters (so no line breaks). It is
stored as the gateway's or route's description on the firewall, so people who
read the firewall later know what the entry is for (for example which lab and
which ticket). Without it, MEHO writes `meho: gateway <name>` or
`meho: static route <network>`, as before. The answer carries the `descr` that
was written. A gateway or route that already exists is not changed, so it keeps
its own description; `existing.descr` shows it. `descr` is free text, so it is
not checked against an allow-list. It reaches the PHP fragment only through
`_php_squote`, inside the quoted heredoc, and the heredoc end marker is refused.

**Injection safety.** Every operator value is validated and re-serialised before
it reaches the fragment: names / interfaces against a strict character-class
allowlist (`^[A-Za-z0-9_-]{1,64}$` / `^[A-Za-z0-9_]{1,32}$`), IPs parsed and
re-emitted through `ipaddress`, CIDRs canonicalised. Anything outside the
allowlist is rejected before a single SSH round-trip; `_php_squote` escapes
defensively on top.

**One edit at a time.** Every handler that plays back a `write_config()`
fragment (the two adds here, the five deletes in `ops_delete.py`, the two
filter-rule ops, and the two user writes in `ops_user_write.py`) is wrapped by
`serialized_config_write`. The wrapper holds
one `asyncio.Lock` per SSH host on the connector from the first `config.xml`
read to the read-back. `write_config()` saves the whole in-memory `$config`,
so without the lock two overlapping ops on one appliance could each save an
old copy and undo the other's change.

**Surgical contract.** The handlers touch only `gateways/gateway_item` and
`staticroutes/route` — never interface config. The perimeter pfSense frequently
carries the operator's own access path, so an interface re-enumeration would
sever the very session issuing the change. `pfsense.route.static.add` calls
`system_routing_configure()` (route-table apply only); `pfsense.gateway.add`
applies nothing — a pre-staged gateway is inert config until referenced.

### One config edit at a time, and a full read-back (#3544)

Every op that edits `config.xml` (the two `add` ops above, the five governed
deletes, the two filter-rule ops, and the two user writes below) holds the
same lock. Nine of them also run the full read-back; the two user writes
(#3937) check every user's flag instead, see "User writes" below.
The playback fragment loads the
whole config into `$config`, edits it, and `write_config()` saves the whole
config again. So two of these ops that overlap on one pfSense can save an old
copy and undo each other's change. `pfSsh.php playback` still exits 0 in that
case.

Two guards stop this:

1. **A lock per appliance.** Each handler has the
   `ops_write.serialized_config_write` decorator. It holds
   `PfSenseConnector.config_write_lock(target)` from the first `config.xml`
   read to the last read-back. The lock is keyed on the SSH host, so two
   targets that point at the same pfSense share it. Read ops do not take it.
2. **A full read-back.** After the op's own check passes,
   `ops_write.assert_only_own_object_changed` compares the whole file before
   and after. It leaves out the one edited object, the edited section's
   container when it is empty, and the `<revision>` block that every save
   rewrites. Whitespace does not count. Empty elements do count: pfSense
   stores a flag that is on, such as `<disabled></disabled>` on a user, as an
   empty element, so a flag that appears or goes away is a real change. Any
   other difference raises an error that says the op's own change was saved
   but other parts of the config changed. The message names the changed
   sections, so the operator can check the pfSense config history.

The two filter-rule ops change one more thing on purpose: the rows of the GUI
separators of the edited interface (`<filter><separator>`). An add at the top
of an interface that already has rules moves every separator row of that
interface down by one. A delete moves the rows below the deleted rule up by
one. Both also write the interface's separator list back, so an empty
element such as `<lan></lan>` can appear. The two handlers tell the read-back
to expect exactly these changes (`_expected_separator_update` in
`ops_filter_rule.py`): the moved rows must match, and the empty list element
is allowed on either side. Any other change to the separators still fails
the op.

Limits:

- The lock lives in the backplane process. It covers MEHO's own ops while the
  backplane runs as one replica (the Helm default). Running several replicas
  needs a shared lock.
- The read-back sees every change that happens between the op's first read
  and its read-back, except one: a change that is saved inside the PHP run
  and then undone by the same run's save. Inside MEHO the lock prevents this.
  A change made by hand in the pfSense web UI at that exact moment can still
  be lost without notice.
- The filter-rule add calls `filter_rules_sort()`, which puts the rules in
  pfSense's own order. A config whose rules are not in that order, for
  example after a hand edit, fails the add's full read-back. Every GUI save
  sorts the rules, so a config that pfSense wrote itself is already in order.

A new config-editing op must use the decorator and call the full read-back
after its own check.

## Filter-rule ops (#3850)

`pfsense.filter.rule.add` adds ONE filter rule; `pfsense.filter.rule.delete`
removes it again. Before these ops, a block rule (for example a fence between
two networks) had to be a hand-written script outside MEHO, with no approval
and no audit.

- **Stable id.** The caller picks a `ridentifier`: a 9-digit number from
  100000000 to 999999999. It is stored as the rule's `<tracker>`, and pfSense
  puts it into the pf rule as `ridentifier <n>` (`filter.inc`), so logs show
  it too. pfSense never uses this range itself: its own generated rules use
  10000-13999, 10000000+ and 1000000000+, and GUI rules use a unix timestamp.
  The delete only takes ids in the same range, so it only removes rules made
  this way.
- **Safe to run twice.** If a rule with the id already exists and does the
  same thing, the add returns `already_present` and changes nothing. If it
  does something different, the add refuses with `conflict` and changes
  nothing, and the message names the settings that differ. "The same thing" means every
  setting the add can write is equal, the stored rule is not disabled, it
  does not negate its source or destination, and it has none of the settings
  the add never writes (a gateway, a schedule, a tag, a queue, a state
  option, and so on). Two rules with one id is `ambiguous`; both ops refuse
  it.
- **What a rule can say.** `type` is `block`, `pass` or `match` (`match` only
  on floating rules). A rule sits on one interface (or interface group), or
  is floating with a `direction` and `quick`. Source and destination are
  `any`, an IP address or a CIDR, each with an optional port or port range
  (protocol `tcp`, `udp` or `tcp/udp` only). Aliases, `not`, gateways and
  schedules are not supported. The interface must exist in `<interfaces>` or
  `<ifgroups>`, or be one of pfSense's built-in rule tabs: `openvpn`
  (OpenVPN), `enc0` (IPsec), `l2tp` (L2TP VPN) or `pppoe` (PPPoE Server).
  Those tabs have no `<interfaces>` entry, but their rules store these names
  (#5136). Any other name is refused (`unknown_interface`).
- **Order.** The first matching rule wins, so a block rule under a broad pass
  rule does nothing. `position` puts the rule at the `top` (default) or
  `bottom` of its interface's rules (or of the floating rules), the same way
  the GUI does it: `get_interface_ruleindex`, the GUI's separator shift, then
  `filter_rules_sort()`.
- **MEHO keeps its own way in.** The firewall is also the path MEHO uses to
  reach it. Before it adds a `block` rule, or deletes an enabled `pass` rule,
  the op reads `$SSH_CONNECTION` of its own SSH session (client IP, server IP,
  server port). It refuses (`mgmt_path`) when the rule could match that flow.
  The check over-matches on purpose: it ignores the interface and direction,
  ignores a source port, and counts an alias, a keyword (`lan`, `(self)`) or
  a `not` address as a match. If the flow cannot be read, the op refuses
  (`mgmt_path_unknown`). Only the SSH path is checked, not the web GUI.
- **NAT rules.** The delete refuses a rule linked to a NAT port forward
  (`nat_associated`); remove it together with the NAT rule.
- **A refusal fails the call (#5136).** Every refusal above (`conflict`,
  `ambiguous`, `unknown_interface`, `mgmt_path`, `mgmt_path_unknown`,
  `nat_associated`) changes nothing and raises
  `PfSenseFilterRuleRefusedError`, a subclass of `PfSenseRefusedError`
  (`refusal.py`), the error that every pfSense write raises (#5138). The call then ends with `status: error`,
  the audit record says it failed, and an approved request shows
  `result_state: failed`. The message reads
  `pfsense.filter.rule.add refused (<code>): <why>`. Before #5136 the
  handlers returned the refusal as a result, so an approver read "ran OK"
  for a rule that was never added. Only the "safe to run twice" answers stay
  results: `already_present` (add) and `not_found` (delete), because the
  wanted state is already true.
- **One edit at a time.** Both handlers hold the appliance's config-write
  lock (`serialized_config_write` in `ops_write.py`, one `asyncio.Lock` per
  SSH host on the connector) from the first read to the read-back. The
  gateway, route, NAT and alias writes hold the same lock, so any two MEHO
  ops that edit `config.xml` on the same pfSense run one after the other,
  and a rule cannot change between the guard read and the write.
- **Write and check.** Both ops use the shared `_apply_playback` helper of the
  other writes. The fragment checks the id again when it runs, and writes
  only when the id is still free (add) or exactly one rule was removed
  (delete). Then `filter_configure()` reloads the rules, and the handler
  reads `config.xml` back: the rule count must move by exactly one, and for
  the add the stored rule must equal the requested rule setting by setting,
  or the op fails. A read that is empty, cut off or not a pfSense config is
  an error, never "zero rules", so a failed read-back can never pass as a
  verified delete of the last rule. Last, the shared full read-back
  (`assert_only_own_object_changed`) checks that nothing else in
  `config.xml` changed, except the separator rows the fragment moves. See
  "One config edit at a time, and a full read-back" above.
- **The delete preview** names the rule as it is stored, including whether
  its source or destination is negated (`source_not`, `destination_not`),
  whether it is disabled, and any extra settings. The approver reads exactly
  what is removed.
- **Approval.** The add is `dangerous` + `requires_approval`: it waits for a
  human approval, unless an operator gave a standing grant for this op. The
  delete is on the governed-delete tier: a preview hash, and a blast-radius
  preview that names the rule (what it does and where it sits).

## User writes (#3937)

`pfsense.user.disable` and `pfsense.user.enable` turn ONE local user off or on
again, for example a VPN user after an event ends. On "disable", the
account, its password, its groups and its certificates stay.

- **What runs on the firewall.** The same steps as the pfSense web page
  (checked against pfSense 2.7.2 `system_usermanager.php`): set or clear
  `$user['disabled']`, call `local_user_set()` (it locks or unlocks the system
  account), then `write_config()`. `$userindex` is rebuilt first, because
  `local_user_set()` reads the flag back through it. No firewall reload. The
  fragment goes through `_apply_playback`, like the other writes.
- **Approval.** `safety_level="dangerous"`, `requires_approval=True`. A
  preview builder (`ops_user_write.py`) reads `config.xml` when the call waits
  for approval, so the approval card shows `user`, `current_state`,
  `new_state`, `nothing_to_do` and `refusal`. Without a live connector (the
  egress-free `preview_operation` path) `current_state` is `null`.
- **Refused before any change.** `not_found` (no user with this name),
  `ambiguous` (more than one), and `protected` (the built-in admin account:
  `uid` 0 or `scope` `system`). A refusal is a failed call (#5138): it raises
  `PfSenseRefusedError`, so the call gets `status: error`, the audit record
  says it failed, and an approved request shows `result_state: failed`. The fragment checks "exactly one match, not
  uid 0" again before it changes anything.
- **Safe to run twice.** A user already in the wanted state returns
  `status: nothing_to_do`, `nothing_to_do: true`, and nothing is written.
- **Read-back.** After the write, `config.xml` is read again. Success only
  when the user's flag has the new value AND every other user's
  `(name, disabled)` pair is as before. Otherwise the op raises.
- **Input check.** The name must match `^[A-Za-z0-9._][A-Za-z0-9._-]{0,31}$`
  (pfSense's own user-name characters, at most 32, no leading dash), before
  any SSH call. The fragment emits it only through `_php_squote`. No fragment
  line starts with `!` or `=`, because `pfSsh.php playback` runs such lines
  as shell commands.
- **No secrets.** The parser reads only `name`, `uid`, `scope` and whether a
  `<disabled>` child exists. Hashes, keys and certificates are never read.
- **Tests.** `backend/tests/test_connectors_pfsense_user_write_ops.py` runs the
  fragment for real with the `php` command-line interpreter, against a
  synthetic config and with stand-ins for the pfSense functions. For both ops
  it compares every user record before and after: only the one user's
  `disabled` element changes; hashes, keys, groups and certificates stay. The
  CI unit shards install `php-cli` and set `MEHO_REQUIRE_PHP=1`, so these
  tests fail instead of skip when php is missing. Without php on a developer
  machine they skip.
- **One edit at a time.** Both handlers carry the `serialized_config_write`
  decorator, like every other op that edits `config.xml`. They hold the
  appliance's write lock from the first `config.xml` read to the read-back,
  so a user write and, say, a gateway add on the same pfSense run one after
  the other and neither undoes the other. The tests run a user write together
  with a gateway add on one fake appliance and check that both changes
  survive; a control test shows the unlocked handlers really lose a change.
- **Not done.** VPN sessions that are already open are not closed. The ops do
  not run the full read-back (`assert_only_own_object_changed`) that the
  other config writes use; they check only the user list. That is separate
  work.

## OpenVPN reads (#4093)

Two `safe` reads for the first step of a "the VPN is slow" or "the VPN keeps
dropping" ticket. They change nothing.

- **`pfsense.openvpn.clients`** takes no parameters. It finds each OpenVPN
  server that has a management socket and reads `status 3`. The column names
  come from the `HEADER` line, so a new column does not break the parser.
  Answer: `{servers: [{server, proto, port, readable, clients: [{common_name,
  real_address, virtual_address, virtual_ipv6_address, bytes_received,
  bytes_sent, connected_since, username}]}], client_count}`. A server whose
  status did not end with `END` is `readable: false`: its list is unknown, not
  empty. `client_count` counts readable servers only. No server at all gives an
  empty list.
- **`pfsense.openvpn.log`** takes `common_name` (required; 2 to 64 characters of
  letters, digits, `.`, `_`, `@`, `-`), `since` and `until` (ISO 8601 with a
  zone; a time without a zone is refused) and `limit` (1 to 1000, default 200).
  It greps the log for the whole name (quoted; `bob` does not match `bobby` or
  `bob.smith`) and keeps the last 5000 matching lines. grep prints its exit
  status after its lines, so a read error (status 2) raises an error instead
  of an empty answer. No matching line (status 1) is an empty answer. Each line gets an event: `connect`, `disconnect` (with a
  reason such as `remote-exit` or `inactivity-timeout`), `restart` (reason such
  as `ping-restart`), `error` (TLS and auth errors) or `other`.
- **Time.** A log stamp has no year and no zone. The op reads the firewall's
  date and UTC offset in the same command, adds them, and compares the lines to
  the window as exact moments. A stamp that would be in the future belongs to
  the year before. The offset is the one at call time.
- **`truncated: true`** means older lines may be missing (the 5000-line read
  was full) or more events matched than `limit`. The newest events are kept.
- **Known limit.** Lines are matched by the common name text. A line from
  before the server knew the user (for example an early TLS error) has no name
  and is not returned.
- **Tests.** `backend/tests/test_connectors_pfsense_openvpn_ops.py`.

## Diagnostics: `pfsense.diag.ping` (#3965)

A static route that `pfsense.route.static.add` wrote is only config. The
read-back shows that the route is saved, not that traffic passes.
`pfsense.diag.ping` is the functional check: it pings a host from the firewall
itself, with one of the firewall's own addresses as the source. With the
VPN-side address as the source, the packets take the same path a VPN user's
packets take, without the user's own client.

- **Parameters.** `host` (an IPv4 or IPv6 address, or a DNS host name),
  `source` (an IP address; required) and `count` (1 to 5, default 3).
- **Answer.** `{host, source, count, packets_sent, packets_received,
  packet_loss_percent, reachable, rtt_ms: {min, avg, max} | null}`.
  `reachable` is true when at least one reply came back. No reply (ping exit
  2) is an answer with `reachable: false`, not an error.
- **The source must belong to the firewall.** The op reads `ifconfig -a`
  first and refuses any source that is not one of its `inet` / `inet6`
  addresses, before ping runs.
- **Bounded.** `host` and `source` are checked before any SSH call: an IP
  address (multicast, unspecified and `%zone` addresses are refused) or a DNS
  host name that starts with a letter or digit, so a value can never look
  like a ping option. Short numeric IPv4 forms such as `10.1` or
  `0x7f000001` are refused, because ping would read them as addresses. Both are also passed through `shlex.quote`. A host IP
  and the source must be the same IP version; for a host name, the source's
  version picks `-4` or `-6`. Each reply is awaited at most one second
  (`-W 1000`), ping stops after `count + 2` seconds (`-t`), and the SSH call
  times out after `count + 15` seconds.
- **Errors.** A ping that prints no summary (for example an unknown host
  name, exit 68) raises with the first line of ping's error output.
- **Safety.** `dangerous` with `requires_approval=True`. The op changes
  nothing on the firewall. But the firewall sends packets to a `host` that
  the caller gives, so the `host` field carries the caller-address marker
  (`CALLER_ADDRESS_MARKER`). Every call waits for a person's approval. An
  operator override or a standing grant of a service principal does not
  remove this. A sensor runs only `safe` ops, so a sensor cannot use this op;
  use `net.ping` for sensors. Unlike `net.ping`, it does not use MEHO's own
  probe allow-list, because the packets leave from the firewall, not from
  MEHO.
- **Not included.** The issue also mentioned reading a service banner with
  `nc` as a stronger proof. That is left out: ping answers "does traffic
  pass", and a TCP check would need its own bounds (port, timeout, output
  size).

FreeBSD `ping(8)` (pfSense 2.7 runs FreeBSD 14) accepts `-4` / `-6`, `-c`,
`-n`, `-S`, `-t` and `-W` for IPv4 and IPv6 alike, and exits 0 (a reply came
back), 2 (no reply) or another value (an error).

## Topology map (`discover_topology`, #4131)

`PfSenseConnector.discover_topology` fills the topology map from two reads
the connector already has. Code: `connectors/pfsense/_topology.py`.

| Map entry | Comes from | Name | Edge |
|---|---|---|---|
| `target` node: the firewall | the target | target name | — |
| `network` node: one per IPv4 subnet the firewall has an address in | `pfsense.interface.list` | the subnet, for example `<subnet>/24` | `network` `routes-through` the firewall |
| `host` node: one per **active** DHCP lease | `pfsense.dhcp.leases` | the lease's IP address | `host` `belongs-to` the subnet that holds the address; a lease outside every known subnet `routes-through` the firewall |

- **Source and time.** Every node and edge has a `source` property: the
  operation it came from. The time MEHO last saw an entry is the row's
  `last_seen`. A `network` node lists its `interfaces` (device name, the
  firewall's address, MAC address, link status). A `host` node has
  `address`, `mac`, `hostname`, `binding_state`, and the lease's own times
  `lease_starts` and `lease_ends` (ISO 8601, UTC, or `never`).
- **Expired leases.** Only leases with `binding_state` `active` are added.
  The lease parser already reports an active lease whose end time has passed
  as `expired`. So when a lease expires, the next refresh leaves it out, and
  the refresh service marks its `host` node as no longer seen
  (`last_seen` empty).
- **A failed read changes nothing.** `discover_topology` runs the same
  commands as the two read operations and checks their exit status. When a
  command exits with any status other than 0, it raises
  `PfSenseTopologyReadError`, also when the command printed part of its
  output. SSH errors pass through. The refresh then stops before it writes
  anything. It never treats a failed read as an empty or full list, which
  would mark the entries it leaves out as no longer seen. (The read
  operations themselves still return the rows of partial output.)
- **No lease file.** When the lease read fails, `discover_topology` checks
  whether `/var/dhcpd/var/db/dhcpd.leases` surely does not exist
  (`LEASE_FILE_MISSING_CHECK`). `test -e` alone is not enough: it also
  fails when MEHO cannot search a folder on the path. So the check finds
  the deepest folder on the path that exists and makes sure MEHO can search
  it. The file is missing when the DHCP server is off or the firewall uses
  the Kea DHCP server. Then there are no leases: the subnets still go on the
  map, with no `host` nodes. If the file is there, a folder cannot be
  searched, or the check gives any other answer, the read counts as failed
  and the refresh changes nothing.
- **Left out:** loopback addresses, single-address (`/32`) entries such as
  virtual IPs, interfaces without an IPv4 address, and IPv6 (`ifconfig`
  gives no IPv6 prefix length in the parsed rows, and the lease file holds
  only DHCPv4 leases).
- **Scheduled refresh.** The SSH key is read under the caller's identity. The
  scheduled refresh has no person's token, so a target whose key is in Vault
  is updated only by `meho topology refresh <target>` (see
  `docs/codebase/topology.md`, "Scheduler").

Tests: `backend/tests/test_connectors_pfsense_topology.py`.

## Known issues

- Host-key checks depend on the target's secret. The SSH adapter checks the
  host key against the secret's `known_hosts` pin. A secret that sets
  `known_hosts_insecure: true` turns the check off for that target, and MEHO
  logs a warning.

## VPN onboarding (#3993)

Five ops give a person VPN access on a pfSense firewall with OpenVPN servers
in the mode `server_user` (users log in with a local user name and password;
the user has no certificate). They are in the group `vpn`.

| Op | What it does | Risk level |
|---|---|---|
| `pfsense.openvpn.address.next_free` | Finds the lowest address offset that is free on every user-login server. Read only. | `safe` |
| `pfsense.openvpn.user.create` | Makes the user. The password is made on the firewall and written to Vault. | `dangerous`, approval of each call |
| `pfsense.openvpn.csc.sync` | Creates or extends client overrides (fixed address and pushed routes). Has a compare-only mode. | `dangerous`, approval |
| `pfsense.openvpn.rule.sync` | Adds the missing tagged per-user pass rules on the OpenVPN rule tab. Has a compare-only mode. | `dangerous`, approval |
| `pfsense.openvpn.user.delete` | Removes a VPN user and the overrides with its name. | `dangerous`, approval of each call |

A call of `csc.sync` or `rule.sync` with `compare_only` also waits for
approval, like any other call of these ops.

`user.create` and `user.delete` give or take a login, and carry the mark
`declare_per_call_approval` (`op_classes.py`). Since release 0.50 that mark
no longer decides: the risk level does, and a standing grant or a run approval covers it by its risk level, up to `dangerous` ([policy.md](policy.md), "The decision of a call"). None of the five ops makes a copy of `config.xml`: pfSense
keeps its own history of the file (Diagnostics > Backup & Restore > Config
History).

Code: `openvpn_config.py` (parsers and the rendered-file read, shared),
`ops_openvpn_csc.py` (next free address and the override sync),
`ops_openvpn_user.py` (user create and delete), `ops_openvpn_rule.py` (the
per-user rule sync), `ops_openvpn_user_rules.py` (which firewall rules still
let a user's tunnel address in). Checked against the pfSense 2.7.2 sources
`openvpn.inc`, `vpn_openvpn_csc.php` and `system_usermanager.php`. See
"Versions read" below.

- **Next free address.** Two sources hold a client's fixed address, and they do
  not always agree: the overrides in `config.xml` (`<openvpn><openvpn-csc>`) and
  the rendered files under `/var/etc/openvpn/server*/csc/`. An address is used
  when either source holds it. The op returns the lowest offset (counted from
  the network address, starting at 2) that is free on every server, and the
  address it gives on each one. No free offset: `status: exhausted`. No
  user-login server: `no_user_auth_server`. A read that fails raises an error;
  it never returns an empty answer. An override with an alias as tunnel
  network cannot be counted and shows up in `warnings`.
- **Override sync.** One entry per user and server: `name`, `server_vpnid`,
  `tunnel_address` (needed for a new entry), `routes`. All entries are checked
  first (a local user with the name exists, server, address in range and
  free, no other address on an existing entry); one refusal stops the whole
  call. A name with no local user on the firewall is refused
  (`user_not_found`), and the approval card shows it as "no such user". Without `compare_only` a refusal
  fails the call: it raises `PfSenseRefusedError` (code `refused`) and the
  error names each refused entry and why. With `compare_only` the call
  returns the plan (`create`, `update`, `unchanged`, `refused` per entry) as a
  normal answer and writes nothing. Otherwise it plays back one fragment, and
  reads `config.xml` again: success
  only when the entries hold the wanted values and nothing else changed. It
  never deletes, never removes a route (routes are only added), never changes
  the address of an existing entry, and does not restart OpenVPN. The
  fragment calls `openvpn_resync_csc()` for each entry, like the web page, so
  the override lives in the configuration and survives a resync. An override
  shared by several servers is not changed (`shared_entry`). The plan comes
  from one read of `config.xml` and the fragment runs later, so the fragment
  first checks that the overrides are still as the plan saw them (same
  number, no override yet for a new entry, same address and routes on an
  entry it extends). When one changed, for example a route added in the web
  page meanwhile, it writes nothing and the op fails with "run again". The
  fragment also checks again, just before it writes, that a local user with
  each name still exists. When one is gone, it prints `MEHO_CSC_NO_USER` and
  writes nothing, and the op is refused (`user_not_found`).
- **User names.** Every pfSense user operation uses one name rule
  (`USER_NAME_RE` in `ops_user_write.py`): letters, digits, dot, dash and
  underscore, at most 32 characters, and no leading dot or dash. This holds
  for `pfsense.user.disable`, `pfsense.user.enable`, the VPN user ops and the
  override and rule syncs. pfSense uses `/home/<name>` as the user's home
  directory, and a delete removes it, so `.`, `..` and `.x` are refused. The
  name pattern refuses it before the approval card is made. The fragments of
  create, delete and the undo check it again: they print `MEHO_VPN_DOT_NAME`
  and call neither `local_user_set()` nor `local_user_del()` (`dot_name`). The
  fragments of `user.disable` and `user.enable` change nothing for such a
  name.
- **User create.** The handler checks the Vault path against the tenant path
  first. This check is skipped when the tenant prefix setting
  (`VAULT_KV_TENANT_SCOPE_PREFIX`) is empty. Then it reads `/etc/version`
  and refuses any pfSense release other than 2.7.2 (`version_not_checked`;
  see "Versions read" below). An existing user is left alone (`exists`, a normal answer: safe to
  run twice). Two users with the name fail the call (`ambiguous`, raised as
  `PfSenseRefusedError`). Before any change on the firewall, the Vault path
  is checked: it must not be the credential path (`secret_ref`) of any
  target (`vault_path_is_target_secret`), and the handler reads it with the
  caller's Vault login. This target check reaches every target row of every
  tenant, also a removed one, whose credential reference is a Vault path. It
  compares the path alone (the mount is not part of a target's path) and only
  for the same whole path: a path below or above a target's path, and a
  credential held in another store, are not caught. When the field already holds a value, the call fails
  (`vault_field_exists`). The handler first asks Vault for the mount
  (`sys/internal/ui/mounts/<mount>`, which a token may read for any path it
  has access to). The mount must be of type `kv` and say version 2. A mount
  of another type, a mount that is version 1,
  or whose version cannot be told, fails the call (`vault_version_unknown`)
  before the firewall is changed: on a version 1 mount a read of a new path
  looks like "nothing stored yet", so the read alone proves nothing. The
  same happens when Vault answers without a whole-number `metadata.version`.
  A mount whose info cannot be read fails the call and changes nothing. The
  approval card says whether the path is `new`,
  `holds_other_fields`, `field_exists`, `target_secret` or `outside_tenant`
  (no value is shown). For a path outside the caller's tenant path it looks
  up nothing, neither the targets nor Vault. The fragment refuses a name that is in `/etc/passwd` or
  `/etc/group` on the firewall (`system_name`), like the pfSense web page,
  and any name when it cannot read these files (`system_names_unreadable`):
  it changes nothing. Else it makes a 24-character password (letters and
  digits, `random_int`), sets it with `local_user_set_password()`, adds the
  user to the group `all` and prints the new `uid`, the user name and the
  password once. The undo takes the name and the `uid` from this answer.
  When the name was taken since the first read, it changes nothing and says
  so; the op answers `exists` and touches that user in no way. The handler
  writes the password to Vault first, with `cas` set to the version it read
  (0 for a new path). The other fields of the secret stay, and a concurrent
  writer makes the write fail instead of being overwritten. Only then does it
  read `config.xml` again. So a failed or surprising read-back never leaves a
  user whose password nobody has: the error says where the password is. The
  password is never in the answer, the approval, an error or a log. When the
  Vault write fails or the call is cancelled during it, the user is removed
  again, by name and `uid` (overrides with the name stay), and a cancel is
  raised again. The undo prints `MEHO_VPN_REMOVED` when it removed the user;
  without it the error says the user was not removed. When the caller is
  blocked while the call runs, the answer is the block refusal. It names the
  user when the user was not removed. The removal of the staged create script
  is a clean-up with no block check. MEHO keeps the firewall's answer to the
  create also when that removal fails (for example the SSH connection is
  lost), so it stores the password, or removes the new user when the caller
  is blocked. When the call is cancelled during that removal, MEHO removes
  the user the firewall's answer names, then raises the cancel again. The
  error of the cancel says whether the user was removed. It holds only the
  name and the `uid` of the user, and no part of the firewall's answer. The Vault write runs
  in a thread and can still finish after a cancel: the password may then be
  stored at the path although the user was removed, and a new create at
  this path stops with `vault_field_exists`. The error of the cancel says so.
  A second cancel during the undo is raised again too, with the message that a
  user with this name may exist and that its password is not stored. When the
  playback itself fails or is cancelled, the error says that a user with this
  name may exist and that its password is not stored. The broadcast class is `credential_mint`.
- **User delete.** The op deletes only VPN users. A user that is already
  gone is a normal answer (`not_found`). Every refusal below changes nothing
  and fails the call: it raises `PfSenseRefusedError` with the reason as its
  code. Refused for a duplicate name (`ambiguous`). Refused (`protected`)
  for the built-in admin account, a user in any group other than `all`, a
  user with any permission, and the user the target's SSH login uses. The
  approval card shows the user's groups and permissions. It is refused
  (`rules_remain`) while a firewall rule carries the user's tag
  `meho-vpn-user:<name>`, or a rule has a source that holds the user's fixed
  tunnel address, tagged or not; also with `force`. Such a rule grants access
  by tunnel address, and the delete frees that address, so
  `pfsense.openvpn.address.next_free` could give it to the next user. The
  check reaches every rule in the `<filter>` section of `config.xml`, on any
  interface tab: a normal interface, an interface group, a floating rule and
  an OpenVPN server assigned as its own interface. A source holds the address
  when it is the address, a network that contains it, an alias (host or
  network type, also nested) with such an entry, or an interface network
  (`lan`, `opt2`; or `lanip`) with a static address and subnet that hold it.
  Not covered: a negated source (it does not grant by that address), a
  destination and IPv6.
  When MEHO cannot tell what a source holds, the rule counts as a rule that
  may let the address in, and the delete is refused:
  - an interface network or address (`wan`, `opt2`, `opt2ip`) of an
    interface with no static IPv4 address in `config.xml`: no `ipaddr` or
    `subnet`, `dhcp`, or an OpenVPN server assigned as its own interface
    (for example `opt2` on `ovpns1`);
  - a network keyword this code does not know (for example `pppoe`);
  - a URL alias, whose contents `config.xml` does not hold;
  - a host name in an alias: MEHO does not resolve it, so it cannot tell
    what address it stands for.
  `(self)` (the firewall itself) does not count. The Python check and the
  fragment give the same answer.
  A rule whose source is the whole tunnel network (as an address, an alias,
  or the network of the OpenVPN server's own interface) holds every user's
  address. It blocks the delete of every VPN user. Then change the rule
  first: give it a source that does not hold the user's address (for example
  an alias with only the addresses of the users who stay), or remove it with
  `pfsense.filter.rule.delete`. Delete the user, then add the rule again if
  it is still needed.
  Remove the rules with `pfsense.filter.rule.delete` first; the error lists
  their `ridentifier`. The fragment checks again on the config as it is at
  that moment, and changes nothing when a check fails: it counts these rules
  (also for an override address that changed since the first read), and it
  refuses a user that got a group or a permission meanwhile (`protected`). It also refuses a name that is a system account
  or group of the firewall (a line in `/etc/passwd` with another `uid`, or a
  line in `/etc/group`; `system_name`), and any name when it cannot read
  these files (`system_names_unreadable`): `local_user_del()` would remove
  that system account. The undo of a create has the same guard. The handler
  asks every enabled user-login server for its connected clients
  (management socket, `status 2`). A session counts when the login name
  (`Username` column) or the certificate name (`Common Name`) is the user,
  so a server that also checks a certificate is covered. It refuses while
  the user is connected (`connected`) or when that cannot be read
  (`connection_unknown`), unless `force` is true. The approval card shows the
  user and the overrides that go with it. Read-back checks that the user and
  its overrides are gone and everything else is unchanged. The password in
  Vault stays; remove it there when it is no longer needed.
- **Per-user rule sync.** One `pass` rule per user, source and destination
  on the OpenVPN rule tab (interface `openvpn`), tagged with the description
  `meho-vpn-user:<name>`. Only tagged rules count. The source must be
  exactly the user's own fixed tunnel address (one host): the address of a
  client override of the user on a server that logs users in by name. Any
  other source is `refused` (`source_not_user_address`). A wanted rule that a
  tagged rule already does is `unchanged`; else `create`. A tagged rule of a
  named user that nobody asked for is `not_wanted`: reported with its
  `ridentifier`, never removed (use `pfsense.filter.rule.delete`). An unknown
  user is `refused` (`user_not_found`). A refused rule stops the call:
  without `compare_only` the call fails with `PfSenseRefusedError` (code
  `refused`) that names each refused rule. With `compare_only` the plan is a
  normal answer and it writes nothing. Otherwise one fragment checks that
  the tagged rules are still as the plan saw them, adds the new rules at the
  bottom of the OpenVPN tab (a new `pass` rule never goes above an existing
  `block` rule there), then `filter_rules_sort()`, `write_config()` and
  `filter_configure()`. The read-back checks each new rule and that nothing
  else changed. Each new rule gets a new 9-digit `ridentifier`.
- **Not covered here.** DNS host entries for VPN clients (the web page also
  reloads the resolver) are not touched.

### Versions read

The connector declares pfSense 2.7 to below 2.10. The VPN fragments call
`local_user_set()`, `local_user_set_password()`, `local_user_del()`,
`index_users()`, `openvpn_resync_csc()` and `openvpn_delete_csc()`. The
published pfSense CE sources have a tag up to 2.7.2 and the development
branch (`2.9.0-DEVELOPMENT`); there is no published source for 2.8. So these
two were read:

- **2.7.2** (`RELENG_2_7_2`): the fragments match it. This is the version they
  are written for.
- **Development branch (2.9.0-DEVELOPMENT)**: `local_user_set()`,
  `local_user_del()`, `index_users()` and `openvpn_delete_csc()` do the same
  work as in 2.7.2 (only logging calls changed). `openvpn_resync_csc()` has
  new override options but the same call. **`local_user_set_password()` takes
  a different argument here**: an item wrapper (`['item' => &$user, 'idx' =>
  ...]`) instead of the user array. The create fragment passes the user array,
  as in 2.7.2. So `pfsense.openvpn.user.create` is checked only against
  2.7.2. Before it changes anything, it reads `/etc/version` and refuses any
  other release (`version_not_checked`), also 2.8.x and 2.9.x, and a
  firewall whose version it cannot read.

## What a target needs

`PfSenseConnector` declares what a target of this product needs. The core only reads it; no login code changed.

- Default port: 22.
- Extra settings: none. The code reads no key of the target's `extras`.
- Login: One way, `key`: `username` (optional; the code uses `admin` without it), `ssh_private_key` (several lines), `known_hosts` (several lines). There is no password way: `PfSenseConnector._auth_config` refuses a password for SSH.
- Test read: `pfsense.user.list` (a `safe` read that needs no input). It fails the call when `cat /cf/conf/config.xml` ends with any exit status other than 0, whatever it prints, and when its output is empty or does not parse. `pfsense.version` and `pfsense.about` do not: they answer a failed read as a normal result.

The declaration is on this class only. See [connector-target-form.md](connector-target-form.md).

## References

- Task #844 (this skeleton): G3.7-T1 PfSenseConnector skeleton.
- Task #847 (this): G3.7-T2 pfSense 7 read ops (landed).
- Task #850 (final): G3.7-T3 pfSense CLI verbs + E2E + onboarding doc.
- Task #2849: `pfsense.dhcp.leases` — ISC dhcpd lease-DB read op (connector
  read-op coverage wave 2, initiative #2833). Grammar per `dhcpd.leases(5)`;
  chroot path confirmed against pfSense's `status_dhcp_leases.php`.
- Task #2850: project live `dpinger` status (up/RTT/loss) onto
  `pfsense.gateway.list` via `pfSsh.php playback gatewaystatus`.
- Task #3090: `pfsense.gateway.add` + `pfsense.route.static.add` — the first
  write ops, via the `pfSsh.php playback` config-mutation idiom. Classification
  mirrors `bind9.record.add` (`caution` / no-approval). pfSense PHP shell:
  https://docs.netgate.com/pfsense/en/latest/development/php-shell.html.
- Task #3937: `pfsense.user.disable` + `pfsense.user.enable` — governed
  writes that turn one local user off or on again.
- Task #3232: `pfsense.nat.delete` + `pfsense.alias.delete` — the first two
  governed destructive deletes. Decision:
  `docs/decisions/governed-delete-operations.md`.
- Task #3313: `pfsense.route.static.delete` + `pfsense.gateway.delete` +
  `pfsense.alias.member.remove` — the three teardown-inverse governed deletes
  that reverse a bring-up (retire a route / gateway; trim one member out of a
  shared alias without deleting it). `gateway.delete` fails the call while
  any static route / gateway group / default-gateway setting still uses the
  gateway; `alias.member.remove` fails the call on `last_member` so a shared
  alias is never emptied into deletion.
- Task #3954: `pfsense.user.list` + `pfsense.route.static.list` — safe reads
  with an allow-list of fields, so nobody needs `pfsense.config.show` to check
  a user or a static route.
- Task #3850: `pfsense.filter.rule.add` + `pfsense.filter.rule.delete` — add
  and remove ONE firewall rule by a stable id, with approval, the
  management-path guard, and read-back. pfSense 2.7.2 sources used:
  `firewall_rules_edit.php`, `firewall_rules.php`, `filter.inc`, `util.inc`.
- Task #3965: optional `descr` on `pfsense.gateway.add` /
  `pfsense.route.static.add`, and the read `pfsense.diag.ping`.
  FreeBSD `ping(8)`: https://man.freebsd.org/cgi/man.cgi?query=ping&sektion=8.
- Task #3993: the VPN onboarding ops (`pfsense.openvpn.address.next_free`,
  `pfsense.openvpn.csc.sync`, `pfsense.openvpn.rule.sync`,
  `pfsense.openvpn.user.create`, `pfsense.openvpn.user.delete`).
- Parent initiative: #370 (G3.7 tier-3 standalone connectors).
- Bind9 connector (canonical typed-SSH reference): `docs/codebase/connectors-bind9.md`.
- `SshConnector` adapter: `backend/src/meho_backplane/connectors/adapters/ssh.py`.
