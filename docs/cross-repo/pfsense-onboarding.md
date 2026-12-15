<!--
SPDX-License-Identifier: Apache-2.0
Copyright (c) 2026 evoila Group
-->

# pfSense op surface onboarding — operator recipe

> Operator-facing recipe for the G3.7 `pfsense-ssh-2.7` op surface —
> the `meho pfsense …` verb tree, the agent meta-tool path, and the
> migration off the consumer's `scripts/pfsense.sh` wrapper. The op
> handlers live in
> [`backend/src/meho_backplane/connectors/pfsense/`](../../backend/src/meho_backplane/connectors/pfsense/);
> the engineering-facing companion is
> [`docs/codebase/connectors-pfsense.md`](../codebase/connectors-pfsense.md).
> This doc is the cookbook every operator reads when
> retiring the bash wrapper in favour of `meho pfsense …`.

## What this surface is

The `pfsense-ssh-2.7` connector is a **typed** connector: hand-coded
handlers over `asyncssh`, registered into the G0.6
`endpoint_descriptor` table at backplane startup. It dispatches under
the `(product="pfsense", version="2.7", impl_id="pfsense-ssh")` registry
triple — the connector id `pfsense-ssh-2.7`.

The `-ssh` discriminator in the impl_id leaves room for a future
`pfsense-rest-2.7` or `pfsense-api-v3` sibling without breaking the
resolver's tie-break ladder; v0.1 ships only the SSH transport.

The op surface covers daily firewall and network diagnostics, plus
writes that change routes, gateways, firewall rules, NAT rules, aliases,
local users and VPN access:

| Group | Ops | Class |
| --- | --- | --- |
| `identity` | `pfsense.about` | read-only fingerprint |
| `config` | `pfsense.version` | read-only version summary |
| `config` | `pfsense.config.show` | read-only XML dump, known secrets removed; with the shipped policy a call waits for a person |
| `firewall` | `pfsense.firewall.rules`, `pfsense.firewall.state`, `pfsense.mgmt_flow.summary` | read-only |
| `firewall` | `pfsense.filter.rule.add` (`dangerous`), `pfsense.filter.rule.delete` (`destructive`) | writes; wait for a second person to approve |
| `nat` | `pfsense.nat.rules` | read-only |
| `nat` | `pfsense.nat.delete` | `destructive` write; waits for approval |
| `network` | `pfsense.interface.list`, `pfsense.gateway.list` | read-only |
| `dhcp` | `pfsense.dhcp.leases` | read-only |
| `routing` | `pfsense.route.static.list` | read-only |
| `routing` | `pfsense.gateway.add` | `caution` write; no approval |
| `routing` | `pfsense.route.static.add` | `dangerous` write; waits for approval |
| `routing` | `pfsense.route.static.delete`, `pfsense.gateway.delete` | `destructive` writes; wait for approval |
| `users` | `pfsense.user.list` | read-only |
| `users` | `pfsense.user.disable`, `pfsense.user.enable` | `dangerous` writes; wait for approval |
| `alias` | `pfsense.alias.delete`, `pfsense.alias.member.remove` | `destructive` writes; wait for approval |
| `diagnostics` | `pfsense.diag.ping` | `dangerous`; waits for approval, because it connects to an address you give |
| `openvpn` | `pfsense.openvpn.clients`, `pfsense.openvpn.log` | read-only |
| `vpn` | `pfsense.openvpn.address.next_free` | read-only |
| `vpn` | `pfsense.openvpn.csc.sync`, `pfsense.openvpn.rule.sync`, `pfsense.openvpn.user.create`, `pfsense.openvpn.user.delete` (`dangerous`) | writes; wait for approval, also with `compare_only` |

Thirty-one ops total: fifteen `safe` reads and sixteen ops at `caution`
or higher. The `meho pfsense` verbs below cover the reads, except
`pfsense.mgmt_flow.summary`, which has no verb. Run that read and the
other ops with `meho operation call` or through the agent path. Every op dispatches through the same
`POST /api/v1/operations/call` route the agent surface uses — auth,
policy, audit, broadcast, and JSONFlux all run on every call. The CLI verb tree is operator ergonomics
over that one route; it is **not** a separate data path and is **not**
mirrored on the MCP surface (CLAUDE.md postulate 5 — the agent reaches
every pfSense op via the narrow-waist meta-tools, see the
[agent meta-tool path](#the-agent-meta-tool-path) section).

## Prerequisites

- **An SSH-reachable pfSense 2.7 host.** The connector talks pfSense
  over SSH using `asyncssh`. The target must run pfSense 2.7 and expose
  an SSH port with key-based auth for a user that has **shell access**.
- **Shell access — not the console menu.** pfSense's `admin` user by
  default drops into an interactive menu (`pfSense`) rather than a
  shell. The connector's `probe` method asserts shell access by running
  `cat /etc/version` — if the session lands in the console menu the
  probe returns `no_shell_access` and every op will fail. To fix this:
  - Create a dedicated `meho-pfsense` user whose shell is `/bin/sh`
    (System → User Manager → add user, set shell to `/bin/sh`).
  - Or configure the `admin` user's shell to `/bin/sh` in the pfSense
    user manager if your policy allows it.
  - The write ops stage a PHP script under `/etc/phpshellsessions/`
    and run it with `pfSsh.php playback`. For the writes, the SSH user
    must be able to do both. The reads need no `sudo`.
- **pfctl + ifconfig + cat accessible.** The connector runs `pfctl -sr`,
  `pfctl -ss`, `pfctl -sn`, `ifconfig -a`, and `cat /cf/conf/config.xml`
  via SSH. These commands are available in pfSense's base shell. The
  SSH user must be able to run `pfctl` read operations — on pfSense 2.7,
  the default `admin` user can; non-admin users may need a `doas` rule.
- **A registered pfSense target.** The CLI verbs take `--target <slug>`.
  The slug resolves server-side to a row in the `targets` table. The
  target carries `product="pfsense"`, `host`, `port` (optional, defaults
  to 22), `secret_ref` (Vault path), and `auth_model`.
- **`auth_model = shared_service_account`** — the only auth model v0.1
  ships. The connector reads the SSH credential out of `secret_ref`
  (resolved from Vault); password auth is not supported — only SSH
  private key auth works (see [Known gotchas](#known-gotchas)).
- **An operator session.** `meho login <backplane-url>` writes the
  session token the CLI reuses across every verb.

## Target + auth model — Vault credential setup

The shipped connector's auth model is `shared_service_account` over
SSH key auth. The SSH credential is stored in Vault at a per-host path
under the operator tenant's KV-v2 mount. The target row's `secret_ref`
column holds that path, and MEHO reads the secret at dispatch time.

**Only SSH key auth is supported.** The pfSense SSH server will accept
a password for the `admin` user, but the connector deliberately refuses
password credentials — the `_auth_config` method raises `ValueError` for
any secret missing `ssh_private_key`. This is intentional: password auth
exposes the credential in the SSH handshake log and in `auth.log`.

The secret must also pin the host key. Put the firewall's OpenSSH
`known_hosts` line(s) in a `known_hosts` field. For a lab target only,
`known_hosts_insecure: true` turns the check off (MEHO logs a warning on
every connect). A secret with neither field fails with
`SshHostKeyUnpinnedError` before MEHO sends the key.

### Creating the dedicated SSH user in pfSense

1. In the pfSense web UI: System → User Manager → Add.
2. Set username to `meho-pfsense`.
3. Under "Effective Privileges", add "System: Shell account access".
4. Under the user, click "Add SSH Key" and paste the public half of the
   key you'll store in Vault (see below).
5. Set the user shell to `/bin/sh` (or `/usr/local/bin/bash` if
   installed) — the connector asserts shell access.
6. Save and apply.

### Generating the SSH key pair

```console
$ ssh-keygen -t ed25519 -f ~/.ssh/meho-fw-01 -C "meho-pfsense@fw-01" -N ""
```

The public key (`~/.ssh/meho-fw-01.pub`) goes into
pfSense's user manager (step 4 above). The private key is stored in
Vault.

### Storing the SSH credential in Vault

Use the tenant's KV-v2 path convention: `<tenant>/pfsense/<host>` under
the `secret` mount. The target's `secret_ref` is that path without the
mount name. Example via `meho vault kv put`:

```console
$ meho vault kv put --target vault-01 secret \
    example-tenant/pfsense/pfsense-01 \
    --data @pfsense_secret_ref.json
```

`pfsense_secret_ref.json` shape:

```json
{
  "username": "meho-pfsense",
  "ssh_private_key": "<PEM-encoded OpenSSH private key>",
  "known_hosts": "192.0.2.1 ssh-ed25519 <base64-host-key>"
}
```

The `ssh_private_key` value is the contents of the private-key file
(e.g. `~/.ssh/meho-fw-01`) as a single JSON string with
literal `\n` newlines, `BEGIN` / `END` headers, and the trailing
newline. `asyncssh`'s `import_private_key` parses Ed25519, ECDSA, RSA,
and OpenSSH-format PEM keys.

### Registering the target

```yaml
# targets.yaml
targets:
  - name: fw-01
    product: pfsense
    host: 192.0.2.1
    port: 22
    secret_ref: example-tenant/pfsense/pfsense-01
    auth_model: shared_service_account
```

```console
$ meho targets import targets.yaml
```

Verify the target is reachable:

```console
$ meho targets probe fw-01
ok — pfsense 2.7.2-RELEASE reachable; shell access confirmed

$ meho pfsense about --target fw-01
pfsense-ssh-2.7 pfsense.about — status=ok (83ms)
  vendor:     netgate
  product:    pfsense
  version:    2.7.2-RELEASE
  build:      pfSense-CE-2.7.2-RELEASE-amd64
  kernel:     FreeBSD 14.1-RELEASE-p5
```

`probe` exercises the full ladder: TCP reachable → SSH handshake →
key auth → `cat /etc/version` (non-empty stdout asserts shell access).
Failure modes each carry a distinct `reason` field
(`tcp_unreachable`, `ssh_handshake_failed`, `auth_failed`,
`no_shell_access`); read the failing field, fix the host, re-run probe.

## Known gotchas

### admin user lands in the pfSense console menu

The `admin` user's default shell on pfSense is the interactive console
menu (`/etc/rc.initial`). If you SSH in as `admin` and see the pfSense
menu rather than a shell prompt, the connector will probe `no_shell_access`
and every `call_operation` dispatch will fail at the SSH exec step.

**Fix:** Create a dedicated `meho-pfsense` user with shell `/bin/sh` as
described in [Creating the dedicated SSH user](#creating-the-dedicated-ssh-user-in-pfsense).
Alternatively, change the `admin` user's shell in System → User Manager
if your policy allows.

### Password auth is not accepted

The connector raises `ValueError` for any credential missing
`ssh_private_key` — even if the pfSense host would accept a password.
This is intentional and non-overrideable in v0.1. Always generate an
SSH key pair for the dedicated user; do not store `password` in the
Vault secret.

### pfctl requires no special privileges on pfSense 2.7

pfSense 2.7's `pfctl -sr` / `pfctl -ss` / `pfctl -sn` return output
for any user with a shell session, not just root. You do not need `sudo`
for the read ops. If you see a `pfctl: /dev/pf: Permission denied` error,
the SSH user is missing the "System: Shell account access" privilege or
the `pf` subsystem is stopped (probe returns `ok` but `pfctl` calls fail).

### firewall.state can produce large output

On busy pfSense firewalls the connection-state table (`pfctl -ss`) can
contain tens of thousands of entries. The connector streams all rows to
the dispatcher; the CLI's human render caps at 20 rows. Use `--json` and
pipe through `jq` for filtering:

```console
$ meho pfsense firewall state --target fw-01 --json \
    | jq '.result.rows[] | select(.proto=="tcp") | .dst' | sort -u
```

When the JSONFlux reducer is configured with a row-count threshold, the
dispatcher will produce a `ResultHandle` for large state tables (the
agent can then page it with `result_query(handle_id, offset, limit)`).

### config.xml secrets are removed

`/cf/conf/config.xml` holds the firewall's secrets: VPN keys, certificate
private keys, user password hashes, pre-shared keys and service passwords.
`pfsense.config.show` returns the file with known secret fields and known
secret shapes replaced by `***REDACTED***`, and reports how many values it
replaced in `redacted_count`. Everything else is unchanged. If the secrets
cannot be removed safely, the op returns no XML and an error instead.
Free-text fields (descriptions, notes, cron or shell commands, custom config
text, URLs) are returned as they are and can hold a secret that someone typed
in. So `pfsense.config.show` is `dangerous`: with the shipped policy a call
waits for a person, unless a standing grant or a run approval that a person
gave for this operation covers it.
Because the secrets are gone, the output is **not** a restorable backup —
use the pfSense backup page for that. The CLI's human render caps at 40
lines; `--json` returns the full (cleaned) content.

Free-text fields (descriptions, notes, cron or shell commands, custom config
text, URLs) can still hold secrets that someone typed in. Treat the output
as sensitive.

## The CLI verb surface

Every verb pre-bakes `connector_id="pfsense-ssh-2.7"` so operators never
type the connector id. All verbs accept `--target <slug>` (required),
`--json` (emit the full `OperationResult` envelope for `jq`), and
`--backplane <url>` (override the URL from the last `meho login`).
Exit codes mirror `meho operation call` (0=ok, 1=error/denied,
2=auth_expired, 3=unreachable, 4=unexpected).

### Identity — `meho pfsense about`

```console
$ meho pfsense about --target fw-01
$ meho pfsense about --target fw-01 --json | jq .result
```

Returns vendor / product / version / build / kernel from `/etc/version`.
Use before issuing higher-level ops to confirm reachability and version.

### Version — `meho pfsense version`

```console
$ meho pfsense version --target fw-01
$ meho pfsense version --target fw-01 --json | jq .result.version
```

Returns version / build / kernel without the full FingerprintResult
envelope. Prefer `about` when vendor + product confirmation is needed.

### Firewall — `meho pfsense firewall rules` / `state`

```console
# List filter rules (pfctl -sr)
$ meho pfsense firewall rules --target fw-01

# List connection state table (pfctl -ss; cap at 20 rows in human mode)
$ meho pfsense firewall state --target fw-01

# Pipe JSON through jq for filtering
$ meho pfsense firewall rules --target fw-01 --json \
    | jq '.result.rows[] | select(.action=="block")'
```

`rules` parses `pfctl -sr` into `{action, direction, rule}` rows.
`state` parses `pfctl -ss` into `{proto, iface, src, direction, dst, state}` rows.

### NAT — `meho pfsense nat rules`

```console
$ meho pfsense nat rules --target fw-01
$ meho pfsense nat rules --target fw-01 --json | jq '.result.rows[]'
```

Parses `pfctl -sn` into `{action, direction, rule}` rows. Actions:
`nat`, `rdr`, `binat`, `no_nat`, `no_rdr`.

### Network — `meho pfsense network interface` / `gateway`

```console
# List interfaces (ifconfig -a)
$ meho pfsense network interface --target fw-01

# List gateways (from config.xml)
$ meho pfsense network gateway --target fw-01
$ meho pfsense network gateway --target fw-01 --json \
    | jq '.result.rows[] | select(.defaultgw)'
```

`interface` parses `ifconfig -a` into `{name, mtu, inet, inet6, ether, status, media}` rows.
`gateway` parses `<gateways>` from `config.xml` into `{name, interface, gateway, monitor, descr, defaultgw}` rows.

### Config — `meho pfsense config show`

With the shipped policy a call waits for a person, unless a standing grant
or a run approval that a person gave for this operation covers it. A call
that waits answers `awaiting_approval` with the id of the approval request.
MEHO runs the read after the approval and keeps the result on the request.

```console
# Send the call. When it waits, it prints the id of the approval request.
$ meho pfsense config show --target fw-01

# After the approval: show the stored result of the run
$ meho approvals result <id>
```

To write the full XML (known secrets removed) to a file:

```console
# 1. Send the call and keep the id of the approval request.
$ id=$(meho pfsense config show --target fw-01 --json \
    | jq -r .extras.approval_request_id)

# 2. A person approves the request, in the web console or with
#    `meho approvals approve <id>`.

# 3. Wait until MEHO stored the result, or the request ended with no run.
$ until meho approvals result "$id" --json \
    | jq -e '.result != null or (.status != "pending" and .status != "approved")' \
    >/dev/null; do sleep 5; done

# 4. Read the XML from the stored result into a temporary file that only
#    you can read. It replaces the export file only when jq found the XML.
#    With no XML, jq exits with 1 and an older export stays as it is.
$ out=pfsense-config-$(date +%Y%m%d).xml; tmp=$(mktemp "$out.XXXXXX")
$ if meho approvals result "$id" --json | jq -er .result.result.config_xml > "$tmp"; then mv "$tmp" "$out"; else rm -f "$tmp"; fi
```

A service login with a standing grant for the operation gets the result at
once: there the XML is in `.result.config_xml` of the first answer.

Returns the `/cf/conf/config.xml` content with known secret fields and known
secret shapes replaced by `***REDACTED***`, its character length and
`redacted_count`. Free-text fields can still hold secrets that someone typed
in.

MEHO keeps no result handle for this answer, so it must fit one answer; an
approved request keeps its answer. A configuration that is too large comes
back with no XML and with `sections`: each top-level element with its
length. Read one of them with `--section`:

```console
$ meho pfsense config show --target fw-01 --section filter
```
For structured gateway data, prefer `meho pfsense network gateway`.

### DHCP, routes and users — `meho pfsense dhcp leases` / `route list` / `user list`

```console
$ meho pfsense dhcp leases --target fw-01
$ meho pfsense route list --target fw-01
$ meho pfsense user list --target fw-01 --json
```

| Verb | op_id | Result |
| --- | --- | --- |
| `dhcp leases` | `pfsense.dhcp.leases` | Live DHCPv4 leases from the ISC dhcpd lease file. |
| `route list` | `pfsense.route.static.list` | One row per static route from `config.xml`. |
| `user list` | `pfsense.user.list` | One row per local user. Secret fields are never read. |

## The agent meta-tool path

Per CLAUDE.md postulate 5, these CLI verbs are **operator-only
ergonomics** — they are not mirrored on the MCP surface. Agents reach
pfSense ops via the same narrow-waist `search_operations` + `call_operation`
meta-tools used for every other connector:

```
search_operations(connector_id="pfsense-ssh-2.7", query="firewall rules")
→ [{"op_id": "pfsense.firewall.rules", "summary": "List the active pfSense firewall filter rules from pfctl.", ...}]

call_operation(connector_id="pfsense-ssh-2.7", op_id="pfsense.firewall.rules", target={"name": "fw-01"}, params={})
→ OperationResult{status="ok", result={"rows": [...], "total": 2}}
```

The `llm_instructions` on each op give agents guidance. For the first
eight reads:

| Op | `when_to_use` summary |
| --- | --- |
| `pfsense.about` | Identify pfSense version and confirm SSH reachability |
| `pfsense.version` | Get version without the full FingerprintResult envelope |
| `pfsense.firewall.rules` | Inspect active filter rules from `pfctl -sr` |
| `pfsense.firewall.state` | List active connection-state table from `pfctl -ss` |
| `pfsense.nat.rules` | Inspect active NAT ruleset from `pfctl -sn` |
| `pfsense.interface.list` | Get IP/MAC/MTU/status for each interface |
| `pfsense.gateway.list` | Get routing gateway config from `config.xml` |
| `pfsense.config.show` | Export or inspect the full `config.xml` (with the shipped policy a call waits for a person) |

## Wrapper-flip recipe — retiring `scripts/pfsense.sh`

The consumer's `scripts/pfsense.sh` wrapper calls `pfctl` and friends
over SSH with hard-coded credentials. Replace each invocation with the
`meho pfsense` verb:

| Old `pfsense.sh` invocation | New `meho pfsense` equivalent |
| --- | --- |
| `./scripts/pfsense.sh --about` | `meho pfsense about --target fw-01` |
| `./scripts/pfsense.sh --version` | `meho pfsense version --target fw-01` |
| `./scripts/pfsense.sh --firewall-rules` | `meho pfsense firewall rules --target fw-01` |
| `./scripts/pfsense.sh --firewall-state` | `meho pfsense firewall state --target fw-01` |
| `./scripts/pfsense.sh --nat-rules` | `meho pfsense nat rules --target fw-01` |
| `./scripts/pfsense.sh --interfaces` | `meho pfsense network interface --target fw-01` |
| `./scripts/pfsense.sh --gateways` | `meho pfsense network gateway --target fw-01` |
| `./scripts/pfsense.sh --config-show` | `meho pfsense config show --target fw-01` |

Once every calling site in the consumer repo is
migrated:

1. Add the pfSense target with `meho targets import` (see above).
2. Store the SSH key in Vault with `meho vault kv put`.
3. Run `meho targets probe fw-01` to confirm end-to-end
   connectivity.
4. Remove `scripts/pfsense.sh` from the consumer repo and update any
   CI or runbook references.

## Goal #214 G3.7 pfSense checklist

- [x] G3.7-T1 (#844) — pfSense connector skeleton + `pfsense.about` canary op
- [x] G3.7-T2 (#847) — pfSense 7 read ops (`pfctl`/config.xml parsed) via `register_typed_operation` + JSONFlux state handle
- [x] G3.7-T3 (#850) — pfSense CLI verbs + MCP review + recorded-fixture/fake-shell E2E + this onboarding doc
