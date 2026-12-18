# Proxmox VE connector

`ProxmoxConnector` is the hand-rolled `HttpConnector` subclass for Proxmox VE
8.x, over the REST API at `/api2/json` on port 8006 (self-signed TLS by
default). It is the **one read/write connector** of Initiative #2228 (the
other five are read-only); it has **no code-level GET gate** — write
authorisation leans entirely on MEHO's policy gate + approval queue.

Package: `backend/src/meho_backplane/connectors/proxmox/`. Task #2238.

## Overview

Proxmox VE exposes a broad, uniform REST surface, so the connector does not
hand-curate per-endpoint ops. Instead it ships a generic `<METHOD> <path>`
passthrough plus a small identity/task surface:

| op_id | group | safety | approval | endpoint |
|---|---|---|---|---|
| `proxmox.about` | `proxmox-identity` | safe | no | `GET /version` + `GET /nodes` |
| `proxmox.api.get` | `proxmox-api-read` | safe | no; refuses a path whose answer can hold a secret (below) | `GET`/`HEAD <path>` (allowlisted) |
| `proxmox.api.get_secret` | `proxmox-api-read` | dangerous | **yes**, on every call | `GET <path>`, only a path whose answer can hold a secret |
| `proxmox.task.status` | `proxmox-tasks` | safe | no | `GET /nodes/{node}/tasks/{upid}/status` |
| `proxmox.api.write` | `proxmox-api-write` | dangerous | **yes** | `POST`/`PUT`/`DELETE <path>` (allowlisted) |

The agent composes the relative path (`cluster/resources`,
`nodes/pve/qemu/100/status/start`, …); the connector prepends the constant
`/api2/json` base and dispatches. This is the "dumb substrate, smart agent"
shape — no per-endpoint DSL.

## Key types

- `ProxmoxConnector` (`connector.py`) — registry triple
  `("proxmox", "8.x", "proxmox-api")`, `priority=1`. Owns auth, fingerprint,
  probe, the read/write handlers, and `register_operations`.
- `ProxmoxCredentials` (`session.py`) — resolved credential material,
  discriminated by `mode` (`"token"` or `"ticket"`).
- `ProxmoxOp` (`ops.py`) — the op-metadata dataclass the registrar splats into
  `register_typed_operation`.
- `ProxmoxPathError` / `ProxmoxMethodError` (`ops.py`) — handler-layer
  allowlist rejections (both `ValueError` subclasses → `connector_error`).

## What a target needs

Default port 8006. Extra settings: none. Two ways to log in: `token` (`token_id`, `token_secret`, preferred) and `ticket` (`username`, `password`, and an optional `realm`, `pam` when empty). Test read: `proxmox.about`.
See [connector-target-form.md](connector-target-form.md).

## Control flow

### Auth (token preferred over ticket)

`session.load_credentials_from_vault` reads the target's `secret_ref` via the
shared operator-context `load_vault_secret_data`, then discriminates by stored
fields:

- **API token (preferred)** — `token_id` + `token_secret` present →
  `Authorization: PVEAPIToken=<token_id>=<token_secret>`. API tokens are
  **CSRF-exempt**, so writes need no extra header — the load-bearing reason
  token auth is preferred for a read/write connector.
- **Ticket (fallback)** — `username` + `password` (optional `realm`, default
  `pam`) → one `POST /api2/json/access/ticket` mints a `ticket` +
  `CSRFPreventionToken`. The ticket rides as the `PVEAuthCookie` cookie and,
  because ticket auth is **not** CSRF-exempt, `_write_json` attaches the
  `CSRFPreventionToken` header on every write.

Token material wins when both are stored. Credentials are cached under the
tenant-unique `(tenant_id, target.id)` key. A cached entry goes only to a
caller whose own Vault read of the target's secret passed once in this
process (`SecretReaders`); any other caller runs the loader under their own
login first. The system operator is never recorded, so it always runs the
loader (fail-closed). For ticket auth, the minted session is cached per
credential (`credential_cache_key`: tenant, secret and login host), so two
targets that share one credential share one ticket.
`invalidate_credentials` drops the cached credentials, the list of callers
whose read passed, and the ticket.

### Passthrough allowlist (two layers)

A `<METHOD> <path>` passthrough is not an open proxy — modelled on holodeck's
read-only `kubectl` guard:

1. **Schema layer** — `path` carries an anchored `\A … \Z` `pattern`
   (`API_PATH_PATTERN`) admitting only a relative path from a safe character
   class, rejecting a leading `/` and any `..` segment; `method` is a per-op
   enum. Runs in the dispatcher's `validate_params` before the handler.
2. **Handler layer** — `validate_api_path` / `validate_method` re-check and
   fail closed. This is the **authoritative** gate; the method allowlist
   (`READ_METHODS` vs `WRITE_METHODS`) enforces the read/write split at the
   transport boundary so GET/HEAD can never reach the write handler.

`API_BASE` (`/api2/json`) is a constant prepended by the handler, never a
parameter.

### Approval-gated writes

`proxmox.api.write` registers `safety_level="dangerous"`,
`requires_approval=True`. The dispatcher's policy gate routes a USER-principal
dispatch to the human approve-queue (`awaiting_approval`) and floors an agent
dispatch to needs-approval (an agent refusal stays a refusal); the handler
runs only on the `_approved=True` resume path. The connector adds no refusal
of its own — the descriptor flag is the only knob the connector controls.

The raw write can reach any path of the Proxmox API, also the ones that set
a password or make an API token. So `op_classes.py` of the connector marks
it with `declare_credential_capable`: each call counts at least as
`dangerous`. Since release 0.50, a standing grant or a run approval covers it by its risk level in force, up to `dangerous` ([policy.md](policy.md), "The decision of a call"). Agent grant create refuses an `auto-execute` row for it.
The approval card says in one line why the call waits.

### Reads that change something are refused

`proxmox.api.get` declares a read (`effect="read"`, no delete, can be
undone). So it refuses the API paths whose `GET` changes something on the
target, with `invalid_params`, before any request is sent. The list is
`STATE_CHANGING_READS` in `ops.py`.

How the list was made: all 304 `GET` paths of the Proxmox VE 8.4 API
description were read. The API description marks no `GET` as one that
changes something, so the list is a hand list, with a source for each path.
Three paths are refused:

| Path | What the read changes | Source |
|---|---|---|
| `nodes/<node>/qemu/<vmid>/agent/exec-status` | The guest agent removes the saved output of a finished command when its status is read. | QEMU guest agent reference, `guest-exec-status`: "Reap the process and associated metadata if it has exited." |
| `nodes/<node>/storage/<storage>/file-restore/list` | It can start a temporary restore VM on the node. | Proxmox VE admin guide, "Single File Restore": "a temporary VM (not visible as a guest) is started." |
| `nodes/<node>/storage/<storage>/file-restore/download` | Same as `list`. | Same as `list`. |

No typed operation reads these paths. The check is registered with
`register_params_check`. The handler checks the path again, because the
satellite runner calls the handler without the dispatcher's check.

### A redirect answer ends the call

`proxmox.api.get` reads only the path it was given. It follows no redirect.
When the target answers with a redirect (`301`, `302`, `303`, `307` or
`308`), MEHO sends no second request and reads no body of that answer. The
call ends with `connector_error`, and `extras.exception_message` is
`Redirect response <code> from <host> to <host>, not followed.` Both are host
names only, with no path and no query. A relative `Location` names the
node's own host. A redirect to another host names that host. A `3xx` answer with no
`Location` gives `Redirect response <code> from <host>, with no Location
header.` MEHO reads no body of these answers either. On a satellite runner, the result and the log line give the
same text after `HTTPStatusError: `. The `GET` and the `HEAD` work the same
way. A ticket login inside the call follows a redirect on the same host, as
everywhere.
`api_get` sends its request inside `follow_no_redirect()` from
`connectors/adapters/http.py`. Every other Proxmox operation keeps the
shared rule: a read follows a redirect on the same origin.

### Reads of a secret have their own operation

`proxmox.api.get` declares no credential read (`credential="none"`), so it
reads no path whose answer can hold a secret. It refuses such a path with
`invalid_params` before any request is sent, and the handler checks the path
again. The plain reads run at once: nodes, VM lists, VM status and `config`,
snapshots, storage, tasks.

`proxmox.api.get_secret` reads only those paths, by `GET`. Its row declares
the credential read (`credential="read"`, class `credential_read` in
`op_classes.py`), so the rule table gives it `dangerous`, every call waits
for a person, the broadcast shows only a count and the flight recorder
keeps no body. It is marked with `declare_per_call_approval`, so no standing
grant, agent grant or run approval covers it: grant create and run approval
create refuse it. It refuses every other path, and the three paths whose
`GET` changes something (above).

The caller gets the keys and list sizes of the answer, and every value is
hidden (`[REDACTED:secret_value]`, `_VALUE_HIDING_OPS` in
`operations/_secret_values.py`). The file text of `agent/file-read` has no
secret-shaped name, so the name rule alone would not hide it. The audit row
keeps fingerprints in place of the values. A person sees the values only on
a value page of the web console (`reveal_secret: true`). The approval card
(`connectors/proxmox/preview.py`) shows the method, the `path` and the
`query`, with secret-named query values hidden.

`path_reads_guest_or_secret` in `op_classes.py` decides which operation
reads a path:

- a read inside a guest: a guest agent read under
  `nodes/<node>/qemu/<vmid>/agent/`, except the reads in
  `PLAIN_AGENT_READS` (`get-osinfo`, `get-fsinfo`, `get-host-name`,
  `get-users`, `network-get-interfaces`, `info` and the other `get-*`
  reads of the system state). So `file-read` (a file in the guest) and any
  read MEHO does not know go to `proxmox.api.get_secret`. The list itself
  (`.../agent`) is a plain read;
- the cloud-init data of a VM: `nodes/<node>/qemu/<vmid>/cloudinit` and
  everything under it (`cloudinit/dump`);
- a console or a tunnel: any path with a `vncwebsocket`,
  `mtunnelwebsocket`, `vncproxy`, `termproxy` or `spiceproxy` segment;
- a path whose answer can hold a stored secret: `cluster/acme/plugins`
  (the API data of a DNS plugin), `cluster/notifications/endpoints/webhook`,
  `cluster/metrics/server`, `cluster/sdn/ipams`, `cluster/sdn/dns`,
  `access/domains/<realm>` and `nodes/<node>/subscription`, each with
  everything under it.

MEHO compares the path in lower case. A path it cannot read (an empty or a
`.` segment) counts as a secret path. The `query` param does not change the
answer: the path alone decides. The check of `declare_credential_check`
stays on `proxmox.api.get` as a second line, so a sensor of such a path is
refused when it is made. A sensor never runs `proxmox.api.get_secret`
(it is not `safe`), and the migration inventory reads only plain paths.

### Async writes → UPID → task poll

Most Proxmox writes run as background tasks and return a `UPID` string.
`proxmox.api.write` returns `{data, upid, node}` (parsing the UPID's second
colon field as the node). The agent follows it with `proxmox.task.status`
(`wait=true`), which polls `GET /nodes/{node}/tasks/{upid}/status` until
`status == "stopped"` (terminal) or the bounded timeout
(`poll_timeout_seconds`, default 300, at most 1800), returning the
`exitstatus` (`OK` on success) and `timed_out`.

### Fingerprint / probe

`fingerprint` issues `GET /version` (→ `version` / `release` / `repoid`) and
`GET /nodes` (→ per-node `[{node, status}]`). Both require authentication (PVE
has no unauthenticated identity endpoint), so a background/`operator=None`
call runs under the synthesised system operator and fails closed → `reachable=
False`. `probe` delegates to `fingerprint`.

### Self-signed TLS

Inherited from `HttpConnector`: the operator pins a CA (`tls_ca_pin` —
verification stays on) or opts out per-target (`verify_tls=false`). No
connector-level TLS handling.

## Dependencies

- `connectors/adapters/http.py` — pooled `httpx` client, retry, per-target TLS
  trust, the target address check.
- `connectors/_shared/vault_creds.py` — `load_vault_secret_data`,
  `strip_credential_value`, the two-phase Vault error contract.
- `connectors/_shared/system_operator.py` — `synthesise_system_operator` /
  `is_system_operator`.
- `connectors/_shared/secret_readers.py` — `SecretReaders`, the callers whose
  own Vault read passed.
- `connectors/_shared/cache_key.py` — `target_cache_key` /
  `credential_cache_key`.
- `operations/typed_register.py` — `register_typed_operation`; the registrar is
  queued in `__init__.py`.
- Registry v2 dual registration (versioned + wildcard) in `__init__.py`.

## Migration inventory

The multi-step read `proxmox.migration.inventory` (group `migration`, `safe`)
collects the QEMU VMs in the common migration inventory shape. It only calls
`proxmox.api.get` (nodes, each node's `qemu` list, each VM's `config` and
`snapshot`, and the guest agent's `get-osinfo`). It lives in
`connectors/inventory/source_proxmox.py`; see `connectors-inventory.md`.

## Known issues / limits

- Registering `proxmox` auto-adds it to the `TargetCreate.product` enum
  (derived from `_registered_products()`); the OpenAPI snapshot + generated Go
  client are regenerated to match.
- Tickets last ~2h; the connector caches the minted ticket and does not yet
  auto-re-mint mid-session on expiry (a 401 surfaces as a `connector_error`).
  Token auth (preferred) has no such expiry.
- Write bodies are sent form-encoded (`application/x-www-form-urlencoded`) —
  the canonical Proxmox write shape; flat scalar params.

## Spec-reconcile guard

The connector's four hand-coded `METHOD:/path` literals — the `GET /version` +
`GET /nodes` fingerprint reads, the `POST /access/ticket` ticket mint, and the
`GET /nodes/{node}/tasks/{upid}/status` task poll — are asserted against the
pinned Proxmox VE 8.4 API schema on every CI run by
`backend/tests/test_connectors_proxmox_spec_reconcile.py` (#2992, initiative
#2979). Proxmox publishes no OpenAPI, so the lane parses the vendor's apidoc
tree (`apidata.js`) with its own tree-walking extractor and reconciles the
captured wire paths against it — catching a typo or renamed endpoint at PR time
instead of against a live cluster. The declared set is captured from live
handler execution (a `_get_json`-recording subclass), so an inline path edit
flows into the reconcile automatically; the generic `proxmox.api.get` /
`proxmox.api.write` passthroughs carry no hand-coded path and are excluded. The
schema is pinned on the operator's spec-shelf (`docs/proxmox-8.4/`, AGPL-3.0),
found through the `MEHO_CONSUMER_DOCS_ROOT` env var; the lane skips cleanly
where the shelf is not provisioned. Standard:
[`spec-reconcile-guards-standard.md`](../decisions/spec-reconcile-guards-standard.md).

## References

- Task #2238; Initiative #2228; write-surface mold
  `connectors/argocd/ops_write_schemas.py`.
- Proxmox VE API: https://pve.proxmox.com/wiki/Proxmox_VE_API ; API tokens:
  https://pve.proxmox.com/wiki/User_Management#pveum_tokens ; API viewer:
  https://pve.proxmox.com/pve-docs/api-viewer/
