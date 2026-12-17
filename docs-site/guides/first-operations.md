# Run your first operations

MEHO does not expose one tool per vendor [operation](../reference/words.md#operation) — a vCenter alone
would be thousands. Instead, every [connector](../reference/words.md#connector) publishes its operations
into one searchable catalog, and you (or your agent) reach them
through a small, stable set of meta-tools: **discover the connector,
list its [operation groups](../reference/words.md#operation-group), search for the operation, [preview](../reference/words.md#preview) it,
call it**. This guide walks that ladder once, end to end, against a
typed Kubernetes connector — the same flow applies to every connector,
including ones ingested from an OpenAPI spec.

Most rungs exist twice: as an [MCP](../reference/words.md#mcp) tool (for agents) and as a CLI verb
(for operators), and where both surfaces exist they share one backplane
rather than two implementations. The rung that *dispatches* — `call` —
runs the full path: policy gate, credential resolution, result
reduction, audit. Preview deliberately stops short of it: it resolves
the request and hands it back, sending nothing and writing no [audit row](../reference/words.md#audit-record).
It also tells you the [risk level](../reference/words.md#risk-level) and what MEHO would do with the call
for you — run it at once, wait for [approval](../reference/words.md#approval), or refuse it
(`policy_verdict`, `policy_reason`).

!!! note "Prerequisites"

    - A registered, probe-green [target](../reference/words.md#target) —
      [Register targets and secrets](targets-and-secrets.md). The
      examples below use the `lab-rke2` Kubernetes target from that
      guide. On a GSM deployment with per-operator Workload Identity
      Federation, credentialed probes report `reachable: false` or
      `auth_failed` even when the target is fine — work the ladder
      anyway and let a successful call (Step 4) stand in as the proof.
    - An **operator**-role session. Nothing in this guide needs
      tenant_admin.

## The ladder at a glance

| Step | MCP tool | CLI |
|---|---|---|
| Find the connector | `meho_connector_list` | `meho connector list` |
| List operation groups | `list_operation_groups` | `meho operation groups <connector_id>` |
| Search operations | `search_operations` | `meho operation search <connector_id> "<query>"` |
| Preview the request | `preview_operation` | `meho operation preview <connector_id> <op_id>` |
| Call | `call_operation` | `meho operation call <connector_id> <op_id>` |
| Page a large result | [`result_query`](../reference/words.md#result_query) | `meho operation result-query <handle_id>` |

## Step 0 — find your connector id

Operations are addressed by **`connector_id`**, which has the form
`<impl_id>-<version>` — for example `k8s-1.x`, `vault-1.x`,
`harbor-rest-2.x`. It is *not* the bare product name; a product can
have several connector implementations, and the resolver picks one
per target.

!!! note "Why one product can have two connector ids"

    A product with more than one implementation — a modern REST
    connector and a legacy one for older appliances — registers each as
    its own `connector_id`. Each target carries a product and version
    (a probe-derived [fingerprint](../reference/words.md#detected-product-and-version)); each implementation advertises the
    version ranges it supports; and the resolver matches the target's
    fingerprint to one implementation, with [tenant](../reference/words.md#tenant) or operator
    preference breaking a tie. You address the operation by its
    `connector_id`, but you never hand-pick which implementation runs
    against a given target. The public connectors ship one
    implementation per product today; connector packages (for example
    evoila's enterprise pack for the VMware estate) add a second one for
    older appliances where needed. So one estate that spans old and new
    appliances resolves each system to the right implementation on its
    own — useful when you read and inventory an existing estate during
    onboarding.

```bash
meho connector list
```

Pick the connector whose product matches your target. For the
`lab-rke2` target (`product: k8s`), that is `k8s-1.x`.

## Step 1 — list the operation groups

Groups are the map of a connector's surface. Each carries a
`when_to_use` hint, so you narrow hundreds of operations to a handful
before searching.

```bash
meho operation groups k8s-1.x
```

Typical output shape: `cluster`, `inventory` (nodes, namespaces),
`workload` (pods, deployments, services), `network`, `config`,
`storage`, `events`, `logs`, `exec`, `custom_resources` and `access`,
each with an operation count. There is no separate write group: a write
sits in the group of what it changes (for example `k8s.delete` in
`workload`).

A group flagged `partial: true` is only partly enabled — an operator
enabled specific operations rather than the whole group. Only the
`enabled_op_count` operations in it are live; search will find exactly
those.

## Step 2 — search for the operation

Search is hybrid lexical + semantic over the connector's *enabled*
operations. Scope it to a group when you know one:

```bash
meho operation search k8s-1.x "pods that are not running" --group workload
```

Each hit carries the fields that matter before you call anything:

- **[`op_id`](../reference/words.md#op_id)** — the handle you pass to call, e.g. `k8s.pod.list`.
- **`safety_level`** — `safe`, `caution`, `dangerous`, or `destructive`.
- **`requires_approval`** — whether your call parks for a second pair of
  eyes instead of executing. A call made with a token (CLI, REST, MCP, an
  agent) runs only `safe` operations at once, so it sees `true` for
  every operation above `safe`. `preview_operation` gives the answer of
  one call.

Read those two flags on every hit **before** calling — see
[Safety flags at first contact](#safety-flags-at-first-contact).

**Raw operations (optional setting).** An operator can turn on the
backplane setting `SEARCH_TYPED_FIRST` (off by default). Then search and
the group list show only typed and multi-step operations. Raw operations,
made from the vendor API description, come back with `--include-raw`
(`include_raw: true` on MCP and REST), or when the connector has no
other operations. The answer's `raw_operations` part says what was left
out. You can still call a raw operation by its `op_id`.

**Operations in the group list (optional setting).** An operator can turn
on the backplane setting `GROUP_LISTING_OPERATIONS` (off by default). Then
each group in the group list also lists its typed and multi-step
operations, each with a one-line summary and its safety flags. You can
pick an operation from the list and get its full contract with
`search_operations` and `op_id`, without a search query. `--group` lists
one group. A long list comes in pages: pass `--cursor` with the
`next_cursor` of the last answer.

## Step 3 — preview (when you want the wire truth)

`preview_operation` resolves the exact operation + target + params a
call would use and returns the literal would-be HTTP request —
method, resolved path, query, and a redacted body — **without sending
it**. It is the fastest way to diagnose a rejected write: re-issue the
same arguments to preview and read back exactly what would go on the
wire.

Two honest limits:

- It covers **spec-ingested HTTP operations**. A typed or composite
  operation (like the Kubernetes ops here) has no single literal HTTP
  request, so preview returns `status: "unavailable"` — that is the
  expected answer, not a failure. The exception is a destructive or
  approval-gated typed or composite operation. Its preview returns
  `status: "ok"` with the params and a `preview_hash`. It shows the plan
  (`proposed_effect`) only when the plan does not need the target. When
  the plan needs the target, `plan_shown` is `false` and `plan_note`
  says the plan is shown on the approval request. An approval-gated
  typed or composite operation that writes, makes, reads or uses a
  credential and is not destructive (for example `vault.kv.put`) is not
  previewable. It stays `status: "unavailable"`, so its secret params
  never surface. `targets.register` at its built-in risk level stays
  `status: "unavailable"` too.
  With the backplane switch `PREVIEW_TYPED_WRITES` on (off by default),
  every typed or composite write previews, also one that waits for
  approval only for some callers, and `targets.register`. There are two
  exceptions. A write that is marked `safe` and needs no approval stays
  `status: "unavailable"`. A
  typed or composite operation that writes, makes, reads or uses a
  credential, is not destructive and has no safe preview of its own
  stays `status: "unavailable"` and gives no `preview_hash`. One with its
  own safe preview (for example `keycloak.user.reset_password`) gives a
  `preview_hash` and never copies the params. It shows the plan only when that preview builds one;
  otherwise `plan_shown` is `false`.
- It is available over MCP, REST (`POST /api/v1/operations/preview`),
  and the CLI (`meho operation preview <connector_id> <op_id>`).

## Step 4 — call

The worked example: find every pod in the cluster that is not
`Running`.

```bash
meho operation call k8s-1.x k8s.pod.list \
  --target lab-rke2 \
  --params '{"all_namespaces": true, "field_selector": "status.phase!=Running"}'
```

The result envelope always has the same shape — `status`, `op_id`,
`result`, `error`, `duration_ms`, `extras`. On success
(`status: "ok"`), the payload here is rows of
`{name, namespace, status, ready, restarts, age_seconds, node, ip}`
plus a `total`:

```json
{
  "status": "ok",
  "op_id": "k8s.pod.list",
  "result": {
    "rows": [
      {"name": "web-6f7d4b", "namespace": "demo", "status": "CrashLoopBackOff",
       "ready": "0/1", "restarts": 17, "age_seconds": 5520,
       "node": "rke2-w1", "ip": "192.0.2.31"}
    ],
    "total": 1
  }
}
```

Drill into the offender with the sibling read ops — same ladder, no
new concepts:

```bash
meho operation call k8s-1.x k8s.pod.info \
  --target lab-rke2 --params '{"pod_name": "web-6f7d4b", "namespace": "demo"}'

meho operation call k8s-1.x k8s.logs \
  --target lab-rke2 --params '{"pod_name": "web-6f7d4b", "namespace": "demo"}'

meho operation call k8s-1.x k8s.event.list \
  --target lab-rke2 --params '{"namespace": "demo"}'
```

Two conveniences worth knowing:

- Frequently-used connectors also ship **shortcut verbs** that pre-bake
  the connector id — `meho k8s pod list --target lab-rke2 --namespace
  demo` dispatches the identical operation through the identical
  governed path. Sugar only.
- `--params` accepts inline JSON or `@<file>`; pass `work_ref` (MCP)
  to stamp a change-ticket reference onto the audit row.

## Large results: handles

Set-shaped results are **automatically reduced server-side** above a
threshold (more than 50 rows, or more than 4 KB serialized). You get
a representative sample inline plus a **[result handle](../reference/words.md#result-link)** — never a
multi-megabyte payload in your context. This is not opt-in and cannot
be opted out of per call.

When a result was reduced, its `fetch_more.drill_in` block tells you
so — `available: true`, an `example_call`, and the handle's
`expires_at`. Page through the full set with `result_query`:

```json
{"handle_id": "<uuid from the result>", "offset": 50, "limit": 100}
```

The envelope returns `rows`, `offset`, `limit`, `returned_rows`,
`total_rows`, `stored_rows`, `truncated`. Notes that save you a
confused hour:

- Handles are **scoped to you** (operator + tenant) and expire. A
  cross-operator read, an expired handle, and a nonexistent one are
  indistinguishable: *"handle … is not readable: it does not exist,
  has expired, or belongs to a different operator. Re-run the
  operation to get a fresh handle."* That is isolation working, not a
  bug.
- `result_query` is the one drill-in tool — over MCP, or as `meho
  operation result-query <handle_id>` on the CLI (both wrap `POST
  /api/v1/operations/result-query`). It reads the spilled set back two
  ways: **paging** the raw row window with `offset` and `limit`, or a
  **query** mode where a structured `query` object — filter predicates,
  a `select` projection, `group_by`, aggregates (`COUNT` / `SUM` /
  `MIN` / `MAX` / `AVG`), and `order_by` — compiles to exactly one
  bounded, parameterized, read-only `SELECT` over the handle's rows (no
  raw SQL is accepted on any transport). The full normalized rows are
  held server-side in a per-operator, per-tenant store that expires on
  a TTL. There is
  no `result_aggregate`, `result_export`, or `result_describe` tool —
  those names are not callable; aggregation is a mode of `result_query`,
  not a separate tool, and export read-back is still not available.
- When `drill_in.available` is `false`, the full set was *not*
  spilled (the `reason` field says why) — re-run the operation with
  narrower params instead of hunting for a handle.

## Long-running operations

A governed call holds the connection open until the operation finishes.
For one that runs for minutes — a large import, a multi-step composite
— that is a long-lived request whose result is lost if the connection
drops. Two REST routes, `POST /api/v1/operations/call` and `POST
/api/v1/approvals/{id}/approve`, take an opt-in **`async: true`** that
returns **HTTP 202 and a durable run handle** immediately instead of
waiting. You poll the handle for progress, or cancel it, and the
completed result is persisted on the run so it survives a dropped
response.

An agent on MCP gets the same mode from the `call_operation` tool. Pass
`async: true` and you get `status="pending"` and a `run_id` at once. Then
call `call_operation` again with the same `connector_id`, `op_id` and that
`run_id` to check it. While it runs you see `running` and the start time;
when it is done you get the normal result.

A check can also wait. Add `wait_seconds` (up to 50) to the check, or
`?wait_seconds=N` to `GET /api/v1/operations/runs/{handle}`. MEHO then
answers as soon as the run ends, or after that many seconds with the run
still `running`. This helps an agent that has no shell and cannot sleep
between checks.

Synchronous mode stays the default and is byte-for-byte identical to
the path without `async` — nothing changes unless you ask for it.

One safety property matters here: a governed operation can wrap a
vendor write that is not safe to repeat, so an orphaned async run is
**never** silently re-dispatched. If a run is interrupted, a reaper
drives it to an audited `failed` state rather than executing it twice.
The raw parameters are not stored on the run row — only a hash of them.

## Safety flags at first contact

Every operation carries two independent markers, set per-op when the
connector is registered or reviewed:

- **`safety_level`** — `safe` (read-class, executes under
  default-allow), `caution`, `dangerous`, or `destructive` (a permanent
  delete). Above `safe`, whether the call runs at once or waits for
  approval depends on who calls (see below).
- **`requires_approval`** — when `true`, calling the operation does
  **not** execute it. The dispatcher durably parks it and returns:

```json
{
  "status": "awaiting_approval",
  "op_id": "k8s.delete",
  "error": "awaiting_approval: 'k8s.delete' requires approval before execution",
  "extras": {"error_code": "awaiting_approval", "approval_request_id": "<uuid>"}
}
```

`awaiting_approval` is a first-class outcome, not an error. The gate
is **server-side** — neither you nor an agent can opt out of it, and
the classification keys on the operation, not on who is calling. The
parked request is resolved on the operator surfaces:

```bash
meho approvals list
meho approvals show <approval_request_id>
meho approvals approve <approval_request_id> --reason "verified blast radius"
meho approvals reject  <approval_request_id> --reason "wrong target"
```

Members of the `MEHO-Admins` group may approve their own requests, on
purpose. Everyone else needs another person to approve their request.
MEHO reads the old group `MEHO-SA-Operators` as Operators: its members
do not approve their own requests. The rules are in the
[decision record on approval groups](https://github.com/evoila/meho/blob/main/docs/decisions/approval-groups-and-self-approval.md).
Parked requests expire on a TTL. Approve
in the web interface (the normal place), or on the command line after a
sign-in in the browser. The full story — who may approve, and how a single
operator approves their own change — is the
[approvals & break-glass guide](approvals-and-break-glass.md).

`safety_level` works differently: what happens depends on who calls and
how. A call made with a token (MCP, the `meho` command line, REST, also
your own token) and every agent call run only `safe` operations at once;
`caution`, `dangerous` and `destructive` wait for approval. In the web
interface, `caution` runs at once and `dangerous` waits. The table in the
[agent permission model](https://github.com/evoila/meho/blob/main/docs/codebase/agent-permission-model.md#safety-levels-at-a-glance)
shows each safety level for agents, people and service accounts.

Before approving *any* fan-out write: open the approval payload and
verify the resolved object list first. An unconstrained filter is how
a one-VM drill becomes a cluster-wide incident.

## What can go wrong here

| Symptom | What it means | Fix |
|---|---|---|
| `-32602` with `data.reason: unknown_connector` | The `connector_id` names nothing registered — usually a bare product name (`k8s`) where `<impl_id>-<version>` (`k8s-1.x`) belongs. | Use an id from `data.did_you_mean` (close ids). If it is empty, run `meho connector list` and copy the id verbatim. |
| `-32602` with `data.reason: connector_not_ingested` | The connector is registered but its spec has not been ingested, so it has no operations yet. Recoverable: the error's `data.next_step.verb` carries the exact `meho connector ingest …` command to run. | Run the named command, then retry. |
| `meho operation groups` returns an empty list | The connector exists but nothing is enabled yet — operations ship default-deny until reviewed/enabled. | `meho connector review <id>`, confirm the attributes of each group (`meho connector confirm-group <id> <group> --as-suggested`), then enable the connector or single ops. |
| Search cannot find an operation you know exists | Search only indexes **enabled** operations; a disabled op is invisible by design. An unknown `--group` is not an error: the answer has `outcome: unknown_group`, and `narrowing` lists the valid group keys. | Check enablement via `meho connector review`; drop the group filter. |
| An operation works for another tenant but not for yours | Your tenant turned this built-in operation off for itself. A tenant setting changes only that tenant; the `en` column of `meho connector review` is the install default, the `ten` column is your tenant's own setting. | `meho connector tenant-setting show <id>`; a tenant admin turns it back with `meho connector tenant-setting set <id> <op_id> --on` (or `--default`). |
| `status: "error"` with `invalid_params` | The params failed the operation's schema. **Do not retry the same arguments verbatim.** | Read `extras.validation_errors`, fix the shape (e.g. `k8s.pod.list` requires exactly one of `namespace` / `all_namespaces: true`), re-call. |
| `status: "error"` with a `connector_error` / credential message | Dispatch reached the connector but the target's credential failed to resolve or was rejected. | Work the [targets & secrets failure table](targets-and-secrets.md#what-can-go-wrong-here) — the error strings there map one-to-one. |
| `status: "denied"` | Policy refused the call for this principal — distinct from a missing approval. | Inspect the reason in `extras`; this is a [grants](../reference/words.md#grant)/policy conversation, not a retry. |
| `status: "awaiting_approval"` on what you expected to just run | The op carries `requires_approval` — working as designed. | See [Safety flags](#safety-flags-at-first-contact). |
| `handle_not_found` from `result_query` | Handle expired, or it belongs to another operator/tenant. | Re-run the producing operation; page promptly. |

**Next:** [Watch your estate with sensors](sensors-quickstart.md).

**See also:** [Govern the Windows estate and run programs in a guest](windows-and-guest-execution.md) — the same ladder against Windows, SQL, and in-guest execution.
