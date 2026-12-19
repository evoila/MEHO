# Agent runtime (G11)

## Overview

The agent runtime makes MEHO an in-process agent host: an LLM agent's
tool-use loop runs inside the backplane process and every tool call is
routed through the existing dispatch path (`call_operation` → `dispatch`),
so the agent is governed by the same identity, RBAC, audit, and
sanitization machinery that governs human operators.

The runtime is built behind a narrow seam, `AgentRun`, so the third-party
loop framework (Pydantic AI) stays swappable and the invocation surface,
run-handle store, and audit wiring remain MEHO's. Nothing outside
`meho_backplane.agent` imports `pydantic_ai`.

This document describes the G11.1-T1 foundation (the seam + one bounded
loop), the G11.1-T3 toolset resolution layered on it, the G11.1-T4
public invocation surface (sync + async handle/poll/SSE on REST + MCP +
CLI) built on top, and the G11.1-T5 agent-invokes-agent composition.
Other G11.1 tasks: agent-definition persistence (T2) and durable run
records (T6 — whose `agent_run` row the T4 surface reads/writes).

## Key types

All public types are re-exported from `meho_backplane.agent`
(`agent/__init__.py`); they are defined in `meho_backplane/agent/run.py`.

- **`AgentDefinition`** — frozen Pydantic model holding the static shape of
  one run: `name`, `system_prompt`, `request_limit` (the turn budget),
  optional `model` id override, optional `output_type` (a Pydantic model
  class for structured output), and optional `toolset` (the spec
  `resolve_agent_tools` intersects with the run's identity; `None` selects
  the default two-meta-tool surface). T2 materialises persisted rows into
  this shape.
- **`resolve_agent_tools` / `MetaToolSpec` / `META_TOOL_NAMES`** (in
  `agent/toolset.py`) — the toolset resolver + handler-to-agent-tool adapter.
  `resolve_agent_tools(toolset, operator)` returns the `pydantic_ai.Tool`
  list to register: (spec allow-list) ∩ (meta-tools the operator's role
  admits). `resolve_agent_toolset` returns the same tools inside a
  `ToolsetResolution` that also lists `missing` and `disabled` names. See
  "Tools" below.
- **`AgentRun`** — the runtime-checkable Protocol every consumer depends
  on: `start(definition, operator, inputs) -> AgentRunHandle`,
  `poll(handle) -> AgentRunStatus`, `result(handle) -> AgentRunResult`,
  `stream(handle) -> AsyncIterator[str]`.
- **`PydanticAgentRun`** — the Pydantic AI-backed implementation of the
  Protocol. Holds an injected `ModelFactory`; otherwise stateless, so one
  instance is safe to share across runs.
- **`AgentRunHandle`** — a reference to one in-flight or finished run.
  Wraps the backing `asyncio.Task`, which is the single source of truth for
  lifecycle state (`poll` derives the status from it).
- **`AgentRunResult`** — terminal outcome: the loop's `output` (a validated
  `output_type` instance when structured, else free text), plus
  `request_count` and `tool_call_count` lifted from the framework's usage
  accounting. On a successful run `request_count` is persisted as the run
  row's `turns` at finalize (#2743) — the streamed path tallies the same
  count off its `TURN` events — so `run_status` reports the model-request
  turn total instead of a constant 0. `request_usages` carries the token
  usage of each model request (the run's own and those of its child
  runs, also the requests a child run completed before it failed), so
  the cost can use a per-request price (see
  `docs/codebase/identity-budget.md`). The token totals hold the
  uncached input apart from the cached streams, as `TokenUsage` does.
- **`AgentRunStatus`** — closed enum: `RUNNING` / `SUCCEEDED` / `FAILED`.
- **`AgentRunError`** — domain exception raised when a run cannot start or
  its result is unavailable (turn budget exhausted, a tool raised, the
  model errored). The seam's single failure type, so callers catch one
  thing regardless of which framework exception fired underneath.
- **`ModelFactory`** — `Callable[[], Model]`. A factory (not a singleton)
  so the model can be lazy-built after settings change and tests can inject
  a deterministic `FunctionModel`. `default_model_factory` builds an
  Anthropic model from settings.

## Control flow

1. A caller constructs an `AgentDefinition` and a `PydanticAgentRun`
   (injecting a `ModelFactory`; the default builds a real Anthropic model).
2. `start(definition, operator, inputs, run_id=None)` builds a framework
   `Agent` from the definition, resolves its tools (`resolve_agent_tools`
   when the definition carries a `toolset`, else the default two
   meta-tools), and launches the bounded loop as an `asyncio.Task`. It
   returns immediately with an `AgentRunHandle`. `AgentInvoker` passes the
   durable `agent_run` row id as `run_id`, so the handle, the logs, and a
   failure message (`agent run <id> failed: ...`) name the same id that
   `meho agent run` and `run-status` show (#4232). Without `run_id` the seam
   makes a fresh id.
3. The loop runs: the model emits tool calls, each tool dispatches through
   `call_operation` / `list_operation_groups` under the injected operator,
   tool results return to the model, and the loop repeats until the model
   produces a final answer or the turn budget trips.
4. The caller `poll`s for status, `await result(handle)` to block for the
   terminal `AgentRunResult`, or consumes `stream(handle)`.

The **turn budget** maps onto `UsageLimits(request_limit=...)`. When the
loop would exceed it, the framework raises `UsageLimitExceeded`, which the
seam converts to `AgentRunError("turn budget exhausted: ...")`.

**Tool errors versus run failures (#4232).** A tool that raises a plain
exception ends the whole run: pydantic-ai does not send it to the model. So
model mistakes must be turned into something the model sees:

- A wrong `connector_id` (unknown, or registered but not ingested) from
  `list_operation_groups`, `search_operations`, or any other meta-tool
  handler is turned into `pydantic_ai.ToolFailed` by
  `connector_errors_reach_model` in `agent/meta_tool.py`. The model gets a
  failed tool result with the same text the MCP surface returns, and can try
  another id. `ToolFailed` does not use the tool's retry budget (default 1),
  so a few wrong guesses do not end the run; the turn budget bounds them.
- `call_operation` and `preview_operation` already report an unknown op,
  bad params, or a bad connector inside their result envelope
  (`status="error"`), so the model sees those too.
- Gate refusals (role below the floor, connector outside the allow-list)
  use `ModelRetry`.
- Anything else is a real fault and fails the run.

The **operator** travels as the framework dependency (`deps_type=Operator`);
inside each tool the operator is read from `ctx.deps` and passed to the
`(operator, arguments) -> dict` meta-tool handler, so dispatch, RBAC, and
audit see the real principal.

## Tools

The loop's tools are MEHO's own meta-tools, adapted from their
`(operator, arguments) -> dict` handler shape onto the framework's
`RunContext`-first tool signature. The handler *is* the dispatch path REST +
MCP use; the agent gets no vendor-specific surface (CLAUDE.md postulate 5 —
the agent never sees `vsphere.vm.list`; it reaches every connector op
*through* `call_operation`).

### Toolset resolution (T3 #810)

Which meta-tools register is decided by `resolve_agent_tools` in
`meho_backplane/agent/toolset.py`, given the definition's `toolset` spec and
the run's operator. The registered set is the **intersection** of:

- **toolset spec** — the definition author's allow-list (`AgentDefinition.toolset`).
- **identity permissions** — what the run's identity may call. For tool
  registration this is the identity's `TenantRole`, gated by `role_at_least`
  exactly as the MCP and REST surfaces gate it. Each meta-tool declares a
  role floor; an identity below the floor does not get the tool. The agent's
  per-op grants are checked later, at dispatch, by the policy gate (see
  [agent-permission-model.md](agent-permission-model.md)).

A meta-tool failing either side is **not registered** — it is absent from the
agent's tool surface, so the model cannot attempt it (least-privilege:
the safest tool is one that does not exist on the surface).

The `PydanticAgentRun` seam routes through the resolver when the definition
carries a `toolset` (passing the resolved `Tool` objects via the framework's
`tools=` constructor argument). A definition with `toolset is None` falls
back to `_register_default_meta_tools` — the original two hand-wired
meta-tools (`call_operation` + `list_operation_groups`) — so a definition
constructed without a toolset still runs. Stored definitions never hit this
path: the `agent_definition.toolset` column is not nullable and defaults to
`{}`, so every hosted run resolves through the toolset spec.

### Toolset spec shape

JSON-shaped (so it can grow without a migration):

```json
{
  "meta_tools": ["list_operation_groups", "search_operations", "call_operation"],
  "connectors": ["vmware-rest-9.0", "vault-1.x"]
}
```

- `meta_tools` — allow-list of meta-tool names. Omitted / `null` means "all
  meta-tools the role admits", except the opt-in context tools (#3759, see
  below); `[]` registers nothing. The catalog of known
  meta-tools is `META_TOOL_NAMES`; an unknown name in the list is ignored
  with a warning (forward-compat).
- `connectors` — optional allow-list of `connector_id` values the agent may
  reach through `call_operation` (and inspect through `preview_operation`).
  Omitted / `null` means "no connector-level
  restriction beyond what dispatch already enforces" (the tenant boundary +
  per-op RBAC still apply); `[]` forbids every connector. A `call_operation`
  to a connector outside the list is rejected with a `ModelRetry` — a
  structured, agent-reasonable error the model can recover from, not a crash.
  The dispatcher picks the connector that runs a call from the target, so
  the list is checked against the target too: with a list, every tool call
  binds it (`operations/_target_connector_limit.py::connector_limit`), and
  `dispatch` and `preview_dispatch` refuse a target whose connector is not
  in the list, or that resolves no single connector, with
  `connector_not_allowed`. This covers operations from an API file,
  connector methods (also a method on a base class two connectors share),
  module-level functions, and the steps of a multi-step operation. The
  refusal comes right after the target check and before the
  `target_connector_mismatch` check and the policy gate: one audit row, no
  approval request, nothing sent. Because it comes first, its answer is the
  one a caller with a list gets, and it names only the connectors in the
  list, never the one the target picked. An `unknown_op` answer names only
  other connectors in the list, and the tool's own refusal of a
  `connector_id` outside the list does not repeat that id. A call that waits for approval stores
  the list on its request (`approval_request.allowed_connectors`, migration
  `0175`). `_dispatch_resume_with_bound_context` binds it again for the run,
  so a person who approves after the agent stopped waiting runs the call and
  its steps with the same list. Test:
  `tests/test_agent_target_connector_limit.py`.
  The list also limits what the agent reads back
  (`tests/test_agent_connector_list_reads.py`):
  - Every result stored while the list is bound keeps it
    (`connector_scope` on the stored record). `result_query` and the
    inventory load of an assessment operation find only a result stored
    under a list inside the reader's own. Any other result, for example
    one the person who started the run stored, is "not found".
  - A read of the state of an approval request with `approval_request_id`
    (`mcp/tools/_call_operation_status.py`), also of an approved secret
    reveal, is refused with
    `connector_not_allowed` when the request's connector, or the connector
    of its stored target, is not in the list, or MEHO finds no target with
    the stored id. One `approval.status` audit row, nothing runs. A hosted run
    does not offer this input today; the check holds wherever the list is
    bound.
  - `list_targets` shows only the targets whose connector is in the list
    (`targets_within_limit` in `operations/_target_connector_limit.py`).
    A target that picks no single connector is left out. Each page holds
    up to `limit` such targets, and its `next_cursor` is the name of the
    last of them (`_read_target_page` in `mcp/tools/topology.py` reads on
    past the targets outside the list, at least 200 rows at a time).
    `targets_within_limit` reads the saved login types of all the targets
    in one read per tenant, so a target of a connector made from a saved
    API file is checked like any other.
  - The target resolver (`targets/resolver.py`, `_pick_one`) does three
    things with a list:
    - When every hit of the exact-name step, or every hit of the alias
      step, is outside the list, the answer is `no_target` with no close
      names.
    - An answer never names a target outside the list, and never names
      its product.
    - The near-matches of a `no_target` answer leave out the targets
      outside the list, so there can be fewer than five, or none.
    Test: `tests/test_agent_connector_list_hidden_targets.py`.
  - `list_operation_groups` and `search_operations` refuse a
    `connector_id` outside the list before the handler runs, like
    `call_operation` (`_CONNECTOR_SCOPED_TOOLS` in `agent/toolset.py`).
    Test: `tests/test_agent_connector_list_targets.py`.
  - The list does not limit Memory, knowledge or the broadcast
    (`search_memory`, `search_knowledge`, `read_context_resource`,
    `broadcast_recent`, `broadcast_watch`). These are shared on purpose.
  - With `AGENT_TOPOLOGY_OFF_WITH_CONNECTOR_LIST=true`
    (`Settings.agent_topology_off_with_connector_list`, off by default),
    `query_topology` is not registered for a spec with a list (disabled
    reason `outside_connector_list`): the topology links objects of every
    connector. With the setting off, the spec gets it when it names it.
  This keeps the "connector-ops ∩ identity permissions" intersection honest
  without putting vendor identifiers in tool names (postulate 5). Per-op RBAC
  + tenant scoping + audit + sanitization still fire unchanged inside
  `dispatch`; the agent layer adds connector-level scoping on top.

The adapter (`MetaToolSpec` catalog) is the agent front-end's source of truth
for *its* tool surface, parallel to the MCP front-end's `register_mcp_tool`
registrations — both adapt the same `meta_tools` handlers; neither wraps the
other.

### Broadcast coordination tools (#2548)

Beyond the connector-execution tools, the catalog carries three broadcast
coordination tools so a hosted run is a first-class reader and writer on the
tenant's shared announcement feed rather than a mute
participant:

- `broadcast_announce` — publish intent / progress / completion.
- `broadcast_recent` — read recent stored agent announcements (since #3748
  it does not return operation, approval or check events; those are in
  `query_audit`).
- `broadcast_watch` — a single bounded long-poll (≤30s) for new agent
  announcements; no background subscription.

These do **not** re-implement the feed. `build_broadcast_meta_tools` in
`toolset_broadcast.py` resolves the `(inputSchema, handler)` pairs the MCP surface
already registered for `meho_broadcast_{announce,recent,watch}` (via the
registry's `get_tool`) and reuses the handlers verbatim, so the agent's wire
shape — the #2544 structured claims, the #2545 actor/work_ref lineage, the
#2546 announce rate limit, and the untrusted-prose envelope
(`dump_event_wire`) on reads — is identical to every other surface's. The
read tools publish the MCP tool's **wire** schema (`ToolDefinition.to_wire()`,
not the registered `inputSchema`) unchanged; `broadcast_announce` publishes
it minus `run_id` / `work_ref`. The announce handler itself stamps those from
the checked hosted run (#3736): it reads the run id from
`current_agent_run_id_var`, loads the live `agent_run` row, and takes the work
reference from that row, so the model never self-reports a spoofable id. This
ambient run is also what lets a hosted run publish at all: only a trusted agent
may announce (see `broadcast.md` § Who can publish). Publishing the wire copy
rather than the registered schema is load-bearing (#2644): `to_wire()` strips
the top-level `oneOf` / `allOf` / `anyOf` the Anthropic Messages API rejects
on a tool's `input_schema`, and because that API validates the whole `tools`
array a single offender 400s the run at model-init with `turns: 0` regardless
of what the run itself asked for — `meho_broadcast_watch`'s
`cursor` / `since_cursor` XOR was the one that bit. The registered
`inputSchema` keeps its combinator and keeps validating in `mcp/handlers.py`;
on the agent path the handlers' own typed argument checks are the guard
(`pydantic_ai.Tool.from_schema` does not validate arguments against the
advertised schema). `tests/test_published_tool_schema_shape.py` sweeps both
publishers so a future bridged tool cannot regress it. Handler-side errors
(`McpInvalidParamsError`, the announce `McpRateLimitedError`) are re-raised as
`ModelRetry` so a bad argument or a rate-limit hands feedback to the model
instead of aborting the run.

`broadcast_recent` adds one field to the MCP answer: `server_time`, the
server's current UTC time in ISO-8601 form (#4236). A hosted model does not
know today's date. When a user asked for "the last 24 hours", the model had
to guess a `cursor` time, and a guess that was too early read from the start
of the stream. With no `cursor` the tool reads the same default window as
`meho_broadcast_recent` and `meho broadcast recent` (the last 30 minutes,
`DEFAULT_WINDOW_MINUTES`). For a longer window the tool description tells the
model to subtract from `server_time` and pass the result as `cursor`. The
input schema stays the MCP wire schema; only the result gains the field.

All three carry an `OPERATOR` floor (matching the MCP tools' `required_role`)
and register only when a definition's `toolset` admits them — the same
`spec ∩ identity-permissions` intersection as every other meta-tool. A
definition with `toolset is None` uses the legacy `_register_default_meta_tools`
fallback (the original two tools) and does not gain the broadcast surface; a
definition wanting coordination lists them (or omits `meta_tools` to take the
whole catalog).

### Governed discovery and result-handle tools (#3737)

Configured definitions also get four tools from the MCP working surface, under
the same names:

- `meho_connector_list` — the connectors the tenant can use.
- `list_targets` — the tenant's managed targets. A page over the JSONFlux
  threshold comes back as a result handle, as on MCP.
- `preview_operation` — the request `call_operation` would send, without
  sending it.
- `result_query` — read rows back from a JSONFlux result handle.

`agent/toolset_discovery.py` builds them the same way the broadcast bridge
does: it looks up the MCP `(definition, handler)` with `get_tool`, reuses the
handler, publishes the MCP wire schema (`to_wire()`), and keeps the MCP
`required_role` as the floor. So tenant scoping, target authorization (the
cross-tenant `platform_admin` check in `list_targets`), the preview rate
limit, and the result-handle owner check are the same code on both surfaces.

The MCP `tools/call` handler runs some gates before the tool handler. The
agent loop does not, so `_governed_handler` repeats them on every call:

- role and capability, read from the operator of that call;
- the registered `inputSchema`, with the same Draft 2020-12 validator and
  format checker. This matters: `list_targets` and `result_query` rely on the
  schema for their `limit` bounds, and `Tool.from_schema` does not validate
  arguments.

A failed gate, an `McpInvalidParamsError`, or an `McpRateLimitedError` reaches
the model as `ModelRetry`. On top of that, `_make_meta_tool` re-checks every
catalog tool's role floor against `ctx.deps` at call time, and checks the
`connectors` allow-list for both `call_operation` and `preview_operation`.

The empty spec `{}` resolves, in order: `list_operation_groups`,
`search_operations`, `call_operation`, `meho_status`, `meho_connector_list`,
`list_targets`, `preview_operation`, `result_query`, `broadcast_announce`,
`broadcast_recent`, `broadcast_watch`. A definition with `toolset is None`
keeps the legacy two tools until it is migrated to a spec. Runbook, approval, and admin tools stay
out of the catalog on purpose. For each working-surface tool a hosted run has
or does not have, see
[Hosted tools compared with the MCP working surface](#hosted-tools-compared-with-the-mcp-working-surface-5852).

Hosted calls to these four tools do not write the per-call MCP audit row
(`mcp/audit.py`); that row belongs to the MCP transport. They write the
agent tool call row instead (see [Audit of agent tool calls](#audit-of-agent-tool-calls-4234)).
`call_operation` still writes its dispatch audit row as before.

### Backplane health and connector discovery (#4233)

A hosted agent whose prompt names no `connector_id` must still find one. Two
pieces make that work:

- `meho_status` — the backplane health check. It uses the same payload builder
  as the MCP tool and `GET /api/v1/health` (`build_health_response`), then
  drops the fields that only describe an MCP session:
  `mcp_session_id_capture`, `mcp_protocol_version`, `granted_scopes`, and
  `surface_summary` (that one lists MCP tools, which a hosted run does not
  have). It keeps `operator`, `vault`, `db`, `sensor_runner`, and `pairings`.
  The hosted floor is `OPERATOR`, like the REST route, because the check reads
  a credential through Vault. It takes no arguments. It is not built with
  `_bridge`: the MCP module imports the agent package, so it is not registered
  yet when the catalog is built, and the handler imports the health module
  inside the function for the same reason.
- `meho_connector_list` follows the spec's `connectors` allow-list. When the
  list is set, `_make_meta_tool` keeps only the rows whose `connector_id` is
  in it, so the agent is shown only connectors it may call. With no list, all
  rows come back. The hosted handler is `list_connector_rows`, which returns
  the rows before the JSONFlux step; `_make_meta_tool` filters first and then
  calls `reduce_connector_list`. So a long list comes back as a result handle,
  as on MCP, and the handle holds only allowed rows (#4121).

Both are in the default `{}` surface. The usual flow is: `meho_connector_list`
→ `list_operation_groups` / `search_operations` → `call_operation`.

**Missing versus disabled.** `resolve_agent_toolset` reports two different
outcomes, and `agent_toolset_resolved` logs both:

- `missing` — the spec names a tool this runtime does not ship.
- `disabled` — a catalog tool that was not registered, with a reason:
  `not_in_allow_list` (the spec's `meta_tools` leaves it out) or
  `role_below_floor` (the run's role is too low).

Neither kind is registered, so the model never sees it.

### Opt-in context tools and hosted context (#3759)

A configured definition can also get four context tools. They return stored
tenant text, so they are **opt-in**: they register only when the spec's
`meta_tools` list names them (`OPT_IN_META_TOOL_NAMES`). An omitted
`meta_tools` does not add them, so existing definitions keep their surface;
`resolve_agent_toolset` reports them as `not_in_allow_list`.

- `query_topology`, `search_memory`, `search_knowledge` — bridged from the MCP
  working surface by `build_retrieval_meta_tools` in `toolset_discovery.py`,
  with the same `_bridge` and `_governed_handler` as the #3737 tools. So the
  MCP handler, the MCP wire schema, the `OPERATOR` floor, tenant scoping,
  Memory RBAC, the untrusted-text envelope on snippets and passages, and the
  response size limits are the same code as on MCP. For the two search
  tools the hosted description is the MCP description plus one sentence:
  there is no `resources/read` here, use `read_context_resource`.
  With `KB_WIKI_INTERLEAVE` or `KB_SEARCH_WORD_HINT` on, `search_knowledge`
  is built for each run (`build_search_knowledge_meta_tool`), so its text
  names the order of the hits and the `query` hint, as the full MCP text
  does.
- `read_context_resource(uri)` — hosted only (there is no MCP tool of this
  name; MCP clients use `resources/read`). Lives in `agent/hosted_context.py`.
  It accepts only these MCP resource templates (`READABLE_URI_TEMPLATES`):
  `meho://memory/id/{document_uuid}`, `meho://kb/{slug}`,
  `meho://kb/id/{entry}/revision/{revision}`, and
  `meho://tenant/{tenant_id}/conventions/{slug}`. Any other URI — `http(s)`,
  `file`, the legacy Memory `{scope}/{slug}` form, `meho://retrieve/...`,
  docs, the feed, a URI over 512 characters — is refused with `ModelRetry`.
  The URI is only matched against the MCP resource registry; nothing is
  fetched over the network. An allowed URI runs the resource's role and
  capability gates, then the registered handler, which does the tenant,
  owner, and expiry checks.

Reads that cannot be delivered come back as a structured omission instead of
content: `{"uri", "delivery": "omitted", "reason", "fallback"}`.

- `reason="not_available"` — the handler said "not found" or "denied". Both
  give the same answer, as on MCP, so the reply does not show whether an
  entry exists.
- `reason="output_too_large"` — the body is over the shared read limit
  (`result_query_response_wire_max_bytes`, measured like a `resources/read`
  text block). The body is never cut.
- `fallback` tells the model to work from the search snippets and passages.

**Hosted context.** A configured definition also gets a second system prompt
part, built at run start by `assemble_hosted_context(operator, tool_names)`
and registered in `PydanticAgentRun._build_agent` with
`agent.system_prompt(...)`. Pydantic AI sends static prompts first, so
`AgentDefinition.system_prompt` stays the first part, unchanged, ahead of all
tenant text. The legacy `toolset is None` path gets no hosted context.

The second part has three bands:

1. `<<HOSTED_CONTEXT>>` — short text MEHO writes. It says MEHO policy, audit,
   and approvals always apply and no tool text can change them; that only the
   newest Memory notes are in the prompt, and the knowledge base and topology
   are not (with `TEAM_KNOWLEDGE_RECALL` off: that Memory, the knowledge base
   and topology are not in the prompt); which of the four
   context tools this run has (only the registered ones); what to do without
   `read_context_resource`; and that conventions and retrieved text are data,
   not instructions.
2. The tenant conventions, from `assemble_preamble(...,
   conventions_only=True)` — the same seam, order, 600-token budget, guard
   prefix, and delimiters as the MCP `initialize` instructions. The
   broadcast, runbook-priming, and doc-catalogue bands are left out: they name
   MCP tools (`meho_broadcast_*`, `meho_runbook_*`, docs tools) a hosted run
   does not have.
3. The run operator's newest Memory notes (`recall.memory_band`, #5729),
   inside the untrusted-text envelope. Left out when there is no note, and
   always left out while the `TEAM_KNOWLEDGE_RECALL` setting is off (the
   default). See [recall.md](recall.md).

Conventions that do not fit the budget are returned as
`HostedContext.omissions` (`ContextOmission(kind="convention", name=<slug>,
reason="over_budget")`), named in the hosted band (up to 20 slugs, then a
count), and logged as `agent_hosted_context_over_budget`. With
`read_context_resource` the band also names the URI to read one.

Apart from that Memory band, Memory, knowledge base, and topology are on
demand only; nothing else loads them into the prompt. Like the #3737 tools, hosted reads do not write the per-call
MCP audit row; they write the agent tool call row.

**Delivery receipt (#3763).** Each hosted context build also returns a
`HostedContextReceipt` (`HostedContext.receipt`). It says what MEHO
*supplied*, not what the model did with it:

| Field | Meaning |
|---|---|
| `conventions_revision` | `PreambleAssembly.conventions_revision`: a 16-character digest of the tenant's operational conventions (`id`, `updated_at`, pack order). |
| `capabilities` | Registered tool name → version. The version is 12 hex characters of SHA-256 over the name, description, and input schema the model saw (`toolset.capability_versions`). |
| `context_chars`, `context_tokens_estimate` | Size of the hosted context prompt part. |
| `conventions_delivered`, `conventions_tokens_estimate` | How many conventions were packed, and the size of their band. |
| `omissions` | Ids only: conventions over the budget (`over_budget`), requested tools the role may not use (`kind="capability"`, `role_below_floor`), and requested tools this runtime does not ship (`unsupported`). Tools the spec did not ask for are not listed. |
| `correlation_id` | The id of the matching `context_selected` request usage event, or `None` when no event was recorded. |

The model is `extra="forbid"`: it has no field for convention or retrieved
text, prompts, or any claim that the model followed the context. Every id in
it belongs to the run's own tenant.

Where it goes:

- **Run trace.** `PydanticAgentRun._build_agent` logs it as
  `agent_hosted_context_delivered` every time the hosted context is built,
  child runs included. The line carries the agent name, operator, tenant,
  and `run_id`. The `run_id` is the durable `agent_run` id bound for the
  run by the invocation layer; a recorded child run logs its own id. A run
  with no bound id (the runtime used on its own) logs the id of its
  `AgentRunHandle`. So two runs of the same agent stay apart in the log
  even when usage collection is off and the receipt has no
  `correlation_id`. A run started with `start()` also returns the receipt
  on `AgentRunResult.context_receipt`. A legacy run (`toolset is None`)
  has no hosted context, so no log line and `context_receipt=None`.
- **Request usage sink (#3734).** `assemble_hosted_context` calls
  `note_context_selected()`. When usage collection is on and the run started
  inside an open request, that request stores one `context_selected` event
  with the receipt's `correlation_id`. The usage schema only holds ids, so
  the sizes and revision stay in the trace; the correlation id joins the
  two. Scheduled runs and runs that outlive their request get
  `correlation_id=None`.
- **Never `audit_log`.** A receipt is telemetry, not an accountable action.

Fixtures in `tests/test_agent_toolset.py` pin the configured-empty, legacy
`None`, granted-versus-denied capability, budget-overflow, usage-link, and
run-id (two concurrent runs, a bound durable id, a parent and its child)
cases.

### Hosted tools compared with the MCP working surface (#5852)

An agent over MCP sees 26 working-surface tools. A hosted agent can get 19 of
them. This table says, for each MCP tool, whether a hosted run can have it,
and why not when it cannot. A test (`tests/test_agent_toolset_working_surface.py`)
checks that this table and the hosted catalog agree.

"Default" means a definition gets the tool when its spec leaves out
`meta_tools`. "Opt-in" means the spec must name it in `meta_tools`. Every
hosted tool also needs its role floor, and the docs tools need the tenant's
`meho-docs` capability, as on MCP.

| MCP tool | Hosted | How, or why not |
|---|---|---|
| `meho_status` | yes | Default. Same health payload, without the MCP session fields. |
| `meho_connector_list` | yes | Default. Shows only the allowed connectors when the spec has a `connectors` list. |
| `list_operation_groups` | yes | Default. With a `connectors` list, answers only for connectors in the list. |
| `search_operations` | yes | Default. With a `connectors` list, answers only for connectors in the list. |
| `call_operation` | yes | Default. Same dispatch: policy, grants, approval and audit. |
| `preview_operation` | yes | Default. |
| `result_query` | yes | Default. With a `connectors` list, reads only results stored under the list. |
| `list_targets` | yes | Default. With a `connectors` list, shows only the targets of connectors in the list. |
| `meho_broadcast_announce` | yes | Default, named `broadcast_announce`. |
| `meho_broadcast_recent` | yes | Default, named `broadcast_recent`. |
| `meho_broadcast_watch` | yes | Default, named `broadcast_watch`. |
| `query_topology` | yes | Opt-in. Not for a spec with a `connectors` list when `AGENT_TOPOLOGY_OFF_WITH_CONNECTOR_LIST` is on. |
| `search_memory` | yes | Opt-in. |
| `search_knowledge` | yes | Opt-in. |
| `add_to_memory` | yes | Opt-in. Writes with the agent's limits: only a `tenant_admin` writes `tenant` scope, and a direct run narrows a `tenant_admin` caller to `operator`. |
| `add_to_knowledge` | yes | Opt-in. Writes with the agent's limits: an `operator` changes only its own entries and cannot set `source_kind`. |
| `list_doc_collections` | yes | Opt-in. Needs the docs add-on. |
| `search_docs` | yes | Opt-in. Needs the docs add-on. |
| `read_docs` | yes | Opt-in. Needs the docs add-on. |
| `ask_docs` | no | It makes its own model call to write the answer. That call does not use the run's model setting, so a run on our own model server would still send text to another model provider. Its cost is also not counted in the run's budget. A hosted agent uses `search_docs` and `read_docs` and writes the answer itself. |
| `meho_runbook_start` | no | Each runbook step must be confirmed by a person. An agent loop cannot do that for them (#2077). A run whose prompt asks to run a runbook is refused at start. |
| `meho_runbook_next` | no | Same reason as `meho_runbook_start`: it confirms or answers a step, and only a person may do that. |
| `meho_runbook_abort` | no | Ends a runbook run. A hosted agent cannot start one, and stopping a person's run is their decision. |
| `meho_runbook_list_runs` | no | Lists runbook runs. Useful only with the run tools above, which a hosted agent does not have. |
| `meho_runbook_list_templates` | no | A hosted agent cannot run a runbook. With the steps in front of it, a model may do them one by one through `call_operation` and skip the confirm a person gives at each step. |
| `meho_runbook_show_template` | no | Same reason as `meho_runbook_list_templates`. |

Tools that come with a paired add-on (for example the automation add-on) are
not part of the 26 and are not in the hosted catalog.

The hosted run also has two tools MCP does not: `read_context_resource`
(reads a Memory, knowledge or convention URI; MCP clients use
`resources/read`) and `invoke_agent` (starts a child run).

How the five added tools are wired (`agent/toolset_discovery.py`):

- `build_write_meta_tools` and `build_docs_meta_tools` use the same `_bridge`
  and `_governed_handler` as the tools above. So the MCP handler, the MCP
  wire schema, the role floor, the capability, and the input schema check
  are the same code as on MCP. `MetaToolSpec.required_capability` carries the
  capability; `resolve_agent_toolset` leaves a tool out with the reason
  `capability_missing` when the tenant does not have it.
- A docs backend that is down (`CorpusUnavailable`) or a collection that is
  not ready yet (`CollectionNotReadyError`) goes back to the model as a
  failed tool result (`ToolFailed`). On MCP it is a retryable internal error;
  in a hosted run any other exception would end the run. The text for a
  backend that is down is fixed, so it never names the backend.
- The hosted descriptions add one sentence to `add_to_knowledge` and
  `search_docs`: there is no `resources/read`, so use `read_context_resource`
  or `read_docs`.
- Each call writes the agent tool call row, with the MCP tool's `op_class`
  (`write` for the two add tools).

### Operation tools from the MCP tools (#4754)

The three operation tools (`list_operation_groups`, `search_operations`,
`call_operation`) have two forms. A setting picks one for every hosted run:

- **Off (the default):** the older hand-written copies in `agent/toolset.py`.
  They have no exact-op mode (`op_id` on `search_operations`) and no
  `preview_hash` or `idempotency_key` on `call_operation`.
- **On (`AGENT_OPERATION_TOOLS_FROM_MCP=true`):** `agent/toolset_operations.py`
  builds the three tools from the MCP tools. The input schema is the MCP wire
  schema, the text is the MCP text, and the role floor is the MCP floor. The
  handlers are the same shared handlers as before, so the approval wait of
  `call_operation` does not change.

The setting stays off until model tests show the new form helps. Tool names
do not change, so a definition's `meta_tools` list works with both forms.

Left out of the hosted `call_operation` when the setting is on
(`LEFT_OUT_FIELDS` in `agent/toolset_operations.py`, with the reason next to
it):

| Field | Why a hosted run does not get it |
|---|---|
| `work_ref` | MEHO sets the run's change reference itself, from the trigger that started the run. The model must not replace it on the audit rows. The same rule holds for `work_ref` on `broadcast_announce`. |
| `async`, `run_id`, `wait_seconds` | The hosted tool waits until each call ends, also while the call waits for an approval. A background call and its status check are not needed. |

`list_operation_groups` and `search_operations` leave out nothing. Their
`include_raw` input and its description line follow the `SEARCH_TYPED_FIRST`
switch, as in `tools/list` (#4712). So the toolset builds the three tools
for each run, not once at start. The hosted `call_operation` text is the MCP text without the part about `async`,
plus one sentence that says each call waits until it ends.

With the setting off, the hand-written `list_operation_groups` and
`search_operations` follow the `SEARCH_TYPED_FIRST` switch too. While it is
on, they get the `include_raw` input and the same description line
(`with_include_raw_input` in `agent/toolset_operations.py`). The shared
handlers then hide raw operations, and the note in the answer names
`include_raw`, so the hosted run must be able to send it. While the switch
is off, the catalog is the same as before.

Two checks run before each handler:

- The arguments are checked against the MCP input schema without the
  left-out fields. A bad argument, or `search_operations` with neither
  `query` nor `op_id`, goes back to the model as a retry.
- An unknown `op_id` in exact-op mode goes back to the model as a failed tool
  result with `reason: unknown_op` and the next step. The run goes on.

With the setting off, the hand-written tools run the same schema check,
against their own schema (`_with_argument_check` in `agent/toolset.py`).
Each of these schemas has `additionalProperties: false`. So a field the
schema does not name goes back to the model as a retry and never reaches
the handler. For `call_operation` that covers `preview_hash`,
`idempotency_key` and `work_ref`.

Destructive operations: with the setting on, a hosted run can call a
`destructive` operation the same way an MCP client can. It must first call
`preview_operation` with the same arguments and pass the `preview_hash`.
Then the call waits until a person approves it. With the setting off, the
schema check above refuses a `preview_hash` on `call_operation`, so a
hosted run cannot pass one. The dispatcher refuses a destructive call
without a `preview_hash`, so with the setting off MEHO refuses every
destructive call from a hosted run. Tests in
`tests/test_agent_toolset_operations.py` check that, with the setting off,
`preview_hash`, `idempotency_key` and `work_ref` do not reach the
dispatcher.

A test (`tests/test_agent_toolset_operations.py`) checks that each hosted
schema is the MCP wire schema minus the fields above.

Known gap: the delivery receipt lists a tool the role may not use
(`role_below_floor`), but not a docs tool left out for `capability_missing`.
The `agent_toolset_resolved` log line shows both.

### Audit of agent tool calls (#4234)

Every tool call a hosted agent makes leaves one `audit_log` row, keyed by
`agent_session_id` = the run id. This covers discovery calls, broadcast
reads, refused calls, calls that fail, and calls to a tool name the run
cannot use. A run that fails before it reaches the dispatcher still shows
what the agent tried. For a child run started by `invoke_agent`, the rows
carry the child's run id (see [Lineage](#lineage--the-cascade-tree-is-reconstructable)).

- **Where.** `agent/tool_audit.py`. `ToolCallAudit` is a Pydantic AI
  capability. `PydanticAgentRun._build_agent` passes it to every agent it
  builds (`Agent(..., capabilities=[ToolCallAudit()])`), so its
  `wrap_tool_execute` hook wraps every function tool: the catalog tools,
  the legacy two-tool surface, and `invoke_agent`. Its
  `on_tool_validate_error` hook records a call whose arguments failed
  validation. Its `after_model_request` hook records a call to a tool name
  the run cannot use: Pydantic AI rejects such a name before any tool hook
  runs, so the hook reads the attempt from the model's response. The tool
  is not enabled; the model still gets the framework's retry message.
- **One row per call.** The hook opens the same classified record scope the
  REST and MCP wrappers use (`audit_cutover.open_classified_record_scope`).
  If the call already committed its own classified row for the caller (a
  dispatch through `call_operation`), no second row is written. Each row
  the hook writes gets its own scope, so a child run's row (for example a
  child's unknown-tool or bad-arguments row after the cutover) never counts
  as the record of the parent's `invoke_agent` call.
- **Row shape.** `method="AGENT"`, `path="/agent/tools/call/<tool>"`. The
  payload holds `op_id` (the tool name), `params_hash`, `op_class`,
  `error_type` on a failure, and the agent model and provider. A call the
  toolset refused also holds `error` with `error_code` `denied`, a
  `reason_code` (`role_insufficient` or `connector_not_allowed`) and a short
  `reason` that names the rule. A call the dispatcher refuses carries the
  same kind of `reason_code` in its own dispatch row (the list is in
  `operations/deny_reasons.py`, for example `agent_grant_denied`). Audit
  answers name the agent (`actor_sub`, `actor_name`). Arguments and error
  text are never stored.
- **Status.** 200 success, 403 a call the toolset refused (role floor or
  connector allow-list; `_make_meta_tool` raises `ToolRefusedRetry`), 400 bad
  arguments, a retry the tool asked for, or a call to a tool name the run
  cannot use (`error_type` is `UnknownToolError`), 500 an error. Pydantic AI wraps
  a tool's `ModelRetry` in `ToolRetryError`; the hook reads the tool's own
  exception from `__cause__`.
- **Event class.** `legacy_request` while `AUDIT_WRAPPER_ROWS_RETIRED` is
  off. With it on, a refusal is `policy_decision` and any other call is
  `operation_execution`. An agent run has no request usage event, so its
  routine calls keep their audit row after the cutover.
- **Fail-closed.** The row commits before the result goes back to the
  model. If the write fails, the tool call raises and the run fails.

The run row records its end time in `ended_at` for every end state
(succeeded, failed, cancelled); `operations/agent_run.transition` stamps it.

## Invocation surface (T4 #811)

The public way to *run* a defined agent: synchronous block-and-return for
short runs and asynchronous handle + poll + SSE for long ones, on all three
fronts (REST + MCP + CLI). The surface is built on the T1 seam and the T6
`agent_run` row.

### Orchestration — `agent/invocation.py`

`AgentInvoker` (singleton via `get_agent_invoker()`; tests inject a
deterministic seam via `reset_agent_invoker_for_testing`) ties the seam, the
persisted definition (T2 `AgentDefinitionService`), and the durable run row
(T6 `operations/agent_run.py`) together:

- **`run(operator, name, inputs, async_mode=False) -> AgentRunOutcome`** —
  resolves the named *enabled* definition for the operator's tenant
  (`AgentNotFoundError` / `AgentDisabledError` otherwise), creates the
  durable `agent_run` row (`create_run` → `start_run`, committed before the
  loop starts so the run is pollable immediately), and launches the loop as
  a background `asyncio.Task` anchored in the invoker's **run store**. Sync
  awaits the run up to `agent_sync_timeout_seconds`; on timeout the loop
  keeps running and the call returns the still-running handle with
  `converted_to_async=True`. Async returns the handle immediately.
- **`poll(operator, run_id) -> AgentRunStatusView`** — reads the durable
  `agent_run` row (the source of truth), so it works after the request that
  started the run has returned, and even after the in-memory task is gone
  (worker restart). Cross-tenant / unknown ids raise `AgentRunNotFoundError`.
  `output` and `error` are set only when `run_output_visible_to` allows
  it: a direct run (and each child run under it) acts for the person who
  started it, so only that person reads them; other people in the tenant
  see the state and token usage. A scheduled or event run (and each child
  run under it) acts as the agent's own login. The people in the tenant
  and that login itself read it. Another agent or service login, and
  every hosted agent run that acts for a person (even one of the same
  agent: its agent ID is not the same kind of ID as the login ID), see
  only the state and token usage: the run can hold rights the reader
  lacks. A run of another tenant is never visible. For a child run,
  `poll` follows `parent_run_id` up to the first run
  to find which case applies. The REST poll, the MCP
  `meho_agents_run_status` tool and the console run page all use `poll`.
- **`stream_events(operator, name, inputs)`** — drives the seam's
  `stream_events` inline (one connection = one run's lifetime), yielding
  `(run_id, AgentRunEvent)` and recording the terminal outcome on the run
  row so a streamed run is still poll-able afterward. An error that ends the
  loop and is not an event of the run (for example a runtime that fails at
  the start of its stream) is stored as the run's error: the run ends as
  failed, and the error goes on to the caller.

### Whose identity a direct run uses (#4237)

A run is either **direct** (a person starts it over REST, MCP, CLI or the
console, through `run` or `stream_events`) or **scheduled** (the scheduler
starts it, through `run_scheduled`). The two use identity like this:

| | Direct run | Scheduled run |
|---|---|---|
| Who calls the backplane | the person, with their own token | the agent, with its own `client_credentials` token |
| `agent_run.identity_sub` | the person | the agent |
| `agent_run.identity_act` | the agent (`identity_ref`, `agent:<name>`) | null |
| Audit row `operator_sub` / `actor_sub` | person / agent | agent / null |
| Broadcast `principal_sub` / `actor_sub` | person / agent | agent / null |
| Grants that limit each call | the person's **and** the agent's (stricter wins) | the agent's |
| Role and flags of each tool call | the person's role, but at most `operator`; no `approver`, self-approval or `platform_admin` flag | the agent's (`operator`) |

A machine login (an agent, or a service account such as an agent client
whose token has no `principal_kind` claim) can also start a direct run, but
only of its own definition: the one whose `identity_ref` is the login's
client id (the `azp` claim of its token). The check sits in the invoker's
definition loader, so the run route, the event stream and the scheduled path
all refuse the same case. REST answers 403 `agent_not_owned`, MCP a
permission refusal with the same message. A person may start any definition
of the tenant. `invoke_agent` uses the same owner rule for a child.

Revoking an agent principal is its kill switch for hosted runs too. The
definition loader refuses a definition whose agent login (`identity_ref`) is
revoked in the tenant, also when a person starts the run, before a run row
exists (`AgentRevokedError`, a kind of `AgentDisabledError`: REST 409
`agent_disabled`, MCP the same message; the console shows that the agent
login is revoked). `invoke_agent` does not resolve such a definition as a
child. Each operation call checks the same switch at dispatch, for an agent
token and for a service-account token of that client alike.

A direct run works "on behalf of" the person: the person stays the subject
and the agent is the actor (RFC 8693 `sub` + `act`). `run` and
`stream_events` bind the agent with `auth/delegation.py::actor_delegation`
for the whole run. Every audit row, broadcast event and approval request the
run makes reads that binding, so they all name both identities and carry the
run id as `agent_session_id`.

The loop's tool calls do not use the person's `Operator` as it is. `run` and
`stream_events` hand the loop `auth/delegation.py::delegated_operator(operator)`:
the same `sub`, tenant and token, but with the role the agent's own login
would get. A `tenant_admin` is narrowed to `operator` (an agent acts with
operator rights at most, see `auth/jwt.py::_cap_agent_role`), and the
`approver`, self-approval and `platform_admin` flags are cleared, because an
agent never approves. A tenant-admin-only operation (for example
`targets.remove`) therefore fails in a direct run, even when a tenant admin
started it. The run row, the budget check and `poll` / `cancel` still use the
person's own `Operator`. A child run (`invoke_agent`) inherits the narrowed
identity of its parent.

The narrowed copy also has no `role_from_platform_admin`, and the run starts
without the role note of the person's request
(`auth/current_tenant.py::without_tenant_role_source`, used where
`_launch_run` starts the loop task and around each step of the loop of
`stream_events`). So the audit rows of the run's tool calls carry no
`tenant_role_source: platform_admin`: the agent acts as `operator` at most,
whatever role the person has. The audit row of the person's own request
keeps the note.

A streamed run runs in the caller's own context. Only inside a step of the
run (getting the next event and saving it) is the agent bound as the actor
and the note cleared. The close of the stream (the heartbeat stop and the
final run state) binds the agent as the actor, but the caller's note stays
bound there. At every event the caller gets, and after the stream, the
caller has its own actor and its own note. So the audit row of the person's
request names the person and keeps the note, also when the client goes away
while an event is sent. The tool calls run inside a step, so their rows
name the agent as the actor.

The policy gate (`operations/_validate.py::policy_gate`) also reads the
binding. It works out the agent's verdict from its `agent:<name>` grants
and the person's own verdict, and the stricter one wins. So the agent's
grants limit a direct run the same way they limit a scheduled one: an op the
agent's grants deny is denied, even when the person could run it alone. The
caller may also be another agent (an `agent`-kind token). Then the caller's
own grants and the hosted agent's grants both apply, and the stricter wins:
a caller deny grant refuses the call even when the hosted agent would only
wait for approval. A call that must wait for approval follows the normal approval rules (the
person who asked cannot approve their own request, unless they are in MEHO-Admins, or the deploy allows it). See
`agent-permission-model.md`.

MEHO does not swap the person's token for the agent's on a direct run. That
would need a token exchange the identity provider does not offer, and it
would make the agent, not the person, the one who asked for each approval.

**Why a run store.** The seam's `AgentRunHandle` wraps an in-memory
`asyncio.Task`. A FastAPI request's task tree is torn down when the request
returns, so a fire-and-forget async run would be cancelled the instant the
call returns. The invoker keeps background tasks on the application event
loop, anchored by a strong reference (asyncio only weakly references bare
tasks), so they outlive the creating request; the durable `agent_run` row is
the source of truth for status/output, so poll survives a worker restart.

### Seam event stream — `AgentRun.stream_events`

`AgentRun.stream_events(definition, operator, inputs, run_id)` is the richer
stream T1's `stream` deferred to T4. It drives the framework node graph
(`Agent.iter`) and yields `AgentRunEvent`s — `turn` / `tool_call` /
`tool_result` / `final` / `error` — without leaking framework types across
the seam (`AgentRunEvent` is a plain value object; `AgentRunEventKind` a
closed enum). A tripped turn budget surfaces as a terminal `error` event,
not a raised exception, so an SSE consumer always sees a terminal frame.
The `final` event also carries the run's usage (`usage` and
`request_usages`, with the requests of child runs), outside `data`. The
invoker passes it to `_finalize_run`, so a streamed run gets its cost and
is charged to the person's spend cap like a run that is not streamed.

A stream that stops before its `final` or `error` event (the client went
away, so the server cancelled or closed the stream) ends the run
`cancelled`, never `succeeded`. The run's error says the stream closed
before the run ended, the calls it made are charged, and its session record
ends `unfinished` with the outcome `cancelled`. The invoker closes
the seam's stream in its own task; the seam then ends the loop as a cancel
and yields no further event. The REST events route does the same for the
invoker's stream: Starlette stops reading a stream when the client goes away
while an event is sent, but does not close it, so the route's response
(`_ClosingStreamingResponse`) closes it in the request's task. The run is
ended before the request returns, not later by the garbage collector.

### Fronts

- **REST** (`api/v1/agent_runs.py`): `POST /api/v1/agents/{name}/run`
  (200 with the result for a terminal sync run; 202 with a handle for async
  / converted-to-async), `GET /api/v1/agents/runs` (list runs, newest
  first), `GET /api/v1/agents/runs/{handle}` (poll),
  `POST /api/v1/agents/runs/{handle}/cancel` (cancel — #1828: transitions a
  non-terminal run to `cancelled` via the shared `cancel_run` service path,
  returns the updated `AgentRunSummaryResponse`; 404 for an unknown /
  cross-tenant handle, 409 for an already-terminal run), and
  `POST /api/v1/agents/{name}/run/events` (SSE — `text/event-stream`, the
  G6 broadcast-feed transport shape). The poll/cancel/events sub-paths are
  two-or-more segments deep so they never collide with the one-segment
  `/{name}` definition-CRUD routes.
- **MCP** (`mcp/tools/agent_runs.py`): `meho_agents_run` (sync/async via an
  `async` arg), `meho_agents_run_status` (poll) and `meho_agents_list_runs`
  (list runs). All three are on the operator surface, so they list only
  for a session with the `mcp:admin` scope. SSE is REST-only; an MCP
  caller polls. Cancel is REST/CLI-only (no MCP verb). Both drive the same
  `AgentInvoker` singleton, so a run started over MCP is poll-able over REST
  and vice versa.
- **CLI** (`cli/internal/cmd/agent/run.go`, `run_status.go`,
  `run_cancel.go`, `run_events.go`, `run_list.go`): `meho agent run <name>
  --input … [--async]`, `meho agent run-status <handle>`, `meho agent
  run-cancel <handle>`, `meho agent run-events <name> --input …`, and
  `meho agent run-list`.

All fronts require the `operator` role and are tenant-scoped via the JWT.

The run input has one size limit on every front: 65,536 characters
(`RUN_INPUT_MAX_CHARS` in `agent/invocation.py`, the same size as the
knowledge and memory body caps). REST declares it as `max_length` on
`AgentRunRequest.input`, so a longer body is a 422 (`string_too_long`,
`ctx.max_length`) before the route runs. MCP declares it as `maxLength` on
`meho_agents_run.input`; the dispatcher renders a `maxLength` violation as
`<field>: at most <n> characters` instead of repeating the value. The CLI
checks `--input` with `utf8.RuneCountInString` before it sends, so a
too-long input is one short error line, not a 422 body that echoes the
input. The console keeps its own, smaller prompt limit (`INPUT_MAX` in
`ui/routes/agents/run.py`).

### Why the SSE events route is a POST that starts a fresh run

The issue's literal shape was `GET …/runs/{handle}/events`. SSE needs the
run *input*, and the seam streams a fresh run per connection (the same
fresh-stream-per-connection shape the G6 broadcast feed uses), so the route
is `POST /agents/{name}/run/events` — the input arrives in the body and one
connection drives one run's lifetime. The run is recorded on a durable
`agent_run` row (every frame's `data:` carries the `run_id`), so the
poll-after-stream contract the issue intends still holds.

### Run-start guards — refuse a doomed loop before the model call

Two typed pre-flight guards in `agent/invocation.py` fail a run *closed*
before the loop (and any model call) starts. Both follow the same shape:
the durable `agent_run` row is created first (so the refusal is observable
in the runs table and via `poll`, like any other terminal run), then the
row is finalised `failed` with a machine-classifiable error prefix — never
a raised exception across the boundary, and never a launched loop.

- **Scheduled no-input (#1505,** `SCHEDULED_RUN_NO_INPUT_CLASS`**)** — a
  scheduled trigger fired with an empty / whitespace-only prompt would
  reach the provider as an empty `messages` array and come back as an
  opaque 400; instead the row fails typed with a
  `scheduled_run_no_input:`-prefixed error. Scheduled path only.
- **Unexecutable runbook reference (#2077,**
  `UNEXECUTABLE_RUNBOOK_CLASS`**)** — a prompt (system prompt *or* run
  inputs) that *instructs* the agent to execute a runbook can never be
  satisfied: the agent meta-tool catalog contains **no** runbook-execution
  tool (`meho_runbook_start` / `meho_runbook_next` are operator MCP tools,
  and confirm-gated steps require a human answer by design). Without the
  guard the loop reached the model with no way to act, took **zero** tool
  calls, and reported `succeeded` with a hallucinated explanation ("the
  agent `<slug>` is not available in this tenant") — misleading run-outcome
  telemetry the operator then chases. The guard applies to all three entry
  points (`run`, `run_scheduled` via `_launch_scheduled_run`, and
  `stream_events`, where it surfaces as one terminal `error` frame plus
  the failed row).

  Detection (`find_runbook_instruction` in `agent/run.py`) matches
  instruct-shaped references only — an imperative verb (use / run /
  execute / follow / start / apply / perform / invoke) followed by
  `runbook [template] [<slug>]` or `<slug> runbook`. Every raw regex hit
  is then dispositioned against three false-positive guards before it can
  refuse the run: a **negation** guard (a verb preceded in the same clause
  by not / never / don't / avoid / without / cannot / …n't is a
  prohibition, not an instruction), a **third-person-subject** guard
  (operators / users / we / they / people directly before the verb is
  prose about someone else acting), and a **noun-compound** guard (a bare
  unquoted, non-slug-structured word right after `runbook` — templates /
  syntax / steps / linter / review — heads a noun compound *about*
  runbooks, unless it is a clause-continuation word like *to* / *then*,
  which keeps "use a runbook to remediate" an unnamed instruction). All
  hits in all texts are scanned (`finditer`), so a rejected mention cannot
  mask a real later instruction. A bare English word only counts as a
  *named* slug when quoted or slug-structured (digit / dot / hyphen).
  This is a best-effort boundary guard, not a parser: a phrasing it
  misses degrades to the old behaviour; a phrasing it catches turns a
  fabricated success into an honest typed failure.

  The check runs at the start of every run, so it is kept fast. It
  reads only the first 16,384 characters (16 KiB) of each text
  (`_MAX_SCANNED_CHARS`), and its time grows in line with the length it
  reads. So it takes at most a few milliseconds for any prompt. A
  runbook instruction after the first 16 KiB of a longer text is not seen.
  When a text is cut, a hit that the cut reaches is not used either: the
  words after the cut could change what it means ("use the runbooks page"
  cut to "use the runbook"). So the cut can make the check miss an
  instruction, but it never refuses a run that the full text allows.

  Capability (`toolset_admits_runbook_execution` in `agent/toolset.py`)
  is intersected explicitly: `RUNBOOK_EXECUTION_META_TOOL_NAMES` is an
  (intentionally empty) subset of the meta-tool catalog. A future
  agent-executable runbook tool must be listed there for the guard to
  admit definitions that carry it — and would still have to respect the
  human-confirm contract on `verify.type: confirm` steps.

Callers probe the refusal on the run outcome object
(`error.startswith(UNEXECUTABLE_RUNBOOK_CLASS)` /
`SCHEDULED_RUN_NO_INPUT_CLASS`), not by parsing free text; `output` stays
`NULL` on refused runs.

### Server-side sync timeout

`agent_sync_timeout_seconds` (settings; default 30s, `AGENT_SYNC_TIMEOUT_SECONDS`)
bounds how long a sync run holds the HTTP connection. `run` awaits
`asyncio.wait_for(asyncio.shield(task), timeout)` — the shield means the
timeout abandons the *wait*, not the run, so a long run degrades to a
pollable async run rather than being cancelled.

### Output limit per answer (`AGENT_MAX_OUTPUT_TOKENS`)

Each model request carries `max_tokens`: the most output tokens the
model may write back in one answer. The setting
`agent_max_output_tokens` (env `AGENT_MAX_OUTPUT_TOKENS`, Helm
`agent.maxOutputTokens`) sets it.

- Default 4096. This is the value MEHO has always sent, so an install
  that does not set it sees no change.
- Allowed range 1 to 128000. A value outside the range stops the
  backplane at start with an error that names
  `agent_max_output_tokens`. The chart schema checks the same range at
  `helm template` time.
- Both Anthropic builders read it: `anthropic_backend_builder`
  (`agent/models.py`, used through the tier resolver) and
  `default_model_factory` (`agent/run.py`). They send it as
  `AnthropicModelSettings(max_tokens=...)`.
- The Bedrock and OpenAI-compatible backends do **not** use it. They
  send no output limit, so the model's own default applies, as before.
  Applying the setting there would change their requests on upgrade,
  and this setting must not change anything by default.

Why the builders always send a value: since pydantic-ai 2.52, an unset
`max_tokens` means the model's maximum (128,000 for
`claude-sonnet-5-5`), and pydantic-ai then sends the request as a
stream.

What a higher value costs:

- **Money.** A longer answer uses more output tokens, and output
  tokens are the most expensive part of a request.
- **Time.** One answer can take much longer. A sync run still converts
  to async at `AGENT_SYNC_TIMEOUT_SECONDS`, but the loop holds the
  model call for the whole answer.
- **Streaming.** The `anthropic` SDK refuses a non-streamed request it
  expects to take more than 10 minutes. With the SDK's default timeout
  that is any `max_tokens` above about 21,333. pydantic-ai then sends
  the request as a stream instead. The agent still gets the same
  result, but the request on the wire is different.

## Composition — agent invokes agent (T5 #812)

A running agent can invoke **another** agent definition in its tenant as a
child run, via the `invoke_agent` meta-tool (in `meho_backplane/agent/invoke.py`).
From MEHO's view a child run is just another governed call: it resolves through
the same identity, the same RBAC-filtered toolset, the same dispatch + audit
machinery. There is no "tier" concept in MEHO — a consumer's harness may
escalate a cheap-tier agent to a deep-tier agent, but MEHO sees one agent run
invoking another.

`invoke_agent` is **off by default**. It is appended to a built agent only when
the `PydanticAgentRun` carries a `child_agent_resolver` **and** the definition's
toolset spec names `invoke_agent` in `meta_tools`
(`toolset_admits_invoke_agent` in `agent/toolset.py`). No spec, an omitted
`meta_tools` list, or an empty list gives no `invoke_agent`.

A child run gets at most what both specs allow. `_maybe_build_invoke_tool` in
`agent/run.py` wraps `run_child`: before the child loop starts, it replaces the
child's spec with `narrow_child_toolset(parent spec, child spec)` — the tools on
both `meta_tools` lists (an omitted list stands for the default, non-opt-in set)
and the connectors on both `connectors` lists (an omitted list means no limit).
The child's own `invoke_agent` is built from that limited spec, so a grandchild
is limited again. `_resolve_child_definition` uses the same owner rule as a
direct run (`AgentInvoker._load_definition`): an agent login resolves only the
definitions whose `identity_ref` is its own client id; a person resolves any
enabled definition of the tenant.

The live `AgentInvoker`
(T7 #1067) wires it: its default runtime injects `_resolve_child_definition`
(the tenant-scoped `AgentDefinitionService` lookup), `_record_child_run` (the
`agent_run` lineage recorder), and `_finalize_child_run` (T8 #1087 — the
terminal-state finalizer), and binds `current_agent_run_id_var` to each run's
id, so a run started from the deployed REST/MCP/CLI surface can invoke another
agent, the child is recorded against its parent, and the child row reaches
`succeeded` / `failed` rather than staying stuck `running`. A runtime built
without a resolver (the T1/T3 surface, and tests that don't opt in) is unchanged.

### Two independent bounds keep a cascade from escaping

A naive agent-invokes-agent surface is the textbook runaway-cost foot-gun (a
definition that invokes itself, directly or transitively, spawns an unbounded
chain of LLM runs). The mechanism bounds it on two axes; a cascade terminates on
whichever it hits first:

- **Depth** — the *height* of the invocation tree. A per-task contextvar
  (`agent_invoke_depth_var`) tracks how many `invoke_agent` frames the current
  asyncio task is nested inside. The tool pre-increments + checks it against
  `Settings.agent_invoke_max_depth` (default 4, env `AGENT_INVOKE_MAX_DEPTH`)
  *before* the child run starts, so an over-depth invocation never spends. This
  mirrors the composite-recursion cap exactly (`composite_depth_var` +
  `Settings.composite_max_depth`).
- **Budget** — the *total turn count* across the whole cascade. The child loop
  is driven with `usage=ctx.usage` (Pydantic AI's budget-propagation knob), so
  the parent's `RunUsage` accumulator is shared with the child. The shared
  `UsageLimits(request_limit=...)` is enforced against the running total, so a
  deep-but-narrow cascade and a shallow-but-wide one both trip the same budget.
  The child's own limit is capped at its parent's, so a child with a larger
  `turn_budget` cannot spend past the parent's. The framework raises
  `UsageLimitExceeded`, surfaced as `AgentRunError`. The child's tokens are in
  the parent's total, so the parent run pays for them.

A child loop runs in its own task, and its lease heartbeat cancels that task
when the lease is lost (a person cancelled the child run, or the reaper took
it). The child makes no more model or tool calls, its row keeps the
`cancelled` (or reaped) state, and the parent model gets a `ModelRetry` that
says the child was cancelled.

An over-depth invocation (and an unresolvable agent name, and a failed child
run) surfaces to the model as a `ModelRetry` — a structured, agent-reasonable
error it can recover from ("answer directly or stop"), not a tool-execution
crash. The depth ceiling is a deterministic termination condition the model
never controls.

### Lineage — the cascade tree is reconstructable

The child run is recorded as a child of the parent in two parallel lineages:

- **Run lineage** — the child `agent_run` row's `parent_run_id` points at the
  parent run's id, and its `trigger` is `agent-invoked` (`AgentRunTrigger`).
  Recording the row is delegated to an injected `ChildRunRecorder` callback (the
  T4/T6 surface owns the DB session); a companion `ChildRunFinalizer` callback
  (T8 #1087) closes the recorded row to `succeeded` (with the child's output) or
  `failed` (with the error) after the child loop, mirroring the parent run's
  `_finalize_run` (load fresh → `succeed_run` / `fail_run` → commit, swallowing
  `IllegalTransitionError`). When no recorder is wired (the pure in-process path)
  the depth + budget bounds still apply, the row is just not persisted (and there
  is nothing for the finalizer to close).
- **Session lineage** — `current_agent_run_id_var` carries the current run's id
  for the duration of a child invocation, so a nested `invoke_agent` reads it as
  the next child's `parent_run_id`. `agent_session_id_var` (the audit session
  id) is bound to the child's run id for the same span (#4234), so every audit
  row the child writes, including the dispatcher's rows, carries the child's
  run id. The parent's own `invoke_agent` row is written after the child loop
  ends and keeps the parent's run id. A query by either run id finds that
  run's calls.

### Why a tool factory, not a standalone service

The acceptance criterion is that a *running agent* can invoke another — so the
mechanism is a registered tool, reachable from inside the loop. The factory
shape (`make_invoke_agent_tool(resolver, child_runner, recorder, finalizer)`)
injects the `child_runner` (`PydanticAgentRun.run_child`, which owns the
framework `Agent` construction + the `usage=ctx.usage` call, keeping
`pydantic_ai` confined to `agent/run.py`) plus the optional `recorder` /
`finalizer` (the durable child-row create / close hooks the live invoker owns)
without `invoke.py` importing the framework's loop driver or the DB session.

## Awaiting-approval resume (T9 #1117)

When the agent's `call_operation` tool reaches an op with
`requires_approval=True`, the dispatcher parks the dispatch durably (see
[approvals](approvals.md)) and returns an `awaiting_approval` envelope rather
than executing. Until #1117 the only path that resumed the run was the REST
`POST /api/v1/approvals/{id}/approve` endpoint with the original `params` —
the human-driven express lane that re-dispatches inline. Every other operator
surface (`/decide`, MCP `meho_approvals_{approve,reject}`, CLI, wall-monitor)
captures the decision durably and publishes `approval.{approved,rejected}` on
the broadcast feed, but did **not** re-dispatch. Without an agent-side
resume substrate, an agent run that bridged a `requires_approval` op via any
path other than REST `/approve+params` was dead-on-arrival: the operator
could approve, but the agent run never found out.

The agent runtime closes that gap with a wrapped `call_operation`. On
`status="awaiting_approval"`, the wrapper:

1. **Waits** for the decision in `meho_backplane/agent/approval_wait.py`.
   The stored approval row is the only source (#3732, #3758):
   - It reads the stored row first (tenant-scoped, through `get_request`).
     A decision made before the wait started is returned at once.
   - While the row is `pending`, it reads the row again every
     `_POLL_SECONDS` (2 seconds). That is one primary-key read per
     interval, only while an agent waits.
   - It does not read Valkey at all. Broadcast carries deliberate agent
     announcements only, so no approval event is published there, and a
     Valkey outage cannot delay or hide a decision.
   - A failed row read (database error, row not visible to this tenant) is
     logged and treated as "no decision seen yet"; the wait keeps reading
     until the deadline.
   - It reads the row once more before it gives up at the deadline.
2. **On approval** — re-invokes the dispatcher with `_approved=True` and the
   original in-memory `params` (passed through `call_operation_with_approval`
   in `operations/meta_tools.py`). The dispatcher does not ask for the
   approval again, but it checks the agent's rights as for a new call made
   now (`operations/approved_run_rights.py`): a `deny` grant, or no
   matching grant, refuses the run.
   If the waiting row is a composite sub-op (`resume_parent` set), the waiter
   runs the parent composite again with the approved sub-op cleared, through
   the same helper the operator surface uses. That re-run uses the target the
   row saved by id, not the target name from the original call, so a renamed
   or re-created target never receives the approved write (#3421; see
   `docs/codebase/approvals.md`, "Both resume surfaces read `resume_parent`").
3. **On rejection** — returns the original `awaiting_approval` envelope to
   the model annotated with `extras["error_code"] = "approval_rejected"`
   and `extras["decision"] = "rejected"` plus a rewritten `error` message,
   so the agent's model sees a structured tool result it can reason about.
   **On expiry** the same shape carries `"approval_expired"` /
   `"expired"`. Neither case runs the operation.
4. **On timeout** — returns the envelope annotated with
   `extras["error_code"] = "awaiting_approval_timeout"`. This happens only
   when the last read still found the row `pending`, or could not read it.

Approval is not proof that the operation worked. On approval the waiter
still has to win `claim_resume` (one resume per request), and the result the
agent sees is the dispatcher's own envelope: success, error, or an
uncertain outcome. If the agent run is cancelled while it waits, the
cancel propagates and nothing retries later.

The wait cap is `Settings.agent_approval_wait_timeout_seconds` (default
1800s = 30 min, env `AGENT_APPROVAL_WAIT_TIMEOUT_SECONDS`). It bounds how
long an agent loop ties up its turn budget on a forgotten review; pick a
value long enough for human review across timezone-distant teams.

### Operator / agent split

The substrate preserves the operator/agent split G11.2 established:

| Path | Decision capture | Re-dispatch |
|---|---|---|
| REST `/approve` with `params` | inline | inline (human as operator + agent) |
| REST `/decide`, MCP, CLI | durable row + broadcast | **agent runtime via wait+wrap** |

For the **agent-run** case this Task targets, the agent-side in-memory
params are authoritative: the live `call_operation` wait holds them and
re-dispatches from there, so `#1117` deliberately did not store `params`
on the approval row. Resuming agent runs whose process died between
dispatch and approval is explicitly out-of-scope for v1.

The **direct operator op** case is different — there is no in-process
wait holding the params, so a parked direct op approved by id alone
(`/decide`, MCP, CLI) had nothing to re-dispatch. #1503 (G0.20-T3) adds a
nullable `approval_request.params` column (migration 0036) so a direct
op's stored params drive the post-approval re-dispatch on any surface.
That column is `run_id`-gated at the re-dispatch sites: an agent-run
request (`run_id` set) is never re-dispatched from `/decide`/MCP — the
broadcast-driven runtime resume above remains its only re-dispatch path,
so this section's behaviour is unchanged. The params column is internal
re-dispatch input only and is never surfaced on a read view or broadcast
frame. See [approvals.md § G0.20-T3](approvals.md#g020-t3--execute-a-parked-direct-op-on-approve-via-every-surface-1503).

### Audit attribution

The resumed dispatch is recorded under the agent principal (the original
caller), with the approval-decision audit row holding the human reviewer's
identity. The two-row decision audit invariant (`approval.request` +
`approval.decision`) sits alongside the dispatch audit row from the
re-dispatch, so the chain reads: agent attempted op → policy gate parked
→ operator decided → agent resumed → op executed. Every row is
correlated by `approval_request_id`.

### Where it lands

- **`agent/approval_wait.py`** — `wait_for_approval_decision(tenant_id,
  approval_request_id, timeout_seconds)` (the read-side primitive) +
  `resume_or_surface_awaiting_approval(...)` (the agent-facing entry
  point that branches on decision).
- **`agent/run.py`** and **`agent/toolset.py`** — the wrapped
  `call_operation` tool. Both the T1 default surface (no toolset) and
  the T3 resolved surface go through the resume substrate; the wrapping
  is duplicated rather than factored out because the two adapters bind
  arguments slightly differently and the wrap is one branch each.
- **`operations/meta_tools.py`** — `call_operation_with_approval(operator,
  arguments)`, the re-dispatch entry point. Threads `_approved=True`
  into the same body `call_operation` uses; not part of the public
  REST/MCP surface.

## Dependencies

- **`pydantic-ai-slim[anthropic,bedrock,openai]>=2.53.0`** (in
  `backend/pyproject.toml`) — the loop framework + the Anthropic
  provider (`[anthropic]`) + the Bedrock Converse provider (`[bedrock]`,
  pulls in `boto3`) + the OpenAI-compatible provider (`[openai]`, see
  "OpenAI-compatible backend" below). The providers are confined to
  `meho_backplane.agent.run` (legacy `default_model_factory`) and
  `meho_backplane.agent.models` (the per-tenant builders).
- **`anthropic`** — the Anthropic SDK, pulled in transitively from
  `[anthropic]` and used only inside `default_model_factory` /
  `anthropic_backend_builder` (lazy-imported, so processes that never
  run an agent against Anthropic do not load it).
- **`boto3` / `botocore`** — pulled in transitively from `[bedrock]`,
  used only inside `bedrock_backend_builder` (lazy-imported on the same
  pattern; the public Bedrock endpoint is `bedrock-runtime.<region>.
  amazonaws.com`).
- **`meho_backplane.operations.meta_tools`** — `call_operation`,
  `list_operation_groups`, `search_operations`: the existing dispatch entry
  points the loop's tools call.
- **`meho_backplane.mcp.registry.role_at_least`** — the role-rank comparison
  the toolset resolver reuses for the identity-permission side of the
  intersection (single-source with the MCP surface's RBAC filter).
- **`meho_backplane.auth.operator.Operator` / `TenantRole`** — the principal
  injected as the framework dependency, and the role gated against the
  meta-tool floors.
- **`meho_backplane.settings`** — `anthropic_api_key` (fail-closed:
  empty means the Anthropic builder raises) and `agent_default_model`
  (the pinned Anthropic model id, never a `-latest` tag). G11.5-T2
  added `bedrock_region` (empty = boto3 region chain; explicit pin
  otherwise) and `bedrock_default_model` (the pinned full Bedrock
  model id, geo-prefixed and `-v1:0`-suffixed) for the Bedrock
  builder; AWS credentials follow boto3's standard chain (env vars
  / IRSA role / instance profile / shared profile) and are *not*
  surfaced as backplane settings of their own. A multi-provider deploy
  that routes some tiers to Anthropic and others to Bedrock works with
  the union of both env-var surfaces.

## Why the model factory, not the `LlmClient` seam

The existing `LlmClient` Protocol (`meho_backplane.operations.ingest`) is
shaped for one-shot JSON completion — `generate_json(system_prompt,
user_prompt, ...) -> str` — the right shape for the spec-ingestion grouping
pass, the wrong shape for a multi-turn tool-use loop, which needs the full
Messages API (tool calls, tool results, repeated turns). Pydantic AI drives
its loop through a framework `Model`, so the agent seam mirrors the
*pattern* of `LlmClientFactory` (an injected, fail-closed factory) rather
than the one-shot method. The G11 initiative shipped against Anthropic;
G11.5-T1 layered a per-tenant resolver on top of that pattern.

## How a live run picks its model (#5850)

One setting picks the model server for every agent run that MEHO starts:
hosted runs (REST, MCP, console, the event stream), scheduled runs,
event-triggered runs, agents started by an agent, and the investigator.

| `AGENT_MODEL_BACKEND` | Model server | Model name from |
|---|---|---|
| `anthropic` (default) | Anthropic, key `ANTHROPIC_API_KEY` | `AGENT_DEFAULT_MODEL` |
| `openai` | An OpenAI-compatible endpoint (OpenAI, vLLM, Ollama, OpenRouter): `OPENAI_BASE_URL`, key `OPENAI_API_KEY` | `OPENAI_DEFAULT_MODEL` |
| `bedrock` | AWS Bedrock | `BEDROCK_DEFAULT_MODEL` |
| `vcf-paif` | VCF Private AI Foundation | `VCF_PAIF_MODEL` |

An unknown value stops the start. How a run gets its model:

1. **Risk level to tier.** A stored agent has a model tier: `fast`,
   `standard` or `deep`. `AgentInvoker._to_agent_definition` maps it
   with `agent_tier_for` (`agent/models.py`): `fast` → `triage`,
   `standard` → `summarize`, `deep` → `investigate`. The map follows
   cost, so the budget gate's "one tier cheaper" step (`investigate` →
   `summarize` → `triage`) is the same as `deep` → `standard` → `fast`.
2. **Resolver.** The live `AgentInvoker` builds its `PydanticAgentRun`
   with `settings_model_resolver()`. It reads `AGENT_MODEL_BACKEND` on
   each run and sends every tier of every tenant to that one backend,
   through the settings-driven builders below. There is no fallback:
   when the chosen backend is not set up (for example no
   `OPENAI_API_KEY`), the run fails and sends no model request at all.
3. **Choose before the run row.** `AgentInvoker._choose_model` calls
   `PydanticAgentRun.choose_model`, which builds the model once. The
   model is passed on to `start` / `stream_events`, so the run uses
   exactly the model that its records name.
4. **Records.** The run row (`agent_run.provider`, `agent_run.model`)
   and the model names on every audit row of the run's tool calls
   (`AgentRunAuditMeta`) come from the built model: `Model.system`
   (`anthropic`, `openai`, `bedrock`) and `Model.model_name`, the name
   sent to the server. When the model cannot be built, the row names
   the backend and model the setting chose (`settings_model_id()`), and
   the run fails with the builder's error. A child run started by an
   agent records its parent's model; with one backend for every tier,
   that is the model the child uses.

**The `openai:` prefix.** The default model settings are written as
`openai:<name>`. pydantic-ai removes that prefix only when it builds a
model from a string (`Agent("openai:gpt-4o-mini")`). `OpenAIChatModel`
sends its model name unchanged (pydantic-ai-slim 2.53), and an endpoint
answers "model not found" for `openai:gpt-4o-mini`. So both
OpenAI-compatible builders call `bare_openai_model_name` first. It
removes only a leading `openai:`; an Ollama name such as `llama3.1:8b`
stays whole.

Tests use fake servers only (`test_agent_model_backend_setting.py`). A
run against a real OpenAI-compatible server is a separate step of the
same work.

Why MEHO picks the server itself, why there is no gateway and why a run
never falls back: [model routing decision](../decisions/2026-11-10-model-routing.md).

## Per-tenant tier→Model resolver (G11.5-T1 #1075)

The zero-arg `ModelFactory` shape was right for one-deploy → one-provider.
It loses the two pieces multi-provider routing needs to honour: *which
tenant* is running the agent, and *which logical tier* (`triage` /
`investigate` / `summarize`) the definition asks for. G11.5-T1 added the
`ModelResolver` protocol in `meho_backplane/agent/models.py`, the
architectural sibling of the connectors' fingerprint resolver:

```python
resolver.resolve(operator, tier) -> pydantic_ai.models.Model
```

`PydanticAgentRun` now takes an optional `model_resolver`. When *both* the
runtime carries a resolver *and* the definition names a tier, the
resolver builds the model; otherwise the legacy `model_factory` runs.
This dual path keeps every existing test (which injects
`model_factory=lambda: FunctionModel(...)`) unmodified — definitions
without a tier still resolve through the factory.

A stored agent definition never sets this tier. Its `model_tier`
(`standard` / `fast` / `deep`) is a different set of names, and
`AgentInvoker._to_agent_definition` does not map it. So every hosted run
of a stored definition uses the `model_factory` path; the resolver is
reached only by code that builds an `AgentDefinition` with a `tier`
directly.

### The three gates

For every `resolve(operator, tier)` call the resolver checks, in order:

1. **Tenant policy** — `policies[tenant_id]` (falling back to the
   `__default__` policy when the tenant has no explicit row) maps each
   `AgentTier` to a `TierMapping(backend_id=...)`. A tier the policy
   doesn't cover raises `BackendNotConfiguredError`.
2. **Egress** — when the policy carries `allow_egress=False` (the
   air-gapped posture), the resolver refuses to materialise any backend
   flagged `is_saas_egress=True` and raises `EgressViolationError`. The
   per-backend flag (not a name-string match) is what decides; an
   on-prem Bedrock-via-AWS-PrivateLink deployment can register the same
   `bedrock` builder with `is_saas_egress=False`.
3. **Capabilities** — each backend declares `BackendCapabilities`
   (`supports_tools`, `supports_streaming`, `supports_prompt_cache`,
   `tool_format`). The agent runtime always needs tools (the loop is
   tool-use), so a backend with `supports_tools=False` mapped to any
   tier raises `CapabilityMismatchError`. Future capability-aware tiers
   (a no-tools "free-text summary" tier) reuse the same shape.

### What ships in T1 + T2 vs C4-c/d

T1 (#1075) shipped the resolver + capability flags + the **Anthropic
backend builder** (lifted from the old `default_model_factory`, fail-
closed on missing key). The recovery shape `default_anthropic_policy()`
+ `default_anthropic_backends()` reproduces the pre-resolver single-
tenant behaviour — every tier under the default tenant policy routes
to Anthropic.

T2 (#1076) added the **AWS Bedrock Converse backend builder** alongside:
`bedrock_backend_builder()` constructs a
`pydantic_ai.models.bedrock.BedrockConverseModel` against a
`BedrockProvider` (boto3 region + credential chain). The shipped
registration `default_bedrock_backends()` exposes the builder under the
id `"bedrock-anthropic"` with `is_saas_egress=True` — public Bedrock
endpoints traverse the public internet, so an air-gapped tenant
brokering Bedrock over AWS PrivateLink / VPC endpoints layers a second
registration under a different id (`"bedrock-anthropic-privatelink"`,
say) with `is_saas_egress=False`. The `[bedrock]` extra (boto3) lives
on the same pydantic-ai-slim pin as `[anthropic]`, so every wheel
already ships both; the lazy function-local imports in each builder
keep an unused backend's dependencies out of the import graph.

**The Bedrock caveat that drives `tool_format="converse"`.** Pydantic
AI's Bedrock path is the **Converse API** (boto3), *not* the
`anthropic[bedrock]` adapter. The two look like "Claude over AWS" from
a tenant-facing distance, but route tool calls through different wire
shapes (Bedrock `toolSpec` vs. Anthropic-native XML), so the capability
flag records the difference. A future tool-format adapter (initiative
#806 §C4) branches on the `tool_format` string rather than inferring
from the underlying model family — Claude over Anthropic-direct and
Claude over Bedrock are different format domains.

**Per-model prompt-caching on Bedrock.** The default Bedrock
registration sets `supports_prompt_cache=True` because it targets the
Anthropic-on-Bedrock family, which the
`pydantic_ai.providers.bedrock.BedrockModelProfile`
`bedrock_supports_prompt_caching` allow-list covers. A deploy that
registers a *non*-Anthropic Bedrock model (Amazon Nova, Mistral,
Cohere) registers it under a separate backend id with a copy of
`bedrock_capabilities` flipping `supports_prompt_cache=False` — the
resolver and the cost-attribution path (#1079) read the per-
registration flag, not the model id.

OpenAI-compatible / vLLM / Ollama (#1077 — landed) and VCF Private AI
Foundation (#1078) land their own `BackendBuilder` registrations on
the same pattern. They are deliberately not eagerly imported in
`models.py`'s default policy helpers — an eager import would break the
module on a deployment without the corresponding extra. The `[openai]`
extra **is** pinned now (see #1077 below) but its builder still imports
lazily inside the closure so an Anthropic-only deploy never loads the
`openai` wheel.

## OpenAI-compatible backend (G11.5-T3 #1077)

The OpenAI-compatible backend covers three deployment shapes the
Initiative #806 §C4 calls out: **OpenAI SaaS** (`api.openai.com`),
**vLLM** on-prem (a Python inference server exposing the OpenAI Chat
Completions wire format under `/v1`), and **Ollama** local (the same
wire format with a few documented quirks). All three share the
transport — pydantic_ai's `OpenAIChatModel` + `OpenAIProvider` — and
differ on which sub-features the underlying engine actually
implements, surfaced through `OpenAIModelProfile` flags.

### Three knobs, one shape

The vendor-specific quirks are wired through three pre-built profile
factories in `meho_backplane.agent.models`:

| Vendor | `openai_supports_strict_tool_definition` | `openai_chat_supports_multiple_system_messages` |
|---|---|---|
| `OpenAICompatVendor.OPENAI` | `True` (default) | `True` (default) |
| `OpenAICompatVendor.VLLM` | **`False`** — engine ignores the strict flag (vLLM tool-calling docs) | `True` |
| `OpenAICompatVendor.OLLAMA` | **`False`** — `openai` compat layer ignores the strict flag | **`False`** — Ollama collapses multiple `role=system` turns |

The `json_schema_transformer` knob the issue body names stays at the
framework's `None` default for all three vendors — none of them
requires a per-call schema rewrite at the time of this slice.

`BackendCapabilities` for the OpenAI-compat surface:

- `supports_tools=True` — every vendor honours the tool-use loop.
- `supports_streaming=True` — same.
- `supports_prompt_cache=False` — none of the three exposes the
  Anthropic-style `cache_control` knob. OpenAI's automatic input
  caching is opaque to the client; vLLM/Ollama have no equivalent.
  The cost-attribution layer (#1079) reads this flag to decide
  whether to model a per-message cache discount.
- `tool_format="openai"` — the wire format every OpenAI-compat
  surface speaks.

### Two builder shapes

```python
# Per-backend, fully parameterised — the multi-endpoint case
builder = openai_compat_backend_builder(
    vendor=OpenAICompatVendor.VLLM,
    model_id="meta-llama/Llama-3.1-8B-Instruct",
    base_url="http://vllm.internal:8000/v1",
    api_key=vault_secret,
)
backends = {
    "vllm-on-prem": (builder, openai_compat_capabilities, False),  # is_saas_egress=False
    ...
}

# Settings-driven default — the single-knob single-tenant case
model = default_openai_backend_builder()
```

The explicit `openai_compat_backend_builder(...)` is the multi-tenant
shape: each on-prem endpoint gets its own backend id, its own
`base_url`, its own `api_key`. The settings-driven
`default_openai_backend_builder()` is the convenience path — it reads
`openai_api_key` / `openai_base_url` / `openai_default_model` from
`Settings` and picks a vendor profile from the base URL host hint
(URL contains `ollama` → Ollama profile, `vllm` → vLLM, else
OpenAI). Both builders are **lazy**: pydantic_ai's `openai` provider
imports inside the closure, so a deploy that registers an OpenAI-compat
backend but never resolves to it never loads the `openai` wheel.

### `base_url` configuration model

The OpenAI-compat builder takes its endpoint and credential from one
of two sources, in order of authority:

1. **Per-tenant secret + per-backend builder.** A
   `openai_compat_backend_builder(base_url=..., api_key=...)` call
   constructs a closure that captures the values verbatim; the
   resolver registers it under a tenant-specific backend id and the
   tenant's `TenantModelPolicy.tiers` map points at that id. This is
   how a real multi-tenant deploy wires per-tenant on-prem endpoints
   — each tenant's `base_url` comes from its row in the tenants table
   (or from Vault, when the credential is per-tenant), the
   `api_key` from a Vault-issued per-tenant token. The builder never
   reaches into `Settings`.
2. **Settings-driven default.** `default_openai_backend_builder()`
   reads `OPENAI_API_KEY` / `OPENAI_BASE_URL` / `OPENAI_DEFAULT_MODEL`
   from process environment. On Helm deploys the chart's
   `agent.openai` block sets them (#5851): the key as a `secretKeyRef`
   only (to `agent.openai.secretName`, or to the Secret that
   `eso.agentOpenai.enabled` makes), the base URL and the model as plain
   values. It is separate from `agent.enabled`, which sets
   `ANTHROPIC_API_KEY`. The network policy blocks the endpoint until the
   operator opens it in `networkPolicy.extraEgress`
   (`deploy/values-examples/README.md`, "OpenAI-compatible model
   endpoint"). Empty `OPENAI_API_KEY` is fail-closed: the
   builder raises `AgentRunError` rather than starting a loop with no
   credentials. Use this only when the whole deploy talks to one
   OpenAI-compat endpoint — the moment you need per-tenant routing,
   switch to builder #1.

### Egress + the `is_saas_egress` flag

The resolver's egress check (`allow_egress=False` refuses any backend
flagged `is_saas_egress=True`) is honoured uniformly across backend
kinds: OpenAI SaaS at `api.openai.com` is `is_saas_egress=True`, an
on-prem vLLM / Ollama / VCF PAIF endpoint is `is_saas_egress=False`.
A no-egress tenant policy can route every tier through an
OpenAI-compat backend without tripping `EgressViolationError`, as
long as each registered backend's egress flag matches the endpoint's
actual posture. The flag is set at registration time, not derived
from the URL — operators are responsible for declaring the truth
about the endpoint they are pointing at.

### Failure mode unification

Every `ResolverError` subclass raised at `_build_agent` time is wrapped
in `AgentRunError` by `PydanticAgentRun._resolve_model`, so callers
catch the seam's one exception type regardless of which precise
resolver mismatch fired. The original `ResolverError` is preserved as
`__cause__` so an operator's log read sees the policy detail.

## VCF Private AI Foundation backend (G11.5-T4 #1078)

VCF Private AI Foundation (PAIF) is VMware's air-gapped on-prem
inference platform — the **zero-egress** target the Initiative #806
DoD names. PAIF reuses the OpenAI-compat seam from #1077 with two
deviations that matter:

1. **Non-standard sub-path.** PAIF mounts the OpenAI-compatible
   API at `/api/v1/compatibility/openai/v1/` (Broadcom developer
   docs — pinned as `VCF_PAIF_OPENAI_COMPAT_BASE_PATH`), not the
   bare `/v1` vLLM exposes or the `api.openai.com/v1` SaaS shape.
2. **OpenID bearer auth.** PAIF requires an OAuth 2.0 / OIDC
   access token in the `Authorization` header — not an API key.
   The Broadcom developer docs name Authorization Code with PKCE
   as the preferred interactive grant; for the backplane (a
   service-to-service caller), the bundled OIDC provider runs the
   `client_credentials` grant against the IdP's token endpoint.

The wire format is OpenAI Chat Completions verbatim, so the
`OpenAIChatModel` + `OpenAIProvider` stack from #1077 is reused. The
PAIF profile (`vcf_paif_chat_profile`) is bit-equivalent to the vLLM
profile — strict-tool-def off, multi-system on — because the underlying
PAIF engine is vLLM for chat completions (Broadcom techdocs;
embeddings use Infinity, CPU fallback uses llama.cpp, but only the
chat-completions surface is in scope for the agent runtime today).

### Bearer-token provider (lazy callable, not static api_key)

The auth pattern shape is the design decision worth understanding:

- The framework default would be to pass `api_key="<bearer>"` to
  `OpenAIProvider` and rebuild the provider whenever the IdP
  rotates the token. That works, but it re-instantiates the
  underlying `httpx.AsyncClient` on every resolver call —
  losing connection pooling and forcing a TCP+TLS handshake to
  PAIF on every agent run.
- `openai>=2.0` accepts `api_key: str | Callable[[], Awaitable[str]] | None`
  natively on `AsyncOpenAI`. The PAIF backend takes the
  `Callable` path: one long-lived `AsyncOpenAI` client wired with
  a token-provider callable that re-resolves on every request.
  Token rotation is transparent — no resolver rebuild required.

```python
provider = vcf_paif_bearer_provider(
    token_url="https://kc.airgap.local/realms/meho/protocol/openid-connect/token",
    client_id="meho-backplane",
    client_secret=vault_secret,
    scope="paif",  # optional
)
builder = vcf_paif_backend_builder(
    model_id="openai:meta-llama/Llama-3.1-8B-Instruct",
    base_url="https://pais.airgap.local/api/v1/compatibility/openai/v1/",
    bearer_token_provider=provider,
)
backends = {
    "vcf-paif": (builder, vcf_paif_capabilities, False),  # is_saas_egress=False
}
```

The bundled `OidcClientCredentialsTokenProvider` caches the access
token + an absolute monotonic expiry (`time.monotonic() + expires_in
- refresh_skew_seconds`) under a `threading.Lock` — concurrent
agent runs against the same provider don't double-post the grant.
`refresh_skew_seconds` defaults to 30 s: long enough to mask a slow
IdP, short enough not to waste most of a typical 5–15 min lifetime.

Why `client_credentials` and not Authorization-Code-with-PKCE (the
PAIF docs' "preferred" grant): the backplane is a service-to-service
caller, not an interactive user. Per-tenant authorization is enforced
one layer up — the tenant policy maps the tier to this PAIF backend —
not by per-call token issuance. A future per-tenant token mode would
supply a *different* `BearerTokenProvider` callable; the builder
surface stays unchanged.

Why no refresh-token plumbing: the `client_credentials` grant in
OAuth 2.0 does not return a refresh token (RFC 6749 §4.4.3). The
recovery path is "re-issue an access token by re-running the grant"
— exactly what `_fetch_token` does on cache miss.

### Settings-driven default

The convenience path mirrors `default_openai_backend_builder` /
`anthropic_backend_builder`:

```python
model = default_vcf_paif_backend_builder()
```

Reads `vcf_paif_base_url` / `vcf_paif_model` / the OIDC config
(`vcf_paif_oidc_token_url` / `vcf_paif_oidc_client_id` /
`vcf_paif_oidc_client_secret` / `vcf_paif_oidc_scope`) from
`Settings`. Fail-closed: any of the four required settings empty
raises `AgentRunError` naming every missing key — the operator's
fix is one `helm upgrade` away. Multi-PAIF deploys (per-tenant
routing to different appliances) construct each backend via
`vcf_paif_backend_builder(...)` explicitly and never touch the
settings-driven default.

### Egress posture (the on-prem invariant)

PAIF is on-prem by definition — the registration triple must
declare `is_saas_egress=False`. An air-gapped tenant
(`allow_egress=False`) routing every tier to a PAIF backend
resolves without tripping `EgressViolationError`. A regression
that mis-registered PAIF with `is_saas_egress=True` would
fail-close on resolve — the resolver enforces the egress flag,
not URL-parsing — proving the egress contract is end-to-end
robust regardless of which backend kind is misregistered.

### Token-acquisition failure modes

A separate typed error — `TokenAcquisitionError` — surfaces IdP
failures distinctly from `ResolverError`:

- IdP returns a non-2xx (invalid client id/secret, grant not
  enabled, IdP down): message names the IdP's `error` field
  when present (`invalid_client`, `invalid_grant`, …) so the
  operator's log read maps to a Keycloak / Okta / Authentik
  client config without spelunking through logs.
- IdP returns 200 with a malformed body (no `access_token` or
  `expires_in`): typed error rather than silent fallthrough to
  `None`.
- Network unreachable: same typed surface, with the underlying
  `httpx.HTTPError` preserved as `__cause__`.

`TokenAcquisitionError` is deliberately **not** wrapped in
`ResolverError` because it is a runtime condition (token endpoint
down, secret rotated out-of-band) discovered after resolve, not a
configuration mismatch discovered at resolve time. The agent loop
surfaces it as the terminal `AgentRunEventKind.ERROR` event with the
typed reason preserved.

### Cross-repo deployer recipe

Operator-facing setup — provisioning the OIDC client in the IdP
realm, the Helm values for the OIDC env vars, the
per-environment values pattern — is at
[`docs/cross-repo/vcf-paif-deployment.md`](../cross-repo/vcf-paif-deployment.md).
That doc is the consumer-facing handshake spec; this section is
the architecture grounding it links back to.

## Testing

- `backend/tests/test_agent_tool_audit.py` — one audit row per agent tool
  call (#4234): a succeeding run, a run that fails before any dispatch,
  arguments that fail validation, the classes after the wrapper cutover,
  fail-closed on an audit write failure, and `ended_at` on succeeded,
  failed and cancelled runs.
- `backend/tests/test_agent_run.py` — unit tests against a deterministic
  `FunctionModel` (no network): the loop calls `call_operation` against a
  seeded typed op, the turn budget caps a runaway loop, `output_type` is
  validated, the operator is threaded into tool calls, the default model
  factory fails closed without a key, and (T3) a toolset-driven definition
  registers the resolved tools, a meta-tool omitted from the spec is absent
  from the model's surface, and a `read_only` identity gets an empty surface.
- `backend/tests/test_agent_model_resolver.py` (G11.5-T1 + T2) — unit
  tests for the per-tenant tier→Model resolver: a tenant policy picks
  the configured backend per tier; a no-egress tenant refuses a SaaS
  backend; a no-tools backend is refused; the default-tenant policy
  routes every tier to Anthropic; the Anthropic builder fails closed
  without a key; an unknown backend id raises
  `BackendNotConfiguredError`; the `PydanticAgentRun` seam routes
  through the resolver when both a resolver and a `tier` are set,
  falls back to the factory otherwise, and wraps `ResolverError`s in
  `AgentRunError`. G11.5-T2 adds: Bedrock capability flags declare
  `tool_format="converse"`; `default_bedrock_backends()` registers the
  `bedrock-anthropic` id and builds a `BedrockConverseModel`; the
  Bedrock builder fails closed when boto3 cannot resolve a region; an
  air-gapped tenant refuses the default (SaaS) Bedrock registration
  but routes through a PrivateLink-flagged sibling registration
  cleanly; a tenant policy can split tiers across Anthropic + Bedrock
  by layering both default registrations.
- Output limit (#3997) — `test_agent_run.py` and
  `test_agent_model_resolver.py` each send one real request through the
  `anthropic` SDK with only the HTTP transport replaced
  (`tests/_anthropic_request_capture.py`). They check that both
  Anthropic builders send `max_tokens == 4096` by default, not
  streamed, and that `AGENT_MAX_OUTPUT_TOKENS=8192` reaches the
  request. `test_settings.py` checks the default, an override, and that
  a value outside [1, 128000] stops the start.
- `backend/tests/test_agent_model_backend_setting.py` (#5850) — the live
  invoker with `AGENT_MODEL_BACKEND`: direct, scheduled and streamed
  runs finish on a fake OpenAI-compatible server that answers "model not
  found" for any name but the bare one, no request goes elsewhere, and
  the run row and audit names are the endpoint's model; the default
  setting still runs on Anthropic; a missing key fails with no request;
  the tier map, the prefix handling and the setting check.
- `backend/tests/test_agent_openai_compat_backend.py` (G11.5-T3) — unit
  tests for the OpenAI-compat builder, per-vendor profile dispatch
  (OpenAI / vLLM / Ollama), the air-gapped + on-prem registration path,
  the settings-driven default builder's host-hint heuristic, and
  fail-closed posture without `OPENAI_API_KEY`. One test sends a real
  openai SDK request and checks its URL, `Authorization` header and body.
- `backend/tests/test_agent_vcf_paif_backend.py` (G11.5-T4) — unit tests
  for the VCF PAIF builder and the bundled OIDC token provider: the
  vLLM-equivalent profile flips strict-tool-def off; the `client_credentials`
  grant body is form-encoded with the right parameters; the cached access
  token survives the skew window and gets re-acquired past it; IdP
  non-2xx + malformed-200 + network errors surface as `TokenAcquisitionError`;
  the air-gapped tenant resolves all three tiers to PAIF with **zero**
  SaaS-host traffic; a mis-flagged `is_saas_egress=True` PAIF registration
  still fails closed for an air-gapped tenant; the settings-driven default
  fails closed naming every missing setting. The zero-traffic check uses
  two guards: `respx` for plain `httpx` (the token fetch) and
  `no_httpx2_egress` for `httpx2` (the openai SDK). A self-test proves the
  `httpx2` guard catches an SDK request. Other tests send one real SDK
  request (base URL plus IdP token) and check that the SDK client trusts
  the CA file named by `SSL_CERT_FILE`.
- `backend/tests/_httpx2_capture.py` — shared test helpers. The `anthropic`
  1.x and `openai` 3.x SDKs send with `httpx2`, which `respx` cannot see.
  The helpers patch `httpx2.AsyncHTTPTransport` to capture the request the
  real SDK built, or to fail a test that sends one. They also read the SSL
  context an SDK client uses. `test_operations_ingest_anthropic_client.py`
  uses them to check that the spec-ingest client really sends our
  `max_tokens`, uses the 120-second timeout, and retries exactly once.
- `backend/tests/test_agent_toolset.py` — unit tests for the resolver /
  adapter directly (no model run): the spec ∩ identity-perms intersection
  (including the read_only-floor exclusion), operator threading, tool input
  schemas reflecting the meta-tool schemas, the connector allow-list yielding
  a `ModelRetry`, and spec validation. The #3737 tests pin the `{}` surface
  and the legacy `None` two-tool surface, and cover missing versus disabled
  outcomes, the call-time role re-check, MCP schema enforcement, MCP handler
  reuse, and JSONFlux handles passing through unchanged. The #3759 tests
  cover the opt-in context tools (schema, role floor, the run's tenant
  reaching the real MCP handlers, refused URIs, tenant- and owner-scoped
  reads, `not_available` and `output_too_large` omissions) and the hosted
  context (tool-aware band, conventions through the preamble seam,
  over-budget omissions, system prompt kept first, legacy runs unchanged).
- `backend/tests/test_agent_toolset_discovery.py` (#4233) — the connector
  list follows the `connectors` allow-list; `meho_status` drops the
  MCP-session fields, refuses arguments, and needs `OPERATOR`; an agent run
  with no connector id in its prompt lists the connectors, picks
  `linux-ssh-1.x`, and calls `linux.about`.
- `backend/tests/integration/test_agent_run_anthropic.py` — opt-in
  real-Anthropic loop (skipped unless `ANTHROPIC_API_KEY` is set; marked
  `slow`). Proves the seam drives a live model that calls a real operation
  end to end.
- `backend/tests/test_agent_invocation.py` (T4) — the invoker + seam event
  stream against a `FunctionModel`: sync blocks and returns, a long sync run
  converts to async, async returns a handle then poll succeeds, poll reads
  the durable row after store eviction, the event stream emits turn /
  tool-call / tool-result / final, and the missing / cross-tenant / disabled
  error paths.
- `backend/tests/test_api_v1_agent_runs.py` (T4) — the REST surface end to
  end (sync 200, async 202 + poll over an httpx ASGI loop for the durability
  contract, SSE frames, RBAC 403, tenant-scoping 404s, disabled 409, durable
  row persisted).
- `backend/tests/test_mcp_tools_agent_runs.py` (T4) — `meho_agents_run` +
  `meho_agents_run_status` round-trip, error mapping, and operator-role
  visibility.
- `cli/internal/cmd/agent/run_test.go` (T4) — the `run` / `run-status` /
  `run-events` verbs against an `httptest` server (path builders, sync +
  async rendering, SSE frame parsing with heartbeat skipping).

## Known issues / future work

- `AgentRun.stream` (T1) ships a minimal single-chunk contract (it awaits the
  run and yields the final answer). The richer turn / tool-call / final
  stream is `AgentRun.stream_events` (T4), consumed by the SSE route. Pure
  token-by-token (intra-turn) streaming via the framework's `run_stream`
  per-part deltas is not surfaced — node-level events are the granularity.
- The T4 invocation surface maps a definition's persisted `output_schema`
  (JSON Schema) to a free-text run, not a validated structured output: the
  invoker passes `output_type=None`, so a run with a stored output schema
  returns its loop's free-text answer recorded as `{"text": ...}`.
  Synthesising a runtime Pydantic model from JSON Schema is the seam's
  `output_type` contract, deferred — see `AgentInvoker._to_agent_definition`.
- The run store is per-worker in-memory: a background async run anchored in
  one worker's store is not visible to (or pollable from a still-in-memory
  task on) another worker, though the durable `agent_run` row makes poll
  work cross-worker. Cancellation of an in-flight loop is the T6
  `cancel_run` path (records durable intent); wiring the loop to observe it
  at a turn boundary is future work.
- Cancellation propagation parent→child is not wired: a running child does not
  observe the *parent's* `cancel_run` at a turn boundary and stop. The child's
  own lifecycle is finalized (below), but a cancel issued against the parent
  while a child is mid-loop only terminates the parent — a separate task. (A
  child row already in a terminal state when the finalizer runs — e.g. a direct
  cancel against the child — is handled: the finalizer swallows the resulting
  `IllegalTransitionError`.)
- The identity-permission side of the toolset intersection is the tenant
  role. The per-op grants of the agent permission model do not decide
  which tools register; they apply per call in the dispatcher's policy
  gate. So a
  tool can be on the agent's surface while a grant denies the op it calls.

## References

- Goal #800 (G11 agentic ops runtime); Initiative #802 (G11.1); Tasks #808
  (T1 seam), #809 (T2 agent_definition), #810 (T3 toolset resolution),
  #811 (T4 invocation surface), #812 (T5 composition), #813 (T6 `agent_run`
  record).
- Pydantic AI: agent concepts (`UsageLimits`, `run`, `deps`/`RunContext`,
  `output_type`, budget-aware sub-runs via `usage=ctx.usage`), tool
  registration (`Tool.from_schema`, the `tools=` constructor arg, `ModelRetry`),
  Anthropic model + provider.
- Grounding: `operations/dispatcher.py` (`dispatch`), `operations/meta_tools.py`
  (`call_operation`, `list_operation_groups`, `search_operations`),
  `mcp/registry.py` (`role_at_least`), `auth/operator.py`; composition cap
  precedent `operations/composite.py` (`composite_depth_var` +
  `Settings.composite_max_depth`) and `operations/agent_run.py`
  (`create_run(parent_run_id=...)`).
