# Dispatch request preview (read-only would-be HTTP request)

**Initiative:** #1666 — G0.24 v0.13.0 log-sentry extended dogfood hardening
**Task:** #1683 — expose the literal would-be HTTP request for a dispatch

## Overview

When an ingested-L2 **write** dispatch fails upstream (a gh-rest `422`
validation failure, a `403` scope rejection), an operator needs to read
back *what meho actually put on the wire* to diagnose it. They cannot get
that from the audit trail: the operation audit persists only a **hashed**
`params_hash`, never the resolved method / path / body. The hash is an
intentional privacy + row-size choice — full args may carry secrets, and
the read-broadcast safety note in `mcp/tools/docs.py` depends on the raw
query never reaching the feed. During the #1656 dogfood the consumer had
to "bisect payload shapes from the outside" to discover the request body
was being sent wrapped (`{"body": {...}}`), because nothing inside meho
exposed the constructed request.

The **dispatch request preview** closes that gap with the lowest-friction
shape consistent with the dumb-substrate posture: a read-only path that
resolves an op + params to the literal request and **returns** it —
`{method, resolved_path, query, redacted_body}` — instead of sending it.
It is the observability counterpart to the two functional siblings in the
same Initiative:

- **#1656** (T5) — unwrap the ingested requestBody container on the wire
  (the bug whose payload shape this surface now makes visible).
- **#1649** (T4) — map upstream `403` / `422` to a structured connector
  error with actionable detail.

This surface is **request-time observability, not a new persisted-secret
surface**: nothing is written to the audit row, the `params_hash` design
is untouched, and the body is redacted through the **same**
connector-boundary pipeline the response path uses.

## Scope

In scope: the literal would-be request for an `source_kind='ingested'`
op, redacted, returned without sending. Plus, for a non-ingested op in a
governed approval tier (`safety_level='destructive'` #3198, or a
**non-credential-class** `requires_approval` op #3312 — a credential-class op
like `vault.kv.put` stays `unavailable` because its secret rides in the
params), a **synthetic preview** — a params-bound projection (the hash
binding) plus the reused park-time `proposed_effect` (`_composite_preview.py`,
egress-free). Its `redacted_body` is a safe view of the params, not a copy
(see Redaction below).

Out of scope (honouring #1683's dispositions):

- **No persisting the raw body.** `params_hash` stays the audit field.
- **No replay.** Inspecting a *would-be* request only; re-dispatching a
  past audited request is a separate governance concern (Goal #1651).
- **Non-ingested ops outside the governed tiers.** A `typed` / `composite`
  op runs a Python handler (which may make zero or many HTTP calls) and has
  no single literal HTTP request — unless it is `destructive` or a
  non-credential-class `requires_approval` op (above), the preview returns
  `status="unavailable"` rather than fabricating one.
- **Error-echo on the dispatch path** is deferred (see Known issues).

### Typed writes, behind the `PREVIEW_TYPED_WRITES` switch (#5074)

The backplane switch `PREVIEW_TYPED_WRITES` (an env var, off by default)
widens the synthetic preview to more typed writes. It changes what an agent
sees, so it stays off until a before-and-after measurement shows it helps.

- **Off (the default):** the rules above hold, for the answers and for
  the tool texts. A typed or composite op previews when it is destructive,
  or when it needs approval, is not a credential-class op and is not
  `targets.register` at its built-in risk level. Every other one answers
  `unavailable`.
- **On:**
  - A typed or composite op that is not a read previews, also when it does
    not carry `requires_approval`. Example: `msad.ou.create` runs at once
    only from the web interface. A call with a token (CLI, MCP, an agent)
    waits for approval. A `safe` typed op that needs no approval stays
    `unavailable`, also a write such as `gh.composite.issue_create`.
  - A credential-class op with its own preview builder previews too.
    Example: `keycloak.user.reset_password`. The preview shows only the
    builder's plan as `proposed_effect`. `redacted_body` is `null`: the
    params are never copied. `params_digest` (a keyed digest of every param
    value) keeps `preview_hash` bound to the params.
  - A credential-class op with no builder of its own stays `unavailable`,
    unless it is destructive. A destructive credential write without a
    safe preview of its own previews too. It shows the redacted params and
    a `preview_hash`.
  - The plan (`proposed_effect`) shows only when the safe preview builds
    one.
  - Destructive and approval-gated ops give the same answer and the same
    hash as with the switch off.
  - The `preview_operation` tool text says the new rule (full and short
    text). The registered text is the "off" text, so the reference docs
    show it.
  - **What the call does.** Each of the 16 ops that got their approval
    mark with their level move registers a short text next to its
    handler, with `operations/effect_sentence.register_effect_sentence`. Its card has
    `what_it_does` and `params_echo` (the params, with each default the
    call will use; `{}` for a call with no params). The text says what the
    call sends, what MEHO checks before it sends, and "MEHO cannot undo
    this change." when the op declares `cannot_be_undone`. The text of
    `pfsense.route.static.add` shows the network address and the
    description as MEHO sends them. A text that says only that MEHO refuses
    the call (a `winsrv.localuser.set` with only a name, a
    `mssql.backup.database` with a database name that MEHO does not take)
    has no undo sentence. It promises
    nothing about what the target does later. The params go through the
    secret rule and the tenant's redaction rule first; the defaults are
    built from that result. The card of `mssql.backup.database` shows the
    database name after these rules. It decides whether MEHO refuses the
    name on the name as the caller wrote it, as the handler does
    (`_backup_card` in `connectors/mssql/ops_backup.py`). Nothing is read
    from the target. The approval
    request always holds this card. The agent gets it only while the
    switch is on. Off, the agent's preview and its read of the approval
    request (REST and MCP, list and single read) are the generic params
    echo (`proposed_effect_for_agent`).
- **Params that make a call wait** (`declare_wait_when_set`) do not
  change this rule. `preview_dispatch` decides whether the op previews
  before it raises the descriptor for such params. So with the switch off,
  `targets.register` with `flight_recorder_capture` stays `unavailable`.
- **Approver and agent.** A preview builder gets `ctx.agent_preview=True`
  when it runs for the agent's `preview_operation`, and `False` for the
  approval request. A builder may show the approver more. Example: the
  `changes` map of `targets.update` is always on the approval request,
  and in the agent's preview only with the switch on.
- **Code:** `_is_previewable` and `is_credential_builder_op` in
  `operations/_request_preview.py`; the tool text in
  `mcp/tools/_preview_typed_writes_text.py`. Tests:
  `tests/test_operations_preview_typed_writes.py`, and
  `tests/test_preview_tool_text_is_true.py`: it reads the tool text (full
  and short) with the switch off and on, asks the agent preview of every
  built-in typed or composite operation, and checks the answer against
  the text. A preview counts only as `status="ok"` with a `preview_hash`,
  from a valid input (the params of `tests/test_effect_sentences.py` or
  the first example of the op's own schema). An op with no such input
  gets its own test, which names each error it accepts and why. The kinds
  that get no preview come from the code: the credential classes (an op
  that writes, makes, reads or uses a credential),
  `operations/preview_needs_switch.py` (`targets.register` at its built-in
  risk level, named in the text while the switch is off) and, with the
  switch on, a `safe` op that needs no approval. The test also raises the
  risk level of `targets.register` to `destructive`, the way an admin
  does, and checks that it previews.

## Key types

- `meho_backplane.operations._branches.IngestedRequest` — a frozen
  dataclass holding the artefacts a `source_kind='ingested'`
  dispatch puts on the wire: `method`, `path` (placeholders substituted
  *and* the connector's `mount_op_path` prefix applied), `query`
  (the httpx `params=` value, or `None`), `body` (the **raw**,
  unwrapped JSON request body, or `None`), and `headers` (the
  header-located params bucket forwarded to the transport as
  `extra_headers=`, or `None`). The preview envelope surfaces the first
  four; `headers` is consumed by `dispatch_ingested` only.
- `meho_backplane.operations._branches.resolve_ingested_request(...)` —
  the single source of truth for "what method/path/query/body does an
  ingested dispatch send". Shared verbatim by `dispatch_ingested` (which
  then *sends* it) and the preview (which *returns* it), so the previewed
  request can never drift from the real one.
- `meho_backplane.operations._request_preview.preview_dispatch(...)` —
  the read-only orchestration. Mirrors `dispatch`'s Steps 1–3 (parse
  connector id, look up descriptor, validate params) and Step 5 (resolve
  connector instance), then resolves the literal request and redacts the
  body. Returns a structured envelope; never sends, never audits, never
  parks.
- `meho_backplane.operations.meta_tools.preview_operation(...)` /
  `PreviewOperationBody` — the shared meta-tool funnel both transports
  call. Same `{connector_id, op_id, target, params}` argument shape as
  `call_operation` (so an operator re-issues the exact failed arguments).

## Control flow

```text
preview_operation(operator, {connector_id, op_id, target, params})
        │  (REST POST /api/v1/operations/preview, MCP preview_operation)
        ▼
resolve target by name (resolve_target) — in-memory fqdn override only;
        │  NO audit_target_id contextvar bind (no audit row to enrich)
        ▼
preview_dispatch(operator, connector_id, op_id, target, params)
        │
        ├─ parse_connector_id → (product, version, impl_id)
        ├─ lookup_descriptor → None ? → status=error error_code=unknown_op
        │       (or unknown_connector; op_miss_result, #4031; a visible
        │       ingested licence read that is off → license_read_off)
        ├─ ingested op whose path names licences ? → status=error
        │       error_code=license_read_off (same answer and order as /call;
        │       the read never runs, see spec-ingestion.md)
        ├─ target is None and descriptor_requires_target ? → status=error
        │       error_code=target_required (same answer and order as /call, #4139)
        ├─ the target's connector does not have the op's handler ? → status=error
        │       error_code=target_connector_mismatch (same answer and order as
        │       /call: before the catalog choice and before the check before
        │       the wait for approval, no audit row, #5948)
        ├─ the target's known version is outside its connector's
        │       supported_version_range ? → status=error error_code=no_connector
        │       (same answer and order as /call; the error names the range;
        │       no audit row; operations/_target_version_range.py)
        ├─ choose_catalog_for_target → sibling fits ? → use the sibling (#3600)
        │       → refused ? → status=error error_code=unqualified_target_version
        │       (same reason and target fields as dispatch, no audit row, #4984;
        │       a composite is refused here when the target is outside its
        │       connector's composite_supported_version_range)
        ├─ params carry reveal_secret: true ? → the checks of the call before
        │       its policy gate, with the call's own function
        │       (dispatcher.stop_before_gate): wrong params → the audit row
        │       cannot be stored → over the per-minute limit → all slots of
        │       the limit on calls at the same time are taken → the reveal
        │       does not come from a console value page. The first one that
        │       stops the call is the answer (same answer and order as /call;
        │       no audit row, both limits only read; see "A preview with
        │       reveal_secret")
        ├─ not previewable (see _is_previewable: ingested, OR destructive,
        │       OR requires_approval AND not credential-class) ?
        │       → status=unavailable (not_ingested)     ◄── governed tiers pass (#3198/#3312)
        ├─ validate_params → errors ? → status=error error_code=invalid_params
        │       (first the rule of every call: a text param with a NUL character is
        │       bad input, operations/param_text_rule.py; validator=nul_character)
        │       (InvalidOpSchemaError ? → status=error error_code=invalid_op_schema, #3095)
        ├─ params_check_errors → a problem ? → status=error error_code=invalid_params
        │       (the op's own check from register_params_check; validator=params_check)
        │       (params_errors: when only maxLength failed, the check runs too and
        │       its problem replaces the length error on the same field)
        ├─ resolve_connector_or_label → label ? → status=error (no_connector /
        │       ambiguous_connector)
        ├─ source_kind != 'ingested' (governed tier) ? → build_composite_preview:
        │       COMPOSITE method + op_id path + redacted params, hashed, PLUS the
        │       reused park-time proposed_effect (build_proposed_effect, no connector)
        ├─ get_or_create_connector_instance(cls)   (cached singleton)
        ├─ resolve_ingested_request(...)   ◄── SAME resolver dispatch_ingested uses
        │       → IngestedRequest{method, path, query, body}
        └─ body is not None ?
               → apply_connector_boundary_redaction(body, connector_id,
                     tenant, op).redacted   ◄── SAME pipeline the response path uses
        ▼
{status: ok, op_id, connector_id, source_kind, method,
 resolved_path, query, redacted_body, preview_hash,
 safety_level, registered_level, requires_approval,
 policy_verdict, policy_reason   ◄── #3973 / #4923 / #8077
 [, proposed_effect | plan_shown, plan_note]}
```

After the descriptor lookup, every envelope — `ok`, `unavailable`, and the
`error` statuses after the lookup — gets the governance fields (#4923):
`safety_level` (the level in force), `registered_level` (#8077) and
`requires_approval`, and
`policy_verdict` / `policy_reason` from the same `policy_gate` the
dispatcher runs at Step 4, called with `decide_only=True`. The verdict is
what MEHO would do with this call for this caller and this target:
`auto-execute` (runs at once), `needs-approval` (waits for a second
person), or `deny` (refused, with the reason). The `unknown_op` /
`unknown_connector`, `license_read_off` and `target_required` envelopes
have no governance fields. The `target_connector_mismatch` (#5948) and
`unqualified_target_version` (#4984) envelopes have no fields either: like
the real call, the preview stops there, before the params check and the
policy gate.

The HTTP transport (`HttpConnector._post_json` / `_request_json`) is
**never** called: there is no network egress, no audit row, no broadcast
event, no policy-gate park. "No audit row" means no row for the
operation. The request that asks for the preview is audited like any
other request: by default the REST route and the MCP tool call each write
one request row (for REST, `http.post:/api/v1/operations/preview`). With
`AUDIT_WRAPPER_ROWS_RETIRED=true` a preview is routine and writes no row,
unless it is refused (see [request-usage.md](request-usage.md#retiring-the-wrapper-rows)). The synthetic-preview branch keeps this
contract — it reuses `build_proposed_effect` with **no connector instance**,
so a pure builder (e.g. `vault.kv.delete`) populates while a live-read
blast-radius builder declines rather than dialling out. A declined plan is
not silent (#4028): the envelope carries `plan_shown=false` and a plain
`plan_note` that says the plan is built at send time and shown on the
approval request. Only `k8s.apply` reads its target in a preview, with
`K8S_APPLY_PREVIEW_DRY_RUN` on (the default; `register_preview_target_read` in
`_preview.py`; see [connectors-kubernetes.md](connectors-kubernetes.md)).
Its builder sends a dry run: every request that can change something
carries `dryRun=All`, and the only other requests are `GET` reads of the
cluster's API list (`/version`, `/api`, `/apis` and the group paths). With
the switch off, no preview contacts its target. The builder gets the
target's connector only for a caller with the role Operator or higher whom
the policy gate does not refuse. The build has
`TARGET_READ_TIMEOUT_SECONDS` (10 seconds); after that the envelope carries
`plan_shown=false` and the time-out note. Such a preview writes one audit
row of the class read (`operations/_preview_audit.py`): `event_class`
`operation_execution`, `method` `PREVIEW`, `path` the op id,
`payload.op_class` `read`, with the caller, the tenant, the target and the
number of documents. It writes this row also on a time-out or a failed
login, and in both audit modes; with the wrapper rows retired the wrapper
then adds no row, and with them kept it adds its request row as before.
When the builder says that it could not check every part
(`preview.not_checked`), `plan_shown` is false next to the
`proposed_effect`, and the console and `meho operation preview` show the
plan with the `plan_note`. The policy gate (dispatch Step 4) runs in **decide-only**
mode (#4923): it returns the verdict and writes nothing — no audit row, no
approval request, and no standing-grant use. A service principal whose
standing grant would clear the call sees `auto-execute`, but the grant is
not used until the real call. MEHO makes no delete grant, so no grant
covers a `destructive` call, and its preview says that it waits for
approval.

**Steps (#5492).** A multi-step operation checks MEHO policy again before
each write step, so a grant on the operation alone does not let it run.
When the gate says `auto-execute`, the preview also checks the steps the
connector lists for the operation (`governed_subops_for`, the list behind
`GET /api/v1/operations/governed-subops`), in `_preview_steps.py`. Every
list declared for the operation counts, and each step is checked on the
connector of the call and on the connector its list names; the stricter
answer counts (see [policy.md](policy.md)). It
skips each step whose stored row (the one the tenant's call would use: its
own row first, then the built-in row) declares the effect `read`, no
change of rights and no credential write or mint
(`is_declared_read` in `operations/declared_effects.py`); the step's id
does not decide, and a step with no row or no declared effect is checked.
It runs the same decide-only gate on each checked step, at the level of
the step gate's step check (`stricter_step_check` in
`operations/step_level.py`): before the call runs, the stored row of the
step's operation stands in for what its handler declares. A declared read step
whose class writes or makes a credential is checked too
(`writes_a_credential`), because the step gate makes it wait
(`apply_step_policy`). For an agent's call the declared read steps are
checked too (`declared_read_steps` in `operations/write_steps.py`), each
at its own level, because an agent grant can ask approval for a read alone
or refuse it (#8027). A read step counts like a write step: a read step
that a `deny` grant meets, or that no grant covers, makes the preview
`deny`, as the step gate refuses it. A step is a read only when
the connector of its list and the connector of the call both declare it
one. A denied step makes the verdict `deny`; a step that
would wait makes it `needs-approval`, and the reason names those steps.
A step that is itself a multi-step operation with its own list is
checked the same way, at every level, and each operation only once, so
a list that loops back cannot run forever. The step check runs on every
instance.
The list has every step the operation may run, also reads sent as `POST`
and the steps of every way the connector can do the work. The preview
cannot tell which ones the call will run, because it never contacts the
target. So it can say "waits" for a call that then does not need a step,
but it never says "runs at once" for a call whose step would wait.
The preview does not know the params of a step either. A step that is a
Keycloak write waits only in a protected realm (MEHO's own login realm,
`master`, the admin realm of the target). When the policy lets such a
step run, the preview says "waits", and the reason names the step and
says both cases in one line: in an ordinary realm the realm check lets
it pass and the other checks of the call still apply, in a protected
realm a person approves it. Both
surfaces stay `OPERATOR`-gated at the route / tool layer.

## Envelope shape

| `status` | meaning | extra fields |
|---|---|---|
| `ok` | request (or synthetic preview) resolved | `method`, `resolved_path`, `query` (object/null), `redacted_body` (object/null), `source_kind`, `preview_hash` (#3197 — SHA-256 over the resolved-request projection; the caller presents it on a `destructive`-tier `call_operation` and the dispatcher recomputes + matches it before parking the approval), and — on a governed-tier synthetic preview whose builder populated — `proposed_effect` (#3312, the reused park-time effect block; unhashed, so it never perturbs the `preview_hash` binding). Every synthetic preview also carries `plan_shown` (#4028): `true` with `proposed_effect`, or `false` with a plain `plan_note` when the builder needs the target and declined (both unhashed). Plus the four governance fields below |
| `error` | structured failure | `error` (`"<code>: …"`), `extras.error_code` (`unknown_op` / `unknown_connector` / `target_required` / `unqualified_target_version` / `target_connector_mismatch` / `invalid_params` / `invalid_op_schema` / `no_connector` / `ambiguous_connector` / `refused_before_approval` / `dispatch_error`) + per-code detail (`invalid_op_schema` carries `extras.missing_ref`, #3095; `unknown_op` carries `extras.connectors_with_op`, #4031). Every code except `unknown_op` / `unknown_connector` / `target_required` / `target_connector_mismatch` / `unqualified_target_version` also carries the four governance fields below |
| `unavailable` | not an HTTP-ingested op **and** not previewable in a governed tier (destructive, or non-credential-class requires_approval — a credential-class op like `vault.kv.put` stays here so its secret params never surface). With `PREVIEW_TYPED_WRITES` on, a destructive credential write previews with the redacted params and a `preview_hash`, and the plan shows only when the safe preview builds one | `source_kind`, `extras.error_code=preview_unavailable`, `extras.reason=not_ingested`, plus the four governance fields below |

An ingested operation whose path names licences, with any HTTP method,
answers `error` with `extras.error_code=license_read_off` and no
governance fields: it never runs (see `spec-ingestion.md`, "Ingested licence reads stay off").

An ingested operation whose target resolves to a connector class that
does not accept ingested operations answers `error` with
`extras.error_code=ingested_ops_not_accepted`, like the call. One whose
import name is not a name that class registers answers
`imported_under_another_name`, like the call (see `spec-ingestion.md`,
"Which connector class ingested operations run on"). One whose stored row
may lack the catalog's rules for its label answers `unknown_version_label`
or `rules_not_applied`, like the call (see `spec-ingestion.md`, "Rules
version of an import label").

**A preview with `reveal_secret`.** A call with `reveal_secret: true`
returns secret values only from a value page of the web console, and every
other such call is refused (see [redaction.md](redaction.md)). The preview
of such a call gives the answer of the call. It runs the checks that the
call runs before its policy gate, in the order of the call, with the
functions the call uses:

1. An `op_id` whose answer could not be delivered: `receipt_too_large`.
2. A blocked login, then a MEHO instance that stops
   (`dispatcher.new_call_refusal`): `principal_blocked`,
   `meho_shutting_down`.
3. The op and the target, as for every preview.
4. The checks between the catalog choice and the policy gate
   (`dispatcher.stop_before_gate`, the one function of the call and of this
   preview):
   - wrong params: `invalid_params` (or `invalid_op_schema`), with the
     call's text, the first ten errors and `validation_errors_suppressed`.
     An op that forbids the flag (`vault.kv.read_hidden`) answers here;
   - an audit row that cannot be stored: `audit_row_invalid`;
   - the per-minute limit: `rate_limited` with `kind: "rate"`;
   - the limit on calls at the same time: `rate_limited` with
     `kind: "concurrency"`;
   - a reveal that does not come from a console value page: `denied`, with
     the `error` text, `extras.reason_code` and `extras.reason` of the
     call's refusal (`agent_reveal_refused` for an agent and a hosted agent
     run, `reveal_console_only` for a person's token and a service login).
5. The check of the session's MCP profile. The call makes it in its policy
   gate, so it comes after the checks above.

The first check that stops the call is the answer of the preview, with the
`error` text and the `extras` of the call (`_stop_of_the_call` in
`operations/_request_preview.py`). What is different from the call:

- A preview has no status `denied`. A refused preview answers `error`, and
  `extras.error_code` says what refused the call. A limit answers
  `rate_limited`, with `error_code`, `kind`, `limit` and
  `retry_after_seconds` also beside `extras`, as every preview over the
  per-minute limit has them. The output schema that `tools/list` sends for
  `preview_operation` lists the status `rate_limited`.
- The preview writes no audit row and makes no approval request.
- The per-minute limit counts the preview as one request, as it counts the
  call (`check_dispatch_rate_limit`), at the same place: after the params
  check and the audit row check. A call also takes one slot of the limit on
  calls at the same time (`acquire_dispatch_slot`). The preview takes no
  slot: it only reads that count (`dispatch_slots_retry_after`) and answers
  what a call would get.

When the reveal would be refused, the policy gate does not run, as it does
not run for the call. So `policy_verdict` is `deny` and `policy_reason` is
the text of the refusal, also when wrong params or the audit row stop the
call first. `safety_level` and `requires_approval` are the ones of the op,
without the raise of a reveal that waits. The MCP answer gets no team
knowledge block for `reveal_console_only`, like the call.

The Operations page of the web console sends the call that may return the
values. So its preview passes `console_value_page=True`, and a signed-in
person there gets the verdict of the gate, with the raised level of a
reveal of a secret read. When an earlier check stops such a preview (for
example wrong params), the two rules that raise the level of a call apply
before the gate is asked, as in the call: the reveal
(`raise_descriptor_for_reveal`) and a param that makes the call wait
(`raise_descriptor_for_params`). So `safety_level`, `requires_approval` and
`policy_verdict` beside the error are the ones of the repaired call.

The page checks such a preview in the order of its call (`_render_preview`
in `ui/routes/operations/routes.py`). First the ticket id of the form
(`work_ref`), with the check of the call: one that breaks the rule is a
`422`. Then the second sign-in: the page runs such a call only with a
second sign-in of at most 5 minutes; without one the call shows the link to
sign in again, and so does the preview. A ticket id that breaks the rule
stops every preview of the page with status `422` and the rule text, also
without `reveal_secret` or with `reveal_secret: false`. Every other preview
without `reveal_secret`, or with `reveal_secret: false`, is not changed.

When the op has its own check that runs before the wait for approval
(`_park_check_envelope` in `operations/_request_preview.py`), the preview
runs that check too. A refusal answers `error` with
`extras.error_code=refused_before_approval` and the same `error` and
`extras` the call would give, plus the four governance fields. See
`approvals.md`.

**`params_digest` (synthetic previews only).** A governed-tier typed /
composite preview also carries `params_digest`, a keyed hash of the full
params. `compute_preview_hash` includes it when present, so a value the
safe view of `redacted_body` hides still changes `preview_hash`. An
ingested preview has no digest and its hash is unchanged. See Redaction.

**Governance fields (#3973 / #4923).** Every envelope whose op resolved
carries, unhashed: `safety_level` (`safe` / `caution` / `dangerous` /
`destructive`), `registered_level` and `requires_approval`, `policy_verdict`
(`auto-execute` / `needs-approval` / `deny`) from the dispatcher's own
policy gate for this caller and target, and `policy_reason` (the gate's
reason, or `null` when it gives none — a person's call that runs at once).
`safety_level` is the level in force the policy gate decided with, and
`registered_level` the level of the operation's own row, as the approval
card holds them: `_level_fields` in `operations/_request_preview.py` fills
both with the card's own `stamp_card_levels`, so `safety_level` is never
below `registered_level` (#8077). This holds for every answer: a call that
runs at once, waits, or is refused. When a refusal comes before the policy
model and the gate keeps no level (an agent's `deny` grant, for example),
the preview works out the level with `call_level`, as the gate does; it
decides nothing. A multi-step operation registered at `caution` with a
write step previews `safety_level: "dangerous"`, `registered_level:
"caution"`.

`requires_approval` in the preview is not the stored setting: it is true
exactly when `policy_verdict` is `needs-approval`, and false for
`auto-execute` and `deny` (a refused call does not wait). So the two fields
never disagree. Before evoila/meho#8170 a `caution` operation that a token
call made wait still showed `requires_approval: false`.
The CLI prints them as one plain line, for example
"Risk level: dangerous. This call waits for approval." When the two levels
differ, the line names both: "Risk level: dangerous (registered at
caution)." The web console's preview shows the same. An older backplane
sends no `registered_level`; the CLI then reads the level in force from
`policy_reason` ("level in force: dangerous"). The line names no
approver: who may approve depends on the caller's role and the approve
rule (an admin may approve the own call, an Operator may not), and the
preview answer does not carry that. `meho policy explain` and
`meho approvals show` say who may approve. For an operation set to always
wait, `policy_reason` is "the operation is set to always wait for
approval". Why: before #4923 a
preview looked the same whether the call would run at once or wait for
approval, and an operator in a lab only found out with a second command
(`meho operation search --op-id`).

**No `policy_rule` and no `approvers`.** The governance fields hold
neither key, and the MCP `outputSchema` does not list them. The audit
row of the preview names the rule of the final answer
(`keep_preview_rule`). `meho policy explain` shows the rule and who may
approve.

Operator-input faults come back **inside** the envelope (not as
exceptions), mirroring the dispatcher's never-raises contract so the REST
route and MCP tool keep one uniform shape. Target failures
ride the envelope too (#136, completed by #2110; identical to `/call`): a
missing / empty / `name`-less target is `extras.error_code=target_required`,
a `target` of a wrong JSON type (e.g. `target: 12345`) is
`extras.error_code=target_invalid_type` (carrying `extras.received_type`), a
supplied-but-unresolvable name is `extras.error_code=no_target`, and a name
matching more than one target (alias collision) is
`extras.error_code=ambiguous_target` — the resolution codes carry the
candidate `matches`, and every mode is HTTP 200. The body models keep the
documented `string | object | null` schema for codegen while accepting any
JSON value at runtime (`_TargetArg` in `operations/meta_tools.py`), so no
target-failure mode returns a 4xx.

The shared resolver `resolve_ingested_request` deliberately *raises* on a
path-template fault — `KeyError` for an unsubstituted path var, `ValueError`
for a path value carrying a `.` or `..` dot-segment (#S04), `RuntimeError`
for a descriptor missing its method/path — because the **execute** path relies
on the dispatcher's generic `except` to convert them to a structured
`connector_error`. The preview path has no such wrapper, so
`_build_ingested_preview` catches exactly those three and maps them to a
`dispatch_error` envelope (#2066 / #S04). Before that wrap they escaped uncaught
and surfaced as MCP `-32603` / HTTP 500 — violating the never-raises contract
this table documents. `resolve_ingested_request` itself is unchanged (the
execute-path contract must keep raising), so the two surfaces stay aligned via
their respective wrappers, not a shared swallow.

The `ValueError` arm closes an in-path escape: reserved expansion (`{+var}` /
`{#var}`) keeps `/` literal, so a caller-supplied path value could otherwise
carry extra segments or a `..` dot-segment and address a different resource
than the op the governance/audit gate authorised (the gate keys on
`descriptor.op_id`, never the resolved wire path). `_substitute_path` rejects a
`.` or `..` dot-segment before encoding and the reserved safe set no longer carries
`?` / `#`, so a value can never open a query string or fragment either.

## Redaction

The body is redacted through `apply_connector_boundary_redaction(body,
connector_id=..., tenant=..., op=...)` — the exact seam
`dispatcher._apply_redaction_middleware` calls on the connector response.
It resolves the per-`(connector_id, tenant, op)` `RedactionPolicy`
(falling through to the conservative default) and runs the Tier-1 engine
(plus Tier-2 Presidio when the policy carries a `tier2` block). A body
value the redactor masks in a real response is masked identically in the
preview — no new raw-secret surface.

Note the engine matches on the **string value shape** (a bearer token /
JWT / labelled-credential string in a leaf value), not on the dict key
name: a bare `{"password": "…"}` field is not masked by the default
policy unless its *value* matches a named pattern; a `{"upstream_auth":
"Bearer eyJ…"}` value is. See `docs/codebase/redaction.md` for the
named-pattern catalogue and policy resolution.

**Credential write.** The preview of a call that `classify_op` names
`credential_write` shows each secret input as the fixed mark
`***REDACTED***`, in `redacted_body` and in `query`. It uses the same name
rule and the same mark as the echo of a waiting call
(`_scrub_secret_param_keys`, then the engine above). Each value under a
name that the shared secret-name rule marks is the fixed mark. This also
covers a text setting whose name holds a secret word, and the whole value
of an object or a list under such a name. A number under a name that names
the secret itself (`password: 4711`) is the fixed mark too. The method, the path and every
other input stay as they are. `preview_hash` also covers a keyed
digest (made with the server key) of the literal query and body. The digest
is not in the answer. A changed hidden value gives a new hash, and the hash
check refuses the old one. The dispatcher and the approval resume check
compare with the `preview_hash` of a preview they build again. A preview
sends no request, so the trace has no span of it. It writes no audit row
and no broadcast event, and its log line holds no input value. A hosted
agent run stores the answer it got, so it stores the mark too.

**Synthetic preview.** The `redacted_body` of a governed-tier typed /
composite op is the safe view `safe_params_view` builds
(`_composite_preview.py`), the same view the generic plan (`params_echo`)
shows, plus one schema rule:

1. Every value of a **free-form map** is replaced by `***REDACTED***` and
   its keys stay. A free-form map is a parameter the descriptor's
   `parameter_schema` types as an object without fixed `properties` (for
   example the OVF properties of an appliance deploy, typed
   `additionalProperties: {type: string}`), a key an object schema does not
   name, or a map the schema does not describe at all (fails closed). The
   top-level keys are the operation's parameter names and always stay;
   scalars and lists of scalars pass through; a list is walked with its
   `items` schema.
2. A value under a secret-shaped name (`password`, `client_secret`,
   `api_key`, ...) is masked (`_scrub_secret_param_keys`, the broadcast
   name check).
3. The connector-boundary value-shape engine runs on the result.
4. A parameter with a registered **card echo** (`register_card_param_echo`
   in `_preview.py`) is shown by its echo, in place of the value of
   steps 1-3. The `manifest` of `k8s.apply` is a list with one entry per
   document, and each entry holds only the document's identity:
   `{"kind": ..., "metadata": {"namespace": ..., "name": ...}}`
   (`_k8s_apply_manifest_identities`). The identity is read from the top
   of each parsed document, so the rest of the document is not walked; a
   field that is not a text is left out. The identity texts pass the
   shared hiding of the approval card, so a name that looks like a secret
   is the marker. When the echo cannot be built, the value is
   `***REDACTED***`.

The `preview_hash` still binds every value: the envelope carries
`params_digest`, the keyed params hash of the approval queue
(`compute_params_hash`, HMAC under the server key), and
`compute_preview_hash` includes it when present. Two previews that differ
only in a hidden value show the same `redacted_body` and bind different
hashes; the digest cannot be computed again from a guessed value without
the server key. The dispatcher and the approval resume check recompute the
hash by building the preview again, so they stay in step.

## Surfaces

- **REST:** `POST /api/v1/operations/preview` (`OPERATOR`), body
  `PreviewOperationBody` (same fields as `CallOperationBody`), response
  `PreviewOperationResponse` (typed for OpenAPI and the generated clients;
  only the keys the envelope carries are sent, and extra keys pass through).
- **MCP:** the `preview_operation` tool (`op_class="read"` — a read-only
  inspection, unlike `call_operation`'s `"tool_call"` envelope).
- **CLI:** regenerated from the OpenAPI snapshot (`cd cli && make
  snapshot-openapi && make generate`).
- **Console:** `POST /ui/operations/preview` in the operation drawer and in
  the run window. For a `destructive` op the run window has a preview step:
  the preview shows the `proposed_effect` and the `preview_hash`, and the
  run form sends that hash with the call (#5015). Editing the target or the
  params aborts a preview still in flight and clears the shown preview, so a
  late response cannot bring back a stale hash. A blank Target field sends
  no target, the same as the CLI and MCP: an op that needs no target
  previews and runs, and an op that needs one answers `target_required`
  (#5705).

## Dependencies

- `operations._branches` — the shared request resolver.
- `operations._lookup` — `parse_connector_id`, `lookup_descriptor`,
  `count_known_ops`.
- `operations._validate` — `validate_params`, `params_check_errors` (the
  op's own params check, registered with `register_params_check`; the
  dispatcher runs the same check before its policy gate), `params_errors`
  (puts the two together), `policy_gate`
  (decide-only).
- `operations._handler_resolve` — `get_or_create_connector_instance`.
- `connectors.resolve_connector_or_label` — the same yes/no/ambiguous
  connector resolution the dispatcher and the target-probe route use.
- `redaction.apply_connector_boundary_redaction` — the connector-boundary
  pipeline.

## Known issues / deferred

- **Error-echo on the dispatch error path is deferred.** #1683's AC4 made
  attaching the redacted request to a 4xx dispatch error's `extras`
  optional ("otherwise explicitly note it deferred"). The dedicated
  read-only preview is the keystone diagnosis surface and is sufficient
  to recover the wire shape; threading the constructed request out of
  `dispatch_ingested` through the exception unwind into the error result
  is a larger, riskier change for marginal benefit (an operator who hit a
  4xx re-issues the same args against `/preview`). It is recorded here as
  a possible follow-up rather than shipped in this change.
- The literal-request preview covers `source_kind='ingested'` only;
  previewing the *effective* per-sub-op requests a composite handler would
  synthesize is out of scope. A governed-tier (destructive /
  requires_approval) non-ingested op instead gets the **synthetic** preview
  (`_composite_preview.py`, #3198 / #3312): a params-bound projection plus
  the reused park-time `proposed_effect`. That effect is built egress-free
  (no connector instance), so a live-read blast-radius builder — which needs
  a connector to enumerate children — declines and the synthetic preview
  carries only the params-bound projection plus `plan_shown=false` and a
  `plan_note` (#4028), so it never looks like a complete preview; the rich
  blast radius still lands at park time, where the connector is resolved.
  Building that plan at preview time would make the preview contact the
  target (and the dispatcher re-runs the preview inside the destructive
  gate), so it is left as a possible follow-up, not shipped.

## References

- Task #1683; Initiative #1666 (G0.24); Goal #221.
- Siblings: #1656 (requestBody unwrap), #1649 (structured `403`/`422`).
- Prior art: the park-time `proposed_effect` preview
  (`operations/_preview.py`, #1437 / #1504 / #1628).
- `docs/codebase/redaction.md` — the redaction pipeline this reuses.
- `docs/codebase/error-message-shape.md` — the structured-error
  convention the `error` strings follow.
