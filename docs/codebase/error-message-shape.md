# Error message shape (G0.14-T11)

**Initiative:** #1139 — G0.14 v0.6.0 post-validate extended dogfood hardening
**Task:** #1141 (T11 — convention + audit pass)

## Overview

MEHO's operator-facing error surfaces (HTTP 4xx / 5xx responses that
reach a CLI, agent, or UI session) follow a single convention, codified
here. The goal is one shape an operator — human or agent — can read,
parse, act on, and self-correct from, without paging the MEHO maintainer
or attaching a debugger.

The convention emerged organically from a handful of well-shaped error
sites a consumer flagged as the pattern
they wished the rest of the API followed. Three gold-standard sites
crystallise it:

- **`/ui/auth/login` 503** — names the exact missing env vars and points
  at the doc that explains how to populate them.
- **`POST /api/v1/targets/{name}/probe` 501** — names the missing
  registration with the offending value (`product='kubernetes'`)
  embedded in the message.
- **`POST /api/v1/connectors/ingest` 422** on `spec_label_mismatch` —
  ships a structured `kind`-keyed payload alongside the human message
  so an agent can branch on the diagnostic without re-parsing the
  string.

The non-compliant sites are the symmetric inverse: they name the
domain (`keycloak_admin_not_configured`) without the remediation, or
they collapse to a bare 500 with no JSON body at all. Per-surface
fixes for the catalogued non-compliant entries live in sibling Tasks
(T1 #1142 dispatcher; T5 #1146 feed; T7 #1148 agent-principals
symmetry) and cite this doc as their convention reference.

This is a learning artefact for both new contributors writing new
error surfaces and reviewers auditing PRs that touch existing ones.
It is **not** a wholesale exception-handler middleware spec — the
convention is per-route discipline, not framework infrastructure.
Mechanization (a unit test that walks error-emitting sites and
asserts compliance) is a stretch goal; the convention text comes
first.

## The shape

Every operator-facing HTTP 4xx / 5xx error response carries three
fields. Two are mandatory; the third is conditional on whether the
client needs to branch programmatically on the diagnostic.

### 1. A short code (mandatory, stable, machine-readable)

A `snake_case` string the client matches against. Stable across
releases so callers can pattern-match without re-parsing prose.
Examples in current use:

- `ui_oauth_not_configured`
- `keycloak_admin_not_configured`
- `invalid_audience` / `invalid_issuer` / `missing_sub` /
  `missing_exp` / `signature_verification_failed` / `token_expired` /
  `token_not_yet_valid` / `malformed_jws`
- `spec_label_mismatch` / `multi_spec_inconsistent` (an uncovered
  version label has no code string; its 422 detail carries
  `registered_classes`)
- `no_connector` (dispatcher resolver miss)
- `target_required` (`call_operation` and `preview_operation`: the op
  needs a `target` and none was given — every ingested op, and a
  connector-bound typed/composite op. Message:
  `target_required: this operation needs a target; call list_targets and
  pass a target name` — #1506, #4139)
- `license_read_off` (`call_operation` and `preview_operation`: an
  ingested read whose path names licences; its answer would carry licence
  keys unmasked, so MEHO keeps it off. Refused before the target check and
  any vendor call, when the row is off and when it was turned on by hand.
  A refused call writes one `policy_decision` audit row with the op id and
  the code; a refused preview writes none (#5791). Message: `license_read_off: MEHO keeps
  this ingested read off because its answer carries licence keys; use the
  connector's hand-written licence read, which shows each key masked` —
  see `docs/codebase/spec-ingestion.md`, "Ingested licence reads stay
  off")
- `ingested_ops_not_accepted` (`call_operation` and `preview_operation`:
  an ingested op whose target resolves to a connector class that runs
  only its own hand-written operations. Refused before the call waits for
  approval and again when an approved call runs; nothing reaches the
  vendor. A refused call writes one `policy_decision` audit row; a
  refused preview writes none. The ingest of an API file under the name
  of such a class answers the same code (REST 422, MCP `-32602`).
  Message: `ingested_ops_not_accepted: connector <class> runs only its
  own hand-written operations; ...` — see `docs/codebase/spec-ingestion.md`,
  "Which connector class ingested operations run on")
- `imported_under_another_name` (`call_operation` and `preview_operation`:
  an ingested op whose product and connector name are not one of the
  names the connector class of its target registers, in the view of the
  target's tenant. The name check passes for every version label of the
  own name; the version label is checked by the class's version range, as
  before.
  Refused at the same places as `ingested_ops_not_accepted`, with the same
  audit row; nothing reaches the vendor. Message:
  `imported_under_another_name: this operation was imported under the name
  <product>/<connector name>; connector <class> runs an imported operation
  only under a name it registers (<names>). Import the description under a name the connector
  registers` — see
  `docs/codebase/spec-ingestion.md`, "Which connector class ingested
  operations run on")
- `unknown_version_label` (`call_operation` and `preview_operation`: a
  stored ingested op whose version label, or stored catalog version,
  belongs to none of its product's catalog versions. An older release
  stored it; MEHO cannot tell which safety rules hold for it. Refused at
  the same places as `ingested_ops_not_accepted`, with the same audit row;
  nothing reaches the vendor. Message: `unknown_version_label: this
  operation was imported under the version label '<label>', and MEHO has
  safety rules for product '<product>' under the versions <versions> only.
  ... Import the API file under a label that starts with one of these
  versions`; when the catalog has no row of the product left, it says
  `under no version any more` in place of the versions — see `docs/codebase/spec-ingestion.md`, "Rules version of an
  import label")
- `rules_not_applied` (`call_operation` and `preview_operation`: a stored
  ingested op under a label more exact than its catalog version, for
  example `9.0.2` for `9.0`, stored before MEHO kept the rules version.
  The catalog's rules did not run on it. Refused like
  `unknown_version_label` until the API file is imported again under the
  same label. Message: `rules_not_applied: this operation was imported
  under the label '<label>' before MEHO kept the catalog version whose
  safety rules an import uses, ... It does not run until the API file is
  imported again under the same label`. A row whose stored catalog
  version is not the one today's catalog gives its label, because the
  catalog took a more exact row after the import, gets the same code:
  `rules_not_applied: this operation was imported under the label
  '<label>' with the safety rules of version '<stored>', and MEHO now has
  safety rules of version '<today>' for this label. ...`)
- `target_connector_mismatch` (`call_operation` and `preview_operation`:
  a typed or multi-step operation whose handler is a method of one
  connector class, called on a target whose connector does not have that
  method, for example `linux.about` on an rke2 target. Refused before the
  policy check and any wait for approval, so nobody approves a call that
  cannot run. A refused call writes one `policy_decision` audit row; a
  refused preview writes none. `extras` names `target_product`,
  `operation_product`, `target_connector_id` and `operation_connector_id`.
  Message: `target_connector_mismatch: Target '<name>' is of kind rke2.
  linux.about is an operation of kind linux and needs a target of kind
  linux. Use a target with product linux, or pick an operation of kind
  rke2 (search_operations on connector <connector-id>).` When both kinds are the same product but
  another connector of that product was picked, the message names both
  connectors and the target's `preferred_impl_id` — #5948)
- `no_connector` for a version outside the range (`call_operation` and
  `preview_operation`: the target's known version is outside the
  `supported_version_range` of the connector picked for it. This happens
  when the connector also has a fallback entry that accepts every
  version. Refused right after `target_connector_mismatch`, before the
  policy check and any wait for approval. A refused call writes one audit
  row; a refused preview writes none. `extras` names `product`, `version`,
  `supported_version_range` and `connector_id`. Message: `no_connector:
  Target '<name>' runs version v1.31.9. Connector k8s-1.x serves only
  versions >=1.32,<1.38. Upgrade the target, or probe it again if its
  version changed.` A target with no known version is not refused, and the
  probe does not run this check — `operations/_target_version_range.py`)
- `receipt_too_large` (`call_operation`: the receipt of a completed run
  could not fit `RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES`, so the call is
  refused before dispatch and nothing runs — #3641)
- `audit_row_invalid` (dispatcher: the audit row of the call can never be
  stored, so MEHO refused the call before it sent anything. `extras.field`
  names the value, never its content. `extras.execution_outcome="not_started"`;
  no approval request is made. Safe to call again with a fixed value)
- `audit_commit_failed` (dispatcher: the handler finished, but its audit
  row did not commit. `extras.execution_outcome="uncertain"`,
  `extras.retry=false`, no `audit_id`. The caller must not run the call
  again. Applies to reads and writes)
- `connector_scope_ambiguous` (connector review: a
  `connector_id` resolves to both a tenant row and a built-in row —
  #1801; the message names the `prefer=tenant|builtin` retry — #2029.
  A group confirm that names no copy, over REST and in the console,
  answers it when the id has more than one copy, also the tenant's old
  copy under a former product name; `candidates` lists them.
  The CLI shows this code with a hint to retry with `--prefer`, for the
  copies in `candidates` that can be confirmed — #3799)
- `connector_not_found` (the six `meho_connector_*` `connector_id`
  tools that resolve a connector — review/edit_group/edit_op/enable/disable/delete:
  an unknown or cross-tenant label maps to `-32602 connector_not_found`
  rather than the dispatcher's bare `-32603 "internal error:
  ConnectorNotFoundError"` — #2481; existence is not leaked, so no
  `data` envelope, matching the REST 404's three indistinguishable
  failure modes)
- `reads_by_verb_retired` (`meho_connector_enable_reads` and
  `meho connector enable-reads`; REST `410`: MEHO no longer switches on
  reads by the HTTP verb, and the message names `meho connector
  confirm-group` — #7327)
- `attributes_not_confirmable` (an import whose pack
  `attributes_overlay` declares a credential class or caller-address
  mark that differs from what the connector's code and spec corrections
  set; the import writes nothing; REST `422`, MCP `-32602`; the body
  carries `op_id`)
- `connector_legacy_tenant_copy` (connector review / enable /
  disable / edits / confirm-group: the operator's tenant has rows for
  the `connector_id` only under a former product name, so the copy can
  never be called — #4889; REST `409`, MCP `-32602`; `data` carries
  `legacy_product`, `product`, `tenant_id` and a message that names
  `prefer=legacy` and `meho connector delete <id>` as the way out)

Naming convention: domain prefix (`ui_`, `keycloak_`, `connector_`)
when ambiguity is possible across surfaces; bare verb-noun otherwise.

The code is the **identity** of the error — adding a new code is an
additive API change; renaming one is a breaking one and bumps the
contract version. Treat code names with the same discipline as
column names in a stable schema.

### 2. A human-readable message (mandatory, actionable)

The message names three things, in order:

- **(a) The specific values involved** — `product='kubernetes'`,
  `UI_KEYCLOAK_CLIENT_ID / UI_KEYCLOAK_CLIENT_SECRET`,
  `(product='k8s', version=None)`, etc. — unless those values would
  leak infrastructure internals (see *info-leak boundary* below).
- **(b) The remediation step** — which env var to set, which doc to
  read, which verb to use, which preferred value to choose.
  Imperative, not descriptive. *"Render the credentials from Vault
  per `docs/cross-repo/...`"* is what we want, not *"credentials are
  unset"*.
- **(c) A documentation reference** — relative path
  (`docs/cross-repo/...`, `docs/codebase/...`) or a URL — that
  explains *why* and *how*. The path lives in the operator's
  checked-out clone or rendered docs site; it should not be
  abbreviated to a slug the operator has to expand.

The gold-standard template (`/ui/auth/login` 503):

```text
ui_oauth_not_configured: UI_KEYCLOAK_CLIENT_ID /
UI_KEYCLOAK_CLIENT_SECRET are unset. Render the confidential
client credentials from Vault per
docs/cross-repo/keycloak-web-client.md before serving /ui/auth/*.
```

Reads as: **code prefix → diagnostic values → remediation imperative
→ doc reference.** Four sentence-clauses, one paragraph. The same
information is in the structured log line, but the *response body*
itself is what an operator without a kubectl-logs handle sees.

### 3. Optional structured `data` payload (conditional)

When the operator (or the agent acting for the operator) needs to
**programmatically resolve** the error — retry with corrected params,
present a structured form, drop a misnamed field — the response also
carries a `data` payload with machine-actionable fields. The
reference example is the ingest pipeline's `spec_label_mismatch`
shape (`backend/src/meho_backplane/operations/ingest/error_envelopes.py`):

```json
{
  "kind": "spec_label_mismatch",
  "requested_version": "1.30",
  "spec_info_versions": [
    {"spec_uri": "https://k8s.io/openapi/...", "info_version": "1.31.2"}
  ],
  "message": "ingest version label '1.30' contradicts spec info.version '1.31.2' at https://k8s.io/openapi/..."
}
```

- `kind` is the **structured equivalent of the code field** — same
  stability discipline, same naming convention. Callers branch on
  it without parsing the message.
- The remaining fields are **values the client cannot re-derive** —
  if the agent can fetch them from a prior request it already made,
  do not duplicate them here. The agent already knows what it sent.
- `message` is carried verbatim so a client that ignores the
  structured fields still gets the human-readable detail. Same
  text as field #2 above; not a different one.

**When to ship a `data` payload:**

- The error is recoverable by an automated agent (retry with
  different params) — ship `data`.
- The remediation requires structured information beyond a doc
  link (a list of supported version ranges, a list of registered
  connectors, an expected schema fragment) — ship `data`.
- The error is *purely diagnostic* (caller misconfigured an env
  var, infra is down) — `data` is optional; the message-plus-code
  shape is enough.

**Field placement.** REST embeds `data` inside the
`HTTPException.detail` field (so the response body is
`{"detail": {"kind": ..., ...}}`); MCP embeds it in the JSON-RPC
`error.data` member (spec §5.1). The shared
`build_*_detail` helpers under
`backend/src/meho_backplane/operations/ingest/error_envelopes.py`
exist precisely so both transports emit the same shape — G0.9.1-T5
#777 lifted these out of the REST route and the MCP tool because
the two were drifting (the MCP path used to lose the structured
detail entirely through the dispatcher's generic INTERNAL_ERROR
handler).

## The info-leak boundary

Some diagnostic values name infrastructure internals an attacker
could mine: expected `aud` claim strings reveal the realm topology,
expected `iss` strings reveal the IdP hostname, internal database
PKs reveal table cardinality. These values are **structured log
material, not response-body material**.

The precedent is G0.9.1-T12 #797 (decode-stage JWT classifier):
the *code* lands in the response body (`invalid_audience`), but
the *expected and received audience values* land only in the
`structlog` record. The route handler — when the request reaches it
— logs the values in the structured log (structlog); the response
body is the code alone.

**Rule:** if a diagnostic value names infrastructure topology
(realm names, internal hostnames, database PKs, internal token
signing keys), it goes to the structured log. The response body
carries the classifier code. The remediation in the response body
points at the doc (`docs/cross-repo/keycloak-web-client.md`,
`docs/cross-repo/keycloak-onboarding.md`, etc.); the doc names the value-resolution
procedure operators with cluster access can run, off the request
path.

This rule is **convention**, not a hard policy. A surface that
exposes a value the operator *already knows from their own
configuration* (an env var name they themselves set) is not
leaking — the operator just needs to be reminded. The gold-standard
`/ui/auth/login` 503 names `UI_KEYCLOAK_CLIENT_ID` because the
operator set that env var; it does **not** name the resolved
client-id value the Vault render produced.

**Free-text diagnostics from the dispatch error builders are Tier-1
redacted, then capped.** Every free-text field the
`operations/_errors.py` builders emit from a `str(exc)` or an
upstream response body — `extras.exception_message`,
`extras.upstream_message`, `extras.detail`, and the `error` summary
tails built from them — passes through `_sanitize_free_text`: a
Tier-1 redaction pass with the packaged default policy
(credential-shaped patterns only, so hosts / statuses / remediation
prose stay legible), then a length cap. The cap is
`_EXC_MESSAGE_CAP=256` for exception text and `_UPSTREAM_MESSAGE_CAP=2048`
for `extras.upstream_message` (#3567): the upstream body is the vendor's
own diagnosis, and 256 chars often cut a vim faultstring to a useless
fragment. Where the rows below say "capped" for these fields, read
"redacted, then capped": the cap alone is a length bound, not a
secrecy bound — a credential inside the first 256 chars used to ride
the envelope verbatim. Redaction runs first so a secret straddling
the cap boundary cannot survive truncation as a cleartext fragment
the patterns no longer match. See `docs/codebase/redaction.md`.

**A refused input names the field and the kind of error, never the input.**
One module builds every refusal of an input: `input_refusal.py`.

- `refusal_text(exc)` makes one line from a pydantic or a JSON Schema
  refusal: for each error the field path and the kind, for example
  `port: Input should be a valid integer (int_type)` or
  `port: type: integer or null (type)`.
- `refusal_entries(errors)` makes the error list of a pydantic or FastAPI
  refusal without `input`. The REST 422 body uses it, so the body keeps
  its list of `loc`, `msg` and `type`.
- The field path keeps at most 40 characters of each part and 120 in all
  (`refusal_path`, `cut_key`), because a part can be a map key that the
  caller sent.
- A text that MEHO stores (the stored result of an approved call, an
  audit row) names a map key that the caller sent by its place, not by its
  text: `secret_field_map.<key 2>` is the second key the caller sent
  (`placed_path`, or `refusal_text(exc, sent=...)`). The target operations
  use it for their model check and for their check before a call can wait,
  because that check runs again when an approved call starts.
- The dispatcher's params schema check runs again when an approved call
  starts, and its `validation_errors` are then stored. There
  (`validate_params(..., stored=True)`) the `path` and an undeclared
  property in `expected` name each sent map key by its place
  (`$.extras.<key 2>`, `undeclared property: <key 2>`). Only a top-level
  name that the schema declares keeps its text. The answer to a new call
  keeps the cut key.
- One rule comes before the schema check, for every operation of every
  connector: a text param with a NUL character (the character with code 0)
  is bad input (`operations/param_text_rule.py`; `validate_params` runs it
  first). PostgreSQL cannot store that character, and a call that waits for
  approval is stored with its params. The call gets `invalid_params` before
  anything of it is stored: nothing waits for approval and nothing runs.
  Each entry has the `validator` `nul_character` and names the param by its
  `path` (`$.name`, `$.labels[1]`). A key name that holds the character is
  refused too, and is named by its place (`$.spec.<key 2>`). No entry holds
  the text. The entries of this rule are then the whole list, at most 10:
  the schema and the op's own check do not run. An operation without a
  schema gets the rule too. A newline, a tab and every other control
  character pass as before.
- The target operations name the field and the kind for a `target_id`
  that is not a UUID (`target_id: the value is not a UUID (uuid_parsing)`)
  and for a machine login's credential path that is not the new target's
  own path (`secret_ref_not_own`). These texts reach the audit row.
- A message stays only for a kind on a list that a person wrote
  (`_KINDS_WITH_SAFE_MESSAGE`): kinds whose message the library builds from
  the schema alone. Every other kind gets the fixed text
  `the value is not valid`, also a kind that a later pydantic version adds.
  Off the list are, for example, a custom check (`value_error`,
  `assertion_error`), a tagged union (`union_tag_invalid`) and a bad UUID
  (`uuid_parsing`), because their message can quote a part of the value. A check whose message is fixed text
  raises `FixedMessageError` (a `ValueError`); its message stays. The target
  model checks (`targets/field_rules.py`, `targets/extras_limits.py`,
  `targets/schemas.py`), the ticket id rule (`work_ref.py`), and some checks
  of sensors, dashboards, schedules, broadcast overrides and service read
  scopes do this.

The users: the MCP tool input check (`mcp/handlers.py`), the REST 422 body
(`api/request_validation.py`), the `invalid_params` entries of a call
(`operations/_param_errors.py`), `result_connector_error`, the target
operations, and every MCP tool, settings reader and catalog reader that
turns a `ValidationError` into text. `str()` of a validation error is never
used. A target operation (`targets.register`, `targets.update`,
`targets.remove`) that a service check refuses keeps only text that is
known to hold no sent value (`connectors/targets/service_refusal.py`):
the safe keys of a structured detail (the kind of error, the field, the
valid choices), the message of a kind whose message is fixed text, and a
fixed text for a string detail. A refused Keycloak realm names the field
and the reason, not the realm. The MCP runbook template tools word a
refused request with `error_text`.

**An operation that sends a secret keeps no vendor text (#4854).** Some
operations send a secret: a licence key, a new password, a secret value.
The vendor's error text can repeat it (for example "the license key
<key> is not valid"). So for these operations MEHO drops the vendor's
text from the error result, in one shared place.

- **Which operations.** An operation sends a secret when
  `broadcast.events.classify_op` pins it as `credential_write`, or when
  one of its tags has a word from `SECRET_FAMILY_TAGS` (for example the
  `key` in `license-key`). The flight recorder uses the same tag list,
  so both agree. A new connector gets the rule by tagging its operation.
  It needs no code of its own.
- **Where.** `dispatcher._audit_error_and_return` runs every error
  result through `operations/_vendor_text.py::withhold_vendor_text`
  before it writes the audit row. So the caller's answer, the audit row
  (`payload["error"]`) and the stored result of an approved run
  (`resume_result`) hold the same text.
- **What goes.** `extras.upstream_message`, `extras.exception_message`,
  `extras.raw_message`, `extras.upstream_fault.faultstring`, the
  `validation_errors` of a `connector_http_422`, and the end of the
  `error` summary after "Upstream said:" or "Vault said:". Each gets the
  fixed text `<vendor text withheld: this operation sends a secret>`, so
  the shape of the result stays the same.
- **What stays.** Every field MEHO writes itself: `error_code`,
  `exception_class`, `http_status`, `cause`, `remediation`, `host`,
  `target` and the fault type `upstream_fault.type`. They still say what
  kind of error it was. The cost: the vendor's own words are gone, for
  example a password-rule message. A connector that has its own next
  step for the operator (MEHO's text, no secret) sets a `remediation`
  attribute on the error it raises; `result_connector_error` copies it
  to `extras.remediation`, and it stays. `vcfa.provider.api_token.create`
  uses this to say whether the minted token was revoked.
- **Own message.** A connector can show the whole `exception_message`
  when the message is a fixed sentence it wrote itself, with no vendor
  text, no value from the call and no secret. It adds
  `ConnectorOwnMessage` (in `connectors/base.py`; a connector package
  imports it from the connector kit) as a base class of the
  error type. `result_connector_error` then sets
  `extras.message_source = "meho"` and the rule keeps that one field.
  Every other vendor field stays hidden. The shown message is still
  cleaned of secrets, like every error text. Only `result_connector_error`
  sets the mark, from the type of the raised error. It does not set it
  when the error is also an `httpx.HTTPStatusError` or a
  `ConnectorUpstreamError`, because their text holds the URL or the
  vendor's words. When a handler returns an error result itself, the
  dispatcher drops `message_source` before the rule runs. A test lists
  every marked error type in the core (`_MARKED_TYPES` in
  `tests/cross/test_operations_own_message_of_secret_op.py`), so each new one
  is seen in review. `LinuxWriteOwnMessageError` (no sudo credential in
  the target's secret) is the first use. The RKE2 connector marks the
  same case with `Rke2WriteOwnMessageError` (write operations) and
  `Rke2SnapshotNoSudoError` (snapshot operations).
  A marked error type can also set two attributes. `answer_facts` is a
  dict of plain facts that MEHO wrote (text or true/false, never a
  secret); `result_connector_error` copies each one into `extras`, and a
  key the builder set already wins. `message_in_summary = True` adds the
  message to the `error` text after `connector_error: <type>`.
  `PasswordStoredNotSetError` (`vault.auth.userpass.write`, the login was
  removed before MEHO set the stored password) uses both.
- **Own sentence of a 403.** `result_connector_http_403` also reads the
  mark. When the raised `httpx.HTTPStatusError` has it and its class names
  a fixed sentence in the class attribute `OWN_TEXT`, the `error` text is
  `connector_http_403: ` plus that sentence, in place of the general 403
  text, and the vendor's text follows after ` Upstream said: `. So the
  sentence stays when the rule hides the vendor's text. The text of the
  error itself is never used, because an HTTP error's text can hold the
  request URL. A marked error without `OWN_TEXT` gets the general 403 text.
  The `extras` and `error_code` are the same as for every 403. The Keycloak
  connector uses it for a refused read of the managed realm
  (`ManagedRealmReadRefusedError`).
- **Retries are unchanged.** The rule works on the built result, not on
  the raised error. So the new login and one retry after HTTP 401, and
  the 403 and 429 results, work as before.

**Every error result is cleaned of secrets (#5031).** For every operation,
right after the step above, `_audit_error_and_return` runs
`operations/_vendor_text.py::redact_error_result`. It cleans every string
and every field of `error`, `extras` and `result`: the value of each
secret-named field is replaced with `[REDACTED:param_name]`, then the
Tier-1 default policy runs. This also covers the fields that come straight
from the vendor, such as the `validation_errors` of a `connector_http_422`
and the `permission_headers` of a `connector_http_403`, and the vendor's
answer in `result` of an error a handler returns or of a multi-step
operation's error envelope. If the cleaning fails, the result keeps only
`error_code`; `result` and the result handle are dropped. Details:
`docs/codebase/redaction.md` ("Errors, diagnostics and saved test
captures").

**Non-httpx upstream status: `ConnectorUpstreamError` (#3876).** A
connector whose client library does not raise `httpx.HTTPStatusError`
reads the HTTP status and the upstream's message at its own boundary and
raises `connectors/base.py::ConnectorUpstreamError` (or a subclass). The
generic `connector_error` envelope then sets `extras.http_status` and
`extras.upstream_message` (redacted, then capped at 2 KB), the same keys
as the httpx path. First user: `k8s.apply`'s `ApplyRejectedError`, raised
when the Kubernetes API server rejects a server-side apply.

**A redirect answer (3xx): the error text names host names only.** A 3xx
answer that MEHO does not follow reaches `result_connector_error` as an
`httpx.HTTPStatusError`. The address of the request and the `Location`
address can both be the vendor's choice (after a followed redirect on the
same origin), so `extras.exception_message` holds only the status code
and the host names, for example `Redirect response 302 from
vc.example.com to other.example.com, not followed.` A 3xx without a
`Location` header says `with no Location header.` A relative `Location`
is read against the request address first, so it names the host of the
request, for example `Redirect response 301 from vc.example.com to
vc.example.com, not followed.` A host name that cannot
be read is the fixed mark `<unparseable-location>`. `extras.http_status`
holds the status code. The text comes from `redirect_status_text` in
`connectors/_shared/log_host.py`. The satellite runner uses the same text
in its result and its log line, after the name of the error type
(`HTTPStatusError: Redirect response 302 from ...`). A `304` there gives
`HTTPStatusError: Redirect response 304 from <host>, with no Location
header.` The Proxmox fingerprint uses it too, so
the error text of `proxmox.about` names only host names when the ticket
login gets a redirect. When httpx cannot read the `Location` address, the
HTTP client raises an error of the exact class httpx raised, whose text
holds the fixed sentence `MEHO could not read the address in the Location
header`. Tests: `tests/test_connectors_http_redirect_answer.py`,
`tests/test_connectors_proxmox_redirect_answer.py`.

**A redirect answer (3xx): the vendor's text is not passed on.** For a 3xx
other than a 304 that MEHO does not follow, `extras.upstream_message` is one
fixed sentence,
`REDIRECT_TEXT_WITHHELD` in `connectors/_shared/log_host.py`: "MEHO does
not pass on the text of a redirect answer it does not follow." The answer
has no `extras.upstream_fault`. The stored trace holds the same sentence as
the `response_body` of the `vendor_call` span
(`flight_recorder/capture.py`), so the answer, the audit row and the trace
agree. A `304 Not Modified` asks for no redirect, so the fixed sentence does
not stand for it: its `upstream_message`, its `upstream_fault` and its span
`response_body` hold what the vendor sent, as for any other status. The
check is `redirect_text_withheld` in `connectors/_shared/log_host.py`.
Tests: `tests/test_connectors_http_redirect_304_and_reason_phrase.py`.

**An error answer after a followed redirect: host name only.** MEHO
follows a redirect on the same origin, and the next answer is an error
that reaches `result_connector_error` (404, 429, 5xx). The address of that
next request is the vendor's choice. So `extras.exception_message` holds
only the status and the host name, for example `Client error '404 Not
Found' from vc.example.com, after a redirect on the same host.` The text
comes from `followed_redirect_status_text`. Its reason phrase is the fixed
phrase of the status number from Python's `http.HTTPStatus`, not the one in
the vendor's status line. A number that `http.HTTPStatus` does not know
gives the number only, for example `Server error '599' from
vc.example.com, after a redirect on the same host.` MEHO knows the redirect
was followed from the mark `meho_first_request_url` in
`response.extensions`. `extras.upstream_message` keeps the vendor's own
error text. `proxmox.about` gives the same host-only text in
`extras.exception_message`, after the name of the error type, when its
ticket login, its `GET /version` or its `GET /nodes` follows a redirect.
Tests: `tests/test_connectors_http_redirect_status_text.py`,
`tests/test_connectors_http_redirect_304_and_reason_phrase.py`,
`tests/test_connectors_proxmox_redirect_answer.py`
(`test_about_after_a_followed_redirect_names_only_the_host`).

**A change that ends on a redirect, with the switch
`REDIRECT_ON_CHANGE_RESULT` on.** The answer says what the HTTP code means
(`result_connector_redirect_on_change`) and names each address only by its
host name. `extras.exception_message` is `HTTP <status> redirect after
<method> <host>`, for example `HTTP 307 redirect after PUT
vc.example.com`. The `error` names the `Location` by its host name, for
example `The target asked for this call to go to other.example.com.` A
`Location` that MEHO cannot read gives the fixed words `an address MEHO
could not read`, and a 301, 302 or 303 with no `Location` gives `an
address it did not name`. For an operation that sends a secret, the
`Location` is left out with a fixed sentence. With the switch off, the
answer is the plain refusal above.

**A 307 or 308 with no `Location`.** With the switch on or off, the answer
is the plain refusal above: `connector_error`, with `Redirect response 307
from <host>, with no Location header.` It asks for no approval, because
there is no address to approve.

**A login that ends on a redirect, with the switch on.** The answer is the
fixed sentence `The login of this connector got HTTP <status>, a redirect.
MEHO did not follow it, so the login did not finish.` It holds only the
HTTP status. Tests: `tests/test_connectors_redirect_rule_by_request_kind.py`,
`tests/test_connectors_http_change_redirect.py`,
`tests/test_operations_redirect_on_change_dispatch.py`.

**Structured vim fault: `extras.upstream_fault` (#3567).** When the
upstream error body is a vim fault, the builders that read an upstream
response (`result_connector_error` for an `httpx.HTTPStatusError` (not
for a 3xx answer other than a 304), the 403 / 422 builders, and
`result_connector_auth_failed`) also set
`extras.upstream_fault = {"type": ..., "faultstring": ...}`. The fault
reaches the builders in one of three ways:

- an HTTP error whose body is a VI/JSON fault from vCenter: a JSON object
  with `_typeName` (the fault class, for example `NotAuthenticated`) and
  `faultstring`;
- an HTTP error whose body is a SOAP `<soapenv:Fault>` (for example a
  vCenter VI/JSON write that answers with a SOAP-shaped 500), parsed with
  `connectors/_shared/soap_fault.py::parse_soap_fault` (the type comes from
  the `detail` element's `xsi:type`, for example `InvalidLogin`);
- a standalone ESXi host. There the connector's SOAP path (`_post_soap`,
  the SOAP login, and the storage-policy SOAP calls) parses the fault
  itself and raises a plain `RuntimeError` or a `ConnectorAuthError`, so
  no HTTP error reaches the builders. `_soap_fault_error` attaches the
  parsed fault to that exception (`_shared/soap_fault.py::attach_soap_fault`). The
  sites that build their own `RuntimeError` for a fault do the same: the
  `RetrieveServiceContent` step at session establish (ESXi and PBM), and
  the PBM retry that still fails `NotAuthenticated` after a fresh login.
  `result_connector_error` / `result_connector_auth_failed` read the fault
  from there. The exception class and message do not change.

Either value can be `null` when the body does not carry it. Both values
are redacted, then capped (the faultstring with the 2 KB cap). Any other
body leaves the key out, so other envelopes keep their exact shape. An
agent or operator can branch on `upstream_fault.type` without parsing the
free text. The field rides the approval `/result` payload too, because
that payload is the whole envelope: the person who parked an op can see
why the approved run failed, even though the flight-recorder handle
belongs to the approver.

## When the response is intentionally bare

A handful of errors stay deliberately code-only because the
remediation is genuinely either "this is a programmer error
(file a bug)" or "the upstream identity provider chose to reject
this credential and we shouldn't speculate about why on its
behalf".

The catalogued intentionally-bare exceptions (current as of
v0.6.0):

- **`invalid_token` residual** at `auth/jwt.py` — after the
  G0.9.1-T12 #797 decode-stage classifier landed
  (`invalid_audience` / `invalid_issuer` / `missing_sub` /
  `missing_exp` / `signature_verification_failed` / `token_expired` /
  `token_not_yet_valid` / `malformed_jws`),
  the remaining `invalid_token` cases are genuinely
  unclassifiable: JWS decode errors, fetch-JWKS failures with no
  retryable cause, JOSE library exceptions we don't reflect to the
  operator because they leak library internals. The structured
  log carries `reason` (`jws_decode_error` / `jose_error` /
  `exception=<type-name>`). G0.13-T1 #1131 tracks whether the
  residual deserves further decomposition.
- **`keycloak_admin_error`** at `api/v1/agent_principals.py` —
  the 502 response when the Keycloak admin client fails for a
  reason that is not "the admin client was never configured".
  The exact upstream cause is in the structured log; the
  response body stays bare because the operator's remediation
  is identical regardless of the upstream HTTP code (file a
  Keycloak ops ticket, check the admin client's permissions).

A non-compliant bare error is one that *should* have been
shaped but wasn't. The audit table below distinguishes the two.

## HTML or JSON: decided by route, never by `Accept`

Everything above describes the *content* of an error body. This section
is about its *format*, which is a separate decision and is made in
`meho_backplane/ui/error_pages.py`.

A browser that reaches a wrong console address gets a branded page. A
client that reaches a wrong API address keeps whatever that address
already answered — because something is parsing it: an agent, a script,
a retry loop. Handing HTML to an API caller turns a clean 404 into a
parse error, and the caller then reports something unrelated to what
actually happened.

"Whatever it already answered" is not uniformly JSON, and the difference
matters when writing a test. A raised `HTTPException` is rendered by
FastAPI as a JSON `detail` object. An **unhandled** exception has always
come back as `PlainTextResponse("Internal Server Error")` from
`ServerErrorMiddleware`, and that is left exactly as it was. Asserting
JSON for a 500 pins a change to that contract rather than the contract.

**The split cannot be made on the `Accept` header.** A browser sends
`Accept: text/html` to every address it is pointed at, including an API
one. Deciding on the header would hand a browser-shaped client an HTML
body from `/api/v1/...` and break exactly the contract above. So the
question asked is "is this path a web page?":

```python
WEB_PREFIXES: Final[tuple[str, ...]] = ("/ui",)
```

Matched on a segment boundary, so `/ui` and `/ui/agents` are web while
`/uitest` is not. Listing the *web* prefixes rather than the machine ones
is deliberate: a machine surface added tomorrow keeps its JSON by
default, instead of silently inheriting HTML because nobody updated a
deny-list.

Three statuses get a page — 404, 403 and 500. Every other status, and
every path outside the list, keeps the behaviour it had.

**A console address is not by itself a page.** Many `/ui` routes answer
htmx and `fetch` callers that read the JSON body: the run console's Stop
button shows a 403's `detail` to say who may stop another person's run.
So the page is rendered only for a *document navigation*, decided by
`fragment_guard.is_document_navigation` — htmx is never a navigation,
`Sec-Fetch-Dest` answers directly where it is sent, `Accept` is the
fallback. Every other caller keeps its response untouched.

**The page carries the route's own explanation.** A 403 is rarely just
"no": the routes name the role required, or which account to sign in
with. How that reaches the page depends on the shape of `detail`.

**A structured refusal is read by its fields, not as prose.** The
citations 403 carries `required_capability`, and the sentence on the
page is built from it. Its own `message` names the capability last, so
a long collection key and a UUID account id pushed it past the page's
length cap — and a reader who cannot see which permission to ask for
has been told nothing.

**One bound, and it has to clear the longest real name.** What the page
renders is bounded by `_REASON_MAX`, the capability sentence included.
The bound is not a round number picked for comfort: the per-collection
entitlement is `meho-docs:<collection_key>`, the citation route accepts
a key of up to 128 characters, and the sentence around it adds 40 — 178
in all, which `_REASON_MAX=200` clears. A second, smaller cap on the
*name* used to sit beside it, and at 120 it withheld the permission for
every key of 111 characters or upwards: the generic refusal came back
at exactly the lengths where a reader is least likely to have the name
to hand. `test_the_bound_clears_the_longest_collection_key` reads both
halves of that arithmetic from where they are defined, so raising the
route's key limit without raising the page's bound fails a test rather
than blanking the permission again.

Past the bound the page says nothing rather than half a name: a
truncated permission is worse than none, because a reader copies what
is shown and asks to be granted something that does not exist.

The capability is not itself checked against the address, and for this
route that is right: the collection is looked up before the 403, so the
key naming it is one the caller may see. A route that built a
capability out of an unchecked path value would put that value on the
page, so a new structured refusal is worth a second look.

**Prose is dropped when it repeats the address.** Several routes build
a message by interpolating a path parameter — `f"target {name!r} not
found"` — and the page is meant to explain the refusal, not echo what
was typed.

The comparison is **word by word** against the matched path parameters,
not substring, and not against the whole path. Substring was wrong in
both directions: a connector named `xy` slipped a length floor onto the
page, while `admin` suppressed `agent_write_requires_tenant_admin`,
which is one word. Words are Unicode (`[\w-]+`) — an ASCII-only class
found nothing in a name written in another script, so there was nothing
to compare and the address went onto the page. A value holding no word
at all, such as pure punctuation, falls back to plain containment: a
value that yields no word must not become a value that is never
checked.

The check errs toward silence. An agent named `requires`, on a route
whose refusal contains the word `requires`, gets the generic page. A
withheld explanation is recoverable; an address rendered back is not.

Starlette fills `detail` with the status phrase when the raiser passed
none, and those are dropped too — repeating "Forbidden" under "Not
allowed" tells the reader nothing.

### Two things that are easy to get wrong here

**The 500 path is not an `HTTPException`.** An unhandled exception never
becomes one. Starlette's `ServerErrorMiddleware` catches it, calls the
handler registered for `Exception`, sends that response, and then
**re-raises** so the server still logs the traceback. Two consequences:
the handler must not raise (a failure there replaces the page with a
bare 500), and a test must pass `raise_server_exceptions=False` to the
test client or the re-raise surfaces in the test instead of the
response under assertion.

**The page is reached signed *in*, not signed out.** `UISessionMiddleware`
runs in front of routing, so a signed-out visitor on any `/ui/*` address
is redirected to the login before a 404 can be raised. The branded page
therefore serves someone already in the console who followed a dead or
renamed link. A test pins the login bounce as well, because registering
a 404 handler on the app is precisely the change that could turn that
bounce into a dead end.

The handler wraps `ui_session_expired_exception_handler` rather than
competing with it: only one handler can hold the `HTTPException` key.
The two act on disjoint statuses — 401, 400 and 409 there, 403 and 404
here — so neither can swallow the other and the order between them
cannot change behaviour.

## Audit table (v0.6.0)

The audit covers the consumer-cited entries plus a sweep over `api/v1/`,
`mcp/tools/`, and `connectors/`. Each row is one error-emitting
site (a route, an MCP tool, or a log message the consumer
specifically referenced).

| Surface | Current shape | Verdict | Tracked by |
|---|---|---|---|
| `/ui/auth/login` 503 (no client credentials) | `ui_oauth_not_configured: UI_KEYCLOAK_CLIENT_ID / UI_KEYCLOAK_CLIENT_SECRET are unset. Render the confidential client credentials from Vault per docs/cross-repo/keycloak-web-client.md before serving /ui/auth/*.` | compliant (gold-standard) | — |
| `POST /api/v1/targets/{name}/probe` 501 (no connector for product) | `no connector registered for product='kubernetes'` | compliant (gold-standard) | — |
| `POST /api/v1/targets/{name}/probe` 500 (resolved connector's `fingerprint` raises; nothing is stored. With the switch `TARGETS_PROBE_REASON` on, an error of the target is a 200 with a stored `reachable: false` result and its `reason` instead; an error of MEHO's own secret read stays this 500; see `connectors/_shared/fingerprint.py` `fingerprint_or_unreachable`) | structured `detail` with `error='fingerprint_failed'`, `connector_id`, `target_name`, `exception_class`, capped `exception_message`, `docs` (route handler in `api/v1/targets.py`; cap at `_PROBE_EXC_MESSAGE_CAP=256`) | compliant (structured). It mirrors the dispatcher's `connector_error` envelope at the route boundary. `exception_message` is built like the one of `connector_error` (`connector_failure_text`): redacted, capped, and a sentence MEHO wrote for a secret store error. The structured log line `probe_fingerprint_failed` has the exception class and a fixed reason, never the exception's text or stacktrace, since a connector's error text can hold a credential. A secret store error is logged once more as `vault_request_failed`, with the cleaned detail | — |
| `POST /api/v1/connectors/ingest` 422 (spec_label_mismatch) | structured `detail` with `kind`, `requested_version`, `spec_info_versions[]`, `message` (`build_version_mismatch_detail` in `error_envelopes.py`) | compliant (gold-standard, structured) | — |
| `POST /api/v1/connectors/ingest` 422 (uncovered_version_label, **REST**) | structured `detail` dict with `product`, `version`, `impl_id`, `registered_classes[]` (each `{class_name, version, impl_id, supported_version_range}`), `message` (`build_uncovered_version_label_detail` in `error_envelopes.py`, called by the `except UncoveredVersionLabel` arm in `api/v1/connectors_ingest.py`) | compliant (structured) — landed in #1624, wiring the REST route to the shared builder for parity with `VersionMismatchError` (sibling row, G0.9.1-T5 #777). The REST 422 `detail` and the MCP `-32602` `error.data` member (row below) are now the same builder output and can't drift; the last bare `detail=str(exc)` arm in the ingest route's typed-exception table (the #1610 400-family parity leftover) | — |
| `meho_connector_ingest` MCP tool (uncovered_version_label, **MCP**) | JSON-RPC `-32602` with structured `data` containing `product`, `version`, `impl_id`, `registered_classes[]`, `message` (`build_uncovered_version_label_detail`, dispatched by `raise_invalid_params_for_spec_error` in `mcp/tools/_connector_shared.py`; the inline handler lives in `mcp/tools/connector_ingest.py` after the #1531 split out of `connector_admin.py`) | compliant (structured) | — |
| `meho_connector_ingest` MCP tool (SpecError siblings, **MCP**) — `UnsupportedSpecError` / `InvalidSpecError` / `UpstreamNotSpecError` / `InvalidSchemaError` / `OpIdCollision` / `LlmOutputInvalid` | JSON-RPC `-32602` with structured `data` carrying a stable `detail` classifier (`unsupported_spec` / `invalid_spec` / `upstream_not_spec` / `invalid_schema` / `op_id_collision` / `llm_output_invalid`) + the rendered `message`; `OpIdCollision` and `UpstreamNotSpecError` add machine-resolvable fields (op-ids + spec-sources; upstream URL + content-type); `OpIdCollision` also carries a `remediation` field and names the fix in `message` — for a cross-call collision between two imports a person names the earlier source with `--replaces` (the earlier address is on a line of its own), or re-ingests under the original spec URI, or clears the stranded rows a crashed ingest left with `meho_connector_delete`; for a within-batch collision rename/split the spec (#2273). Built by the matching `build_*_detail` helpers in `error_envelopes.py`, dispatched by `raise_invalid_params_for_spec_error` (`mcp/tools/_connector_shared.py`) | compliant (structured) — landed in #1534, completing the #777 envelope pattern. Before #1534 these six fell through the dispatcher's generic `except Exception` to a bare `-32603 "internal error: <ClassName>"` with the message discarded, while REST attached the detail (the MCP↔REST asymmetry #1534 closed) | — |
| `POST /api/v1/connectors/ingest` 400 (SpecError parser family, **REST**) — `UnsupportedSpecError` / `InvalidSpecError` / `InvalidSchemaError` / `OpIdCollision` / `LlmOutputInvalid` | structured `detail` dict carrying the same stable classifier (`unsupported_spec` / `invalid_spec` / `invalid_schema` / `op_id_collision` / `llm_output_invalid`) + the rendered `message`; `OpIdCollision` adds op-ids + spec-sources + a `remediation` field and names the fix in `message` (cross-call: a person names the earlier source with `--replaces`, or re-ingests under the original spec URI, or clears crashed-ingest debris with `meho_connector_delete`; within-batch: rename/split the spec — #2273), `LlmOutputInvalid` adds `pass_name`. Same `build_*_detail` builders as the MCP row above, dispatched by `_spec_error_http_exception` in `api/v1/connectors_ingest.py` (a Swagger 2.0 spec yields `unsupported_spec` plus the conversion remediation in `message` (the CLI `file://` path first, then a local `swagger2openapi` run)) | compliant (structured) — landed in #1610, closing the REST half of the parity (#1534 closed the MCP half; before #1610 these five collapsed to a bare `detail=str(exc)` 400 on REST, so SDK/CLI callers had to re-parse prose) | — |
| `GET /api/v1/connectors/{id}/review` 409 (`connector_scope_ambiguous`) | structured `detail` dict with `detail="connector_scope_ambiguous"`, `connector_id`, `candidates[]` (each `{product, version, impl_id, tenant_id}` — `tenant_id` is `null` for the built-in row, the operator's own tenant UUID-string for the tenant-curated row), `message`. Built by `build_connector_scope_ambiguous_detail` (`operations/ingest/error_envelopes.py`) from `AmbiguousConnectorScopeError`, raised by the shared `ReviewService._resolve_existing_scope` and caught by the `except AmbiguousConnectorScopeError` arm of the review route handler in `api/v1/connectors_ingest.py`. The operator's own `tenant_id` is not an info-leak — it is the operator's own value (same posture the `/ui/auth/login` 503 takes naming env vars the operator set); the *other* tenant's rows stay invisible (cross-tenant probes are still 404-conflated upstream). | compliant (structured) — landed in #1801 (G0.26-T1). Closes the read/write resolution asymmetry: `/review` had a tenant→built-in global fallback (#1135) that `/enable-reads` lacked, so a built-in-only label 200'd on read but 404'd on write, and a tenant+built-in label silently resolved to *different* rows; #1801 gave both one resolver. Today only the review route resolves with it: a built-in-only label resolves to the built-in row (200), and a tenant+built-in ambiguous label raises this 409 instead of a silent pick. 409 (not 422) keeps the plain dict-`detail` body — the label resolves, just to >1 row, a conflict the operator settles. #2029 made the 409 *actionable*: the review route takes an optional `prefer=tenant\|builtin` query param that resolves directly to the named scope (skipping the ambiguity probe), and the rendered `message` literally names `retry with prefer=tenant or prefer=builtin`. `prefer` does not weaken the default — omitted, the fail-loud 409 is byte-identical; `prefer=builtin` grants no access the caller did not have: the review route keeps its `operator` role check (`_require_operator`). | — |
| `meho_connector_review` MCP tool (`connector_scope_ambiguous`, **MCP**) | JSON-RPC `-32602` with structured `data` carrying the same `build_connector_scope_ambiguous_detail` envelope as the REST 409 row above — `detail="connector_scope_ambiguous"`, `connector_id`, `candidates[]` (each `{product, version, impl_id, tenant_id}`), `message`. Dispatched by `raise_invalid_params_for_ambiguous_scope` (`mcp/tools/_connector_shared.py`), caught by the `except AmbiguousConnectorScopeError` arm in `_review_handler` (`mcp/tools/connector_admin.py`). One builder shared with REST, so the MCP `error.data` member and the REST 409 `detail` can't drift. | compliant (structured) — landed in #1910. Before #1910 these two fell through the dispatcher's generic `except Exception` to a bare `-32603 "internal error: AmbiguousConnectorScopeError"` with the candidate list discarded, while REST attached the detail (the MCP↔REST asymmetry #1910 closed, same shape #1534 closed for the ingest SpecError siblings). MCP's only structured handler-error channel is `-32602`, so the wire *code* differs from REST's 409 while the `data` envelope is identical — an agent reads `error.data.candidates` and re-issues with the disambiguating `prefer=tenant\|builtin` arg the two tool schemas added in #2029 (the closed-set selector the message names; `tenant_id` still selects which tenant the operator acts under). | — |
| The six `meho_connector_*` `connector_id` tools that resolve a connector (`connector_not_found`, **MCP**) — `review` / `edit_group` / `edit_op` / `enable` / `disable` / `delete` | JSON-RPC `-32602` with the bare domain message `connector_not_found` and **no** `data` envelope (existence is not revealed — an unknown label and a cross-tenant label return the identical error). Dispatched by `raise_invalid_params_for_connector_not_found` (`mcp/tools/_connector_shared.py`), caught by the `except ConnectorNotFoundError` arm in each handler in `mcp/tools/connector_admin.py`; the resolver (`ReviewService._resolve_*` / `delete_connector`) raises `ConnectorNotFoundError`. Matches the family-wide `-32602 <thing>_not_found` convention (`agent_not_found`, `approval_request_not_found`, `ingest_job_not_found`). | compliant (bare-code family pattern) — landed in #2481. Before #2481 all seven fell through the dispatcher's generic `except Exception` to a bare `-32603 "internal error: ConnectorNotFoundError"` — the wrong JSON-RPC class (`-32603` signals a server bug, not a well-formed request against a nonexistent name) *and* it put the Python class name into the wire contract. REST already maps `ConnectorNotFoundError` → 404 (`api/v1/connectors_ingest.py`), so this closed the last MCP↔REST not-found asymmetry, the same shape #1910 closed for ambiguous-scope and #1534 for the SpecError siblings. | — |
| `meho_connector_edit_op` **and** `meho_connector_edit_group` MCP tools (no-editable-field / bad `safety_level` `ValueError`, **MCP**) | JSON-RPC `-32602` whose **message** is the service's rendered `ValueError` string (`edit_op requires at least one of ...` / `edit_group requires at least one of when_to_use or name` / `safety_level 'x' not in [...]`) and **no** `data` envelope — the message names the editable fields, so it is load-bearing and forwarded verbatim; the Python class name never reaches the wire. Dispatched by `raise_invalid_params_for_edit_value_error` (`mcp/tools/_connector_shared.py`), caught by the `except ValueError` arm in `_edit_op_handler` / `_edit_group_handler` (`mcp/tools/connector_admin.py`); the `ValueError` is raised by `validate_edit_op_args` / `ReviewService.edit_group`. Unlike the sibling `connector_not_found` row this carries a message (not a bare stable code) — parity with the REST `400 detail=str(exc)` the routes already return. | compliant (message-carrying, REST-400 parity) — landed in #2488. Before #2488 both fell through the dispatcher's generic `except Exception` to a bare `-32603 "internal error: ValueError"` — the wrong JSON-RPC class (`-32603` signals a server bug, not a caller-fixable request) *and* a class-name leak. The same change taught the service to honour an explicit `custom_description: null` as a clear-to-NULL (the `_UNSET` sentinel), distinct from an omitted field. | — |
| `AmbiguousConnectorResolution` log message (resolver tie-break failure) | `resolution ambiguous after tie-break ladder for (product='k8s', version=None); candidates=[...]; set target.preferred_impl_id to one of them` | compliant (structured) — the dispatcher catches it and returns `error_code='ambiguous_connector'` with the resolver message in `extras.exception_message` (landed in T1 #1142) | — |
| `GET /api/v1/health` 401 (residual bare `invalid_token`) | `{"detail":"invalid_token"}` | partial (post-#797 the common cases are classified; the residual case is intentionally bare per the *intentionally bare* section above, pending G0.13-T1 follow-up) | G0.13-T1 #1131 (reproduce + extend OR document residual) |
| `GET /api/v1/feed` read failure (archive read raises `SQLAlchemyError` / `OSError` after the stream started) | one SSE `event: feed_error` frame with code `broadcast_subsystem_unavailable`, a message and a `doc` path (`api/v1/feed.py`) | compliant (structured) | — |
| Dispatcher composite-handler failures (resolver exceptions in typed/composite branch) | `error_code='no_connector'` / `'ambiguous_connector'` with the resolver message in `extras.exception_message` (`operations/dispatcher.py`) | compliant (structured) — landed in T1 #1142 | — |
| `POST /api/v1/agent-principals` 503 (Keycloak admin not configured) | `keycloak_admin_not_configured: KEYCLOAK_ADMIN_URL / KEYCLOAK_ADMIN_CLIENT_ID / KEYCLOAK_ADMIN_CLIENT_SECRET are unset. Provision the confidential admin client per docs/cross-repo/keycloak-agent-client.md before defining agent principals.` (constant `KEYCLOAK_ADMIN_NOT_CONFIGURED_DETAIL` in `auth/keycloak_admin.py`) | compliant — landed in T7 #1148 with the symmetric `/ui/auth/login` shape | — |
| `POST /api/v1/agent-principals` 502 (Keycloak admin runtime error) | `{"detail":"keycloak_admin_error"}` | intentionally bare (upstream failure; remediation is identical regardless of upstream code; structured log carries detail) | — |
| `/api/v1/auth-config` features visibility (whether agent-runtime is configured) | implicit — the agent-runtime configuration state was not surfaced anywhere on `/ready` or `/api/v1/auth-config` (signal 17) | landed compliant via T7 #1148's `/ready` features block (see the next row) — kept here as the historical "before" record | T7 #1148 |
| `/ready` features visibility (whether each gated feature is configured) | structured `features` block enumerating `agent_runtime`, `ui_surface`, `audit_replay`, `approval_queue`, `approval_custody`, `mcp` with `configured: bool`, `missing_env: [...]`, `docs: "..."` (transitive features carry `depends_on` instead of `docs`); built by `meho_backplane.features.build_features_block` | compliant *as a discoverability surface* — landed in T7 #1148. The `features` block sits on `/ready` (both 200 and 503 branches) so an operator's single GET answers "which features will work out of the box on my deploy?" before they trip a downstream `*_not_configured` error | — |
| `GET /api/v1/health` audit-replay capture state (signal 11) | `mcp_session_id_capture: "when_negotiated" \| "enforced"` field on `HealthResponse` — `"when_negotiated"` is the default (a session id is captured only when the client negotiated one via the `initialize` handshake; header-less calls are accepted and their row is nulled — #2700 renamed this from the misleading `"always"`, which read as a guarantee); `"enforced"` lights up when `MCP_REQUIRE_SESSION_ID=true` (additionally rejects header-less calls). Sourced from `mcp_session_id_capture_mode()` in `mcp/server.py`. | compliant *as a discoverability surface* — landed in T6 #1147 alongside the capture-vs-enforcement decouple; relabelled honest in #2700. T7 #1148's `/ready` features block reads from the same helper for the richer `audit_replay` block. | T6 #1147 / #2700 |
| `POST /api/v1/targets` 422 (`unknown_product` — typo at create time) | structured `detail` with `kind="unknown_product"`, `product`, `valid_products[]`, `message` (`_build_unknown_product_detail` in `api/v1/targets.py`); also exposed proactively as a JSON Schema enum on `TargetCreate.product` via `build_openapi_schema` in `main.py` | compliant (structured + discoverable) — sibling **Option A** (enum in OpenAPI) and **Option C** (recovery-time 422) from the task body; T4 #1145 ships the same shape at PATCH time | T3 #1144 |
| `PATCH /api/v1/targets/{name}` 422 (unknown_product) | structured `detail` with `kind='unknown_product'`, `product`, `valid_products[]`, `message` (`api/v1/targets.py` `update_target`) | compliant (structured) — landed in T4 #1145 | — |
| `POST /api/v1/targets` / `PATCH /api/v1/targets/{name}` 422 (`secret_ref_outside_tenant_scope` — an explicit `secret_ref` outside the operator's tenant subtree, #2091) | structured `detail` with `kind='secret_ref_outside_tenant_scope'`, `secret_ref` (the offending value), `tenant_prefix` (the rendered mount-pinned prefix, e.g. `secret/tenants/<uuid>/`), `expected_secret_ref` (the exact `tenants/<tenant_id>/<name>` path derived via `tenant_secret_ref`), `message` naming the constraint + the convention + the stage-the-credential remediation + the "do NOT widen the deploy-owned Vault policy" warning (`_build_secret_ref_outside_tenant_scope_detail` / `_enforce_secret_ref_tenant_scope` in `api/v1/targets.py`). Segment-boundary semantics mirror `enforce_tenant_scope` (`connectors/vault/tenant_scope.py`); with `VAULT_KV_TENANT_SCOPE_PREFIX=""` only the prefix match is off: a ref with a `.` / `..` segment, a `%` or a backslash is still refused, the `message` then names that rule and `tenant_prefix` is empty. A target with an out-of-subtree ref imports clean and then fails every dispatch with an opaque Vault `permission denied` (the `connector_vault_forbidden` dispatch row below) — this gate fails fast at write time instead. Only an *explicit* ref is checked: the derived per-tenant default (#1723) and the explicit-null clear are untouched. | compliant (structured) — landed in #2091 | — |
| `POST /api/v1/targets` / `PATCH /api/v1/targets/{name}` 422 (`secret_ref_project_not_allowed` — a `secret_ref` that resolves through Google Secret Manager and names a project not in `GSM_PARAM_ALLOWED_PROJECTS`) | structured `detail` with `kind='secret_ref_project_not_allowed'`, `secret_ref` (the offending value), `project` (the project id the ref names, `""` when it names none), `setting` (`GSM_PARAM_ALLOWED_PROJECTS`), `message` naming the project, the setting and the remediation (list the project and restart, or point the ref at a listed project) (`_build_secret_ref_project_not_allowed_detail` / `_enforce_gsm_project_allowed` in `api/v1/targets.py`). The dispatch-time read of the target's login applies the same list (`check_gsm_target_ref` in `connectors/_shared/gsm_creds.py`, raised as `connector_error: GcpSecretManagerReadError`), so the gate fails fast at write time instead. | compliant (structured) | — |
| `DELETE /api/v1/targets/{name}` 409 (target_has_references) | structured `detail` with `kind='target_has_references'`, `graph_node_refs`, `message` naming the `?force=true` remediation (`api/v1/targets.py` `delete_target`) | compliant (structured) — landed in T4 #1145 | — |
| Connector `NotImplementedError` on dispatch (any connector; a consumer's `vmware-l2-dispatch-notimplemented` dead end) | structured `extras` with `error_code='connector_unsupported'`, `cause` (`unsupported_feature` — a hand-rolled connector rejects the target's `auth_model` / mode; `unreplaced_auto_shim` — the resolved connector is the ingest-time `GenericRestConnector` shim), `connector_class`, `detail` (the raise-site message verbatim, length-capped), and (G0.25-T2 #1753) `sibling_impl_id`; the `error` message promotes the raise-site text and appends the per-cause remediation imperative + doc reference (`docs/architecture/connector-auth.md` / `docs/codebase/spec-ingestion.md`). For `unreplaced_auto_shim` the remediation now forks on `sibling_impl_id`: when a hand-rolled class for the same `(product, version)` already ships under a different `impl_id` (the near-miss footgun #1751 — the shim is shadowing it), `extras.sibling_impl_id` names it and the message says "re-ingest under it / delete the stray shim's ops, do NOT write a subclass" (one exists); when `sibling_impl_id` is `None` the message keeps the original "register the per-product subclass — re-ingesting will NOT replace the shim". Built by `result_connector_unsupported` in `operations/_errors.py`; caught by the dispatcher's `_run_branch_with_error_handling` ahead of the generic `connector_error` catch. Cause classified via `isinstance(connector_instance, GenericRestConnector)` — precise, not message-fragile; the sibling resolved via `sibling_handrolled_impl_id()` (`operations/ingest/connector_registration.py`, the same registry scan the ingest near-miss warning uses so both surfaces name the same sibling). Before #1627 this flattened to a bare `connector_error: NotImplementedError` with the (already descriptive) message buried in `extras.exception_message`. | compliant (structured) — landed in #1627, extended in #1753 | — |
| Connector upstream **403 Forbidden** on dispatch (any connector; the gh-rest write under an App with `issues: read` but not `issues: write`, a consumer report) | structured `extras` with `error_code='connector_http_403'`, `http_status=403`, `upstream_message` (the upstream body's `message` field when JSON, else capped raw text, `null` when the body was empty), `permission_headers` (the present subset of `X-Accepted-GitHub-Permissions` / `x-oauth-scopes`, echoed verbatim — empty `{}` for a non-GitHub 403); the `error` says **connector-agnostically** that the upstream refused the call, and names both likely causes: the target's account lacks a permission the op needs, or its password is wrong or the account is locked (some vendors, NSX for one, answer a failed login with 403 too, #6254). It does **not** claim the login worked and does **not** say to retry, because more calls with a wrong password can lock the account. It tells the caller to read `upstream_message` and to check the target's account first (password, locked state, permissions), then this doc reference, and tails the upstream message when present. `extras` and `error_code` are unchanged by #6254. Built by `result_connector_http_403` in `operations/_errors.py` (reading `exc.response`); caught by the dispatcher's `_run_branch_with_error_handling` **scoped to 403** (alongside the 422 sibling below, in the same `httpx.HTTPStatusError` arm) ahead of the generic `connector_error` catch — 401 now routes to the `connector_auth_failed` row below (#1804), and every other `HTTPStatusError` status (429, 5xx) falls through unchanged. Extends #1627's dispatch structured-cause pattern to the transport-error sibling. Before #1649 this flattened to a bare `connector_error: HTTPStatusError` with GitHub's actionable 403 body + headers buried in / lost from `extras.exception_message`. | compliant (structured) — landed in #1649 | 401 (auth) landed in #1804 (`connector_auth_failed` row below); 429 (rate-limit) is a deliberate follow-up, not this surface |
| `call_operation` params fail the op's parameter schema (`invalid_params`, every dispatch path: the central dispatcher and the typed-connector handlers; REST, CLI and MCP all show the same `extras`) | structured `extras` with `error_code='invalid_params'`, `validation_errors` (one entry per broken rule: `path` = JSON path of the bad spot, `validator` = the schema keyword that failed, `expected` = what the schema wants there, for example `type: integer` or `one of: "latest", "pinned"`, and `remediation` = a short fixed hint; for a `pattern` miss the hint also carries the field's own schema `description`, which is schema text and not the caller's value, so an id field can name the op that reads the id), and `validation_errors_suppressed` (how many entries were left out). The list holds at most `_MAX_VALIDATION_ERRORS` (10) entries; the `error` summary still counts every violation. Entries are built from the schema side only by `describe_violation` (`operations/_param_errors.py`), called by `validate_params` (`operations/_validate.py`); the cap is in `result_invalid_params` (`operations/_errors.py`). No entry carries the rejected value: jsonschema's own `message` quotes it, so it is not used. Property names (a missing or undeclared key, or a step of `path` under `additionalProperties` or `patternProperties`) are named. Each name is redacted raw, before it is JSON-quoted or path-escaped, because escaping a quote or a newline inside the name hides it from the credential patterns; every built string, including `path`, then still runs through `_sanitize_free_text` (credential redaction, then a length cap). Request preview and the gateway share `validate_params`, so they get the same entries, but they wrap them in their own envelopes without the cap. | compliant (structured) — landed in #3669. Before #3669 each entry was `path` + jsonschema's `message` + `validator`: no expected shape, no hint, no cap, and the message echoed the bad value | — |
| Connector upstream **422 Unprocessable Entity** on dispatch (any connector; the gh-rest write whose request body the upstream rejected as invalid — the requestBody-mangling bug T5 #1656, a consumer report) | structured `extras` with `error_code='connector_http_422'`, `http_status=422`, `upstream_message` (the upstream body's `message` field when JSON, else capped raw text, `null` when the body was empty), `validation_errors` (the upstream body's GitHub-style `errors[]` field-level array, echoed verbatim when present — empty `[]` for a non-GitHub 422 or one whose body carried no list `errors`); the `error` names the invalid-payload cause **connector-agnostically** (the upstream parsed the request but rejected its content — a request-shape matter, not a transport or permission fault), appends the inspect-`validation_errors`-correct-and-retry remediation + this doc reference, and tails the upstream message when present. Built by `result_connector_http_422` in `operations/_errors.py` (reading `exc.response`, sharing the `_http_upstream_message` extractor with the 403 builder); caught by the dispatcher's `_run_branch_with_error_handling` **scoped to 422** in the same `httpx.HTTPStatusError` arm as the 403 sibling, ahead of the generic `connector_error` catch. The 422 *detail* is complementary to the functional fix T5 #1656 (which stops the happy-path gh-write 422-ing); this row still covers genuine validation 422s after #1656 lands. Before #1649 this flattened to a bare `connector_error: HTTPStatusError` with GitHub's `Validation Failed` body + `errors[]` buried in / lost from `extras.exception_message`. | compliant (structured) — landed in #1649 | 401 (auth) landed in #1804 (`connector_auth_failed` row below); 429 (rate-limit) is a deliberate follow-up, not this surface |
| Connector **TLS certificate verification failure** on dispatch (any connector; a self-signed / internal-CA appliance — the log-sentry dogfood against a nested-lab vRLI) | structured `extras` with `error_code='connector_tls_verify_failed'`, `host` (the `target.host` the operator configured — safe to show, the operator's own value), `exception_class` (`ConnectError`), `exception_message` (the raw `[SSL: CERTIFICATE_VERIFY_FAILED]...` string preserved, capped at `_EXC_MESSAGE_CAP=256`), `remediation_secure`, `remediation_last_resort`; the `error` names the host then **both** remediations in preference order — the secure `SSL_CERT_FILE` / chart trust-bundle path **first** (verification stays on), then `verify_tls=false` as the audited per-target last resort with the MITM / credential-exposure caveat (the audited per-target opt-in) — and tails the doc reference. Built by `result_connector_tls_verify_failed` in `operations/_errors.py`; caught by the dispatcher's `_run_branch_with_error_handling` in an `except httpx.ConnectError` arm ahead of the generic `connector_error` catch, **narrowed** to TLS-verify failures via `isinstance(exc.__cause__, ssl.SSLCertVerificationError)` (with a `'CERTIFICATE_VERIFY_FAILED'` substring fallback). A `ConnectError` has no `.response`, so it skips the `HTTPStatusError` arm; this arm keeps the SSL cause and adds the guidance, so the answer is not a bare `connector_error: ConnectError`. Non-SSL `ConnectError`s (DNS, connection-refused, connect-timeout) fall through to `connector_error` unchanged — never mislabelled TLS. **Stale pin:** when the target has `tls_ca_pin`, the builder takes a different branch: no "set tls_ca_pin" advice, a "the pin is stale, re-pin on purpose" remediation (pin the VMCA root for ESXi/vCenter, not the leaf), `extras.pin_stale=true`, `extras.remediation_stale_pin`, and `extras.presented_certificate` (`issuer`, `subject`, `sha256`, or `null` when unreadable). The dispatcher reads the certificate with one short unverified handshake to the target's own host and port (`operations/_tls_presented.py`, 3 s, never raises); unpinned targets are not probed. **Another host or port:** when the failed request goes to a host or port that is not the target's own (for example a sign-in host), `result_other_host_tls_verify_failed` in `operations/_tls_other_host.py` builds the answer; its `extras` hold `error_code`, `host` (the host that failed, not the target's host), `port`, `exception_class`, `exception_message`, `remediation_secure` (fix the certificate of that host or MEHO's trust store) and `verify_code` (the OpenSSL verify code, left out when there is none); the reason in `error` and in `exception_message` is one of MEHO's fixed sentences chosen by `verify_code` and never text of the TLS library. The `extras` have no `remediation_ca_pin`, no `remediation_last_resort` and no stale-pin fields, because the TLS settings of the target hold only for its own host and port; `host` is the `<secret store>` mark when the host is the store, and the answer shows the mark in place of the address: the host is the store when both parse to the same IP value (any spelling that Python's ipaddress reads, after removing brackets, a zone id and a trailing dot; IPv4-mapped and IPv4-compatible IPv6 as IPv4) or when both are the same name in lower case without a trailing dot. Any other spelling is shown as it was given. | compliant (structured) | a friendlier `connector_unreachable` code for non-SSL `ConnectError`s is a separate change, not this surface |
| Connector upstream **auth/session failure** on dispatch **or at session establish** (any connector; the vRLI dispatch the operator saw as opaque `connector_error (440)`, #1798; the vSphere `POST /api/session` 401 the operator saw as bare `connector_error: RuntimeError` after a service-account password rotation, #2329) | structured `extras` with `error_code='connector_auth_failed'`, `cause` (the **stage-aware** sub-code (#2400) — `session_establish_401` / `session_establish_403` when the login POST itself was rejected (#2329); `dispatch_<status>` when an auth-class status hit a connector with **no** `invalidate_session` hook, so no session stage happened and no re-login was attempted; `session_dispatch_<status>_after_relogin` when the dispatcher force-re-logged-in, the re-login SUCCEEDED, and the fresh session was **still** rejected — the old ambiguous unqualified `session_dispatch_<status>` is no longer emitted on any path, a cause-string rename consumers matching on `session_dispatch_` must note), `http_status` (the actual auth-class status the upstream returned — `401` / `403` at establish, `401` or `440` on dispatch, not a hard-coded value), `target` (the target name), `host` (the `target.host` the operator configured — the operator's own value, safe to show, same posture as the TLS row and `/ui/auth/login`), `secret_ref` (the Vault ref the operator restages, when known — `null` otherwise), `remediation` (#2400: stage-aware — the establish / `dispatch_<status>` stages name the restage step, and the hint reads the `secret_ref` as the credential read does (the ref without spaces around it, then the `<kind>:` prefix, else the install's default credential store). For a Vault ref the hint gives `meho vault kv put secret <path> --data @<file>`, with the path without its `vault:` prefix: the reader writes the corrected credential as a JSON object into a file that only they can read (the example shows an empty value for each field, which the reader fills in), the write waits for a person's approval, and the reader deletes the file after the write. For a ref of another store (`gsm:`, or a ref with no prefix when the default store is not Vault) the hint names no `meho vault kv put` command: it says to store the corrected credential in that store at that ref. A `gsm:` ref that pins a numbered version (`<project>/<secret>/versions/<n>`, with `<n>` a number, read as the GSM credential read does: the `#<field>` part cut at the last `#`, the rest without spaces around it) gets other steps: add the corrected credential as a new version, then set the target's `secret_ref` to that version with `meho targets update <target> --secret-ref <ref>`; a version alias (`latest`, or another name) follows the secret, so it keeps the plain store step. When the target has no `secret_ref`, the hint names `meho targets describe <target>`, which shows it, and `meho targets update <target> --secret-ref <ref>`, which sets one when it shows none; it then gives the Vault steps for a Vault ref (a `vault:` ref, or a ref with no prefix when the default store is Vault) and the other-store step for any other ref. A stored value (the path, the mount, the target name) stands in a command only when it holds just the letters `a`-`z` and `A`-`Z`, the digits `0`-`9`, `-`, `_`, `.` and `/`, and does not start with `-`; any other value is shown on its own line, and the command shows a placeholder in its place; the `after_relogin` stage names **no** command and explicitly says do NOT restage — the credential logs in fine, so verify the target's `auth_model` / auth scheme instead. The prior text pointed at a phantom `meho target credential set <name>` command that does not exist in the CLI, #2329), `raw_message` (the connector's original establish message, preserved for debugging — `null` on the dispatch path), `upstream_message` (the upstream body's `message` field when JSON, else capped raw text, `null` when the body was empty — shared `_http_upstream_message` extractor with the 403/422 builders); the `error` names the host, the status, the likely cause **connector-agnostically** (a session/credential expiry or a rotated/stale/locked-out credential — the **dispatch path** re-logs-in and retries once on a session-expiry status (`401` or vRLI's `440`) **only** when the connector advertises `invalidate_session` (#2067), so the summary is now stage-aware (#2400): on `dispatch_<status>` (no hook) it states that no re-login was attempted; **only** on `session_dispatch_<status>_after_relogin` does it say the re-login already succeeded and the fresh session was *still* rejected; at **session establish** a `401`/`403` on the login POST means the login itself was rejected; a connector that does not use HTTP raises `ConnectorAuthError(over_http=False)`, and then the text says that the system at the host refused the login and names `cause <cause>` instead of `HTTP <status>` in every stage, #6154), appends the stage-appropriate remediation (restage, or — on `after_relogin` — do-not-restage / check the auth scheme) + a `docs/architecture/connector-auth.md` ref + this doc ref, and tails the upstream message when present. **Establish-time convergence (#2329):** the family VCF connectors (vSphere `/api/session`, NSX `/api/session/create`, VCF Automation provider/tenant logins, SDDC Manager `/v1/tokens`, vRLI `/api/v2/sessions`) previously wrapped an establish 401/403 into a *bare* `RuntimeError` that flattened to `connector_error`; they now raise a structured `ConnectorAuthError` (a `SessionLoginError`/`RuntimeError` subclass, built via `session_establish_auth_error` in `connectors/_shared/vcf_auth.py`) which the dispatcher recognises ahead of its generic `except Exception` and routes to the **same** `result_connector_auth_failed` builder — so the code is identical regardless of *when* auth died, and the #2067 mid-session re-establish emits it too when its one-shot re-login is itself rejected. **Profiled convergence (#2414):** a profiled session-scheme connector's login POST is now covered too — `ProfiledRestConnector._post_login` routes a login-POST `401`/`403` through the **same** `session_establish_auth_error` classifier, so it raises `ConnectorAuthError` (establish stage → `session_establish_<status>`, restage) instead of the raw `httpx.HTTPStatusError`. Before #2414 that raw error reached the dispatcher's mid-session retry arm (a profiled connector advertises `invalidate_session`, so the failing login was re-dispatched once) and was mislabelled `session_dispatch_<status>_after_relogin` (do-NOT-restage) — wrong, because the login itself was refused. The fix keeps `reestablished`/`after_relogin` reserved for a genuine post-re-login *dispatch* failure (the re-login POST succeeded and the fresh session was still rejected); a non-auth login-POST status (404, 5xx) still re-raises the raw error unchanged. The recognised auth-status set depends on the connector: a **typed (hand-coded)** connector uses the module constant `_AUTH_FAILED_STATUSES = {401, 440}` (`401` load-bearing; `440` is vRLI's session-expiry status the team opted to recognise); a **profiled** connector instead declares its set once on `ExecutionProfile.expiry_statuses` (default `{401}`; vRLI `{401, 440}`) — the single source #1973 unifies across the session-retry harness and this classification arm — which the dispatcher threads into `is_auth_failed_status(status_code, expiry_statuses)` via `_profile_expiry_statuses(connector_instance)` (returns the profile's set, or `None` → the typed global). No per-status remediation grammar is introduced; the profile only parameterises the closed status set. Built by `result_connector_auth_failed` in `operations/_errors.py` (reading `exc.response`); the dispatcher's `_run_branch_with_error_handling` catches the `httpx.HTTPStatusError` and delegates to `_handle_http_status_error`, which (#2067) attempts the invalidate-and-retry-once recovery on an auth-class status before classifying — `result_connector_auth_failed` is returned only after the retry is exhausted (re-login failed), or immediately when the connector has no `invalidate_session` hook; the 403/422 siblings are classified in the same `_classify_http_status_error` map, **after** the 403/422 checks and **ahead of** the generic `connector_error` catch. The error audit row is deferred until a failure is actually returned, so a *recovered* call writes exactly one **success** row and no spurious error row. A `401`/`440` means the product refused that one request, but a typed handler or a multi-step operation may have sent a change before it. So the `401`/`440` path and the `is_session_expired` hook follow one rule (`may_resend_after_session_end`): the call is sent again once only when it is `safe`, or when it is an ingested operation that sent one request outside a run after an approval; a 5xx/timeout is never retried. Before #1804 a 401/440 flattened to a bare `connector_error: HTTPStatusError` with the auth cause buried in `extras.exception_message` — exactly the diagnosability gap that made #1798's `connector_error (440)` look like a stub-auth problem; before #2067 the classification was correct but recovery was missing, so an expired vCenter (401) / vRLI (440) session hard-failed until a backplane restart. **Session ended, operation not sent again:** when the product answers `401`/`440`, or a connector says an answer means the login session ended (`is_session_expired`), on an operation MEHO may not send twice (a typed write, a multi-step operation, a call that ran after an approval and is not `safe`), the cause is `session_ended_<status>_not_resent` and the stage is `call`. The `error` starts with "the login session ended (HTTP <status>) for <host>, and MEHO did not send the operation again" (not the missing-rights text), and the remediation says the change may or may not have been made, so check the state on the product before a new call. MEHO dropped the kept session, so the next call signs in again. The audit row has `session_resent=false` and `result_unknown=true`. **Connector-classified call faults (#3566):** a `ConnectorAuthError` carries a `stage` (default `establish`). A connector that finds an auth fault on a normal call sets `stage="call"` (summary: the upstream rejected this call with an auth/permission fault, no re-login was tried) or, after its own one re-login + retry, `stage="after_relogin"` (the existing re-logged-in-and-retried summary). A connector-supplied `remediation` wins over the stage default. First user: the vCenter VI-JSON path, which maps an HTTP 500 `NotAuthenticated` / `InvalidLogin` / `NoPermission` fault body to `connector_auth_failed` with `cause=vim_fault_<type>[_after_relogin]` and `http_status=500`, and a 401 on the call it retried after its own re-login to `stage="after_relogin"` with the dispatcher's `session_dispatch_401_after_relogin` cause, so the dispatcher does not re-run the whole operation on top of that retry (see `connectors-vmware-rest.md`). Every other `HTTPStatusError` status (404, 5xx, 429) falls through to `connector_error` unchanged, and an establish-time non-auth status (404 endpoint-not-served, 5xx appliance fault, token-less 2xx) keeps its existing `RuntimeError`/`SessionLoginError` shape. | compliant (structured) — landed in #1804; profile-declared set #1973; dispatch-path recovery #2067; establish-time family coverage + `cause`/`target`/`secret_ref`/`remediation`/`raw_message` fields #2329 | 429 (rate-limit) is a deliberate follow-up, not this surface |
| Connector **sign-in fails because the account lacks a right** (any connector; the system accepted the credential, but the account may not do what the sign-in or the operation needs) | the same `connector_auth_failed` envelope as the row above, with stage `establish`. The connector raises `ConnectorAuthError(..., reason=AUTH_REASON_MISSING_RIGHT)` (a kit name since kit 1.11; the default reason `credential_refused` keeps the row above byte for byte). The `error` starts with "the account lacks a right it needs (HTTP <status>) -- the system at <host> accepted the credential, but the account may not do this. Give the account the missing right." (`cause <cause>` in place of `HTTP <status>` when `over_http=False`). It does not say the credential was refused. The default `remediation` says to give the account of the target the right in the product's own user and role settings, and not to change the stored credential; a connector-supplied `remediation` wins. The stage stays `establish`, so nothing was sent: a change operation gets no `execution_outcome` and no `retry` key, as for a refused credential. The reason is read only at the stage `establish`; `cause`, `http_status` and the other `extras` keys are as in the row above. Built by `result_connector_auth_failed` in `operations/_errors.py`. | compliant (structured) | — |
| Connector **Vault permission denied** on dispatch (any connector; for example a target whose `secret_ref` points at a path outside the per-tenant subtree) | structured `extras` with `error_code='connector_vault_forbidden'`, `secret_ref` (the target's configured ref, `null` for a target-less dispatch), `expected_secret_ref` (the exact `tenants/<tenant_id>/<name>` path the dispatcher derives via `tenant_secret_ref`, `null` when underivable), `exception_class` (`Forbidden`), `exception_message` (only for a target-less denial: the fixed sentence "The secret store refused the request.", never the store's own text); the `error` names the target's `secret_ref`, the likely out-of-subtree cause, the `tenants/<tenant_id>/<name>` convention, the exact expected path, the stage-the-credential remediation, and the explicit **"do NOT widen the backplane's Vault policy"** warning (the policy is deploy-owned and re-applied on every upgrade — widening is the wrong fix the bare shape invited). A target-less denial (a typed `vault.*` op rejected by the Vault ACL itself) gets a generic Vault-authorization shape with no fabricated `secret_ref` diagnosis; it names only the requested path, in the `error`, with no store text and no `Vault said:` tail. Built by `result_connector_vault_forbidden` in `operations/_errors.py`; caught by the dispatcher's `_run_branch_with_error_handling` in an `except hvac.exceptions.Forbidden` arm ahead of the generic `connector_error` catch. Login-phase denials never reach the arm (`vault_client_for_operator` wraps them into the `VaultClientError` family first); every other hvac error (`InvalidPath`, ...) falls through to `connector_error` unchanged. The write-time sibling (`secret_ref_outside_tenant_scope` 422 above) rejects the misconfiguration at import; this row covers targets that predate the gate or a genuine Vault-policy drift. | compliant (structured) | — |
| Handler **cannot read a secret named in its params** (for example the `password_secret_ref` of `keycloak.user.create`; #3864) | structured `extras` with `error_code='vault_credentials_read_error'`, `param` (the param that names the ref), `secret_ref_prefix` (the ref cut to its scheme and first path segment, for example `tenants/…`; never the full path), `cause_class` (the store error class, for example `Forbidden`, `InvalidPath`, or `ConnectionError` when Vault cannot be reached during the read). The `error` says the operation did not run and what to check. The handler raises `SecretRefReadError` (`connectors/_shared/vault_creds.py`; it also wraps the `requests` transport errors the read phase raises, whose message would otherwise carry the full path); the dispatcher catches it ahead of the generic arm and builds the result with `result_vault_credentials_read_error`. Before #3864 a Vault denial on the password ref was reported as `connector_vault_forbidden` about the target's own `secret_ref`, which is a different path. | compliant (structured) — landed in #3864 | — |
| Dispatch where **Vault has no secret at the target's own `secret_ref`** (hvac `InvalidPath` on the credential read) | structured `extras` with `error_code='target_secret_not_found'`, `target` (the target name), `secret_ref` (the stored ref), `secret_ref_derived` (`true` when the ref is the path MEHO builds from the target name, `tenants/<tenant_id>/<name>`), and `remediation`. The `error` names the target and the ref, says whether MEHO built the ref, says the operation did not run, and says how to fix it: store the credential at the path, or `meho targets update <name> --secret-ref <path>`. It carries no hvac text and no Vault URL. `POST /api/v1/targets/{name}/probe` with a missing secret (also during the secret field map check) answers 422 with `detail.error='target_secret_not_found'`, `target`, `secret_ref`, `secret_ref_derived`, `remediation` and `message`, the console re-probe a 422 alert with the same text, and the `targets.probe` operation the same result as a call (`target_secret_error_detail` in `operations/_errors_target_secret.py` builds the probe answer from the call's result). The shared loader (`connectors/_shared/vault_creds.py`) raises `TargetSecretNotFoundError`, a plain `Exception` that connector handlers for `CredentialsReadError` let pass (so `linux.about` and the other `about` ops of the SSH connectors answer it too); the dispatcher catches it ahead of the generic arm and builds the result with `result_target_secret_not_found` (`operations/_errors_target_secret.py`). A connector that raises `InvalidPath` itself, outside the shared loader, still gets `connector_error`. | compliant (structured) | — |
| Dispatch where **Vault refuses to read the target's own `secret_ref`** (hvac `Forbidden` on the credential read) | The shared loader (`connectors/_shared/vault_creds.py`) raises `TargetSecretForbiddenError`, a subclass of hvac `Forbidden`, so a handler that lets a `Forbidden` pass lets this one pass too. Only this error gets the answer about the target's own ref: `connector_vault_forbidden` with `secret_ref` and `target` taken from the error, `secret_ref_derived` (`true` when MEHO built the ref from the target name), no `exception_message` and no `Vault said:` tail, so the answer shows no Vault address. When MEHO built the ref, the `error` says the `secret_ref` "is the default path MEHO builds from the target name" (MEHO set it, or a person set the same path) and advises a path MEHO may read plus `meho targets update <name> --secret-ref <path>`, not the path that was just refused. **Another path refused on a target with a `secret_ref`** (a plain hvac `Forbidden`, for example a handler that reads a second Vault path) gets an answer that does not name the target's ref as the cause: the `error` names the refused path and says "write" when the request method hvac keeps on the error is PUT, POST, PATCH or DELETE, else "read", `extras.refused_path` holds it (the path only, never the Vault address), and there is no `exception_message`. A target-less denial keeps `exception_message`. A handler that reads a ref from its params through the loader turns `TargetSecretForbiddenError` back into its own param error (`SecretRefReadError` with `cause_class='Forbidden'`, or the handler's error that names the param path). `POST /api/v1/targets/{name}/probe` answers a refused read with 422 and `detail.error='connector_vault_forbidden'`, the console re-probe with a 422 alert of the same text, and the `targets.probe` operation with the same result as a call. | compliant (structured) | — |
| Any **secret store error** (Vault or OpenBao: a refused or failed login, a refused or failed read or write) | The caller gets the error code, one sentence MEHO wrote, and (where the operation did not run) "the operation did not run". No field of the answer (`error`, `exception_message`, `upstream_message`, `remediation`, every other extra) holds the store's address, its login path or the store's own text. No store error answer has a `message_source` field, so an operation that sends a secret withholds the text of a login error as for any other error. A refused login says "The secret store refused the login." and a failed login says "The secret store failed the login." Other store errors say "The secret store refused the request." for a refusal and "The secret store returned an error." for any other failure. A refusal with no target names the requested path in `error`. The target probe (`fingerprint_failed`), target discovery (`skipped[].reason`) and the approval preview (`preview_error`) use the same sentences, also when a wrapper repeats the store's error. An HTTP header error, or an error caused by one, never shows the header's value: when the header check before sending failed, it says "The request was not sent: an HTTP header value is not valid."; for any other header error (for example a bad header in the server's answer) it says "An HTTP header is not valid. The request may have reached the server." `_sanitize_free_text` replaces the configured store address with `<secret store>`; a one-word host only where it is used as an address. The server log has the detail, with the address and secrets replaced by a mark (`auth/store_errors.py`): `vault_login_failed` (error class, role, login mount, store status, the store's request id, the store's text) at the two login raise points, and `vault_request_failed` (op id, error class, store status, the store's request id, the store's text) for a refused or failed request, also when it fails an approval preview. When the store's text names a secret and has a quote or an escape, the log withholds the text from the word with the first quote on. After a secret label with `:` or `=` and a value, it withholds the rest of the text. The words in front stay. In the health check both events have `store_text` empty, because its log holds class names only. Error codes and the keys of these answers stay. | compliant (structured) | — |
| `net.*` probe **refused by the probe allowlist** on dispatch (`net.tcp_check` / `dns_lookup` / `tls_inspect` / `http_probe` / `ntp_check` / `ping` / `trace` / `path_mtu`; the reverted-`MEHO_NETDIAG_PROBE_ALLOWLIST` redeploy that paged as an 11-hour fleet outage, #2784) | structured `extras` with `error_code='connector_probe_refused'`, `allowlist_env` (`MEHO_NETDIAG_PROBE_ALLOWLIST`), `host` (the destination string the **caller** supplied — `assert_probe_allowed` resolves nothing, so echoing it back is not a DNS/topology oracle; it also preserves the connector's audit-visible-host foundation on the error row, which carries no `raw_payload`), `detail` (the guard's own message, Tier-1-redacted + capped), `exception_class` (`ProbeNotAllowedError`); the `error` names the env var, states that **no socket was opened so the result is not a reachability answer**, carries the add-the-CIDR-or-hostname remediation plus the `netdiag.probeAllowlist` chart key that renders it, and cites `docs/codebase/connectors-net-diagnostics.md` + this doc — deliberately **address-free** in the message itself. Built by `result_connector_probe_refused` in `operations/_errors.py`; narrowed out of the dispatcher's generic `except Exception` arm by `is_probe_refused` (`ProbeNotAllowedError` subclasses `ValueError`, which no earlier arm catches, and the type is resolved through a **deferred** import because importing `connectors.net` at `operations` module scope would close a cycle back through `operations/__init__`). Before #2784 the handlers converted the refusal into a reading-shaped `status="ok"` result (`connected=false`, `reason="not_in_probe_allowlist"`), so a Sensor asserting on `$.connected` read *policy refused to dial* as *host is down* and flipped `critical`; as a dispatch error the check-runner's existing non-`ok` mapping lands it in `unknown` with `reason: dispatch_not_ok`. `net.http_probe`'s mid-chain **redirect** re-gate is the deliberate carve-out and stays `status="ok"` / `reachable=true` / `reason="blocked_redirect"` — the prior hop answered, so that is a real observation. | compliant (structured) — landed in #2784 | — |
| `net.*` probe **refused because it waited longer than its own timeout**, for its tenant's share of the probe pool or for a free thread (`net.ping` / `trace` / `path_mtu` / `tls_inspect`) | structured `extras` with `error_code='probe_pool_busy'`, `tenant_share` (the most probes one tenant may have in the pool at one time), `detail` (why it did not run) and `exception_class` (`ProbePoolBusyError`). The `error` says that no probe ran, so it is not a reachability answer, and to retry when the other probes have ended (`is_probe_pool_busy` + `result_probe_pool_busy` in `operations/_errors.py`) | compliant (structured) | — |
| vSphere `PropertyCollector.RetrievePropertiesEx` explicit **`ManagedObjectNotFound`** fault on dispatch (`vmware.vm.info`, `host.usage`, `host.storage_devices`, `host.datastores`, `host.network_uplinks`, `object.collect`, #3481) | vCenter sends this addressed missing-resource condition as an HTTP 500 whose body is the fault: JSON on the vCenter VI-JSON transport (#4776), SOAP-shaped XML on a standalone ESXi host. Those five typed read operations explicitly opt into promotion at the shared `RetrievePropertiesEx` seam; the `vmware-rest` connector then maps only the explicit `ManagedObjectNotFound` fault, in either form, and raises `ConnectorResourceNotFoundError` (a JSON fault whose `obj` names an object the read did not ask for stays `connector_error`). The dispatcher catches that type before `connector_error` and returns `status='not_found'`, `error` prefixed `not_found:`, and `extras` with stable `error_code='not_found'`, `resource_ids`, plus singular `resource_id` for one MoID. The queried MoID is caller-supplied and remains available for recovery; the error row audits the same envelope. Any other vim fault, a non-PropertyCollector method, or a transport-only 5xx remains the generic `connector_error` result — status 500 alone never proves absence. The shared seam defaults promotion off, preserving task-poll and destructive-composite preflight/execute outcomes for #3479. Built by `result_connector_not_found` in `operations/_errors.py`; see `docs/codebase/connectors-vmware-rest.md`. | compliant (structured) — landed in #3481 | #3479 owns `vm.destroy` execute/preview handling |
| Connector upstream **410 Gone** on dispatch (any connector) | structured `extras` with `error_code='connector_http_410'`, `http_status=410`, `upstream_message`; the `error` says "this product version no longer has this API". Built by `result_connector_http_410` in `operations/_errors.py`, reached from `_classify_http_status_error`. | compliant (structured) | none |
| Connector upstream **non-4xx-classified HTTP status** (404 / 429 / any 5xx) on dispatch (any connector; the approved `argocd.app.sync` dry-run whose sync POST 500'd with a gRPC-gateway body carrying `message="application dry-run failed: <detail>"`, #2680) | structured `extras` with `error_code='connector_error'` — the status is **not** reclassified into the dedicated `connector_http_403` / `connector_http_422` / `connector_auth_failed` shapes (those stay scoped to 403 / 422 / the auth-class set), so the generic code and the `error` summary (`connector_error: HTTPStatusError`) are unchanged and existing string matchers keep working — plus `exception_class='HTTPStatusError'`, `exception_message` (`str(exc)`, the httpx status line + URL, redacted + capped), and, **new in #2680**, `http_status` (the actual status) and `upstream_message` (the upstream body's `message` field when JSON, else capped raw text, `null` when the body was empty — the same `_http_upstream_message` extractor the 403/422/auth builders use, so the vendor body is Tier-1-redacted + capped). Built by `result_connector_error` in `operations/_errors.py` via an `isinstance(exc, httpx.HTTPStatusError)` branch; reached from `_classify_http_status_error`'s fall-through for every status the dedicated builders do not own. Before #2680 a 5xx discarded the vendor body entirely (`str(HTTPStatusError)` never includes it), so an ArgoCD `"application dry-run failed: <detail>"` 500 was as opaque as the pre-#1649 403/422. | compliant (structured) — landed in #2680 | 429 (rate-limit) a friendlier dedicated code is still a deliberate follow-up |
| Dispatcher **error-row audit payload** (every `_run_branch_with_error_handling` arm + the redaction / reducer / HTTP-retry error paths; the approved-write forensics gap #2680) | the DISPATCH `audit_log.payload` for an error row now carries a nested `error` object holding the same structured envelope the caller's `OperationResult.extras` received (`error_code`, plus `http_status` + `upstream_message` on an upstream HTTP error, and the per-builder diagnostic fields), not merely `result_status='error'`. The dispatcher builds the structured result **first**, then `_audit_error_and_return` threads its extras through `audit_safe` → `write_audit_row` → `_build_audit_payload` (inverting the legacy audit-then-build ordering, where the envelope was built *after* the audit write and never reached the row). Applied uniformly to **all** error arms — a `connector_error` / `connector_auth_failed` / `connector_tls_verify_failed` / `connector_unsupported` / `connector_vault_forbidden` / `handler_unreachable` failed dispatch all persist their envelope. The envelope is already Tier-1-redacted + capped by the `operations/_errors.py` builders (durable-ledger-safe) and rides the audit row **only**; a dispatch publishes no Broadcast event. Before #2680 a failed approved write recorded no reason on the ledger: the approver's ephemeral `dispatch` block saw the real error, the durable row saw only `result_status='error'`. | compliant (structured) — landed in #2680 | — |
| `PATCH /api/v1/connectors/{id}/operations/{op_id}` 200 with `is_enabled=true` on an op whose resolved connector is the unconfigured ingest auto-shim (the *proactive* counterpart of the `connector_unsupported` dispatch row above) | structured `warnings[]` on the 200 `EditOpResponse` (the route returned 204 before #1630): `code='unreplaced_auto_shim'` (same vocabulary as the dispatch error's `extras.cause`), `connector_class`, `message` (what was applied, the guaranteed `connector_unsupported` dead end ahead, the register-the-per-product-subclass remediation + `docs/codebase/spec-ingestion.md` ref). Built by `enable_time_auto_shim_warnings` in `operations/ingest/_internals.py` over the `resolved_auto_shim_class` resolver replay (`connector_registration.py`); mirrored verbatim by the `meho_connector_edit_op` MCP tool's `warnings` key and rendered to stderr by `meho connector edit-op` as `warning (unreplaced_auto_shim): ...`. Advisory only — the write lands, warnings or not (a shim-backed op may be pre-enabled ahead of its subclass). | compliant (structured) — landed in #1630 | — |
| `POST /api/v1/runbooks/runs` 422 (`missing_params`) and `POST /api/v1/runbooks/runs/{run_id}/next` 422 (`verify_response_required` / `verify_response_mismatch`) | Pydantic validation-error LIST `detail` (`[{"loc", "msg", "type"}]`) with a per-case `type` discriminator, via the shared `http_for` emitter in `api/v1/_errors.py` (registered in `runbook_runs.py`) | compliant (schema-conformant) — landed in #1364. Conforms to the `HTTPValidationError` schema FastAPI auto-declares for the route's 422, so the Go CLI's oapi-codegen client (and any OpenAPI-generated SDK) deserializes it; replaces the prior `detail=str(exc)` string body that forced the CLI's `rawNextResponse` shim | — |
| `POST/PATCH /api/v1/runbooks/templates*` 422 (`invalid_kb_slug` on draft / edit / publish / deprecate) | Pydantic validation-error LIST `detail` with `type="invalid_kb_slug"`, `loc=["path","slug"]`, via the same `http_for` emitter (registered in `runbook_templates.py`) | compliant (schema-conformant) — landed in #1364 alongside the runs surface | — |
| `GET /api/v1/runbooks/templates/{slug}` 500 **and** `meho_runbook_show_template` -32603 (`template_body_validation_failed`) | structured `detail` dict (REST, declared in OpenAPI via `_SHOW_RESPONSES`) / `error.data` (MCP `McpInternalError`) with `error='template_body_validation_failed'`, `slug`, `version`, `errors[]` (each `{type, loc, msg}` — url/ctx/input stripped so no non-serialisable object rides the envelope), `message` naming the row + the migration-0054 / re-save remediation + `docs/codebase/runbook-template-hydration.md`. One shared builder `build_template_body_validation_detail` (`runbooks/hydration_errors.py`) so the REST `detail` and the MCP `error.data` can't drift — same cross-transport posture as the ingest envelopes (#777). | compliant (structured) — landed in #2239 (G0.30-T #2239). Before #2239 a legacy empty / whitespace-only step body (PR #2122's forward-only `min_length=1` tightening shipped with no data migration) re-validated on read through `_steps_from_storage` and leaked as a bare `text/plain` 500 (REST) / opaque `-32603 "internal error: ValidationError"` (MCP); the same shared pinned-template hydration sink broke `list_runs` **tenant-wide**. Migration `0054` backfills the offending rows (the durable fix); this envelope covers the residual / future malformed row. See `docs/codebase/runbook-template-hydration.md`. | — |

The two vSphere rows above name `connectors-vmware-rest.md`
(in the private connectors repository).

The table is the audit artefact's deliverable, not a separate
spreadsheet. Adding new error surfaces against the convention
extends this table at the same time the surface lands.

## OpenAPI-schema conformance for 422 bodies (#1364)

Distinct from the *code + message + data* convention above (which
governs the **content** of `HTTPException.detail`), this rule governs
the **shape** of 422 bodies specifically, so typed clients generated
from the OpenAPI spec can deserialize them.

FastAPI auto-declares every route's 422 response as the
`HTTPValidationError` model — a list under `detail`:

```json
{"detail": [{"loc": ["body", "<field>"], "msg": "...", "type": "..."}]}
```

The framework's own `RequestValidationError` handler emits that list
shape, but a hand-raised `HTTPException(status_code=422,
detail=str(exc))` emits `{"detail": "<string>"}` instead. The two
don't match the declared schema, so a strict codegen client (the Go
CLI's oapi-codegen client; an `openapi-python-client` /
`openapi-typescript` SDK) errors on the list-vs-string mismatch
rather than deserializing. Before #1364 the only mitigation was the
CLI's `rawNextResponse` shim that bypassed the typed parser and read
the raw bytes.

**The rule:** a route that raises a 422 from a typed exception emits
the body through the shared `http_for` emitter
(`backend/src/meho_backplane/api/v1/_errors.py`), which wraps the
detail into the validation-error list shape with a per-case `type`
discriminator a client keys on. Register each exception once at module
import via `register_error(exc_cls, status=..., type_tag=..., loc=...)`.
Non-422 statuses (400 / 403 / 404 / 409) keep the plain string-detail
body — their OpenAPI schemas don't declare a structured shape, so the
string form is conformant there.

The runbook routes are the first adopters (#1364). Other `api/v1/*`
surfaces that raise a 422 with `detail=str(exc)` have the same latent
mismatch; sweeping them is a follow-up, not part of #1364's scope.

## How to apply the convention

When you write a new error surface (REST route, MCP tool, error log
that an operator will see):

1. **Pick the code first.** Stable, `snake_case`, domain-prefixed
   when necessary. Add it to the catalogue (this doc's audit table)
   in the same PR that introduces the surface.
2. **Write the message in three clauses.** Diagnostic values
   (subject to info-leak rule) → remediation imperative → doc
   reference. Mentally read it aloud as if reading it to an operator
   who has never seen the surface before.
3. **Decide on a `data` payload.** Yes only if the client needs to
   programmatically resolve the error. Default no; do not ship
   `data` for diagnostic-only errors.
4. **Decide on info-leak.** Does the diagnostic value name
   infrastructure topology? If yes, log it via `structlog`, do not
   emit it in the response body. Re-read the *info-leak boundary*
   section above when uncertain.
5. **Cite this doc** in the PR description if the route is new or
   the shape was non-compliant before. (Reviewers cross-check
   against the audit table.)

When you review a PR that touches an existing error surface or adds
a new one:

1. Cross-check the surface against the audit table. If the surface
   was previously non-compliant, the audit row's `tracked_by`
   column should reference the PR fixing it.
2. Audit the message against the three-clause rule. The most common
   miss is the **doc reference** — operators new to MEHO need it
   even when MEHO maintainers can guess from the code alone.
3. Audit the `data` payload (if any) against the structured-vs-
   diagnostic split. A payload with three or four fields the
   client already knows is a code smell — the client doesn't need
   to be reminded of its own request.

## Mechanization (stretch — not in v0.6.0)

A unit test that walks every `HTTPException`-raising and
structured-error-emitting site, asserts the body matches the
convention or appears on the intentionally-bare allowlist (this
doc's *intentionally bare* section, machine-readable), and fails
the test on a new bare error sneaking in.

The audit table above is small enough that the cost-benefit hasn't
flipped to "automate it" yet. The mechanization is filed as a
post-v0.6.0 follow-up once T1 / T5 / T7 land and the audit
non-compliant count drops to zero (or to the intentionally-bare
set).

## Dependencies

- `backend/src/meho_backplane/ui/auth/routes.py` (route handler for
  `/ui/auth/login`) + `backend/src/meho_backplane/ui/auth/flow.py`
  (`MISSING_CLIENT_SECRET_DETAIL` constant).
- `backend/src/meho_backplane/api/v1/targets.py` (`/probe` 501
  message; `/probe` 500 structured `fingerprint_failed` envelope for
  an error of MEHO's own secret store, around
  `fingerprint_or_unreachable(...)`, T1 #1210; `POST /api/v1/targets`
  `unknown_product` 422 via `_build_unknown_product_detail`, T3 #1144).
- `backend/src/meho_backplane/connectors/registry.py` —
  `registered_product_tokens()`, the canonical source-of-truth for
  the `TargetCreate.product` enum and the validators in
  `create_target` (POST) + `update_target` (PATCH, T4 #1145).
- `backend/src/meho_backplane/main.py` — `build_openapi_schema`
  hook that injects the live product enum into the OpenAPI
  document so generator tooling surfaces it (T3 #1144 Option A).
- `backend/src/meho_backplane/api/v1/connectors_ingest.py` (REST
  ingest 422 + 4xx error shape via shared builders).
- `backend/src/meho_backplane/operations/ingest/error_envelopes.py`
  — `build_version_mismatch_detail` /
  `build_uncovered_version_label_detail`, the shared structured-
  detail builders used by both REST and MCP ingest surfaces.
- `backend/src/meho_backplane/operations/ingest/exceptions.py` —
  `VersionMismatchError.kind`, `UncoveredVersionLabel.candidates`,
  the underlying exception types the builders consume.
- `backend/src/meho_backplane/auth/jwt.py` — decode-stage classifier
  emitting `invalid_audience` / `invalid_issuer` / `missing_sub` /
  `missing_exp` / `signature_verification_failed` / `token_expired` /
  `token_not_yet_valid` / `malformed_jws` / residual `invalid_token`.
- `backend/src/meho_backplane/connectors/resolver.py` —
  `NoMatchingConnector` (`no_connector` classifier) and
  `AmbiguousConnectorResolution` (diagnostic message landing in the
  resolver's exception).
- `backend/src/meho_backplane/operations/dispatcher.py` — catches both
  resolver exceptions and returns `no_connector` /
  `ambiguous_connector` with the message in `extras.exception_message`
  (T1 #1142).

## Known issues

- **Signal 16** — `POST /api/v1/agent-principals` 503 used to
  surface the bare domain code `keycloak_admin_not_configured`
  without the env vars or doc reference. T7 #1148 landed the
  symmetric `/ui/auth/login` shape: the response detail now names
  `KEYCLOAK_ADMIN_URL` / `KEYCLOAK_ADMIN_CLIENT_ID` /
  `KEYCLOAK_ADMIN_CLIENT_SECRET` and points at
  `docs/cross-repo/keycloak-agent-client.md`. Audit row updated.
- **Signal 17** — `/ready` did not enumerate the gated features
  (`agent_runtime`, `ui_surface`, `audit_replay`, `approval_queue`)
  with `configured: bool` and `missing_env`, so the operator could
  not discover *what* needed to be configured to satisfy a
  `*_not_configured` error. T7 #1148 landed the `features` block
  on `/ready`; `meho_backplane.features.build_features_block` is
  the canonical builder. `docs/RELEASING.md` §6a walks operators
  through each gate post-deploy. The block lists six entries today
  (it adds `approval_custody` and `mcp`).
- **Signal 5** — `POST /api/v1/targets` accepts any `product`
  string but the resolver matches on exact connector-class tokens,
  so a single typo (`'kubernetes'` instead of `'k8s'`) silently
  creates a permanent broken row. T3 #1144 ships boot-time enum
  generation (Option A: JSON Schema enum on `TargetCreate.product`
  populated from the live registry, surfaces in Swagger /
  OpenAPI-driven tooling) plus a structured 422 with
  `valid_products: [...]` on miss (Option C: recovery-time net).
  Both layers share `registered_product_tokens()` as the
  source-of-truth so they cannot disagree.
- **#2701** — the Part B residual of Signal 5: even after T3 #1144
  rejects an unadvertised `product` at registration, a target that
  predates the validation (or was backfilled around it) still fails
  every dispatch, and the `no_connector` error named the **wrong
  value** — it echoed the caller's `connector_id`-parsed
  `(product, version)` (e.g. `product='k8s' version='1.x'`) instead
  of the *target's* registered product the resolver actually rejected
  (`product='kubernetes' version=None`), reading as "your connector_id
  is wrong". This violates convention (a) (*name the specific value
  involved*) at the site the whole convention exists for. The fix
  swaps the dispatcher's `result_no_connector` call
  (`operations/dispatcher.py`, connector-resolution step) to name
  `target.product` and the version `resolve_target_version(target)`
  read (which may be `None`), aligning `extras['product']` /
  `extras['version']` to the target; it falls back to the connector_id
  pair only when there is no target product to name. The register-time
  reject (#1144) is unchanged; this is diagnosability-only.

## References

- **Consumer feedback (canonical):** the original *"That's the error shape operators want everywhere"*
  flag.
- **Parent Goal / Initiative:** [#221](https://github.com/evoila/meho/issues/221) (G0)
  / [#1139](https://github.com/evoila/meho/issues/1139) (G0.14).
- **Info-leak boundary precedent:** G0.9.1-T12 #797 — decode-stage
  classifier landing the **code** in the response and the
  **values** in `structlog`.
- **Cross-transport shared envelopes:** G0.9.1-T5 #777 —
  `build_version_mismatch_detail` /
  `build_uncovered_version_label_detail` lifted into a shared module
  so REST and MCP emit the same shape.
- **Transport faults (#3407):** HTTPX TimeoutException and non-ConnectError
  TransportError failures return
  `error_code="connector_timeout"` with `phase` (`connect`, `read`, `write`,
  `pool`, or `transport` when it cannot be known), `exception_class`, the
  request's `configured_timeout` for a known phase (otherwise `null`), and
  `duration_ms`. The summary remains greppable as
  `connector_timeout: <ExceptionClass>`; TLS verification keeps its dedicated
  `connector_tls_verify_failed` envelope, while other ConnectError failures
  retain their established `connector_error` envelope. Flight-recorder spans
  remain #3408.
- **Sibling Tasks that cite this doc:**
  T1 [#1142](https://github.com/evoila/meho/issues/1142) (dispatcher),
  T5 [#1146](https://github.com/evoila/meho/issues/1146) (feed),
  T7 [#1148](https://github.com/evoila/meho/issues/1148)
  (agent-principals + `/ready` features block).
- **Related but distinct standard:** RFC 7807 *Problem Details for
  HTTP APIs* — MEHO's convention is shape-compatible (a code, a
  message, optional structured data) but does not claim RFC 7807
  conformance (no `type` URI, no `instance` field, content-type
  stays `application/json` not `application/problem+json`). If a
  future consumer needs RFC 7807 specifically, the convention can
  be extended additively without breaking the current shape.
