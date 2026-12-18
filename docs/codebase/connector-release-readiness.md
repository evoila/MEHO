# Connector release readiness

How to honestly describe a connector's ship state in release notes, the
operator kb, and Goal-tracker bodies — distinguishing the three layers
that have to land before a connector executes end-to-end against a real
operator's target in production.

This document is the lasting artifact from the v0.3.0 consumer-feedback
triage. The triage caught a consumer-side kb mis-supersede that was
shipped in the morning and corrected the same afternoon, by exactly the
"read the source per connector" discipline the consumer's own kb had
distilled the day before. The lesson belongs upstream too.

## The three states

A connector ships through three layers. **Release notes / kb / Goal-tracker
text must say which layer the release ships, not the next layer up.**

### State 1 — Dispatch + catalog only

What's shipped:

- Connector class registered via `register_connector_v2(...)` in
  [connectors/registry.py](../../backend/src/meho_backplane/connectors/registry.py).
- Operations register into `endpoint_descriptor` (typed: via
  [`register_typed_operation`](../../backend/src/meho_backplane/operations/typed_register.py);
  ingested: via the G0.7 review pipeline). `operation_group` rows
  written alongside, indexed by the hybrid BM25 + cosine search.
- `search_operations(connector_id, query)`, `list_operation_groups(connector_id)`,
  and `call_operation(connector_id, op_id, target, params)` all return
  cataloged ops.
- Per-op `description`, `safety_level`, `requires_approval` and
  `llm_instructions` metadata is curated. `description`, `safety_level`
  and `requires_approval` reach every agent. The prose keys of
  `llm_instructions` reach an agent only in the exact-op contract of
  `search_operations`, and only while the switch
  `OPERATION_CONTRACT_GUIDANCE` is on (off by default). See "How the
  guidance reaches an agent" below.
- Integration tests (testcontainers / k3d / mock-loader) exercise the
  dispatch path against an **injected loader** — not against real
  per-target credentials.

What's NOT shipped at this state:

- The default loader (e.g. `load_kubeconfig_from_vault`,
  `load_session_credentials_from_vault`, `load_credentials_from_vault`)
  is a `NotImplementedError` stub.
- `operations/call <op_id> target=...` against a real operator-context
  Vault path raises `NotImplementedError` in production.

How to verify a connector is at this state (and not further along):

```bash
# 1. Class registered:
rg "register_connector_v2.*product=.<connector-name>" backend/src/
# 2. Ops registered:
rg "op_id=.<connector-name>\." backend/src/meho_backplane/connectors/<connector-name>/
# 3. Loader stubbed:
rg "raise NotImplementedError" backend/src/meho_backplane/connectors/<connector-name>/
```

**v0.3.0 examples at this state:** none after G3.10. (`k8s-1.x` was at
this state through v0.3.0; G3.10-T4 [#948](https://github.com/evoila/meho/issues/948)
wired its live loader and moved it to State 2. `vmware-rest-9.0` was at
this state through v0.3.0; G3.9-T3 [#942](https://github.com/evoila/meho/issues/942)
wired its live loader and moved it to State 2.)

**Honest release-notes language:**

> *"Kubernetes typed connector dispatch + catalog (13 ops indexed; loader
> wiring tracked under [#214](https://github.com/evoila/meho/issues/214))."*

**Dishonest release-notes language** (the v0.3.0 mistake — fixed in [T7
amendment #735](https://github.com/evoila/meho/issues/735)):

> *"Kubernetes typed connector (13 ops, k3d CI)."*

This reads as "production-ready" because k3d CI is a strong signal and
"13 ops" doesn't include the qualifier. Adopters who read this and ran
`operations/call k8s.namespace.list target=<their-vault-backed-target>`
got `NotImplementedError`, not the operator inventory they expected.

### State 2 — Loader-wired, single auth model

What's shipped (on top of State 1):

- The default loader reads real operator-context per-target Vault
  credentials for **one** `auth_model` (e.g. `shared_service_account`).
- Production dispatch path `operations/call <op_id> target=...`
  executes end-to-end for targets with that auth_model.
- Tests exercise the live loader against a real Vault dev-mode harness
  (not just a mock).

What's NOT shipped:

- Other auth_models (`per_user`, `impersonation`) still raise a clear
  boundary error.

**Examples at this state:** `bind9-ssh-9.x` (the SSH transport
loads credentials inline in the connector — no separate `session.py`
stub; the credential read for `shared_service_account` is live). The
consumer correctly noted this as the "closest to parity" connector.
`vmware-rest-9.0` is not in this repository. It ships in evoila's VMware
connector package for the overlay image. See
[the decision](../decisions/2026-10-28-own-connectors-leave-the-public-tree.md).
`k8s-1.x` joined this state via G3.10-T4
[#948](https://github.com/evoila/meho/issues/948): its default loader
[`load_kubeconfig_from_vault`](../../backend/src/meho_backplane/connectors/kubernetes/kubeconfig.py)
performs the live operator-context KV-v2 read (kubeconfig YAML under
the `kubeconfig` field) and parses the result into the dict shape
`kubernetes_asyncio.config.new_client_from_config_dict` accepts;
`shared_service_account` executes against a real cluster. The
kubeconfig is structurally different from the `{username, password}`
the REST connectors consume — it's a single YAML document — so the
loader calls the shared `load_vault_secret_data` loader, which returns
the raw secret fields, rather than the `load_basic_credentials` helper.
It still gets the same fail-closed contract (empty `operator.raw_jwt` →
`OperatorTokenRequiredError`) and the same no-secret-in-logs discipline.
Operator recipe: [`kubernetes-onboarding.md`](../cross-repo/kubernetes-onboarding.md).

**Honest release-notes language:**

> *"bind9 typed-SSH connector — 11 ops, atomic-apply discipline.
> `shared_service_account` auth model live; `per_user` tracked under
> #N."*

### State 3 — Full production execution

What's shipped (on top of State 2):

- All advertised `auth_model`s are wired and execute.
- The connector's full op catalog is in production rotation for the
  operator workflows it covers.
- Operator onboarding doc at `docs/cross-repo/<connector>-onboarding.md`
  has been written, reviewed, and validates against a real deploy.

**v0.3.0 examples at this state:** `vault-1.x` (the JWT-federated auth
flow is the only auth_model; loader is live; consumer confirmed
`operations/call vault.kv.read target={"name":"<vault-target>"} ...` returns
`status: ok` in 66–80 ms via both REST and MCP).

**Honest release-notes language:**

> *"vault-1.x typed op surface ready for production
> (`jwt-federated` auth model, full ops catalog)."*

## State map of the v0.3.0 connectors

| Connector | State | Loader | Production-execute? |
|---|---|---|---|
| `vault-1.x` | 3 | JWT-federated, live | ✅ |
| `bind9-ssh-9.x` | 2-3 | `shared_service_account` inline | ✅ |
| `k8s-1.x` | 2 | [`load_kubeconfig_from_vault`](../../backend/src/meho_backplane/connectors/kubernetes/kubeconfig.py) — live operator-context Vault read (G3.10-T4 [#948](https://github.com/evoila/meho/issues/948)) | ✅ (`shared_service_account`) |
| `harbor-rest-2.x` | 2 | [`load_credentials_from_vault`](../../backend/src/meho_backplane/connectors/harbor/session.py) — live operator-context Vault read | ✅ (`shared_service_account`) |

The VMware and VCF connectors of v0.3.0 (`vmware-rest-9.0`, `nsx-4.2`,
`sddc-manager-9.0`, the `vcf-*` connectors and `installer-rest-9.1`) ship in
a separate connector package (see the decision above). They are not in
this table.

State 0.5 = `register_connector_v2` called but no ops registered yet.
Since [T5 #733](https://github.com/evoila/meho/issues/733), these
connectors surface in `GET /api/v1/connectors` with every count
zeroed (`group_count: 0, operation_count: 0,
enabled_operation_count: 0`; built-in, `tenant_id: null`)
so operators see `connector registered ⇒ visible in list` rather
than waiting for the first ingested or typed op to land.

The discovery meta-tools agree with the listing on this state. Since
[#1482](https://github.com/evoila/meho/issues/1482),
`list_operation_groups` / `search_operations` raise a typed
`ConnectorNotIngestedError` for a State-0.5 connector_id instead of the
opaque unknown-connector error: over MCP it is a `-32602` carrying
`error.data.reason="connector_not_ingested"` and the same
`meho connector ingest …` `next_step` hint the `state="registered"`
listing row emits; over REST it is a `404` with a structured `detail`
of the same shape. A genuinely unknown connector_id stays
distinguishable (`reason="unknown_connector"` over MCP, plain-string
`detail` over REST), so an agent can self-correct "run ingest" without
confusing it with "no such connector". The
registered-vs-unknown discriminator is
[`connector_class_registered`](../../backend/src/meho_backplane/operations/_lookup.py)
(in-memory v2-registry probe, no DB round-trip); the shared hint is
[`next_step_for_registered_connector`](../../backend/src/meho_backplane/operations/ingest/list_connectors.py).

## Why this is hard to get right

The k3d / testcontainers test pattern injects an `override_loader` at
test boundary. Tests pass. CI is green. The release-notes writer sees
"13 ops + k3d CI" and writes "13 ops, k3d CI" in the release body. An
adopter reads "k3d CI" as a production-execute signal. The catalog
indexes the op. `search_operations` finds it. `call_operation` dispatches
to the loader. The default loader raises `NotImplementedError`. The
adopter is surprised.

This isn't carelessness on anyone's part — it's the inherent shape of a
catalog-first connector architecture. The fix is **vocabulary discipline**
in the release-notes, kb, and Goal-tracker layers. Naming the three
states explicitly (and citing the open Goal that tracks the next-layer
work) lets adopters read "what state is this in?" off the release-notes
language directly.

## The release-notes convention going forward

Every connector-related entry in `CHANGELOG.md` cites the state and the
live auth_models. Examples:

- *"feat(connectors): G3.X — Foo typed connector dispatch + catalog (N
  ops indexed; loader wiring tracked under #M)."*
- *"feat(connectors): Foo typed connector — `service_account` auth
  model live; `per_user` tracked under #M."*
- *"feat(connectors): Foo typed connector ready for production (all
  advertised auth models live)."*

Codified in [CHANGELOG.md](../../CHANGELOG.md) under "How entries are
added" by [T7 #735](https://github.com/evoila/meho/issues/735).

## How the consumer-feedback triage caught the gap (2026-05-20)

An operator team:

1. Deployed `meho:v0.3.0` on the day it shipped.
2. Ran a full read-only smoke; all 6 of 6 checks green.
3. Read the v0.3.0 release notes. The framing *"G3.2 Kubernetes typed
   connector (13 ops, k3d CI)"* + the apparent +31/-23 line delta on
   `connectors/kubernetes/kubeconfig.py` between the v0.2.1 and v0.3.0
   tags led to the natural conclusion *"the loader is wired upstream
   now; the v0.2.1 'binary by auth model' framing is out of date."*
4. Wrote that conclusion into its knowledge base.
5. A few hours later, read the actual loader code. Found it was still
   a `NotImplementedError` stub; the line delta was a docstring +
   error-message refactor, not a wire-up.
6. Corrected its knowledge base the same afternoon.
7. Sent the consolidated v0.3.0 feedback report to the MEHO team.

The recursion (their own kb caught their own assumption-from-release-notes
within hours) is the discipline working — *"the hook finds the error
fast"*, not *"the error never happens"*.

This doc captures the upstream half: making the vocabulary so explicit
that the assumption isn't there to make.

## Operation contract check

An AI picks an operation from its summary, description, group text and
safety level. It fills in the parameters from the field descriptions. So
these texts are part of what a connector ships.

[`backend/tests/cross/test_operation_contracts.py`](../../backend/tests/cross/test_operation_contracts.py)
checks every hand-written (typed and multi-step) operation of every
connector. It reads what MEHO registers at start-up and calls no vendor
system. It runs in the normal unit test sweep. A new connector is covered
as soon as its registrar runs; nothing needs to be added to the test.

The fifteen rules (the rule name is in brackets):

1. A one-line summary of at most 120 characters, and a description of at
   most 300 characters. Longer guidance goes into `llm_instructions`
   (see "How the guidance reaches an agent" below). (`summary`)
2. Every parameter field, top level and nested, has a description.
   (`field_descriptions`)
3. The response schema names its fields: `properties`, or `items` with
   `properties`. (`response_schema`)
4. `llm_instructions` has `when_to_call`, `output_shape` and `next_step`.
   A change (any operation that is not `safe`) also has `preconditions`.
   (`llm_instructions`)
5. The parameter schema has at least one entry under `examples`, and each
   example passes the same schema check a real call gets. (`examples`)
6. No ticket number (`#` and three or more digits) in the summary, the
   description or the guidance. (`no_ticket_numbers`)
7. Every operation that is not `safe` has `requires_approval: true`.
   (`requires_approval`)
8. The operation's group exists and has a text. (`group`)
9. Every `destructive` operation has a preview builder
   (`register_preview_builder`). Without one it can never wait for
   approval. (`preview_builder`)
10. A `safe` operation is no write. It passes only when its row has the
    effect `read` and its id has no write word. The write words
    (`create`, `delete`, `set`, `start`, `power`, `save`, ...) are
    `WRITE_WORDS` in `backend/tests/_write_words.py`. Only tests read
    this list: no code of MEHO reads a name to decide what an operation
    does. The test
    `backend/tests/test_delete_names.py` proves that every delete sign
    (`backend/src/meho_backplane/delete_names.py`) is also a write word. The rule matches whole words between `.`, `_` and
    `-`, so "set" inside "settings" does not count. A real read whose id
    holds a write word (for example `mssql.ha.sync-health`) goes into
    `READS_WITH_A_WRITE_WORD` at the top of the test, with a one-line
    reason. The rule has no exception for a write: the test reads the
    row and nothing else. A `safe` row with another effect than `read`
    fails and is named, also when its connector marked the operation with
    `declare_safe_writes`. (`write_name`)
11. No example value looks real, because agents copy example values into
    real calls. A value fails when it holds an IPv4 or IPv6 address outside
    the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
    203.0.113.0/24, 2001:db8::/32), a host name with a real top-level
    domain, a vendor-shaped id (`vm-42`, `host-12`, `domain-c8`,
    `datastore-15`, `resgroup-8`, `group-v3`, ...) or a UUID other than
    the all-zero one. A real top-level domain is any public one (the
    official list, kept in `backend/tests/data/top_level_domains.txt`) or
    a private-network ending such as `.local` or `.lan`. Nested values
    count too. A placeholder in angle brackets, such as `<vm-id>`, always
    passes. `example.com`, `example.org`, `example.net`, `.test`,
    `.example` and `.invalid` names are fine. Fixed vendor names that are
    the same on every system and end like a domain (for example
    `vsphere.local`, `cluster.local` or the Azure provider
    `Microsoft.Storage`) are in `VENDOR_NAMES`, each with a reason. A
    field whose name holds `version` may hold a value such as `9.0.2.0`.
    A field whose name holds `path` or `file` may hold a file name such as
    `release-notes.md`; there only the host parts are checked: the host of
    a URL, of a network share (`\\host\share`) or of an NFS export
    (`host:/export`). The checks are in
    `backend/tests/_operation_contract_placeholders.py`.
    (`example_placeholders`)
12. Every operation id that `llm_instructions` names in backticks is a
    registered operation, of any connector. A backticked word counts as an
    operation id when it has the shape of one (lowercase parts with dots,
    such as `k8s.pod.list`), whatever its first part. So a wrong first
    part (`kubernetes.node.list` for `k8s.node.list`) is caught. A word
    that only looks like an operation id (a file name such as
    `config.yaml`, a field path, an API group, or the Linux setting
    `net.ipv4.ip_forward`) goes into `NOT_OPERATION_IDS` at the top of the
    test, with a reason. The live check fails on an entry that no guidance
    names any more. This rule needs the list of all registered
    operations. So a test that checks one operation alone
    (`check_operation(op)`) skips it; the live check runs it.
    (`named_operations_exist`)
13. A parameter field that looks like an address carries
    `x-meho-caller-address: true`. A field looks like an address by its
    name (`url`, `uri`, `host`, `hostname`, `fqdn`, `address`, `server`,
    `remote`, `peer`, `endpoint`, `resolver`, or a name that ends in
    `_url`, `_host` or `_address`) or by its schema `format` (`uri`,
    `url`, `hostname`, `ipv4`, `ipv6`). A field that only looks like an
    address goes into `NOT_CALLER_ADDRESSES` in
    `backend/tests/_operation_contract_addresses.py`, with a reason.
    (`caller_address`)
14. An operation that takes a reference to a stored secret (a field named
    `secret_ref`, or one that ends in `_secret_ref`, `password_ref` or
    `credential_ref`) and an address the caller gives is `caution` or
    higher and has `requires_approval: true`. MEHO reads the secret, and
    the call sends it to that address. The secret field counts at any
    depth, also inside a schema definition (`$defs`, `definitions`). A
    field in `NOT_CALLER_ADDRESSES` does not count as an address here.
    (`stored_secret_address`)
15. A whole-number field that sets how many rows come back (`limit`,
    `max`, `max_results`, `page_size`, `per_page` or `top`, at any depth)
    has a `maximum` (or `exclusiveMaximum`). Without one a call can ask a
    system for an answer with no end. (`limit_maximum`)

Ingested (generic) operations are not checked here. Their safety level
comes from the HTTP method and the safety floors in
`operations/ingest/safety_floors.py`: a connector's own floor (for
example `connectors/hetzner_robot/ingest_safety.py`), the catalog row's
safety overlay, the op class and the caller-address marker.

The gaps that exist today are listed in
[`backend/tests/data/operation_contract_gaps.yaml`](../../backend/tests/data/operation_contract_gaps.yaml),
as connector id, then operation id, then the rules it does not meet yet.
The list may only get shorter:

- A gap that is not in the list fails the test. Fix the operation. Do not
  add the gap to the list.
- A listed gap that is gone also fails the test. The message names the
  entry. Delete that rule line (and the operation, or the connector, when
  nothing is left under it).
- The list never holds a `stored_secret_address` entry, and never a
  `caller_address` entry for an operation that takes a stored secret and
  an address the caller gives. The test refuses such an entry: fix the
  operation instead.
- A `requires_approval` or `write_name` entry is a safety gap. Each one
  has a comment with the reason it is still open. Fixing one changes who
  must approve the operation, so the pull request that fixes it names the
  operation.

To shrink the list: fix the operation's texts or schemas, run
`cd backend && uv run pytest tests/cross/test_operation_contracts.py`,
and delete the entries the test reports as fixed.

A new connector should meet all fourteen rules from the start, so it adds
nothing to the gap list. Every operation states `safety_level` and
`requires_approval` in its own spec; no connector keeps a default for
them in its spec class or registrar.

Group texts are not checked for safety claims here; that is a separate
test.

### How the guidance reaches an agent

The texts in `llm_instructions` do not reach every agent yet.

- **Summary and description** reach every agent: in each
  `search_operations` hit and in the exact-op contract.
- **The prose keys of `llm_instructions`** (`when_to_call` /
  `when_to_use`, `preconditions`, `parameter_hints`, `output_shape`,
  `next_step`) reach an agent only in the exact-op contract
  (`search_operations` with `op_id`), in its `guidance` block. They are
  cut to a size limit. This happens only while the switch
  `OPERATION_CONTRACT_GUIDANCE` is on. It is off by default until model
  tests show that it helps. Details: `docs/codebase/mcp.md`, exact-op
  mode.
- **Machine keys** (`pagination_hint`, `result_ordering`,
  `result_scalars`, `result_objects`, `result_digest`) are read by MEHO
  itself to shape the result. `pagination_hint` is also in the contract.
- Search does not rank on `llm_instructions`, and ranked hits never
  carry it.
- A tenant admin can read the full `llm_instructions` in the console and
  through `GET /api/v1/operations/{descriptor_id}`.

## How group texts reach running installs

A group text (`when_to_use`) of a hand-written connector lives in the
connector's code. MEHO writes it into the `operation_group` row at
start-up. Since #4332, a text change in the code reaches installs that
already have the row, unless an operator changed the text.

How it works
([`_resolve_or_create_group`](../../backend/src/meho_backplane/operations/typed_register.py)):

- When MEHO writes a code text, it also stores the SHA-256 of that text
  in `operation_group.code_text_hash`.
- At start-up, for each group:
  - The row has a hash, and the hash does not match the row's text: an
    operator wrote this text with `meho connector edit-group`. MEHO keeps
    the row as it is. This also holds when a later code text happens to
    be the same as the operator's text. MEHO does not store that hash,
    because the row would then look like a text MEHO wrote, and the next
    code text would overwrite the operator's choice.
  - The row already holds the code text: MEHO only stores its hash.
  - The row's text still matches its stored hash: no one changed it, so
    MEHO writes the new code text and its hash.
  - Otherwise MEHO keeps the row as it is. This is a text MEHO cannot
    prove it wrote (no hash).
- The write only lands when the row still holds the text and hash MEHO
  read a moment before. During a rolling update, an operator can save an
  edit through another instance in between. That edit is kept, and the
  start-up logs `operation_group_text_refresh_skipped`.
- Some connectors give one group different texts from different
  operations. Only the first text of a start-up counts, the same text a
  fresh install writes. So the row does not change back and forth.
- Groups from spec ingestion have no hash. Their texts never change at
  start-up.

Migration
[`0123`](../../backend/alembic/versions/0123_add_operation_group_code_text_hash.py)
adds the column. It also stores the hash for rows that still hold a text
MEHO shipped in an earlier version (every release from v0.2.0, including
the texts of migration `0011`). Those rows then refresh like any other.

What this means for a connector author: change the text in the code. No
data migration is needed. A test for this is in
[`backend/tests/test_operations_group_text_refresh.py`](../../backend/tests/test_operations_group_text_refresh.py).

## References

- Consumer feedback report dated 2026-05-20
- [CHANGELOG.md](../../CHANGELOG.md) — the v0.3.0 section + the
  convention codified by [T7 #735](https://github.com/evoila/meho/issues/735)
- [Goal #214 (Connector parity)](https://github.com/evoila/meho/issues/214)
  — the open Goal that loader-wiring tracks under (T6 #734 amends the
  body to reframe the curated-composite-ops model)
- Tickets from this triage:
  - [#728 (T1)](https://github.com/evoila/meho/issues/728) — operation_count rollup bug
  - [#729 (T2)](https://github.com/evoila/meho/issues/729) — schema hardening
  - [#730 (T3)](https://github.com/evoila/meho/issues/730) — uvicorn proxy-headers
  - [#731 (T4a)](https://github.com/evoila/meho/issues/731) — kill auto-derive `when_to_use` default
  - [#732 (T4b)](https://github.com/evoila/meho/issues/732) — curate group strings
  - [#733 (T5)](https://github.com/evoila/meho/issues/733) — surface State-0.5 connectors
  - [#734 (T6)](https://github.com/evoila/meho/issues/734) — Goal #214 body reframe
  - [#735 (T7)](https://github.com/evoila/meho/issues/735) — CHANGELOG amendment + convention
  - [#727 (S1)](https://github.com/evoila/meho/pull/727) — sddc-manager + harbor stub-message fix (the small PR shipped during this triage)
