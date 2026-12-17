# The policy file (`policy: v1`)

The policy file holds the categories (the taxonomy), the
classifications of connectors, operation groups and operations
([policy-classification.md](policy-classification.md)), and a `routing`
section. The categories, labels and routing entries are stored as data
and decide nothing: who may approve comes from the one approve rule and
the `approvals` part ([approvals.md](approvals.md)). It is a file of
its own, with its own command (`meho policy`) and its own REST routes. It
is **not** a section of the settings file
([settings.md](settings.md)): the settings import adds and updates but
never deletes, and a policy import must be able to remove a right.

The policy model is the only model, and it has no switch
([decision record](../decisions/2026-11-25-custom-policy-model.md),
decision 12). `decide_call` decides for every call whether it runs, waits
or is refused ("The decision of a call").

## Install variables that MEHO no longer reads

MEHO does not read the install variables of the old policy switches:
`CUSTOM_POLICY`, `POLICY_CLASSIFICATION`, `POLICY_ENGINE_SHADOW`,
`POLICY_APPROVER_ROUTING`, `APPROVAL_ALLOW_SELF_APPROVAL`,
`APPROVAL_ALLOW_DELEGATED_DECISION` and
`SERVICE_GRANT_DELETE_SHAPED_PATTERNS`. The same holds for the variables
of the old sandbox mode (`MEHO_SANDBOX_MODE`, `MEHO_SANDBOX_MODE_CONFIRM`,
`MEHO_SANDBOX_DELETE_GRANTS_FROM_API`), for `MCP_REVEAL_FETCH`, for
the two variables of the fresh sign-in at approval
(`FRESH_SIGN_IN_MAX_AGE_SECONDS` and `APPROVAL_SIGN_IN_LEVEL`, the approval
window and the approval sign-in level; an approval needs only a normal
session, see [approvals.md](approvals.md)), and for `AGENT_GRANT_REQUIRED`
(an agent needs a matching grant on every install).

The start step `check_removed_variables` in
`backend/src/meho_backplane/removed_variables.py` reads the environment:

- For each of these variables that is still set, it writes one warning
  `removed_install_variable`: "`<NAME>` is no longer read: <what replaces
  it>".
- When `CUSTOM_POLICY`, `POLICY_CLASSIFICATION` or
  `POLICY_APPROVER_ROUTING` is set to a true value, MEHO does not start
  (`RemovedVariableError`). The message names the variable and the upgrade
  note, and says to take the variable out and start again. Any other
  value, also `false`, only gets the warning. A start that stops first
  writes the warning of every variable that is set, also of the one that
  stops it.

`removed_variables.py` is the only file under `meho_backplane` that names
these variables. The Helm chart has no keys for them.

The API, the MCP tools, the web console, the policy operations
(`connectors/policy/`), the feature list (`features.py`) and the health
answers work the same on every install:

- the console menu has the Policy page, and the classify page works;
- the policy operations of the connector `policy-registry-1.x` are
  registered (`connectors/policy/`);
- a policy file may hold every part (also `limits` and `agents`), and
  `meho policy import` asks for it;
- `search_operations`, `meho_connector_edit_op`,
  `meho_connector_edit_group` and `meho_connector_review` have the fields
  `category` and `labels` (a search hit and the call contract carry
  `category: null` and `labels: {}`, because no call reads the stored
  classification);
- `GET /ready` has no `features.policy` part, and no health answer has a
  `sandbox_mode` field. Test mode has its own field `yolo_mode`
  ([test-mode.md](test-mode.md)).

An agent login with no matching grant is refused on every install, on
every risk level (`agent_no_grant`); there is no setting for it
([agent-permission-model.md](agent-permission-model.md)).


## The file

```yaml
policy: v1
description: "<free text>"
taxonomy:
  default: "<category>"          # the install's file only
  categories: ["<category-a>", "<category-b>"]
classifications:
  - match: {connector: "<connector-id-pattern>"}
    category: "<category-a>"
  - match: {connector: "<connector-id>", group: "<group-key>"}
    labels: {team: "<team-name>"}
    always_wait: true
  - match: {op: "<op-id-pattern>"}
    risk: dangerous
routing:
  - match: {category: "<category-a>"}
    approvers: [Operators, Admins]
  - match: {connector: "<connector-id-pattern>", risk: destructive}
    approvers: [Admins]
```

- `policy` is required and is always `v1`.
- `taxonomy.categories` in a tenant's file adds categories for that
  tenant. In the install's file it is the category list of every tenant.
  `taxonomy.default` is allowed only in the install's file. Each of the
  two replaces the built-in value when set, and the default must be one
  of the categories (the built-in default is `other`). A category names
  the area of work of an operation. It is stored as data and decides
  nothing: it never raises or lowers a risk level.
- Each `classifications` entry has a `match` (at least one of `connector`,
  `group`, `op`; patterns as in
  [policy-classification.md](policy-classification.md)) and sets at least
  one of `category`, `labels`, `risk`, `always_wait`. Two entries with the
  same `match` are a mistake.
- `labels` pass the same check as the single edit (`_check_labels` in
  `policy/store.py`): at most 32 labels, a key of 1 to 63 characters and a
  value of 1 to 255 characters, and the character rule of
  [policy-classification.md](policy-classification.md) (a key uses only
  letters, digits and `. _ / -`; a value has no line breaks and no control
  characters). A mistake names the entry.
- Each `routing` entry has a `match` (at least one of `category`,
  `connector`, `risk`; `connector` is a pattern, the other two are exact)
  and `approvers`: one to five of the login group kinds `Readers`,
  `Operators`, `Admins`; the old kinds `SA-Operators` and `Approvers`
  stay as written and match only the members of that old login group
  (`Operator.old_group`, read from the token), never the whole new role.
  Two entries with the same `match` are a mistake. The section is stored
  as data and limits nobody: who may approve comes from the one approve
  rule and the `approvals` part ([approvals.md](approvals.md)). The
  import still checks the entries (see "Checks").
- `bindings` (a tenant's file only) says which login group is which team:
  a group, matched by its full path or its group attribute, gets one of the
  five group kinds and a set of categories. They are stored and checked at
  import, but the login path applies none. See
  [policy-bindings.md](policy-bindings.md).
- The file reserves seven top-level keys (`RESERVED_KEYS` in
  `policy/document.py`): `limits`, `agents`, and five refused keys,
  `approvers`, `role_bindings`, `risk_levels`, `custom_roles` and
  `baseline`. A file that holds one of the five is refused, whatever its
  value, in a tenant's file and in the install's file, with one sentence:
  "This version of MEHO does not read `approvers` in a policy file; remove
  it."
- `approvals` is a part of its own, in both files: see "Stricter
  approvals" below.
- `risk_levels` (`policy/risk_levels.py`) is the one exception. The export writes the risk-level
  edits of its scope (`OperationPolicyOverride` rows that set
  `safety_level` or `requires_approval`): a tenant's own rows, or the
  install-wide rows. Each item has the rule id `override:<row id>`, the
  operation, the scope, the level or the approval flag, the reason, who
  set it and when. The import reads the part only to compare it: the same
  edits (in any order) change nothing, and any other part is refused with
  the line named. The stored document never holds the part.
- So that an unchanged export always imports as "No change.":
  - The compare checks each value and its type: `requires_approval: 1`
    or `'true'` is not `true`.
  - The reason is compared with the stored text, character by character.
    The export writes a text in double quotes when YAML would read it
    back changed (U+0085 becomes `\N`; `represent_exact_text`).
  - A mistake in the part is named next to the mistakes of the other
    parts, also when the parser already refused the file. One exception:
    after a value of a refused YAML type (`!!set`, `!!binary`, `!!omap`,
    `!!pairs`), or a tagged value YAML cannot build (`!!bool maybe`,
    `!!timestamp abc`), the parser stops, and only that mistake is named.
  - A part that comes in through a merge key (`<<`) is refused at the line
    of the last merge key that brings it in.
  - An export larger than the import reads (`MAX_POLICY_BYTES`) is
    refused with a 409 and `POLICY_TOO_LARGE_TO_EXPORT`, so no edit is
    left out without a word.
- `limits` (the install's file only) is the outer limit of the tenants'
  policies, one key for each kind of agent: `limits.personal_agent` and
  `limits.service_agent` are the highest risk level (`safe`, `caution` or
  `dangerous`) that a tenant's rule for that kind of agent may let run at
  once. The old key `limits.personal_agent_up_to` still means
  `personal_agent`; a file with both is refused. `destructive` is not a
  value: it always waits. Without a key the limit is `safe`; the shipped
  "small team" file has no such part. A platform admin imports it with
  `meho policy import --scope install`; the import is a change of the
  policy like every `policy.apply`: in the web console it runs at once
  after a fresh sign-in, with a token it waits for a platform admin's
  click in the web console, and an agent login, a service login or a
  hosted agent run is refused before anything waits.
- The part is accepted, stored, shown in the diff and exported on every
  install. The routes (`/api/v1/policy/validate`, `import`, `export`)
  and `policy.apply` (its approval card and its run) pass
  `custom_policy=True` to `build_plan`, `apply_policy` and
  `export_policy`, so they always read the `risk_levels` part and list
  what personal agent rules let run at once.
- A tenant's file that holds the key `limits` is refused whatever its
  value: "`limits` belongs to the install's policy file. Only a platform
  admin sets the outer limit; a tenant's file stays inside it." An empty
  part means the same as no part. A `limits` value of the wrong type gets
  its type sentence first, for example "`limits` must be a mapping of
  named keys."; an unknown key gets "`limits.<key>` is not a known key.";
  and `destructive` or another unknown level gets
  "`limits.personal_agent` is not a level a limit can have; use safe,
  caution or dangerous. A destructive operation always waits."
- The export of the install's file writes `limits`, and the exported file
  imports again with "No change.".
- `agent_limit(install_document, caller)` in `policy/limits.py` reads the
  stored limit of one kind of agent. `personal_agent_limit(...,
  custom_policy=...)` is the reader of the old personal agent rules; the
  import plan calls it with `custom_policy=True`, and without it the answer
  is `safe`. `install_personal_agent_limit(session,
  custom_policy=...)` reads the install's stored policy (`tenant_id IS
  NULL`) with it. A stored value that MEHO cannot read (not a mapping, or
  not a limit level) never counts as a looser limit: the answer is `safe`,
  the strictest limit, and one warning `policy_limit_not_readable` names
  the stored place (for example `install:limits.personal_agent`). No call
  decision reads the limit in this version.

## Personal agent rules (`agents`)

`policy/agent_rules.py` holds the rule shape, its checks and the rule
match, as pure functions. A rule is for personal agents
(`caller: personal_agent`) or for service agents (`caller: service_agent`). `policy/agent_rules_plan.py` adds the rules to
the import plan. The user guide is the part "Rules for agents"
of `docs-site/guides/policy-file.md`.

- The parser (`parse_policy_file` in `policy/document.py`) accepts
  `agents` on every install: a list of at most 200 rules
  (`Field(max_length=200)`, like the other lists of the file), each kept
  as written; `document_of` stores the rules with only the keys that are
  set (`stored_agents`), and `agents: null` as `[]`, so the checks still
  see the key. The order of the rules does not count in
  `canonical_sha256`.
- `agent_rules_mistakes`, called by `check_document`: the install's file
  never holds `agents` (`AGENTS_IN_INSTALL_FILE`); then the shape of each
  rule, with its place (`agents[N].caller`, ...); `caller: person` is
  refused (a person has no rules); `up_to: destructive` is refused with
  "`agents[N].up_to` is destructive. A destructive operation always waits
  for a person, and no rule lets it run; use caution or dangerous.";
  `rights_changes` is refused on validate and import (it has no effect in
  0.50+); a repeated name; and a rule whose `up_to` is above the outer
  limit of its caller (`agent_limit(install_document, caller)`).
- A stored tenant file that is now above a lowered limit is refused on its
  next import, also when it did not change: the checks run before "No
  change." is decided. So the tenant admin must lower the rule; the file
  does not import again as it is.
- How rules are matched (`rule_for(rules, role, connector_id, caller=...)`):
  applies to both `personal_agent` and `service_agent` (Platform Admin
  counts as `Admin`). A rule that names the connector wins over one without
  `connectors`; between rules that match equally, the lower `up_to` wins.
  What counts is the lowest of the matching rule, the caller's outer limit,
  and the role's limit (`ROLE_LIMITS`: Reader `safe`, Operator `caution`,
  Admin `dangerous`). The rule id is `tenant_rule:<name>` (`rule_ref`).
- `agents_plan`: a tenant's plan gets `agents` (rules added, changed,
  removed, by name), `runs_at_once` (for `personal_agent`), and
  `service_agent_runs_at_once` (when `service_agent` rules exist or are
  affected). An install's plan gets `agents_above_limit` checking both
  `personal_agent` and `service_agent` limits (see below). `agents_diff`
  keys a stored rule on its name; a stored rule that is not a mapping, or
  whose `name` is not text, keys on its whole text, so the plan shows it
  as removed and a valid file replaces it.
- `runs_at_once` holds, for each role, the operations that run at once
  under the file's policy, and wait under the stored policy. The card builds it by
  asking the gate (`gate_decision`, the same function a call asks) for
  each operation and each role: once with the file, once with the stored
  policy, as a personal agent of that role, with no target and no params
  (`_runs_at_once` and `_card_answer` in `policy/agent_rules_plan.py`)
  (`runs_at_once_by_role(..., before=..., before_ops=...)`; `_rule_ops`
  runs once for each side of the plan). An edit that changes neither the
  rules nor what waits lists none. `_rule_ops` reads the operations with the functions
  dispatch uses (`lookup_descriptor`): `visible_scope_clause` (the
  tenant's own copy of a connector in place of the built-in rows, so each
  operation once), `enabled_for_tenant_clause` (the tenant's own on/off
  choice), `installed_owner_clause` and `row_code_missing`. The values
  are `policy_in_force` with the overrides of `load_overrides` (an admin's
  per-operation risk level and approval); no classification entry counts.
  An operation is never listed when it is `safe` (a token runs it
  at once today), or when a check that no rule lowers makes it wait:
  `destructive` (by code, edit or policy), `never_covered_reason` (credential, per-call
  approval, caller address, delete sign), a MEHO change of rights or of
  the policy, or a root shell. A multi-step operation is
  listed when the gate lets it run
  (`test_the_import_card_lists_what_the_gate_lets_a_personal_agent_run`
  in `backend/tests/test_policy_switch_doors.py`). Its level in force is
  at least the level of its highest declared step
  (`highest_step:<op_id>`). It still waits, and is not listed, when one
  of its steps always waits (`step_always_waits:<op_id>`, rule
  `model:always_waits`) or is `destructive`. An operation is not
  listed for a role below its role floor (`role_floor_for`), because a
  person of that role cannot call it at all. The plain approval mark never
  counts as a level. The plan asks
  with no params, so it cannot know the realm of a Keycloak write. When
  the policy lets such a write run and only the realm check of the gate
  makes it wait (`model:protected_realm_waits`), the list names it with
  the line `note` (`PROTECTED_REALM_NOTE` in `policy/agent_rules_plan.py`):
  it can start to run in an ordinary realm when the target's risk level
  allows it, and waits in a protected realm. The card asks with no target,
  so a high-risk target that makes the write wait is not known to it.
  This holds for every listed operation: a high-risk target raises the
  level of a call, so a call the card lists can wait for a person there.
  A plan that lists at least one operation says so next to the list, in
  `runs_at_once_note` (`NO_TARGET_NOTE` in `policy/agent_rules_plan.py`):
  "The list is worked out with no target, so on a high-risk target a
  listed call can wait for a person." Every reader of the card gets the
  sentence, in the whole form and in the short form. A plan whose lists
  are all empty has no such key.
  An install plan
  gets `agents_above_limit` (each tenant with a stored rule above the
  file's limit, one warning each) only when there is such a tenant.
- The card reads the database a fixed number of times, not once per
  operation. While it runs, `card_reads` (`operations/card_reads.py`)
  answers the gate's reads from one load: every override of the tenant
  (`load_overrides`) and the rows the tenant can use (`_stored_row` in
  `operations/call_level.py`, `why_not_usable`). The standing grants and
  the read scope of the made-up service login, whether that login has a
  run approval under the change ticket of the request (`Meho-Work-Ref`,
  `_matching_rows` in `operations/run_approval_gate.py`), and the answer
  for a step the tenant may not use, are read once each. The gate code is
  the same; only where the answers come from changes. A read for another
  tenant, for an operation with two rows, or for a loaded row or override
  of another tenant, goes to the database as before. Outside the card,
  `load_overrides` reads at most 250 connectors per query.
  `_visible_rows` leaves out a connector whose code is missing with one
  read (`code_missing_connectors`). The card drops the gate's info lines
  (`quiet_info_lines` in `logging.py`), logs one `policy_card_planned`
  line, and gives the event loop a turn every 250 operations, so the
  health check still answers. `POST /api/v1/policy/validate` and
  `POST /api/v1/policy/explain` with a `file` show no diff, so they do
  not work out the run lists
  (`build_plan(..., runs_at_once=False)`); its mistakes and warnings are
  the same (`backend/tests/test_policy_agent_rules_plan_perf.py`).
- A request that decides many operations without the card's loads opens
  `one_request()` (`operations/card_reads.py`; the card opens it too). In
  it the gate reads the stored policy files once per tenant
  (`_policy_documents` in `operations/decide_call.py`) and works out the
  level once per operation and kind of caller, for a call with no target,
  no params, and no in-memory raise (`_level`). Nothing is kept after the
  block, so the next request sees a changed policy or level. The approval
  table and the small-team parity test ask in one request each.
- The command line (`printAgents` in `cli/internal/cmd/policy/file.go`):
  `meho policy diff` and the import output print `+ agents: <name>`,
  `~ agents: <name>` and `- agents: <name>` (a rule without a readable
  name shows its whole text), and for each role
  `runs at once for <role>: <connector> <op> (<risk>, <rule>)`. After
  these lines it prints the sentence of `runs_at_once_note` as
  `note: <sentence>`, when the plan has one. A file that changes no rule
  prints no rule line.
- `rules_from_document` reads the stored rules; a part MEHO cannot read
  gives no rule and one warning `policy_agent_rules_not_readable`.
- The export writes the stored `agents` part.
- The decision of a call resolves the matching agent rule per role and
  connector (`cells_for_call`, see "The decision of a call"). Legacy stored
  files that still carry `rights_changes` remain readable with that key
  ignored; new files setting `rights_changes` are refused on validate and
  import. A change of rights is `dangerous` on a normal target and
  `destructive` on a high-risk target and inside MEHO.

## Stricter approvals (`approvals`)

`policy/approvals_part.py` holds the part, its checks, its diff and its
two readers. The part is in the install's file and in a tenant's file,
on every install.

- `approvals.levels` maps a risk level to the lowest role that may
  approve it: `Operator`, `Admin` or `Platform Admin`. A role lower than
  the default (`DEFAULT_APPROVER`: `Operator` up to `dangerous`, `Admin`
  for `destructive`) is refused, so `Reader` is always refused.
- `approvals.operations` is a list of `{op_id, approver, preview}`. The
  operation waits for every caller, the named role or a higher one
  approves, and `preview: true` needs a preview on the approval card.
  `op_id` is a registered op id (of the operations the file can match) or
  one of MEHO's own named actions (`NAMED_ACTIONS` in
  `policy/named_actions.py`: `kb.create`, `kb.delete`, `kb.ingest`,
  `kb.import`, the ids of the knowledge writes). Any other id is refused,
  and the sentence names it. Each operation is listed once.
- "Waits for every caller" holds for a direct call: a call of the
  operation itself. A named operation that runs as a step of a multi-step
  operation gets the answer "wait" too (`model:operation_waits`). With no
  approval in the run, the step waits for its own approval. In a run
  that goes on after a person's approval (of the multi-step operation, or
  of an earlier step of the same run), the step gate (`_gate_subop` in
  `operations/composite.py`) lets the step go ahead under that approval,
  unless the step keeps its own approval (`_covered_by_approved_run`).
  The operation rule is not a reason to keep it. A `destructive` step is
  never covered, and a step that reads, writes or makes a credential
  always waits for its own approval. The other rules are in
  [run-approvals.md](run-approvals.md#the-steps-of-an-approved-multi-step-operation).
- A tenant's entry may only be stricter than the install's entry for the
  same level or operation: a lower role, or `preview: false` where the
  install says `true`, is refused.
- The diff has an `approvals` section (`approvals_diff`), with the key
  `levels.<level>` or `operations.<op_id>` for each entry; `meho policy
  diff` prints `+ approvals: ...`. The export writes the stored part. The
  order of the `operations` entries does not count in `canonical_sha256`.
- `stricter_approvals(install_document, tenant_document)` gives the
  stricter roles by level of both files (the higher role wins), and
  `operation_rule_for(op_id, install_document, tenant_document)` the rule
  of one operation (the higher role; a preview when either file asks for
  one). A stored part MEHO cannot read (the model refuses it, or it names
  a level, a role or an approver MEHO does not know) counts as the
  strictest part there could be, and logs one warning
  `policy_approvals_not_readable`. The readers say so on their own
  (`Stricter.not_readable`, `OperationRule.not_readable`: "the install",
  "this tenant", or both), never as "no part". `not_readable_in` gives
  only that fact, for a caller that needs nothing else. Its callers: the
  plan of an import (`policy/service.py` `_not_readable`: a repair is a
  change; `policy/agent_rules_plan.py` `_approvals_change`), and through
  `ApprovePolicy.not_readable_in` (`load_approve_policy`) the web console's
  policy page and the three starters of unattended work below. Every call of every
  operation of the install, or of that tenant, waits
  (`model:policy_not_readable_waits`). Only a Platform Admin may approve,
  reject or turn down (`approve:policy_not_readable`); the lists and views
  show such a request as not approvable (`may_approve_reason`
  `policy_not_readable`), `meho policy explain` names the Platform Admins,
  and the web console's policy page says that the stored policy cannot be
  read and that a Platform Admin must store it again. While a stored part
  cannot be read, an approved call goes ahead only on a Platform Admin's
  approval: the check before an approved call goes ahead asks the same
  approve rule (`approved_run_rights`). The way out: a Platform Admin imports a readable policy and
  approves the import.

  While a stored part cannot be read, MEHO starts no unattended work for
  that tenant: every call would wait for a person. The three starters ask
  `load_approve_policy(...).not_readable_in()` first:

  - a Sensor tick records `unknown` with the reason
    `stored_policy_not_readable` and makes no call; the count of failed
    logins of the Sensor stays as it is;
  - a satellite runner gets no work items on its poll, and each Sensor
    bound to it is left off with the reason `stored_policy_not_readable`;
  - a scheduled agent run (from the scheduler or from the Sensor
    investigator) is not started: its record ends `failed` with
    `policy_not_readable`.

  As a backstop, a call that no person and no agent session waits for (a
  login that MEHO's own code builds with `in_code_kind` `system` or
  `runner`, and a runner login) stores no approval request:
  `create_pending_request` refuses it with the reason code
  `policy_not_readable`, and the call gets a `denied` audit row. A person,
  a person's tool and an agent session wait for a person's approval. A
  scheduled agent run that is already running when a part becomes
  unreadable behaves like a hosted run that a person started: each call
  that waits stores one request, bounded by its turn budget and its wait
  timeouts; the next scheduled start is not started. The scheduled
  topology refresh reads its systems directly through the connector, not
  through the policy gate, and this rule does not stop it.
  `backend/tests/cross/test_policy_part_not_readable.py`
  checks the call, the approve, the reject, a view, explain, the way out
  and that no reader takes "cannot be read" for "no part".

## The policy model

Three pure functions hold the whole model. They read no database and
no setting. `decide_call` in `operations/decide_call.py` calls them for
every call, with no switch (see "The decision of a call" below). `backend/tests/test_policy_level.py`,
`test_policy_model.py` and `test_policy_approve_rule.py` check them cell
by cell.

### The level in force

`level_in_force(row, *, high_risk, overrides, steps, has_preview)` in `policy/level.py`
gives the level of one operation in one tenant, and the short ids of the
rules that set it (`reasons`). `high_risk` is true when the call runs on a
high-risk target. It has no default, so every caller must say it. `decide_call` passes the
mark of the call's target (`is_high_risk`).

1. The code level of the row (`code_level`). The level of an operation
   imported from an API file (`source_kind == "ingested"`) is the higher of
   two levels: the level of the rule table on its stored facts
   (`imported_by_table`, [policy-classification.md](policy-classification.md),
   "The rule table"), and its stored level (`imported_stored_level`). So
   the confirmed facts can raise the level of an imported operation, never
   lower it. When the two levels are the same, the reason is
   `imported_by_table`. With no declared facts the rule table gives
   `destructive`. An empty `changes_rights` of such a row counts as not
   declared, so the row is `destructive`. A stored level that is not one of the four counts as
   `destructive` (`unknown_is_destructive`), for every row.
   A typed or multi-step row that is stored below `destructive` and
   declares `cannot_be_undone=True` is `destructive` (`cannot_be_undone`).
   The stored level is a floor. Such a row, or an imported operation whose
   stored level is below `destructive` and whose facts raise it to
   `destructive`, is `dangerous` when it has no preview that gives the
   "what else is affected" block (`has_preview=False`), and every call of it
   waits for a person (`always_waits`). The reason is `imported_no_preview`
   for an imported row and `no_blast_radius_preview` for the others. With
   the block it stays `destructive`. A row stored as `destructive` stays
   `destructive`, with or without the block. `has_preview` defaults to true,
   so a caller that does not say it gets the stricter `destructive`. The
   fact comes from the code that registers the preview
   (`has_blast_radius_preview`, [policy-classification.md](policy-classification.md),
   "The blast-radius mark of a preview"), never from the input of a call.
2. Each raise of the install (`raised_by_install`) and of the tenant
   (`raised_by_tenant`). A raise never lowers. An override that turns
   approval off changes nothing: there is no lowering.
3. For a multi-step operation, the level in force of each declared step
   (`highest_step:<op_id>`), worked out with the same function, the
   high-risk mark of the target the step runs on (`Step.high_risk`) and the
   step's own preview fact (`Step.has_preview`). `Step.high_risk` has no
   default: whoever builds a step passes the mark of its target, and for a
   step on the parent's target that is the parent's mark. `steps` is a list
   of pairs (op id, step), one for each declared call: when the operation
   calls the same operation twice, each call is its own step with the mark
   of its own target. The answer is the same in every order of the steps.
   The approval table (`backend/tests/approval_table.py`) builds one step
   for each declared call. The register of steps names no target for a
   call, and a call may go to another target, so the table counts each
   call on a high-risk target. A
   declared step with no row in the tenant counts as `destructive`. In a
   multi-step operation of a connector package it counts as `dangerous`
   (`step_row_missing_in_package`; see "A declared step with no stored
   row" in the plan below). A step that is an operation already on the
   way to it (a loop in the step lists) counts as `destructive`, with or
   without a stored row. When
   every call of a step waits for a person, every call of the operation
   waits too (`step_always_waits:<op_id>`).
4. The highest level wins. A level that is not one of the four counts as
   `destructive` (`unknown_is_destructive`).
5. The high-risk raise. When `high_risk` is true (`high_risk_target`), or
   the row's connector is one of MEHO's own (`inside_meho`, the closed list
   `MEHO_OWN_CONNECTORS` in `policy/meho_itself.py`), an operation that
   changes rights, or whose `credential` is `write` or `mint`, is
   `destructive`. A `changes_rights` that is not declared counts as yes.
   Every other operation keeps its level, and the raise never lowers. The
   reason is added only when the raise changes the level. Today eight
   built-in operations of MEHO itself move: `policy.apply`,
   `policy.classify`, `secret.handoff.export`, `secret.handoff.import`,
   `secret.move`, `targets.remove`, `targets.update` and `tools.sign_out`.
   A change and a removal of a target count as a change of rights: a
   target's address and sign-in settings decide where MEHO sends its
   logins. So only an Admin or a Platform Admin approves them, also for a
   target without the mark "high risk".
   `backend/tests/test_policy_meho_itself.py` fails when a built-in
   connector whose handlers live in one of eight packages under
   `meho_backplane.connectors` is missing from the list: `audit`,
   `inventory` (without its inventory sources of vendor systems), `policy`,
   `secret`, `spaces`, `targets`, `tools` and `topology`. A new package of
   MEHO itself must be added to the package list of that test too.
6. The raise of an imported change of rights. An operation imported from
   an API file that declares `changes_rights=True` is `destructive` on
   every target (`imported_changes_rights`), also when it has no preview,
   as for the high-risk raise. So no standing grant and no run approval
   covers it, and a person approves each call. The rule table keeps
   `dangerous` for a change of rights, so a typed or multi-step operation
   that declares it keeps its level. The reason is added only when the
   raise changes the level.

The step reasons in `policy/fixed_rules.py` read `changes_rights` too.
The decision of a call reads it only through `level_in_force`, with
`credential`, to give the level. The agent-rule key `rights_changes` no
longer counts in a decision.

### The default policy

`decide(level, column, role, cells, limits, op_rule, cover, *, always_waits)` in
`policy/model.py` answers `run` or `wait` for one call and names the rule.
The caller column is `person` (the web console), `personal_agent` or
`service_agent` (`column_of`: the kind `system` reads `personal_agent`; a
runner keeps its own path). The default policy (`PolicyCells.default()`:
every agent cell waits; every outer limit `safe`) gives the same answer
for every role:

| Level | `person` | `personal_agent` | `service_agent` |
|---|---|---|---|
| `safe` | run (`model:safe_runs`) | run (`model:safe_runs`) | run (`model:safe_runs`) |
| `caution` | run (`model:person_runs_caution`) | wait (`model:waits_for_person`) | wait (`model:waits_for_person`) |
| `dangerous` | wait (`model:waits_for_person`) | wait (`model:waits_for_person`) | wait (`model:waits_for_person`) |
| `destructive` | wait (`model:destructive_waits`) | wait (`model:destructive_waits`) | wait (`model:destructive_waits`) |

The steps, in order; the first that fits decides:

1. `destructive` waits (`model:destructive_waits`). Nothing below changes
   it: no cell, no cover.
   A call whose level in force always waits (`always_waits` of
   `level_in_force`) waits too (`model:always_waits`): no cell, no cover.
   `always_waits` has no default, so every caller must say it.
2. An operation rule (`approvals.operations`) waits
   (`model:operation_waits`).
3. `safe` runs (`model:safe_runs`).
4. A person runs `caution` (`model:person_runs_caution`) and waits at
   `dangerous` (`model:waits_for_person`).
5. An agent column at `caution` or `dangerous` reads its cell. A cell
   `run` counts only at or below the column's outer limit and the role
   limit (`ROLE_LIMITS`: Reader `safe`, Operator `caution`, Admin and
   Platform Admin `dangerous`): then `model:agent_cell_runs`; above a
   limit the call waits (`model:above_limit_waits`).
6. A `service_agent` call that would wait runs with a cover: a standing
   grant (`model:standing_grant_runs`) or a run approval
   (`model:run_approval_runs`).
7. Else the call waits (`model:waits_for_person`).

Role refusals are not part of `decide`: `policy_gate` runs them first. A
hosted agent run asks twice and takes `stricter(a, b)`: `wait` wins.

`cells_for_call(install_document, tenant_document, role=..., connector_id=...)`
is what `decide_call` calls on every request: it resolves the matching
`agents` rule per caller column (`personal_agent`, `service_agent`), role
(`Platform Admin` counts as `Admin`), and `connector_id` via `rule_for`,
and fails closed to `PolicyCells.default()` when `connector_id` is missing
or blank. `cells_of(install_document, tenant_document)` remains available
for global (unscoped) cell summaries where a cell is `run` only when the
rules let every eligible role run it on every connector.

### Who approves

`may_approve(role, level, *, relation, stricter)` in
`policy/approve_rule.py` answers yes or no for one waiting request and
names the rule:

| Role | `safe` | `caution` | `dangerous` | `destructive` | Rule |
|---|---|---|---|---|---|
| Reader | no | no | no | no | `approve:reader_never` |
| Operator | yes | yes | yes | no | `approve:operator_up_to_dangerous` |
| Admin | yes | yes | yes | yes | `approve:admin_all` |
| Platform Admin | yes | yes | yes | yes | `approve:admin_all` |

- A Reader approves nothing, also with the `approver` flag.
- The relation (`own`, `own_agent`, `any_agent`, `other_person`) does not
  change the table. For `unknown_requester`, the role needed is the higher
  of the role for the request's own level and the role for `destructive`,
  each with the stricter entries.
- A stricter entry (`Stricter`: the levels of `stricter_approvals` and the
  rule of `operation_rule_for`) raises the role that is needed
  (`approve:stricter_level`, `approve:stricter_operation`). It never lowers
  it.
- A machine login is not a role here: `_check_reviewer_role` in
  `operations/approval_queue.py` keeps refusing it.

### The three file parts

The model reads these three parts of a stored policy file, one example
each:

```yaml
# The install's file: the outer limit of each kind of agent.
limits:
  personal_agent: caution
  service_agent: dangerous
```

```yaml
# A tenant's file: which levels run at once for each kind of agent.
agents:
  - name: ops-robots
    caller: service_agent
    roles: [Operator, Admin]
    up_to: dangerous
```

```yaml
# The install's file or a tenant's file: stricter approvals.
approvals:
  levels:
    dangerous: Admin
  operations:
    - op_id: kb.create
      approver: Admin
      preview: true
```

### The decision of a call (`decide_call`)

`policy_gate` in `operations/_validate.py` decides every call. It runs
four refusals first: an agent login that MEHO revoked, a step whose
operation the tenant may not use (the tenant turned it off with its own
setting, it is imported and not switched on, its package is not installed, MEHO left it out when it
started, its code is not here, the tenant's own copy of the connector does
not have it, or MEHO cannot use it here for a reason it has no name for; a
row of another tenant never counts), a caller who may not ask for this call at all (for
example a Reader who asks for a change), and an MCP profile with a
connector list. Each of them keeps its own rule for the audit row
(`gate:agent_revoked`, `gate:step_not_available`, `gate:reader_change`,
`gate:requester_check`, `gate:mcp_profile`). Then it asks `decide_call` in
`operations/decide_call.py`. There is no switch: since release 0.50 every
call goes this way.

Such a step is never sent: the gate refuses it at the step
(`unavailable_step` in `operations/_validate.py`). Before a multi-step call
starts, the same check reads its step lists, also the step lists of a
multi-step operation on them (a list that leads back ends), each step on
the connector of its list and on the connector of the call. It runs at the
first call and again before an approved run starts, whoever approved it
(`approved_run_refusal` in `operations/approved_run_rights.py`). It
refuses the whole call before the start when it finds such a step on the
step lists: nothing runs and no approval request is made. A step found
only later is refused when it is reached.

A step whose operation was imported from a spec and is not switched on
refuses the whole multi-step call, with the reason "this operation is
imported and not switched on" (`imported_and_off_clause` in
`operations/_lookup.py`). The reason is true when nobody switched it on
after the import and when a person switched it off: MEHO cannot tell the
two apart. A built-in operation that the tenant turned off with its own
setting refuses the call with "the tenant turned this operation off".

**One place gives the answer.** `gate_decision` (the four refusals, then
`decide_call`) returns the verdict, the reason, the rule and the level in
force (`CallDecision`). A call, a preview, `meho policy explain`, the
import card of a policy file (`policy/agent_rules_plan.py`) and the
approval table of the tests (`backend/tests/approval_table.py`) all ask
it. It takes the policy files as an optional input
(`CallFacts.documents`): explain with `--file` and the import card decide
with a file that is not stored.

What `decide_call` reads, in this order:

1. **Refusals.** A person below the operation's role floor is refused, in
   the web console and with a token (`model:role_floor`). The role is
   `Operator.effective_tenant_role`: a Platform Admin counts as an Admin
   in every tenant, so no floor refuses them. The refusal names the
   roles as people see them: `targets.register needs the Admin role;
   your role is Operator (rule model:role_floor)`. An agent login,
   a service login and a hosted agent run below that role are not refused:
   for them no rule lets the call run (no agent rule, no standing grant,
   no run approval, and not the rule that runs a `safe` call), so the call
   waits for a person who has the role, and the person who approves is
   checked at the approval. In a hosted agent run of a person below the
   role, a call that the run's agent would run at once (a `safe` call: no
   agent rule counts below the role) is refused (`model:role_floor`);
   every other call waits for a person who has the role, and the person
   who approves is checked at the approval. An agent
   grant that refuses the call refuses it (`model:agent_grant_refused`); a
   matching grant row that says "needs approval" makes a `safe` call wait
   (`model:agent_grant_waits`). The role limit of a Reader makes no `safe`
   read wait: a Reader's agent runs it at once. A call of an imported
   operation on a high-risk target is refused when nobody confirmed its
   facts and it has no preview (`model:unconfirmed_on_high_risk`).
2. **The level in force** (`call_level`): the level the operation was
   registered with, the stored raises of the install and the tenant, the
   declared steps, the high-risk mark of the target and the preview fact
   (`level_in_force`). A step row that the step gate builds in memory
   takes its facts from the stored row of its operation
   (`with_stored_facts`). That row is resolved once, and the level, the
   open-row check, the agent rules and the cover all read it, so a step
   gets the answer of the same call made directly. A call whose
   input makes it a delete counts at least as `dangerous`. A call with a
   rule for the call itself waits for a person on every call, with no
   agent rule and no cover (`model:always_waits`): a call that sets a
   parameter marked "wait when set"; a call that handles a credential by
   its input or by its connector's mark (`declare_credential_check`,
   `declare_credential_capable`: for example a read inside a guest
   machine, a console, or a read of stored secrets through a generic
   call); and every call of an operation that its connector marked "a
   person approves each call" (`declare_per_call_approval`).
3. **Run or wait** (`decide`): the level, the caller's column, the role,
   the agent rules as cells, the outer limits and the operation rules of
   `approvals.operations`. It reads only the parts `agents`, `limits` and
   `approvals` of the stored policy files: no old classification entry, no
   routing and no switch. With no stored install file, it uses the default
   policy file.
4. **A cover** for a waiting call of a service login.
5. **A check of the call's input.** A Keycloak write in a protected realm
   (MEHO's own login realm, `master`, the admin realm of the target)
   never runs at once, for every kind of caller, with every policy, also
   on a target whose high-risk mark a Platform Admin lowered. It waits for
   a person, and only a platform admin approves it. When MEHO cannot read
   the realm (for example Keycloak does not answer), the write counts as
   one in a protected realm, and the reason of the rule says "or MEHO could
   not read the realm". For a write without a
   per-call mark, the audit row names the rule `model:protected_realm_waits`
   with every policy, also when the policy alone makes the call wait (the
   default policy). A write with a per-call mark waits on every call, in
   every realm, and its row names the rule of its per-call wait. A call with no
   params (the import card, the pre-check of a step in a preview, the
   check of a second target) keeps the rule of the policy when the policy
   makes it wait and no standing grant or run approval would cover it.
   `meho policy explain` asks with empty params, so the
   check reads the realm of the target, as for a call. When the policy lets it run,
   or when a service login has a standing grant or a run approval that would
   cover it in an ordinary realm, MEHO
   cannot tell the realm: the answer is "wait" under
   `model:protected_realm_waits`, and its reason says both cases in one
   line (`REALM_NOT_KNOWN` in `operations/decide_call.py`): in an ordinary
   realm the realm check lets it pass and the other checks of the call
   still apply (for example the read scope of a service login), in a
   protected realm a person approves it. The
   step pre-check (`preview_step_verdict`) names such steps with that
   line. The step gate and the call have the params, so they give the
   answer for the realm of the call. The check is
   `grant_cover_refusal` in `operations/grant_cover_check.py`, the same one
   that keeps a grant and a run approval from covering the call.

A hosted agent run asks twice, once for the caller and once for the run's
agent in the `service_agent` column. The stricter answer wins.

**An open row.** A typed or multi-step operation that leaves out one of
the nine facts (`is_open_row`, `leaves_out_a_fact`). For an open row,
the code's approval mark, a credential op class, an address parameter or
the root shell mark make
the level at least `dangerous`. No agent rule counts for it: it reads the
default cells. A standing grant and a run approval cover it, and grant
create checks it, exactly as before release 0.50.

**A write step.** A multi-step operation that declares a write step counts
at least as `dangerous`. A write step is a declared step that is not a
declared read, or that writes or makes a credential (`is_write_step` in
`operations/write_steps.py`). The step gate checks every shipped write step
at `dangerous` (`WRITE_STEP_LEVEL`), whatever the stored row of the step
says. So the approval card, the preview and the check of each step show the
same level, and one approval of the card covers its steps: no step waits
for a second approval because its level is above the card. An operation
that such a step raised names the step (`highest_step:<operation id>`) and
`declared_write_step`. Read steps raise nothing: an operation whose steps
are all declared reads keeps its level. The level never goes down by this
rule. `backend/tests/test_write_step_card_level.py` runs a call and its
approval, and `test_no_built_in_operation_rises_by_a_declared_write_step`
in `backend/tests/cross/test_approval_table_snapshot.py` pins that no
built-in operation rises by it.

**The card shows what the steps are checked at.** One function gives the
level a step is checked at: `step_check` in `operations/step_level.py`. The
step gate calls it when the step runs (`_gate_subop` in
`operations/composite.py`), and `call_level` calls it for each declared
step of the operation, on the target of the call. The level code reads no
row, no mark and no classification of a step itself. The check, in the
order of the step gate:

1. the row of the step, built in memory (`step_gate_row`);
2. the override rows of the step's operation (`apply_step_policy`), so an
   override row that raises a step raises the card, also for a step with no
   stored row;
3. the rows the step rule reads: the row of the step itself;
4. the level in force of the row, with the stored facts of the step's
   operation and the step's own declared steps (`call_level`).

The level of the check is the highest of these (`checked_level` in
`operations/run_step_rules.py`). Before a step runs, nobody knows what its
handler will declare for it. Then the stored row of the step's operation
stands in: its level, its approval flag and its parameter schema. A write
step, and a step with no stored row, counts at least at `dangerous`. So
where MEHO cannot tell, the card gets the higher level. When the step
runs, the stored row still counts next to what the handler declares: the
higher level and either approval flag, and a step with no stored row
counts at least at `dangerous` (#7998). So the step gate never checks a
step below the level the preview and the card show. A stored step whose
open row a call raises names `step_raised_when_called` on the operation.
When the row of the step is above its level in force, the answer of the
check names `stored_step_level`.

- **Two or more lists for one operation id.** A step list is looked up by
  operation id, and MEHO keeps every list that a connector declared for it
  (`governed_subops_for(op_id)`), in every order of registration. For
  example, a package can register the list of an operation only under one
  of two versions of its product. The one rule
  (the module text of `operations/governed_subops.py`):

  > When two or more connectors declare steps for the same operation id,
  > MEHO cannot tell which list a call runs, so it counts the stricter
  > answer: the steps of every declared list count for the call, each step
  > is checked on the connector of the call and on the connector its list
  > names, and the higher level counts. A step is left off the card as
  > 'waits for its own approval' only when it waits on every connector it
  > is checked on. A declaration that an operation has no steps counts only
  > when no connector declared a list for that operation id; it never
  > cancels a list.

  On the same level, the check that waits on every call counts.

  For each step, each connector gives its own answer with its own rule for
  a missing row; the step counts as a write when either connector says
  write, its level is the higher of the two, and it waits on every call
  when either says so.

  One function checks a step on the two connectors
  (`stricter_step_check` in `operations/step_level.py`). The level in force
  of the operation and the preview of its steps both ask it. The approval
  card lists each step under the connector of its list and under the
  connector of the call (`card_steps_of`), the two connectors the step is
  checked on, so one approval covers the step on the connector it runs on.
- **A step that waits for its own approval on every call does not count.**
  That is a credential step, and a step that its own connector marked "a
  person approves each call". No card covers such a step, so counting it
  would make the run wait twice, for the card and for the step. This holds
  with and without a stored row for the step, at every stored level. The
  declared steps of such a step still count.

`meho operation preview` prints the level in force, and names the
registered level next to it when the two differ.
`backend/tests/test_card_level_is_the_step_gate_level.py` and
`backend/tests/test_card_level_one_step_check.py` run these cases through
a call, its approval and the run after it.

**The two covers.** A live standing grant and a live run approval cover a
waiting call of a service login by level only: up to `dangerous`, never
`destructive`. A `dangerous` operation with a credential or an address from
the caller can be covered. This holds for an operation that declares all
nine facts. For an operation that leaves out a fact, no cover helps a call
that `never_covered_reason` names (a credential call, the mark "a person
approves each call", a caller-address field, always wait, a delete sign),
and no run approval helps a root shell command ("An operation that leaves
out a fact" below). No cover helps a call that always waits
(`model:always_waits`) or that an operation rule holds
(`model:operation_waits`), and no cover helps a Keycloak write in a
protected realm (step 5 above). Grant create (`_review_by_level` in
`operations/service_grants.py`) refuses a grant when the person who makes
it lacks the operation's role, for a wildcard in the operation id, the
connector id or the login, and when no grant can cover a call of the
operation: the level in force is `destructive`, or every call of it waits
(`always_waits`, the mark "a person approves each call", a credential
capable operation). A grant that names one target is checked with that
target, so its high-risk mark counts; a target the maker's tenant does not
have is refused. A target name pattern is stored as before. A request for a
run approval passes the same check (`cover_refusal_by_level`), so a
`dangerous` credential read can be asked for. MEHO makes no delete
grant.

**An edit of one operation.** An edit stores only a risk level
(`apply_policy_edit` in `operations/op_policy.py`), because the gate reads
only that. "Approval on" is stored as a raise to `destructive`, the way
migration 0206 converts the edits of earlier releases. "Approval off"
passes its checks and stores no flag; it ends the scope's raise to
`destructive`. With your own PostgreSQL, or with a rolling update, 0.49 can
store an edit with a flag after migration 0206. So every start makes the
same changes as 0206 (`operations/old_policy_rows.py`): an edit with
"approval on" becomes `destructive`, an "approval off" flag is cleared, and
a live sandbox delete grant ends. An edit that a 0.49 pod stores after a
pod with this change has started is converted at the next start of a
release with this change. The step takes the edit lock of each operation it
converts (`_lock_operation`), and an update changes a row only while it
holds its flag. So a live edit on a serving pod and the step take turns,
and the step never writes over an edit of 0.50 or later. The updates take
the row ids in batches of 10,000, in the same transaction, because the
PostgreSQL driver takes at most 32,767 parameters in one statement. The
step holds one lock per operation it converts, in the database's shared
lock table: with very many such operations, the database answers "out of
shared memory", and `max_locks_per_transaction` must be raised. The step
waits at most 60 seconds for a lock. A failure, also a wait that runs
out, stops the start.

**No exception to "destructive always waits".** An Admin's own change of
rights in the web console gets the answer of every other call of that
level: it waits when its level in force or a rule of the policy file says
so, and the Admin approves it there.

Every answer keeps its rule (`model:<rule>`, `keep_rule` in
`policy/stamp.py`). The dispatcher writes it on every audit row, with the
kind of caller (`auth/caller_record.py`), with no switch. A preview keeps
the rule of its own decision too (`keep_preview_rule`), and the audit row
of the preview request names it (`preview_rule_columns`, read by `audit.py`
and `mcp/audit.py`). The dispatcher
asks for the preview hash and the "what else is affected" block when the
level of the row is `destructive`: the registered level with the raises of
the install and the tenant, as in earlier releases
(`_handle_needs_approval` in `operations/dispatcher.py`). So a call of an
operation that an admin raised to `destructive`, also by an "approval on"
edit, is refused without the hash of a preview. When the operation has no
preview with the block, the refusal says so in plain words: the operation
has no such preview, so it cannot run at the level `destructive` on this
target. A level that only the high-risk mark, a step or the facts made
`destructive` waits and binds nothing.

The approval card of a waiting call holds two levels (`stamp_card_levels`
in `operations/dispatcher.py`). `safety_level` is the level in force of
the call, from the gate, so the approve rules read it: a call that its
target raises to `destructive` is approved only by an Admin.
`registered_level` is the level of the operation's own row. The preview
binding checks, when the call is stored and at approve time
(`registered_level` in `operations/approval_queue.py`), read it, and so
does the check that an approved call did not get a higher level since
(`operations/approved_run_rights.py`). For an open row the floor of
earlier releases keeps the call waiting, and the card keeps the level of
the row.

### A decision reads no name (the guard)

The policy model guesses nothing from a name or an HTTP verb
(`docs/decisions/2026-11-29-policy-model.md`, decision 1, "The double
check"). A test checks this in CI:
`backend/tests/test_decisions_read_no_names.py`. It reads the source of
the modules that decide "run, wait or refuse" (`DECISION_MODULES` in the
test, each with why it decides). It fails when one of them:

- matches an op id against a pattern, a name start or a name ending;
- reads an HTTP verb, from an op id (`GET:`) or from the stored method;
- imports or reads a list of names (`meho_backplane/delete_names.py`, the
  lists of name endings of the class guess, and the write words that only
  tests read, `backend/tests/_write_words.py`);
- reads `resolve_op_class`, `classify_op` or `resolve_operation_op_class`,
  which guess a class from the name of an operation;
- reads `hard_to_undo`.

The failure names the module, the line and the rule. A comment or a
docstring does not count. The rules are in
`backend/tests/_decision_name_reads.py`.

The reads that stay are in `ALLOWED` in the test, function by function,
each with its expressions and its reason. There are three kinds: a pattern
that an admin sets (the op pattern of an agent grant, the target-name
pattern of a standing grant), the class guess where planning decided that
it stays, and the old answer for an operation that leaves out a fact.

An entry is for its expressions only, for example
`fnmatch(op_id, row.op_pattern)`. Another read of the same rule in the
same function fails the test. Each expression is allowed at one place: a
second use of it in the same function fails the test too. An expression
that is not in the code any more fails the test too, so the list only gets
shorter.

A whole op id as the key of a lookup (`rows.get("GET:/items")`) is no read
of its verb. A check of the start of an op id (`"GET:"`) is one.

A name counts where Python binds it. A matcher that one function imports
under another name (`from fnmatch import fnmatchcase as matches`) counts in
that function and in the functions inside it. In another function, a
parameter or a local name `matches` is an ordinary name.

The guard reads a default value, a decorator, a base of a class and the
first iterable of a comprehension with the names around them, as Python
does. So `def decide(op_id, matches=matches)` reads the matcher. A default
value sets its parameter: after `lambda name=op_id: ...`, `name` is an op
id. A name that is set from a regex function (`find = re.search`) is a
regex function.

**When your change fails the guard:** do not add an entry. Declare the
fact on the operation (its attributes, or a mark that its connector
registers) and read that.

The guard reads only the listed modules, and only a read that stands in
the module itself. When you add a module that decides, add it to
`DECISION_MODULES`.

`operations/op_policy.py` (the check of an edit of a risk level or an
approval flag) still reads the class guess and a list of names. It is on a
short list of its own, `HARD_TO_UNDO_ONLY_MODULES`: the guard checks only
the `hard_to_undo` rule there.

## The shipped "small team" file

`deploy/policy-profiles/small-team.yaml` is MEHO's default policy. The
same file is packaged at
`backend/src/meho_backplane/policy/profiles/small-team.yaml` (listed in the
wheel `artifacts` in `backend/pyproject.toml`), so MEHO has it without a
network. It holds the built-in taxonomy (`DEFAULT_TAXONOMY` in
`policy/classification.py`) and no classification entries.

Until a policy for the whole install is stored, the install's policy is
this file (`builtin_install_document` in `policy/service.py`):

- `build_plan` compares an install file against it, so importing the file
  on a fresh install is "No change.", and `based_on` is its SHA-256;
- `export_policy` for `scope: install` writes it;
- a tenant import checks against its taxonomy.

The runtime (`policy/store.py`) does not read the file: with no stored
install policy it uses `DEFAULT_TAXONOMY` and no entries, which is the
same. `backend/tests/test_policy_small_team_parity.py` keeps the two
copies equal, keeps the file's taxonomy equal to `DEFAULT_TAXONOMY`, and
checks that storing the file changes no operation. For every registered
operation it compares, with and without the file: the risk level, the
wait, "always wait", the category, who may approve (the roles of the one
approve rule, `roles_that_may_approve`, with the stricter entries of the
stored files), and
the answer of `policy_gate` (run, wait or refuse, and the reason) for
seven kinds of caller, with a standing grant, an agent grant and a run
approval. The file has no `routing` section. It cannot have `bindings`:
they are for a tenant's file only.

## Checks

The parser (`policy/document.py`) uses the strict YAML loader of the
settings file (`instance_settings/schema.py`): a repeated key, a YAML
anchor or alias, an unknown key, and an entry that is not a map are each a
mistake. The file may be at most 1 MiB.

The checks against what MEHO knows (`policy/validate.py`) run on every
operation the file can match: for a tenant's file the built-in operations
and the tenant's own; for the install's file every operation. Each problem
is one sentence that names the entry:

- An unknown category, an unknown risk level.
- **Floor: a secret.** An entry that sets `risk: safe` or
  `always_wait: false` on an operation that shows a secret
  (`operations/credential_read.py`) is refused: a file may not set such an
  operation to `safe` or turn its wait off.
- **Floor: an address the caller gives.** The same for an operation with a
  parameter that holds an address MEHO connects to
  (`operations/caller_address.py`).
- **Floor: the code's level.** A `risk` below the operation's level in the
  code is refused. A file can raise a risk level, not lower it.
- **An install-wide "always wait" or risk level.** In a tenant's file, an
  entry with `always_wait: false` that matches an operation the install's
  policy makes always wait is refused. So is an entry that decides a lower
  `risk` than the install's level for a matching operation; a more
  specific tenant entry with the install's level or higher makes it fine.
  The sentence names the install entry, for example
  `install:classifications[0]`, and the operation where the part does not
  count. For a wide entry it suggests a more specific entry or a narrower
  match, not to remove the level, because the level still counts for the
  other operations.
- Two entries that give one operation a different category (or a different
  value for one label key) at the same level.
- **Routing** (`policy/routing.py`, `routing_mistakes`): an unknown
  category or risk level in `match`; a group kind that may approve none of
  the changes the entry routes ("`routing[N]` asks `ROLE`, but `ROLE` has
  no `approve` rule for these changes."); and a risk level that no group
  kind of the entry may approve ("A LEVEL change in category CAT can wait,
  but no role may approve it. It would wait until it expires."). An entry
  without `risk` is checked on all four risk levels. Readers never
  approve; Operators approve only `safe` and `caution`
  changes of other people.
- **Routing and the role floor** (`policy/validate.py`,
  `_routing_floor_mistakes`): only Admins approve an operation that needs
  the `tenant_admin` role (for example `targets.register`). For each known
  operation with that floor, the check works like the run: for each risk
  level the operation can wait at (its level and every level above), the
  first entry that fits wins (by its category, its connector, and a
  `risk` that is that level, or no `risk`). Only that entry is checked.
  When it does not ask Admins, that is a mistake ("`routing[N]` fits
  `OP` of connector `C`, but only MEHO-Admins may approve it and the entry
  does not ask them. It would wait until it expires."). So an earlier
  entry with `risk: caution` that asks Admins covers the `caution` level,
  and a later entry is not checked at that level.

- **Limits** (`policy/limits.py`, `limits_mistakes`): the check reads
  whether the file has the key `limits`, not whether it has a value. A
  tenant's file that holds it is refused.
- **No new risk level or "always wait"** (`new_risk_or_wait_mistakes` in
  `policy/validate.py`): a `classifications` entry that sets `risk` or
  `always_wait: true` is a mistake, unless the stored file of the same
  scope already holds the entry with the same `match` and the same
  values. The sentence (`NO_NEW_RISK_OR_WAIT` in `policy/store.py`) says
  to use a raise of the operation's level instead.

At most 50 mistakes are listed, then one line says how many more there
are.

## The `routing` section decides nothing

The `routing` section is stored, shown in the diff and exported as data.
It limits nobody: a waiting request gets no approver kinds from it, and
the approve click checks no routing. Who may approve comes from the one
approve rule and the stricter entries under `approvals`
([approvals.md](approvals.md), "At the click"). The import still checks
the entries (see "Checks"). `meho policy explain` reads no routing.

**A tenant entry against the install's classification.** The import
refuses a tenant entry that sets back an "always wait" of the install's
policy, or that sets a lower risk level than the install's policy (see
"Checks"). For such an entry that is already stored, `export_policy`
writes one `# Has no effect: ...` comment above the entry, with the same
text as the import refusal. The entries are data: no call reads them
([policy-classification.md](policy-classification.md)).

## Plan, import, approval

`policy/service.py`:

- `build_plan` parses and checks the file and works out the diff. It
  writes nothing. The diff has the sections `description`, `taxonomy`,
  `classifications`, `routing`, `bindings` and `limits`, each with
  `added`, `changed` (`before` and `after`) and `removed`. The `limits`
  section is there only when the stored policy or the file has limits; each item names its `key`. A routing entry is found by its
  `match`; it is `changed` when its approvers or its place in the list
  changed (`index`, and `was` for the old place). Each classification entry also has `matches` (how many
  operations it matches) and `changes` (how many of those get other
  values). Entries are told apart by their whole `match` (each part on its
  own), so two different matches never share one line. `operations_changed` counts all operations whose values change.
  `based_on` is the SHA-256 of the meaning of the stored policy (key order,
  comments and empty keys do not count). It covers only the stored policy
  of the import's own scope. A tenant import does not notice a change to
  the install's policy, or to the category and labels of a single
  operation (`operation_policy_override`), made after the plan. The run
  plans again, so the floors and conflict checks still use the policy of
  that moment; only the diff the approver saw can be out of date.
- The same file twice, or a file with the same meaning, is "No change.":
  nothing waits, and no version is written. So is the file that
  `export_policy` wrote, for each scope: a tenant's file
  writes the shipped bindings only as a comment when the tenant has no
  stored bindings (see `policy-bindings.md`).
- An import is a change of rights. `POST /api/v1/policy/import` calls the
  typed operation `policy.apply` (`connectors/policy/apply.py`, connector
  `policy-registry-1.x`) through the dispatcher. It is `dangerous`, waits
  for a person to approve each call, needs the `tenant_admin` role, and
  carries the rights-change mark: an admin approves it with a click in the
  web console, and may be the importer ([approvals.md](approvals.md)). An
  admin's own call in the web console waits like every other call, and so
  does the REST import route. The params are the
  scope, the file, its SHA-256 and `based_on`. The approval card shows the
  plan (a preview builder) and who asked (a permission preflight).
- Only a person asks for an import, and only a platform admin asks for
  `scope: install`. The import route checks this at the door. For every
  other path to `policy.apply` (`call_operation`, the REST dispatch route,
  `meho call`), the operation registers a requester check
  (`register_requester_check` in `operations/role_floors.py`). The policy
  gate runs it first, for every kind of login, so an agent, a service
  login, a hosted agent run, or a tenant admin asking for `scope: install`
  is refused before the request waits and before any plan is built. The
  preview builder refuses the same callers too.
- When it runs, `policy_apply` checks the requester again from the
  request: the approval card's record must say a person asked, with no
  agent acting for them, and for `scope: install` a platform admin. A
  request without that record does not run.
- When it runs after the approval, `apply_policy` checks the SHA-256 of
  the file and plans again. If the stored policy changed after the plan:
  "The policy changed after this import was planned. Run the preview
  again." Nothing is written then.
- The stored card of a tenant import
  also holds `planned_with_install_limits`: the hash of the install's
  stored `limits` and `classifications` (`install_limits_sha256`). At the
  run after the approval, MEHO compares this recorded value with the
  install's stored policy and refuses the run when they differ: "The
  install's policy changed since this request was planned. Ask again."
  The compare runs whenever the card holds the key: an empty or null
  value differs from the install's hash, so the run refuses it too.
  Nothing is written, and the audit row of the run holds the sentence.
  Only the run reads the recorded value, from the stored card.
- How each reader sees a stored import card:
  `connectors/policy/apply_card.py` (`policy_card_as_read`, registered
  with `register_card_view` in `operations/platform_admin_card.py`). Every
  view shapes the card in one call of `card_for_reader`: the REST
  approval views, the console (`project_request_to_view`) and the MCP
  approval tools. It runs the card view first and then the filter of the
  parts only a platform admin reads (`card_without_tenant_parts`, which
  also empties `agents_above_limit` and drops its `Tenant <id>:`
  warnings). The stored row never changes. Every view shows the parts of the stored card that the
  filter above leaves, also `agents_above_limit` with its warnings when
  the card holds them, with one exception: no reader gets
  `planned_with_install_limits` in any view (the REST approvals answers,
  `meho_approvals_get`, `meho_approvals_list`, `preview_operation`, the
  console detail page and the bell panel); it stays in the stored card,
  where the run reads it. Only a card that an earlier release stored can
  hold `planned_with_custom_policy`, because no code writes it. A person over
  REST and in the console reads each role's whole `runs_at_once` list; every MCP
  answer (the approval tools and `preview_operation`, also for a person)
  and an agent or service login over REST get, for each role, `count`,
  the first 50 `items`, and `more` ("N more") when there are more. The
  policy history (`GET /api/v1/policy/history`) shapes each entry's
  `diff` the same way (`diff_as_read`); the stored revision never
  changes. A runner login
  reads no approval card. This is how the approvals tools hold the size
  rule (no agent sees a big raw answer): an approval card is not an
  operation result, so it has no result link. An admin's
  own run in the web console has no card and plans when it runs.
- A run without an approval, or a run by the login that asked for it (for
  example its re-run of a failed request, `POST /api/v1/approvals/{id}/rerun`),
  writes only for an admin in the web console. Any other such run writes
  nothing and says: "A policy import runs at once only for an admin in the
  web console. Any other import waits until an admin approves it in the web
  console. Run the import again."
- The import **replaces the whole policy** of its scope in `tenant_policy`:
  an entry that is not in the file is removed. This also removes entries
  that `policy.classify` wrote. The category and labels on single
  operations (`operation_policy_override`) are not part of the file and
  stay.
- The install's policy (`scope: install`) can only be imported by a
  platform admin, and runs only when a platform admin approves it.

## The web console page

`/ui/policy` (`ui/routes/policy/page.py`) is for a tenant admin (a Platform
Admin counts as one); anyone else gets 403. Besides the fixed rules and the
risk-level edits it shows:

- the agent grid: for personal agents and service agents, whether a
  `caution` and a `dangerous` call runs or waits (`cells_of`), the outer
  limit of the install, and the stricter approvals by level;
- the agent rules of the tenant's file (`rules_from_document`);
- the imported files of the tenant (`list_history`).

The forms (`ui/routes/policy/edit.py`) post with htmx and need the CSRF
token, like every console form:

- `POST /ui/policy/file/preview` shows the mistakes and the diff of an
  uploaded tenant file (`build_plan`). It writes nothing.
- `POST /ui/policy/file/import` asks for the import of the same file, like
  the REST import: it needs a person, and the request waits for approval.
  A file can loosen the policy, so the console asks for
  a fresh sign-in before it makes the request (`console_run_auth`, at most
  `PER_ACTION_SIGN_IN_MAX_AGE_SECONDS` old). Without one, nothing is asked.
- `POST /ui/policy/explain` answers why one call runs, waits or is denied,
  for yourself or for login groups (`explain_call`). It runs nothing.

The console works on the tenant's file only. The install's file stays on
the command line and REST (`scope=install`).

## Risk level and approval edits

This is the normal way on every install; there is no switch. An edit of
an operation's risk level or approval
with a token waits for an Admin's click in the web console. The removal of
such an edit (an override) waits too, because removing a raise lowers the
level. Nothing is written before the click.

- The edit is the operation `policy.op_edit`, the removal is
  `policy.op_remove_override`, on `policy-registry-1.x`
  (`connectors/policy/op_edit.py`). They follow the rules of
  `policy.classify`: role `tenant_admin`, a change of rights, a person
  approves each call. Both are in `POLICY_CHANGE_OPS`, so a waiting request
  gets the fixed rule `policy_change_waits`.
- `PATCH /api/v1/connectors/{id}/operations/{op_id}` with `safety_level` or
  `requires_approval` waits as a whole, with its `custom_description` and
  `is_enabled`. A PATCH with only `custom_description` or `is_enabled`
  runs as before. `DELETE /api/v1/connectors/{id}/operation-overrides/{op_id}`
  waits. Both answer `202` with the body `ClassificationRequestResponse`,
  the one `202` shape of the PATCH route: `status` (`awaiting_approval`),
  `approval_request_id`, `message`, `matched_operations` (1) and
  `changed_operations` (0). The MCP tool `meho_connector_edit_op` waits too and still
  refuses a looser edit first. `meho connector edit-op` and
  `remove-override` print the request id and who approves it.
- Every check of the edit runs before the request waits
  (`ReviewService.check_op_edit`, `check_override_removal`), except the
  fresh sign-in: the sign-in that counts is the one of the person who
  approves. A refused edit makes no request. A login that
  is not a person (an agent, a service login, a hosted agent run) gets
  `403`.
- An Admin approves with a click in the web console. Only a platform admin
  approves an edit that ends approval (`ends_approval: true` on the card)
  or changes the whole install.
- The approval card holds the full effect: the connector, the operation,
  the scope and the tenant of the operation row, the old and new risk
  level and approval (both, also when one stays the same), the other
  fields, the reason, `ends_approval` and `needs_fresh_sign_in`. The last
  one is the answer of the edit's own fresh sign-in rule
  (`op_policy._refuse_without_fresh_sign_in`). The Approve button and the
  approve read it (`approval_queue.fresh_sign_in_missing`): when it is
  true, the approve needs a sign-in at most
  `PER_ACTION_SIGN_IN_MAX_AGE_SECONDS` old, also from the robot login of
  test mode, and the request stays waiting until then. A card of a policy
  edit without `needs_fresh_sign_in` asks for the fresh sign-in too. The
  run checks the same rule with the login of the person who clicked.
- The approved run checks the card's record of who asked again, also when
  the person who asked clicks. Then it runs `apply_policy_edit` or
  `remove_override` with the person who clicked as the operator, in the
  scope on the card. In that same transaction, under the lock of the
  operation, it builds the card of the effect with the same function as at
  the ask and compares it once with the stored card. When the two differ,
  the edit checks now refuse the edit, or the override to remove is gone,
  it rolls back, writes nothing and
  says "The policy changed since this request was made. Send the edit
  again."
- An ask that names an override of another tenant is refused before
  anything waits (`403` on REST).
- The web console keeps its own path in this part.

## Versions: `policy_revision`

Migration `0163`. One row per imported file: the tenant (`NULL` for the
install), when, who imported it (`imported_by_sub`, the person who asked),
who approved it (`approved_by_sub`), the file's SHA-256, the file as sent,
the stored document after the import, and the diff. The service only adds
rows; after each import it deletes the rows beyond the last 20 of that
scope.

## A bad stored document

If a stored document holds an entry MEHO cannot read (for example a risk
level that does not exist), a read of that tenant's stored
classification fails (`load_classification` in `policy/store.py`, for
example the classify page of the web console). The error names the document and the entry, for example
"The stored policy of tenant `<tenant-id>` is not valid, so MEHO cannot
classify operations: tenant:classifications[3]: ...". An import of a good
file replaces it; the preview says so in a warning. This holds also when
an entry or its `match` is not a map, or `classifications` is not a list:
the diff then lists such an entry as removed.

## The default policy (the plan for release 0.50)

An operation's attributes give its risk level, and the policy reads only
the level. The attributes and the rule table are in
[policy-classification.md](policy-classification.md).

The rule table gives the lowest level an operation may have. A built-in
operation may have a higher level, but only with a written reason: one
line in its code (`level_reason`). A built-in operation above the rule
table without a reason is not registered, and one `operation_left_out` log
line names it ([policy-classification.md](policy-classification.md),
"Registration checks the level").

Since release 0.50, MEHO decides every call this way (`decide_call`, see
"The decision of a call").

The tables come from one data file,
`backend/tests/policy_plan/plan_tables.yaml`. It also holds the rule table,
the nine attributes with the question the coder answers for each, and the
nine attribute rules. Do not edit the tables below by hand. Change the file,
then write the docs again from `backend/`:
`uv run python -m scripts.write_policy_plan_tables`.
`backend/tests/test_policy_plan_tables.py` fails when a table here differs
from the file, and names the table, the row and the cell. The same file
gives the test cases that run on a test install
([policy-plan-e2e.md](../acceptance/policy-plan-e2e.md)).
`backend/tests/test_policy_level.py` runs each cell of the table of the
level of an imported operation through `level_in_force`, and each row of the
table of an imported operation with no preview through `level_in_force` and
`decide`. `backend/tests/test_policy_level_step_no_row.py` runs each row of
the table of a declared step with no stored row through `level_in_force`.

**The default policy.** The answer by risk level and kind of caller. A cell
marked "an admin may change it" is one that an admin may set to `run`.

<!-- policy-plan:default-policy -->

| Level | A person in the web console | A personal agent | A service agent |
| --- | --- | --- | --- |
| `safe` | `run` | `run` | `run` |
| `caution` | `run` | `wait` (an admin may change it) | `wait` (an admin may change it) |
| `dangerous` | `wait` | `wait` (an admin may change it) | `wait` (an admin may change it) |
| `destructive` | `wait` | `wait` | `wait` |

The hard limit: `destructive` always waits for a person, for every caller.

<!-- end policy-plan:default-policy -->

**Who approves.** The role by risk level, for each kind of request. A
request with nobody known behind it counts as `destructive`. An admin may
make the table stricter, never looser.

<!-- policy-plan:who-approves -->

| Role | Level | Own request | Own agent's request | Any agent's request | Another person's request | Nobody known behind the request |
| --- | --- | --- | --- | --- | --- | --- |
| Reader | `safe` | no | no | no | no | no |
| Reader | `caution` | no | no | no | no | no |
| Reader | `dangerous` | no | no | no | no | no |
| Reader | `destructive` | no | no | no | no | no |
| Operator | `safe` | yes | yes | yes | yes | no |
| Operator | `caution` | yes | yes | yes | yes | no |
| Operator | `dangerous` | yes | yes | yes | yes | no |
| Operator | `destructive` | no | no | no | no | no |
| Admin | `safe` | yes | yes | yes | yes | yes |
| Admin | `caution` | yes | yes | yes | yes | yes |
| Admin | `dangerous` | yes | yes | yes | yes | yes |
| Admin | `destructive` | yes | yes | yes | yes | yes |
| Platform Admin | `safe` | yes | yes | yes | yes | yes |
| Platform Admin | `caution` | yes | yes | yes | yes | yes |
| Platform Admin | `dangerous` | yes | yes | yes | yes | yes |
| Platform Admin | `destructive` | yes | yes | yes | yes | yes |

<!-- end policy-plan:who-approves -->

**High-risk targets.** One mark on a target: "high risk". MEHO's own
components get it by default, and an admin may set it on any other target.
MEHO itself counts too, but it is not a target. On a high-risk target, and
inside MEHO, a change of rights or a credential write is `destructive`: it
always waits, and only an Admin or a Platform Admin approves it. So an agent cannot raise its own
rights through MEHO's login system, its secret store or its own policy.
`level_in_force` gives these levels (see "The level in force"), and
`decide_call` reads them for every call.

An Admin sets the mark with `targets.mark_high_risk`, and only a Platform
Admin takes it off with `targets.unmark_high_risk`. Both operations are
`destructive`: every call waits for a person and needs a preview, and no
grant covers it. A take-off is refused for a mark that MEHO set and for a
Keycloak target. The rules, the checks and the ways in are in
`docs/codebase/targets.md`, "Setting the mark and taking it off".

The approval card of a call whose level was raised says why, in one line,
for example "Raised: the target is high risk", "Raised: inside MEHO" or
"Raised: the call cannot be undone". The card stores the level in force
(`safety_level`) and the level of the operation's own row
(`registered_level`), and no list of reasons. The line shows when the first
is above the second. It also shows for a higher level that a tenant or the
installation stored for the operation: that raise is in both levels, and
the record names it (`raised_by_tenant`, `raised_by_install`). The reason is the one the policy decision recorded:
the `approval.request` audit row keeps the reasons of the level in force in
its `wait_reason`, and the console reads them from there
(`recorded_level_reasons` in `operations/decide_call.py`,
`ui/routes/approvals/raised_level.py`). So the card and the audit row
always name the same reason.

<!-- policy-plan:high-risk -->

| Rule | Applies to | What moves | Level | Who sets it | Who takes it off |
| --- | --- | --- | --- | --- | --- |
| `high_risk_target` | a call on a target with the mark "high risk" | a change of rights, or a credential `write` or `mint` | `destructive` | Admin, Platform Admin | Platform Admin |
| `inside_meho` | an operation of MEHO itself (its own connectors), with or without a target | a change of rights, or a credential `write` or `mint` | `destructive` | MEHO | nobody |

Every other operation keeps its level: a read, a credential `read` or `use`, a power-off. A change of rights that is not declared counts as yes. The raise never lowers a level. Taking the mark off a target waits for a person, and no agent can do it.

<!-- end policy-plan:high-risk -->

**The level of an imported operation.** An imported operation (one that
came from an API file) gets the higher of two levels: the level the rule
table gives on its confirmed facts, and the level stored on it. A person
who confirms the facts can raise the level, never lower it.

<!-- policy-plan:imported-level -->

| Stored level | Facts give `safe` | Facts give `caution` | Facts give `dangerous` | Facts give `destructive` |
| --- | --- | --- | --- | --- |
| `safe` | `safe` | `caution` | `dangerous` | `destructive` |
| `caution` | `caution` | `caution` | `dangerous` | `destructive` |
| `dangerous` | `dangerous` | `dangerous` | `dangerous` | `destructive` |
| `destructive` | `destructive` | `destructive` | `destructive` | `destructive` |

The stored level comes from the import (the HTTP verb, the import's rule for delete names, the connector's floors and its corrections) or from a later edit of the operation. The raises in "The level in force" still count on top: the install, the tenant, the steps and the high-risk raise.

<!-- end policy-plan:imported-level -->

**An imported operation with no preview.** MEHO refuses a `destructive`
call that has no preview. The stored level is a floor. So an imported
operation whose stored level is below `destructive`, whose facts raise it to
`destructive`, and that has no preview, is `dangerous` instead, and every
call of it waits for a person. A row stored as `destructive` stays
`destructive`.

<!-- policy-plan:imported-no-preview -->

| Stored level | Has a preview | Level in force | Every caller | A grant lets it run |
| --- | --- | --- | --- | --- |
| below destructive | yes | `destructive` | `wait` (`model:destructive_waits`) | no |
| below destructive | no | `dangerous` | `wait` (`model:always_waits`) | no |
| destructive | no | `destructive` | `refused` (`preview_binding_required`) | no |

Without a preview, every call of an operation stored below `destructive` and raised to `destructive` by its facts waits for a person, also when an admin lets agents run `dangerous` calls, and no standing grant or run approval lets it run. An Operator, an Admin or a Platform Admin approves it, as for any `dangerous` call. When the operation gets a preview, it is `destructive`. An operation stored as `destructive` stays `destructive`, and MEHO refuses its call without a preview.

<!-- end policy-plan:imported-no-preview -->

**A declared step with no stored row.** A multi-step operation names the
steps it may run. A tenant can have no stored row for one of them: a
connector package ships rows for its operations, not for each step. The
operation gets the highest of its own level and its steps. In a multi-step
operation of a connector package (its handler is outside MEHO's own code),
such a step counts as `dangerous`, and the level names the reason
`step_row_missing_in_package`. In an imported operation it counts as
`destructive` (`unknown_is_destructive`). So does such a step in an operation
of MEHO's own code. `backend/tests/test_policy_level_step_no_row.py` runs
every row through `level_in_force`, and
`backend/tests/test_step_with_no_stored_row.py` runs a call and its approval.

The table holds for a target that is not high risk. In a package operation
the step counts with the row the step gate checks it with (`step_gate_row`
in `operations/write_steps.py`): it names the step's connector and declares
no fact. So the rules for every row count for it too:

- On a high-risk target the step counts as `destructive`: it does not
  declare `changes_rights`, and "not declared" counts as yes.
- A raise of the install or the tenant for the step's operation counts, and
  so does a policy rule (a classification) that raises the step.
- The step's own declared steps count. A step with no stored row below a
  step with no stored row counts as `destructive`: the row of the upper step
  names no handler, so MEHO cannot tell that it is a package operation.
- A step that waits for its own approval on every call does not count; its
  own declared steps still do.

<!-- policy-plan:step-no-stored-row -->

| Operation with a declared step that has no stored row | Level in force | Reason |
| --- | --- | --- |
| a multi-step operation of a connector package, registered at `safe` | `dangerous` | `step_row_missing_in_package` |
| a multi-step operation of a connector package, registered at `caution` | `dangerous` | `step_row_missing_in_package` |
| a multi-step operation of a connector package, registered at `dangerous` | `dangerous` | `step_row_missing_in_package` |
| a multi-step operation of a connector package, registered at `destructive` | `destructive` | none |
| an imported operation, stored at `safe` | `destructive` | `unknown_is_destructive` |
| an imported operation, stored at `caution` | `destructive` | `unknown_is_destructive` |
| an imported operation, stored at `dangerous` | `destructive` | `unknown_is_destructive` |
| an imported operation, stored at `destructive` | `destructive` | none |

In a multi-step operation of a connector package, a declared step that has no stored row counts as `dangerous`. The operation gets the highest of its own level and its steps, so an operation registered at `destructive` stays `destructive`. In an imported operation, a declared step that has no stored row counts as `destructive`. A Reader cannot run such an operation.

Source: The project owner's decision of 9 December 2026.

<!-- end policy-plan:step-no-stored-row -->

**An operation that leaves out a fact.** A connector package operation may
leave out a fact; almost every one leaves out the six newer facts today. An
operation in MEHO's own code that leaves out a fact is not registered. The
table has one row for each case, and the sentence below it is the project
owner's (8 and 9 December 2026). It holds for release 0.50. The level in
force is not the preview field `safety_level`: that field shows the level
the package registered. `backend/tests/test_policy_doors_missing_fact.py`
runs every row through every way in.

Each row gives the answer with no standing grant and no run approval. One of
them can cover a package call with the approval mark, as for any `dangerous`
call: a service login with a matching standing grant runs the package
operation of the first row at once
(`test_a_standing_grant_runs_the_package_call_with_the_approval_mark` in the
same file). No standing grant and no run approval covers a package call that
takes an address from the caller: a person approves each such call, also for
a service login with a matching standing grant
(`test_a_standing_grant_does_not_run_the_package_call_with_an_address_from_the_caller`
in the same file). The two import rows are about an operation stored below
`destructive`. An imported operation stored as `destructive` with no preview
keeps that level, and MEHO refuses its call (`preview_binding_required`, see
the table above).

<!-- policy-plan:missing-attribute -->

| Operation that leaves out a fact | Level in force | A person in the web console | A personal agent | A service agent |
| --- | --- | --- | --- | --- |
| a connector package operation registered at `caution`, with the approval mark | `dangerous` | `wait` (`model:waits_for_person`) | `wait` (`model:waits_for_person`) | `wait` (`model:waits_for_person`) |
| a connector package operation registered at `caution`, with no approval mark | `caution` | `run` (`model:person_runs_caution`) | `wait` (`model:waits_for_person`) | `wait` (`model:waits_for_person`) |
| a connector package read registered at `safe`, with no approval mark | `safe` | `run` (`model:safe_runs`) | `run` (`model:safe_runs`) | `run` (`model:safe_runs`) |
| an imported operation stored below `destructive`, with a preview | `destructive` | `wait` (`model:destructive_waits`) | `wait` (`model:destructive_waits`) | `wait` (`model:destructive_waits`) |
| an imported operation stored below `destructive`, with no preview | `dangerous` | `wait` (`model:always_waits`) | `wait` (`model:always_waits`) | `wait` (`model:always_waits`) |

A connector package operation with a missing fact keeps its registered level. When it carries the approval mark, or takes an address from the caller, it counts as at least `dangerous`: a call waits for a person. A standing grant or a run approval can cover a call with the approval mark, as for any `dangerous` call. No standing grant and no run approval covers a call that takes an address from the caller: a person approves each such call. Without the mark and the address, MEHO decides the call at the registered level. An imported operation with a missing fact that is stored below `destructive` is `destructive` when it has a preview; with no preview it is `dangerous`, and every call waits for a person.

<!-- end policy-plan:missing-attribute -->

## Endpoints and CLI

Every file route takes `scope` (`tenant`, the default, or `install`). Callers:
`tenant_admin` or platform admin; `install` needs a platform admin. The
import is human-only.

| Route | CLI | What it does |
|---|---|---|
| `POST /api/v1/policy/validate` | `meho policy validate FILE` | mistakes and warnings |
| `POST /api/v1/policy/import?preview=true` | `meho policy diff FILE` | mistakes and the diff; writes nothing |
| `POST /api/v1/policy/import` | `meho policy import FILE` | 202 with the approval request; 200 "No change."; 422 with mistakes |
| `GET /api/v1/policy/export` | `meho policy export [-o FILE]` | the stored policy as a file |
| `GET /api/v1/policy/history` | `meho policy history` | the last 20 imported files, newest first |
| `POST /api/v1/policy/explain` | `meho policy explain` | why a call runs, waits or is denied, and who may approve; when the answer is `wait`, also whether the person who asked may approve their own request (`own_approval`); runs nothing ([policy-evaluator.md](policy-evaluator.md)) |

Code: `backend/src/meho_backplane/api/v1/policy.py`,
`cli/internal/cmd/policy/`.

## Tests

`backend/tests/test_policy_document.py` (parser, floors, plan, apply,
versions), `backend/tests/test_policy_bindings.py` (bindings), `backend/tests/test_api_v1_policy.py` (routes, waiting import,
approval by an admin in the web console, an admin's import in the console),
`backend/tests/test_policy_small_team_parity.py` (the "small team" file:
round trip and no change over every operation),
`backend/tests/migrations/test_migration_0163_add_policy_revision.py`,
`backend/tests/test_policy_routing.py` (the `routing` section, its checks,
diff and export, the "separated duties" file),
`backend/tests/test_policy_limits.py` (the `limits` part and the reserved
keys: parser, checks, import, export, the reader),
`backend/tests/test_api_v1_policy_limits.py` (the same through the routes
and `policy.apply`: the approved run, the refusal sentences),
`backend/tests/test_api_v1_policy_install_limits.py` (the outer limit:
import, export and import again, who may ask and approve, the audit rows,
a wrong part, a stored value MEHO cannot read, the approval table with no
part),
`backend/tests/cross/test_removed_variables.py` (the start step for the
removed install variables),
`backend/tests/test_api_v1_policy_install_limits_card.py` (the `limits`
part on the approval card of an install import),
`cli/internal/cmd/policy/file_test.go`.
