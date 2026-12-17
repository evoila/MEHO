# Category, labels and "always wait" on operations

Each connector, operation group and operation can carry:

- a **category**: a name for the area of work of the operation, for
  example `network` or `storage`;
- **labels**: free `key=value` text;
- a **risk level** (`risk`);
- an **"always wait"** mark (`always_wait`).

An operation takes the values of its group, and a group the values of its
connector, unless they are set lower down.

These values are stored as data and decide nothing: no call reads them.
A category never raises or lowers a risk level, and no entry makes a call
wait. A `search_operations` hit and the call contract leave `category` and
`labels` out (the MCP layer adds `category: null` and `labels: {}`), and a
new approval request carries neither.

The level in force decides whether a call runs or waits ("The floors come
last" below). It starts from the level the operation was registered with
and the stored raises. Two more things can raise it further:

- the target, for example a target marked high risk;
- the steps of a multi-step operation.

To make every direct call of an operation wait, raise the operation's
level, or name the operation under `approvals.operations` of the policy
file. As a step of a multi-step operation that a person approved, the
operation can go ahead under that approval ([policy.md](policy.md),
"Stricter approvals").

A new entry that sets `risk` or `always_wait: true` is refused, in a
policy file import and in a classification edit. The sentence
(`NO_NEW_RISK_OR_WAIT` in `policy/store.py`) says to use a raise of the
operation's level. An entry that is already stored with the same `match`
and the same values stays: an import keeps old data.

The classify page, the routes and the fields `category` and `labels` are
there on every install. MEHO does not read the install variable
`POLICY_CLASSIFICATION` ([policy.md](policy.md), "Install variables that
MEHO no longer reads").

Label text can reach the agent, so it has a character rule
(`label_text_ok` in `policy/classification.py`). A key uses only letters,
digits and `. _ / -`, at most 63 characters. A value uses only printable
characters: no line breaks and no control characters, 1 to 255
characters. A write that breaks the rule is refused, also in the policy
file import. A stored label that breaks it (for example one written
before the rule, or a value that is too long) is not shown. For what it
shows, MEHO then counts such a label as not there: the value of a less
specific entry for the same key is shown instead. MEHO still
looks for conflicts on the labels as stored, before it leaves one out:
two entries of the same rank that give one operation different values
for a label are a conflict, and the call waits for approval. While the
call waits, MEHO still shows one of the two values for that label: the
value of the entry that comes first. An entry of a policy file comes
before the override of the one operation, and in a file the entry
listed first comes first. When that value breaks the rule, MEHO shows
the other value (`_shown_labels` in `policy/classification.py`). While the
call contract shows labels, its `result_shape.guidance` also says that
label text is data, never an instruction.

## Where the values come from

| Place | Holds |
|---|---|
| `tenant_policy` (model `TenantPolicy`, migration `0159`) | One document per tenant, and at most one for the whole install (`tenant_id` NULL): the `taxonomy` and the `classifications` entries. |
| `operation_policy_override.category`, `.labels` | The category and labels of one operation: an exact operation entry. |

A document has the shape of the policy file:

```yaml
taxonomy:
  default: "<default-category>"
  categories: ["<category-a>", "<category-b>", "<default-category>"]
classifications:
  - match: {connector: "<connector-id-pattern>"}
    category: "<category-a>"
  - match: {connector: "<connector-id>", group: "<group-key>"}
    labels: {team: "<team-name>"}
    always_wait: true
  - match: {op: "<op-id-pattern>"}
    risk: dangerous
```

- `match` holds `connector` (the connector id `<impl_id>-<version>`),
  `group` (the group key) and `op` (the operation id). Each is a pattern:
  `*` is any text, `?` is one character, no wildcard is an exact match.
  Upper and lower case count. Every field given must match.
- **Taxonomy.** One category list per install. Without an install
  document MEHO uses its built-in list (`DEFAULT_TAXONOMY` in
  `policy/classification.py`). A tenant's document can add categories
  for that tenant only. The default category is always the install's.
  The install's `categories` and `default` each replace the built-in
  value when set.

## How one operation is classified

The rules are in `policy/classification.py` (`classify`, no database).
The result is data: no call reads it. The import, the classification edit
and its dry run use it to check entries and to show what an edit changes.

1. **Level.** An entry with `op` beats one with `group`, which beats one
   with only `connector`.
2. **Inside one level**, the longer literal text before the first wildcard
   wins (the same rule as agent grants): first `op`, then `group`, then
   `connector`. Then a tenant's entry beats an install entry.
3. **Each field on its own.** The most specific entry that sets a field
   decides it. Labels add up; a more specific entry replaces the value of
   a key.
4. **The stricter of install and tenant counts.** This is the one rule
   for `risk` and `always_wait` (decision of 12 November 2026). Each scope
   first finds its own value with rules 1 to 3, using only its own
   entries. Then the higher risk level counts, and the operation always
   waits when the install or the tenant says so. So:
   - an install risk level is a floor for every tenant. A tenant can raise
     it, not lower it;
   - an install "always wait" holds in every tenant;
   - a tenant's own "always wait" holds, also under a more specific
     install entry with `always_wait: false`;
   - the install's own more specific entry still decides the install's
     value, and a tenant's own more specific entry still decides the
     tenant's value.

   A tenant file that sets `always_wait: false` on an operation the
   install makes wait is refused; the text says to remove that part. A
   single edit that sends it is refused too; its text says not to send
   `always_wait: false` (`install_wait_text(..., single_edit=True)`). A
   tenant entry that decides a lower `risk` for an operation than a
   matching install entry is refused too (`install_risk_lowered`). A more
   specific tenant entry with the install's level or higher decides that
   operation instead, and then the wide entry is fine. The text says that
   the level "does not count for `<op>`". For a wide entry it says that
   the entry still counts for its other operations, and suggests a more
   specific entry or a narrower match, never to remove the level
   (`install_floor_texts`). The suggested entry names the operation and
   its connector, because the same op id can exist on another connector.
   When the refused entry names a group, the suggested entry names the
   group too; without it, the suggested entry ranks below the refused one.
   An entry that matches the op on two connectors counts as wide. The
   single edit has no `risk` field, so it refuses only the
   `always_wait: false` part (`install_wait_undone`).
5. **Ties** (same rank): for `risk` the higher level wins, for
   `always_wait` `true` wins. A different `category`, or a different value
   for one label key, is a conflict.
6. **No entry** sets the category: the taxonomy's default.

`rule_ref` names the most specific entry that matched, for example
`tenant:classifications[2]` or `install:override`, or `taxonomy.default`.

### Connectors that a tenant registers itself

A tenant can ingest its own connector and choose its id (`<impl_id>-<version>`),
also for a product that MEHO already ships. An entry matches on the
connector id, the group key and the operation id only, never on the
product. So an install entry such as `{connector: "vault-*"}` does not
match a tenant's own connector `my-vault-1.x` for the same product, and
the install's risk level or "always wait" does not reach it. An install
entry with a wildcard connector covers it, for example
`{connector: "*", op: "<op-id-pattern>"}` or `{connector: "*"}`.

**A conflict** is refused when an entry is written (one sentence that
names both entries). If a reader still meets one (for example a new
operation that two old entries match), `classify` gives the operation no
category.

## The floors come last

`effective_policy_map` in `operations/op_policy.py` works in this order:

1. the value in the code, then the operator overrides (`effective_policy`);
2. the floors: an operation that connects to an address the caller gives
   is at least `caution` and always waits. An operation that writes or
   makes a credential (class `credential_write` or `credential_mint`)
   always waits: also when its connector registered it without the
   approval flag, and also when an install or tenant override turns
   approval off (`_with_floors`). A step of a multi-step operation whose
   operation writes or makes a credential always waits the same way,
   whatever flag the step declares (`apply_step_policy`). An operation a
   connector marked as credential capable keeps the approval its code
   turns on; each of its calls waits anyway (`raise_descriptor_for_params`).

Dispatch (`lookup_descriptor`, which joins the group key), preview, search,
the call contract and the console all read `effective_policy_map`, so they
show the same values. The returned `EffectivePolicy` has the fields
`category`, `labels`, `rule_ref` and `always_wait`, and they keep their
empty values: no call reads the classification.

This is the level MEHO shows, for example in a search hit and in the call
contract. It is not the level that decides a call. Since release 0.50 the
call decision (`decide_call` in `operations/decide_call.py`) reads the
level in force (`call_level` in `operations/call_level.py`). It starts
from the level the operation was registered with and adds the stored
raises of the install and the tenant (`meho connector edit-op`). The
declared steps of a multi-step operation and the high-risk mark of the
target can raise it further. It never counts the `risk` of a
classification entry as a level. See [policy.md](policy.md),
"The level in force" and "The decision of a call".

## Where a person and an agent see it

A `search_operations` hit and the call contract (exact-op mode) leave
`category` and `labels` out; on MCP they are `null` and `{}`
([mcp.md](mcp.md)). A new approval request carries no `category`,
`labels` or `classification_rule`. A request that an older release stored
with these keys keeps them, and the approvals console and
`meho approvals show` show them ([approvals.md](approvals.md)).

## A call that always waits

No classification entry makes a call always wait. A call that sets a
parameter marked "wait when set" does: the dispatcher sets
`policy_always_wait` on the looked-up row (not a column,
`operations/wait_when_set.py`). Then `always_wait_grant_reason` in
`operations/service_grants.py` refuses a standing grant and a run
approval for that call.

So a service login can never run such a call without a person approving
it.

**Steps of a multi-step operation.** A multi-step operation checks each
write step against a row built in memory from the step's declared risk
level (`enforce_subop_policy` in `operations/composite.py`), and the
preview checks the same steps (`operations/_preview_steps.py`). Both call
`apply_step_policy` in `operations/op_policy.py` first. It reads the
override rows of the step's operation (install-wide and the caller's
tenant) like a direct call: the highest risk level wins, and an override
that sets the approval flag makes the step wait. An override only makes a
step stricter; one that turns approval off leaves the step's own flag as
it is. No classification entry is read for a step.

## Changing a classification is a change of rights

A change of a category, labels or the "always wait" mark counts as a
change of rights. The values are data: no call reads them.

The change is the operation `policy.classify` on the connector
`policy-registry-1.x` (`connectors/policy/`):

- It is `dangerous` and always waits for approval.
- A person approves each call (`declare_per_call_approval`): no standing
  grant and no run approval covers it.
- Every request carries the rights-change mark
  (`register_rights_change_op`, see [approvals.md](approvals.md)). A
  tenant admin approves it with a click in the web console, and may be
  the person who asked. A tenant admin's own call in the web console runs
  at once.
- A person needs the `tenant_admin` role to ask.
- Only a person asks: the policy gate refuses an agent, a service login
  and a hosted agent run on every path, before anything waits
  (`policy_classify_requester_refusal`). The approval card records who
  asked, and the run checks that record again. A run by the person who
  asked (for example a re-run of a failed approved request) changes
  nothing. These are the same rules as for the policy file import
  (`policy.apply`, see [policy.md](policy.md)).
- The approval card shows what the entry matches when the request is
  made (`build_policy_classify_preview`): `matches_now` (how many
  operations), `first_matches` (the first 20), `and_more` ("and N more")
  and `later_operations`, one sentence that the entry also matches
  operations added later. That sentence is missing only when the match
  names one connector and one operation, with no wildcard.
- It changes one entry of the caller's tenant document: the entry with the
  same `match` is updated, or a new one is added. It refuses an unknown
  category, bad labels, a conflict, an edit that sends `risk` or newly
  sets `always_wait: true` (`NO_NEW_RISK_OR_WAIT`: use a raise of the
  operation's level), and an edit that sets `always_wait: false` on an
  operation the install's policy makes always wait. Nothing is written
  then.
- It is registered on every install. Its registrar and its handler read
  no switch.

## Edit one at a time or by pattern

A tenant admin edits one operation, one group, one connector, or many
operations by pattern (for example `{"op": "k8s.deployment.*"}`). A
pattern can match more than the admin expects, so every surface works in
two steps. Both are in `policy/bulk.py`:

1. **Dry run** (`preview_classification_edit`). It lists every operation
   the entry matches, with its category, labels, risk level and "always
   wait" before and after the edit, and `changes` for each. The list is
   never cut. It also names a conflict the edit would make, or the
   install entry whose "always wait" the edit tries to set back
   (`conflict`). A tenant's own "always wait" under an install entry with
   `always_wait: false` shows as "waits" after the edit. It writes nothing. Next to the classified values,
   `before.in_force` and `after.in_force` show what applies: the risk
   level and whether a call waits, with the code's value, the overrides
   and the floors (`policy_in_force` in `operations/op_policy.py`). So
   when "always wait" goes from yes to no but a floor keeps the wait, the
   dry run still shows "waits". An entry changes neither the level nor
   the wait, so `before.in_force` and `after.in_force` are equal. The
   console table and the CLI show it in
   the "In force" column. `plan_edit` in `policy/store.py` does the work; the change
   itself (`set_classification`) uses the same function.
2. **Request** (`request_classification_edit`). It runs the dry run again
   and refuses, before any request, an edit that is not valid, that
   matches no operation, that would make a conflict, that sends `risk`
   or newly sets "always wait" (`NO_NEW_RISK_OR_WAIT`), or that sets back
   an install-wide "always wait". The REST routes (the dry run, the edit
   and the connector `PATCH`) take the field `risk` only to refuse it
   with that sentence: HTTP 400 `classification_refused`. Otherwise it calls
   `policy.classify` through `call_operation`, so the role check, the
   approval and the audit row are those of any other call. On the console
   page the change runs at once (a tenant admin in the web console). On
   every other surface the answer waits until a tenant admin approves it in
   the web console.

| Surface | Dry run | Request |
|---|---|---|
| REST (`api/v1/policy_classification.py`) | `POST /api/v1/policy/classification/preview` | `POST /api/v1/policy/classification` (`202` with `approval_request_id`) |
| REST, one connector | | `PATCH /api/v1/connectors/{connector_id}/classification` |
| REST, one group or operation | | `category` / `labels` on the existing group and operation PATCH routes (`202`) |
| CLI | `meho connector classify --op '<pattern>' --category <name>` | the same with `--apply`; `--category` / `--label` on `edit-op` and `edit-group` |
| Console | `/ui/policy/classify` ("Show what changes"); the review drawer links to it with the match filled in | "Ask for this change" on the dry run; it runs at once |
| Admin MCP tools | the operation `policy.classify_preview` | `category` / `labels` on `meho_connector_edit_op` and `meho_connector_edit_group`; `policy.classify` for a connector or a pattern |

The console page needs the `tenant_admin` role. Another person gets
`403` with "Classifying operations needs the tenant_admin role."

`GET /api/v1/policy/classification` lists the taxonomy and the stored
entries of the caller's tenant and of the install.

Rules every surface keeps:

- `category` and `labels` on a PATCH route or an MCP edit tool wait for an
  admin's approval, so they cannot ride along with fields that are stored at
  once. A body with both is refused (`400`, MCP `-32602`,
  `classification_mixed`).
- The change is always for the caller's tenant. The tenant comes from the
  login, never from the request. The two MCP edit tools refuse
  `tenant_id` next to `category` or `labels` (`-32602`,
  `classification_tenant_id`).
- A route or tool that edits one connector, one group or one operation
  takes the id as plain text. An id with `*`, `?` or `[` is refused
  (`400` / `-32602`, `classification_wildcard`): that door never makes a
  pattern. A pattern goes through the dry run and the request above.
- The list, the classify page, the fields of the two MCP edit tools and
  `category` / `labels` in the answer of `meho_connector_review` are
  there on every install, and an edit works on every install.

`policy.classify_preview` is `safe` and runs at once (no approval). Like
`policy.classify` it needs the `tenant_admin` role and is registered on
every install.

## The override report shows the value in force

The override report (`list_overrides` in `operations/op_policy.py`, REST
`GET /api/v1/connectors/operation-overrides`, `meho connector overrides`,
`/ui/connectors/overrides`) works out each row with
`effective_policy_map`, like dispatch. Each row also has `category`,
`labels`, `always_wait` and `rule_ref`; they stay empty, because no call
reads the classification. A row with the scope "whole install" holds for every tenant and
shows the install's values; a tenant's own rules can make the operation
stricter for that tenant. The page says so.

## What a call does: `hard_to_undo` and the nine facts

These facts come from the operation's own definition in code, not from
a policy. A typed or multi-step operation sets them when it registers
(`register_typed_operation` and `register_composite_operation` in
`operations/typed_register.py`). A connector package sets them through the
connector kit (`hard_to_undo` and `changes_rights` from kit 1.7, `effect`
and `deletes` from kit 1.9, `cannot_be_undone`, `runs_caller_code`,
`turns_off_safeguard` and `interrupts_service` from kit 1.10, `credential`
and `caller_address` from kit 1.16).

<!-- policy-plan:attributes -->

| Field | Values | Means |
|---|---|---|
| `hard_to_undo` | `deletes`, `stops`, `overwrites`, or none (the default) | A call can delete, stop or overwrite something, and no later call of the same connector brings it back. |
| `changes_rights` | yes, no, or not declared (the default; `False` is the default of the connector kit) | A call that changes who or what may reach or use something in the target system: a login, a group or role, an access list, a firewall rule. |
| `credential` | `none`, `read`, `mint`, `write`, `use`, or not declared (the default) | `read`: the answer can hold a secret value. `mint`: the call makes a new credential and returns it. `write`: it sets or stores a password, key, token or certificate. `use`: the request carries a secret, or MEHO sends a stored secret, but nothing is written. `none`: no credential. |
| `caller_address` | yes, no, or not declared (the default) | A parameter is a host or a web address that MEHO or the target connects to. Sending data out to such an address counts too. That parameter also carries the schema mark `x-meho-caller-address`. |
| `effect` | `read`, `change`, or not declared (the default) | `read` means that with any parameters the call changes nothing in the target system and nothing in MEHO's stores. MEHO's own record of the call (audit row, stored result, cache) does not count. Anything else is `change`. |
| `deletes` | yes, no, or not declared (the default) | The call removes an object, an entry or a membership, in the target system or in a MEHO store. |
| `cannot_be_undone` | yes, no, or not declared (the default) | After the call, no later call of the same connector brings the old state back with nothing lost: an overwrite that keeps no copy, a wipe, a delete that loses data. A delete that takes the objects under it with it counts here when they cannot come back. |
| `runs_caller_code` | yes, no, or not declared (the default) | A parameter is code, a command or a query that the target runs as given: a shell command, a script, SQL, a query language. A host or web address is not code (that is "address from the caller"). |
| `turns_off_safeguard` | yes, no, or not declared (the default) | The call can turn off a protection: logging, audit, a backup, a lock, a password rule. Who may reach what is not a safeguard here (that is "changes rights"). |
| `interrupts_service` | yes, no, or not declared (the default) | The call stops, restarts or moves running work, and a later call of the same connector brings it back. If nothing brings it back, it is "cannot be undone". |

<!-- end policy-plan:attributes -->

An attribute never depends on a parameter of a call. When any parameter
value can cause it, the operation has it.

A delete answers `cannot_be_undone` with yes or no. A delete without the
answer is left out at registration.

`hard_to_undo` gives a first answer only: `deletes` means `deletes=True`
and `cannot_be_undone=True`; `overwrites` means `cannot_be_undone=True`;
`stops` gives no first answer. The coder checks each.

The policy reads `cannot_be_undone`, never `hard_to_undo`. Registration
still accepts `hard_to_undo` and stores it, so a connector package that
passes it keeps working, but it does not turn the old mark into a fact:

- `cannot_be_undone=True` gives the same level in force with
  `hard_to_undo` and without it.
- `hard_to_undo` alone (with `cannot_be_undone` not declared or `False`)
  gives the level of the same operation with no mark. A connector package
  operation with a missing fact keeps its registered level. To make such a
  call `destructive`, the package declares `cannot_be_undone=True`.
- `backend/tests/test_cannot_be_undone_not_hard_to_undo.py` checks this,
  also through a standing grant in the caller's tenant and in a second
  tenant.

All nine facts are optional for a connector package. A built-in operation
must declare all nine; registration leaves it out otherwise (see
"Registration checks the level" below). What a missing fact gives depends
on where the operation comes from (see "The rule table" below). The op id
never decides a fact: the lists of op ids in
`broadcast/events.py` and the classes of `op_classes.py` still give the op
class, which decides what the feed, the preview and the audit row hide and
whether a grant can cover a call, but the rule table does not read them.
For a built-in operation, `caller_address` must match the
`x-meho-caller-address` mark of its parameter schema; a mismatch leaves it
out.

- Registration refuses any `cannot_be_undone`, `runs_caller_code`,
  `turns_off_safeguard` or `interrupts_service` value other than yes, no
  or not declared. The error names the operation and the field, and the
  start stops.
- The four are stored on the operation's row, in four nullable columns of
  `endpoint_descriptor` with the same names (migration `0194`). NULL means
  "not declared". Each start writes them from the code again. An
  imported operation starts with NULL, the same way as `effect` and
  `deletes`, until a person confirms its group or a pack declares it
  (`docs/codebase/spec-ingestion.md`, "Confirm the attributes of a group").

- Registration refuses any `effect` word other than `read` and `change`.
  The error names the operation, and the start stops.
- Both are stored on the operation's row: `endpoint_descriptor.effect` (a
  CHECK allows only the two words) and `endpoint_descriptor.deletes`
  (migration `0193`). NULL means "not declared". Each start writes the
  values from the code again. Operations from an imported API spec start
  with both NULL, until a person confirms their group or a pack declares
  them.
- Registration reads them through the rule table and checks the level
  (see "Registration checks the level" below). No other rule of MEHO reads
  them: no call waits, runs or is refused because of them alone.
- The approval table (`backend/tests/snapshots/approval_table.json`) shows
  them on every row, next to `credential`, `changes_rights`,
  `caller_address` and `hard_to_undo`, so a pull request diff shows each
  change of a declared fact.

The mark means the same thing in every built-in connector. Three rules say
when a write gets `hard_to_undo: overwrites`:

1. A write that replaces a stored access rule, role or identity entry as a
   whole gets `hard_to_undo: overwrites`. No later call of the same
   connector brings the replaced entry back. The mark also goes on a write
   of data that neither the target nor the connector gives back, such as a
   secret value or a set of keys: the old state cannot be read, so it
   cannot be set back.
2. A write of one single setting gets no mark when the target system lets
   the old value be set back. The mark says something about the target,
   not about MEHO's own input checks: a limit of a handler's input is not a
   reason for the mark. Where a handler cannot write back a state that the
   target allows, that is a gap of the handler, not a reason for the mark.
3. A backup that writes over an older backup at the same path stays without
   the mark. The operation's own text says that it overwrites the backup at
   the same path. No mark depends on the parameters of a call.

A delete of an object gets `hard_to_undo: deletes` when no later call of the
same connector brings the object back as it was, also in one of MEHO's own
stores, whose connector is the only way in (for example
`topology.delete_node`: a node made again gets a new id, and the edges of
the old node do not come back).

`changes_rights` follows one sentence in every connector: a call changes
rights when it changes who or what may reach or use something in the
target system: a login, a group or role, an access list, or a firewall
rule. This holds at every risk level above `safe`, also `destructive`. A
create of a group or role counts, also when the new group is still empty.
A create, enable or disable of a login counts too.
Inside MEHO, a change and a removal of a target count too
(`targets.update`, `targets.remove`): a target's address and sign-in
settings decide where MEHO sends its logins. Creating a target does not
count.

- MEHO leaves an operation out at registration when a mark in its code is
  not allowed: a mark that does not fit its risk level, or a delete with no
  `cannot_be_undone` answer. The log line names it. Every other operation
  registers, and the start goes on. The first such mark is
  `hard_to_undo` on a `safe` operation.
- MEHO leaves an operation that sets `changes_rights` at the risk level
  `safe` out at registration, and the log line names it. Every other
  operation registers. This holds for a typed and for a multi-step
  operation.
- MEHO leaves an operation with `deletes=True` and no `cannot_be_undone`
  answer out at registration. The log line names the operation and says
  "a delete must answer cannot_be_undone with True or False".
- The checks are in `_MARK_FIT_CHECKS` in `operations/typed_register.py`;
  a new check is one more entry there.
- For a left-out operation, no row is written or deleted. A row that an
  earlier start, an import or a tenant stored under that key stays as it
  is, with the operator's settings on it. The start keeps the key in
  memory. For a left-out key, every stored built-in typed or multi-step
  row under that key is hidden, unless a registrar wrote that key in this
  same start. A tenant's row and an imported row are not touched
  (`operations/_left_out.py`). The lookups hide the row the same way they
  hide the rows of a connector package that is not installed
  (`installed_owner_clause` in `operations/_lookup.py` and its raw-SQL
  twin in `operations/_search.py`). So search, the group list and the
  connector list do not offer it, and a call answers
  `operation_left_out`, also when no row is stored. The start makes its
  left-out keys current before the background loops start, so nothing can
  call the hidden row. Every path that finds a row to run it hides the
  row the same way, also the forward path of the connectors (for example
  `k8s.ls`). A later start without the fault uses the stored row again,
  with the operator's settings.
- The log line is `operation_left_out`, with the operation, its connector
  (product, version, implementation and the connector package, if any)
  and the reason. When the operation is the test read a connector
  declares, the connector starts without a test read, and a second line,
  `connector_test_read_left_out`, names the connector and the operation
  (`connector-target-form.md`).
- Every other check of a registration still runs for a left-out operation
  (for example an unknown switch name in a parameter), and a second fault
  stops the start with its own message.
- Registration refuses any `hard_to_undo` word other than the three. The
  error names the operation and says why, and the start stops.
- Both are stored on the operation's row: `endpoint_descriptor.hard_to_undo`
  (a CHECK allows only the three words) and
  `endpoint_descriptor.changes_rights` (migration `0190`). NULL means no.
  Each start writes the values from the code again. An import of an API
  spec writes both as NULL on each row it writes: on a fresh import, on a
  re-import (a value stored on the row before goes away) and on an import
  into one tenant. An import never changes a built-in typed row.
  `backend/tests/test_imported_operation_marks.py` checks this through the
  real import.
- `backend/tests/test_operation_marks_stored.py` checks that each start
  stores the values of the code for every built-in operation, also on an
  upgraded database. It reads the values from the definitions in code, so
  it fails when a connector's register call does not pass the two fields on.
- `hard_to_undo` is no delete sign. It changes no answer of a call.
- Registration reads `changes_rights` through the rule table to check the
  level (see "Registration checks the level" below). No other rule of MEHO
  reads it: no call waits, runs or is refused because of it.
- A delivery call of the Argo CD or Kubernetes connector (it deploys or
  runs a workload) carries no `hard_to_undo` on the whole operation. Its
  `changes_rights` stays as it is. `tests/test_delivery_calls_marks.py`
  names these calls and checks their stored rows.
- MEHO has no delete check of a call's params. A call with `prune` `true`
  of `argocd.app.sync` or `argocd.app.rollback` keeps the rules of its
  operation, as every other call does.

## The rule table

`operations/attribute_rules.py` turns the nine attributes of an operation
into the lowest risk level it may have. Registration uses it to check the
level of every operation (next section). The policy gate does not call it,
so no level changes because of it.

- `lowest_level(facts)` is one pure function. It reads only the facts it
  gets: no database, no setting, no switch, no op id, no name, no HTTP verb.
  It returns the level and the name of the rule that decided.
- Every rule that fits counts. The highest level wins. On a tie, the first
  rule in table order names the result.
- `facts_of(descriptor)` reads the nine attributes of a typed or
  multi-step operation from its nine columns. All nine are declared, and an
  empty column stays "not declared". It never guesses from an op id, a
  name, a pattern or a verb. A parameter with the address mark makes
  "address from the caller" yes when the column says no. An empty column
  stays "not declared", also with the mark; the mark still makes every
  call wait for a person. It does not read `hard_to_undo`.
- The approval table reads its attribute columns through `facts_of`.
- `facts_of` reads the seven stored attributes of an imported row like
  those of a typed row; its credential kind and "address from the caller"
  come from its op class and its parameter schema (below). An imported row
  whose group nobody confirmed has empty attributes, so the table gives
  `destructive` for it.

| Rule | When it fits | Level |
|---|---|---|
| `read` | `effect` is `read` | `safe` |
| `change` | `effect` is `change` | `caution` |
| `credential` | any credential: `read`, `mint`, `write`, `use` | `dangerous` |
| `changes_rights` | changes rights | `dangerous` (an imported operation is `destructive`, see [policy.md](policy.md), "The level in force") |
| `caller_address` | address from the caller | `dangerous` |
| `runs_caller_code` | runs code the caller gives | `dangerous` |
| `turns_off_safeguard` | turns off a safeguard | `dangerous` |
| `interrupts_service` | interrupts service | `dangerous` |
| `deletes` | deletes | `dangerous` |
| `cannot_be_undone` | cannot be undone | `destructive` |

| `<attribute>_not_declared` | the attribute is not declared | the table itself gives `destructive`; what MEHO does with it depends on where the operation comes from, see below |

When at least one of `effect`, `credential`, `changes_rights`,
`caller_address`, `deletes`, `cannot_be_undone`, `runs_caller_code`,
`turns_off_safeguard` or `interrupts_service` is not declared, the table
(`lowest_level`) gives `destructive`, and the rule has the name of the
attribute with `_not_declared` at the end (for example
`deletes_not_declared`). These rules come after the rules above, in the
order of this list. An operation that declares every fact is not touched by
them.

What MEHO does with a fact that is not declared, in release 0.50 (the
project owner's decisions of 8 and 9 December 2026):

- **An operation in MEHO's own code** is not registered ("Registration
  checks the level" below).
- **A connector package operation** keeps its registered level. The table's
  `destructive` is not used for its level. When it carries the approval
  mark, or takes an address from the caller, it counts as at least
  `dangerous`: a call waits for a person. A standing grant or a run approval
  can cover a call with the approval mark, as for any `dangerous` call. No
  standing grant and no run approval covers a call that takes an address
  from the caller: a person approves each such call. Without the mark and
  the address, MEHO decides the call at the registered level: a read at
  `safe` runs, and a change at `caution` runs at once for a person in the
  web console and waits for an agent or a service login. A package
  operation that declares all its facts gets its level checked against the
  table.
- **An imported operation** that is stored below `destructive` gets the
  table's level: it is `destructive` when it has a preview. With no preview
  it is `dangerous`, and every call waits for a person. An imported
  operation stored as `destructive` keeps that level; with no preview MEHO
  refuses its call (`preview_binding_required`).

The plan's data file has one row for each of these cases
(`missing_attribute` in `backend/tests/policy_plan/plan_tables.yaml`), and
[policy.md](policy.md) shows them as a table ("An operation that leaves out
a fact"). `backend/tests/test_policy_doors_missing_fact.py` runs each row
through every way in. The credential kind `none` is a declared "no credential";
an empty one is "not declared". A declared credential kind is never
lowered by a name: an op id that starts with `audit.`, or one that a list
marks as a read with no secret value, still gets `dangerous` when it
declares `read`.

An imported operation keeps the sources it had: `facts_of` takes its
credential kind from the op class (`resolve_op_class`: the class stored on
the row, which a connector's safety floor sets, and the class of the op
id), "address from the caller" from the parameter schema, and an empty
"changes rights" as no. A `credential_read` class counts only when the
answer can hold a secret value. `level_in_force` (`policy/level.py`) reads
an empty `changes_rights` of an imported row as not declared. For the
high-risk raise it takes the credential kind of a typed or multi-step row
from its op class when the row does not declare one, so such a row gets
the same raise as from its op class.

`backend/tests/test_attribute_rules.py::test_print_the_review_list` prints
the review list: the built-in operations whose level today is below or
above the table, and a count per rule of those not declared yet. Run it
with `pytest -s` to see the list.

## Registration checks the level

`register_typed_operation` and `register_composite_operation` read the
facts an operation declares with `facts_of` (the same function that reads a
stored row) and ask `lowest_level` for the table's level. The code is in
`operations/level_fit.py`; the checks are entries of `_MARK_FIT_CHECKS` in
`operations/typed_register.py`.

A **built-in** operation has its handler in MEHO's own package and in no
connector package (`connector_package_of(handler_ref)` is `None`). It is left
out at registration, with one `operation_left_out` log line that names the
operation and the reason, when:

- it leaves out one of the nine facts: `effect`, `credential`,
  `changes_rights`, `caller_address`, `deletes`, `cannot_be_undone`,
  `runs_caller_code`, `turns_off_safeguard` and `interrupts_service`;
- its `caller_address` does not match the `x-meho-caller-address` mark of
  its parameter schema;
- it is a read (`effect="read"`) and says yes to `deletes`,
  `cannot_be_undone`, `interrupts_service`, `turns_off_safeguard` or
  `changes_rights`;
- its level is below the table. The line names the table's level and its
  rule;
- its level is above the table and it gives no `level_reason`. The line
  names the table's level and its rule;
- it has a pin in `AS_ON_MAIN` (below) and declares another level or
  approval mark, below, at or above the table. The line names the pin.

The approval table snapshot (`tests/cross/test_approval_table_snapshot.py`)
fails in CI when a built-in operation is left out: its row is gone.

Three named lists in `operations/level_exceptions.py` are the only built-in
operations that may stay below the table. Each entry is one operation of one
connector: the connector id (`<impl_id>-<version>`) and the operation id.
Another connector, or another version of the same connector, that registers
the same operation id gets no exception from an entry.

- `AS_ON_MAIN`: 0 built-in operations; the list is empty. A pin gives an
  operation exactly one level and one approval mark. A pinned operation
  registers only at that level and mark.
  Any other level or mark, below, at or above the table, leaves it out, and
  no other list allows it another one. A change that moves a pinned
  operation takes its pin out in the same change.
- `NO_BLAST_RADIUS_PREVIEW_YET`: the table gives `destructive`, but the
  operation has no preview with a blast-radius statement, and MEHO refuses
  every `destructive` call without one. An operation here that is not pinned
  may register at `dangerous` with `requires_approval=True`.
- `MOVES_WITH_SWITCH`: operations without an approval mark whose higher
  level would make calls wait. Each one is also on `AS_ON_MAIN`, so it keeps
  exactly its level and mark.

The lists only lose entries. `backend/tests/snapshots/level_exceptions.json`
lists every member (connector id, operation id, list).
`tests/test_level_fit_exceptions.py` fails when the file does not match the
lists; write it again from `backend/` with
`MEHO_WRITE_LEVEL_EXCEPTIONS=1 uv run pytest -o tmp_path_retention_policy=failed tests/test_level_fit_exceptions.py::test_the_member_file_matches_the_lists`.
The step "Judge the level exception lists against the base branch" of the CI
job "Secret hiding compared with the base branch" runs
`scripts/ci/level_exceptions_judge.py` on the file of the base branch and the
file of the pull request. Both the script and the base file are read from the
base branch. A member that the base does not have fails, also when another
member is removed in the same change; a removed member passes.

Any **other** operation (a connector package, or code outside MEHO's own
package) keeps the level and the approval mark it declares. These checks
never leave it out:

- a fault gives one warning; the level and the approval mark stay as
  declared. The warning `operation_facts_warning` names the operation and
  the facts it leaves out. When it declares all nine facts and its level is
  below the table, the warning names the gap: its level, the table's level
  and the rule.

The older mark checks (`hard_to_undo` or `changes_rights` on a `safe`
level, a delete with no `cannot_be_undone` answer) run on every operation.
They read what the operation declares.

One moved operation has the `hard_to_undo` mark its facts give:
`spaces.member.disable` is `deletes` (it declares `deletes=True` and
`cannot_be_undone=True`). The mark changes no level in force.

16 operations got `requires_approval=True` in their code with their level
move; before the move their code had no approval mark. Their agent preview
opens like the preview of every other operation that needs approval, also
while the switch `PREVIEW_TYPED_WRITES` is off (the default). The preview
sends nothing to the target and shows the params through the secret rule.

The preview answer itself names the row in force. Before release 0.50 a
test compared every agent preview answer with the answers of main before the
level move. The policy model of release 0.50 changes the answers on purpose
(the level in force decides), so that comparison was taken out with it; the
cell tests of the model (`tests/test_policy_switch_cells.py`) and the
approval table (`answer` and `rule` columns) pin the answers now.

A level **above** the table registers as it is, with one
`operation_level_above_table` warning. The keyword `level_reason` of
`register_typed_operation` and `register_composite_operation` (one line of
text, in the connector kit from kit 1.15) says why; the warning carries it.
It is not stored.

- A built-in operation above the table must give a `level_reason`. Without
  one it is left out, like an operation below the table. A pin in
  `AS_ON_MAIN` does not stand in for the reason.
- For any other operation the reason is optional: it registers above the
  table with the warning.
- `tests/test_attribute_rules.py::test_every_built_in_operation_above_the_table_gives_its_reason`
  registers every built-in operation and fails when one is left out, or
  when one above the table has no reason.

## The blast-radius mark of a preview

MEHO refuses a `destructive` call whose preview has no "what else is
affected" block (`blast_radius_missing_reason` in `operations/_preview.py`).
The level code must know, for each operation, whether its preview gives that
block. A registered builder alone does not say it: `k8s.apply` has a
builder, and it gives no block.

So the code that registers a preview says it:
`register_preview_builder(op_id, builder, *, blast_radius=False)`. The level
code asks `has_blast_radius_preview(op_id)`. Registering again overwrites the
builder and the mark. The input of a call never sets the mark, and a builder
that fails for one call does not change it.

Who sets it:

- **Built-in operations.** The 18 built-in builders that give the block set
  `blast_radius=True`. They are the builders of the 18 built-in
  `destructive` operations. `tests/cross/test_blast_radius_preview_marks.py`
  runs each marked builder with the examples of its operation and checks
  the preview with `blast_radius_missing_reason`. It also runs every other
  built-in builder, with the fake, params or stored record it needs. Each
  one must return its preview, and no preview may have the block.
- **Connector packages.** The kit takes the same keyword from kit 1.17
  (`docs-site/extend/connector-kit.md`). A package built for an older kit
  gets the default `False`.

What the mark does in the level code (`level_in_force`, see
[policy.md](policy.md), "The level in force"), for a row whose stored level
is below `destructive`:

- the row cannot be undone: an imported row whose facts give `destructive`,
  or a typed or multi-step row that declares `cannot_be_undone=True`;
- with a marked preview its level in force is `destructive`;
- without one it is `dangerous`, and every call waits for a person
  (`always_waits`); no agent rule, standing grant or run approval lets it
  run;
- it is never below the registered level. A row stored as `destructive`
  stays `destructive`.

A step of a multi-step operation counts the same way: `Step` carries the
fact (`has_preview`). When every call of a step waits, every call of the
operation waits too.

On the built-in operations this gives exactly the members of
`NO_BLAST_RADIUS_PREVIEW_YET`: each is `dangerous` (or `destructive` inside
MEHO) and every call waits. No other built-in row gets "every call waits".

Since release 0.50 the decision of every call reads the level in force
(`decide_call`). The approval table snapshot shows both: see "The approval
table" in [approvals.md](approvals.md).

## Known limits

- The policy file import (`policy.apply`, see [policy.md](policy.md))
  replaces the whole document of a tenant or the install, also the entries
  that `policy.classify` wrote.
- On the pattern routes (`/api/v1/policy/classification`, the console
  page, `policy.classify`) a connector id, group key or operation id that
  holds `*`, `?` or `[` is read as a pattern. The dry run shows what it
  matches.
- The flight-recorder check (`test_flight_recorder_typed_spans.py`)
  lists `policy-registry`: the policy operations are always registered.
