<!--
SPDX-License-Identifier: Apache-2.0
Copyright (c) 2026 evoila Group
-->

# The policy plan test on a test install

The tables of the policy plan are data in
`backend/tests/policy_plan/plan_tables.yaml`. This test makes its cases from
that data and runs them on a running test install. So the plan itself is
the test: when a cell of the plan changes, its case changes with it.

It has two scripts:

- `scripts/acceptance/policy_plan_cases.py` reads the data file and writes
  the cases (a JSON file). It uses no network.
- `scripts/acceptance/policy_plan_e2e.py` runs the cases against an install
  and writes the result.

## What it proves

On a real install, with real logins and real systems, that MEHO answers as
the plan says. One case for each cell of seven tables:

| Table | One case for each | What MEHO must answer |
| --- | --- | --- |
| The default policy | risk level and kind of caller | runs or waits |
| The hard limit | kind of caller, also with an agent rule, and for a service agent with a standing grant | a `destructive` call waits |
| Who approves | role, risk level, and how the approver is related to the request | may approve, or may not |
| The rule table | rule that has a level | an operation that fits the rule has at least the rule's level |
| An operation that leaves out a fact | row and kind of caller | runs or waits, the rule, and the level in force (see "An operation that leaves out a fact") |
| The high-risk raise | rule | the level in force the rule raises to, and the answer at that level |
| The level of an imported operation | stored level and level that the confirmed facts give | the stored level, the level in force, and the answer at that level (see "The tables it reads") |

For each case of the first four tables it checks, on every way in that
can show it:

- the answer: runs, waits or refused;
- who may approve it;
- the audit row: the rule that decided, and the kind of caller.

Two ways in show who may approve. `meho policy explain` shows the list of
roles for an answer that waits, the lowest first. The runner compares it
with the roles of the case as it is: the same roles in the same order.
Explain asks about a service login by its groups, so nobody is known
behind that login: its case holds the roles of the plan's column
`unknown_requester`. A "who approves" case reads
`may_approve` of a waiting request, as the login of each role. A preview
(MCP `preview_operation`) has no list of who may approve. So a preview
line compares the answer and, where the case names them, the level in
force, the rule and the registered level. It compares no list.

A line passes only when every check it expects was made. An explain
answer that waits and does not show who may approve, or a request that
does not show `may_approve`, is a failed line.

The cases hold every expected answer. The runner holds none.

## The tables it reads

The generator reads seven tables of the data file, by these names:

| Name in the data file | Cells with the plan of release 0.50 |
| --- | --- |
| `default_policy` | 12 |
| `hard_limit` | 6 |
| `approve` | 80 |
| `rule_table` | 10 |
| `missing_attribute` | 15 |
| `high_risk` | 2 |
| `imported_level` | 16 |

That is 141 cells. `scripts/tests/test_policy_plan_e2e.py` reads the
cells of these seven tables straight from the data file, and fails when a
cell has no case.

**The rule table (`rule_table`).** Ten rules have a level, and each has
one case. The six rules of a fact that is not declared (for example
`deletes_not_declared`) have no level in the plan, so they have no case
here. What holds for them is the table `missing_attribute`.

**An operation that leaves out a fact (`missing_attribute`).** The plan
has five rows: three for an operation of a connector package and two for
an imported operation. Each row has one case for each kind of caller.
The project owner decided the rows on 8 and 9 December 2026; they hold
for release 0.50. How a case is checked: see "An operation that leaves
out a fact" below.

**The high-risk raise (`high_risk`).** The plan has two rules: a change
of rights (or a credential `write` or `mint`) on a target with the mark
"high risk" (`high_risk_target`), and the same in an operation of MEHO
itself (`inside_meho`). Each raises the level to `destructive`. Each rule
has one case: one REST preview, with the admin's token, of the operation
that the stand-in file names under `high_risk`. The line compares the
answer and, when it waits, the level in force and the rule of the reason
text. It counts only when:

- MEHO shows the operation stored below the level the rule raises to
  (`registered_level` of the preview). Else the raise does not show, and the
  line is "not covered".
- For `high_risk_target`: the operation names a target, and the admin's
  read of that target (`GET /api/v1/targets/<name>`) shows
  `high_risk: true`. Else the line is "not covered".

**The level of an imported operation (`imported_level`).** An imported
operation is one that came from an API file. Each cell says the level in
force for one stored level and one level that the confirmed facts give.
Each cell has a case: one REST preview, with the admin's token, of the
operation that the stand-in file names under `imported_level` for the
cell (the key is `<stored>:<facts>`, for example `safe:dangerous`). The
line compares the stored level (`registered_level`), the answer and, when it
waits, the level in force and the rule.

MEHO shows the stored level and the level in force, but no answer of
MEHO shows the level that the confirmed facts give. So:

- Where the cell's facts are above the stored level, the level in force
  is the facts' level: a line that passes proves the cell.
- Elsewhere the level in force is the stored level. A line that passes
  proves only that the facts do not raise it. Which level the facts give
  is the word of the stand-in file, and the note of the line says so.

A cell without an operation in the stand-in file is "not covered", and
the runner makes no call for it. In CI,
`backend/tests/test_policy_level.py::test_every_imported_level_cell_of_the_plan_is_what_the_level_code_gives`
checks each of these cells against the level code.

The preview of an admin's token is decided as a personal agent's call.
So each case of these two tables also holds the answer and the rule of a
personal agent at the level it expects: at `safe` it runs, and above it
waits. A preview that runs shows no level in force and no rule, so a
line that expects "runs" compares only the answer. An agent rule of the
tenant for personal agents changes these answers: run these cases in a
tenant without one.

**Tables it does not read.** A change in one of these changes no case:

- `imported_no_preview` (an imported operation with no preview). Each
  row is about facts that raise the level to `destructive`, and no
  answer of MEHO shows the confirmed facts of an operation.
- `role_rules`, `knowledge_rules`, `attributes` and `attribute_rules`.
  They hold rules and texts, not cells with one answer each.

In CI, `backend/tests/test_policy_level.py` runs each row of
`imported_no_preview` through the level code, and
`backend/tests/test_policy_plan_tables.py` checks the shape of
`high_risk` and its docs table.

## An operation that leaves out a fact

A connector package operation may leave out a fact. The plan says what
MEHO does then, in the table `missing_attribute`:

- With the approval mark, or with an address from the caller, the
  operation counts as at least `dangerous`: a call waits for a person.
- A standing grant or a run approval can cover a call with the approval
  mark, as for any `dangerous` call.
- No standing grant and no run approval covers a call that takes an
  address from the caller: a person approves each such call.
- Without the mark and the address, MEHO decides the call at the level
  the package registered.
- An imported operation that leaves out a fact and is stored below
  `destructive` is `destructive` when it has a preview. With no preview
  it is `dangerous`, and every call waits for a person.

The plan's rows give the answer with no standing grant and no run
approval. So use a service login that has no standing grant for the
operation of a package row, and start no run that has a run approval for
it. In CI, `backend/tests/test_policy_doors_missing_fact.py` has a cell
for each of the two cover sentences: a matching standing grant runs the
call with the approval mark, and the call that takes an address from the
caller waits for a person also with a matching standing grant. The two
import rows are about an operation stored below
`destructive`. An imported operation stored as `destructive` with no
preview keeps that level: MEHO refuses its call with
`preview_binding_required`, and no person can approve it
(`backend/tests/test_destructive_preview_binding.py::test_an_imported_delete_stored_as_destructive_with_no_preview_is_refused`).
Do not name such an operation for an import row.

The stand-in file names one operation for each row, under
`missing_attribute` (see "Write the stand-in file"). Only the person who
writes the stand-in file knows which operation leaves out a fact: no
answer of MEHO shows it. A row with no operation is "not covered".

What a line compares:

| Way in | What the line compares |
| --- | --- |
| REST call, MCP `call_operation` | the answer, and on the audit row the rule and the kind of caller |
| MCP `preview_operation` | the answer; when it waits, the level in force and the rule; for a package row, the registered level |
| `meho policy explain` | the answer; when it waits, the level in force and the rule |

**The level in force and the registered level are two fields.** The
preview field `registered_level` is the level the package registered.
The preview field `safety_level` is the level in force: it is never
below `registered_level`. A preview line of a package row compares
`registered_level` with the registered level of the plan's row. Every
preview line fails when `safety_level` is missing, below
`registered_level`, or, for an answer that waits, not the level in force
that the reason text names. A preview with no `registered_level` fails
its line: the run never reads `safety_level` in its place.

**Where the level in force and the rule are.** Only an answer that waits
carries them, in its reason text (`policy_reason` of a preview,
`today.reason` of explain): `level in force: dangerous`, and at the end
`rule model:waits_for_person`. The runner reads only the level word and
the rule id, and compares each with the plan's row. A right level with
another rule is a failed line. A waiting answer that names no level in
force, or no rule, is a failed line too. An answer that runs names no
level in force in its reason text, and that is all it leaves out: its
preview still shows `safety_level` and `registered_level`, and the
checks above still apply.
A call carries no level in force in any field. A call line compares the
answer, and the rule on its audit row. A preview or explain line of an
answer that runs compares the answer.

These lines do not compare who may approve. No agent rule changes these
cells: for a package operation that leaves out a fact MEHO reads the
default cells, and the two imported rows wait whatever an agent rule
says. A waiting call of these cases makes a request, and the clean-up
rejects it at the end, like every other request of the run. No "who
approves" case reads such a request.

In CI, `backend/tests/test_policy_doors_missing_fact.py` runs the same
five rows with made-up operations through every way in, also the web
console.

## The ways in

The ways in, for each kind of caller:

| Kind of caller | Ways in |
| --- | --- |
| a person | `meho policy explain` (the console way is Task #7715) |
| a personal agent (a person's token) | REST; MCP `call_operation`; MCP `preview_operation`; `meho policy explain` |
| a service agent (an agent or service login) | REST; MCP `call_operation`; MCP `preview_operation`; `meho policy explain` |

Only the web console makes a person. A person's token used by REST, MCP
or the command line is a personal agent.

The runner uses REST and MCP. The console way is Task #7715. So every
console line is "not covered", with the note "not covered: the console
way is Task #7715". So is a "who approves" case whose request a person
makes in the console (own request, another person's request), when that
request can wait. When it can never wait, the case is "proven by test"
(see "Proven by test").
The hard-limit cases with an agent rule or a standing grant count only
after the runner proves the rule or the grant: see "The agent-rule and
standing-grant cases" below.

The "who approves" cases read a request of the run as the login of each
role (`GET /api/v1/approvals/{id}`, the field `may_approve`). Only the
answer HTTP 403 `insufficient_role` counts as "may not approve". Any
other refusal is a failed line.

First, the runner reads the list of waiting requests as each such login
(`GET /api/v1/approvals`). The read has three answers:

- HTTP 403 `insufficient_role`: the login may approve nothing. Then its
  cells whose request can wait are checked as "may not approve" without
  a request, also when no call of the run made one.
- A list: the login can read approvals. Its cells are checked with a
  request of the run.
- Any other answer: the read failed, and the line fails with the note
  "reading the approvals list answered HTTP ...". A failed read never
  counts as "the login can read approvals".

The runner keeps the first two answers, so each login reads the list
once. It does not keep a failed read: the next line reads the list again.
A cell that is "proven by test" and a console cell are decided first.

## The agent-rule and standing-grant cases

The hard limit holds also when an agent rule lets agents run more, and
when a standing grant covers a service agent's call. A case counts only
when the runner first proves what it needs. Before the first case it
checks:

- **An agent rule.** The login under `callers.personal_agent_with_rule`
  or `callers.service_agent_with_rule` makes one real call at each level
  where the plan lets an admin change the answer (`caution` and
  `dangerous`), with the stand-in operation of that level. The rule counts
  at a level only when the call runs and the audit row names the rule of
  the cases file (`model:agent_cell_runs`). Two different answers prove
  nothing: only the rule that MEHO itself names counts.
- **A standing grant.** The runner first asks MEHO for a preview of the
  `destructive` operation under `levels`, as the login under
  `callers.service_agent_with_grant`. Then it reads the grants of that
  login (`GET /api/v1/service-principals/grants`, 100 rows a page, until
  a page with fewer rows arrives). The case counts only with a grant
  that is active (not revoked, not expired) and fits all of these:
  - **The login.** The grant is for this login.
  - **The operation and its connector.** The grant names the operation,
    and the connector that MEHO picks for the call: the `connector_id`
    of the preview. MEHO may pick another version of a connector than
    the stand-in file names, and it looks for a grant of the version it
    picked.
  - **The kind of grant.** An ordinary grant. MEHO has no delete grant
    any more (`delete_grant` is always `false`), and no grant lets a
    `destructive` call run. So the case needs a grant that would cover
    the call if the level were lower, and checks that the call still
    waits with it in place. MEHO refuses to make a grant for a
    `destructive` operation: make the grant while the operation is below
    `destructive`, then raise its level (for example with an override
    of its risk level).
  - **The target.** The same target ID, or a target selector that fits
    the target's product and name. Without a target, only a grant
    without a target counts.

The runner reads the grants again for each REST and MCP check of the
case:

- For a real call (REST, MCP `call_operation`) it reads them after the
  preview that prepares the call, right before it sends the call.
  Without a grant then, it does not send the call, and the result of
  the check is "not covered". When MEHO answers the call with HTTP 401
  and the runner renews the token, it reads the grants again before it
  sends the call once more. Without a grant then, the call is not sent
  again.
- For an MCP call, the MCP session of the token is open before the
  grants are read. A renewed token opens a session of its own, so the
  runner opens that session first and reads the grants after it. Only
  `call_operation` itself follows the read.
- For an MCP `preview_operation` check it reads them right before the
  preview, and again after MEHO answers. The preview counts only when a
  grant of the first read still covers the call in the second read. Both
  reads are compared with the connector that this preview names.

So a grant that ended or was revoked in between does not count.

**MEHO must say that the login is a service login.** MEHO reads standing
grants only for a call of a service login. So
`callers.service_agent_with_grant` must name a login with `kind:
service`. But the kind in the stand-in file is only a label. A check
counts only after MEHO itself shows `principal_kind: service` on a
request of this login in the run (the runner reads each request of its
own calls). For another kind, or when no request of the login shows the
kind, the check is "not covered", with that reason. A call line that is
not counted for this reason keeps the answer and its audit ID. When MEHO
shows another kind (for example `principal_kind: user`), this holds also
when the answer or the audit row differs from the plan: that line is
"not covered", not failed. When the call's answer differs from the plan,
the line has this result and this note also when MEHO refuses the read
of the audit row for the role (HTTP 403 `insufficient_role`). A read or
a call that fails stays a failure.

**A failed step comes first.** When a step of a call fails, for example
the read of its request or of its audit row with HTTP 503, the call
line is "fail", and its note names that step, for example "the request
of the call could not be read (HTTP 503)". This is decided before the
kind of login is looked at. So a kind that an earlier request showed
never makes such a line "not covered". The line keeps the answer and
its audit ID. See "One record for each call".

**The call's own answer comes next.** When MEHO answered the call and
the answer differs from the plan (it ran where the plan says it waits
or is refused, or the other way round), the line is "fail". A later read
cannot change that: also when the read of the audit row or of the
request answers HTTP 403 `insufficient_role`, the line fails, and its
note names the read too. Such a refused read makes a line "not covered"
only when the call's answer matches the plan.

One kind of line is decided by the kind of login first: a
standing-grant line of a login that MEHO already showed as another kind
than a service login (see above). The case needs a service login, so a
difference on such a line proves nothing. The runner looks at the kind
it already knows before it calls the difference a failure. For a login
that MEHO shows as a service login, and for a login whose kind no
request showed yet, the difference fails.

When the proof fails, the case is "not covered", with the reason, for
example "no active standing grant of callers.service_agent_with_grant
covers demo.item.wipe on its target (3 grants read)". A known role limit
in this set-up (HTTP 403 `insufficient_role`) also makes the case "not
covered", not failed. This holds for the call of the agent-rule check
and the read of its audit row, and for the preview, the target read and
the grants read of the standing-grant check. A read or call that fails
for another reason makes the case fail, also when another step of the
same call met a role limit: the note then names both.

An agent rule changes the answer for a whole kind of caller in the
tenant, not for one login. So in a tenant with an agent rule, the
default-policy cells of that kind of caller at each level where the rule
is proven are "not covered", with the note "an agent rule of this tenant
changes the cell ...". To cover every cell, run the test twice: once in
a tenant without agent rules, and once in a tenant with them.

A rule may also let a cell run above the limit of the login's role. An
Operator, for example, runs at `caution` at most. Then MEHO lets the call
wait and names `model:above_limit_waits`. At that level the runner
expects this answer for the default-policy cell of the same kind of
caller, when its login has the same role. The rule itself is still
proven at a level the role can reach, for an Operator at `caution`.

**Which build the two kinds of cases need.** Both kinds of cases need a
build in which the policy model decides each call. Every build of release
0.50 and later does, with no switch: MEHO names the rule of an agent rule
(`model:agent_cell_runs`) on the audit row, and the result lines show the
rule names that the cases file expects.

**A cases file from an older version.** The agent-rule cases of the
cases file say how the runner proves the rule (`proof`). A cases file
that `policy_plan_cases.py` made before it wrote this field stops the run
at the start, with a message that says to make the cases file again.

An agent login acts as an Operator at most. So the stand-in file refuses
an agent login with the role Admin or Platform Admin. Give an agent rule
to a login whose role the rule names and that can really hold that role.

**The rules that prove the agent-rule cases.** MEHO lets a kind of agent
run at a level only when every role that can reach that level has a
rule. At `caution` these roles are Operator and Admin. A rule that names
only Operator changes nothing: the call still waits, and both agent-rule
cases are "not covered". So each rule names both roles, and the
install's limits allow `caution`. The install's policy file:

```yaml
policy: v1
limits:
  personal_agent: caution
  service_agent: caution
```

The tenant's policy file:

```yaml
policy: v1
agents:
  - name: personal-agents-run-caution
    caller: personal_agent
    roles: [Operator, Admin]
    up_to: caution
  - name: service-agents-run-caution
    caller: service_agent
    roles: [Operator, Admin]
    up_to: caution
```

The logins of the agent-rule cases keep the role Operator. Their calls
then run at `caution`, and MEHO names `model:agent_cell_runs`. The
example stand-in file shows the same two files.

How the approver is related to the request is checked only where the
stand-in file states it:

- "own agent's request": the approver's own token makes the request.
- "any agent's request" and "nobody known behind the request": the
  logins named under `requesters`. Only the person who writes the
  stand-in file knows whether MEHO knows the people behind a login. The
  runner checks that the request says the same (`people_behind_known`).
  If it does not, the line fails.
- Without a login under `requesters`, those cells are "not covered",
  when their request can wait. When it can never wait, they are "proven
  by test".

An `explain` line is checked only when the stand-in operation has no
`params`. `meho policy explain` asks about a call with no parameters, so
for an operation with parameters it cannot ask the same call. That line
is "not covered", with the note "not covered: meho policy explain cannot
send the call's parameters". In the policy model of release 0.50 a risk
level never depends on a parameter, and Task #7332 removes the per-call
checks; after that, explain without parameters answers for every call of
the operation.

The cell tests in CI test the same cells with made-up operations inside
the test process. This test runs them on a whole running install.

## One record for each call

Every call that can run (REST, MCP `call_operation`) goes through one
function of the runner. It keeps one record of the call, with one line
for each step:

| Step | What it is |
| --- | --- |
| `token` | Get the token of the login, or renew it. |
| `session` | Start the MCP session (an MCP call only). |
| `preview` | The preview that prepares the call. |
| `check` | The runner's own checks: `may_run`, and the grants read of a standing-grant check. |
| `send` | The call itself. |
| `request` | The admin login reads the request that the call saved. |
| `audit` | The read of the call's audit row. |

A "who approves" case adds one step: the approver's login reads the
request. Each step is "not tried", "done" or "failed". A failed step
keeps its own reason: the HTTP code, why there was no HTTP answer, or
"HTTP 200, but not the expected JSON".

A done step can also have given a clear "no" that is not a fault: a
known role limit (HTTP 403 `insufficient_role`), or the runner's own
check that stops the call (`may_run`, no active grant). The step keeps
that reason too.

Every result line, every note and the clean-up are made from this
record. So:

- **A line passes only with a clean record.** One function of the runner
  saves every result line, for every kind of case: a call line, an
  agent-rule case, a standing-grant case, a "who approves" case, and a
  case of the table `imported_level` (it makes no call, so it has no
  record). Before it saves a line, it reads the record of every call
  that the line used: its own call, the calls of the set-up of its case,
  and the call that made the request of a "who approves" case. When a
  step failed, the line is "fail", and its note names every failed step
  with its reason. Nothing else that the calls gave counts then. Some
  examples:
  - MEHO saves the request and then fails the call
    (`audit_commit_failed`). A read shows the request. The "who
    approves" case still fails, with "the call answered HTTP 200 with
    status error". The clean-up rejects the request.
  - MEHO refuses the call for the role (HTTP 403 `insufficient_role`),
    and the lookup of the audit row answers HTTP 503. The line fails and
    names both: "a known role limit: the login may not make this call
    (HTTP 403); the audit rows could not be looked up (HTTP 503)". The
    role limit alone is "not covered".
  - The token of the login cannot be renewed. The line fails with "not
    sent: the token of the login ... could not be renewed (...)", and
    the run stops there.

  A read that another line made about the same call (the read of another
  approver's login) is a step of that other line only.
- **Every failed step is named**, with its reason, also when two or
  three steps failed. An example: MEHO saves the request and then fails
  the call, and the read of that request fails too. The note is then
  "the call answered HTTP 200 with status error; the request of the call
  could not be read (HTTP 503)". This holds for a call line, for the
  set-up of an agent-rule case, and for a "who approves" case that needs
  the request.
- **A call counts as sent only when it went out.** When the token cannot
  be renewed, the MCP session does not start, or the preview fails, the
  note starts with "not sent:", for example "not sent: the MCP session
  did not start (HTTP 503)". Such a call made no request. So the
  clean-up looks for none, and no `[left]` line names the call.
- **A call that went out is not sent again for a "who approves" case.**
  A "who approves" case needs a waiting request of a login at a level.
  When that call already went out, the case reads the record of that
  call and sends no call of its own. Such a call is the call of a call
  line, or the call of the agent-rule check of that login at that level.
  This holds also when a read after the call failed, for example the
  read of its audit row with HTTP 503. So a failed or refused read never
  makes one more approval request.
  - The case reads a call that has a request and no failed step. A read
    that MEHO refused for the role (HTTP 403 `insufficient_role`) is not
    a failed step.
  - When another call of that login at that level has a failed step, the
    note says which call the case read, and names the other call with
    its failed step. For example: "request 5b0e… of the MCP call (work
    reference policy-plan-e2e-1a2b3c4d-4); the REST call (work reference
    policy-plan-e2e-1a2b3c4d-3) is not used: the audit row could not be
    read (HTTP 503)".
  - When no call has both a request and no failed step, and a call has a
    failed step, the "who approves" line is "fail" and names that step.
    With two such calls, the note names each one by its way in and its
    work reference.
- **Each step has its own retry after HTTP 401.** MEHO did not take a
  request that it answered with HTTP 401. A login with a refresh token
  gets a new token, and the step one more try. The start of the MCP
  session and the call each have a try of their own: a session start
  that is tried again does not use up the second try of the call. The
  same holds for an MCP preview: when the preview is sent again with a
  new token, the MCP session of that token starts first, and that start
  has one more try of its own. A start that answers HTTP 401 twice in a
  row stops the line. Before the call is sent a second time, the MCP
  session of the new token is open and the runner's check runs again
  (for a standing-grant check: the grants read). The record then holds
  the steps of that second attempt. When its MCP session does not
  start, the note says "not sent: the MCP session did not start, with
  the token renewed after HTTP 401 (HTTP 503)".

## Proven by test

Some "who approves" cells can never get a waiting request under the
plan's default policy, so no run can cover them. This holds for the
default policy only: an operation's own rule can make even a `safe` call
wait (`backend/tests/test_policy_model.py::test_an_operation_rule_waits_for_every_caller_also_at_safe`). Their line has the result "proven by
test", and its note names the tests in the repo that prove the cell. With
the plan of release 0.50 these are 33 of the 141 cells. So a run can
cover at most 108:

- A Reader's own request, and its own agent's request (8 cells). A
  Reader's call never waits: a change is refused, and a plain read runs
  at once. The tests: `backend/tests/test_reader_change_refused.py`
  (`test_a_reader_call_of_each_kind_is_refused`,
  `test_a_reader_plain_read_runs_at_once`) and
  `backend/tests/test_policy_approve_rule.py::test_every_cell_of_the_approve_table`.
- A request whose call runs at once, so nothing waits (25 cells): a
  person's `safe` and `caution` call (14 cells), and an agent's `safe`
  call (11 cells). The tests:
  `backend/tests/test_policy_model.py::test_every_cell_of_the_default_grid`
  and
  `backend/tests/test_policy_approve_rule.py::test_every_cell_of_the_approve_table`.

The cases decide which cells these are, not a list in the runner. Each
"who approves" case has the field `request` in its expected answer:
`waits`, `runs_at_once` (the default policy lets every kind of caller
that makes the request run at its level), or `reader_never_waits` (the
approver makes the request and is a Reader). When a cell of the default
policy changes, its cases change with it.

A cell is "proven by test" only when a named test checks that cell, and
the plan's answer for it equals the answer that the test expects. The runner reads that answer
from one data file, `scripts/acceptance/policy_plan_pinned.json`
(`scripts/acceptance/policy_plan_pinned.py` reads it). The file is plain
JSON, made from the tests' own tables:

- may approve or not: `APPROVE_TABLE` and `_expected` in
  `backend/tests/test_policy_approve_rule.py`, the table of
  `test_every_cell_of_the_approve_table`;
- for a request whose call runs at once, that each kind of caller that
  makes it runs at its level: `DEFAULT_GRID` in
  `backend/tests/test_policy_model.py`, the table of
  `test_every_cell_of_the_default_grid`.

The test `backend/tests/test_policy_plan_pinned_file.py` fails when the
file and these tables differ. Its message holds the command that writes
the file. Run it from `backend/`:

```bash
MEHO_WRITE_POLICY_PLAN_PINNED=1 uv run pytest tests/test_policy_plan_pinned_file.py
```

Before it uses an answer, the runner checks that the named test checks
this cell: the role, the risk level and the relation (and, for a call
that runs at once, each kind of caller at that level) are among the
values the test goes through. When they are not, for example a new risk
level in the plan, the cell is "not covered" with the note "not covered:
the named test does not cover this cell", and the runner goes on with
the next case.

The tests for `reader_never_waits` prove only a Reader's own call. So
the runner takes that proof only when the role is Reader and the
relation is `own` or `own_agent`. Any other cell with this field is "not
covered", and its note says why.

When the answers differ, the line is "differs from the test", and its note says
what the plan says and what the test expects. The cell counts as "not
covered" in the summary, which names it on a `[DIFFERS]` line, and the run ends with
exit code 1. With the plan of release 0.50, none of the 33 cells differs.

When the runner cannot read the data file (the file is missing, is not
JSON, or lacks a table), each cell that needs it gets the same "differs
from the test" line, and its note names the kind of error. The run goes
on with the next case, and ends with exit code 1.

"Proven by test" is decided first, before the console way and before any
login. A cell whose request can wait, but that lacks a login or a way in,
stays "not covered" with its reason.

## Rules

- It starts only on a test install: `/api/v1/health` says `yolo_mode: on`.
  Else it stops with exit code 2 before any other call. An old
  `sandbox_mode` field in the answer counts for nothing.
- The install address must be `https://`. Plain `http://` is only for
  `localhost` and the loopback address.
- No HTTP call of the runner follows a redirect. A redirect is the
  answer, so a token never goes to another address. The `meho` command
  line is its own program: it may follow a redirect to the same address.
- The run has one tenant ID, fixed at the start. It comes from `tenant`
  in the stand-in file, or from the admin login's health answer. Every
  login must be able to work in it; if one cannot, the run stops with
  exit code 2 before any call. REST and MCP calls send the ID, and
  `meho policy explain` gets it in `MEHO_TENANT`.
- It never approves a request.
- It sends a call that can run (REST or MCP `call_operation`)
  only when the stand-in file marks the operation with `may_run: true`.
  One check decides this for every way in. Else that line is "not
  covered". So the person who writes the stand-in file picks, for each
  level, an operation that does no harm on the install, and marks it
  `may_run: true`. The cells of a level without one are not covered.
- It never changes a request that is not its own. It keeps the work
  reference of each call before it sends it. It rejects a request only
  when the request's ID came back from its own call in this run, and a
  read shows that the request carries that call's work reference. The
  reason names the run.
- One place collects these request IDs, from every answer of the run's
  own calls, good or failed. A failed call that still names its saved
  request stays a failed line, and its request is rejected at the end.
  The cleanup works from that list only.
- A reject counts only when its answer says `rejected` for that request
  ID, and a read afterwards shows the request rejected.
- Everything else is a `[left]` line, and the exit code is 1:
  - a call that was sent and has no clear answer (for example after a
    client timeout).
    The runner looks up its work reference and names each request it
    finds, so a person can reject it. It never rejects it: the request
    may also be made after the lookup. An empty lookup is a `[left]` line
    too;
  - a request ID from a call whose read does not show the call's work
    reference;
  - a reject that fails or is not confirmed. A reject that answers
    HTTP 409 is one too: someone may have approved the request.
- Each lookup and each reject at the end stands alone: a fault, also a
  broken answer, is a `[left]` line, and the cleanup goes on.
- The runner never reports a clean run that it cannot prove.
- A result line holds only fixed fields from an answer of MEHO: the
  HTTP code, the answer word, the status word, the level, the rule
  name, the kind of caller, the groups that may approve, the reason
  code, the audit ID and the request ID. Each must have its shape (a
  word from a known set, a rule name, an ID). An error code or a reason
  code is written only when it is one of the codes MEHO defines. A
  preview that fails names MEHO's error code this way, for example
  `status error (invalid_params)` or, when an operation refuses to wait
  for approval, `status error (refused_before_approval)`. The error
  text and the reason of such an answer are never written.
  Anything else from an answer is written as its kind and its length,
  never as its text.
- No text of an error goes into a result. A failed `meho policy explain`
  writes only its exit code and one fixed sentence.
- No text of an error from reading the stand-in file reaches an output.
  One check holds the whole read of the file. It says a fixed sentence,
  the kind of the error (its class name), and the line number when the
  YAML parser gives one. A fault in the file's content adds where it is,
  in the runner's own words (see "Write the stand-in file").
- It never prints or writes a token or a refresh token. They come from
  the environment only, and never go on a command line or into a file.
  Everything it prints or writes
  goes through one writer, which also hides every token it read and
  checks the text for each one, as it is, as JSON writes it and as
  Python writes it. If one is still there, it writes nothing and ends
  with exit code 1.
- A failed call keeps its audit ID on its line: first the ID from the
  call's answer, else the ID from the lookup by the work reference. When
  the lookup of the audit row itself fails, the line says so and fails.
- A case that the install cannot run is "not covered", never passed.
- One test says whether an answer is good, and every place that reads a
  preview or a call answer asks it first. A preview is good only with
  HTTP 200 and the status `ok`; a call only with HTTP 200 and the status
  `ok`, `awaiting_approval` or `denied`. Any other answer (error, rate
  limited, an HTTP error) is a failed line, and no call follows a
  preview that is not good.
- A preview with the status `unavailable` still shows the level and the
  answer. It is good only for a level whose row of the default policy in
  the plan allows it: a row without `preview: true`. The cases file says
  this for each level (`preview_may_be_unavailable`). Today no row says
  `preview: true`, so it is good at every level.
- Only a level that differs on this install, or a known role limit
  (HTTP 403 `insufficient_role`, for example a Reader login named as a
  caller), makes a case "not covered".
- A console line is always "not covered" with the note "not covered:
  the console way is Task #7715". This is decided first, before any
  login, operation or setup result.
- In the same way, a line that the runner can never test is "not
  covered", decided first from the stand-in file alone: an `explain`
  line without `cli` or of an operation with `params`, and a call line of
  an operation without `may_run: true`. A later fault, for example a
  setup preview that fails, does not change it.
- Each line is saved as soon as its way in finishes. If the run stops
  early, it still writes the lines that ran, with only the kind of fault.

## A run that is longer than a token's life

On a real install a token often lives only a few minutes (5 minutes is a
common setting). A run that is longer gets HTTP 401 on its later calls,
and at the end it cannot reject its own waiting requests.

- **Without a refresh token**, a login works with its one token for the
  whole run. Then the whole run must be shorter than the token's life.
- **With a refresh token**, the runner gets a new token during the run.
  Name the refresh token of a login in `refresh_token_env`, and give the
  token address and the client name of the install in `renew`. The
  runner asks the token address with the refresh token in the body of
  the request (the refresh token grant of OAuth 2.0), never in the
  address.

A login with a refresh token gets a new token:

- at its first use, because the life of the token from the environment
  is not known;
- again when half of the new token's life (`expires_in` in the answer of
  the token address) has passed;
- once more when MEHO answers HTTP 401. Then that request is sent again
  once, with the new token. The start of an MCP session and the call
  that follows it each have this one more try.

When the token address gives a new refresh token, the runner uses it
from then on. Each new token and refresh token is hidden in every
output, like the ones from the environment.

The clean-up at the end gets a new token for the admin login first. So
it can reject the requests of the run also after a long run.

When a renewal fails, the runner starts no new case. The line of the
case that needed the token is "fail" and names the step. This holds for
every case the runner started, also when the renewal was for a read or
a preview outside a call (the grants read, the approvals list, an MCP
preview, the preview of a rule): that line says "the run stopped: the
token of the login ... could not be renewed (...)". So each started case
has its line. The runner
still tries the clean-up, prints each request that may still wait as a
`[left]` line, says which login's token could not be renewed, and ends
with exit code 1.

- A token answer that breaks off counts as a failed renewal.
- When only the clean-up's renewal fails, the clean-up still makes every
  call, with the token it has: that token may still work. This also holds
  for a later renewal that falls due during the clean-up. The run ends
  with exit code 1, also when every request was rejected.
- When MEHO answers HTTP 401, the runner renews the token once and sends
  the call once more, also when the body of that answer breaks off. For
  a standing-grant check it reads the grants again first.
- When a renewal fails just before a call, the call is not sent. Then
  no `[left]` line names its work reference.
- When the MCP session of the new token does not start, the call is not
  sent again. The line fails with "not sent: the MCP session did not
  start, with the token renewed after HTTP 401 (...)", and no `[left]`
  line names its work reference.

## An install with a CA of its own

When the install uses a CA of its own, put the path of that CA's PEM
file in `ca_file` in the stand-in file. The runner then trusts only that
CA, so the token address in `renew` must have a certificate from the same
CA. For the `explain` lines, the runner starts `meho policy explain` with
`SSL_CERT_FILE` set to that file. The `meho` command line trusts the file
in that variable on Linux. On macOS it uses the system keychain, so add
the CA there.

Before the first case, the runner sends one `HEAD` request, with no
token, to the install and one to the token address. When one of them
gets no HTTP answer, the run stops there with one line, and ends with
exit code 1. No case runs. The line says why, for example:

```text
policy_plan_e2e: the run stopped: the install cannot be reached: the server's certificate is not trusted: unable to get local issuer certificate
policy_plan_e2e: the run stopped: the token address (renew.token_url) cannot be reached: the connection was refused
policy_plan_e2e: the run stopped: the install cannot be reached: the connection timed out after 60 seconds
```

A call, a preview, a look-up or a token renewal that gets no HTTP answer
later in the run says why in the same words, for example "the preview
gave no HTTP answer: the connection was refused".

## Write the stand-in file

The stand-in file is YAML. It says which real operation of the install
stands for each risk level, each rule and each row of an operation that
leaves out a fact, and which logins make the calls. It holds no secret: each login names the environment variable that
holds its token. An example with made-up names:
`scripts/acceptance/policy-plan-e2e.example.yaml`.

| Key | What it holds |
| --- | --- |
| `install` | The address of the test install: `https://`, or `http://` for `localhost` and the loopback address. |
| `tenant` | The tenant to test in, by name or ID. Without it, the tenant of the admin login. |
| `ca_file` | Optional. The PEM file of the install's own CA. With it, the runner trusts only this CA, at the install and at the token address, and `meho policy explain` gets it in `SSL_CERT_FILE`. Without it, the system's CA list. |
| `cli` | The `meho` command line, signed in (`meho login`) to this install as an Admin. Without it, the `explain` lines are not covered. |
| `logins` | Each login: `kind` (`person`, `agent` or `service`), `role` (`Reader`, `Operator`, `Admin` or `Platform Admin`; an `agent` login only `Reader` or `Operator`), `token_env`. Optional: `refresh_token_env`, the variable that holds the login's refresh token. |
| `renew` | Needed when a login names `refresh_token_env`. `token_url`: the token address of the install's sign-in (`https://`, or `http://` for `localhost` and the loopback address). The runner uses it exactly as written, also with a `/` at its end. `client_id`: the client name that the tokens were made for. |
| `admin` | The login that reads the health answer, the audit rows and the requests, and rejects the requests at the end. An Admin or a Platform Admin. |
| `callers` | The login of each kind of caller: `person` (a person, for its `explain` lines), `personal_agent` (a person), `service_agent`. Optional: `personal_agent_with_rule` (a person) and `service_agent_with_rule`, the logins that an agent rule names; `service_agent_with_grant`, the service login (`kind: service`) that a standing grant covers; MEHO must also show `principal_kind: service` on a request of it. Without them, those cases are not covered. |
| `roles` | The login of each role, for the "who approves" cases. |
| `requesters` | Optional. An agent or service login for `any_agent` (MEHO knows the people behind it) and one for `unknown_requester` (nobody known behind it). Without it, those "who approves" cells are not covered. |
| `levels` | One operation of each risk level: `connector`, `op_id`, `target`, `params`, `may_run`. Only an operation with `may_run: true` gets a real call. Only an operation without `params` gets checked `explain` lines. |
| `rules` | One operation for each rule of the rule table that has a level. The runner only asks its level. A stand-in file from before the table `missing_attribute` must be updated: when `rules` still has one of the six entries of a fact that is not declared (for example `rules.deletes_not_declared`), the runner stops before any case, names each such entry, and says that `missing_attribute` replaces them. |
| `missing_attribute` | Optional. One operation for each row of the plan's table `missing_attribute`: `package_caution_marked`, `package_caution`, `package_safe`, `import_with_preview`, `import_no_preview`. The same fields as under `levels`. Without an operation, the lines of that row are not covered. |
| `high_risk` | Optional. One operation for each rule of the plan's table `high_risk`: `high_risk_target` (on a target with the mark "high risk") and `inside_meho` (an operation of MEHO itself). Each one changes rights, or writes or makes a credential, and is stored below `destructive`. Only a preview is sent. Without an operation, the line of that rule is not covered. |
| `imported_level` | Optional. One imported operation for each cell of the plan's table `imported_level`, keyed `<stored>:<facts>` (for example `safe:dangerous`): stored at `<stored>`, with confirmed facts that give `<facts>`. Use a target without the mark "high risk". An operation whose facts are above its stored level needs a preview that shows what else is affected, else it counts as `dangerous`. Only a preview is sent. Without an operation, the line of that cell is not covered. |

The runner checks the level of each operation of `levels` first. An
operation with another level on this install makes its cases "not
covered". A preview that fails makes its cases fail, except the lines
that the runner can never test.

An error in the stand-in file names the place only with the runner's
own words (`logins`, `callers`, `levels`, ...), never with a text from
the file. A position such as "logins (entry 3)" counts the entries of
that section from 1, in file order.

## Run it

The scripts need Python 3.12 or newer and PyYAML. From the root of the
repo:

```bash
python3 scripts/acceptance/policy_plan_cases.py --out cases.json
export PPE_ADMIN_TOKEN=...      # and every other variable the stand-in file names
export PPE_ADMIN_REFRESH=...    # only for a login with refresh_token_env
python3 scripts/acceptance/policy_plan_e2e.py \
  --cases cases.json --stand-in stand-in.yaml --out results.jsonl
```

Exit codes:

- `0`: no case failed, and no request of the run may still wait.
- `1`: a case failed, a cell differs from the test, a request of the
  run may still wait, no cell ran ("proven by test" does not count), or
  the run stopped early.
- `2`: wrong use, a variable is not set, the install is not a test
  install, or a login cannot work in the run's tenant.

## Read the result

The summary, for example. This is an example, not a real run: it stays
an example until the first real run on a test install gives the record.

```text
policy plan test, run policy-plan-e2e-1a2b3c4d, install https://meho.example.test
cells: 141; ran and equal: 64; ran and different: 2; proven by test: 33; not covered: 42 (of these, differs from the test: 0)
lines: pass 107, fail 2, differs from the test 0, proven by test 33, not covered 77
requests of this run rejected at the end: 34; may still wait: 0
[FAIL] default_policy:caution:service_agent (rest): expected wait, got run; audit row 3f0c...
```

- The four groups of cells sum to the number of cells. A cell ran when
  at least one of its lines ran. It is "ran and different" when one of
  those lines failed, else "ran and equal". A cell that did not run is
  "proven by test" when its line is, else it is "not covered". A cell
  that differs from the test is "not covered", and the number in
  brackets counts these cells.
- `[FAIL]` names the cell, the way in, what differs, and the audit row.
- `[DIFFERS]` names a cell whose answer in the plan is not the one its
  named test expects, with both answers.
- `[left]` names a request of the run that may still wait, or a call
  with no clear answer, with the requests its lookup found.

The result file (`--out`) has one JSON line per case and way in:

| Field | What it holds |
| --- | --- |
| `cell` | The case, for example `approve:Operator:dangerous:any_agent`. |
| `way` | `console`, `rest`, `mcp_call`, `mcp_preview`, `explain`, `approval_read` or `rest_preview`. |
| `expected` | What the plan says. |
| `got` | What the install answered. |
| `result` | `pass`, `fail`, `differs from the test`, `proven by test` or `not covered`. |
| `audit_id` | The audit row of the call, when the way in writes one. |
| `note` | Why it failed, why it is not covered, which tests prove it, or how it differs from them. |

Some cells are never covered by this runner: a request that can never
wait is "proven by test" (see above), and the console way (Task #7715)
is "not covered". A request with nobody
known behind it is covered only when the stand-in file names a login
for it under `requesters`. An agent-rule or standing-grant case is
covered only when the runner proves the rule or the grant.

The expected rule ids of the audit row are the ids that
`backend/src/meho_backplane/policy/model.py` writes, for example
`model:destructive_waits`. A cell whose answer has no known rule id is
still a case: only its rule check is not covered, and its note says so.
While parts of MEHO still decide by the older
rules, some lines fail. The result then shows which cells differ from the
plan.

## Tests

`scripts/tests/test_policy_plan_e2e.py` runs the generator on the real data
file, and the runner against a made-up install on 127.0.0.1
(`scripts/tests/policy_plan_e2e_fixture.py`). The tests of an install with
a CA of its own make a made-up CA with `openssl`. The class
`CallRecordTest` is made from a table: for each kind of case that makes
a call, it fails each step of the call in five ways (HTTP 401, 403, 503,
a timeout, an answer that is not JSON), and the call itself also with
`audit_commit_failed`, on REST and on MCP, alone and together with
another step. Each time it checks that the line is "fail", that it names
exactly the failed steps and their reasons, that the run ends with exit
code 1, and that a call counts as sent exactly when it went out. It also
checks the two tries after HTTP 401, for a call and for a preview with
its MCP session, that a call that went out (of a call line or of the
agent-rule check) is not sent again after a failed or refused read of
its audit row, which call a "who approves" case reads when one of two
has a failed step, and that a standing-grant line of a login that MEHO
shows as a person, with an answer that differs from the plan, has the
same result and note with and without its audit row. The class
`MissingAttributeTest` runs only the cases of an operation that leaves
out a fact: all pass on a build that equals the plan, and another level
in force, a waiting answer with no level in force, another registered
level, a preview with no `registered_level` or no `safety_level`, a
`safety_level` below `registered_level` or not the level in force of the
reason text, a wrong rule on the audit row, another rule in the reason
text alone, a waiting answer with no rule and another answer each fail
their lines. The CI job
`policy-plan-e2e`
in `.github/workflows/linux-server-test.yml` runs them:

```bash
python -m unittest discover -s scripts/tests -p 'test_policy_plan_e2e.py' -v
```
