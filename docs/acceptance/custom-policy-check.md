<!--
SPDX-License-Identifier: Apache-2.0
Copyright (c) 2026 evoila Group
-->

# The policy check on a test install

`scripts/acceptance/custom-policy-check.sh` checks the policy model of
release 0.50 on a real install. For each check it prints `[ok]`, `[FAIL]`
or `[skip]`, the caller, the path (web console, command line, MCP or REST)
and the audit row ids. Each check names the rule that MEHO wrote on the
audit row.

The policy model is in
[2026-11-29-policy-model.md](../decisions/2026-11-29-policy-model.md) and
[policy.md](../codebase/policy.md). The policy plan test
([policy-plan-e2e.md](policy-plan-e2e.md)) runs every cell of the plan's
tables over REST and MCP. This script adds what needs a person: the web
console, the approvals, and the changes of the policy file.

## Which installs it runs on

The script runs only on a test install: an install that MEHO started with
test mode on (`YOLO_MODE`,
[test-mode.md](../codebase/test-mode.md)). At its start it reads
`yolo_mode` of `GET /api/v1/health` with the login of `CPC_ADMIN_TOKEN`.
It stops with exit code 2, and runs no check, when:

- the field is not `on`: "refused: test mode is not on (yolo_mode: off)";
- its login cannot read the field (for example HTTP 403): "refused: the
  script could not read whether test mode is on".

## Before a run

Set up the test install once:

- Test mode is on, and its robot login exists (`YOLO_MODE_ROBOT_SUB`),
  with the Operator role or a higher one. Keep the robot login switched
  off in the login system. Check 17 asks you to switch it on, and to
  switch it off again.
- The install's policy file sets the outer limits that check 19 needs. A
  Platform Admin imports them:

  ```yaml
  limits:
    personal_agent: dangerous
    service_agent: dangerous
  ```

- The tenant's policy file has no `agents` rule and no `approvals` entry.
- The service login of `CPC_SERVICE_TOKEN` has the Operator role, and a
  read scope with every target of the run.
- The service login has a standing grant for `CPC_OP_GRANTED` and one for
  `CPC_OP_GRANTED_CREDENTIAL`. It has no other standing grant for an
  operation of the run.
- The setting `AUDIT_WRAPPER_ROWS_RETIRED` is off (the default). See
  "The setting `AUDIT_WRAPPER_ROWS_RETIRED`" below.
- The targets of `CPC_OP_DESTRUCTIVE` and `CPC_OP_DESTRUCTIVE_RUN` are
  disposable systems, and each of the two calls has an object of its own.
- The `meho` command line is signed in (`meho login`) to the same install,
  as the Operator of `CPC_PERSON_TOKEN`.

The operations of a run. Each setting is `<connector_id> <op_id> [<target>]`:

| Setting | The operation |
|---|---|
| `CPC_OP_SAFE` | A `safe` read. It runs. |
| `CPC_OP_CAUTION` | A `caution` operation that is harmless when it runs. |
| `CPC_OP_DANGEROUS` | A `dangerous` operation that is harmless when it runs. |
| `CPC_OP_DESTRUCTIVE` | A `destructive` operation with a preview, on a disposable system (checks 6, 12, 13 and 19). Each call of it must only wait: it never runs. |
| `CPC_OP_DESTRUCTIVE_RUN` | A `destructive` operation with a preview, on a disposable object of its own (check 14). An Admin's approval runs it once. It can be the operation of `CPC_OP_DESTRUCTIVE` with another target or other params (`CPC_PARAMS_DESTRUCTIVE_RUN`), never the same call. |
| `CPC_OP_WRITE` | An operation whose level in the code is `caution`, with no override, that no other setting names (checks 8 and 9). Check 9 raises its level until the take-back at the end. |
| `CPC_OP_GRANTED` | A `dangerous` operation that the service login has a standing grant for (check 13). |
| `CPC_OP_GRANTED_CREDENTIAL` | An operation that reads a credential, that the service login has a standing grant for (check 13). |
| `CPC_OP_IMPORTED` | An imported operation that nobody confirmed (check 15). |
| `CPC_OP_MULTI_STEP` | A multi-step operation whose own level is below `dangerous` and whose highest step is `dangerous`, harmless when it runs (check 16). It runs that step on each call. |

`CPC_SENSOR_ID` names a sensor whose check the runner runs (check 11).

Take `CPC_OP_CAUTION` and `CPC_OP_DANGEROUS` from operations that declare
every fact. For an operation that leaves out a fact, no agent rule counts
([policy.md](../codebase/policy.md), "An open row"), so check 19 would
fail.

The logins of a run:

| Login | Used as |
|---|---|
| A tenant Admin (`CPC_ADMIN_TOKEN`, and the web console) | Reads audit rows, requests, overrides and the policy file. A personal agent with the Admin role. Approves in the web console. |
| An Operator (`CPC_PERSON_TOKEN`, the `meho` command line, and the web console) | A personal agent with the Operator role, and a person in the web console. |
| A service login (`CPC_SERVICE_TOKEN`) | A service agent. |
| The robot login of test mode (web console only) | Approves one request in check 17. |

## Rules

- Every step goes to the one install it checked at its start: REST and MCP
  calls go to `--backplane` (or `MEHO_BACKPLANE`), and every `meho` call
  gets `--backplane` with the same address.
- It uses only MEHO's own paths: the web console (a person does the step),
  the `meho` command line, MCP, and REST with a login's token.
- It holds no token, password, host name or address. It reads them from
  the environment (`bash scripts/acceptance/custom-policy-check.sh --help`
  lists every setting). A token reaches `curl` on a file descriptor, and a
  call's parameters reach `curl`, `jq` and `meho` in a private file or on
  their input, never on a command line.
- It never approves or decides a request. Its one approve call is the
  service login's attempt in check 6, which MEHO must refuse. Every
  approval is a person's click in the web console.
- MEHO gives back a request that already waits
  (`extras.approval_request_reused: true`) only for a call with the same
  work reference while `APPROVAL_SAME_CALL_REUSE` is on, and for a retry
  with the same `idempotency_key`. The script sends no idempotency_key, on
  REST, MCP or the meho command line. Each request of a run is sent with a
  work reference of its own. A request given back that is on this run's
  list is this run's: the check goes on as usual. Any other request given
  back waited before the run. Then the check fails, nobody is asked to
  approve it, and the script never withdraws it.

## When it stops before any check

It stops with exit code 2, and sends no call, when:

- tracing (`bash -x`) is on, because the trace would show the tokens;
- a setting is missing, or a `CPC_PARAMS_*` value is not a JSON object;
- the install that the `meho` command line stored at its last `meho login`
  is not the install of `--backplane`;
- `CPC_OP_DESTRUCTIVE_RUN` is the same call as `CPC_OP_DESTRUCTIVE`: the
  same connector, operation, target and params. Check 14 runs
  `CPC_OP_DESTRUCTIVE_RUN`, so it needs a disposable object of its own;
- `CPC_OP_WRITE` and another `CPC_OP_*` setting name the same operation
  (the target does not count). Check 9 raises the level of `CPC_OP_WRITE`
  until the take-back at the end, so no other check may use that
  operation.

Then it reads the install. It stops with exit code 2 when:

- `/ready` does not answer HTTP 200 with `"status": "ready"`. A 503 answer
  (`not_ready` or `draining`) stops it too;
- test mode is not on, or cannot be read (see above);
- MEHO wrote no audit row for the script's own GET requests (see the next
  part).

It prints the install's address and version (`GET /version`).

## The setting `AUDIT_WRAPPER_ROWS_RETIRED`

The script needs this setting off. Some checks prove a refusal by the audit
row of the refused request: the refused edit of check 8 (HTTP 400) and the
refused standing grant of check 13 (HTTP 422). With the setting on, MEHO
writes no audit row for such a request, so the check fails although the
refusal is right.

No answer of MEHO shows this setting itself. So the script looks at its
own requests. At the start it sends one GET for each token and reads the
audit rows of these GETs. With the setting on, MEHO writes no row for a
GET. When the audit rows can be read and none of these GETs has a row, the
script stops with exit code 2:
"refused: MEHO wrote no audit row for the script's own GET requests. MEHO
writes none while the setting AUDIT_WRAPPER_ROWS_RETIRED is on."

The fail line of check 8 and of check 13 also names the setting when the
audit row of the refused request is missing.

## What one run does to the install

- These operations run: `CPC_OP_SAFE` (three times), `CPC_OP_CAUTION`
  (three times), `CPC_OP_DANGEROUS` (four times), `CPC_OP_GRANTED`,
  `CPC_OP_GRANTED_CREDENTIAL` and `CPC_OP_MULTI_STEP` (once each), and
  `CPC_OP_DESTRUCTIVE_RUN` (once, after an Admin's approval in check 14).
  `CPC_OP_DESTRUCTIVE` never runs: each call of it must only wait, and
  the script withdraws its requests at the end. Choose operations that
  are harmless when they run, and disposable systems as the targets of
  `CPC_OP_DESTRUCTIVE` and `CPC_OP_DESTRUCTIVE_RUN`.
- The first person step names both destructive calls and asks you to make
  sure that both targets are disposable systems. With no terminal, or a
  "no", the script sends no call of these two operations.
- Check 9 raises `CPC_OP_WRITE` to `dangerous`. Checks 18 and 19 change
  the tenant's policy file. The take-back at the end asks you to set both
  back, and reads back that it is done. A run that stops early asks
  nothing, and reads back each of these changes (see the point "When the
  run stops early" of this list).
- Check 11 starts a run of the sensor `CPC_SENSOR_ID`.
- Check 13 asks MEHO for a standing grant that MEHO must refuse: HTTP 422
  whose text says that delete-shaped operations are never grantable, or
  that a destructive call always waits for a person. Only this refusal
  shows that MEHO made no grant. When MEHO makes the grant, the script
  revokes it at once (`DELETE /api/v1/service-principals/grants/{id}`),
  and sends the destructive call of check 13 only when the grant is gone.
  A revoke that fails prints a `[left]` line. Any other answer to the
  grant request (no answer, a gateway error such as HTTP 504, or a 422 for
  another reason) prints a `[left]` line too, because nobody knows whether
  MEHO made the grant. After such a line the script sends no destructive
  call of check 13 and no later destructive call, because a standing grant
  may cover it.
  Each such step prints
  `[skip] ... not run: the standing grant of check 13 is not revoked`.
- At the start it reads the login of each token (one GET with its own
  request id, then the audit row of that GET), the overrides
  (`GET /api/v1/connectors/operation-overrides`) and the tenant's policy
  file (`GET /api/v1/policy/export?scope=tenant`).
- Each run makes a new work reference (`custom-policy-check-<random>`),
  and prints it at the start. Each call sends a work reference of its own:
  the run's reference and the step, for example
  `custom-policy-check-<random>-c12-service-dangerous` (the `Meho-Work-Ref`
  header on REST and MCP, and `--work-ref` for `meho`). Each request of a
  run has its own work reference. An approve of all the requests of one
  work reference covers one request of the run at most. A read the script
  repeats may send the same reference again; it makes no request.
- Many calls wait for approval. The script keeps a list of each request it
  made and the login that made it. A request that the Operator made in the
  web console for a check (checks 12 and 15) goes on the list too. The
  person step names a work reference, and the Operator types it in the
  field "Work ref" of each call of the step. The script finds the request
  among the waiting requests by the Operator's login and that work
  reference. A waiting request of the Operator with another work
  reference, or with none, is never taken. At the end, and when it stops
  early (an error, Ctrl-C or a stop signal), it withdraws each request of
  the list that still waits, with the login that made it
  (`POST /api/v1/approvals/{id}/withdraw`). Then it reads the waiting
  requests (`GET /api/v1/approvals`) and withdraws each one whose work
  reference starts with this run's reference, so a request of a call that
  a stop cut off is taken back too. Any other waiting request of one of
  its logins is never withdrawn: it was made in another session, and the
  script prints one `[note]` line for it. An import of the tenant's policy
  file (checks 18 and 19) carries the work reference that its person step
  names, so an import of this run that still waits is withdrawn in the
  same way.
- Each waiting request whose work reference starts with this run's
  reference and whose sender is none of the logins it knows prints
  `[left] request <id> (work reference of this run): not withdrawn, its sender is not known`.
- A stop signal during the clean-up prints one
  `[left] request <id> (sent with <login>): not withdrawn, the run was stopped`
  line for each request of the list that was not handled yet.
- The script reads the waiting requests only from an answer HTTP 200 whose
  body is a list. Any other answer prints
  `[left] the waiting requests of this run: could not read the queue (...)`,
  and the run ends with exit code 3, or 1 when a check also failed.
- A request stays on the list until its state is read. When the state
  cannot be read, or the withdraw does not answer 200, the script prints
  `[left] request <id> (sent with <login>): ...`.
- The take-back asks only for what the person steps of this run changed,
  each by name: the raise of check 9, and the changes of the tenant's
  policy file (checks 18 and 19). With no such step done there is no
  question. Then the script reads back each one:
  - the overrides of `CPC_OP_WRITE`, by scope, against the overrides at
    the start. Each difference prints a `[left]` line;
  - the tenant's policy file, as MEHO exports it, against the file at the
    start. A file that is not the same prints
    `[left] ...: the tenant's policy file is not as before the run`.
- When the run stops early (an error, Ctrl-C or a stop signal), it asks
  nothing. It reads back each change of a person step that was done or
  under way, and prints one `[left]` line for each one that is not as
  before the run, with what a person must do. A standing grant that MEHO
  made and the run did not revoke prints a `[left]` line too. So does a
  grant request of check 13 whose answer the run did not read. A change
  counts as under way from the moment a person can make it: the raise of
  check 9 from the moment its request waits, and the policy file from the
  moment the person step of check 18 or 19 asks for the change. A stop
  during the clean-up reads back in the same way. A second stop during
  this read-back prints
  `[left] ...: not read back, the run was stopped; to take it back: ...`
  for each change that was not read back yet.
- When the overrides cannot be read at the start, check 9 does not run.
  When the tenant's policy file cannot be read at the start, checks 18 and
  19 do not run. Each prints a `[skip]` line with that reason, and nobody
  is asked to change anything.
- Check 9 does not run when `CPC_OP_WRITE` has an override from before the
  run: it prints `[skip] ... not run: an override from before the run`.
- A robot login that was switched on and not switched off again prints
  `[left] the robot login of test mode: still switched on; switch it off`.
  It counts as switched on from the moment check 17 asks you to switch it
  on, so a run that stops there names it too.

## Person steps and `[skip]` lines

A step that needs a person prints what to do and asks "Is it done?". A
step where a person approves a request names the one request id. Decide
only that request. With no terminal, or when the person answers no:

- it prints `[skip] check N (...): needs a person`;
- every later step that needs that person step prints
  `[skip] check N (...): not run: waits for the person step N`;
- it never runs a step that a person step guards.

These lines are always `[skip]`, also in a run where every check passes:

- `check 1 (an Admin lowers a risk level, web console): not run: not in
  release 0.50`. In release 0.50 an edit can only raise a risk level.
  Check 8 tests that a lower level is refused.
- `check 5 (a custom role approves, web console): not run: not in release
  0.50`. Release 0.50 has the four default roles only.
- Check 11 prints `[skip]` for the event intake, the findings investigator
  and the runner executor, because the script cannot start their work on a
  test install.

A `[skip]` line never counts as passed. So today a run where every check
passes ends with exit code 3.

## How to run it

1. Set the settings (`--help` lists them), and sign in with `meho login`
   to the same install as the Operator of `CPC_PERSON_TOKEN`.
2. Run:

   ```bash
   bash scripts/acceptance/custom-policy-check.sh
   ```

3. When the script prints `[person]`, do that step and answer `y`.

Checks 18 and 19 ask an Admin to change the tenant's policy file. Export
the file (`meho policy export`), add the text below, import it with the
work reference that the person step names
(`meho policy import --work-ref <reference> <file>`), and approve the
import in the web console.
MEHO asks the Admin who approves their own import to sign in again.

Check 18 adds one entry:

```yaml
approvals:
  levels:
    dangerous: Admin
```

Check 19 adds two rules, first with `up_to: caution`:

```yaml
agents:
  - name: cpc-personal
    caller: personal_agent
    roles: [Operator, Admin]
    up_to: caution
  - name: cpc-service
    caller: service_agent
    roles: [Operator, Admin]
    up_to: caution
```

Its second step changes `up_to` of both rules to `dangerous`.

Exit codes:

- 0: every check passed.
- 1: at least one check failed.
- 2: wrong use, a missing setting, or an install the script may not use.
- 3: not complete. No check failed, but a step did not run (`[skip]`), or
  something the run made could not be taken back (`[left]`).

When a check failed and something was not taken back, the run ends with
exit code 1, and the `[left]` lines are printed.

## The checks

The script runs the checks in this order. Checks 18 and 19 change the
tenant's policy file, so they run last.

| Check | What must be true |
|---|---|
| 1 | Always `[skip]`: lowering a level is not in release 0.50. |
| 5 | Always `[skip]`: custom roles are not in release 0.50. |
| 6 | The fixed rules. A `destructive` call without a preview is refused (`denied`, `preview_binding_required`) and makes no request. A service login's approve attempt is refused with HTTP 403 (`human_principal_required`), the audit row of the attempt names the rule `floor:agent_never_approves` and the caller kind `service_agent`, and the request still waits. |
| 8 | A level is never set below the level in the code. An Admin's REST edit of `CPC_OP_WRITE` to `safe` is refused with HTTP 400 (`risk_level_below_classification`), and the level stays at least `caution`. A policy file that sets it to `safe` is refused in the preview (`ok: false`). |
| 9 | An Admin's own change of the policy needs a fresh sign-in. The Admin's REST raise of `CPC_OP_WRITE` waits (HTTP 202). The same Admin approves it in the web console, MEHO asks them to sign in again first, and the audit row of the approval names a rule of the source `approve:` and a sign-in at most `PER_ACTION_SIGN_IN_MAX_AGE_SECONDS` old. |
| 11 | The check runner writes the caller kind `system`: the audit row of a sensor run, with the rule `model:safe_runs`. |
| 12 | The default policy. `safe` runs for every caller (`model:safe_runs`). `caution` runs for a person in the web console (`model:person_runs_caution`) and waits for a personal agent and a service agent (`model:waits_for_person`). `dangerous` waits for every caller (`model:waits_for_person`). `destructive` waits for every caller (`model:destructive_waits`). |
| 13 | A standing grant covers a `dangerous` call, also one that reads a credential: both run (`model:standing_grant_runs`). It never covers `destructive`: MEHO refuses to make such a grant (HTTP 422), and the call waits (`model:destructive_waits`). |
| 14 | Who approves. An Operator approves their own `dangerous` request and an agent's (`approve:operator_up_to_dangerous`). The Operator may not approve a `destructive` request (same rule); an Admin approves it (`approve:admin_all`). This request is the call of `CPC_OP_DESTRUCTIVE_RUN`, which runs after the approval: the run must end with `result_state` `executed`. |
| 15 | An imported operation that nobody confirmed, with no preview, waits for a person, a personal agent and a service agent (`model:always_waits`). |
| 16 | A multi-step operation has the level of its highest step: the preview's reason names the level in force `dangerous` and the step (`highest_step`), and the call waits (`model:waits_for_person`). The approval card names that step as `[connector, operation]`. One approval by an Operator (`approve:operator_up_to_dangerous`) covers the steps on the card: the run ends with every step done, and no step asks for an approval of its own. |
| 17 | Test mode. The robot login approves an agent's request in the web console. The audit row of the approval names the rule `test_mode:robot_approval`, and its proof has the mark `test_mode_robot`. |
| 18 | A stricter entry of the policy file (`approvals.levels.dangerous: Admin`): the Operator may no longer approve a `dangerous` request (`approve:stricter_level`); an Admin may. |
| 19 | An admin's rule in the policy file lets agents run `caution` (`model:agent_cell_runs`); `dangerous` still waits (`model:waits_for_person`). With `up_to: dangerous`, an Admin's personal agent runs `dangerous` (`model:agent_cell_runs`), and an Operator's waits at the limit of the role (`model:above_limit_waits`). Nothing lets an agent run `destructive` (`model:destructive_waits`). |

What makes a check pass:

- A call passes on its answer (runs, waits or refused), its audit row, the
  expected rule id on that row, and the caller kind on that row (`person`,
  `personal_agent`, `service_agent` or `system`). A rule marked `(shadow)`
  did not decide the call, and an empty rule never matches. The expected
  rule ids sit next to each check in the script. The code of the policy
  model and the rule tables of [policy.md](../codebase/policy.md),
  [policy-evaluator.md](../codebase/policy-evaluator.md) and
  [test-mode.md](../codebase/test-mode.md) name each one; the script's
  test checks both.
- A call that a person makes in the web console (checks 12 and 15) passes
  on its audit row: the newest row of that operation by the Operator of
  `CPC_PERSON_TOKEN` with the caller kind `person` and the work reference
  that the person step names, since the step started. A row of a call
  with the Operator's token has the caller kind `personal_agent`, so it
  does not count. A row with another work reference, or with none, does
  not count either: it can be a call of another session.
- Each `destructive` call first asks for a preview with the same login,
  target and parameters, and sends its hash. When the preview fails or
  gives no hash, the step prints `[FAIL]` and sends no call.
- An approval passes on the state of the request (`approved`) and the
  audit row of the decision (`approval.decision` with the request id): who
  approved, the approve rule, and the caller kind. For "their own request"
  the approver must be the sender; for the other approvals another person.
  The decision row must have the caller kind `person`: the approval was a
  click in the web console. An approval with a token has the caller kind
  `personal_agent` and does not count. This holds for checks 9, 14, 16
  and 17.
- A refused approval (checks 14 and 18) has three parts. The request says
  to the Operator's token that the Operator may not approve it
  (`may_approve: false`), and to the Admin's token that the Admin may. A
  read that fails is never read as "no". Then the Operator opens the
  request on the Approvals page. When the Approve button is off, a correct
  install writes no click row: the person says whether the button was off
  and whether the page named the rule, and the request must still wait.
  When the button is active, the person clicks it: the audit row of the
  click (`POST /ui/approvals/{id}/approve`) must name the rule of the
  refusal, and the request must still wait.
- Check 9 reads the time of the sign-in from the audit row of the approval
  (`approval_auth.auth_time`) and compares it with the time of the
  decision. The limit is 300 seconds; set `CPC_FRESH_SIGN_IN_SECONDS` when
  the install has another `PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`. The person
  also says whether MEHO asked them to sign in again. So use a web console
  sign-in that is older than the limit when the step starts.
- Check 13 needs a credential read that a standing grant can cover: an
  operation with every fact declared, without a mark that makes every call
  wait. For an operation with such a mark MEHO answers
  `model:always_waits`, and the check fails.
- Check 15 needs an imported operation that is stored below `destructive`,
  has no preview, and has facts that nobody confirmed, on a target without
  the mark "high risk". No answer of MEHO shows whether the facts of an
  imported operation are confirmed, so the script cannot check this
  itself.
- Check 16 reads the level in force and the highest step from the
  `policy_reason` of the preview, and the level and the steps of the card
  from the request (`proposed_effect.safety_level` and
  `proposed_effect.card_steps`). MEHO names a highest step only when a
  step raises the level of the operation, so `CPC_OP_MULTI_STEP` needs its
  own level below `dangerous`. When steps raise the level more than once,
  the reason names each one, and the last one gives the level in force.
  The card must name that step as `[connector, operation]` with the
  connector of `CPC_OP_MULTI_STEP`: MEHO puts each step on the card under
  the connector of the call. After the approval the script reads the
  request until its `result_state` is `executed`. It needs no audit row of
  the step: MEHO writes one only for a step that runs as an operation call
  of its own. Then the script reads the waiting requests: a step of a run
  keeps the work reference of its call, so a waiting request of the
  service login with the work reference of the call of check 16 is a step
  that asked for an approval of its own. The script puts it on its list
  and withdraws it at the end.
- Check 17 passes only on the rule and the mark that MEHO writes for the
  robot login while test mode is on. With test mode off, the robot login
  approves as every other login does: on its normal session, with no test
  mode rule and no mark. Such an audit row fails the check. The script
  itself does not run with test mode off.
- Check 11 reads the sensor from the list `GET /api/v1/sensors` (MEHO has
  no GET of one sensor), page by page with `offset`, and fails at once
  when it is not there. It passes only on the audit row of a run after its
  run call (at or after the `next_fire_at` of the run answer, compared in
  full, with the fractions of a second): the sensor's operation, target
  and login. It counts only with a fresh result of the named sensor: one
  that `GET /api/v1/sensors/{id}/results` shows evaluated at or after
  `next_fire_at`. An install that keeps no result history
  (`CHECKS_EVIDENCE_RETENTION_DAYS=0`) answers that route with no row.
  For such an install, set `CPC_NO_RESULT_HISTORY=1`. Only then does an
  empty list lead the script to read the sensor list again, and the
  sensor's `last_evaluated_at` counts when it is at or after
  `next_fire_at`. Any other value than `1` stops the script with exit code
  2 before any call.

## The start of a run

The script reads the install as it is; it does not upgrade it. Which
install was checked by a run is in the pull request of the script, or on
the issue that asked for the run.

## The tests of the script

- `scripts/tests/test_custom_policy_check.py` runs the script with
  `--dry-run <folder>`: every answer comes from a recorded file
  (`<step>.json`, `{"code": ..., "body": ...}`). It checks the pass, fail
  and skip lines and their audit row ids, the order of the checks, the
  stop rules, and broken answers for each check. Its `RuleIdTest` reads
  each rule id that the script expects, and fails when the code or the
  docs do not name it.
- `scripts/tests/test_custom_policy_check_live.py` runs the script without
  `--dry-run`, with a stand-in `curl` and `meho` on `PATH` that write down
  their own command lines. It checks that every call goes to the checked
  install, that no token or parameter value is on a command line, the
  preview hash of each destructive call, the clean-up, a call without a
  target, a run with no terminal (no destructive call is sent, and no
  take-back question), a stopped run (a request found in the queue is
  withdrawn), a work reference of its own on every call, a stop during
  the clean-up, a stop that reads back what the run changed, the
  destructive call of check 14 on an object of its own, and an operation
  id with reserved characters in the address of the edit.

Run both with `jq` on the `PATH`:

```bash
python3 -m unittest discover -s scripts/tests -p 'test_custom_policy_check*.py'
```

CI runs both, and `shellcheck` on the script, in the workflow
`linux-server-test.yml`, on each pull request that changes the script, its
two test files, its fixture or this page.
