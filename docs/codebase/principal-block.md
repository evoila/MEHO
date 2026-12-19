# The admin block list

## Overview

An admin can block a person or an agent in MEHO. MEHO then refuses every
request of that login within 5 seconds, on every MEHO process.

MEHO checks sign-in tokens itself, with no question to the login server
for each request. A person who is disabled in the login server keeps
working until the token ends. The block list closes that time.

What a block text names:

- A text that starts with `agent:` names an agent. It is the name MEHO
  shows in the agent list (`keycloak_client_id`, for example
  `agent:nightly-report`), and the console form offers these names to
  pick. The block stops every token of that agent: the token in use, every
  new one, and one of a client made again with the same name.
  MEHO compares the token's client id with the block text, exactly. It
  does this only for a login that is not a person: a person's token is
  never refused by an agent name. On a hosted run that a person started,
  the agent acts for the person, and the block of the agent stops that
  run too (see "Control flow" below).
- Such a text must be exactly the name of an agent in the admin's reach:
  the own tenant for a tenant admin, every tenant for a platform admin. A
  revoked agent counts. MEHO does not trim the text or change its letter
  case. Any other text that starts with `agent:` gets 422, and no block is
  stored. The answer has the shape of a body that is not valid: `detail`
  is a list with one error of type `unknown_login`, `loc`
  `["body", "sub"]`, and the `msg` "MEHO knows no agent with the login
  name <text>."
- Every other text is a login id (the token's `sub`). MEHO stores it with
  no check. It stops only the login with that id, and MEHO never compares
  it with a client id.

How fast a block holds:

- In the MEHO process that stored the block, the next request is refused,
  unless a read of the list runs at the same time.
- Every other MEHO process keeps its copy of the list for 5 seconds
  (`BLOCK_CACHE_SECONDS`). So there the next request can pass for up to 5
  seconds, plus the time of one read. The same holds for an unblock.
  The block answer says it in one sentence (`message`): "The block is
  stored. MEHO refuses this agent within a few seconds on every MEHO
  process." For a login id it says "this login".
- Test on PostgreSQL with two real processes:
  `tests/integration/test_principal_block_two_processes_pg.py`.

What a block does to run approvals:

- The block revokes every live run approval that the blocked person
  approved, in the block's scope, in the transaction that writes the
  block. Each revoke gets one `run_approval.revoke` audit row. The REST
  answer says how many ended (`run_approvals_ended`).
- A run approval whose approver is blocked covers no call, also when the
  block did not revoke it. See
  [run-approvals.md](run-approvals.md#a-block-of-the-person-who-approved).

What a block does to approved requests:

- The block ends every approved request of the login that has not run, in
  the block's scope: the admin's tenant, or every tenant for a platform
  admin's block. This includes a request that waits for the one who asked
  (for example `secret.handoff.export`). A block of an agent name matches
  the request's own record of who asked (`asker_agent_name`).
- One transaction reads these requests with a row lock and takes all their
  claims before it commits (`_approved_not_run`). A run that wants one of
  them waits for that transaction and then finds the claim taken, also
  when an unblock comes in between.
- For a block by agent name, the name is in the request's own record, not
  in a column. So that transaction locks every approved request with a
  free claim in the block's scope (the tenant, or every tenant for a
  platform admin's block), then keeps the ones whose record names the
  agent. A run of another login's approved request waits for it too. The
  lock is short: an approved request keeps a free claim only until its run
  starts or the one who asked fetches it, so there are few such rows, and
  the transaction only reads them and takes the claims of the matching
  ones; the audit rows and stored results are written after it commits.
- Each request is ended because of this block, and the block is not asked
  again: the stored run input is deleted, one audit row
  is written in the tenant of the request, with the admin who blocked as
  the one who acted, and `principal_blocked` is the stored run result
  (`end_approved_requests_of_blocked_login` in `operations/approval_queue.py`).
  An unblock that comes while the block ends its requests does not stop
  that.
- A request whose claim is taken (it runs, or it ran) is left alone. A
  pending request is not touched: its approve is refused while the block
  holds.
- The approve, the step right after every approve's commit, and every run
  of an approved request right before it takes the claim read the block
  list from the database, not from the copy of their MEHO process
  (`fresh=True`): `approve_request`, the run of the approve and the fetch
  of the one who asked (`resume_dispatch_after_approval`, also at a stop
  signal), the console's start (`start_approved_run`), the agent's own
  wait (`agent/approval_wait.py`) and the mint of a remote write
  (`gateway_commands.py`). So a block written by another process is seen
  at once. An approve that read the list just before the block was written
  and commits after the block ended the other requests is ended at its
  next step, with the same refusal, also when it waits for the one who
  asked. Every other check keeps the copy of up to 5 seconds.
- The claim of every run of an approved request checks the block in the
  same database statement (`claim_resume` and the mint's
  `consume_remote_write_approval`, with `asker_not_blocked`): the claim is
  won only while no block holds the login that asked, by its id or, for
  an agent, by the agent name from the request's own record. So no moment
  is left between "not blocked" and "claimed". A claim lost that way ends
  the request with the same refusal
  (`refusal_if_claim_lost_to_a_block`); a mint lost that way mints
  nothing and answers `ASKER_BLOCKED`, in its answer and its audit row.
  The agent's own wait answers at both of its stop exits as the run after
  an approve does (`stop_signal_result`). When the claim is
  taken already (for example by the block's end step), the wait gives the
  stored result of the request, as for every lost claim. When the wait
  cannot read the request at its first stop exit, it answers
  `meho_shutting_down` with the claim free and logs
  `approval_wait_stop_read_failed` with the error type only.
- When one request cannot be ended (also when its audit row or its stored
  result cannot be written), the block holds and answers as usual. MEHO
  logs `principal_block_request_not_ended` with the request id, the error
  type and its fixed code, one line for each failed write, and ends the
  other requests. The stored result is written also when the audit row
  cannot be. When MEHO cannot
  read the login's approved requests, it logs
  `principal_block_requests_not_ended` with the error type and its fixed
  code; the block holds. No log line of the block's end holds the text of
  the error or a traceback.
- Tests: `tests/test_principal_block_ends_approved_requests.py`; on
  PostgreSQL, `tests/integration/test_run_claim_checks_the_block_pg.py`
  (the claim statement, and a run's claim that waits for the row lock of
  the end step).

Who may block:

- A platform admin blocks a person in every tenant (scope `*`).
- A tenant admin blocks a person in their own tenant. The block never
  reaches another tenant.
- Nobody blocks their own login (422 `cannot_block_self`).
- Only a person can block, unblock or list. An agent, service or runner
  login gets 403. There is no MCP tool.
- Block, list and unblock need `tenant_admin`. A platform admin counts
  as one in every tenant, whatever their role group there is
  (`Operator.effective_tenant_role`), over REST, with the command line
  and on the Blocked people page of the web console.

Who removes a block:

- A tenant admin removes the blocks of their own tenant.
- A platform admin removes every block of another person's login, over
  REST, with `meho principal unblock` and on the Blocked people page of
  the web console, whatever their role group in the current tenant is.
- A platform admin who is blocked in the current tenant removes only
  their own block.
- Only a platform admin removes a block that a platform admin made (scope
  `*`). The person under it gets 403 on unblock.
- A tenant admin who is blocked in their tenant gets 403 on unblock.

A platform admin's way back:

- A platform admin whom a tenant admin blocked removes that block on their
  own login, in the tenant of the block:
  `meho principal unblock <sub> --reason "<why>"`.
- This call needs a reason of 1 to 500 characters, with at least one
  character that is not a blank (`reason_is_valid` in
  `auth/principal_block.py`), and a fresh approval
  sign-in (`check_fresh_approval_sign_in` in
  `auth/approval_sign_in.py`): a person's token of the approval client,
  from a sign-in that asked for the credentials and is at most
  `PER_ACTION_SIGN_IN_MAX_AGE_SECONDS` old (default 5 minutes), the limit
  of the dangerous settings. No sign-in level is asked. Without a valid
  reason MEHO answers 422 `unblock_reason_required`; without a fresh
  sign-in, 401 `fresh_sign_in_required`. The block stays in both cases.
- The audit row `principal.unblock` holds the reason and the sign-in
  (`sign_in`).
- The sign-in of an own unblock must not have approved anything. A
  sign-in that already approved
  a request (an `approval.decision` row with the same `sign_in_key`) or
  the operation list of a run (the audit row of a `run_approval.approve`
  request that MEHO answered with 2xx, with the same `sign_in_key`) cannot
  remove the own block: 401 `fresh_sign_in_already_used`, and the block
  stays. A refused approve uses up no sign-in. The unblock reads the person's earlier
  audit rows through `earlier_sign_in_uses` in `auth/sign_in_use.py`, under
  the advisory lock of the sign-in. Both approves take the same lock and
  commit their audit row together with the approve. An approve asks nothing about its
  sign-in, so a sign-in that removed the own block still approves. When the lock or the audit rows cannot
  be read, the own-login unblock answers 503
  `principal_block_check_unavailable`, and the block stays. Removing the
  block of another person uses no sign-in.
- The way back uses the approval sign-in client of the login server
  (`meho-cli-approve` in MEHO's own setup). An install without that client
  has no way back; another platform admin or a tenant admin of that tenant
  removes the block then.
- On their own login, MEHO removes only the block of the current tenant.
  It reads the table for this, not the list it keeps for 5 seconds.
- A platform admin who is blocked in the current tenant removes only their
  own block there. Every other route of that tenant refuses them until the
  block is gone.
- The platform admin flag comes from the person's own token (the claim or
  the realm role).
- When the block list or the table cannot be read, the unblock answers 503
  `principal_block_check_unavailable`, like every other route.
- The console never removes a block on the admin's own login. A platform
  admin removes a block on their own login with
  `meho principal unblock <sub> --reason <text>`, run in the tenant of that
  block, with a fresh sign-in. It removes only the block of that tenant. A
  block in every tenant stays until another platform admin removes it. A
  tenant admin cannot remove a block on their own login. Another tenant
  admin of that tenant removes a block of that tenant, and a platform
  admin removes every block of another login, on the Blocked people page
  or with `meho principal unblock`, whatever their role group in the
  current tenant is. Only a platform admin removes a block in every tenant.

To stop a platform admin: another platform admin blocks the person in
every tenant. In the login server, take the platform admin role away and
end the person's sessions and long logins.

A blocked login reads: "This login is blocked in MEHO. Ask an admin."
The text names no admin and no reason.

## Key types

- Table `principal_block` (`PrincipalBlock`, migration `0186`): one row
  for each `(sub, scope)`. `scope` is `*` or the tenant id. It holds the
  reason, the admin's `sub` and the time.
- `meho_backplane/auth/principal_block.py`: the reader with its cache,
  and `block_principal`, `unblock_principal`, `list_blocked`,
  `block_set_digest`.
- `meho_backplane/auth/principal_block_agents.py`: what a block text
  names. `agent_name_of_token` gives the agent name of a token,
  `acting_agent_name` the agent name every check of a caller compares (of
  the token, else of the hosted agent that acts for the person), and
  `raise_if_unknown_agent` checks a block text that starts with `agent:`.
- `meho_backplane/api/v1/principal_blocks.py`: the REST routes.
- `meho_backplane/operations/_principal_block_gate.py`: the check for
  operation calls.
- `meho_backplane/auth/principal_block_run.py`: what one running operation
  sent, and the step the block list refused in it.
- `meho_backplane/agent/principal_block_gate.py`: the check for hosted
  agent runs (`PrincipalBlockGate`).
- `meho_backplane/ui/routes/principal_blocks.py`: the console page
  `/ui/blocked-people`.
- CLI: `cli/internal/cmd/principal/`.

## Control flow

The reader keeps the whole list in memory for 5 seconds per process
(`BLOCK_CACHE_SECONDS`). A block or unblock clears the cache of the
process that made it. Every other process sees the change when its cache
is 5 seconds old. A process that cannot read the table refuses the
request (503 `principal_block_check_unavailable`); it never answers "not
blocked" for an unknown state.

When a read or a write of the block table fails, MEHO writes one warning.
The warning holds the step, the error type and the error code.
The warning holds the step (`operation`), the type of the error (`error_type`) and a fixed
code (`error_code`), and no traceback and no text of the error.
`error_code` is the SQLSTATE of the driver error when there is one (for
example `57014`), else the `errno` name of an operating system error (for
example `ECONNREFUSED`), else `none`. It is never a message.

| Warning | `operation` | Answer |
|---|---|---|
| `principal_block_list_read_failed` | `list_blocked` (the list an admin sees) | 503 `principal_block_check_unavailable` on the REST list; on the console page and the confirm page of an unblock, the console's error page for a page that the browser opens, else the same 503 |
| `principal_block_read_failed` | `read_list` (the cached list), `read_blocks` (the rows of one login), `read_agents` (the agents that the block form offers) | on a REST route, 503 `principal_block_check_unavailable`; on a console request, the console's error page for a page that the browser opens, else the same 503; on an operation call, `status: "error"`. The text and the table below list the answers of the checks |
| `principal_unblock_sign_in_check_failed` | `sign_in_check` | 503 `principal_block_check_unavailable` |
| `principal_block_write_failed` | `block` | for a database error, 503 `principal_block_check_unavailable` on the REST route; on the console form, the console's error page for a page that the browser opens, else the same 503. For any other error, 500 |
| `principal_unblock_write_failed` | `unblock` | for a database error, 503 `principal_block_check_unavailable` on the REST route; on the console form, the console's error page for a page that the browser opens, else the same 503. For any other error, 500 |

The error that leaves the block code has the type of the error as its
only text, and it has no link to the error of the step. A write that
fails with an error that is not a database error ends with
`PrincipalBlockWriteError` (500). So the `request_failed`
line and the line of the web server hold no statement values either. These warnings
add no login field of their own. The fields of the request log context
(`request_id`, `operator_sub`,
`tenant_id`, ...) stay on them.

When the list cannot be read in a check, the check raises
`PrincipalBlockUnavailableError`. It is the case of
`PrincipalBlockedStepError` with `unavailable` true, so every place that
stops a running operation for a refused step gives it the answer of an
unreadable list, never the answer of a block. MEHO answers in two forms:

- An operation call answers `status: "error"` with
  `principal_block_check_unavailable` (`refusal_for_blocked_step` in
  `operations/_principal_block_gate.py`). The answer says `not_started`,
  or `uncertain` when an earlier step of the same operation was sent, or
  when the run that waited for approval had sent a request.
  `dispatch()` gives this answer for these checks of the call: the policy
  gate (the cover of a run approval reads the list with no copy), the
  check that runs ahead of the wait for approval (`run_park_check` in
  `operations/_park_check.py`), the checks of an approved run, and the
  step checks. The preview of a call (`preview_operation`) gives the same
  answer for the same checks. A step notes the
  refusal (`mark_step_refused`), so its multi-step operation stops with
  it, also when its handler catches the error of the step and goes on
  (the step checks of `operations/composite.py` note it themselves). An approved run that stops so stores the answer as its result: the
  request shows a failed run, or an uncertain run when the answer says
  `uncertain`. A re-run does not start an uncertain run: a person checks
  the target and makes a new call. This holds also for the checks that compare
  the preview, the object and the state with the approval card
  (`refuse_resume_if_preview_changed` in `operations/approval_queue.py`):
  nothing is sent. When the approval card names the target that the call
  changes, the stopped run gets its `approval.resume` audit row with that
  target and `principal_block_check_unavailable`, as for a run that these
  checks refuse. When the stored parent of a step says that the run
  which waited had sent a request (`request_sent`), the answer says
  `uncertain`, as above. Any other request shows a failed run that a re-run
  can start once more.
- A plain HTTP route answers 503 with the detail
  `principal_block_check_unavailable`
  (`api/block_list_unreadable.py`, registered in `main.py`), for example
  `POST /api/v1/policy/explain`, the test read of
  `GET /api/v1/connectors/target-form`, and a re-run
  (`POST /api/v1/approvals/{id}/rerun`) whose checks find the list unreadable.
  The re-run does not start, the request stays failed, and its
  `approval.rerun` audit row says `refused` with
  `principal_block_check_unavailable`. A console page that the browser
  opens gets the console's error page; an htmx or fetch call of the
  console gets the 503 answer. The answer carries no `Retry-After`
  header, like the other 503 answers of the block list.

Where the list is checked:

| Place | What happens |
|---|---|
| `verify_jwt_for_audience` (`auth/jwt.py`) | Every REST and MCP request. 403 `principal_blocked`. It runs after the current tenant is chosen. It checks the `sub` and, for a login that is not a person, the agent name of the token (`is_operator_blocked`). |
| `UISessionMiddleware` (`ui/auth/middleware.py`) | Every console request, not only the 300-second token check. 403 with the plain text above. When the list cannot be read, it gives the answer of `api/block_list_unreadable.py`: the console's error page for a page that the browser opens, else 503 with the detail `principal_block_check_unavailable`. |
| `dispatch()` (`operations/dispatcher.py`) | Every top-level operation call, also the calls of hosted agent runs and scheduled runs. The top-level check reads the `sub` and the agent name of the caller's token. Each step of a multi-step operation that runs through `dispatch()` checks again before it is sent. A `denied` result, and the vendor gets no call. |
| `enforce_subop_policy`, `run_governed_subop` (`operations/composite.py`) | Each governed direct step of a multi-step operation, also a step that is sent again on a resume. The step is refused before it is sent, and the operation returns the refusal. |
| `raise_if_send_refused` (`auth/principal_block.py`) | A check that MEHO runs at fixed points while a call runs. A call that reaches it while its login is blocked ends with the block refusal; `dispatch()` returns it. |
| `PrincipalBlockGate` (`agent/principal_block_gate.py`) | Every tool call and every model request of a hosted agent run and of its child runs (`invoke_agent`). It checks the `sub` and the agent name: of the run's token, or on a run a person started, of the agent that acts for the person. The tool does not run, the model gets no further request, and the run ends failed with the refusal text. The audit row of the refused tool call has status 403 (503 when the list cannot be read). |
| `invoke_agent` (`agent/invoke.py`) | A child run that is refused because its person is blocked ends failed with the refusal text, and its heartbeat stops. The refusal goes on to the parent run: the parent stops with no retry and ends failed with the same text. |
| `refuse_resume_if_asker_blocked` (`operations/approval_queue.py`) | An approved call does not run while the login that asked is blocked: its `sub`, or for an agent its agent name, read from the request's own record of who asked (`asker_agent_name`). For a request a hosted agent asked for in a run a person started, the agent name is the request's `principal_act`. The request is refused like a release change: the claim is taken, one audit row is written, and the refusal is the stored result. This refusal is final: a re-run (`POST /api/v1/approvals/{id}/rerun`) of the request is refused with `asker_blocked`, also after the block is lifted. The in-process agent waiter calls it too, and so does the console's start of an approved run (`start_approved_run` in `ui/routes/approvals/run_watch.py`). The run checks it again ahead of the stop of a pod (`meho_shutting_down`): a block that came after the approve is stored as the refusal also then. A request with no readable record of who asked does not run after an approval (`requester_record_missing`). |
| `approve_request` (`operations/approval_queue.py`) | The approve of a request whose login that asked is blocked, by its `sub` or for an agent by its agent name, is refused before anything is stored. A person approves on REST and in the web console: `POST /api/v1/approvals/{id}/approve` and `/decide` answer 409 `principal_blocked`, and the console shows a banner. The request waits: a person approves it after the block is lifted, or rejects it. A block list that cannot be read refuses the approve too, also for a request that waits for the one who asked (for example `secret.handoff.export`): REST answers 503 `principal_block_check_unavailable`, the console banner says that MEHO cannot check the block list at this moment, and neither says that the login is blocked. After a passkey touch, the result page (`finish_touch` in `ui/routes/approvals/touch_return.py`) says the sentence of the banner, for a blocked login and for a list that cannot be read: the request waits. Over MCP no one approves: only the one who asked uses an approval, and that run checks the block itself. |
| `_asker_block_refusal` (`operations/gateway_commands.py`) | The mint of a remote write checks the login that asked, by its `sub` and its agent name. A blocked login gets `asker_blocked`, and the approval stays unused. |

MEHO checks the block again at fixed points while a call runs
(`raise_if_send_refused`). A call that reaches such a point ends with the
block refusal, and the answer says whether a part of it may have run. A
request that is already on its way to a system runs to its end. The check
reads the login that the dispatcher noted for the running call
(`tracking_run` in `auth/principal_block_run.py`, with the agent name of
its token) and every login bound with `checking_logins_for_steps`. It reads a copy of the list that is at most 5
seconds old, so it reads the database at most once in 5 seconds per process.

The requests of the Vault and secret operations, the Vault login and the
shared credential reader pass this check right before each is sent. These calls run a blocking
library in a worker thread, so they go through `to_thread_checked`
(`auth/send_check.py`). The worker runs the check on the event loop when it
starts the call, so a call that waited for a free worker is checked when it
can run. The Vault client then runs the check again right before each of its
requests. This holds only for a request sent in a worker that
`to_thread_checked` started. So a call that reads and then writes stops
before the write when the caller was blocked during the read. The HTTP client that reaches another
instance's store does the same. Outside an operation the check does nothing.

Clean-up calls run with no block check: the end of MEHO's own Vault login,
the removal of an account, user or token that the same run just made on
a target and could not store, and the removal of the script that a VPN user
create staged on the firewall. When such a clean-up fails, the answer and the
audit row name what stays. One helper marks a clean-up
(`cleanup_without_block_check` in `auth/principal_block_run.py`), and a test
pins the places that use it (`tests/cross/test_principal_block_cleanup_guard.py`).
The clean-up takes the id of what it removes only from the target's answer to
the create.

A run that has changed the target ends in step with the secret store. Where
the operation has a clean-up that undoes its change, the clean-up runs. Where
it cannot undo its change, the step that brings the target and the secret
store in step runs to its end with no block check: the store of a token that
the run rotated, and the setting of a password that the run stored for a
login that exists. That request sets only the password. A change of the
login's policies, and the create of a login that does not exist, keep the
check. Every other request of the run keeps the check. A second helper marks
such a step (`finish_without_block_check`), and the same test names each
place with its rule (clean-up or finish).

When a call needs approval, the op's own check before the wait, its preview,
its permission check and, for a `destructive` call, the preview that the call
binds to run with the same check. The block is checked once more right
before the request is saved. A caller who is blocked before one of
their Vault requests gets the block refusal, and no approval request is made.
The answer says `uncertain` when a request of the preparation was sent, and
`not_started` when none was sent. When the list cannot be read, the audit row
has the status `error`, as for a call that runs.

Once a check of a run refused, every later check of the same run refuses
too, also when the list can be read again. The operation answers with the
refusal, also when its handler catches the error of the step. An inventory
read (`linux.migration.inventory` and the others) stores no inventory then.
A list that cannot be read stops the call the same way. The answer says
that the list could not be read.

The answer says what was sent (`execution_outcome`):

- `not_started`: nothing was sent. When the list cannot be read, the text
  says "Try again."
- `uncertain`: an earlier step or request of the same operation was sent,
  also in the run before an approval. The text says that a part of the
  operation may have run, and not to run it again before the target is
  checked. A request counts as sent when the HTTP connector base or the
  Vault client sends it. A step on another kind of connector (SSH, another
  vendor library) counts from its start.
- When a clean-up could not remove what the run made, the text names it and
  says that it stays, and `not_removed` lists it.

When a target session ends and the dispatcher sends a step again, a refusal
before the second try is the same answer as on the first try.

The audit row of the stopped operation has the status `denied` (403) with
the code `principal_blocked`. When the list cannot be read it has the status
`error`.

Each step checks its own operator and every login bound with
`checking_logins_for_steps` (`auth/principal_block.py`): the operator of
the multi-step operation, and on an approved run also the login who asked.
Each login is checked by its `sub` and, for an agent, by its agent name.
So when an approver runs an approved multi-step operation and the login
who asked is blocked between two steps, by its id or by its agent name,
the next step is refused. This
holds for a step through `dispatch()`, a governed direct step, and a
request sent straight to the target.

A new request of a blocked person is refused within 5 seconds. An open
live stream of the person ends within a few seconds too. The console's
live stream (`/ui/broadcast/stream`) and `GET /api/v1/feed` each read the
block list in their liveness check (`StreamLiveness.still_valid`), at every
check and not only at the session check. The stream of an agent's token
on `GET /api/v1/feed` ends on a block of its login id and on a block of
its agent name (`login_not_blocked` uses `is_operator_blocked`). A list that cannot be read ends the
stream as well. A stream that waits for an announcement checks again after
2 seconds at the latest, and its check accepts a copy of the list that is
at most 2 seconds old. So a block ends the stream within 4 seconds.

A hosted agent run acts as the person who started it, so it stops when
that person is blocked. The agent of that run acts for the person (the
bound actor, `actor_delegation`), so the run also stops when the agent is
blocked by its name: each tool call and model request, each operation call
and step (`acting_agent_name`), and the approve and the run of each request
the run asked for. Such a request keeps the agent's name in
`principal_act`, and `asker_agent_name` reads it from there. The person's
own work, with no agent acting, is not refused by the agent's block. A
scheduled run acts as the agent's own login. It
signs in with the agent's own token, so the token check refuses it when
the agent's login id or its agent name is blocked.

A block in one tenant holds only where the person works in that tenant.
A person with several tenants who has not picked one yet is checked
against blocks in every tenant only. So the person can sign in and pick
a tenant where no block holds. On the console's tenant picker and switch
(`/ui/tenant`, `/ui/tenant/switch`) a block in the session's tenant does
not hold either; the switch checks the tenant it moves to and refuses a
tenant where the person is blocked. A block in every tenant holds
everywhere, also at sign-in and on the picker.

Block and unblock each write one audit row in the same transaction as
the change (`op_id` `principal.block` or `principal.unblock`). The block
row holds the admin, the blocked `sub`, the scope and the reason the
admin typed. The unblock row holds the admin, the `sub` and each removed
block with its scope and reason (`removed_blocks`).

REST routes (`/api/v1/principals/blocked`):

- `GET`: the list. A platform admin sees every block, a tenant admin sees
  the blocks of their tenant.
- `POST` with `{"sub", "reason"}`: block. `sub` is a login id or an agent
  name (see "What a block text names"). The reason has 1 to 500
  characters, with at least one that is not a blank, else 422. A second
  block in the same scope updates the reason. The 201 answer holds the
  block, the sentence `message`, and `agent`: the agent name, or `null`
  for a login id. Each entry of the `GET` list has `agent` too.
- `DELETE /{sub}`: unblock. A platform admin removes every block of the
  login, whatever their role group in the current tenant is, but on their
  own login only the block of the current tenant. A tenant admin removes
  the block of their tenant. 404
  when there is none. On the caller's own login the call needs the body
  `{"reason": "..."}` (1 to 500 characters, at least one that is not a
  blank, else 422 `unblock_reason_required`) and a token of a fresh
  approval sign-in (else
  401 `fresh_sign_in_required` with the `WWW-Authenticate` challenge).
  Both are checked before any block is read. On another person's login
  the reason is optional and goes into the audit row; a reason that is
  sent must follow the same rule. The code `unblock_reason_required` has two
  texts. On the caller's own login: "Removing a block on your own login
  needs a reason: 1 to 500 characters, with at least one character that is
  not a blank. Add --reason <text>." On another person's login: "A reason
  has 1 to 500 characters, with at least one character that is not a
  blank. Leave out --reason, or fix the text." The CLI prints the sentence
  as the server sends it. A proxy in front of MEHO must pass the body of a
  DELETE call: `meho principal unblock` sends the reason in it.
  This route uses its own sign-in check
  (`verify_jwt_platform_admin_way_back` in `auth/jwt.py`,
  `verify_jwt_and_bind_platform_admin_way_back` in `middleware.py`): a
  platform admin passes a block of the current tenant and reaches the
  route, which lets a caller who is blocked there remove only their own
  block. A block in every tenant always refuses.

CLI: `meho principal block <sub> --reason <text>`,
`meho principal unblock <sub> [--reason <text>]`, `meho principal blocked`.
On a 401 with the challenge, `unblock` opens the browser approval sign-in
(the same way as `meho approvals approve`) and sends the call again with
that token; the token stays in memory for this one run. This holds also
when the challenge comes in the answer after the stored login was renewed.

Console: the page `/ui/blocked-people` lists the blocks the admin may see
(login id, agent, tenant, reason, who blocked, when), blocks a login with a
reason, and unblocks a login after a confirm step. It calls the same
functions as the REST routes, so the rules are the same: only a person
with `tenant_admin` may open the page or send a form (403 for anyone
else), a tenant admin works in their own tenant, a platform admin in
every tenant, and blocking your own login shows a refusal and writes no
block. The form offers the agents in the admin's reach to pick, or takes a
typed login id; a typed text that starts with `agent:` follows the same
rule as the REST route. The agent list (`/ui/agents/principals`) shows the
value a block takes in the column "Login name (a block takes it)". The
admin check uses the signed-in session only. The unblock
button of a row opens a confirm page; only its form (`confirm=yes`)
removes blocks. The confirm page names the login, its blocks and the
scope: for a platform admin the button reads "Unblock in all tenants",
and the page says that the blocks it lists go, in all tenants, also the
blocks of tenant admins. The confirm removes only the blocks the confirm
page showed: its form carries that set (`shown`, from
`block_set_digest`), and `unblock_principal(..., shown=...)` compares it
with the blocks in the table before it removes anything. When the set
changed in between (a block was added, removed, or set again with a new
reason, admin or time), MEHO removes nothing, shows the confirm page
again with the new blocks and a note, and asks again. The audit row
`principal.unblock` names only the removed blocks. The page shows no
button on the admin's own login row, and the unblock form answers 403
`own_login` for it. The console never removes a block on the admin's own
login. A platform admin removes a block on their own login with
`meho principal unblock <sub> --reason <text>`, run in the tenant of that
block, with a fresh sign-in. It removes only the block of that tenant. A
block in every tenant stays until another platform admin removes it. A
tenant admin cannot remove a block on their own login. Another tenant
admin of that tenant removes a block of that tenant, and a platform admin
removes every block of another login, on the Blocked people page or with
`meho principal unblock`, whatever their role group in the current tenant
is.
Only a platform admin removes a block in every tenant. The own-login hint of
the page says the rule for the role of the viewer. When MEHO cannot read the blocks, the page, the
block form and both steps of an unblock give the answer of the shared handler: the console's
error page for a page that the browser opens, else 503 `principal_block_check_unavailable`.
No block is stored or removed. Every form is a plain
`POST` form with the CSRF token and the page's tenant (`meho_tenant`)
in hidden fields, so it works without JavaScript, and a form from a page
of another tenant answers 409. A done form answers 303 back to the page. A refused block
answers 422 and shows the page with the message next to its field. Each
block and unblock writes one audit row (`principal.block` or
`principal.unblock`). The row of a page action names the console route
(`POST /ui/blocked-people`, `POST /ui/blocked-people/unblock`); the rows of
REST calls name the REST method and path. The request row of the form keeps
its own `http.post:` name. The menu entry "Blocked people" shows only for a
person with `tenant_admin`; a service, runner or agent login with that role
does not see it, the same as the page refuses it. The entry follows the role
of the read-path token check (`ui/auth/revalidation.py`, kept per session
and tenant on the server, never read from the request). That check runs at
sign-in, after a tenant switch, and on the first page view after
`UI_SESSION_READ_REVALIDATION_SECONDS` (default 300 seconds). So after a
change of role the entry follows within that time, while the page itself
answers by the new role at once. The check keeps the role under the tenant
it ran in, also when a token refresh finds the session in another tenant,
or finds that a tenant was chosen for a session that waited for a choice.
Then the page names that tenant, and the block check runs again for it.
The page and both forms keep their own 403. When the database answers the
write of a block with an error, the block answers 503
`principal_block_check_unavailable` and writes nothing. When the block list
or the table cannot be read or written, an unblock answers 503 and changes
nothing.

Block and unblock of one login at the same moment: an unblock reads the
blocks of the login with a row lock (`SELECT ... FOR UPDATE`, in the order
of the scope) and holds it until it ends. A second unblock of the same
login waits, then finds no block and answers 404 `principal_not_blocked`.
A block writes its row in one statement (insert, or update when the row
is there). When it meets an unblock of the same login, it waits for the
unblock to end and then writes the block, so a block that a person asks
for is always written. The audit rows are in the order the two took
effect. The delete of an unblock also removes a block only while it is
still the block that was read (same reason, admin and time). When one was
set again in the meantime, MEHO removes nothing: the console shows the
confirm page again with the current blocks, and the REST route answers
409 `principal_block_changed`. Tests on PostgreSQL:
`tests/integration/test_principal_unblock_row_lock_pg.py`.

## Dependencies

- `session_store/audit.py` (`add_audit_row`) for the audit row.
- `auth/rbac.py` (`require_role`, `ensure_human_principal`) for who may
  call the routes.

## References

- `docs-site/install/keycloak-realm.md`: how to disable a person in the
  login server, and why to block the person in MEHO too.
- `docs/codebase/approvals.md`: the approved call and its resume checks.
