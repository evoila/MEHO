# Run approvals: approve the operation list of one automation run once (#4126)

## Overview

The automation add-on runs as a service principal (a machine login with
its own secret). Without help, each change it makes waits for approval,
one call at a time. A **run approval** lets a person read the list of
operations one run may use and approve it once.

1. **The add-on asks.** `POST /api/v1/service-principals/run-approvals`
   with the run reference (`work_ref`), the list of entries and a reason.
   The request is `pending`.
2. **A person approves it in MEHO**, on REST or with
   `meho approvals runs approve <id>`. The CLI shows the list and asks for
   `yes` first. The same approve rule as for one request holds, for the
   highest level in force of the list: an Operator approves a list up to
   `dangerous`; a list with an entry that is `destructive` in force needs
   an Admin or a Platform Admin.
3. **The add-on reads the result.** It polls
   `GET /api/v1/service-principals/run-approvals/{id}` until the status is
   `approved` (or `revoked`).
4. **The run calls MEHO** with the header `Meho-Work-Ref: <work_ref>` (or
   the `work_ref` of `call_operation`). A call that is on the list runs
   without a new approval.
5. **It ends** when the add-on calls `.../{id}/end`, when a person revokes
   it, or at `expires_at` (default 24 hours, at most 7 days). A block of
   the person who approved it revokes it too (see below).

**Design choice for the add-on gate (comment of 2026-10-21 on the issue).**
The add-on does not decide anything itself. It asks MEHO for a run
approval and waits; a person decides in MEHO (CLI or REST today; a page in
the web console can link to the same request later); the add-on reads the
status. MEHO records the decision; there is no second-person step.

**Planned: a plan with exact values.** A second kind of run approval, where
the person approves every step with its exact values once in the web
console and there is no end time, is designed in
[One approval for a whole automation run](../decisions/2026-11-30-one-approval-for-a-whole-run.md).
It is not built yet.

## Key types

- `RunApproval` (`db/models/grants.py`, table `run_approval`, migration `0143`):
  `principal_sub`, `work_ref`, `entries` (JSON), `reason`, `requested_at`,
  `expires_at`, `approved_at` / `approved_by_sub`, `approver_role` /
  `approver_relation` (migration `0209`), `revoked_at` /
  `revoked_by_sub` / `revoked_reason`, `ended_at`, `expired_at`. Rows are
  never deleted. The approve stores in `approver_role` and
  `approver_relation` the role and the relation that the approve rule read
  for the person who approved the list. A row with no value in them covers
  no call. The partial unique index `run_approval_open_run_idx`
  lets one run hold at most one open row (see below).
- `Tenant.run_approval_target_kinds_enabled` (migration `0143`, default
  `false`): the tenant setting for target kinds
  (`policies.run_approval_target_kinds`). Only the settings file sets it;
  turning it on applies only in the web console, on the settings file
  page (`/ui/settings`).
- `operations/run_approval_schemas.py`: `RunApprovalEntry`,
  `RunApprovalCreate`, `RunApprovalRevoke`, `RunApprovalRead`
  (`status`: `pending`, `approved`, `revoked`, `ended`, `expired`).
- `operations/run_approvals.py`: `RunApprovalService` (request, list, get,
  approve, revoke, end).
- `operations/run_approval_gate.py`: `consult_and_record_run_approval`,
  the call-time check.
- `operations/run_approval_notes.py`: `with_wait_notes`, the
  `entries_that_wait` notes of an answer.
- `api/v1/run_approvals.py`: the REST routes.
- `cli/internal/cmd/approvals/runs.go`: `meho approvals runs list|show|approve|revoke`.

## An entry

| Field | Meaning |
|---|---|
| `connector_id`, `op_id` | exact values; a `*` is refused |
| `target_id` | exactly that target |
| `target_product` | every target of that product (a target kind), so targets the run registers itself are covered. Only when the tenant setting is on; otherwise the request is refused (422), and an entry stored before the setting was turned off covers nothing |
| neither | only calls **without** a target. No target is not "any target" |

## One open request per run

One run (tenant, token subject, run reference) has at most one open
request at a time: a row that is not revoked, not ended and not recorded
as expired. `RunApprovalService.request` refuses a second one with 409
while the first is pending or approved and before its `expires_at`.

Two requests for the same run can arrive at the same time on two
workers, and both pass that check. The partial unique index
`run_approval_open_run_idx` (migration `0143`) lets only one of them
insert. The other insert fails inside a savepoint, and the caller gets
409 with the id of the row that was stored. The same shape as the
idempotency key of the approval queue (migration `0105`).

A row past `expires_at` covers nothing, but it still holds the run's
slot in the index. The next request of the same run writes `expired_at`
on it, in the same transaction as its own insert, and takes the slot.
The status of that row stays `expired`.

## Control flow at call time

The policy gate decides with `decide_call` (`operations/decide_call.py`).
It asks for a standing grant, then a run approval, only for a waiting call
of a service login below `destructive` (`_caller_answer`, `_coverable`,
`_cover`). Five kinds of call wait for a person on every call, and no
run approval covers them:

- a Keycloak write in a protected realm (MEHO's own login realm,
  Keycloak's `master` realm, or the target's admin realm; a write that sets
  only harmless keys such as a display name is not held): the operation's
  check of the call's input says no (`grant_cover_refusal` in
  `operations/grant_cover_check.py`, registered in
  `connectors/keycloak/ops_write_login_realm_rule.py`), so `_cover` looks
  up no grant and no run approval;
- a call with a rule for the call itself: a parameter marked "wait when
  set", or a call that handles a credential by its input or by its
  connector's mark. `call_level` in `operations/call_level.py` makes such
  a call always wait, so its answer (`model:always_waits`) is not one that
  `_coverable` lets a cover clear;
- an operation that its connector marked "a person approves each call"
  (`declare_per_call_approval`): `call_level` makes every call of it
  always wait in the same way, and `_never_covered` in
  `operations/run_approval_gate.py` refuses it too;
- an operation named under `approvals.operations` of the policy file: its
  answer is `model:operation_waits` (`decide` in `policy/model.py`), which
  `_coverable` does not let a cover clear;
- a call for which a stored part of the policy file cannot be read: every
  call waits, also a `safe` read. Its answer is
  `model:policy_not_readable_waits` (`decide` in `policy/model.py`), which
  `_coverable` does not let a cover clear either.

The check of a request (`_entry_refusal`) lets two of these kinds be
listed: an operation named under `approvals.operations` (or a call for
which a stored part of the policy file cannot be read), and a Keycloak
write, whose realm is a value of each call. So the answer of request,
show and approve names such an entry in `entries_that_wait`
(`_policy_or_call_check_note` in `operations/run_approval_notes.py`), and
the person who approves sees that its calls still wait:

- "op '…' is named in the policy file under approvals.operations. A run
  approval does not cover it: each call waits for a person";
- "op '…': the stored policy of this tenant cannot be read, so MEHO acts
  as if it names this operation. …" (or "of the install");
- "op '…' checks the values of each call, for example a Keycloak write in
  a protected realm. A run approval does not cover a call that this check
  refuses: such a call waits for a person". The values are not known when
  the request is made, so the note does not say that every call waits.

The note adds words only: the request is still made, and the policy gate
decides each call as above. The policy files read are those of the
request's tenant.

For an operation that leaves out one of the nine facts, `_cover` looks up
nothing when a fixed rule holds for it (`policy/fixed_rules.fixed_rule_for`,
[policy-evaluator.md](policy-evaluator.md)). Otherwise `_cover` calls
`_grant_or_run_approval` in `operations/_validate.py`.
When no standing grant
([service-principal-grants.md](service-principal-grants.md)) covers the
call, it calls `consult_and_record_run_approval`:

- It reads the run reference from `work_ref_var` (bound from
  `Meho-Work-Ref`). No run reference: no cover.
- An operation that declares all nine facts is covered by its level: of
  the marks of the operation, only "a person approves each call" refuses
  it (`_never_covered` in `operations/run_approval_gate.py`). An operation
  that leaves out one of the nine facts is never covered when
  `service_grants.never_covered_reason` names it: one that reads, writes,
  makes or uses a credential (see below), one a connector marks for per-call
  approval, one that connects to an address the caller gives, one marked
  to wait on every call (`policy_always_wait`), or one with a delete sign
  (the `destructive` level, the HTTP verb `DELETE`, or a name of the
  built-in delete list). The standing grant check uses
  the same function. On top of it, a run approval never covers such an
  operation when it runs a command as root on the host. Those wait for a
  person on each call.
- It looks for a live row: same tenant, same token subject (`sub`), same
  run reference, approved, not revoked, not ended, before `expires_at`.
  The key is the `sub`, never a client name.
- A revoked row of the same run whose list names the call never covers
  it: the gate skips it before any other check, and writes no use for it.
  The wait reason names it with the words of `no_cover_wait_note`. The
  words do not say why it covers no call (a block, or a person's revoke).
- An entry must match the connector id and op id exactly, and the target
  as in the table above. An exact target wins over a target kind.
- A matching row covers no call while the person who approved it is
  blocked in the row's tenant (`is_principal_blocked`, read from the
  database with no copy, so a block that another process stored counts at
  once). This holds also for a block that did not revoke the row. The call
  waits for a person, and the gate logs `run_approval_approver_blocked`.
  Its wait reason names the run approval and says that it covers no call
  at this time (`no_cover_wait_note`); it does not say that a person is
  blocked, because only admins see blocks. When the block list cannot be
  read, a call does not run and a call or its preview answers
  `status: "error"` with `principal_block_check_unavailable` and
  `not_started` (`unavailable_refusal`, the same answer on REST, MCP and
  the command line), while the approve, a plain HTTP route, answers 503
  with the same word.
- A matching row covers the call only while the person who approved it
  may approve this call. The gate asks the one approve rule
  (`approved_run_rights.approve_rule_answer`, the same rule as for one
  approved call) with the person's role at the call and the row's
  `approver_relation`, the level in force that `decide_call` decided with, and the policy files
  it decided with: the stored ones, or the file given to
  `POST /api/v1/policy/explain`. It reads neither of them a second time.
  So a level raised after the approve (also by an override), or a stricter
  `approvals` entry stored after it, can end the cover of that call. The
  call then waits for a person, and its wait reason names the run approval
  and says that the person who approved it may not approve the call at
  this level (`approver_wait_note`). The id comes from the cover lookup
  itself, so the reason names the run approval also when it ends right
  after that lookup. The row and its other entries stay as
  they are, and the gate looks at the other live rows. It logs
  `run_approval_approver_may_not_approve`.
- The role at the call comes from MEHO's own sign-in realm, read with the
  backplane's Keycloak admin client the way sign-in gives it
  (`operations/approver_role_now.py`, with `role_values` in
  `auth/realm_users.py`). The admin client needs the `view-users` role of
  the realm's `realm-management` client; the shipped client has
  `manage-users`, which also gives these reads. The read follows
  Keycloak's rule for a value (`docs/decisions/login-role-groups.md`): the
  person's own value, else the value of each group, and a group without
  the value takes the one of its nearest parent group. The person has no
  role, and the row covers no call, when:
  - the person is gone, or their login is turned off;
  - the person is in two role groups of any one tenant (`meho_tenant`), as
    sign-in refuses such a login;
  - the person has no `meho_tenant` value for the row's tenant and is not
    a platform admin;
  - one of their groups and its parent groups carry `meho_tenant` values at
    more than one level, as MEHO cannot tell which of them the token has;
  - in a realm whose groups carry `tenant_id` and `tenant_role` but no
    `meho_tenant`: a `tenant_id` value names another tenant, the
    `tenant_role` values are missing, more than one, or unknown, or the
    person is in two role groups by name (`JWT_ROLE_GROUPS`);
  - the person has no tenant value at all: neither they nor a group of
    theirs carries `meho_tenant` or `tenant_id`. In a realm whose tenant
    comes from a mapper, and not from such a value, a run approval covers
    no call.
- MEHO reads a platform admin from two sources: the `platform_admin`
  value, true only when every value that sign-in can read is `true`
  (Keycloak reads one group first, and MEHO cannot know which), and the
  realm role `JWT_PLATFORM_ADMIN_ROLE_NAME` when it is set.
- The role at the call is never higher than the stored `approver_role`:
  MEHO takes the lower of the two. So `Platform Admin` counts only when it
  is stored and the read gives it. A person moved to a higher group after
  the approve approves again for the higher role to count.
- A read answer is kept for 60 seconds per person and tenant. So a move to
  a lower group counts after at most one minute. Calls that need the same
  read wait for one read.
- When a read fails, is refused (403), or takes longer than 2.5 seconds,
  the last answer MEHO read for that person and tenant counts, however
  old. After a failed read MEHO waits 5 seconds before it reads again. The
  stored `approver_role` counts only when MEHO has read no answer for that
  person and tenant since it started, and when no admin client is set up.
  The last answers stay in memory until MEHO stops: one per
  person and tenant whose role was read. After a restart, MEHO has no
  last answer, so a failed first read gives the stored role.
- A role that could not be read writes the warning
  `run_approval_approver_role_not_read` with a `reason`: `failed`,
  `too_slow`, `forbidden` or `person_not_found` (a 404 for the person,
  which gives no role). With no admin client, MEHO writes this warning
  once at start, with the reason `no_admin_client`.
- The gate reads the role only for a row that is not revoked and whose
  approver is not blocked, so a call that waits anyway makes no read of
  the realm. A row whose person has no role at the call gets the words of
  `no_cover_wait_note`, which do not say why, and the gate logs
  `run_approval_approver_has_no_role`. A person whose role may not approve
  the call gets the words of `approver_wait_note`.
- On a match it writes one `approval.decision` audit row (the same shape
  as a standing-grant use: `decision=auto-approved`,
  `reviewed_by=run_approval:<id>`, plus `run_approval_id`,
  `approved_by_sub`, `matched_by`) in its own transaction, before the
  call runs. The row also names the role that counted at the call
  (`approver_role_at_call`) and where it came from
  (`approver_role_source`: `realm` for a read of the last minute,
  `last_read` for the last answer after a failed read, `stored` for the
  role stored at the approve). It also binds `audit_run_approval_id`, so the call's own
  `DISPATCH` row carries `run_approval_id`. The dispatcher drops that
  binding when the call ends.
- The preview (`decide_only`) only reports the cover and writes nothing.

Every call still goes through the policy gate and the audit log. A call
that is not on the list waits for approval as before.

A multi-step operation is checked like with grants: the operation itself
and each write step must be on the list.

## Never covered: a command as root on the host

Since release 0.50 this holds only for an open row: a typed or
multi-step operation that leaves out one of the nine facts (every
connector package operation today). For every other operation a run
approval covers a waiting call by its level, up to `dangerous`, never
`destructive`, and only while the person who approved it may approve the
call at that level. Besides that, only the mark "a person approves each
call" and a call that always waits keep it from covering
([policy.md](policy.md), "The decision of a call").

The automation design decided that a call that runs a command as root on a
host always needs its own approval, also inside a run. So a connector marks
such operations with `declare_root_shell(op_ids)` (`op_classes.py`; the
connector kit exports it). `is_root_shell(op_id)` reads the mark. It is
separate from the op class, because an op id has only one class.

- `RunApprovalService.request` refuses a list with a marked operation
  (422): "runs a command as root on the host; a person approves each
  call".
- At call time the gate never lets a run approval clear a marked
  operation. The call waits for its own approval.
- For a service principal a marked operation waits at every risk level,
  also `safe` (`_service_safety_gate_reason` in `_validate.py`). So a
  marked `safe` operation reaches the run approval check too.
- Standing grants and single approvals keep their rules: a standing grant
  can still cover a marked operation.

Marked today: the writes of `linux-ssh` that run through its sudo helper
(`linux.file.write`, `linux.service.control`, `linux.script.run`,
`linux.sysctl.write`, `linux.firewall.load`, `linux.firewall.confirm`,
`linux.packages.upgrade`, `linux.power.reboot`), the record and config writes of `bind9-ssh`, and the writes of
`rke2-ssh` (`rke2.token.rotate`, `rke2.node.service.restart`,
`rke2.node.config.update`, `rke2.etcd-snapshot.save`), and the writes of
`pfsense-ssh`. The pfSense SSH login `admin` is root, and each pfSense
write runs a `pfSsh.php playback` script: the gateway and static route
adds, the filter rule add and delete, the user enable and disable, and
the gateway, static route, alias, alias member and NAT deletes. A read with
a fixed command, for example `linux.firewall.show` or `pfsense.diag.ping`,
is not marked: it does not change the host.

## The steps of an approved multi-step operation

This is a different approval: a person approves one whole multi-step
operation once, for the steps on its approval card (the operation and the
steps it declares, at every level), and those steps go ahead under that
approval up to `dangerous` (`run_step_wait_reason` in
`operations/run_step_rules.py`). The rule is the same on every install.
These steps wait for their own approval:

- a step that is not on the card, for example a step the operation does
  not declare or declared after the request, a listed operation under
  another connector, a second call of an approved step (the approved call
  counts once, with the same connector, target and params),
  or a later step when the person approved only one earlier step. The card
  lists its steps when the request is made; a card with no list covers no
  step;
- a `destructive` step, and a step whose every call waits (a credential
  call, "wait when set", a per-call approval, a policy file rule that
  makes it wait);
- a step marked `requires_approval` for another reason than the plain
  "always ask" mark (for example an override row). The step's own row
  decides: the stored rows of the step's operation are not read;
- a step that a fixed rule holds (`policy/fixed_rules.fixed_rule_for`),
  asked as a caller who is not in the web console: a change of rights or
  of the policy keeps its own approval whoever approved the run;
- a step that no run approval covers (the root shell mark, the same check
  as `_never_covered` here);
- a Keycloak write in MEHO's own login realm, in `master` or in the
  target's admin realm (`grant_cover_refusal`, the same check a direct call
  gets). No run approval covers it, also not a Platform Admin's; the
  direct call's checks decide its own request;
- a step above the card's level, when the person who approved may not
  approve that level;
- a step whose own level the person who approved may not approve by the
  one approve rule, with the stricter entries of the policy files.

In a run after an approval, each step and child call is judged as the one
who asked for the run, whoever pressed the button. The rules of a step that
keeps its own approval hold also when the step's policy answer lets it run
at once, and the stored reason of the wait names the rule.
Details: [approvals.md](approvals.md#steps-of-an-approved-multi-step-operation).

## Never covered: a call a person approves one by one

Since release 0.50 this holds only for an open row: a typed or
multi-step operation that leaves out one of the nine facts (every
connector package operation today). For every other operation a run
approval covers a waiting call by its level, up to `dangerous`, never
`destructive`, and only while the person who approved it may approve the
call at that level. Besides that, only the mark "a person approves each
call" and a call that always waits keep it from covering
([policy.md](policy.md), "The decision of a call").

A connector marks an operation with `declare_per_call_approval(op_ids)`
(`op_classes.py`) when a person approves each of its calls.
`needs_per_call_approval(op_id, product, impl_id)` reads the mark. A
package can mark a generic operation for its own connector only
(`product=` and `impl_id=`). The run approval check looks up the row of
the listed connector and passes its `product` and `impl_id`, so a mark of
one connector does not hold for another connector with the same op id.
With no connector, or when no row is found, a mark of any connector
counts. Neither a run approval nor a standing grant covers such an
operation:

- `RunApprovalService.request` refuses a list with a marked operation (422).
- At call time the gate never lets a run approval or a standing grant clear
  a marked operation.

A platform admin can turn approval off for some of these operations, for
example the MSAD group membership changes, for the whole install or for one
tenant's own copy. Both the console and the REST API or CLI need a written
reason; the REST API and the CLI also need a fresh sign-in. The edit is written
to the audit log. After it, a person in the web console runs a `caution`
operation at once. A `dangerous` operation still waits because of its risk
level. A standing grant or a run approval still does not cover the operation.
MEHO refuses the edit for an operation registered as a change of rights
(`approval_off_rights_change`, see the last item of the list below), for a
destructive operation (`approval_off_destructive`), and for an operation with a
caller-address parameter (`approval_off_caller_address`). An operation that
writes or makes a credential keeps its approval: the edit does not end its
wait.

Marked today:

- `msad.group.add-member` and `msad.group.remove-member`. A group
  membership gives rights in the domain.
- `secret.move`. A move writes a secret into a store or into a file on a
  host, so a person checks each place and owner.
- Every operation registered as a change of rights
  (`register_grant_op`, `register_rights_change_op` in
  `operations/grant_approval.py`). The register functions set the mark
  themselves. Examples: `policy.classify` and the Keycloak writes that
  change what a token says or who has a role.

## Never covered: an operation that reads, writes, makes or uses a credential

Since release 0.50 this holds only for an open row: a typed or
multi-step operation that leaves out one of the nine facts (every
connector package operation today). For every other operation a run
approval covers a waiting call by its level, up to `dangerous`, never
`destructive`, and only while the person who approved it may approve the
call at that level. Besides that, only the mark "a person approves each
call" and a call that always waits keep it from covering
([policy.md](policy.md), "The decision of a call").

A call that reads, writes, makes or uses a credential always waits for a
person. No standing grant, no agent grant and no run approval covers it.
The classes are `credential_read` (for example `k8s.secret.read_to_ref`
or `vault.kv.read`), `credential_write` (for example `vault.kv.put`),
`credential_mint` (for example `vault.token.create`) and `credential_use`
(declared by a connector). A person's own call of a `credential_use`
operation follows its risk level and approval mark. The class comes from
the class stored on the row of an ingested operation, or from the op id (a
connector's `declare_op_classes`, or the core lists of
`broadcast/events.py`). An operation a connector marks with
`declare_credential_capable` counts too (today `k8s.exec` and
`proxmox.api.write`), and so does a `k8s.apply` whose manifest holds a
Secret or cannot be read. The rule is the one of the standing grants
(`service_grants.credential_grant_reason`,
[service-principal-grants.md](service-principal-grants.md#credential-calls)):

- `_never_covered` in `run_approval_gate.py` refuses it for an open row,
  and logs `run_approval_refused_credential` with the reason.
- The call gets the same answer as with no run approval.
- When such a service call waits, its reason ends with "the operation
  reads, writes or makes a credential, so no standing grant, no agent
  grant and no run approval covers it; a person approves each call"
  (`_validate.CREDENTIAL_WAIT_NOTE`). The `approval.request` audit row of
  the wait keeps the reason of the policy gate in `payload.wait_reason`.
- This also holds for a row that a person approved before the upgrade
  that brought the rule: the gate reads the class at call time, not from
  the row.
- `RunApprovalService.request` refuses such an entry (`_entry_refusal`):
  by op id before the lookup, and by the stored class after it. The
  answer is "entries[N]: " plus the reason and "Leave it out."
- A request made before this rule can still list such an entry. The
  answer of show and approve has `entries_that_wait`: one note per such
  entry whose calls wait (`service_grants.credential_call_waits`), with
  its position (`entry`), `connector_id`, `op_id` and the reason "reads,
  writes or makes a credential. A run approval never covers it: each call
  waits for a person" (`operations/run_approval_notes.py`). For a
  `credential_use` operation it says "uses a credential" in place of
  "reads, writes or makes a credential". For `vault.kv.read` the note is
  about a call with `reveal_secret` only. It says that a run approval
  never covers such a call, that over a token, the command line or MCP
  the call is refused before any approval request exists (it does not
  wait), the one sentence about secret values, and that a call from the
  web console waits for a person. A read
  that returns no secret value gets no note. A request answer names only
  the entries of "Control flow at call time" that a request may list. The list, revoke and end routes leave the field `null`, because
  they look up no operation.
  An operation that declares all nine facts gets its note from the level
  check, with the target the entry names, resolved in the tenant of the
  request. So when a "high risk" mark makes a call `destructive` on its
  target, the card says that this call still waits for a person, before
  and after the list is approved.
  `meho approvals runs show` and `approve` print the reason under the
  entry.

## Who may approve the list

`RunApprovalService.approve` asks one function, `_check_may_decide` in
`operations/run_approvals.py`. For each entry it asks the role the
operation needs, the rule for a change of rights, and the one approve
rule (`may_approve` in `policy/approve_rule.py`), so the person needs the
role for the highest level in force of the list:

- **The level in force of an entry.** An entry that names a target
  (`target_id`) is checked with that target, resolved in the tenant of
  the person who approves: its "high risk" mark counts. An entry with no
  target, or with a target kind, is checked with no target, as
  `cover_refusal_by_level` does. So a list that a high-risk mark made
  `destructive` after it was asked for needs an Admin.
- **The relation.** MEHO looks up the people behind the service login
  that asked (`_relation`): who paired or owns its add-on and who gave one
  of its standing grants in force. MEHO finds the add-on pairing by the
  login id, and by the client id it stored on the list when the add-on
  asked (`run_approval.principal_client_id`). A person behind it is
  `own_agent`; nobody known is `unknown_requester` (only an Admin or a
  Platform Admin); anyone else is `any_agent`. The lookup runs at approve
  time, so a list that waited across an upgrade follows the rule too.
- **The stricter entries** of the stored policy files count, as for one
  request.
- A refusal is 403 `approval_group_required: ...`; the text names the
  entry, the rule and the roles that may approve.
- An entry whose operation MEHO marks as a change of rights
  (`is_rights_change_op` in `operations/grant_approval.py`): nobody
  approves it (`rights_change_required`). An imported operation that
  declares "changes rights" is `destructive` on every target
  (`imported_changes_rights` in `policy/level.py`): a list that names it
  is refused when it is asked for, and a list approved before it declared
  "changes rights" covers no call of it.

**Who may turn a pending list down.** `RunApprovalService.revoke` on a
`pending` list asks the same function as the approve
(`_check_may_decide`), for every entry, before the state changes: a
person who may not approve the list may not turn it down, the answer is
403 (`approval_group_required: ...`, `role_floor_required: ...` or
`rights_change_required: ...`), and the list stays pending.

Nobody can approve two kinds of list:

- A list with an operation that MEHO marks as a change of rights.
  Nobody can turn it down either, also not an Admin or a Platform Admin:
  the turn-down gets the answer of the approve (`rights_change_required`).
  The list stays pending and covers no call. It ends when the add-on ends
  its run (`.../{id}/end`) or at `expires_at`.
- A list with an entry whose operation or target MEHO cannot find. That
  entry counts as `destructive` in a turn-down, so only a person with the
  role for the strictest level ends such a list.

Revoking an `approved` list stays open to every person with approvals
access.

**When it is asked for.** An entry that names a target is checked with
that target at the request too. A call that is `destructive` on its named
target is refused with a text that names the level: a run approval never
covers `destructive`. A target the tenant does not have is refused.

See [The people behind a request](approvals.md#the-people-behind-a-request).

## A list with a dangerous entry needs a passkey touch

With `APPROVAL_PRESENCE_TOUCH=required` (#6220), a list that holds an entry
whose level in force is `dangerous` is approved only with a passkey touch
made for that list, the same touch as for one dangerous request (see
[approvals.md](approvals.md)). A list with only `safe` and `caution`
entries keeps the sign-in of today: the approval sign-in on REST, the
fresh sign-in in the console. With `off` or `observe` nothing changes.

- **Who decides.** `RunApprovalService.approve` reads the levels in force
  while it checks who may approve (`_check_may_decide`), then asks
  `touch_needed`. Without the proof of a touch it raises
  `RunApprovalTouchRequiredError` and stores nothing. REST answers 401
  `touch_required` with `detail.touch_url` (the console page of the run
  approval) and `WWW-Authenticate: Bearer
  error="insufficient_user_authentication", acr_values="meho-touch",
  max_age=0`. The list stays pending.
- **What the touch binds.** The touch uses the challenge rows of the
  approval touch (`approval_presence_challenge`), with its own binding
  (`operations/run_approval_touch.py`): the row names `run_approval:<id>`,
  its card hash is the SHA-256 of the ordered entry list
  (`entry_list_hash`), and its binding hash is SHA-256 over the tenant,
  the run approval id, that entry list hash and 32 random bytes of the
  server (`sha256/meho-run-touch-binding-v1`). Keycloak signs the binding
  hash into the ID token of the touch as its `nonce`.
- **Fail closed.** The approve checks the challenge and marks it used in
  its own transaction (`use_run_touch`, on the shared `use_challenge`): the
  person's own row, in the tenant, unused, not ended, the same `nonce`, and
  the entry list read again gives the same binding hash. A list that
  changed after the touch started (an entry changed, added, removed or
  moved), a touch of another list, of another person, of an approval
  request, or one used before is refused, and the list stays pending.
  The approve locks the run row (`FOR UPDATE`) and reads it again before
  it checks who may approve and the touch, and keeps the lock until the
  commit. So an edit of the list that commits during the approve is waited
  for and checked: a list is never approved under the entries of an older
  read.
- **Web console.** Approve on the card of such a list counts a touch start
  for the person, makes the challenge and shows the match code and "Touch
  to approve" (`ui/routes/run_approvals/touch.py`). Over the touch limit
  the card answers 429 with `Retry-After`, and 503 when MEHO cannot count;
  then no challenge row is made. The start counts against the touch
  limit of the person, then sends the browser to Keycloak. The way back
  is the one of the request touch (`handle_touch_callback`; the flow is
  marked `run_approval`), and `GET /ui/run-approvals/{id}/touch/finish`
  approves only for the console session that started the touch. The audit
  row of the approve records method `passkey_touch`, the presence and the
  binding.
- **Command line.** `meho approvals runs approve` first asks
  `POST .../{id}/touch-link`. When the list needs a touch, it prints the
  match code, the link and a QR code, opens the link, and waits for the
  run approval to leave `pending`, as `meho approvals approve` does
  (#6217). It never opens the approval sign-in for such a list.
  `--no-wait` prints the link and exits.

## REST

| Verb | Path | Who |
|---|---|---|
| `POST` | `/api/v1/service-principals/run-approvals` | a service principal; others get 403 `service_principal_required`. 422 for an entry whose operation id, connector id or target kind is a pattern (`*`), an entry that runs a command as root on the host, an entry whose target is not found, a target kind the tenant does not allow, a bad expiry; 409 when the run already has a live request. 422 also for an entry that the check of the request refuses (`_entry_refusal`, when the request is made): for an operation that declares all nine facts, one that its connector marked "a person approves each call" or credential capable, one whose level in force is `destructive`, or one whose every call waits for a person; for an operation that leaves out one of the nine facts, one that is `destructive` (on the target it names), one marked "a person approves each call", one that reads, writes, makes or uses a credential, one that takes an address from the caller, one marked to wait on every call, or one with a delete sign. A `dangerous` operation that declares its facts and reads a credential can be listed. A 201 does not mean that each listed call runs without a person: the five kinds of call of "Control flow at call time" are checked when the operation is called, so such a call waits although the request was accepted, for example an operation named under `approvals.operations` of the policy file or a Keycloak write in a protected realm |
| `GET` | `/api/v1/service-principals/run-approvals` | approvals access (`operator` role or `approver`); filters `principal_sub`, `status` |
| `GET` | `.../{id}` | approvals access; 404 across tenants |
| `POST` | `.../{id}/approve` | a person with approvals access and a token of the approval client, like approving one request: a machine token gets 403 `human_principal_required`, a stored login token gets 401 `approval_sign_in_required` with the RFC 9470 challenge. Nothing else about the sign-in is asked. The approve takes the lock of its sign-in and commits the audit row of the request (`run_approval.approve`, with the sign-in in `approval_auth`) together with the approve, so the removal of the person's own block sees it (`auth/sign_in_use.py`). Only one person approves a pending request: the approve is stored only while the request is still pending (`_approve_if_still_pending`), so of two approves at the same moment one gets 200 and the other 409, and the request names the one person who approved it. The decision is stored only inside the deadline: the approve locks the row first and reads the time of the write after the lock, and the same update asks that `expires_at` lies after that time. So an approve after the deadline (for example one that waited for the lock of its sign-in, or for the row while another write held it and rolled back) answers 409 and stores no approve. The route records the 409 as a refusal in the audit row of the request; no successful approve is recorded, and the sign-in is not counted as used. The whole answer, with `entries_that_wait`, is built before the commit: 200 means the approve is stored, and an error means it is not. 409 when not pending; 401 `touch_required` when the list needs a passkey touch (see "A list with a dangerous entry needs a passkey touch"); 403 `role_floor_required` when an entry needs a higher role; 403 `approval_group_required` when the one approve rule does not let the person's role approve an entry at its level in force, the same rule as approving one request; 422 when MEHO cannot find an entry's operation in the tenant, because its risk level is not known; 403 `principal_blocked` when the person is blocked in the tenant, and 503 `principal_block_check_unavailable` when the block list cannot be read: then nothing is stored (see "A block of the person who approved") |
| `POST` | `.../{id}/touch-link` | a person with approvals access (a stored login is enough). With `APPROVAL_PRESENCE_TOUCH=required` and a list with a `dangerous` entry: 200 with `touch_url` (`/ui/run-approvals/{id}?challenge=<id>`), `match_code` and `expires_in_seconds`; the challenge has channel `cli_link`. Each link counts as a started touch of the person, as the link of one request does: 429 over `APPROVAL_TOUCH_START_LIMIT` and 503 when MEHO cannot count, and then no link is made. 409 `touch_not_required` for any other list or setting (it counts nothing); 409 when not pending; 403 for a machine or a person who may not approve the list; 404 across tenants |
| `POST` | `.../{id}/revoke` | a person with approvals access. Body `{"reason": ...}` (optional). Works on a pending request too (turns it down); then 403 `approval_group_required` when the one approve rule does not let the person approve the list, and the list stays pending. The revoke is written only while the row is not revoked and not ended: a block or an end at the same moment keeps its own values, and the revoke gets 409 |
| `POST` | `.../{id}/end` | the principal that asked; 404 for anyone else |

There is no MCP tool. Approving is a person's decision (v0.1-spec §7).
`test_run_approvals_rest_plane_has_cli_parity` checks the CLI verbs.

## Web console

`/ui/run-approvals` (`ui/routes/run_approvals/routes.py`) lists the run
approvals of the tenant (filter by status), shows one with its operation
list, and has Approve and Revoke. The pages call `RunApprovalService` with
the checks of the REST routes:

- a Reader gets 403 `operator_required`, like on every console page; the
  person then needs approvals access (`operator` role or `approver`);
- approve and revoke need a person (403 `human_principal_required`);
- approve also needs a fresh sign-in (`console_run_auth`, at most
  `PER_ACTION_SIGN_IN_MAX_AGE_SECONDS` old), because it lets the listed
  calls run without a wait. Without one the card shows a link to sign in
  again and nothing is stored. The approve commits its audit row
  (`run_approval.approve`) with the approve, like the REST route;
- a row of another tenant is 404;
- with `APPROVAL_PRESENCE_TOUCH=required`, a list with a `dangerous` entry
  shows the passkey touch in place of the approve (see above).

A refused approve or revoke answers 200 with the card and the reason, and
the audit row says `refused`.

## Known limits

- No push to the add-on when the decision is made; the add-on polls the
  show route.

## A block of the person who approved

When an admin blocks a person (`block_principal` in
`auth/principal_block.py`), the same transaction revokes every live run
approval that this person approved, in the block's scope: the admin's
tenant, or every tenant for a platform admin's block
(`end_for_blocked_approver` in `operations/run_approvals.py`).

- A live run approval is approved, not revoked, not ended and before
  `expires_at`. A pending, revoked, ended or expired one is left alone.
- Each revoke stores the admin in `revoked_by_sub` and "The person who
  approved it was blocked." in `revoked_reason`. It writes one
  `run_approval.revoke` audit row in the tenant of the run approval, with
  the admin as the one who acted.
  The row carries the session id of the block request
  (`resolve_audit_session_id`), so a replay of the admin's session shows
  the revokes.
- The REST answer of the block says how many ended
  (`run_approvals_ended`). The console page of the block does not show it.
- An approve and a block of the same person take turns. Both take the
  lock of the person (`APPROVER_LOCK_SCOPE`, key = the login id, in every
  tenant). The approve takes it before it locks the row, and then reads
  the block list from the database with no copy. So an approve that
  committed first is revoked by the block, and an approve after the block
  gets 403 `principal_blocked` and stores nothing. A block list that
  cannot be read at the approve gives 503
  `principal_block_check_unavailable` and stores nothing. Every path takes
  its locks in one order: the sign-in lock, the block rows, the lock of
  the person, the run approval rows. The turn-taking uses a PostgreSQL
  lock. An install runs on PostgreSQL; SQLite is the database of
  development and tests, and takes no such lock.
- An unblock does not bring a revoked run approval back. The add-on asks
  for a new one. A live run approval that no block revoked (for example
  one from an older release) covers calls again after the unblock.

## Tests

`tests/test_run_approvals.py` (call time, dispatch, revoke, end, expiry,
destructive, root commands, tenants, target kinds, a blocked approver),
`tests/test_approve_rule_run_approvals.py` (who may approve the list and
who may turn a pending one down, the level in force of an entry with its
named target, the note on the card before and after the approve),
`tests/test_run_approval_credential_reads.py` (every registered credential
read, from the registry; the notes of show and approve), `tests/test_credential_calls_always_wait.py`
(every registered credential read, write and mint, from the registry;
refusals at create time), `tests/test_api_v1_run_approvals.py`
(REST rules), `tests/migrations/test_migration_0143_add_run_approval.py`,
`tests/migrations/test_migration_0209_add_run_approval_approver_role.py`
(the approver's role and relation),
`cli/internal/cmd/approvals/runs_test.go`.
`tests/test_ui_run_approvals.py` covers the web console pages.
`tests/test_run_approval_touch_required.py` (the passkey touch rules of
the service), `tests/test_ui_run_approvals_touch.py` (the console touch
through a fake Keycloak), the touch part of
`tests/test_api_v1_run_approvals.py` and
`cli/internal/cmd/approvals/runs_touch_test.go` cover the passkey touch.
