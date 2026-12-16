# Approvals

MEHO does not let a change that matters run silently. It waits until a
person approves.

## What it does

When an operation needs approval, it does not run at once. MEHO stores
the request, answers `awaiting_approval`, and changes nothing on the
system. The request runs only after a person approves it. The approver
sees what will run, on which system and at which risk level. The audit
log records who approved, how, and when.

What waits depends on the risk level of the call and on how the call
arrives. With the default policy:

- **Web interface:** `safe` and `caution` operations run at once.
  `dangerous` and `destructive` operations wait.
- **A token, and every agent** (MCP, the `meho` command line and REST):
  only `safe` operations run at once. Every other change waits. An admin
  can write agent rules in the policy file that let agents run
  `caution` or `dangerous` changes.
- **Service principals** (fixed automation, for example a build
  pipeline): a standing grant, which a person makes in advance, or a run
  approval lets their `caution` and `dangerous` changes run.
- A `destructive` change always waits for a person, for every caller.

Which kind of caller you are, and its name, is on
[Who is calling](../guides/who-is-calling.md).

More rules:

- An agent never approves. Approve and reject have no MCP tool.
- An approval needs only a normal session. In the web console a
  signed-in person with the right role approves with one click, also a
  `destructive` operation. On the command line, one browser sign-in
  covers every request of one run. Only approving your own change of
  rights needs a fresh sign-in, at most 5 minutes old.
- An approved request runs only on the target and the preview that the
  person approved. If either changed, MEHO sends nothing and the
  requester asks again.
- One approve rule decides who may approve, by role. An Operator
  approves up to `dangerous`. An Admin and a Platform Admin approve
  every level. A Reader approves nothing. It is the same for your own
  change and for another person's change. A policy file can ask for a
  higher role, never a lower one.
  See [Who may approve](../guides/approvals-and-break-glass.md#who-may-approve).
- A change of rights is approved only with a click in the web console,
  by an admin, who may be the person who asked. An admin's own change of
  rights in the web console waits like every other call; the admin then
  approves it there. Stricter rules hold in two cases:
    - In MEHO's own login realm only a Platform Admin approves a change
      of rights. The Platform Admin who asked may approve it only when
      they asked in the web console. When the change can change the
      sign-in that MEHO asks for before an approval, another Platform
      Admin must approve it.
    - Nobody approves a change that sets the password of their own
      login. Another person must approve it.
  See [Approvals and break-glass](../guides/approvals-and-break-glass.md#changes-of-rights).
- The approver does not see the stored parameters of a request. The
  approver sees the preview, and the preview hides secret values.
- A request that waits stores the parameters of the call, because MEHO
  runs the approved call with them. A secret value in those parameters,
  for example a password in a deployment spec, stays stored until the
  run starts, or until the request is rejected, withdrawn or expires.
  Then MEHO replaces it with a marker.
- The web interface and the command line show for each request whether
  you may approve it, and why not.

## Product versions

Approvals work the same for every connector and every product version.
The rules for what waits are set per operation, by risk level. There is
no exception per system.

## State

- **Shipped.** Approvals are a GA feature in the
  [maturity index](../reference/maturity.md).
- Tokens and agents run only `safe` operations at once from v0.45.0.
- From v0.50.0 an approval needs only a normal session. From v0.42.0 to
  v0.49.0 every approval needed a fresh sign-in.
- An approved request that runs only as approved comes from v0.40.0.
- From v0.47.0, approving a request that asks for a secret value
  (`reveal_secret: true`) does not run it. The person who asked fetches
  the value once, within 15 minutes. A client that reads the value from
  the stored result gets none and must change. See the
  [upgrade note](../install/upgrades.md#version-specific-notes).
- From v0.50.0, the person who asked fetches that value only on its
  value page in the web console. A call with `reveal_secret: true` from
  the command line, REST or MCP is refused and does not run. See
  [Where MEHO shows a secret value](hidden-secrets.md#where-meho-shows-a-secret-value).

## Operator guide

- [Approvals and break-glass](../guides/approvals-and-break-glass.md):
  who may approve, how to approve in the web interface or on the
  command line, and how one operator approves their own change.
- [Audit forensics](../guides/audit-forensics.md): how to show who
  approved what.
- [Secret values stay hidden](hidden-secrets.md): what an approver sees
  in a preview.
