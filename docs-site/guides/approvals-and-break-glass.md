# Approvals and break-glass

Some operations change infrastructure. MEHO does not let those run
silently. A change that needs approval does **not** run when you call
it. It **waits** in an approval queue and returns `awaiting_approval`.
It runs only after a person approves it. What waits depends on how the
call arrives:

MEHO decides by the risk level in force of the call and by the kind of
caller. With the default policy:

- **In the web interface:** `safe` and `caution` operations run at once.
  `dangerous` and `destructive` operations wait for an approval click.
- **With a token, and for every agent:** MCP (for example an AI tool),
  the `meho` command line and REST calls. This also holds for your own
  token. Only `safe` operations run at once. `caution`, `dangerous` and
  `destructive` operations wait for an approval click. MEHO does not try
  to tell who is behind a token, because an AI tool can use a person's
  login. An admin's agent rules in the policy file may let agents run
  `caution` or `dangerous` operations at once (see
  [The policy file](policy-file.md)).
- **Service principals** (fixed automation, for example a build
  pipeline): a standing grant (a person's approval, given in advance) or
  a run approval lets their `caution` and `dangerous` calls run. Without
  one, they wait. `destructive` calls always wait for a person. Only a
  person makes a standing grant. For an operation that needs the
  **tenant_admin** role (registering a target, changing the topology),
  that person needs the **tenant_admin** role too.

`destructive` always waits, for every caller. An operation that the
policy file names in `approvals.operations` waits for every caller. The
risk level in force can be higher than the registered level: an admin's
raise, a target marked high risk, a step of a multi-step operation, or
the facts of an imported operation can raise it. A call whose input makes
it a credential call or a delete counts at least as `dangerous`.
An imported operation whose facts nobody confirmed waits on every call,
and no grant covers it.

Which kind of caller you are, and its name, is on
[Who is calling](who-is-calling.md).

Who may approve depends on the person's role and the level of the change (see
[Who may approve](#who-may-approve)). The web interface is the normal
place to approve. On the command line you can approve too, after a
sign-in in the browser (see [Approve on the command line](#approve-on-the-command-line)).
AI tools and agents never approve. Approve and reject have no MCP tool.

!!! note "One approve rule, no break-glass switch"

    One approve rule decides who may approve. MEHO does not read the
    install variable `APPROVAL_ALLOW_SELF_APPROVAL`: when it is still set,
    MEHO writes a warning at start. The Helm chart has no key for it. An
    Operator approves their own `safe`, `caution` and `dangerous` change;
    an Admin also their own `destructive` change.

This guide also covers the case where **you are the only operator.** A
solo deploy still has to be able to make changes that wait. This page
shows how one person approves their own change on purpose, the other
ways to clear the queue, and how to show an auditor which way your
deploy uses.

!!! note "Prerequisites"

    - A running backplane and a connected client —
      [the install trail](../install/index.md) and
      [Connect clients](../clients/index.md).
    - A registered target you can dispatch a write against —
      [Register targets and secrets](targets-and-secrets.md).
    - A session in one of the groups that may approve (see
      [Who may approve](#who-may-approve)). `read_only` sessions without
      the `approver` flag cannot decide.

## What you see when a write waits

Call an operation that needs approval — from the CLI, an agent, or the
operator console — and instead of a result you get a waiting request:

```bash
meho operation call vault-1.x vault.kv.put --target <vault-target> --params '{...}'
# → status: awaiting_approval
#   approval_request_id: 4b1c…
```

The waiting request has no side effect: nothing was written to the
target. It is now in the queue, which you can list and inspect:

```bash
meho approvals list                 # pending requests
meho approvals show <id>            # the waiting operation + its proposed effect
```

To act on it you **approve** or **reject** it, in the web interface or
on the command line. Both use one backplane path (same policy, same
audit row):

```bash
meho approvals approve <id>         # runs the waiting write now
meho approvals reject <id>          # terminal; the requester must ask again
```

After approval, the person who sent the request reads what the operation
printed with one command. Only that person can read it:

```bash
meho approvals result <id>          # the output of the approved run
```

The operator console shows the same queue at **`/ui/approvals`**: a
bell with the live pending count, a request-detail window with the
proposed effect, and Approve / Deny buttons. The window also says
whether you may approve the request, and why not. When you may not
approve a request, you may not deny it either: the window then shows no
Deny button.

A `linux.script.run` request shows the script and each `env` name with
its value. Read the `env` values as carefully as the script: some names
change what a tool runs (for example `TAR_OPTIONS` or `GIT_SSH_COMMAND`).
The run uses exactly these values; a call with other values needs a new
approval. Secrets do not belong in `env`. Send them in `secret_env`, as a
Vault path and field: the request shows only that reference, never the
secret. MEHO refuses a call with a secret-looking `env` name (for example
`DB_PASSWORD`) or value (for example a token or a password in a URL)
before it waits for approval. The `env` values are for the person who
approves: reads by an agent or a token show the `env` names only (the
MCP approval tools, `preview_operation`, and the REST approval reads of a
`linux.script.run` request with an agent, service or runner login).

When several requests belong to one change ticket and depend on each
other, approve them as a group, oldest first:

```bash
meho approvals approve --filter-work-ref <ticket> --in-order
```

Each step is an ordinary approval and runs at once. MEHO goes on to the
next step only when the run was OK. It stops at the first step that fails
or is refused, and names that step and the steps it did not run. At each
step it shows what the step does and asks you to type `yes` first. On the
command line, a step that runs a script gets no question: the run stops
at it and says to approve that request on its own, with
`meho approvals approve <id>`. In the console, filter the Pending tab to
the change ticket and use **Approve group in order**. The page asks for
no new sign-in between steps, also not for a `destructive` step. Two
kinds of step need a fresh sign-in: your own change of rights, and
an edit that turns approval off or lowers a risk level. When your sign-in is too old for it, the run stops there and shows **Sign in
again**. Sign in, then start the run again; the steps that ran OK are
skipped.

You can also approve several requests by id in one run:
`meho approvals approve <id> <id> ...`. The command shows each request
(what it does, the operation, the connector and its version, the target,
the risk level and the parameters) and asks you to type `yes` for each
one. Anything else skips that request. A request that runs a script gets
no question here: the command says to approve it on its own, with
`meho approvals approve <id>`. When you type the answers, the command
skips that request, and a request that is not pending, and goes on.
With answers from a pipe or a file, a run with several ids stops at the
first request it cannot ask: it prints every result so far and sends no
decision for that request or for the requests after it.

## Approve on the command line

**An approval needs only a normal session.** The web interface is the
normal place to approve. There, a signed-in person with the right role
clicks **Approve**: one click, also for a `destructive` operation. The
console asks for no new sign-in.

On the command line and REST, MEHO needs a sign-in made only for
approvals: this is how the command line gets your session. So
`meho approvals approve` opens your browser and asks you to sign in, with
your password (and the one-time code from your authenticator app when
your realm asks for one) or with a passkey
([how to add one](phone-and-laptop.md#sign-in-with-a-passkey)).

- One sign-in per run. It approves every request of the run, also
  several `destructive` ones.
- The command keeps the sign-in in memory for this one run. It never
  stores it.
- Your normal `meho login` stays as it is, but it never approves. An MCP
  token, an API token or an agent token never approves either.
- Reject needs no new sign-in, in the console or on the command line.

**Two approvals need a fresh sign-in:** approving your own change of
rights, and approving an edit that turns approval off or lowers a risk level. Your sign-in must then be at most 5 minutes old (an admin can
change the limit with `PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`). When it is
older, the request shows **Sign in to approve** instead of **Approve**:
click it, sign in, then open the request again and approve. When another
Admin approves your change of rights, a normal session is enough.

Without a browser (for example over SSH), the command prints the sign-in
link and stops. Approve in the console instead.

### When the approve needs your passkey

When the server setting `APPROVAL_PRESENCE_TOUCH` is `required`, a
`dangerous` or `destructive` request is approved only with a passkey
touch in the web console. `meho approvals approve` then opens **no**
sign-in for that request. It hands the approve over to the console:

1. It shows the request, a 6-character **match code** in large letters,
   a link to the touch page, and the same link as a QR code.
2. It opens the link in your browser when it can. You can also scan the
   QR code with your phone. Any device where you are signed in to the
   console works.
3. On the touch page, check that it shows the same match code. Type a
   reason there if you want one (`--reason` is not sent with the link),
   then click **Touch to approve** and touch your passkey.
4. The command asks MEHO every 3 seconds and prints how the request
   ended, the same way as any approve. It waits at most until the link
   has ended (`APPROVAL_PRESENCE_TOUCH_VALID_SECONDS`, 120 seconds by
   default) plus one minute.

The command exits non-zero when the request was not approved: someone
rejected it, it ended, or the link ended before the touch. Run it again
for a new link and a new match code. With `--no-wait` (one id only) it
prints the link and exits at once; check the request later with
`meho approvals show <id>`.

With several ids or `--in-order`, each such request gets its own link,
in order. `safe` and `caution` requests in the same run keep the
approval sign-in. Only the person who ran the command can use the link,
in their own tenant, while it lasts. Opening it starts nothing: the
touch starts when you click **Touch to approve**.

A run approval works the same way. When its operation list holds a
`dangerous` operation, `meho approvals runs approve` prints the match
code, a link to the run approval page of the console and the QR code,
and waits until the list is approved or the link ends. In the console,
**Approve** on such a list shows the match code and **Touch to approve**.
The touch names the list as it is: when the list changes before you come
back, MEHO does not approve. A list with only `safe` and `caution`
operations keeps the sign-in.

## Approving with a passkey touch

An admin can turn on a passkey touch for the approvals that matter most.
You then touch your passkey (Face ID, Touch ID, a fingerprint, Windows
Hello or a security key) right before you approve. The touch names the
one request you approve. Keycloak checks the touch. MEHO stores no
passkeys.

!!! note "Recorded or required"

    With `observe` the touch is **recorded, not required**. The sign-in
    check decides, as it does without the touch. A failed or skipped
    touch never blocks the approval: the audit row says what happened.
    With `required` the touch decides: a `dangerous` or `destructive`
    request, a change of rights, a standing grant change and a run
    approval list with a `dangerous` operation go through only with a
    good touch made for them.

### Which approvals ask for it

- An approve of a `dangerous` or `destructive` request in the
  approval window of the web console.
- Only while an admin has set `APPROVAL_PRESENCE_TOUCH` to `observe` or
  `required` (see [For admins: turn the touch on](#for-admins-turn-the-touch-on)).

With `required`, these need a touch too:

- A [change of rights](#changes-of-rights), at every risk level, also a
  `safe` or `caution` one. The rule that only an Admin approves it, in
  the web console, stays.
- Creating, raising or revoking a standing grant of a service or an
  agent. Only the console's **Permission grants** page
  (`https://<meho-host>/ui/grants`) runs this touch. The card shows the
  grant change and a match code. A REST call answers `401` with a link
  to that page, and the MCP tools refuse.
- Starting grants of an agent. When you register an agent principal or
  create or edit an agent definition, a starting grant pick that adds
  grants (`read-everything` or `read-targets`) is refused with
  `touch_required`: REST answers `401`, the MCP tools and the console
  show an error, and nothing is made. Start with `none`, then add the
  grants on the **Permission grants** page with your passkey.
- A run approval list that holds a `dangerous` operation (see
  [When the approve needs your passkey](#when-the-approve-needs-your-passkey)).

These approvals do not ask for a touch:

- `safe` and `caution` approvals (with `required`, except a change of
  rights).
- A reject, at any risk level.
- With `observe`: the in-order approve of a change ticket (**Approve
  step k and go on**), and an approve on the command line or over REST.
  These approve with the sign-in check only. With `required`, the
  in-order list stops at a `dangerous` or `destructive` step or a
  change of rights, and the
  command line hands the approve over to a touch link (see
  [When the approve needs your passkey](#when-the-approve-needs-your-passkey)).

### Approve in the console

1. Open the request on the approvals page and click **Approve**. The
   confirm step says "You will confirm with your passkey. The next step
   shows the match code." Type your reason and confirm.
2. The touch card opens. It shows the request: operation, connector,
   target, risk level and who asked. It also shows a 6-character
   **match code**. The match code names this request. It is good for
   120 seconds by default.
3. Check that the card shows the request you mean. The card also says
   what approving does: most requests run at once.
4. Click **Touch to approve**. Keycloak's sign-in page opens and asks
   for your passkey. Touch it on your device.
5. You come back to a result page. It shows where the request is now,
   and one sentence about the touch, for example "Keycloak confirmed
   your passkey touch."

If you cancel on the sign-in page, MEHO approves with the sign-in check,
and the audit row says the touch did not finish. With `required`, a
cancel or a failed touch approves nothing: click **Approve** again. If the match code has
run out when you click **Touch to approve**, the card comes back with a
new match code. Check it and click again.

**On your phone.** Open the console on the phone and approve there, as
above: the phone's passkey does the touch. A tap on the notification
of a waiting approval opens the approvals page
(see [MEHO on your phone and laptop](phone-and-laptop.md)).

**On the command line.** With `required`, `meho approvals approve`
prints a link to the touch page and a QR code for it (see
[When the approve needs your passkey](#when-the-approve-needs-your-passkey)).
With `observe` the command line runs no touch. To approve with a touch,
open the request in the console on any device where you are signed in:
`https://<meho-host>/ui/approvals`. A phone works best.

### Without a passkey

With `observe`, the touch card has a part for this. Use **Approve
without a passkey**: it is the normal approve, and the sign-in check
decides. The audit row then has no touch. With `required` the card has
no such button: add a passkey first, or ask another person to approve.

To add a passkey, open your account page,
`https://<meho-host>/auth/realms/meho/account`, and follow
[Add a passkey, once per device](phone-and-laptop.md#add-a-passkey-once-per-device).

### What the touch proves, and what it does not

The touch proves:

- a person was at a device that holds a passkey of **your** login, in
  the seconds before the approve;
- the touch was made for **this** request: a touch for one request
  does not count for another;
- the touch is new: each touch counts once, and an older sign-in does
  not count as a touch.

The touch does not prove:

- that you read the card. Check the request and the match code before
  you touch;
- that you are the only person with the device. Anyone who can unlock
  your phone or laptop can touch your passkey;
- that the change is safe. It records who approved, not whether the
  change is right;
- anything today about who may approve. The approve rule decides that,
  as before (see [Who may approve](#who-may-approve)).

With `required`, the `approval.decision` row of an approve records the
touch as the proof: its `approval_auth` block has the method
`passkey_touch`, a `presence` part (what Keycloak said about the touch)
and a `binding` part (the hash the touch was bound to, the request ids
and the touch's `challenge_id`). A grant change keeps the same parts in
`grant_touch` on its own audit row. There the touch is bound to the
grant change card you saw: `binding` has its `card_hash`, and
`request_ids` is `[]`.

An approve of a run approval list writes the same `approval_auth`
block on the `run_approval.approve` audit row. Its `binding` has
`request_ids: ["run_approval:<id>"]`. The `approval.decision` rows of
the requests the list later approves on its own do not carry the touch.

With `observe`, the `approval.decision` row of a console approve
with a touch has `presence_observe` in its `approval_auth` block:
`result` is `ok`, or the reason the touch failed, and `challenge_id`
names the touch. A touch that could not start (Keycloak did not answer,
or the person was over the limit) has a `not_started_...` reason. So an
auditor can tell an outage from a person who chose to approve without
a passkey.

### For admins: turn the touch on

**1. Set up Keycloak.** The built-in Keycloak has the touch level and
its login flow. On your own Keycloak (26.4 or newer),
`meho admin keycloak bootstrap-clients` makes them, or you add them by
hand. See [The passkey touch level](../install/keycloak-realm.md#the-passkey-touch-level)
and [On your own Keycloak](../install/keycloak-realm.md#on-your-own-keycloak).
People need a passkey on their devices too
(see [Sign in with a passkey](phone-and-laptop.md#sign-in-with-a-passkey)).

**2. Set the switch.** Set `APPROVAL_PRESENCE_TOUCH` with `extraEnv` in
your chart values, then restart MEHO:

```yaml
extraEnv:
  - name: APPROVAL_PRESENCE_TOUCH
    value: observe
```

| Value | What happens |
|---|---|
| `off` (default) | No touch. Nothing changes for anyone. A touch that started before is not accepted. |
| `observe` | A console approve of a `dangerous` or `destructive` request runs the touch. The touch is recorded; the sign-in check decides. |
| `required` | A `dangerous` or `destructive` request, a change of rights, a standing grant change and a run approval list with a `dangerous` operation go through only with a good touch made for them, in the console, over REST and on the command line. REST answers `401` with the link of the touch page. |

Any other value stops the start of MEHO with a message that names the
setting.
`GET /ready` shows the value as `approval_queue.presence_touch`.

`APPROVAL_PRESENCE_TOUCH_VALID_SECONDS` sets how long a match code is
good: default 120, from 30 to 600.

**3. Check the limits.** Every touch you start sends a prompt to a
phone or laptop, so MEHO limits each person in each tenant. The limits
count on every install, whatever the switch says.

| What is counted | Setting (chart key) | Default |
|---|---|---|
| Started passkey touches | `APPROVAL_TOUCH_START_LIMIT` (`config.approvalTouchStartLimit`) | 10 per `APPROVAL_TOUCH_WINDOW_SECONDS` (default 60) |
| Approve, reject and decide calls, over REST and in the console | `APPROVAL_DECIDE_LIMIT` (`config.approvalDecideLimit`) | 60 per minute |

A step over a limit changes nothing and says "Too many approval steps
in a short time. Wait a minute." A limit of `0` turns that one limit
off. Two people never share a counter, and a person in two tenants has
a counter in each.

## A second person is a second login

MEHO tells two people apart by their login: the login ID in the token.
It does not know when two logins belong to one person. So "a second
person" always means a second login. If one person has two logins, MEHO
treats them as two people. The approval card in the web console says the
same in one line.

## Who may approve

One approve rule decides. It reads your role from your signed login
token, never from a request field or a command-line flag, and the level
of the change as it is in force for that call (a high-risk target can
raise it). The roles come from the
[Keycloak realm setup](../install/keycloak-realm.md#step-5-create-the-three-groups).

| Your role | `safe` | `caution` | `dangerous` | `destructive` |
|---|---|---|---|---|
| Reader (`MEHO-Readers`, also with the approver flag) | no | no | no | no |
| Operator (`MEHO-Operators`) | yes | yes | yes | no |
| Admin (`MEHO-Admins`) | yes | yes | yes | yes |
| Platform Admin (`MEHO-Platform-Admins`) | yes | yes | yes | yes |

- It is the same for your own change, your own agent's change, any
  agent's change and another person's change.
- When MEHO knows nobody behind the agent or service login that asked,
  only an Admin or a Platform Admin approves it.
- A [change of rights](#changes-of-rights) inside MEHO: only an Admin or
  a Platform Admin, never an Operator.
- A Platform Admin approves in every tenant, whatever group they have
  there. MEHO counts a Platform Admin as the highest role in every
  tenant, so a Platform Admin who is in a tenant's Operator or Reader
  group approves every level there, also a change of rights.
- A reject asks every check that an approve asks: this rule, the rule
  for a [change of rights](#changes-of-rights) and the role that the
  operation needs. So a person who may not approve a request may not
  reject it. The same holds for turning down a pending run approval. To
  take back your own request, use `meho approvals withdraw <id>`.
- A tenant admin or a platform admin can make it stricter in the policy
  file (`approvals.levels`, `approvals.operations`), never looser.
- A few operations, for example registering a target, also need an admin
  as the approver.
- The request window of the web interface says who may approve a waiting
  request: the row **Who can approve** names the roles, for example "An
  Operator, an Admin or a Platform Admin.". `meho policy explain` shows
  the same list. For a change of rights the window also names the lowest
  role that may approve it. When nobody can approve a request (for
  example MEHO could not find the group a change is for, or a policy
  import has mistakes), the window says why and names no approver. Then
  send a new request.

Your own change still waits like any other. You then approve it, on
purpose: with a click in the web interface, or on the command line. The wait keeps three things: the approver sees exactly
what will run, sees what else is affected, and the audit log records who
approved, how and when.

When the rule does not let you approve, every surface refuses with a text
that names the rule and the roles that may approve, for example:

```text
approval_group_required: operator '<your-sub>' may not approve approval_request
<id>: You cannot approve this destructive change (rule
approve:operator_up_to_dangerous). Only an Admin or a Platform Admin may approve
it. They find it on the Approvals page of the web interface.
```

For your own change the REST answer starts with `self_approval_forbidden`.
That is a REST `403` (the command line prints it), and a disabled
**Approve** button in the console.

### A request of an agent counts as a request of the people behind it

An agent, an add-on (a service login) or a satellite runner does not ask
on its own. People set it up. So MEHO treats its request as a request of
the people behind it:

- who registered or owns the agent, add-on or runner;
- who gave one of its grants that are in force;
- who wrote or last changed its agent definition;
- who made one of its schedules, or an event source when a schedule waits
  for events;
- who started or handed over the runbook run it works on.

Only people count. An agent, add-on or runner login that set up, changed
or handed over something is never one of the people behind another login.

Such a person approves the request as their own agent's change: the table
above. A change of rights always needs an admin.

When MEHO knows nobody behind the login (for example a login made only in
Keycloak, or one that only other machine logins set up), only an Admin or a
Platform Admin may approve its requests.

The request shows these people: the request card and window in the web
interface ("Set up by ... Grant by ..."), `meho approvals show`
("Behind it:"), and the REST answer (`people_behind`) when a person asks.
For an agent, add-on or runner login, the REST answer leaves the two
fields out. When MEHO knows
nobody, they say "Set up by: not known".

Use an agent to run changes on a schedule. An agent is never a way to
approve your own change.

To take back your *own* pending request, withdraw it:
`meho approvals withdraw <id> [--reason TEXT]` (or
`POST /api/v1/approvals/{id}/withdraw`). The request then shows
"withdrawn by the sender", nobody can approve it, and the operation does
not run. A person, an agent or a service account can each withdraw its
own request.

<a id="changes-of-rights-need-another-admin"></a>

## Changes of rights

A change of rights is a change that can give someone more rights. For
such a change, these rules hold in every realm a Keycloak target
manages, not only in MEHO's own login realm:

- **Every call follows its risk level, also an admin's own call in the
  web console.** An admin is a tenant admin (`MEHO-Admins`) or a platform
  admin (`MEHO-Platform-Admins`). A change of rights is
  `dangerous` on a normal target, and `destructive` on a target marked
  high risk and inside MEHO. With the default policy every call of it
  waits: a click in the web console, a call with a token (the command
  line, REST and MCP), and a call of an agent, a service account or a
  hosted agent run. An admin who started the change in the web console
  approves the waiting request there (see the next point).
- **Only an admin approves a waiting change of rights, and only with a
  click in the web console.** The admin may be the person who asked.
  MEHO then records it as a self-approval. In MEHO's own login realm
  stricter rules hold (see below). The command line and REST do
  not approve a change of rights.
- **A change of rights asked by an agent follows the rule of the person
  behind it.** An admin who stands behind the agent, add-on or runner
  that asked (who set it up, owns it, or gave it a grant) may approve its
  change of rights in the web console, after a fresh sign-in, the same
  as their own change (a sign-in at most 5 minutes old). An Operator behind it never approves a change of
  rights. In MEHO's own login realm only a platform admin behind it may.
- An Operator cannot approve it.
- A standing grant or a run approval of a service account covers it
  only while it is `dangerous`, never on a target marked high risk or
  inside MEHO, and never a write in MEHO's own login realm.

Some changes of rights always wait, also for an admin in the web console:
a change that reads, writes or makes a credential (for example a new
password, a new user, or the realm settings with the mail password), a
change whose values carry a credential (for example a client update
with a new client secret), a `destructive` change, a `secret.move` with a
`keycloak:` side, and, outside MEHO's own login realm, a Keycloak write
that does not change one login or group (for example a new client scope
or protocol mapper, a change of a realm or a client, or turning a login
on).

When you may not approve such a change, MEHO answers "This is a change
of rights. Only an admin may approve it." On the command line and over
REST it answers "This is a change of rights. Approve this change of
rights in the web console."

These Keycloak writes are changes of rights:

- **Who has which role or group:** give a user a realm role or a role of
  a client, add a user to a group, or change the attributes of a group.
- **Who may sign in, and how:** create a user, change a user's user name
  or email, turn a login on, set a new password, remove a passkey or a
  one-time code, or set the steps a user must do at the next sign-in.
- **What a login token says:** create or change a realm or a client,
  create a client scope, or create or change a protocol mapper.
- **How strong a sign-in is:** set up MEHO's approval sign-in, the touch
  sign-in, or the step that skips the one-time code after a passkey.

The exact list, with the reason for each write, is in
[Writes that are changes of rights](https://github.com/evoila/meho/blob/main/docs/codebase/connectors-keycloak.md#writes-that-are-changes-of-rights).
A Keycloak write that only takes rights away (remove a user from a
group, turn a login off, delete) is not a change of rights. A few other
operations are changes of rights too, for example a policy import and a
change of an operation's category (see [the policy file guide](policy-file.md)).

### More rules for a change of one login or one group

A change that adds a login to a group, gives a login a role, changes a
user's details, removes a credential, or changes the attributes of a
group has more rules. They hold for an admin's call in the web console
and for the approval of a waiting request:

- An admin may change their own login, for example their own passkey or
  their own group. MEHO still refuses a Keycloak write that would lock
  out the user a target signs in with.
- MEHO must know which login and which group the change is for. When a
  user name or a group name could not be looked up, the change cannot
  run and the request cannot be approved. Send a new one.
- In MEHO's own login realm, the change needs a platform admin. The
  approval card says why when the change can give platform admin rights,
  or a role of Keycloak's `realm-management` client. For a group, MEHO
  checks what the group gives, not its name: the attribute
  `platform_admin=true` on the group or a parent group, a place under
  `/MEHO-Platform-Admins/`, or the realm role in
  `JWT_PLATFORM_ADMIN_ROLE_NAME`. A group MEHO cannot read counts too.
- In MEHO's own login realm, in `master` and in the target's admin realm,
  a platform admin approves every Keycloak write, and every `secret.move`
  that reads from or writes to one of these realms. A Keycloak admin in
  `master` can change every realm. The target's admin realm holds the
  login MEHO uses for that target. So the same rule holds there.
  This holds also for a write that sets only keys from a short list that
  cannot touch sign-in or rights: the display name of the realm
  (`keycloak.realm.update`), the name and description of a client
  (`keycloak.client.update`), and the first and last name of a user
  (`keycloak.user.update`). When a param names the realm,
  MEHO reads that realm from Keycloak and judges the name Keycloak answers
  with. When MEHO cannot read which realm a write changes, it counts as the
  login realm. The name of a new realm (`keycloak.realm.create`) may hold
  only plain ASCII characters: letters `a` to `z` and `A` to `Z`, digits,
  the space and the other ASCII signs except `/`, `\`, `?`, `#` and `%`.
  No letters with accents. When the name of one of these protected realms
  has a letter with an accent, every `secret.move` with a Keycloak source
  or sink on that target needs a platform admin. The approval card
  says why, in the row "Platform admin must approve". No standing grant
  and no run approval clears such a write: each call waits for a person.
  A person never approves a `secret.move` that sets the password of their
  own login.
- In MEHO's own login realm, every change of rights waits, also one
  that a platform admin asks for in the web console. This holds for every
  Keycloak write that is a change of rights there, also one that does not
  change one login or group, such as a protocol mapper, a client or realm
  change, turning a login on, or setting up the approval sign-in. Only a
  platform admin approves it. A tenant admin who is not a platform admin
  never approves it.
- In MEHO's own login realm, MEHO first refuses some writes that would
  break its own sign-in, before any wait. No approval lets them run, also
  not the approval of another platform admin. Make them by hand in the
  Keycloak admin console (see
  [Keycloak realm setup](../install/keycloak-realm.md)). MEHO refuses:
  - a delete (`keycloak.client.delete`) of a client MEHO signs in with;
  - a change (`keycloak.client.update`) of such a client, other than its
    name, its description, a new address that keeps the old ones, turning
    it on, or removing its own login flow (never on the approval clients);
  - a new protocol mapper (`keycloak.protocol_mapper.create`) on such a
    client, and a mapper change on a client scope that such a client uses;
  - a realm change (`keycloak.realm.update`) of other settings than names,
    mail, events, languages, turning the realm on and setting the browser
    login flow back to `browser`.
- In MEHO's own login realm, a write that MEHO lets through and that can
  change the sign-in MEHO asks for before an approval always waits, also
  for a platform admin in the web console. A platform admin approves it,
  and that may be the platform admin who asked. MEHO counts a
  client as one of these clients unless it read that client from Keycloak.
  These clients are the clients of the approval sign-in, the client of the
  console login, and the client MEHO uses for the Keycloak admin API
  (`KEYCLOAK_ADMIN_CLIENT_ID`). Such a write is:
  - a change (`keycloak.client.update`) of one of these clients that MEHO
    allows, or an update that sets the `clientId` of one of them on
    another client;
  - a new client (`keycloak.client.create`) with the `clientId` of one of
    these clients. MEHO compares the `clientId` without letter case;
  - a protocol mapper of the `acr`, `amr`, `auth_time` or `azp` claim or
    of the sign-in level, on another client or on a client scope;
  - turning the realm on, and setting the browser login flow back to
    `browser`.
- In MEHO's own login realm, in `master` and in the target's admin realm,
  one platform admin is enough. The platform admin who asked for a change
  may approve it in the web console, after a fresh sign-in. This holds
  whatever way they asked: in the web console, with a token (the command
  line, REST, MCP) or through their own agent. A change asked by an agent,
  an add-on or a runner may be approved by any platform admin, also one
  who stands behind that login. The decision record then shows
  `self_approved: true` and `approver_platform_admin: true`.
- A Keycloak write approved before this rule does not run: MEHO refuses it
  when the run starts, in every realm. Send the request again.

The approval is for the login and the group as they were when the request
was made. If a user name or a group name points at another account or group
when the approved change runs, the change does not run. The same happens
when the change now needs a stricter approval than the one it got. Send a
new request.

The decision record in the audit log names the login the change is for and
says whether it is the approver.

## When you are the only operator

On a team, a colleague approves your change. On a **one-operator**
deploy you are both the requester and the only person who could approve.
The approve rule lets you approve your own change: as an Operator up to
`dangerous`, as an Admin at every level.

1. Call the operation. The change waits, as every change does.
2. Open the request in the web interface (`/ui/approvals`). Check the
   proposed effect and, for a delete, the "what this destroys" card.
3. Click **Approve**, then **Confirm**. The console then says that you
   approved your own change.

On the command line, `meho approvals approve <id>` does the same after
its browser sign-in, and prints a line that says it was a self-approval. The
decision record shows `self_approved: true` and the rule that allowed it,
for example `approve:operator_up_to_dangerous`. A `destructive` change
needs an Admin. A change of rights needs an Admin and the click in the
web interface (see [Changes of rights](#changes-of-rights)).

In MEHO's own login realm, MEHO refuses some writes that would break its
own sign-in, before any wait (see [Changes of rights](#changes-of-rights)):
a delete of a client MEHO signs in with, most changes of such a client, a
new mapper on it, and most realm settings. No approval lets them run, also
not the approval of another platform admin: make them by hand in the
Keycloak admin console. Every other change of rights there needs a
platform admin, and one is enough. As a platform admin you approve your
own change of rights in these realms, also one you asked for with a
token, the command line, MCP or your own agent, and also a write that can
change the sign-in MEHO asks for before an approval. Only a `secret.move`
that sets the password of your own login needs another person: change
your own password on the login page instead. A second platform admin is
still good practice, in case the first one loses access.

To ask for a higher role at a level, make it stricter in the policy
file with an `approvals.levels` entry. A stricter role does not ask for
a second person: a person who has that role, for example an Admin, can
still approve their own request.

### No break-glass flag

MEHO does not read the install variable `APPROVAL_ALLOW_SELF_APPROVAL`,
and the Helm chart has no key for it. The approve rule above lets one
person approve their own change. Take the variable out of your install
settings: MEHO writes a warning at each start while it is set.

## A segregated approver

A different need is **separation of duties** — someone who may approve
other people's changes but may never run an operation. MEHO expresses
that in the code: a principal can carry an **`approver`** capability,
independent of its tenant role. With the flag a `read_only` login may
list and inspect waiting requests. It does not approve and does not
reject: a Reader approves nothing, also with the flag, and it is refused
`call_operation` outright. No role gives the flag today, and MEHO does
not read it from the `approver` claim of the token. Roles that customers
define come later. Today, put a person in `MEHO-Operators` or
`MEHO-Admins` to let them approve.

The flag gives only the read of the queue. It does not give the right to
read the *result* of a dispatch the login did not request. See
[Keycloak realm setup](../install/keycloak-realm.md#approve-only-principal).

## Permanent deletes are gated hardest

A permanent delete — a VM, a DNS record, a firewall rule, a secret —
runs on the most restrictive tier, `destructive` (the safety order is
`safe < caution < dangerous < destructive`). A destructive operation
runs in a fixed order: it is previewed, a person approves it, the
approval is bound to that exact preview, the system states exactly what
will be removed, and only then does it run — with the whole sequence
written to the audit log. Concretely:

- **The approval is bound to the preview.** The preview returns a hash
  of the exact resolved request. That hash is presented on the call and
  re-checked at approve time, so the approval is tied to the preview a
  human actually saw. If the parameters changed between preview and
  approval, the approve is refused.
- **The run checks the object again.** Right before an approved delete
  runs, MEHO reads the object once more and compares it with the approval
  card: the same id or key, or, for an object that has none, the same
  fields. If someone deleted the object and created a new one under the
  same name while the request waited, the run is refused and nothing is
  deleted. The same happens when the card said there was nothing to delete
  and an object with that name is there now, and when MEHO cannot read the
  object right before the run. The requester sends a new request, and the
  approver sees the new object. If the object is simply gone, the run
  reports it as already absent.
- **A blast-radius statement is mandatory.** A destructive operation
  cannot park without a block naming the object, its enumerated child
  objects, and how irreversible the change is. The console renders it as
  a "what this destroys" card above the request detail. An operation
  that cannot produce that statement cannot be parked at all — it fails
  closed.
- **Only an Admin approves a `destructive` delete.** An Admin or a
  Platform Admin approves it, also their own, on purpose, after checking
  the preview; an Operator never does. There are no per-system
  exceptions.
- **The record shows who decided.** The decision names the approver, so
  the audit answers "who signed off on this delete?" without inference.
- **An agent or an add-on can propose a delete.** An agent's delete
  waits for a person, who checks the preview and approves it. An add-on
  that signs in as a service principal previews the delete and calls it
  with the preview hash. The call waits for a person to
  approve it; no standing grant can approve it in advance. After approval
  the delete runs under the approver, and the add-on reads the result with
  `GET /api/v1/approvals/{id}/result`. Only the caller that started the
  delete can read that result.

## No delete grant

MEHO makes no delete grant. A delete waits by its risk level, like every
other call, and no standing grant covers a `destructive` call. MEHO does
not read the install variables of the old sandbox mode
(`MEHO_SANDBOX_MODE`, `MEHO_SANDBOX_MODE_CONFIRM`,
`MEHO_SANDBOX_DELETE_GRANTS_FROM_API`): take them out of your install
settings, MEHO writes a warning at each start while one is set. For a
test install, use test mode (below).

## Test mode: one switch for a test install

Test mode is for a test install only. It is off by default and holds for
the whole install. With it on, one robot login approves waiting requests
in the web console, by the robot's own rules. MEHO gets no new way to
approve: an agent still cannot approve through MCP, REST or the CLI.

!!! danger "Never on an install that reaches real systems"
    With test mode on, a robot decides what runs. Use it only on an
    install whose systems you can throw away.

Turn it on in the Helm values and restart:

```yaml
config:
  yoloMode:
    enabled: true
    robotSub: "<the sub of the robot's Keycloak user>"
```

(environment variables `YOLO_MODE=true` and `YOLO_MODE_ROBOT_SUB`). MEHO
refuses to start when test mode is on and no robot login is named.

What changes, and what does not:

- The robot login approves and rejects every waiting request in the web
  console with its session, also its own change of rights or of the
  policy: no fresh sign-in is asked from it for its own change. The
  approve of an edit that turns approval off or lowers a risk level asks the robot for a fresh
  sign-in, as it asks every person: its session's sign-in must be at most
  5 minutes old, else the request stays waiting and shows **Sign in to
  approve**. The audit row of the approve or reject says so:
  `approval_auth.test_mode_robot: true`,
  `approval_auth.method: test_mode_robot_session` and
  `rule: test_mode:robot_approval`.
- The robot login keeps its role. A robot login with the Reader role
  cannot approve. The rules of [Who may approve](#who-may-approve) hold.
- A direct console run of a dangerous setting (for example turning
  approval off) still asks the
  robot login for a fresh sign-in.
- Every other person keeps every sign-in rule.
- A decision made on someone else's instruction (`Instructed-by:`) is
  allowed.

How you see that test mode is on:

- The web console shows a red banner on every page.
- `meho status` and `meho login` print a warning.
  `meho status --json` shows `yolo_mode` only while test mode is on.
- MCP sessions get a warning block in the server instructions.
- `GET /api/v1/health` shows `yolo_mode: "on"`.
- Each start writes one `test_mode.on` audit row and one warning log line.

To turn test mode off, set `config.yoloMode.enabled: false` and restart.
Nothing is stored, so you can turn it on again the same way.

## Proving who approved

On the audit ledger, every approval is an `approval.decision` row with:

- **`self_approved`**: `true` when you asked, or you are one of the
  people behind the agent or add-on that asked;
- **`approval_rule`**: the rule that allowed it, for example
  `approve:operator_up_to_dangerous`, `approve:admin_all` or
  `approve:stricter_level`;
- **`approver_role`** and **`approver_relation`** (`own`, `own_agent`,
  `any_agent`, `other_person` or `unknown_requester`);
- the block **`approval_auth`**: how the person proved they were present,
  `channel` (`web` or `rest`) and `method` (`fresh_sign_in` or
  `one_time_code`).

## Deciding on someone else's written instruction

Sometimes you approve or reject a request because another person told
you to, in writing. You still decide as yourself. MEHO records who told
you, their exact words, and where the work is tracked.

End your reason with three lines, after a blank line:

```bash
meho approvals approve 4b1c… --reason "Ran the cleanup in the change window.

Instructed-by: lead@example.com
Instruction: \"please run the cleanup tonight\"
Refs: #12, CHG-9"
```

- **Instructed-by:** the person who told you (their login or email).
- **Instruction:** their words, in quotes, exactly as they wrote them.
- **Refs:** the issue or change ticket, comma-separated.

!!! warning "Only while test mode is on"
    MEHO refuses a decision made on someone else's instruction unless
    test mode is on (see [Test mode](#test-mode-one-switch-for-a-test-install)).
    You must decide on your own judgement. No request can change it.

    When test mode is off, MEHO answers with a 403 error whose message
    starts with `delegated_decision_forbidden:`. The request stays pending.
    Remove the three lines and decide yourself, or ask the person who
    instructed you to decide. MEHO also writes a WARNING log event named
    `approval_delegated_decision_refused`.

The same lines work in the console reason box and in the REST
`reason` field.

If you write `Instructed-by:` but leave out `Instruction:` or `Refs:`,
MEHO refuses the decision with a 422 error and the request stays
pending. Add the missing line and try again. A reason can be at most
2000 characters.

**Where it shows up afterwards:**

- `meho approvals show <id>` prints `Instructed by`, `Instruction` and
  `Refs` under `Reviewed by`.
- The console shows the same three lines on the decided request.
- The audit log keeps your full reason. The decision row also has a
  `delegation` block with the three values, and the backplane writes a
  WARNING log event named `approval_delegated_decision`.

## Which one should I use?

| Situation | Use |
|---|---|
| Solo deploy, a change up to `dangerous` | You approve your own change on purpose, as an Operator or an Admin |
| Solo deploy, a `destructive` change | You approve it as an Admin |
| Solo deploy, a change of rights | **Admin**: ask for it, then approve your own waiting request in the web console. See [Changes of rights](#changes-of-rights) |
| More than one operator | Anyone the approve rule lets; for a `destructive` change, an Admin; for a change of rights, an admin in the web console |

## Troubleshooting

**`approve` returns `self_approval_forbidden` or
`approval_group_required`.** The approve rule does not let your role
approve this change at its level. The text names the rule and the roles
that may approve. Ask one of them to approve it on the Approvals page of
the web interface. When MEHO knows nobody behind the agent or add-on that
asked, only an Admin or a Platform Admin may approve it.

**`approve` returns `rights_change_required`.** The request is a change
of rights. When the answer says "Approve this change of rights in the web
console.", you approved on the command line or over REST: open the request
on the Approvals page of the web console and approve it there. When the
answer says "Only an admin may approve it.", you are not an admin in this
tenant: ask an admin. No role, risk level or setting changes this
(see [Changes of rights](#changes-of-rights)).

**The Approve button is greyed out in the console, and there is no Deny
button.** The request window says why: you may not approve this request,
and who may approve it. A reject asks the same checks as an approve, so
you may not deny it either. To take back your own request, use
`meho approvals withdraw <id>`.

**`reject` returns a 403 with a reason.** The answer starts with the
check that refused: `approval_group_required` or
`self_approval_forbidden` (the approve rule; the text names the roles
that may decide), `role_floor_required` (the operation needs a higher
role) or `rights_change_required` (a change of rights: only an admin,
in the web console). The request stays pending. Ask a person who may
approve it, or take back your own request with
`meho approvals withdraw <id>`.

**`approve` fails with `approval_sign_in_required`.** The command line
or REST call did not come with a person's sign-in made for approvals: a
stored `meho login` token, an MCP token or an API token never approves.
Run `meho approvals approve <id>` in a terminal where a browser can
open, and sign in when asked. If it still fails right after you signed
in, the realm is not set up for it yet: see
[Keycloak realm setup, Step 2](../install/keycloak-realm.md#step-2-create-the-public-meho-cli-client).
Or approve in the console.

**`approve` fails with `fresh_sign_in_required`.** You approve your own
change of rights, and your sign-in is older than 5 minutes. Sign in
again, then approve.

!!! tip "When a guide and your deploy disagree"

    These guides are written against the product version this site
    version documents (see the version selector). If a command or error
    message differs on your deploy, check that your CLI and backplane
    versions match the docs version you are reading — then
    [file a docs issue](https://github.com/evoila/meho/issues): a guide
    a fresh user cannot execute verbatim is a bug.
