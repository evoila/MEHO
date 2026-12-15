# Who is calling: person, personal agent, service agent

Every call to MEHO comes from someone or something. Who calls decides
whether a call runs at once or waits until a person approves it.

This page says:

- which kinds of caller MEHO knows;
- how MEHO tells them apart;
- what runs at once for each kind today.

## The simple rule

- **Person:** a human who signed in to the web console. Only the web
  console runs a call at once as a person's own decision.
- **Personal agent:** a tool that uses a person's own login. Examples:
  an AI assistant, a script, the `meho` command line. It needs no setup.
  It can never do more than the person may do.
- **Service agent:** an identity that was created for a machine. It has
  its own grants (rights given to it in advance). An agent login and a
  service account also have their own login. A hosted agent uses its own
  login in the runs that MEHO starts on its own (by the scheduler). A
  service agent runs without a person watching.

MEHO cannot see whether an AI or a script uses a machine identity. So
both get one name: service agent. The grants of the identity say what
it may do.

!!! note "The names decide since release 0.50"

    The three names come from the decision record
    [The custom policy model](https://github.com/evoila/meho/blob/main/docs/decisions/2026-11-25-custom-policy-model.md).
    Since release 0.50, MEHO decides every call by the risk level in
    force and the kind of caller. The table below shows the default
    policy. An admin's agent rules in the policy file can let agents do
    more (see [The policy file](policy-file.md)).

## The kinds of caller

MEHO refuses some calls at once, with no approval request. Examples:
a person's role is lower than the role the operation needs
(registering a target needs `tenant_admin`),
or the operation's own check of who may ask says no (for example an
agent or an Operator who asks to sign a tool out). The table is about
calls the caller may make.

| Who calls | How MEHO knows | What runs at once with the default policy | Name |
|---|---|---|---|
| A person in the web console | The person signed in to the web console. Only the console's own sign-in marks a call as "web console". No token can do that. | `safe` and `caution`. `dangerous` and `destructive` operations wait. A change of rights waits also when an admin starts it with a click in the web console; the admin approves it there. See [Changes of rights](approvals-and-break-glass.md#changes-of-rights). | person |
| A person's tool: MCP (for example an AI assistant), the `meho` command line, or REST | The person's own login, used by a tool. The token comes from the person's own sign-in. | Only `safe` operations. Agent rules for `personal_agent` can let `caution` or `dangerous` run, but never above the person's role: Reader `safe`, Operator `caution`, Admin `dangerous`. | personal agent |
| An agent login | An identity that an admin registered for an AI agent (`meho agent-principal register`). It has its own login and its own grants. | Only `safe` operations. Agent rules for `service_agent` can let `caution` or `dangerous` run. A call that no grant covers is refused, also a `safe` one. A grant with the verdict `deny` refuses the call. A grant never lets more run than the policy allows. | service agent |
| A service account | An identity for a program that is not an AI, for example a build pipeline. It has its own login. | Only `safe` operations, unless agent rules for `service_agent` let more run. A waiting `caution` or `dangerous` call runs when a standing grant covers it, or when a person approved the operation list of this automation run (a run approval). A person can limit the targets a service account may read. Then MEHO refuses each call of that account that would run at once on a target outside the limit, unless a grant or a run approval covers it. A call with no target is refused the same way when the limit has no "no target" entry. | service agent |
| A hosted agent run (experimental) | MEHO runs the agent on its own server. A run started by hand (`meho agent run`) acts for the person who started it. MEHO asks for the agent and for that person, and the stricter answer wins. A run that MEHO starts on its own (by the scheduler) uses the agent's own login, as in the agent login row. See [Who the grants apply to](hosted-agents.md#who-the-grants-apply-to). | Only `safe` operations, unless agent rules for `service_agent` let more run. A call that no grant of the agent covers is refused, also in a run started by hand. | service agent |

For every kind of caller:

- `destructive` always waits for a person. No grant covers it.
- An operation named under `approvals.operations` of the policy file
  always waits.
- A call whose input makes it a delete counts at least as `dangerous`.
- Some calls wait for a person on every call, and no agent rule, no
  standing grant and no run approval covers them: a call that sets a
  parameter marked "wait when set"; a call that handles a credential by
  its input (for example a read inside a guest machine, a console, or a
  read of stored secrets through a generic call); and an operation that
  its connector marked "a person approves each call".
- An imported operation whose facts nobody confirmed waits on every
  call, until a person confirms its group.

### When approval is turned on or off for one operation

Since release 0.50, an edit of one operation stores only a risk level.

- "Approval on" is stored as a raise of the risk level to `destructive`.
  Every call of the operation then needs a person. A `destructive` call
  must send the hash of its preview, so a call of an operation that has
  no preview with the "what else is affected" part is refused while the
  raise is there. The upgrade converted the earlier edits the same way.
- "Approval off" stores nothing. It ends the raise to `destructive` of
  the same scope, with the checks of who may do that. The upgrade cleared
  every earlier "approval off" edit.

To make an operation wait for a person without that raise, name it under
`approvals.operations` of the policy file.

## Rules for every kind of caller

- A person approves in the web console, or on the command line after a
  sign-in in the browser. See
  [Approve on the command line](approvals-and-break-glass.md#approve-on-the-command-line).
- The person needs the role Operator or higher. A person with the role
  `read_only` cannot approve, also with the approver flag.
- An Operator approves `safe`, `caution` and `dangerous` changes, also
  their own. Only an Admin or a Platform Admin approves a `destructive`
  change. For an approve, a Platform Admin counts as the highest role in
  every tenant.
- A change of rights is approved only by an admin, and only with a click
  in the web console. This also holds for a change of rights that waits.
  See [Changes of rights](approvals-and-break-glass.md#changes-of-rights).
- An agent, a service account and a runner never approve, on no path.
  Approve and reject have no MCP tool.
- A `destructive` operation always waits for a person, for every caller.
  No grant covers it.
- MEHO shows a secret value only on a page of the web console, to a
  person who signed in again at most 5 minutes before. A call that asks
  to show hidden values (`reveal_secret`) from a person's token, a
  service account or an agent is refused and does not run, also in a
  hosted agent run. An agent login and a service login never get a
  value. In the web console, whether a person must approve first follows
  from the risk level of the call. See
  [Where MEHO shows a secret value](../can-do/hidden-secrets.md#where-meho-shows-a-secret-value).
- A read that hides every value follows the normal rules.
- Who may approve which request is in
  [Who may approve](approvals-and-break-glass.md#who-may-approve).

## A runner is none of these

A runner is a program that runs checks in a network that MEHO cannot
reach ([Satellite gateway](satellite-gateway.md)). It has its own login
(`meho runner-principal register`). It reaches only a few routes of its
own. It has none of the three names.

## See who called

Every operation call writes an audit row
([Audit forensics](audit-forensics.md)).

- `principal_sub` names the login that called.
- In a hosted agent run started by hand, `principal_sub` names the
  person who started the run and `actor_sub` names the agent.
- In a hosted agent run that MEHO starts on its own (by the scheduler),
  `principal_sub` names the agent and `actor_sub` is empty.
- With the setting `AUDIT_CLIENT_IDENTITY` on, the `client` block is on
  the row of each REST request, each operation call and each approval
  decision. It holds the login client (`azp`), the channel (`web` or
  `token`) and the kind of login.
- With the same setting on, MEHO writes one row when a new MCP session
  starts and the caller has chosen a tenant. The row holds the name and
  version that the tool sends about itself. They are empty when the tool
  sends none.
- The audit row names the kind of caller in `caller_kind`: `person`, `personal_agent`, `service_agent`,
  `runner` or `system` (MEHO's own work). The row of a personal agent
  also has the block `caller`: the login client (`azp`) and, in an MCP
  session, the tool name. The tool name is what the tool reports about
  itself. A waiting request and its approval card name the kind too.
