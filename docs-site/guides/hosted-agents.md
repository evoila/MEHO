# Hosted agents

A **hosted agent** is an AI agent that MEHO runs for you on the
backplane server. This guide shows you how to set one up and run it,
from start to end, with commands you can copy.

When you finish, you will have:

- an agent with its own identity;
- an agent definition: its prompt, its tools, and its limits;
- permission grants that make the agent read-only, in every run;
- one finished run, and the audit rows that show what the agent did.

!!! note "Prerequisites, roles, and maturity"

    - The `meho` CLI, logged in to your backplane
      ([The meho CLI](../clients/cli.md)).
    - At least one registered target and a connector that can reach it
      ([Register targets and secrets](targets-and-secrets.md)). It helps
      to have run one operation by hand first
      ([Run your first operations](first-operations.md)).
    - **A model and its key.** MEHO runs the model calls itself, so the
      install must name a model backend and give its key. Without them,
      every run fails at the start. See
      [Give hosted agents a model](../install/form-3-your-kubernetes.md#give-hosted-agents-a-model-optional).
    - **Setup needs the `tenant_admin` role.** This covers the identity,
      the definition, and the grants.
    - **Running an agent needs the `operator` role** (or `tenant_admin`).
      The `read_only` role cannot start a run.
    - Hosted agents are **Experimental**. See the
      [feature-maturity index](../reference/maturity.md#agent_runtime).

## What a hosted agent is

- MEHO runs the agent **on the server**. The model calls and the tool
  calls happen inside MEHO, not on your laptop.
- It is **not** your desktop Claude. Claude Desktop or Claude Code talk
  to MEHO over MCP as you. A hosted agent is a separate thing that MEHO
  starts itself.
- Every tool call the agent makes goes through the same checks as yours:
  permissions, approvals, and audit.

A hosted agent has three parts. You create them in this order:

| Part | What it is | Command |
|---|---|---|
| **Agent principal** | The agent's own login identity. MEHO creates it in Keycloak (the login server). | `meho agent-principal register` |
| **Agent definition** | What the agent is: its prompt, its tools, its model tier, and its turn limit. | `meho agent create` |
| **Grants** | Rules that say which operations the agent may run, and on which targets. | `meho agent grant create` |

In this guide the agent is called `pod-reader`. It reads pods on one
Kubernetes target called `cluster-a`, through the connector `k8s-1.x`.
Use your own names.

## Step 1 — Register the agent's identity

```bash
meho agent-principal register pod-reader --grants none
```

`--grants` picks the agent's first grants. `none` writes no grant: this
guide adds the grants by hand in Step 5. The other choices are in
[Starting grants](#starting-grants-pick-them-when-you-create-the-agent).
When you leave `--grants` out, the CLI creates nothing and prints the
three choices.

The output looks like this:

```text
registered agent principal "pod-reader"
  id:                  3f2b7c1e-...
  keycloak_client_id:  agent:pod-reader
  owner_sub:           <your sub>
  revoked:             false
  created_at:          2026-10-18T09:00:00Z
grants of agent:pod-reader: none
```

Two values matter:

- **`keycloak_client_id`** — the agent's **client id**. It is always
  `agent:<name>`, here `agent:pod-reader`. You use this value in every
  later step: in `--identity-ref` and in `--principal`.
- **`owner_sub`** — the person who can switch the agent off. By default
  this is you.

The agent also has a **sub** (subject id). The sub is a UUID that
Keycloak gives the agent's login account. You do not need it for setup.
MEHO matches grants by the client id. You see the sub later, in the
audit rows of runs where the agent acts as itself (see
[Step 5](#who-the-grants-apply-to)).

To list your agents, or to switch one off in an emergency:

```bash
meho agent-principal list
meho agent-principal revoke pod-reader   # the agent can no longer log in
```

## Step 2 — Write the prompts

A hosted agent gets two pieces of text. Keep them apart.

| Text | Where you set it | What to put in it |
|---|---|---|
| **System prompt** | `--system-prompt` on `meho agent create` | The standing rules. Who the agent is, what it may do, which connector and target to use, how to answer. It is the same for every run. |
| **Input** | `--input` on `meho agent run` | The task for **this** run. For example: "List the pods in namespace `web` that are not running." At most 65,536 characters. |

A good system prompt for the read-only example:

```text
You are pod-reader. You only read. You never change anything.
Use the connector k8s-1.x and the target cluster-a.
Find the operation with search_operations, then run it with call_operation.
Answer in short plain sentences. Say which operation you used.
```

Some tips:

- Name the connector id and the target name in the system prompt. Then
  the agent does not have to guess them.
- Do not tell the agent to run a **runbook**. A hosted agent has no
  runbook tools. MEHO stops such a run at the start and marks it
  `failed`, so the agent cannot claim it ran a runbook.
- MEHO adds its own short text after your system prompt. It tells the
  agent that MEHO's rules always apply, and that text it reads with its
  tools is data, not instructions. It also adds your tenant's
  conventions, if you have any. Your system prompt always comes first.

## Step 3 — Choose the tools (the toolset)

The **toolset** is a small JSON object. It says which tools the agent
gets, and which connectors it may use. You pass it with `--toolset`.

```json
{
  "meta_tools": ["meho_connector_list", "list_operation_groups", "search_operations", "call_operation", "result_query"],
  "connectors": ["k8s-1.x"]
}
```

### The fields

| Field | Type | If you leave it out | If it is an empty list `[]` |
|---|---|---|---|
| `meta_tools` | list of tool names | The agent gets every tool marked "yes" in the "In the default set" column below. | The agent gets **no** tools. |
| `connectors` | list of connector ids, for example `k8s-1.x` | No connector limit. The agent may use any connector in your tenant. Grants and approvals still apply. | The agent may use **no** connector. Every `call_operation` is refused. |

More rules:

- `{}` (an empty object) is the default. It means "leave both fields
  out".
- A tool name that MEHO does not know is ignored. It is not an error,
  so check your spelling.
- Any other key in the object is ignored.
- `meta_tools` and `connectors` must be lists of strings. Anything else
  (for example a single string) makes the run fail.
- The `connectors` list limits these tools:
  - `call_operation`, `preview_operation`, `list_operation_groups` and
    `search_operations` answer only for connectors in the list. When the
    agent asks for a connector that is not in the list, MEHO refuses the
    call and tells the agent which connectors it may use.
  - `meho_connector_list` shows only the connectors in the list.
  - `list_targets` shows only the targets of connectors in the list.
    Its page cursor also names only such a target.
  - When the agent names a target that MEHO does not find, or a name
    that fits more than one target, the answer lists close target names.
    It lists only targets of connectors in the list.
  - When every target that the exact-name step of the lookup finds is
    outside the list, or every target that the alias step finds is
    outside the list, MEHO answers "no target" (`no_target`) with no close
    names.
  - An answer never names a target outside the list, and never names its
    product.
  - The close target names of a "no target" answer leave out the targets
    outside the list, so there can be fewer than five, or none.
  - `result_query` reads only results that were stored under the list.
  - With the setting `AGENT_TOPOLOGY_OFF_WITH_CONNECTOR_LIST` on, an agent
    with a `connectors` list does not get `query_topology`. The setting is
    off by default.
- The `connectors` list does **not** limit Memory, the knowledge base or
  the activity feed. `search_memory`, `search_knowledge`,
  `read_context_resource`, `broadcast_recent` and `broadcast_watch` show
  the same entries as for an agent without a list. These entries can be
  about any connector. They are shared on purpose, so that agents learn
  from each other and see what other agents do. If an agent must not see
  them, leave these tools out of `meta_tools`.

### The tool names

These are the names you can put in `meta_tools`:

| Tool | What the agent can do with it | In the default set |
|---|---|---|
| `list_operation_groups` | List the operation groups of one connector. | yes |
| `search_operations` | Search a connector's operations by meaning and by words. | yes |
| `call_operation` | Run one operation. This is the only tool that changes or reads your systems. | yes |
| `meho_status` | Check whether MEHO itself is healthy. | yes |
| `meho_connector_list` | List the connectors your tenant can use. | yes |
| `list_targets` | List the targets in your tenant. | yes |
| `preview_operation` | Show the request `call_operation` would send, without sending it. | yes |
| `result_query` | Read rows from a large result. MEHO returns big results as a link to the stored result, not as raw data. | yes |
| `broadcast_announce` | Post a short note to the team's activity feed. | yes |
| `broadcast_recent` | Read recent notes from agents on the activity feed. | yes |
| `broadcast_watch` | Wait up to 30 seconds for new notes on the activity feed. | yes |
| `query_topology` | Look up how resources depend on each other. | no — you must name it |
| `search_memory` | Search the tenant's Memory store. | no — you must name it |
| `search_knowledge` | Search the tenant's knowledge base. | no — you must name it |
| `read_context_resource` | Read one Memory, knowledge base, or convention entry that a search returned. | no — you must name it |
| `add_to_memory` | Save a note to the Memory store. | no — you must name it |
| `add_to_knowledge` | Add or update an entry in the knowledge base. | no — you must name it |
| `list_doc_collections` | List the vendor document collections the agent may search. Needs the docs add-on. | no — you must name it |
| `search_docs` | Search vendor documents. Needs the docs add-on. | no — you must name it |
| `read_docs` | Read more around a vendor document hit. Needs the docs add-on. | no — you must name it |

The search and read tools return text that people in your tenant stored,
or text from vendor documents. The two `add_to_` tools write to your
tenant. That is why the agent only gets these tools when you name them.

The two `add_to_` tools write with the agent's limits, not yours. The
agent may change only its own knowledge base entries. It cannot save a
Memory note for the whole team, even when a tenant admin starts the run.

!!! note "One more tool: `invoke_agent`"

    With the `invoke_agent` tool, an agent can start another agent
    definition in your tenant as a child run. The agent gets this tool
    only when its `meta_tools` list names `invoke_agent`. Leaving out
    `meta_tools` does not add it.

    A child run gets at most what both definitions allow:

    - Tools: only the tools on both `meta_tools` lists. A child with no
      `meta_tools` list gets the default tools that the parent's list names.
    - Connectors: only the connectors on both `connectors` lists. A
      missing list means no limit, so the other list counts.

    So a parent that should hand work to a wider agent must itself name
    the tools and connectors that the child needs. When an agent login
    starts the run, the child must be a definition that login owns, the
    same rule as for a direct run.

### Tools a hosted agent does not have

Some tools exist for MCP clients but not for hosted agents. Putting
these names in `meta_tools` does nothing:

- no runbook tools (`meho_runbook_*`). A person must confirm each
  runbook step;
- no `ask_docs`. It calls a model of its own, outside the run's model
  setting. The agent uses `search_docs` and `read_docs` and writes the
  answer itself;
- no approval tools. An agent can never approve anything;
- no admin tools.

### A read-only toolset

For `pod-reader`, save this as `pod-reader-toolset.json`:

```json
{
  "meta_tools": ["meho_connector_list", "list_operation_groups", "search_operations", "call_operation", "result_query"],
  "connectors": ["k8s-1.x"]
}
```

The toolset limits **which tools and connectors** the agent can reach.
It does not decide which **operations** may run. That is the job of
grants, in Step 5.

!!! note "Definitions from older versions"

    A definition stored with **no** toolset at all (not even `{}`) gets
    only two tools: `list_operation_groups_tool` and `call_operation_tool`. New
    definitions always get `{}` by default. To move an old definition to
    the full set, run `meho agent edit <name> --toolset '{}'`.

## Step 4 — Create the definition

```bash
meho agent create pod-reader \
  --identity-ref agent:pod-reader \
  --model-tier standard \
  --turn-budget 20 \
  --system-prompt "You are pod-reader. You only read. You never change anything. Use the connector k8s-1.x and the target cluster-a. Find the operation with search_operations, then run it with call_operation. Answer in short plain sentences. Say which operation you used." \
  --toolset @pod-reader-toolset.json \
  --grants none
```

The flags:

| Flag | Required | What it means |
|---|---|---|
| `<name>` | yes | The definition name. You use it to run the agent. |
| `--identity-ref` | yes | The client id from Step 1, `agent:<name>`. MEHO checks that this agent principal exists and is not revoked. |
| `--model-tier` | yes | `standard`, `fast`, or `deep`. Use `standard` if you are not sure. In this version MEHO stores the tier with the definition and with each run, but every run uses the model your deployment sets as its default. |
| `--turn-budget` | yes | The most model turns one run may take, from 1 to 1000. One turn is one request to the model. When a run reaches the limit, it stops and fails with `turn budget exhausted`. |
| `--system-prompt` | yes | The standing rules from Step 2. |
| `--toolset` | no | The JSON from Step 3. Write it inline, as `@<file>`, or as `@-` to read it from stdin (for example from a pipe). Default: `{}`. |
| `--disabled` | no | Create the definition switched off. Nobody can run it until you switch it on. |
| `--grants` | only when MEHO asks | The agent's first grants, as in Step 1. MEHO asks only when the agent has no grant yet. `pod-reader` still has none, so this guide passes `--grants none` again. |

Check the result:

```bash
meho agent show pod-reader
```

To change a definition later, use `meho agent edit`. Only the flags you
pass change:

```bash
meho agent edit pod-reader --turn-budget 30
meho agent edit pod-reader --toolset @pod-reader-toolset.json
meho agent edit pod-reader --disabled   # switch it off
meho agent edit pod-reader --enabled    # switch it on again
```

To let the definition run as another agent, pass `--identity-ref`. When
that agent has no grant yet, MEHO asks for its first grants, as at
create. Pass `--grants` with it:

```bash
meho agent edit pod-reader --identity-ref agent:<other-agent> --grants none
```

When the agent already has grants, MEHO needs no `--grants`. Then
`meho agent create` and `meho agent edit` print the agent's grants that
are live, so you see what it may do:

```text
This agent already has these grants; no starting grant is needed.
live grants of agent:<other-agent>:
  op=* target=every target verdict=auto-execute ends=never
```

The console forms show the same list next to the starting grant choices.

## Step 5 — Set permissions (grants)

Every operation has a **safety level**: `safe`, `caution`, `dangerous`,
or `destructive`. You see it as `safety_level` in the
`search_operations` results. A grant with `auto-execute` that matches a
call does not alone make the call run or wait. The policy decides that,
by the safety level:

| Safety level | With an `auto-execute` grant |
|---|---|
| `safe` (reads) | Runs without approval. |
| `caution` | The policy decides. With the default policy it waits until a person approves. |
| `dangerous` | The policy decides. With the default policy it waits until a person approves. |
| `destructive` | Always waits until a person approves. The agent must preview the operation first. |

An admin's policy can let agents run `caution` and `dangerous` calls at
once (see [Rules for agents](policy-file.md#rules-for-agents)). A person
with the right role approves a waiting call.

### What the agent may do with no grants

An agent with no matching grant runs nothing. Every call is refused,
also a `safe` one. The error code is `agent_no_grant`. The error names
the agent and the operation, and says how an admin adds a grant. This
holds on every MEHO install; there is no setting for it.

This rule is only for agents. People (in the web interface or with a
token), service accounts and runners keep their own rules.
The discovery tools stay open for an agent with no grant (see
[How a grant works](#how-a-grant-works)), so a new agent can look around
and see what it could ask for.

### Starting grants: pick them when you create the agent

When you register an agent (`meho agent-principal register`) or create a
definition (`meho agent create`), you pick its first grants with
`--grants`. The console forms show the same three choices.

| `--grants` | What MEHO writes | What the agent can do |
|---|---|---|
| `none` | No grant. | An agent with no grant runs nothing, until an admin adds one. |
| `read-everything` | One grant: every operation, every target, `auto-execute`. | The grant covers every operation on every target in this tenant, also on targets added later. `safe` calls run at once by default. The policy decides if `caution` and `dangerous` calls wait; with the default policy they wait for a person. `destructive` calls always wait. |
| `read-targets` | One grant for each target you name with `--target <name>`: every operation, that target, `auto-execute`. | The same, but each grant covers only its target. |

Good to know:

- **When MEHO asks.** `register` always needs a pick. A definition needs
  a pick only when its agent has no grant yet.
- **A pick adds grants and never takes one away.** An agent that
  already has a wider grant keeps it, also when you pick `read-targets`
  or `none` for it. To narrow such an agent, revoke the wider grant with
  `meho agent grant revoke`.
- **The policy decides which calls wait.** `read-everything` and
  `read-targets` give `auto-execute`, but a grant alone lets no change
  run. With the default policy, every `caution` and `dangerous` call of
  an agent waits for a person. An admin's policy can let agents run
  them at once (see [Rules for agents](policy-file.md#rules-for-agents)).
  A `destructive` call always waits.
- **The grants are normal grants.** They show in
  `meho agent grant list`, and you remove them with
  `meho agent grant revoke` like any other grant. The audit row of the
  creation names the set you picked.
- **An upgrade hands out no grant.** Before an upgrade, make a grant
  for each agent that must keep working. An agent that existed when your
  MEHO ran release 0.47, 0.48 or 0.49 may hold one "read everything"
  grant, marked `meho:upgrade-read-everything` in the `CREATED_BY`
  column. Remove it to narrow such an agent. See
  [Upgrades](../install/upgrades.md#version-specific-notes).

### Example: an agent that reads two systems

Goal: `report-reader` reads `cluster-a` and `cluster-b`, and nothing
else.

1. Register the agent, and pick read access to the two targets:

    ```bash
    meho agent-principal register report-reader \
      --grants read-targets --target cluster-a --target cluster-b
    ```

    The output ends with the grants MEHO wrote, one for each target:

    ```text
    grants of agent:report-reader:
      <grant-id-1>  op=* target=<cluster-a-uuid> verdict=auto-execute
      <grant-id-2>  op=* target=<cluster-b-uuid> verdict=auto-execute
    ```

    A name that matches no target, or more than one, stops the command,
    and MEHO creates nothing.

2. Check the grants at any time:

    ```bash
    meho agent grant list --principal agent:report-reader --json | \
      jq '.grants[] | {op_pattern, target_scope, verdict}'
    ```

3. Create the definition as in [Step 4](#step-4-create-the-definition),
   with `--identity-ref agent:report-reader`. It needs no `--grants`:
   the agent already has grants. The output lists them under "This agent
   already has these grants; no starting grant is needed."

4. What happens when the agent calls operations:

    | The agent calls | Result |
    |---|---|
    | `k8s.pod.list` (`safe`) on `cluster-a` | Runs at once. |
    | `k8s.pod.list` (`safe`) on `cluster-c` | Refused with `agent_no_grant`. No grant covers `cluster-c`. |
    | `k8s.scale` (`dangerous`) on `cluster-b` | With the default policy, waits until a person approves. A grant alone lets no change run. |

To give the agent a third target later, add one more grant:

```bash
meho agent grant create --principal agent:report-reader \
  --op '*' --target <cluster-c-uuid> --verdict auto-execute
```

### Who the grants apply to

Grants belong to the agent principal (`agent:pod-reader`). They apply
to every run of the agent:

- **A run started by the [scheduler](scheduler.md)**, or by an
  [event trigger](event-ingestion.md). The agent logs in with its own
  identity. Its grants apply. The audit rows show the agent's sub.
- **A run you start by hand** with `meho agent run`. The run acts on
  your behalf. MEHO checks each call against your permissions and
  against the agent's grants. The stricter answer wins. So the run may
  do only what both you and the agent may do. The audit rows show your
  sub.

The safety-level table above applies to both kinds of run. With the
default policy, a `caution` or `dangerous` operation waits until a
person approves, even when you may run it yourself. A `destructive`
operation always waits. A call with no grant is refused in
both kinds of run, also when you may run it yourself.
See [Approvals and break-glass](approvals-and-break-glass.md) for which
calls wait for a person.

So the read-only recipe below works for both ways to start a run.
Step 6 shows both ways.

### How a grant works

A grant has four parts:

| Flag | What it means |
|---|---|
| `--principal` | The agent's client id, `agent:<name>`. |
| `--op` | Which operations. A pattern: `*` matches anything, `?` matches one character. Examples: `*`, `k8s.*`, `k8s.pod.list`. |
| `--target` | Which target, by its UUID. Leave it out, or use `*`, for any target. |
| `--verdict` | `auto-execute` (the policy decides if the call runs at once or waits), `needs-approval` (a `safe` call waits for a person; above `safe` the policy decides), or `deny`. |

When MEHO checks a call, it follows these rules:

1. It keeps only the grants whose `--op` pattern matches the operation
   and whose `--target` matches the target.
2. **The most specific pattern wins.** MEHO counts the characters before
   the first `*`, `?`, or `[`. More characters means more specific. So
   `k8s.pod.list` beats `k8s.*`, and `k8s.*` beats `*`.
3. If two matching grants are equally specific, the stricter verdict
   wins.
4. If no grant matches, the call is refused (`agent_no_grant`).
5. Last, **the policy decides** if a call with a matching
   `auto-execute` grant runs at once or waits:

| Safety level | A call with a matching `auto-execute` grant |
|---|---|
| `safe` | Runs at once by default. |
| `caution` | The policy decides. With the default policy it waits for a person. |
| `dangerous` | The policy decides. With the default policy it waits for a person. |
| `destructive` | Always waits for a person. No grant and no policy lets it run without a person. |

So a grant can always make an operation **stricter**. A grant alone
never lets a `caution`, `dangerous` or `destructive` operation run: the
policy decides that. An admin's policy can let agents run `caution` and
`dangerous` calls at once (see
[Rules for agents](policy-file.md#rules-for-agents)). An agent never
approves.

Grants only check operations that run through `call_operation`. The
discovery tools (`meho_connector_list`, `list_operation_groups`,
`search_operations`, `list_targets`) are not affected by grants.
A docs lookup that names a target (`search_docs` or `ask_docs` with
`target`) is checked like a `safe` call on that target. It runs only
when a grant with `auto-execute` covers it. No grant, or a
`needs-approval` or `deny` grant, refuses it, because a docs lookup
cannot wait for approval. The
grants are matched on the operation `meho.docs.search` (for `search_docs`)
and `meho.docs.ask` (for `ask_docs`).

### Recipe: a read-only agent for one operation on one target

Use this recipe to allow one operation only. Goal: `pod-reader` may run
`k8s.pod.list` on `cluster-a`, without approval. Everything else is
denied.

First, find the target's UUID. It is the `id:` line:

```bash
meho targets describe cluster-a
```

Then add two grants:

```bash
# 1. Deny every operation on every target.
meho agent grant create --principal agent:pod-reader \
  --op '*' --verdict deny

# 2. Allow one read operation on one target, without approval.
meho agent grant create --principal agent:pod-reader \
  --op k8s.pod.list --target <cluster-a-uuid> --verdict auto-execute
```

Why this works:

- On `cluster-a`, both grants match `k8s.pod.list`. The pattern
  `k8s.pod.list` is more specific than `*`, so `auto-execute` wins.
- On any other target, only the `*` grant matches. The verdict is
  `deny`.
- Every other operation matches only `*`. The verdict is `deny`, even
  for `safe` reads.

The second grant alone would be enough: no grant already means
"refused". Keep the `deny` grant anyway. It makes the limit plain to
read in the grant list.

Check the grants:

```bash
meho agent grant list --principal agent:pod-reader
```

To remove a grant, use its id from the list:

```bash
meho agent grant revoke <grant-id>
```

For a grant that should end by itself, add `--expires` with a UTC time,
or use `meho agent grant elevate`. When the time passes, the grant
stops working.

## Step 6 — Run the agent

There are two ways to start a run. The grants from Step 5 apply to both.

| How you start the run | Whose permissions apply | Whose sub is in the audit rows |
|---|---|---|
| By hand, with `meho agent run` | **Yours and the agent's.** The grants from Step 5 apply. The stricter answer wins. | Yours |
| Through the scheduler, with `meho scheduler create` | **The agent's.** The grants from Step 5 apply. | The agent's |

### A run by hand, on your behalf

Any user with the `operator` or `tenant_admin` role can run a
definition in their tenant.

!!! note "A run by hand is limited by you and by the agent"

    This run acts on your behalf. Each call must be allowed for you and
    by the agent's grants from Step 5. The stricter answer wins. So
    `pod-reader` can only run `k8s.pod.list` on `cluster-a`, even when
    you may run more. `meho agent run-status <run-id>` shows both, for
    example `identity: agent:pod-reader for <your sub>`.

    The agent also acts with the `operator` role at most, like its own
    login. So a run that a `tenant_admin` starts cannot do tenant-admin
    work.

```bash
meho agent run pod-reader \
  --input "List the pods in namespace web on cluster-a that are not running."
```

The CLI waits for the answer. A short run prints its `run_id`, its
`status`, and its `output`. If the run takes longer than the server's
wait limit (30 seconds by default), MEHO keeps the run going and gives
you its run id instead.

For a long task, do not wait. Start the run in the background:

```bash
meho agent run pod-reader --async \
  --input "List the pods in namespace web on cluster-a that are not running."
```

Then check it with the run id:

```bash
meho agent run-status <run-id>
```

`run-status` shows the `status`, the number of `turns` used, and,
when the run is done, the `output` or the `error`. The status is one
of: `pending`, `running`, `succeeded`, `failed`, `cancelled`.

Sometimes the agent calls an operation that needs a person's
approval. The run then waits, and `run-status` still shows `running`.
If a run seems to stop moving, check `meho approvals list`. Approve or
reject the request with `meho approvals approve <id>` (see
[Approvals and break-glass](approvals-and-break-glass.md)). After about
30 minutes with no decision, the agent is told that no decision came.

More run commands:

```bash
meho agent run-list --agent-name pod-reader   # the runs of this agent
meho agent run-list --status running          # runs that are still going
meho agent run-cancel <run-id>                # stop a run
meho agent run-events pod-reader --input "..." # start a run and watch each step live
```

You can stop a run that you started. A tenant admin can stop any run of
the tenant, and so can a platform admin. An agent or service login can stop
only its own runs.

### A run as the agent, with its grants

The [scheduler](scheduler.md) starts runs with the agent's own
identity. In such a run the grants from Step 5 apply, so `pod-reader`
can only run `k8s.pod.list` on `cluster-a`. Use it for runs that start
without a person.

The scheduler takes the definition's id, not its name. Look the id up
first:

```bash
meho agent show pod-reader
```

Copy the value of the `id:` line. It is a UUID, for example
`3f2a9c6e-1b4d-4e8f-9a7c-2d5e6f7a8b9c`. With `--json`, the same value
is the `id` field.

A one-off trigger fires once, at a UTC time you give. Pick a time a few
minutes from now, and pass the id you copied:

```bash
meho scheduler create --kind one_off \
  --agent-definition 3f2a9c6e-1b4d-4e8f-9a7c-2d5e6f7a8b9c \
  --fire-at 2026-10-20T02:00:00Z \
  --inputs '{"task": "List the pods in namespace web on cluster-a that are not running."}'
```

`--agent-definition` must be the UUID. The CLI rejects a name before it
creates the trigger. `--inputs` is a JSON object. MEHO puts it into the
agent's prompt when the trigger fires. Creating a trigger needs
`tenant_admin`.

Before the first scheduled run, two things must be in place:

- The scheduler needs the agent's login secret. The
  [scheduler guide](scheduler.md) explains where to store it. Without
  it, the scheduler skips the fire and shows
  `last_skip_reason=credentials_unresolved`.
- The grants from Step 5 must exist. Otherwise every call is refused
  with `agent_no_grant`.

After the time passes, find the run and check it:

```bash
meho scheduler list
meho agent run-list --agent-name pod-reader
meho agent run-status <run-id>
```

For a run that repeats, use `--kind cron` with `--cron-expr` and
`--timezone`. The scheduler guide shows the full set of flags.

## Step 7 — Check what the agent did

Every tool call of a hosted run writes one audit row. The row carries
the run id in the `agent_session_id` field. So the run id is all you
need to find what one run did.

That includes the discovery tools, `preview_operation`, `result_query`,
the broadcast tools, `invoke_agent`, refused calls, and calls to a tool
name the run does not have. A `call_operation` dispatch writes its own
row and gets no second one. The run itself, with its status, its turns, and
its output, is in `meho agent run-status <run-id>`.

List every row of the run:

```bash
meho audit query --session-id <run-id>
```

Or show the run as a tree, with each step under the step that caused
it:

```bash
meho audit replay <run-id>
```

In each row, check:

- `op_id` — which operation the agent ran;
- `target_name` — on which target;
- `policy_decision` — `auto-execute`, `needs-approval`, or `deny`;
- `result_status` — `ok`, `pending` (the call waited for approval),
  `error`, `denied`, or `withdrawn`;
- `principal_sub` — who acted: the agent's sub for a scheduled run, your
  sub for a run you started by hand.

`meho audit query` needs the `operator` role. `meho audit replay` needs
`tenant_admin`. The
[audit forensics guide](audit-forensics.md) explains all filters.

## Step 8 — Set a spend cap

MEHO checks a spend cap before every run. You can cap three things for
one window (a day, a week, or a month):

- the tokens the agent uses;
- the cost in US dollars;
- the number of runs.

A cap belongs to a login. A scheduled run, and a run as the agent, use
the agent's login (`agent:<name>`). A run you start by hand uses your
own login, so your own cap applies to it.

Set a cap with `meho agent budget set`. You need the `tenant_admin`
role, and you must be a person. An agent cannot change its own cap.

```bash
meho agent budget set agent:pod-reader --window daily \
  --cost-limit 5 --request-limit 200
```

A limit you leave out stays as it was. A limit of `0` stops the agent
from running at all. A cap stays in force in every later window until
you change or remove it.

Show the caps and what the agent has used so far in the current day,
week, and month:

```bash
meho agent budget show agent:pod-reader
```

Remove all limits of one window (what the agent has used is kept):

```bash
meho agent budget clear agent:pod-reader --window daily
```

When a run would start and a cap is already reached, MEHO refuses the
run with `budget_exceeded`. The error says which window and which limit
was reached. No run is created. The agent can run again when the next
window starts, or when you raise or clear the cap.

Two details:

- A run in progress counts as one request. So runs that start at the
  same time cannot all pass a request cap.
- MEHO counts the tokens and the cost of a run after it ends. A run can
  go over a token or cost cap while it runs. The next run is then
  refused.

Every change of a cap writes an audit row (`agent.budget.set` and
`agent.budget.clear`).

## What can go wrong here

| What you see | Why | What to do |
|---|---|---|
| `403` with `insufficient_role` on `agent create`, `agent edit`, or `agent grant create` | Setup needs `tenant_admin`. | Ask a tenant admin, or log in with a `tenant_admin` account. |
| `agent create` rejects `--identity-ref` | The agent principal does not exist, is revoked, or the value is not `agent:<name>`. | Run Step 1 first. Copy `keycloak_client_id` exactly. |
| `agent grant create` says the principal "does not name a registered, non-revoked agent principal" | `--principal` is not the client id. | Use `agent:<name>`, not a UUID. |
| The agent says it has no tool for something | The tool is not in `meta_tools`, the name is misspelled, or hosted agents do not have that tool. | Check the tool table in Step 3. |
| The agent says a connector is not allowed | The connector is not in the `connectors` list. | Add the connector id to `connectors`, or remove the list. |
| A call is `denied` | A grant or the safety level denies it. | Check `meho agent grant list --principal agent:<name>` and the operation's `safety_level`. |
| A call is refused with `agent_no_grant` | No grant of the agent covers this operation on this target. | Add a grant with `meho agent grant create --principal agent:<name>`. |
| `agent-principal register` or `agent create` prints the three `--grants` choices and creates nothing | You did not pick the agent's first grants. `agent-principal register` always needs a pick; `agent create` needs one when the agent has no grant yet. | Run the command again with `--grants none`, `--grants read-everything`, or `--grants read-targets --target <name>`. |
| An agent's multi-step call that waited for approval is refused when a person runs it | No grant of the agent covers a step of the call any more, for example because an admin changed a grant while the call waited. MEHO checks each step of such a call again before it runs. | The agent asks again. Its new request is checked against its grants. |
| A run you started by hand is denied an operation that you may run | The agent's grants deny it. In a run by hand, the stricter answer wins. | Add a grant with `meho agent grant create --principal agent:<name>`, or run the operation yourself. |
| The run fails with `turn budget exhausted` | The agent used all its turns. | Raise `--turn-budget` with `meho agent edit`, or make the task smaller. |
| A run is refused with `budget_exceeded` | The agent's login has reached a spend cap. | Run `meho agent budget show agent:<name>`, then raise the cap with `meho agent budget set` or remove it with `meho agent budget clear`. |
| The run fails right away and the error names a runbook | The prompt or input tells the agent to run a runbook. Hosted agents cannot run runbooks. | Remove that instruction. |
| `agent run` gives back a run id but no output | The run took longer than the wait limit, so it went on in the background. | Run `meho agent run-status <run-id>`. |
| `409` on `agent run` | The definition is switched off. | Run `meho agent edit <name> --enabled`. |
