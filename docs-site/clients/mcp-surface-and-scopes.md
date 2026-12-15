# MCP surface and scopes

When an MCP client connects to MEHO, it does **not** see one tool per
vendor operation. It sees a small, stable set of meta-tools that works
the same way for every connector and every product version. That set is
deliberately tiered by trust: a default agent session gets a narrow
working surface, the operator planes are hidden until a session
explicitly asks for them, and a few human-decision verbs have no MCP
path at all.

This page explains the three tiers, how a client opts into the operator
planes, and why an agent can never approve its own work. It is the same
model whichever client you wired in [Connect clients](index.md).

## The default working surface (26 tools)

Every session lists the **26-tool working surface** with no elevation —
enough to discover connectors, run governed operations, page large
results, and coordinate with other operators. The tools group into ten
families:

| Family | Tools |
|---|---|
| **Health** | `meho_status` |
| **Connectors** | `meho_connector_list` |
| **Operation discovery** | `list_operation_groups`, `search_operations` |
| **Execution** | `call_operation`, `preview_operation` |
| **Result handles** | `result_query` |
| **Knowledge** | `search_knowledge`, `add_to_knowledge` (plus the capability-gated docs add-on: `ask_docs`, `search_docs`, `read_docs`, `list_doc_collections`) |
| **Memory** | `search_memory`, `add_to_memory` |
| **Broadcast** | `meho_broadcast_recent`, `meho_broadcast_announce`, `meho_broadcast_watch` |
| **Targets and topology** | `list_targets`, `query_topology` |
| **Runbooks (run family)** | `meho_runbook_start`, `meho_runbook_next`, `meho_runbook_abort`, `meho_runbook_list_runs`, `meho_runbook_list_templates`, `meho_runbook_show_template` |

Four of the 26 — the grounded-documentation add-on tools `ask_docs`,
`search_docs`, `read_docs`, and `list_doc_collections` — appear only when the tenant
has provisioned the `meho-docs` capability. A session without that
capability lists the other 22.

One more working-surface tool, `meho_automation_list`, is listed only
while an automation add-on is paired with MEHO and healthy. It is not
one of the 26.

The working surface is the same across every connector. An agent picks a
connector, lists its operation groups, searches for the operation it
needs, previews it, and calls it — the vendor's own identifiers stay in
the operation id, never in a tool name.

### The discovery-and-execution ladder

A useful session almost always walks the same rungs:

1. `meho_connector_list` — which connectors can this session reach.
2. `list_operation_groups` — the enabled operation groups on one
   connector, each with a "when to use this group" description.
3. `search_operations` — find the operation, optionally scoped to a
   group.
4. `preview_operation` / `call_operation` — preview, then run against a
   target.
5. `result_query` — page a large, set-shaped result back from its
   handle.

## A smaller tool list for small models (tool profiles)

A small model has a small context window. The 26 tools use a large part
of it before the user asks anything. So a client can ask for a
**tool profile**: add `?profile=<name>` to the MEHO MCP URL.

| Profile | What the session can do | Tools |
|---|---|---|
| `investigate` | Find and read: connectors, targets, operations, results, knowledge and memory. | `meho_status`, `meho_connector_list`, `list_targets`, `list_operation_groups`, `search_operations`, `call_operation`, `result_query`, `search_knowledge`, `search_memory` |
| `operate` | Everything in `investigate`, plus preview a change and tell other agents about it. | the 9 above, plus `preview_operation`, `meho_broadcast_recent`, `meho_broadcast_announce`, `meho_broadcast_watch` |

Example URL: `https://<meho-host>/mcp?profile=investigate`.

- Without a profile, the session sees the full list, as before.
- A profile only removes tools. It never gives a tool the session may
  not use, and it ignores `mcp:admin`.
- A tool outside the profile is also refused when called. The error
  says it is not in the profile.
- A wrong profile name is refused with HTTP 400, so a typo never gives
  the full list by mistake.
- The session-start instructions follow the profile. They do not name
  a tool the session cannot see.
- A profile does not change what the person may do. `call_operation`
  still runs under the person's role, and changes still wait for
  approval when the rules say so.

### Profiles that limit the connectors

An admin can add profiles that also limit what the session may do. They
are set on the backplane with `MCP_CONNECTOR_PROFILES` and count only
while `MCP_PROFILE_CONNECTOR_LISTS` is on (both off by default). Example:

```json
{"k8s": {"tools": "investigate", "connectors": ["kubernetes"]}}
```

A session at `https://<meho-host>/mcp?profile=k8s` then:

- may use only the connectors of the profile. Each name counts for every
  version of that connector. Any other `connector_id` in `call_operation`,
  `preview_operation`, `search_operations` or `list_operation_groups` is
  refused with "not in your profile".
- may use only targets whose connector is in the profile. With a
  `connector_id` of the profile, a call or a preview on another target
  gets the answer of a name that no target has (`no_target`), and the
  near-miss names come only from targets the session can see. A
  `connector_id` outside the profile is refused with "not in your
  profile" first, whatever the target.
- sees only those connectors in `meho_connector_list`, and only their
  targets in `list_targets`.
- in a read-only profile (the default), cannot change anything: MEHO
  refuses every operation that changes something, and the profile has
  none of MEHO's own write tools.
- reads back only the stored results and background runs it made
  itself, under this profile.

A connector name in a profile counts for every connector whose id starts
with the name and a dash. Keep the names as narrow as you can: `vmware`
counts for every `vmware-...` connector, `vmware-rest` only for the
`vmware-rest` connectors.

After a person approves a request that waited, the approved run is
checked as the session that asked: with the profile it recorded, and with
the connector list a hosted agent's request stored. A target outside that
view gets the answer of a target that does not resolve.

MEHO applies the stricter of the person's rules and the profile's rules.
Every audit row names the profile in its `mcp_profile` field.

A login client can be tied to one profile, so its token works only at
that profile's URL. See "A login client for one tool profile" on the
Keycloak realm setup page. The MCP resources (`resources/list`,
`resources/read`) are not limited by a profile; they hold no connector
data.

A small model also gains from shorter tool texts. Add `texts=short` to
the URL, for example `https://<meho-host>/mcp?texts=short`, or together
with a profile: `https://<meho-host>/mcp?profile=investigate&texts=short`.
The biggest tools then show a short description. They accept the same
inputs as before. Other sessions keep the full texts. A value other than
`short` is refused with HTTP 400.

A client that reads `structuredContent` can get each result once. Add
`results=structured` to the URL, for example
`https://<meho-host>/mcp?results=structured`. A tool that declares an
output schema then sends one short line as its text, and the full result
only in `structuredContent`. Errors and tools without an output schema
still send the full text. Use it only with a client that gives the model
`structuredContent`: a client that reads only the text (for example
Cursor) would see only the short line. With `texts=short`, no tool
declares an output schema, so this option then changes nothing. A value
other than `structured` is refused with HTTP 400.

## The operator planes (behind `mcp:admin`)

The governance and lifecycle tools — connector lifecycle and ingest,
agents / principals / grants, scheduler, sensors, broadcast overrides,
runbook **template authoring**, topology **mutations**, target
registration and change, doc-collection create/delete, memory promotion, approvals
**read**, and audit query — form a second tier of **55 operator-plane
tools**. They are absent from a default session's tool list and refused
at call time, and they appear **only** for a session that explicitly
requested the `mcp:admin` OAuth scope.

Elevation is a per-session, explicit opt-in — not a standing role. A
session must *choose* to hold the operator planes; it never carries them
by default on the strength of its identity. That is what keeps a routine
agent session from reaching the governance controls it does not need.

### How a client requests elevation

The client asks for the extra scope, and your realm mints it into the
token only on request (the realm grants `mcp:admin` request-only):

- **Claude Code plugin** — set the `MEHO_MCP_SCOPES` environment seam to
  the space-separated scopes you want, adding `mcp:admin`:

    ```bash
    MEHO_MCP_SCOPES="mcp:read mcp:execute offline_access mcp:admin"
    ```

    The variable replaces the whole default list. Keep `offline_access`
    in it, so the login still lasts between uses.

- **Claude Desktop `.mcpb` bundle** — set the bundle's **OAuth scopes**
  (`scopes`) user-config field to the same value in the install dialog.

The `meho-mcp` client on your realm must offer `mcp:admin` as an
**optional** client scope first. If it does not, Keycloak refuses the
whole login with `invalid_scope` and issues no token — it does not drop
the scope silently. Leave the scope off entirely and the session stays on
the 26-tool working surface, which is the right default for almost every
agent.

## Which tenant a session works in

One login can belong to several tenants. MEHO works in one tenant per
request: the tenant that the `Meho-Tenant` header names (a tenant name or
ID). A client sends the same header on every request of a session, so one
MCP session works in one tenant from start to end. No tool switches the
tenant inside a session. So an agent stays in the tenant the person chose.

- **Your login has one tenant:** set nothing. Nothing changes for you.
- **Your login has several tenants:** set the tenant before the session
  starts:
    - **Claude Code plugin** — `MEHO_TENANT="<tenant name or ID>"` in your
      shell profile or in `~/.config/meho/plugin.env`.
    - **Claude Desktop `.mcpb` bundle** — the **Tenant** field in the
      extension settings.
    - **Claude Code without the plugin** — a `Meho-Tenant` entry under
      `headers` in `.mcp.json`; see
      [Claude Code](claude-code.md#work-in-one-tenant).
- **No tenant set, several tenants:** the session may only call
  `meho_status`. It lists your tenants and your role in each. MEHO refuses
  every other tool until you set a tenant and start a new session.
- **To switch tenant:** change the setting, then start a new session. The
  first session in a tenant opens a browser login once more, because the
  shim keeps one saved login per tenant setting.
- **A tenant you are not a member of:** MEHO refuses the session with
  `tenant_not_member`.

## The human-only decision verbs (no MCP path)

Three verbs have **no MCP registration under any scope**, elevated or
not:

- `meho_approvals_approve`
- `meho_approvals_reject`
- `meho_agents_grant_elevate`

Approving an operation, rejecting it, or granting an agent more access
are human decisions. They are absent from every session's tool list, and
a direct `tools/call` on any of them is refused **before** the tool
registry is even consulted, with a remediation that names the human
path: the operator console approvals queue, or the concrete CLI verb
(`meho approvals approve <request-id>`, `meho approvals reject
<request-id> --reason <text>`, `meho agent grant elevate …`).

This is why an agent can never approve its own work. A model session that
parks a risky operation cannot hold the button that clears its own gate —
that decision moves to a person at the console or the CLI. Elevating to
`mcp:admin` does not change this: the three verbs are not "operator-plane
tools you can unlock", they simply do not exist on MCP.

## Naming that trips people up

A few names on the working surface are easy to get wrong. Getting them
right saves a round of `-32602` errors:

- **`call_operation`'s operation argument is `op_id`** — the operation
  identifier from `search_operations`, not a field called `op` or
  `operation`.
- **`call_operation`'s `target` resolves by name** — the human-readable
  target name, not the UUID that `list_targets` returns.
- **The broadcast tools carry the `meho_` prefix** —
  `meho_broadcast_recent`, `meho_broadcast_announce`,
  `meho_broadcast_watch`. Drop the prefix and the name is not a
  registered tool.

## The full tool inventory

This page describes the tiering, not every row. The complete per-tool
inventory — each tool, its surface tier, and the claim that gates it —
is the generated [MCP tool reference](../reference/mcp-tools.md). It is
generated from the backplane's tool registry, and a CI check fails when
the page and the registry disagree.
