# The policy model of release 0.50: declared attributes, one rule table, one approve rule (decision)

**Status:** Proposed, waits for the owner's word. The project owner decided these points on 28 and 29 November 2026, decision 13 on 1 December 2026, and decision 14 on 4 December 2026. This record becomes the decision when the owner merges its pull request.
**Date:** 2026-11-29
**Initiatives:** [#7283](https://github.com/evoila/meho/issues/7283) (operations declare their attributes), [#7321](https://github.com/evoila/meho/issues/7321) (one decision for every call), [#7322](https://github.com/evoila/meho/issues/7322) (prove that the build equals the plan).
**Replaces:** [2026-11-25-custom-policy-model.md](2026-11-25-custom-policy-model.md) and [sandbox-mode.md](sandbox-mode.md). **Changes:** [approval-groups-and-self-approval.md](approval-groups-and-self-approval.md), [2026-11-18-four-default-roles.md](2026-11-18-four-default-roles.md) and more records. See "This record replaces" below.
**Changed on 2 December 2026:** one platform admin is enough for a change of rights in MEHO's own login realm: the platform admin who asked may approve it. See decision 4, "Keycloak writes". Not built yet for a request made with a token, the command line or MCP.
**Changed on 4 December 2026:** the record names the mark "high risk" on a target (decision 14). From release 0.50, an agent with no grant is refused on every install (changed again on 8 December 2026). See decision 11, "Policy, sign-in and approval".
**Changed on 9 December 2026:** for release 0.50, a connector package operation with a missing attribute keeps its registered level, and the approval mark or an address from the caller lifts it to at least `dangerous` (decision 1 and "The double check"). A declared step with no stored row counts as `dangerous` in a connector package (decision 5).

Most of this record is not built yet. Where it says "MEHO will", the code does not do it today.

## The decision in short

- **Each operation declares nine facts about itself, its attributes.** One rule table turns them into the risk level. MEHO never guesses from a name or an HTTP verb.
- **The policy reads only the risk level.** Two things decide a call: the risk level and who calls.
- **Every install starts with one default policy,** a grid of risk level by caller. An admin can change the cells marked "set by the admin".
- **One hard limit:** a `destructive` operation always waits for a person, and only an Admin approves it.
- **Only a person approves.** An agent never approves. There is no path for an agent to approve through MCP. The one exception is test mode, for test installs only: there a named robot login approves (decision 8).
- **One approve rule:** an Operator approves up to `dangerous`, an Admin also `destructive`. No special cases.
- **A multi-step operation is one official kind of operation,** with one level and one approval.
- **A secret value is shown only in the web console,** to a person who signed in again a short time before. No command line, REST or MCP answer holds a secret value, and a call that makes a credential stores it in Vault (decision 13).
- **One mark on a target: "high risk".** On such a target a change of rights or a credential write is `destructive` (decision 14).
- **Signing in is not approving.** Later, an approval can ask for a signature: one touch for one request. It is off by default. While signatures are off, a normal session is enough to approve.
- **One test mode, `YOLO_MODE`,** for test installs. It replaces sandbox mode.
- **No switch** between the old model and the new one. The new model is the only one.
- **Far fewer install variables.** Most of the 319 install variables of today stop being install variables. 128 things stay that a person can set.
- **Release 0.50 holds the core.** Approval chains, signatures, the connector wizard and the policy tables in the console come after it.

## Why

The model of today grew rule by rule. Three things made it hard to understand and to trust:

- **Guessed classes.** MEHO guesses from an operation's name or HTTP verb whether it reads, changes or deletes. A guess can be wrong in both directions.
- **Special rules.** Many fixed rules look at single facts: "a credential waits", "a change of rights waits", "a delete waits", "an Admin's own change of rights runs at once". Next to them sit special cases for "my own change" and a "safe write" exception. Different ways into MEHO can give different answers for the same operation: a step of a multi-step operation can refuse a call while its preview says "needs approval".
- **A switch.** The planned custom policy model would ship behind a switch, `CUSTOM_POLICY`. So two models would live side by side, and every rule would need two answers.

The new model has one source of truth for the level, one grid, one approve rule and one floor.

## Words used

- **Risk level:** how risky an operation is: `safe`, `caution`, `dangerous` or `destructive`.
- **Attribute:** a declared fact about what a call does, for example "it changes rights". The coder writes it, or a person confirms it.
- **Typed operation:** an operation written in Python. The coder declares its attributes by hand.
- **Imported operation:** an operation that comes from an API description file, for example an OpenAPI file.
- **Multi-step operation:** one operation that runs several operations as steps (the code calls it a composite).
- **Person:** a human who signed in to the web console.
- **Personal agent:** a tool that uses a person's own login, for example an AI assistant, a script or the `meho` command line. It never does more than that person may do.
- **Service agent:** an identity made for a machine. It has its own grants and runs with no person watching.
- **Tenant:** one customer's own area in MEHO.
- **Fixed rule:** a rule in the code that no admin and no setting can change.
- **Outer limit:** how far a tenant may loosen its policy. The platform admin sets it.
- **Fresh sign-in:** the person signed in again a short time before the action.
- **Standing grant** and **run approval:** permissions given ahead of time, so that a later call does not wait for a person.
- **Signature:** one touch with a passkey (fingerprint, face or a security key) that approves one waiting request.
- **Install variable:** a value set when MEHO starts, by the person who runs the install.
- **Dangerous setting:** a setting that this record names as a dangerous setting, in decision 7 or in decision 11.
- **Audit row:** the record MEHO writes for each call.

## The decisions

### 1. Operations declare attributes

- Every operation carries declared attributes. The coder writes them. Nothing is guessed from a name or an HTTP verb.
- **Attributes have one job: they give the risk level.** The policy reads only the risk level, never an attribute. Who may run what, what waits and who approves all follow from the level.

**The nine attributes:**

| Attribute | The coder's test | Example |
|---|---|---|
| Effect: read or change | "Read": with any input, the call changes nothing in the target system and nothing stored in MEHO. The test looks at what the operation does. Rows that MEHO writes for audit, or to hand over the result, do not count. Anything else is "change". | `vault.kv.list` is a read. `rke2.etcd-snapshot.save` is a change: it writes a file. |
| Credential | "Read": the answer can hold a secret value. "Make": the call makes a new credential and stores it in Vault; its answer names the place. "Store": it sets or stores a password, key, token or certificate. "Use": the request carries a secret but stores none. | `vault.kv.read` is "read". `vault.kv.list` has none: it returns key names only. |
| Changes rights | The call changes who or what may reach or use something in the target: a login, a group or role, an access list, a firewall rule. | `freeipa.sudorule.create` yes. `bind9.record.add` no. |
| Address from the caller | A parameter is a host or a web address that MEHO or the target then connects to. | `pfsense.diag.ping` yes. `vault.kv.read` no: it uses the stored target. |
| Cannot be undone | No later call of the same connector brings back the same thing, with nothing lost. For every delete the coder must answer this with yes or no. A missing answer counts as yes. | An overwrite of a value that keeps no copy of the old one: yes. A change of one setting that can be set back: no. |
| Runs code the caller gives | A parameter is code, a command or a query that the target runs as given. | `linux.script.run`, `k8s.exec` yes. A call that only picks from fixed actions: no. |
| Turns off a safeguard | The call turns off or weakens a check that protects the system or records what happens: logging, audit, backup, a lock, a password rule. | Turning off versioning of a storage bucket; setting the account lockout to zero. |
| Interrupts service | The call stops, restarts or moves running work, so users lose service for a while. A later call brings it back. | `winsrv.power.reboot`, `hyperv.power.stop` yes. |
| Deletes | The call removes an object, an entry or a membership, in the target or in MEHO. | `mssql.databases.drop`: deletes, cannot be undone: `destructive`. `keycloak.group.member.remove`: deletes, can be undone: `dangerous`. |

"Deletes" and "cannot be undone" are two attributes, because some deletes can be undone. A stop is not "cannot be undone": a start brings it back.

A change that only adds something is not "cannot be undone", also when MEHO has no operation that removes it again. (Decided by the owner on 4 December 2026.)

**The rule table: attributes to risk level.**

| If the operation | Lowest risk level |
|---|---|
| only reads, and no other rule fits | `safe` |
| reads, and the answer can hold a secret value | `dangerous` |
| changes something | `caution` |
| makes, stores or uses a credential | `dangerous` |
| changes rights | `dangerous` |
| connects to an address the caller gives | `dangerous` |
| cannot be undone (an overwrite, a wipe, a delete that loses data) | `destructive` |
| runs code the caller gives | `dangerous` |
| turns off a safeguard | `dangerous` |
| interrupts service | `dangerous` |
| deletes (for example: takes a member out of a group) | `dangerous` |

- The highest rule that fits wins.
- An operation imported from an API file that declares "changes rights" is `destructive` on every target, also with no preview. So no standing grant and no run approval covers it, and a person approves each call. An operation in MEHO's own code or in a connector package keeps `dangerous` for it. (Decided by the project owner on 16 December 2026.)
- The coder may set a higher level, with a written reason. Never a lower one.
- In MEHO's own code, a missing attribute counts as the strictest case: it fails CI and stops the registration. A connector package operation with a missing fact keeps its registered level. When it carries the approval mark, or takes an address from the caller, it counts as at least `dangerous`: a call waits for a person. A standing grant or a run approval can cover a call with the approval mark, as for any `dangerous` call. No standing grant and no run approval covers a call that takes an address from the caller: a person approves each such call. Without the mark and the address, MEHO decides the call at the registered level. An imported operation with a missing fact that is stored below `destructive` is `destructive` when it has a preview; with no preview it is `dangerous`, and every call waits for a person. This holds for release 0.50 (the project owner's decisions of 8 and 9 December 2026).
- An attribute never depends on a parameter of the call. Attributes are set when the operation is written; parameters are known only when the call runs. An operation whose effect depends on a parameter is split into two operations, each with one level. Example: a sync, and a sync with "prune".
- Keep the number of attributes as low as possible. A new one comes only when a case truly does not fit the existing ones.

**Nine rules that sharpen the tests:**

1. "Cannot be undone" only when something that existed is lost: data, a key, a state. A call that only adds a record, a file or a check run is a normal change. A power-off is "interrupts service".
2. The login MEHO always uses for a target (an SSH login, a sudo password, a session token) is not "uses a credential". Only a credential that is a parameter or the subject of the call counts.
3. A read is "a read that can hold a secret" by what a returned field means. Hiding fields by a list of names counts as safe only for a fixed set of fields. Plain log or comment text does not count.
4. A pure read query stays a read: metrics, a log search, or a SQL read that the connector checks is read-only. This rule answers one question only: does the call change data, or run code that the caller gives. It does not answer the other questions. Each declared fact of an operation counts by itself, and the strictest one gives the level. So an operation that is declared as "its answer can hold a secret" is `dangerous`, also when it is a read-only query.
5. Overwriting a password or a key that cannot be read back is "cannot be undone", so `destructive`.
6. A way back that needs several calls still counts as "can be undone", when MEHO has an operation for every step.
7. A way back that is refused only in a special case still counts as "can be undone": only for a time, or only above a size limit. It is "cannot be undone" only when the call can make a state from which no operation leads back.
8. An operation that can cut MEHO's own way into the target is "cannot be undone", so `destructive`. Example: stopping the SSH service on a host that MEHO reaches by SSH.
9. A level that an operation has today only as the default of all multi-step operations needs no doubt mark when the attributes give a lower level.

**Cases that need no attribute of their own:** an overwrite of live state, and a delete that takes child objects with it, are "cannot be undone" (the preview lists the children). Cutting access is "changes rights". Sending data to a place the caller names is "address from the caller"; data sent to a fixed place stays `caution`. Wide scope and cost need no attribute; an order is a change, so at least `caution`.

**The double check:**

- When an operation in MEHO's own code registers, a missing attribute or a level below the table stops it. CI fails. A connector package operation with a missing fact keeps its registered level. When it carries the approval mark, or takes an address from the caller, it counts as at least `dangerous`: a call waits for a person. A standing grant or a run approval can cover a call with the approval mark, as for any `dangerous` call. No standing grant and no run approval covers a call that takes an address from the caller: a person approves each such call. Without the mark and the address, MEHO decides the call at the registered level. An imported operation with a missing fact that is stored below `destructive` is `destructive` when it has a preview; with no preview it is `dangerous`, and every call waits for a person.
- A guard test fails when a decision reads a name, an HTTP verb or a name pattern.
- Imported operations never run without approval until a person confirms them (decision 9).
- Every pull request that changes a level lists the operation and the rule that moved it. Every pull request that sets "cannot be undone: no" on a delete names the operation.

The risk level of an operation is one truth. The operations whose level changes move in release 0.50.

### 2. The default policy

Two things decide a call: the risk level of the operation and who calls. Every install starts with this grid.

| Risk level | Person (web console) | Personal agent | Service agent |
|---|---|---|---|
| `safe` | runs | runs | runs |
| `caution` | runs | set by the admin; default: waits for a person | set by the admin; default: waits for a person |
| `dangerous` | set by the admin; default: waits for a person | set by the admin; default: waits for a person | set by the admin; default: waits for a person |
| `destructive` | waits | waits (fixed rule) | waits (fixed rule) |

- The rules of decision 10 come before the grid. Every write or change of a knowledge entry waits for an Admin. Memory writes and broadcast texts get the secret check only, and they do not wait for approval. For every other call, the grid decides. A standing grant or a run approval can then cover a waiting call (decision 4).
- What is `safe`, every caller may run. This includes agents.
- Custom policy becomes the standard way of working. It ships with no switch.
- Refusals come from the role, not from this grid. For example, a Reader may not run a change.
- An admin's rule can never go past the outer limit or the fixed rules.
- Every call writes an audit row. The row names the rule that let the call run.

### 3. The fixed rules: the floor

The fixed rules look only at the risk level. They never look at an attribute. No admin, no tenant and no setting can go below them.

- A `destructive` operation always waits for a person, for every caller. Only an Admin approves it. It needs a preview first. This is the one hard limit.
- Only a person approves. An agent never approves, and there is no path for an agent to approve through MCP. The one named exception is test mode `YOLO_MODE` (decision 8).
- `dangerous` is not a hard limit. It waits by default, and an admin may let agents or people run it at once, inside the outer limit.

These old rules are no longer fixed rules:

- "a credential waits";
- "a change of rights waits";
- "an address from the caller waits";
- "a delete waits";
- "only an Admin approves a change of rights";
- "an Admin's own change of rights runs at once in the web console".

The attributes give the level. The level and the approve rule decide. For a change of rights inside MEHO, only an Admin approves. This is a role rule of decision 4, not a fixed rule.

### 4. Who approves

One rule. No special cases.

Role rules say who may decide: only an Admin for a change of rights inside MEHO, and only a platform admin for a Keycloak write in MEHO's own login realm, in `master` or in the target's admin realm. A realm is one separate area of logins in Keycloak, the login system. Role rules are not exceptions to the level rule.

| Role | `caution` | `dangerous` | `destructive` |
|---|---|---|---|
| Reader | no | no | no |
| Operator | yes | yes | no |
| Admin | yes | yes | yes |
| Platform Admin | yes | yes | yes |

- This is the default for every install. A `safe` call never waits, so it needs no row.
- "Yes" covers your own request and the request of any agent.
- Admins can make it stricter: a tenant admin for one tenant, the platform admin for the whole install.
- A Reader never approves. An agent never approves.
- A person approves with a click. Where the install asks for it, the person also signs (decision 7).
- **A change of rights inside MEHO** (a role, a grant for an agent): only an Admin approves it, never an Operator. This is a role rule next to the one approve rule.
- **Keycloak writes:** the platform admin rule for Keycloak realms stays.
  - A Keycloak write in MEHO's own login realm, in `master` or in the target's admin realm is approved only by a platform admin.
  - A standing grant or a run approval never covers it.
  - As a step of a multi-step run, it runs under the run's approval only when a platform admin approved the run.
  - It is a role rule, like "only an Admin approves a change of rights inside MEHO".
  - **Changed on 2 December 2026.** The product owner decided, in his own words: "Only Platform Admin handles the rights changes to mehos own systems, this makes sense. But one Platform Admin is enough, he can request (via agent) and approve."
    - **The rule now:** a change of rights in MEHO's own login realm, in `master` or in the target's admin realm is handled only by a platform admin. One platform admin is enough. The platform admin who asked for the change may also approve it. This holds also when they asked with a token, the command line, MCP or through their own agent.
    - **What stays:**
      - An agent or an AI tool never approves.
      - In these realms only a platform admin approves: an Admin of a tenant who is not a platform admin still needs a platform admin.
      - A request that another person, or another person's agent, made is approved by a platform admin, as before.
      - How a person approves follows [decision 7](#7-sign-in-and-signature) of this record, as for every other request.
      - MEHO still refuses a write that would take MEHO's own access away. No approval lets such a write run.
    - **How this fits the rest of this record:** decision 4 already says that "yes" covers your own request and the request of any agent. This change says that the platform admin rule for Keycloak realms follows that one approve rule too.
    - **What it changes in older text and in today's code:** the rule of [the configurable policy record](2026-11-09-configurable-policy.md) that nobody approves their own change of rights (its decision 5 and floor 6) no longer holds for a platform admin in these realms. Today's code (`_check_login_realm_approver`, called from `check_grant_approval`, in `backend/src/meho_backplane/operations/grant_approval.py`) is stricter than this record only for a request made with the platform admin's own login. It lets them approve their own request only when they asked in the web console. Their own request made with a token, the command line or MCP waits for another platform admin. A request of an agent, service or runner login may already be approved by a platform admin who is one of the people behind that login (for example who registered or owns the agent), except a write that can change the approval sign-in.
    - **Not decided by this change:** two cases where MEHO today never lets the person who asked approve, also not a platform admin: a write that can change the sign-in MEHO asks for before an approval, and a `secret.move` that sets the password of the approver's own login. Also open: whether such a change of rights is approved only in the web console or also on the command line, as "Not decided here" of this record already says.
    - **Not built yet** for a request made with the platform admin's own login. Today MEHO refuses the platform admin who asked with a token, the command line or MCP, and a second platform admin must approve. The code change is a separate Task.
- Rules that name who must approve may come in release 0.51.
- **What a grant covers:** a standing grant and a run approval cover a waiting call up to `dangerous`. This also holds for an operation that reads or uses a credential. They never cover `destructive`.

**Approval chains (release 0.51).** A multi-step run can touch the network and the storage, and maybe no single person may approve both. Then MEHO asks for more approvals, one after another, until every step is covered by a person who may approve it. The policy works out the chain; nobody writes chains down. One person who may approve all steps is enough.

### 5. Multi-step operations and one decision for every call

- A multi-step operation becomes one official kind of operation in MEHO.
- Its risk level is the level of its highest step.
- A declared step that has no stored row: in a multi-step operation of a connector package it counts as `dangerous`; in an imported operation it counts as `destructive`. The operation gets the highest of its own level and its steps, so an operation registered at `destructive` stays `destructive`. A Reader cannot run such an operation. The project owner decided this on 9 December 2026.
- A person approves once, for the whole operation.
- The approval covers exactly the steps the person was shown. Nothing more.
- Every way a call comes in goes through one decision and gets the same answer: a single call, a step of a multi-step run, a child call, a preview, and a run after approval.
- Whether a secret value waits for an approval before it is shown follows from the level alone. Where and to whom MEHO shows it is decision 13.
- An approval covers the call that was approved. It does not replace the other checks that MEHO makes when that call runs; those checks stay as in release 0.49.
- Separate checks for a step and for a child call go away.

### 6. What an admin can change

There are three layers. Each one allows less than the layer around it.

1. **The fixed rules,** in the code. Nobody changes them.
2. **The install policy,** set by the platform admin for the whole install. It starts with the default policy and the approve rule. It sets the outer limit for tenants.
3. **The tenant policy,** set by a tenant admin for one tenant. It can:
   - make anything stricter, at any time;
   - raise a risk level;
   - lower a level, only with a reason and a fresh sign-in, and only inside the outer limit;
   - set rules for agents and people: what runs at once.

- Lowering a level writes an audit row that names the rule.
- **A person at `dangerous`:** a tenant admin may change the policy so that a person runs `dangerous` calls at once. It works like every lowering: with a reason, the admin's fresh sign-in and an audit row. `destructive` stays the only fixed limit. This comes with lowering a level, after release 0.50.
- Each person keeps exactly one of the four default roles. Custom roles come on top, after release 0.50.
- The policy pages show the policy as tables: the grid of decision 2 and the approve table of decision 4. Each cell shows its value, and whether it is the default, set by the platform admin or set by the tenant. Cells that the fixed rules hold show as locked. A change is made in the table itself.

### 7. Sign-in and signature

Signing in and approving are two things. The product says so in its words and screens.

| | Sign-in | Signature |
|---|---|---|
| What it is for | It gets you into MEHO. | It approves one waiting request. |
| How | Your normal login. | One touch: fingerprint, face or a security key (a passkey). |
| How often | Once, when you start work. | Once for each request that needs it. |
| What it covers | Your session. | Only that exact request. It cannot be used for another one. |

- A signature is one touch for one request. It is bound to that exact request.
- Nothing needs a signature by default. The platform admin turns signatures on and picks the levels.
- Signatures (a passkey) come in release 0.51. They are off by default.
- **While signatures are off, a normal session is enough to approve.** A signed-in person with the right role approves or rejects with one click, also a `destructive` call. The fresh sign-in at approval goes away in release 0.50.
- Whether an approval needs a signature is set on the running system, inside MEHO. It is not an install variable, and it needs no restart.
- When the install has signatures off, a tenant admin cannot turn them on. After the platform admin turned them on, a tenant admin may add levels for their own tenant.
- A person with no passkey signs with a one-time code. No password is asked for the signature.
- On the command line, the approval hands over to the browser or the phone for the touch.
- Only a person signs. An agent, a service login or a runner never does.
- Approving and rejecting from the command line stay: `meho approvals approve` hands over to the browser. While signatures are off, the person's normal session is enough there too: no fresh sign-in, also not for a reject.
- For approvals, "your sign-in is too old, please sign in again" goes away in release 0.50. The separate freshness times for approvals go away too.
- **These dangerous settings keep a fresh sign-in, not a signature:** turn approval off, lower a risk level, remove a block on your own login, and an Admin's own change of rights or of the policy. A signature is only for approving a waiting request. In test mode the robot login's approval is enough instead (decision 8).
- Seeing a secret value needs a fresh sign-in, also while signatures are off (decision 13).
- The rules of the sign-in itself (session length, a second factor at sign-in) are set in MEHO, in the platform policy. Only a platform admin sets them, with a fresh sign-in.

### 8. Test mode `YOLO_MODE`

For test installs. It replaces sandbox mode: one switch for this kind of install.

- One switch for the whole install: the install variable `YOLO_MODE`. Off by default.
- One more install variable names the robot login that may approve. Task [#7324](https://github.com/evoila/meho/issues/7324) calls it `YOLO_MODE_ROBOT_SUB`.
- Both are set when MEHO starts, by the person who runs the install. Nobody turns test mode on with a click, also not a platform admin. An agent cannot turn it on or off. The policy page only shows that it is on.
- With it on, a named robot login may approve waiting calls in the web console, by rules. This is the one named exception to "only a person approves".
- There is no path for an agent to approve through MCP, and the product gets no new approve path.
- It turns off the signature and the fresh sign-in for that robot login, for every waiting request.
- An agent may do anything its person may do in MEHO, settings included. It never goes past what its person may do: a Reader's agent still may not run a change.
- The robot login's approval is enough for every waiting request: also a change of rights, a change of the policy and a dangerous setting. No fresh sign-in is asked from the robot login. The red banner shows.
- An install with test mode off is not touched.
- The robot login approves with its signed-in console session. What goes away is the fresh sign-in at approval, not the sign-in itself. A direct step at the web console as the robot login keeps the fresh sign-in.
- It covers everything: credentials, rights, the policy, deletes, `destructive`, and addresses the caller gives. The call still waits for the robot login's approval.
- Every other rule holds. Refusals from the role stay.
- When it is on: a red banner in the web console, and warnings in the command line and MCP. The audit row names the test-mode rule.

### 9. Imported operations

- The HTTP verb never decides. It may only fill in a first suggestion.
- A person declares the attributes of an imported operation.
- In release 0.50, an imported operation that nobody confirmed never runs without approval. A person confirms the operations per group.
- Today an imported operation is stored switched off, its level comes from the verb and the name, and one click switches on all reads by verb. This goes away.

**The connector wizard (release 0.51).** Imports become part of a connector wizard. The person starts in one of two ways: choose a connector from a connector package, or upload an OpenAPI file. Then they go step by step:

1. The connector: how it signs in to the target, its credentials, and the rest of its setup.
2. Each operation of an uploaded file: its attributes, declared by the person. The wizard also checks what is missing: a description, the inputs, the outputs, other metadata.

- A connector from a package comes with declared attributes. The wizard shows them read-only.
- Only operations from an uploaded file need a person to declare each one.
- An operation the person has not finished in the wizard cannot run.

### 10. Knowledge writes wait for an Admin

- Every write or change of a knowledge entry waits for an Admin. The Admin first sees a preview of the article.
- This is a default rule in the platform policy. A platform admin can change who approves. The risk level stays what the attributes give.
- The secret check runs first. A known secret shape is refused at once, so it never lands in the stored approval request.
- Memory writes and broadcast texts get the secret check only. They do not wait for approval.

### 11. Where each setting lives

MEHO reads 319 install variables today. A check of every one sorted them into 28 groups. All 28 groups are decided. After the change, 128 things stay that a person can set. A few points are still not decided (see "Not decided here").

- **The general rule:** nothing an admin must change in daily work is an install variable.
- **Three places:**
  - The policy: it changes whether a call runs, waits or is refused, who approves, or how a person signs in or signs.
  - The settings: an admin changes them on the running system, but they change no run, wait or refuse answer.
  - The install variables: MEHO cannot start without them, they connect MEHO to another system, or they must never be changed with a click.
- Policy and settings each exist for the platform and for one tenant.

**Policy, sign-in and approval:**

- The sign-in rules live in the platform policy: the session lengths (`UI_SESSION_SLIDING_EXTENSION_SECONDS`, `UI_SESSION_ABSOLUTE_LIFETIME_SECONDS`), how often the web console checks a reading person again (`UI_SESSION_READ_REVALIDATION_SECONDS`), and a second factor at sign-in.
- These move into the platform policy too: the longest time a request may wait (`APPROVAL_DEFAULT_TTL_SECONDS`), the freshness time for dangerous settings (`PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`), the passkey touch (`APPROVAL_PRESENCE_TOUCH_VALID_SECONDS`), and the login labels that count as a one-time code for a signature (`APPROVAL_ONE_TIME_CODE_ACR_VALUES`).
- An agent login with no matching grant is refused. This holds on every install, new and upgraded, from release 0.50. There is no setting for it: the setting `AGENT_GRANT_REQUIRED` leaves.
  - **Changed on 8 December 2026.** The project owner decided: "No exceptions, no keeping the setting. Every install works the same." Before this change, this record said that the rule does not become the default (29 November), and then that it is on by default only for a new install (4 December).
  - The upgrade hands out no grant and removes none. Before the upgrade, an admin makes a grant for each agent that must keep working. The upgrade note says so.
- The stop of all agent runs (`AGENT_RUNS_DISABLED_GLOBAL`) goes to the platform policy. It works without a restart.
- **The agent stop for one tenant** (`AGENT_RUNS_DISABLED_TENANTS`): each tenant admin can stop the agents of their own tenant. The platform admin can stop any tenant. A tenant admin cannot lift a stop that the platform admin set. This stop is part of the tenant policy.
- Whether an approval needs a signature, and for which levels, is set on the running system. A tenant adds levels only after the platform admin turned signatures on.
- Test mode `YOLO_MODE` is an install variable, with the one value that names its robot login (decision 8). The two login clients for approving (`KEYCLOAK_CLI_APPROVE_CLIENT_ID`, `UI_KEYCLOAK_APPROVE_CLIENT_ID`) stay install variables.

**Settings:**

- **Which login groups give which role** (`JWT_ROLE_GROUPS`) becomes a platform setting, in the release after the policy core. It is a dangerous setting: a platform admin changes it on the running system, with a fresh sign-in and an audit row.
- **The most secrets one folder call may touch** (`VAULT_KV_FOLDER_MAX_KEYS`) becomes a platform setting. It is a dangerous setting.
- **Four lists of what calls may reach** become platform settings: mail addresses (`MAIL_RECIPIENT_ALLOWLIST`), addresses for network checks (`MEHO_NETDIAG_PROBE_ALLOWLIST`), the list of inside addresses that a target may have, and Linux folders (`LINUX_DIR_LIST_ROOTS`). All four are dangerous settings.
- **Values for single tenants** move into each tenant's row on the running system. Those that let a tenant reach or read more are dangerous settings.
- **How long data is kept** becomes one platform setting with three levels: short, normal (today's values) or long. It replaces 10 variables, and it also turns request counting on.
- The knowledge clean-up on or off, how long the same alarm mail waits, and which agent looks into a red check become tenant settings.

**Removed:**

- The four policy switches `CUSTOM_POLICY`, `POLICY_CLASSIFICATION`, `POLICY_APPROVER_ROUTING` and `POLICY_ENGINE_SHADOW`: the new model has no switch.
- Sandbox mode and its settings `MEHO_SANDBOX_MODE`, `MEHO_SANDBOX_MODE_CONFIRM` and `MEHO_SANDBOX_DELETE_GRANTS_FROM_API`: test mode replaces them.
- The approval sign-in level `APPROVAL_SIGN_IN_LEVEL` and the approval freshness time `FRESH_SIGN_IN_MAX_AGE_SECONDS`: an approval needs no fresh sign-in. They are removed in release 0.50, not fixed in the code.
- **A decision on another person's written instruction** (`APPROVAL_ALLOW_DELEGATED_DECISION`): the setting goes away with release 0.50. Such a decision is allowed only while test mode `YOLO_MODE` is on.
- Every way to get a secret value outside the web console (decision 13):
  - a person fetches an approved secret value once on MCP (`MCP_REVEAL_FETCH`);
  - the fetch on REST (`POST /api/v1/approvals/{id}/reveal`) and on the command line (`meho secret read`);
  - a call with `reveal_secret` that shows the value in its own answer, on the command line, REST or MCP;
  - the pipe use of `meho secret read`, which passes an approved value once into another command. Before it goes, every script and guide of ours that uses it is changed; one is known, `scripts/setup/mint-review-app-token.sh`.
- Two approval exceptions. The risk level and the approve rule of decision 4 decide instead:
  - a person approves their own request in an emergency (`APPROVAL_ALLOW_SELF_APPROVAL`);
  - a list of operation names that a standing grant may never cover (`SERVICE_GRANT_DELETE_SHAPED_PATTERNS`).

**The 28 groups:**

| Group | What happens |
|---|---|
| Names of fields in a login token | 10 are fixed in the code; a company with its own Keycloak can no longer rename them. Which login groups give which role becomes a platform setting. The name of the platform admin role stays an install variable. 2 old names are removed. |
| Background jobs: on or off, and how often | Fixed times in the code, no setting. The jobs always run. |
| Keep-times | One choice of three levels: short, normal or long. |
| How much of a large answer an agent sees | Fixed in the code. |
| Switches for what agents read | Each becomes the default after its model test. Then the switch goes. |
| Knowledge search and learning switches | 6 become the default after their model test, then the switch goes. 2 are fixed in the code. The knowledge clean-up becomes a tenant setting. |
| Limits and stop for MEHO's own agents | 5 are fixed in the code. The stop of all agent runs goes to the platform policy. |
| Checks tuning and repeat times for hints | 8 are fixed in the code. 2 become tenant settings. |
| Three approval exceptions | All three are removed. |
| MEHO's own address, database, login system and caches | Stay install variables; the chart (the Helm chart, MEHO's install package for Kubernetes) fills all. `MCP_RESOURCE_URI` is fixed: MEHO's address plus `/mcp`. |
| Login clients and admin access to the login system | Stay install variables; the chart fills them. 1 switch becomes the default. |
| Keys, passwords and tokens | Stay install variables. The chart makes 10. 8 are only for an add-on. |
| Vault: address, roles and paths | 9 stay, for an install with its own Vault. 2 are fixed in the code. |
| Google Secret Manager | Stay, only for installs that use it. |
| AI model server and model names | 5 model names become platform settings. 6 addresses stay install variables. |
| Mail, docs add-on, store for uploaded sessions | 11 stay, only when the add-on is used. 2 become settings. 2 timeouts are fixed in the code. |
| Database tuning, file paths, model files | 6 are fixed in the code. 4 stay; the chart fills 3 of them. |
| Written by the install (build facts, setup jobs) | Stay, but no person sets them. They are left out of the install docs. |
| Limits per login, per tenant and per upload | 8 become settings. The chart's values become the code defaults. 3 upload sizes are fixed in the code. |
| Internal guards and sizes | 18 are fixed in the code. 1 switch becomes the default. The wait when MEHO stops stays; the chart fills it. |
| Other new behaviour shipped off, with previews and audit extras | Each becomes the default, then the switch goes. The 6 preview and audit extras go at once. |
| Whole features and add-ons on or off | 3 become settings. The API description pages stay an install variable. 1 becomes the default. |
| Lists that protect systems | 4 become dangerous settings. 1 stays an install variable. |
| Values for single tenants, kept in one install variable today | They move into each tenant's row on the running system. |
| Approval and sign-in rules | All go to the platform policy. |
| Old policy, sandbox and approval switches | Removed. |
| The remote runner's own variables | 8 stay. 5 are fixed in the code. |
| Test hooks and logging of search questions | 5 test hooks stay, out of the install docs. 2 become one switch: "keep the words of search questions". |

### 12. No switch, and the releases

- **No switch** between the old hard-coded policy model and the new one. The new model is the only one.
- **Release 0.49.0** is an interim release. It holds the new attribute fields, but not the new policy model.
- **Release 0.50** holds the core: declared attributes, the new levels, the default policy, the one approve rule, no switch, and test mode `YOLO_MODE`.
- **Release 0.51** brings approval chains, signatures, the connector wizard and the policy tables in the console.
- **After release 0.50:** custom roles.

### 13. A secret value is shown only in the web console

The project owner decided this on 1 December 2026. It is stricter than the rest of this record: the level decides whether a value waits for an approval, and this decision says where and to whom MEHO shows it. MEHO will build it with the policy core of release 0.50.

- **One place.** MEHO shows a secret value only on a page of the web console.
- **A fresh sign-in.** The person must have signed in again at most 5 minutes before the value is shown. MEHO checks the time of the sign-in when it shows the value. A person whose sign-in is older gets a link to sign in again, and then sees the value.
- **One sign-in, every value inside the time.** One fresh sign-in covers every value the person opens inside the 5 minutes. Each value that MEHO shows writes its own audit row.
- **Once, and not kept.** MEHO shows the value once. It stores no copy, and the page tells every browser and proxy not to keep it.
- **The other fronts get a link.** A call on the command line, REST or MCP that asks for a value with `reveal_secret` gets no value. It gets one sentence and the link to the console page where the person can see the value. Only such a call gets the sentence and the link.
- **No pipe.** The pipe use of `meho secret read`, which passes an approved value once into another command, goes away. A person copies the value from the console page. Before it goes, every script and guide of ours that uses it is changed; one is known, `scripts/setup/mint-review-app-token.sh`.
- **A new credential goes to Vault.** A call that makes a credential (for example a new token) stores it in Vault and answers with its place: the path and the field. Its answer holds no secret value, for any caller.
- **Never for a machine.** An agent login and a service login never get a secret value. Automation uses the operations that take a secret by its path in Vault, not by its value.
- **A plain read stays as it is.** A call without `reveal_secret` gets its answer as today, in every front: every field it has today (for example the version of a Vault entry), with each secret value replaced by the fixed placeholder. Nothing is dropped. It gets no link and no new sentence.
- **The level decides the wait.** Whether a person must approve before the value is shown follows from the risk level (decisions 2 and 4). After the approval, the person who asked sees the value on the console page, within the fetch time after the approval.
- **The audit row names the place.** The audit row of a value names the web console and has the outcome `released`. MEHO writes this row when it has prepared the answer with the value, before it sends the page. When the sign-in gets too old after MEHO wrote the row and before it sends the page, MEHO adds a row for the same try with the outcome `refused`, and the page has no value. So a `released` row does not prove that the value reached the browser, or that a person saw it.

### 14. High-risk targets

The project owner decided this on 4 December 2026, and made simpler on 8 December 2026 (no second rule for covers). The mark and its raise of a level are partly built already. This record did not name them until now.

- **One mark.** A target can have one mark: "high risk".
- **Who sets it.** MEHO sets it by itself on its own secret store, its own login system and its own database. An Admin or a Platform Admin can set it on any other target.
- **Who takes it off.** Only a Platform Admin takes it off. Taking it off waits for a person. No agent can do it.
- **The raise.** On a high-risk target, and inside MEHO, a change of rights or a call that stores or makes a credential (in the code: a credential `write` or `mint`) is `destructive`. It always waits, and only an Admin or a Platform Admin approves it. The raise never lowers a level.
- **A raised call and its preview.** A call that the mark raises to `destructive` waits for an Admin, also when its operation has no preview. A missing preview does not refuse a raised call. An operation whose own level is `destructive` still needs its preview first. The project owner decided this on 8 December 2026.
- **One rule for covers, on every target.** A standing grant and a run approval never cover `destructive` (decision 4). The mark adds no second rule: it only raises the level of a change of rights and of a call that stores or makes a credential. Every other call keeps its level on a high-risk target.
- **The approval card says it.** The card says when the mark raised a level.
- **Not part of release 0.50:** more than one class of target, for example test, production and control plane, each with its own row in the grid. That gets its own design after release 0.50. Until then there is one mark.

## What goes away

- **The guessed class.** MEHO no longer guesses read, change or delete from a name or an HTTP verb.
- **The delete sign by name.** A delete is declared. It is `dangerous`, or `destructive` when it cannot be undone.
- **The read and write split by guess.** "Read" or "change" is a declared attribute.
- **The token rule.** Today a token runs only `safe` at once. Then the default policy decides.
- **The "my own change" special cases.** Then the one approve rule holds.
- **The "safe write" exception.** The six safe writes become `caution`: the five GitHub ticket writes and the snapshot save `rke2.etcd-snapshot.save`.
- **Rules that read an attribute.** The attribute gives the level, and the level decides.
- **Separate checks for a step and for a child call.** A multi-step operation is one official kind of operation, with one level.
- **A secret value outside the web console.** A plain read on the command line, REST and MCP keeps its fields and shows the placeholder for each secret value. Only a call that asks for a value with `reveal_secret` gets one sentence and a link to the console page. The pipe use of `meho secret read` goes too (decision 13).

## Where the plan is kept as data, and how it is proven

- **The data file.** The plan's tables (the attributes, the rule table, the default grid, the approve table and the fixed rules) will be kept as one data file, `backend/tests/policy_plan/plan_tables.yaml`. The file comes with [#7323](https://github.com/evoila/meho/issues/7323). The docs and the tests will read it. When the plan changes, the data file will change with it, in a pull request.
- **The proof.** [#7322](https://github.com/evoila/meho/issues/7322) proves that the build equals the plan:
  - [#7329](https://github.com/evoila/meho/issues/7329) and [#7331](https://github.com/evoila/meho/issues/7331) make every call get the new model's answer. Their cell tests together check every cell of the grid, for every kind of caller and every way in.
  - [#7357](https://github.com/evoila/meho/issues/7357) generates end-to-end test cases from the data file and runs them against a test install.

## This record replaces

The older records keep their text. Each one should get one status line at the top that points here. That line is not part of this pull request.

### [2026-11-25-custom-policy-model.md](2026-11-25-custom-policy-model.md): replaced

- **Still holds:**
  - two sides: identities, and operations with a risk level;
  - three kinds of caller: person, personal agent, service agent;
  - two layers with an outer limit;
  - lowering a level needs a reason and a fresh sign-in;
  - an agent never approves, and `destructive` always waits;
  - approving from the command line with a browser sign-in;
  - the audit row names the rule.
- **This record replaces:**
  - the one switch `CUSTOM_POLICY` (no switch now);
  - the list of fixed rules (only `destructive` waits and only a person approves);
  - the delete sign and the install's list of delete names (a declared attribute instead; the setting `SERVICE_GRANT_DELETE_SHAPED_PATTERNS` is removed);
  - policies that name who must approve (they may come in release 0.51);
  - custom roles (after release 0.50).

### [sandbox-mode.md](sandbox-mode.md): replaced

- **Still holds:** the idea of one setting for an install that holds only test systems, set when MEHO starts, that no request can change, with a banner and a mark in the audit row.
- **This record replaces:** sandbox mode, its three settings and its delete grants. Test mode `YOLO_MODE` takes their place in release 0.50. The setting `SERVICE_GRANT_DELETE_SHAPED_PATTERNS` is removed.

### [approval-groups-and-self-approval.md](approval-groups-and-self-approval.md): changed

- **Still holds:** approval is a person's decision; AI tools and agents never approve; a plain API token never approves; approve and reject have no MCP path; approving on the command line with a browser sign-in; every approval records who approved and how.
- **This record replaces:** the group rules and the self-approval rules (the one approve rule of decision 4); the token rule "only `safe` runs at once" (the default grid); the read or write split by HTTP method (a declared attribute); the approval freshness times (while signatures are off, a normal session is enough to approve or reject; signatures come in release 0.51, off by default); the emergency self-approval switch `APPROVAL_ALLOW_SELF_APPROVAL` (removed).

### [2026-11-18-four-default-roles.md](2026-11-18-four-default-roles.md): changed

- **Still holds:** the four default roles Reader, Operator, Admin and Platform Admin; each person has exactly one of them; customers add their own roles on top (after release 0.50).
- **This record replaces:**
  - "only an Admin or a Platform Admin approves their own waiting change". Now an Operator approves their own request up to `dangerous`.
  - "an Admin's own change of rights in the web console runs at once". Now a change of rights is `dangerous` by its attribute, and the grid and the approve rule decide. For a change of rights inside MEHO, only an Admin approves.
  - "a call that reads, writes or makes a credential always waits". Now a credential gives `dangerous`, which an admin may let agents run at once.
  - "the emergency self-approval switch stays exactly as it is". Now the switch is removed.

### More records that this record changes

- [2026-11-02-github-ticket-writes-are-safe.md](2026-11-02-github-ticket-writes-are-safe.md): the GitHub ticket writes become `caution`, with the other "safe writes".
- [governed-delete-operations.md](governed-delete-operations.md): a delete is `dangerous`; only a delete that cannot be undone is `destructive`. The `destructive` level keeps its preview and its approval by an Admin.
- [2026-11-09-configurable-policy.md](2026-11-09-configurable-policy.md): its floors that read single facts give way to the floor of decision 3, and its switches go away.
- [login-role-groups.md](login-role-groups.md): which login groups give which role (`JWT_ROLE_GROUPS`) becomes a platform setting and a dangerous setting (decision 11). The self-approval rule of MEHO-SA-Operators goes: an Operator approves their own request up to `dangerous`.
- [2026-10-28-tenant-groups-stay-dangerous.md](2026-10-28-tenant-groups-stay-dangerous.md): the four group operations get their level from their attributes: at least `dangerous`, because they change rights (decision 1). The self-approval switch is removed. Who approves follows the one approve rule and the role rules of decision 4.

## Not decided here

- **When the other settings move.** The move from install variables to the running system is planned for the release after the policy core, but only the move of `JWT_ROLE_GROUPS` is decided for that release.
- **A general rule for dangerous settings.** It is proposed, not decided: every setting that can change who may do what, or what a call may do, is a dangerous setting, and a change of one needs a fresh sign-in and writes an audit row. Decided so far:
  - the dangerous settings of decision 7 keep a fresh sign-in;
  - the login-group setting is a dangerous setting, and a change needs a fresh sign-in and an audit row (decision 11);
  - these are dangerous settings (decision 11): the most secrets one folder call may touch, four lists of what calls may reach, and values for single tenants that let a tenant reach or read more.
- **Where the rows that MEHO already stores belong:** proposed, not decided. These rows are the targets, the flight recorder values (the flight recorder keeps MEHO's record of each call), the policy file rows, one operation's level, and run approvals for a kind of target.
- **Releases (planning default):** lowering a level by an admin in general, and the sign-in rules in the platform policy, come after release 0.50. For a person at `dangerous`, the project owner decided this timing (decision 6).
- **Turning approval off for one operation in release 0.50.** Decision 7 says that it keeps a fresh sign-in. Whether it still exists in release 0.50, or comes back only with lowering a level after it, is not decided here.
- **Where a change of rights inside MEHO is approved.** Only an Admin approves it (decision 4). Whether this works only in the web console, as today, or also on the command line, is not decided here.
- **The announce check and the remote runner path:** whether the check that an agent announced its work, and the path through a remote runner, stay outside the one decision.
- **Which sign-in counts as fresh for a secret value.** A second sign-in through the console's own sign-in client, or a new sign-in through the normal console login. Both force a new login and give the time of the sign-in.
- **Service logins that ask for a value today.** Planning checks that no install depends on it before the build.
- **Smaller points with a working default** (for example: a connector wizard warning for a missing description, one freshness time for all dangerous settings). They are working defaults, not decisions.

## References

- v0.1-spec, section 7: approval is a human decision. This record keeps that line, with one exception for test installs only: in test mode a named robot login approves (decision 8).
- [2026-11-25-custom-policy-model.md](2026-11-25-custom-policy-model.md): the model this record replaces.
- [2026-11-18-four-default-roles.md](2026-11-18-four-default-roles.md): the four default roles.
- [approval-groups-and-self-approval.md](approval-groups-and-self-approval.md): how a person approves today.
- [sandbox-mode.md](sandbox-mode.md): the test-install mode that test mode replaces.
- [governed-delete-operations.md](governed-delete-operations.md): the `destructive` level and its preview.
- `docs/codebase/approvals.md`: how approvals work today.
- `docs/codebase/policy-classification.md`: how levels are given today.
- The Tasks for high-risk targets (decision 14): [#7457](https://github.com/evoila/meho/issues/7457) (the raise of the level), [#7458](https://github.com/evoila/meho/issues/7458) (a target stores the mark, and MEHO marks its own systems) and [#7460](https://github.com/evoila/meho/issues/7460) (who sets the mark and who takes it off, and the sentence on the approval card).
- The Tasks for the default of decision 11: [#6294](https://github.com/evoila/meho/issues/6294) (a new agent needs a grant by default; merged) and [#7988](https://github.com/evoila/meho/issues/7988) (the rule holds on every install, and the setting leaves).
