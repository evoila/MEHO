# Service-principal standing grants (#3151 + #3152)

**Issues:** #3151 (standing scoped auto-approval grants for service
principals) + #3152 (non-agent verdict consults `safety_level`). The two
define one policy model and shipped together.

## Why

A paired consumer add-on drives long multi-step workflows through the
backplane as a **service principal** (OAuth2 client-credentials,
`principal_kind = service`). Its workflow model has a single deliberate
human-approval gate near the end, but the run never reaches it unattended:
the non-agent policy gate parked **every** `requires_approval` op, so a
~10-step substrate build parked a dozen times before the modeled gate —
degrading "review the plan once" into "click approve eleven times" and
training exactly the wrong reflex.

Separately (#3152), the non-agent gate keyed **only** on
`requires_approval` and never consulted `safety_level`, so a **mutating**
`caution` op carrying `requires_approval=False` executed completely
ungated for a service principal (e.g. `POST:/vcenter/vm/{vm}/hardware/disk`).

## The model (two decisions, one PR)

**Since release 0.50.** The policy model decides every call
(`decide_call`, see [policy.md](policy.md), "The decision of a call").
For an operation that declares all nine facts, a live standing grant or
run approval covers a waiting call of a service login by its level: up
to `dangerous`, never `destructive`, also for a credential call or an
address from the caller. A run approval covers it only while the person
who approved it may approve the call at that level
([run-approvals.md](run-approvals.md)). No cover helps a Keycloak write in MEHO's
own login realm (`grant_cover_check.py`), a call that always waits by a
rule for the call itself ("wait when set", a credential call by its input
or its connector's mark), or an operation marked "a person approves each
call". Grant create (`_review_by_level`) refuses a maker without the
operation's role, a wildcard in the operation id, the connector id or the
login, and an operation that no grant can cover: a `destructive` level in
force, or every call of it waits. A grant that names one target is checked
with that target, so a target marked high risk counts
(`cover_refusal_by_level`); a target the maker's tenant does not have is
refused. A target name pattern (`target_name_pattern`) is stored as
before. A request for a run approval passes the same check. A standing
grant covers a call up to `dangerous`, never `destructive`. MEHO makes,
reads, renews and uses no delete grant. Migration `0206` ends every live
standing grant, delete grant and run approval when the upgrade runs its
database step. Every start ends a live delete grant too
(`operations/old_policy_rows.py`). The rules below (`never_covered_reason`, the delete sign, the
credential refusals) still hold for an open row:
a typed or multi-step operation that leaves out one of the nine facts
(every connector package operation today). The gate section below
describes the gate before release 0.50.

**Operator decisions recorded at ship time (2026-08-27):**

1. Standing scoped auto-approval grants for service principals are
   approved as a capability.
2. #3152 resolves as its **option 1**: the non-agent gate now consults
   `safety_level`, with standing grants as the sanctioned path for
   unattended mutations.

### The gate (`operations/_validate.py::_non_agent_verdict`)

Enforcement is **service-principal-only**. The branch structure:

| Principal | `requires_approval` | mutating `caution` / `dangerous` | safe / read |
|---|---|---|---|
| `USER` (person) | park (queue) | park; a `caution` op runs at once in the web interface (#3980) | `safe` runs at once; a token call parks a `caution` read (#3980) |
| `SERVICE` (client-credentials) | park unless granted | **park unless granted** (#3152) | auto-execute |
| `AGENT` | `resolve_verdict` (agent-permission model) — untouched | | |

A person follows the web-interface and token rule of
`_person_park_reason` (#3980; see
[agent-permission-model.md](agent-permission-model.md#safety-levels-at-a-glance)).
Standing grants apply **only** to a `SERVICE` principal. The
`principal_kind` claim tells a person from a service principal
(`user` vs `service`, `auth/jwt.py::_extract_principal_kind`). Agents are
unaffected — they keep the `AgentPermission` verdict model.

**Classifying `SERVICE` (#3178).** An explicit `principal_kind` claim
always wins, but a Keycloak client-credentials client often carries **no**
such claim (no `principal_kind` mapper), which historically fell back to
the `user` default and left this whole gate — and any standing grants —
silently inert. `_extract_principal_kind` therefore infers `service` for
the **absent-claim** case on either of two positive markers:

1. **Username-prefix marker (#3178).** The token's username claim (default
   `preferred_username`, `JWT_SERVICE_ACCOUNT_USERNAME_CLAIM`) bears
   Keycloak's reserved `service-account-<clientId>` prefix (default
   `service-account-`, `JWT_SERVICE_ACCOUNT_USERNAME_PREFIX`).
2. **Token-shape marker (security review S11, `_is_client_credentials_token`).**
   Independent of the username mapper: the token carries a client-identity
   claim (`azp` or the RFC 9068 `client_id`) and **none** of the
   interactive-session claims (`auth_time` / `session_state` / `sid`) that
   Keycloak stamps on an authorization-code / direct-grant token. This
   backstops marker 1 for a realm that clears the prefix
   (`JWT_SERVICE_ACCOUNT_USERNAME_PREFIX=""`) or omits/renames the
   `preferred_username` mapper — the config-dependent fail-open S11 closed
   (a false negative on marker 1 alone would have let a client-credentials
   principal auto-execute a mutating `caution`/`dangerous` op).

Fail-closed for the policy path: only a positive marker *upgrades*; any
unrecognised shape stays `user`, and an interactive human token (which
always carries a session claim) is never upgraded, so a person keeps
the person rule. As a residual-drift signal, `_non_agent_verdict`
emits a WARN (`policy_gate_grant_holder_classified_non_service`) whenever a
**parking** non-service principal still holds ≥1 live grant.

**"Mutating" is grounded in existing descriptor fields** (no new column,
`_is_mutating`): an ingested op is read-class iff its HTTP `method` ∈
`{GET, HEAD}` (the `_READ_METHODS` set in `_validate.py`); a typed / composite op
carries no `method`, so its curated `safety_level` stands in (`safe` =
read, `caution` / `dangerous` / `destructive` = write). `destructive`
parks always **and is never grant-satisfiable** (#3183); `dangerous`
parks always; a `caution` op parks only when mutating.

When a `SERVICE` op would park, the gate consults a live standing grant
(`connector_id` must be supplied so the grant's connector scope can be
matched — the dispatcher and the composite sub-op gate both pass it; the
gateway path is safe-only and never needs it). A match auto-approves the
op and records the use; absent a match, the op parks for a human decision.
Which waiting call a grant can cover depends on whether the operation
declares all nine facts:

- **An operation that declares all nine facts** is covered by its level:
  up to `dangerous`, never `destructive` (that level always waits for a
  person). A `dangerous` call with a credential or an address from the
  caller can be covered. The one mark that refuses the grant lookup is
  `declare_per_call_approval` (`op_classes.py`; for example
  `msad.group.add-member`, `msad.group.remove-member`, `secret.move` and
  every operation registered as a change of rights, such as the Keycloak
  writes that change a token or a role): a person approves each call, and
  grant create refuses such a grant — `per_call_approval_grant_reason`. A
  call that always waits (`model:always_waits`) gets no cover either
  ([policy.md](policy.md), "The two covers").
- **An operation that leaves out a fact** is refused **before** any grant
  lookup, so even a stale grant row cannot auto-approve it, when it reads,
  writes or makes a credential, has a parameter marked
  `x-meho-caller-address: true` (it connects to an address the caller
  gives — `caller_address_grant_reason`), has the per-call mark or the
  "always wait" mark, or has a delete sign (`never_covered_reason`). A
  person approves each such call.

A platform admin can turn approval off for some of these operations, for
example `msad.group.add-member`, for the whole install or for one tenant's own
copy. Both the console and the REST API or CLI need a written reason; the REST
API and the CLI also need a fresh sign-in. The edit is written to the audit
log. After it, a person in the web console runs a `caution` operation at once,
and a `dangerous` operation still waits because of its risk level. A standing
grant still does not cover the operation. MEHO refuses the edit for an
operation registered as a change of rights, such as the Keycloak writes named
above (`approval_off_rights_change`), for an operation with a caller-address
parameter (`approval_off_caller_address`), and for a destructive operation
(`approval_off_destructive`). The table "Edit rules" in `spec-ingestion.md`
has the full list.
At call time, for a service login, the cover step of `decide_call`
(`_cover`) first checks an operation that leaves out a fact: when
`policy/fixed_rules.py::fixed_rule_for` names a rule for it (a credential
call, a change of rights or of the policy, a destructive operation, a
delete, a caller-address field), the gate looks up no standing grant and
no run approval. The wait reason the caller reads stays the same. For
such an operation, one function gives the other refusals:
`never_covered_reason` in `service_grants.py`. It returns the kind and the
reason of the first that holds: a credential call, per-call approval, a
caller-address field, always wait, a delete sign. The run approval gate
uses the same function in `_never_covered`, and also refuses a root shell
command there ([run-approvals.md](run-approvals.md)). For an operation
that declares all nine facts, neither check is asked: the level in force
decides, and both gates refuse only the per-call mark.

### Credential calls

For an operation that leaves out a fact, one rule, in `service_grants.py`:
a call that reads, writes, makes or uses a credential always waits for a
person. No standing grant, no agent grant and no run approval covers it.
An operation that declares all nine facts is covered by its level (see
above). There, only a call that handles a credential by its input or by
its connector's mark always waits (`model:always_waits`).

- The classes are `credential_read`, `credential_write`,
  `credential_mint` and `credential_use` (`CREDENTIAL_CLASSES`, the same
  set as `CREDENTIAL_OP_CLASSES` in `op_classes.py`). A person's own call
  of a `credential_use` operation follows its risk level and approval
  mark. The class comes from the class
  stored on the row of an ingested operation first, then from the op id
  (`resolve_op_class`: a connector's `declare_op_classes`, or the core
  lists in `broadcast/events.py`). A step of a multi-step operation has
  only its op id.
- `credential_grant_reason` gives the reason: "A standing grant, an agent
  grant or a run approval never covers 'OP': it reads, writes or makes a
  credential, so a person approves each call." For a `credential_use`
  operation that no connector marked credential capable it says "it uses
  a credential" (`only_uses_credential`). `never_covered_reason`
  returns it with the kind `credential`, for an operation that leaves out
  a fact.
- For an operation that leaves out a fact, or with no stored row of it,
  grant create refuses such an op by op id before the lookup, and by the
  stored class after it. The answer is the reason plus "Leave it out."
  (`credential_refusal`). For an operation that declares all nine facts,
  grant create checks the level (`_review_by_level`), so a `dangerous`
  credential read can get a grant.
- `credential_call_waits` says whether such a call waits: every
  `credential_write`, `credential_mint` and `credential_use` call, and a
  `credential_read` call when its floor applies (a read marked in code as one that returns
  no secret value runs at once; `vault.kv.read` waits only with
  `reveal_secret`). The agent verdict and the run approval notes use it.
- An install or tenant override that turns approval off does not turn it
  off for an op that writes or makes a credential, when its code turns
  approval on (`op_policy._with_floors`). So a person's own call of such
  an op waits too. A `credential_read` op has its own floor for this.
- A service call of such an op counts at least as `dangerous`. For an
  operation that declares all nine facts the credential fact gives that
  level (the rule table). For an operation that leaves out a fact the
  floor of an open row raises it (`call_level._open_row_floor` uses
  `descriptor_credential_waits`). The read exceptions above run at
  once.
- When a call waits because it handles a credential by its input or by
  its connector's mark (`credential_call`), its reason ends with "the
  operation reads, writes or makes a credential, so no standing grant, no
  agent grant and no run approval covers it; a person approves each
  call" (`_validate.CREDENTIAL_WAIT_NOTE`).
- Some operations can read, write or make any credential, because the
  caller says what they do. A connector marks them with
  `declare_credential_capable` (`op_classes.py`; today `k8s.exec`,
  `k8s.apply`, `k8s.delete`, `k8s.label`, `k8s.annotate`,
  `k8s.namespace.create`, `proxmox.api.write`, `argocd.app.set`,
  `argocd.appproject.create` and `argocd.appproject.update`). Every
  `k8s.apply` counts, for every kind of object: there is no list of kinds
  that keep the rules of `k8s.apply` (see
  [connectors-kubernetes.md](connectors-kubernetes.md)). Their class stays as it is, so the approval card
  and the feed still show the call. `credential_grant_reason` and
  `credential_call_waits` count them as credential calls, so every rule
  in this list holds for them: each call waits for a person, grant
  create, agent grant create and run approval create refuse them with
  the same reason, and an override does not turn their approval off.
  `raise_descriptor_for_params` sets `requires_approval` and
  `credential_call` on the row of each of their calls, so a person's own
  call waits too, also when the stored row asks for no approval.
- For a family of op ids a connector gives a match function instead:
  `declare_credential_capable_match` (`op_classes.py`). Today the
  Kubernetes connector matches the operations an ingest makes from a
  Kubernetes API file (`connectors/kubernetes/ingested_paths.py`): every
  call that reads or writes a Secret, runs a command in a pod (`exec`,
  `attach`), opens a port forward or a proxy, or makes a ServiceAccount
  token, and every write (`POST`, `PUT`, `PATCH`, `DELETE`) on the path
  of an object or of a collection of objects, of every kind, namespaced
  or cluster-wide, of an ephemeral container, or of the approval of a
  certificate signing request, and every write to another sub-part of one
  object (a path that goes on past the name of the object). A path can
  have any prefix in front. Only a `status` or `scale` sub-part right
  after the name of the object keeps the rules of the operation.
  The match reads the path of every operation made from an ingested API
  file, whatever the product: an API file of another product whose paths
  have the same form (`/api/v1/namespaces/...`,
  `/api/v1/<cluster-wide core kind>/...` or `/apis/<group>/<version>/...`)
  gets the same rule. The method is read without case.
  A stored operation whose path looks like a Kubernetes path without the
  usual start (`GET:/namespaces/{namespace}/secrets`) gets the answer of
  the same call on the full path (`full_kubernetes_path`,
  `connectors/kubernetes/short_paths.py`). No grant, agent grant or run
  approval covers such a call where it waits, and grant create refuses
  it. A grant that already names it stays stored.
- A connector can also tell from the params of one call that it writes a
  credential: `declare_credential_check` (`op_classes.py`). Today three
  operations use it:
  - `proxmox.api.get`: a path that reads inside a guest, opens a console
    or returns a stored secret
    (`connectors/proxmox/op_classes.py::path_reads_guest_or_secret`, see
    [connectors-proxmox.md](connectors-proxmox.md)).
  - `argocd.app.sync`: a sync that names its own `revision`
    (`connectors/argocd/op_classes.py::sync_sets_a_revision`, see
    [connectors-argocd.md](connectors-argocd.md)).
  - `linux.sysctl.write`: a key or a value that can make the kernel run a
    program or write a file
    (`connectors/linux/op_classes.py::sysctl_write_can_run_a_program`, see
    [connectors-linux.md](connectors-linux.md)).

  The
  dispatcher, the preview and a step of a multi-step operation check the
  params when the call is made (`operations/wait_when_set.py`). They set
  `requires_approval` and `credential_call` on the row of that call, and
  `descriptor_credential_reason` and `descriptor_credential_waits` read
  it. So such a call waits for a person, and no grant and no run approval
  covers it. Grant create still takes `proxmox.api.get`,
  `argocd.app.sync` and `linux.sysctl.write`: a plain read, a sync
  without a revision and a plain kernel tuning value keep their rules.
- The rule for writes: a write that chooses what a system runs later, or
  who gets rights, waits for a person on every call. A write that only
  starts what is already defined keeps its rules, because the definition
  had to pass this rule when it was written. Writes that wait on every
  call: `k8s.delete`, `k8s.label`, `k8s.annotate` and
  `k8s.namespace.create`. Examples that keep their
  rules: `k8s.cronjob.run`, `k8s.scale`, `k8s.rollout.restart`,
  `k8s.cordon`, `linux.service.control`, `argocd.app.sync` without a
  revision and `argocd.app.rollback`.
- The approval request of a credential call has `credential_wait` in its
  proposed effect: one line that says why it waits
  (`service_grants.CREDENTIAL_CARD_LINE`; for a `credential_use` call
  `CREDENTIAL_USE_CARD_LINE`, which says "it uses a credential"). The
  approval card shows it.
- A grant row that names such an op stays stored. It never runs a call
  that always waits (a credential call by its input or by its connector's
  mark), nor a call of an operation that leaves out a fact. `meho
  service-principals grants list` shows it.
- The child operation check (`governed_subops.classify_subop_grantability`)
  marks such a step as not grantable, with the same reason.
- A guard test (`tests/test_credential_class_guard.py`) goes over every
  registered operation. An operation that stores or returns a secret value
  must have one of the three classes. The test finds such an operation by
  a secret tag (`secret-write`, `credential-mint`, ...), by a
  secret-shaped parameter name on a write, or by a secret-shaped text
  field in its answer that it did not declare plain.
A call that sets a param a connector marks with `declare_wait_when_set`
(`op_classes.py`; today `secret_field_map` and `flight_recorder_capture`
of `targets.register`) waits for a person too: the dispatcher marks that
call as always waiting (`operations/wait_when_set.py`), so no grant and
no run approval clears it. A call without these params keeps the rules of
the op.
An input that names a secret in Vault for MEHO to read carries the schema
mark `x-meho-secret-ref: true` (`operations/secret_ref.py`; for example the
`ref` of `k8s.secret.compare_to_ref`, the `paths` of `vault.kv.compare`,
the `password_secret_ref` of the Keycloak and Vault userpass writes and the
`secret_env` of `linux.script.run`). Registration hands the marked inputs to
`declare_secret_ref_params`, which gives them the same "wait when set"
rule. Each call also reads the mark from the schema of the looked-up row
(`call_sets_secret_ref`), so a row loaded without its registration waits
too; a mark that is not `true` or `false` makes every call wait. On top,
the approval card of such a call runs no preview, permission
check or warning of the connector (`operations/_preview.py`), so MEHO
reads the named secret only in the call a person approved. The card of a
credential-class call then shows the marked inputs only, copied from the
params. A connector whose hooks show the ref or read the target, never the
named secret, keeps them with `declare_card_reads_no_secret_ref` (the
built-in Keycloak, Kubernetes Secret, Linux script, AD password and Vault
userpass writes); their calls still wait. A mark that is not a bool, or a mark that
sits outside a top-level input stops the registration.
Parking is not refusal: a service principal can still propose a
destructive op and read its result after a human approves. The steps are in
[`approvals.md`](approvals.md#an-add-on-proposes-a-governed-destroy-3478).

**A multi-step operation is checked twice (#5063).** A composite (for
example `vmware.composite.vm.create`) has its own `safety_level` and
`requires_approval`; the vCenter write composites ship as `dangerous` with
`requires_approval=True`, or as `caution`. The dispatcher's policy gate
checks the composite's **own** op id first, before the handler runs. Then
`enforce_subop_policy` (`operations/composite.py`) checks each **write
step** on the step's op id. Neither check reads the other's grants: a grant
on the composite does not cover a step, and grants on the steps do not
cover the composite. So a service principal that runs a composite
unattended needs **both**:

- a grant on the composite op id, naming the connector of the call, and
- a grant on each write step, naming the connector the step check uses.
  For the vCenter composites that is the connector the target resolves to:
  `vmware-rest-8.0` for a vCenter 8.0.x target, `vmware-rest-9.0` for a
  9.x target (#4991). Before #4991 every step was checked under
  `vmware-rest-9.0`; a step grant for a vCenter 8 target that names
  `vmware-rest-9.0` no longer matches and must be written again with
  `vmware-rest-8.0`.

What happens when one kind is missing:

| Missing grant | What happens |
|---|---|
| on the composite | The whole call answers `awaiting_approval` before any step runs. The step grants are not read. After a human approves, the resume runs as that person, so the step grants are still not used. |
| on a write step | The composite runs up to that step. That step waits for approval; the result names the approval request. The steps before it are done. |
| on a read step | Nothing. Read steps (`GET` / `HEAD`, or a `safe` typed step) are not gated and need no grant. |

The write steps of a composite are listed by the governed-subop route
(see [Governed-subop discovery](#governed-subop-discovery-3349)).

### The grant (`db/models/grants.py::ServicePrincipalGrant`, `operations/service_grants.py`)

One row authorises exactly one `(principal_sub, op_id, connector_id,
target-scope)` tuple in a tenant to run unattended. **Every scope is
explicit — no wildcards** on `principal_sub`, `op_id`, or `connector_id`
(contrast `AgentPermission`, whose `op_pattern` is a glob for the *agent*
model). Creating the grant IS the operator's upfront review, deny-by-default
absent a match.

**Role floor.** Some ops need a role from the person who runs them
(`operations/role_floors.py`): `targets.register` and the `topology.*`
writes need `tenant_admin`. A grant lets the service principal run the op
with no approval, so the person who makes the grant needs the same role,
like the person who approves a parked call. `_review` checks
`role_floor_denial(op_id, creator_role)` and raises `GrantRoleFloorError`
(a `GrantValidationError`) below the floor. Every path that makes a grant
passes `_review`: `create`. It takes
`creator_role`, the role of the person. Its default is `operator`, the
lowest role that makes grants, so a caller that does not pass it is held to
the floor. REST answers 403 `role_floor_required: <op> needs the
Admin role; your role is Operator`: the text names roles as people see
them. REST and the console both pass the role from the helper
(`Operator.effective_tenant_role`), so a platform admin is not refused
below the floor, whatever their role group in the tenant is. The grant writes of the console need `tenant_admin` anyway.

**The approve rule.** A grant approves the service principal's calls ahead
of time, so its maker must be a person who may approve such a call. After
the other checks, `_review` asks the one approve rule
(`policy/approve_rule.py`, `may_approve`) with the maker's role (a platform
admin counts as Platform Admin, from `creator_platform_admin`), the level in
force of a call of the op on the grant's one target (or on no target), and
the stricter entries of the stored policy files of the install and the
tenant (`approvals.levels`, `approvals.operations`). So with
`approvals.levels.dangerous: Admin` an Operator cannot make a grant for a
`dangerous` op; an Admin can. An op MEHO cannot find yet may load at any
level a grant covers, so the maker must be allowed for `safe`, `caution`
and `dangerous` alike: with `approvals.levels.caution: Admin` an Operator
cannot make a grant for it. An op that leaves out a fact gets the same level
check as one that declares all nine: a `destructive` level or a call that
always waits (for example on a high-risk target) refuses the grant for
every role. A refusal raises `GrantApproveRuleError` (a
`GrantValidationError`) and puts its rule on the audit row
(`approval_rule`); REST answers 403 `approval_group_required: ...` with the
roles that may make it.

**A grant over the target writes.** `targets.register` and
`targets.update` mark `host` and `fqdn` as addresses MEHO connects to.
Both declare all nine facts, so the level decides. `targets.register` is
`dangerous`: grant create takes a grant for it, and a standing grant or a
run approval runs its call for a service login. `targets.update` is
`destructive` (it cannot be undone): grant create refuses a grant, and
every call waits for a person ([targets.md](targets.md)).

The **target scope** is one of three shapes:

- a concrete `target_id` — the op on exactly that target (matched
  **exactly**);
- **neither `target_id` nor a selector** — a targetless / tenant-wide op
  (`target_id IS NULL`). A null `target_id` is matched **literally**, not as
  an any-target wildcard;
- a **target selector** (#3349) — `target_product` and/or
  `target_name_pattern`, resolved at dispatch time against the target
  fingerprint (see below).

**The target's connector must be the grant's connector.** The dispatcher
picks the connector that runs a call from the target, not from the call's
`connector_id`. So before any lookup, `consult_and_record_grant` asks which
connector the target picks
(`operations/_target_connector_limit.py::target_picks_other_connector`).
When that is not the grant's `connector_id`, no grant (ordinary or delete
grant) covers the call, and it waits for a person. A target that resolves
no single connector is left to the `no_connector` / `ambiguous_connector`
answers of the run step. Test: `tests/test_service_grant_target_connector.py`.

### Null-target is not a wildcard — the runtime hint (#3349)

A grant created with `target_id=null` in the belief that null means "any
target" never matches a target-scoped dispatch — null is matched literally.
Before #3349 that misfire was silent: the op parked with a generic
service-principal-park reason and no signal the null was matched literally
(exactly how a provisioning run misfired). Now, when a service-principal
dispatch would park and the **only** live candidate grant for the same
`(principal_sub, op_id, connector_id)` is a **pure null-target** grant (no
selector), the gate appends a hint to the park reason naming the mismatch —
"this service login has a standing grant with no target, and such a grant
covers only calls with no target … Give the grant this target, or a product or
a name pattern of targets". The hint lookup
(`service_grants.null_target_only_park_hint`) runs only on the park path (the
slow path), never on the auto-execute hot path.

### Target selectors — grants for targets that do not exist yet (#3349)

A **selector** grant carries `target_product` and/or `target_name_pattern`
in place of a concrete `target_id`, so an operator can authorise "this op, on
any target with `product=<x>` whose name matches `<pattern>`, for this
principal" **before** those targets exist. This is what lets a blueprint that
registers its own appliances mid-run execute unattended without a per-target
grant. At dispatch (`find_live_grant`):

- a concrete-`target_id` grant is tried **first** (a specific grant always
  wins over a broad selector);
- absent that, selector grants for the same exact
  `(tenant, principal_sub, op_id, connector_id)` are evaluated against the
  dispatch's target fingerprint — `target_product` matched exactly,
  `target_name_pattern` an `fnmatchcase` glob over the target name (a NULL
  dimension is "don't care", but at least one is set so a selector is never a
  blanket any-target match);
- a **targetless** dispatch (no target) never matches a selector — a selector
  needs a fingerprint.

The selector is still exact on `(tenant, principal_sub, op_id, connector_id)`,
still deny-by-default, still honours revocation + expiry, and — crucially —
**delete-shaped ops stay un-grantable regardless of the selector** (the
create-time refusal fires before the target scope is even considered). The
wildcard is requested **explicitly** via the selector fields; it is never
implied by a NULL `target_id`. `target_id` and a selector are mutually
exclusive (a 422 at the schema boundary). A selector match is **visibly
distinct** on the grant-read surface (`target_product` /
`target_name_pattern` are non-null) and in the auto-approval audit row
(`matched_by="selector"` + the selector predicate under `target_selector`).

An `op_id` **may** carry a literal query string (e.g.
`POST:/vcenter/vm/{vm}/power?action=start`,
`POST:/vcenter/ovf/library-item/{ovfLibraryItemId}?action=deploy`): several
governed vCenter ops key each `?action=` verb as its own exact op id, so the
`?` there is a literal part of the id, not a glob. Such an op id is accepted
verbatim and matched by exact string equality; a `*` anywhere — or a
malformed `?` (no `key=value`) — is still refused as a wildcard. Without
this, a service principal could never hold a standing grant for the
`vm.power` / `vm.deploy_from_library` / host-software composite sub-ops, so
those composites always parked for service principals.

- **`reason` is required** (the review flow — the body carries the
  operator's justification).
- **`expires_at`** optional (a standing grant is permanent by default).
- **`revoked_at` / `revoked_by_sub`** — revocation is a **soft-delete**:
  the row is retained so the grant history stays visible (same forensic
  visibility as a human approval decision). Expiry and revocation are both
  honoured **at dispatch time** by the lookup filter (`revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > now)`); no sweeper is needed — an
  expired / revoked row simply stops matching.
- **`revoked_reason`** (#3489) — an optional reason the operator gives when
  revoking. This mirrors create: create *requires* a `reason`, revoke
  *accepts* one. When given, it is stored on the grant row and also lands
  as `reason` in the `service_grant.revoke` audit row payload (the route
  binds `audit_reason`). A revoke without a reason stays valid; the column
  is then NULL and the audit payload has no `reason` key.

Uniqueness ("at most one active grant per fully-scoped key") is enforced by
two **partial** unique indexes — `uq_service_principal_grant_targeted`
(`WHERE target_id IS NOT NULL AND revoked_at IS NULL`) and
`…_targetless` — split because the nullable `target_id` would defeat a single
unique index on the targetless case (`NULL != NULL`), and scoped to
`revoked_at IS NULL` so a revoked scope can be re-granted. Since #3349 the
`…_targetless` index is narrowed (`WHERE target_id IS NULL AND target_product
IS NULL AND target_name_pattern IS NULL AND revoked_at IS NULL`) so a selector
grant — which also keys `target_id IS NULL` — is not forced into the single
pure-targetless slot. Selector-grant uniqueness ("at most one active selector
per `(key, target_product, target_name_pattern)`") is enforced in the CRUD
layer (`ServicePrincipalGrantService.create`, NULL-safe on the nullable
selector columns) rather than by a partial index, sidestepping the awkward
NULL-vs-NULL portability across Postgres / SQLite.

**A grant that has ended does not block a new one (#5424).** A grant whose
`expires_at` is in the past gives no rights, but an index cannot compare with
the current time. So both indexes also carry `AND replaced_at IS NULL`
(migration `0134`, on `service_principal_grant` and `sandbox_delete_grant`).
When a grant is created, `_insert` first sets `replaced_at` on every ended,
never revoked row with the exact same key (target id and both selector
columns matched NULL-safe), in the same transaction. The selector check skips
rows with `replaced_at` set too. Then:

- the same grant can be made again without a revoke first;
- a grant that has not ended still blocks a second one (422 "already exists;
  revoke it first");
- the ended row keeps its `expires_at` and `revoked_at`, so it stays in the
  history and in the list with `include_expired=true`. `replaced_at` is not
  part of the read shape;
- a refused create is rolled back, so it marks nothing.

### Orphaned grants — the target was deleted or registered again (#3430)

A grant with a concrete `target_id` matches only that exact target id. When
the target is deleted (`DELETE /api/v1/targets/{name}` stamps `deleted_at`)
or torn down and registered again (the new registration gets a **new** id),
the old grant can never match again. The run then waits for approval on
every op the grant was meant to cover. Deleting a target does not touch its
grants, so before #3430 nothing showed this.

Now every grant read (list, show, and the create response) marks such a grant
as **orphaned**:

- `orphaned: true` — the grant is not revoked, it has a concrete `target_id`,
  and no live (`deleted_at IS NULL`) target with that id exists in the tenant.
  A target id with no row at all counts too.
- `orphan_remediation` — a plain-language fix: create a new grant with a
  target selector (`target_name_pattern` set to the old target name when MEHO
  still knows it, or `target_product`), which matches by name or product and
  so survives a new registration; then revoke the orphaned grant. The
  suggested pattern escapes `*`, `?` and `[` in the old name (`glob.escape`),
  so it matches that name literally and not a look-alike target.

Rules:

- **Read-time check only.** `orphaned` is not a stored column. It is worked
  out on each read by `service_grants.classify_orphaned_grants` (one query for
  live targets, plus one for old names only when something is orphaned).
- **Never auto-revoked.** MEHO does not revoke or change an orphaned grant.
  Cleanup stays an operator decision.
- **Selector and targetless grants are never orphaned** — they do not point
  at one target id. Revoked grants are not flagged either (they are already
  cleaned up).
- **Surfaces.** REST returns the two fields on `ServiceGrantRead`. The CLI
  `grants list` adds an `ORPHANED` column and a count line; `grants show`
  prints `orphaned: yes` and the remediation. The console `/ui/grants` shows
  an `orphaned` status badge with the remediation under it.

A named grant profile attached at target registration (so a grant set is
applied again by name on a new registration) is **not built**. The selector
grant already survives a new registration, so it covers the same need.

### Delete-shaped guardrail

A grant is the **floor** of what runs unattended, never a bypass of a
modeled destructive gate, so `ServicePrincipalGrantService.create` refuses
delete-shaped ops:

- **by a built-in name pattern** (`STANDING_GRANT_DELETE_PATTERNS` in
  `delete_names.py`, `fnmatchcase` over the op id: `DELETE:*`, `*.delete`,
  `*.destroy`, `*.remove`, `*.purge`, `POST:/vswitch/*`; an install cannot
  change the list),
- **by vendor action name** (#4632): an ingested op id whose last path part
  starts with `Destroy`, `Delete`, `Remove` or `Unregister`, for example
  `POST:/VirtualMachine/{moId}/Destroy_Task`. The word may also follow a
  vSAN prefix (`VsanClusterRemoveShare`), and a query with the part
  `action=delete` counts too (#4973). VI-JSON (the JSON form of
  vCenter's older object API) sends every method as a `POST`, so neither
  the HTTP method nor a pattern sees these deletes. The word list and the
  rule are the ingest parser's, in `meho_backplane/delete_names.py`; the
  parser, the grant service, the flight recorder and the stored-delete
  review all import that one module. Lookalikes such as `Destroyer_Task` or `Reset_Task` stay grantable,
  and
- **by descriptor** (best-effort when a descriptor resolves via
  `lookup_descriptor`): the `destructive` safety tier (#3183), the HTTP
  `DELETE` verb. `hard_to_undo` is no delete sign, and no free-form tag
  is one: tags are for grouping and display.

The first two signs need only the op id (`delete_shaped_refusal_reason`),
so they also work for an op with no stored row. All three signs are one
rule, `delete_grant_reason`, and it is consulted at **both** ends:
create-time (above) and dispatch-time (`consult_and_record_grant`). So a
grant row that is older than the sign can never satisfy the op: a grant
made before a pattern joined the list (a release that adds one), a grant
predating an op's promotion into the `destructive` tier, or a grant row
written for a VI-JSON delete. An inner step of a multi-step operation
reaches the gate as an in-memory record with only its declared level — no
method, no tags — so for it the op id is the only sign: the action name is
what catches `Destroy_Task`, and the pattern list is what catches an inner
`DELETE:` step or a typed `*.delete`. That is what makes "a standing grant
can never satisfy a destructive op" hold whether the grant is being created
or consulted. A grant row that already exists for such an op stays in the
list but never lets the op run; revoke it with
`meho service-principals grants revoke <id>`.

Ops the workflow models as its human gate (e.g. a bring-up start) are
expected to stay ungranted — the grant list is the floor, not a bypass.

### Grant-use audit (same visibility as a human decision)

Every grant use writes one audit row via
`service_grants._record_grant_use`, mirroring an approval **decision** row
exactly (`method='APPROVAL'`, `path='approval.decision'`, `status_code=200`)
so it is indistinguishable in the ledger from a human Approve — except
`reviewed_by` reads `grant:<id>` and the payload carries
`decision='auto-approved'` + `grant_id` + `reason="auto-granted by standing
grant <id>"`. It is written in its own committed transaction before the op
runs (the synchronous-audit invariant), and a fail-open
`approval.auto_approved` broadcast is published for parity with a human
decision's `approval.approved`. A **selector** match (#3349) additionally
carries `matched_by="selector"` and the selector predicate under
`target_selector`, so the ledger shows the op ran on a runtime-created target
the selector authorised (a concrete / targetless match records
`matched_by="target"`).

The row also carries lineage ids (#3695): `request_id` (the same value the
call's `DISPATCH` row carries), `agent_session_id` (agent-run or MCP
session; NULL for a plain REST call) and `parent_audit_id` (the multi-step
parent's audit id when a child step was cleared). Details:
[`approvals.md`](approvals.md#service-principal-standing-grants--safety_level-gate-3151--3152).

## Run approvals (#4126)

A standing grant covers one operation for good. A **run approval** covers
the operation list of one automation run: the add-on asks, a person
approves the list once, and it ends with the run. The gate checks it after
the standing grants, with the same delete rule and the same credential
read rule. See
[run-approvals.md](run-approvals.md).

## Read scope: limit a service principal's reads to named targets (#4992)

A standing grant can only let a service principal do more. The read scope
is the one thing that lets a person narrow its reads. Without a scope a
service principal runs every `safe` operation at once on every target of
its tenant, as the gate table above says. With a scope it may read only
the targets in the list.

**The scope** (`db/models/grants.py::ServicePrincipalReadScope`,
`operations/service_read_scopes.py`). One row per `(tenant, principal_sub)`
with a JSON list of entries. Each entry is exactly one of:

| Entry | Meaning |
|---|---|
| `target_id` | reads on exactly that target |
| `target_product` and/or `target_name_pattern` | a selector, the same shapes a standing grant uses: `product` exact, `name` an `fnmatch` glob. It is checked at call time, so a target registered after the scope was set can match. |
| `no_target: true` | `safe` calls that have no target may run |

Setting the scope replaces the whole list. Clearing it deletes the row; the
principal then reads every target again.

**The check** (`_validate.py::_non_agent_verdict`, via
`service_read_scopes.read_scope_denial`). It runs for a service principal
on a call that would run at once: a `safe` operation, or a read-only
`caution` operation (`GET` / `HEAD`). It also runs for a read that a
standing grant or a run approval covers: a cover never widens the targets
the principal may read (`decide_call._read_scope_refusal`). A read is a
call with the HTTP method `GET` or `HEAD` (a `safe` call with no method),
or a call whose row declares a read that changes nothing. The row as it
was registered counts, and for a step the stored row of the step's
operation: a raised level or the level a multi-step operation gives a step
never turns a read into a change (`decide_call._is_read`). The scope is read
once per call, so the cover lookup and the run use the same answer. The
refused call does not use the cover: no `approval.decision` row is written. When
the principal has a scope and
no entry covers the call's target, the verdict is `deny`. The result has
`status=denied` and the stable error code `read_scope_denied`; the reason
names the target and the principal and says how a person changes the
scope. The dispatcher writes one `denied` audit row, as for every deny. A
call without a target is refused unless the scope has the "no target"
entry. The check reads one row and writes nothing, so `preview_operation`
reports the same verdict (`policy_verdict=deny`).

**A topology refresh and a target discovery** follow the scope too.
`POST /api/v1/topology/refresh/{target_name}`, the console refresh and
`GET /api/v1/targets/discover` read through a connector without the policy
gate, so they check the scope themselves (`operations/live_read_gate.py`).
A target outside the scope gets 403 `read_scope_denied`, and MEHO does not
call the connector. A discovery without a seed target needs the scope's
"no target" entry. The same check refuses an agent whose grants do not let
it run `topology.refresh` or `targets.discover` at once (also the agent of
a hosted agent run), a revoked agent login and a runner login.

What the scope does not change:

- A change (a mutating `caution`, `dangerous` or `destructive` operation,
  or any `requires_approval` operation) keeps today's rules: it waits for
  approval unless a standing grant covers it. The scope never turns a
  "waits for approval" into a refusal.
- A principal without a scope gets exactly today's verdicts.
- A person (`principal_kind=user`) and an agent login are never limited by
  a scope row. Agent logins already have `deny` grants.
- A step of a multi-step operation that goes through the step gate
  (`composite.enforce_subop_policy`) gets the same check as the direct
  call, also under a run approval.

**Who writes it.** Only a person, like a grant: set and clear carry
`require_human_principal`; a token of an agent, a service principal or a
runner gets 403 `human_principal_required`. Every set and clear writes an
audit row (`service_read_scope.set` with the stored entries,
`service_read_scope.clear`).

## No delete grant

Sandbox mode and delete grants are gone. On every install:

- A standing grant covers a call up to `dangerous`, never `destructive`
  (see "The model" above). A `destructive` call of a service principal
  always waits for a person.
- MEHO makes, reads, renews and uses no delete grant. Grant create refuses
  an operation with a delete sign, as the "Delete-shaped guardrail"
  above says.
- The table `sandbox_delete_grant` (`SandboxDeleteGrant`) and the one-row
  table `sandbox_mode_state` stay in the database as data. Nothing reads
  or writes them.
- The delete names are the built-in list `STANDING_GRANT_DELETE_PATTERNS`
  in `delete_names.py`. An install cannot change it.
- `targets.remove` runs only under a login with the `tenant_admin` role,
  for every caller: every call waits, and it runs under the login of the
  Admin who approves it.
- The audit column `audit_log.sandbox_mode` records whether test mode
  (`YOLO_MODE`, see [test-mode.md](test-mode.md)) was on when the row was
  written. This holds for rows written since release 0.50. A row written
  by an older release keeps its value: whether the old sandbox mode was
  on. Test mode is the one switch for a test install.
- MEHO does not read the install variables `MEHO_SANDBOX_MODE`,
  `MEHO_SANDBOX_MODE_CONFIRM` and `MEHO_SANDBOX_DELETE_GRANTS_FROM_API`;
  the start writes a warning for each one that is still set
  ([policy.md](policy.md), "Install variables that MEHO no longer
  reads"). The Helm chart has no `sandboxMode` keys.

## Governed-subop discovery (#3349)

A composite fans out to child ops, and child gating consults the grant plane
on the **child** op id with **no parent→child inheritance** (by design —
`docs/architecture/operations-substrate.md`). So a service principal running
a composite unattended needs a standing grant on the composite op id
**and** a standing grant for **each** governed write child; the composite's
own gate runs first and a missing composite grant parks the whole call
before any child is reached (see [The gate](#the-gate-operations_validatepy_non_agent_verdict)).
To assemble the child grant set an operator previously had to read the
connector's `_SUB_OPS_*` / `_VIM_SUB_OPS_*` manifests in source. The
supported alternative:

| Verb | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/operations/governed-subops?op_id=<composite>&connector_id=<id>` | List the governed child ops a composite may dispatch (role: `operator`). CLI: `meho operation subops <composite> [--connector <id>]`. |

**Which connector id a step grant names.** Ask the route with the
`connector_id` of the target's connector, and write each step grant with the
`connector_id` the answer carries. A vCenter write step is checked under the
connector the target resolves to (#4991): ask with `vmware-rest-8.0` for a
vCenter 8.0.x target and with `vmware-rest-9.0` for a 9.x target. Without
`connector_id` the route answers for the connector the composite is
registered against.

Each entry carries the child `op_id`, a best-effort `safety_level`
(descriptor-resolved; `null` for a code-shipped vim sub-op with no
descriptor), a `grantable` flag, and an `ungrantable_reason`. The child set
is **derived from the manifests** — a connector registers, per composite op
id, the manifest tuples it fans out to via
`operations.governed_subops.register_governed_subops`
(for vmware-rest, each composite row carries its own list in
`governed_subops`, referencing the `_SUB_OPS_*` constants, never re-typing
them; `connectors/vmware_rest/composites/_register.py` reads the rows) — not hand-maintained. A
**delete-shaped** rollback / delete leg (e.g. `vm.create`'s
`DELETE:/vcenter/vm/{vm}`, which rides `_SUB_OPS_VM_CREATE`, or
`vm.destroy`'s VI-JSON step `POST:/VirtualMachine/{moId}/Destroy_Task`,
which only its action name marks as a delete, #4632) is flagged
`grantable=false` with the same refusal reason `create` would raise, so the
operator knows up front that a **partial failure of that composite still
requires a human** (the delete rollback can never run unattended). Grantable
classification single-sources `service_grants.delete_shaped_refusal_reason`,
so discovery and create-time refusal cannot drift.

## REST surface (`api/v1/service_grants.py`)

Role: **`operator`** (not `tenant_admin`) — a standing grant is the
persistent form of the approve decision an operator already makes on the
approval queue.

Create and revoke need a person. A token of an agent, a service principal
or a runner gets 403 `human_principal_required` (the same check
`require_human_principal` in `auth/rbac.py` that the approval decision
routes and the agent-grant create / elevate routes use, #4616). List and
show keep the role check alone. Create also checks the op's role floor
(see "Role floor" above): an `operator` gets 403 `role_floor_required` for
`targets.register` and the `topology.*` writes. Create also asks the one
approve rule (see "The approve rule" above): a person whose role may not
approve the calls the grant covers gets 403 `approval_group_required`.

| Verb | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/service-principals/grants` | List (`principal_sub`, `include_revoked`, `include_expired` (default `true`), `limit`, `offset`). |
| `GET` | `/api/v1/service-principals/grants/{id}` | Show one. 404 cross-tenant. |
| `POST` | `/api/v1/service-principals/grants` | Create (the review; `reason` required). 422 on wildcard / delete-shaped / past expiry / duplicate / `target_id`+selector. |
| `DELETE` | `/api/v1/service-principals/grants/{id}` | Revoke (soft-delete). Optional `reason` query parameter (1–2048 chars, same limit as create), stored as `revoked_reason` and on the audit row. 404 when absent / already revoked / cross-tenant. |

**Passkey touch (#6220).** With `APPROVAL_PRESENCE_TOUCH=required`,
create and revoke answer `401` `touch_required`
(`refuse_grant_change_without_touch` in `operations/grant_touch.py`):
`WWW-Authenticate: Bearer error="insufficient_user_authentication",
acr_values="meho-touch", max_age=0` and the body
`{"detail": {"detail": "touch_required", "message": ..., "touch_url":
"/ui/grants"}}`. A REST call carries no passkey touch, so the change is
made on the console's Permission grants page. There, "Issue grant" and
"Revoke" show the touch card (the grant change and a match code) first;
the change is made only after a good touch bound to a hash of exactly
that change (principal, operation, connector, target, expiry and reason;
the grant id for a revoke), and its audit row carries the touch in
`grant_touch`. The handler asks the touch rule first thing, after the
sign-in, `operator` role and person checks: a caller without a sign-in
gets the plain 401, a `read_only` caller 403, never `touch_required`. The
console checks the posted card and counts every new card before it makes
a challenge row (see `agent-permission-grants.md`). With `off` or
`observe` nothing changes. Tests: `tests/test_grant_touch_required.py`,
`tests/test_grant_touch_rest_order.py`, `tests/test_ui_grant_touch.py`,
`tests/test_ui_grant_touch_bounds.py`.

The read scope (#4992) has its own router, `api/v1/service_read_scopes.py`,
with the same role and people-only rules (set and clear need a person):

| Verb | Path | Purpose |
|---|---|---|
| `PUT` | `/api/v1/service-principals/read-scopes/{principal_sub}` | Set (replace) the scope. Body `{"entries": [...]}`, at least one entry, at most 200. 422 on a wildcard in `principal_sub` or an entry that is not exactly one shape. |
| `GET` | `/api/v1/service-principals/read-scopes/{principal_sub}` | Show the scope. 404 `read_scope_not_found` when none is set or cross-tenant. |
| `DELETE` | `/api/v1/service-principals/read-scopes/{principal_sub}` | Clear the scope. 204; 404 when none is set. |

The route surface (grants, read scopes, and `GET /api/v1/operations/governed-subops`) enters
`cli/api/openapi.json` and the generated Go client (regenerate with `cd cli
&& make snapshot-openapi && make generate` after any signature change).

## CLI surface (`cli/internal/cmd/service-principal/`)

Each REST route has one `meho service-principals grants` verb. The verbs
call the generated client bindings, so they use the same `operator` role,
audit, and error rules as REST. There is no MCP tool for this plane.

| CLI verb | REST route | Notes |
|---|---|---|
| `meho service-principals grants list` | `GET /api/v1/service-principals/grants` | `--principal`, `--include-revoked`, `--include-expired`, `--limit`, `--offset`, `--json`. Shows only active grants unless you pass `--include-expired` (REST includes expired grants by default). |
| `meho service-principals grants show <grant-id>` | `GET /api/v1/service-principals/grants/{id}` | `--json`. |
| `meho service-principals grants create` | `POST /api/v1/service-principals/grants` | `--principal`, `--op-id`, `--connector-id`, `--reason` (all required); either `--target`, or `--target-product` and/or `--target-name-pattern`, or none (targetless); `--expires`; `--json`. A 422 from the server is shown as a one-line error. A grant on a multi-step operation (an op id with `.composite.`) is accepted; the CLI then prints a note that each write step needs its own grant and names the governed-subop route that lists them (with `--json` the note goes to stderr). Globs and delete-shaped op ids are still refused. |
| `meho service-principals grants revoke <grant-id>` | `DELETE /api/v1/service-principals/grants/{id}` | Asks before it revokes; `--confirm` skips the question. `--json`. |

The read scope (#4992) has one `meho service-principals read-scope` verb
per route:

| CLI verb | REST route | Notes |
|---|---|---|
| `meho service-principals read-scope set <principal-sub>` | `PUT .../read-scopes/{principal_sub}` | `--target <uuid>` (repeatable), `--selector product=<product>[,name=<glob>]` (repeatable), `--no-target`; at least one of them. `--json`. |
| `meho service-principals read-scope show <principal-sub>` | `GET .../read-scopes/{principal_sub}` | Prints the entries, or "no read scope" when none is set. `--json`. |
| `meho service-principals read-scope clear <principal-sub>` | `DELETE .../read-scopes/{principal_sub}` | Asks before it clears; `--confirm` skips the question. `--json`. |

The full flag list is in the generated CLI reference
(`docs-site/reference/cli.md`). `test_service_grants_rest_plane_has_cli_parity`
and `test_service_read_scopes_rest_plane_has_cli_parity` in
`backend/tests/cross/test_mcp_surface_conformance.py` fail CI when a REST route
on one of these routers has no matching CLI verb in that reference.

## Scope boundaries (this PR)

- **Console surface** — `/ui/grants` lists service-principal grants beside
  agent grants. Operators see their tenant's service-grant rows read-only;
  `tenant_admin` additionally sees agent-grant rows and may issue or revoke
  either kind through the session BFF. Service principals have no registry or
  stored display-name field, so their JWT `sub` is deliberately shown as the
  fail-open identity; concrete target UUIDs resolve to a tenant-local target
  name when available, while selector and targetless grants remain explicit.
- **No agent-path change** — `resolve_verdict` and the `AgentPermission`
  model are untouched; agents keep their own grant model.

## Dependencies

- `db/models/grants.py` — `ServicePrincipalGrant` ORM model (incl. the #3349
  `target_product` / `target_name_pattern` selector columns + narrowed
  targetless index).
- `alembic/versions/0078_create_service_principal_grant.py` — table +
  lookup index + two partial unique indexes.
- `alembic/versions/0098_add_service_principal_grant_target_selector.py`
  (#3349) — selector columns + narrowed targetless partial unique index.
- `operations/service_grants.py` — CRUD service + `find_live_grant`
  (selector matching) + `null_target_only_park_hint` (#3349) +
  `classify_orphaned_grants` (#3430, read-time orphan flag) +
  `consult_and_record_grant` + delete-shaped classification
  (`delete_shaped_refusal_reason` public alias).
- `operations/service_grant_schemas.py` — REST request / response shapes
  (selector fields + mutual-exclusion validator).
- `operations/governed_subops.py` (#3349) — connector-agnostic discovery
  registry + `build_governed_subops_response` + grantability classifier;
  `connectors/vmware_rest/composites/_register.py` populates it from the
  `governed_subops` field of the composite rows.
- `api/v1/operations.py` — `GET /api/v1/operations/governed-subops` route.
- `operations/_validate.py` — `_non_agent_verdict` (safety_level consult +
  grant consultation + #3349 null-target hint via `_service_grant_verdict`),
  `policy_gate` (`connector_id` param).
- `operations/dispatcher.py` / `operations/composite.py` — pass
  `connector_id` into `policy_gate`.
- `delete_names.py` — `DELETE_SHAPED_OP_ID_PATTERNS`, the built-in list of delete names.

## Known limitations

- **A read scope limits only calls that run at once.** A `safe` call that
  waits for a person's approval (for example inside a direct hosted-agent
  run whose agent needs approval) is not checked against the scope; the
  person who approves it decides. A scope also does not limit by
  parameters (for example one folder inside a vCenter); the target's own
  permissions do that.
- There is **no server-side service-principal registry** to validate
  `principal_sub` against (a service principal is any Keycloak
  client-credentials client classified `principal_kind=service` — by an
  explicit claim or the #3178 service-account marker), so — unlike
  `AgentGrantService`, which rejects an unregistered agent principal — a
  grant whose `principal_sub` never authenticates simply sits inert.
