# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The :class:`Operator` model — validated identity passed to routes.

An :class:`Operator` is what every authenticated route handler receives
via ``Depends(verify_jwt)``. The model is **frozen** (pydantic v2
``ConfigDict(frozen=True)``) so a route handler can stash the operator
on request state, log it, and forward it to downstream services without
fear of mutation creating a confused-deputy bug.

Field choices reflect what G2.2 / G2.3 / G0.1 consumers actually need:

* ``sub`` — the OIDC subject identifier; the stable operator id.
  Required.
* ``name`` / ``email`` — soft identity bound from the matching JWT
  claims when present. Used by audit middleware (G2.3) for
  human-readable rows and by the CLI for the ``meho status`` greeting.
* ``raw_jwt`` — the original Bearer token string. Required because
  G2.2-T2's Vault forward-auth passes the original JWT (not a re-issued
  one) to Vault's OIDC auth method; the chain of custody must be
  preserved bit-for-bit.
* ``tenant_id`` — the UUID of the tenant the operator acts on behalf
  of, lifted from the configurable JWT claim (default ``tenant_id``).
  Required: G0.1's tenancy model treats every authenticated request as
  scoped to exactly one tenant; downstream Tasks (T3 contextvar
  binding, T4 RBAC, the future per-tenant query filters) all assume
  this field is present and well-typed.
* ``tenant_role`` — the operator's role within the tenant. Modelled as
  a closed :class:`TenantRole` enum so the RBAC primitive in T4 can be
  exhaustive (``tenant_admin`` / ``operator`` / ``read_only``).
* ``principal_kind`` — whether this principal is a human user, a
  service account, or an agent (G11.2-T1). Defaults to ``user`` so
  existing human-operator tokens that carry no ``principal_kind`` claim
  are unaffected. Agents authenticate via Keycloak clients tagged
  ``kind=agent`` whose tokens carry ``principal_kind=agent``; dispatch
  and audit can branch on this field without touching the identity chain.
* ``capabilities`` — the set of tenant-provisioned capability keys the
  operator's tenant has enabled (G4.5-T1). Lifted from a configurable
  JWT claim (default ``capabilities``). Drives the MCP capability gate:
  a tool carrying ``required_capability="x"`` is absent from
  ``tools/list`` and 403s on ``tools/call`` unless ``"x"`` is in this
  set. Modelled as a ``frozenset`` so the frozen :class:`Operator` stays
  immutable and the membership test is O(1). Defaults to the empty set
  so tokens minted before the capability mapper existed simply see no
  capability-gated tools (fail-closed).
* ``platform_admin`` — whether this principal holds the cross-tenant
  *platform* capability, orthogonal to :class:`TenantRole` (which is
  scoped *within* a single tenant). Lifted from a configurable JWT claim
  (default ``platform_admin``) and defaults to ``False`` so every token
  minted before the claim existed — and every agent / service principal —
  materialises as non-platform-admin (fail-closed). No surface consumes
  this field yet; it is the substrate a later cross-tenant authorization
  gate will check, so that a ``tenant_admin`` cannot be mistaken for a
  platform operator on the strength of role rank alone.
* ``approver`` — whether this principal holds the **approve-only**
  capability: the right to decide (list / show / approve / reject /
  decide) parked approval requests, orthogonal to :class:`TenantRole`
  and deliberately *decoupled from dispatch*. MEHO keeps the flag in
  the code. No role gives it today; roles that customers define come
  later. MEHO does not read the ``approver`` JWT claim. Defaults to
  ``False``.
  The approvals plane admits a principal that is **either**
  ``operator``-or-higher **or** carries this flag
  (:func:`~meho_backplane.auth.rbac.require_approvals_access`), so a
  dedicated approver can be provisioned with ``read_only`` role + this
  flag — able to clear a four-eyes gate yet denied ``call_operation``
  dispatch (which stays ``operator``-gated). The flag never widens the
  linear role lattice and never grants dispatch; it only unlocks the
  approvals plane. The ``sub``-keyed self-approval refusal (#1401) is
  unchanged — an approver still cannot approve a request it parked.
* ``scopes`` — the OAuth 2.0 scopes granted to *this session*, lifted
  from the standard ``scope`` claim (RFC 9068 §2.2.3; space-delimited,
  configurable via ``JWT_SCOPES_CLAIM_NAME``). Drives the MCP
  agent-surface filter (Initiative #3153, #3154): the default working
  surface is always listed, and the operator planes are additionally
  listed only when the set carries ``mcp:admin``
  (:data:`~meho_backplane.mcp.registry.MCP_ADMIN_SCOPE`). Modelled as a
  ``frozenset`` so the frozen :class:`Operator` stays immutable and the
  membership test is O(1). Distinct from ``capabilities`` (tenant-wide
  provisioned add-ons, shared by every session of the tenant) and
  ``platform_admin`` (a standing cross-tenant flag): a scope is a
  **per-session, explicit opt-in** the client requests at token time
  (``MEHO_MCP_SCOPES``, #3156). Defaults to the empty set so a token that
  carries no ``scope`` claim sees only the working surface (fail-closed —
  a missing/garbage claim never elevates).
* ``runner_id`` — the satellite runner principal's row UUID, lifted from
  a configurable JWT claim (default ``runner_id``) when
  ``principal_kind`` is :attr:`PrincipalKind.RUNNER`. Optional and
  defaults to ``None`` so every non-runner token (user / service /
  agent) materialises with ``runner_id is None``. The claim/kind pair is
  fail-closed at extraction: a ``principal_kind=runner`` token that
  carries no ``runner_id`` is rejected 401 (``missing_runner_id_claim``).
  The gateway guard (:func:`~meho_backplane.auth.runner_guard.assert_runner_scope`)
  binds this value to the runner named by the route so a runner token can
  only fetch its own assignment and submit its own results.
* ``check_runner_dispatch`` — internal-only marker that this operator is the
  in-process check-runner's synthetic *background-dispatch* identity
  (#2757). Set to ``True`` by
  :func:`~meho_backplane.checks.runner._sensor_operator` and by the inbound
  event intake's :func:`~meho_backplane.events.ingest.service._build_ingest_operator`
  (both present the check runner's token, so both log in under its role);
  defaults ``False`` for every other construction site (fail-closed). It
  selects the dedicated
  :attr:`~meho_backplane.settings.Settings.vault_check_runner_role`, when one
  is configured, at the single Vault JWT-login site
  (:func:`~meho_backplane.auth.vault.vault_client_for_operator`) so an
  operator can bound background dispatch to a Vault role scoped to just the
  secrets Sensors read. **Never lifted from a JWT claim** —
  :func:`~meho_backplane.auth.jwt.verify_jwt` constructs every
  :class:`Operator` with explicit keyword arguments and never sets this
  field, so no token can forge check-runner dispatch. Deliberately *not*
  modelled as a :class:`PrincipalKind` value: the synthetic operator keeps
  ``principal_kind=user`` so the policy gate still auto-executes the ``safe``
  ops sensors are restricted to.
* ``tenants`` — every tenant the person is in, with the login group
  (and so the role) in each (#5236). Read from the ``meho_tenants`` claim
  (``JWT_TENANTS_CLAIM_NAME``) by
  :func:`~meho_backplane.auth.jwt._extract_tenants`. One login can list
  several tenants (``docs/decisions/2026-10-28-several-tenants-per-person.md``).
  Empty for a token without the claim and always empty for a machine
  login (agent, service, runner). The role and flags of an entry come
  from :func:`group_grant`, the one table in code that matches
  ``docs/decisions/login-role-groups.md``. When the list is not empty,
  ``tenant_id`` / ``tenant_role`` / ``approver`` / ``self_approver`` hold
  the values of the **current** tenant's entry, picked per request by
  :func:`~meho_backplane.auth.current_tenant.select_current_tenant`
  (#5239); the flat ``tenant_id`` / ``tenant_role`` / ``approver`` claims
  are not used.
* ``self_approver`` — whether the login group of the current tenant gives
  self-approval (:func:`group_grant`). No default group gives it:
  ``MEHO-SA-Operators`` is read as Operators. It stays ``False`` for a
  token without a ``meho_tenants`` claim. Read by
  :func:`~meho_backplane.auth.jwt._extract_self_approver`.
  When the request names another tenant of the list,
  :func:`~meho_backplane.auth.current_tenant.with_membership` reads it
  again from that tenant's entry, the same as ``approver``. A platform
  admin working in a tenant without a role group there never gets it.
  Defaults to ``False`` and fails closed: a missing or malformed claim
  gives ``False``, in every tenant (``tenants_claim_malformed``).
  Separate from :class:`TenantRole` (an SA-Operator has the ``operator``
  role) and from ``approver``. It gives no right to run operations.
  Never read from a request field, header or command-line flag. The
  approval checks ask :attr:`Operator.may_self_approve`, which also
  says yes for a person with the ``tenant_admin`` role (MEHO-Admins,
  #5969) and refuses every machine login.
* ``tenants_claim_malformed`` — ``True`` when the ``meho_tenants`` claim
  is there but is not a list, or has an entry MEHO could not read
  (:func:`~meho_backplane.auth.jwt._tenants_claim_malformed`). The good
  entries still fill ``tenants``; ``self_approver`` stays ``False`` in
  every tenant.
* ``tenant_chosen`` — ``False`` only for a status answer (``meho status``,
  ``meho_status``) of a login with several tenants that named no tenant.
  The tenant fields then hold the first entry and must not be used for
  any tenant work. ``True`` everywhere else.
* ``role_from_platform_admin`` — ``True`` when a platform admin works in a
  tenant where they have no role group, so the role (``tenant_admin``)
  comes from the platform admin group (#5239). The audit rows of the
  request record it as ``tenant_role_source: platform_admin``.

``email`` is a plain string, not pydantic's ``EmailStr`` (#5561). It is
soft identity, shown and recorded but never used to decide access, so an
address on a reserved domain such as ``.local`` or ``.test`` (which
``email-validator`` refuses) must not stop a person from using MEHO.
:func:`~meho_backplane.auth.jwt._extract_email` checks only the shape of
the claim; a malformed value is dropped with a warning in the log, and
the token stays valid.
"""

from enum import StrEnum
from typing import Final, Literal, NamedTuple
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "MACHINE_PRINCIPAL_KINDS",
    "OLD_GROUPS",
    "RUN_STOP_RULE",
    "CallerKind",
    "GroupGrant",
    "Operator",
    "PrincipalKind",
    "RoleGroup",
    "TenantMembership",
    "TenantRole",
    "group_grant",
    "is_human_principal",
    "may_stop_run",
    "old_group_of",
]


class TenantRole(StrEnum):
    """Per-tenant role granted to the operator by the JWT issuer.

    The set is intentionally small in v0.2: a closed three-value enum
    lets the RBAC primitive (Task #234, ``require_role``) make
    exhaustive comparisons without leaking arbitrary string handling
    into route code. A richer policy engine — topology-aware
    permissions, ABAC, approval workflows — is a separate v0.2.next
    Goal; widening this enum is the only ratcheting mechanism in the
    interim.

    Values are the literal strings the Keycloak protocol-mapper recipe
    (Task #235) emits, so a JWT carrying ``"tenant_admin"`` materialises
    cleanly as :attr:`TENANT_ADMIN`. ``StrEnum`` (PEP 663, stdlib in
    3.11+) gives the members ``str`` semantics for free, so
    ``f"role={role}"`` renders as ``"role=tenant_admin"`` rather than
    ``"role=TenantRole.TENANT_ADMIN"``.
    """

    TENANT_ADMIN = "tenant_admin"
    OPERATOR = "operator"
    READ_ONLY = "read_only"


class PrincipalKind(StrEnum):
    """Discriminator that distinguishes what authenticated this request.

    G11.2-T1 (#815) adds this field to :class:`Operator` so dispatch,
    audit, and the approval gate can tell a human operator apart from
    a service account or an agent without re-examining the JWT payload.

    Values are the literal strings the Keycloak ``principal_kind``
    protocol mapper emits on the agent client (or that the v0.3 token
    exchange layer will emit). Existing tokens that carry no
    ``principal_kind`` claim default to :attr:`USER` — the graceful-
    fallback contract means all pre-G11.2 human-operator flows are
    unaffected.

    Members:

    * :attr:`USER` — a person who signed in. There are three ways: the
      command line (``meho-cli`` client, device code), an MCP client
      (``meho-mcp`` client, sign-in in the browser), and the web console
      (``meho-web`` client). Default when no claim is present.
    * :attr:`SERVICE` — a non-interactive service account client that
      uses client-credentials flow but is not a MEHO-managed agent.
    * :attr:`AGENT` — a Keycloak client registered by
      ``meho agent-principal register``; the token carries
      ``principal_kind=agent``. G11.2-T2 (RFC 8693 delegation) and
      G11.2-T3 (per-principal permission model) branch on this value
      to apply agent-specific authz.
    * :attr:`RUNNER` — a satellite runner's service principal registered
      by ``meho runner-principal register`` (Initiative #2415, #2502);
      the token carries ``principal_kind=runner`` plus a ``runner_id``
      claim. A runner is a dumb, push-only executor with a **read-only**
      credential scope: its token is fail-closed 403'd on every
      authenticated route outside the gateway allowlist prefixes
      (:data:`~meho_backplane.middleware.RUNNER_ALLOWED_PATH_PREFIXES`)
      and on the MCP surface. The unforgeable discriminator is what the
      negative cage keys on, so a runner client missing any other mapper
      still cannot roam the read API.
    """

    USER = "user"
    SERVICE = "service"
    AGENT = "agent"
    RUNNER = "runner"


#: The kind of caller, from
#: :func:`~meho_backplane.auth.caller_kind.caller_kind`. ``person`` is a
#: person in the web console; ``personal_agent`` a person's token used by a
#: tool; ``service_agent`` an agent or service login and a hosted agent run;
#: ``runner`` a runner login; ``system`` a login that MEHO's own code makes.
CallerKind = Literal["person", "personal_agent", "service_agent", "runner", "system"]


class RoleGroup(StrEnum):
    """The kind of login group a person is in, inside one tenant.

    The five kinds of ``docs/decisions/login-role-groups.md``. The value is
    the last part of a ``meho_tenants`` entry
    (``<tenant-uuid>:<tenant>:<RoleGroup>``) and the end of the Keycloak
    group name (``MEHO-<tenant>-<RoleGroup>``). The match is exact and
    case-sensitive.
    """

    READERS = "Readers"
    OPERATORS = "Operators"
    SA_OPERATORS = "SA-Operators"
    ADMINS = "Admins"
    APPROVERS = "Approvers"


class GroupGrant(NamedTuple):
    """What one login group gives a person in its tenant.

    * ``role`` — the :class:`TenantRole`.
    * ``approver`` — the person may decide approval requests
      (the same meaning as :attr:`Operator.approver`). No group sets it
      today; roles that customers define come later.
    * ``self_approval`` — the person may approve their own change. No
      default group sets it: an Admin approves their own change through
      the ``tenant_admin`` role (:attr:`Operator.may_self_approve`).
      It sets :attr:`Operator.self_approver` for the current tenant.
    """

    role: TenantRole
    approver: bool
    self_approval: bool


#: The one table from login group kind to role and flags. It must match
#: the table in ``docs/decisions/login-role-groups.md``. The two old
#: groups stay known: ``SA-Operators`` is read as Operators and
#: ``Approvers`` is read as Readers.
_GROUP_GRANTS: dict[RoleGroup, GroupGrant] = {
    RoleGroup.READERS: GroupGrant(TenantRole.READ_ONLY, approver=False, self_approval=False),
    RoleGroup.OPERATORS: GroupGrant(TenantRole.OPERATOR, approver=False, self_approval=False),
    RoleGroup.SA_OPERATORS: GroupGrant(TenantRole.OPERATOR, approver=False, self_approval=False),
    RoleGroup.ADMINS: GroupGrant(TenantRole.TENANT_ADMIN, approver=False, self_approval=False),
    RoleGroup.APPROVERS: GroupGrant(TenantRole.READ_ONLY, approver=False, self_approval=False),
}


#: The two old login group kinds. MEHO reads them as Operators and Readers.
#: A routing entry that names one matches only the members of that group
#: (:attr:`Operator.old_group`).
OLD_GROUPS: frozenset[RoleGroup] = frozenset({RoleGroup.SA_OPERATORS, RoleGroup.APPROVERS})


def old_group_of(group: RoleGroup) -> RoleGroup | None:
    """*group* when it is one of the two old kinds, else ``None``."""
    return group if group in OLD_GROUPS else None


def group_grant(group: RoleGroup) -> GroupGrant:
    """Return the role and the flags that the login group *group* gives.

    The single place that turns a group kind into a role, so the token
    reader, the current-tenant choice and the self-approval rule all
    agree.
    """
    return _GROUP_GRANTS[group]


class TenantMembership(BaseModel):
    """One tenant a person is in, read from one ``meho_tenants`` entry.

    * ``tenant_id`` — the tenant's UUID.
    * ``name`` — the tenant's short name (lowercase letters, digits and
      dashes), as in the Keycloak group name.
    * ``group`` — the person's login group kind in that tenant. Pass it to
      :func:`group_grant` for the role and the flags.
    """

    model_config = ConfigDict(frozen=True)

    tenant_id: UUID
    name: str
    group: RoleGroup


class Operator(BaseModel):
    """Validated operator identity extracted from a verified JWT.

    ``raw_jwt`` is excluded from :meth:`__repr__` (``Field(repr=False)``)
    so that an :class:`Operator` accidentally bound into a structured
    log record — e.g. via ``logger.bind(operator=op)`` under structlog,
    whose JSON renderer calls ``repr()`` on non-primitive values — never
    leaks the bearer token to stdout or any downstream log shipper.
    The model field is still populated and accessible by name; only the
    default string representation is sanitised.
    """

    model_config = ConfigDict(frozen=True)

    sub: str
    name: str | None = None
    email: str | None = None
    raw_jwt: str = Field(repr=False)
    tenant_id: UUID
    tenant_role: TenantRole
    principal_kind: PrincipalKind = PrincipalKind.USER
    #: The OAuth ``clientId`` of a client-credentials (service-account) token,
    #: recovered from the ``service-account-<clientId>`` username marker
    #: (#3178) or, for :attr:`PrincipalKind.SERVICE` and
    #: :attr:`PrincipalKind.AGENT` tokens without the marker, from the verified
    #: ``azp`` / RFC 9068 ``client_id`` claim (#3795, #3446). ``None`` for
    #: interactive users and any token carrying neither. Used by the audit
    #: parent-linkage seam (#3028, #3446) to key a service principal's
    #: orchestration runs, and by agent grant enforcement (#3795).
    client_id: str | None = None
    capabilities: frozenset[str] = frozenset()
    scopes: frozenset[str] = frozenset()
    platform_admin: bool = False
    approver: bool = False
    #: The login may only import knowledge (``kb_import_only`` claim, #5728).
    #: Such a token reaches ``POST /api/v1/kb/import`` and nothing else:
    #: :func:`~meho_backplane.middleware.verify_jwt_and_bind` refuses it on
    #: every other REST route, and the MCP seam refuses it on every call.
    kb_import_only: bool = False
    #: The login may only export knowledge (``kb_export_only`` claim, #5730).
    #: Such a token reaches ``POST /api/v1/kb/export`` and nothing else, in
    #: the same way as ``kb_import_only``.
    kb_export_only: bool = False
    #: The login may only run the conventions drift check
    #: (``conventions_drift_only`` claim). Such a token reaches
    #: ``POST /api/v1/settings/conventions-drift`` and nothing else, in the
    #: same way as :attr:`kb_import_only`.
    conventions_drift_only: bool = False
    runner_id: UUID | None = None
    check_runner_dispatch: bool = False
    #: The ``auth_time`` claim: when the person last entered their
    #: credentials (seconds since the epoch, OIDC Core section 2). A token
    #: refresh keeps it (RFC 9470 section 6.1). ``None`` when the token has
    #: no such claim, which a service token never has. Read by the fresh
    #: sign-in check (:mod:`meho_backplane.auth.fresh_sign_in`).
    auth_time: int | None = None
    #: The ``exp`` claim: when the token expires (seconds since the epoch).
    #: ``None`` for an Operator that MEHO builds without a token. An open
    #: ``GET /api/v1/feed`` stream ends at this time (plus the JWT leeway).
    token_exp: int | None = None
    #: Every tenant the person is in, with the login group in each, in
    #: token order (#5236). Empty when the token has no ``meho_tenants``
    #: claim, and always empty for a machine login. The current tenant is
    #: picked from it per request (#5239).
    tenants: tuple[TenantMembership, ...] = ()
    #: The login group of the current tenant gives self-approval. No
    #: default group does. Off by default. Read it through
    #: :attr:`may_self_approve`.
    self_approver: bool = False
    #: The ``meho_tenants`` claim had a part MEHO could not read. Then
    #: ``self_approver`` stays off in every tenant (#3327).
    tenants_claim_malformed: bool = False
    #: The old login group (SA-Operators or Approvers) the token names for the
    #: current tenant, or ``None``. It gives no right.
    old_group: RoleGroup | None = None
    #: The group kind the bindings of the policy file give this login in the
    #: current tenant (:mod:`meho_backplane.policy.bindings`). ``None``: the
    #: login path does not ask the bindings.
    bound_kind: RoleGroup | None = None
    #: The categories of the bindings that matched. ``"*"`` means every
    #: category. Empty when :attr:`bound_kind` is ``None``.
    bound_categories: frozenset[str] = frozenset()
    #: How the person signed in, from the ``acr`` claim. ``None`` when absent.
    acr: str | None = None
    #: The Keycloak sign-in session id, from the ``sid`` claim. ``None`` when
    #: absent. With ``auth_time`` it names one sign-in; the removal of a
    #: person's own block uses it (#3979, #5515).
    sid: str | None = None
    #: The ``azp`` claim (authorized party): the OAuth client the token was
    #: made for, for every principal kind. ``None`` when absent. An approve
    #: on the command line or REST counts only when it is the approval
    #: client (#5515). Not the same as :attr:`client_id`, which names a
    #: service identity and stays ``None`` for a person.
    azp: str | None = None
    #: ``False`` only for a status answer of a login with several tenants
    #: and no chosen tenant (#5239). Never use the tenant fields then.
    tenant_chosen: bool = True
    #: The role comes from the platform admin group, not a role group (#5239).
    role_from_platform_admin: bool = False
    #: The token's own tenant, when a platform admin works in another tenant
    #: and the token has no ``meho_tenants`` list. ``None`` otherwise. With
    #: a list, :attr:`tenants` already holds each tenant and its role. Only
    #: :func:`~meho_backplane.auth.current_tenant.select_current_tenant`
    #: sets it.
    token_tenant_id: UUID | None = None
    #: The role the token gives in :attr:`token_tenant_id`. ``None`` when
    #: :attr:`token_tenant_id` is ``None``.
    token_tenant_role: TenantRole | None = None
    #: An agent token that says ``tenant_admin``. MEHO acts with the
    #: ``operator`` role for it (:func:`~meho_backplane.auth.jwt._cap_agent_role`).
    #: Vault reads the role from the token itself, so
    #: :func:`~meho_backplane.auth.vault.vault_client_for_operator` refuses a
    #: Vault login for such a token. Only the token check sets it.
    agent_role_capped: bool = False
    #: This call came from a person's web interface session (#3980). Only
    #: :func:`~meho_backplane.ui.auth.refresh.verify_access_token_with_refresh`
    #: sets it. No token claim, header or request field can set it, and REST
    #: and MCP never do. Off means the call came with a token: it follows the
    #: agent rule, so only ``safe`` operations run at once.
    web_session: bool = False
    #: The id of the web interface session of this call, set next to
    #: :attr:`web_session` and only there. ``None`` for every other call.
    #: The console's approval sign-in is kept on that session.
    web_session_id: UUID | None = None
    #: The MCP tool profile the client named with ``?profile=`` (#4172),
    #: or ``None`` for the full tool list. Only the MCP route sets it, from
    #: the URL; see :mod:`meho_backplane.mcp.profiles`. A built-in profile
    #: only hides tools. A profile with a connector list (#6099) also limits
    #: the connectors and, when read-only, the changes. It never gives a
    #: right.
    mcp_tool_profile: str | None = None
    #: The profile named by the ``mcp_profile`` claim of the login token
    #: (#6099), or ``None`` when the token has no such claim. Only the token
    #: check sets it. MEHO takes such a token only at
    #: ``/mcp?profile=<this name>``.
    mcp_profile_claim: str | None = None
    #: The MCP client asked for the short tool texts with ``?texts=short``
    #: (#6293). Only the MCP route sets it, from the URL; see
    #: :mod:`meho_backplane.mcp.short_texts`. It changes only tool texts.
    mcp_short_tool_texts: bool = False
    #: The MCP client asked for each result once, in ``structuredContent``,
    #: with ``?results=structured`` (#4716). Only the MCP route sets it, from
    #: the URL; see :mod:`meho_backplane.mcp.structured_results`.
    mcp_structured_results: bool = False
    #: The token of this call was checked by the REST or MCP token check,
    #: for every kind of login, also on the status route. Only the four
    #: token checks set it: :func:`~meho_backplane.auth.jwt.verify_jwt`,
    #: :func:`~meho_backplane.auth.jwt.verify_jwt_allow_unchosen`,
    #: :func:`~meho_backplane.auth.jwt.verify_jwt_platform_admin_way_back`
    #: and :func:`~meho_backplane.mcp.auth.verify_mcp_jwt`. The web console
    #: session, the scheduled agent run and every login that code builds
    #: keep it ``False``.
    token_checked: bool = False
    #: The kind of caller that a login carries from where it was built.
    #: Every place that builds an ``Operator`` itself sets it (a test scans
    #: the source for them). The five console steps that check a person's
    #: token with the shared token check set ``person``: the console
    #: sign-in, the approval sign-in, the tenant choice, the reset of a
    #: session whose tenant is gone, and the read of the approval sign-in.
    in_code_kind: CallerKind | None = None

    @property
    def may_self_approve(self) -> bool:
        """Return ``True`` when this person may approve their own change.

        The one place the approval checks ask (#3328). True only for a
        person (``principal_kind=user``) in a chosen current tenant who
        is an Admin there (the ``tenant_admin`` role, MEHO-Admins), or
        whose group gives self-approval (:attr:`self_approver`, no
        default group does). A platform admin who works in a tenant without a
        role group there has the ``tenant_admin`` role
        (:attr:`role_from_platform_admin`), so they count as an admin.
        A machine login (agent, service, runner) always gets ``False``,
        even when its token carries the group or the role: agents never
        approve (#3325). A status answer without a chosen tenant
        (:attr:`tenant_chosen` is ``False``) gets ``False`` too. The
        answer is the same for every risk level that waits for approval.
        There are no per-system, per-connector or time-limited
        exceptions. It does not cover a change of rights: that is
        :meth:`may_approve_rights_change`.
        """
        in_a_self_approval_group = self.self_approver or self.tenant_role == TenantRole.TENANT_ADMIN
        return in_a_self_approval_group and self.tenant_chosen and is_human_principal(self)

    @property
    def effective_tenant_role(self) -> TenantRole:
        """The role every tenant role check reads for this caller.

        A platform admin counts as the highest role, ``tenant_admin``, in
        every tenant, whatever their role group there is. Every other
        caller has :attr:`tenant_role`. The one place of this rule: the
        shared role check of the REST routes
        (:func:`~meho_backplane.auth.rbac.require_role`), the role check of
        the web console, the approve and the reject of a waiting request,
        the run after an approval, the check that refuses a Reader who
        asks for a change
        (:func:`~meho_backplane.operations.role_floors.reader_change_denial`),
        the role floor of an operation for the person who asks
        (:func:`~meho_backplane.operations.role_floors.asker_floor_denial`),
        the role checks of the MCP door
        (:func:`~meho_backplane.mcp.registry.tool_role_gate_met`), the
        role checks of the shared code behind these doors (the memory
        scopes, the session store, the previews, the stop of a run, the
        read of a built-in connector in the connector review,
        ``targets.probe`` and ``targets.remove``), and the role checks
        inside the REST routes (the ingest job of a built-in connector,
        the credential check and the role of the status answer,
        ``policy explain`` for one's own call, the unblock of a login, the
        runbook runs and templates, the role floor of a standing grant,
        and the admin checks of the settings, policy and tenant routes),
        the role checks inside the pages of the web console (the write
        pages and forms, the Admin buttons of the read pages, the menu
        entry "Blocked people", the copies of the connector review, the
        runbook runs and the role on the account page), and the confirm of
        the groups of a tenant import all read it. A person's own request
        still follows the approve rule for one's own request.
        A guard test names every other read of :attr:`tenant_role`
        (``tests/cross/test_role_checks_read_the_helper.py``).
        """
        if self.platform_admin and self.tenant_chosen and is_human_principal(self):
            return TenantRole.TENANT_ADMIN
        return self.tenant_role

    def may_approve_rights_change(self) -> bool:
        """Return ``True`` when this person is an admin who may make a change of rights.

        The one place that decides who is an admin for a change of rights,
        for every path: the approve and the "may I approve?" sign. True
        only for a person in a chosen current tenant who is an admin there
        (the ``tenant_admin`` role or a platform admin). The admin may be
        the person who asked, or a person behind the agent, service or
        runner login that asked
        (:mod:`~meho_backplane.operations.people_behind`). No group, no risk
        level and no break-glass switch changes that. The approve also needs a click in the web
        console
        (:func:`~meho_backplane.operations.grant_approval.check_rights_change_approval`).
        """
        is_admin = self.effective_tenant_role == TenantRole.TENANT_ADMIN
        return is_admin and self.tenant_chosen and is_human_principal(self)


#: Machine (non-human) principal kinds. A human operator authenticates as
#: :attr:`PrincipalKind.USER` (the graceful-fallback default for a token
#: carrying no ``principal_kind`` claim); every other kind is a machine
#: credential — an agent client, a non-MEHO service account, or a satellite
#: runner. The human-only governance verbs (approval decisions, agent-grant
#: create / elevate, standing-grant create / revoke for service principals
#: (#4616), agent-principal register) refuse these kinds on **every**
#: transport: approval is a human decision (v0.1-spec §7).
MACHINE_PRINCIPAL_KINDS: frozenset[PrincipalKind] = frozenset(
    {PrincipalKind.AGENT, PrincipalKind.SERVICE, PrincipalKind.RUNNER}
)


def is_human_principal(operator: Operator) -> bool:
    """Return ``True`` when *operator* is a human (interactive) principal.

    A human principal authenticates as :attr:`PrincipalKind.USER`. Every
    kind in :data:`MACHINE_PRINCIPAL_KINDS` (agent / service / runner) is a
    machine credential and returns ``False``.

    Single source of truth for the human-vs-machine split. It is consulted
    by the transport-independent REST guard
    (:func:`~meho_backplane.auth.rbac.ensure_human_principal`) and the
    approval service-layer backstop
    (:func:`~meho_backplane.operations.approval_queue._check_reviewer_role`)
    so the two layers enforce one policy — the peer of the MCP transport's
    :mod:`meho_backplane.mcp.human_only` block.
    """
    return operator.principal_kind not in MACHINE_PRINCIPAL_KINDS


#: Who may stop a hosted agent run or a background operation run. The 403
#: text of a refused stop.
RUN_STOP_RULE: Final[str] = (
    "only the person or login that started this run, or a tenant admin or platform admin, "
    "may stop it; an agent or service login may stop only its own runs"
)


def may_stop_run(operator: Operator, owner_sub: str) -> bool:
    """Return ``True`` when *operator* may stop a run that *owner_sub* started.

    The owner of the run (the run's ``identity_sub``) may stop it. A person
    who is an admin in a chosen current tenant (the ``tenant_admin`` role or
    a platform admin, and :attr:`Operator.tenant_chosen` is ``True``: the
    same admin test as :meth:`Operator.may_approve_rights_change`) may stop
    any run of the tenant. A machine login stops only its own runs, whatever
    its role. A run that a login's own schedule or event trigger started
    carries that login's ``sub``, so it is its own.
    """
    if operator.sub == owner_sub:
        return True
    is_admin = operator.effective_tenant_role is TenantRole.TENANT_ADMIN
    return is_admin and operator.tenant_chosen and is_human_principal(operator)
