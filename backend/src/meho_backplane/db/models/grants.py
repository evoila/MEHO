# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Rights: agent permissions, standing grants, read scopes, and run
approvals.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum

import sqlalchemy as sa
from sqlalchemy import (
    JSON,
    DateTime,
    ForeignKey,
    Index,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models._base import Base, _ck_in

__all__ = [
    "AgentPermission",
    "PermissionVerdict",
    "RunApproval",
    "SandboxDeleteGrant",
    "ServicePrincipalGrant",
    "ServicePrincipalReadScope",
]

# ---------------------------------------------------------------------------
# G11.2-T3 — per-(principal, op, target) permission model
# ---------------------------------------------------------------------------


class PermissionVerdict(StrEnum):
    """Three-state verdict returned by the permission resolver.

    :attr:`AUTO_EXECUTE` — the op proceeds without human review.
    :attr:`NEEDS_APPROVAL` — the op is parked pending an operator
    decision; the approval queue (G11.2-T4) handles the resume path.
    :attr:`DENY` — the op is refused immediately with a structured,
    agent-reasonable error.

    The vocabulary is intentionally closed: a fourth verdict would
    require a code + migration change, which is the cheapest way to
    prevent drift between the DB layer and the policy engine.
    """

    AUTO_EXECUTE = "auto-execute"
    NEEDS_APPROVAL = "needs-approval"
    DENY = "deny"


#: Closed tuple mirrored in the migration's CHECK constraint.
_PERMISSION_VERDICTS: tuple[str, ...] = tuple(v.value for v in PermissionVerdict)


class AgentPermission(Base):
    """Per-(principal, op-pattern, target-scope) permission grant row.

    G11.2-T3 (#820) under Initiative #803 (the P3 agent identity +
    RBAC + approval gate). One row grants a *principal* (identified by
    their JWT ``sub``) a specific *verdict* for dispatches that match
    an *op_pattern* on a *target_scope*.

    Design decisions
    ----------------

    **Principal is ``sub``, not a dedicated table row.** T1 (#815) adds
    Keycloak-registered agent principals (:class:`AgentPrincipal`); this
    table keeps a *soft* reference on ``principal_sub`` (the JWT ``sub``)
    rather than an FK, consistent with the soft-FK discipline on
    :attr:`AgentDefinition.identity_ref`. The same stable ``sub`` claim
    keys grants for humans and agents alike; the resolver only consults
    agent grants for principals whose token carries
    ``principal_kind=agent`` (see :mod:`meho_backplane.auth.permissions`).

    **op_pattern is an fnmatch glob string.** Examples: ``"*"`` (every
    op), ``"GET:/repos/*"`` (all GitHub repo GET ops), ``"vault.kv.*"``
    (all vault kv ops). The resolver scores patterns by the literal
    prefix before the first glob metacharacter and prefers the most
    specific match; ties fold to the most-restrictive verdict
    (fail-closed).

    **target_scope is NOT NULL, defaulting to ``"*"``.** ``"*"`` means
    "any target"; any other value is a target UUID string the grant is
    scoped to. Storing ``"*"`` rather than ``NULL`` for the any-target
    case keeps the uniqueness key total — a ``NULL`` here would let
    Postgres treat two otherwise-identical any-target rows as distinct
    (``NULL != NULL``) and silently defeat
    ``uq_agent_permission_grant``.

    **verdict drives the policy engine.** The resolver returns the
    most-specific matching row's :class:`PermissionVerdict`. When no row
    matches, the default comes from the op's ``safety_level`` (``safe`` →
    ``auto-execute``; ``caution`` → ``needs-approval``; ``dangerous`` →
    ``deny``). The ``safety_level`` ceiling can *tighten* a grant but
    never loosen it past the per-level cap (``caution`` and ``dangerous``
    grants are capped at ``needs-approval`` — a destructive op is never
    auto-executed, but it *is* grantable up to human approval).

    **Tenant scoping.** Every row is owned by a tenant; the resolver
    only matches rows for the requesting operator's tenant.

    Schema decisions
    ----------------

    * ``id`` — UUID primary key. Same portable :class:`Uuid` shape.
    * ``tenant_id`` — UUID NOT NULL with a real ``REFERENCES tenant.id``
      FK. Clean-slate table; same rationale as :class:`AgentDefinition`.
    * ``principal_sub`` — Text NOT NULL. JWT ``sub`` of the principal.
    * ``op_pattern`` — Text NOT NULL. fnmatch glob; ``"*"`` is a valid
      catch-all grant.
    * ``target_scope`` — Text NOT NULL, default ``"*"``. ``"*"`` = any
      target; otherwise a target UUID string.
    * ``verdict`` — Text NOT NULL, DB-layer ``CHECK`` against the three
      closed values.
    * ``created_by_sub`` — Text NOT NULL. JWT ``sub`` of the
      tenant-admin who created the row.
    * ``created_at`` / ``updated_at`` — ``timestamptz`` NOT NULL.

    Indexes / constraints
    ---------------------

    * ``agent_permission_tenant_principal_idx`` — b-tree on
      ``(tenant_id, principal_sub)`` — the dominant query: "all grants
      for principal P in tenant T."
    * ``uq_agent_permission_grant`` — UNIQUE on ``(tenant_id,
      principal_sub, op_pattern, target_scope)`` — the row is *keyed*
      by this tuple; a duplicate would feed a nondeterministic verdict
      selection. The unique index prevents that at the DB layer.

    The model ships no helper methods — the resolver logic lives in
    :mod:`meho_backplane.auth.permissions`.
    """

    __tablename__ = "agent_permission"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real REFERENCES tenant(id) FK -- same rationale as AgentDefinition.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    # JWT ``sub`` of the principal being granted the permission.
    # Soft reference -- no FK to the agent principal table (T1's scope).
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    # fnmatch-compatible glob string. "*" = every op.
    op_pattern: Mapped[str] = mapped_column(Text, nullable=False)
    # "*" = any target; UUID string = exactly one target. NOT NULL so
    # the uniqueness key stays total (NULL would defeat the unique index).
    target_scope: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="*",
    )
    # Three-state verdict: "auto-execute" | "needs-approval" | "deny".
    verdict: Mapped[str] = mapped_column(Text, nullable=False)
    created_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
    )
    # G11.2-T6 (#819) time-bounded elevation. NULL = a permanent grant;
    # a non-null UTC timestamp makes the grant expire — the resolver
    # ignores rows past their ``expires_at`` (reverts automatically) and
    # the grant-expiry sweeper deletes them on its periodic tick.
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )

    __table_args__ = (
        Index(
            "agent_permission_tenant_principal_idx",
            "tenant_id",
            "principal_sub",
            postgresql_using="btree",
        ),
        # Drives the elevation-expiry sweeper's "what's expired" scan
        # (G11.2-T6 #819).
        Index(
            "agent_permission_expires_at_idx",
            "expires_at",
            postgresql_using="btree",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "principal_sub",
            "op_pattern",
            "target_scope",
            name="uq_agent_permission_grant",
        ),
        sa.CheckConstraint(
            _ck_in("verdict", _PERMISSION_VERDICTS),
            name="ck_agent_permission_verdict",
        ),
    )


class _StandingGrantColumns:
    """Columns shared by the two standing-grant tables (#4622).

    :class:`ServicePrincipalGrant` holds the standing grants.
    :class:`SandboxDeleteGrant` holds the delete grants of an older release;
    no code reads them. The two tables have one shape.
    """

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    # JWT ``sub`` of the service principal the grant authorises. Soft
    # reference (no FK) -- same discipline as AgentPermission.principal_sub.
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    # Exactly one operation id (no glob). Raw HTTP ops are ``"POST:/path"``;
    # typed / composite ops are dotted (``"gh.composite.repo_create"``).
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    # The ``"<impl_id>-<version>"`` connector string the dispatcher resolves
    # (same shape as ApprovalRequest.connector_id).
    connector_id: Mapped[str] = mapped_column(Text, nullable=False)
    # NULL keys a targetless / tenant-wide op; a UUID keys exactly one
    # target. Matched exactly at dispatch (no any-target wildcard).
    target_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    # Target *selector* (#3349), an alternative to a concrete ``target_id``:
    # a grant with a selector matches any dispatch whose target fingerprint
    # satisfies it, so an operator can authorise an op on targets that do
    # not yet exist (a blueprint that registers its own appliances mid-run).
    # ``target_product`` matches the target's ``product`` exactly;
    # ``target_name_pattern`` is an ``fnmatch`` glob over the target ``name``.
    # A selector grant keys ``target_id IS NULL`` with at least one of these
    # non-NULL; a pure targetless grant keys all three NULL. The wildcard is
    # requested explicitly here (never implied by a NULL ``target_id``), and
    # matching is still exact on ``(tenant, principal_sub, op_id,
    # connector_id)`` — deny-by-default is preserved.
    target_product: Mapped[str | None] = mapped_column(Text, nullable=True)
    target_name_pattern: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Operator's upfront justification (the review flow requires it).
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    # NULL = a standing (permanent) grant; a future UTC timestamp bounds it.
    # The dispatch lookup ignores rows past their ``expires_at``.
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # Soft-delete marker: NULL = live, non-NULL = revoked at that time.
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    revoked_by_sub: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Optional reason the operator gave when revoking (#3489). NULL when the
    # revoke carried no reason, and on every live row.
    revoked_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Set when a new grant with the same key was made after this one ended
    # (#5424). It takes the ended row out of the two unique indexes, so the
    # new grant needs no revoke first. The row stays in the history.
    replaced_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )


def _standing_grant_table_args(table: str) -> tuple[Index, ...]:
    """The four indexes every standing-grant table carries, named per table.

    * ``<table>_lookup_idx`` -- b-tree on ``(tenant_id, principal_sub,
      op_id)`` -- the dispatch-time query.
    * ``uq_<table>_targeted`` / ``uq_<table>_targetless`` -- two **partial**
      unique indexes enforcing "at most one active grant per fully-scoped
      key". Split because the nullable ``target_id`` would otherwise defeat
      a single unique index on the targetless case (``NULL != NULL``), and
      scoped to ``revoked_at IS NULL AND replaced_at IS NULL`` so a revoked
      scope, or one whose grant ended (#5424), can be granted again.
      Since #3349 the ``…_targetless`` index is narrowed to *pure*
      targetless grants (``target_product`` and ``target_name_pattern`` both
      NULL); selector grants (#3349) also key ``target_id IS NULL`` but
      carry their own CRUD-layer uniqueness check.
    * ``<table>_expires_at_idx`` -- b-tree on ``expires_at``.
    """
    targetless_where = (
        "target_id IS NULL AND target_product IS NULL "
        "AND target_name_pattern IS NULL AND revoked_at IS NULL AND replaced_at IS NULL"
    )
    targeted_where = "target_id IS NOT NULL AND revoked_at IS NULL AND replaced_at IS NULL"
    return (
        Index(
            f"{table}_lookup_idx",
            "tenant_id",
            "principal_sub",
            "op_id",
            postgresql_using="btree",
        ),
        Index(
            f"uq_{table}_targeted",
            "tenant_id",
            "principal_sub",
            "op_id",
            "connector_id",
            "target_id",
            unique=True,
            postgresql_where=sa.text(targeted_where),
            sqlite_where=sa.text(targeted_where),
        ),
        Index(
            f"uq_{table}_targetless",
            "tenant_id",
            "principal_sub",
            "op_id",
            "connector_id",
            unique=True,
            postgresql_where=sa.text(targetless_where),
            sqlite_where=sa.text(targetless_where),
        ),
        Index(
            f"{table}_expires_at_idx",
            "expires_at",
            postgresql_using="btree",
        ),
    )


class ServicePrincipalGrant(_StandingGrantColumns, Base):
    """Standing scoped auto-approval grant for a service principal (#3151 / #3152).

    A paired consumer add-on drives long multi-step workflows through the
    backplane as a **service principal** (OAuth2 client-credentials,
    ``principal_kind = service``). Its own workflow model has a single
    deliberate human-approval gate near the end, but the run never reaches
    it unattended: the non-agent policy gate
    (:func:`meho_backplane.operations._validate._non_agent_verdict`) parks
    every ``requires_approval`` op — and, since #3152, every mutating
    ``caution`` / ``dangerous`` op — so a ~10-step build parks a dozen
    times before the modeled gate.

    One row authorises exactly one
    ``(principal_sub, op_id, connector_id, target_id)`` tuple in a tenant
    to run **unattended**. Creating the grant IS the operator's upfront
    review (deny-by-default absent a match), so every scope is explicit —
    **no wildcards** on ``principal_sub`` or ``op_id`` (contrast
    :class:`AgentPermission`, whose ``op_pattern`` is an fnmatch glob for
    the *agent* verdict model). The grant list is the **floor** of what
    runs unattended, never a bypass of a modeled gate: delete-shaped ops
    are refused at creation
    (:func:`meho_backplane.operations.service_grants.ServicePrincipalGrantService.create`).

    Design decisions
    ----------------

    **Principal is ``sub``, not an FK.** Same soft-reference discipline as
    :attr:`AgentPermission.principal_sub`. Unlike agent grants there is no
    server-side service-principal registry to validate against (a service
    principal is any Keycloak client-credentials client carrying
    ``principal_kind=service``), so an unenforceable-principal check is not
    possible; a grant whose ``principal_sub`` never authenticates simply
    sits inert.

    **Enforcement is SERVICE-only.** The gate consults these rows solely
    for ``principal_kind == service`` tokens. A human ``USER`` operator
    keeps the v0.2 default-allow + queue-on-``requires_approval`` contract
    (they are their own approver); agents use :class:`AgentPermission`.

    **Revocation is a soft-delete.** ``revoked_at`` (+ ``revoked_by_sub``)
    is stamped rather than the row deleted, so a revoked grant stays
    visible in the grant history — same forensic visibility as a human
    approval decision. Expiry (``expires_at``) and revocation are both
    honoured **at dispatch time** by the lookup filter; no sweeper is
    needed (an expired / revoked row simply stops matching).

    Indexes / constraints
    ---------------------

    * ``service_principal_grant_lookup_idx`` — b-tree on
      ``(tenant_id, principal_sub, op_id)`` — the dispatch-time query.
    * ``uq_service_principal_grant_targeted`` / ``…_targetless`` — two
      **partial** unique indexes enforcing "at most one active grant per
      fully-scoped key". Split because the nullable ``target_id`` would
      otherwise defeat a single unique index on the targetless case
      (``NULL != NULL``), and scoped to ``revoked_at IS NULL AND replaced_at
      IS NULL`` so a revoked scope, or one whose grant ended (#5424), can be
      granted again. Since #3349 the ``…_targetless`` index is
      narrowed to *pure* targetless grants (``target_product`` and
      ``target_name_pattern`` both NULL); selector grants (#3349) also key
      ``target_id IS NULL`` but carry their own CRUD-layer uniqueness check.
    """

    __tablename__ = "service_principal_grant"
    __table_args__ = _standing_grant_table_args("service_principal_grant")


class SandboxDeleteGrant(_StandingGrantColumns, Base):
    """A delete grant of an older release (#4622). The rows stay as data.

    Same shape as :class:`ServicePrincipalGrant`, in its own table. An
    older release let a tenant admin make such a grant for an operation
    with a delete sign. MEHO makes no delete grant any more, and no code
    reads this table for a call: every delete waits by its risk level.
    The table stays, because a database step only adds.
    """

    __tablename__ = "sandbox_delete_grant"
    __table_args__ = _standing_grant_table_args("sandbox_delete_grant")


class ServicePrincipalReadScope(Base):
    """The targets a service principal may read (#4992).

    A service principal runs every ``safe`` operation at once on every
    target of its tenant. A person can narrow that with a **read scope**:
    one row per ``(tenant, principal_sub)`` holding a list of entries. Each
    entry is one target id, one target selector (``target_product`` and/or
    ``target_name_pattern``, the same shapes a standing grant uses, so a
    target registered later can match), or ``no_target`` (allow calls that
    have no target). A ``safe`` call on a target outside the scope is
    refused (``read_scope_denied``,
    :func:`meho_backplane.operations.service_read_scopes.read_scope_denial`).
    A principal without a row is not limited.

    ``entries`` is a JSON list; the shape of one entry is
    :class:`~meho_backplane.operations.service_read_scope_schemas.ReadScopeEntry`.
    The scope is read as a whole on every service-principal read, so the
    entries live in one row instead of one row each. Setting the scope
    replaces the whole row; clearing deletes it. Only a person writes it
    (``api/v1/service_read_scopes.py``). Changes keep today's rules
    (grants or approval); the scope limits only calls that run at once.
    """

    __tablename__ = "service_principal_read_scope"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), ForeignKey("tenant.id"), nullable=False)
    # JWT ``sub`` of the service principal. Soft reference, no FK -- same
    # discipline as ServicePrincipalGrant.principal_sub.
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    entries: Mapped[list[dict[str, object]]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"), nullable=False
    )
    set_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    set_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        sa.UniqueConstraint(
            "tenant_id", "principal_sub", name="uq_service_principal_read_scope_principal"
        ),
    )


class RunApproval(Base):
    """A person's approval of the operation list of one automation run (#4126).

    A service principal (the automation add-on) asks for it with its run
    reference (``work_ref``) and the list of operations the run may use.
    Each entry is a ``connector_id``, an ``op_id`` and one target, a target
    kind (``target_product``, only when the tenant setting
    :attr:`Tenant.run_approval_target_kinds_enabled` is on), or no target.
    A person approves the whole list once. Then a call of that principal
    with that ``Meho-Work-Ref`` that matches an entry runs without a new
    approval; the policy gate writes one ``approval.decision`` audit row
    that names this row
    (:func:`meho_backplane.operations.run_approvals.consult_and_record_run_approval`).

    The approval is keyed on the token subject (``principal_sub``), never
    on a client name. A row is live while it is approved, not revoked, not
    ended and before ``expires_at``. Rows are never deleted, so the history
    stays visible. Destructive operations are never covered.

    ``expired_at`` is written by the next request of the same run, when the
    row is past ``expires_at``. Until then the dead row still holds the
    run's slot in ``run_approval_open_run_idx``, the partial unique index
    that lets one run hold at most one open row (not revoked, not ended,
    not recorded as expired). Two requests for the same run that arrive at
    the same time both pass the check in the service; the index lets only
    one of them insert
    (:meth:`meho_backplane.operations.run_approvals.RunApprovalService.request`).
    """

    __tablename__ = "run_approval"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), ForeignKey("tenant.id"), nullable=False)
    # JWT ``sub`` of the service principal that asked. Soft reference, no FK
    # -- same discipline as ServicePrincipalGrant.principal_sub.
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    # OAuth client id of the login that asked. MEHO finds the add-on pairing
    # by it when a person approves the list (operations/people_behind.py).
    # NULL on a list from before migration 0178.
    principal_client_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    work_ref: Mapped[str] = mapped_column(Text, nullable=False)
    entries: Mapped[list[dict[str, object]]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"), nullable=False
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_by_sub: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The role and the relation that the one approve rule read for the
    # person who approved it (operations/run_approvals.py). A call asks the
    # rule again with them (operations/run_approval_gate.py). NULL on a row
    # approved before migration 0209: such a row covers no call.
    approver_role: Mapped[str | None] = mapped_column(Text, nullable=True)
    approver_relation: Mapped[str | None] = mapped_column(Text, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by_sub: Mapped[str | None] = mapped_column(Text, nullable=True)
    revoked_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("run_approval_lookup_idx", "tenant_id", "principal_sub", "work_ref"),
        # Matches migration 0143: at most one open row per (tenant, token
        # subject, run reference).
        Index(
            "run_approval_open_run_idx",
            "tenant_id",
            "principal_sub",
            "work_ref",
            unique=True,
            postgresql_where=sa.text(
                "revoked_at IS NULL AND ended_at IS NULL AND expired_at IS NULL"
            ),
            sqlite_where=sa.text("revoked_at IS NULL AND ended_at IS NULL AND expired_at IS NULL"),
        ),
    )
