# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: one domain of the ORM model package; the long column
# docstrings are the schema record, so the module stays whole.

"""Who signs in: web sessions, agent and runner principals, machine
logins, blocks, the runner write allowlist, and identity budgets.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum

import sqlalchemy as sa
from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models._base import Base

__all__ = [
    "AgentPrincipal",
    "BudgetWindowKind",
    "IdentityBudget",
    "MachineLogin",
    "PrincipalBlock",
    "RunnerEnrollRefusal",
    "RunnerPrincipal",
    "RunnerWriteAllowlistEntry",
    "WebSession",
]


class WebSession(Base):
    """One row per active BFF (Backend-for-Frontend) operator session.

    Initiative #337 (G10.0 Frontend chassis), Task #864 (T3). The
    operator-console is locked to the BFF custody shape per decision
    #11 (``docs/decisions/locked-decisions.md``): the browser holds an
    opaque session-cookie value (the row's ``id``), the real OAuth
    access + refresh tokens live encrypted in this row, and every
    authenticated ``/ui/*`` request resolves operator identity by
    looking up the row and decrypting the tokens server-side.

    This model is **storage-only** -- the encryption / rotation /
    replay-detection contract lives in
    :mod:`meho_backplane.ui.auth.session_store`. No helper methods on
    the model itself; the discipline ``AuditLog`` already follows
    (write-once + helper logic at the call site).

    Schema decisions
    ----------------

    * ``id`` -- UUID primary key. The cookie value the browser holds
      is the canonical 36-char form (``str(uuid)``). PG production
      gets ``gen_random_uuid()`` via migration ``0013``;
      :func:`uuid.uuid4` (CSPRNG-backed) is the ORM default for the
      SQLite dev/test path. ~122 bits of entropy makes session-id
      guessing computationally infeasible.

    * ``operator_sub`` -- Keycloak ``sub`` claim of the logged-in
      operator. Mirrors :attr:`AuditLog.operator_sub`; the chassis
      has no ``operator`` table, so the JWT ``sub`` is the operator's
      stable identifier end-to-end.

    * ``tenant_id`` -- The operator's active tenant at session-creation
      time, sourced from the JWT ``tenant_id`` claim. Soft-FK
      discipline: no FK to ``tenant.id``, matching the audit-log
      pattern (``audit_log.tenant_id``). Tenant deletion is a major
      ops operation that scrubs dependent sessions explicitly before
      removing the tenant row. Since #5240 it is the session's
      **current** tenant: a switch in the web interface changes it.

    * ``tenant_chosen`` -- ``False`` while a person with several
      tenants has not picked one yet after login (migration ``0130``).
      The web interface then shows only the tenant picker.

    * ``can_switch_tenant`` -- ``True`` when the person has more than
      one tenant or is a platform admin (migration ``0130``). Only a
      hint for the sidebar; the switch itself checks the token.

    * ``access_token`` / ``refresh_token`` -- Fernet-encrypted bytes.
      ``LargeBinary`` -> ``bytea`` on PG, ``BLOB`` on SQLite. The
      plaintext never lands in this column: every write passes
      through :mod:`meho_backplane.ui.auth.session_store` which
      :class:`cryptography.fernet.Fernet`-encrypts before insert and
      decrypts on read using the chassis-wide key resolved from
      :attr:`Settings.ui_session_encryption_key`. Storing bytes (not
      the URL-safe base64 string Fernet emits) avoids text-search
      tooling (``psql \\d``, future grep-the-audit-export flows)
      ever surfacing what looks like an OAuth token in stable
      storage.

    * ``display_name`` -- Fernet-encrypted bytes of the access token's
      ``name`` claim at login (migration ``0192``), for the console's
      user menu. Same key and envelope as the tokens: the name is
      already inside ``access_token``, so the column shows nothing a
      leaked row did not. ``NULL`` when the token had no name. A token
      refresh keeps it; a renamed person sees the new name after the
      next sign-in.

    * ``created_at`` / ``expires_at`` -- timestamptz. ``created_at``
      gets a PG ``now()`` server default + ORM
      ``datetime.now(UTC)`` for SQLite; ``expires_at`` is supplied
      by the session-creation caller (#865) from the access-token's
      ``exp`` claim. :func:`load_session` filters on
      ``expires_at > now()``.

    * ``last_seen_at`` -- timestamptz, refreshed on every successful
      :func:`load_session` call. Drives future idle-revocation
      sweeps; never accepts a client-controlled value.

    * ``revoked_at`` -- timestamptz, NULL means active.
      Soft-delete shape: a revoked session row stays queryable for
      forensics and so the audit row written on refresh-token
      replay (which references the session id) remains back-
      traceable. The read-side filter in :func:`load_session` is
      ``revoked_at IS NULL AND expires_at > now()``.

    Indexes
    -------

    * ``web_session_operator_sub_idx`` -- btree on ``operator_sub``,
      drives the future "list / revoke all sessions for operator X"
      surface.
    * ``web_session_expires_at_idx`` -- btree on ``expires_at``,
      drives the future background sweep of naturally-expired
      sessions. The hot-path ``load_session`` query is a PK probe
      and does not need this index.
    """

    __tablename__ = "web_session"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    operator_sub: Mapped[str] = mapped_column(Text, nullable=False)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    # Fernet ciphertext (bytes). Never plaintext -- the session_store
    # module is the only seam that reads or writes these columns.
    access_token: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    refresh_token: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    # NULL = active; non-NULL = revoked (logout, replay, op-revoke).
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    tenant_chosen: Mapped[bool] = mapped_column(
        Boolean(),
        nullable=False,
        default=True,
        server_default=sa.true(),
    )
    can_switch_tenant: Mapped[bool] = mapped_column(
        Boolean(),
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    # Fernet ciphertext of the console approval sign-in's access token
    # (#6282, migration 0176). NULL = no approval sign-in on this session.
    approval_token: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True, default=None)
    # Fernet ciphertext of the token's ``name`` claim at login
    # (migration 0192). NULL = the token had no name; the console then
    # shows a neutral label, never the ``sub``.
    display_name: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True, default=None)

    __table_args__ = (
        Index(
            "web_session_operator_sub_idx",
            "operator_sub",
            postgresql_using="btree",
        ),
        Index(
            "web_session_expires_at_idx",
            "expires_at",
            postgresql_using="btree",
        ),
    )


class AgentPrincipal(Base):
    """A MEHO-managed agent principal — a Keycloak client tagged ``kind=agent``.

    G11.2-T1 (#815) under Initiative #803 (G11.2 Agent identity + RBAC +
    approval). Each row represents one agent identity registered by the
    ``meho agent-principal register`` lifecycle verb. The row's lifecycle
    mirrors the Keycloak client it shadows:

    * **register** creates the Keycloak client (confidential,
      service-accounts-enabled, ``kind=agent`` attribute) and inserts
      this row.
    * **revoke** sets ``enabled=false`` on the Keycloak client (kill
      switch; new token grants are refused immediately) and marks
      ``revoked=true`` on this row. The row is never hard-deleted so
      the audit trail stays intact.

    Schema decisions
    ----------------

    * ``id`` -- UUID primary key; PG ``gen_random_uuid()`` via migration
      ``0018``; ORM ``default=uuid.uuid4`` for SQLite / out-of-band inserts.

    * ``tenant_id`` -- UUID NOT NULL, FK to ``tenant.id``. An agent
      principal must belong to a real tenant — there is no out-of-band
      path that would create an orphan row, and the ``NO ACTION`` default
      FK prevents deleting a tenant that still has live agent principals.

    * ``name`` -- Text NOT NULL. The operator-facing handle (e.g.
      ``incident-triage``). Unique within a tenant (enforced by
      ``agent_principal_tenant_name_idx``). Mirrors the naming discipline
      for ``agent_definition.name`` (G11.1-T2).

    * ``keycloak_client_id`` -- Text NOT NULL UNIQUE. The OAuth
      ``clientId`` in Keycloak — conventionally ``agent:<name>`` to keep
      agent clients visually distinct in the Admin Console from user/
      service clients. Globally unique across all tenants (Keycloak has
      no per-realm per-tenant namespace for client ids).

    * ``keycloak_internal_id`` -- Text NOT NULL. Keycloak's internal UUID
      for the client (the ``id`` field in the admin representation,
      distinct from ``clientId``). Used by the revoke path to issue the
      ``PUT /clients/{id}`` call without first doing a lookup-by-clientId.

    * ``owner_sub`` -- Text NOT NULL. The ``sub`` of the operator who
      registered this principal. Never nullable: every agent must have an
      owner (the NHI governance kill-switch model; see Initiative #803).

    * ``revoked`` -- Boolean NOT NULL DEFAULT false. Set to ``true`` by
      the revoke path alongside the Keycloak ``enabled=false`` call.
      Revoked principals are excluded from list results by default but
      the row stays for audit traceability.

    * ``created_by_sub`` -- Text NOT NULL. Operator sub at insert time.
      Distinct from ``owner_sub``: the owner is the long-term responsible
      party; ``created_by_sub`` is the identity that pressed the button.
      For the initial register they are the same; a future reassignment
      path may differ.

    * ``created_at`` / ``updated_at`` -- ``timestamptz`` NOT NULL. PG
      server defaults; ORM ``lambda: datetime.now(UTC)`` for SQLite.

    Indexes
    -------

    * ``agent_principal_tenant_name_idx`` -- unique composite b-tree on
      ``(tenant_id, name)``. Enforces per-tenant name uniqueness and
      drives the tenant-scoped list query.
    * ``agent_principal_keycloak_client_id_idx`` -- unique b-tree on
      ``keycloak_client_id``. Required for the revoke-by-name path and
      for the Keycloak-side uniqueness invariant.
    """

    __tablename__ = "agent_principal"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real FK to tenant.id -- brand-new table, no chassis-era rows.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    keycloak_client_id: Mapped[str] = mapped_column(Text, nullable=False)
    keycloak_internal_id: Mapped[str] = mapped_column(Text, nullable=False)
    owner_sub: Mapped[str] = mapped_column(Text, nullable=False)
    revoked: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
    )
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
    )

    __table_args__ = (
        Index(
            "agent_principal_tenant_name_idx",
            "tenant_id",
            "name",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "agent_principal_keycloak_client_id_idx",
            "keycloak_client_id",
            unique=True,
            postgresql_using="btree",
        ),
    )


class RunnerPrincipal(Base):
    """A satellite runner's service principal — a Keycloak client tagged ``kind=runner``.

    Initiative #2415 (#2502) under Goal #221. Each row represents one
    satellite runner identity registered by ``meho runner-principal
    register``. It is the direct structural twin of
    :class:`AgentPrincipal` (same columns, same two-index shape,
    same register/revoke lifecycle contract) — the runner lifecycle is
    moulded on the agent lifecycle (#815) — but carves out a distinct
    identity kind with a **read-only** credential scope:

    * **register** creates a Keycloak client (confidential,
      service-accounts-enabled, ``kind=runner`` attribute) whose access
      token carries ``principal_kind=runner``, ``tenant_role=read_only``,
      and a hardcoded ``runner_id=<this row's id>`` mapper, then inserts
      this row with an explicit ``id`` equal to that ``runner_id``.
    * **revoke** sets ``enabled=false`` on the Keycloak client (kill
      switch) then marks ``revoked=true`` on this row. The row is never
      hard-deleted so the audit trail stays intact.

    Why a separate table rather than a ``kind`` column on
    ``agent_principal``: the negative route cage
    (:func:`~meho_backplane.middleware.verify_jwt_and_bind`) and the
    gateway guard (:mod:`~meho_backplane.auth.runner_guard`) reason about
    runners as a first-class identity with its own name→id binding; a
    dedicated table keeps the unique ``(tenant_id, name)`` runner
    namespace independent of the agent namespace and lets #2499/#2501
    reference a runner by ``runner_name`` soft-FK without colliding with
    agent names.

    Columns mirror :class:`AgentPrincipal`; see that class for the
    per-column rationale. The wire/route identity across the gateway set
    is the principal **name** (``{runner}`` path segment in #2498,
    ``?runner=`` in #2499), while the unforgeable token claim carries this
    row's ``id`` — :func:`~meho_backplane.auth.runner_guard.assert_runner_scope`
    is the single point that binds the two.
    """

    __tablename__ = "runner_principal"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real FK to tenant.id -- brand-new table, no chassis-era rows.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    keycloak_client_id: Mapped[str] = mapped_column(Text, nullable=False)
    keycloak_internal_id: Mapped[str] = mapped_column(Text, nullable=False)
    owner_sub: Mapped[str] = mapped_column(Text, nullable=False)
    revoked: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
    )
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
    )
    # #2501 dead-man switch. Refreshed on every authenticated runner-plane
    # request (the single choke-point is
    # :func:`~meho_backplane.auth.runner_guard.assert_runner_scope`) on the
    # central clock, never a client-supplied value -- the exact discipline
    # ``web_session.last_seen_at`` follows (``models.py`` above). The central
    # dead-man sweeper flips a runner's workloads stale once this falls behind
    # ``gateway_runner_stale_after_multiplier x GATEWAY_LONGPOLL_MAX_WAIT_SECONDS``.
    # ``0061`` carries the ``NOT NULL`` server-default ``now()`` so pre-existing
    # and freshly-registered rows are initialised; the ORM ``default`` supplies
    # the tz-aware value on ORM inserts.
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    # #5020: the wire version the runner sent on its last call (the runner
    # list shows it). Stored by
    # :func:`~meho_backplane.auth.runner_guard.assert_runner_scope` also when
    # the version does not match, so an operator can see which runner is on
    # another version. ``NULL`` until the runner calls after migration 0118.
    wire_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    # #5038: the digest of the runner's connector packages, sent with each
    # call (the runner list shows it). ``NULL`` until the runner calls after
    # migration 0124.
    package_set_digest: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The one-time enrollment code (migration 0188): only its SHA-256 is
    # stored, and the column is emptied when the runner is revoked. The id of
    # the enrolled public key marks the code as used: the code then answers
    # only a repeat with that same key.
    enrollment_code_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    enrollment_code_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    enrolled_key_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    key_enrolled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index(
            "runner_principal_tenant_name_idx",
            "tenant_id",
            "name",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "runner_principal_keycloak_client_id_idx",
            "keycloak_client_id",
            unique=True,
            postgresql_using="btree",
        ),
        # Backs the dead-man sweeper's ``last_seen_at < cutoff`` scan (#2501);
        # index-rationale mould: ``web_session_expires_at_idx``.
        Index(
            "runner_principal_last_seen_at_idx",
            "last_seen_at",
            postgresql_using="btree",
        ),
    )


class RunnerEnrollRefusal(Base):
    """The refusal audit rows of one runner and reason (migration 0195).

    The open enrollment route writes at most one refusal audit row per runner
    and reason each minute. ``last_row_at`` is when the newest such row was
    written. ``left_out`` counts the refusals since then that got no row of
    their own; the next row records the count and sets it back to zero. The
    count and the audit row change in one database transaction
    (:mod:`~meho_backplane.auth.runner_enrollment_limits`).
    """

    __tablename__ = "runner_enroll_refusal"

    runner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(), ForeignKey("runner_principal.id", ondelete="CASCADE"), primary_key=True
    )
    reason: Mapped[str] = mapped_column(Text, primary_key=True)
    last_row_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    left_out: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=sa.text("0")
    )


class MachineLogin(Base):
    """A login id that MEHO has seen as an agent, service or runner login.

    MEHO adds a row when such a login signs in
    (:func:`~meho_backplane.auth.machine_logins.note_machine_login`).
    The people-behind lookup reads it: a machine login never counts as a
    person behind another login, and a change by a machine login does not
    replace the person who last changed an agent definition or handed over
    a runbook run. ``tenant_id`` has no foreign key: an MCP call notes the
    login before any other write of the tenant.
    """

    __tablename__ = "machine_login"

    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True)
    sub: Mapped[str] = mapped_column(Text, primary_key=True)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class PrincipalBlock(Base):
    """One admin block of a person in MEHO.

    ``sub`` is the person's login id. ``scope`` is ``"*"`` for a block of a
    platform admin (every tenant) or the tenant id as text for a block of a
    tenant admin (that tenant only). MEHO reads the whole table with a cache
    of a few seconds (:mod:`meho_backplane.auth.principal_block`) and refuses
    every request of a blocked login. ``tenant_id`` has no foreign key: a
    block must still hold when the tenant row is gone.
    """

    __tablename__ = "principal_block"

    sub: Mapped[str] = mapped_column(Text, primary_key=True)
    scope: Mapped[str] = mapped_column(Text, primary_key=True)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    blocked_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    blocked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class RunnerWriteAllowlistEntry(Base):
    """One ``remote-write`` capability a runner principal is allowed to execute (#3190).

    Mechanism 2 of the satellite write-path composed gate (Initiative #2901,
    design ``docs/research/2901-satellite-write-path.md`` §3, decision
    ``docs/decisions/satellite-write-path.md``). Each row grants one
    ``(op_pattern, target_scope)`` capability to one runner principal; the set
    of rows for a runner **is** the definition of that runner's write blast
    radius (threats T1/T8). A ``remote-write`` (``caution``) op is minted to a
    runner **only** when its ``op_id`` + target matches one of these rows
    (checked at the central mint,
    :func:`~meho_backplane.operations.gateway_commands.mint_gateway_command`)
    **and** an approval binds it (#3189); the runner independently re-checks
    its own provisioning-config mirror at the edge
    (:func:`~meho_backplane.runner.executor._screen_item`), defence in depth.

    **Not granted at enrollment.** Registering a runner principal
    (:meth:`~meho_backplane.auth.runner_principals.RunnerPrincipalService.register`)
    writes **no** rows here: programmatic enrollment can never grant write
    capability at birth (decision recommendation 2, threat T7). A write
    capability requires a separate human step —
    :meth:`~meho_backplane.auth.runner_write_allowlist.RunnerWriteAllowlistService.grant`,
    reachable only over the operator-gated REST route — so the runner cannot
    widen its own allowlist (its read-only, route-caged token cannot reach the
    grant path). ``created_by_sub`` records the granting human for the audit
    trail, binding the capability at issuance.

    Additive-only (migration-compat contract): a fresh table plus its indexes,
    no ALTER of an existing object (migration ``0095``).
    """

    __tablename__ = "runner_write_allowlist"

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
    # The runner principal this capability is hung off. FK to the row's id
    # (the same value the token's unforgeable ``runner_id`` claim carries).
    runner_principal_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("runner_principal.id"),
        nullable=False,
    )
    # A glob over ``op_id`` (``fnmatch`` semantics): an exact op-class for a
    # minimal Stage-1 allowlist (``k8s.label``) or a prefix
    # (``k8s.secret.*``). Matched by the shared, DB-free gate
    # (:func:`~meho_backplane.runner.satellite_tier.evaluate_remote_write_gate`).
    op_pattern: Mapped[str] = mapped_column(Text, nullable=False)
    # A target-scope cap: ``*`` (any target in the tenant), or a concrete
    # ``str(target.id)`` binding the capability to one target. Matched by the
    # same gate against the work item's resolved target scope.
    target_scope: Mapped[str] = mapped_column(Text, nullable=False)
    # The human operator who granted this capability (never a runner) — the
    # issuance binding that makes the grant a deliberate, auditable human step.
    created_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        # The mint reads "every allowlist row for runner R in tenant T"; the
        # edge never touches this table (it reads its own config mirror).
        Index(
            "runner_write_allowlist_lookup_idx",
            "tenant_id",
            "runner_principal_id",
            postgresql_using="btree",
        ),
        # At most one row per fully-scoped capability, so a re-grant of the
        # same ``(op_pattern, target_scope)`` is idempotent rather than
        # accumulating duplicates.
        Index(
            "uq_runner_write_allowlist_capability",
            "runner_principal_id",
            "op_pattern",
            "target_scope",
            unique=True,
            postgresql_using="btree",
        ),
    )


# ---------------------------------------------------------------------------
# G11.5-T5 — per-identity token budget model (C3-a)
# ---------------------------------------------------------------------------


class BudgetWindowKind(StrEnum):
    """Closed vocabulary of budget-window granularities.

    Each :class:`IdentityBudget` row is keyed in part on a
    :class:`BudgetWindowKind` — the budget answers "what's the cap for
    this principal *per day / per week / per month*". The runtime
    increments one row per active window-kind on every successful run
    (one daily bucket, one weekly bucket, one monthly bucket).

    The vocabulary is intentionally closed (three values). A fourth
    granularity would require both a code change and an Alembic
    migration (the
    :class:`~meho_backplane.db.models.IdentityBudget.window_kind`
    column carries a DB-level CHECK constraint backed by this enum),
    which is the cheapest way to prevent drift between the DB row, the
    consumption service, and the enforcement gate (G11.5-C3-b, #1080).

    Members:

    * :attr:`DAILY` — buckets start at 00:00 UTC and last 24 hours.
    * :attr:`WEEKLY` — ISO-week buckets, starting Monday 00:00 UTC.
    * :attr:`MONTHLY` — calendar-month buckets, starting the 1st at
      00:00 UTC.
    """

    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"


class IdentityBudget(Base):
    """One per-(tenant, principal, window-kind, window-start) budget bucket.

    Initiative #806 (G11.5 Portability + cost), Task #1079 (G11.5-T5 /
    C3-a). The table is the data substrate for per-identity LLM token /
    cost / request budgets attached to *any* MEHO principal (human,
    service account, or agent — see :class:`AgentPrincipal` for the
    agent-only registry). Each row carries:

    * **Limits** (``token_limit`` / ``cost_limit`` / ``request_limit``)
      — nullable; ``NULL`` means *"no cap on this dimension"*. Limits
      are set by an operator / seed once and are static within a
      window bucket; rotating to the next bucket carries over the
      limits via a service-side helper, not a DB constraint.
    * **Consumption** (``tokens_consumed`` / ``cost_consumed`` /
      ``requests_consumed``) — NOT NULL with default 0; incremented by
      the runtime's
      :func:`~meho_backplane.operations.identity_budget.apply_consumption`
      after every successful agent run. ``cost_consumed`` is
      :class:`~decimal.Decimal` to keep arithmetic precision tight on
      the money-shaped quantity; ``tokens_consumed`` is
      :class:`~decimal.Decimal` rather than ``int`` because some
      providers emit per-window aggregates that exceed 64-bit
      ``Integer`` range when the prompt cache is hot (cache reads
      count as a separate token stream).

    The row is **keyed** by
    ``(tenant_id, principal_sub, window_kind, window_start)`` —
    enforced both at the DB layer (``uq_identity_budget_window``) and
    by every upsert in the consumption service. A duplicate would feed
    nondeterministic increments (*"which bucket do we charge?"*).

    Schema decisions
    ----------------

    * ``id`` — UUID primary key. PG ``gen_random_uuid()`` server
      default via the migration; SQLite via ORM
      ``default=uuid.uuid4``. The unique key is the
      ``(tenant_id, principal_sub, window_kind, window_start)`` tuple
      — the ``id`` exists only to give the row a stable handle for
      cross-table references (none in v0.2).

    * ``tenant_id`` — UUID NOT NULL, ``REFERENCES tenant(id)``. Brand-
      new table, no chassis-era rows — same FK discipline as
      :class:`AgentPermission` (0022).

    * ``principal_sub`` — Text NOT NULL. The JWT ``sub`` claim of the
      principal whose budget this is. Same soft-FK discipline as
      :attr:`AgentPermission.principal_sub`: the principal can be a
      human (no row in any principal table), a service account, or an
      agent, and the JWT ``sub`` is the stable Keycloak-issued
      identifier across all three.

    * ``window_kind`` — Text NOT NULL with a portable
      ``CHECK window_kind IN ('daily', 'weekly', 'monthly')``
      constraint enforcing the closed :class:`BudgetWindowKind`
      vocabulary. The enum and the constraint move in lock-step; a
      drift guard in :mod:`tests.test_db_identity_budget` asserts
      equality.

    * ``window_start`` / ``window_end`` — ``timestamptz`` NOT NULL.
      Inclusive lower / exclusive upper bound of the bucket. The
      consumption service truncates *"now"* to the window-kind
      boundary (00:00 UTC for daily / Monday 00:00 UTC for weekly /
      1st of the month at 00:00 UTC for monthly) at upsert time, so
      every row's pair is canonical and reproducible from
      ``(window_kind, window_start)`` alone. ``window_end`` is
      persisted so an audit / dashboard reader does not have to
      re-derive the boundary.

    * ``token_limit`` — ``Numeric(20, 0)`` nullable. NULL = no cap.
      Wider than ``Integer`` for the same hot-prompt-cache reason
      ``tokens_consumed`` is widened.

    * ``cost_limit`` — ``Numeric(14, 6)`` nullable. NULL = no cap.
      Eight integer digits hold "ten million USD per window"; six
      fractional digits keep micro-cent precision for cache-read
      rates.

    * ``request_limit`` — ``Integer`` nullable. NULL = no cap. The
      request count per principal per window is comfortably bounded
      by a 32-bit signed range (≤2.1B), so a plain :class:`Integer`
      suffices.

    * ``tokens_consumed`` — ``Numeric(20, 0)`` NOT NULL DEFAULT 0.
      Same precision rationale as ``token_limit``.

    * ``cost_consumed`` — ``Numeric(14, 6)`` NOT NULL DEFAULT 0.
      Same precision rationale as ``cost_limit``.

    * ``requests_consumed`` — ``Integer`` NOT NULL DEFAULT 0.

    * ``created_at`` / ``updated_at`` — ``timestamptz`` NOT NULL. PG
      server defaults ``now()``; ORM ``default=lambda:
      datetime.now(UTC)`` for SQLite.

    Indexes / constraints
    ---------------------

    * ``uq_identity_budget_window`` — unique on
      ``(tenant_id, principal_sub, window_kind, window_start)``.
      Drives the upsert path and prevents duplicate buckets.
    * ``ck_identity_budget_window_kind`` — CHECK on ``window_kind``.
    * ``identity_budget_tenant_principal_idx`` — b-tree on
      ``(tenant_id, principal_sub)``. Drives the post-run consumption
      walk (find the active buckets for this principal in this
      tenant) and the dashboard / enforcement read.
    """

    __tablename__ = "identity_budget"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real FK to tenant.id -- brand-new table, no chassis-era rows.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    # Soft reference -- principal can be human / service / agent.
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    # Closed CHECK-backed vocabulary (BudgetWindowKind).
    window_kind: Mapped[str] = mapped_column(Text, nullable=False)
    # Inclusive lower bound of the bucket; truncated to window boundary.
    window_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    # Exclusive upper bound; persisted for audit reads.
    window_end: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    # Limits: nullable = "no cap on this dimension".
    token_limit: Mapped[Decimal | None] = mapped_column(
        Numeric(20, 0),
        nullable=True,
        default=None,
    )
    cost_limit: Mapped[Decimal | None] = mapped_column(
        Numeric(14, 6),
        nullable=True,
        default=None,
    )
    request_limit: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        default=None,
    )
    # Consumption: NOT NULL DEFAULT 0; incremented by apply_consumption.
    tokens_consumed: Mapped[Decimal] = mapped_column(
        Numeric(20, 0),
        nullable=False,
        default=lambda: Decimal(0),
    )
    cost_consumed: Mapped[Decimal] = mapped_column(
        Numeric(14, 6),
        nullable=False,
        default=lambda: Decimal(0),
    )
    requests_consumed: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        sa.UniqueConstraint(
            "tenant_id",
            "principal_sub",
            "window_kind",
            "window_start",
            name="uq_identity_budget_window",
        ),
        sa.CheckConstraint(
            "window_kind IN ('daily', 'weekly', 'monthly')",
            name="ck_identity_budget_window_kind",
        ),
        Index(
            "identity_budget_tenant_principal_idx",
            "tenant_id",
            "principal_sub",
            postgresql_using="btree",
        ),
    )
