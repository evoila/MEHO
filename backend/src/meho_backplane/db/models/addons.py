# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Add-on pairing, add-on step events, add-on orchestration runs, and
add-on capabilities.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import sqlalchemy as sa
from sqlalchemy import (
    JSON,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models._base import _PORTABLE_BIG_SERIAL, Base

__all__ = [
    "ADDON_CAPABILITY_KINDS",
    "AddonCapability",
    "AddonOrchestrationRun",
    "AddonPairing",
    "AddonStepEvent",
]


class AddonPairing(Base):
    """A paired add-on product — a Keycloak service principal + a versioned contract.

    Foundation of Initiative #2900 (#3025). Each row is one *active* pairing
    between the backplane and a sibling add-on product (first consumers:
    meho-automation and other add-ons). Pairing is deliberately **not** connector
    registration: an add-on is a peer control plane beside the narrow waist,
    integrated through the governance planes, not a managed vendor system
    below it.

    Lifecycle
    ---------

    * **pair** negotiates the integration-contract version (both-direction
      minimum-version pinning; see
      :mod:`meho_backplane.operations.addon_pairing_contract`), provisions a
      confidential Keycloak client-credentials client tagged
      ``kind=service`` (``principal_kind=service``; ``tenant_role`` is
      ``read_only``, or ``operator`` when the person chose operations
      access; never admin), and inserts this row.
    * **unpair** deletes the Keycloak client (the authoritative kill switch)
      then hard-deletes this row. The row is intentionally *not* soft-kept:
      an unpaired backplane is byte-identical to a never-paired one, so the
      table holds only live pairings. The append-only ``audit_log`` retains
      the full pair/unpair history.

    Schema decisions
    ----------------

    * ``id`` -- UUID primary key; PG ``gen_random_uuid()`` via the migration,
      ORM ``default=uuid.uuid4`` for SQLite / out-of-band inserts.
    * ``tenant_id`` -- UUID NOT NULL, FK to ``tenant.id``. A pairing belongs
      to a real tenant; the ``NO ACTION`` FK prevents deleting a tenant that
      still has live pairings.
    * ``name`` -- Text NOT NULL. The operator-facing add-on handle (e.g.
      ``automation``). Unique within a tenant
      (``addon_pairing_tenant_name_idx``).
    * ``keycloak_client_id`` -- Text NOT NULL UNIQUE. The OAuth ``clientId``
      in Keycloak — conventionally ``addon:<name>`` to keep add-on clients
      visually distinct from agent / runner / user clients. Globally unique
      (Keycloak has no per-tenant client-id namespace).
    * ``keycloak_internal_id`` -- Text NOT NULL. Keycloak's internal UUID for
      the client, used by the unpair path to issue the delete without a
      lookup-by-clientId.
    * ``owner_sub`` -- Text NOT NULL. The ``sub`` of the responsible party
      for this add-on (the NHI governance kill-switch model, as for agent
      principals).
    * ``contract_version`` -- Integer NOT NULL. The **negotiated** contract
      version both sides operate on.
    * ``addon_contract_version`` / ``addon_min_backplane_version`` -- Integer
      NOT NULL. What the add-on brought to the handshake — its advertised
      version and its backplane floor. Retained so the health surface can
      re-evaluate skew against the current backplane version without a
      re-handshake.
    * ``created_by_sub`` -- Text NOT NULL. Operator ``sub`` who paired.
    * ``operations_access`` -- Boolean NOT NULL, default false. Whether the
      add-on may use operations (the choice made at pairing).
    * ``paired_at`` / ``updated_at`` -- ``timestamptz`` NOT NULL. PG server
      defaults; ORM ``lambda: datetime.now(UTC)`` for SQLite.
    * ``last_seen_at`` -- ``timestamptz`` NULL. Stamped by the add-on's
      liveness heartbeat; ``NULL`` until the add-on first checks in.

    Indexes
    -------

    * ``addon_pairing_tenant_name_idx`` -- unique composite on
      ``(tenant_id, name)``. Enforces per-tenant name uniqueness and drives
      the tenant-scoped list / by-name lookup.
    * ``addon_pairing_keycloak_client_id_idx`` -- unique on
      ``keycloak_client_id``.
    """

    __tablename__ = "addon_pairing"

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
    name: Mapped[str] = mapped_column(Text, nullable=False)
    keycloak_client_id: Mapped[str] = mapped_column(Text, nullable=False)
    keycloak_internal_id: Mapped[str] = mapped_column(Text, nullable=False)
    # The Keycloak service-account user id (the OIDC ``sub`` the add-on's
    # ``client_credentials`` tokens carry). The join key that binds a
    # produced row (``approval_request.principal_sub`` /
    # ``agent_run.identity_sub``) and a subscription request
    # (``operator.sub``) back to this pairing (#3027 step-event push).
    # NULL for pairings created before migration 0082 -- a NULL never
    # matches a produced ``sub`` (fail-closed) until the add-on re-pairs.
    service_account_sub: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    owner_sub: Mapped[str] = mapped_column(Text, nullable=False)
    contract_version: Mapped[int] = mapped_column(Integer, nullable=False)
    addon_contract_version: Mapped[int] = mapped_column(Integer, nullable=False)
    addon_min_backplane_version: Mapped[int] = mapped_column(Integer, nullable=False)
    created_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    # The choice made at pairing: ``True`` gives the add-on login the
    # Operator role and the operations part of its short list of routes
    # (:mod:`meho_backplane.auth.addon_routes`). Migration ``0208``.
    operations_access: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    paired_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    last_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "addon_pairing_tenant_name_idx",
            "tenant_id",
            "name",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "addon_pairing_keycloak_client_id_idx",
            "keycloak_client_id",
            unique=True,
            postgresql_using="btree",
        ),
        # Drives the #3027 produce-time attribution lookup
        # (``service_account_sub == owner_principal_sub``) and the
        # subscription bind (``service_account_sub == operator.sub``).
        Index(
            "addon_pairing_service_account_sub_idx",
            "service_account_sub",
            postgresql_using="btree",
        ),
    )


class AddonStepEvent(Base):
    """One durable step event delivered to a paired add-on (#3027).

    The step-event push contract's durable substrate (Initiative #2900,
    Task #3027): a paired add-on subscribes to a resumable stream of the
    step events that belong to **its own** work — approval outcomes
    (``approval.approved`` / ``approval.rejected`` / ``approval.expired``)
    and dispatch completions (``agent_run.completed``) — replacing the
    at-most-once, count-trimmed Valkey SSE feed a restart would silently
    lose events across.

    Attribution is by identity, enforced at write time: a step event is
    recorded only when the producing row's responsible principal
    (``approval_request.principal_sub`` / ``agent_run.identity_sub``, both
    the add-on's Keycloak service-account ``sub``) matches a pairing's
    :attr:`AddonPairing.service_account_sub`. The row is therefore stamped
    with that ``pairing_id``, and a subscription — bound to the caller's
    own pairing by its token ``sub`` — only ever reads its own rows. An
    event outside the paired principal's lineage is never written into
    another pairing's log, so it can never be delivered.

    Columns
    -------

    * ``seq`` -- ``BIGSERIAL`` primary key. The monotonic resume cursor:
      an add-on resumes with ``WHERE pairing_id = :p AND seq > :after
      ORDER BY seq`` and never misses a committed event across its own
      restarts. That "never misses" property needs commit order to equal
      ``seq`` order per pairing (``seq`` is drawn at INSERT but visible only
      at COMMIT); the recorder guarantees it with a per-pairing advisory
      lock across the assign→commit window
      (:meth:`~meho_backplane.operations.addon_step_events.AddonStepEventService._serialize_pairing_seq`).
      ``BIGSERIAL`` on PG; ``Integer`` autoincrement on SQLite via
      :data:`_PORTABLE_BIG_SERIAL` (same shape as
      :attr:`EventOutbox.event_id`).
    * ``id`` -- UUID. Stable, client-facing event id (distinct from the
      dialect-specific ``seq``) so an add-on can dedupe on reconnect.
    * ``tenant_id`` -- UUID NOT NULL, real ``REFERENCES tenant(id)`` FK.
    * ``pairing_id`` -- UUID NOT NULL, ``REFERENCES addon_pairing(id) ON
      DELETE CASCADE``. Unpair hard-deletes the pairing row, cascading the
      step-event log away so an unpaired backplane is byte-identical to a
      never-paired one.
    * ``event_kind`` -- Text NOT NULL. The step-event discriminator
      (``approval.<decision>``, ``agent_run.completed``). Free-text, same
      discipline as :attr:`EventOutbox.event_kind`.
    * ``work_ref`` -- Text nullable. The external change-ticket reference
      the add-on filters its own work on; ``None`` when the producing row
      carried none.
    * ``audit_id`` -- UUID nullable. Convention-only reference to
      ``audit_log.id`` (no enforced FK, mirroring
      :attr:`~meho_backplane.broadcast.events.BroadcastEvent.audit_id`):
      audit is the canonical record, this is the durable delivery view.
    * ``payload`` -- portable JSON -> JSONB NOT NULL default ``{}``. The
      event-specific body the add-on consumes.
    * ``created_at`` -- ``timestamptz`` NOT NULL DEFAULT ``now()``.

    Migration ``0082``.
    """

    __tablename__ = "addon_step_event"

    seq: Mapped[int] = mapped_column(
        _PORTABLE_BIG_SERIAL,
        primary_key=True,
        autoincrement=True,
    )
    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        nullable=False,
        default=uuid.uuid4,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    pairing_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("addon_pairing.id", ondelete="CASCADE"),
        nullable=False,
    )
    event_kind: Mapped[str] = mapped_column(Text, nullable=False)
    work_ref: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    audit_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, default=None)
    payload: Mapped[dict[str, object]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
        default=dict,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "addon_step_event_pairing_seq_idx",
            "pairing_id",
            "seq",
            postgresql_using="btree",
        ),
        Index(
            "addon_step_event_id_idx",
            "id",
            unique=True,
            postgresql_using="btree",
        ),
    )


class AddonOrchestrationRun(Base):
    """One out-of-process orchestration run's audit-linkage anchor (#3028).

    Initiative #2900 scope item 4. #2086 gave *in-process* dispatches a single
    replay subtree by re-binding ``parent_audit_id`` / ``agent_session_id``
    before a resumed dispatch. A paired add-on orchestrating from *outside* the
    backplane has no in-process parent audit row to hang its per-step
    dispatches off, so this row synthesises one: a stable ``session_id`` (the
    replay anchor every dispatch of the run carries) and the ``anchor_audit_id``
    of the orchestration-root ``audit_log`` row written when the run is first
    opened. Each subsequent ``call_operation`` for the same ``work_ref`` binds
    those two values, so its DISPATCH row nests under the one subtree that
    ``/audit/sessions/{session_id}/replay`` reconstructs.

    The row is the out-of-process analogue of ``ApprovalRequest``'s
    ``{request_audit_id, agent_session_id}`` durable-linkage copies: resolve
    once (open + write the anchor), then re-bind on every later dispatch.

    Schema decisions
    ----------------

    * ``keycloak_client_id`` -- Text NOT NULL. The service principal's OAuth
      clientId (for a paired add-on, equal to
      :attr:`AddonPairing.keycloak_client_id`; unpaired client-credential
      principals open runs too since #3446). The linkage key: a run belongs to
      exactly one principal.
    * ``work_ref`` -- Text NOT NULL. The external change-ticket ref the run
      groups under. Together with ``keycloak_client_id`` it uniquely names a
      run (``addon_orchestration_run_client_work_ref_idx``), which is both the
      race-safe resolve-or-open key and the isolation boundary: a *different*
      paired principal presenting the same work_ref string resolves its own
      row, never another add-on's subtree.
    * ``session_id`` -- UUID NOT NULL. Synthesised replay anchor; the
      ``agent_session_id`` stamped on the anchor row and every dispatch of the
      run.
    * ``anchor_audit_id`` -- UUID NOT NULL. Id of the orchestration-root
      ``audit_log`` row; the ``parent_audit_id`` each dispatch back-links to.
    * ``opened_by_sub`` -- Text NOT NULL. The service-account ``sub`` that
      first opened the run (audit provenance; distinct from the pairing's
      human ``owner_sub``).
    * ``tenant_id`` -- UUID NOT NULL, FK to ``tenant.id`` (the ``NO ACTION``
      soft-FK discipline used across the chassis).

    Indexes
    -------

    * ``addon_orchestration_run_client_work_ref_idx`` -- unique on
      ``(keycloak_client_id, work_ref)``. Globally unique (a Keycloak clientId
      is not namespaced by tenant), so it is not a composite with
      ``tenant_id``.
    """

    __tablename__ = "addon_orchestration_run"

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
    keycloak_client_id: Mapped[str] = mapped_column(Text, nullable=False)
    work_ref: Mapped[str] = mapped_column(Text, nullable=False)
    session_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    anchor_audit_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    opened_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    opened_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "addon_orchestration_run_client_work_ref_idx",
            "keycloak_client_id",
            "work_ref",
            unique=True,
            postgresql_using="btree",
        ),
    )


#: The capability-surface kinds a paired add-on may advertise under the v1
#: integration contract (#3026). Mirrors
#: :class:`meho_backplane.operations.addon_capability_schemas.CapabilityKind`
#: (the API-facing enum) and the ``addon_capability.kind`` CHECK below — the
#: three are a coordinated change, guarded by ``test_addon_capability_service``
#: so they cannot drift silently. ``models`` owns the tuple (not the enum) to
#: avoid importing the operations layer into the DB layer.
ADDON_CAPABILITY_KINDS: tuple[str, ...] = (
    "meta_tool_family",
    "cli_verb_family",
    "console_panel",
    "event_kind",
)


class AddonCapability(Base):
    """One surface a paired add-on advertises — its capability declaration (#3026).

    Foundation of Initiative #2900's capability-advertisement plane, built on
    the #3025 pairing. Each row is one declared surface (``kind`` + ``name``)
    owned by an :class:`AddonPairing`. The add-on declares its *complete*
    surface set at once (replace-all — a re-declaration deletes the pairing's
    prior rows and inserts the new set), so a dropped capability leaves no
    residue.

    Activation is **not** a column: a capability is *active* only while its
    pairing is present and contract-healthy, re-evaluated live from the
    pairing's negotiated-vs-current contract versions
    (:func:`~meho_backplane.operations.addon_pairing_contract.is_contract_compatible`).
    That keeps "activates surfaces only while paired and healthy" structural
    rather than a stored flag that can drift out of sync with the pairing.

    Schema decisions
    ----------------

    * ``pairing_id`` -- UUID NOT NULL, FK to ``addon_pairing.id`` with
      ``ON DELETE CASCADE``. Unpair hard-deletes the pairing row (#3025); the
      cascade removes the pairing's capability rows in the same operation, so
      deactivation leaves no dead surface. No separate ``tenant_id`` column —
      the tenant is the pairing's, reached through this FK.
    * ``kind`` -- Text NOT NULL, constrained by the ``ck_addon_capability_kind``
      CHECK to :data:`ADDON_CAPABILITY_KINDS`. The versioned capability
      vocabulary at rest; the API rejects unknown kinds earlier (422) via the
      Pydantic enum, so the CHECK is the at-rest guard against a direct insert.
    * ``name`` -- Text NOT NULL. The surface identifier within its kind (a
      meta-tool family, a CLI verb family, a console panel id, an event kind).
    * ``display_label`` -- Text NULL. Optional human label for the surface.
    * ``declared_contract_version`` -- Integer NOT NULL. The pairing's
      negotiated contract version this declaration was advertised against, so
      a declaration stays attributable to its contract after the backplane's
      version advances.
    * ``created_at`` -- ``timestamptz`` NOT NULL. Rows are immutable between
      replace-all declarations (deleted + reinserted, never updated), so one
      creation stamp is sufficient — no ``updated_at``.

    Indexes
    -------

    * ``addon_capability_pairing_kind_name_idx`` -- unique composite on
      ``(pairing_id, kind, name)``. Enforces one row per advertised surface
      per pairing and drives the per-pairing capability lookup.
    """

    __tablename__ = "addon_capability"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    pairing_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("addon_pairing.id", ondelete="CASCADE"),
        nullable=False,
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    display_label: Mapped[str | None] = mapped_column(Text, nullable=True)
    declared_contract_version: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        sa.CheckConstraint(
            "kind IN ('meta_tool_family', 'cli_verb_family', 'console_panel', 'event_kind')",
            name="ck_addon_capability_kind",
        ),
        Index(
            "addon_capability_pairing_kind_name_idx",
            "pairing_id",
            "kind",
            "name",
            unique=True,
            postgresql_using="btree",
        ),
    )
