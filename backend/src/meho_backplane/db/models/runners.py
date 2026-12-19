# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: one domain of the ORM model package; the long column
# docstrings are the schema record, so the module stays whole.

"""Satellite runner work: assignments, check results, refused results,
gateway commands, and the runner effect chain.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum

import sqlalchemy as sa
from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models._base import _PORTABLE_JSON, Base, _ck_in

__all__ = [
    "GatewayCommand",
    "GatewayCommandStatus",
    "RunnerAssignmentRow",
    "RunnerCheckResult",
    "RunnerEffectChain",
    "RunnerRefusedResult",
]

# ---------------------------------------------------------------------------
# Initiative #2415 (#2499) — gateway assignment + result-ingest storage
# ---------------------------------------------------------------------------


#: Closed set of runner-reported result statuses, mirrored in the
#: ``runner_check_results.status`` CHECK constraint. Tri-state to match
#: the ``runner/wire.py`` ``RunnerResult.status`` vocabulary (#2497): a
#: handler that ran (``ok``), a runner that declined an unsafe item
#: (``refused``), or a handler that raised (``error``). A bare
#: ``ok``/``error`` CHECK would reject the ``refused`` rows #2497's runner
#: legitimately posts.
_RUNNER_RESULT_STATUSES: tuple[str, ...] = ("ok", "refused", "error")


class RunnerAssignmentRow(Base):
    """One satellite runner's current check assignment (Initiative #2415, #2499).

    A single operator-authored document per ``(tenant_id, runner_name)``:
    the ``PUT /api/v1/checks/assignment/{runner}`` route replaces the row
    wholesale. ``items`` stores the *authored* checks
    (``check_ref`` / ``target_name`` / ``op`` / ``params`` /
    ``cadence_seconds``) as JSONB; the runner-facing ``GET`` materialises
    each authored item into a wire ``RunnerWorkItem`` at request time
    (resolving the live target descriptor + the op's ``handler_ref`` /
    ``safety_level``), so target-row drift is picked up on the next poll
    rather than frozen at authoring time.

    ``runner_name`` is a soft-FK to :attr:`RunnerPrincipal.name` (no DB
    FK — the same soft-reference discipline the gateway set uses so
    #2499/#2501 reference a runner by name without coupling to the
    principal table's lifecycle). ``tenant_id`` **is** a real
    ``REFERENCES tenant(id)`` FK: a brand-new clean-slate table, mould
    parity with :class:`RunnerPrincipal` (#2502).
    """

    __tablename__ = "runner_assignments"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real FK -- clean-slate table, mould parity with runner_principal.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    # Soft-FK to runner_principal.name (no DB FK): the gateway set keys
    # runners by name and references them across #2499/#2501 by name.
    runner_name: Mapped[str] = mapped_column(Text, nullable=False)
    items: Mapped[list[dict[str, object]]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=list,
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
    # #2501 dead-man flip marker. ``NULL`` = fresh; non-``NULL`` = the moment
    # the central sweeper declared this runner's workloads unknown (its
    # ``runner_principal.last_seen_at`` fell behind
    # ``multiplier x GATEWAY_LONGPOLL_MAX_WAIT_SECONDS`` on the central clock).
    # Per-runner granularity (one assignment row per ``(tenant_id,
    # runner_name)``); an accepted result ingestion clears it, the sweeper
    # only ever sets it. Timestamp-marker shape mirrors
    # ``web_session.revoked_at`` (NULL = active). ``stale_at IS NOT NULL``
    # maps to the ``UNKNOWN`` state in #2416's five-state rollup (#2506).
    stale_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # How many result batches the runner has set aside (batches MEHO refuses
    # on every try), as the runner last said, and when it set the newest one
    # aside. 0 / NULL until a runner says so.
    set_aside_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )
    set_aside_last_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )

    __table_args__ = (
        # One assignment document per runner within a tenant; the upsert
        # path keys on this pair.
        Index(
            "runner_assignments_tenant_runner_idx",
            "tenant_id",
            "runner_name",
            unique=True,
            postgresql_using="btree",
        ),
    )


class RunnerCheckResult(Base):
    """One ingested runner check-execution report (Initiative #2415, #2499).

    Persisted by ``POST /api/v1/checks/results`` — one row per accepted
    result in the runner's batch. ``received_at`` is stamped by the
    central clock at ingest (never accepted from the client), because the
    dead-man's switch (#2501) flips workloads stale on the central clock.

    Idempotency: ``(tenant_id, runner_name, result_uid)`` is unique, so a
    re-POST from the runner's on-disk retry spool (#2497) inserts nothing
    and is reported as a duplicate rather than double-counted.
    ``check_ref`` is an opaque per-item string (a soft reference — a
    Sensor UUID from #2416 may ride in it later, with no FK), and the
    ``(tenant_id, runner_name, check_ref, received_at)`` index serves
    #2501's per-check staleness reads.

    ``tenant_id`` is a real ``REFERENCES tenant(id)`` FK (clean-slate
    table, mould parity with :class:`RunnerPrincipal`).
    """

    __tablename__ = "runner_check_results"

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
    runner_name: Mapped[str] = mapped_column(Text, nullable=False)
    # Runner-generated uuid4 hex: the dedup key that makes spool re-posts
    # idempotent.
    result_uid: Mapped[str] = mapped_column(Text, nullable=False)
    check_ref: Mapped[str] = mapped_column(Text, nullable=False)
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    # Runner-level tri-state (ok / refused / error); see
    # ``_RUNNER_RESULT_STATUSES``.
    status: Mapped[str] = mapped_column(Text, nullable=False)
    # The handler's structured payload (a failed probe is still a result,
    # not a runner error); a list for an operation that answers with a list.
    # Nullable: refused/error rows carry none.
    result_payload: Mapped[dict[str, object] | list[object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Central-stamped at ingest -- NOT accepted from the client.
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        # Ingest idempotency: a re-posted spool batch collides here and is
        # counted as a duplicate.
        Index(
            "runner_check_results_uid_idx",
            "tenant_id",
            "runner_name",
            "result_uid",
            unique=True,
            postgresql_using="btree",
        ),
        # #2501 staleness reads: latest result per (runner, check).
        Index(
            "runner_check_results_staleness_idx",
            "tenant_id",
            "runner_name",
            "check_ref",
            "received_at",
            postgresql_using="btree",
        ),
        # The clean-up job deletes rows older than the retention window.
        Index(
            "runner_check_results_received_at_idx",
            "received_at",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            "status IN ('ok', 'refused', 'error')",
            name="ck_runner_check_results_status",
        ),
    )


class RunnerRefusedResult(Base):
    """A runner result that MEHO refused and counted once.

    MEHO refuses a result whose runner time is too far ahead of its clock
    and does not store it. This row says that the counter
    ``runner_check_results_total{outcome="future_time"}`` already rose for
    it, so every MEHO process on the database counts the result once,
    however often its batch is sent. The clean-up job of the runner results
    removes rows older than ``RUNNER_CHECK_RESULTS_RETENTION_DAYS``.
    """

    __tablename__ = "runner_refused_results"

    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True)
    runner_name: Mapped[str] = mapped_column(Text, primary_key=True)
    result_uid: Mapped[str] = mapped_column(Text, primary_key=True)
    refused_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "runner_refused_results_refused_at_idx",
            "refused_at",
            postgresql_using="btree",
        ),
    )


# ---------------------------------------------------------------------------
# Gateway command queue (Initiative #2415 / #2498)
# ---------------------------------------------------------------------------


class GatewayCommandStatus(StrEnum):
    """Closed lifecycle status of a :class:`GatewayCommand`.

    Initiative #2415 (Remote execution gateway), Task #2498. The gateway
    command plane parks a centrally-enqueued, pre-authorized operation
    durably; the row walks a simple four-state lifecycle enforced by the
    service (:mod:`meho_backplane.gateway.queue`).

    Members:

    * :attr:`PENDING` -- enqueued centrally, awaiting a runner claim
      (initial state on insert).
    * :attr:`DELIVERED` -- claimed by the runner's long-poll
      (``pending`` flips to ``delivered`` under ``SELECT ... FOR UPDATE
      SKIP LOCKED`` on PG / a conditional ``UPDATE`` on the SQLite test
      path); ``delivered_at`` is stamped. A row that is claimed but never
      reported stays here (lost, not redelivered -- the v1 at-most-once
      failure mode).
    * :attr:`SUCCEEDED` -- the runner reported a successful outcome via
      ``POST .../result``; ``result`` + ``completed_at`` stamped. Terminal.
    * :attr:`FAILED` -- the runner reported a failure; ``error`` +
      ``completed_at`` stamped. Terminal.

    The enum and the ``CHECK (status IN (...))`` constraint on the DB
    table move in lock-step (migration ``0059``); the drift guard
    :func:`tests.migrations.test_migration_0059_create_gateway_command.test_status_check_matches_enum`
    asserts equality at unit-test time.
    """

    PENDING = "pending"
    DELIVERED = "delivered"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


#: Closed ``gateway_command.status`` vocabulary derived from the enum --
#: kept in sync with migration ``0059``'s ``_GATEWAY_COMMAND_STATUSES``
#: literal. The drift guard asserts equality so the two never diverge.
_GATEWAY_COMMAND_STATUSES: tuple[str, ...] = tuple(s.value for s in GatewayCommandStatus)


class GatewayCommand(Base):
    """One centrally-enqueued operation queued for a satellite runner.

    Initiative #2415 (Remote execution gateway), Task #2498. Central code
    enqueues a pre-authorized operation (via
    :func:`meho_backplane.gateway.queue.enqueue_command`); the runner
    claims it over the outbound long-poll
    (``GET /api/v1/gateway/{runner}/next``) and reports the outcome back
    (``POST /api/v1/gateway/{runner}/result``). The row is the durable
    transport state that lets a central instance relay an operation to a
    runner it cannot dial directly, without holding the request across a
    process restart. Moulded on the ``approval_request`` durable-queue row
    (#817): closed status enum + DB CHECK + drift guard, real tenant FK,
    caller-owns-commit service functions.

    Capability binding (#2500) layers on top of the #2498 transport row:
    ``params_hash`` / ``expires_at`` / ``consumed_at`` / ``mint_audit_id``
    are added by migration ``0061`` so a delivered command is bound to
    ``(runner, op, target, args-hash, expiry)`` and consumed at most once.
    The row *is* the capability token — an opaque UUID PK, verified by DB
    lookup and revoked/consumed by a conditional UPDATE, never a signed
    stateless artifact (at-most-once inherently needs central state).

    Schema decisions
    ----------------

    * ``id`` -- UUID primary key. PG-side ``gen_random_uuid()``; ORM
      ``default=uuid.uuid4`` for SQLite.

    * ``tenant_id`` -- UUID NOT NULL, real FK to ``tenant.id``. Clean-slate
      table; hard FK enforced (no ondelete). Same discipline as
      ``approval_request`` (0023) and ``runner_principal`` (0058).

    * ``runner_id`` -- Text NOT NULL. The runner principal **name** (the
      wire identity: #2498's ``{runner}`` path segment, ``MEHO_RUNNER_ID``
      on the runner, ``RunnerResultBatch.runner_id`` on the wire). Named
      ``runner_id`` to match that wire field; the guard binds the token's
      ``runner_id`` UUID claim to the named ``runner_principal`` row before
      any queue access, so filtering by name is correctly scoped.

    * ``op_id`` -- Text NOT NULL. The operation the runner executes.

    * ``params`` -- portable JSON NOT NULL DEFAULT ``{}`` (JSONB on PG).
      The validated op params.

    * ``target_descriptor`` -- portable JSON **nullable** (JSONB on PG).
      The centrally-resolved target descriptor a connector handler
      duck-reads (the runner has no local target table). Nullable because
      targetless synthetic ops (``net.*``) carry no descriptor, which the
      wire model encodes as ``RunnerWorkItem.target_descriptor:
      ResolvedTargetDescriptor | None`` (#2497) -- NULL is the
      wire-compatible encoding of "targetless".

    * ``status`` -- Closed enum, DB ``CHECK``, default ``'pending'``.

    * ``result`` -- portable JSON nullable (JSONB on PG). The runner's
      success payload; NULL until reported.

    * ``error`` -- Text nullable. The runner's failure summary; NULL until
      a failure is reported.

    * ``enqueued_by_sub`` -- Text NOT NULL. The ``sub`` of the principal
      whose central dispatch enqueued the command (audit provenance).

    * ``enqueued_at`` -- ``timestamptz`` NOT NULL. Drives the FIFO claim
      order.

    * ``delivered_at`` / ``completed_at`` -- ``timestamptz`` nullable.
      Stamped on the ``pending -> delivered`` claim and the
      ``delivered -> terminal`` report respectively.

    Capability binding (#2500, migration ``0061``)
    ----------------------------------------------

    * ``params_hash`` -- Text NOT NULL.
      :func:`~meho_backplane.runner.work_item_signing.params_digest` of the
      params at mint (a plain SHA-256: the runner checks it again and holds
      no server key). The delivery path re-hashes the stored ``params`` against it
      and refuses delivery on mismatch (post-mint substitution defence,
      moulded on ``approve_request``). The migration sentinel default
      ``''`` only satisfies the NOT NULL ADD COLUMN on the empty
      clean-slate table; every real row is stamped by ``enqueue_command``.

    * ``expires_at`` -- ``timestamptz`` NOT NULL. Bounded at mint against a
      module-constant default TTL (caller may only shorten). The claim
      predicate requires ``expires_at > now``, so an expired capability is
      never delivered. The sentinel default (epoch) is fail-closed
      (already expired) for the same ADD COLUMN reason as ``params_hash``.

    * ``consumed_at`` -- ``timestamptz`` nullable one-way latch. Won by a
      single conditional ``UPDATE ... SET consumed_at = now WHERE
      consumed_at IS NULL AND status = 'delivered'`` (``consume_command``,
      moulded on ``claim_resume``): the loser of a replayed result is
      refused (``command_already_consumed``), so a result is accepted at
      most once. A consumed row is also excluded from claiming.

    * ``mint_audit_id`` -- UUID nullable **soft** FK to ``audit_log.id``
      (no DB FK, same discipline as ``audit_log.parent_audit_id``). The id
      of the synchronous ``gateway.command.mint`` audit row; the accepted
      result's audit row stamps ``parent_audit_id = mint_audit_id`` so a
      remote execution forms one audit subtree.

    Revocation hardening (#3192, migration ``0091``)
    ------------------------------------------------

    * ``safety_level`` -- Text NOT NULL. The op's ``safety_level``
      denormalised at mint so the delivery path can tier-scope the
      write-capable-runner revocation refusal without a second descriptor
      lookup: a revoked runner's ``claim_next_command`` narrows to
      ``safety_level NOT IN`` the remote-write set, so an already-minted
      ``remote-write`` capability is never delivered post-revocation while a
      ``safe`` (read) capability is unaffected. The constant ``'safe'``
      server_default is the read-tier fail-safe for the ADD COLUMN on the
      empty clean-slate table; every minted row is stamped by
      ``enqueue_command``.

    Index
    -----

    * ``gateway_command_claim_idx`` -- composite ``(tenant_id, runner_id,
      status, enqueued_at)``. Serves the hot claim query (oldest
      ``pending`` row for a runner in a tenant) and the tenant/runner-scoped
      result lookup.
    """

    __tablename__ = "gateway_command"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real FK -- clean-slate substrate (see class docstring).
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    # The runner principal NAME (wire identity), not the UUID row id.
    runner_id: Mapped[str] = mapped_column(Text, nullable=False)
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    params: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    # Nullable -- NULL is the wire-compatible "targetless" encoding.
    target_descriptor: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    status: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=GatewayCommandStatus.PENDING.value,
    )
    result: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    enqueued_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    enqueued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    delivered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # --- Capability binding (#2500, migration 0061) --------------------
    # NOT NULL with a sentinel server_default: the ADD COLUMN lands on the
    # empty clean-slate table across PG + SQLite (SQLite forbids a
    # CURRENT_TIMESTAMP / expression default on ADD COLUMN, so the default
    # is a constant), and both sentinels are fail-closed. ``enqueue_command``
    # stamps the real values on every minted row.
    params_hash: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        server_default=sa.text("''"),
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=sa.text("'1970-01-01 00:00:00+00:00'"),
    )
    # One-way consumption latch (NULL until the result is accepted once).
    consumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # Soft FK to audit_log.id -- the mint audit row's id (mint lineage).
    mint_audit_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    # Signed remote-write capability (#3189, migration 0092). Base64 Ed25519
    # signature over the canonical work-item payload (op_id + params_hash +
    # target_scope + expires_at), stamped by ``mint_gateway_command`` for a
    # ``remote-write`` (caution) mint only and verified offline at the edge
    # (``runner.executor._screen_item``). NULL for every ``safe`` row -- the
    # read path keeps the opaque-UUID PK + consume latch as its authorization
    # (#2500), reversed only for the write tier.
    signature: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    # --- Revocation hardening (#3192, migration 0091) ------------------
    # The op's ``safety_level`` denormalised onto the row at mint, so the
    # DB-side delivery path can tier-scope the write-capable-runner
    # revocation refusal (``claim_next_command``) without a second
    # descriptor lookup -- the same "bind at mint, check at delivery"
    # discipline ``params_hash`` / ``expires_at`` follow. NOT NULL with a
    # constant ``'safe'`` server_default: the ADD COLUMN lands on the empty
    # clean-slate table (SQLite forbids an expression default here), and
    # ``'safe'`` is the read-tier default so a legacy / direct-enqueue row
    # is never mis-classified as a remote-write. ``enqueue_command`` stamps
    # the descriptor's real level on every minted row.
    safety_level: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        server_default=sa.text("'safe'"),
    )
    # --- Un-reported-mint security alarm (#3193, migration 0094) --------
    # The one-way latch the un-reported-mint sweeper
    # (``gateway/unreported_mint.py``, the ``deadman.py`` mould) flips when a
    # minted ``remote-write`` capability passes ``expires_at`` still
    # ``consumed_at IS NULL`` -- its effect was never reported (threat T4). The
    # ``unreported_alarm_at IS NULL`` predicate + the conditional-``UPDATE``
    # rowcount gate keep "exactly one security audit row per unreported mint"
    # true across ticks / replicas, the same discipline as
    # ``runner_assignments.stale_at``. NULL for every reported, unexpired, or
    # ``safe`` capability. This is the security alarm, distinct from the
    # liveness ``stale_at`` dead-man flip.
    unreported_alarm_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )

    __table_args__ = (
        Index(
            "gateway_command_claim_idx",
            "tenant_id",
            "runner_id",
            "status",
            "enqueued_at",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            _ck_in("status", _GATEWAY_COMMAND_STATUSES),
            name="ck_gateway_command_status",
        ),
    )


class RunnerEffectChain(Base):
    """Per-runner head of the store-and-forward effect-audit hash chain (#3193).

    Initiative #2901 (satellite write path), Task #3193 — mechanism 4 of the
    composed write-tier gate. A satellite runner keeps a local, hash-chained
    record of every remote **write** effect it attempts
    (:mod:`meho_backplane.runner.effect_audit`) and forwards it on next contact.
    The centre ingests each record into ``audit_log`` and **verifies the chain**
    (:mod:`meho_backplane.gateway.effect_ingest`); to verify continuity *across*
    forwards it must remember, per runner, the last sequence number and hash it
    accepted. This row is that head.

    A ``seq`` that is not exactly ``last_seq + 1`` (a gap — a dropped or
    suppressed record) or a ``prev_hash`` that is not ``last_hash`` (a broken
    link — transit tampering) is detected against this row and refused /
    quarantined. The head is keyed on ``(tenant_id, runner_id)`` where
    ``runner_id`` is the runner principal **name** (the wire identity, matching
    ``gateway_command.runner_id``); the centre binds ingest to the authenticated
    runner, so one runner cannot advance another's chain.

    Schema decisions
    ----------------

    * ``id`` — UUID primary key (PG ``gen_random_uuid()`` / ORM ``uuid.uuid4``).
    * ``tenant_id`` — UUID NOT NULL, real FK to ``tenant.id`` (the newer
      clean-slate discipline, as ``gateway_command`` / ``runner_principal``).
    * ``runner_id`` — Text NOT NULL. The runner principal **name**.
    * ``last_seq`` — BigInteger NOT NULL. The highest sequence number ingested
      for this runner. Seeded on first ingest.
    * ``last_hash`` — Text NOT NULL. That record's ``record_hash`` — the
      ``prev_hash`` the next forwarded record must carry.
    * ``updated_at`` — ``timestamptz`` NOT NULL, advanced on each accepted
      forward.

    A partial-free composite unique index ``(tenant_id, runner_id)`` enforces one
    head per runner and serves the ingest lookup.
    """

    __tablename__ = "runner_effect_chain"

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
    runner_id: Mapped[str] = mapped_column(Text, nullable=False)
    last_seq: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    last_hash: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "runner_effect_chain_runner_uq",
            "tenant_id",
            "runner_id",
            unique=True,
        ),
    )
