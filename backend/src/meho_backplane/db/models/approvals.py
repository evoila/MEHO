# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: one domain of the ORM model package; the long column
# docstrings are the schema record, so the module stays whole.

"""Approval requests, their keys, and the presence check a person passes
before approving.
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

from meho_backplane.db.models._base import _PORTABLE_JSON, Base, _ck_in

__all__ = [
    "APPROVAL_PRESENCE_CHANNELS",
    "APPROVAL_PRESENCE_NOT_STARTED_REASONS",
    "ApprovalPresenceChallenge",
    "ApprovalPresenceFailedStart",
    "ApprovalRequest",
    "ApprovalRequestKey",
    "ApprovalRequestStatus",
]

# ---------------------------------------------------------------------------
# Approval queue (G11.2-T4 / #817)
# ---------------------------------------------------------------------------


class ApprovalRequestStatus(StrEnum):
    """Closed lifecycle status of an :class:`ApprovalRequest`.

    Initiative #803 (G11.2 Agent permission model), Task #817 (T4). The
    approval queue parks a ``requires_approval`` dispatch durably; the
    row walks a simple five-state lifecycle enforced by the service
    (:mod:`meho_backplane.operations.approval_queue`).

    Members:

    * :attr:`PENDING` -- the request was written but no decision has
      been made (initial state on insert). The associated agent run (if
      any) is in ``awaiting_approval``.
    * :attr:`APPROVED` -- an authorized operator approved the request;
      the dispatcher has re-executed the original call. Terminal.
    * :attr:`REJECTED` -- an authorized operator rejected the request;
      the original call was not executed. Terminal.
    * :attr:`EXPIRED` -- the ``expires_at`` deadline passed without a
      decision; the expiry sweep transitioned the row and wrote the
      decision audit row. Terminal.
    * :attr:`WITHDRAWN` -- the sender took its own pending request back
      (#4987). Not a decision: ``reviewed_by`` stays NULL, and
      ``withdrawn_at`` / ``withdraw_reason`` say when and why. The
      original call was not executed. Terminal.

    The enum and the ``CHECK (status IN (...))`` constraint on the DB
    table move in lock-step (migration ``0023``, widened by ``0119``); the
    drift guard
    :func:`tests.migrations.test_migration_0119_approval_withdrawn.test_status_check_matches_enum`
    asserts equality at unit-test time.
    """

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    WITHDRAWN = "withdrawn"


#: Closed ``approval_request.status`` vocabulary derived from the enum --
#: kept in sync with migration ``0119``'s ``_STATUSES_WITH_WITHDRAWN``
#: literal. The drift guard asserts equality so the two never diverge.
_APPROVAL_REQUEST_STATUSES: tuple[str, ...] = tuple(s.value for s in ApprovalRequestStatus)

#: What an operator found when they checked the target of an approved run
#: whose outcome MEHO does not know (#5026). Kept equal to
#: ``OutcomeCheckVerdict`` in ``operations/approval_outcome_check.py``.
_APPROVAL_OUTCOME_CHECK_VERDICTS: tuple[str, ...] = ("happened", "did_not_happen")

#: Why a checked request was on the "outcome unknown" list (#5026). Kept
#: equal to ``OutcomeUnknownReason`` in ``operations/approval_outcome_check.py``.
_APPROVAL_OUTCOME_CHECK_REASONS: tuple[str, ...] = ("uncertain", "started_no_result")


class ApprovalRequest(Base):
    """One pending (or decided) approval request for a ``requires_approval`` op.

    Initiative #803 (G11.2 Agent permission model), Task #817 (T4). When
    the policy gate returns ``requires_approval=True`` for an agent
    principal, the dispatcher creates one of these rows instead of
    executing the op. The row parks the dispatch durably (process
    restarts cannot lose it), surfaces the pending request to human
    reviewers, and provides the resume hook: approve → re-dispatch with
    the original params; reject → abort cleanly.

    Two synchronous audit rows accompany every approval request:

    1. A **"request"** audit row written when the pending row is created
       (same transaction). ``method='APPROVAL'``, ``path='approval.request'``.
    2. A **"decision"** audit row written when the request transitions to
       ``approved`` / ``rejected`` / ``expired`` (same transaction). The
       decision row is **not** inserted until the row's status commits —
       mirroring the dispatcher's synchronous-audit invariant.

    Schema decisions
    ----------------

    * ``id`` -- UUID primary key. PG-side ``gen_random_uuid()``; ORM
      ``default=uuid.uuid4`` for SQLite.

    * ``tenant_id`` -- UUID NOT NULL, real FK to ``tenant.id``. Clean-
      slate table; hard FK enforced (no ondelete — tenant deletion must
      clear requests first). Same discipline as ``agent_run`` (0017).

    * ``run_id`` -- UUID nullable, soft-FK to ``agent_run.id``. Set when
      the request came from an in-flight agent run; NULL otherwise. Soft
      FK mirrors ``audit_log.agent_session_id`` (0014).

    * ``principal_sub`` / ``principal_act`` -- RFC 8693 ``sub`` / ``act``
      pair from the dispatching operator. ``sub`` NOT NULL (every request
      has a responsible principal); ``act`` nullable (NULL for direct human
      calls without delegation).

    * ``principal_name`` -- Text nullable. The requester's human display
      name, captured at park time from the JWT ``name`` claim
      (``Operator.name``) so approvals surfaces render a name alongside
      ``principal_sub`` without a second lookup (#3300). Same
      hoist-at-write pattern as ``audit_log.principal_name`` (#1212); NULL
      when the token carried no name (fail-open) and on pre-0097 rows.
      Display name only -- never email or other profile fields. Added by
      migration ``0097``. For a machine token without a ``name`` claim
      it is the registered agent name or the client id (#3885).

    * ``principal_kind`` -- Text nullable. The requester's
      ``principal_kind`` (``user`` / ``agent`` / ``service`` / ``runner``),
      saved at park time so the console and the CLI can mark a machine
      requester as not a person (#3885). NULL on rows parked before
      migration ``0149``.

    * ``op_id`` / ``connector_id`` -- the operation + connector the
      dispatcher was asked to call. Stored verbatim for resume.

    * ``target_id`` -- UUID nullable, soft-FK (no clause). The target the
      dispatch was scoped to; NULL for tenant-wide ops. Same discipline as
      ``audit_log.target_id`` (0004).

    * ``params_hash`` -- keyed hash (HMAC-SHA256, 64 hex characters) of the
      canonicalised params, every value included
      (from :func:`~meho_backplane.operations._validate.compute_params_hash`).
      The swap-defence value: a caller-supplied params dict on the REST
      ``/approve`` path is re-hashed against this to detect substitution
      between request and approval. A request parked before the keyed hash
      holds the plain SHA-256;
      :func:`~meho_backplane.operations._validate.params_hash_matches`
      accepts both.

    * ``preview_hash`` -- Text nullable. The preview-result-hash binding
      for the ``destructive`` tier (#3197, decision requirement 2). SHA-256
      hex over the canonicalised *resolved preview envelope* of the
      identical ``(connector_id, op_id, target, params)``
      (:func:`~meho_backplane.operations._request_preview.compute_preview_hash`),
      recorded at park time and re-verified when the request is approved.
      Distinct from ``params_hash``: that hashes the request *params*; this
      hashes the *preview result* the approver was shown ("exactly what
      dies"). NULL for every non-``destructive`` request (the binding is a
      destructive-tier requirement only) and for pre-0086 rows. Added by
      migration ``0086``.

    * ``params`` -- JSON nullable (JSONB on PG). The original dispatch
      params, stored verbatim (#1503) so a parked **direct** operator op
      approved via ``/decide`` or MCP by-id — surfaces that hold only the
      request id, not the params — can re-dispatch with the stored params
      rather than only recording the decision. Nullable so pre-0036 rows
      remain valid. Internal re-dispatch input; never serialised onto a
      read view or broadcast frame. Each secret-named value in it (a
      password or a licence key inside a deployment spec) is replaced by a
      marker as soon as the run claim is won or the request ends without a
      run (``approval_queue.claim_resume`` / ``end_run_input``); migration
      ``0132`` did the same for the rows that were already decided.

    * ``proposed_effect`` -- JSON (JSONB on PG). Human-readable summary of
      what the op would do if approved; populated at queue time; JSONB for
      GIN filtering. NOT NULL, DEFAULT ``{}``.

    * ``status`` -- Closed enum, DB ``CHECK``, default ``'pending'``.

    * ``reviewed_by`` -- Text nullable. ``sub`` of the approver / rejecter.

    * ``reviewed_by_name`` -- Text nullable. The reviewer's human display
      name, captured at decision time from the deciding operator's JWT
      ``name`` claim -- the peer of ``principal_name`` for ``reviewed_by``
      (#3300). NULL before a decision, when the reviewer's token carried
      no name (fail-open), and on pre-0097 rows. Added by migration
      ``0097``.

    * ``decided_at`` -- ``timestamptz`` nullable. Stamped on decision.

    * ``created_at`` -- ``timestamptz`` NOT NULL.

    * ``expires_at`` -- ``timestamptz`` nullable. Expiry deadline; NULL
      means no deadline.

    * ``work_ref`` -- Text nullable. The external change-ticket reference
      that authorised the dispatch (work_ref I2-T1 #1659) -- an opaque
      string such as ``"gh:evoila/meho#1"``, captured at creation from
      :data:`meho_backplane.operations._audit.work_ref_var` (the same
      ContextVar that carries the value onto ``audit_log.work_ref``, 0039
      / #1655). Re-bound from this row on re-dispatch so the approved
      op's audit rows inherit the ref. NULL when no work_ref was bound.
      No FK -- same soft-reference discipline as ``run_id`` / ``target_id``.
      Added by migration ``0040``.

    * ``agent_session_id`` -- UUID nullable, soft-FK into the G8.2 session
      graph (mirrors ``audit_log.agent_session_id``, 0014). The session
      the parking dispatch belonged to, captured at creation via
      :func:`~meho_backplane.operations._audit.resolve_agent_session_id`
      (the agent run id inside an agent loop; the ``Mcp-Session-Id`` for
      a direct MCP operator dispatch). Re-bound from this row on
      re-dispatch so the approved op's audit row anchors in the
      originating session's replay tree (#2086). NULL when the park
      happened outside any session. Added by migration ``0053``.

    * ``request_audit_id`` -- UUID nullable, soft-FK to ``audit_log.id``.
      The primary key of the ``approval.request`` audit row written in
      the same transaction as this row (the durable audit record of the
      parking call). The decision audit rows and the resumed dispatch's
      audit row set their ``parent_audit_id`` to this value, which links
      the park → decide → execute chain into one replay subtree (#2086).
      NULL only on pre-0053 rows. Added by migration ``0053``.

    * ``resumed_at`` -- ``timestamptz`` nullable. The exactly-one-resumer
      claim (#2293): the UTC time the winning resumer claimed the single
      post-approval execution, or NULL while unclaimed. Every dispatcher
      of an approved op (the in-process agent waiter, the shared
      :func:`resume_dispatch_after_approval` operator path, any future
      resumer) must win the atomic claim
      (:func:`~meho_backplane.operations.approval_queue.claim_resume` --
      ``UPDATE ... SET resumed_at = now WHERE resumed_at IS NULL``) before
      it re-dispatches ``_approved=True``; the winner (one row touched)
      executes, a loser (zero rows) no-ops. Set exactly once, never
      cleared (a one-way latch). NULL on pre-0055 rows means "never
      resumed" -- the same claimable starting state a freshly-parked
      request has. No FK, no index. Added by migration ``0055``.

    * ``resume_result`` -- JSON nullable (JSONB on PG). The reduced /
      handle-shaped :class:`~meho_backplane.connectors.schemas.OperationResult`
      envelope of the approved re-dispatch (#3209), captured on the
      exactly-one-resumer winning path
      (:func:`resume_dispatch_after_approval`). The paired consumer that
      parked a **non-idempotent** op (VCF ``bringup.start``) reads it back —
      principal-scoped to the request owner — via
      ``GET /api/v1/approvals/{id}/result`` to resume by poll instead of a
      second submit. It is the same reduced envelope the approver already
      sees inline: a set-shaped response rides a JSONFlux ``handle``
      (v0.1-spec §4), never a raw body, plus the ``extras.approval_guidance``
      stamp the store adds for the run summary (#5377). NULL until captured — a pending /
      rejected / expired row, an agent-run request resumed in-process (which
      does not route through the shared operator resume path), and every
      pre-0096 row keep NULL. Internal to the ``/result`` surface only; like
      ``params`` it is never projected onto the default read view or a
      broadcast frame. Added by migration ``0096``.

    * ``resume_parent`` -- JSON nullable (JSONB on PG). The parent composite
      to re-enter when this row is a parked composite **sub-op** (#3351):
      ``{"op_id": <composite op_id>, "params": <composite params>}``, captured
      at park time from
      :data:`~meho_backplane.operations.composite.composite_dispatch_var`,
      plus two optional keys (#4217): ``"state"``, the JSON the composite
      saved for the re-entry (read back with
      :func:`~meho_backplane.operations.composite.composite_resume_state`),
      and ``"after_main_effect": true`` when the parked step runs after the
      composite's main change exists. Such a re-entry continues at the
      parked step instead of running the composite from the start, and may
      wait for approval again.
      A composite's governed sub-op parks under its sub-op governance key +
      identity-only gate params, which is not a dispatchable descriptor call,
      so the shared resume path re-dispatches this parent composite
      ``_approved=True`` with the approved sub-op pre-cleared
      (:data:`~meho_backplane.operations.composite.composite_resume_var`) —
      reproducing the whole governed step through the normal dispatch path
      instead of the un-executable raw key. The resume runs under the
      approving reviewer, who auto-executes every governed sub-op (all
      ``dangerous`` + ``requires_approval=False``), so the composite completes
      in that single pass; a later step that needs its own approval waits
      again. The optional key ``"steps"`` lists the steps the composite's run
      already went through, with their results, so a re-entry does not send
      them again (:mod:`~meho_backplane.operations.composite_steps`). NULL for
      every non-composite (direct-op) park — those keep
      the unchanged generic re-dispatch of ``op_id`` — and on pre-0099 rows.
      Internal resume input only; like ``params`` it is never projected onto a
      read view or a broadcast frame. Added by migration ``0099``.

    * ``resume_parent_params_hash`` -- Text nullable. The keyed check value
      of the whole ``resume_parent`` (its ``op_id``, ``params``, ``state``,
      ``after_main_effect``, ``steps`` and ``request_sent``), made when the
      step's request is stored
      (:func:`~meho_backplane.operations.approval_parent_check.parent_check_value`).
      Made from the full parent also when its inputs are kept only in the
      encrypted one-time store. Before the step runs after approval, MEHO
      checks the parent it is about to re-enter against it, on both resume
      paths
      (:func:`~meho_backplane.operations.approval_queue.refuse_resume_if_parent_changed`).
      A step request with no such value, or with a value made by an earlier
      version over the params only, never runs. NULL for a request that is
      not a step. Added by migration ``0197``.

    * ``release_id`` -- Text nullable. The MEHO release the request was
      made under (#5030): the full ``GIT_SHA`` plus the ``CHART_VERSION``
      when set (:func:`~meho_backplane.version.running_release_id`). A
      person approves one exact release. At start-up a ``pending`` request
      from another release expires, and an approved request from another
      release is refused before it runs. NULL on rows saved before this
      column (they count as an older release) and on rows made by a build
      with no release identity (local development). Added by migration
      ``0120``.

    * ``target_hash`` -- Text nullable. A SHA-256 over the target's
      connection settings (host, port, credentials path, TLS settings,
      extras and the other fields that decide where and how MEHO
      connects) when the request was made
      (:func:`~meho_backplane.operations.approval_queue.compute_target_hash`).
      An approved run checks it against the target as it is now and
      refuses to run when it differs. NULL for a request with no target
      and on rows saved before this column. Added by migration ``0130``.

    * ``rights_change`` -- Boolean nullable. The rights-change mark: ``True``
      when the request changes who has rights (groups, roles, categories,
      labels, the policy file). Then only an admin approves it, with a click
      in the web console; the admin may be the requester
      (:func:`~meho_backplane.operations.grant_approval.check_rights_change_approval`).
      NULL on every other request. Added by migration ``0153``.

    * ``approver_roles``, ``approver_rule``, ``approver_category`` and
      ``approver_install_category`` -- nullable. An older release stored
      here the login group kinds that the ``routing`` section of a policy
      file let approve the request, the routing entries that set them, and
      the categories it matched on. MEHO stamps none of them on a new
      request and reads none at the click: the one approve rule decides
      who may approve. The columns stay, because a database step only
      adds (migrations ``0167`` and ``0173``).

    * ``reveal_secret`` -- Boolean NOT NULL DEFAULT ``false``. The requester
      asked for the hidden values of the answer (``reveal_secret: true``;
      an agent is refused before the call waits). It is not a parameter of
      the operation: it is not in ``params``, not in the encrypted payload
      of a credential write, and not part of ``params_hash``. Every
      approved run reads it here, also the re-run of a failed credential
      write, whose encrypted input the first run deleted. ``false`` on rows
      saved before this column. Added by migration ``0131``.

    * ``allowed_connectors`` -- JSON nullable. The connector ids a hosted
      agent with a connector list could use when its call started to wait
      (:mod:`~meho_backplane.operations._target_connector_limit`). The run
      after the approval binds the list again, so the call and every step
      of a multi-step operation stay on targets of those connectors. NULL
      for a caller without a connector list and on rows saved before this
      column. Added by migration ``0175``.

    Indexes
    -------

    * ``approval_request_tenant_created_at_idx`` -- ``(tenant_id, created_at)``.
    * ``approval_request_status_idx`` -- ``status``.
    * ``approval_request_run_id_idx`` -- ``run_id``.
    * ``approval_request_work_ref_idx`` -- ``work_ref``.
    """

    __tablename__ = "approval_request"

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
    # Soft-FK to agent_run.id -- NULL for non-agent-run requests.
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    # RFC 8693 delegation pair -- mirrors agent_run.identity_sub / _act.
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    principal_act: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Requester display name, captured at park time from the JWT ``name``
    # claim (``Operator.name``) so every approvals surface can render a
    # human name alongside ``principal_sub`` without a second identity
    # lookup (#3300). The same hoist-at-write pattern ``audit_log`` uses for
    # ``principal_name`` (#1212): there is no ``sub`` -> name join table, so
    # the name is cached on the row at the moment the requester's credential
    # parked the op. NULL when the token carried no name (fail-open: the
    # surface degrades to the raw sub it shows today) and for pre-0097 rows.
    # Display name only -- no email / groups / other profile fields. Added
    # by migration ``0097``.
    principal_name: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # The requester's principal kind (#3885), so the approval surfaces can
    # mark an agent requester as not a person. NULL before migration 0149.
    principal_kind: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Dispatch coordinates for resume.
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    connector_id: Mapped[str] = mapped_column(Text, nullable=False)
    target_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, default=None)
    params_hash: Mapped[str] = mapped_column(Text, nullable=False)
    # Original dispatch params, stored verbatim so any approval surface
    # (REST /decide, MCP by-id approve) can re-dispatch a parked *direct*
    # operator op without the approver re-supplying them (#1503). REST
    # /approve still supplies them in-band and verifies them against
    # params_hash; the in-process agent-run resume uses its own in-memory
    # params and ignores this column. Nullable so pre-0036 rows (which
    # have no stored params) stay valid; a row written on or after 0036
    # always carries the params. Internal re-dispatch input only -- never
    # surfaced on a read view or broadcast frame (the swap-defence hash
    # and the redacted proposed_effect remain the reviewer-facing fields).
    params: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    execution_handle: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, unique=True)
    # Preview-result-hash binding for the ``destructive`` tier (#3197).
    # SHA-256 hex over the canonicalised resolved preview envelope of the
    # identical (connector_id, op_id, target, params); stamped at park time
    # and re-verified at approve time. Distinct from ``params_hash`` (which
    # hashes params, not the preview result). NULL for every non-destructive
    # request and for pre-0086 rows.
    preview_hash: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Proposed effect -- human-readable summary for the reviewer.
    proposed_effect: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    status: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=ApprovalRequestStatus.PENDING.value,
    )
    reviewed_by: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Reviewer display name, captured at decision time from the deciding
    # operator's JWT ``name`` claim (``Operator.name``), the peer of
    # ``principal_name`` for the ``reviewed_by`` sub (#3300). NULL until a
    # decision lands, when the reviewer's token carried no name (fail-open
    # to the raw ``reviewed_by`` sub), and on pre-0097 rows. Display name
    # only. Added by migration ``0097``.
    reviewed_by_name: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    decided_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # When and why the sender withdrew its own pending request (#4987).
    # Set only on a ``withdrawn`` row; NULL on every other row and on
    # pre-0119 rows. A withdrawal is not a decision, so ``decided_at`` and
    # ``reviewed_by`` stay NULL. Added by migration ``0119``.
    withdrawn_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    withdraw_reason: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # External change-ticket reference (work_ref I2-T1 #1659). Set at
    # creation from the request-time work_ref_var binding (same ContextVar
    # mechanism as run_id / audit_log.work_ref); re-bound from this row on
    # re-dispatch so the approved op's audit rows inherit the ref. NULL
    # when no work_ref is bound. No FK -- opaque cross-system string.
    # Added by migration 0040.
    work_ref: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    # Session-replay lineage (#2086). The session the parking dispatch
    # belonged to (agent run id, or the MCP session id for a direct
    # operator dispatch), captured at creation via
    # resolve_agent_session_id(); re-bound onto agent_session_id_var on
    # re-dispatch. Soft-FK into the G8.2 session graph -- same
    # discipline as audit_log.agent_session_id (0014). Added by
    # migration 0053.
    agent_session_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    # True when agent_session_id is the login session id the ``meho`` CLI
    # sent (client_session_id_var), not an agent run or MCP session. The
    # re-dispatch then binds it onto client_session_id_var, so it labels
    # the audit rows only. NULL on older rows reads as False. Added by
    # migration 0180.
    session_from_client: Mapped[bool | None] = mapped_column(
        sa.Boolean(), nullable=True, default=None
    )
    # True when a step of a multi-step operation made the request: a call
    # that the operation sent through ``dispatch_child``. False for any other
    # new request. NULL on a row made before migration 0183, when it was not
    # known. With ``APPROVAL_SAME_CALL_REUSE`` on, a direct call gets only a
    # request where this is False.
    composite_step: Mapped[bool | None] = mapped_column(sa.Boolean(), nullable=True, default=None)
    # The ``approval.request`` audit row written alongside this row (the
    # durable audit record of the parking call). Decision audit rows and
    # the resumed dispatch's audit row parent-link to it, stitching the
    # park -> decide -> execute chain into one replay subtree (#2086).
    # Soft-FK to audit_log.id. Added by migration 0053.
    request_audit_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    # Exactly-one-resumer claim (#2293). UTC time the winning resumer
    # claimed the single post-approval execution, or NULL while unclaimed.
    # Every dispatcher of an approved op (the in-process agent waiter, the
    # shared resume_dispatch_after_approval operator path, any future
    # resumer) must win the atomic claim
    # (claim_resume: UPDATE ... SET resumed_at = now WHERE resumed_at IS
    # NULL) before it re-dispatches _approved=True: one row touched wins
    # and executes; zero rows touched loses and no-ops. Set exactly once,
    # never cleared -- a one-way latch, so a failed dispatch is not
    # silently retried into a possible double write. NULL on pre-0055 rows
    # means "never resumed", the same claimable starting state a
    # freshly-parked request has. No FK, no index (read/written only by the
    # primary-key-scoped conditional UPDATE). Added by migration 0055.
    resumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # Result of the approved re-dispatch (#3209). The reduced / handle-shaped
    # OperationResult envelope (OperationResult.model_dump(mode="json")) the
    # backplane produced when it re-executed the approved op, captured on the
    # exactly-one-resumer winning path (resume_dispatch_after_approval). It is
    # the same reduced envelope the approver sees inline -- a set-shaped
    # response rides a JSONFlux handle (v0.1-spec §4), never a raw body -- so
    # this is not a new raw-payload surface. NULL until the winning resumer
    # captures it: pending / rejected / expired rows, an agent-run request
    # resumed in-process (which does not route through the shared operator
    # resume path), and every pre-0096 row keep NULL. Read only by the
    # principal-scoped GET /api/v1/approvals/{id}/result surface -- like
    # ``params`` it is never projected onto the default read view or a
    # broadcast frame. Added by migration 0096.
    resume_result: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    # Client-chosen retry key (#3486). Sent as ``idempotency_key`` on
    # ``call_operation``. While this row is ``pending`` or ``approved``, the
    # same principal sending the same key gets this row back instead of a
    # new one. The partial unique index below enforces it, so two racing
    # requests cannot both insert. NULL when no key was sent and on pre-0105
    # rows. Added by migration ``0105``.
    idempotency_key: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Parent composite to re-enter on resume when this row parks a composite
    # sub-op (#3351). ``{"op_id": ..., "params": ...}`` captured at park time;
    # NULL for direct-op parks (generic re-dispatch of ``op_id``) and pre-0099
    # rows. See the class docstring.
    resume_parent: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    # Keyed check value of the whole ``resume_parent``, made at park time.
    # See the class docstring. Added by migration ``0197``.
    resume_parent_params_hash: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # The MEHO release the request was made under (#5030). See the class
    # docstring. Added by migration ``0120``.
    release_id: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # How many times the requester ran this approved request again after
    # its run failed (#5417). ``0`` until the first re-run. The re-run claim
    # adds one in the same conditional UPDATE that clears ``resume_result``,
    # so two re-runs sent at the same time cannot both run, and the audit
    # row names the attempt (``rerun_count + 1``; the first run is attempt
    # 1). ``resumed_at`` stays a one-way latch for the first run. Added by
    # migration ``0129``.
    rerun_count: Mapped[int] = mapped_column(
        sa.Integer(), nullable=False, default=0, server_default=sa.text("0")
    )
    # When the latest re-run started (#5026). NULL until the first re-run.
    # Until then, the latest run is the first run, which started at
    # ``resumed_at``. The re-run claim sets it
    # in the same UPDATE that adds one to ``rerun_count``. The "outcome
    # unknown" list counts its minutes from the start of the latest run.
    # Added by migration ``0142``.
    rerun_started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    # The target's connection settings when the request was made. See the
    # class docstring. Added by migration ``0130``.
    target_hash: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # The requester asked for the hidden values of the answer. See the class
    # docstring. Added by migration ``0131``.
    reveal_secret: Mapped[bool] = mapped_column(
        sa.Boolean(), nullable=False, default=False, server_default=sa.false()
    )
    # The request changes who has rights: only an admin approves it, in the console.
    # See the class docstring. Added by migration ``0153``.
    rights_change: Mapped[bool | None] = mapped_column(sa.Boolean(), nullable=True, default=None)
    # The policy rule that matched the call when it was made, and the
    # version of the policy file (#6044): ``{"source", "rule_id", "text",
    # "decided"}``. ``decided`` is ``false`` on an older request, stored
    # while the old policy evaluator ran in shadow mode: it names the rule,
    # but the checks of that time decided. NULL on rows from
    # before migration ``0168``.
    policy_rule: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON, nullable=True, default=None
    )
    policy_version: Mapped[int | None] = mapped_column(sa.Integer(), nullable=True, default=None)
    # The login group kinds that may approve the request, and the routing
    # entry that set them. See the class docstring. Added by migration ``0167``.
    approver_roles: Mapped[list[str] | None] = mapped_column(JSON, nullable=True, default=None)
    approver_rule: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # The people behind a request of an agent, service or runner login:
    # ``[{"sub", "name", "why"}]``, set at park time by
    # :mod:`meho_backplane.operations.people_behind`. NULL for a person's
    # request. An empty list: MEHO knows nobody behind the login. Added by
    # migration ``0178``.
    people_behind: Mapped[list[dict[str, object]] | None] = mapped_column(
        JSON, nullable=True, default=None
    )
    # The categories the tenant's and the install's routing used. Added by
    # migration ``0173``.
    approver_category: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    approver_install_category: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # The connector list of the hosted agent that asked. See the class
    # docstring. Added by migration ``0175``.
    allowed_connectors: Mapped[list[str] | None] = mapped_column(JSON, nullable=True, default=None)
    # An operator checked the target of an approved run whose outcome MEHO
    # does not know, and wrote down what they found (#5026): the verdict
    # (``happened`` / ``did_not_happen``), a note, who and when. NULL until
    # someone marks the request as checked. ``outcome_check_reason`` is why
    # the request was on the list at that time (``uncertain`` /
    # ``started_no_result``). A check covers only that reason and the run that
    # was the latest at that time, so a later re-run or a later ``uncertain``
    # result puts the request back on the list. The stored result is never
    # changed, and nothing runs. Added by migration ``0142``.
    outcome_checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    outcome_checked_by: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    outcome_checked_by_name: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    outcome_check_verdict: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    outcome_check_note: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    outcome_check_reason: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)

    __table_args__ = (
        Index(
            "approval_request_tenant_created_at_idx",
            "tenant_id",
            "created_at",
            postgresql_using="btree",
        ),
        Index(
            "approval_request_status_idx",
            "status",
            postgresql_using="btree",
        ),
        Index(
            "approval_request_run_id_idx",
            "run_id",
            postgresql_using="btree",
        ),
        Index(
            "approval_request_work_ref_idx",
            "work_ref",
            postgresql_using="btree",
        ),
        # Matches migration 0105 (#3486): at most one live (pending or
        # approved) row per (tenant, principal, idempotency_key).
        Index(
            "approval_request_idempotency_key_idx",
            "tenant_id",
            "principal_sub",
            "idempotency_key",
            unique=True,
            postgresql_using="btree",
            postgresql_where=sa.text(
                "idempotency_key IS NOT NULL AND status IN ('pending', 'approved')"
            ),
            sqlite_where=sa.text(
                "idempotency_key IS NOT NULL AND status IN ('pending', 'approved')"
            ),
        ),
        sa.CheckConstraint(
            _ck_in("status", _APPROVAL_REQUEST_STATUSES),
            name="ck_approval_request_status",
        ),
        sa.CheckConstraint(
            _ck_in("outcome_check_verdict", _APPROVAL_OUTCOME_CHECK_VERDICTS),
            name="ck_approval_request_outcome_check_verdict",
        ),
        sa.CheckConstraint(
            _ck_in("outcome_check_reason", _APPROVAL_OUTCOME_CHECK_REASONS),
            name="ck_approval_request_outcome_check_reason",
        ),
        # Matches migration 0184: a request that ended without a run is
        # never started, under any release.
        sa.CheckConstraint(
            "status NOT IN ('rejected', 'expired', 'withdrawn') OR resumed_at IS NULL",
            name="ck_approval_request_ended_not_started",
        ),
    )


class ApprovalRequestKey(Base):
    """One more retry key that gets an approval request back.

    With ``APPROVAL_SAME_CALL_REUSE`` on, a call with retry key B can get
    the waiting request of the same call that was made with key A. That
    request row holds only key A in ``idempotency_key``. This row keeps key
    B, so a later retry with key B gets the same request, also after it was
    approved. A call that gets its own request while a request of another
    kind of login, other people behind the login or another choice to reveal
    secret values holds its key keeps that key here too. Read by the key
    lookup in
    :mod:`meho_backplane.operations.approval_queue`. Added by migration
    ``0183``.

    Columns
    -------

    * ``approval_request_id`` -- the request the key gets back (no foreign
      key, like the other approval side tables; MEHO never deletes an
      approval request, and the lookup joins on it).
    * ``idempotency_key`` -- the retry key.
    * ``created_at`` -- when the key was linked.

    The tenant and the login come from the request row, so a key never
    matches the request of another tenant or another login.
    """

    __tablename__ = "approval_request_key"

    approval_request_id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True)
    idempotency_key: Mapped[str] = mapped_column(Text, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (Index("approval_request_key_key_idx", "idempotency_key"),)


#: Where a passkey touch for an approval was started (#6214): the web
#: console, a link the command line prints, or a link a REST answer carries.
APPROVAL_PRESENCE_CHANNELS: tuple[str, ...] = ("web", "cli_link", "rest_link")


class ApprovalPresenceChallenge(Base):
    """One started passkey touch for an approval (#6214).

    When a person clicks Approve on a request that needs a passkey touch,
    MEHO makes this row. It names exactly what the approval will run, and
    it can be used once, until ``expires_at``. Made and checked by
    :mod:`meho_backplane.operations.approval_presence`. Nothing writes it
    while the ``APPROVAL_PRESENCE_TOUCH`` switch is off.

    Columns
    -------

    * ``tenant_id`` -- the tenant of the requests (no foreign key).
    * ``approver_sub`` -- the person who started the touch. Only they can
      use the row.
    * ``request_ids`` -- the ids of the approval requests the touch
      approves, in the order the person saw them (a JSON list of strings).
    * ``binding_hash`` -- SHA-256 over the tenant, each request's stored
      hashes and release, the ``card_hash`` and ``server_random``. MEHO
      sends it to Keycloak as the ``nonce``.
    * ``server_random`` -- 32 random bytes (hex) that MEHO made for this
      row. Part of the binding hash, so the hash cannot be guessed and can
      be built again to see if a request changed.
    * ``card_hash`` -- SHA-256 over the approval card text the person saw.
    * ``match_code`` -- 6 characters from the binding hash. The person sees
      the same code in MEHO and next to the touch.
    * ``created_at`` / ``expires_at`` -- when the row was made, and when it
      ends (``created_at`` + ``APPROVAL_PRESENCE_TOUCH_VALID_SECONDS``).
    * ``used_at`` -- when an approval used the row. NULL until then. Set
      once.
    * ``channel`` -- ``web``, ``cli_link`` or ``rest_link``.
    * ``session_kind`` -- what kind of session started the touch.

    A daily clean-up deletes rows that were never used and are older than
    14 days. Added by migration ``0157``.
    """

    __tablename__ = "approval_presence_challenge"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    approver_sub: Mapped[str] = mapped_column(Text, nullable=False)
    request_ids: Mapped[list[str]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"), nullable=False
    )
    binding_hash: Mapped[str] = mapped_column(Text, nullable=False)
    server_random: Mapped[str] = mapped_column(Text, nullable=False)
    card_hash: Mapped[str] = mapped_column(Text, nullable=False)
    match_code: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    channel: Mapped[str] = mapped_column(Text, nullable=False)
    session_kind: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        Index("approval_presence_challenge_created_at_idx", "created_at"),
        sa.CheckConstraint(
            _ck_in("channel", APPROVAL_PRESENCE_CHANNELS),
            name="ck_approval_presence_challenge_channel",
        ),
    )


#: Why a passkey touch could not start
#: (``approval_presence_failed_start.reason``).
APPROVAL_PRESENCE_NOT_STARTED_REASONS: tuple[str, ...] = (
    "not_started_keycloak_unavailable",
    "not_started_not_configured",
    "not_started_counter_unavailable",
    "not_started_rate_limited",
)


class ApprovalPresenceFailedStart(Base):
    """A passkey touch of a console approve that could not start (#7979).

    When the console cannot send a person to Keycloak for the touch, or
    does not start the touch because of the limit on started touches,
    MEHO makes this row. An approve without a passkey, in the same console
    session, then says on its audit row that a touch was tried and why it
    did not start. The row is in the database, so a restart of MEHO does
    not lose it. Written and read by
    :mod:`meho_backplane.ui.routes.approvals.touch_attempts`. Nothing
    writes it while the ``APPROVAL_PRESENCE_TOUCH`` switch is off.

    Columns
    -------

    * ``tenant_id`` -- the tenant of the request (no foreign key).
    * ``request_id`` -- the approval request (no foreign key).
    * ``session_mark`` -- a keyed hash (HMAC-SHA256, hex) of the id of the
      console session. The id itself is the value of the session cookie,
      so it is never stored here.
    * ``challenge_id`` -- the touch challenge that could not start. NULL
      when there was none.
    * ``reason`` -- one of :data:`APPROVAL_PRESENCE_NOT_STARTED_REASONS`.
      The CHECK keeps any other text out of the column.
    * ``created_at`` -- when the start failed.

    An approve in the console deletes the rows of its request. While the
    switch is not off, the daily clean-up of the touch rows deletes the
    rows of every request that no longer waits. Added by migration
    ``0207``; migration ``0210`` added the two reasons of the limit on
    started touches to the CHECK.
    """

    __tablename__ = "approval_presence_failed_start"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    request_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    session_mark: Mapped[str] = mapped_column(Text, nullable=False)
    challenge_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, default=None)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index("approval_presence_failed_start_request_idx", "request_id", "session_mark"),
        sa.CheckConstraint(
            _ck_in("reason", APPROVAL_PRESENCE_NOT_STARTED_REASONS),
            name="ck_approval_presence_failed_start_reason",
        ),
    )
