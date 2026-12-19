# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Single-use capability commands for the remote execution gateway (#2500).

Initiative #2415 (Remote execution gateway), Task #2500 — the authorization
keystone of the push-only satellite runner. This module mints, consumes,
and audits the durable ``gateway_command`` capability rows (#2498's queue
table, extended with the binding columns in migration ``0061``).

The three service functions:

* :func:`mint_gateway_command` — the **central mint gate**. It re-runs the
  dispatcher's pre-execution ladder (``lookup_descriptor`` →
  ``validate_params`` → **safe-only wall** → ``policy_gate``) and only on an
  explicit ``AUTO_EXECUTE`` verdict for a ``safety_level == 'safe'`` op does
  it write a command row (+ its synchronous mint audit row). Any other
  outcome is a structured refusal that writes **no** command row and does
  **not** park into the approval queue — change-ops-over-gateway is v2
  (#2415 out of scope). This is the v1 read-only guarantee: a non-``safe``
  op can never reach a runner because it is never minted.

* :func:`consume_command` — the one-way **consumption latch** (moulded on
  :func:`meho_backplane.operations.approval_queue.claim_resume`). A single
  conditional ``UPDATE ... SET consumed_at = now WHERE consumed_at IS NULL
  AND status = 'delivered'`` wins the right to accept a result exactly once;
  a replayed / already-consumed capability is centrally refused
  (``command_already_consumed`` + a ``gateway_command_replay_refused`` log).

* :func:`accept_command_result` — the result-ingest orchestration a
  runner-facing handler calls: win the consumption latch, record the
  terminal outcome (#2498's :func:`~meho_backplane.gateway.queue.record_result`),
  then write the result audit row stamped ``parent_audit_id = mint_audit_id``
  so a remote execution forms one audit subtree.

Token shape (binding decision, #2500): the capability *is* the command
row's opaque UUID primary key — not a JWT. At-most-once execution
inherently requires central state (the ``consumed_at`` latch), so a signed
stateless token would add a second trust artifact while enabling nothing:
verification is a DB lookup, revocation is a row update, replay refusal is
the conditional-UPDATE latch. Possession is not authorization — a command
is only ever delivered over the runner's authenticated, ``runner_id``-scoped
channel (#2498/#2502).

Transaction discipline: :func:`mint_gateway_command` and
:func:`accept_command_result` take an open session and flush; the **caller**
owns the commit so the mint (or consume + record + audit) lands atomically
(mould: :mod:`meho_backplane.operations.approval_queue`).
"""

from __future__ import annotations

import functools
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any

import structlog
from pydantic import ValidationError
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.current_tenant import tenant_role_source_payload
from meho_backplane.auth.operator import Operator
from meho_backplane.auth.principal_block import (
    PRINCIPAL_BLOCKED_MESSAGE,
    PrincipalBlockUnavailableError,
    is_principal_blocked,
)
from meho_backplane.auth.principal_block_agents import agent_name_of_token
from meho_backplane.auth.runner_write_allowlist import load_runner_allowlist
from meho_backplane.db.models import (
    ApprovalRequest,
    AuditEventClass,
    AuditLog,
    EndpointDescriptor,
    GatewayCommand,
    GatewayCommandStatus,
    PermissionVerdict,
    RunnerPrincipal,
)
from meho_backplane.gateway.queue import (
    GatewayCommandNotDeliveredError,
    GatewayCommandNotFoundError,
    enqueue_command,
    record_result,
)
from meho_backplane.operations._audit import resolve_audit_session_id
from meho_backplane.operations._lookup import lookup_descriptor, parse_connector_id
from meho_backplane.operations._validate import (
    InvalidOpSchemaError,
    compute_audit_params_hash,
    policy_gate,
    validate_params,
)
from meho_backplane.operations.approval_queue import (
    approval_release_changed,
    claim_is_free,
    consume_remote_write_approval,
    end_run_input,
    find_remote_write_approval,
)
from meho_backplane.operations.switch_params import schema_for_checks
from meho_backplane.runner.satellite_tier import (
    SatelliteMintTier,
    classify_satellite_tier,
    evaluate_remote_write_gate,
)
from meho_backplane.runner.wire import ResolvedTargetDescriptor
from meho_backplane.runner.work_item_signing import (
    TARGETLESS_SCOPE,
    SignedWorkItem,
    SigningKeyUnavailableError,
    load_signing_key,
    params_digest,
    sign_remote_write_item,
    target_connection_digest,
)

__all__ = [
    "GatewayCommandAlreadyConsumedError",
    "MintRefusalCode",
    "MintResult",
    "accept_command_result",
    "consume_command",
    "mint_gateway_command",
]

# code-quality-allow: file-size — the gateway command lifecycle (mint ladder +
# consume latch + result-accept + audit lineage) is one cohesive
# transaction-discipline contract; the #3192 revocation gate nudged it past the
# 600-line limit. Splitting the module is its own refactor task (tracked with
# the mint-ladder function-size debt below), not part of this security change.

# NOTE: the structlog logger is resolved per-call at each log site below
# rather than held as a module-level proxy. Production sets
# ``cache_logger_on_first_use=True`` in
# ``meho_backplane.logging.configure_logging``; a cached BoundLogger pins a
# reference to the processor chain it was built with, and later
# ``structlog.configure(...)`` calls *replace* (not mutate) that reference --
# so test fixtures using ``structlog.testing.capture_logs`` cannot observe
# events written through the orphaned cached proxy (the ``-n 3 --dist
# loadscope`` flake originally seen in #738). Same precedent + rationale as
# :mod:`meho_backplane.auth.jwt` and :mod:`meho_backplane.mcp.tools.memory`.

#: ``audit_log`` bookkeeping for the gateway command lifecycle. ``GATEWAY``
#: sits alongside ``DISPATCH`` / ``APPROVAL`` as the synthetic method for a
#: capability event; the synthetic ``202`` (accepted / pending) mirrors the
#: approval queue's ``_APPROVAL_STATUS_CODE`` convention for a durable park.
_AUDIT_METHOD = "GATEWAY"
_MINT_AUDIT_PATH = "gateway.command.mint"
_MINT_AUDIT_STATUS = 202
_MINT_REFUSED_AUDIT_STATUS = 403
_RESULT_AUDIT_PATH = "gateway.command.result"
_RESULT_AUDIT_STATUS = 200


class GatewayCommandAlreadyConsumedError(Exception):
    """A result was reported for a command whose ``consumed_at`` latch is set.

    Raised by :func:`consume_command` when the one-way consumption latch is
    already claimed — a replayed result. The route layer maps this to 409
    (conflict), the same status as a duplicate report on a terminal row.
    """

    def __init__(self, command_id: uuid.UUID) -> None:
        self.command_id = command_id
        super().__init__(
            f"gateway_command {command_id} is already consumed; its result was "
            "accepted once and a replay is refused"
        )


class MintRefusalCode(StrEnum):
    """Closed vocabulary of central mint refusals.

    Every value is a fail-closed outcome: the command is **not** minted, so
    it never reaches a runner. ``OP_NOT_SAFE`` walls off the
    :attr:`~meho_backplane.runner.satellite_tier.SatelliteMintTier.EXCLUDED`
    tier (``dangerous`` / ``destructive`` — never minted to a satellite);
    ``REMOTE_WRITE_GATE_UNSATISFIED`` is the fail-closed refusal of the
    additive ``remote-write`` tier when no committed, single-use approval
    binds the mint (mechanism 1, #3189); ``REMOTE_WRITE_NOT_ALLOWLISTED`` is the
    mechanism-2 refusal (#3190) — the op-class + target is not on the runner's
    per-runner capability allowlist, ANDed with the approval binding so the tier
    is satisfiable only when both pass; ``REMOTE_WRITE_SIGNING_UNAVAILABLE``
    refuses a remote-write mint that cannot be signed because the central
    signing key is not provisioned (#3189), and ``SIGNING_UNAVAILABLE`` refuses a
    ``safe`` mint for the same reason (every command is signed); ``RUNNER_REVOKED`` is the
    write-tier revocation refusal (#3192, the Stage-3 gate) — a revoked runner
    gets no new ``remote-write`` mint, checked before the composed gate so a
    revoked runner reads the specific refusal; ``ASKER_BLOCKED`` refuses a
    mint while the login that asked is blocked, and ``ASKER_BLOCK_UNREADABLE``
    refuses it when the block list cannot be read; ``POLICY_DENIED`` /
    ``NEEDS_APPROVAL`` are the policy-gate verdicts that are not
    ``AUTO_EXECUTE``.
    """

    DESCRIPTOR_UNKNOWN = "descriptor_unknown"
    INVALID_PARAMS = "invalid_params"
    INVALID_OP_SCHEMA = "invalid_op_schema"
    OP_NOT_SAFE = "op_not_safe"
    REMOTE_WRITE_GATE_UNSATISFIED = "remote_write_gate_unsatisfied"
    REMOTE_WRITE_NOT_ALLOWLISTED = "remote_write_not_allowlisted"
    REMOTE_WRITE_SIGNING_UNAVAILABLE = "remote_write_signing_unavailable"
    SIGNING_UNAVAILABLE = "signing_unavailable"
    RUNNER_REVOKED = "runner_revoked"
    ASKER_BLOCKED = "asker_blocked"
    ASKER_BLOCK_UNREADABLE = "asker_block_unreadable"
    POLICY_DENIED = "policy_denied"
    NEEDS_APPROVAL = "needs_approval"


@dataclass(frozen=True)
class _CommandSigning:
    """What the mint signs a gateway command with, besides the row fields.

    ``handler_ref`` is the descriptor's handler (``""`` when it has none: the
    runner refuses such an item anyway) and ``target_connection`` is the
    :func:`~meho_backplane.runner.work_item_signing.target_connection_digest`
    of the target descriptor the runner will receive.
    """

    key: Any
    handler_ref: str
    target_connection: str


@dataclass(frozen=True)
class MintResult:
    """The outcome of :func:`mint_gateway_command`.

    On a successful mint, :attr:`command` and :attr:`mint_audit_id` are set
    and :attr:`refusal_code` is ``None``. On a refusal, :attr:`command` is
    ``None`` and :attr:`refusal_code` / :attr:`refusal_reason` explain why
    — no command row is written and no approval is used up. A refused
    remote-write mint also writes one audit row. The mint commits that row
    itself, in its own session, so it stays stored when the caller rolls
    back. :attr:`refusal_audit_id` names that stored row. It is ``None``
    when the row could not be written; the mint refuses all the same.
    The row of a successful mint stays in the caller's transaction.
    """

    command: GatewayCommand | None = None
    mint_audit_id: uuid.UUID | None = None
    refusal_code: MintRefusalCode | None = None
    refusal_reason: str | None = None
    refusal_audit_id: uuid.UUID | None = None

    @property
    def minted(self) -> bool:
        """Whether a command row was minted (``True``) or refused (``False``)."""
        return self.command is not None


def _refused(code: MintRefusalCode, reason: str) -> MintResult:
    """Build a fail-closed refusal result (no rows written)."""
    return MintResult(refusal_code=code, refusal_reason=reason)


async def _refuse_remote_write(
    code: MintRefusalCode,
    reason: str,
    *,
    op_id: str,
    operator: Operator,
    runner_id: str,
    approval_request_id: uuid.UUID | None,
) -> MintResult:
    """Log, audit and build a fail-closed ``remote-write`` mint refusal."""
    structlog.get_logger(__name__).warning(
        "gateway_command_mint_refused_remote_write",
        reason=code.value,
        op_id=op_id,
        operator_sub=operator.sub,
        runner_id=runner_id,
    )
    return await _audit_remote_write_refusal(
        code,
        reason,
        op_id=op_id,
        operator=operator,
        runner_id=runner_id,
        approval_request_id=approval_request_id,
    )


async def _audit_remote_write_refusal(
    code: MintRefusalCode,
    reason: str,
    *,
    op_id: str,
    operator: Operator,
    runner_id: str,
    approval_request_id: uuid.UUID | None,
) -> MintResult:
    """Write the one audit row of a refused ``remote-write`` mint and build the refusal.

    The row is a ``policy_decision`` row in the caller's tenant. The mint
    writes it in its own session and commits it, so the row stays stored
    when the caller rolls back. It carries the session id of the call. It
    names the caller, the approval request id the caller sent, the runner,
    the operation and the refusal code. It holds no params. No command row
    is written.

    When the write or its commit fails, the failure is logged and the mint
    still refuses with *code*; the result then has no
    :attr:`MintResult.refusal_audit_id`.
    """
    from meho_backplane.db.engine import get_sessionmaker

    payload: dict[str, Any] = {
        "op_id": op_id,
        "runner_id": runner_id,
        "caller_sub": operator.sub,
        "result_status": code.value,
    }
    if approval_request_id is not None:
        payload["approval_request_id"] = str(approval_request_id)
    audit_id = uuid.uuid4()
    try:
        async with get_sessionmaker()() as audit_session:
            await _write_gateway_audit_row(
                audit_session,
                audit_id=audit_id,
                operator=operator,
                path=_MINT_AUDIT_PATH,
                status_code=_MINT_REFUSED_AUDIT_STATUS,
                duration_ms=0.0,
                payload=payload,
                event_class=AuditEventClass.POLICY_DECISION,
                agent_session_id=resolve_audit_session_id(),
            )
            await audit_session.commit()
    except Exception:
        structlog.get_logger(__name__).exception(
            "gateway_command_mint_refusal_audit_failed",
            reason=code.value,
            op_id=op_id,
            operator_sub=operator.sub,
            runner_id=runner_id,
        )
        return MintResult(refusal_code=code, refusal_reason=reason)
    return MintResult(refusal_code=code, refusal_reason=reason, refusal_audit_id=audit_id)


async def _runner_is_revoked(
    session: AsyncSession, *, tenant_id: uuid.UUID, runner_name: str
) -> bool:
    """Whether the named runner principal is revoked in this tenant (#3192).

    One indexed read on the unique ``(tenant_id, name)`` runner index — the
    same row :func:`meho_backplane.auth.runner_guard.assert_runner_scope`
    resolves, read here for its ``revoked`` column only (the read path
    deliberately does **not** consult it; the write tier does). A name that
    resolves to **no** row returns ``False``: an unknown runner is not this
    check's concern (its remote-write mint still fails closed at the composed
    ``evaluate_remote_write_gate`` seam / the enrollment allowlist, #3189),
    so the revocation check stays scoped to the "row exists and is revoked"
    case it owns and adds no new existence oracle.
    """
    revoked = await session.scalar(
        select(RunnerPrincipal.revoked).where(
            RunnerPrincipal.tenant_id == tenant_id,
            RunnerPrincipal.name == runner_name,
        )
    )
    return bool(revoked)


def _refuse_unvalidatable_params(
    *,
    descriptor: EndpointDescriptor,
    params: dict[str, Any],
    op_id: str,
    operator_sub: str,
) -> tuple[MintRefusalCode, str] | None:
    """Mint ladder Step 3: refuse when params fail — or cannot be — validated.

    ``None`` means the params validated cleanly and the ladder proceeds;
    otherwise the refusal code and reason.
    Two refusal shapes, distinguished because the fault differs:

    * :attr:`MintRefusalCode.INVALID_PARAMS` — the caller's params
      failed a sound stored schema.
    * :attr:`MintRefusalCode.INVALID_OP_SCHEMA` (#3095) — the stored
      schema itself carries a ``$ref`` that resolves nowhere, so *no*
      params could ever validate; the descriptor is at fault and the
      remediation (re-ingest the spec) rides in the refusal reason.
    """
    try:
        validation_errors = validate_params(schema_for_checks(descriptor), params)
    except InvalidOpSchemaError as exc:
        structlog.get_logger(__name__).info(
            "gateway_command_mint_refused",
            reason=MintRefusalCode.INVALID_OP_SCHEMA.value,
            op_id=op_id,
            operator_sub=operator_sub,
            missing_ref=exc.missing_ref,
        )
        return (
            MintRefusalCode.INVALID_OP_SCHEMA,
            f"stored parameter_schema for op {op_id!r} contains an "
            f"unresolvable $ref ({exc.missing_ref}); re-ingest the "
            f"connector's spec to repair the descriptor",
        )
    if validation_errors:
        structlog.get_logger(__name__).info(
            "gateway_command_mint_refused",
            reason=MintRefusalCode.INVALID_PARAMS.value,
            op_id=op_id,
            operator_sub=operator_sub,
        )
        return (
            MintRefusalCode.INVALID_PARAMS,
            f"params failed schema validation for op {op_id!r}",
        )
    return None


async def _write_gateway_audit_row(
    session: AsyncSession,
    *,
    audit_id: uuid.UUID,
    operator: Operator,
    path: str,
    status_code: int,
    duration_ms: float,
    payload: dict[str, Any],
    target_id: uuid.UUID | None = None,
    parent_audit_id: uuid.UUID | None = None,
    event_class: AuditEventClass = AuditEventClass.OPERATION_EXECUTION,
    agent_session_id: uuid.UUID | None = None,
) -> None:
    """Insert one synchronous ``audit_log`` row for a gateway command event.

    Same-transaction (caller commits), ``method='GATEWAY'``. ``parent_audit_id``
    is set **directly** off the durable ``gateway_command.mint_audit_id`` for
    a result row (the lineage the ``parent_audit_id_var`` mechanism provides,
    read here off the row rather than a contextvar — same discipline as
    :func:`meho_backplane.operations.approval_queue._write_audit_row` reading
    ``request.request_audit_id``). Deliberately minimal (no redaction /
    runbook extras): a capability mint / result is not a connector-boundary
    response.
    """
    row = AuditLog(
        id=audit_id,
        event_class=event_class,
        audit_query=False,
        occurred_at=datetime.now(UTC),
        operator_sub=operator.sub,
        tenant_id=operator.tenant_id,
        target_id=target_id,
        parent_audit_id=parent_audit_id,
        agent_session_id=agent_session_id,
        method=_AUDIT_METHOD,
        path=path,
        status_code=status_code,
        request_id=None,
        duration_ms=Decimal(str(round(duration_ms, 2))),
        payload={**payload, **tenant_role_source_payload(operator)},
    )
    session.add(row)
    await session.flush()


# Pre-existing mint-ladder size debt (~180 lines before #3095, which
# net-shrinks it by extracting Step 3 into _refuse_unvalidatable_params);
# splitting the remaining lookup / safe-wall / policy-gate / audit /
# enqueue phases is its own refactor task, out of scope for #3095.
# code-quality-allow: function-size — pre-existing ladder debt, net-shrunk here
async def mint_gateway_command(
    session: AsyncSession,
    *,
    operator: Operator,
    connector_id: str,
    op_id: str,
    target: Any,
    params: dict[str, Any],
    runner_id: str,
    target_descriptor: dict[str, Any] | None = None,
    expires_at: datetime | None = None,
    approval_request_id: uuid.UUID | None = None,
) -> MintResult:
    """Mint a single-use capability command, or refuse fail-closed.

    A ``remote-write`` mint names the approval request it uses
    (*approval_request_id*). The mint uses that approval only for the login
    that asked: the caller (*operator*) must be that login.

    Re-runs the dispatcher's pre-execution ladder against the same
    descriptor metadata (:func:`meho_backplane.operations.dispatcher.dispatch`
    Steps 2-4), in order, and mints **only** on an explicit ``AUTO_EXECUTE``
    for a ``safety_level == 'safe'`` op:

    1. ``lookup_descriptor`` — unknown op → :attr:`MintRefusalCode.DESCRIPTOR_UNKNOWN`.
    2. ``validate_params`` — invalid params → :attr:`MintRefusalCode.INVALID_PARAMS`;
       a stored schema whose own ``$ref`` cannot resolve (#3095) →
       :attr:`MintRefusalCode.INVALID_OP_SCHEMA`.
    3. **satellite-mint tier ladder** (#3188,
       :mod:`~meho_backplane.runner.satellite_tier`) — the safe-only wall
       generalised, checked **before** the policy gate (so a refused op never
       reaches it and is never parked): ``EXCLUDED`` (``dangerous`` /
       ``destructive``) → :attr:`MintRefusalCode.OP_NOT_SAFE`, never minted
       (composes with #3183); ``REMOTE_WRITE`` (``caution``) → the write-tier
       revocation check (#3192 — a revoked runner →
       :attr:`MintRefusalCode.RUNNER_REVOKED`) then :func:`_mint_remote_write`
       (mechanism 1, #3189): mints **only** against a committed, single-use,
       param-bound ``ApprovalRequest`` — bypassing the live policy gate, since
       the human approval decision is the authorization — and stamps an Ed25519
       **signature** on the capability; no approval →
       :attr:`MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED`, unprovisioned
       signing key → :attr:`MintRefusalCode.REMOTE_WRITE_SIGNING_UNAVAILABLE`.
       ``SAFE`` falls through to the policy gate, semantics unchanged.
    4. ``policy_gate`` (``SAFE`` tier only) — any verdict other than
       ``AUTO_EXECUTE`` refuses
       (``DENY`` → :attr:`MintRefusalCode.POLICY_DENIED`, ``NEEDS_APPROVAL``
       → :attr:`MintRefusalCode.NEEDS_APPROVAL`); the defensive
       ``is not AUTO_EXECUTE`` branch denies any unexpected verdict.

    On success it enqueues the command bound to ``(runner_id, op_id, target,
    params_hash, expires_at)`` with ``mint_audit_id`` set, then writes the
    synchronous mint audit row. The command row's ``params_hash`` is
    :func:`~meho_backplane.runner.work_item_signing.params_digest`, the
    digest the runner checks again (it holds no server key); the audit row
    gets :func:`~meho_backplane.operations._validate.compute_audit_params_hash`.
    The session is flushed, **not** committed — the caller owns the
    mint+audit commit.

    A refusal writes **no** ``gateway_command`` row and **no**
    ``approval_request`` row; the command never reaches a runner.

    Args:
        session: Open :class:`AsyncSession`; flushed, not committed.
        operator: The authorising principal (the policy gate's subject).
        connector_id: The ``product-version`` connector id (parsed for the
            descriptor lookup).
        op_id: The operation the runner will execute.
        target: The resolved target row the policy gate scopes to (or
            ``None`` for a targetless synthetic op).
        params: The op params — validated, hashed, and stored verbatim.
        runner_id: The runner principal **name** the capability is bound to.
        target_descriptor: The centrally-resolved target descriptor shipped
            in the command payload (the runner has no target table); ``None``
            for a targetless op.
        expires_at: An optional caller deadline, bounded down to the default
            TTL ceiling; the default TTL when omitted.
        approval_request_id: The approved request a ``remote-write`` mint
            uses. Without it, a ``remote-write`` mint is refused. A ``safe``
            mint does not use it.

    Returns:
        A :class:`MintResult` — minted (``command`` + ``mint_audit_id`` set)
        or refused (``refusal_code`` set, no command row written; a refused
        remote-write mint also writes one audit row).
    """
    started = time.monotonic()
    product, version, impl_id = parse_connector_id(connector_id)

    # --- Step 2: descriptor lookup ---------------------------------------
    descriptor = await lookup_descriptor(
        tenant_id=operator.tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
    )
    if descriptor is None:
        structlog.get_logger(__name__).info(
            "gateway_command_mint_refused",
            reason=MintRefusalCode.DESCRIPTOR_UNKNOWN.value,
            op_id=op_id,
            connector_id=connector_id,
            operator_sub=operator.sub,
        )
        return _refused(
            MintRefusalCode.DESCRIPTOR_UNKNOWN,
            f"no enabled descriptor for op {op_id!r} on connector {connector_id!r}",
        )

    # --- Step 3: parameter_schema validation -----------------------------
    # Classified first so a refused remote-write call (also one with invalid
    # params) writes its audit row; the order of the refusals is unchanged.
    tier = classify_satellite_tier(descriptor.safety_level, op_id=op_id)
    audit_refusal = functools.partial(
        _audit_remote_write_refusal,
        op_id=op_id,
        operator=operator,
        runner_id=runner_id,
        approval_request_id=approval_request_id,
    )
    params_refusal = _refuse_unvalidatable_params(
        descriptor=descriptor, params=params, op_id=op_id, operator_sub=operator.sub
    )
    if params_refusal is not None:
        if tier is SatelliteMintTier.REMOTE_WRITE:
            return await audit_refusal(*params_refusal)
        return _refused(*params_refusal)

    # --- Satellite-mint tier ladder (#3188) ------------------------------
    # The safe-only wall generalised, bound to the real op-identity metadata
    # read straight off the descriptor (dispatcher.py:1772). ``tier`` above is
    # classified against the single source of truth shared with the edge executor and the
    # assignment materialiser (defence in depth), before the policy gate so a
    # refused op is never parked.
    if tier is SatelliteMintTier.EXCLUDED:
        # dangerous / destructive — never minted (composes with #3183).
        structlog.get_logger(__name__).warning(
            "gateway_command_mint_refused_non_safe",
            reason=MintRefusalCode.OP_NOT_SAFE.value,
            op_id=op_id,
            safety_level=descriptor.safety_level,
            operator_sub=operator.sub,
            runner_id=runner_id,
        )
        return _refused(
            MintRefusalCode.OP_NOT_SAFE,
            f"op {op_id!r} has safety_level {descriptor.safety_level!r}; "
            "dangerous/destructive ops and safe writes are never minted to a satellite",
        )
    if tier is SatelliteMintTier.REMOTE_WRITE:
        # Revocation hardening (#3192, the Stage-3 gate): a revoked runner
        # gets no new remote-write mint. Checked *before* the mint so a
        # revoked runner reads the specific RUNNER_REVOKED refusal, and
        # scoped to the write tier only -- a `safe` mint never reaches here,
        # so the read path's coarse kill switch is untouched. The delivery
        # path (`claim_next_command`) re-checks live `revoked` for the
        # already-minted-write gap; this is the mint-side half.
        if await _runner_is_revoked(session, tenant_id=operator.tenant_id, runner_name=runner_id):
            structlog.get_logger(__name__).warning(
                "gateway_command_mint_refused_runner_revoked",
                reason=MintRefusalCode.RUNNER_REVOKED.value,
                op_id=op_id,
                safety_level=descriptor.safety_level,
                operator_sub=operator.sub,
                runner_id=runner_id,
            )
            return await audit_refusal(
                MintRefusalCode.RUNNER_REVOKED,
                f"runner {runner_id!r} is revoked; no remote-write capability "
                "is minted to a revoked runner",
            )
        # The additive write tier (mechanism 1, #3189): a caution op mints
        # only against a committed, single-use, param-bound approval, and the
        # minted capability is signed for offline edge verification. Delegated
        # so the safe path below stays the untouched Step-4 policy gate. The
        # #3190 allowlist check composes inside _mint_remote_write; the edge
        # still re-checks evaluate_remote_write_gate (defence in depth).
        return await _mint_remote_write(
            session,
            operator=operator,
            connector_id=connector_id,
            op_id=op_id,
            target=target,
            params=params,
            runner_id=runner_id,
            target_descriptor=target_descriptor,
            expires_at=expires_at,
            started=started,
            safety_level=descriptor.safety_level,
            approval_request_id=approval_request_id,
            handler_ref=descriptor.handler_ref or "",
        )

    # --- Step 4: policy gate (only AUTO_EXECUTE mints the SAFE tier) ------
    verdict, gate_reason = await policy_gate(
        operator=operator, descriptor=descriptor, target=target
    )
    if verdict is not PermissionVerdict.AUTO_EXECUTE:
        code = (
            MintRefusalCode.NEEDS_APPROVAL
            if verdict is PermissionVerdict.NEEDS_APPROVAL
            else MintRefusalCode.POLICY_DENIED
        )
        structlog.get_logger(__name__).info(
            "gateway_command_mint_refused",
            reason=code.value,
            verdict=verdict.value,
            op_id=op_id,
            operator_sub=operator.sub,
        )
        return _refused(
            code,
            gate_reason or f"policy gate returned {verdict.value!r}, not auto-execute",
        )

    # --- Mint the SAFE-tier capability, signed like every command --------
    signing, signing_refusal = _command_signing(
        target=target,
        target_descriptor=target_descriptor,
        tenant_id=operator.tenant_id,
        handler_ref=descriptor.handler_ref or "",
    )
    if signing is None:
        structlog.get_logger(__name__).info(
            "gateway_command_mint_refused",
            reason=MintRefusalCode.SIGNING_UNAVAILABLE.value,
            op_id=op_id,
            operator_sub=operator.sub,
        )
        return _refused(
            MintRefusalCode.SIGNING_UNAVAILABLE, f"op {op_id!r} refused: {signing_refusal}"
        )
    return await _finalize_mint(
        session,
        operator=operator,
        connector_id=connector_id,
        op_id=op_id,
        target=target,
        params=params,
        runner_id=runner_id,
        target_descriptor=target_descriptor,
        expires_at=expires_at,
        started=started,
        safety_level=descriptor.safety_level,
        signing=signing,
    )


def _approval_refusal_reason(approval: ApprovalRequest | None, op_id: str) -> str | None:
    """Why *approval* cannot bind a remote-write mint, or ``None`` when it can.

    No approval matches the call (mechanism 1, #3189), or the approval was
    made under an older MEHO release (#5030): an approval covers one exact
    release, so the requester asks again.
    """
    if approval is None:
        return (
            f"remote-write op {op_id!r} refused: no committed, unconsumed, "
            "unexpired approval of this request for the login that asks, "
            "this connector, target and params; the caution tier mints only "
            "against a human-approved ApprovalRequest (mechanism 1)"
        )
    if approval_release_changed(approval):
        return (
            f"remote-write op {op_id!r} refused: approval {approval.id} was made "
            "under an older MEHO release; MEHO was updated, so ask again"
        )
    return None


async def _asker_block_refusal(
    *,
    op_id: str,
    operator: Operator,
    refuse: Callable[[MintRefusalCode, str], Awaitable[MintResult]],
) -> MintResult | None:
    """Refuse the mint when the login that asked is blocked, by its ``sub`` or its agent name.

    The mint stays refused and the approval stays unused: no claim is taken.
    *refuse* is :func:`_refuse_remote_write` with the call's values filled in,
    so one audit row records the refusal. A blocked login gets
    ``ASKER_BLOCKED``; a block list that cannot be read gets
    ``ASKER_BLOCK_UNREADABLE``.
    """
    try:
        # Fresh, not this process's copy: the mint uses up the approval.
        blocked = await is_principal_blocked(
            operator.sub,
            operator.tenant_id,
            agent_name=agent_name_of_token(operator),
            max_age=0.0,
        )
    except PrincipalBlockUnavailableError:
        return await refuse(
            MintRefusalCode.ASKER_BLOCK_UNREADABLE,
            f"remote-write op {op_id!r} refused: the block list could not be read",
        )
    if not blocked:
        return None
    return await refuse(
        MintRefusalCode.ASKER_BLOCKED,
        f"remote-write op {op_id!r} refused: {PRINCIPAL_BLOCKED_MESSAGE}",
    )


async def _screen_remote_write(
    session: AsyncSession,
    *,
    operator: Operator,
    op_id: str,
    target: Any,
    params: dict[str, Any],
    runner_id: str,
    connector_id: str,
    approval_request_id: uuid.UUID | None,
    target_descriptor: dict[str, Any] | None,
    handler_ref: str,
) -> tuple[Any, _CommandSigning | None, MintResult | None]:
    """Run the four read-only remote-write checks; the first that fails refuses.

    Returns ``(approval, signing, refusal)``. No check uses up the approval:

    1. The named approval of this asker matches op, target and params:
       ``REMOTE_WRITE_GATE_UNSATISFIED``.
    2. The asker is not blocked (``ASKER_BLOCKED``) and the block list can be read
       (``ASKER_BLOCK_UNREADABLE``).
    3. The signing key is set up and the target descriptor is one the runner
       can read: ``REMOTE_WRITE_SIGNING_UNAVAILABLE``.
    4. The runner allowlist has the op class and target, by the matcher the
       runner runs too: ``REMOTE_WRITE_NOT_ALLOWLISTED``.
    """

    refuse = functools.partial(
        _refuse_remote_write,
        op_id=op_id,
        operator=operator,
        runner_id=runner_id,
        approval_request_id=approval_request_id,
    )
    raw_target_id = getattr(target, "id", None) if target is not None else None
    target_id = raw_target_id if isinstance(raw_target_id, uuid.UUID) else None

    approval = (
        None
        if approval_request_id is None
        else await find_remote_write_approval(
            session,
            tenant_id=operator.tenant_id,
            approval_request_id=approval_request_id,
            asker_sub=operator.sub,
            connector_id=connector_id,
            op_id=op_id,
            target_id=target_id,
            params=params,
        )
    )
    approval_refusal = _approval_refusal_reason(approval, op_id)
    if approval_refusal is not None:
        return (
            None,
            None,
            await refuse(
                MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED,
                approval_refusal,
            ),
        )

    blocked_refusal = await _asker_block_refusal(op_id=op_id, operator=operator, refuse=refuse)
    if blocked_refusal is not None:
        return None, None, blocked_refusal

    signing, signing_refusal = _command_signing(
        target=target,
        target_descriptor=target_descriptor,
        tenant_id=operator.tenant_id,
        handler_ref=handler_ref,
    )
    if signing is None:
        return (
            None,
            None,
            await refuse(
                MintRefusalCode.REMOTE_WRITE_SIGNING_UNAVAILABLE,
                f"remote-write op {op_id!r} refused: {signing_refusal}",
            ),
        )

    # Mechanism 2 (#3190): the per-runner capability allowlist, ANDed with the
    # approval binding above. The runner's rows are screened through the same
    # shared matcher the edge re-runs -- an op-class/target outside the allowlist
    # (or no allowlist at all) fails closed here.
    allowlist = await load_runner_allowlist(
        session, tenant_id=operator.tenant_id, runner_name=runner_id
    )
    gate = evaluate_remote_write_gate(
        op_id=op_id, allowlist=allowlist, target_scope=_target_scope(target), runner_id=runner_id
    )
    if not gate.permitted:
        return (
            None,
            None,
            await refuse(
                MintRefusalCode.REMOTE_WRITE_NOT_ALLOWLISTED,
                gate.reason,
            ),
        )

    return approval, signing, None


def _command_signing(
    *,
    target: Any,
    target_descriptor: dict[str, Any] | None,
    tenant_id: uuid.UUID | None,
    handler_ref: str,
) -> tuple[_CommandSigning | None, str]:
    """Load what a gateway command is signed with, or say why it cannot be signed.

    Every gateway command is signed, a ``safe`` one too: the runner runs a
    command only with a valid signature, so it never trusts the item's own
    ``safety_level``. Returns ``(signing, "")``, or ``(None, reason)`` when the
    signing key is not set up or the target descriptor cannot be signed.
    """
    from meho_backplane.settings import get_settings

    try:
        signing_key = load_signing_key(get_settings().satellite_write_signing_key)
    except SigningKeyUnavailableError as exc:
        return None, str(exc)
    raw_target_id = getattr(target, "id", None) if target is not None else None
    target_connection = _target_connection(
        target_descriptor,
        target_id=raw_target_id if isinstance(raw_target_id, uuid.UUID) else None,
        tenant_id=tenant_id,
    )
    if target_connection is None:
        return None, (
            "the target descriptor is not one the runner can read, or it is not "
            "this target in this tenant, so its connection fields cannot be signed"
        )
    return _CommandSigning(signing_key, handler_ref, target_connection), ""


def _target_connection(
    target_descriptor: dict[str, Any] | None,
    *,
    target_id: uuid.UUID | None,
    tenant_id: uuid.UUID | None,
) -> str | None:
    """The connection digest the signature binds, or ``None`` when it must not be signed.

    The descriptor is read through the runner's own
    :class:`~meho_backplane.runner.wire.ResolvedTargetDescriptor` first, so the
    digest the centre signs matches the one the runner computes from the
    same row. It must describe the target the approval names, in the asker's
    tenant: a descriptor with no target (or a target with no descriptor), a
    descriptor for another target, or one from another tenant returns
    ``None``, so the mint refuses before the approval is used.
    """
    if target_descriptor is None:
        return target_connection_digest(None) if target_id is None else None
    if target_id is None or tenant_id is None:
        return None
    try:
        resolved = ResolvedTargetDescriptor.model_validate(target_descriptor)
    except ValidationError:
        return None
    if resolved.id != target_id or resolved.tenant_id != tenant_id:
        return None
    return target_connection_digest(resolved.model_dump(mode="json"))


async def _sqlite_driver_without_writes(session: AsyncSession) -> Any | None:
    """Return the SQLite driver connection when the caller has written nothing yet.

    Pending rows of the caller are flushed first, so a driver connection
    that is not in a transaction holds no caller work. Returns ``None`` on
    any other database, or when the caller's transaction has writes.
    """
    await session.flush()
    connection = await session.connection()
    if connection.dialect.name != "sqlite":
        return None
    driver = (await connection.get_raw_connection()).driver_connection
    if driver is None or driver.in_transaction:
        return None
    return driver


async def _mint_remote_write(
    session: AsyncSession,
    *,
    operator: Operator,
    connector_id: str,
    op_id: str,
    target: Any,
    params: dict[str, Any],
    runner_id: str,
    target_descriptor: dict[str, Any] | None,
    expires_at: datetime | None,
    started: float,
    safety_level: str,
    approval_request_id: uuid.UUID | None,
    handler_ref: str,
) -> MintResult:
    """Mint a signed, allowlisted remote-write capability (#3189 + #3190).

    The caution tier's authorization is the **composition** of two halves,
    resolved read-only by :func:`_screen_remote_write` (approval binding + signing
    key + the per-runner allowlist) **before** the single-use latch: the tier is
    satisfiable only when **both** the committed approval **and** the allowlist
    pass, and either absent fails closed. The human approval decision is the
    authorization (the policy gate does not run for this tier); on a win the capability
    is **signed** for offline edge verification, and the same allowlist matcher is
    re-run at the DB-free edge (``executor._screen_item``), defence in depth.
    """
    approval, signing, refusal = await _screen_remote_write(
        session,
        operator=operator,
        op_id=op_id,
        target=target,
        params=params,
        runner_id=runner_id,
        connector_id=connector_id,
        approval_request_id=approval_request_id,
        target_descriptor=target_descriptor,
        handler_ref=handler_ref,
    )
    if refusal is not None:
        return refusal
    # refusal is None ⇒ the approval + signing key are bound (invariant of
    # _screen_remote_write); claim the single-use latch only now the mint is
    # certain to proceed. A racing mint that already claimed this approval loses
    # (touches zero rows), so an approval binds at most one capability.
    sqlite_driver = await _sqlite_driver_without_writes(session)
    if not await consume_remote_write_approval(session, approval):
        if sqlite_driver is not None:
            # On SQLite the lost claim's zero-row UPDATE holds the database
            # write lock, and the refusal audit row is written in its own
            # session. The UPDATE changed nothing, so end its transaction.
            await sqlite_driver.rollback()
        if await claim_is_free(approval.id):
            # The claim asks that the login that asked is not blocked: a free
            # claim after a lost claim means a block refused it.
            return await _refuse_remote_write(
                MintRefusalCode.ASKER_BLOCKED,
                f"remote-write op {op_id!r} refused: {PRINCIPAL_BLOCKED_MESSAGE}",
                op_id=op_id,
                operator=operator,
                runner_id=runner_id,
                approval_request_id=approval_request_id,
            )
        return await _refuse_remote_write(
            MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED,
            f"remote-write op {op_id!r} refused: the binding approval "
            f"{approval.id} was already consumed by a concurrent mint",
            op_id=op_id,
            operator=operator,
            runner_id=runner_id,
            approval_request_id=approval_request_id,
        )

    # Keep custody cleanup in the caller-owned mint transaction: a rollback
    # restores the approval claim, its encrypted execution input and the
    # secret fields of its stored params.
    await end_run_input(session, approval)

    return await _finalize_mint(
        session,
        operator=operator,
        connector_id=connector_id,
        op_id=op_id,
        target=target,
        params=params,
        runner_id=runner_id,
        target_descriptor=target_descriptor,
        expires_at=expires_at,
        started=started,
        safety_level=safety_level,
        signing=signing,
        approval_request_id=approval.id,
        asker_sub=approval.principal_sub,
    )


async def _finalize_mint(
    session: AsyncSession,
    *,
    operator: Operator,
    connector_id: str,
    op_id: str,
    target: Any,
    params: dict[str, Any],
    runner_id: str,
    target_descriptor: dict[str, Any] | None,
    expires_at: datetime | None,
    started: float,
    safety_level: str,
    signing: _CommandSigning | None = None,
    approval_request_id: uuid.UUID | None = None,
    asker_sub: str | None = None,
) -> MintResult:
    """Enqueue the bound command, optionally sign it, and write the mint audit row.

    Shared tail of both mint paths (safe and remote-write). *safety_level* is
    stamped on the row (#3192) so the delivery-path revocation re-check can
    tier-scope without a second descriptor lookup. When *signing* is
    supplied (both mint paths pass it), the capability is signed over its
    canonical payload — the new row's id, the runner it is bound to, the risk
    level, the handler, the target connection fields, the minting principal,
    and the row's *bounded* ``expires_at``, so the signed freshness bound
    matches what the runner will verify — and the signature is stamped on the
    command row (migration 0092). The mint audit payload records ``signed``,
    and ``approval_request_id`` for the remote-write lineage.

    Two params hashes: the command row and the signature bind
    :func:`~meho_backplane.runner.work_item_signing.params_digest`, because
    the runner checks that digest again and holds no server key. The mint
    audit row records
    :func:`~meho_backplane.operations._validate.compute_audit_params_hash`,
    like every other audit row.
    """
    mint_audit_id = uuid.uuid4()
    command_digest = params_digest(params)
    command = await enqueue_command(
        session,
        tenant_id=operator.tenant_id,
        runner_id=runner_id,
        op_id=op_id,
        params=params,
        enqueued_by_sub=operator.sub,
        target_descriptor=target_descriptor,
        params_hash=command_digest,
        expires_at=expires_at,
        mint_audit_id=mint_audit_id,
        safety_level=safety_level,
    )
    signed = False
    if signing is not None:
        command.signature = sign_remote_write_item(
            signing.key,
            SignedWorkItem(
                op_id=op_id,
                params_hash=command_digest,
                safety_level=safety_level,
                handler_ref=signing.handler_ref,
                target_scope=_target_scope(target),
                target_connection=signing.target_connection,
                principal_tenant_id=str(operator.tenant_id),
                principal_sub=operator.sub,
                principal_role=operator.effective_tenant_role.value,
                principal_kind=operator.principal_kind.value,
                command_id=str(command.id),
                runner_id=runner_id,
                expires_at=command.expires_at,
            ),
        )
        await session.flush()
        signed = True

    payload: dict[str, Any] = {
        "command_id": str(command.id),
        "op_id": op_id,
        "connector_id": connector_id,
        "runner_id": runner_id,
        "params_hash": compute_audit_params_hash(params),
        "result_status": "minted",
    }
    if approval_request_id is not None:
        payload["approval_request_id"] = str(approval_request_id)
    if asker_sub is not None:
        payload["asker_sub"] = asker_sub
        payload["caller_sub"] = operator.sub
    if signed:
        payload["signed"] = True
    await _write_gateway_audit_row(
        session,
        audit_id=mint_audit_id,
        operator=operator,
        path=_MINT_AUDIT_PATH,
        status_code=_MINT_AUDIT_STATUS,
        duration_ms=(time.monotonic() - started) * 1000,
        target_id=getattr(target, "id", None) if target is not None else None,
        payload=payload,
    )
    structlog.get_logger(__name__).info(
        "gateway_command_minted",
        command_id=str(command.id),
        mint_audit_id=str(mint_audit_id),
        op_id=op_id,
        runner_id=runner_id,
        tenant_id=str(operator.tenant_id),
        expires_at=command.expires_at.isoformat(),
        signed=signed,
    )
    return MintResult(command=command, mint_audit_id=mint_audit_id)


def _target_scope(target: Any) -> str:
    """The canonical ``target_scope`` the signature binds — target id or targetless.

    Mirrors the edge's reconstruction (``str(target_descriptor.id)`` or
    :data:`~meho_backplane.runner.work_item_signing.TARGETLESS_SCOPE`), so the
    scope the centre signs and the scope the runner verifies agree.
    """
    raw_target_id = getattr(target, "id", None) if target is not None else None
    return str(raw_target_id) if isinstance(raw_target_id, uuid.UUID) else TARGETLESS_SCOPE


async def consume_command(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    runner_id: str,
    command_id: uuid.UUID,
) -> GatewayCommand:
    """Win the one-way consumption latch for a delivered command.

    A single conditional ``UPDATE ... SET consumed_at = now WHERE id = :id
    AND consumed_at IS NULL AND status = 'delivered'`` (mould:
    :func:`meho_backplane.operations.approval_queue.claim_resume`). The
    winner (one row touched) may accept the result; a loser is refused so a
    result is accepted **at most once**. Flushed, not committed — the caller
    commits to persist the latch (two independent callers each on their own
    committed transaction race correctly).

    Raises:
        GatewayCommandNotFoundError: no row in this runner's queue (404).
        GatewayCommandAlreadyConsumedError: the latch is already claimed —
            a replay (409); emits a ``gateway_command_replay_refused`` log.
        GatewayCommandNotDeliveredError: the row is not ``delivered`` (a
            never-claimed ``pending`` row) (409).
    """
    row = await session.get(GatewayCommand, command_id)
    if row is None or row.tenant_id != tenant_id or row.runner_id != runner_id:
        raise GatewayCommandNotFoundError(command_id)

    now = datetime.now(UTC)
    result = await session.execute(
        update(GatewayCommand)
        .where(
            GatewayCommand.id == command_id,
            GatewayCommand.consumed_at.is_(None),
            GatewayCommand.status == GatewayCommandStatus.DELIVERED.value,
        )
        .values(consumed_at=now)
    )
    await session.flush()
    rowcount: int = result.rowcount  # type: ignore[attr-defined]
    if rowcount == 0:
        # Lost the latch: reload to classify replay (consumed) vs. a
        # never-delivered row.
        await session.refresh(row)
        if row.consumed_at is not None:
            structlog.get_logger(__name__).warning(
                "gateway_command_replay_refused",
                command_id=str(command_id),
                tenant_id=str(tenant_id),
                runner_id=runner_id,
                op_id=row.op_id,
            )
            raise GatewayCommandAlreadyConsumedError(command_id)
        raise GatewayCommandNotDeliveredError(command_id, row.status)

    row.consumed_at = now
    return row


async def accept_command_result(
    session: AsyncSession,
    *,
    operator: Operator,
    runner_id: str,
    command_id: uuid.UUID,
    outcome: GatewayCommandStatus,
    result: dict[str, Any] | None = None,
    error: str | None = None,
) -> GatewayCommand:
    """Accept a runner's result once: consume the latch, record it, audit it.

    Orchestrates the runner-facing result path (#2498's ``POST
    .../result`` handler calls this): win the :func:`consume_command`
    consumption latch **before** anything is recorded or audited (a replay
    is refused here), flip the row to its terminal outcome
    (:func:`meho_backplane.gateway.queue.record_result`), then write the
    result audit row stamped ``parent_audit_id = mint_audit_id`` so the
    remote execution links back to its mint under one audit subtree.

    Flushed, not committed — the caller owns the commit so consume + record
    + audit land atomically.
    """
    started = time.monotonic()
    # Win the consumption latch first — a replayed result never reaches the
    # record / audit writes (raises AlreadyConsumed).
    await consume_command(
        session, tenant_id=operator.tenant_id, runner_id=runner_id, command_id=command_id
    )
    row = await record_result(
        session,
        tenant_id=operator.tenant_id,
        runner_id=runner_id,
        command_id=command_id,
        outcome=outcome,
        result=result,
        error=error,
    )
    await _write_gateway_audit_row(
        session,
        audit_id=uuid.uuid4(),
        operator=operator,
        path=_RESULT_AUDIT_PATH,
        status_code=_RESULT_AUDIT_STATUS,
        duration_ms=(time.monotonic() - started) * 1000,
        parent_audit_id=row.mint_audit_id,
        payload={
            "command_id": str(command_id),
            "op_id": row.op_id,
            "runner_id": runner_id,
            "outcome": outcome.value,
            "result_status": outcome.value,
        },
    )
    return row
