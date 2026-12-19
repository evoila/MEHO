# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for :mod:`meho_backplane.operations.approval_queue`.

Initiative #803 (G11.2 Agent permission model), Task #817 (T4). Covers
the durable approval queue: create, approve, reject, expire, and the
two-audit-row invariant.

Test matrix
-----------

* **create_pending_request** -- inserts the pending row + one "request"
  audit row in the same transaction; the row's fields are populated correctly.
* **approve_request** -- flips status to ``approved``, stamps
  ``reviewed_by`` / ``decided_at``, writes one "decision" audit row.
* **reject_request** -- flips status to ``rejected``, same audit row.
* **Two-audit-row invariant** -- after approve or reject, exactly two
  audit rows exist: one ``approval.request`` + one ``approval.decision``.
* **Hash mismatch on approve** -- raises :class:`ParamsMismatchError`
  when the caller supplies different params.
* **Already-decided guard** -- raising on a non-pending row.
* **Tenant isolation** -- cross-tenant approve raises 404-equivalent.
* **Role gate** -- read_only operator raises :class:`UnauthorizedApprovalError`.
* **expire_stale_requests** -- transitions past-deadline rows to
  ``expired`` + writes decision audit rows.

Pause → approve → resume → execute
-----------------------------------

The "pause -> approve -> resume -> execute" acceptance criterion is
exercised by the ``test_pause_approve_resume_execute`` integration-style
test: it drives the full dispatcher → pending row → approve → re-dispatch
path against a registered typed op.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.requests import Request
from structlog.testing import capture_logs

from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus, AuditLog
from meho_backplane.operations._audit import policy_rule_var, work_ref_var
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_handoff import (
    ApprovalExecutionPayload,
    ApprovalHandoffError,
    ApprovalHandoffKeyError,
)
from meho_backplane.operations.approval_handoff import (
    consume as consume_handoff,
)
from meho_backplane.operations.approval_queue import (
    ApprovalGroupForbiddenError,
    ApprovalNotFoundError,
    ApprovalRequestAlreadyDecidedError,
    ApprovalRequestExpiredError,
    DelegatedDecisionForbiddenError,
    DelegatedReasonInvalidError,
    Delegation,
    NonHumanApprovalError,
    ParamsMismatchError,
    SelfApprovalForbiddenError,
    UnauthorizedApprovalError,
    _check_reviewer_role,
    approve_request,
    create_pending_request,
    expire_stale_requests,
    get_decision_delegation,
    list_pending,
    parse_delegation,
    reject_request,
    resume_dispatch_after_approval,
)
from meho_backplane.policy.stamp import RuleStamp
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from tests._people_behind_helpers import give_agent_a_known_person
from tests._secret_class_standins import (  # noqa: F401 -- standin_ops is a fixture
    NOTE,
    STANDIN_OPS,
    made_up_value,
    standin_ops,
)
from tests._switches_off import same_call_reuse_off  # noqa: F401 — pytest-discovered fixture

# ---------------------------------------------------------------------------
# Module-level handlers (closures are rejected by derive_handler_ref)
# ---------------------------------------------------------------------------


async def _approval_test_ok_handler(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Module-level handler for ``approval-test.op`` (integration tests)."""
    return {"result": "executed", "params": params}


#: Sessions seen inside the resumed run of the CLI session test:
#: (agent session, audit session) as the two resolvers return them.
_cli_resume_seen: list[tuple[uuid.UUID | None, uuid.UUID | None]] = []


async def _cli_session_recording_handler(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Record which session the run sees, for the CLI session resume test."""
    from meho_backplane.operations._audit import (
        resolve_agent_session_id,
        resolve_audit_session_id,
    )

    _cli_resume_seen.append((resolve_agent_session_id(), resolve_audit_session_id()))
    return {"result": "executed"}


async def _approval_test_dangerous_handler(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Module-level handler for ``reject-test.op`` (integration tests)."""
    return {"executed": True}


#: Records each execution of ``_approval_test_recording_handler`` so a
#: test can assert the approved op ran exactly once (#1503). Reset at the
#: top of every test that uses it.
_RECORDED_EXECUTIONS: list[dict[str, Any]] = []


async def _approval_test_recording_handler(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Append each call to ``_RECORDED_EXECUTIONS`` and echo the params (#1503).

    Lets a test prove a parked direct op approved via ``/decide`` or MCP
    by-id re-dispatched with the stored params and executed exactly once.
    """
    _RECORDED_EXECUTIONS.append({"params": params})
    return {"executed": True, "params": params}


async def _approval_test_severity_handler(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Module-level handler for the ``safety_level`` legibility test (#1855)."""
    return {"executed": True}


async def _approval_test_target_reading_handler(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Handler that reads ``target.name`` — proves the resume target resolves.

    G11.7-T1 #1401 resume-target hardening: a write op whose handler
    consumes the target object must receive the re-hydrated target on the
    approve re-dispatch, not ``None``. This handler echoes the target's
    name so a test can assert it survived the round-trip; a ``None``
    target would raise ``AttributeError`` and fail the dispatch.
    """
    return {"executed": True, "target_name": target.name, "params": params}


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-00000000b0b0")
_OTHER_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-00000000c0c0")


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` requires."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("APPROVAL_HANDOFF_ENCRYPTION_KEY", Fernet.generate_key().decode())
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    """Open session against the autouse-migrated SQLite engine."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        yield s


def _make_operator(
    *,
    sub: str = "reviewer-sub",
    role: TenantRole = TenantRole.OPERATOR,
    tenant_id: uuid.UUID = _TENANT_ID,
    principal_kind: PrincipalKind = PrincipalKind.USER,
    approver: bool = False,
) -> Operator:
    # Defaults to a USER (human) principal: deciding a parked op — approve /
    # reject / decide / expire — is a human-only action on every transport
    # (v0.1-spec §7), so ``_check_reviewer_role`` now
    # refuses a machine ``principal_kind`` (agent / service / runner). These
    # service-level tests exercise the reviewer path, so the default reviewer
    # must be human; a test modelling an agent *parker* passes
    # ``principal_kind=PrincipalKind.AGENT`` explicitly. ``approver`` carries
    # the orthogonal approve-only capability (#3243) so a ``read_only``
    # reviewer can still decide.
    return Operator(
        sub=sub,
        name="Test Reviewer",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=role,
        principal_kind=principal_kind,
        approver=approver,
        # A person who just signed in with the approval sign-in and typed
        # their password, so the REST approve routes accept the reviewer
        # (#3979, #5515). Each call is a new sign-in.
        auth_time=int(time.time()),
        sid=str(uuid.uuid4()),
        azp="meho-cli-approve",
        acr="1",
    )


# ---------------------------------------------------------------------------
# create_pending_request
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_pending_request_inserts_row(session: AsyncSession) -> None:
    """create_pending_request inserts a pending row with correct fields."""
    operator = _make_operator(sub="agent-sub")
    params = {"key": "value"}
    params_hash = compute_params_hash(params)

    request = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=params,
        params_hash=params_hash,
    )
    await session.commit()

    assert request.id is not None
    assert request.status == ApprovalRequestStatus.PENDING.value
    assert request.op_id == "vault.kv.write"
    assert request.connector_id == "vault-1.x"
    assert request.params_hash == params_hash
    assert request.principal_sub == "agent-sub"
    # Requester display name captured from the JWT name claim (#3300).
    assert request.principal_name == "Test Reviewer"
    assert request.tenant_id == _TENANT_ID
    assert request.run_id is None
    assert request.reviewed_by is None
    assert request.reviewed_by_name is None
    assert request.decided_at is None


@pytest.mark.asyncio
@pytest.mark.usefixtures("standin_ops")
@pytest.mark.parametrize("op_class", sorted(STANDIN_OPS))
async def test_credential_write_parks_only_an_opaque_handle(
    session: AsyncSession, op_class: str
) -> None:
    """The inputs of a credential write or use never persist on the approval row or read views."""
    from meho_backplane.api.v1.approvals import _view
    from meho_backplane.mcp.tools.approvals import _row_to_dict

    secret = made_up_value()
    params = {"path": "kv/app", NOTE: secret}
    request = await create_pending_request(
        session,
        operator=_make_operator(),
        connector_id="standin-1.x",
        op_id=STANDIN_OPS[op_class],
        target=None,
        params=params,
        params_hash=compute_params_hash(params),
        resume_parent={"op_id": "composite.rotate", "params": {NOTE: secret}},
    )
    await session.commit()

    assert request.params is None
    assert request.resume_parent == {"op_id": "composite.rotate"}
    assert request.execution_handle is not None
    assert secret not in repr(request)
    assert secret not in _view(request, operator=_make_operator()).model_dump_json()
    assert secret not in repr(_row_to_dict(request))

    async with get_sessionmaker()() as fresh:
        payload = await fresh.get(ApprovalExecutionPayload, request.execution_handle)
    assert payload is not None
    assert payload.tenant_id == _TENANT_ID
    assert secret.encode() not in payload.ciphertext


@pytest.mark.asyncio
async def test_credential_write_fails_closed_without_handoff_key(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("APPROVAL_HANDOFF_ENCRYPTION_KEY", raising=False)
    get_settings.cache_clear()
    with pytest.raises(ApprovalHandoffKeyError, match="APPROVAL_HANDOFF_ENCRYPTION_KEY"):
        await create_pending_request(
            session,
            operator=_make_operator(),
            connector_id="vault-1.x",
            op_id="vault.kv.put",
            target=None,
            params={"value": "test-only-credential-value"},
            params_hash=compute_params_hash({"value": "test-only-credential-value"}),
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("terminal", ["rejected", "expired"])
async def test_credential_write_terminal_state_discards_handoff(
    session: AsyncSession, terminal: str
) -> None:
    params = {"value": "test-only-credential-value"}
    request = await create_pending_request(
        session,
        operator=_make_operator(sub="requester"),
        connector_id="vault-1.x",
        op_id="vault.kv.put",
        target=None,
        params=params,
        params_hash=compute_params_hash(params),
        expires_at=datetime.now(UTC) - timedelta(seconds=1) if terminal == "expired" else None,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    async with get_sessionmaker()() as terminal_session:
        if terminal == "rejected":
            await reject_request(
                terminal_session, request.id, operator=_make_operator(sub="reviewer")
            )
        else:
            expired = await expire_stale_requests(terminal_session, operator=_make_operator())
            assert [row.id for row in expired] == [request.id]
        await terminal_session.commit()

    async with get_sessionmaker()() as fresh:
        assert await fresh.get(ApprovalExecutionPayload, request.execution_handle) is None


@pytest.mark.asyncio
@pytest.mark.usefixtures("same_call_reuse_off")
async def test_credential_handoff_rejects_ciphertext_bound_to_another_request(
    session: AsyncSession,
) -> None:
    """Authenticated ciphertext must still be bound to its request and tenant."""
    params = {"value": "test-only-credential-value"}
    first = await create_pending_request(
        session,
        operator=_make_operator(),
        connector_id="vault-1.x",
        op_id="vault.kv.put",
        target=None,
        params=params,
        params_hash=compute_params_hash(params),
    )
    second = await create_pending_request(
        session,
        operator=_make_operator(),
        connector_id="vault-1.x",
        op_id="vault.kv.put",
        target=None,
        params=params,
        params_hash=compute_params_hash(params),
    )
    await session.commit()

    async with get_sessionmaker()() as fresh:
        first_payload = await fresh.get(ApprovalExecutionPayload, first.execution_handle)
        second_payload = await fresh.get(ApprovalExecutionPayload, second.execution_handle)
        assert first_payload is not None and second_payload is not None
        second_payload.ciphertext = first_payload.ciphertext
        await fresh.commit()

    async with get_sessionmaker()() as fresh:
        with pytest.raises(ApprovalHandoffError, match="invalid shape"):
            await consume_handoff(fresh, second.execution_handle, second.id, second.tenant_id)


@pytest.mark.asyncio
async def test_credential_composite_resume_never_flushes_decrypted_parent(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A claimed composite handoff stays local even when its row is attached."""
    import meho_backplane.operations.dispatcher as dispatcher_module

    secret = "test-only-credential-value"
    params = {"value": secret}
    parent = {"op_id": "composite.rotate", "params": {"password": secret}, "target": None}
    request = await create_pending_request(
        session,
        operator=_make_operator(sub="requester"),
        connector_id="vault-1.x",
        op_id="vault.kv.put",
        target=None,
        params=params,
        params_hash=compute_params_hash(params),
        resume_parent=parent,
    )
    request.status = ApprovalRequestStatus.APPROVED.value
    request.decided_at = datetime.now(UTC)
    await session.commit()

    calls: list[dict[str, Any]] = []

    async def _dispatch(**kwargs: Any) -> dict[str, Any]:
        calls.append(kwargs)
        return {"ok": True}

    monkeypatch.setattr(dispatcher_module, "dispatch", _dispatch)
    await resume_dispatch_after_approval(operator=_make_operator(sub="reviewer"), request=request)
    assert calls[0]["op_id"] == "composite.rotate"
    assert calls[0]["params"] == parent["params"]

    # The original ORM identity remains attached. Flush/commit must not turn
    # the temporary execution input into a durable approval-row JSON value.
    await session.flush()
    await session.commit()
    assert request.params is None
    assert request.resume_parent == {"op_id": "composite.rotate", "target": None}
    async with get_sessionmaker()() as fresh:
        parked = await fresh.get(ApprovalRequest, request.id)
        assert parked is not None
        assert parked.params is None
        assert parked.resume_parent == {"op_id": "composite.rotate", "target": None}
        assert secret not in repr(parked)


@pytest.mark.asyncio
async def test_create_pending_request_records_principal_act_on_delegated_run(
    session: AsyncSession,
) -> None:
    """#1481 AC: a delegated agent run records ``principal_act=agent:<name>``.

    A human-initiated agent run binds the acting agent into the
    ``actor_delegation`` contextvar (RFC 8693 ``act``); the approval row
    must carry that actor so its ``principal_sub`` + ``principal_act``
    lineage matches the synchronous audit log's ``actor_sub``. The prior
    ``getattr(operator, "identity_act", None)`` dropped it (dead read of
    a nonexistent field).
    """
    # operator.sub is the *human* subject who triggered the run.
    operator = _make_operator(sub="human-sub", principal_kind=PrincipalKind.USER)

    with actor_delegation("agent:incident-bot"):
        request = await create_pending_request(
            session,
            operator=operator,
            connector_id="vault-1.x",
            op_id="vault.kv.write",
            target=None,
            params={"key": "value"},
            params_hash=compute_params_hash({"key": "value"}),
        )
    await session.commit()

    assert request.principal_sub == "human-sub"
    assert request.principal_act == "agent:incident-bot"


@pytest.mark.asyncio
async def test_create_pending_request_principal_act_null_without_delegation(
    session: AsyncSession,
) -> None:
    """#1481 AC (no regression): a direct call with no actor binding
    leaves ``principal_act`` NULL.

    Outside an ``actor_delegation`` block, ``resolve_actor_sub()``
    returns ``None`` — the correct value for a direct human request or
    an autonomous agent run (the agent is the subject, with no separate
    actor).
    """
    operator = _make_operator(sub="agent-sub")

    request = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
    )
    await session.commit()

    assert request.principal_act is None


@pytest.mark.asyncio
async def test_create_pending_request_writes_request_audit_row(session: AsyncSession) -> None:
    """create_pending_request writes a synchronous 'request' audit row."""
    operator = _make_operator()
    params = {}
    params_hash = compute_params_hash(params)

    request = await create_pending_request(
        session,
        operator=operator,
        connector_id="k8s-1.x",
        op_id="k8s.pod.delete",
        target=None,
        params=params,
        params_hash=params_hash,
    )
    await session.commit()

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.request")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    row = rows[0]
    assert row.method == "APPROVAL"
    assert row.status_code == 202
    assert row.payload["approval_request_id"] == str(request.id)
    assert row.payload["op_id"] == "k8s.pod.delete"
    # Display name hoisted onto the audit payload (#3300) so the name-aware
    # audit views resolve the row's operator_sub to a human name.
    assert row.payload["principal_name"] == "Test Reviewer"


@pytest.mark.asyncio
async def test_create_pending_request_sets_run_id(session: AsyncSession) -> None:
    """run_id is stored on the pending row when provided."""
    run_id = uuid.uuid4()
    operator = _make_operator()
    request = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
        run_id=run_id,
    )
    await session.commit()
    assert request.run_id == run_id


# ---------------------------------------------------------------------------
# work_ref (I2-T1 #1659)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_pending_request_captures_bound_work_ref(
    session: AsyncSession,
) -> None:
    """A parked request captures the bound ``work_ref_var`` value.

    work_ref I2-T1 #1659 AC1: a USER principal with no standing grant
    dispatched under a bound work_ref parks an :class:`ApprovalRequest`
    carrying the matching ``work_ref``, surfaced on the read view and the
    MCP dict.
    """
    from meho_backplane.api.v1.approvals import _view
    from meho_backplane.mcp.tools.approvals import _row_to_dict

    operator = _make_operator(sub="human-sub", principal_kind=PrincipalKind.USER)
    token = work_ref_var.set("gh:evoila/meho#1659")
    try:
        request = await create_pending_request(
            session,
            operator=operator,
            connector_id="vault-1.x",
            op_id="vault.kv.write",
            target=None,
            params={"k": "v"},
            params_hash=compute_params_hash({"k": "v"}),
        )
        await session.commit()
    finally:
        work_ref_var.reset(token)

    assert request.work_ref == "gh:evoila/meho#1659"
    assert _view(request, operator=_make_operator()).work_ref == request.work_ref
    assert _row_to_dict(request)["work_ref"] == "gh:evoila/meho#1659"


@pytest.mark.asyncio
async def test_create_pending_request_work_ref_null_when_unbound(
    session: AsyncSession,
) -> None:
    """No bound work_ref → the parked row's ``work_ref`` is NULL."""
    operator = _make_operator()
    request = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
    )
    await session.commit()
    assert request.work_ref is None


@pytest.mark.asyncio
async def test_list_pending_filters_by_work_ref(session: AsyncSession) -> None:
    """``list_pending(work_ref=...)`` returns only the requests of that ticket id.

    work_ref I2-T1 #1659 AC2 (service layer behind ``meho approvals list
    --work-ref``): a ``work_ref`` filter narrows to the matching
    requests; an unrelated ref returns none.
    """
    operator = _make_operator()

    async def _park(ref: str | None) -> None:
        token = work_ref_var.set(ref) if ref is not None else None
        try:
            await create_pending_request(
                session,
                operator=operator,
                connector_id="vault-1.x",
                op_id="vault.kv.write",
                target=None,
                params={"r": ref},
                params_hash=compute_params_hash({"r": ref}),
            )
        finally:
            if token is not None:
                work_ref_var.reset(token)

    await _park("gh:evoila/meho#10")
    await _park("gh:evoila/meho#20")
    await _park(None)
    await session.commit()

    matched = await list_pending(
        session,
        tenant_id=_TENANT_ID,
        status=None,
        work_ref="gh:evoila/meho#10",
    )
    assert len(matched) == 1
    assert matched[0].work_ref == "gh:evoila/meho#10"

    none_matched = await list_pending(
        session,
        tenant_id=_TENANT_ID,
        status=None,
        work_ref="gh:evoila/meho#999",
    )
    assert none_matched == []

    all_rows = await list_pending(session, tenant_id=_TENANT_ID, status=None)
    assert len(all_rows) == 3


# ---------------------------------------------------------------------------
# approve_request
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_approve_request_flips_status(session: AsyncSession) -> None:
    """approve_request transitions the row to 'approved'."""
    # Requester != approver so the self-approval guard (G11.7-T1 #1401)
    # does not fire — this test exercises the happy-path status flip.
    requester = _make_operator(sub="requester-sub")
    reviewer = _make_operator(sub="reviewer-sub")
    params = {"name": "test"}
    params_hash = compute_params_hash(params)

    pending = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        updated = await approve_request(s2, pending.id, operator=reviewer, params=params)
        await s2.commit()

    assert updated.status == ApprovalRequestStatus.APPROVED.value
    assert updated.reviewed_by == reviewer.sub
    # Reviewer display name captured at decision time (#3300).
    assert updated.reviewed_by_name == "Test Reviewer"
    assert updated.decided_at is not None


@pytest.mark.asyncio
async def test_approve_request_writes_decision_audit_row(session: AsyncSession) -> None:
    """approve_request writes a 'decision' audit row synchronously."""
    requester = _make_operator(sub="requester-sub")
    reviewer = _make_operator(sub="reviewer-sub")
    params = {}
    params_hash = compute_params_hash(params)

    pending = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        await approve_request(s2, pending.id, operator=reviewer, params=params)
        await s2.commit()

    # Two audit rows total: one request + one decision.
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        request_rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.request")))
            .scalars()
            .all()
        )
        decision_rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.decision")))
            .scalars()
            .all()
        )
    assert len(request_rows) == 1
    assert len(decision_rows) == 1
    assert decision_rows[0].status_code == 200
    assert decision_rows[0].payload["decision"] == "approved"
    # #3733: the park is a gate decision; the approve is an approval decision.
    assert request_rows[0].event_class == "policy_decision"
    assert decision_rows[0].event_class == "approval_decision"


@pytest.mark.asyncio
async def test_request_and_its_audit_row_name_the_policy_rule(session: AsyncSession) -> None:
    """The bound policy rule lands on the request and its "request" row (#6044).

    The "decision" row stays empty, the same as ``policy_decision``: no gate
    ran on the approver's task.
    """
    requester = _make_operator(sub="requester-sub")
    reviewer = _make_operator(sub="reviewer-sub")
    params: dict[str, object] = {}
    stamp = RuleStamp(
        source="default", rule_id="person.token", text="a token call waits", policy_version=2
    )
    token = policy_rule_var.set(stamp)
    try:
        pending = await create_pending_request(
            session,
            operator=requester,
            connector_id="vault-1.x",
            op_id="vault.kv.write",
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
            proposed_effect={"safety_level": "caution", "registered_level": "caution"},
        )
        await session.commit()
    finally:
        policy_rule_var.reset(token)

    async with get_sessionmaker()() as s2:
        await approve_request(s2, pending.id, operator=reviewer, params=params)
        await s2.commit()

    async with get_sessionmaker()() as fresh:
        stored = await fresh.get(ApprovalRequest, pending.id)
        rows = {row.path: row for row in (await fresh.execute(select(AuditLog))).scalars()}
    assert stored is not None
    assert stored.policy_rule == {
        "source": "default",
        "rule_id": "person.token",
        "text": "a token call waits",
        "decided": False,
    }
    assert stored.policy_version == 2
    assert rows["approval.request"].policy_rule == "default:person.token (shadow)"
    assert rows["approval.request"].policy_version == 2
    assert rows["approval.decision"].policy_rule is None
    assert rows["approval.decision"].policy_version is None


@pytest.mark.asyncio
async def test_request_without_a_bound_rule_leaves_the_columns_empty(
    session: AsyncSession,
) -> None:
    """With the switch off nothing binds a rule, so the columns stay NULL (#6044)."""
    params: dict[str, object] = {}
    pending = await create_pending_request(
        session,
        operator=_make_operator(sub="requester-sub"),
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=params,
        params_hash=compute_params_hash(params),
    )
    await session.commit()

    async with get_sessionmaker()() as fresh:
        stored = await fresh.get(ApprovalRequest, pending.id)
        row = (
            await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.request"))
        ).scalar_one()
    assert stored is not None
    assert (stored.policy_rule, stored.policy_version) == (None, None)
    assert (row.policy_rule, row.policy_version) == (None, None)


@pytest.mark.asyncio
async def test_platform_admin_decision_row_names_the_role_source(session: AsyncSession) -> None:
    """A platform admin deciding in a tenant without a role group there (#5239).

    The decision row builds its own payload, so the marker must be on it
    even when no wrapper row records the request.
    """
    requester = _make_operator(sub="requester-sub")
    reviewer = _make_operator(sub="reviewer-sub", role=TenantRole.TENANT_ADMIN).model_copy(
        update={"platform_admin": True, "role_from_platform_admin": True}
    )
    params: dict[str, Any] = {}
    pending = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=params,
        params_hash=compute_params_hash(params),
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        await approve_request(s2, pending.id, operator=reviewer, params=params)
        await s2.commit()

    async with get_sessionmaker()() as fresh:
        rows = (
            await fresh.execute(select(AuditLog).where(AuditLog.method == "APPROVAL"))
        ).scalars()
        by_path = {row.path: row.payload for row in rows}
    assert by_path["approval.decision"]["tenant_role_source"] == "platform_admin"
    assert "tenant_role_source" not in by_path["approval.request"]


@pytest.mark.asyncio
@pytest.mark.usefixtures("same_call_reuse_off")
async def test_approve_request_records_reason_in_decision_payload(
    session: AsyncSession,
) -> None:
    """A non-empty approve ``reason`` lands in the decision audit payload;
    omitting it leaves the payload free of a ``reason`` key — mirroring reject.
    """
    requester = _make_operator(sub="requester-sub")
    reviewer = _make_operator(sub="reviewer-sub")
    params = {}
    params_hash = compute_params_hash(params)

    with_reason = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    without_reason = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        await approve_request(
            s2, with_reason.id, operator=reviewer, params=params, reason="rollback window approved"
        )
        await approve_request(s2, without_reason.id, operator=reviewer, params=params)
        await s2.commit()

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        decision_rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.decision")))
            .scalars()
            .all()
        )
    by_request = {row.payload["approval_request_id"]: row.payload for row in decision_rows}
    assert by_request[str(with_reason.id)]["decision"] == "approved"
    assert by_request[str(with_reason.id)]["reason"] == "rollback window approved"
    # Omitting the reason leaves the payload unchanged from today (no key).
    assert "reason" not in by_request[str(without_reason.id)]


@pytest.mark.asyncio
async def test_approve_and_reject_reason_payloads_are_symmetric(
    session: AsyncSession,
) -> None:
    """approve and reject decision-row payloads carry the ``reason`` field
    in the same structural shape (side-by-side assertion)."""
    requester = _make_operator(sub="requester-sub")
    reviewer = _make_operator(sub="reviewer-sub")
    params = {}
    params_hash = compute_params_hash(params)

    to_approve = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    to_reject = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.delete",
        target=None,
        params=params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        await approve_request(
            s2, to_approve.id, operator=reviewer, params=params, reason="why-approve"
        )
        await reject_request(s2, to_reject.id, operator=reviewer, reason="why-reject")
        await s2.commit()

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        rows = {
            row.payload["approval_request_id"]: row.payload
            for row in (
                await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.decision"))
            )
            .scalars()
            .all()
        }
    approve_payload = rows[str(to_approve.id)]
    reject_payload = rows[str(to_reject.id)]
    assert approve_payload["decision"] == "approved"
    assert reject_payload["decision"] == "rejected"
    assert approve_payload["reason"] == "why-approve"
    assert reject_payload["reason"] == "why-reject"
    # Same key set up to the decision-specific value, plus the
    # approval-only fields.
    assert set(approve_payload) == set(reject_payload) | {
        "self_approved",
        "approval_rule",
        "approver_role",
        "approver_relation",
        "approver_may_approve_high_risk",
        "approver_platform_admin",
    }


@pytest.mark.asyncio
async def test_approve_request_raises_on_hash_mismatch(session: AsyncSession) -> None:
    """Supplying different params raises ParamsMismatchError."""
    requester = _make_operator(sub="requester-sub")
    operator = _make_operator(sub="reviewer-sub")
    original_params = {"a": 1}
    params_hash = compute_params_hash(original_params)

    pending = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=original_params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        with pytest.raises(ParamsMismatchError):
            await approve_request(
                s2,
                pending.id,
                operator=operator,
                params={"a": 99},  # different!
            )


@pytest.mark.asyncio
async def test_approve_request_hash_mismatch_on_topology_op(session: AsyncSession) -> None:
    """The params-substitution defence covers the #2537 topology ops.

    A parked ``topology.annotate`` (targetless typed op, ``target=None``)
    approved with swapped params raises :class:`ParamsMismatchError` —
    the gated graph writes inherit the same hash defence every other
    queued op has.
    """
    requester = _make_operator(sub="agent:proposer")
    # The topology writes need a ``tenant_admin`` approver; the role is
    # checked before the hash, so the hash defence needs that role here.
    operator = _make_operator(sub="reviewer-sub", role=TenantRole.TENANT_ADMIN)
    original_params = {"from_name": "svc-x", "kind": "depends-on", "to_name": "db-y"}

    pending = await create_pending_request(
        session,
        operator=requester,
        connector_id="topology-graph-1.x",
        op_id="topology.annotate",
        target=None,
        params=original_params,
        params_hash=compute_params_hash(original_params),
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        with pytest.raises(ParamsMismatchError):
            await approve_request(
                s2,
                pending.id,
                operator=operator,
                # Same shape, different edge — the swap the hash defence exists for.
                params={"from_name": "svc-x", "kind": "depends-on", "to_name": "db-z"},
            )


@pytest.mark.asyncio
async def test_approve_request_params_none_skips_hash_check(
    session: AsyncSession,
) -> None:
    """``params=None`` skips the hash check (G11.2-T5 operator-decision path).

    The MCP/CLI operator does not have the agent's original params and
    approves by id alone. ``approve_request`` skips the hash verification
    when ``params is None`` and still flips status + writes the decision
    audit row. The agent's REST path keeps supplying params (the swap
    defence stays on the agent branch).
    """
    requester = _make_operator(sub="requester-sub")
    operator = _make_operator(sub="reviewer-sub")
    original_params = {"x": 1, "secret": "z"}
    params_hash = compute_params_hash(original_params)
    pending = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=original_params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        # No params supplied — must NOT raise ParamsMismatchError.
        row = await approve_request(s2, pending.id, operator=operator, params=None)
        await s2.commit()
        assert row.status == ApprovalRequestStatus.APPROVED.value
        # The transient audit_id attr is exposed so callers can find the
        # real decision audit row AFTER commit.
        assert isinstance(row._audit_id, uuid.UUID)  # type: ignore[attr-defined]


@pytest.mark.asyncio
async def test_approve_request_audit_id_matches_decision_row(
    session: AsyncSession,
) -> None:
    """``request._audit_id`` is the decision audit row's real id.

    Callers use this id to find the decision row after commit, so it must
    be the audit row's actual primary key — not a fresh UUID.
    """
    requester = _make_operator(sub="requester-sub")
    operator = _make_operator(sub="reviewer-sub")
    original_params = {"x": 1}
    params_hash = compute_params_hash(original_params)
    pending = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=original_params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        row = await approve_request(s2, pending.id, operator=operator, params=None)
        await s2.commit()
        decision_audit_id: uuid.UUID = row._audit_id  # type: ignore[attr-defined]

    # The audit_log row at that id must exist.
    async with get_sessionmaker()() as s3:
        audited = await s3.get(AuditLog, decision_audit_id)
        assert audited is not None
        assert audited.path == "approval.decision"


@pytest.mark.asyncio
async def test_approve_request_raises_on_already_decided(session: AsyncSession) -> None:
    """Approving an already-approved row raises ApprovalRequestAlreadyDecidedError."""
    requester = _make_operator(sub="requester-sub")
    operator = _make_operator(sub="reviewer-sub")
    params = {}
    params_hash = compute_params_hash(params)

    pending = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        await approve_request(s2, pending.id, operator=operator, params=params)
        await s2.commit()

    async with get_sessionmaker()() as s3:
        with pytest.raises(ApprovalRequestAlreadyDecidedError) as exc_info:
            await approve_request(s3, pending.id, operator=operator, params=params)
    assert exc_info.value.status == "approved"


@pytest.mark.asyncio
async def test_approve_request_raises_not_found_on_missing(session: AsyncSession) -> None:
    """Approving a non-existent id raises ApprovalNotFoundError."""
    operator = _make_operator()
    async with get_sessionmaker()() as s:
        with pytest.raises(ApprovalNotFoundError):
            await approve_request(s, uuid.uuid4(), operator=operator, params={})


@pytest.mark.asyncio
async def test_approve_request_tenant_isolation(session: AsyncSession) -> None:
    """Approve from a different tenant raises ApprovalNotFoundError (tenant isolation)."""
    owner_op = _make_operator(tenant_id=_TENANT_ID)
    params = {}
    params_hash = compute_params_hash(params)

    pending = await create_pending_request(
        session,
        operator=owner_op,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=params,
        params_hash=params_hash,
    )
    await session.commit()

    other_op = _make_operator(tenant_id=_OTHER_TENANT_ID)
    async with get_sessionmaker()() as s2:
        with pytest.raises(ApprovalNotFoundError):
            await approve_request(s2, pending.id, operator=other_op, params=params)


@pytest.mark.asyncio
async def test_reject_request_tenant_isolation(session: AsyncSession) -> None:
    """A reject from another tenant finds no request and changes nothing.

    The REST and MCP reject both call :func:`reject_request`. Even an Admin of
    the second tenant gets :class:`ApprovalNotFoundError`; the request stays
    pending in its own tenant and no decision audit row is written.
    """
    owner_op = _make_operator(tenant_id=_TENANT_ID)
    params: dict[str, Any] = {}

    pending = await create_pending_request(
        session,
        operator=owner_op,
        connector_id="vault-1.x",
        op_id="vault.kv.delete",
        target=None,
        params=params,
        params_hash=compute_params_hash(params),
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    other_admin = _make_operator(
        sub="other-tenant-admin", role=TenantRole.TENANT_ADMIN, tenant_id=_OTHER_TENANT_ID
    )
    async with get_sessionmaker()() as s2:
        with pytest.raises(ApprovalNotFoundError):
            await reject_request(s2, pending.id, operator=other_admin, reason="not mine")
        await s2.commit()

    async with get_sessionmaker()() as fresh:
        row = await fresh.get(ApprovalRequest, pending.id)
        decision_rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.decision")))
            .scalars()
            .all()
        )
    assert row is not None
    assert row.status == ApprovalRequestStatus.PENDING.value
    assert row.reviewed_by is None
    assert decision_rows == []


def test_queue_errors_are_the_errors_module_errors() -> None:
    """The queue gives back the very errors of its errors module.

    The errors live in ``_approval_queue/errors.py``. A second copy of a class
    would make ``except`` miss the error raised from the other module.
    """
    from meho_backplane.operations import approval_queue
    from meho_backplane.operations._approval_queue import errors

    moved = [name for name in vars(errors) if name[0].isupper() and name not in _ERRORS_IMPORTS]
    assert "ApprovalError" in moved
    assert "CANNOT_TELL" in moved
    for name in moved:
        assert getattr(approval_queue, name) is getattr(errors, name), name
        value = getattr(errors, name)
        if isinstance(value, type):
            assert issubclass(value, errors.ApprovalError), name


#: Names ``errors.py`` imports from other modules, not its own.
_ERRORS_IMPORTS = frozenset(
    {"AGENT_NEVER_APPROVES", "Final", "RIGHTS_CHANGE_REFUSAL", "RIGHTS_CHANGE_RULE"}
)


def test_moved_errors_keep_their_rule_and_text() -> None:
    """The errors keep the rule ids and texts they had in the queue module."""
    from meho_backplane.operations._approval_queue import errors
    from meho_backplane.operations.grant_approval import RIGHTS_CHANGE_REFUSAL, RIGHTS_CHANGE_RULE
    from meho_backplane.policy.fixed_rules import AGENT_NEVER_APPROVES

    request_id = uuid.uuid4()
    machine = errors.NonHumanApprovalError(operator_sub="agent-1", principal_kind="agent")
    assert machine.rule == f"floor:{AGENT_NEVER_APPROVES}"
    assert "approval is a human decision" in str(machine)
    rights = errors.RightsChangeApprovalError(request_id, operator_sub="op-1", role="operator")
    assert rights.rule == RIGHTS_CHANGE_RULE
    assert rights.reason_text == RIGHTS_CHANGE_REFUSAL
    unreadable = errors.ApprovalCardUnreadableError(request_id, operator_sub="op-1", role="admin")
    assert unreadable.reason_text == errors.CANNOT_TELL
    assert str(unreadable) == errors.CANNOT_TELL
    touch = errors.ApprovalTouchRequiredError(request_id)
    assert touch.touch_url == f"/ui/approvals/{request_id}/touch"


@pytest.mark.asyncio
async def test_other_tenant_approve_raises_the_errors_module_error(session: AsyncSession) -> None:
    """An approve from a second tenant raises the class of ``errors.py``, with the request id."""
    from meho_backplane.operations._approval_queue import errors

    params: dict[str, Any] = {}
    pending = await create_pending_request(
        session,
        operator=_make_operator(tenant_id=_TENANT_ID),
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=params,
        params_hash=compute_params_hash(params),
    )
    await session.commit()

    other_admin = _make_operator(
        sub="other-tenant-admin", role=TenantRole.TENANT_ADMIN, tenant_id=_OTHER_TENANT_ID
    )
    async with get_sessionmaker()() as s2:
        with pytest.raises(errors.ApprovalError) as caught:
            await approve_request(s2, pending.id, operator=other_admin, params=params)
    assert type(caught.value) is errors.ApprovalNotFoundError
    assert caught.value.request_id == pending.id


# ---------------------------------------------------------------------------
# reject_request
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_reject_request_flips_status(session: AsyncSession) -> None:
    """reject_request transitions the row to 'rejected'."""
    operator = _make_operator()
    params = {}
    params_hash = compute_params_hash(params)

    pending = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.delete",
        target=None,
        params=params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        updated = await reject_request(s2, pending.id, operator=operator, reason="too risky")
        await s2.commit()

    assert updated.status == ApprovalRequestStatus.REJECTED.value
    assert updated.reviewed_by == operator.sub
    assert updated.decided_at is not None


@pytest.mark.asyncio
async def test_reject_request_writes_decision_audit_row(session: AsyncSession) -> None:
    """reject_request writes one 'decision' audit row with decision='rejected'."""
    operator = _make_operator()
    params = {}
    params_hash = compute_params_hash(params)

    pending = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.delete",
        target=None,
        params=params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        await reject_request(s2, pending.id, operator=operator, reason="forbidden")
        await s2.commit()

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        decision_rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.decision")))
            .scalars()
            .all()
        )
    assert len(decision_rows) == 1
    assert decision_rows[0].status_code == 403
    assert decision_rows[0].payload["decision"] == "rejected"
    assert decision_rows[0].payload["reason"] == "forbidden"


@pytest.mark.asyncio
async def test_reject_request_raises_on_already_decided(session: AsyncSession) -> None:
    """Rejecting an already-rejected row raises ApprovalRequestAlreadyDecidedError."""
    operator = _make_operator()
    params = {}
    params_hash = compute_params_hash(params)

    pending = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.delete",
        target=None,
        params=params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        await reject_request(s2, pending.id, operator=operator)
        await s2.commit()

    async with get_sessionmaker()() as s3:
        with pytest.raises(ApprovalRequestAlreadyDecidedError):
            await reject_request(s3, pending.id, operator=operator)


# ---------------------------------------------------------------------------
# Role gate
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_read_only_operator_cannot_approve(session: AsyncSession) -> None:
    """read_only operator raises UnauthorizedApprovalError on approve."""
    owner_op = _make_operator()
    params = {}
    params_hash = compute_params_hash(params)

    pending = await create_pending_request(
        session,
        operator=owner_op,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=params,
        params_hash=params_hash,
    )
    await session.commit()

    read_only_op = _make_operator(role=TenantRole.READ_ONLY)
    async with get_sessionmaker()() as s2:
        with pytest.raises(UnauthorizedApprovalError):
            await approve_request(s2, pending.id, operator=read_only_op, params=params)


@pytest.mark.asyncio
async def test_read_only_operator_cannot_reject(session: AsyncSession) -> None:
    """read_only operator raises UnauthorizedApprovalError on reject."""
    owner_op = _make_operator()
    params = {}
    params_hash = compute_params_hash(params)

    pending = await create_pending_request(
        session,
        operator=owner_op,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=params,
        params_hash=params_hash,
    )
    await session.commit()

    read_only_op = _make_operator(role=TenantRole.READ_ONLY)
    async with get_sessionmaker()() as s2:
        with pytest.raises(UnauthorizedApprovalError):
            await reject_request(s2, pending.id, operator=read_only_op)


# ---------------------------------------------------------------------------
# Human-only decision gate — machine principals cannot decide (#289)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", [PrincipalKind.AGENT, PrincipalKind.SERVICE, PrincipalKind.RUNNER])
def test_check_reviewer_role_rejects_non_human_principal(kind: PrincipalKind) -> None:
    """A machine principal is refused by the service-layer reviewer gate (#289).

    Deciding a parked op is a human action (v0.1-spec §7). A machine
    principal — even one minted ``tenant_admin`` — is refused with
    :class:`NonHumanApprovalError` (a :class:`UnauthorizedApprovalError`
    subclass, so the routes still map it to 403). This is the transport-
    independent backstop behind the REST ``require_human_principal``
    dependency; the check keys on ``principal_kind``, not role or the
    ``approver`` capability.
    """
    machine = _make_operator(sub="machine-admin", role=TenantRole.TENANT_ADMIN, principal_kind=kind)
    with pytest.raises(NonHumanApprovalError) as excinfo:
        _check_reviewer_role(machine)
    assert excinfo.value.principal_kind == kind.value
    assert isinstance(excinfo.value, UnauthorizedApprovalError)


def test_check_reviewer_role_admits_human_operator() -> None:
    """A human operator (and a human read_only + approver) still passes (#289).

    The kind gate removes only machine principals; every human decision
    path is untouched — the ``operator`` role and the orthogonal
    ``approver`` capability (#3243) both clear the gate.
    """
    _check_reviewer_role(_make_operator(role=TenantRole.OPERATOR))
    _check_reviewer_role(_make_operator(role=TenantRole.READ_ONLY, approver=True))


# ---------------------------------------------------------------------------
# Approve-only capability — decoupled from dispatch (#3243)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_read_only_with_approver_cannot_reject(session: AsyncSession) -> None:
    """A Reader rejects nothing, also with the ``approver`` flag: the approve rule decides."""
    owner_op = _make_operator(sub="agent-requester")
    params = {"name": "test"}
    params_hash = compute_params_hash(params)

    pending = await create_pending_request(
        session,
        operator=owner_op,
        connector_id="vault-1.x",
        op_id="vault.kv.put",
        target=None,
        params=params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    approver_op = _make_operator(
        sub="approve-only-principal", role=TenantRole.READ_ONLY, approver=True
    )
    async with get_sessionmaker()() as s2:
        with pytest.raises(ApprovalGroupForbiddenError, match="approve:reader_never"):
            await reject_request(s2, pending.id, operator=approver_op)
    async with get_sessionmaker()() as fresh:
        row = await fresh.get(ApprovalRequest, pending.id)
    assert row is not None
    assert row.status == ApprovalRequestStatus.PENDING.value


@pytest.mark.asyncio
async def test_approver_still_cannot_self_approve(session: AsyncSession) -> None:
    """The ``sub``-keyed self-approval refusal is unchanged for an approver.

    Defense in depth (#1401) is *not* replaced by the approve-only role:
    even an ``approver`` principal cannot approve a request it parked. The
    requester and approver share a ``sub`` here, so the guard fires past
    the (now-passing) role check.
    """
    approver_op = _make_operator(
        sub="approve-only-principal", role=TenantRole.READ_ONLY, approver=True
    )
    params = {"name": "test"}
    params_hash = compute_params_hash(params)

    pending = await create_pending_request(
        session,
        operator=approver_op,
        connector_id="vault-1.x",
        op_id="vault.kv.put",
        target=None,
        params=params,
        params_hash=params_hash,
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        with pytest.raises(SelfApprovalForbiddenError):
            await approve_request(s2, pending.id, operator=approver_op, params=params)

    async with get_sessionmaker()() as s3:
        row = await s3.get(ApprovalRequest, pending.id)
        assert row is not None
        assert row.status == ApprovalRequestStatus.PENDING.value


# ---------------------------------------------------------------------------
# Self-approval guard (G11.7-T1 #1401)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_self_approval_forbidden_by_default(session: AsyncSession) -> None:
    """The requester may not approve their own request.

    The person who asked (``principal_sub``) gets
    :class:`SelfApprovalForbiddenError` (mapped to 403 at the route
    layer) when they try to approve it. The role check passes (the
    requester is an OPERATOR), so this isolates the requester != approver
    guard.
    """
    requester = _make_operator(sub="solo-operator", role=TenantRole.OPERATOR)
    params = {"name": "test"}
    params_hash = compute_params_hash(params)

    pending = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.put",
        target=None,
        params=params,
        params_hash=params_hash,
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        with pytest.raises(SelfApprovalForbiddenError):
            await approve_request(s2, pending.id, operator=requester, params=params)

    # The row stays pending — a refused self-approval is not a decision.
    async with get_sessionmaker()() as s3:
        row = await s3.get(ApprovalRequest, pending.id)
        assert row is not None
        assert row.status == ApprovalRequestStatus.PENDING.value


@pytest.mark.asyncio
async def test_a_person_rejects_their_own_request_that_they_may_approve(
    session: AsyncSession,
) -> None:
    """An Operator rejects their own ``caution`` request: the approve rule lets them decide it."""
    requester = _make_operator(sub="solo-operator", role=TenantRole.OPERATOR)
    params = {"name": "test"}
    params_hash = compute_params_hash(params)

    pending = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.put",
        target=None,
        params=params,
        params_hash=params_hash,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        row = await reject_request(s2, pending.id, operator=requester, reason="changed my mind")
        await s2.commit()
    assert row.status == ApprovalRequestStatus.REJECTED.value


async def _park_own_caution(
    session: AsyncSession, requester: Operator, *, effect: dict[str, Any]
) -> tuple[uuid.UUID, dict[str, Any]]:
    params = {"name": "test"}
    pending = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.put",
        target=None,
        params=params,
        params_hash=compute_params_hash(params),
        proposed_effect={
            "op_id": "vault.kv.put",
            "safety_level": "caution",
            "registered_level": "caution",
            **effect,
        },
    )
    await session.commit()
    return pending.id, params


@pytest.mark.asyncio
async def test_different_sub_approval_on_dangerous_tier_passes(
    session: AsyncSession,
) -> None:
    """A *different* admin approving a ``dangerous`` request is genuine four-eyes.

    The guard keys on the stable ``sub`` claim: a distinct reviewer clears
    the self-approval check. An admin may approve another person's
    ``dangerous`` change.
    """
    requester = _make_operator(sub="requester-sub", role=TenantRole.OPERATOR)
    params = {"name": "test"}
    params_hash = compute_params_hash(params)

    pending = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.delete",
        target=None,
        params=params,
        params_hash=params_hash,
        proposed_effect={
            "op_id": "vault.kv.delete",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
        },
    )
    await session.commit()

    approver = _make_operator(sub="approver-sub", role=TenantRole.TENANT_ADMIN)
    async with get_sessionmaker()() as s2:
        row = await approve_request(s2, pending.id, operator=approver, params=params)
        await s2.commit()
    assert row.status == ApprovalRequestStatus.APPROVED.value
    assert row.reviewed_by == approver.sub


# ---------------------------------------------------------------------------
# expire_stale_requests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_expire_stale_requests_transitions_past_deadline_rows(
    session: AsyncSession,
) -> None:
    """expire_stale_requests transitions past-expires_at rows to 'expired'."""
    operator = _make_operator()
    params = {}
    params_hash = compute_params_hash(params)

    past = datetime.now(UTC) - timedelta(hours=1)
    future = datetime.now(UTC) + timedelta(hours=1)

    pending_stale = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.expire-stale",
        target=None,
        params=params,
        params_hash=params_hash,
        expires_at=past,
    )
    pending_fresh = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.expire-fresh",
        target=None,
        params=params,
        params_hash=params_hash,
        expires_at=future,
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        expired = await expire_stale_requests(s2, operator=operator)
        await s2.commit()

    assert len(expired) == 1
    assert expired[0].id == pending_stale.id

    # Fresh row is still pending.
    async with get_sessionmaker()() as fresh:
        fresh_row = await fresh.get(ApprovalRequest, pending_fresh.id)
        assert fresh_row is not None
        assert fresh_row.status == ApprovalRequestStatus.PENDING.value

        stale_row = await fresh.get(ApprovalRequest, pending_stale.id)
        assert stale_row is not None
        assert stale_row.status == ApprovalRequestStatus.EXPIRED.value


@pytest.mark.asyncio
async def test_expire_stale_requests_writes_decision_audit_rows(
    session: AsyncSession,
) -> None:
    """expire_stale_requests writes one 'decision' audit row per expired request."""
    operator = _make_operator()
    past = datetime.now(UTC) - timedelta(minutes=5)

    await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.expire-audit",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
        expires_at=past,
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        await expire_stale_requests(s2, operator=operator)
        await s2.commit()

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        decision_rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.decision")))
            .scalars()
            .all()
        )
    assert len(decision_rows) == 1
    assert decision_rows[0].payload["decision"] == "expired"
    assert decision_rows[0].status_code == 410


@pytest.mark.asyncio
async def test_expire_stale_requests_respects_tenant_isolation(
    session: AsyncSession,
) -> None:
    """expire_stale_requests only touches rows owned by the operator's tenant."""
    op_a = _make_operator(tenant_id=_TENANT_ID)
    op_b = _make_operator(tenant_id=_OTHER_TENANT_ID)
    past = datetime.now(UTC) - timedelta(hours=1)

    pending_a = await create_pending_request(
        session,
        operator=op_a,
        connector_id="vault-1.x",
        op_id="vault.kv.expire-a",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
        expires_at=past,
    )
    await session.commit()

    # Expire with op_b's tenant -- should not touch op_a's row.
    async with get_sessionmaker()() as s2:
        expired = await expire_stale_requests(s2, operator=op_b)
        await s2.commit()

    assert len(expired) == 0

    async with get_sessionmaker()() as fresh:
        row = await fresh.get(ApprovalRequest, pending_a.id)
        assert row is not None
        assert row.status == ApprovalRequestStatus.PENDING.value


@pytest.mark.asyncio
async def test_expire_stale_requests_exposes_decision_audit_id(
    session: AsyncSession,
) -> None:
    """Each expired row exposes the real expiry decision audit row id.

    #1114 follow-up to T4: expiry is the fourth lifecycle transition. The
    function exposes ``request._audit_id`` (the real decision row's
    primary key) so the caller can find that row **after commit**.
    """
    operator = _make_operator()
    past = datetime.now(UTC) - timedelta(hours=1)

    pending = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.expire-broadcast",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
        expires_at=past,
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        expired = await expire_stale_requests(s2, operator=operator)
        await s2.commit()

    assert len(expired) == 1
    assert expired[0].id == pending.id
    decision_audit_id: uuid.UUID = expired[0]._audit_id  # type: ignore[attr-defined]
    assert isinstance(decision_audit_id, uuid.UUID)

    # The audit_log row at that id exists and is the expiry decision row.
    async with get_sessionmaker()() as fresh:
        audited = await fresh.get(AuditLog, decision_audit_id)
        assert audited is not None
        assert audited.path == "approval.decision"
        assert audited.status_code == 410
        assert audited.payload["decision"] == "expired"


# ---------------------------------------------------------------------------
# Approval-TTL: park-time expires_at stamping + bounding (#2322)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_pending_request_stamps_default_expires_at(
    session: AsyncSession,
) -> None:
    """A parked row with no caller deadline defaults to created_at + APPROVAL_DEFAULT_TTL."""
    operator = _make_operator()
    request = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.ttl-default",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
    )
    await session.commit()

    assert request.expires_at is not None
    ttl = timedelta(seconds=get_settings().approval_default_ttl_seconds)
    # Deadline is created_at + the configured default TTL (allow a small
    # clock-skew window between the two _now() reads).
    assert abs((request.expires_at - request.created_at) - ttl) < timedelta(seconds=2)


@pytest.mark.asyncio
async def test_create_pending_request_caps_over_long_override(
    session: AsyncSession,
) -> None:
    """A caller deadline longer than the ceiling is capped at created_at + default TTL."""
    operator = _make_operator()
    ttl = timedelta(seconds=get_settings().approval_default_ttl_seconds)
    over_long = datetime.now(UTC) + ttl + timedelta(days=30)

    request = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.ttl-cap",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
        expires_at=over_long,
    )
    await session.commit()

    assert request.expires_at is not None
    assert request.expires_at < over_long
    # Capped to the ceiling (created_at + default TTL), not the caller value.
    assert abs((request.expires_at - request.created_at) - ttl) < timedelta(seconds=2)


@pytest.mark.asyncio
async def test_create_pending_request_honours_shorter_override(
    session: AsyncSession,
) -> None:
    """A caller deadline shorter than the ceiling is respected as-is."""
    operator = _make_operator()
    shorter = datetime.now(UTC) + timedelta(hours=1)

    request = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.ttl-short",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
        expires_at=shorter,
    )
    await session.commit()

    assert request.expires_at == shorter


@pytest.mark.asyncio
async def test_expire_stale_requests_coalesces_legacy_null_expiry(
    session: AsyncSession,
) -> None:
    """With default_ttl, a legacy null-expires_at row past created_at+TTL ages out.

    Rows parked before #2322 carry ``expires_at IS NULL``. The sweeper
    passes ``default_ttl`` so they are coalesced against
    ``created_at + default_ttl`` and expired once that deadline passes;
    the null deadline is backfilled to the coalesced value.
    """
    operator = _make_operator()
    ttl = timedelta(days=14)

    # A legacy row: null expiry, created 15 days ago (past created_at + 14d).
    old = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.legacy-old",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
    )
    # A legacy row: null expiry, created 1 day ago (still within the TTL).
    recent = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.legacy-recent",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
    )
    await session.commit()

    # Rewrite both to the pre-#2322 shape (null expiry) with backdated created_at.
    async with get_sessionmaker()() as setup:
        old_row = await setup.get(ApprovalRequest, old.id)
        recent_row = await setup.get(ApprovalRequest, recent.id)
        assert old_row is not None and recent_row is not None
        old_row.expires_at = None
        old_row.created_at = datetime.now(UTC) - timedelta(days=15)
        recent_row.expires_at = None
        recent_row.created_at = datetime.now(UTC) - timedelta(days=1)
        await setup.commit()

    async with get_sessionmaker()() as s2:
        expired = await expire_stale_requests(s2, operator=operator, default_ttl=ttl)
        await s2.commit()

    assert [r.id for r in expired] == [old.id]

    async with get_sessionmaker()() as fresh:
        old_final = await fresh.get(ApprovalRequest, old.id)
        recent_final = await fresh.get(ApprovalRequest, recent.id)
        assert old_final is not None and recent_final is not None
        assert old_final.status == ApprovalRequestStatus.EXPIRED.value
        # Backfilled deadline == created_at + default TTL.
        assert old_final.expires_at is not None
        assert abs((old_final.expires_at - old_final.created_at) - ttl) < timedelta(seconds=2)
        # The still-within-TTL legacy row is untouched.
        assert recent_final.status == ApprovalRequestStatus.PENDING.value
        assert recent_final.expires_at is None


@pytest.mark.asyncio
async def test_expire_stale_requests_without_default_ttl_ignores_null_rows(
    session: AsyncSession,
) -> None:
    """The historical contract: with no default_ttl, null-expiry rows are never swept."""
    operator = _make_operator()
    row = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.legacy-ignored",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
    )
    await session.commit()

    async with get_sessionmaker()() as setup:
        r = await setup.get(ApprovalRequest, row.id)
        assert r is not None
        r.expires_at = None
        r.created_at = datetime.now(UTC) - timedelta(days=999)
        await setup.commit()

    async with get_sessionmaker()() as s2:
        expired = await expire_stale_requests(s2, operator=operator)
        await s2.commit()

    assert expired == []
    async with get_sessionmaker()() as fresh:
        final = await fresh.get(ApprovalRequest, row.id)
        assert final is not None
        assert final.status == ApprovalRequestStatus.PENDING.value


@pytest.mark.asyncio
async def test_expired_run_bound_request_cannot_be_approved(
    session: AsyncSession,
) -> None:
    """An expired run-bound request is terminal — it cannot be approved or resumed (#2293).

    Pins that once the TTL sweep flips a pending run-bound request to
    ``expired``, no approval surface can revive it: ``approve_request``
    hits the already-decided guard, so the op is never claimed or
    re-dispatched.
    """
    requester = _make_operator(sub="agent-requester")
    reviewer = _make_operator(sub="human-reviewer", principal_kind=PrincipalKind.USER)
    past = datetime.now(UTC) - timedelta(hours=1)

    request = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.expired-resume",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
        run_id=uuid.uuid4(),
        expires_at=past,
    )
    await session.commit()

    async with get_sessionmaker()() as s2:
        expired = await expire_stale_requests(s2, operator=requester)
        await s2.commit()
    assert [r.id for r in expired] == [request.id]

    async with get_sessionmaker()() as approve_session:
        with pytest.raises(ApprovalRequestAlreadyDecidedError):
            await approve_request(approve_session, request.id, operator=reviewer)


# ---------------------------------------------------------------------------
# decision-time deadline gate (security F12 / #274) — approve refuses an
# overdue pending row WITHOUT waiting for the background expiry sweep.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_approve_refuses_overdue_pending_without_sweep(
    session: AsyncSession,
) -> None:
    """An overdue pending row cannot be approved even if the sweep never ran (F12).

    The row is left ``pending`` (the sweep never runs in this test), yet its
    ``expires_at`` is in the past. ``approve_request`` checks the deadline at
    decision time and refuses with :class:`ApprovalRequestExpiredError`, so a
    delayed or failing expiry sweeper can never leave an overdue intent
    approvable. The row stays ``pending`` for the sweeper to transition
    later — the approval is refused, not the transition performed.
    """
    requester = _make_operator(sub="agent-requester", principal_kind=PrincipalKind.AGENT)
    reviewer = _make_operator(sub="human-reviewer", principal_kind=PrincipalKind.USER)
    past = datetime.now(UTC) - timedelta(hours=1)

    request = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.overdue",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
        expires_at=past,
    )
    await session.commit()

    async with get_sessionmaker()() as approve_session:
        with pytest.raises(ApprovalRequestExpiredError):
            await approve_request(approve_session, request.id, operator=reviewer)

    # No sweep ran — the row is still pending, only the approval was refused.
    async with get_sessionmaker()() as check:
        row = await check.get(ApprovalRequest, request.id)
        assert row is not None
        assert row.status == ApprovalRequestStatus.PENDING.value


@pytest.mark.asyncio
async def test_approve_refuses_overdue_legacy_null_expiry(
    session: AsyncSession,
) -> None:
    """A legacy null-``expires_at`` row past ``created_at + default_ttl`` is refused (F12).

    Pre-#2322 rows carry ``expires_at IS NULL``. The decision-time gate
    coalesces the deadline against ``created_at + APPROVAL_DEFAULT_TTL`` — the
    same rule the sweep predicate uses — so such a row aged past the default
    TTL is refused on the approve path exactly as the sweep would expire it.
    """
    requester = _make_operator(sub="agent-requester", principal_kind=PrincipalKind.AGENT)
    reviewer = _make_operator(sub="human-reviewer", principal_kind=PrincipalKind.USER)

    request = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.legacy-null",
        target=None,
        params={},
        params_hash=compute_params_hash({}),
    )
    await session.commit()

    # Reshape the row into the pre-#2322 legacy shape: null deadline, created
    # further back than the configured default TTL.
    ttl_seconds = get_settings().approval_default_ttl_seconds
    async with get_sessionmaker()() as reshape:
        row = await reshape.get(ApprovalRequest, request.id)
        assert row is not None
        row.expires_at = None
        row.created_at = datetime.now(UTC) - timedelta(seconds=ttl_seconds + 3600)
        await reshape.commit()

    async with get_sessionmaker()() as approve_session:
        with pytest.raises(ApprovalRequestExpiredError):
            await approve_request(approve_session, request.id, operator=reviewer)


@pytest.mark.asyncio
async def test_approve_allows_request_within_deadline(
    session: AsyncSession,
) -> None:
    """A pending row still inside its deadline approves normally (F12 regression).

    The deadline gate must not refuse a row whose ``expires_at`` is in the
    future — the default-TTL park is approvable throughout its window.
    """
    requester = _make_operator(sub="agent-requester", principal_kind=PrincipalKind.AGENT)
    reviewer = _make_operator(sub="human-reviewer", principal_kind=PrincipalKind.USER)
    await give_agent_a_known_person(_TENANT_ID, "agent-requester")
    params = {"key": "value"}

    request = await create_pending_request(
        session,
        operator=requester,
        connector_id="vault-1.x",
        op_id="vault.kv.in-window",
        target=None,
        params=params,
        params_hash=compute_params_hash(params),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()

    async with get_sessionmaker()() as approve_session:
        decided = await approve_request(
            approve_session, request.id, operator=reviewer, params=params
        )
        await approve_session.commit()

    assert decided.status == ApprovalRequestStatus.APPROVED.value


@pytest.mark.asyncio
async def test_claim_resume_requires_approved_status() -> None:
    """The execution claim latches only an ``approved`` row (F12 / #274, AC4).

    ``claim_resume`` carries ``status = 'approved'`` in its conditional
    UPDATE, so a pending, rejected, or expired row can never be claimed for
    execution — no execution can follow a losing/rejected transition. An
    approved row is still latched exactly once (the single-resumer invariant
    is preserved).
    """
    from meho_backplane.operations.approval_queue import claim_resume

    operator = _make_operator(sub="agent-claim-status", principal_kind=PrincipalKind.AGENT)

    # Pending: not claimable.
    pending = await _commit_pending(operator=operator, op_id="vault.kv.claim-pending")
    assert await claim_resume(pending.id) is False
    assert await _reload_resumed_at(pending.id) is None

    # Rejected: not claimable.
    rejected = await _commit_pending(operator=operator, op_id="vault.kv.claim-rejected")
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, rejected.id)
        assert row is not None
        row.status = ApprovalRequestStatus.REJECTED.value
        await s.commit()
    assert await claim_resume(rejected.id) is False

    # Expired: not claimable.
    expired = await _commit_pending(operator=operator, op_id="vault.kv.claim-expired")
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, expired.id)
        assert row is not None
        row.status = ApprovalRequestStatus.EXPIRED.value
        await s.commit()
    assert await claim_resume(expired.id) is False

    # Approved: claimable exactly once.
    approved = await _commit_pending(
        operator=operator, op_id="vault.kv.claim-approved", approved=True
    )
    assert await claim_resume(approved.id) is True
    assert await _reload_resumed_at(approved.id) is not None
    assert await claim_resume(approved.id) is False


# ---------------------------------------------------------------------------
# pause → approve → resume → execute (integration-style)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pause_approve_resume_execute(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Full pause → approve → resume → execute path via the dispatcher.

    Drives the dispatcher with a ``requires_approval=True`` typed op:

    1. First dispatch: policy gate fires → pending row created → result
       is ``awaiting_approval``.
    2. approve_request: row flips to ``approved`` + decision audit row.
    3. Second dispatch (re-dispatch via approve route logic): op executes
       normally → result is ``ok``.
    """
    from unittest.mock import AsyncMock

    from meho_backplane.connectors.base import Connector
    from meho_backplane.connectors.registry import clear_registry, register_connector_v2
    from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
    from meho_backplane.operations import (
        dispatch,
        register_typed_operation,
        reset_dispatcher_caches,
    )

    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()

    reset_dispatcher_caches()
    clear_registry()

    class _OkConnector(Connector):
        product = "apptest"
        version = "1.x"
        impl_id = "apptest"
        priority = 10

        async def fingerprint(self, host: str, port: int | None) -> FingerprintResult:
            return FingerprintResult(
                probe=ProbeResult(reachable=True, probe_method="none"),
                product="apptest",
                version="1.x",
            )

        async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
            raise NotImplementedError

        async def execute(  # type: ignore[override]
            self,
            target: Any,
            op_id: str,
            params: dict[str, Any],
        ) -> Any:
            # Typed op: the registered handler does the work, not this.
            raise NotImplementedError

    register_connector_v2(
        product="apptest",
        version="",
        impl_id="",
        cls=_OkConnector,
    )

    stub_emb = AsyncMock()
    stub_emb.encode_one.return_value = [0.1] * 384
    stub_emb.encode.return_value = [[0.1] * 384]
    stub_emb.dimension = 384

    await register_typed_operation(
        product="apptest",
        version="1.x",
        impl_id="apptest",
        op_id="apptest.op",
        handler=_approval_test_ok_handler,
        summary="Test op requiring approval.",
        description="Test.",
        parameter_schema={"type": "object"},
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_emb,
    )

    operator = _make_operator(sub="agent-run-sub")

    class _FakeTarget:
        product = "apptest"
        id = uuid.UUID("00000000-0000-0000-0000-000000000001")

    target = _FakeTarget()
    params = {"x": 42}

    # Step 1: first dispatch → awaiting_approval.
    result1 = await dispatch(
        operator=operator,
        connector_id="apptest-1.x",
        op_id="apptest.op",
        target=target,
        params=params,
    )
    assert result1.status == "awaiting_approval"
    approval_request_id = uuid.UUID(result1.extras["approval_request_id"])

    # Step 2: approve the request. A distinct human reviewer approves —
    # the requester (the agent run) may not approve its own request
    # (self-approval guard, G11.7-T1 #1401).
    reviewer = _make_operator(sub="human-reviewer-sub", principal_kind=PrincipalKind.USER)
    async with get_sessionmaker()() as s:
        row = await approve_request(s, approval_request_id, operator=reviewer, params=params)
        await s.commit()
    assert row.status == ApprovalRequestStatus.APPROVED.value

    # Step 3: re-dispatch the approved op via the bypass the approval route
    # uses (``_approved=True``). The descriptor still has
    # requires_approval=True, so a naive re-dispatch would re-queue; the
    # bypass — set only after a human approval — skips the gate so the op
    # actually executes (#817 DoD: "approval runs the original dispatch").
    result2 = await dispatch(
        operator=operator,
        connector_id="apptest-1.x",
        op_id="apptest.op",
        target=target,
        params=params,
        _approved=True,
    )
    assert result2.status == "ok"

    reset_dispatcher_caches()
    clear_registry()


@pytest.mark.asyncio
async def test_work_ref_inherited_through_park_approve_redispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """work_ref survives park → decide → re-dispatch onto every audit row.

    work_ref I2-T1 #1659 AC3: a USER op parked under a bound work_ref,
    approved by a different operator and re-dispatched via the shared
    :func:`resume_dispatch_after_approval` helper, stamps the same
    ``work_ref`` onto the decision audit row AND the re-dispatched op's
    DISPATCH audit row — even though the approving / resuming task has no
    work_ref bound on its own ContextVar.
    """
    from unittest.mock import AsyncMock

    from meho_backplane.connectors.base import Connector
    from meho_backplane.connectors.registry import clear_registry, register_connector_v2
    from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
    from meho_backplane.operations import (
        dispatch,
        register_typed_operation,
        reset_dispatcher_caches,
    )
    from meho_backplane.operations.approval_queue import resume_dispatch_after_approval

    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()

    reset_dispatcher_caches()
    clear_registry()

    class _OkConnector(Connector):
        product = "reftest"
        version = "1.x"
        impl_id = "reftest"
        priority = 10

        async def fingerprint(self, host: str, port: int | None) -> FingerprintResult:
            return FingerprintResult(
                probe=ProbeResult(reachable=True, probe_method="none"),
                product="reftest",
                version="1.x",
            )

        async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
            raise NotImplementedError

        async def execute(  # type: ignore[override]
            self, target: Any, op_id: str, params: dict[str, Any]
        ) -> Any:
            raise NotImplementedError

    register_connector_v2(product="reftest", version="", impl_id="", cls=_OkConnector)

    stub_emb = AsyncMock()
    stub_emb.encode_one.return_value = [0.1] * 384
    stub_emb.encode.return_value = [[0.1] * 384]
    stub_emb.dimension = 384

    await register_typed_operation(
        product="reftest",
        version="1.x",
        impl_id="reftest",
        op_id="reftest.op",
        handler=_approval_test_ok_handler,
        summary="Test op requiring approval.",
        description="Test.",
        parameter_schema={"type": "object"},
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_emb,
    )

    work_ref = "gh:evoila/meho#1659"
    requester = _make_operator(sub="human-requester", principal_kind=PrincipalKind.USER)
    params = {"x": 7}

    # Step 1: park the op under a bound work_ref.
    token = work_ref_var.set(work_ref)
    try:
        result1 = await dispatch(
            operator=requester,
            connector_id="reftest-1.x",
            op_id="reftest.op",
            target=None,
            params=params,
        )
    finally:
        work_ref_var.reset(token)
    assert result1.status == "awaiting_approval"
    approval_request_id = uuid.UUID(result1.extras["approval_request_id"])

    # Step 2: a different operator approves — its task has no work_ref
    # bound, so the decision audit row must source the ref from the row.
    reviewer = _make_operator(sub="human-reviewer", principal_kind=PrincipalKind.USER)
    assert work_ref_var.get() is None
    async with get_sessionmaker()() as s:
        approved = await approve_request(s, approval_request_id, operator=reviewer)
        await s.commit()
    assert approved.work_ref == work_ref

    # Step 3: re-dispatch via the shared resume helper (var still unset on
    # this task). The helper re-binds the row's work_ref around dispatch.
    assert work_ref_var.get() is None
    result2 = await resume_dispatch_after_approval(operator=reviewer, request=approved)
    assert result2.status == "ok"
    # The re-bind is scoped: the var is reset after the re-dispatch.
    assert work_ref_var.get() is None

    # Assert: the decision audit row AND the re-dispatched DISPATCH audit
    # row both carry the work_ref.
    async with get_sessionmaker()() as fresh:
        decision_row = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.decision")))
            .scalars()
            .one()
        )
        dispatch_rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.method != "APPROVAL")))
            .scalars()
            .all()
        )
    assert decision_row.work_ref == work_ref
    assert dispatch_rows, "expected a re-dispatched DISPATCH audit row"
    assert all(r.work_ref == work_ref for r in dispatch_rows)

    reset_dispatcher_caches()
    clear_registry()


# ---------------------------------------------------------------------------
# Human principal: queue (not hard-deny) + resume with explicit target
# (G11.7-T1 #1401, integration-style)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_human_requires_approval_queues_not_denies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A USER principal hitting requires_approval is queued, not denied (AC1).

    Pre-G11.7 the policy gate hard-denied a human/service principal on a
    ``requires_approval`` op (``status=denied``). This drives the full
    round-trip for a USER principal:

    1. First dispatch → ``awaiting_approval`` (queued + resumable), NOT
       ``denied``.
    2. A distinct human reviewer approves the parked request.
    3. The approve re-dispatch (``_approved=True``) re-hydrates the
       stored target by id and runs the op — the handler reads
       ``target.name``, proving the resume target resolved (AC3) rather
       than passing ``None``.
    """
    from unittest.mock import AsyncMock

    from meho_backplane.connectors.base import Connector
    from meho_backplane.connectors.registry import clear_registry, register_connector_v2
    from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
    from meho_backplane.db.models import Target as TargetORM
    from meho_backplane.operations import (
        dispatch,
        register_typed_operation,
        reset_dispatcher_caches,
    )
    from meho_backplane.targets.resolver import resolve_target_by_id

    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()

    reset_dispatcher_caches()
    clear_registry()

    class _OkConnector(Connector):
        product = "humantest"
        version = "1.x"
        impl_id = "humantest"
        priority = 10

        async def fingerprint(self, host: str, port: int | None) -> FingerprintResult:
            return FingerprintResult(
                probe=ProbeResult(reachable=True, probe_method="none"),
                product="humantest",
                version="1.x",
            )

        async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
            raise NotImplementedError

        async def execute(  # type: ignore[override]
            self, target: Any, op_id: str, params: dict[str, Any]
        ) -> Any:
            raise NotImplementedError

    register_connector_v2(product="humantest", version="", impl_id="", cls=_OkConnector)

    stub_emb = AsyncMock()
    stub_emb.encode_one.return_value = [0.1] * 384
    stub_emb.encode.return_value = [[0.1] * 384]
    stub_emb.dimension = 384

    await register_typed_operation(
        product="humantest",
        version="1.x",
        impl_id="humantest",
        op_id="humantest.write",
        handler=_approval_test_target_reading_handler,
        summary="Write op requiring approval.",
        description="Test.",
        parameter_schema={"type": "object"},
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_emb,
    )

    # Persist a real Target row so resolve_target_by_id can re-hydrate it
    # on the resume re-dispatch.
    target_id = uuid.uuid4()
    async with get_sessionmaker()() as s:
        s.add(
            TargetORM(
                id=target_id,
                tenant_id=_TENANT_ID,
                name="prod-vault",
                product="humantest",
                host="vault.prod.invalid",
                aliases=[],
            )
        )
        await s.commit()

    # The operator who runs the op is a *human* (USER) principal.
    requester = _make_operator(sub="ops-human", principal_kind=PrincipalKind.USER)

    class _Target:
        product = "humantest"
        id = target_id
        name = "prod-vault"

    params = {"path": "secret/db"}

    # Step 1: human dispatch → awaiting_approval (NOT denied).
    result1 = await dispatch(
        operator=requester,
        connector_id="humantest-1.x",
        op_id="humantest.write",
        target=_Target(),
        params=params,
    )
    assert result1.status == "awaiting_approval", result1.error
    assert result1.status != "denied"
    approval_request_id = uuid.UUID(result1.extras["approval_request_id"])

    # The pending row stored the target_id for the resume path.
    async with get_sessionmaker()() as s:
        pending_row = await s.get(ApprovalRequest, approval_request_id)
        assert pending_row is not None
        assert pending_row.target_id == target_id

    # Step 2: a distinct human reviewer approves.
    reviewer = _make_operator(sub="ops-reviewer", principal_kind=PrincipalKind.USER)
    async with get_sessionmaker()() as s:
        row = await approve_request(s, approval_request_id, operator=reviewer, params=params)
        await s.commit()
    assert row.status == ApprovalRequestStatus.APPROVED.value

    # Step 3: resume — re-hydrate the target by id and re-dispatch. The
    # handler reads target.name, so a None target would crash the op.
    async with get_sessionmaker()() as s:
        with bound_target_view(WHOLE_TENANT):
            resolved = await resolve_target_by_id(s, _TENANT_ID, row.target_id)
    assert resolved is not None
    assert resolved.name == "prod-vault"

    result2 = await dispatch(
        operator=reviewer,
        connector_id="humantest-1.x",
        op_id="humantest.write",
        target=resolved,
        params=params,
        _approved=True,
    )
    assert result2.status == "ok", result2.error
    assert result2.result is not None
    assert result2.result["target_name"] == "prod-vault"  # type: ignore[index]

    reset_dispatcher_caches()
    clear_registry()


# ---------------------------------------------------------------------------
# pause → reject → abort (integration-style)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pause_reject_abort(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Full pause → reject → abort path.

    A ``requires_approval`` dispatch parks → reviewer rejects → row is
    ``rejected``; a second audit row (decision) exists; the original op
    is not executed.
    """
    from unittest.mock import AsyncMock

    from meho_backplane.connectors.base import Connector
    from meho_backplane.connectors.registry import clear_registry, register_connector_v2
    from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
    from meho_backplane.operations import (
        dispatch,
        register_typed_operation,
        reset_dispatcher_caches,
    )

    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()

    reset_dispatcher_caches()
    clear_registry()

    class _TrackingConnector(Connector):
        product = "rejecttest"
        version = "1.x"
        impl_id = "rejecttest"
        priority = 10

        async def fingerprint(self, host: str, port: int | None) -> FingerprintResult:
            return FingerprintResult(
                probe=ProbeResult(reachable=True, probe_method="none"),
                product="rejecttest",
                version="1.x",
            )

    register_connector_v2(
        product="rejecttest",
        version="",
        impl_id="",
        cls=_TrackingConnector,
    )

    stub_emb = AsyncMock()
    stub_emb.encode_one.return_value = [0.1] * 384
    stub_emb.encode.return_value = [[0.1] * 384]
    stub_emb.dimension = 384

    await register_typed_operation(
        product="rejecttest",
        version="1.x",
        impl_id="rejecttest",
        op_id="rejecttest.op",
        handler=_approval_test_dangerous_handler,
        summary="Dangerous.",
        description="Test.",
        parameter_schema={"type": "object"},
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_emb,
    )

    operator = _make_operator(sub="reject-agent")
    params = {"target": "vm-1"}

    # Step 1: dispatch → pending.
    result1 = await dispatch(
        operator=operator,
        connector_id="rejecttest-1.x",
        op_id="rejecttest.op",
        target=None,
        params=params,
    )
    assert result1.status == "awaiting_approval"
    approval_request_id = uuid.UUID(result1.extras["approval_request_id"])

    # Step 2: reject the request.
    async with get_sessionmaker()() as s:
        row = await reject_request(s, approval_request_id, operator=operator, reason="too risky")
        await s.commit()

    assert row.status == ApprovalRequestStatus.REJECTED.value

    # Verify two audit rows: request + decision.
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        req_rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.request")))
            .scalars()
            .all()
        )
        dec_rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.decision")))
            .scalars()
            .all()
        )
    assert len(req_rows) == 1
    assert len(dec_rows) == 1
    assert dec_rows[0].payload["decision"] == "rejected"
    assert dec_rows[0].payload["reason"] == "too risky"

    reset_dispatcher_caches()
    clear_registry()


# ---------------------------------------------------------------------------
# #1503 — parked direct operator op approved via /decide or MCP by-id is
# re-dispatched using the stored params (execute-after-approve on every
# surface, not only REST /approve). Must NOT double-execute an agent-run
# request (the in-process agent runtime resumes those itself).
# ---------------------------------------------------------------------------


async def _register_recording_requires_approval_op(monkeypatch: pytest.MonkeyPatch) -> None:
    """Register a ``requires_approval`` typed op backed by the recording handler.

    Shared setup for the #1503 surface tests: a clean registry and one
    ``rectest.write`` op whose handler appends to ``_RECORDED_EXECUTIONS``
    so a test can assert the approved op ran exactly once.
    """
    from unittest.mock import AsyncMock

    from meho_backplane.connectors.base import Connector
    from meho_backplane.connectors.registry import register_connector_v2
    from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
    from meho_backplane.operations import register_typed_operation

    class _RecConnector(Connector):
        product = "rectest"
        version = "1.x"
        impl_id = "rectest"
        priority = 10

        async def fingerprint(self, host: str, port: int | None) -> FingerprintResult:
            return FingerprintResult(
                probe=ProbeResult(reachable=True, probe_method="none"),
                product="rectest",
                version="1.x",
            )

        async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
            raise NotImplementedError

        async def execute(  # type: ignore[override]
            self, target: Any, op_id: str, params: dict[str, Any]
        ) -> Any:
            raise NotImplementedError

    register_connector_v2(product="rectest", version="", impl_id="", cls=_RecConnector)

    stub_emb = AsyncMock()
    stub_emb.encode_one.return_value = [0.1] * 384
    stub_emb.encode.return_value = [[0.1] * 384]
    stub_emb.dimension = 384

    await register_typed_operation(
        product="rectest",
        version="1.x",
        impl_id="rectest",
        op_id="rectest.write",
        handler=_approval_test_recording_handler,
        summary="Direct write op requiring approval.",
        description="Test.",
        parameter_schema={"type": "object"},
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_emb,
    )


@pytest.mark.asyncio
async def test_decide_approve_redispatches_direct_op_with_stored_params(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A parked direct op approved via ``/decide`` executes once (#1503, AC1+AC2).

    1. A human operator dispatches a ``requires_approval`` op directly →
       parked (``awaiting_approval``); the row stores the original params.
    2. A distinct operator approves via the ``/decide`` REST route (by id
       alone, no params in-band).
    3. ``/decide`` re-dispatches using the **stored** params → the handler
       runs exactly once and the response carries the dispatch outcome.
    """
    from meho_backplane.api.v1.approvals import DecideRequestBody, decide_approval_request
    from meho_backplane.connectors.registry import clear_registry
    from meho_backplane.operations import dispatch, reset_dispatcher_caches

    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()

    _RECORDED_EXECUTIONS.clear()
    reset_dispatcher_caches()
    clear_registry()
    await _register_recording_requires_approval_op(monkeypatch)

    requester = _make_operator(sub="ops-human", principal_kind=PrincipalKind.USER)
    params = {"path": "secret/db", "value": "s3cr3t"}

    # Step 1: direct dispatch → parked.
    result1 = await dispatch(
        operator=requester,
        connector_id="rectest-1.x",
        op_id="rectest.write",
        target=None,
        params=params,
    )
    assert result1.status == "awaiting_approval", result1.error
    approval_request_id = uuid.UUID(result1.extras["approval_request_id"])
    assert _RECORDED_EXECUTIONS == [], "op must not run while parked"

    # The row persisted the original params + has no run_id (direct op).
    async with get_sessionmaker()() as s:
        pending = await s.get(ApprovalRequest, approval_request_id)
        assert pending is not None
        assert pending.run_id is None
        assert pending.params == params

    # Step 2+3: a distinct operator decides "approved" via /decide.
    reviewer = _make_operator(sub="ops-reviewer", principal_kind=PrincipalKind.USER)
    response = await decide_approval_request(
        approval_request_id,
        DecideRequestBody(decision="approved"),
        Request({"type": "http", "headers": []}),
        operator=reviewer,
    )

    assert response.decision == "approved"
    assert response.dispatch_status == "ok", response.dispatch_error
    assert response.dispatch_op_id == "rectest.write"
    # Executed exactly once, with the stored params (not re-supplied).
    assert len(_RECORDED_EXECUTIONS) == 1
    assert _RECORDED_EXECUTIONS[0]["params"] == params

    # The row is terminal (approved) — a second decide cannot double-execute.
    async with get_sessionmaker()() as s:
        decided = await s.get(ApprovalRequest, approval_request_id)
        assert decided is not None
        assert decided.status == ApprovalRequestStatus.APPROVED.value

    reset_dispatcher_caches()
    clear_registry()


# NOTE (#3155): the MCP-approve twin of the ``/decide`` direct-op
# stored-params test was removed with the MCP approve tool — approving a
# parked operation is human-only now (console/CLI), with no
# ``meho_approvals_approve`` handler. The #1503 AC1 re-dispatch-with-stored-
# params behaviour stays covered by
# ``test_decide_approve_redispatches_direct_op_with_stored_params`` on the
# ``/decide`` REST surface that still exists.


async def _park_agent_run_request(monkeypatch: pytest.MonkeyPatch) -> uuid.UUID:
    """Register the recording op + commit an agent-run (run_id set) parked row."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()

    _RECORDED_EXECUTIONS.clear()
    from meho_backplane.operations import reset_dispatcher_caches

    reset_dispatcher_caches()
    from meho_backplane.connectors.registry import clear_registry

    clear_registry()
    await _register_recording_requires_approval_op(monkeypatch)

    # Park an agent-run request directly (run_id set) — the realistic shape
    # the agent runtime parks via the contextvar.
    requester = _make_operator(sub="agent-run-sub", principal_kind=PrincipalKind.AGENT)
    await give_agent_a_known_person(_TENANT_ID, "agent-run-sub")
    params = {"path": "secret/agent"}
    async with get_sessionmaker()() as s:
        pending = await create_pending_request(
            s,
            operator=requester,
            connector_id="rectest-1.x",
            op_id="rectest.write",
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
            run_id=uuid.uuid4(),
            # As the park stamps it: the op leaves out facts, so the floor of the open
            # row lifts the level in force to dangerous; the row's own level is caution.
            proposed_effect={"safety_level": "dangerous", "registered_level": "caution"},
        )
        await s.commit()
    return pending.id


@pytest.mark.asyncio
async def test_decide_redispatches_agent_run_request_when_claim_free(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """/decide re-dispatches an agent-run approval on a free claim (#2293).

    The waiter-gone fallback (AC3). Before #2293, ``/decide`` skipped
    re-dispatch whenever ``run_id`` was set, assuming the in-process agent
    waiter would resume — so an approval whose waiter had died (timeout,
    pod restart, run cancelled) committed the decision but executed
    nothing. With the exactly-one-resumer claim free, ``/decide`` now wins
    it and executes the op exactly once, closing that silent-skip seam.
    """
    from meho_backplane.api.v1.approvals import DecideRequestBody, decide_approval_request
    from meho_backplane.connectors.registry import clear_registry
    from meho_backplane.operations import reset_dispatcher_caches

    approval_request_id = await _park_agent_run_request(monkeypatch)

    reviewer = _make_operator(sub="ops-reviewer", principal_kind=PrincipalKind.USER)
    response = await decide_approval_request(
        approval_request_id,
        DecideRequestBody(decision="approved"),
        Request({"type": "http", "headers": []}),
        operator=reviewer,
    )

    assert response.decision == "approved"
    assert response.dispatch_status == "ok"
    assert response.dispatch_op_id == "rectest.write"
    assert len(_RECORDED_EXECUTIONS) == 1, "agent-run op must execute once via the /decide fallback"

    reset_dispatcher_caches()
    clear_registry()


@pytest.mark.asyncio
async def test_decide_agent_run_request_no_ops_when_claim_already_taken(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """/decide no-ops (no second execution) when the waiter already claimed (#2293).

    The waiter-alive dedup polarity (AC2): the in-process agent waiter has
    already won the exactly-one-resumer claim and executed the approved op.
    ``/decide`` for the same run-bound request then loses the claim and
    reports ``dispatch_status="already_resumed"`` — the op must NOT execute
    a second time (no double-dispatch of the approved write).
    """
    from meho_backplane.api.v1.approvals import DecideRequestBody, decide_approval_request
    from meho_backplane.connectors.registry import clear_registry
    from meho_backplane.operations import reset_dispatcher_caches

    approval_request_id = await _park_agent_run_request(monkeypatch)

    # The in-process waiter won the claim first (and executed the op). Stamp
    # ``resumed_at`` directly rather than via ``claim_resume``: the claim now
    # (F12 / #274) requires the ``approved`` state that ``/decide`` is about
    # to apply, so the "already claimed" precondition is modelled straight on
    # the latch column, exactly the state a prior winner would have left.
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, approval_request_id)
        assert row is not None
        row.resumed_at = datetime.now(UTC)
        await s.commit()

    reviewer = _make_operator(sub="ops-reviewer", principal_kind=PrincipalKind.USER)
    response = await decide_approval_request(
        approval_request_id,
        DecideRequestBody(decision="approved"),
        Request({"type": "http", "headers": []}),
        operator=reviewer,
    )

    assert response.decision == "approved"
    assert response.dispatch_status == "already_resumed"
    assert _RECORDED_EXECUTIONS == [], "no second execution once the claim is taken"

    reset_dispatcher_caches()
    clear_registry()


# ---------------------------------------------------------------------------
# proposed_effect carries catalog safety_level (#1855)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_proposed_effect_carries_catalog_safety_level(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A parked op's ``proposed_effect`` echoes its catalog ``safety_level`` (#1855).

    Two approval-gated ops with no registered preview builder — one
    ``dangerous``, one ``caution`` — are parked through the full dispatch
    path. Their durable ``ApprovalRequest.proposed_effect`` envelopes must
    differ on a ``safety_level`` field read straight off the catalog
    :class:`EndpointDescriptor` (the same value surfaces over
    ``GET /api/v1/approvals/{id}``, which serializes ``proposed_effect``
    verbatim). This makes orders-of-magnitude-different blast radii
    legible to the reviewer even for ops outside k8s/vmware/argocd, which
    register no bespoke preview.
    """
    from unittest.mock import AsyncMock

    from meho_backplane.connectors.base import Connector
    from meho_backplane.connectors.registry import clear_registry, register_connector_v2
    from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
    from meho_backplane.operations import (
        dispatch,
        register_typed_operation,
        reset_dispatcher_caches,
    )

    reset_dispatcher_caches()
    clear_registry()

    class _SeverityConnector(Connector):
        product = "sevtest"
        version = "1.x"
        impl_id = "sevtest"
        priority = 10

        async def fingerprint(self, host: str, port: int | None) -> FingerprintResult:
            return FingerprintResult(
                probe=ProbeResult(reachable=True, probe_method="none"),
                product="sevtest",
                version="1.x",
            )

        async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
            raise NotImplementedError

        async def execute(  # type: ignore[override]
            self, target: Any, op_id: str, params: dict[str, Any]
        ) -> Any:
            raise NotImplementedError

    register_connector_v2(product="sevtest", version="", impl_id="", cls=_SeverityConnector)

    stub_emb = AsyncMock()
    stub_emb.encode_one.return_value = [0.1] * 384
    stub_emb.encode.return_value = [[0.1] * 384]
    stub_emb.dimension = 384

    for op_id, severity in (
        ("sevtest.realm.create", "dangerous"),
        ("sevtest.user.create", "caution"),
    ):
        await register_typed_operation(
            product="sevtest",
            version="1.x",
            impl_id="sevtest",
            op_id=op_id,
            handler=_approval_test_severity_handler,
            summary=f"{severity} write op requiring approval.",
            description="Test.",
            parameter_schema={"type": "object"},
            safety_level=severity,  # type: ignore[arg-type]
            requires_approval=True,
            when_to_use=None,
            embedding_service=stub_emb,
            # It declares all nine facts, so no floor of an open row lifts its level.
            effect="change",
            credential="none",
            changes_rights=False,
            caller_address=False,
            deletes=False,
            cannot_be_undone=False,
            runs_caller_code=False,
            turns_off_safeguard=False,
            interrupts_service=False,
        )

    # A human (USER) principal hitting a ``requires_approval`` op is
    # routed to the approval queue regardless of ``safety_level``
    # (``_non_agent_verdict``), so both severities park rather than the
    # ``dangerous`` op being default-denied on the agent permission path.
    requester = _make_operator(sub="ops-human-sev", principal_kind=PrincipalKind.USER)

    parked: dict[str, str] = {}
    for op_id, expected in (
        ("sevtest.realm.create", "dangerous"),
        ("sevtest.user.create", "caution"),
    ):
        result = await dispatch(
            operator=requester,
            connector_id="sevtest-1.x",
            op_id=op_id,
            target=None,
            params={},
        )
        assert result.status == "awaiting_approval", result.error
        approval_request_id = uuid.UUID(result.extras["approval_request_id"])
        async with get_sessionmaker()() as s:
            row = await s.get(ApprovalRequest, approval_request_id)
            assert row is not None
            # Read straight off the descriptor, not recomputed.
            assert row.proposed_effect["safety_level"] == expected
            # The identifier base is preserved alongside the new field.
            assert row.proposed_effect["op_id"] == op_id
            parked[op_id] = row.proposed_effect["safety_level"]

    # The two severities are distinguishable on the reviewer-facing row.
    assert parked["sevtest.realm.create"] != parked["sevtest.user.create"]

    reset_dispatcher_caches()
    clear_registry()


# ---------------------------------------------------------------------------
# Session-replay lineage: park → approve → resume as one replay subtree
# (#2086, Initiative #2151)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_pending_request_stores_cli_session_id(
    session: AsyncSession,
) -> None:
    """With only the CLI session id bound, the parked row and its audit row carry it."""
    from meho_backplane.operations._audit import client_session_id_var

    session_id = uuid.uuid4()
    params = {"key": "value"}
    token = client_session_id_var.set(session_id)
    try:
        request = await create_pending_request(
            session,
            operator=_make_operator(sub="human-sub"),
            connector_id="vault-1.x",
            op_id="vault.kv.write",
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
        )
    finally:
        client_session_id_var.reset(token)
    await session.commit()

    assert request.agent_session_id == session_id
    audit_row = (
        (await session.execute(select(AuditLog).where(AuditLog.path == "approval.request")))
        .scalars()
        .one()
    )
    assert audit_row.agent_session_id == session_id


@pytest.mark.asyncio
async def test_create_pending_request_persists_session_lineage(
    session: AsyncSession,
) -> None:
    """#2086 AC1: the parked row persists the originating session + park audit id.

    ``create_pending_request`` runs on the requester's task, where the
    session context is still live. It must durably capture:

    * ``agent_session_id`` — from ``agent_session_id_var`` (the agent-run
      binding takes priority over the MCP transport fallback), and
    * ``request_audit_id`` — the ``approval.request`` audit row's id,

    and the "request" audit row itself must anchor on the session
    (``agent_session_id`` set) without self-parenting
    (``parent_audit_id`` NULL for a top-level park).
    """
    from meho_backplane.operations._audit import agent_session_id_var

    session_id = uuid.uuid4()
    operator = _make_operator(sub="agent-sub")
    params = {"key": "value"}

    token = agent_session_id_var.set(session_id)
    try:
        request = await create_pending_request(
            session,
            operator=operator,
            connector_id="vault-1.x",
            op_id="vault.kv.write",
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
        )
    finally:
        agent_session_id_var.reset(token)
    await session.commit()

    assert request.agent_session_id == session_id
    assert request.request_audit_id is not None

    audit_row = (
        (await session.execute(select(AuditLog).where(AuditLog.path == "approval.request")))
        .scalars()
        .one()
    )
    assert audit_row.id == request.request_audit_id
    assert audit_row.agent_session_id == session_id
    assert audit_row.parent_audit_id is None, (
        "the parking row is the chain's root — it must not self-parent"
    )


@pytest.mark.asyncio
async def test_lineage_null_outside_any_session(session: AsyncSession) -> None:
    """No session bound → both lineage reads stay honest.

    ``agent_session_id`` is NULL (a park from the chassis HTTP path has
    no session), while ``request_audit_id`` is always populated — the
    park audit row exists regardless of session context.
    """
    operator = _make_operator(sub="agent-sub")
    params = {"key": "value"}

    request = await create_pending_request(
        session,
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.write",
        target=None,
        params=params,
        params_hash=compute_params_hash(params),
    )
    await session.commit()

    assert request.agent_session_id is None
    assert request.request_audit_id is not None


@pytest.mark.asyncio
async def test_decision_audit_row_backlinks_and_inherits_session(
    session: AsyncSession,
) -> None:
    """#2086 AC2 (decision half): the decision row joins the replay subtree.

    The approver's task has no session context bound (a different
    operator on a different request), so both lineage values must come
    off the durable row: ``parent_audit_id`` = the parking row's audit
    id, ``agent_session_id`` = the session the request was parked under
    — the same source-from-the-row discipline ``work_ref`` established
    (#1659).
    """
    from meho_backplane.operations._audit import agent_session_id_var

    session_id = uuid.uuid4()
    requester = _make_operator(sub="agent-sub")
    params = {"key": "value"}

    token = agent_session_id_var.set(session_id)
    try:
        request = await create_pending_request(
            session,
            operator=requester,
            connector_id="vault-1.x",
            op_id="vault.kv.write",
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
            proposed_effect={"safety_level": "caution", "registered_level": "caution"},
        )
    finally:
        agent_session_id_var.reset(token)
    await session.commit()

    # Approver's task: no session vars bound.
    assert agent_session_id_var.get() is None
    reviewer = _make_operator(sub="reviewer-sub")
    approved = await approve_request(session, request.id, operator=reviewer, params=params)
    await session.commit()

    decision_row = (
        (await session.execute(select(AuditLog).where(AuditLog.path == "approval.decision")))
        .scalars()
        .one()
    )
    assert decision_row.parent_audit_id == approved.request_audit_id
    assert decision_row.agent_session_id == session_id


@pytest.mark.asyncio
async def test_mcp_session_lineage_park_approve_resume_replays_as_tree(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#2086 AC1-AC5: the approval-gated chain reconstructs as a replay tree.

    Drives the full park → approve → resume-dispatch path under an MCP
    session with ``MCP_REQUIRE_SESSION_ID`` **enforced** (AC4): the
    transport-bound ``mcp_session_id`` structlog contextvar (the value
    :func:`~meho_backplane.mcp.server._bind_mcp_session_id` binds after
    the enforced-mode header check passes) is the session source at park
    time, and the resume task — which has no session context of its own
    — must re-hydrate it from the parked row.

    Asserts the three lineage promises the issue names:

    1. The parked row persists ``agent_session_id`` sourced from the MCP
       transport binding (AC1).
    2. The dispatched-after-approval audit row carries the originating
       ``agent_session_id`` and a ``parent_audit_id`` equal to the
       parking row's audit id (AC1 + AC2).
    3. :func:`~meho_backplane.audit_query.replay.replay_session`
       reconstructs the chain as one subtree — the ``approval.request``
       row as an anchored root with the decision row and the executed
       dispatch as its children, >= 3 session-anchored rows in total
       (AC3, the ``row_count >= 3`` REST-surface contract) — no longer
       ``{root: [], row_count: 0}`` (AC5).
    """
    from unittest.mock import AsyncMock

    import structlog

    from meho_backplane.audit_query.replay import replay_session
    from meho_backplane.connectors.base import Connector
    from meho_backplane.connectors.registry import clear_registry, register_connector_v2
    from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
    from meho_backplane.mcp.server import mcp_session_id_capture_mode
    from meho_backplane.operations import (
        dispatch,
        register_typed_operation,
        reset_dispatcher_caches,
    )
    from meho_backplane.operations._audit import agent_session_id_var, parent_audit_id_var
    from meho_backplane.operations.approval_queue import resume_dispatch_after_approval

    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("MCP_REQUIRE_SESSION_ID", "true")
    get_settings.cache_clear()
    assert mcp_session_id_capture_mode() == "enforced"

    reset_dispatcher_caches()
    clear_registry()

    class _OkConnector(Connector):
        product = "lineagetest"
        version = "1.x"
        impl_id = "lineagetest"
        priority = 10

        async def fingerprint(self, host: str, port: int | None) -> FingerprintResult:
            return FingerprintResult(
                probe=ProbeResult(reachable=True, probe_method="none"),
                product="lineagetest",
                version="1.x",
            )

        async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
            raise NotImplementedError

        async def execute(  # type: ignore[override]
            self, target: Any, op_id: str, params: dict[str, Any]
        ) -> Any:
            raise NotImplementedError

    register_connector_v2(product="lineagetest", version="", impl_id="", cls=_OkConnector)

    stub_emb = AsyncMock()
    stub_emb.encode_one.return_value = [0.1] * 384
    stub_emb.encode.return_value = [[0.1] * 384]
    stub_emb.dimension = 384

    await register_typed_operation(
        product="lineagetest",
        version="1.x",
        impl_id="lineagetest",
        op_id="lineagetest.op",
        handler=_approval_test_ok_handler,
        summary="Test op requiring approval.",
        description="Test.",
        parameter_schema={"type": "object"},
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_emb,
    )

    mcp_session_id = uuid.uuid4()
    requester = _make_operator(sub="human-requester", principal_kind=PrincipalKind.USER)
    params = {"x": 7}

    # Step 1: park the op under the MCP transport's session binding —
    # the same structlog contextvar _bind_mcp_session_id sets once the
    # enforced-mode header check passes.
    structlog.contextvars.bind_contextvars(mcp_session_id=str(mcp_session_id))
    try:
        result1 = await dispatch(
            operator=requester,
            connector_id="lineagetest-1.x",
            op_id="lineagetest.op",
            target=None,
            params=params,
        )
    finally:
        structlog.contextvars.unbind_contextvars("mcp_session_id")
    assert result1.status == "awaiting_approval"
    approval_request_id = uuid.UUID(result1.extras["approval_request_id"])

    async with get_sessionmaker()() as s:
        parked = await s.get(ApprovalRequest, approval_request_id)
        assert parked is not None
        assert parked.agent_session_id == mcp_session_id
        assert parked.request_audit_id is not None
        request_audit_id = parked.request_audit_id

    # Step 2: a different operator approves — its task carries no
    # session context (neither the agent var nor the MCP binding).
    reviewer = _make_operator(sub="human-reviewer", principal_kind=PrincipalKind.USER)
    assert agent_session_id_var.get() is None
    assert structlog.contextvars.get_contextvars().get("mcp_session_id") is None
    async with get_sessionmaker()() as s:
        approved = await approve_request(s, approval_request_id, operator=reviewer)
        await s.commit()

    # Step 3: re-dispatch via the shared resume helper. The re-binds are
    # scoped: both vars are reset once the dispatch returns.
    result2 = await resume_dispatch_after_approval(operator=reviewer, request=approved)
    assert result2.status == "ok"
    assert agent_session_id_var.get() is None
    assert parent_audit_id_var.get() is None

    # The executed dispatch's audit row anchors in the originating
    # session AND back-links to the parking row (AC1 + AC2).
    async with get_sessionmaker()() as fresh:
        dispatch_row = (
            (await fresh.execute(select(AuditLog).where(AuditLog.method == "DISPATCH")))
            .scalars()
            .one()
        )
        assert dispatch_row.agent_session_id == mcp_session_id
        assert dispatch_row.parent_audit_id == request_audit_id

        # AC3 row_count contract: the REST surface counts *anchor* rows
        # (agent_session_id == session); the full chain anchors.
        anchored = (
            (
                await fresh.execute(
                    select(AuditLog).where(AuditLog.agent_session_id == mcp_session_id)
                )
            )
            .scalars()
            .all()
        )
        assert len(anchored) >= 3

        # AC3 + AC5: the replay closure reconstructs the chain as one
        # subtree — request row root, decision + dispatch as children.
        forest = await replay_session(mcp_session_id, tenant_id=_TENANT_ID, session=fresh)

    assert forest, "replay must no longer return an empty root for the approval chain"
    roots_by_path = {node.path: node for node in forest}
    assert "approval.request" in roots_by_path
    chain_root = roots_by_path["approval.request"]
    child_paths = sorted(child.path for child in chain_root.children)
    assert child_paths == ["approval.decision", "lineagetest.op"]

    reset_dispatcher_caches()
    clear_registry()


@pytest.mark.asyncio
async def test_decision_rows_of_a_cli_parked_request_keep_the_client_mark(
    session: AsyncSession,
) -> None:
    """Approve and expiry rows of a CLI-parked request say the session came from the CLI.

    The decision rows are written on the approver's task (no header, or the
    approver's own CLI session) or by the expiry sweep, so they must take the
    mark from the stored request. A request parked by an agent session gets
    decision rows without the mark.
    """
    from meho_backplane.operations._audit import (
        SESSION_FROM_CLIENT_KEY,
        agent_session_id_var,
        client_session_id_var,
    )

    requester = _make_operator(sub="cli-requester")
    cli_session = uuid.uuid4()
    past = datetime.now(UTC) - timedelta(minutes=5)

    async def _park(op_id: str, *, expires_at: datetime | None = None) -> ApprovalRequest:
        return await create_pending_request(
            session,
            operator=requester,
            connector_id="vault-1.x",
            op_id=op_id,
            target=None,
            params={},
            params_hash=compute_params_hash({}),
            expires_at=expires_at,
        )

    token = client_session_id_var.set(cli_session)
    try:
        console_approved = await _park("vault.kv.cli-console")
        cli_approved = await _park("vault.kv.cli-cli")
        expired = await _park("vault.kv.cli-expired", expires_at=past)
    finally:
        client_session_id_var.reset(token)
    agent_session = uuid.uuid4()
    agent_token = agent_session_id_var.set(agent_session)
    try:
        agent_parked = await _park("vault.kv.agent")
    finally:
        agent_session_id_var.reset(agent_token)
    await session.commit()

    reviewer = _make_operator(sub="console-reviewer", role=TenantRole.TENANT_ADMIN)
    async with get_sessionmaker()() as s:
        await approve_request(s, console_approved.id, operator=reviewer)
        await approve_request(s, agent_parked.id, operator=reviewer)
        await s.commit()
    reviewer_token = client_session_id_var.set(uuid.uuid4())
    try:
        async with get_sessionmaker()() as s:
            await approve_request(
                s,
                cli_approved.id,
                operator=_make_operator(sub="cli-reviewer", role=TenantRole.TENANT_ADMIN),
            )
            await s.commit()
    finally:
        client_session_id_var.reset(reviewer_token)
    async with get_sessionmaker()() as s:
        await expire_stale_requests(s, operator=reviewer)
        await s.commit()

    async with get_sessionmaker()() as fresh:
        rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.decision")))
            .scalars()
            .all()
        )
    by_request = {row.payload["approval_request_id"]: row for row in rows}
    for request in (console_approved, cli_approved, expired):
        row = by_request[str(request.id)]
        assert row.agent_session_id == cli_session
        assert row.payload[SESSION_FROM_CLIENT_KEY] is True
    assert by_request[str(expired.id)].payload["decision"] == "expired"
    agent_row = by_request[str(agent_parked.id)]
    assert agent_row.agent_session_id == agent_session
    assert SESSION_FROM_CLIENT_KEY not in agent_row.payload


@pytest.mark.asyncio
async def test_cli_session_park_approve_resume_stays_a_client_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A CLI login session keeps its audit label but is never an agent session.

    The requester parks the op with ``Meho-Session-Id`` bound (the CLI login
    session). A reviewer with their own CLI session approves, and the run
    resumes. The parked row marks the session as from the client; the run's
    audit row carries the requester's session; inside the run no agent
    session is bound, so the reflex advisory adds nothing to the answer.
    """
    from unittest.mock import AsyncMock

    from meho_backplane.broadcast.reflex import REFLEX_ADVISORY_EXTRAS_KEY
    from meho_backplane.connectors.base import Connector
    from meho_backplane.connectors.registry import clear_registry, register_connector_v2
    from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
    from meho_backplane.operations import (
        dispatch,
        register_typed_operation,
        reset_dispatcher_caches,
    )
    from meho_backplane.operations._audit import agent_session_id_var, client_session_id_var
    from meho_backplane.operations.approval_queue import resume_dispatch_after_approval

    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()

    reset_dispatcher_caches()
    clear_registry()
    _cli_resume_seen.clear()

    class _OkConnector(Connector):
        product = "clisessiontest"
        version = "1.x"
        impl_id = "clisessiontest"
        priority = 10

        async def fingerprint(self, host: str, port: int | None) -> FingerprintResult:
            return FingerprintResult(
                probe=ProbeResult(reachable=True, probe_method="none"),
                product="clisessiontest",
                version="1.x",
            )

        async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
            raise NotImplementedError

        async def execute(  # type: ignore[override]
            self, target: Any, op_id: str, params: dict[str, Any]
        ) -> Any:
            raise NotImplementedError

    register_connector_v2(product="clisessiontest", version="", impl_id="", cls=_OkConnector)

    stub_emb = AsyncMock()
    stub_emb.encode_one.return_value = [0.1] * 384
    stub_emb.encode.return_value = [[0.1] * 384]
    stub_emb.dimension = 384

    await register_typed_operation(
        product="clisessiontest",
        version="1.x",
        impl_id="clisessiontest",
        op_id="clisessiontest.op",
        handler=_cli_session_recording_handler,
        summary="Test op requiring approval.",
        description="Test.",
        parameter_schema={"type": "object"},
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_emb,
    )

    cli_session = uuid.uuid4()
    requester = _make_operator(sub="cli-requester", principal_kind=PrincipalKind.USER)
    params = {"x": 1}

    token = client_session_id_var.set(cli_session)
    try:
        parked_result = await dispatch(
            operator=requester,
            connector_id="clisessiontest-1.x",
            op_id="clisessiontest.op",
            target=None,
            params=params,
        )
    finally:
        client_session_id_var.reset(token)
    assert parked_result.status == "awaiting_approval"
    approval_request_id = uuid.UUID(parked_result.extras["approval_request_id"])

    async with get_sessionmaker()() as s:
        parked = await s.get(ApprovalRequest, approval_request_id)
        assert parked is not None
        assert parked.agent_session_id == cli_session
        assert parked.session_from_client is True

    reviewer = _make_operator(sub="cli-reviewer", principal_kind=PrincipalKind.USER)
    reviewer_session = uuid.uuid4()
    token = client_session_id_var.set(reviewer_session)
    try:
        async with get_sessionmaker()() as s:
            approved = await approve_request(s, approval_request_id, operator=reviewer)
            await s.commit()
        resumed = await resume_dispatch_after_approval(operator=reviewer, request=approved)
        assert client_session_id_var.get() == reviewer_session
    finally:
        client_session_id_var.reset(token)

    assert resumed.status == "ok"
    assert REFLEX_ADVISORY_EXTRAS_KEY not in (resumed.extras or {})
    assert _cli_resume_seen == [(None, cli_session)]
    assert agent_session_id_var.get() is None

    async with get_sessionmaker()() as fresh:
        dispatch_row = (
            (await fresh.execute(select(AuditLog).where(AuditLog.method == "DISPATCH")))
            .scalars()
            .one()
        )
    assert dispatch_row.agent_session_id == cli_session

    reset_dispatcher_caches()
    clear_registry()


# ---------------------------------------------------------------------------
# Exactly-one-resumer claim (#2293)
# ---------------------------------------------------------------------------


async def _commit_pending(
    *,
    operator: Operator,
    op_id: str = "vault.kv.write",
    connector_id: str = "vault-1.x",
    params: dict[str, Any] | None = None,
    run_id: uuid.UUID | None = None,
    approved: bool = False,
) -> ApprovalRequest:
    """Insert + commit a request so a fresh session can claim/resume it.

    When *approved* is set the row is flipped to ``approved`` after the
    insert: :func:`claim_resume` now requires the approved state in its
    conditional UPDATE (security F12 / #274), and a resume only ever
    happens on an approved row, so the claim/resume tests seed that state.
    """
    call_params = params if params is not None else {"key": "value"}
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        request = await create_pending_request(
            s,
            operator=operator,
            connector_id=connector_id,
            op_id=op_id,
            target=None,
            params=call_params,
            params_hash=compute_params_hash(call_params),
            run_id=run_id,
        )
        await s.commit()
    if approved:
        async with sessionmaker() as s:
            row = await s.get(ApprovalRequest, request.id)
            assert row is not None
            row.status = ApprovalRequestStatus.APPROVED.value
            row.decided_at = datetime.now(UTC)
            await s.commit()
        request.status = ApprovalRequestStatus.APPROVED.value
    return request


async def _reload_resumed_at(request_id: uuid.UUID) -> datetime | None:
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        return row.resumed_at


@pytest.mark.asyncio
async def test_claim_resume_wins_once_then_loses() -> None:
    """The conditional-UPDATE claim is won by exactly one caller (#2293).

    First :func:`claim_resume` on a fresh (``resumed_at IS NULL``) request
    wins (returns True) and stamps ``resumed_at``; every subsequent claim
    on the same row loses (returns False) and leaves the stamp untouched.
    This is the sequential proof of the exactly-once latch; the concurrent
    proof lives in the Postgres integration suite.
    """
    from meho_backplane.operations.approval_queue import claim_resume

    operator = _make_operator(sub="agent-claim")
    request = await _commit_pending(operator=operator, approved=True)

    assert await _reload_resumed_at(request.id) is None

    first = await claim_resume(request.id)
    assert first is True, "the first resumer must win the free claim"
    stamped = await _reload_resumed_at(request.id)
    assert stamped is not None, "winning the claim must stamp resumed_at"

    second = await claim_resume(request.id)
    assert second is False, "a second resumer must lose the taken claim"
    # The stamp is a one-way latch — the loser never overwrites it.
    assert await _reload_resumed_at(request.id) == stamped


@pytest.mark.asyncio
async def test_resume_dispatch_after_approval_noops_when_claim_taken(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A resumer that lost the claim returns already_resumed, never dispatches.

    #2293 AC4: a second resumer arriving after the claim is taken no-ops
    cleanly — ``resume_dispatch_after_approval`` returns the benign
    ``already_resumed`` result and does **not** call the dispatcher (no
    second execution of the approved write).
    """
    import meho_backplane.operations.dispatcher as dispatcher_module
    from meho_backplane.operations.approval_queue import (
        claim_resume,
        resume_dispatch_after_approval,
    )

    operator = _make_operator(sub="agent-noop")
    request = await _commit_pending(operator=operator, approved=True)

    # Simulate the winning resumer (e.g. the in-process waiter) having
    # already taken the claim.
    assert await claim_resume(request.id) is True

    dispatch_calls = 0

    async def _spy_dispatch(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal dispatch_calls
        dispatch_calls += 1
        raise AssertionError("dispatch must not run for a lost claim")

    monkeypatch.setattr(dispatcher_module, "dispatch", _spy_dispatch)

    reviewer = _make_operator(sub="human-reviewer", principal_kind=PrincipalKind.USER)
    result = await resume_dispatch_after_approval(operator=reviewer, request=request)

    assert result.status == "already_resumed"
    assert result.error is None
    assert result.extras["approval_request_id"] == str(request.id)
    assert dispatch_calls == 0


@pytest.mark.asyncio
async def test_resume_dispatch_after_approval_wins_free_claim_and_stamps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When the claim is free the resumer wins it, stamps it, and dispatches.

    The waiter-gone fallback polarity (#2293 AC3) at the service layer:
    with no prior claim, ``resume_dispatch_after_approval`` wins the
    conditional UPDATE (``resumed_at`` transitions NULL → set) and proceeds
    to the single ``dispatch(..., _approved=True)``.
    """
    import meho_backplane.operations.dispatcher as dispatcher_module
    from meho_backplane.connectors.schemas import OperationResult
    from meho_backplane.operations.approval_queue import resume_dispatch_after_approval

    operator = _make_operator(sub="agent-win")
    request = await _commit_pending(operator=operator, approved=True)
    assert await _reload_resumed_at(request.id) is None

    dispatch_calls = 0

    async def _ok_dispatch(*_args: Any, **kwargs: Any) -> OperationResult:
        nonlocal dispatch_calls
        dispatch_calls += 1
        assert kwargs.get("_approved") is True, "resume must bypass the gate"
        return OperationResult(status="ok", op_id=kwargs["op_id"], duration_ms=0.1)

    monkeypatch.setattr(dispatcher_module, "dispatch", _ok_dispatch)

    reviewer = _make_operator(sub="human-reviewer", principal_kind=PrincipalKind.USER)
    result = await resume_dispatch_after_approval(operator=reviewer, request=request)

    assert result.status == "ok"
    assert dispatch_calls == 1
    assert await _reload_resumed_at(request.id) is not None


# ---------------------------------------------------------------------------
# #3692 -- delegated-decision reason trailers
# ---------------------------------------------------------------------------

_DELEGATED_REASON = (
    "Ran the delete after sign-off in the change window.\n"
    "\n"
    "Instructed-by: lead@example.com\n"
    'Instruction: "please approve the cleanup tonight"\n'
    "Refs: #12, CHG-9"
)


def test_parse_delegation_returns_none_for_ordinary_reason() -> None:
    assert parse_delegation("") is None
    assert parse_delegation("rollback window approved") is None
    # A key that only looks similar is not the marker.
    assert parse_delegation("ok\n\nInstructed: lead@example.com") is None


def test_parse_delegation_parses_trailer_block() -> None:
    assert parse_delegation(_DELEGATED_REASON) == Delegation(
        instructed_by="lead@example.com",
        instruction="please approve the cleanup tonight",
        refs=("#12", "CHG-9"),
    )


def test_parse_delegation_keys_are_case_insensitive_and_extra_keys_ignored() -> None:
    reason = (
        "INSTRUCTED-BY: lead@example.com\n"
        "instruction: approve it\n"
        "Signed-off-by: someone\n"
        "refs:  #7 ,"
    )
    assert parse_delegation(reason) == Delegation(
        instructed_by="lead@example.com", instruction="approve it", refs=("#7",)
    )


def test_parse_delegation_is_deterministic() -> None:
    assert parse_delegation(_DELEGATED_REASON) == parse_delegation(_DELEGATED_REASON)


@pytest.mark.parametrize(
    ("reason", "needle"),
    [
        ("ok\n\nInstructed-by: lead@example.com\nRefs: #12", "Instruction"),
        ('ok\n\nInstructed-by: lead@example.com\nInstruction: "go"', "Refs"),
        ('ok\n\nInstructed-by: lead@example.com\nInstruction: ""\nRefs: #1', "Instruction"),
        ('ok\n\nInstructed-by:\nInstruction: "go"\nRefs: #1', "Instructed-by"),
        ('ok\n\nInstructed-by: a\nInstruction: "go"\nRefs: , ,', "Refs"),
        # Marker not inside the final block.
        ('Instructed-by: a\nInstruction: "go"\nRefs: #1\n\nmore words', "one block"),
        # No blank line between the rationale and the trailers.
        ('Ran it.\nInstructed-by: a\nInstruction: "go"\nRefs: #1', "one block"),
        (
            'ok\n\nInstructed-by: a\nInstructed-by: b\nInstruction: "go"\nRefs: #1',
            "more than once",
        ),
    ],
)
def test_parse_delegation_rejects_incomplete_block(reason: str, needle: str) -> None:
    with pytest.raises(DelegatedReasonInvalidError) as excinfo:
        parse_delegation(reason)
    assert needle in str(excinfo.value)


@pytest.fixture
def allow_delegation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Turn test mode on so delegated decisions are allowed (#3693)."""
    monkeypatch.setenv("YOLO_MODE", "true")
    monkeypatch.setenv("YOLO_MODE_ROBOT_SUB", "robot-sub")
    get_settings.cache_clear()


async def _park_for_delegation(session: AsyncSession) -> uuid.UUID:
    pending = await create_pending_request(
        session,
        operator=_make_operator(sub="agent-sub"),
        connector_id="vault-1.x",
        op_id="vault.kv.put",
        target=None,
        params={"name": "test"},
        params_hash=compute_params_hash({"name": "test"}),
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )
    await session.commit()
    return pending.id


async def _decision_payloads() -> list[dict[str, Any]]:
    async with get_sessionmaker()() as s:
        rows = (
            (await s.execute(select(AuditLog).where(AuditLog.path == "approval.decision")))
            .scalars()
            .all()
        )
    return [row.payload for row in rows]


@pytest.mark.asyncio
@pytest.mark.parametrize("decision", ["approved", "rejected"])
@pytest.mark.usefixtures("allow_delegation")
async def test_delegated_decision_writes_structured_block_and_warns(
    session: AsyncSession, decision: str
) -> None:
    """A valid delegated decision stores the block on the audit row and logs a WARNING."""
    request_id = await _park_for_delegation(session)
    reviewer = _make_operator(sub="reviewer-sub")

    with capture_logs() as captured:
        async with get_sessionmaker()() as s2:
            if decision == "approved":
                row = await approve_request(
                    s2, request_id, operator=reviewer, reason=_DELEGATED_REASON
                )
            else:
                row = await reject_request(
                    s2, request_id, operator=reviewer, reason=_DELEGATED_REASON
                )
            await s2.commit()

    assert row.status == decision
    # The approver is still the reviewer of record.
    assert row.reviewed_by == "reviewer-sub"
    (payload,) = await _decision_payloads()
    assert payload["reason"] == _DELEGATED_REASON
    assert payload["delegation"]["instructed_by"] == "lead@example.com"
    assert payload["delegation"] == {
        "instructed_by": "lead@example.com",
        "instruction": "please approve the cleanup tonight",
        "refs": ["#12", "CHG-9"],
    }
    events = [e for e in captured if e["event"] == "approval_delegated_decision"]
    assert len(events) == 1
    assert events[0]["log_level"] == "warning"
    assert events[0]["instructed_by"] == "lead@example.com"
    assert events[0]["reviewed_by"] == "reviewer-sub"
    assert events[0]["decision"] == decision

    async with get_sessionmaker()() as s3:
        reloaded = await s3.get(ApprovalRequest, request_id)
        assert reloaded is not None
        assert await get_decision_delegation(s3, reloaded) == parse_delegation(_DELEGATED_REASON)


@pytest.mark.asyncio
@pytest.mark.parametrize("decision", ["approved", "rejected"])
async def test_incomplete_delegated_reason_refuses_and_leaves_row_pending(
    session: AsyncSession, decision: str
) -> None:
    """Fail-closed: no state change and no audit row when the block is incomplete."""
    request_id = await _park_for_delegation(session)
    reviewer = _make_operator(sub="reviewer-sub")
    bad = "ok\n\nInstructed-by: lead@example.com\nRefs: #12"

    async with get_sessionmaker()() as s2:
        with pytest.raises(DelegatedReasonInvalidError):
            if decision == "approved":
                await approve_request(s2, request_id, operator=reviewer, reason=bad)
            else:
                await reject_request(s2, request_id, operator=reviewer, reason=bad)
        await s2.rollback()

    async with get_sessionmaker()() as s3:
        reloaded = await s3.get(ApprovalRequest, request_id)
        assert reloaded is not None
        assert reloaded.status == ApprovalRequestStatus.PENDING.value
    assert await _decision_payloads() == []


@pytest.mark.asyncio
async def test_ordinary_decision_has_no_delegation_block(session: AsyncSession) -> None:
    request_id = await _park_for_delegation(session)
    reviewer = _make_operator(sub="reviewer-sub")
    with capture_logs() as captured:
        async with get_sessionmaker()() as s2:
            row = await reject_request(s2, request_id, operator=reviewer, reason="wrong cluster")
            await s2.commit()
    (payload,) = await _decision_payloads()
    assert "delegation" not in payload
    assert not [e for e in captured if e["event"] == "approval_delegated_decision"]
    async with get_sessionmaker()() as s3:
        assert await get_decision_delegation(s3, row) is None


# ---------------------------------------------------------------------------
# #3693 -- delegated decisions only on lab-class deployments
# ---------------------------------------------------------------------------


def test_test_mode_defaults_to_off() -> None:
    """Fail-closed: test mode is off unless the install turns it on."""
    assert get_settings().yolo_mode is False


async def _decide(request_id: uuid.UUID, decision: str, operator: Operator, reason: str) -> Any:
    async with get_sessionmaker()() as s2:
        if decision == "approved":
            row = await approve_request(
                s2,
                request_id,
                operator=operator,
                params={"name": "test"},
                reason=reason,
            )
        else:
            row = await reject_request(s2, request_id, operator=operator, reason=reason)
        await s2.commit()
    return row


@pytest.mark.asyncio
@pytest.mark.parametrize("decision", ["approved", "rejected"])
@pytest.mark.parametrize(
    "reviewer",
    [
        _make_operator(sub="reviewer-sub"),
        _make_operator(sub="admin-sub", role=TenantRole.TENANT_ADMIN, approver=True),
    ],
    ids=["operator", "tenant-admin-approver"],
)
async def test_delegated_decision_refused_on_production(
    session: AsyncSession, decision: str, reviewer: Operator
) -> None:
    """Setting off: a delegated decision is refused, logged, and changes nothing.

    No caller input clears the guard -- not a stronger role, not the
    ``approver`` capability, not matching params. Only the boot setting does.
    """
    request_id = await _park_for_delegation(session)

    with capture_logs() as captured, pytest.raises(DelegatedDecisionForbiddenError) as excinfo:
        await _decide(request_id, decision, reviewer, _DELEGATED_REASON)

    assert "YOLO_MODE" in str(excinfo.value)
    assert excinfo.value.instructed_by == "lead@example.com"
    events = [e for e in captured if e["event"] == "approval_delegated_decision_refused"]
    assert len(events) == 1
    assert events[0]["log_level"] == "warning"
    assert events[0]["decision"] == decision
    assert events[0]["operator_sub"] == reviewer.sub
    assert events[0]["instructed_by"] == "lead@example.com"
    assert events[0]["approval_request_id"] == str(request_id)
    assert not [e for e in captured if e["event"] == "approval_delegated_decision"]

    async with get_sessionmaker()() as s3:
        reloaded = await s3.get(ApprovalRequest, request_id)
        assert reloaded is not None
        assert reloaded.status == ApprovalRequestStatus.PENDING.value
    assert await _decision_payloads() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("decision", ["approved", "rejected"])
@pytest.mark.usefixtures("allow_delegation")
async def test_delegated_decision_allowed_on_lab_class(
    session: AsyncSession, decision: str
) -> None:
    """Setting on: the same delegated decision goes through and is recorded."""
    request_id = await _park_for_delegation(session)

    with capture_logs() as captured:
        row = await _decide(request_id, decision, _make_operator(), _DELEGATED_REASON)

    assert row.status == decision
    (payload,) = await _decision_payloads()
    assert payload["delegation"]["instructed_by"] == "lead@example.com"
    assert not [e for e in captured if e["event"] == "approval_delegated_decision_refused"]


@pytest.mark.asyncio
@pytest.mark.parametrize("decision", ["approved", "rejected"])
async def test_ordinary_decision_unaffected_by_delegated_decision_guard(
    session: AsyncSession, decision: str
) -> None:
    """Setting off: a decision without the delegation block is not gated."""
    request_id = await _park_for_delegation(session)
    row = await _decide(request_id, decision, _make_operator(), "checked the diff")
    assert row.status == decision


@pytest.mark.asyncio
async def test_invalid_delegated_decision_reason_wins_over_guard(session: AsyncSession) -> None:
    """Setting off: an incomplete block is still a 422-class error, not a 403."""
    request_id = await _park_for_delegation(session)
    bad = "ok\n\nInstructed-by: lead@example.com\nRefs: #12"
    with pytest.raises(DelegatedReasonInvalidError):
        await _decide(request_id, "rejected", _make_operator(), bad)
