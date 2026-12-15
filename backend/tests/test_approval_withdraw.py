# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The sender withdraws its own pending approval request (#4987).

Covers the service (:func:`withdraw_request`), the REST route
``POST /api/v1/approvals/{id}/withdraw``, what approve / reject / decide do
on a withdrawn request, and the agent waiter. The rules:

* Only the sender may withdraw (``operator.sub == principal_sub``); anyone
  else, an approver included, gets 403. A person, an agent and a service
  principal can each withdraw their own request.
* Only a ``pending`` request; a closed one gets 409.
* The people behind the sender are shown only to a person: an agent login
  that withdraws or reads the request gets ``None`` for them.
* One ``approval.withdraw`` audit row, which is not a decision row and
  not an operation run: the audit query shows it as ``withdrawn`` (#5717).
* Approve / reject / decide on a withdrawn request answer 409, and the
  operation never runs.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import datetime
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import respx
from httpx import ASGITransport
from sqlalchemy import select, update

from meho_backplane.agent.approval_wait import resume_or_surface_awaiting_approval
from meho_backplane.audit_query import AuditQueryFilters, query_audit
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    ApprovalRequestStatus,
    AuditEventClass,
    AuditLog,
    MachineLogin,
)
from meho_backplane.main import app
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    ApprovalNotFoundError,
    ApprovalRequestAlreadyDecidedError,
    WithdrawForbiddenError,
    approve_request,
    create_pending_request,
    get_request,
    reject_request,
    withdraw_request,
)
from meho_backplane.settings import get_settings
from tests._people_behind_helpers import give_service_a_known_person

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks

_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-000000004987")
_OTHER_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-000000004988")
_SENDER_SUB = "addon:sender"
_APPROVER_SUB = "op:approver"
_OP_ID = "vsphere.vm.power_off"
_CONNECTOR_ID = "vmware-rest-9.0"
_PARAMS = {"vm": "vm-42"}


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` requires."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


def _operator(
    *,
    sub: str = _SENDER_SUB,
    role: TenantRole = TenantRole.OPERATOR,
    tenant_id: uuid.UUID = _TENANT_ID,
    kind: PrincipalKind = PrincipalKind.SERVICE,
) -> Operator:
    return Operator(
        sub=sub,
        name="Test Principal",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=role,
        principal_kind=kind,
    )


async def _park(
    *, sub: str = _SENDER_SUB, tenant_id: uuid.UUID = _TENANT_ID, status: str | None = None
) -> uuid.UUID:
    """Park one request as *sub*; optionally force its status. Return its id."""
    await give_service_a_known_person(tenant_id, sub)
    async with get_sessionmaker()() as s:
        request = await create_pending_request(
            s,
            operator=_operator(sub=sub, tenant_id=tenant_id),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=_PARAMS,
            params_hash=compute_params_hash(_PARAMS),
            proposed_effect={"safety_level": "caution", "registered_level": "caution"},
        )
        if status is not None:
            request.status = status
        await s.commit()
        return request.id


async def _audit_rows(request_id: uuid.UUID, path: str) -> list[AuditLog]:
    async with get_sessionmaker()() as s:
        rows = (await s.execute(select(AuditLog).where(AuditLog.path == path))).scalars().all()
    return [r for r in rows if r.payload.get("approval_request_id") == str(request_id)]


@pytest.fixture
async def client() -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    key = make_rsa_keypair("kid-withdraw")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as ac:
            yield ac, key


def _headers(
    key: Any, *, sub: str, role: TenantRole = TenantRole.OPERATOR, kind: str | None = None
) -> dict[str, str]:
    # A fresh sign-in, so a decision is refused for the withdrawn request,
    # not for a missing sign-in time (#3979).
    token = mint_token(
        key,
        sub=sub,
        tenant_role=role.value,
        tenant_id=str(_TENANT_ID),
        principal_kind=kind,
        fresh_sign_in=True,
    )
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sender_withdraws_and_one_non_decision_audit_row_is_written() -> None:
    request_id = await _park()

    async with get_sessionmaker()() as s:
        row = await withdraw_request(s, request_id, operator=_operator(), reason="plan changed")
        await s.commit()

    assert row.status == ApprovalRequestStatus.WITHDRAWN.value
    async with get_sessionmaker()() as s:
        stored = await get_request(s, tenant_id=_TENANT_ID, request_id=request_id)
    assert stored.status == "withdrawn"
    assert stored.withdrawn_at is not None
    assert stored.withdraw_reason == "plan changed"
    assert stored.reviewed_by is None
    assert stored.decided_at is None

    rows = await _audit_rows(request_id, "approval.withdraw")
    assert len(rows) == 1
    audit = rows[0]
    assert audit.operator_sub == _SENDER_SUB
    assert audit.event_class == AuditEventClass.APPROVAL_DECISION
    assert audit.payload["withdrawn_by"] == _SENDER_SUB
    assert audit.payload["reason"] == "plan changed"
    assert "reviewed_by" not in audit.payload
    assert "decision" not in audit.payload
    assert await _audit_rows(request_id, "approval.decision") == []


@pytest.mark.asyncio
async def test_audit_query_shows_withdraw_as_withdrawn_not_as_an_operation_run() -> None:
    """#5717: the withdraw row is not an operation run and its result is not ``ok``."""
    request_id = await _park()
    async with get_sessionmaker()() as s:
        await withdraw_request(s, request_id, operator=_operator())
        await s.commit()
    (audit,) = await _audit_rows(request_id, "approval.withdraw")

    async def ids(**filters: Any) -> list[uuid.UUID]:
        async with get_sessionmaker()() as s:
            result = await query_audit(
                AuditQueryFilters(audit_id=audit.id, **filters), tenant_id=_TENANT_ID, session=s
            )
        return [row.id for row in result.rows]

    async with get_sessionmaker()() as s:
        (entry,) = (
            await query_audit(AuditQueryFilters(audit_id=audit.id), tenant_id=_TENANT_ID, session=s)
        ).rows
    assert entry.event_class == AuditEventClass.APPROVAL_DECISION
    assert entry.result_status == "withdrawn"
    assert entry.op_id == _OP_ID

    assert await ids(event_class=AuditEventClass.OPERATION_EXECUTION) == []
    assert await ids(result_status="ok") == []
    assert await ids(result_status="withdrawn") == [audit.id]
    assert await ids(event_class=AuditEventClass.APPROVAL_DECISION) == [audit.id]


@pytest.mark.asyncio
async def test_audit_query_keeps_an_approve_decision_ok_not_withdrawn() -> None:
    """#5717: only the withdraw row is ``withdrawn``; an approve decision stays ``ok``."""
    request_id = await _park()
    async with get_sessionmaker()() as s:
        await approve_request(
            s, request_id, operator=_operator(sub=_APPROVER_SUB, kind=PrincipalKind.USER)
        )
        await s.commit()
    (decision,) = await _audit_rows(request_id, "approval.decision")
    assert decision.method == "APPROVAL"
    assert decision.status_code == 200

    async def ids(**filters: Any) -> list[uuid.UUID]:
        async with get_sessionmaker()() as s:
            result = await query_audit(
                AuditQueryFilters(audit_id=decision.id, **filters),
                tenant_id=_TENANT_ID,
                session=s,
            )
        return [row.id for row in result.rows]

    async with get_sessionmaker()() as s:
        (entry,) = (
            await query_audit(
                AuditQueryFilters(audit_id=decision.id), tenant_id=_TENANT_ID, session=s
            )
        ).rows
    assert entry.result_status == "ok"
    assert await ids(result_status="ok") == [decision.id]
    assert await ids(result_status="withdrawn") == []


@pytest.mark.asyncio
async def test_non_sender_cannot_withdraw_even_an_approver() -> None:
    request_id = await _park()
    async with get_sessionmaker()() as s:
        with pytest.raises(WithdrawForbiddenError):
            await withdraw_request(
                s,
                request_id,
                operator=_operator(
                    sub=_APPROVER_SUB, role=TenantRole.TENANT_ADMIN, kind=PrincipalKind.USER
                ),
            )
    async with get_sessionmaker()() as s:
        stored = await get_request(s, tenant_id=_TENANT_ID, request_id=request_id)
    assert stored.status == "pending"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["approved", "rejected", "expired", "withdrawn"])
async def test_closed_request_cannot_be_withdrawn(status: str) -> None:
    request_id = await _park(status=status)
    async with get_sessionmaker()() as s:
        with pytest.raises(ApprovalRequestAlreadyDecidedError):
            await withdraw_request(s, request_id, operator=_operator())


@pytest.mark.asyncio
async def test_cross_tenant_withdraw_is_not_found() -> None:
    request_id = await _park(tenant_id=_OTHER_TENANT_ID)
    async with get_sessionmaker()() as s:
        with pytest.raises(ApprovalNotFoundError):
            await withdraw_request(s, request_id, operator=_operator())


@pytest.mark.asyncio
async def test_reject_after_withdraw_is_refused() -> None:
    request_id = await _park(status="withdrawn")
    async with get_sessionmaker()() as s:
        with pytest.raises(ApprovalRequestAlreadyDecidedError):
            await reject_request(
                s, request_id, operator=_operator(sub=_APPROVER_SUB, kind=PrincipalKind.USER)
            )


# ---------------------------------------------------------------------------
# REST
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "role"),
    [
        ("user", TenantRole.OPERATOR),
        ("service", TenantRole.READ_ONLY),
        ("agent", TenantRole.READ_ONLY),
    ],
)
async def test_route_each_principal_kind_withdraws_its_own_request(
    client: tuple[httpx.AsyncClient, Any], kind: str, role: TenantRole
) -> None:
    ac, key = client
    request_id = await _park()

    response = await ac.post(
        f"/api/v1/approvals/{request_id}/withdraw",
        json={"reason": "no longer needed"},
        headers=_headers(key, sub=_SENDER_SUB, role=role, kind=kind),
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "withdrawn"
    assert body["withdraw_reason"] == "no longer needed"
    assert body["withdrawn_at"] is not None
    assert body["reviewed_by"] is None
    assert body["decided_at"] is None


#: The times of the request in the test of the answer of a machine login.
_CREATED_AT = datetime(2026, 1, 5, 9, 30)
_EXPIRES_AT = datetime(2026, 1, 19, 9, 30)
_WITHDRAWN_AT = datetime(2026, 1, 6, 10, 0)

#: The answer of main for the withdrawn request of that test, as a list
#: shows it. The test puts in the id and the params hash of the request.
#: The two people-behind keys are not in it.
_MAIN_ANSWER: dict[str, Any] = {
    "id": "<request id>",
    "tenant_id": str(_TENANT_ID),
    "run_id": None,
    "principal_sub": _SENDER_SUB,
    "principal_act": None,
    "principal_name": "Test Principal",
    "principal_kind": "service",
    "op_id": _OP_ID,
    "connector_id": _CONNECTOR_ID,
    "target_id": None,
    "params_hash": "<params hash>",
    "preview_hash": None,
    "proposed_effect": {
        "safety_level": "caution",
        "registered_level": "caution",
        "caller_kind": "service_agent",
        "call_target": {"fqdn": None},
    },
    "reveal_secret": False,
    "waits_for_requester": False,
    "reveal_changes_something": False,
    "status": "withdrawn",
    "result_state": None,
    "resume_outcome": None,
    "outcome_unknown": None,
    "outcome_check": None,
    "expired_reason": None,
    "expired_message": None,
    "release_id": None,
    "reviewed_by": None,
    "reviewed_by_name": None,
    "decided_at": None,
    "withdrawn_at": "2026-01-06T10:00:00",
    "withdraw_reason": None,
    "created_at": "2026-01-05T09:30:00",
    "expires_at": "2026-01-19T09:30:00",
    "work_ref": None,
    "agent_session_id": None,
    "reviewer_context": None,
    "delegation": None,
    "may_approve": False,
    "may_approve_reason": "not_a_person",
    "rights_change": False,
}

#: The ``reviewer_context`` of main when one request is shown.
_MAIN_SHOWN_CONTEXT: dict[str, Any] = {
    "target_name": None,
    "target_product": None,
    "target_version": None,
    "subject": None,
    "parent_composite_op_id": None,
    "blast_radius": None,
    "summary": None,
}


async def _set_times(request_id: uuid.UUID, **times: datetime) -> None:
    async with get_sessionmaker()() as s:
        await s.execute(
            update(ApprovalRequest).where(ApprovalRequest.id == request_id).values(**times)
        )
        await s.commit()


def _assert_main_answer(view: dict[str, Any], expected: dict[str, Any]) -> None:
    """*view* is *expected*: the same keys in the same order, and the same values."""
    assert list(view) == list(expected)
    assert view == expected


@pytest.mark.asyncio
async def test_route_a_machine_login_reads_the_answer_of_main(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = client
    request_id = await _park()
    await _set_times(request_id, created_at=_CREATED_AT, expires_at=_EXPIRES_AT)
    main_answer = {
        **_MAIN_ANSWER,
        "id": str(request_id),
        "params_hash": compute_params_hash(_PARAMS),
    }

    withdrawn = await ac.post(
        f"/api/v1/approvals/{request_id}/withdraw",
        json={},
        headers=_headers(key, sub=_SENDER_SUB, role=TenantRole.READ_ONLY, kind="agent"),
    )
    assert withdrawn.status_code == 200, withdrawn.text
    await _set_times(request_id, withdrawn_at=_WITHDRAWN_AT)
    agent_reader = _headers(key, sub="agent:reader", role=TenantRole.OPERATOR, kind="agent")
    shown = await ac.get(f"/api/v1/approvals/{request_id}", headers=agent_reader)
    listed = await ac.get("/api/v1/approvals?status=withdrawn", headers=agent_reader)
    person = await ac.get(
        f"/api/v1/approvals/{request_id}", headers=_headers(key, sub=_APPROVER_SUB, kind="user")
    )

    for response in (shown, listed, person):
        assert response.status_code == 200, response.text
    # The withdraw answers with the time of the withdraw and without the
    # "may I approve?" answer, as on main.
    withdrawn_view = withdrawn.json()
    assert withdrawn_view["withdrawn_at"]
    _assert_main_answer(
        withdrawn_view,
        {
            **main_answer,
            "withdrawn_at": withdrawn_view["withdrawn_at"],
            "may_approve": None,
            "may_approve_reason": None,
        },
    )
    _assert_main_answer(shown.json(), {**main_answer, "reviewer_context": _MAIN_SHOWN_CONTEXT})
    assert len(listed.json()) == 1
    _assert_main_answer(listed.json()[0], main_answer)
    assert person.json()["people_behind_known"] is True
    assert person.json()["people_behind"]
    # Each REST call of a machine login notes it; a person is not noted.
    async with get_sessionmaker()() as session:
        noted = set((await session.scalars(select(MachineLogin.sub))).all())
    assert noted == {_SENDER_SUB, "agent:reader"}


@pytest.mark.asyncio
async def test_route_non_sender_gets_403(client: tuple[httpx.AsyncClient, Any]) -> None:
    ac, key = client
    request_id = await _park()

    response = await ac.post(
        f"/api/v1/approvals/{request_id}/withdraw",
        json={},
        headers=_headers(key, sub=_APPROVER_SUB, role=TenantRole.TENANT_ADMIN),
    )

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "not_request_sender"}


@pytest.mark.asyncio
async def test_route_closed_request_gets_409(client: tuple[httpx.AsyncClient, Any]) -> None:
    ac, key = client
    request_id = await _park(status="rejected")

    response = await ac.post(
        f"/api/v1/approvals/{request_id}/withdraw",
        json={},
        headers=_headers(key, sub=_SENDER_SUB),
    )

    assert response.status_code == 409, response.text
    assert response.json() == {"detail": "approval_request_already_rejected"}


@pytest.mark.asyncio
async def test_route_unknown_request_gets_404(client: tuple[httpx.AsyncClient, Any]) -> None:
    ac, key = client
    response = await ac.post(
        f"/api/v1/approvals/{uuid.uuid4()}/withdraw",
        json={},
        headers=_headers(key, sub=_SENDER_SUB),
    )
    assert response.status_code == 404, response.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("approve", {"params": _PARAMS}),
        ("reject", {}),
        ("decide", {"decision": "approved"}),
        ("decide", {"decision": "rejected"}),
    ],
)
async def test_route_decisions_on_withdrawn_request_get_409_and_nothing_runs(
    client: tuple[httpx.AsyncClient, Any], path: str, body: dict[str, Any]
) -> None:
    ac, key = client
    request_id = await _park(status="withdrawn")

    resume = AsyncMock()
    with patch("meho_backplane.api.v1.approvals.resume_dispatch_after_approval", resume):
        response = await ac.post(
            f"/api/v1/approvals/{request_id}/{path}",
            json=body,
            headers=_headers(key, sub=_APPROVER_SUB, kind="user"),
        )

    assert response.status_code == 409, response.text
    assert response.json() == {"detail": "approval_request_already_withdrawn"}
    resume.assert_not_awaited()


@pytest.mark.asyncio
async def test_route_list_filters_withdrawn(client: tuple[httpx.AsyncClient, Any]) -> None:
    ac, key = client
    withdrawn_id = await _park(status="withdrawn")
    await _park()

    response = await ac.get(
        "/api/v1/approvals?status=withdrawn", headers=_headers(key, sub=_APPROVER_SUB)
    )

    assert response.status_code == 200, response.text
    assert [item["id"] for item in response.json()] == [str(withdrawn_id)]


# ---------------------------------------------------------------------------
# Agent waiter
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_agent_waiter_stops_on_withdrawn_and_does_not_run() -> None:
    request_id = await _park(status="withdrawn")
    envelope = {
        "status": "awaiting_approval",
        "op_id": _OP_ID,
        "extras": {"approval_request_id": str(request_id)},
    }

    with patch(
        "meho_backplane.agent.approval_wait._resume_approved_or_already_resumed",
        AsyncMock(),
    ) as resume:
        result = await resume_or_surface_awaiting_approval(
            operator=_operator(),
            call_arguments={"connector_id": _CONNECTOR_ID, "op_id": _OP_ID, "params": _PARAMS},
            awaiting_envelope=envelope,
            timeout_seconds=5.0,
        )

    resume.assert_not_awaited()
    assert result["extras"]["error_code"] == "approval_withdrawn"
    assert result["extras"]["decision"] == "withdrawn"
