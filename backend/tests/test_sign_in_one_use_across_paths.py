# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The sign-in of an own-login unblock must not have approved anything.

A sign-in that already approved a request cannot remove the person's own
block. The refusal is the fresh sign-in challenge, so the person signs in
again. An approve asks nothing about its sign-in: a sign-in that removed
the person's own block still approves, also a ``destructive`` request.
Another person's unblock spends no sign-in.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import respx
import structlog.testing
from httpx import ASGITransport
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from meho_backplane.auth import principal_block
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.principal_block import reset_block_cache
from meho_backplane.auth.sign_in_use import _use_of
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    ApprovalRequestStatus,
    AuditLog,
    PrincipalBlock,
    Tenant,
)
from meho_backplane.main import app
from meho_backplane.operations import approval_queue
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import create_pending_request
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import (
    AUDIENCE,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from ._production_log_lines import json_lines, production_logging, request_context_fields

_TENANT = uuid.UUID("00000000-0000-0000-0000-00000000c10a")
_TENANT_B = uuid.UUID("00000000-0000-0000-0000-00000000c10b")
_PERSON = "platform-person"
_OTHER = "other-person"
_PARAMS: dict[str, Any] = {"disk_gb": 40}
_WHY = "the block was a mistake"
_ROUTE = "/api/v1/principals/blocked"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    for name in (
        "FRESH_SIGN_IN_MAX_AGE_SECONDS",
        "PER_ACTION_SIGN_IN_MAX_AGE_SECONDS",
        "KEYCLOAK_CLI_APPROVE_CLIENT_ID",
        "APPROVAL_SIGN_IN_LEVEL",
    ):
        monkeypatch.delenv(name, raising=False)
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_block_cache()
    _SIGN_IN_TIMES.clear()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_block_cache()


@pytest.fixture(autouse=True)
def _fake_resume(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replace the re-dispatch after an approve."""
    from meho_backplane.api.v1 import approvals as approvals_module

    async def _resume(*, operator: Operator, request: ApprovalRequest, params: Any) -> Any:
        return SimpleNamespace(status="ok", op_id=request.op_id, result=None, error=None)

    monkeypatch.setattr(approvals_module, "_resume_dispatch_after_approval", _resume)


@pytest.fixture
async def _client() -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    key = make_rsa_keypair("kid-sign-in-one-use")
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as ac:
            yield ac, key


#: The ``auth_time`` of each sign-in of the running test, so one *sid* is one sign-in.
_SIGN_IN_TIMES: dict[str, int] = {}


def _sign_in(key: Any, sid: str, *, sub: str = _PERSON) -> str:
    """A token of one sign-in: the same *sid* is the same sign-in."""
    return mint_token(
        key,
        sub=sub,
        tenant_id=str(_TENANT),
        tenant_role=TenantRole.TENANT_ADMIN.value,
        fresh_sign_in=True,
        extra_claims={
            "platform_admin": True,
            "sid": sid,
            "auth_time": _SIGN_IN_TIMES.setdefault(sid, int(time.time())),
        },
    )


async def _seed_block(sub: str = _PERSON) -> None:
    """Block *sub* in the tenant."""
    async with get_sessionmaker()() as session:
        await _ensure_tenant(session, _TENANT)
        session.add(
            PrincipalBlock(
                sub=sub,
                scope=str(_TENANT),
                reason="left the team",
                blocked_by_sub="admin-person",
                blocked_at=datetime.now(UTC),
            )
        )
        await session.commit()


async def _blocked(sub: str = _PERSON) -> bool:
    async with get_sessionmaker()() as session:
        rows = await session.execute(select(PrincipalBlock).where(PrincipalBlock.sub == sub))
        return rows.first() is not None


async def _ensure_tenant(session: Any, tenant: uuid.UUID) -> None:
    if await session.get(Tenant, tenant) is None:
        session.add(Tenant(id=tenant, slug=f"one-use-{tenant.hex[-4:]}", name="One use"))
        await session.flush()


async def _park(*, destructive: bool, tenant: uuid.UUID = _TENANT) -> uuid.UUID:
    requester = Operator(
        sub="op-requester",
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )
    async with get_sessionmaker()() as session:
        await _ensure_tenant(session, tenant)
        request = await create_pending_request(
            session,
            operator=requester,
            connector_id="vmware-rest-9.0",
            op_id="vm.create",
            target=None,
            params=_PARAMS,
            params_hash=compute_params_hash(_PARAMS),
            proposed_effect={
                "op_id": "vm.create",
                "safety_level": "destructive" if destructive else "caution",
                "registered_level": "destructive" if destructive else "caution",
            },
            preview_hash="preview-hash" if destructive else None,
        )
        await session.commit()
        return request.id


async def _status(request_id: uuid.UUID) -> str:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        return row.status


async def _approve(
    ac: httpx.AsyncClient, request_id: uuid.UUID, token: str, tenant: uuid.UUID | None = None
) -> httpx.Response:
    headers = {"Authorization": f"Bearer {token}"}
    if tenant is not None:
        headers["Meho-Tenant"] = str(tenant)
    return await ac.post(
        f"/api/v1/approvals/{request_id}/decide",
        json={"decision": "approved", "reason": ""},
        headers=headers,
    )


async def _unblock(ac: httpx.AsyncClient, token: str, sub: str = _PERSON) -> httpx.Response:
    return await ac.request(
        "DELETE",
        f"{_ROUTE}/{sub}",
        json={"reason": _WHY},
        headers={"Authorization": f"Bearer {token}", "Meho-Tenant": str(_TENANT)},
    )


def _assert_used(response: httpx.Response) -> None:
    assert response.status_code == 401, response.text
    assert response.json()["detail"].startswith("fresh_sign_in_already_used: ")
    assert "insufficient_user_authentication" in response.headers["www-authenticate"]


@pytest.mark.asyncio
async def test_a_sign_in_that_removed_the_own_block_still_approves_a_destructive_request(
    _client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = _client
    await _seed_block()
    destructive = await _park(destructive=True)

    assert (await _unblock(ac, _sign_in(key, "s-unblock-first"))).status_code == 200
    approved = await _approve(ac, destructive, _sign_in(key, "s-unblock-first"))

    assert approved.status_code == 200, approved.text
    assert await _status(destructive) == ApprovalRequestStatus.APPROVED.value


@pytest.mark.asyncio
async def test_a_sign_in_that_approved_a_destructive_request_cannot_remove_the_own_block(
    _client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = _client
    destructive = await _park(destructive=True)
    assert (await _approve(ac, destructive, _sign_in(key, "s-approve-first"))).status_code == 200
    await _seed_block()

    refused = await _unblock(ac, _sign_in(key, "s-approve-first"))

    _assert_used(refused)
    assert await _blocked()
    # A second sign-in works for the second step.
    assert (await _unblock(ac, _sign_in(key, "s-second"))).status_code == 200
    assert not await _blocked()


@pytest.mark.asyncio
async def test_a_sign_in_that_approved_a_plain_request_cannot_remove_the_own_block(
    _client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = _client
    plain = await _park(destructive=False)
    assert (await _approve(ac, plain, _sign_in(key, "s-plain"))).status_code == 200
    await _seed_block()

    _assert_used(await _unblock(ac, _sign_in(key, "s-plain")))
    assert await _blocked()


@pytest.mark.asyncio
async def test_a_sign_in_that_removed_the_own_block_still_approves_a_plain_request(
    _client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = _client
    await _seed_block()
    plain = await _park(destructive=False)

    assert (await _unblock(ac, _sign_in(key, "s-mixed"))).status_code == 200

    assert (await _approve(ac, plain, _sign_in(key, "s-mixed"))).status_code == 200


@pytest.mark.asyncio
async def test_removing_the_block_of_another_person_does_not_use_up_a_sign_in(
    _client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = _client
    await _seed_block(_OTHER)
    destructive = await _park(destructive=True)

    assert (await _unblock(ac, _sign_in(key, "s-other"), _OTHER)).status_code == 200

    assert (await _approve(ac, destructive, _sign_in(key, "s-other"))).status_code == 200


@pytest.mark.asyncio
async def test_a_sign_in_that_removed_the_own_block_in_one_tenant_still_approves_in_another(
    _client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = _client
    await _seed_block()
    destructive = await _park(destructive=True, tenant=_TENANT_B)

    assert (await _unblock(ac, _sign_in(key, "s-tenants-unblock"))).status_code == 200
    approved = await _approve(ac, destructive, _sign_in(key, "s-tenants-unblock"), _TENANT_B)

    assert approved.status_code == 200, approved.text
    assert await _status(destructive) == ApprovalRequestStatus.APPROVED.value
    assert not await _blocked()


@pytest.mark.asyncio
async def test_a_sign_in_that_approved_in_one_tenant_cannot_remove_the_own_block_in_another(
    _client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = _client
    await _seed_block()
    destructive = await _park(destructive=True, tenant=_TENANT_B)

    approved = await _approve(ac, destructive, _sign_in(key, "s-tenants-approve"), _TENANT_B)
    assert approved.status_code == 200, approved.text
    refused = await _unblock(ac, _sign_in(key, "s-tenants-approve"))

    _assert_used(refused)
    assert await _blocked()
    assert await _status(destructive) == ApprovalRequestStatus.APPROVED.value


async def _unblock_rows() -> list[AuditLog]:
    """The ``principal.unblock`` rows that name a removed login (not the request records)."""
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog))).scalars().all()
    return [r for r in rows if "unblocked_sub" in (r.payload or {})]


@pytest.mark.parametrize("step", ["lock", "scan"])
@pytest.mark.asyncio
async def test_a_database_error_in_the_sign_in_check_answers_503_and_keeps_the_block(
    _client: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    ac, key = _client
    await _seed_block()

    async def _fail(*args: Any, **kwargs: Any) -> Any:
        raise OperationalError("SELECT 1", {}, ConnectionError("database went away"))

    if step == "lock":
        monkeypatch.setattr(approval_queue, "take_approval_lock", _fail)
    else:
        monkeypatch.setattr(principal_block, "earlier_sign_in_uses", _fail)

    response = await _unblock(ac, _sign_in(key, "s-database-down"))

    assert response.status_code == 503, response.text
    assert response.json()["detail"] == "principal_block_check_unavailable"
    assert await _blocked()
    assert await _unblock_rows() == []


#: The fields a warning of the sign-in check adds of its own to the request log context.
_LINE_FIELDS = {"event", "level", "timestamp"}


@pytest.mark.parametrize("step", ["lock", "scan"])
@pytest.mark.asyncio
async def test_a_failed_sign_in_check_adds_no_login_field_of_its_own_and_no_error_text(
    _client: tuple[httpx.AsyncClient, Any],
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    step: str,
) -> None:
    ac, key = _client
    # With the level check off, no other line of the call adds a login field of its own.
    monkeypatch.setenv("APPROVAL_SIGN_IN_LEVEL", "off")
    get_settings.cache_clear()
    login = f"login-{uuid.uuid4().hex}"
    sign_in_key = f"key-{uuid.uuid4().hex}"
    await _seed_block(login)

    async def _fail(*args: Any, **kwargs: Any) -> Any:
        params = {"sub": login, "sign_in_key": sign_in_key, "args": repr(args), **kwargs}
        raise OperationalError(f"SELECT {login} {sign_in_key}", params, ConnectionError(login))

    if step == "lock":
        monkeypatch.setattr(approval_queue, "take_approval_lock", _fail)
    else:
        monkeypatch.setattr(principal_block, "earlier_sign_in_uses", _fail)
    capfd.readouterr()

    # The line as production writes it, after the request log context was merged.
    with production_logging():
        response = await _unblock(ac, _sign_in(key, "s-log-database", sub=login), login)
    out = capfd.readouterr().out
    assert response.status_code == 503, response.text
    lines = json_lines(out)
    context = request_context_fields(lines)
    assert {"request_id", "operator_sub", "tenant_id"} <= context
    failed = [line for line in lines if line["event"] == "principal_unblock_sign_in_check_failed"]
    assert len(failed) == 1, lines
    assert set(failed[0]) == context | _LINE_FIELDS | {"operation", "error_type", "error_code"}
    assert failed[0]["level"] == "warning"
    assert failed[0]["operation"] == "sign_in_check"
    assert failed[0]["error_type"] == "OperationalError"
    assert failed[0]["error_code"] == "none"
    assert failed[0]["operator_sub"] == login
    assert sign_in_key not in out
    assert "SELECT" not in out

    # The line before the merge: the call adds no login field of its own.
    with structlog.testing.capture_logs() as logs:
        response = await _unblock(ac, _sign_in(key, "s-log-database", sub=login), login)
    assert response.status_code == 503, response.text
    assert [e for e in logs if e["event"] == "principal_unblock_sign_in_check_failed"] == [
        {
            "event": "principal_unblock_sign_in_check_failed",
            "log_level": "warning",
            "operation": "sign_in_check",
            "error_type": "OperationalError",
            "error_code": "none",
        }
    ]
    assert login not in repr(logs)
    assert sign_in_key not in repr(logs)
    assert await _blocked(login)


@pytest.mark.asyncio
async def test_a_reused_sign_in_adds_no_login_field_of_its_own_and_no_error_text(
    _client: tuple[httpx.AsyncClient, Any],
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    ac, key = _client
    monkeypatch.setenv("APPROVAL_SIGN_IN_LEVEL", "off")
    get_settings.cache_clear()
    plain = await _park(destructive=False)
    assert (await _approve(ac, plain, _sign_in(key, "s-log-reused"))).status_code == 200
    await _seed_block()
    capfd.readouterr()

    # The line as production writes it, after the request log context was merged.
    with production_logging():
        _assert_used(await _unblock(ac, _sign_in(key, "s-log-reused")))
    lines = json_lines(capfd.readouterr().out)
    context = request_context_fields(lines)
    assert {"request_id", "operator_sub", "tenant_id"} <= context
    reused = [line for line in lines if line["event"] == "principal_unblock_sign_in_reused"]
    assert len(reused) == 1, lines
    assert set(reused[0]) == context | _LINE_FIELDS
    assert reused[0]["level"] == "warning"
    assert reused[0]["operator_sub"] == _PERSON

    # The line before the merge: the call adds no login field of its own.
    with structlog.testing.capture_logs() as logs:
        _assert_used(await _unblock(ac, _sign_in(key, "s-log-reused")))
    reused_events = [e for e in logs if e["event"] == "principal_unblock_sign_in_reused"]
    assert reused_events == [{"event": "principal_unblock_sign_in_reused", "log_level": "warning"}]
    assert _PERSON not in repr(logs)


@pytest.mark.parametrize(("decision", "counts"), [("rejected", False), ("approved", True)])
def test_a_reject_is_not_a_use_of_the_sign_in(decision: str, counts: bool) -> None:
    """A rejected decision row is no use, also when it holds ``approval_auth``."""
    key = "sign-in-key"
    payload = {"decision": decision, "approval_auth": {"sign_in_key": key, "single_use": False}}

    use = _use_of("approval.decision", 200, payload, key)

    assert (use is not None) is counts


_RUN_APPROVE_PATH = "/api/v1/service-principals/run-approvals/7f0c/approve"


@pytest.mark.parametrize(
    ("path", "status_code", "op_id", "row_key", "counts"),
    [
        (_RUN_APPROVE_PATH, 200, "run_approval.approve", "sign-in-key", True),
        (_RUN_APPROVE_PATH, 409, "run_approval.approve", "sign-in-key", False),
        (_RUN_APPROVE_PATH, 403, "run_approval.approve", "sign-in-key", False),
        (_RUN_APPROVE_PATH, 500, "run_approval.approve", "sign-in-key", False),
        (_RUN_APPROVE_PATH, 200, "run_approval.approve", "another-sign-in", False),
        (_RUN_APPROVE_PATH, 200, "run_approval.revoke", "sign-in-key", False),
        ("/api/v1/approvals/7f0c/approve", 200, "run_approval.approve", "sign-in-key", False),
    ],
    ids=[
        "approved",
        "refused-409",
        "refused-403",
        "failed-500",
        "another-sign-in",
        "another-step-of-the-run",
        "another-route",
    ],
)
def test_only_an_answered_approve_of_a_run_is_a_use_of_the_sign_in(
    path: str, status_code: int, op_id: str, row_key: str, counts: bool
) -> None:
    payload = {"op_id": op_id, "approval_auth": {"sign_in_key": row_key}}

    use = _use_of(path, status_code, payload, "sign-in-key")

    assert (use is not None) is counts
