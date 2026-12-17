# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""REST tests for ``/api/v1/service-principals/run-approvals`` (#4126).

* Only a service principal asks for a run approval.
* Approve is a person's decision: a machine token gets 403, a person's
  stored token (not made for the approval client) gets 401
  ``approval_sign_in_required`` with the RFC 9470 challenge, and the
  request stays pending. A token of the approval client approves, whatever
  the age and the ``acr`` of its sign-in. There is no MCP tool.
* A sign-in that approved a run cannot remove the person's own block. A
  refused approve uses up no sign-in. The approve takes the lock of its
  sign-in, then the lock of the person, and stores its audit row together
  with the approve.
* Only one person approves a pending run: of two approves at the same
  moment, one gets 200 and the other 409.
* An approve answers 200 only when it is stored. When the notes of its
  answer cannot be looked up, the run stays pending.
* An approve reads the block list with no copy: a person blocked a moment
  ago gets 403 ``principal_blocked``, a block list that cannot be read
  gives 503, and in both cases the run stays pending.
* A call whose cover cannot read the block list does not run: REST and
  MCP answer ``status: error`` with ``principal_block_check_unavailable``.
  A preview on REST gets the same answer.
* A block on REST revokes the person's run approval. The next call of the
  run waits, its wait reason names the run approval and does not say that
  a person is blocked, and no use of the run approval is written.
* Revoke needs a person; end is for the principal that asked.
* Every route is limited to the caller's tenant.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from httpx import ASGITransport
from sqlalchemy import select, update

from meho_backplane import op_classes
from meho_backplane.api.v1 import run_approvals as run_approvals_api
from meho_backplane.auth import principal_block
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.principal_block import PRINCIPAL_BLOCKED_MESSAGE, reset_block_cache
from meho_backplane.auth.sign_in_use import SIGN_IN_LOCK_SCOPE
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    AuditLog,
    EndpointDescriptor,
    PrincipalBlock,
    TenantPolicy,
)
from meho_backplane.main import app
from meho_backplane.mcp import registry as mcp_registry
from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
from meho_backplane.operations import (
    approval_queue,
    register_typed_operation,
    reset_dispatcher_caches,
    run_approval_notes,
)
from meho_backplane.operations._principal_block_gate import unavailable_refusal
from meho_backplane.operations.run_approvals import APPROVER_LOCK_SCOPE
from meho_backplane.policy.document import document_of, parse_policy_file
from meho_backplane.retrieval.embedding import EMBEDDING_DIMENSION
from meho_backplane.settings import get_settings

from ._confirmed_facts import confirmed_facts
from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks
from ._people_behind_helpers import give_service_a_known_person

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_SERVICE_SUB = "svc-sub-4126"
_BASE = "/api/v1/service-principals/run-approvals"
_BODY: dict[str, Any] = {
    "work_ref": "run-0001",
    "entries": [{"connector_id": "vmware-rest-9.0", "op_id": "POST:/vcenter/vm"}],
    "reason": "build one VM",
}


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.delenv("FRESH_SIGN_IN_MAX_AGE_SECONDS", raising=False)
    monkeypatch.delenv("KEYCLOAK_CLI_APPROVE_CLIENT_ID", raising=False)
    monkeypatch.delenv("APPROVAL_SIGN_IN_LEVEL", raising=False)
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


_DANGEROUS_OP = "POST:/vcenter/vm/{vm}/power?action=reset"


@pytest.fixture(autouse=True)
async def _descriptors(_settings_env: None) -> None:
    """The operations the tests list; approve reads each one's risk level."""
    async with get_sessionmaker()() as session:
        for op_id, level in (("POST:/vcenter/vm", "caution"), (_DANGEROUS_OP, "dangerous")):
            session.add(
                EndpointDescriptor(
                    product="vmware",
                    version="9.0",
                    impl_id="vmware-rest",
                    op_id=op_id,
                    method="POST",
                    source_kind="ingested",
                    safety_level=level,
                    requires_approval=False,
                    parameter_schema={},
                    tenant_id=None,
                    # A person confirmed its facts. Without them every call of an imported
                    # operation waits for a person, and no run approval may list it.
                    **confirmed_facts("POST"),
                )
            )
        await session.commit()


@pytest.fixture(autouse=True)
async def _known_person_behind(_settings_env: None) -> None:
    """The service login has a known person behind it, who approves nothing here."""
    for tenant_id in (_TENANT_A, _TENANT_B):
        await give_service_a_known_person(tenant_id, _SERVICE_SUB)


@pytest.fixture
def key() -> Any:
    return make_rsa_keypair("kid-run-approvals")


@pytest.fixture
def client(key: Any) -> Iterator[TestClient]:
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        yield TestClient(app)


def _service(
    key: Any,
    *,
    tenant: uuid.UUID = _TENANT_A,
    sub: str = _SERVICE_SUB,
    role: TenantRole = TenantRole.OPERATOR,
) -> dict[str, str]:
    token = mint_token(
        key,
        sub=sub,
        tenant_role=role.value,
        tenant_id=str(tenant),
        principal_kind="service",
    )
    return {"Authorization": f"Bearer {token}"}


def _agent(key: Any) -> dict[str, str]:
    token = mint_token(
        key,
        sub="agent-sub",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_A),
        principal_kind="agent",
    )
    return {"Authorization": f"Bearer {token}"}


def _person(
    key: Any,
    *,
    tenant: uuid.UUID = _TENANT_A,
    fresh: bool = True,
    role: TenantRole = TenantRole.OPERATOR,
    acr: str | None = None,
    sign_in_age: int | None = None,
) -> dict[str, str]:
    """A person's token. *fresh*: made for the approval client, signed in just now.

    *sign_in_age* moves the sign-in that many seconds into the past.
    """
    extra: dict[str, Any] = {"acr": acr} if acr else {}
    if sign_in_age is not None:
        extra["auth_time"] = int(time.time()) - sign_in_age
    token = mint_token(
        key,
        sub="person-approver",
        tenant_role=role.value,
        tenant_id=str(tenant),
        fresh_sign_in=fresh,
        extra_claims=extra or None,
    )
    return {"Authorization": f"Bearer {token}"}


def _request(client: TestClient, key: Any) -> str:
    response = client.post(_BASE, headers=_service(key), json=_BODY)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["status"] == "pending"
    assert body["principal_sub"] == _SERVICE_SUB
    return str(body["id"])


def _status(client: TestClient, key: Any, run_approval_id: str) -> str:
    response = client.get(f"{_BASE}/{run_approval_id}", headers=_service(key))
    assert response.status_code == 200, response.text
    return str(response.json()["status"])


def test_service_principal_asks_and_a_person_approves(client: TestClient, key: Any) -> None:
    run_approval_id = _request(client, key)

    response = client.post(f"{_BASE}/{run_approval_id}/approve", headers=_person(key))

    assert response.status_code == 200, response.text
    assert response.json()["status"] == "approved"
    assert response.json()["approved_by_sub"] == "person-approver"
    # The add-on reads the result while it waits.
    assert _status(client, key, run_approval_id) == "approved"
    listed = client.get(_BASE, params={"status": "approved"}, headers=_person(key))
    assert [item["id"] for item in listed.json()["run_approvals"]] == [run_approval_id]


@pytest.mark.asyncio
async def test_approve_writes_an_audit_row_with_the_sign_in(client: TestClient, key: Any) -> None:
    run_approval_id = _request(client, key)
    response = client.post(f"{_BASE}/{run_approval_id}/approve", headers=_person(key))
    assert response.status_code == 200, response.text

    async with get_sessionmaker()() as session:
        rows = (
            await session.scalars(
                select(AuditLog).where(AuditLog.operator_sub == "person-approver")
            )
        ).all()
    approve_rows = [r for r in rows if r.payload.get("op_id") == "run_approval.approve"]
    assert len(approve_rows) == 1
    assert approve_rows[0].payload["run_approval_id"] == run_approval_id
    assert approve_rows[0].payload["approval_auth"]["channel"] == "rest"


_PLATFORM_ADMIN = "platform-person"


def _platform_admin(key: Any) -> dict[str, str]:
    """A platform admin's token of the approval client. Each call is a new sign-in."""
    token = mint_token(
        key,
        sub=_PLATFORM_ADMIN,
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_A),
        platform_admin=True,
        fresh_sign_in=True,
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def _own_block() -> Iterator[None]:
    """The tests that block the platform admin start and end with no cached block."""
    reset_block_cache()
    yield
    reset_block_cache()


async def _block_the_platform_admin() -> None:
    async with get_sessionmaker()() as session:
        session.add(
            PrincipalBlock(
                sub=_PLATFORM_ADMIN,
                scope=str(_TENANT_A),
                reason="left the team",
                blocked_by_sub="admin-person",
                blocked_at=datetime.now(UTC),
            )
        )
        await session.commit()


async def _platform_admin_is_blocked() -> bool:
    async with get_sessionmaker()() as session:
        rows = await session.execute(
            select(PrincipalBlock).where(PrincipalBlock.sub == _PLATFORM_ADMIN)
        )
        return rows.first() is not None


def _remove_own_block(client: TestClient, headers: dict[str, str]) -> Any:
    return client.request(
        "DELETE",
        f"/api/v1/principals/blocked/{_PLATFORM_ADMIN}",
        json={"reason": "the block was a mistake"},
        headers=headers,
    )


@pytest.mark.asyncio
async def test_a_sign_in_that_approved_a_run_cannot_remove_the_own_block(
    client: TestClient, key: Any, _own_block: None
) -> None:
    run_approval_id = _request(client, key)
    sign_in = _platform_admin(key)
    approved = client.post(f"{_BASE}/{run_approval_id}/approve", headers=sign_in)
    assert approved.status_code == 200, approved.text
    await _block_the_platform_admin()

    refused = _remove_own_block(client, sign_in)

    assert refused.status_code == 401, refused.text
    assert refused.json()["detail"].startswith("fresh_sign_in_already_used: ")
    assert "insufficient_user_authentication" in refused.headers["WWW-Authenticate"]
    assert await _platform_admin_is_blocked()
    # A second sign-in removes the block.
    assert _remove_own_block(client, _platform_admin(key)).status_code == 200
    assert not await _platform_admin_is_blocked()


@pytest.mark.asyncio
async def test_a_refused_approve_of_a_run_uses_up_no_sign_in(
    client: TestClient, key: Any, _own_block: None
) -> None:
    run_approval_id = _request(client, key)
    first = client.post(f"{_BASE}/{run_approval_id}/approve", headers=_person(key))
    assert first.status_code == 200, first.text
    sign_in = _platform_admin(key)
    # The list is approved already, so this approve is refused.
    refused = client.post(f"{_BASE}/{run_approval_id}/approve", headers=sign_in)
    assert refused.status_code == 409, refused.text
    await _block_the_platform_admin()

    removed = _remove_own_block(client, sign_in)

    assert removed.status_code == 200, removed.text
    assert not await _platform_admin_is_blocked()


def test_the_approve_takes_the_lock_of_its_sign_in(
    client: TestClient, key: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    taken: list[tuple[str, str]] = []
    take = approval_queue.take_approval_lock

    async def _take_and_note(session: Any, scope: str, lock_key: str) -> None:
        taken.append((scope, lock_key))
        await take(session, scope, lock_key)

    monkeypatch.setattr(approval_queue, "take_approval_lock", _take_and_note)
    run_approval_id = _request(client, key)

    response = client.post(f"{_BASE}/{run_approval_id}/approve", headers=_person(key))

    assert response.status_code == 200, response.text
    row = asyncio.run(_approve_audit_row())
    # The sign-in lock first, then the lock of the person that a block takes too.
    assert taken == [
        (SIGN_IN_LOCK_SCOPE, row.payload["approval_auth"]["sign_in_key"]),
        (APPROVER_LOCK_SCOPE, "person-approver"),
    ]
    assert row.status_code == 200


async def _approve_audit_row() -> AuditLog:
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(AuditLog))).all()
    approve_rows = [r for r in rows if r.payload.get("op_id") == "run_approval.approve"]
    assert len(approve_rows) == 1
    return approve_rows[0]


def test_the_approve_is_not_stored_when_its_audit_row_is_not(
    key: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _fail(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("the audit row was not written")

    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        client = TestClient(app, raise_server_exceptions=False)
        run_approval_id = _request(client, key)
        monkeypatch.setattr(run_approvals_api, "commit_with_request_audit_row", _fail)

        response = client.post(f"{_BASE}/{run_approval_id}/approve", headers=_person(key))

        assert response.status_code == 500, response.text
        assert _status(client, key, run_approval_id) == "pending"


async def _approve_rows() -> list[AuditLog]:
    """The audit rows of the approve requests, oldest first."""
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(AuditLog).order_by(AuditLog.occurred_at))).all()
    return [r for r in rows if r.payload.get("op_id") == "run_approval.approve"]


@pytest.fixture
async def async_client(key: Any) -> AsyncIterator[httpx.AsyncClient]:
    """A client whose requests run on the loop of the test, so two can overlap."""
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as ac:
            yield ac


@pytest.mark.asyncio
async def test_two_approves_of_one_pending_run_at_the_same_time_give_one_200_and_one_409(
    async_client: httpx.AsyncClient, key: Any, monkeypatch: pytest.MonkeyPatch, _own_block: None
) -> None:
    """Both people read the run as pending before either approve is stored.

    The first approve stops after its checks, at the lock of its sign-in.
    The second approve then runs to its end. So the first one writes on a
    run that is approved by then.
    """
    first_has_read_pending = asyncio.Event()
    second_is_stored = asyncio.Event()
    calls = 0
    take = approval_queue.take_approval_lock

    async def _take_and_hold_the_first(session: Any, scope: str, lock_key: str) -> None:
        nonlocal calls
        await take(session, scope, lock_key)
        calls += 1
        if calls == 1:
            first_has_read_pending.set()
            await asyncio.wait_for(second_is_stored.wait(), 10)

    monkeypatch.setattr(approval_queue, "take_approval_lock", _take_and_hold_the_first)
    asked = await async_client.post(_BASE, headers=_service(key), json=_BODY)
    assert asked.status_code == 201, asked.text
    approve_url = f"{_BASE}/{asked.json()['id']}/approve"
    late_sign_in = _platform_admin(key)

    first_task = asyncio.ensure_future(async_client.post(approve_url, headers=late_sign_in))
    await asyncio.wait_for(first_has_read_pending.wait(), 10)
    second = await async_client.post(approve_url, headers=_person(key))
    second_is_stored.set()
    first = await asyncio.wait_for(first_task, 10)

    assert second.status_code == 200, second.text
    assert first.status_code == 409, first.text
    assert "is approved; only a pending one can be approved" in first.json()["detail"]
    # The run names the one person who approved it.
    shown = await async_client.get(f"{_BASE}/{asked.json()['id']}", headers=_service(key))
    assert shown.json()["status"] == "approved"
    assert shown.json()["approved_by_sub"] == "person-approver"
    assert [(r.operator_sub, r.status_code) for r in await _approve_rows()] == [
        ("person-approver", 200),
        (_PLATFORM_ADMIN, 409),
    ]
    # The sign-in of the refused approve is not used: it still removes the own block.
    await _block_the_platform_admin()
    removed = await async_client.request(
        "DELETE",
        f"/api/v1/principals/blocked/{_PLATFORM_ADMIN}",
        json={"reason": "the block was a mistake"},
        headers=late_sign_in,
    )
    assert removed.status_code == 200, removed.text
    assert not await _platform_admin_is_blocked()


def test_the_approve_is_not_stored_when_the_notes_of_its_answer_cannot_be_looked_up(
    key: Any, monkeypatch: pytest.MonkeyPatch, _own_block: None
) -> None:
    async def _fail(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("the lookup failed")

    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        client = TestClient(app, raise_server_exceptions=False)
        run_approval_id = _request(client, key)
        sign_in = _platform_admin(key)

        with monkeypatch.context() as patched:
            patched.setattr(run_approval_notes, "wait_notes", _fail)
            response = client.post(f"{_BASE}/{run_approval_id}/approve", headers=sign_in)

        assert response.status_code == 500, response.text
        assert _status(client, key, run_approval_id) == "pending"
        # No audit row says that the approve worked.
        assert [r.status_code for r in asyncio.run(_approve_rows())] == [500]
        # The sign-in is not used: it still removes the own block.
        asyncio.run(_block_the_platform_admin())
        assert _remove_own_block(client, sign_in).status_code == 200
        assert not asyncio.run(_platform_admin_is_blocked())
        # The person approves again, and now it is stored.
        again = client.post(f"{_BASE}/{run_approval_id}/approve", headers=sign_in)
        assert again.status_code == 200, again.text
        assert _status(client, key, run_approval_id) == "approved"


async def _block_the_approver() -> None:
    """A block of the person that another process stored."""
    async with get_sessionmaker()() as session:
        session.add(
            PrincipalBlock(
                sub="person-approver",
                scope=str(_TENANT_A),
                reason="left the team",
                blocked_by_sub="admin-person",
                blocked_at=datetime.now(UTC),
            )
        )
        await session.commit()


@pytest.mark.usefixtures("_own_block")
def test_an_approve_of_a_person_blocked_a_moment_ago_gets_403_and_stores_nothing(
    client: TestClient, key: Any
) -> None:
    run_approval_id = _request(client, key)
    # The person's request reads the block list: this copy says "not blocked".
    assert client.get(_BASE, headers=_person(key)).status_code == 200
    asyncio.run(_block_the_approver())

    response = client.post(f"{_BASE}/{run_approval_id}/approve", headers=_person(key))

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": f"principal_blocked: {PRINCIPAL_BLOCKED_MESSAGE}"}
    assert _status(client, key, run_approval_id) == "pending"


@pytest.mark.usefixtures("_own_block")
def test_an_approve_when_the_block_list_cannot_be_read_gets_503_and_stores_nothing(
    client: TestClient, key: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_approval_id = _request(client, key)

    async def _unreadable(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("the database is down")

    # The checks of the sign-in read the copy; the approve reads the table.
    with monkeypatch.context() as patched:
        patched.setattr(principal_block, "_load_entries", _unreadable)
        response = client.post(f"{_BASE}/{run_approval_id}/approve", headers=_person(key))

    assert response.status_code == 503, response.text
    assert response.json() == {"detail": "principal_block_check_unavailable"}
    assert _status(client, key, run_approval_id) == "pending"


def test_person_cannot_ask_for_a_run_approval(client: TestClient, key: Any) -> None:
    response = client.post(_BASE, headers=_person(key), json=_BODY)

    assert response.status_code == 403
    assert response.json() == {"detail": "service_principal_required"}


@pytest.mark.parametrize("who", ["service", "agent"])
def test_token_of_a_machine_cannot_approve(client: TestClient, key: Any, who: str) -> None:
    run_approval_id = _request(client, key)
    headers = _service(key) if who == "service" else _agent(key)

    response = client.post(f"{_BASE}/{run_approval_id}/approve", headers=headers)

    assert response.status_code == 403
    assert response.json()["detail"].startswith("human_principal_required")
    assert _status(client, key, run_approval_id) == "pending"


def test_stored_token_of_a_person_alone_cannot_approve(client: TestClient, key: Any) -> None:
    run_approval_id = _request(client, key)

    response = client.post(f"{_BASE}/{run_approval_id}/approve", headers=_person(key, fresh=False))

    assert response.status_code == 401
    assert response.json()["detail"].startswith("approval_sign_in_required: ")
    assert "insufficient_user_authentication" in response.headers["WWW-Authenticate"]
    assert _status(client, key, run_approval_id) == "pending"


@pytest.mark.parametrize("removed_variable", [None, "required"], ids=["unset", "set-to-required"])
def test_a_sign_in_two_hours_old_without_the_approval_level_approves(
    client: TestClient,
    key: Any,
    monkeypatch: pytest.MonkeyPatch,
    removed_variable: str | None,
) -> None:
    """Nothing about the sign-in is asked, also on an install that still sets the old variable."""
    if removed_variable is not None:
        monkeypatch.setenv("APPROVAL_SIGN_IN_LEVEL", removed_variable)
        get_settings.cache_clear()
    run_approval_id = _request(client, key)

    accepted = client.post(
        f"{_BASE}/{run_approval_id}/approve",
        headers=_person(key, acr="1", sign_in_age=2 * 3600),
    )

    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["status"] == "approved"


def test_no_mcp_tool_reaches_run_approvals() -> None:
    names = [name for name in mcp_registry._TOOLS if "run_approval" in name]
    assert names == []


def test_machine_cannot_revoke_and_a_person_can(client: TestClient, key: Any) -> None:
    run_approval_id = _request(client, key)
    client.post(f"{_BASE}/{run_approval_id}/approve", headers=_person(key))

    denied = client.post(f"{_BASE}/{run_approval_id}/revoke", headers=_service(key), json={})
    revoked = client.post(
        f"{_BASE}/{run_approval_id}/revoke", headers=_person(key, fresh=False), json={}
    )

    assert denied.status_code == 403
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["status"] == "revoked"
    again = client.post(f"{_BASE}/{run_approval_id}/revoke", headers=_person(key), json={})
    assert again.status_code == 409


def test_the_principal_that_asked_ends_its_run(client: TestClient, key: Any) -> None:
    run_approval_id = _request(client, key)

    other = client.post(f"{_BASE}/{run_approval_id}/end", headers=_service(key, sub="svc-other"))
    ended = client.post(f"{_BASE}/{run_approval_id}/end", headers=_service(key))

    assert other.status_code == 404
    assert ended.status_code == 200, ended.text
    assert ended.json()["status"] == "ended"


def test_other_tenant_sees_and_approves_nothing(client: TestClient, key: Any) -> None:
    run_approval_id = _request(client, key)

    shown = client.get(f"{_BASE}/{run_approval_id}", headers=_person(key, tenant=_TENANT_B))
    approved = client.post(
        f"{_BASE}/{run_approval_id}/approve", headers=_person(key, tenant=_TENANT_B)
    )
    listed = client.get(_BASE, headers=_person(key, tenant=_TENANT_B))

    assert shown.status_code == 404
    assert approved.status_code == 404
    assert listed.json() == {"run_approvals": []}
    assert _status(client, key, run_approval_id) == "pending"


def test_read_only_role_cannot_list(client: TestClient, key: Any) -> None:
    response = client.get(_BASE, headers=_person(key, role=TenantRole.READ_ONLY))

    assert response.status_code == 403


def test_destructive_entry_and_second_request_are_refused(client: TestClient, key: Any) -> None:
    body = {
        **_BODY,
        "entries": [{"connector_id": "vmware-rest-9.0", "op_id": "DELETE:/vcenter/vm/{vm}"}],
    }
    refused = client.post(_BASE, headers=_service(key), json=body)
    assert refused.status_code == 422
    assert "never covers it" in refused.json()["detail"]

    _request(client, key)
    second = client.post(_BASE, headers=_service(key), json=_BODY)
    assert second.status_code == 409


def test_entry_that_runs_a_root_command_is_refused(
    client: TestClient, key: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # #6092 -- mark linux.script.run the way the linux-ssh connector does.
    monkeypatch.setattr(op_classes, "_ROOT_SHELL", {*op_classes._ROOT_SHELL, "linux.script.run"})

    body = {
        **_BODY,
        "entries": [
            *_BODY["entries"],
            {"connector_id": "linux-ssh-1.x", "op_id": "linux.script.run"},
        ],
    }
    refused = client.post(_BASE, headers=_service(key), json=body)
    assert refused.status_code == 422
    detail = refused.json()["detail"]
    assert detail.startswith("entries[1]: op 'linux.script.run' runs a command as root on the host")
    assert "a person approves each call" in detail

    _request(client, key)


def _store_a_policy_that_cannot_be_read() -> None:
    """Write the tenant's stored policy row by hand: no route can store a part MEHO cannot read."""

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                TenantPolicy(
                    tenant_id=_TENANT_A,
                    document={"approvals": {"levels": {"dangerous": 42}}},
                    set_by_sub="fixture",
                )
            )

    asyncio.run(_do())


def _refused_turn_down_rules(run_approval_id: str) -> list[Any]:
    """The rule each refused turn-down of *run_approval_id* names on its audit row."""

    async def _do() -> list[Any]:
        async with get_sessionmaker()() as session:
            rows = (await session.execute(select(AuditLog))).scalars().all()
        return [
            (row.payload or {}).get("approval_rule")
            for row in rows
            if row.status_code == 403 and f"{run_approval_id}/revoke" in (row.path or "")
        ]

    return asyncio.run(_do())


def test_only_a_platform_admin_turns_down_a_run_while_the_stored_policy_cannot_be_read(
    client: TestClient, key: Any
) -> None:
    run_approval_id = _request(client, key)
    _store_a_policy_that_cannot_be_read()

    admin = client.post(
        f"{_BASE}/{run_approval_id}/revoke",
        headers=_person(key, role=TenantRole.TENANT_ADMIN),
        json={},
    )
    assert admin.status_code == 403, admin.text
    assert "approve:policy_not_readable" in admin.text
    assert "The stored policy of this tenant cannot be read" in admin.text
    assert _status(client, key, run_approval_id) == "pending"
    assert _refused_turn_down_rules(run_approval_id) == ["approve:policy_not_readable"]

    platform_token = mint_token(
        key,
        sub="platform-person",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_A),
        platform_admin=True,
        fresh_sign_in=True,
    )
    turned_down = client.post(
        f"{_BASE}/{run_approval_id}/revoke",
        headers={"Authorization": f"Bearer {platform_token}"},
        json={},
    )
    assert turned_down.status_code == 200, turned_down.text
    assert turned_down.json()["status"] == "revoked"


# ---------------------------------------------------------------------------
# Through the REST door: the cover asks the approve rule again at the call
# ---------------------------------------------------------------------------

#: A tenant policy in which only an Admin approves a ``dangerous`` call.
_DANGEROUS_ADMIN = "policy: v1\napprovals:\n  levels:\n    dangerous: Admin\n"


@pytest.fixture
async def stub_call() -> AsyncIterator[str]:
    """A typed ``caution`` operation the service login calls; yields its connector id."""
    from . import test_run_approvals as runs

    clear_registry()
    reset_dispatcher_caches()
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.0] * EMBEDDING_DIMENSION
    embedding.encode.return_value = [[0.0] * EMBEDDING_DIMENSION]
    embedding.dimension = EMBEDDING_DIMENSION
    register_connector_v2(product="stub", version="", impl_id="", cls=runs._StubConnector)
    await register_typed_operation(
        product="stub",
        version="1.x",
        impl_id="stub",
        op_id=runs._STUB_OP,
        handler=runs._stub_deploy,
        summary="Stub deploy for run approval tests.",
        description="A caution-level write a service principal needs an approval for.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="caution",
        embedding_service=embedding,
    )
    yield runs._STUB_CONNECTOR
    clear_registry()
    reset_dispatcher_caches()


def _store_dangerous_admin() -> None:
    parsed = parse_policy_file(_DANGEROUS_ADMIN.encode())

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                TenantPolicy(
                    tenant_id=_TENANT_A, document=document_of(parsed.model), set_by_sub="fixture"
                )
            )

    asyncio.run(_do())


def _raise_the_stub_to_dangerous() -> None:
    from .test_run_approvals import _STUB_OP

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            await session.execute(
                update(EndpointDescriptor)
                .where(EndpointDescriptor.op_id == _STUB_OP)
                .values(safety_level="dangerous")
            )

    asyncio.run(_do())


def _call_stub(client: TestClient, key: Any, connector_id: str) -> dict[str, Any]:
    from .test_run_approvals import _STUB_OP

    response = client.post(
        "/api/v1/operations/call",
        headers={**_service(key), "Meho-Work-Ref": "run-0001"},
        json={"connector_id": connector_id, "op_id": _STUB_OP, "params": {}},
    )
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


@pytest.mark.parametrize(
    ("approver_role", "covered"),
    [(TenantRole.OPERATOR, False), (TenantRole.TENANT_ADMIN, True)],
    ids=["operator", "admin"],
)
def test_a_call_raised_after_the_approve_runs_only_when_the_approver_may_approve_it(
    client: TestClient, key: Any, stub_call: str, approver_role: TenantRole, covered: bool
) -> None:
    """Only an Admin approves ``dangerous``: an Operator's list does not cover the raised call."""
    from .test_run_approvals import _STUB_OP

    _store_dangerous_admin()
    asked = client.post(
        _BASE,
        headers=_service(key),
        json={
            "work_ref": "run-0001",
            "entries": [{"connector_id": stub_call, "op_id": _STUB_OP}],
            "reason": "deploy",
        },
    )
    assert asked.status_code == 201, asked.text
    approved = client.post(
        f"{_BASE}/{asked.json()['id']}/approve", headers=_person(key, role=approver_role)
    )
    assert approved.status_code == 200, approved.text
    assert _call_stub(client, key, stub_call)["status"] == "ok"

    _raise_the_stub_to_dangerous()
    answer = _call_stub(client, key, stub_call)

    if covered:
        assert answer["status"] == "ok", answer
        assert answer["result"] == {"deployed": True}
    else:
        assert answer["status"] == "awaiting_approval", answer
        assert answer["result"] is None, answer


def _approve_the_stub_run(client: TestClient, key: Any, connector_id: str) -> str:
    """A person approves the stub for the run; one call of it runs. Returns its id."""
    from .test_run_approvals import _STUB_OP

    asked = client.post(
        _BASE,
        headers=_service(key),
        json={
            "work_ref": "run-0001",
            "entries": [{"connector_id": connector_id, "op_id": _STUB_OP}],
            "reason": "deploy",
        },
    )
    assert asked.status_code == 201, asked.text
    approved = client.post(f"{_BASE}/{asked.json()['id']}/approve", headers=_person(key))
    assert approved.status_code == 200, approved.text
    # The checks of the caller read the copy of the block list this call fills.
    assert _call_stub(client, key, connector_id)["status"] == "ok"
    return str(asked.json()["id"])


async def _unreadable_block_list(*args: Any, **kwargs: Any) -> Any:
    raise RuntimeError("the database is down")


@pytest.mark.usefixtures("_own_block")
def test_a_call_whose_cover_cannot_read_the_block_list_gets_the_answer_on_rest(
    client: TestClient, key: Any, stub_call: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from .test_run_approvals import _STUB_OP

    _approve_the_stub_run(client, key, stub_call)

    # This client gets what a caller gets, also a 500.
    with monkeypatch.context() as patched:
        patched.setattr(principal_block, "_load_entries", _unreadable_block_list)
        response = TestClient(app, raise_server_exceptions=False).post(
            "/api/v1/operations/call",
            headers={**_service(key), "Meho-Work-Ref": "run-0001"},
            json={"connector_id": stub_call, "op_id": _STUB_OP, "params": {}},
        )

    assert response.status_code == 200, response.text
    answer = response.json()
    assert answer["status"] == "error", answer
    assert answer["extras"]["error_code"] == "principal_block_check_unavailable"
    assert answer["extras"]["execution_outcome"] == "not_started"


@pytest.mark.usefixtures("_own_block")
def test_a_call_whose_cover_cannot_read_the_block_list_gets_the_answer_on_mcp(
    client: TestClient, key: Any, stub_call: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from .test_run_approvals import _STUB_OP

    _approve_the_stub_run(client, key, stub_call)
    service = Operator(
        sub=_SERVICE_SUB,
        name=None,
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.SERVICE,
    )

    async def _the_service() -> Operator:
        return service

    with monkeypatch.context() as patched:
        patched.setitem(app.dependency_overrides, verify_mcp_jwt_and_bind, _the_service)
        patched.setattr(principal_block, "_load_entries", _unreadable_block_list)
        response = TestClient(app, raise_server_exceptions=False).post(
            "/mcp",
            headers={"Meho-Work-Ref": "run-0001"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "call_operation",
                    "arguments": {"connector_id": stub_call, "op_id": _STUB_OP, "params": {}},
                },
            },
        )

    assert response.status_code == 200, response.text
    body = response.json()
    assert "error" not in body, body
    assert body["result"]["isError"] is True
    answer = body["result"]["structuredContent"]
    assert answer["status"] == "error", answer
    assert answer["extras"]["error_code"] == "principal_block_check_unavailable"
    assert answer["extras"]["execution_outcome"] == "not_started"


@pytest.mark.usefixtures("_own_block")
def test_a_preview_whose_cover_cannot_read_the_block_list_gets_the_answer_of_the_call(
    client: TestClient, key: Any, stub_call: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from .test_run_approvals import _STUB_OP

    _approve_the_stub_run(client, key, stub_call)

    # This client gets what a caller gets, also a 500.
    with monkeypatch.context() as patched:
        patched.setattr(principal_block, "_load_entries", _unreadable_block_list)
        response = TestClient(app, raise_server_exceptions=False).post(
            "/api/v1/operations/preview",
            headers={**_service(key), "Meho-Work-Ref": "run-0001"},
            json={"connector_id": stub_call, "op_id": _STUB_OP, "params": {}},
        )

    assert response.status_code == 200, response.text
    answer = response.json()
    assert answer["status"] == "error", answer
    assert answer["error"] == unavailable_refusal(_STUB_OP).error
    assert answer["extras"]["error_code"] == "principal_block_check_unavailable"
    assert answer["extras"]["execution_outcome"] == "not_started"


def _tenant_admin(key: Any) -> dict[str, str]:
    token = mint_token(
        key,
        sub="admin-blocker",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_A),
    )
    return {"Authorization": f"Bearer {token}"}


async def _wait_reason(approval_request_id: str) -> str:
    """The wait reason that the request audit row of a waiting call keeps."""
    async with get_sessionmaker()() as session:
        request = await session.get(ApprovalRequest, uuid.UUID(approval_request_id))
        assert request is not None and request.request_audit_id is not None
        row = await session.get(AuditLog, request.request_audit_id)
    assert row is not None
    return str(row.payload["wait_reason"])


@pytest.mark.usefixtures("_own_block")
def test_a_block_on_rest_revokes_the_run_approval_and_the_next_call_names_it_in_the_wait_reason(
    client: TestClient, key: Any, stub_call: str
) -> None:
    from .test_run_approvals import _use_rows

    run_approval_id = _approve_the_stub_run(client, key, stub_call)
    used = [row.id for row in asyncio.run(_use_rows(uuid.UUID(run_approval_id)))]
    assert len(used) == 1

    blocked = client.post(
        "/api/v1/principals/blocked",
        headers=_tenant_admin(key),
        json={"sub": "person-approver", "reason": "left the team"},
    )
    assert blocked.status_code == 201, blocked.text
    assert blocked.json()["run_approvals_ended"] == 1
    assert _status(client, key, run_approval_id) == "revoked"

    answer = _call_stub(client, key, stub_call)

    assert answer["status"] == "awaiting_approval", answer
    reason = asyncio.run(_wait_reason(answer["extras"]["approval_request_id"]))
    assert (
        f"run approval {run_approval_id} lists this call, but it covers no call at this time"
    ) in reason
    # Only admins see blocks.
    assert "blocked" not in reason
    assert [row.id for row in asyncio.run(_use_rows(uuid.UUID(run_approval_id)))] == used


def test_policy_explain_with_a_file_asks_the_approve_rule_under_that_file(
    client: TestClient, key: Any, stub_call: str
) -> None:
    """The file of the question decides who may approve, also for the cover of a run approval."""
    from .test_run_approvals import _STUB_OP

    _raise_the_stub_to_dangerous()
    service = _service(key, role=TenantRole.TENANT_ADMIN)
    asked = client.post(
        _BASE,
        headers=service,
        json={
            "work_ref": "run-0001",
            "entries": [{"connector_id": stub_call, "op_id": _STUB_OP}],
            "reason": "deploy",
        },
    )
    assert asked.status_code == 201, asked.text
    approved = client.post(
        f"{_BASE}/{asked.json()['id']}/approve", headers=_person(key, role=TenantRole.OPERATOR)
    )
    assert approved.status_code == 200, approved.text
    question = {"connector_id": stub_call, "op_id": _STUB_OP, "me": True}
    headers = {**service, "Meho-Work-Ref": "run-0001"}

    stored = client.post("/api/v1/policy/explain", headers=headers, json=question)
    with_file = client.post(
        "/api/v1/policy/explain", headers=headers, json={**question, "file": _DANGEROUS_ADMIN}
    )

    assert stored.status_code == 200, stored.text
    assert stored.json()["answer"] == "run", stored.json()
    assert with_file.status_code == 200, with_file.text
    assert with_file.json()["answer"] == "wait", with_file.json()


# ---------------------------------------------------------------------------
# APPROVAL_PRESENCE_TOUCH=required: a list with a dangerous entry needs a passkey touch (#6220)
# ---------------------------------------------------------------------------

_DANGEROUS_BODY: dict[str, Any] = {
    **_BODY,
    "entries": [
        {"connector_id": "vmware-rest-9.0", "op_id": "POST:/vcenter/vm"},
        {"connector_id": "vmware-rest-9.0", "op_id": _DANGEROUS_OP},
    ],
}


@pytest.fixture
def touch_required(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "required")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _request_dangerous(client: TestClient, key: Any, tenant: uuid.UUID = _TENANT_A) -> str:
    response = client.post(_BASE, headers=_service(key, tenant=tenant), json=_DANGEROUS_BODY)
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


@pytest.mark.usefixtures("touch_required")
def test_a_list_with_a_dangerous_entry_answers_401_with_the_touch_link(
    client: TestClient, key: Any
) -> None:
    run_approval_id = _request_dangerous(client, key)

    response = client.post(f"{_BASE}/{run_approval_id}/approve", headers=_person(key))

    assert response.status_code == 401, response.text
    detail = response.json()["detail"]
    assert detail["detail"] == "touch_required"
    assert detail["touch_url"] == f"/ui/run-approvals/{run_approval_id}"
    challenge = response.headers["WWW-Authenticate"]
    assert 'error="insufficient_user_authentication"' in challenge
    assert "acr_values=" in challenge
    assert "max_age=0" in challenge
    assert _status(client, key, run_approval_id) == "pending"


@pytest.mark.usefixtures("touch_required")
def test_a_list_with_only_caution_entries_keeps_the_sign_in_and_has_no_touch_link(
    client: TestClient, key: Any
) -> None:
    run_approval_id = _request(client, key)

    link = client.post(f"{_BASE}/{run_approval_id}/touch-link", headers=_person(key, fresh=False))
    approve = client.post(f"{_BASE}/{run_approval_id}/approve", headers=_person(key))

    assert link.status_code == 409, link.text
    assert link.json()["detail"] == "touch_not_required"
    assert approve.status_code == 200, approve.text
    assert approve.json()["status"] == "approved"


@pytest.mark.usefixtures("touch_required")
def test_the_touch_link_gives_the_console_page_the_match_code_and_the_lifetime(
    client: TestClient, key: Any
) -> None:
    run_approval_id = _request_dangerous(client, key)

    # The link needs only the stored login of a person, not an approval sign-in.
    response = client.post(
        f"{_BASE}/{run_approval_id}/touch-link", headers=_person(key, fresh=False)
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["touch_url"].startswith(f"/ui/run-approvals/{run_approval_id}?challenge=")
    assert len(body["match_code"]) == 6
    assert body["expires_in_seconds"] == get_settings().approval_presence_touch_valid_seconds
    assert _status(client, key, run_approval_id) == "pending"


def test_with_the_touch_off_the_link_is_not_needed_and_the_approve_works(
    client: TestClient, key: Any
) -> None:
    run_approval_id = _request_dangerous(client, key)

    link = client.post(f"{_BASE}/{run_approval_id}/touch-link", headers=_person(key))
    approve = client.post(f"{_BASE}/{run_approval_id}/approve", headers=_person(key))

    assert link.status_code == 409
    assert link.json()["detail"] == "touch_not_required"
    assert approve.status_code == 200, approve.text


@pytest.mark.usefixtures("touch_required")
@pytest.mark.parametrize("who", ["service", "agent"])
def test_a_machine_gets_no_touch_link(client: TestClient, key: Any, who: str) -> None:
    run_approval_id = _request_dangerous(client, key)
    headers = _service(key) if who == "service" else _agent(key)

    response = client.post(f"{_BASE}/{run_approval_id}/touch-link", headers=headers)

    assert response.status_code == 403, response.text


@pytest.mark.usefixtures("touch_required")
def test_another_tenant_gets_no_touch_link_and_no_touch_answer(
    client: TestClient, key: Any
) -> None:
    run_approval_id = _request_dangerous(client, key)
    other = _person(key, tenant=_TENANT_B)

    link = client.post(f"{_BASE}/{run_approval_id}/touch-link", headers=other)
    approve = client.post(f"{_BASE}/{run_approval_id}/approve", headers=other)

    assert link.status_code == 404, link.text
    assert approve.status_code == 404, approve.text
    assert _status(client, key, run_approval_id) == "pending"


@pytest.mark.usefixtures("touch_required")
def test_the_touch_link_of_a_list_that_is_not_pending_is_409(client: TestClient, key: Any) -> None:
    run_approval_id = _request_dangerous(client, key)
    revoked = client.post(f"{_BASE}/{run_approval_id}/revoke", headers=_person(key), json={})
    assert revoked.status_code == 200, revoked.text

    response = client.post(f"{_BASE}/{run_approval_id}/touch-link", headers=_person(key))

    assert response.status_code == 409, response.text
    assert response.json()["detail"] != "touch_not_required"


async def _run_touch_challenges() -> int:
    from meho_backplane.db.models import ApprovalPresenceChallenge

    async with get_sessionmaker()() as session:
        return len((await session.scalars(select(ApprovalPresenceChallenge))).all())


@pytest.mark.usefixtures("touch_required")
def test_the_touch_link_counts_against_the_touch_limit_of_the_person(
    client: TestClient, key: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APPROVAL_TOUCH_START_LIMIT", "1")
    get_settings.cache_clear()
    caution_only = _request(client, key)
    # A list that needs no touch uses none of the limit.
    assert (
        client.post(f"{_BASE}/{caution_only}/touch-link", headers=_person(key)).status_code == 409
    )
    client.post(f"{_BASE}/{caution_only}/revoke", headers=_person(key), json={})
    run_approval_id = _request_dangerous(client, key)

    first = client.post(f"{_BASE}/{run_approval_id}/touch-link", headers=_person(key))
    over = client.post(f"{_BASE}/{run_approval_id}/touch-link", headers=_person(key))

    assert first.status_code == 200, first.text
    assert over.status_code == 429, over.text
    assert asyncio.run(_run_touch_challenges()) == 1
