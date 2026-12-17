# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An MCP session id works only for the login it was given to (B-031).

The server signs each ``Mcp-Session-Id`` it gives out on ``initialize`` for
the calling login (:mod:`meho_backplane.mcp.session_binding`). A caller that
sends the session id of another login — same tenant or another tenant — or
an id the server never gave out gets HTTP 404 before the call runs, so no
audit row of that caller lands in the other person's session, and the audit
replay of that session holds only the owner's rows.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from structlog.testing import capture_logs

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.main import app
from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE
from meho_backplane.mcp.schemas import INVALID_REQUEST
from meho_backplane.mcp.session_binding import issue_session_id, session_id_belongs_to
from meho_backplane.settings import get_settings
from tests.mcp_test_fixtures import (
    OPERATOR_TENANT_ID,
    isolated_registry,  # noqa: F401 — pytest-discovered autouse fixture
    post_mcp,
    required_settings_env,  # noqa: F401 — pytest-discovered autouse fixture
    seeded_operator_tenant,  # noqa: F401 — pytest-discovered fixture
)

_OTHER_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-0000000b0031")


def _operator(
    sub: str,
    *,
    role: TenantRole = TenantRole.OPERATOR,
    tenant_id: uuid.UUID = OPERATOR_TENANT_ID,
) -> Operator:
    return Operator(
        sub=sub,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=tenant_id,
        tenant_role=role,
        principal_kind=PrincipalKind.USER,
        scopes=frozenset({MCP_ADMIN_SCOPE}),
    )


_OWNER = _operator("session-owner", role=TenantRole.TENANT_ADMIN)
_SAME_TENANT_CALLER = _operator("same-tenant-caller")
_OTHER_TENANT_CALLER = _operator("other-tenant-caller", tenant_id=_OTHER_TENANT_ID)


@pytest.fixture
def client(seeded_operator_tenant: None) -> Iterator[TestClient]:  # noqa: F811
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.pop(verify_mcp_jwt_and_bind, None)


def _post(
    client: TestClient,
    operator: Operator,
    method: str,
    params: dict[str, Any],
    session_id: str | None = None,
) -> Any:
    async def _fake_verify() -> Operator:
        return operator

    app.dependency_overrides[verify_mcp_jwt_and_bind] = _fake_verify
    headers = {"Mcp-Session-Id": session_id} if session_id is not None else None
    body = {"jsonrpc": "2.0", "id": 7, "method": method, "params": params}
    return post_mcp(client, body, headers=headers)


def _initialize(client: TestClient, operator: Operator, session_id: str | None = None) -> Any:
    params = {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test-client", "version": "0.0.1"},
    }
    return _post(client, operator, "initialize", params, session_id)


def _call(client: TestClient, operator: Operator, name: str, args: Any, session_id: str) -> Any:
    return _post(client, operator, "tools/call", {"name": name, "arguments": args}, session_id)


def _assert_refused(response: Any) -> None:
    assert response.status_code == 404
    body = response.json()
    assert body["id"] == 7
    assert body["error"]["code"] == INVALID_REQUEST
    assert "not given to your login" in body["error"]["message"]
    assert response.headers.get("mcp-session-id") is None


async def _session_rows(session_id: str) -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        stmt = sa.select(AuditLog).where(AuditLog.agent_session_id == uuid.UUID(session_id))
        return list((await session.execute(stmt)).scalars())


# --- The signed id itself ----------------------------------------------------


def test_issued_id_belongs_only_to_its_login() -> None:
    session_id = issue_session_id("alice")
    assert session_id.version == 8
    assert session_id_belongs_to(session_id, "alice")
    assert not session_id_belongs_to(session_id, "bob")
    assert not session_id_belongs_to(session_id, "")
    assert not session_id_belongs_to(session_id, "alice ")


def test_two_ids_of_one_login_differ() -> None:
    assert issue_session_id("alice") != issue_session_id("alice")


@pytest.mark.parametrize(
    "made_up",
    [uuid.uuid4(), uuid.UUID(int=0), uuid.UUID(int=(1 << 128) - 1)],
    ids=["random", "all-zero", "all-ones"],
)
def test_made_up_id_belongs_to_nobody(made_up: uuid.UUID) -> None:
    assert not session_id_belongs_to(made_up, "alice")


def test_changed_byte_breaks_the_id() -> None:
    session_id = issue_session_id("alice")
    for index in range(16):
        raw = bytearray(session_id.bytes)
        raw[index] ^= 0x01
        assert not session_id_belongs_to(uuid.UUID(bytes=bytes(raw)), "alice"), index


def test_empty_login_gets_an_id_no_other_login_can_use() -> None:
    session_id = issue_session_id("")
    assert session_id_belongs_to(session_id, "")
    assert not session_id_belongs_to(session_id, "alice")


# --- The MCP endpoint ----------------------------------------------------------


async def test_same_tenant_caller_cannot_write_into_another_session(client: TestClient) -> None:
    """The case of the finding: same tenant, the owner's real session id.

    The caller is refused before the call runs, no row of the caller lands in
    the session, and the owner's replay of the session holds only the owner's
    rows.
    """
    init = _initialize(client, _OWNER)
    assert init.status_code == 200
    owner_session = init.headers["mcp-session-id"]
    assert _call(client, _OWNER, "meho_status", {}, owner_session).status_code == 200

    _assert_refused(_call(client, _SAME_TENANT_CALLER, "meho_status", {}, owner_session))
    _assert_refused(_initialize(client, _SAME_TENANT_CALLER, owner_session))

    rows = await _session_rows(owner_session)
    assert rows
    assert {row.operator_sub for row in rows} == {_OWNER.sub}

    replay = _call(
        client, _OWNER, "meho_audit_replay", {"session_id": owner_session}, owner_session
    )
    body = replay.json()
    assert body["result"]["isError"] is False, body
    payload = json.loads(body["result"]["content"][0]["text"])
    assert payload["row_count"] >= 1
    assert {node["principal_sub"] for node in payload["root"]} == {_OWNER.sub}


async def test_other_tenant_caller_cannot_use_the_session_id(client: TestClient) -> None:
    owner_session = _initialize(client, _OWNER).headers["mcp-session-id"]

    _assert_refused(_call(client, _OTHER_TENANT_CALLER, "meho_status", {}, owner_session))

    rows = await _session_rows(owner_session)
    assert {row.operator_sub for row in rows} <= {_OWNER.sub}
    assert all(row.tenant_id == OPERATOR_TENANT_ID for row in rows)


async def test_made_up_session_id_is_refused_and_writes_nothing(client: TestClient) -> None:
    made_up = str(uuid.uuid4())

    _assert_refused(_call(client, _OWNER, "meho_status", {}, made_up))

    assert await _session_rows(made_up) == []


async def test_caller_uses_its_own_session_id(client: TestClient) -> None:
    caller_session = _initialize(client, _SAME_TENANT_CALLER).headers["mcp-session-id"]

    response = _call(client, _SAME_TENANT_CALLER, "meho_status", {}, caller_session)

    assert response.status_code == 200
    assert "result" in response.json()
    rows = await _session_rows(caller_session)
    assert {row.operator_sub for row in rows} == {_SAME_TENANT_CALLER.sub}


async def test_owner_can_resume_with_initialize(client: TestClient) -> None:
    owner_session = _initialize(client, _OWNER).headers["mcp-session-id"]

    resumed = _initialize(client, _OWNER, owner_session)

    assert resumed.status_code == 200
    assert "result" in resumed.json()
    assert resumed.headers.get("mcp-session-id") is None


async def test_server_key_never_shows_in_the_refusal(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The refusal and its log line hold no part of the server key."""
    secret = "made-up-session-key-b031"
    monkeypatch.setenv("PARAMS_HASH_KEY", secret)
    get_settings.cache_clear()
    try:
        owner_session = _initialize(client, _OWNER).headers["mcp-session-id"]
        assert session_id_belongs_to(uuid.UUID(owner_session), _OWNER.sub)
        with capture_logs() as logs:
            response = _call(client, _SAME_TENANT_CALLER, "meho_status", {}, owner_session)
    finally:
        get_settings.cache_clear()

    _assert_refused(response)
    assert secret not in response.text
    assert secret not in json.dumps(logs, default=str)
    assert any(e["event"] == "mcp_session_id_not_issued_to_caller" for e in logs)


def test_new_server_key_refuses_the_old_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PARAMS_HASH_KEY", "made-up-key-one")
    get_settings.cache_clear()
    old = issue_session_id("alice")
    monkeypatch.setenv("PARAMS_HASH_KEY", "made-up-key-two")
    get_settings.cache_clear()
    try:
        assert not session_id_belongs_to(old, "alice")
        assert session_id_belongs_to(issue_session_id("alice"), "alice")
    finally:
        get_settings.cache_clear()
