# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``meho_broadcast_overrides_set`` and ``_remove`` are for people.

* A service or runner login with ``tenant_admin`` and ``mcp:admin`` gets
  ``-32602`` with ``human_principal_required`` on both tools, before the
  input check, and no rule is written or removed.
* An agent login is refused too: MEHO caps its role at ``operator``, so the
  dispatcher's role check refuses it before the person check, also with
  empty or wrong-type arguments.
* The handlers check for a person themselves as well, so a direct call
  that skips the dispatcher is refused.
* A machine login in a second tenant gets the same answer for the first
  tenant's rule, so the answer does not show that the rule exists.
* A service login still lists the rules.
* A person with ``tenant_admin`` still sets and removes a rule.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.broadcast.overrides import reset_overrides_cache_for_testing
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import BroadcastOverride
from meho_backplane.main import app
from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE
from meho_backplane.mcp.schemas import INVALID_PARAMS
from meho_backplane.mcp.server import McpPermissionDeniedError
from meho_backplane.mcp.tools import broadcast_overrides as override_tools
from tests.mcp_test_fixtures import (
    OPERATOR_TENANT_ID,
    isolated_registry,  # noqa: F401 — pytest-discovered autouse fixture
    post_mcp,
    required_settings_env,  # noqa: F401 — pytest-discovered autouse fixture
    seeded_operator_tenant,  # noqa: F401 — pytest-discovered fixture
)

_OTHER_TENANT_ID = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_MISSING_ID = "00000000-0000-0000-0000-0000000000f1"


@pytest.fixture(autouse=True)
def _reset_resolver_cache() -> Iterator[None]:
    reset_overrides_cache_for_testing()
    yield
    reset_overrides_cache_for_testing()


def _operator(kind: PrincipalKind, tenant_id: uuid.UUID = OPERATOR_TENANT_ID) -> Operator:
    return Operator(
        sub=f"{kind.value}:deploy-bot" if kind is not PrincipalKind.USER else "person-1",
        name="Test",
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=kind,
        runner_id=uuid.uuid4() if kind is PrincipalKind.RUNNER else None,
        scopes=frozenset({MCP_ADMIN_SCOPE}),
    )


@contextmanager
def _client_for(operator: Operator) -> Iterator[TestClient]:
    """One app start per test: a second start can find the test database locked."""

    async def _fake_verify() -> Operator:
        return operator

    app.dependency_overrides[verify_mcp_jwt_and_bind] = _fake_verify
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(verify_mcp_jwt_and_bind, None)


def _call(client: TestClient, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }
    response = post_mcp(client, body)
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


async def _seed_rule() -> uuid.UUID:
    rule_id = uuid.uuid4()
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            BroadcastOverride(
                id=rule_id,
                tenant_id=OPERATOR_TENANT_ID,
                op_id_pattern="vault.kv.*",
                detail="aggregate",
                created_by_sub="person-1",
            )
        )
    return rule_id


async def _rules() -> list[tuple[str, str]]:
    async with get_sessionmaker()() as session:
        rows = await session.execute(
            select(BroadcastOverride.op_id_pattern, BroadcastOverride.detail).order_by(
                BroadcastOverride.op_id_pattern
            )
        )
        return [(pattern, detail) for pattern, detail in rows.all()]


def _assert_refused(body: dict[str, Any], tool: str) -> None:
    assert "error" in body, body
    assert body["error"]["code"] == INVALID_PARAMS
    message = body["error"]["message"]
    assert message.startswith(f"human_principal_required: {tool} is for people only"), message
    assert message.endswith("(`meho broadcast overrides set` or `remove`)."), message


@pytest.mark.asyncio
@pytest.mark.usefixtures("seeded_operator_tenant")
@pytest.mark.parametrize("kind", [PrincipalKind.SERVICE, PrincipalKind.RUNNER])
async def test_a_machine_login_with_tenant_admin_cannot_set_or_remove(
    kind: PrincipalKind,
) -> None:
    rule_id = await _seed_rule()
    with _client_for(_operator(kind)) as client:
        set_body = _call(
            client, "meho_broadcast_overrides_set", {"op_id_pattern": "k8s.*", "detail": "full"}
        )
        remove_body = _call(
            client, "meho_broadcast_overrides_remove", {"override_id": str(rule_id)}
        )

    _assert_refused(set_body, "meho_broadcast_overrides_set")
    _assert_refused(remove_body, "meho_broadcast_overrides_remove")
    assert await _rules() == [("vault.kv.*", "aggregate")]


@pytest.mark.asyncio
@pytest.mark.usefixtures("seeded_operator_tenant")
@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("meho_broadcast_overrides_set", {}),
        ("meho_broadcast_overrides_set", {"op_id_pattern": 7, "detail": None}),
        ("meho_broadcast_overrides_remove", {"override_id": "not-a-uuid"}),
        ("meho_broadcast_overrides_remove", {"override_id": _MISSING_ID}),
        ("meho_broadcast_overrides_remove", {}),
    ],
)
async def test_a_machine_login_is_refused_before_the_input_check(
    tool: str, arguments: dict[str, Any]
) -> None:
    with _client_for(_operator(PrincipalKind.SERVICE)) as client:
        body = _call(client, tool, arguments)

    _assert_refused(body, tool)


@pytest.mark.asyncio
@pytest.mark.usefixtures("seeded_operator_tenant")
@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("meho_broadcast_overrides_set", {"op_id_pattern": "k8s.*", "detail": "full"}),
        ("meho_broadcast_overrides_set", {}),
        ("meho_broadcast_overrides_set", {"op_id_pattern": 7, "detail": None}),
        ("meho_broadcast_overrides_remove", {"override_id": "RULE"}),
        ("meho_broadcast_overrides_remove", {}),
        ("meho_broadcast_overrides_remove", {"override_id": "not-a-uuid"}),
    ],
)
async def test_an_agent_login_is_refused_and_nothing_changes(
    tool: str, arguments: dict[str, Any]
) -> None:
    rule_id = await _seed_rule()
    if arguments.get("override_id") == "RULE":
        arguments = {"override_id": str(rule_id)}
    with _client_for(_operator(PrincipalKind.AGENT)) as client:
        body = _call(client, tool, arguments)

    assert "error" in body, body
    assert body["error"]["code"] == INVALID_PARAMS
    assert not body["error"]["message"].startswith("invalid arguments"), body
    assert await _rules() == [("vault.kv.*", "aggregate")]


@pytest.mark.asyncio
@pytest.mark.usefixtures("seeded_operator_tenant")
@pytest.mark.parametrize("kind", [PrincipalKind.SERVICE, PrincipalKind.AGENT, PrincipalKind.RUNNER])
async def test_the_handlers_refuse_a_machine_login_on_a_direct_call(kind: PrincipalKind) -> None:
    """A call that skips the dispatcher's caller_check is still refused."""
    rule_id = await _seed_rule()
    machine = _operator(kind)
    with pytest.raises(McpPermissionDeniedError, match=r"^human_principal_required: "):
        await override_tools._set_handler(machine, {"op_id_pattern": "k8s.*", "detail": "full"})
    with pytest.raises(McpPermissionDeniedError, match=r"^human_principal_required: "):
        await override_tools._remove_handler(machine, {"override_id": str(rule_id)})

    assert await _rules() == [("vault.kv.*", "aggregate")]


@pytest.mark.asyncio
@pytest.mark.usefixtures("seeded_operator_tenant")
async def test_a_machine_login_in_a_second_tenant_gets_the_same_answer() -> None:
    rule_id = await _seed_rule()
    machine_b = _operator(PrincipalKind.SERVICE, tenant_id=_OTHER_TENANT_ID)
    with _client_for(machine_b) as client:
        body = _call(client, "meho_broadcast_overrides_remove", {"override_id": str(rule_id)})

    _assert_refused(body, "meho_broadcast_overrides_remove")
    assert await _rules() == [("vault.kv.*", "aggregate")]


@pytest.mark.asyncio
@pytest.mark.usefixtures("seeded_operator_tenant")
async def test_a_service_login_still_lists_the_rules() -> None:
    await _seed_rule()

    with _client_for(_operator(PrincipalKind.SERVICE)) as client:
        body = _call(client, "meho_broadcast_overrides_list", {})

    assert "error" not in body, body
    listed = json.loads(body["result"]["content"][0]["text"])
    assert [row["op_id_pattern"] for row in listed["overrides"]] == ["vault.kv.*"]


@pytest.mark.asyncio
@pytest.mark.usefixtures("seeded_operator_tenant")
async def test_a_person_with_tenant_admin_still_sets_and_removes() -> None:
    rule_id = await _seed_rule()
    with _client_for(_operator(PrincipalKind.USER)) as client:
        set_body = _call(
            client, "meho_broadcast_overrides_set", {"op_id_pattern": "k8s.*", "detail": "full"}
        )
        remove_body = _call(
            client, "meho_broadcast_overrides_remove", {"override_id": str(rule_id)}
        )

    assert "error" not in set_body, set_body
    assert "error" not in remove_body, remove_body
    assert await _rules() == [("k8s.*", "full")]
