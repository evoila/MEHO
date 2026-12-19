# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The MCP sensor and runbook authoring tools are for people.

The tools: ``meho_sensor_create`` / ``_delete`` / ``_pause`` / ``_resume``,
the five runbook template writes and ``meho_runbook_reassign``.

* A service, agent or runner login with ``tenant_admin`` and ``mcp:admin``
  gets ``-32602`` with ``human_principal_required`` on every tool, also with
  empty or wrong arguments (the person check runs before the input check),
  and nothing is written.
* The handlers check again, so a direct handler call by a machine login is
  refused too.
* A person with ``tenant_admin`` passes the check: an unknown sensor id is
  ``sensor_not_found``, and a person of another tenant cannot pause a sensor
  of this tenant.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import RunbookTemplate, Sensor, Tenant
from meho_backplane.main import app
from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE, get_tool
from meho_backplane.mcp.schemas import INVALID_PARAMS
from meho_backplane.mcp.server import McpPermissionDeniedError
from tests.mcp_test_fixtures import (
    OPERATOR_TENANT_ID,
    isolated_registry,  # noqa: F401 — pytest-discovered autouse fixture
    post_mcp,
    required_settings_env,  # noqa: F401 — pytest-discovered autouse fixture
)

_OTHER_TENANT = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")

#: Each person-only tool and arguments that would pass its input check.
_CALLS: dict[str, dict[str, Any]] = {
    "meho_sensor_create": {
        "name": "disk-full",
        "connector_id": "checkprod-api-1.x",
        "op_id": "checkprod.count",
        "assertion": {"select": {"path": "$.count"}},
        "cadence_kind": "interval",
        "interval_seconds": 60,
    },
    "meho_sensor_delete": {"sensor_id": str(uuid.uuid4())},
    "meho_sensor_pause": {"sensor_id": str(uuid.uuid4())},
    "meho_sensor_resume": {"sensor_id": str(uuid.uuid4())},
    "meho_runbook_draft_template": {"template_slug": "new-procedure", "body": {}},
    "meho_runbook_edit_template": {"template_slug": "new-procedure", "body": {}},
    "meho_runbook_publish_template": {"template_slug": "new-procedure", "version": 1},
    "meho_runbook_deprecate_template": {"template_slug": "new-procedure", "version": 1},
    "meho_runbook_discard_template": {"template_slug": "new-procedure", "version": 1},
    "meho_runbook_reassign": {"run_id": str(uuid.uuid4()), "new_assignee": "someone"},
}

_MACHINE_KINDS = [PrincipalKind.SERVICE, PrincipalKind.AGENT, PrincipalKind.RUNNER]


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


def _client_for(operator: Operator) -> Iterator[TestClient]:
    async def _fake_verify() -> Operator:
        return operator

    app.dependency_overrides[verify_mcp_jwt_and_bind] = _fake_verify
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(verify_mcp_jwt_and_bind, None)


def _call(client: TestClient, name: str, arguments: Any) -> dict[str, Any]:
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


async def _seed_sensor() -> uuid.UUID:
    now = datetime.now(UTC)
    sensor_id = uuid.uuid4()
    async with get_sessionmaker()() as session:
        for tenant_id in (OPERATOR_TENANT_ID, _OTHER_TENANT):
            if await session.get(Tenant, tenant_id) is None:
                session.add(Tenant(id=tenant_id, slug=tenant_id.hex[:8], name="Tenant"))
        await session.flush()
        session.add(
            Sensor(
                id=sensor_id,
                tenant_id=OPERATOR_TENANT_ID,
                name="disk-full",
                connector_id="checkprod-api-1.x",
                op_id="checkprod.count",
                target={"name": "host-1"},
                params={},
                assertion={
                    "select": {"path": "$.count"},
                    "compare": {"type": "threshold", "op": "gt", "critical": 10},
                },
                status="active",
                cadence_kind="interval",
                interval_seconds=3600,
                timezone="UTC",
                next_fire_at=now + timedelta(hours=1),
                severity="critical",
                for_seconds=0,
                identity_sub="__sensor__",
                created_by_sub="person-1",
            )
        )
        await session.commit()
    return sensor_id


async def _state() -> tuple[list[tuple[str, str]], list[tuple[str, int]]]:
    async with get_sessionmaker()() as session:
        sensors = (await session.execute(select(Sensor))).scalars().all()
        templates = (await session.execute(select(RunbookTemplate))).scalars().all()
    return (
        sorted((str(s.id), s.status) for s in sensors),
        sorted((t.slug, t.version) for t in templates),
    )


def _assert_refused(body: dict[str, Any], tool: str) -> None:
    assert "error" in body, body
    assert body["error"]["code"] == INVALID_PARAMS
    message = body["error"]["message"]
    assert message.startswith(f"human_principal_required: {tool} is for people only"), message
    assert "operator console" in message
    assert "`meho " in message


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", _MACHINE_KINDS)
@pytest.mark.parametrize("tool", sorted(_CALLS))
async def test_a_machine_login_with_tenant_admin_is_refused(kind: PrincipalKind, tool: str) -> None:
    await _seed_sensor()
    before = await _state()
    for client in _client_for(_operator(kind)):
        body = _call(client, tool, _CALLS[tool])

    _assert_refused(body, tool)
    assert await _state() == before


@pytest.mark.asyncio
@pytest.mark.parametrize("arguments", [{}, {"sensor_id": 7, "template_slug": None}])
@pytest.mark.parametrize("tool", sorted(_CALLS))
async def test_a_machine_login_is_refused_before_the_input_check(
    tool: str, arguments: dict[str, Any]
) -> None:
    for client in _client_for(_operator(PrincipalKind.SERVICE)):
        body = _call(client, tool, arguments)

    _assert_refused(body, tool)


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", sorted(_CALLS))
async def test_the_handler_refuses_a_machine_login_too(tool: str) -> None:
    registered = get_tool(tool)
    assert registered is not None
    definition, handler = registered
    assert definition.caller_check is not None

    with pytest.raises(McpPermissionDeniedError, match="human_principal_required"):
        await handler(_operator(PrincipalKind.SERVICE), _CALLS[tool])


@pytest.mark.asyncio
async def test_a_person_with_tenant_admin_passes_the_check() -> None:
    for client in _client_for(_operator(PrincipalKind.USER)):
        body = _call(client, "meho_sensor_pause", {"sensor_id": str(uuid.uuid4())})

    assert "error" in body, body
    assert "sensor_not_found" in body["error"]["message"]


@pytest.mark.asyncio
async def test_a_person_of_another_tenant_cannot_pause_or_delete_a_sensor() -> None:
    sensor_id = await _seed_sensor()
    before = await _state()
    for client in _client_for(_operator(PrincipalKind.USER, tenant_id=_OTHER_TENANT)):
        paused = _call(client, "meho_sensor_pause", {"sensor_id": str(sensor_id)})
        deleted = _call(client, "meho_sensor_delete", {"sensor_id": str(sensor_id)})

    assert "sensor_not_found" in paused["error"]["message"], paused
    assert "sensor_not_found" in deleted["error"]["message"], deleted
    assert await _state() == before
