# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Only a person may create, change or delete agent definitions and triggers.

An agent definition names the agent login a run uses (``identity_ref``) and
a scheduled trigger says when that run starts. Before this rule, a service
login with ``tenant_admin`` could point a new definition at a sibling
agent (sending no ``starting_grants``) and schedule it, so runs started
with the sibling agent's grants.

Covers the REST routes and the MCP tools: a machine login gets 403
``human_principal_required`` (MCP: the same prefix) and nothing changes;
a person with ``tenant_admin`` still succeeds; a person of a second
tenant cannot touch the first tenant's rows.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from uuid import UUID, uuid4

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AgentDefinition,
    AgentPrincipal,
    AuditLog,
    ScheduledTrigger,
    Tenant,
)
from meho_backplane.main import app
from meho_backplane.mcp.registry import get_tool
from meho_backplane.mcp.server import McpInvalidParamsError, McpPermissionDeniedError
from meho_backplane.mcp.tools import agents as mcp_agents
from meho_backplane.mcp.tools import scheduler as mcp_scheduler
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks
from ._vault_fakes import install_fake_vault

_TENANT_A = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_TENANT_B = UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
#: The sibling agent whose login the machine caller tries to borrow.
_SIBLING = "agent:sibling-bot"
_DENIED = "human_principal_required:"
#: One signing key for the module: the backplane caches the key set by key id.
_KEY = make_rsa_keypair("kid-agent-setup")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    monkeypatch.setenv("SCHEDULER_ENABLED", "false")
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    install_fake_vault(monkeypatch)
    yield TestClient(app)


async def _seed() -> None:
    """Two tenants; in tenant A a sibling agent login and a person-made definition."""
    async with get_sessionmaker()() as session:
        for tid, slug in ((_TENANT_A, "tenant-a"), (_TENANT_B, "tenant-b")):
            if (await session.execute(select(Tenant).where(Tenant.id == tid))).scalar() is None:
                session.add(Tenant(id=tid, slug=slug, name=f"Tenant {slug}"))
        session.add(
            AgentPrincipal(
                id=uuid4(),
                tenant_id=_TENANT_A,
                name="sibling-bot",
                keycloak_client_id=_SIBLING,
                keycloak_internal_id="kc-internal-sibling-bot",
                owner_sub="op-admin",
                revoked=False,
                created_by_sub="op-admin",
            )
        )
        await session.commit()


def _definition(name: str, **extra: Any) -> dict[str, Any]:
    return {
        "name": name,
        "identity_ref": _SIBLING,
        "model_tier": "standard",
        "system_prompt": "You check things.",
        "toolset": {},
        "turn_budget": 5,
        **extra,
    }


def _call(
    client: TestClient,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    kind: str | None = None,
    tenant_id: UUID = _TENANT_A,
) -> Any:
    claims: dict[str, Any] = {"principal_kind": kind}
    if kind == "runner":
        claims["runner_id"] = str(uuid4())
    token = mint_token(
        _KEY,
        sub=f"{kind or 'person'}-admin",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(tenant_id),
        **claims,
    )
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(_KEY))
        return client.request(method, path, json=body, headers={"Authorization": f"Bearer {token}"})


async def _definitions() -> dict[str, AgentDefinition]:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AgentDefinition))).scalars().all()
        return {row.name: row for row in rows}


async def _triggers() -> list[ScheduledTrigger]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(ScheduledTrigger))).scalars().all())


async def _audit_rows(op_id: str) -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog))).scalars().all()
        return [row for row in rows if row.payload.get("op_id") == op_id]


def _person_sets_up(client: TestClient) -> tuple[str, str]:
    """A person makes a definition and a trigger; return the definition id and trigger id."""
    made = _call(
        client,
        "POST",
        "/api/v1/agents",
        body=_definition("checker", starting_grants={"set": "none"}),
    )
    assert made.status_code == 201, made.text
    trigger = _call(
        client,
        "POST",
        "/api/v1/scheduler/triggers",
        body={
            "kind": "cron",
            "agent_definition_id": made.json()["id"],
            "cron_expr": "*/5 * * * *",
            "inputs": {"prompt": "check"},
        },
    )
    assert trigger.status_code == 201, trigger.text
    return made.json()["id"], trigger.json()["id"]


# ---------------------------------------------------------------------------
# REST: a service login with tenant_admin is refused on every write
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        _definition("hijack"),  # no starting_grants at all
        _definition("hijack", starting_grants={"set": "none"}),
    ],
    ids=["no-pick", "pick-none"],
)
@pytest.mark.asyncio
async def test_service_login_cannot_create_a_definition(
    client: TestClient, body: dict[str, Any]
) -> None:
    await _seed()
    resp = _call(client, "POST", "/api/v1/agents", body=body, kind="service")
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"].startswith(_DENIED)
    assert await _definitions() == {}
    # The refusal is still audited.
    assert [row.status_code for row in await _audit_rows("agent.create")] == [403]


@pytest.mark.parametrize(
    "body",
    [{"identity_ref": _SIBLING}, {"enabled": False}, {}],
    ids=["point-at-sibling", "one-field", "empty-body"],
)
@pytest.mark.asyncio
async def test_service_login_cannot_edit_a_definition(
    client: TestClient, body: dict[str, Any]
) -> None:
    await _seed()
    _person_sets_up(client)
    before = (await _definitions())["checker"]
    resp = _call(client, "PATCH", "/api/v1/agents/checker", body=body, kind="service")
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"].startswith(_DENIED)
    after = (await _definitions())["checker"]
    assert (after.enabled, after.updated_at) == (before.enabled, before.updated_at)


@pytest.mark.asyncio
async def test_service_login_cannot_delete_a_definition(client: TestClient) -> None:
    await _seed()
    _person_sets_up(client)
    resp = _call(client, "DELETE", "/api/v1/agents/checker", kind="service")
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"].startswith(_DENIED)
    assert "checker" in await _definitions()


@pytest.mark.asyncio
async def test_service_login_cannot_schedule_or_cancel(client: TestClient) -> None:
    await _seed()
    definition_id, trigger_id = _person_sets_up(client)
    made = _call(
        client,
        "POST",
        "/api/v1/scheduler/triggers",
        body={
            "kind": "cron",
            "agent_definition_id": definition_id,
            "cron_expr": "* * * * *",
            "inputs": {"prompt": "run as the sibling"},
        },
        kind="service",
    )
    assert made.status_code == 403, made.text
    assert made.json()["detail"].startswith(_DENIED)
    cancel = _call(client, "DELETE", f"/api/v1/scheduler/triggers/{trigger_id}", kind="service")
    assert cancel.status_code == 403, cancel.text
    assert cancel.json()["detail"].startswith(_DENIED)
    triggers = await _triggers()
    assert [(str(t.id), t.status) for t in triggers] == [(trigger_id, "active")]


@pytest.mark.parametrize("kind", ["agent", "runner"])
@pytest.mark.asyncio
async def test_other_machine_logins_are_refused_too(client: TestClient, kind: str) -> None:
    """Agent and runner logins are capped below tenant_admin, so either check refuses."""
    await _seed()
    definition_id, trigger_id = _person_sets_up(client)
    writes = [
        ("POST", "/api/v1/agents", _definition("hijack")),
        ("PATCH", "/api/v1/agents/checker", {"enabled": False}),
        ("DELETE", "/api/v1/agents/checker", None),
        (
            "POST",
            "/api/v1/scheduler/triggers",
            {
                "kind": "cron",
                "agent_definition_id": definition_id,
                "cron_expr": "* * * * *",
                "inputs": {"prompt": "x"},
            },
        ),
        ("DELETE", f"/api/v1/scheduler/triggers/{trigger_id}", None),
    ]
    for method, path, body in writes:
        resp = _call(client, method, path, body=body, kind=kind)
        assert resp.status_code == 403, (method, path, resp.text)
    assert set(await _definitions()) == {"checker"}
    assert [t.status for t in await _triggers()] == ["active"]


# ---------------------------------------------------------------------------
# REST: a person still succeeds; a person of another tenant gets 404
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_person_with_tenant_admin_still_succeeds(client: TestClient) -> None:
    await _seed()
    _, trigger_id = _person_sets_up(client)
    edited = _call(client, "PATCH", "/api/v1/agents/checker", body={"enabled": False})
    assert edited.status_code == 200, edited.text
    assert edited.json()["enabled"] is False
    cancelled = _call(client, "DELETE", f"/api/v1/scheduler/triggers/{trigger_id}")
    assert cancelled.status_code == 204, cancelled.text
    deleted = _call(client, "DELETE", "/api/v1/agents/checker")
    assert deleted.status_code == 204, deleted.text
    assert await _definitions() == {}


@pytest.mark.asyncio
async def test_person_of_another_tenant_cannot_touch_the_rows(client: TestClient) -> None:
    await _seed()
    _, trigger_id = _person_sets_up(client)
    edit = _call(
        client, "PATCH", "/api/v1/agents/checker", body={"enabled": False}, tenant_id=_TENANT_B
    )
    assert (edit.status_code, edit.json()["detail"]) == (404, "agent_not_found")
    delete = _call(client, "DELETE", "/api/v1/agents/checker", tenant_id=_TENANT_B)
    assert delete.status_code == 404, delete.text
    cancel = _call(
        client, "DELETE", f"/api/v1/scheduler/triggers/{trigger_id}", tenant_id=_TENANT_B
    )
    assert (cancel.status_code, cancel.json()["detail"]) == (404, "trigger_not_found")
    assert (await _definitions())["checker"].enabled is True
    assert [t.status for t in await _triggers()] == ["active"]


# ---------------------------------------------------------------------------
# MCP: the same rule on the admin tools
# ---------------------------------------------------------------------------


def _operator(kind: PrincipalKind) -> Operator:
    return Operator(
        sub=f"{kind.value}-admin",
        name=None,
        email=None,
        raw_jwt="<test-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=kind,
    )


@pytest.mark.parametrize("kind", [PrincipalKind.SERVICE, PrincipalKind.RUNNER, PrincipalKind.AGENT])
@pytest.mark.asyncio
async def test_mcp_machine_login_is_refused_on_every_write(
    client: TestClient, kind: PrincipalKind
) -> None:
    await _seed()
    definition_id, trigger_id = _person_sets_up(client)
    machine = _operator(kind)
    calls = [
        (mcp_agents._create_handler, _definition("hijack")),
        (mcp_agents._create_handler, _definition("hijack", starting_grants={"set": "none"})),
        (mcp_agents._edit_handler, {"name": "checker", "identity_ref": _SIBLING}),
        (mcp_agents._edit_handler, {"name": "checker"}),
        (mcp_agents._delete_handler, {"name": "checker"}),
        (
            mcp_scheduler._create_handler,
            {
                "kind": "cron",
                "agent_definition_id": definition_id,
                "cron_expr": "* * * * *",
                "inputs": {"prompt": "x"},
            },
        ),
        (mcp_scheduler._cancel_handler, {"trigger_id": trigger_id}),
    ]
    for handler, arguments in calls:
        with pytest.raises(McpPermissionDeniedError, match=_DENIED):
            await handler(machine, arguments)
    assert set(await _definitions()) == {"checker"}
    assert [t.status for t in await _triggers()] == ["active"]


@pytest.mark.parametrize(
    "tool",
    [
        "meho_agents_create",
        "meho_agents_edit",
        "meho_agents_delete",
        "meho_scheduler_create",
        "meho_scheduler_cancel",
    ],
)
def test_mcp_write_tools_refuse_a_machine_login_before_the_input_check(tool: str) -> None:
    """The who-calls check runs before the input check, so bad input still gets 403."""
    entry = get_tool(tool)
    assert entry is not None
    check = entry[0].caller_check
    assert check is not None
    for kind in (PrincipalKind.SERVICE, PrincipalKind.RUNNER, PrincipalKind.AGENT):
        with pytest.raises(McpPermissionDeniedError, match=_DENIED):
            check(_operator(kind))
    check(_operator(PrincipalKind.USER))


@pytest.mark.asyncio
async def test_mcp_person_of_another_tenant_cannot_touch_the_rows(client: TestClient) -> None:
    await _seed()
    _, trigger_id = _person_sets_up(client)
    before = {n: (d.identity_ref, d.enabled) for n, d in (await _definitions()).items()}
    other = _operator(PrincipalKind.USER).model_copy(update={"tenant_id": _TENANT_B})
    with pytest.raises(McpInvalidParamsError, match="agent_not_found"):
        await mcp_agents._edit_handler(other, {"name": "checker", "enabled": False})
    with pytest.raises(McpInvalidParamsError, match="agent_not_found"):
        await mcp_agents._delete_handler(other, {"name": "checker"})
    with pytest.raises(McpInvalidParamsError, match="trigger_not_found"):
        await mcp_scheduler._cancel_handler(other, {"trigger_id": trigger_id})
    after = {n: (d.identity_ref, d.enabled) for n, d in (await _definitions()).items()}
    assert after == before
    assert [t.status for t in await _triggers()] == ["active"]


@pytest.mark.asyncio
async def test_mcp_person_still_succeeds(client: TestClient) -> None:
    await _seed()
    _, trigger_id = _person_sets_up(client)
    person = _operator(PrincipalKind.USER)
    await mcp_agents._edit_handler(person, {"name": "checker", "enabled": False})
    assert (await mcp_scheduler._cancel_handler(person, {"trigger_id": trigger_id}))["cancelled"]
    assert (await mcp_agents._delete_handler(person, {"name": "checker"})) == {"removed": True}
    assert await _definitions() == {}
