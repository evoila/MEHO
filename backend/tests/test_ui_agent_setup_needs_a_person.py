# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Console agent-definition and trigger writes are for people.

A console session whose access token is a machine login (an agent, a
service or a runner) gets 403 on every agent-definition write page and
every scheduler create or cancel page, and nothing changes. A service or
runner login with ``tenant_admin`` gets ``human_principal_required``. A
definition names the agent login a run uses and a trigger starts runs,
so a machine login could otherwise run as a sibling agent.

A person with ``tenant_admin`` still opens every page and cancels a
trigger. The full create, edit and delete paths of a person are covered
in ``test_ui_agents.py`` and ``test_ui_scheduler.py``. A person from a
second tenant gets 404 and the first tenant's rows stay the same.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentDefinition, ScheduledTrigger
from meho_backplane.ui.auth import SESSION_COOKIE_NAME
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, mint_csrf_token
from tests._oidc_jwt_helpers import mint_token
from tests._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from tests.test_ui_scheduler import (
    _AGENT_ID,
    _OP_ADMIN,
    _TENANT_A,
    _TENANT_B,
    _bff_env,  # noqa: F401  (autouse fixture)
    _build_app,
    _client_with_role,
    _form_headers,
    _make_keypair_and_jwks,
    _seed_agent,
    _seed_session_sync,
    _seed_tenant,
    _seed_trigger,
)

_AGENT = "nightly-summariser"
_TRIGGER_ID = uuid.UUID("00000000-0000-0000-0000-0000000000f1")

#: Each write page: (method, path, form data).
_WRITES: dict[str, tuple[str, str, dict[str, str] | None]] = {
    "agent-create-modal": ("GET", "/ui/agents/create", None),
    "agent-create": (
        "POST",
        "/ui/agents/create",
        {"name": "borrowed-login", "identity_ref": "agent:sibling", "system_prompt": "x"},
    ),
    "agent-edit-modal": ("GET", f"/ui/agents/{_AGENT}/edit", None),
    "agent-edit": (
        "PATCH",
        f"/ui/agents/{_AGENT}",
        {"identity_ref": "agent:sibling", "system_prompt": "x", "enabled": "true"},
    ),
    "agent-toggle": ("POST", f"/ui/agents/{_AGENT}/toggle", {}),
    "agent-delete-modal": ("GET", f"/ui/agents/{_AGENT}/delete", None),
    "agent-delete": ("POST", f"/ui/agents/{_AGENT}/delete", {}),
    "trigger-create-modal": ("GET", "/ui/scheduler/create", None),
    "trigger-validate-cron": ("POST", "/ui/scheduler/validate-cron", {"cron_expr": "* * * * *"}),
    "trigger-create": (
        "POST",
        "/ui/scheduler/create",
        {
            "kind": "cron",
            "agent_definition_id": str(_AGENT_ID),
            "cron_expr": "* * * * *",
            "inputs": '{"prompt": "go"}',
        },
    ),
    "trigger-cancel-modal": ("GET", f"/ui/scheduler/{_TRIGGER_ID}/cancel", None),
    "trigger-cancel": ("POST", f"/ui/scheduler/{_TRIGGER_ID}/cancel", {}),
}

#: The gated pages a person opens without writing anything.
_PERSON_PAGES = (
    "agent-create-modal",
    "agent-edit-modal",
    "agent-delete-modal",
    "trigger-create-modal",
    "trigger-cancel-modal",
)


def _seed() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_agent(tenant_id=_TENANT_A, name=_AGENT)
    _seed_trigger(tenant_id=_TENANT_A, trigger_id=_TRIGGER_ID)


def _state() -> tuple[list[tuple[str, str, bool]], list[tuple[str, str]]]:
    """The agent definitions (name, login, enabled) and triggers (id, status)."""

    async def _do() -> tuple[list[tuple[str, str, bool]], list[tuple[str, str]]]:
        async with get_sessionmaker()() as session:
            agents = (await session.execute(select(AgentDefinition))).scalars().all()
            triggers = (await session.execute(select(ScheduledTrigger))).scalars().all()
        return (
            sorted((a.name, a.identity_ref, a.enabled) for a in agents),
            sorted((str(t.id), t.status) for t in triggers),
        )

    return asyncio.run(_do())


def _machine_client(kind: str, role: TenantRole) -> tuple[TestClient, respx.MockRouter, str]:
    clear_jwks_cache()
    keypair, jwks = _make_keypair_and_jwks()
    sub = f"{kind}:deploy-bot"
    extra: dict[str, Any] = {"runner_id": str(uuid.uuid4())} if kind == "runner" else {}
    token = mint_token(
        keypair,
        sub=sub,
        tenant_id=str(_TENANT_A),
        tenant_role=role.value,
        principal_kind=kind,
        **extra,
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A, access_token=token, operator_sub=sub)
    mock = respx.mock(assert_all_called=False)
    mock.start()
    _mock_discovery_and_jwks(mock, jwks)
    client = TestClient(_build_app(), follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    csrf = mint_csrf_token(str(session_id))
    client.cookies.set(CSRF_COOKIE_NAME, csrf)
    return client, mock, csrf


def _send(client: TestClient, csrf: str, name: str) -> Any:
    method, path, data = _WRITES[name]
    headers = _form_headers(csrf)
    if method == "GET":
        return client.get(path, headers=headers)
    return client.request(method, path, data=data, headers=headers)


@pytest.mark.parametrize("name", sorted(_WRITES))
@pytest.mark.parametrize("kind", ["service", "runner"])
def test_a_machine_tenant_admin_console_session_is_refused(kind: str, name: str) -> None:
    _seed()
    before = _state()
    client, mock, csrf = _machine_client(kind, TenantRole.TENANT_ADMIN)
    try:
        response = _send(client, csrf, name)
    finally:
        mock.stop()

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "human_principal_required"}
    assert _state() == before


@pytest.mark.parametrize("name", sorted(_WRITES))
def test_an_agent_console_session_is_refused(name: str) -> None:
    """An agent login is capped below tenant_admin, so it never gets in."""
    _seed()
    before = _state()
    client, mock, csrf = _machine_client("agent", TenantRole.TENANT_ADMIN)
    try:
        response = _send(client, csrf, name)
    finally:
        mock.stop()

    assert response.status_code == 403, response.text
    assert _state() == before


@pytest.mark.parametrize("name", _PERSON_PAGES)
def test_a_person_with_tenant_admin_opens_the_page(name: str) -> None:
    _seed()
    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_ADMIN, role=TenantRole.TENANT_ADMIN
    )
    try:
        response = _send(client, csrf, name)
    finally:
        mock.stop()

    assert response.status_code == 200, response.text


def test_a_person_with_tenant_admin_cancels_a_trigger() -> None:
    _seed()
    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_ADMIN, role=TenantRole.TENANT_ADMIN
    )
    try:
        response = _send(client, csrf, "trigger-cancel")
    finally:
        mock.stop()

    assert response.status_code == 204, response.text
    assert _state()[1] == [(str(_TRIGGER_ID), "cancelled")]


@pytest.mark.parametrize("name", ["agent-delete", "agent-toggle", "trigger-cancel"])
def test_a_person_from_a_second_tenant_gets_404_and_nothing_changes(name: str) -> None:
    _seed()
    _seed_tenant(_TENANT_B, "tenant-b")
    before = _state()
    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_B, operator_sub="op-bob", role=TenantRole.TENANT_ADMIN
    )
    try:
        response = _send(client, csrf, name)
    finally:
        mock.stop()

    assert response.status_code == 404, response.text
    assert _state() == before
