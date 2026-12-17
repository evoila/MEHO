# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The command line gets the console link of a passkey touch (#6217).

``POST /api/v1/approvals/{id}/touch-link`` answers with the console page
of the touch, its match code and how long it can be used. It makes the
touch challenge row (channel ``cli_link``), so the code on the command line
is the code the console shows, and approves nothing. Only a person who may
approve the request gets a link, only in their own tenant, and only when
``APPROVAL_PRESENCE_TOUCH=required`` and the request is ``dangerous`` or
``destructive``.
"""

from __future__ import annotations

import uuid
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalPresenceChallenge, AuditLog
from meho_backplane.operations.approval_presence import MATCH_CODE_ALPHABET
from meho_backplane.settings import get_settings
from tests.test_api_v1_approvals_fresh_sign_in import (
    _APPROVAL_CLIENT,
    _TENANT_A,
    _client,
    _fake_resume,
    _settings_env,
    _status,
    _token,
)
from tests.test_api_v1_approvals_touch_required import (
    _PENDING,
    _TENANT_B,
    _decision_rows,
    _park,
    _required,
    _switch,
)

from ._oidc_jwt_helpers import mint_token

__all__ = ["_client", "_fake_resume", "_required", "_settings_env"]


def _person(key: Any) -> str:
    """A person's token: the ``sid`` of a browser session makes it a person's, not a service's."""
    return _token(key, sid="s-link")


async def _link(ac: httpx.AsyncClient, request_id: uuid.UUID, token: str) -> httpx.Response:
    return await ac.post(
        f"/api/v1/approvals/{request_id}/touch-link",
        headers={"Authorization": f"Bearer {token}"},
    )


async def _challenge_rows() -> list[ApprovalPresenceChallenge]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(ApprovalPresenceChallenge))).scalars())


async def _audit_op_ids(request_id: uuid.UUID) -> list[object]:
    """The ``op_id`` of each audit row of a call to the touch-link route of *request_id*."""
    async with get_sessionmaker()() as session:
        rows = await session.execute(
            select(AuditLog.payload).where(
                AuditLog.path == f"/api/v1/approvals/{request_id}/touch-link"
            )
        )
        return [payload.get("op_id") for payload in rows.scalars() if isinstance(payload, dict)]


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
@pytest.mark.parametrize("level", ["dangerous", "destructive", None], ids=str)
async def test_a_person_gets_the_link_and_nothing_is_approved(
    level: str | None,
    _client: tuple[httpx.AsyncClient, Any],
    _fake_resume: list[uuid.UUID],
) -> None:
    """The answer names the challenge row it made. No stored level counts as destructive."""
    ac, key = _client
    request_id = await _park(level)

    response = await _link(ac, request_id, _person(key))

    assert response.status_code == 200, response.text
    body = response.json()
    (row,) = await _challenge_rows()
    assert body == {
        "touch_url": f"/ui/approvals/{request_id}/touch?challenge={row.id}",
        "match_code": row.match_code,
        "expires_in_seconds": get_settings().approval_presence_touch_valid_seconds,
    }
    assert len(body["match_code"]) == 6
    assert set(body["match_code"]) <= set(MATCH_CODE_ALPHABET)
    assert row.channel == "cli_link"
    assert row.approver_sub == "op-approver"
    assert row.tenant_id == _TENANT_A
    assert row.request_ids == [str(request_id)]
    assert row.used_at is None
    assert await _status(request_id) == _PENDING
    assert _fake_resume == []
    assert await _decision_rows() == 0


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_each_call_makes_a_new_code(_client: tuple[httpx.AsyncClient, Any]) -> None:
    ac, key = _client
    request_id = await _park("destructive")

    first = await _link(ac, request_id, _person(key))
    second = await _link(ac, request_id, _person(key))

    assert first.status_code == second.status_code == 200
    assert first.json()["touch_url"] != second.json()["touch_url"]
    assert len(await _challenge_rows()) == 2


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_the_call_is_on_the_audit_trail(_client: tuple[httpx.AsyncClient, Any]) -> None:
    ac, key = _client
    request_id = await _park("destructive")

    response = await _link(ac, request_id, _person(key))

    assert response.status_code == 200, response.text
    assert await _audit_op_ids(request_id) == ["approval.touch_link"]


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
@pytest.mark.parametrize("level", ["safe", "caution"])
async def test_a_lower_level_needs_no_link(
    level: str, _client: tuple[httpx.AsyncClient, Any]
) -> None:
    """The command line then approves with the approval sign-in, as today."""
    ac, key = _client
    request_id = await _park(level)

    response = await _link(ac, request_id, _person(key))

    assert response.status_code == 409, response.text
    assert response.json()["detail"] == "touch_not_required"
    assert await _challenge_rows() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("switch", ["off", "observe"])
async def test_without_the_touch_required_there_is_no_link(
    monkeypatch: pytest.MonkeyPatch, switch: str, _client: tuple[httpx.AsyncClient, Any]
) -> None:
    _switch(monkeypatch, switch)
    ac, key = _client
    request_id = await _park("destructive")

    response = await _link(ac, request_id, _person(key))

    assert response.status_code == 409, response.text
    assert response.json()["detail"] == "touch_not_required"
    assert await _challenge_rows() == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
@pytest.mark.parametrize("kind", ["agent", "service"])
async def test_a_machine_login_gets_no_link(
    kind: str, _client: tuple[httpx.AsyncClient, Any]
) -> None:
    ac, key = _client
    request_id = await _park("destructive")
    token = mint_token(
        key,
        sub="agent-x",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_A),
        principal_kind=kind,
        extra_claims={"azp": _APPROVAL_CLIENT, "acr": "1"},
    )

    response = await _link(ac, request_id, token)

    assert response.status_code == 403, response.text
    assert response.json()["detail"].startswith("human_principal_required:")
    assert await _challenge_rows() == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_a_reader_gets_no_link(_client: tuple[httpx.AsyncClient, Any]) -> None:
    ac, key = _client
    request_id = await _park("destructive")
    token = mint_token(
        key,
        sub="op-reader",
        tenant_role=TenantRole.READ_ONLY.value,
        tenant_id=str(_TENANT_A),
        extra_claims={"azp": _APPROVAL_CLIENT, "acr": "1", "sid": "s-reader"},
    )

    response = await _link(ac, request_id, token)

    assert response.status_code == 403, response.text
    assert await _challenge_rows() == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_the_own_change_of_an_operator_gets_no_link(
    _client: tuple[httpx.AsyncClient, Any],
) -> None:
    """The approve rule does not let an operator approve their own destructive change."""
    ac, key = _client
    request_id = await _park("destructive")
    token = mint_token(
        key,
        sub="op-requester",
        tenant_role=TenantRole.OPERATOR.value,
        tenant_id=str(_TENANT_A),
        extra_claims={"azp": _APPROVAL_CLIENT, "acr": "1", "sid": "s-own"},
    )

    response = await _link(ac, request_id, token)

    assert response.status_code == 403, response.text
    assert response.json()["detail"] == "may_not_approve"
    assert await _challenge_rows() == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_a_request_of_another_tenant_is_not_found(
    _client: tuple[httpx.AsyncClient, Any],
) -> None:
    """Tenant B's request looks like an unknown id to tenant A."""
    ac, key = _client
    other = await _park("destructive", tenant_id=_TENANT_B)

    response = await _link(ac, other, _person(key))
    unknown = await _link(ac, uuid.uuid4(), _person(key))

    assert response.status_code == unknown.status_code == 404
    assert response.json() == unknown.json() == {"detail": "approval_request_not_found"}
    assert await _challenge_rows() == []
    assert await _status(other) == _PENDING


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_a_decided_request_gets_no_link(_client: tuple[httpx.AsyncClient, Any]) -> None:
    ac, key = _client
    request_id = await _park("destructive")
    rejected = await ac.post(
        f"/api/v1/approvals/{request_id}/decide",
        json={"decision": "rejected", "reason": "not now"},
        headers={"Authorization": f"Bearer {_person(key)}"},
    )
    assert rejected.status_code == 200, rejected.text

    response = await _link(ac, request_id, _person(key))

    assert response.status_code == 409, response.text
    assert response.json()["detail"] == "approval_request_already_rejected"
    assert await _challenge_rows() == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_a_bad_id_is_refused_before_anything_is_made(
    _client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = _client

    response = await ac.post(
        "/api/v1/approvals/not-a-uuid/touch-link",
        headers={"Authorization": f"Bearer {_person(key)}"},
    )

    assert response.status_code == 422, response.text
    assert await _challenge_rows() == []
