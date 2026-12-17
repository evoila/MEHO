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

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalPresenceChallenge, ApprovalRequest, AuditLog
from meho_backplane.operations.approval_presence import MATCH_CODE_ALPHABET
from meho_backplane.operations.approval_rate_limit import RATE_LIMITED_PATH, TOO_MANY_APPROVAL_STEPS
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
from ._runner_enroll_fakes import BrokenValkey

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


def _limit(monkeypatch: pytest.MonkeyPatch, limit: int) -> None:
    monkeypatch.setenv("APPROVAL_TOUCH_START_LIMIT", str(limit))
    get_settings.cache_clear()


async def _rate_limited_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        rows = await session.execute(select(AuditLog).where(AuditLog.path == RATE_LIMITED_PATH))
        return list(rows.scalars())


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_too_many_links_in_a_short_time_are_refused(
    monkeypatch: pytest.MonkeyPatch, _client: tuple[httpx.AsyncClient, Any]
) -> None:
    """The call over the limit gets 429 and makes no challenge row."""
    _limit(monkeypatch, 2)
    ac, key = _client
    request_id = await _park("destructive")

    answers = [await _link(ac, request_id, _person(key)) for _ in range(3)]

    assert [a.status_code for a in answers] == [200, 200, 429]
    assert answers[2].json()["detail"] == TOO_MANY_APPROVAL_STEPS
    assert int(answers[2].headers["Retry-After"]) > 0
    assert len(await _challenge_rows()) == 2
    (refusal,) = await _rate_limited_rows()
    assert refusal.operator_sub == "op-approver"
    assert refusal.tenant_id == _TENANT_A
    assert refusal.payload["kind"] == "touch_start"


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_links_made_at_the_same_time_keep_to_the_limit(
    monkeypatch: pytest.MonkeyPatch, _client: tuple[httpx.AsyncClient, Any]
) -> None:
    """The count is one step on the shared counter, so no call slips past it."""
    _limit(monkeypatch, 3)
    ac, key = _client
    request_id = await _park("destructive")
    token = _person(key)

    answers = await asyncio.gather(*(_link(ac, request_id, token) for _ in range(8)))

    codes = sorted(a.status_code for a in answers)
    assert codes == [200, 200, 200, 429, 429, 429, 429, 429]
    assert len(await _challenge_rows()) == 3


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_the_limit_of_one_tenant_does_not_hold_back_another(
    monkeypatch: pytest.MonkeyPatch, _client: tuple[httpx.AsyncClient, Any]
) -> None:
    """The same person id in tenant B has its own count."""
    _limit(monkeypatch, 1)
    ac, key = _client
    mine = await _park("destructive")
    theirs = await _park("destructive", tenant_id=_TENANT_B)
    tenant_b_token = mint_token(
        key,
        sub="op-approver",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_B),
        extra_claims={"azp": _APPROVAL_CLIENT, "acr": "1", "sid": "s-link-b"},
    )

    first = await _link(ac, mine, _person(key))
    over = await _link(ac, mine, _person(key))
    other_tenant = await _link(ac, theirs, tenant_b_token)

    assert (first.status_code, over.status_code, other_tenant.status_code) == (200, 429, 200)
    assert sorted(str(row.tenant_id) for row in await _challenge_rows()) == sorted(
        [str(_TENANT_A), str(_TENANT_B)]
    )


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_no_link_when_the_count_cannot_be_made(
    monkeypatch: pytest.MonkeyPatch, _client: tuple[httpx.AsyncClient, Any]
) -> None:
    """Valkey is down: MEHO cannot count the link, so it makes none."""
    monkeypatch.setattr(
        "meho_backplane.operations.approval_rate_limit.get_broadcast_client",
        lambda: BrokenValkey(),
    )
    ac, key = _client
    request_id = await _park("destructive")

    response = await _link(ac, request_id, _person(key))

    assert response.status_code == 503, response.text
    assert await _challenge_rows() == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_a_refused_caller_is_not_counted(
    monkeypatch: pytest.MonkeyPatch, _client: tuple[httpx.AsyncClient, Any]
) -> None:
    """A call that gets no link for another reason does not use up the limit."""
    _limit(monkeypatch, 1)
    ac, key = _client
    lower = await _park("caution")
    request_id = await _park("destructive")

    for _ in range(3):
        assert (await _link(ac, lower, _person(key))).status_code == 409

    response = await _link(ac, request_id, _person(key))

    assert response.status_code == 200, response.text


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_an_overdue_request_gets_no_link(_client: tuple[httpx.AsyncClient, Any]) -> None:
    """The deadline has passed but the expiry job has not run yet: still no link."""
    ac, key = _client
    request_id = await _park("destructive")
    async with get_sessionmaker()() as session:
        await session.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == request_id)
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
        await session.commit()

    response = await _link(ac, request_id, _person(key))

    assert response.status_code == 409, response.text
    assert response.json()["detail"] == "approval_request_expired"
    assert await _challenge_rows() == []
    assert await _status(request_id) == _PENDING
