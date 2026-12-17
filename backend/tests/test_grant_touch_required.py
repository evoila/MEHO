# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""With the touch required, a standing grant change needs a passkey touch (#6220).

REST and MCP carry no passkey touch, so with
``APPROVAL_PRESENCE_TOUCH=required``:

* creating or revoking a service grant, and creating, raising (elevate)
  or revoking an agent grant over REST answers 401 ``touch_required``
  with the console page of the touch; nothing is written;
* the MCP tools that create and revoke an agent grant refuse the call.

With ``off`` and ``observe`` nothing changes.

The challenge of a grant touch (:mod:`meho_backplane.operations.grant_touch`)
is tested here too: it binds the grant change the person saw, so a
changed change, another person, another tenant or the touch of an approve
is refused. No server random of a challenge leaks into a log or an answer.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from structlog.testing import capture_logs

from meho_backplane.auth.approval_sign_in import TouchPresence
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AgentPermission,
    ApprovalPresenceChallenge,
    ServicePrincipalGrant,
)
from meho_backplane.main import app
from meho_backplane.mcp.server import McpPermissionDeniedError
from meho_backplane.mcp.tools import agent_grants as mcp_agent_grants
from meho_backplane.operations.approval_presence import TouchChallengeError
from meho_backplane.operations.grant_touch import (
    GRANT_BINDING_ALGORITHM,
    grant_card,
    grant_touch_audit,
    open_grant_touch,
    start_grant_touch,
    use_grant_touch,
)
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_SERVICE = "/api/v1/service-principals/grants"
_AGENT = "/api/v1/agents/grants"
_GRANT_ID = uuid.UUID("11111111-1111-1111-1111-111111111111")
_FUTURE = (datetime.now(UTC) + timedelta(days=1)).isoformat()

_SERVICE_BODY = {
    "principal_sub": "svc:deploy-bot",
    "op_id": "vmware.composite.vm.create",
    "connector_id": "vmware-rest-9.0",
    "reason": "unattended build",
}
_AGENT_BODY = {"principal_sub": "agent:recon", "op_pattern": "vault.kv.*", "verdict": "deny"}

#: Every REST grant change: (method, path, body).
_CHANGES: tuple[tuple[str, str, dict[str, Any] | None], ...] = (
    ("POST", _SERVICE, _SERVICE_BODY),
    ("DELETE", f"{_SERVICE}/{_GRANT_ID}", None),
    ("POST", _AGENT, _AGENT_BODY),
    ("POST", f"{_AGENT}/elevate", {**_AGENT_BODY, "expires_at": _FUTURE}),
    ("DELETE", f"{_AGENT}/{_GRANT_ID}", None),
)
_CHANGE_IDS = ["service-create", "service-revoke", "agent-create", "agent-elevate", "agent-revoke"]


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "required")
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


def _switch(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", value)
    get_settings.cache_clear()


_KEY = make_rsa_keypair("kid-grant-touch")


def _call(method: str, path: str, body: dict[str, Any] | None, **token: Any) -> Any:
    key = _KEY
    claims: dict[str, Any] = {
        "sub": "op-admin",
        "tenant_role": TenantRole.TENANT_ADMIN.value,
        "tenant_id": str(_TENANT_A),
        **token,
    }
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        headers = {"Authorization": f"Bearer {mint_token(key, **claims)}"}
        return TestClient(app).request(method, path, headers=headers, json=body)


async def _grant_rows() -> tuple[int, int]:
    async with get_sessionmaker()() as session:
        service = await session.execute(select(func.count(ServicePrincipalGrant.id)))
        agent = await session.execute(select(func.count(AgentPermission.id)))
        return int(service.scalar_one()), int(agent.scalar_one())


# ---------------------------------------------------------------------------
# REST
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("method", "path", "body"), _CHANGES, ids=_CHANGE_IDS)
def test_rest_answers_401_with_the_touch_link_and_writes_nothing(
    method: str, path: str, body: dict[str, Any] | None
) -> None:
    response = _call(method, path, body)

    assert response.status_code == 401, response.text
    assert response.headers["www-authenticate"] == (
        'Bearer error="insufficient_user_authentication", acr_values="meho-touch", max_age=0'
    )
    detail = response.json()["detail"]
    assert detail["detail"] == "touch_required"
    assert detail["touch_url"] == "/ui/grants"
    assert "passkey" in detail["message"]
    assert asyncio.run(_grant_rows()) == (0, 0)


@pytest.mark.parametrize(("method", "path", "body"), _CHANGES, ids=_CHANGE_IDS)
def test_a_machine_login_is_still_refused_as_today(
    method: str, path: str, body: dict[str, Any] | None
) -> None:
    """The people-only rule runs first on the routes that have it; the touch rule after."""
    response = _call(method, path, body, sub="service:bot", principal_kind="service")

    assert response.status_code in (401, 403), response.text
    if method == "POST":
        assert response.status_code == 403
        assert response.json()["detail"].startswith("human_principal_required")
    assert asyncio.run(_grant_rows()) == (0, 0)


@pytest.mark.parametrize("switch", ["off", "observe"])
def test_off_and_observe_create_and_revoke_a_service_grant_as_today(
    monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    _switch(monkeypatch, switch)

    created = _call("POST", _SERVICE, _SERVICE_BODY)
    assert created.status_code == 201, created.text
    revoked = _call("DELETE", f"{_SERVICE}/{created.json()['id']}", None)

    assert revoked.status_code == 204, revoked.text


@pytest.mark.parametrize("switch", ["off", "observe"])
def test_off_and_observe_revoke_an_unknown_agent_grant_as_today(
    monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    _switch(monkeypatch, switch)

    response = _call("DELETE", f"{_AGENT}/{_GRANT_ID}", None)

    assert response.status_code == 404, response.text


def test_reads_need_no_touch() -> None:
    assert _call("GET", _SERVICE, None).status_code == 200
    assert _call("GET", _AGENT, None).status_code == 200


# ---------------------------------------------------------------------------
# MCP
# ---------------------------------------------------------------------------


def _person(tenant_id: uuid.UUID = _TENANT_A, sub: str = "op-admin") -> Operator:
    return Operator(
        sub=sub,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        web_session=True,
    )


@pytest.mark.asyncio
async def test_the_mcp_create_tool_refuses_without_a_touch() -> None:
    with pytest.raises(McpPermissionDeniedError, match=r"^touch_required: .*/ui/grants"):
        await mcp_agent_grants._create_grant_handler(_person(), dict(_AGENT_BODY))
    assert await _grant_rows() == (0, 0)


@pytest.mark.asyncio
async def test_the_mcp_revoke_tool_refuses_without_a_touch() -> None:
    with pytest.raises(McpPermissionDeniedError, match=r"^touch_required: "):
        await mcp_agent_grants._revoke_grant_handler(_person(), {"grant_id": str(_GRANT_ID)})


@pytest.mark.asyncio
async def test_the_mcp_revoke_tool_with_observe_works_as_today(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _switch(monkeypatch, "observe")
    with pytest.raises(Exception, match="not found"):
        await mcp_agent_grants._revoke_grant_handler(_person(), {"grant_id": str(_GRANT_ID)})


# ---------------------------------------------------------------------------
# The challenge of a grant touch
# ---------------------------------------------------------------------------

_CARD = grant_card("service", "create", fields=dict(_SERVICE_BODY))
_PRESENCE = TouchPresence(acr="meho-touch", amr=("hwk",), auth_time=1)


async def _start(operator: Operator | None = None, card: str = _CARD) -> ApprovalPresenceChallenge:
    async with get_sessionmaker()() as session:
        challenge = await start_grant_touch(
            session, operator=operator or _person(), card=card, session_kind="console"
        )
        await session.commit()
        return challenge


async def _use(
    challenge: ApprovalPresenceChallenge,
    *,
    operator: Operator | None = None,
    card: str = _CARD,
    nonce: str | None = None,
    now: datetime | None = None,
) -> ApprovalPresenceChallenge:
    async with get_sessionmaker()() as session:
        used = await use_grant_touch(
            session,
            challenge.id,
            operator=operator or _person(),
            nonce=challenge.binding_hash if nonce is None else nonce,
            card=card,
            now=now,
        )
        await session.commit()
        return used


@pytest.mark.asyncio
async def test_a_good_touch_is_used_once_and_names_the_grant_change() -> None:
    challenge = await _start()

    used = await _use(challenge)

    assert used.used_at is not None
    assert used.request_ids == []
    audit = grant_touch_audit(used, _PRESENCE)
    assert audit["method"] == "passkey_touch"
    assert audit["presence"] == {"acr": "meho-touch", "amr": ["hwk"], "auth_time": 1}
    assert audit["binding"]["algorithm"] == GRANT_BINDING_ALGORITHM
    assert audit["binding"]["hash"] == challenge.binding_hash
    assert audit["binding"]["challenge_id"] == str(challenge.id)
    with pytest.raises(TouchChallengeError) as again:
        await _use(challenge)
    assert again.value.reason == "used"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changed",
    [
        {"principal_sub": "svc:other-bot"},
        {"op_id": "vmware.composite.vm.delete"},
        {"connector_id": "vmware-rest-8.0"},
        {"target_id": str(uuid.uuid4())},
        {"expires_at": _FUTURE},
        {"reason": "another reason"},
    ],
    ids=["principal", "operation", "connector", "target", "expiry", "reason"],
)
async def test_a_grant_change_that_differs_from_the_shown_one_fails(
    changed: dict[str, str],
) -> None:
    challenge = await _start()
    other = grant_card("service", "create", fields={**_SERVICE_BODY, **changed})

    with pytest.raises(TouchChallengeError) as refused:
        await _use(challenge, card=other)

    assert refused.value.reason == "grant_changed"
    async with get_sessionmaker()() as session:
        assert await open_grant_touch(session, challenge.id, operator=_person(), card=other) is None
    # The refused change does not use the touch up.
    assert (await _use(challenge)).used_at is not None


@pytest.mark.asyncio
async def test_a_revoke_touch_names_the_grant_id() -> None:
    grant_a, grant_b = uuid.uuid4(), uuid.uuid4()
    challenge = await _start(card=grant_card("agent", "revoke", grant_id=grant_a))

    with pytest.raises(TouchChallengeError) as refused:
        await _use(challenge, card=grant_card("agent", "revoke", grant_id=grant_b))
    assert refused.value.reason == "grant_changed"
    with pytest.raises(TouchChallengeError):
        await _use(challenge, card=grant_card("service", "revoke", grant_id=grant_a))

    assert (await _use(challenge, card=grant_card("agent", "revoke", grant_id=grant_a))).used_at


@pytest.mark.asyncio
async def test_another_tenant_or_person_cannot_use_the_touch() -> None:
    challenge = await _start()

    for stranger in (_person(_TENANT_B), _person(sub="op-other")):
        with pytest.raises(TouchChallengeError) as refused:
            await _use(challenge, operator=stranger)
        assert refused.value.reason == "not_found"
        async with get_sessionmaker()() as session:
            assert (
                await open_grant_touch(session, challenge.id, operator=stranger, card=_CARD) is None
            )


@pytest.mark.asyncio
async def test_the_touch_of_an_approve_is_not_a_grant_touch() -> None:
    challenge = await _start()
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalPresenceChallenge, challenge.id)
        assert row is not None
        row.request_ids = [str(uuid.uuid4())]
        await session.commit()

    with pytest.raises(TouchChallengeError) as refused:
        await _use(challenge)
    assert refused.value.reason == "not_found"


@pytest.mark.asyncio
async def test_a_wrong_nonce_or_an_ended_touch_is_refused() -> None:
    challenge = await _start()

    with pytest.raises(TouchChallengeError) as wrong:
        await _use(challenge, nonce="f" * 64)
    assert wrong.value.reason == "nonce_mismatch"
    with pytest.raises(TouchChallengeError) as late:
        await _use(challenge, now=datetime.now(UTC) + timedelta(hours=1))
    assert late.value.reason == "expired"


@pytest.mark.asyncio
async def test_an_unknown_challenge_is_refused() -> None:
    challenge = await _start()
    challenge.id = uuid.uuid4()

    with pytest.raises(TouchChallengeError) as refused:
        await _use(challenge)
    assert refused.value.reason == "not_found"


def test_a_card_needs_the_fields_of_its_action() -> None:
    with pytest.raises(ValueError, match="grant fields"):
        grant_card("service", "create")
    with pytest.raises(ValueError, match="grant id"):
        grant_card("service", "revoke")
    with pytest.raises(ValueError, match="grant id"):
        grant_card("agent", "revoke", fields={}, grant_id=_GRANT_ID)
    # The same change gives the same card, whatever the order of the fields.
    assert grant_card("agent", "create", fields={"a": 1, "b": 2}) == grant_card(
        "agent", "create", fields={"b": 2, "a": 1}
    )


@pytest.mark.asyncio
async def test_no_server_random_leaks_into_logs_answers_or_the_audit_block() -> None:
    """The server random keeps the binding hash unguessable; only the hash goes out."""
    secret_reason = "made-up-secret-7f3a9c"
    card = grant_card("service", "create", fields={**_SERVICE_BODY, "reason": secret_reason})
    with capture_logs() as logs:
        challenge = await _start(card=card)
        used = await _use(challenge, card=card)

    seen = repr(logs) + repr(grant_touch_audit(used, _PRESENCE))
    assert challenge.server_random not in seen
    assert secret_reason not in repr(logs)
    response = _call("POST", _SERVICE, {**_SERVICE_BODY, "reason": secret_reason})
    assert response.status_code == 401
    assert secret_reason not in response.text
    assert challenge.server_random not in response.text
