# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An approve over REST needs only a person's token of the approval client.

``POST /api/v1/approvals/{id}/approve`` and ``/decide`` with
``decision=approved`` accept a person's token from the approval client
(``azp`` = ``meho-cli-approve``). MEHO asks nothing more about the
sign-in: not how old it is, not its ``acr``, and not what else it
approved. One sign-in approves any number of requests, also
``destructive`` ones. Any other token gets 401
``approval_sign_in_required`` with the RFC 9470 challenge, and the request
stays pending. Reject needs no approval sign-in. The ``approval.decision``
audit row records how the approval was given.

The file keeps its name because other test files import its fixtures.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import AsyncIterator, Iterator
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import respx
from httpx import ASGITransport
from sqlalchemy import select

from meho_backplane.auth.jwt import _extract_sign_in_claims, clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus, AuditLog
from meho_backplane.main import app
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import create_pending_request
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import APPROVAL_CLIENT_ID as _APPROVAL_CLIENT
from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks
from ._switches_off import same_call_reuse_off  # noqa: F401 — pytest-discovered fixture

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_PARAMS: dict[str, Any] = {"disk_gb": 40}
_OTP_ACR = "otp-step"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin the env :class:`~meho_backplane.settings.Settings` needs."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.delenv("PER_ACTION_SIGN_IN_MAX_AGE_SECONDS", raising=False)
    monkeypatch.delenv("KEYCLOAK_CLI_APPROVE_CLIENT_ID", raising=False)
    monkeypatch.delenv("APPROVAL_ONE_TIME_CODE_ACR_VALUES", raising=False)
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


@pytest.fixture
def _fake_resume(monkeypatch: pytest.MonkeyPatch) -> list[uuid.UUID]:
    """Replace the re-dispatch after approval; record which requests ran."""
    from meho_backplane.api.v1 import approvals as approvals_module

    resumed: list[uuid.UUID] = []

    async def _resume(*, operator: Operator, request: ApprovalRequest, params: Any) -> Any:
        resumed.append(request.id)
        return SimpleNamespace(status="ok", op_id=request.op_id, result=None, error=None)

    monkeypatch.setattr(approvals_module, "_resume_dispatch_after_approval", _resume)
    return resumed


async def _park(*, destructive: bool = False, no_level: bool = False) -> uuid.UUID:
    """Park one request by another person and return its id.

    The request is ``caution``, or ``destructive``, or with *no_level* it
    has no stored risk level.
    """
    requester = Operator(
        sub="op-requester",
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=requester,
            connector_id="vmware-rest-9.0",
            op_id="vm.create",
            target=None,
            params=_PARAMS,
            params_hash=compute_params_hash(_PARAMS),
            proposed_effect=(
                None
                if no_level
                else {
                    "op_id": "vm.create",
                    "safety_level": "destructive" if destructive else "caution",
                    "registered_level": "destructive" if destructive else "caution",
                }
            ),
            preview_hash="preview-hash" if destructive else None,
        )
        await session.commit()
        return request.id


async def _status(request_id: uuid.UUID) -> str:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        return row.status


async def _approval_auth(request_id: uuid.UUID) -> Any:
    async with get_sessionmaker()() as session:
        rows = await session.execute(
            select(AuditLog.payload).where(AuditLog.path == "approval.decision")
        )
        for (payload,) in rows:
            if payload.get("approval_request_id") == str(request_id):
                return payload.get("approval_auth")
    raise AssertionError("no approval.decision audit row")


def _token(key: Any, **claims: Any) -> str:
    """A person's token from a password sign-in with the approval client.

    *claims* change or add claims; a claim set to ``None`` is left out.
    The person is a tenant admin, so they may approve another person's
    ``destructive`` change too (#3328).
    """
    payload = {"azp": _APPROVAL_CLIENT, "acr": "1", **claims}
    return mint_token(
        key,
        sub="op-approver",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_A),
        extra_claims={k: v for k, v in payload.items() if v is not None},
    )


@pytest.fixture
async def _client() -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    key = make_rsa_keypair("kid-fresh-sign-in")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as ac:
            yield ac, key


async def _approve(ac: httpx.AsyncClient, route: str, request_id: uuid.UUID, token: str) -> Any:
    body: dict[str, Any] = (
        {"params": _PARAMS} if route == "approve" else {"decision": "approved", "reason": ""}
    )
    return await ac.post(
        f"/api/v1/approvals/{request_id}/{route}",
        json=body,
        headers={"Authorization": f"Bearer {token}"},
    )


#: Two hours: far older than every sign-in limit MEHO has.
_TWO_HOURS = 2 * 3600


def _assert_no_approval_sign_in(response: httpx.Response) -> None:
    """The 401 for a token that is not a person's token of the approval client."""
    assert response.status_code == 401, response.text
    challenge = response.headers["www-authenticate"]
    assert challenge.startswith('Bearer error="insufficient_user_authentication"')
    assert "max_age=300" in challenge
    detail = response.json()["detail"]
    assert detail.startswith("approval_sign_in_required: ")
    assert "`meho approvals approve <id>`, which opens the browser sign-in" in detail
    assert "or in the web console" in detail


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["approve", "decide"])
@pytest.mark.parametrize("destructive", [False, True], ids=["caution", "destructive"])
async def test_a_sign_in_two_hours_old_without_the_approval_level_approves(
    route: str,
    destructive: bool,
    _client: tuple[httpx.AsyncClient, Any],
    _fake_resume: list[uuid.UUID],
) -> None:
    ac, key = _client
    request_id = await _park(destructive=destructive)
    auth_time = int(time.time()) - _TWO_HOURS

    response = await _approve(ac, route, request_id, _token(key, auth_time=auth_time, sid="s-1"))

    assert response.status_code == 200, response.text
    assert await _status(request_id) == ApprovalRequestStatus.APPROVED.value
    assert _fake_resume == [request_id]
    recorded = await _approval_auth(request_id)
    assert recorded == {
        "channel": "rest",
        "method": "approval_sign_in",
        "auth_time": auth_time,
        "acr": "1",
        "sign_in_key": recorded["sign_in_key"],
    }
    # The session id itself is not stored, only a hash of the sign-in.
    assert "s-1" not in str(recorded)
    assert len(recorded["sign_in_key"]) == 32


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["approve", "decide"])
@pytest.mark.parametrize("acr", ["0", None], ids=["acr-0", "no-acr"])
async def test_a_token_without_a_sign_in_time_or_credentials_mark_approves(
    route: str,
    acr: str | None,
    _client: tuple[httpx.AsyncClient, Any],
    _fake_resume: list[uuid.UUID],
) -> None:
    """Nothing about the sign-in is asked: no ``auth_time`` and no ``acr`` either."""
    ac, key = _client
    request_id = await _park()

    response = await _approve(ac, route, request_id, _token(key, sid="s-bare", acr=acr))

    assert response.status_code == 200, response.text
    recorded = await _approval_auth(request_id)
    assert recorded["auth_time"] == 0
    assert recorded["acr"] == acr
    assert recorded["method"] == "approval_sign_in"


@pytest.mark.asyncio
@pytest.mark.usefixtures("same_call_reuse_off")
@pytest.mark.parametrize("second_route", ["approve", "decide"])
async def test_one_sign_in_approves_two_destructive_requests(
    second_route: str,
    _client: tuple[httpx.AsyncClient, Any],
    _fake_resume: list[uuid.UUID],
) -> None:
    ac, key = _client
    first, second = await _park(destructive=True), await _park(destructive=True)
    token = _token(key, auth_time=int(time.time()) - _TWO_HOURS, sid="s-two")

    assert (await _approve(ac, "decide", first, token)).status_code == 200
    response = await _approve(ac, second_route, second, token)

    assert response.status_code == 200, response.text
    assert _fake_resume == [first, second]
    keys = {(await _approval_auth(r))["sign_in_key"] for r in (first, second)}
    assert len(keys) == 1, "both approvals name the same sign-in"
    assert "single_use" not in await _approval_auth(first)


@pytest.mark.asyncio
@pytest.mark.usefixtures("same_call_reuse_off")
async def test_a_request_without_a_stored_level_is_approved_like_every_other(
    _client: tuple[httpx.AsyncClient, Any],
    _fake_resume: list[uuid.UUID],
) -> None:
    ac, key = _client
    first, second = await _park(), await _park(no_level=True)
    token = _token(key, auth_time=int(time.time()) - _TWO_HOURS, sid="s-no-level")

    assert (await _approve(ac, "decide", first, token)).status_code == 200
    assert (await _approve(ac, "decide", second, token)).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("variable", "value"),
    [("FRESH_SIGN_IN_MAX_AGE_SECONDS", "60"), ("APPROVAL_SIGN_IN_LEVEL", "required")],
)
async def test_a_removed_sign_in_variable_in_the_environment_changes_nothing(
    variable: str,
    value: str,
    monkeypatch: pytest.MonkeyPatch,
    _client: tuple[httpx.AsyncClient, Any],
    _fake_resume: list[uuid.UUID],
) -> None:
    """An install that still sets a removed variable approves on a sign-in 120 seconds old."""
    monkeypatch.setenv(variable, value)
    get_settings.cache_clear()
    ac, key = _client
    request_id = await _park(destructive=True)
    token = _token(key, auth_time=int(time.time()) - 120, sid="s-120")

    response = await _approve(ac, "decide", request_id, token)

    assert response.status_code == 200, response.text
    assert await _status(request_id) == ApprovalRequestStatus.APPROVED.value


@pytest.mark.asyncio
async def test_one_time_code_acr_is_recorded_when_configured(
    monkeypatch: pytest.MonkeyPatch,
    _client: tuple[httpx.AsyncClient, Any],
    _fake_resume: list[uuid.UUID],
) -> None:
    monkeypatch.setenv("APPROVAL_ONE_TIME_CODE_ACR_VALUES", f"other, {_OTP_ACR}")
    get_settings.cache_clear()
    ac, key = _client
    request_id = await _park()
    token = _token(key, auth_time=int(time.time()), sid="s-otp", acr=_OTP_ACR)

    response = await _approve(ac, "decide", request_id, token)

    assert response.status_code == 200, response.text
    recorded = await _approval_auth(request_id)
    assert recorded["method"] == "one_time_code"
    assert recorded["acr"] == _OTP_ACR


@pytest.mark.asyncio
async def test_acr_without_the_setting_is_recorded_as_an_approval_sign_in(
    _client: tuple[httpx.AsyncClient, Any], _fake_resume: list[uuid.UUID]
) -> None:
    ac, key = _client
    request_id = await _park()
    token = _token(key, auth_time=int(time.time()), sid="s-acr-off", acr=_OTP_ACR)

    response = await _approve(ac, "decide", request_id, token)

    assert response.status_code == 200, response.text
    recorded = await _approval_auth(request_id)
    assert recorded["method"] == "approval_sign_in"
    assert recorded["acr"] == _OTP_ACR


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["approve", "decide"])
@pytest.mark.parametrize("azp", ["meho-cli", "meho-mcp", "meho-mcp-code", "meho-mcp-desktop", None])
async def test_only_the_approval_client_can_approve(
    route: str,
    azp: str | None,
    _client: tuple[httpx.AsyncClient, Any],
    _fake_resume: list[uuid.UUID],
) -> None:
    """A stored ``meho login`` token, an MCP token or a token with no ``azp`` gets the 401.

    The login clients of Claude Code and Claude Desktop are refused like
    ``meho-mcp``: an AI tool's login can never approve. A fresh sign-in
    does not change that.
    """
    ac, key = _client
    request_id = await _park()
    token = mint_token(
        key,
        sub="op-approver",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_A),
        extra_claims={"auth_time": int(time.time()), "sid": "s-other", "acr": "1", "azp": azp},
    )

    response = await _approve(ac, route, request_id, token)

    _assert_no_approval_sign_in(response)
    assert await _status(request_id) == ApprovalRequestStatus.PENDING.value
    assert _fake_resume == []


@pytest.mark.asyncio
async def test_the_approval_client_follows_the_setting(
    monkeypatch: pytest.MonkeyPatch,
    _client: tuple[httpx.AsyncClient, Any],
    _fake_resume: list[uuid.UUID],
) -> None:
    monkeypatch.setenv("KEYCLOAK_CLI_APPROVE_CLIENT_ID", "my-approve")
    get_settings.cache_clear()
    ac, key = _client
    first, second = await _park(), await _park()

    _assert_no_approval_sign_in(
        await _approve(ac, "decide", first, _token(key, auth_time=int(time.time())))
    )
    ok = _token(key, auth_time=int(time.time()), azp="my-approve")
    assert (await _approve(ac, "decide", second, ok)).status_code == 200

    # Empty: no token approves at all.
    monkeypatch.setenv("KEYCLOAK_CLI_APPROVE_CLIENT_ID", "")
    get_settings.cache_clear()
    third = await _park()
    _assert_no_approval_sign_in(
        await _approve(ac, "decide", third, _token(key, auth_time=int(time.time()), azp=""))
    )
    assert await _status(third) == ApprovalRequestStatus.PENDING.value


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["reject", "decide"])
async def test_reject_needs_no_approval_sign_in(
    route: str, _client: tuple[httpx.AsyncClient, Any]
) -> None:
    ac, key = _client
    request_id = await _park()
    body: dict[str, Any] = {"reason": "no"}
    if route == "decide":
        body["decision"] = "rejected"

    response = await ac.post(
        f"/api/v1/approvals/{request_id}/{route}",
        json=body,
        headers={"Authorization": f"Bearer {_token(key, sid='s-reject')}"},
    )

    assert response.status_code == 200, response.text
    assert await _status(request_id) == ApprovalRequestStatus.REJECTED.value


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["approve", "decide"])
@pytest.mark.parametrize("kind", ["agent", "service"])
async def test_a_machine_login_never_approves_also_with_the_approval_client(
    route: str,
    kind: str,
    _client: tuple[httpx.AsyncClient, Any],
    _fake_resume: list[uuid.UUID],
) -> None:
    """An agent or service token gets its 403 first, whatever client it names."""
    ac, key = _client
    request_id = await _park()
    token = mint_token(
        key,
        sub="agent-x",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_A),
        principal_kind=kind,
        fresh_sign_in=True,
        extra_claims={"azp": _APPROVAL_CLIENT, "acr": "1"},
    )

    response = await _approve(ac, route, request_id, token)

    assert response.status_code == 403, response.text
    assert response.json()["detail"].startswith("human_principal_required:")
    assert await _status(request_id) == ApprovalRequestStatus.PENDING.value
    assert _fake_resume == []


@pytest.mark.parametrize(
    ("claims", "expected"),
    [
        ({"auth_time": 1700000000, "acr": "1", "sid": "abc"}, (1700000000, "1", "abc")),
        ({"auth_time": 1700000000.7}, (None, None, None)),
        ({"auth_time": True, "acr": "", "sid": 5}, (None, None, None)),
        ({"auth_time": "1700000000"}, (None, None, None)),
        ({}, (None, None, None)),
    ],
)
def test_sign_in_claims_are_read_fail_closed(
    claims: dict[str, Any], expected: tuple[Any, Any, Any]
) -> None:
    assert _extract_sign_in_claims(claims) == expected
