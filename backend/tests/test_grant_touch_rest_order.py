# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The REST grant routes check the sign-in and the role before the touch rule.

With ``APPROVAL_PRESENCE_TOUCH=required`` the five REST grant changes
answer 401 ``touch_required``. That answer names the console page of the
touch, so it must not reach a caller who may not change grants at all: a
call without a sign-in gets the plain 401 of a missing token, and a
``read_only`` (or, on the agent grant routes, an ``operator``) caller
gets 403. A machine login that deletes an agent grant gets 403 too, for
any verdict: it cannot make a passkey touch. Nothing is written either way.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPermission
from meho_backplane.main import app
from meho_backplane.settings import get_settings
from tests.test_grant_touch_required import (
    _AGENT,
    _CHANGE_IDS,
    _CHANGES,
    _GRANT_ID,
    _KEY,
    _TENANT_A,
    _TENANT_B,
    _call,
    _grant_rows,
)
from tests.test_ui_agent_grants import _seed_grant

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks

_OTHER_KEY = make_rsa_keypair("kid-not-the-signer")


@pytest.fixture(autouse=True)
def _touch_required(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "required")
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


def _not_touch_required(response: Any) -> None:
    detail = response.json().get("detail")
    assert not (isinstance(detail, dict) and detail.get("detail") == "touch_required"), detail
    assert "touch_url" not in response.text


@pytest.mark.parametrize(("method", "path", "body"), _CHANGES, ids=_CHANGE_IDS)
def test_a_call_without_a_sign_in_gets_the_sign_in_401(
    method: str, path: str, body: dict[str, Any] | None
) -> None:
    with respx.mock(assert_all_called=False):
        response = TestClient(app).request(method, path, json=body)

    assert response.status_code == 401, response.text
    _not_touch_required(response)
    assert asyncio.run(_grant_rows()) == (0, 0)


@pytest.mark.parametrize(("method", "path", "body"), _CHANGES, ids=_CHANGE_IDS)
def test_a_token_signed_by_another_key_gets_the_sign_in_401(
    method: str, path: str, body: dict[str, Any] | None
) -> None:
    token = mint_token(_KEY, sub="op-admin", tenant_role="tenant_admin", tenant_id=str(_TENANT_A))
    with respx.mock(assert_all_called=False) as router:
        mock_discovery_and_jwks(router, public_jwks(_OTHER_KEY))
        response = TestClient(app).request(
            method, path, json=body, headers={"Authorization": f"Bearer {token}"}
        )

    assert response.status_code == 401, response.text
    _not_touch_required(response)
    assert asyncio.run(_grant_rows()) == (0, 0)


@pytest.mark.parametrize(("method", "path", "body"), _CHANGES, ids=_CHANGE_IDS)
def test_a_read_only_caller_gets_403(method: str, path: str, body: dict[str, Any] | None) -> None:
    response = _call(method, path, body, tenant_role=TenantRole.READ_ONLY.value)

    assert response.status_code == 403, response.text
    _not_touch_required(response)
    assert asyncio.run(_grant_rows()) == (0, 0)


_AGENT_CHANGES = [change for change in _CHANGES if change[1].startswith(_AGENT)]
_AGENT_IDS = [name for name in _CHANGE_IDS if name.startswith("agent-")]


@pytest.mark.parametrize(("method", "path", "body"), _AGENT_CHANGES, ids=_AGENT_IDS)
def test_an_operator_gets_403_on_the_agent_grant_routes(
    method: str, path: str, body: dict[str, Any] | None
) -> None:
    response = _call(method, path, body, tenant_role=TenantRole.OPERATOR.value)

    assert response.status_code == 403, response.text
    _not_touch_required(response)
    assert asyncio.run(_grant_rows()) == (0, 0)


@pytest.mark.parametrize(("method", "path", "body"), _CHANGES, ids=_CHANGE_IDS)
def test_a_person_with_the_role_still_gets_touch_required(
    method: str, path: str, body: dict[str, Any] | None
) -> None:
    """The order changed, not the rule: an allowed person still needs the touch."""
    response = _call(method, path, body)

    assert response.status_code == 401, response.text
    assert response.json()["detail"]["detail"] == "touch_required"
    assert asyncio.run(_grant_rows()) == (0, 0)


async def _agent_grant_exists(grant_id: Any) -> bool:
    async with get_sessionmaker()() as session:
        return await session.get(AgentPermission, grant_id) is not None


#: A service login is the machine login that can hold ``tenant_admin``.
_MACHINE_ADMIN: dict[str, Any] = {"sub": "service:bot", "principal_kind": "service"}


@pytest.mark.parametrize("verdict", ["deny", "needs-approval", "auto-execute"])
def test_a_machine_admin_deleting_an_agent_grant_gets_403_not_touch_required(
    verdict: str,
) -> None:
    """A machine login cannot touch a passkey, so the touch answer is not for it."""
    grant_id = _seed_grant(tenant_id=_TENANT_A, verdict=verdict)

    response = _call("DELETE", f"{_AGENT}/{grant_id}", None, **_MACHINE_ADMIN)

    assert response.status_code == 403, response.text
    assert response.json()["detail"].startswith("human_principal_required")
    assert "passkey touch" in response.json()["detail"]
    _not_touch_required(response)
    assert asyncio.run(_agent_grant_exists(grant_id))


@pytest.mark.parametrize(
    "grant", ["unknown", "other-tenant"], ids=["an-unknown-grant", "a-grant-of-another-tenant"]
)
def test_a_machine_admin_gets_the_same_403_for_a_grant_it_cannot_see(grant: str) -> None:
    """The answer does not tell a machine login whether the grant is there."""
    grant_id = _seed_grant(tenant_id=_TENANT_B, verdict="deny") if grant == "other-tenant" else None

    response = _call(
        "DELETE",
        f"{_AGENT}/{grant_id or _GRANT_ID}",
        None,
        **_MACHINE_ADMIN,
    )

    assert response.status_code == 403, response.text
    _not_touch_required(response)
    if grant_id is not None:
        assert asyncio.run(_agent_grant_exists(grant_id))


def test_a_person_deleting_an_agent_grant_still_gets_touch_required() -> None:
    grant_id = _seed_grant(tenant_id=_TENANT_A, verdict="deny")

    response = _call("DELETE", f"{_AGENT}/{grant_id}", None)

    assert response.status_code == 401, response.text
    assert response.json()["detail"]["detail"] == "touch_required"
    assert asyncio.run(_agent_grant_exists(grant_id))


@pytest.mark.parametrize("switch", ["off", "observe"])
def test_without_the_touch_a_machine_admin_still_deletes_an_auto_execute_grant(
    monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", switch)
    get_settings.cache_clear()
    grant_id = _seed_grant(tenant_id=_TENANT_A, verdict="auto-execute")
    deny_id = _seed_grant(tenant_id=_TENANT_A, verdict="deny", op_pattern="vault.other.*")

    deleted = _call("DELETE", f"{_AGENT}/{grant_id}", None, **_MACHINE_ADMIN)
    refused = _call("DELETE", f"{_AGENT}/{deny_id}", None, **_MACHINE_ADMIN)

    assert deleted.status_code == 204, deleted.text
    assert not asyncio.run(_agent_grant_exists(grant_id))
    assert refused.status_code == 403, refused.text
    assert asyncio.run(_agent_grant_exists(deny_id))
