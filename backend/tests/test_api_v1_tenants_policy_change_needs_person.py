# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A change to a tenant policy needs a person.

``PATCH /api/v1/tenants/flight-recorder-policy``, ``/mail-recipient-policy``
and ``/model-prices`` write the same tenant columns as the settings import,
which needs a person. Checks:

* A service or agent login with ``tenant_admin`` gets 403
  ``human_principal_required`` on each route, and the column does not change.
* The person check runs before the body is read and before the role check:
  an empty body, a body of the wrong type, and a machine login with a low
  role all get ``human_principal_required``, not 422 or ``insufficient_role``.
* A runner login gets 403 and the column does not change.
* The service login can still read the flight-recorder policy and the prices.
* A person with ``tenant_admin`` still changes each policy, and only for the
  own tenant: the second tenant's row stays as it was.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient

from meho_backplane.api.v1.tenants import POLICY_CHANGE_NEEDS_PERSON
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Tenant
from meho_backplane.main import app
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import (
    AUDIENCE,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)

_TENANT_A = uuid.UUID("aaaaaaaa-0e0e-4e0e-8e0e-aaaaaaaaaaaa")
_TENANT_B = uuid.UUID("bbbbbbbb-0e0e-4e0e-8e0e-bbbbbbbbbbbb")
_KEY = make_rsa_keypair("kid-policy-needs-person")
_REFUSED = f"human_principal_required: {POLICY_CHANGE_NEEDS_PERSON}"

#: (route, body, tenant column the body changes, value after the change)
_CHANGES: list[tuple[str, dict[str, Any], str, Any]] = [
    (
        "/api/v1/tenants/flight-recorder-policy",
        {"flight_recorder_enabled": True},
        "flight_recorder_enabled",
        True,
    ),
    (
        "/api/v1/tenants/mail-recipient-policy",
        {"mail_recipient_allowlist": "example.com"},
        "mail_recipient_allowlist",
        "example.com",
    ),
    (
        "/api/v1/tenants/model-prices",
        {
            "model": "openai:open-model-test",
            "price": {"input_per_million": "0.40", "output_per_million": "1.60"},
        },
        "agent_model_prices",
        {"openai:open-model-test": {"input": "0.40", "output": "1.60"}},
    ),
]
_ROUTE_IDS = ["flight-recorder", "mail-recipient", "model-prices"]


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    clear_jwks_cache()
    get_settings.cache_clear()


async def _seed() -> None:
    async with get_sessionmaker()() as session:
        session.add(Tenant(id=_TENANT_A, slug="policy-a", name="Policy A"))
        session.add(Tenant(id=_TENANT_B, slug="policy-b", name="Policy B"))
        await session.commit()


async def _column(tenant_id: uuid.UUID, column: str) -> Any:
    async with get_sessionmaker()() as session:
        tenant = await session.get(Tenant, tenant_id)
        assert tenant is not None
        return getattr(tenant, column)


def _send(
    method: str,
    route: str,
    body: Any,
    kind: str | None,
    *,
    role: str = "tenant_admin",
    runner_id: str | None = None,
) -> Any:
    token = mint_token(
        _KEY,
        sub=f"caller-{kind or 'person'}",
        tenant_id=str(_TENANT_A),
        tenant_role=role,
        principal_kind=kind,
        runner_id=runner_id,
    )
    with respx.mock(assert_all_called=False) as router:
        mock_discovery_and_jwks(router, public_jwks(_KEY))
        return TestClient(app).request(
            method, route, json=body, headers={"Authorization": f"Bearer {token}"}
        )


_ROUTES = [route for route, _, _, _ in _CHANGES]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["service", "agent"])
@pytest.mark.parametrize(("route", "body", "column", "changed"), _CHANGES, ids=_ROUTE_IDS)
async def test_a_machine_login_cannot_change_a_policy(
    kind: str, route: str, body: dict[str, Any], column: str, changed: Any
) -> None:
    await _seed()
    before = await _column(_TENANT_A, column)
    assert before != changed
    response = _send("PATCH", route, body, kind)
    assert response.status_code == 403, response.text
    assert response.json()["detail"] == _REFUSED
    assert await _column(_TENANT_A, column) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["service", "agent"])
@pytest.mark.parametrize(
    "body", [{}, ["not", "an", "object"], "text"], ids=["empty", "list", "text"]
)
@pytest.mark.parametrize("route", _ROUTES, ids=_ROUTE_IDS)
async def test_an_empty_or_bad_body_from_a_machine_login_gets_the_person_refusal(
    kind: str, body: Any, route: str
) -> None:
    await _seed()
    response = _send("PATCH", route, body, kind)
    assert response.status_code == 403, response.text
    assert response.json()["detail"] == _REFUSED


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["service", "agent"])
@pytest.mark.parametrize("route", _ROUTES, ids=_ROUTE_IDS)
async def test_a_machine_login_with_a_low_role_gets_the_person_refusal(
    kind: str, route: str
) -> None:
    await _seed()
    response = _send("PATCH", route, {}, kind, role="operator")
    assert response.status_code == 403, response.text
    assert response.json()["detail"] == _REFUSED


@pytest.mark.asyncio
@pytest.mark.parametrize(("route", "body", "column", "changed"), _CHANGES, ids=_ROUTE_IDS)
async def test_a_runner_login_cannot_change_a_policy(
    route: str, body: dict[str, Any], column: str, changed: Any
) -> None:
    await _seed()
    before = await _column(_TENANT_A, column)
    response = _send("PATCH", route, body, "runner", runner_id=str(uuid.uuid4()))
    assert response.status_code == 403, response.text
    assert await _column(_TENANT_A, column) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("route", _ROUTES, ids=_ROUTE_IDS)
async def test_a_person_with_a_low_role_still_gets_the_role_refusal(route: str) -> None:
    await _seed()
    response = _send("PATCH", route, {}, None, role="operator")
    assert response.status_code == 403, response.text
    assert response.json()["detail"] == "insufficient_role"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "route", ["/api/v1/tenants/flight-recorder-policy", "/api/v1/tenants/model-prices"]
)
async def test_a_service_login_can_still_read_a_policy(route: str) -> None:
    await _seed()
    response = _send("GET", route, None, "service")
    assert response.status_code == 200, response.text
    assert str(_TENANT_A) in response.text


@pytest.mark.asyncio
@pytest.mark.parametrize(("route", "body", "column", "changed"), _CHANGES, ids=_ROUTE_IDS)
async def test_a_person_changes_the_policy_of_the_own_tenant_only(
    route: str, body: dict[str, Any], column: str, changed: Any
) -> None:
    await _seed()
    other_before = await _column(_TENANT_B, column)
    response = _send("PATCH", route, body, None)
    assert response.status_code == 200, response.text
    assert await _column(_TENANT_A, column) == changed
    assert await _column(_TENANT_B, column) == other_before
