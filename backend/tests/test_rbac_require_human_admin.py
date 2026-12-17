# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``require_human_admin``: an admin change is made by a person with ``tenant_admin``.

The check runs on a small app with one ``POST`` route, called with real
signed tokens:

* a service, agent or runner login with ``tenant_admin`` gets 403 and the
  route does not run: ``human_principal_required`` (a runner token is
  refused one step earlier, ``runner_scope_violation``, so a direct call
  checks the runner too);
* a person with ``operator`` or ``read_only`` gets 403 ``insufficient_role``;
* no token gets 401;
* a person with ``tenant_admin`` passes, in their own tenant: a second
  tenant's admin gets their own tenant back, never the first one.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from uuid import UUID

import pytest
import respx
from fastapi import Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.rbac import HUMAN_ADMIN_REMEDIATION, require_human_admin
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.settings import get_settings
from tests._oidc_jwt_helpers import (
    AUDIENCE,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)

_TENANT_A = "aaaaaaaa-0000-0000-0000-000000000001"
_TENANT_B = "bbbbbbbb-0000-0000-0000-000000000002"

_KEY = make_rsa_keypair("kid-human-admin")
_ran: list[str] = []


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    get_settings.cache_clear()
    clear_jwks_cache()
    _ran.clear()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


def _client() -> TestClient:
    app = FastAPI()
    app.add_middleware(RequestContextMiddleware)

    @app.post("/admin-change")
    def _change(operator: Operator = Depends(require_human_admin)) -> dict[str, str]:
        _ran.append(operator.sub)
        return {"sub": operator.sub, "tenant_id": str(operator.tenant_id)}

    return TestClient(app)


def _post(**claims: Any) -> Any:
    headers = {}
    if claims:
        headers["Authorization"] = f"Bearer {mint_token(_KEY, **claims)}"
    with respx.mock(assert_all_called=False) as router:
        mock_discovery_and_jwks(router, public_jwks(_KEY))
        return _client().post("/admin-change", headers=headers)


_PERSON_ONLY = f"human_principal_required: {HUMAN_ADMIN_REMEDIATION}"
_RUNNER_ID = "cccccccc-0000-0000-0000-000000000003"


@pytest.mark.parametrize(
    ("kind", "extra", "detail"),
    [
        ("service", {}, _PERSON_ONLY),
        ("agent", {}, _PERSON_ONLY),
        ("runner", {"runner_id": _RUNNER_ID}, "runner_scope_violation"),
    ],
)
def test_a_machine_login_with_tenant_admin_is_refused(
    kind: str, extra: dict[str, Any], detail: str
) -> None:
    response = _post(
        sub=f"{kind}-login",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.TENANT_ADMIN.value,
        principal_kind=kind,
        **extra,
    )

    assert response.status_code == 403, response.text
    assert response.json()["detail"] == detail
    assert _ran == []


@pytest.mark.parametrize("kind", [PrincipalKind.SERVICE, PrincipalKind.AGENT, PrincipalKind.RUNNER])
def test_the_check_refuses_every_machine_kind_with_tenant_admin(kind: PrincipalKind) -> None:
    operator = Operator(
        sub=f"{kind.value}-login",
        name=None,
        email=None,
        raw_jwt="unit-fake-jwt",
        tenant_id=UUID(_TENANT_A),
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=kind,
        runner_id=UUID(_RUNNER_ID) if kind is PrincipalKind.RUNNER else None,
    )

    with pytest.raises(HTTPException) as refused:
        require_human_admin(operator)

    assert refused.value.status_code == 403
    assert refused.value.detail == _PERSON_ONLY


def test_a_machine_login_is_refused_also_as_platform_admin() -> None:
    response = _post(
        sub="service-login",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        principal_kind="service",
        platform_admin=True,
    )

    assert response.status_code == 403, response.text
    assert response.json()["detail"].startswith("human_principal_required:")
    assert _ran == []


@pytest.mark.parametrize("role", [TenantRole.OPERATOR, TenantRole.READ_ONLY])
def test_a_person_below_tenant_admin_is_refused(role: TenantRole) -> None:
    response = _post(sub="person-low", tenant_role=role.value)

    assert response.status_code == 403, response.text
    assert response.json()["detail"] == "insufficient_role"
    assert _ran == []


def test_no_token_is_refused() -> None:
    response = _post()

    assert response.status_code == 401, response.text
    assert _ran == []


def test_a_wrong_type_role_claim_is_refused() -> None:
    response = _post(sub="person-odd", tenant_role="root")

    assert response.status_code == 401, response.text
    assert _ran == []


@pytest.mark.parametrize("tenant_id", [_TENANT_A, _TENANT_B])
def test_a_person_with_tenant_admin_passes_in_their_own_tenant(tenant_id: str) -> None:
    response = _post(
        sub="person-admin", tenant_id=tenant_id, tenant_role=TenantRole.TENANT_ADMIN.value
    )

    assert response.status_code == 200, response.text
    assert response.json() == {"sub": "person-admin", "tenant_id": tenant_id}
    assert _ran == ["person-admin"]
