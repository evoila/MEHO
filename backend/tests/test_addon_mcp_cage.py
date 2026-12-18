# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The add-on login cage on ``POST /mcp``.

A paired add-on reaches a short list of REST routes, and ``/mcp`` is not on
it. The MCP sign-in step does not pass through the REST one, so it runs the
same check. Checks, with a signed token for the MCP audience:

* A paired add-on, with or without operations access, gets 403
  ``addon_route_closed``.
* A login with an add-on client id and no pairing gets 403
  ``addon_login_not_paired``; so does the old login of an add-on paired anew.
* A person, and a service login with no pairing, still get an answer.
* The pairing of tenant A does not touch a service login of tenant B, and the
  add-on of tenant A is refused also when its token names tenant B.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient

from meho_backplane.auth.addon_routes import (
    CLOSED_CODE,
    CLOSED_MESSAGE,
    UNPAIRED_CODE,
    UNPAIRED_MESSAGE,
)
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AddonPairing, Tenant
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

_BACKPLANE_URL = "https://meho.test"
_MCP_AUDIENCE = f"{_BACKPLANE_URL}/mcp"
_TENANT_A = uuid.UUID("aaaaaaaa-0d0d-4d0d-8d0d-aaaaaaaaaaaa")
_TENANT_B = uuid.UUID("bbbbbbbb-0d0d-4d0d-8d0d-bbbbbbbbbbbb")
_CLOSED = {"detail": CLOSED_CODE, "message": CLOSED_MESSAGE}
_UNPAIRED = {"detail": UNPAIRED_CODE, "message": UNPAIRED_MESSAGE}
_KEY = make_rsa_keypair("kid-addon-mcp-cage")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", _BACKPLANE_URL)
    monkeypatch.setenv("MCP_RESOURCE_URI", "")
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    clear_jwks_cache()
    get_settings.cache_clear()


async def _seed(*pairings: tuple[uuid.UUID, str, str | None, bool]) -> None:
    """Both tenants, and one pairing per (tenant, name, login id, operations access)."""
    async with get_sessionmaker()() as session:
        session.add(Tenant(id=_TENANT_A, slug="cage-a", name="Cage A"))
        session.add(Tenant(id=_TENANT_B, slug="cage-b", name="Cage B"))
        await session.flush()
        for tenant_id, name, sub, operations in pairings:
            session.add(
                AddonPairing(
                    tenant_id=tenant_id,
                    name=name,
                    keycloak_client_id=f"addon:{name}",
                    keycloak_internal_id=f"kc-{name}",
                    service_account_sub=sub,
                    owner_sub="person-admin",
                    contract_version=1,
                    addon_contract_version=1,
                    addon_min_backplane_version=1,
                    created_by_sub="person-admin",
                    operations_access=operations,
                )
            )
        await session.commit()


def _ping(
    sub: str,
    *,
    kind: str | None = "service",
    client_id: str | None = None,
    tenant: uuid.UUID = _TENANT_A,
) -> tuple[int, Any]:
    token = mint_token(
        _KEY,
        sub=sub,
        tenant_id=str(tenant),
        tenant_role="operator",
        audience=_MCP_AUDIENCE,
        principal_kind=kind,
        extra_claims={"client_id": client_id} if client_id is not None else None,
    )
    with respx.mock(assert_all_called=False) as router:
        mock_discovery_and_jwks(router, public_jwks(_KEY))
        response = TestClient(app).post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={"Authorization": f"Bearer {token}"},
        )
    return response.status_code, response.json()


@pytest.mark.asyncio
@pytest.mark.parametrize("operations", [False, True])
async def test_a_paired_addon_is_refused_on_mcp(operations: bool) -> None:
    await _seed((_TENANT_A, "auto", "sa-auto", operations))
    assert _ping("sa-auto", client_id="addon:auto") == (403, _CLOSED)


@pytest.mark.asyncio
async def test_a_paired_addon_is_refused_without_its_client_id_claim() -> None:
    """MEHO finds the pairing by the login id, so a token with no client id is refused too."""
    await _seed((_TENANT_A, "auto", "sa-auto", True))
    assert _ping("sa-auto") == (403, _CLOSED)
    assert _ping("sa-auto", client_id="") == (403, _CLOSED)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["service", "agent", None])
async def test_an_addon_login_with_no_pairing_is_refused_on_mcp(kind: str | None) -> None:
    await _seed()
    assert _ping("sa-ghost", kind=kind, client_id="addon:ghost") == (403, _UNPAIRED)


@pytest.mark.asyncio
async def test_the_old_login_of_an_addon_paired_anew_is_refused() -> None:
    await _seed((_TENANT_A, "auto", "sa-auto-new", True))
    assert _ping("sa-auto-old", client_id="addon:auto") == (403, _UNPAIRED)


@pytest.mark.asyncio
async def test_a_person_and_a_plain_service_login_still_reach_mcp() -> None:
    await _seed((_TENANT_A, "auto", "sa-auto", True))
    status, body = _ping("person-1", kind=None)
    assert status == 200, body
    assert body["result"] == {}
    status, body = _ping("svc-plain", client_id="svc:plain")
    assert status == 200, body
    assert body["result"] == {}


@pytest.mark.asyncio
async def test_the_pairing_of_one_tenant_and_a_service_login_of_another() -> None:
    await _seed((_TENANT_A, "auto", "sa-auto", True))
    status, body = _ping("svc-of-b", client_id="svc:b", tenant=_TENANT_B)
    assert status == 200, body
    assert _ping("sa-auto", client_id="addon:auto", tenant=_TENANT_B) == (403, _CLOSED)
