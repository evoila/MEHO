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
* A person-kind token whose ``azp`` is an add-on client id (its client id is
  empty) gets the same answers, also with an interactive ``sid``.
* A session with no tenant chosen is refused the same way, and a failed
  pairing lookup refuses the call instead of letting it through.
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

from meho_backplane.auth import addon_routes
from meho_backplane.auth.addon_routes import (
    CLOSED_CODE,
    CLOSED_MESSAGE,
    UNPAIRED_CODE,
    UNPAIRED_MESSAGE,
)
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.role_refusal import RoleRefusedError
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AddonPairing, Tenant
from meho_backplane.main import app
from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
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
    claims: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    extra = dict(claims or {})
    if client_id is not None:
        extra["client_id"] = client_id
    token = mint_token(
        _KEY,
        sub=sub,
        tenant_id=str(tenant),
        tenant_role="operator",
        audience=_MCP_AUDIENCE,
        principal_kind=kind,
        extra_claims=extra or None,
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


@pytest.mark.asyncio
async def test_a_person_kind_token_with_an_addon_azp_and_no_pairing_is_refused() -> None:
    """A person-kind token has no client id, so the ``azp`` claim is checked too."""
    await _seed((_TENANT_A, "auto", "sa-auto", True))
    assert _ping("person-x", kind="user", claims={"azp": "addon:ghost"}) == (403, _UNPAIRED)
    # An interactive session (``sid``) is a person-kind token as well. The
    # pairing of "auto" belongs to another login, so this token has none.
    interactive = {"azp": "addon:auto", "sid": str(uuid.uuid4())}
    assert _ping("person-y", kind=None, claims=interactive) == (403, _UNPAIRED)


@pytest.mark.asyncio
async def test_a_person_kind_token_of_a_pairing_with_no_login_id_is_refused() -> None:
    """A pairing with no recorded login id is found by the add-on client id."""
    await _seed((_TENANT_A, "legacy", None, True))
    assert _ping("person-z", kind="user", claims={"azp": "addon:legacy"}) == (403, _CLOSED)


@pytest.mark.asyncio
async def test_a_person_with_a_plain_azp_still_reaches_mcp() -> None:
    await _seed((_TENANT_A, "auto", "sa-auto", True))
    status, body = _ping("person-1", kind="user", claims={"azp": "meho-cli"})
    assert status == 200, body
    assert body["result"] == {}


def _operator(sub: str, *, kind: PrincipalKind, azp: str | None, client_id: str | None) -> Operator:
    return Operator(
        sub=sub,
        raw_jwt="not-a-real-token",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=kind,
        client_id=client_id,
        azp=azp,
        tenant_chosen=False,
    )


@pytest.mark.asyncio
async def test_an_addon_with_no_tenant_chosen_is_refused() -> None:
    """The add-on check runs before the no-tenant path lets a session through."""
    await _seed((_TENANT_A, "auto", "sa-auto", True))
    paired = _operator("sa-auto", kind=PrincipalKind.SERVICE, azp=None, client_id="addon:auto")
    with pytest.raises(RoleRefusedError) as refused:
        await verify_mcp_jwt_and_bind(paired)
    assert refused.value.detail == CLOSED_CODE
    ghost = _operator("person-x", kind=PrincipalKind.USER, azp="addon:ghost", client_id=None)
    with pytest.raises(RoleRefusedError) as refused:
        await verify_mcp_jwt_and_bind(ghost)
    assert refused.value.detail == UNPAIRED_CODE


@pytest.mark.asyncio
async def test_a_failed_pairing_lookup_refuses_the_call(monkeypatch: pytest.MonkeyPatch) -> None:
    """When MEHO cannot read the pairings, an add-on login does not get through."""

    def _broken() -> Any:
        raise RuntimeError("database is down")

    monkeypatch.setattr(addon_routes, "get_sessionmaker", _broken)
    for operator in (
        _operator("sa-auto", kind=PrincipalKind.SERVICE, azp=None, client_id="addon:auto"),
        _operator("person-x", kind=PrincipalKind.USER, azp="addon:auto", client_id=None),
    ):
        with pytest.raises(RuntimeError, match="database is down"):
            await verify_mcp_jwt_and_bind(operator)
