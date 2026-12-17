# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Pair and unpair an add-on are for a person only.

Pairing makes a lasting Keycloak login with its own secret, and unpairing
removes one. A service or agent login that holds ``tenant_admin`` must get
403 ``human_principal_required`` on both (a runner login gets 403
``runner_scope_violation``), before Keycloak or the database is touched,
the same as runner and agent registration. A person with ``tenant_admin``
still pairs and unpairs, and the paired add-on's own
machine calls (heartbeat, capability list) keep working.

Keycloak admin is monkey-patched so tests need no live Keycloak.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AddonPairing, Tenant
from meho_backplane.main import app
from meho_backplane.operations.addon_pairing_contract import BACKPLANE_CONTRACT_VERSION
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks
from ._vault_fakes import install_fake_vault

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_PATCH_TARGET = "meho_backplane.operations.addon_pairing.KeycloakAdminClient.from_settings"
_MACHINE_KINDS = ("service", "agent", "runner")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("KEYCLOAK_ADMIN_URL", "https://keycloak.test/admin/realms/meho")
    monkeypatch.setenv("KEYCLOAK_ADMIN_CLIENT_ID", "meho-admin")
    monkeypatch.setenv("KEYCLOAK_ADMIN_CLIENT_SECRET", "s3cr3t")
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    install_fake_vault(monkeypatch)
    yield TestClient(app)


def _person(key: Any, *, tenant_id: uuid.UUID = _TENANT_A) -> dict[str, str]:
    tok = mint_token(
        key,
        sub="person-admin",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(tenant_id),
    )
    return {"Authorization": f"Bearer {tok}"}


def _machine_admin(key: Any, kind: str, *, tenant_id: uuid.UUID = _TENANT_A) -> dict[str, str]:
    """A machine login that holds ``tenant_admin`` — the case under test."""
    extra = {"runner_id": str(uuid.uuid4())} if kind == "runner" else {}
    tok = mint_token(
        key,
        sub=f"machine-{kind}",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(tenant_id),
        principal_kind=kind,
        **extra,
    )
    return {"Authorization": f"Bearer {tok}"}


def _paired_service(key: Any) -> dict[str, str]:
    """The paired add-on's own ``service`` / ``read_only`` login."""
    tok = mint_token(
        key,
        sub="addon-svc",
        tenant_role=TenantRole.READ_ONLY.value,
        tenant_id=str(_TENANT_A),
        principal_kind="service",
    )
    return {"Authorization": f"Bearer {tok}"}


def _mock_kc_ok() -> MagicMock:
    mock_client = AsyncMock()
    mock_client.create_client = AsyncMock(return_value="cc000000-0000-0000-0000-0000000beef0")
    mock_client.get_client_secret = AsyncMock(return_value="made-up-pairing-secret")
    mock_client.get_service_account_user_id = AsyncMock(return_value="addon-svc")
    mock_client.delete_client = AsyncMock(return_value=None)
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)
    return MagicMock(return_value=mock_client)


def _pair_body() -> dict[str, object]:
    return {
        "name": "automation",
        "addon_contract_version": BACKPLANE_CONTRACT_VERSION,
        "addon_min_backplane_version": BACKPLANE_CONTRACT_VERSION,
    }


async def _seed_tenants() -> None:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        for tid, slug in ((_TENANT_A, "tenant-a"), (_TENANT_B, "tenant-b")):
            found = await session.execute(select(Tenant).where(Tenant.id == tid))
            if found.scalar_one_or_none() is None:
                session.add(Tenant(id=tid, slug=slug, name=f"Tenant {slug}"))
        await session.commit()


async def _pairing_names(tenant_id: uuid.UUID) -> list[str]:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        rows = await session.execute(
            select(AddonPairing.name).where(AddonPairing.tenant_id == tenant_id)
        )
    return list(rows.scalars().all())


def _assert_person_only(resp: Any, kind: str = "service") -> None:
    assert resp.status_code == 403, resp.text
    detail = resp.json()["detail"]
    if kind == "runner":
        # A runner login is stopped earlier, by the runner scope check.
        assert "runner_scope_violation" in str(detail), detail
        return
    assert detail.startswith("human_principal_required"), detail
    assert "meho addon pair" in detail


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", _MACHINE_KINDS)
async def test_machine_tenant_admin_cannot_pair(client: TestClient, kind: str) -> None:
    """A machine tenant_admin gets 403; no Keycloak login and no row are made."""
    await _seed_tenants()
    key = make_rsa_keypair(f"kid-pair-{kind}")
    factory = _mock_kc_ok()
    with patch(_PATCH_TARGET, factory), respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/addons/pairings", json=_pair_body(), headers=_machine_admin(key, kind)
        )
    _assert_person_only(resp, kind)
    assert "made-up-pairing-secret" not in resp.text
    factory.return_value.create_client.assert_not_awaited()
    assert await _pairing_names(_TENANT_A) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["service", "agent"])
@pytest.mark.parametrize("body", [{}, {"name": None}, {"name": 7}, "not-an-object"])
async def test_machine_pair_with_bad_body_is_still_403(
    client: TestClient, body: object, kind: str
) -> None:
    """A bad body does not turn the refusal into a 422 that hints at the shape."""
    await _seed_tenants()
    key = make_rsa_keypair(f"kid-pair-badbody-{kind}")
    with patch(_PATCH_TARGET, _mock_kc_ok()), respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post("/api/v1/addons/pairings", json=body, headers=_machine_admin(key, kind))
    _assert_person_only(resp, kind)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", _MACHINE_KINDS)
async def test_machine_tenant_admin_cannot_unpair(client: TestClient, kind: str) -> None:
    """A machine tenant_admin gets 403; the Keycloak login and the row stay."""
    await _seed_tenants()
    key = make_rsa_keypair(f"kid-unpair-{kind}")
    factory = _mock_kc_ok()
    with patch(_PATCH_TARGET, factory), respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        paired = client.post("/api/v1/addons/pairings", json=_pair_body(), headers=_person(key))
        assert paired.status_code == 201, paired.text
        resp = client.delete(
            "/api/v1/addons/pairings/automation", headers=_machine_admin(key, kind)
        )
    _assert_person_only(resp, kind)
    factory.return_value.delete_client.assert_not_awaited()
    assert await _pairing_names(_TENANT_A) == ["automation"]


@pytest.mark.asyncio
async def test_machine_unpair_of_absent_name_is_403_not_404(client: TestClient) -> None:
    """The refusal comes first, so a machine login learns nothing about names."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-unpair-ghost")
    with patch(_PATCH_TARGET, _mock_kc_ok()), respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.delete(
            "/api/v1/addons/pairings/ghost", headers=_machine_admin(key, "service")
        )
    _assert_person_only(resp)


@pytest.mark.asyncio
async def test_person_pairs_and_machine_calls_still_work(client: TestClient) -> None:
    """A person pairs; the paired add-on heartbeats and lists its capabilities; a person unpairs."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-person")
    person = _person(key)
    service = _paired_service(key)
    with patch(_PATCH_TARGET, _mock_kc_ok()), respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        paired = client.post("/api/v1/addons/pairings", json=_pair_body(), headers=person)
        assert paired.status_code == 201, paired.text

        beat = client.post("/api/v1/addons/pairings/automation/heartbeat", headers=service)
        assert beat.status_code == 200, beat.text

        caps = client.put(
            "/api/v1/addons/pairings/automation/capabilities",
            json={"capabilities": [{"kind": "meta_tool_family", "name": "inventory"}]},
            headers=service,
        )
        assert caps.status_code == 200, caps.text

        unpaired = client.delete("/api/v1/addons/pairings/automation", headers=person)
        assert unpaired.status_code == 204, unpaired.text
    assert await _pairing_names(_TENANT_A) == []


@pytest.mark.asyncio
async def test_second_tenant_cannot_touch_first_tenants_pairing(client: TestClient) -> None:
    """Tenant B: a machine admin gets 403, a person admin gets 404; A's pairing stays."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-tenant-b")
    factory = _mock_kc_ok()
    with patch(_PATCH_TARGET, factory), respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        paired = client.post("/api/v1/addons/pairings", json=_pair_body(), headers=_person(key))
        assert paired.status_code == 201, paired.text

        machine_b = client.delete(
            "/api/v1/addons/pairings/automation",
            headers=_machine_admin(key, "agent", tenant_id=_TENANT_B),
        )
        _assert_person_only(machine_b)

        person_b = client.delete(
            "/api/v1/addons/pairings/automation", headers=_person(key, tenant_id=_TENANT_B)
        )
        assert person_b.status_code == 404, person_b.text
    factory.return_value.delete_client.assert_not_awaited()
    assert await _pairing_names(_TENANT_A) == ["automation"]
    assert await _pairing_names(_TENANT_B) == []
