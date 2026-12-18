# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for :mod:`meho_backplane.api.v1.runner_principals`.

Coverage matrix (Initiative #2415, #2502 acceptance criteria):

* Round-trip: POST register (201) -> GET list -> GET show -> DELETE revoke.
* register stamps the runner mapper set on the Keycloak client
  (``tenant_role=read_only``, ``principal_kind=runner``,
  ``runner_id=<row uuid>``, clientId ``runner:<name>``) — asserted against
  the recorded Keycloak admin transport.
* RBAC: ``operator`` may list/show but not register/revoke (403);
  ``read_only`` is rejected on every verb; ``tenant_admin`` passes.
* Duplicate register -> 409; show/revoke of missing name -> 404.
* ``include_revoked=true`` includes revoked principals.
* Cross-tenant isolation: tenant B's principal is invisible to tenant A.
* Keycloak admin not configured -> 503; other admin error -> 502.
* Revoke ordering: Keycloak ``disable_client`` fires before the row flips;
  a non-404 disable failure aborts revoke (502) with ``revoked=false``.
* Negative cage: a ``principal_kind=runner`` token is 403'd on a
  representative non-gateway route (``GET /api/v1/agent-principals``).

The Keycloak admin client is monkey-patched so tests need no live Keycloak.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, MagicMock, call, patch

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.keycloak_admin import (
    KEYCLOAK_ADMIN_NOT_CONFIGURED_DETAIL,
    KeycloakAdminError,
    KeycloakAdminNotConfiguredError,
)
from meho_backplane.auth.operator import TenantRole
from meho_backplane.auth.runner_principals import NAME_MAX_LENGTH
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, RunnerPrincipal, RunnerWriteAllowlistEntry, Tenant
from meho_backplane.main import app
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks
from ._vault_fakes import install_fake_vault

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")

# A fake Keycloak internal UUID returned by our mock create_client.
_KC_INTERNAL_ID = "cc000000-0000-0000-0000-000000000009"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` requires for this module."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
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


@pytest.fixture(autouse=True)
def _stub_vault_write(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stub the scheduler Vault write the register path performs (no live Vault)."""

    async def _noop_write(identity_ref: str, client_secret: str, *, tenant_id: uuid.UUID) -> str:
        return f"secret/data/runners/{identity_ref}/credentials"

    monkeypatch.setattr("meho_backplane.auth.runner_principals.write_agent_secret", _noop_write)


def _token(
    key: Any,
    *,
    sub: str = "op-admin",
    role: TenantRole = TenantRole.TENANT_ADMIN,
    tenant_id: uuid.UUID = _TENANT_A,
) -> str:
    return mint_token(key, sub=sub, tenant_role=role.value, tenant_id=str(tenant_id))


def _runner_token(
    key: Any,
    *,
    runner_id: uuid.UUID | None = None,
    tenant_id: uuid.UUID = _TENANT_A,
) -> str:
    return mint_token(
        key,
        sub="runner-sub",
        tenant_role=TenantRole.READ_ONLY.value,
        tenant_id=str(tenant_id),
        principal_kind="runner",
        runner_id=str(runner_id or uuid.uuid4()),
    )


async def _seed_tenants() -> None:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        for tid, slug in ((_TENANT_A, "tenant-a"), (_TENANT_B, "tenant-b")):
            existing = await session.execute(select(Tenant).where(Tenant.id == tid))
            if existing.scalar_one_or_none() is None:
                session.add(Tenant(id=tid, slug=slug, name=f"Tenant {slug}"))
        await session.commit()


async def _seed_runner_row(name: str, *, tenant_id: uuid.UUID = _TENANT_A) -> uuid.UUID:
    """Insert a runner principal row directly (no Keycloak) for allowlist tests."""
    runner_id = uuid.uuid4()
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        session.add(
            RunnerPrincipal(
                id=runner_id,
                tenant_id=tenant_id,
                name=name,
                keycloak_client_id=f"runner:{name}",
                keycloak_internal_id=f"kc-{name}",
                owner_sub="owner-sub",
                created_by_sub="creator-sub",
                revoked=False,
            )
        )
        await session.commit()
    return runner_id


async def _fetch_principals(tenant_id: uuid.UUID) -> list[RunnerPrincipal]:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(
            select(RunnerPrincipal)
            .where(RunnerPrincipal.tenant_id == tenant_id)
            .order_by(RunnerPrincipal.name)
        )
        return list(result.scalars().all())


def _mock_kc_ok(internal_id: str = _KC_INTERNAL_ID) -> MagicMock:
    """A mock KeycloakAdminClient that succeeds on create/secret/disable."""
    mock_client = AsyncMock()
    mock_client.create_client = AsyncMock(return_value=internal_id)
    mock_client.get_service_account_user_id = AsyncMock(return_value="svc-account-uuid")
    mock_client.get_client_secret = AsyncMock(return_value="generated-secret")
    mock_client.disable_client = AsyncMock(return_value=None)
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)
    return MagicMock(return_value=mock_client)


# ---------------------------------------------------------------------------
# Round-trip + runner mapper stamping
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_full_lifecycle_round_trip(client: TestClient) -> None:
    """POST register -> GET list -> GET show -> DELETE revoke."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-rt")
    tok = _token(key)
    factory = _mock_kc_ok()

    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            factory,
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {tok}"}

        created = client.post(
            "/api/v1/runner-principals",
            json={"name": "edge-runner"},
            headers=headers,
        )
        assert created.status_code == 201, created.text
        body = created.json()
        assert body["name"] == "edge-runner"
        assert body["keycloak_client_id"] == "runner:edge-runner"
        assert body["keycloak_internal_id"] == _KC_INTERNAL_ID
        assert body["revoked"] is False
        assert body["created_by_sub"] == "op-admin"
        # last_seen_at is additive (#2589): the central-clock liveness marker
        # rides every accessor response, populated by the ORM server-default.
        assert body["last_seen_at"] is not None

        listed = client.get("/api/v1/runner-principals", headers=headers)
        assert listed.status_code == 200
        principals = listed.json()["principals"]
        assert len(principals) == 1
        assert principals[0]["name"] == "edge-runner"
        assert principals[0]["last_seen_at"] is not None

        shown = client.get("/api/v1/runner-principals/edge-runner", headers=headers)
        assert shown.status_code == 200
        assert shown.json()["keycloak_client_id"] == "runner:edge-runner"

        revoked = client.delete("/api/v1/runner-principals/edge-runner/revoke", headers=headers)
        assert revoked.status_code == 200, revoked.text
        assert revoked.json()["revoked"] is True

    rows = await _fetch_principals(_TENANT_A)
    assert len(rows) == 1
    assert rows[0].revoked is True


@pytest.mark.asyncio
async def test_revoke_writes_audit_trail(client: TestClient) -> None:
    """Revoking a runner leaves a tamper-evident audit row (#3192, mechanism 4).

    Revocation is the write-path kill switch; the audit row proving a runner's
    write capability was withdrawn is distinct from the liveness dead-man flip.
    """
    await _seed_tenants()
    key = make_rsa_keypair("kid-rev-audit")
    tok = _token(key)
    factory = _mock_kc_ok()

    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            factory,
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {tok}"}

        created = client.post(
            "/api/v1/runner-principals",
            json={"name": "edge-runner"},
            headers=headers,
        )
        assert created.status_code == 201, created.text

        revoked = client.delete("/api/v1/runner-principals/edge-runner/revoke", headers=headers)
        assert revoked.status_code == 200, revoked.text

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        audit_rows = (
            (
                await session.execute(
                    select(AuditLog).where(AuditLog.path == "runner.principal.revoked")
                )
            )
            .scalars()
            .all()
        )

    assert len(audit_rows) == 1
    row = audit_rows[0]
    assert row.method == "INTERNAL"
    assert row.tenant_id == _TENANT_A
    assert row.payload["runner"] == "edge-runner"
    # #3757: the row names the operator who revoked and the request.
    assert row.operator_sub == "op-admin"
    assert row.actor_sub is None
    assert row.request_id is not None


@pytest.mark.asyncio
async def test_register_stamps_runner_mappers_on_keycloak_client(client: TestClient) -> None:
    """register mints a ``runner:<name>`` client with the read-only runner mapper set.

    The token's ``runner_id`` claim (hardcoded on the Keycloak client) must
    equal the DB row's id — the invariant the gateway guard binds on.
    """
    await _seed_tenants()
    key = make_rsa_keypair("kid-map")
    factory = _mock_kc_ok()
    mock_client = factory.return_value

    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            factory,
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        created = client.post(
            "/api/v1/runner-principals",
            json={"name": "map-runner"},
            headers={"Authorization": f"Bearer {_token(key)}"},
        )

    assert created.status_code == 201, created.text
    row_id = created.json()["id"]

    mock_client.create_client.assert_awaited_once()
    kwargs = mock_client.create_client.await_args.kwargs
    assert kwargs["client_id"] == "runner:map-runner"
    assert kwargs["tenant_role"] == "read_only"
    assert kwargs["principal_kind"] == "runner"
    assert kwargs["kind_attribute"] == "runner"
    # The hardcoded runner_id claim == the DB row id (guard binding invariant).
    assert kwargs["extra_hardcoded_claims"] == {"runner_id": row_id}


# ---------------------------------------------------------------------------
# RBAC
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_operator_can_read_but_not_write(client: TestClient) -> None:
    """``operator`` lists/shows but is 403 on register/revoke."""
    await _seed_tenants()
    admin_key = make_rsa_keypair("kid-adm")
    op_key = make_rsa_keypair("kid-op")
    factory = _mock_kc_ok()

    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            factory,
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(admin_key))
        client.post(
            "/api/v1/runner-principals",
            json={"name": "read-test-runner"},
            headers={"Authorization": f"Bearer {_token(admin_key)}"},
        )

    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(op_key))
        op_headers = {"Authorization": f"Bearer {_token(op_key, role=TenantRole.OPERATOR)}"}
        assert client.get("/api/v1/runner-principals", headers=op_headers).status_code == 200
        assert (
            client.get("/api/v1/runner-principals/read-test-runner", headers=op_headers).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/runner-principals",
                json={"name": "other-runner"},
                headers=op_headers,
            ).status_code
            == 403
        )
        assert (
            client.delete(
                "/api/v1/runner-principals/read-test-runner/revoke", headers=op_headers
            ).status_code
            == 403
        )


@pytest.mark.asyncio
async def test_read_only_rejected_everywhere(client: TestClient) -> None:
    """``read_only`` token is 403 on list and register alike."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-ro")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.READ_ONLY)}"}
        assert client.get("/api/v1/runner-principals", headers=headers).status_code == 403
        assert (
            client.post(
                "/api/v1/runner-principals",
                json={"name": "x"},
                headers=headers,
            ).status_code
            == 403
        )


# ---------------------------------------------------------------------------
# Conflict, not-found
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_duplicate_register_returns_409(client: TestClient) -> None:
    """Registering the same name twice returns 409."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-409")
    factory = _mock_kc_ok()
    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            factory,
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key)}"}
        first = client.post(
            "/api/v1/runner-principals", json={"name": "dup-runner"}, headers=headers
        )
        assert first.status_code == 201
        second = client.post(
            "/api/v1/runner-principals", json={"name": "dup-runner"}, headers=headers
        )
    assert second.status_code == 409, second.text
    assert second.json()["detail"] == "runner_principal_already_exists"


@pytest.mark.asyncio
async def test_register_rejects_overlong_name_422(client: TestClient) -> None:
    """A name past the 128-char bound is rejected at the schema boundary (422).

    show / revoke bound the by-name lookup at ``NAME_MAX_LENGTH``
    (``Path(max_length=...)`` -> 422), so a longer name that registered would
    be un-showable and un-revocable by name — the #2501 kill switch would be
    unreachable. The intake schema must reject it symmetrically, before any
    Keycloak call, so intake and lookup limits cannot drift apart.
    """
    await _seed_tenants()
    key = make_rsa_keypair("kid-toolong")
    overlong = "r" * (NAME_MAX_LENGTH + 1)
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals",
            json={"name": overlong},
            headers={"Authorization": f"Bearer {_token(key)}"},
        )
    assert resp.status_code == 422, resp.text
    # The rejection is at the request boundary — no row is written.
    assert await _fetch_principals(_TENANT_A) == []


@pytest.mark.asyncio
async def test_show_missing_returns_404(client: TestClient) -> None:
    """GET on an unknown name returns 404."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-404")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.get(
            "/api/v1/runner-principals/ghost",
            headers={"Authorization": f"Bearer {_token(key)}"},
        )
    assert resp.status_code == 404
    assert resp.json()["detail"] == "runner_principal_not_found"


@pytest.mark.asyncio
async def test_revoke_missing_returns_404(client: TestClient) -> None:
    """DELETE /revoke on an unknown name returns 404."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-rev404")
    factory = _mock_kc_ok()
    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            factory,
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.delete(
            "/api/v1/runner-principals/ghost/revoke",
            headers={"Authorization": f"Bearer {_token(key)}"},
        )
    assert resp.status_code == 404
    assert resp.json()["detail"] == "runner_principal_not_found"


# ---------------------------------------------------------------------------
# include_revoked + cross-tenant
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_include_revoked_param(client: TestClient) -> None:
    """Revoked principals are hidden by default, visible with include_revoked=true."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-increv")
    factory = _mock_kc_ok()
    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            factory,
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key)}"}
        client.post("/api/v1/runner-principals", json={"name": "to-revoke"}, headers=headers)
        client.delete("/api/v1/runner-principals/to-revoke/revoke", headers=headers)

        listed_default = client.get("/api/v1/runner-principals", headers=headers)
        assert listed_default.status_code == 200
        assert listed_default.json()["principals"] == []

        listed_with = client.get("/api/v1/runner-principals?include_revoked=true", headers=headers)
        assert listed_with.status_code == 200
        items = listed_with.json()["principals"]
        assert len(items) == 1
        assert items[0]["revoked"] is True


@pytest.mark.asyncio
async def test_cross_tenant_isolation(client: TestClient) -> None:
    """Tenant B's principal is invisible to tenant A; cross-tenant probe → 404."""
    await _seed_tenants()
    key_a = make_rsa_keypair("kid-a")
    key_b = make_rsa_keypair("kid-b")
    factory = _mock_kc_ok()

    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            factory,
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key_b))
        client.post(
            "/api/v1/runner-principals",
            json={"name": "tenant-b-runner"},
            headers={"Authorization": f"Bearer {_token(key_b, tenant_id=_TENANT_B)}"},
        )

    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key_a))
        headers_a = {"Authorization": f"Bearer {_token(key_a)}"}
        listed = client.get("/api/v1/runner-principals", headers=headers_a)
        assert listed.status_code == 200
        assert listed.json()["principals"] == []
        shown = client.get("/api/v1/runner-principals/tenant-b-runner", headers=headers_a)
        assert shown.status_code == 404


# ---------------------------------------------------------------------------
# Keycloak admin error paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_keycloak_not_configured_returns_503(client: TestClient) -> None:
    """``KeycloakAdminNotConfiguredError`` on register → 503 with the gold-standard detail."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-503")

    def _raise_not_configured() -> None:
        raise KeycloakAdminNotConfiguredError("not configured")

    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            side_effect=_raise_not_configured,
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals",
            json={"name": "runner-503"},
            headers={"Authorization": f"Bearer {_token(key)}"},
        )
    assert resp.status_code == 503, resp.text
    assert resp.json()["detail"] == KEYCLOAK_ADMIN_NOT_CONFIGURED_DETAIL


@pytest.mark.asyncio
async def test_keycloak_admin_error_returns_502(client: TestClient) -> None:
    """A generic ``KeycloakAdminError`` on register → 502."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-502")

    mock_client = AsyncMock()
    mock_client.create_client = AsyncMock(side_effect=KeycloakAdminError("internal keycloak error"))
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)
    factory = MagicMock(return_value=mock_client)

    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            factory,
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals",
            json={"name": "runner-502"},
            headers={"Authorization": f"Bearer {_token(key)}"},
        )
    assert resp.status_code == 502, resp.text
    assert resp.json()["detail"] == "keycloak_admin_error"


@pytest.mark.asyncio
async def test_register_rolls_back_keycloak_client_when_secret_fetch_fails(
    client: TestClient,
) -> None:
    """A failure after ``create_client`` rolls the just-created client back.

    Regression for the orphan gap: ``create_client`` succeeds, then the
    immediately following ``get_client_secret`` raises. The live, enabled
    Keycloak client must be deleted before the error propagates (the module's
    "Keycloak failure -> no row" contract) and no DB row may be written.
    Without the rollback the runner would be an orphan — token-issuing yet
    un-listable and un-revocable through MEHO — which is exactly the
    unreachable-kill-switch failure this lifecycle exists to prevent.
    """
    await _seed_tenants()
    key = make_rsa_keypair("kid-orphan")

    mock_client = AsyncMock()
    mock_client.create_client = AsyncMock(return_value=_KC_INTERNAL_ID)
    mock_client.get_client_secret = AsyncMock(side_effect=KeycloakAdminError("secret fetch failed"))
    mock_client.delete_client = AsyncMock(return_value=None)
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)
    factory = MagicMock(return_value=mock_client)

    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            factory,
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals",
            json={"name": "orphan-runner"},
            headers={"Authorization": f"Bearer {_token(key)}"},
        )

    # The post-create failure surfaces as 502 (generic KeycloakAdminError) ...
    assert resp.status_code == 502, resp.text
    # ... the orphaned client is deleted (rolled back) — not merely disabled ...
    mock_client.delete_client.assert_awaited_once_with(_KC_INTERNAL_ID)
    mock_client.disable_client.assert_not_awaited()
    # ... and no DB row was written.
    assert await _fetch_principals(_TENANT_A) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("token_invalid", [False, True])
async def test_register_vault_write_failure_detail_splits_on_token_validity(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, token_invalid: bool
) -> None:
    """The 502 detail names the remediation the broker actually diagnosed (#2652).

    Same contract as the agent-principal register route: the broker runs
    ``lookup-self`` on the write-failure path and stamps the disposition
    on the exception; a dead token gets the three-clause re-mint detail,
    a live token denied by policy keeps the bare code verbatim.
    """
    await _seed_tenants()
    key = make_rsa_keypair("kid-vault-disposition")
    factory = _mock_kc_ok()
    mock_client = factory.return_value

    from meho_backplane.scheduler.vault_credentials import (
        SCHEDULER_VAULT_TOKEN_INVALID_DETAIL,
        SchedulerVaultBrokerError,
    )

    async def _failing_write(identity_ref: str, client_secret: str, *, tenant_id: uuid.UUID) -> str:
        raise SchedulerVaultBrokerError("vault denied", token_invalid=token_invalid)

    monkeypatch.setattr("meho_backplane.auth.runner_principals.write_agent_secret", _failing_write)

    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            factory,
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals",
            json={"name": "vault-disposition-runner"},
            headers={"Authorization": f"Bearer {_token(key)}"},
        )

    assert resp.status_code == 502, resp.text
    detail = resp.json()["detail"]
    if token_invalid:
        assert detail == SCHEDULER_VAULT_TOKEN_INVALID_DETAIL, detail
        assert "policy must grant" not in detail, detail
    else:
        assert detail == "scheduler_vault_write_error", detail
    # The failed credential write still rolls the Keycloak client back.
    mock_client.delete_client.assert_awaited_once_with(_KC_INTERNAL_ID)
    assert await _fetch_principals(_TENANT_A) == []


# ---------------------------------------------------------------------------
# Revoke ordering (kill switch fires before the row flips)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_revoke_disables_then_deletes_keycloak_client(client: TestClient) -> None:
    """Revoke disables the backing Keycloak client, then deletes it."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-kill")
    factory = _mock_kc_ok()
    mock_client = factory.return_value

    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            factory,
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key)}"}
        client.post("/api/v1/runner-principals", json={"name": "kill-runner"}, headers=headers)
        resp = client.delete("/api/v1/runner-principals/kill-runner/revoke", headers=headers)
        assert resp.status_code == 200, resp.text

    mock_client.disable_client.assert_awaited_once_with(_KC_INTERNAL_ID)
    mock_client.delete_client.assert_awaited_once_with(_KC_INTERNAL_ID)
    assert mock_client.mock_calls.index(
        call.disable_client(_KC_INTERNAL_ID)
    ) < mock_client.mock_calls.index(call.delete_client(_KC_INTERNAL_ID))


@pytest.mark.asyncio
async def test_revoke_aborts_without_marking_revoked_when_disable_fails(client: TestClient) -> None:
    """A non-404 Keycloak disable failure aborts revoke (502) and leaves the row active.

    Pins the ordering contract: Keycloak ``enabled=false`` is committed
    *before* the row's ``revoked=true``, so a disable failure means the row
    stays ``revoked=false`` — MEHO never reports a still-live, token-issuing
    runner as revoked.
    """
    await _seed_tenants()
    key = make_rsa_keypair("kid-rev-fail")
    mock_client = AsyncMock()
    mock_client.create_client = AsyncMock(return_value=_KC_INTERNAL_ID)
    mock_client.get_client_secret = AsyncMock(return_value="generated-secret")
    mock_client.disable_client = AsyncMock(
        side_effect=KeycloakAdminError("keycloak disable failed")
    )
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)
    factory = MagicMock(return_value=mock_client)

    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            factory,
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key)}"}
        client.post("/api/v1/runner-principals", json={"name": "stuck-runner"}, headers=headers)
        resp = client.delete("/api/v1/runner-principals/stuck-runner/revoke", headers=headers)
        assert resp.status_code == 502, resp.text

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(
            select(RunnerPrincipal).where(RunnerPrincipal.name == "stuck-runner")
        )
        row = result.scalar_one()
    assert row.revoked is False


# ---------------------------------------------------------------------------
# Negative cage on a representative non-gateway route
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_runner_kind_token_caged_from_non_gateway_route(client: TestClient) -> None:
    """A ``principal_kind=runner`` token is 403'd on ``GET /api/v1/agent-principals``.

    The route is outside :data:`~meho_backplane.middleware.RUNNER_ALLOWED_PATH_PREFIXES`,
    so the negative cage in ``verify_jwt_and_bind`` fail-closed 403s the
    runner token before the route's RBAC even runs.
    """
    await _seed_tenants()
    key = make_rsa_keypair("kid-caged")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.get(
            "/api/v1/agent-principals",
            headers={"Authorization": f"Bearer {_runner_token(key)}"},
        )
    assert resp.status_code == 403
    assert resp.json()["detail"] == "runner_scope_violation"


# ---------------------------------------------------------------------------
# Write-allowlist provisioning (#3190, mechanism 2) — grant + list + cage
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_write_allowlist_grant_and_list_round_trip(client: TestClient) -> None:
    """POST grant (201) → GET list returns the granted capability.

    The separate human step a write capability requires after enrollment: the
    runner row exists (enrollment) but carries no capability until a
    ``tenant_admin`` grants one here.
    """
    await _seed_tenants()
    runner_id = await _seed_runner_row("edge-runner")
    key = make_rsa_keypair("kid-wa-rt")

    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        admin_headers = {"Authorization": f"Bearer {_token(key)}"}

        # Enrollment granted nothing: the allowlist starts empty.
        empty = client.get(
            "/api/v1/runner-principals/edge-runner/write-allowlist", headers=admin_headers
        )
        assert empty.status_code == 200, empty.text
        assert empty.json()["entries"] == []

        granted = client.post(
            "/api/v1/runner-principals/edge-runner/write-allowlist",
            json={"op_pattern": "vmware.vm.tag_set", "target_scope": "*"},
            headers=admin_headers,
        )
        assert granted.status_code == 201, granted.text
        body = granted.json()
        assert body["op_pattern"] == "vmware.vm.tag_set"
        assert body["target_scope"] == "*"
        assert body["runner_principal_id"] == str(runner_id)
        assert body["created_by_sub"] == "op-admin"

        listed = client.get(
            "/api/v1/runner-principals/edge-runner/write-allowlist", headers=admin_headers
        )
        assert listed.status_code == 200
        entries = listed.json()["entries"]
        assert len(entries) == 1
        assert entries[0]["op_pattern"] == "vmware.vm.tag_set"


@pytest.mark.asyncio
async def test_write_allowlist_grant_requires_admin(client: TestClient) -> None:
    """``operator`` may read the allowlist but not grant (403) — a grant is a privilege."""
    await _seed_tenants()
    await _seed_runner_row("edge-runner")
    key = make_rsa_keypair("kid-wa-rbac")

    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        op_headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}

        assert (
            client.get(
                "/api/v1/runner-principals/edge-runner/write-allowlist", headers=op_headers
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/runner-principals/edge-runner/write-allowlist",
                json={"op_pattern": "vmware.vm.tag_set"},
                headers=op_headers,
            ).status_code
            == 403
        )


@pytest.mark.asyncio
async def test_write_allowlist_grant_unknown_runner_404(client: TestClient) -> None:
    """Granting to an unknown runner returns 404."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-wa-404")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals/ghost/write-allowlist",
            json={"op_pattern": "vmware.vm.tag_set"},
            headers={"Authorization": f"Bearer {_token(key)}"},
        )
    assert resp.status_code == 404
    assert resp.json()["detail"] == "runner_principal_not_found"


@pytest.mark.asyncio
async def test_runner_cannot_widen_its_own_allowlist(client: TestClient) -> None:
    """A runner-kind token is 403'd on the grant route — it cannot self-widen (T7).

    The write-allowlist routes live under ``/api/v1/runner-principals/``, outside
    :data:`~meho_backplane.middleware.RUNNER_ALLOWED_PATH_PREFIXES`, so the
    negative cage fail-closed 403s a runner's own read-only token before the
    route runs — the enrollment path can never be turned into self-service
    write-capability widening.
    """
    await _seed_tenants()
    runner_id = await _seed_runner_row("edge-runner")
    key = make_rsa_keypair("kid-wa-cage")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals/edge-runner/write-allowlist",
            json={"op_pattern": "vmware.vm.tag_set"},
            headers={"Authorization": f"Bearer {_runner_token(key, runner_id=runner_id)}"},
        )
    assert resp.status_code == 403
    assert resp.json()["detail"] == "runner_scope_violation"


async def _allowlist_rows(tenant_id: uuid.UUID) -> list[RunnerWriteAllowlistEntry]:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(
            select(RunnerWriteAllowlistEntry).where(
                RunnerWriteAllowlistEntry.tenant_id == tenant_id
            )
        )
        return list(result.scalars().all())


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["service", "agent"])
async def test_machine_tenant_admin_cannot_grant_a_runner_write(
    client: TestClient, kind: str
) -> None:
    """A service or agent login with tenant_admin gets 403 and no write is granted.

    A write grant is the person's step after enrollment. Without this check an
    AI login (minted ``tenant_admin``) could let a runner change systems.
    """
    await _seed_tenants()
    await _seed_runner_row("edge-runner")
    key = make_rsa_keypair(f"kid-machine-wa-{kind}")
    tok = mint_token(
        key,
        sub=f"machine-{kind}",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_A),
        principal_kind=kind,
    )
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals/edge-runner/write-allowlist",
            json={"op_pattern": "vmware.vm.tag_set", "target_scope": "*"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        # Reading the list stays open to a machine login with the role.
        listed = client.get(
            "/api/v1/runner-principals/edge-runner/write-allowlist",
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert resp.status_code == 403, resp.text
    detail = resp.json()["detail"]
    assert detail.startswith("human_principal_required")
    assert "their own sign-in" in detail
    assert listed.status_code == 200, listed.text
    assert await _allowlist_rows(_TENANT_A) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["service", "agent"])
async def test_machine_grant_of_an_unknown_runner_is_403_not_404(
    client: TestClient, kind: str
) -> None:
    """A machine login learns nothing about runner names: 403 comes before the lookup."""
    await _seed_tenants()
    key = make_rsa_keypair(f"kid-machine-wa-ghost-{kind}")
    tok = mint_token(
        key,
        sub=f"machine-{kind}",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_A),
        principal_kind=kind,
    )
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals/ghost/write-allowlist",
            json={"op_pattern": "vmware.vm.tag_set"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"].startswith("human_principal_required")


@pytest.mark.asyncio
async def test_person_of_another_tenant_cannot_grant_a_runner_write(client: TestClient) -> None:
    """A tenant B admin who is a person gets 404 for tenant A's runner, and no row is made."""
    await _seed_tenants()
    await _seed_runner_row("edge-runner", tenant_id=_TENANT_A)
    key = make_rsa_keypair("kid-wa-cross-tenant")
    tok = _token(key, sub="admin-b", tenant_id=_TENANT_B)
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals/edge-runner/write-allowlist",
            json={"op_pattern": "vmware.vm.tag_set"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert resp.status_code == 404, resp.text
    assert resp.json()["detail"] == "runner_principal_not_found"
    assert await _allowlist_rows(_TENANT_A) == []
    assert await _allowlist_rows(_TENANT_B) == []


# ---------------------------------------------------------------------------
# Register: only a person, and a taken name is refused before anything is made
# ---------------------------------------------------------------------------


def _recording_vault_write(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Replace the Vault write with one that records the client ids it gets."""
    writes: list[str] = []

    async def _write(identity_ref: str, client_secret: str, *, tenant_id: uuid.UUID) -> str:
        writes.append(identity_ref)
        return f"secret/data/runners/{identity_ref}/credentials"

    monkeypatch.setattr("meho_backplane.auth.runner_principals.write_agent_secret", _write)
    return writes


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["service", "agent"])
async def test_machine_tenant_admin_cannot_register_a_runner(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """A service or agent login with tenant_admin gets 403 and nothing is made."""
    await _seed_tenants()
    writes = _recording_vault_write(monkeypatch)
    key = make_rsa_keypair(f"kid-machine-runner-{kind}")
    tok = mint_token(
        key,
        sub=f"machine-{kind}",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_A),
        principal_kind=kind,
    )
    factory = _mock_kc_ok()
    with (
        patch("meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings", factory),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals",
            json={"name": f"machine-made-{kind}"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert resp.status_code == 403, resp.text
    detail = resp.json()["detail"]
    assert detail.startswith("human_principal_required")
    assert "meho runner-principal register" in detail
    assert "enrollment_code" not in resp.text
    factory.return_value.create_client.assert_not_awaited()
    assert writes == []
    assert await _fetch_principals(_TENANT_A) == []


@pytest.mark.asyncio
async def test_runner_login_cannot_register_a_runner(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A runner login gets 403 ``runner_scope_violation`` and nothing is made."""
    await _seed_tenants()
    writes = _recording_vault_write(monkeypatch)
    key = make_rsa_keypair("kid-runner-register")
    factory = _mock_kc_ok()
    with (
        patch("meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings", factory),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals",
            json={"name": "runner-made"},
            headers={"Authorization": f"Bearer {_runner_token(key)}"},
        )
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"] == "runner_scope_violation"
    factory.return_value.create_client.assert_not_awaited()
    assert writes == []
    principals = await _fetch_principals(_TENANT_A)
    assert principals == []


@pytest.mark.asyncio
async def test_person_tenant_admin_with_platform_admin_still_gets_the_code(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _seed_tenants()
    writes = _recording_vault_write(monkeypatch)
    key = make_rsa_keypair("kid-person-runner")
    tok = mint_token(
        key,
        sub="person-admin",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_A),
        platform_admin=True,
    )
    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            _mock_kc_ok(),
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals",
            json={"name": "person-made"},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert resp.status_code == 201, resp.text
    assert resp.json()["enrollment_code"]
    assert writes == ["runner:person-made"]


@pytest.mark.asyncio
async def test_register_of_a_revoked_name_is_409_before_anything_is_made(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A revoked name stays taken, in its own tenant and in every other tenant."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-revoked-name")
    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            _mock_kc_ok(),
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key)}"}
        registered = client.post(
            "/api/v1/runner-principals", json={"name": "gone-runner"}, headers=headers
        )
        assert registered.status_code == 201, registered.text
        revoked = client.delete("/api/v1/runner-principals/gone-runner/revoke", headers=headers)
        assert revoked.status_code == 200, revoked.text

    writes = _recording_vault_write(monkeypatch)
    for tenant in (_TENANT_A, _TENANT_B):
        factory = _mock_kc_ok()
        with (
            patch(
                "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
                factory,
            ),
            respx.mock as r,
        ):
            mock_discovery_and_jwks(r, public_jwks(key))
            resp = client.post(
                "/api/v1/runner-principals",
                json={"name": "gone-runner"},
                headers={"Authorization": f"Bearer {_token(key, tenant_id=tenant)}"},
            )
        assert resp.status_code == 409, resp.text
        assert resp.json()["detail"] == "runner_principal_already_exists"
        factory.return_value.create_client.assert_not_awaited()
    assert writes == []
    assert await _fetch_principals(_TENANT_B) == []


# ---------------------------------------------------------------------------
# Revoke and write grant: only a person, and a write grant needs the touch
# ---------------------------------------------------------------------------


def _machine_token(key: Any, *, kind: str, tenant_id: uuid.UUID = _TENANT_A) -> str:
    """A service or agent login with tenant_admin, the role an agent is made with."""
    return mint_token(
        key,
        sub=f"machine-{kind}",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(tenant_id),
        principal_kind=kind,
    )


async def _all_allowlist_rows() -> list[RunnerWriteAllowlistEntry]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(RunnerWriteAllowlistEntry))).scalars())


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["service", "agent"])
@pytest.mark.parametrize("tenant_id", [_TENANT_A, _TENANT_B], ids=["same-tenant", "other-tenant"])
async def test_machine_tenant_admin_cannot_revoke_a_runner(
    client: TestClient, kind: str, tenant_id: uuid.UUID
) -> None:
    """A service or agent login gets 403 before Keycloak or the row is touched.

    A machine login of another tenant gets the same 403, before any lookup,
    so it learns nothing about the runner names of this tenant.
    """
    await _seed_tenants()
    await _seed_runner_row("edge-runner")
    key = make_rsa_keypair(f"kid-machine-revoke-{kind}")
    factory = _mock_kc_ok()
    with (
        patch("meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings", factory),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.delete(
            "/api/v1/runner-principals/edge-runner/revoke",
            headers={
                "Authorization": f"Bearer {_machine_token(key, kind=kind, tenant_id=tenant_id)}"
            },
        )
    assert resp.status_code == 403, resp.text
    detail = resp.json()["detail"]
    assert detail.startswith("human_principal_required")
    assert "meho runner-principal revoke" in detail
    factory.return_value.disable_client.assert_not_awaited()
    factory.return_value.delete_client.assert_not_awaited()
    (row,) = await _fetch_principals(_TENANT_A)
    assert row.revoked is False


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["service", "agent"])
@pytest.mark.parametrize("tenant_id", [_TENANT_A, _TENANT_B], ids=["same-tenant", "other-tenant"])
async def test_machine_login_of_either_tenant_cannot_grant_a_runner_write(
    client: TestClient, kind: str, tenant_id: uuid.UUID
) -> None:
    """A service or agent login gets 403 on the write grant and nothing is granted."""
    await _seed_tenants()
    await _seed_runner_row("edge-runner")
    key = make_rsa_keypair(f"kid-machine-grant-{kind}")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals/edge-runner/write-allowlist",
            json={"op_pattern": "vmware.vm.tag_set", "target_scope": "*"},
            headers={
                "Authorization": f"Bearer {_machine_token(key, kind=kind, tenant_id=tenant_id)}"
            },
        )
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"].startswith("human_principal_required")
    assert await _all_allowlist_rows() == []


@pytest.mark.asyncio
async def test_machine_login_is_refused_before_the_body_is_checked(client: TestClient) -> None:
    """An empty or wrong-typed body still gets the 403, not a 422 that names the fields."""
    await _seed_tenants()
    await _seed_runner_row("edge-runner")
    key = make_rsa_keypair("kid-machine-grant-body")
    headers = {"Authorization": f"Bearer {_machine_token(key, kind='service')}"}
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        empty = client.post(
            "/api/v1/runner-principals/edge-runner/write-allowlist", json={}, headers=headers
        )
        wrong = client.post(
            "/api/v1/runner-principals/edge-runner/write-allowlist",
            json={"op_pattern": 7},
            headers=headers,
        )
    for resp in (empty, wrong):
        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"].startswith("human_principal_required")
    assert await _all_allowlist_rows() == []


@pytest.mark.asyncio
async def test_write_grant_needs_the_passkey_touch_when_required(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With APPROVAL_PRESENCE_TOUCH=required a person gets 401 touch_required and no grant."""
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "required")
    get_settings.cache_clear()
    await _seed_tenants()
    await _seed_runner_row("edge-runner")
    key = make_rsa_keypair("kid-person-grant-touch")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.post(
            "/api/v1/runner-principals/edge-runner/write-allowlist",
            json={"op_pattern": "vmware.vm.tag_set", "target_scope": "*"},
            headers={"Authorization": f"Bearer {_token(key)}"},
        )
    assert resp.status_code == 401, resp.text
    assert resp.json()["detail"]["detail"] == "touch_required"
    assert "insufficient_user_authentication" in resp.headers["WWW-Authenticate"]
    assert await _all_allowlist_rows() == []


@pytest.mark.asyncio
async def test_touch_required_still_lets_a_person_revoke_a_runner(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The touch is for the write grant only: the revoke kill switch keeps working."""
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "required")
    get_settings.cache_clear()
    await _seed_tenants()
    await _seed_runner_row("edge-runner")
    key = make_rsa_keypair("kid-person-revoke-touch")
    with (
        patch(
            "meho_backplane.auth.runner_principals.KeycloakAdminClient.from_settings",
            _mock_kc_ok(),
        ),
        respx.mock as r,
    ):
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = client.delete(
            "/api/v1/runner-principals/edge-runner/revoke",
            headers={"Authorization": f"Bearer {_token(key)}"},
        )
    assert resp.status_code == 200, resp.text
    assert resp.json()["revoked"] is True
