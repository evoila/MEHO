# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Convention, event-source and broadcast-override writes on REST are for people.

* **Machine logins** -- a service or agent login with the ``tenant_admin``
  role gets 403 ``human_principal_required`` on every write: create, change
  and delete of a convention, an event source (which stores the webhook
  secret) and a broadcast-override rule. The person check runs before the
  role check, so the agent (MEHO caps its role at ``operator``) also learns
  the real reason. A runner login never gets this far on REST
  (``runner_scope_violation``). Nothing is written and no secret is stored.
* **Before any lookup** -- the refusal is the same for a slug or id that
  exists, one that does not, and one in another tenant, and it comes before
  the body and path checks, so an empty or malformed body and an id that is
  not a UUID still get 403.
* **Second tenant** -- a ``tenant_admin`` person of tenant B gets 404 on
  tenant A's rows, and tenant A's rows stay as they were.
* **Reads** -- a service login still lists conventions, event sources and
  override rules.
* **People** -- a ``tenant_admin`` person still creates, changes and
  deletes all three. A person with the ``operator`` role still gets
  ``insufficient_role``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any
from uuid import UUID

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.api.v1.broadcast_overrides import MACHINE_OVERRIDE_WRITE_REMEDIATION
from meho_backplane.api.v1.conventions import MACHINE_CONVENTION_WRITE_REMEDIATION
from meho_backplane.api.v1.event_source import MACHINE_EVENT_SOURCE_WRITE_REMEDIATION
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    BroadcastOverride,
    EventSource,
    Tenant,
    TenantConvention,
)
from meho_backplane.main import app
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import (
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from ._vault_fakes import install_fake_vault

_TENANT_A = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_TENANT_B = UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_MADE_UP_SECRET = "made-up-webhook-secret-7f3a"

_CONVENTION = {"slug": "naming", "title": "Naming", "body": "Use short names.", "kind": "reference"}
_SOURCE = {
    "name": "Alerts",
    "slug": "alerts",
    "kind": "alertmanager",
    "auth_strategy": "hmac-sha256",
}
_OVERRIDE = {"op_id_pattern": "vault.kv.*", "detail": "aggregate"}
_MISSING_ID = "00000000-0000-0000-0000-0000000000f1"
_MACHINE_KINDS = ("service", "agent", "runner")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


@pytest.fixture
def stored_secrets(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record every webhook secret the event-source routes send to Vault."""
    calls: list[str] = []

    async def _record(operator: object, secret_ref: str, secret: Any) -> None:
        calls.append(secret.get_secret_value())

    async def _renew(secret_ref: str) -> None:
        return None

    monkeypatch.setattr("meho_backplane.api.v1.event_source.store_event_source_secret", _record)
    monkeypatch.setattr("meho_backplane.api.v1.event_source.bump_secret_version", _renew)
    return calls


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    install_fake_vault(monkeypatch)
    yield TestClient(app)


def _token(
    key: Any,
    *,
    kind: str | None = None,
    role: TenantRole = TenantRole.TENANT_ADMIN,
    tenant_id: UUID = _TENANT_A,
) -> str:
    if kind is None:
        return mint_token(key, sub="person-1", tenant_role=role.value, tenant_id=str(tenant_id))
    extra: dict[str, Any] = {"runner_id": str(uuid.uuid4())} if kind == "runner" else {}
    return mint_token(
        key,
        sub=f"{kind}:deploy-bot",
        tenant_role=role.value,
        tenant_id=str(tenant_id),
        principal_kind=kind,
        **extra,
    )


def _assert_machine_refused(response: Any, kind: str, text: str | None = None) -> None:
    """A runner is stopped by the route cage; a service or agent by the person check."""
    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    if kind == "runner":
        assert "runner_scope_violation" in str(detail), detail
    elif text is None:
        assert detail.startswith("human_principal_required: "), detail
    else:
        assert detail == f"human_principal_required: {text}"
    assert _MADE_UP_SECRET not in response.text


async def _seed_tenants() -> None:
    async with get_sessionmaker()() as session, session.begin():
        for tid, slug in ((_TENANT_A, "tenant-a"), (_TENANT_B, "tenant-b")):
            if await session.get(Tenant, tid) is None:
                session.add(Tenant(id=tid, slug=slug, name=f"Tenant {slug}"))


async def _slugs(model: Any) -> set[str]:
    """The live slugs of *model* in tenant A."""
    query = select(model.slug).where(model.tenant_id == _TENANT_A)
    if hasattr(model, "deleted_at"):
        query = query.where(model.deleted_at.is_(None))
    async with get_sessionmaker()() as session:
        return set((await session.execute(query)).scalars().all())


async def _override_details() -> list[str]:
    query = select(BroadcastOverride.detail).where(BroadcastOverride.tenant_id == _TENANT_A)
    async with get_sessionmaker()() as session:
        return list((await session.execute(query)).scalars().all())


def _seed_as_person(client: TestClient, key: Any) -> str:
    """Create one convention, one event source and one override rule in tenant A."""
    headers = {"Authorization": f"Bearer {_token(key)}"}
    assert client.post("/api/v1/conventions", json=_CONVENTION, headers=headers).status_code == 201
    assert client.post("/api/v1/event-sources", json=_SOURCE, headers=headers).status_code == 201
    made = client.post("/api/v1/broadcast/overrides", json=_OVERRIDE, headers=headers)
    assert made.status_code == 201, made.text
    return str(made.json()["id"])


def _writes(override_id: str) -> list[tuple[str, str, dict[str, Any] | None, str]]:
    """Each write as (method, path, body, the 403 text it should give)."""
    source_secret = {**_SOURCE, "name": "Alerts 2", "slug": "alerts-2", "secret": _MADE_UP_SECRET}
    return [
        ("POST", "/api/v1/conventions", {**_CONVENTION, "slug": "other"}, "convention"),
        ("PATCH", "/api/v1/conventions/naming", {"body": "Changed."}, "convention"),
        ("DELETE", "/api/v1/conventions/naming", None, "convention"),
        ("POST", "/api/v1/event-sources", source_secret, "event_source"),
        ("PATCH", "/api/v1/event-sources/alerts", {"secret": _MADE_UP_SECRET}, "event_source"),
        ("DELETE", "/api/v1/event-sources/alerts", None, "event_source"),
        ("POST", "/api/v1/broadcast/overrides", {**_OVERRIDE, "detail": "full"}, "override"),
        ("DELETE", f"/api/v1/broadcast/overrides/{override_id}", None, "override"),
    ]


_TEXTS = {
    "convention": MACHINE_CONVENTION_WRITE_REMEDIATION,
    "event_source": MACHINE_EVENT_SOURCE_WRITE_REMEDIATION,
    "override": MACHINE_OVERRIDE_WRITE_REMEDIATION,
}


def _send(client: TestClient, method: str, path: str, body: Any, token: str) -> Any:
    headers = {"Authorization": f"Bearer {token}"}
    return client.request(method, path, json=body, headers=headers)


async def _assert_seed_unchanged() -> None:
    assert await _slugs(TenantConvention) == {"naming"}
    assert await _slugs(EventSource) == {"alerts"}
    assert await _override_details() == ["aggregate"]
    async with get_sessionmaker()() as session:
        body = (
            await session.execute(
                select(TenantConvention.body).where(TenantConvention.tenant_id == _TENANT_A)
            )
        ).scalar_one()
    assert body == _CONVENTION["body"]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", _MACHINE_KINDS)
async def test_a_machine_login_with_tenant_admin_cannot_write(
    client: TestClient, stored_secrets: list[str], kind: str
) -> None:
    await _seed_tenants()
    key = make_rsa_keypair("kid-A")
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        override_id = _seed_as_person(client, key)
        machine = _token(key, kind=kind)
        for method, path, body, area in _writes(override_id):
            response = _send(client, method, path, body, machine)
            _assert_machine_refused(response, kind, _TEXTS[area])

    await _assert_seed_unchanged()
    assert _MADE_UP_SECRET not in stored_secrets


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", _MACHINE_KINDS)
@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("PATCH", "/api/v1/conventions/no-such-slug", {"body": "x"}),
        ("DELETE", "/api/v1/event-sources/no-such-slug", None),
        ("DELETE", f"/api/v1/broadcast/overrides/{_MISSING_ID}", None),
        ("DELETE", "/api/v1/broadcast/overrides/not-a-uuid", None),
        ("POST", "/api/v1/conventions", {"slug": 7, "kind": None}),
        ("POST", "/api/v1/conventions", {}),
        ("PATCH", "/api/v1/conventions/naming", {}),
        ("POST", "/api/v1/event-sources", []),
        ("POST", "/api/v1/event-sources", {}),
        ("PATCH", "/api/v1/event-sources/alerts", {}),
        ("POST", "/api/v1/broadcast/overrides", {"op_id_pattern": "a(b)", "detail": "loud"}),
        ("POST", "/api/v1/broadcast/overrides", {}),
    ],
)
async def test_a_machine_login_is_refused_before_the_lookup_and_the_body_check(
    client: TestClient, method: str, path: str, body: Any, kind: str
) -> None:
    """A missing row, a bad id and an empty or malformed body give 403, not 404 or 422."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-A")
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        response = _send(client, method, path, body, _token(key, kind=kind))

    _assert_machine_refused(response, kind)


@pytest.mark.asyncio
async def test_a_machine_login_in_tenant_b_gets_the_same_403_on_tenant_a_rows(
    client: TestClient,
) -> None:
    """The answer does not show whether tenant A has the row."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-A")
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        override_id = _seed_as_person(client, key)
        machine_b = _token(key, kind="service", tenant_id=_TENANT_B)
        for method, path, body, area in _writes(override_id):
            response = _send(client, method, path, body, machine_b)
            _assert_machine_refused(response, "service", _TEXTS[area])

    await _assert_seed_unchanged()


@pytest.mark.asyncio
async def test_a_person_admin_of_tenant_b_gets_404_on_tenant_a_rows(
    client: TestClient, stored_secrets: list[str]
) -> None:
    """The person check passes; the tenant scope still hides tenant A's rows."""
    await _seed_tenants()
    key = make_rsa_keypair("kid-A")
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        override_id = _seed_as_person(client, key)
        person_b = _token(key, tenant_id=_TENANT_B)
        for method, path, body in (
            ("PATCH", "/api/v1/conventions/naming", {"body": "Changed."}),
            ("DELETE", "/api/v1/conventions/naming", None),
            ("PATCH", "/api/v1/event-sources/alerts", {"secret": _MADE_UP_SECRET}),
            ("DELETE", "/api/v1/event-sources/alerts", None),
            ("DELETE", f"/api/v1/broadcast/overrides/{override_id}", None),
        ):
            response = _send(client, method, path, body, person_b)
            assert response.status_code == 404, (method, path, response.text)
            assert _MADE_UP_SECRET not in response.text

    await _assert_seed_unchanged()
    assert _MADE_UP_SECRET not in stored_secrets


@pytest.mark.asyncio
async def test_a_service_login_still_reads(client: TestClient) -> None:
    await _seed_tenants()
    key = make_rsa_keypair("kid-A")
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        _seed_as_person(client, key)
        machine = _token(key, kind="service")
        for path in ("/api/v1/conventions", "/api/v1/event-sources", "/api/v1/broadcast/overrides"):
            response = _send(client, "GET", path, None, machine)
            assert response.status_code == 200, (path, response.text)


@pytest.mark.asyncio
async def test_a_person_with_tenant_admin_still_writes(
    client: TestClient, stored_secrets: list[str]
) -> None:
    await _seed_tenants()
    key = make_rsa_keypair("kid-A")
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        override_id = _seed_as_person(client, key)
        person = _token(key)
        for method, path, body, _area in _writes(override_id):
            response = _send(client, method, path, body, person)
            assert response.status_code in {200, 201, 204}, (method, path, response.text)

    assert await _slugs(TenantConvention) == {"other"}
    assert await _slugs(EventSource) == {"alerts-2"}
    assert await _override_details() == ["full"]
    assert stored_secrets == [_MADE_UP_SECRET, _MADE_UP_SECRET]


@pytest.mark.asyncio
async def test_a_person_with_the_operator_role_still_gets_insufficient_role(
    client: TestClient,
) -> None:
    await _seed_tenants()
    key = make_rsa_keypair("kid-A")
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        override_id = _seed_as_person(client, key)
        operator = _token(key, role=TenantRole.OPERATOR)
        for method, path, body, _area in _writes(override_id):
            response = _send(client, method, path, body, operator)
            assert response.status_code == 403, (method, path, response.text)
            assert response.json() == {"detail": "insufficient_role"}

    await _assert_seed_unchanged()
