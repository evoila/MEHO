# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Route tests: a person confirms the attributes of a group; "enable reads" is refused.

* ``POST /api/v1/connectors/{id}/groups/{group_key}/confirm-attributes``
  stores the nine attributes on every imported operation of the group and
  "confirmed by, at" on the group, with one audit row. A request that leaves
  out one operation or one attribute, or a machine login, is refused and
  writes nothing (``400`` names the op id). Two confirmations of one group
  never mix.
* ``POST /api/v1/connectors/{id}/enable-reads`` answers ``410`` with the
  refusal text, writes one refused audit row and switches nothing on.

The service and the import rules are tested in
:mod:`tests.test_operations_ingest_group_attributes`.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.api.v1.connectors_group_attributes import (
    router as group_attributes_router,
)
from meho_backplane.api.v1.connectors_ingest import (
    router as connectors_ingest_router,
)
from meho_backplane.audit import AuditMiddleware
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, EndpointDescriptor, OperationGroup
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.operations.ingest.declared_attributes import DeclaredAttributes
from meho_backplane.operations.ingest.group_attributes import confirm_group, imported_rows
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair as _make_rsa_keypair
from ._oidc_jwt_helpers import mint_token as _mint_token
from ._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from ._oidc_jwt_helpers import public_jwks as _public_jwks

_PRODUCT = "example"
_VERSION = "1.0"
_IMPL_ID = "example-rest"
_CONNECTOR_ID = f"{_IMPL_ID}-{_VERSION}"
_GROUP = "items"
_METHODS = ("GET", "POST", "DELETE")
_REFUSAL = (
    "MEHO no longer decides by the HTTP verb. Confirm the attributes of the group "
    "first (`meho connector confirm-group`)."
)
_ATTRIBUTES = (
    "effect",
    "changes_rights",
    "cannot_be_undone",
    "runs_caller_code",
    "turns_off_safeguard",
    "interrupts_service",
    "deletes",
)


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` reads."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _isolated_jwks_cache() -> Iterator[None]:
    """Empty the module-level JWKS cache around every test."""
    clear_jwks_cache()
    yield
    clear_jwks_cache()


def _build_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(AuditMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(connectors_ingest_router)
    app.include_router(group_attributes_router)
    return app


@pytest.fixture
def client() -> Iterator[TestClient]:
    yield TestClient(_build_app())


def _token(
    *,
    tenant_id: uuid.UUID,
    role: str = "tenant_admin",
    platform_admin: bool = False,
    principal_kind: str | None = None,
) -> tuple[Any, str]:
    """Mint a (private_key, JWT) pair for *tenant_id* with *role*."""
    key = _make_rsa_keypair("kid-group-attributes")
    token = _mint_token(
        key,
        sub=f"op-{role}",
        tenant_id=str(tenant_id),
        tenant_role=role,
        platform_admin=platform_admin,
        principal_kind=principal_kind,
    )
    return key, token


def _authed(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _seed_rows(*, tenant_id: uuid.UUID | None, earlier: bool = False) -> None:
    """Seed one group with one imported op per verb of :data:`_METHODS`.

    Each row holds the import's delete decision; *earlier* leaves it empty,
    like a row imported before MEHO stored it.
    """
    async with get_sessionmaker()() as session:
        group_id = uuid.uuid4()
        session.add(
            OperationGroup(
                id=group_id,
                tenant_id=tenant_id,
                product=_PRODUCT,
                version=_VERSION,
                impl_id=_IMPL_ID,
                group_key=_GROUP,
                name="Items",
                when_to_use="Use for items.",
                review_status="staged",
            )
        )
        for method in _METHODS:
            session.add(
                EndpointDescriptor(
                    tenant_id=tenant_id,
                    product=_PRODUCT,
                    version=_VERSION,
                    impl_id=_IMPL_ID,
                    op_id=f"{method}:/items",
                    source_kind="ingested",
                    method=method,
                    path="/items",
                    summary=f"{method} items",
                    group_id=group_id,
                    tags=["test"],
                    parameter_schema={"type": "object"},
                    safety_level="safe",
                    requires_approval=False,
                    is_enabled=False,
                    deletes_at_import=None if earlier else method == "DELETE",
                )
            )
        await session.commit()


async def _rows() -> dict[str, EndpointDescriptor]:
    async with get_sessionmaker()() as session:
        result = await session.execute(
            select(EndpointDescriptor).where(EndpointDescriptor.product == _PRODUCT)
        )
        return {row.op_id: row for row in result.scalars()}


async def _group() -> OperationGroup:
    async with get_sessionmaker()() as session:
        result = await session.execute(
            select(OperationGroup).where(OperationGroup.product == _PRODUCT)
        )
        return result.scalar_one()


async def _audit_rows(path: str) -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        result = await session.execute(
            select(AuditLog).where(AuditLog.method == "SERVICE", AuditLog.path == path)
        )
        return list(result.scalars())


def _answer(op_id: str, **overrides: Any) -> dict[str, Any]:
    answer: dict[str, Any] = {
        "op_id": op_id,
        "effect": "change",
        "credential": None,
        "changes_rights": False,
        "caller_address": False,
        "cannot_be_undone": False,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": False,
        "deletes": False,
    }
    answer.update(overrides)
    return answer


def _post(client: TestClient, key: Any, token: str, path: str, body: Any = None) -> Any:
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        return client.post(path, headers=_authed(token), json=body)


_CONFIRM = f"/api/v1/connectors/{_CONNECTOR_ID}/groups/{_GROUP}/confirm-attributes"


# ---------------------------------------------------------------------------
# Confirm a group
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_confirm_as_suggested_stores_attributes_and_marks_the_group(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    key, token = _token(tenant_id=tenant)
    await _seed_rows(tenant_id=tenant)

    response = _post(client, key, token, _CONFIRM, {"as_suggested": True})

    assert response.status_code == 200, response.text
    assert response.json()["operations_confirmed"] == 3
    assert response.json()["attributes_confirmed_by"] == "op-tenant_admin"
    rows = await _rows()
    assert rows["GET:/items"].effect == "read"
    assert rows["POST:/items"].effect == "change"
    assert rows["DELETE:/items"].deletes is True
    assert rows["DELETE:/items"].cannot_be_undone is True
    for row in rows.values():
        assert all(getattr(row, name) is not None for name in _ATTRIBUTES), row.op_id
    group = await _group()
    assert group.attributes_confirmed_by == "op-tenant_admin"
    assert group.attributes_confirmed_at is not None
    (audit,) = await _audit_rows("meho_connector_confirm_group_attributes")
    assert audit.payload["group_key"] == _GROUP
    assert audit.payload["operations_confirmed"] == 3
    assert audit.operator_sub == "op-tenant_admin"
    assert audit.event_class == "config_change"


@pytest.mark.asyncio
async def test_confirm_as_suggested_with_an_unknown_delete_decision_is_refused(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    key, token = _token(tenant_id=tenant)
    await _seed_rows(tenant_id=tenant, earlier=True)

    response = _post(client, key, token, _CONFIRM, {"as_suggested": True})

    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert "GET:/items" in detail
    assert "POST:/items" in detail
    assert "DELETE:/items" not in detail
    assert "Import the API file again" in detail
    assert "explicit answers" in detail
    assert all(row.effect is None for row in (await _rows()).values())
    assert (await _group()).attributes_confirmed_by is None
    assert await _audit_rows("meho_connector_confirm_group_attributes") == []


@pytest.mark.asyncio
async def test_confirm_with_own_answers_stores_them(client: TestClient) -> None:
    tenant = uuid.uuid4()
    key, token = _token(tenant_id=tenant)
    await _seed_rows(tenant_id=tenant)
    body = {
        "operations": [
            _answer("GET:/items", effect="read"),
            _answer("POST:/items", runs_caller_code=True),
            _answer("DELETE:/items", deletes=True, cannot_be_undone=False),
        ]
    }

    response = _post(client, key, token, _CONFIRM, body)

    assert response.status_code == 200, response.text
    rows = await _rows()
    assert rows["POST:/items"].runs_caller_code is True
    assert rows["DELETE:/items"].cannot_be_undone is False


@pytest.mark.asyncio
async def test_confirm_that_leaves_out_an_operation_is_refused(client: TestClient) -> None:
    tenant = uuid.uuid4()
    key, token = _token(tenant_id=tenant)
    await _seed_rows(tenant_id=tenant)
    body = {"operations": [_answer("GET:/items", effect="read"), _answer("POST:/items")]}

    response = _post(client, key, token, _CONFIRM, body)

    assert response.status_code == 400
    assert "DELETE:/items" in response.json()["detail"]
    assert all(row.effect is None for row in (await _rows()).values())
    assert (await _group()).attributes_confirmed_by is None
    assert await _audit_rows("meho_connector_confirm_group_attributes") == []


@pytest.mark.asyncio
async def test_confirm_with_a_missing_attribute_is_refused(client: TestClient) -> None:
    tenant = uuid.uuid4()
    key, token = _token(tenant_id=tenant)
    await _seed_rows(tenant_id=tenant)
    partial = _answer("DELETE:/items")
    del partial["deletes"]
    body = {"operations": [_answer("GET:/items"), _answer("POST:/items"), partial]}

    response = _post(client, key, token, _CONFIRM, body)

    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert "DELETE:/items" in detail
    assert "deletes" in detail
    assert all(row.effect is None for row in (await _rows()).values())
    assert (await _group()).attributes_confirmed_by is None
    assert await _audit_rows("meho_connector_confirm_group_attributes") == []


def test_published_answer_schema_requires_all_nine_attributes() -> None:
    schema = _build_app().openapi()["components"]["schemas"]["OperationAttributesAnswer"]

    assert set(schema["required"]) == {"op_id", "credential", *_ATTRIBUTES, "caller_address"}
    assert schema["properties"]["deletes"] == {"type": "boolean", "title": "Deletes"}
    assert {"type": "null"} in schema["properties"]["credential"]["anyOf"]


@pytest.mark.asyncio
async def test_confirm_with_another_credential_class_is_refused(client: TestClient) -> None:
    tenant = uuid.uuid4()
    key, token = _token(tenant_id=tenant)
    await _seed_rows(tenant_id=tenant)
    body = {
        "operations": [
            _answer("GET:/items", effect="read", credential="read"),
            _answer("POST:/items"),
            _answer("DELETE:/items"),
        ]
    }

    response = _post(client, key, token, _CONFIRM, body)

    assert response.status_code == 400
    assert "GET:/items" in response.json()["detail"]
    assert all(row.effect is None for row in (await _rows()).values())


@pytest.mark.asyncio
async def test_confirm_by_a_machine_login_is_refused(client: TestClient) -> None:
    tenant = uuid.uuid4()
    key, token = _token(tenant_id=tenant, principal_kind="service")
    await _seed_rows(tenant_id=tenant)

    response = _post(client, key, token, _CONFIRM, {"as_suggested": True})

    assert response.status_code == 403, response.text
    assert response.json()["detail"].startswith("human_principal_required:")
    assert all(row.effect is None for row in (await _rows()).values())


@pytest.mark.asyncio
async def test_confirm_needs_an_admin(client: TestClient) -> None:
    tenant = uuid.uuid4()
    key, token = _token(tenant_id=tenant, role="operator")
    await _seed_rows(tenant_id=tenant)

    response = _post(client, key, token, _CONFIRM, {"as_suggested": True})

    assert response.status_code == 403
    assert all(row.effect is None for row in (await _rows()).values())


@pytest.mark.asyncio
async def test_confirm_of_an_install_import_needs_a_platform_admin(client: TestClient) -> None:
    tenant = uuid.uuid4()
    await _seed_rows(tenant_id=None)
    key, token = _token(tenant_id=tenant)

    refused = _post(client, key, token, _CONFIRM, {"as_suggested": True})
    assert refused.status_code == 403
    assert all(row.effect is None for row in (await _rows()).values())

    clear_jwks_cache()
    key, token = _token(tenant_id=tenant, platform_admin=True)
    allowed = _post(client, key, token, _CONFIRM, {"as_suggested": True})
    assert allowed.status_code == 200, allowed.text
    assert (await _group()).attributes_confirmed_by == "op-tenant_admin"


@pytest.mark.asyncio
async def test_platform_admin_with_another_role_may_confirm_an_install_import(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    await _seed_rows(tenant_id=None)

    key, token = _token(tenant_id=tenant, role="operator")
    refused = _post(client, key, token, _CONFIRM, {"as_suggested": True})
    assert refused.status_code == 403
    assert all(row.effect is None for row in (await _rows()).values())

    clear_jwks_cache()
    key, token = _token(tenant_id=tenant, role="operator", platform_admin=True)
    allowed = _post(client, key, token, _CONFIRM, {"as_suggested": True})
    assert allowed.status_code == 200, allowed.text
    assert (await _group()).attributes_confirmed_by == "op-operator"


@pytest.mark.asyncio
async def test_platform_admin_with_the_reader_role_may_confirm_an_install_import(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    await _seed_rows(tenant_id=None)
    key, token = _token(tenant_id=tenant, role="read_only", platform_admin=True)

    response = _post(client, key, token, _CONFIRM, {"as_suggested": True})

    assert response.status_code == 200, response.text
    assert (await _group()).attributes_confirmed_by == "op-read_only"
    assert (await _rows())["GET:/items"].effect == "read"


@pytest.mark.asyncio
@pytest.mark.parametrize("install", [True, False], ids=["install-import", "tenant-import"])
async def test_reader_without_platform_admin_may_not_confirm(
    client: TestClient, install: bool
) -> None:
    tenant = uuid.uuid4()
    await _seed_rows(tenant_id=None if install else tenant)
    key, token = _token(tenant_id=tenant, role="read_only")

    response = _post(client, key, token, _CONFIRM, {"as_suggested": True})

    assert response.status_code == 403
    assert all(row.effect is None for row in (await _rows()).values())
    assert (await _group()).attributes_confirmed_by is None


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["operator", "read_only"])
async def test_platform_admin_below_tenant_admin_confirms_a_tenant_import(
    client: TestClient, role: str
) -> None:
    """A platform admin counts as an Admin of the tenant, whatever their role group is."""
    tenant = uuid.uuid4()
    await _seed_rows(tenant_id=tenant)
    key, token = _token(tenant_id=tenant, role=role, platform_admin=True)

    response = _post(client, key, token, _CONFIRM, {"as_suggested": True})

    assert response.status_code == 200, response.text
    assert (await _group()).attributes_confirmed_by == f"op-{role}"
    assert (await _rows())["GET:/items"].effect == "read"
    assert len(await _audit_rows("meho_connector_confirm_group_attributes")) == 1


@pytest.mark.asyncio
async def test_operator_who_is_no_platform_admin_may_not_confirm_a_tenant_import(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    await _seed_rows(tenant_id=tenant)
    key, token = _token(tenant_id=tenant, role="operator")

    response = _post(client, key, token, _CONFIRM, {"as_suggested": True})

    assert response.status_code == 403
    assert "Admin role" in response.json()["detail"]
    assert all(row.effect is None for row in (await _rows()).values())
    assert await _audit_rows("meho_connector_confirm_group_attributes") == []


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["service", "agent"])
@pytest.mark.parametrize("role", ["operator", "read_only"])
async def test_machine_login_with_the_platform_admin_claim_may_not_confirm_a_tenant_import(
    client: TestClient, role: str, kind: str
) -> None:
    tenant = uuid.uuid4()
    await _seed_rows(tenant_id=tenant)
    key, token = _token(tenant_id=tenant, role=role, platform_admin=True, principal_kind=kind)

    response = _post(client, key, token, _CONFIRM, {"as_suggested": True})

    assert response.status_code == 403
    assert all(row.effect is None for row in (await _rows()).values())
    assert (await _group()).attributes_confirmed_by is None
    assert await _audit_rows("meho_connector_confirm_group_attributes") == []


@pytest.mark.asyncio
async def test_two_confirmations_of_one_group_never_mix() -> None:
    tenant = uuid.uuid4()
    await _seed_rows(tenant_id=tenant)
    sessionmaker = get_sessionmaker()

    def answers(**flags: bool) -> dict[str, DeclaredAttributes]:
        return {
            op_id: DeclaredAttributes.model_validate(
                {key: value for key, value in _answer(op_id, **flags).items() if key != "op_id"}
            )
            for op_id in (f"{method}:/items" for method in _METHODS)
        }

    async with sessionmaker() as setup:
        group = (
            await setup.execute(select(OperationGroup).where(OperationGroup.product == _PRODUCT))
        ).scalar_one()
        await confirm_group(
            setup, group, confirmed_by="setup", now=datetime.now(UTC), answers=answers()
        )
        await setup.commit()

    # The second person reads the group and its rows first (all flags off).
    async with sessionmaker() as second:
        group_seen = (
            await second.execute(select(OperationGroup).where(OperationGroup.product == _PRODUCT))
        ).scalar_one()
        rows_seen = await imported_rows(second, group_seen)
        assert not any(row.deletes for row in rows_seen)
        await second.commit()

        async with sessionmaker() as first:
            first_group = (
                await first.execute(
                    select(OperationGroup).where(OperationGroup.product == _PRODUCT)
                )
            ).scalar_one()
            await confirm_group(
                first,
                first_group,
                confirmed_by="first",
                now=datetime.now(UTC),
                answers=answers(deletes=True),
            )
            await first.commit()

        await confirm_group(
            second,
            group_seen,
            confirmed_by="second",
            now=datetime.now(UTC),
            answers=answers(interrupts_service=True),
        )
        await second.commit()

    for row in (await _rows()).values():
        assert row.interrupts_service is True, row.op_id
        assert row.deletes is False, row.op_id
    assert (await _group()).attributes_confirmed_by == "second"


@pytest.mark.asyncio
async def test_confirm_of_another_tenants_group_is_not_found(client: TestClient) -> None:
    await _seed_rows(tenant_id=uuid.uuid4())
    key, token = _token(tenant_id=uuid.uuid4())

    response = _post(client, key, token, _CONFIRM, {"as_suggested": True})

    assert response.status_code == 404
    assert all(row.effect is None for row in (await _rows()).values())


async def _rows_of(*, tenant_id: uuid.UUID | None) -> list[EndpointDescriptor]:
    async with get_sessionmaker()() as session:
        tenant_clause = (
            EndpointDescriptor.tenant_id.is_(None)
            if tenant_id is None
            else EndpointDescriptor.tenant_id == tenant_id
        )
        result = await session.execute(
            select(EndpointDescriptor).where(EndpointDescriptor.product == _PRODUCT, tenant_clause)
        )
        return list(result.scalars())


async def _confirmed_by(tenant_id: uuid.UUID | None) -> str | None:
    """Who confirmed the group of the tenant copy, or of the install-wide copy for ``None``."""
    async with get_sessionmaker()() as session:
        tenant_clause = (
            OperationGroup.tenant_id.is_(None)
            if tenant_id is None
            else OperationGroup.tenant_id == tenant_id
        )
        result = await session.execute(
            select(OperationGroup.attributes_confirmed_by).where(
                OperationGroup.product == _PRODUCT, tenant_clause
            )
        )
        return result.scalar_one()


@pytest.mark.asyncio
async def test_confirm_with_two_copies_and_no_copy_named_is_refused_with_both(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    await _seed_rows(tenant_id=tenant)
    await _seed_rows(tenant_id=None)
    key, token = _token(tenant_id=tenant, platform_admin=True)

    response = _post(client, key, token, _CONFIRM, {"as_suggested": True})

    assert response.status_code == 409, response.text
    detail = response.json()["detail"]
    assert detail["detail"] == "connector_scope_ambiguous"
    assert detail["connector_id"] == _CONNECTOR_ID
    # The error class lists the install-wide copy first.
    assert [c["tenant_id"] for c in detail["candidates"]] == [None, str(tenant)]
    for copy in (tenant, None):
        assert all(row.effect is None for row in await _rows_of(tenant_id=copy))
    assert await _confirmed_by(tenant) is None
    assert await _confirmed_by(None) is None


@pytest.mark.asyncio
async def test_confirm_with_two_copies_confirms_only_the_named_copy(client: TestClient) -> None:
    tenant = uuid.uuid4()
    await _seed_rows(tenant_id=tenant)
    await _seed_rows(tenant_id=None)
    key, token = _token(tenant_id=tenant, platform_admin=True)

    response = _post(client, key, token, f"{_CONFIRM}?prefer=builtin", {"as_suggested": True})

    assert response.status_code == 200, response.text
    assert response.json()["operations_confirmed"] == 3
    assert await _confirmed_by(None) == "op-tenant_admin"
    assert await _confirmed_by(tenant) is None
    assert all(row.effect is not None for row in await _rows_of(tenant_id=None))
    assert all(row.effect is None for row in await _rows_of(tenant_id=tenant))


_NINE = (
    "effect",
    "credential",
    "changes_rights",
    "caller_address",
    "cannot_be_undone",
    "runs_caller_code",
    "turns_off_safeguard",
    "interrupts_service",
    "deletes",
)


async def _install_copy() -> list[tuple[Any, ...]]:
    """The install-wide copy's operations, each with its op id and its nine attributes."""
    rows = await _rows_of(tenant_id=None)
    return sorted((row.op_id, *(getattr(row, name) for name in _NINE)) for row in rows)


@pytest.mark.asyncio
async def test_confirm_with_two_copies_and_prefer_tenant_confirms_only_the_tenant_copy(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    await _seed_rows(tenant_id=tenant)
    await _seed_rows(tenant_id=None)
    install_before = await _install_copy()
    key, token = _token(tenant_id=tenant)

    response = _post(client, key, token, f"{_CONFIRM}?prefer=tenant", {"as_suggested": True})

    assert response.status_code == 200, response.text
    assert await _confirmed_by(tenant) == "op-tenant_admin"
    assert all(row.effect is not None for row in await _rows_of(tenant_id=tenant))
    assert await _confirmed_by(None) is None
    assert await _install_copy() == install_before


@pytest.mark.asyncio
async def test_confirm_with_an_unknown_prefer_is_refused(client: TestClient) -> None:
    tenant = uuid.uuid4()
    await _seed_rows(tenant_id=tenant)
    key, token = _token(tenant_id=tenant)

    response = _post(client, key, token, f"{_CONFIRM}?prefer=global", {"as_suggested": True})

    assert response.status_code == 422, response.text
    assert await _confirmed_by(tenant) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("copies", ["two-copies", "one-copy"])
async def test_a_reader_is_refused_before_any_copy_is_named(
    client: TestClient, copies: str
) -> None:
    tenant = uuid.uuid4()
    await _seed_rows(tenant_id=tenant)
    if copies == "two-copies":
        await _seed_rows(tenant_id=None)
    key, token = _token(tenant_id=tenant, role="read_only")

    response = _post(client, key, token, _CONFIRM, {"as_suggested": True})

    assert response.status_code == 403, response.text
    assert response.json()["detail"] == "insufficient_role"
    assert "candidates" not in response.text
    assert "connector_scope_ambiguous" not in response.text
    assert await _confirmed_by(tenant) is None


@pytest.mark.asyncio
async def test_a_platform_admin_in_the_readers_group_names_a_copy_and_confirms_it(
    client: TestClient,
) -> None:
    """The effective role counts: a platform admin counts as an Admin of the tenant."""
    tenant = uuid.uuid4()
    await _seed_rows(tenant_id=tenant)
    await _seed_rows(tenant_id=None)
    key, token = _token(tenant_id=tenant, role="read_only", platform_admin=True)

    response = _post(client, key, token, f"{_CONFIRM}?prefer=builtin", {"as_suggested": True})

    assert response.status_code == 200, response.text
    assert await _confirmed_by(None) == "op-read_only"
    assert await _confirmed_by(tenant) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [{}, {"as_suggested": False}, {"as_suggested": True, "operations": []}],
    ids=["empty", "false", "both"],
)
async def test_confirm_needs_exactly_one_way(client: TestClient, body: dict[str, Any]) -> None:
    tenant = uuid.uuid4()
    key, token = _token(tenant_id=tenant)
    await _seed_rows(tenant_id=tenant)

    response = _post(client, key, token, _CONFIRM, body)

    assert response.status_code == 422


async def _hide_delete_row() -> None:
    """Give ``DELETE:/items`` the owner package of a package that is not installed."""
    async with get_sessionmaker()() as session, session.begin():
        row = (
            await session.execute(
                select(EndpointDescriptor).where(EndpointDescriptor.op_id == "DELETE:/items")
            )
        ).scalar_one()
        row.owner_package = "meho-connector-not-installed"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        {"as_suggested": True},
        {"operations": [_answer("GET:/items", effect="read"), _answer("POST:/items")]},
        {
            "operations": [
                _answer("GET:/items", effect="read"),
                _answer("POST:/items"),
                _answer("DELETE:/items", deletes=True),
            ]
        },
    ],
    ids=["as-suggested", "answers-for-the-shown-rows", "answers-for-every-row"],
)
async def test_confirm_of_a_group_with_a_row_of_a_missing_package_is_refused(
    client: TestClient, body: dict[str, Any]
) -> None:
    tenant = uuid.uuid4()
    key, token = _token(tenant_id=tenant)
    await _seed_rows(tenant_id=tenant)
    await _hide_delete_row()

    response = _post(client, key, token, _CONFIRM, body)

    assert response.status_code == 400, response.text
    assert response.json()["detail"] == (
        f"group {_GROUP!r}: 1 operation of this group belongs to a connector package "
        "that is not installed, so the group cannot be confirmed. "
        "Install the missing package, or remove the import. Nothing was stored."
    )
    assert all(row.effect is None for row in (await _rows()).values())
    assert (await _group()).attributes_confirmed_by is None
    assert await _audit_rows("meho_connector_confirm_group_attributes") == []


# ---------------------------------------------------------------------------
# "Switch on all reads by verb" is refused
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_enable_reads_is_refused_with_the_text(client: TestClient) -> None:
    tenant = uuid.uuid4()
    key, token = _token(tenant_id=tenant)
    await _seed_rows(tenant_id=tenant)

    response = _post(client, key, token, f"/api/v1/connectors/{_CONNECTOR_ID}/enable-reads")

    assert response.status_code == 410
    assert response.json() == {"detail": _REFUSAL}
    assert not any(row.is_enabled for row in (await _rows()).values())
    (audit,) = await _audit_rows("meho_connector_enable_reads")
    assert audit.status_code == 410
    assert audit.payload["outcome"] == "refused"


@pytest.mark.asyncio
async def test_enable_reads_still_needs_an_admin(client: TestClient) -> None:
    tenant = uuid.uuid4()
    key, token = _token(tenant_id=tenant, role="operator")

    response = _post(client, key, token, f"/api/v1/connectors/{_CONNECTOR_ID}/enable-reads")

    assert response.status_code == 403
    assert await _audit_rows("meho_connector_enable_reads") == []
