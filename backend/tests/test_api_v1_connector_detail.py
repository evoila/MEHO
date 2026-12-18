# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Route tests: ``GET /api/v1/connectors/{connector_id}``.

The answer is the row of ``GET /api/v1/connectors`` for one id, seen as the
caller's tenant sees it: a connector of another tenant is a 404, and of
several copies of one id the answer is the copy a call reaches. The router
is mounted after every other ``/api/v1/connectors`` router, so a fixed path
such as ``/operation-overrides`` keeps its own route.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.routing import Match

from meho_backplane.api.v1 import (
    connector_detail,
    connector_tenant_settings,
    connectors_imported_groups,
    connectors_ingest,
    connectors_target_form,
    operation_overrides,
)
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationGroup
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.operations.ingest.api_schemas import ConnectorListItem
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair as _make_rsa_keypair
from ._oidc_jwt_helpers import mint_token as _mint_token
from ._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from ._oidc_jwt_helpers import public_jwks as _public_jwks

#: A connector only one tenant has: no built-in rows and no class.
_OWN_PRODUCT = "acmeinv"
_OWN_IMPL_ID = "acmeinv-rest"
_OWN_ID = f"{_OWN_IMPL_ID}-1.0"

#: A connector the install has too: a tenant's own copy shadows it.
_SHARED_PRODUCT = "vrli"
_SHARED_IMPL_ID = "vrli-rest"
_SHARED_ID = f"{_SHARED_IMPL_ID}-9.0"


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
    clear_jwks_cache()
    yield
    clear_jwks_cache()


@pytest.fixture
def client() -> Iterator[TestClient]:
    app = FastAPI()
    app.add_middleware(RequestContextMiddleware)
    app.include_router(connectors_ingest.router)
    app.include_router(connector_detail.router)
    yield TestClient(app)


#: One key for the whole file: the JWKS cache keeps the first key of a test.
_KEY = _make_rsa_keypair("kid-connector-detail")


def _get(client: TestClient, path: str, *, tenant_id: uuid.UUID, role: str = "operator") -> Any:
    key = _KEY
    token = _mint_token(key, sub=f"op-{role}", tenant_id=str(tenant_id), tenant_role=role)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        return client.get(path, headers={"Authorization": f"Bearer {token}"})


async def _seed(
    *,
    tenant_id: uuid.UUID | None,
    product: str,
    impl_id: str,
    version: str,
    ops: int = 1,
    enabled: bool = False,
) -> None:
    """One group of *ops* operations of one connector copy."""
    async with get_sessionmaker()() as session:
        group_id = uuid.uuid4()
        session.add(
            OperationGroup(
                id=group_id,
                tenant_id=tenant_id,
                product=product,
                version=version,
                impl_id=impl_id,
                group_key="main",
                name="Main",
                when_to_use="Use it.",
                review_status="enabled" if enabled else "staged",
            )
        )
        for index in range(ops):
            session.add(
                EndpointDescriptor(
                    tenant_id=tenant_id,
                    product=product,
                    version=version,
                    impl_id=impl_id,
                    op_id=f"GET:/api/v1/items/{index}",
                    source_kind="ingested",
                    method="GET",
                    path=f"/api/v1/items/{index}",
                    group_id=group_id,
                    summary=f"Item {index}",
                    is_enabled=enabled,
                )
            )
        await session.commit()


async def _seed_own(tenant_id: uuid.UUID, *, ops: int = 2) -> None:
    await _seed(
        tenant_id=tenant_id, product=_OWN_PRODUCT, impl_id=_OWN_IMPL_ID, version="1.0", ops=ops
    )


# ---------------------------------------------------------------------------
# The answer
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_tenant_reads_its_own_connector(client: TestClient) -> None:
    tenant_id = uuid.uuid4()
    await _seed_own(tenant_id, ops=3)

    response = _get(client, f"/api/v1/connectors/{_OWN_ID}", tenant_id=tenant_id)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["connector_id"] == _OWN_ID
    assert body["product"] == _OWN_PRODUCT
    assert body["tenant_id"] == str(tenant_id)
    assert body["scope"] == "tenant"
    assert body["operation_count"] == 3
    assert body["staged_group_count"] == 1


@pytest.mark.asyncio
async def test_the_answer_is_the_row_of_the_list(client: TestClient) -> None:
    tenant_id = uuid.uuid4()
    await _seed_own(tenant_id)

    listed = _get(client, "/api/v1/connectors", tenant_id=tenant_id)
    one = _get(client, f"/api/v1/connectors/{_OWN_ID}", tenant_id=tenant_id)

    assert listed.status_code == 200, listed.text
    rows = [item for item in listed.json()["items"] if item["connector_id"] == _OWN_ID]
    assert rows == [one.json()]


@pytest.mark.asyncio
async def test_a_connector_of_another_tenant_is_a_404(client: TestClient) -> None:
    owner, other = uuid.uuid4(), uuid.uuid4()
    await _seed_own(owner)
    # The other tenant has a copy of a different connector, so its list is not empty.
    await _seed(tenant_id=other, product="otherinv", impl_id="otherinv-rest", version="1.0")

    response = _get(client, f"/api/v1/connectors/{_OWN_ID}", tenant_id=other)

    assert response.status_code == 404, response.text
    # The text is the one of an id with no connector: it names no tenant.
    assert response.json()["detail"] == f"connector {_OWN_ID!r} not found"
    assert str(owner) not in response.text


@pytest.mark.asyncio
async def test_two_tenants_with_the_same_id_each_see_their_own_copy(client: TestClient) -> None:
    first, second = uuid.uuid4(), uuid.uuid4()
    await _seed_own(first, ops=1)
    await _seed_own(second, ops=4)

    one = _get(client, f"/api/v1/connectors/{_OWN_ID}", tenant_id=first).json()
    two = _get(client, f"/api/v1/connectors/{_OWN_ID}", tenant_id=second).json()

    assert (one["tenant_id"], one["operation_count"]) == (str(first), 1)
    assert (two["tenant_id"], two["operation_count"]) == (str(second), 4)


@pytest.mark.asyncio
async def test_the_tenant_copy_wins_over_the_built_in_one(client: TestClient) -> None:
    tenant_id, other = uuid.uuid4(), uuid.uuid4()
    await _seed(
        tenant_id=None,
        product=_SHARED_PRODUCT,
        impl_id=_SHARED_IMPL_ID,
        version="9.0",
        ops=5,
        enabled=True,
    )
    await _seed(
        tenant_id=tenant_id, product=_SHARED_PRODUCT, impl_id=_SHARED_IMPL_ID, version="9.0", ops=2
    )

    own = _get(client, f"/api/v1/connectors/{_SHARED_ID}", tenant_id=tenant_id).json()
    built_in = _get(client, f"/api/v1/connectors/{_SHARED_ID}", tenant_id=other).json()

    # Calls of the tenant reach its own copy; the built-in one is shadowed.
    assert (own["scope"], own["tenant_id"], own["operation_count"]) == ("tenant", str(tenant_id), 2)
    # A second tenant without its own copy gets the built-in one, never the first tenant's.
    assert (built_in["scope"], built_in["tenant_id"]) == ("builtin", None)
    assert built_in["operation_count"] == 5
    assert built_in["shadowed_by_tenant_scope"] is False


@pytest.mark.asyncio
async def test_an_old_tenant_copy_under_a_former_product_does_not_hide_the_built_in_one(
    client: TestClient,
) -> None:
    tenant_id = uuid.uuid4()
    await _seed(
        tenant_id=None,
        product=_SHARED_PRODUCT,
        impl_id=_SHARED_IMPL_ID,
        version="9.0",
        ops=1,
        enabled=True,
    )
    await _seed(tenant_id=tenant_id, product="vcf-logs", impl_id=_SHARED_IMPL_ID, version="9.0")

    body = _get(client, f"/api/v1/connectors/{_SHARED_ID}", tenant_id=tenant_id).json()

    assert body["scope"] == "builtin"
    assert body["product"] == _SHARED_PRODUCT


# ---------------------------------------------------------------------------
# Edge input and roles
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "connector_id",
    [
        "no-such-connector-1.0",
        "nodash",
        "-",
        "x" * 300,
        "acmeinv-rest-1.0%20",
        "ACMEINV-REST-1.0",
    ],
)
async def test_an_id_with_no_connector_is_a_404(client: TestClient, connector_id: str) -> None:
    tenant_id = uuid.uuid4()
    await _seed_own(tenant_id)

    response = _get(client, f"/api/v1/connectors/{connector_id}", tenant_id=tenant_id)

    assert response.status_code == 404, response.text


@pytest.mark.asyncio
async def test_a_read_only_login_is_refused(client: TestClient) -> None:
    tenant_id = uuid.uuid4()
    await _seed_own(tenant_id)

    response = _get(client, f"/api/v1/connectors/{_OWN_ID}", tenant_id=tenant_id, role="read_only")

    assert response.status_code == 403, response.text
    assert _OWN_PRODUCT not in response.text


def test_a_call_without_a_token_is_refused(client: TestClient) -> None:
    response = client.get(f"/api/v1/connectors/{_OWN_ID}")

    assert response.status_code == 401, response.text


def _item(**changes: Any) -> ConnectorListItem:
    fields: dict[str, Any] = {
        "connector_id": _SHARED_ID,
        "product": _SHARED_PRODUCT,
        "version": "9.0",
        "impl_id": _SHARED_IMPL_ID,
        "tenant_id": None,
        "group_count": 1,
        "staged_group_count": 0,
        "enabled_group_count": 1,
        "disabled_group_count": 0,
        "operation_count": 1,
        "enabled_operation_count": 1,
    }
    return ConnectorListItem(**{**fields, **changes})


def test_the_copy_a_call_reaches_is_picked_whatever_the_order() -> None:
    shadowed = _item(shadowed_by_tenant_scope=True, dispatchable=True)
    unusable = _item(scope="tenant", product="vcf-logs", dispatchable=False)
    reached = _item(scope="tenant", tenant_id=uuid.uuid4(), dispatchable=True)

    for copies in ([shadowed, unusable, reached], [reached, unusable, shadowed]):
        assert connector_detail._the_copy_calls_reach(_SHARED_ID, copies) is reached


def test_a_copy_under_a_former_product_is_picked_last() -> None:
    built_in = _item(dispatchable=False)
    old_copy = _item(scope="tenant", product="vcf-logs", dispatchable=False)

    for copies in ([old_copy, built_in], [built_in, old_copy]):
        assert connector_detail._the_copy_calls_reach(_SHARED_ID, copies) is built_in


# ---------------------------------------------------------------------------
# Fixed paths keep their own routes in the real app
# ---------------------------------------------------------------------------


def _router_of(path: str) -> Any:
    """The router of the first route of the real app that takes ``GET`` *path*."""
    from meho_backplane.main import app

    scope = {
        "type": "http",
        "method": "GET",
        "path": path,
        "root_path": "",
        "path_params": {},
        "headers": [],
        "query_string": b"",
    }
    for route in app.router.routes:
        match, _ = route.matches(scope)
        if match == Match.FULL:
            return getattr(route, "original_router", route)
    return None


@pytest.mark.parametrize(
    ("path", "module"),
    [
        ("/api/v1/connectors/operation-overrides", operation_overrides),
        ("/api/v1/connectors/catalog", connectors_ingest),
        ("/api/v1/connectors/imported-groups", connectors_imported_groups),
        ("/api/v1/connectors/target-form", connectors_target_form),
        ("/api/v1/connectors", connectors_ingest),
        (f"/api/v1/connectors/{_SHARED_ID}/review", connectors_ingest),
        (f"/api/v1/connectors/{_SHARED_ID}/tenant-settings", connector_tenant_settings),
        (f"/api/v1/connectors/{_SHARED_ID}", connector_detail),
    ],
)
def test_each_path_reaches_its_own_router(path: str, module: Any) -> None:
    assert _router_of(path) is module.router
