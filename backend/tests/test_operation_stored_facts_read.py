# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Route tests: ``GET /api/v1/operations/{descriptor_id}`` shows the stored facts.

* An imported operation of a confirmed group shows the nine facts as a
  person confirmed them, and who confirmed the group and when. Own answers
  that differ from MEHO's suggestion show as stored.
* An imported operation of a group nobody confirmed, or in no group, shows
  its empty facts and says the group is not confirmed.
* A built-in operation shows the facts it declares, and an empty fact stays
  empty. It has no group confirmation.
* Another tenant gets ``404`` for a tenant's imported operation, and a
  tenant's confirmation of its own copy does not show on another tenant's
  copy. A Reader gets ``403``, as before.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import datetime
from typing import Any

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from meho_backplane.api.v1.connectors_group_attributes import (
    router as group_attributes_router,
)
from meho_backplane.api.v1.operations import router as operations_router
from meho_backplane.audit import AuditMiddleware
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationGroup
from meho_backplane.middleware import RequestContextMiddleware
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
_CONFIRM = f"/api/v1/connectors/{_CONNECTOR_ID}/groups/{_GROUP}/confirm-attributes"
_FACTS = (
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
#: One signing key for every token: the JWKS cache keeps the first key it sees.
_KEY = _make_rsa_keypair("kid-stored-facts")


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
    app.add_middleware(AuditMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(operations_router)
    app.include_router(group_attributes_router)
    yield TestClient(app)


def _send(
    client: TestClient,
    tenant_id: uuid.UUID,
    method: str,
    path: str,
    *,
    role: str = "tenant_admin",
    body: Any = None,
) -> Any:
    key = _KEY
    token = _mint_token(key, sub=f"op-{role}", tenant_id=str(tenant_id), tenant_role=role)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        return client.request(method, path, headers={"Authorization": f"Bearer {token}"}, json=body)


def _read(client: TestClient, tenant_id: uuid.UUID, descriptor_id: uuid.UUID, **kw: Any) -> Any:
    return _send(client, tenant_id, "GET", f"/api/v1/operations/{descriptor_id}", **kw)


async def _seed_import(
    *, tenant_id: uuid.UUID | None, grouped: bool = True
) -> dict[str, uuid.UUID]:
    """One group (or none) with a GET and a POST imported op; returns ``{op_id: id}``."""
    ids: dict[str, uuid.UUID] = {}
    async with get_sessionmaker()() as session:
        group_id = uuid.uuid4() if grouped else None
        if group_id is not None:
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
        for method in ("GET", "POST"):
            row = EndpointDescriptor(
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
                deletes_at_import=False,
            )
            session.add(row)
            await session.flush()
            ids[row.op_id] = row.id
        await session.commit()
    return ids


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


@pytest.mark.asyncio
async def test_confirmed_group_shows_the_confirmed_facts_and_who_confirmed(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    ids = await _seed_import(tenant_id=tenant)
    # Own answers: the GET is answered as a change, not the suggested read.
    body = {
        "operations": [
            _answer("GET:/items", interrupts_service=True),
            _answer("POST:/items", runs_caller_code=True, cannot_be_undone=True),
        ]
    }
    confirm = _send(client, tenant, "POST", _CONFIRM, body=body)
    assert confirm.status_code == 200, confirm.text

    got = _read(client, tenant, ids["GET:/items"])
    posted = _read(client, tenant, ids["POST:/items"])

    assert got.status_code == 200, got.text
    assert got.json()["facts"] == {
        "effect": "change",
        "credential": "none",
        "changes_rights": False,
        "caller_address": False,
        "cannot_be_undone": False,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": True,
        "deletes": False,
    }
    assert posted.json()["facts"]["runs_caller_code"] is True
    assert posted.json()["facts"]["cannot_be_undone"] is True
    confirmation = got.json()["facts_confirmation"]
    assert confirmation["confirmed"] is True
    assert confirmation["confirmed_by"] == "op-tenant_admin"
    # SQLite drops the time zone; the moment is the one the confirm stored.
    shown_at = datetime.fromisoformat(confirmation["confirmed_at"]).replace(tzinfo=None)
    stored_at = datetime.fromisoformat(confirm.json()["attributes_confirmed_at"])
    assert shown_at == stored_at.replace(tzinfo=None)


@pytest.mark.asyncio
async def test_confirmed_as_suggested_shows_the_suggestion_that_was_stored(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    ids = await _seed_import(tenant_id=tenant)
    confirm = _send(client, tenant, "POST", _CONFIRM, body={"as_suggested": True})
    assert confirm.status_code == 200, confirm.text

    facts = _read(client, tenant, ids["GET:/items"]).json()["facts"]

    assert facts["effect"] == "read"
    assert all(facts[name] is not None for name in _FACTS)


@pytest.mark.asyncio
async def test_unconfirmed_group_shows_empty_facts_and_says_so(client: TestClient) -> None:
    tenant = uuid.uuid4()
    ids = await _seed_import(tenant_id=tenant)

    response = _read(client, tenant, ids["GET:/items"])

    assert response.status_code == 200, response.text
    # The import stores no answer. The credential kind and the caller-address
    # mark come from the op class and the parameter schema, and an empty
    # "changes rights" counts as no for an imported operation (``facts_of``).
    assert response.json()["facts"] == {
        **dict.fromkeys(_FACTS),
        "credential": "none",
        "changes_rights": False,
        "caller_address": False,
    }
    assert response.json()["facts_confirmation"] == {
        "confirmed": False,
        "confirmed_by": None,
        "confirmed_at": None,
    }


@pytest.mark.asyncio
async def test_imported_operation_in_no_group_is_not_confirmed(client: TestClient) -> None:
    tenant = uuid.uuid4()
    ids = await _seed_import(tenant_id=tenant, grouped=False)

    response = _read(client, tenant, ids["POST:/items"])

    assert response.status_code == 200, response.text
    assert response.json()["group_key"] is None
    assert response.json()["facts"]["effect"] is None
    assert response.json()["facts_confirmation"]["confirmed"] is False


@pytest.mark.asyncio
async def test_built_in_operation_shows_its_declared_facts(client: TestClient) -> None:
    async with get_sessionmaker()() as session:
        declared = EndpointDescriptor(
            tenant_id=None,
            product="facts-builtin",
            version="1.x",
            impl_id="facts-builtin",
            op_id="facts.list",
            source_kind="typed",
            handler_ref="tests.facts:list",
            parameter_schema={"type": "object"},
            safety_level="safe",
            requires_approval=False,
            effect="read",
            credential="none",
            changes_rights=False,
            caller_address=False,
            cannot_be_undone=False,
            runs_caller_code=False,
            turns_off_safeguard=False,
            interrupts_service=False,
            deletes=False,
        )
        # A typed operation that leaves out its facts: they stay empty.
        undeclared = EndpointDescriptor(
            tenant_id=None,
            product="facts-builtin",
            version="1.x",
            impl_id="facts-builtin",
            op_id="facts.undeclared",
            source_kind="typed",
            handler_ref="tests.facts:undeclared",
            parameter_schema={"type": "object"},
            safety_level="destructive",
            requires_approval=True,
        )
        session.add_all([declared, undeclared])
        await session.commit()

    tenant = uuid.uuid4()
    shown = _read(client, tenant, declared.id).json()
    empty = _read(client, tenant, undeclared.id).json()

    assert shown["facts"] == {
        "effect": "read",
        "credential": "none",
        **{name: False for name in _FACTS if name not in ("effect", "credential")},
    }
    assert shown["facts_confirmation"] is None
    assert empty["facts"] == dict.fromkeys(_FACTS)
    assert empty["facts_confirmation"] is None


@pytest.mark.asyncio
async def test_another_tenant_gets_no_facts_of_a_tenants_import(client: TestClient) -> None:
    owner, other = uuid.uuid4(), uuid.uuid4()
    ids = await _seed_import(tenant_id=owner)
    assert _send(client, owner, "POST", _CONFIRM, body={"as_suggested": True}).status_code == 200

    response = _read(client, other, ids["GET:/items"])

    assert response.status_code == 404
    assert "facts" not in response.text
    assert "op-tenant_admin" not in response.text


@pytest.mark.asyncio
async def test_a_tenants_confirm_does_not_show_on_another_tenants_copy(
    client: TestClient,
) -> None:
    first, second = uuid.uuid4(), uuid.uuid4()
    await _seed_import(tenant_id=first)
    second_ids = await _seed_import(tenant_id=second)
    assert _send(client, first, "POST", _CONFIRM, body={"as_suggested": True}).status_code == 200

    response = _read(client, second, second_ids["GET:/items"])

    assert response.status_code == 200, response.text
    assert response.json()["facts"]["effect"] is None
    assert response.json()["facts_confirmation"]["confirmed"] is False


@pytest.mark.asyncio
async def test_reader_and_operator_cannot_read_the_facts(client: TestClient) -> None:
    tenant = uuid.uuid4()
    ids = await _seed_import(tenant_id=tenant)

    for role in ("read_only", "operator"):
        response = _read(client, tenant, ids["GET:/items"], role=role)
        assert response.status_code == 403, role
        assert "facts" not in response.text
