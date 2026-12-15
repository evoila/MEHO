# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for :mod:`meho_backplane.api.v1.operations`.

Coverage matrix (G0.6-T8 / Task #399):

* ``GET /api/v1/operations/groups`` returns the same payload shape as the
  meta-tool; unauthenticated -> 401.
* ``GET /api/v1/operations/search`` rejects ``limit > 50`` at the
  Pydantic Query layer.
* ``POST /api/v1/operations/call`` (and ``/preview``) return the dispatcher's
  OperationResult envelope on the response body; **every target-failure
  mode** — absent / empty / empty-object / wrong JSON type / unresolvable
  name (string or dict shape) — rides that envelope (200 +
  ``extras.error_code`` ∈ {``target_required``, ``target_invalid_type``,
  ``no_target``}), invariant across typed connectors (#136 + #2110).
* ``GET /api/v1/operations/{descriptor_id}`` is gated on
  ``tenant_admin``; an OPERATOR-role token returns 403. A descriptor
  that doesn't exist returns 404.

The route tests use the shared OIDC helpers (``_oidc_jwt_helpers``) to
mint Bearer tokens through the real ``verify_jwt_and_bind`` chain --
same shape ``test_api_v1_targets`` does. The chassis settings
(KEYCLOAK_*, VAULT_*) come from the per-file ``_settings_env`` fixture.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient

import meho_backplane.operations.result_query as result_query_core
from meho_backplane.api.v1.operations import router as operations_router
from meho_backplane.audit import AuditMiddleware
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.connectors.base import Connector, ConnectorResourceNotFoundError
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationGroup
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._errors import result_connector_not_found
from meho_backplane.operations.result_query import MAX_LIMIT
from meho_backplane.settings import RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES, get_settings
from tests._result_store_helpers import MemoryResultStore

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import (
    DEFAULT_TENANT_ID,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._step_lists import own_step_lists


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
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _isolated_jwks_cache() -> Iterator[None]:
    clear_jwks_cache()
    yield
    clear_jwks_cache()


@pytest.fixture(autouse=True)
def _empty_connector_registry() -> Iterator[None]:
    clear_registry()
    reset_dispatcher_caches()
    yield
    clear_registry()
    reset_dispatcher_caches()


@pytest.fixture
def stub_embedding_service(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384

    def _fake() -> AsyncMock:
        return service

    monkeypatch.setattr(
        "meho_backplane.operations._search.get_embedding_service",
        _fake,
    )
    return service


def _build_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(AuditMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(operations_router)
    return app


@pytest.fixture
def client() -> Iterator[TestClient]:
    yield TestClient(_build_app())


def _operator_token(key: Any, tenant_id: str = DEFAULT_TENANT_ID) -> str:
    return mint_token(key, sub="op-1", tenant_role=TenantRole.OPERATOR.value, tenant_id=tenant_id)


def _admin_token(key: Any, tenant_id: str = DEFAULT_TENANT_ID) -> str:
    return mint_token(
        key,
        sub="admin-1",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=tenant_id,
    )


async def _seed_group(
    *,
    product: str = "vault",
    version: str = "1.x",
    impl_id: str = "vault",
    group_key: str = "kv",
    name: str = "KV",
    when_to_use: str = "use this.",
) -> uuid.UUID:
    sessionmaker = get_sessionmaker()
    group_id = uuid.uuid4()
    async with sessionmaker() as s, s.begin():
        s.add(
            OperationGroup(
                id=group_id,
                tenant_id=None,
                product=product,
                version=version,
                impl_id=impl_id,
                group_key=group_key,
                name=name,
                when_to_use=when_to_use,
                review_status="enabled",
            )
        )
    return group_id


async def _seed_descriptor(
    *,
    op_id: str,
    summary: str = "Read.",
    description: str = "reads a secret.",
    tenant_id: uuid.UUID | None = None,
    group_id: uuid.UUID | None = None,
    llm_instructions: dict[str, Any] | None = None,
    parameter_schema: dict[str, Any] | None = None,
) -> uuid.UUID:
    sessionmaker = get_sessionmaker()
    descriptor_id = uuid.uuid4()
    async with sessionmaker() as s, s.begin():
        s.add(
            EndpointDescriptor(
                id=descriptor_id,
                tenant_id=tenant_id,
                product="vault",
                version="1.x",
                impl_id="vault",
                op_id=op_id,
                source_kind="typed",
                method=None,
                path=None,
                handler_ref="tests.test_api_v1_operations._noop_handler",
                summary=summary,
                description=description,
                group_id=group_id,
                tags=[],
                parameter_schema=parameter_schema or {"type": "object"},
                response_schema=None,
                llm_instructions=llm_instructions,
                safety_level="safe",
                requires_approval=False,
                is_enabled=True,
                embedding=None,
                custom_description=None,
                custom_notes=None,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
        )
    return descriptor_id


async def _noop_handler(
    operator: Any,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Stand-in handler used in dispatcher round-trips from the route tests."""
    return {"echo": params}


# ---------------------------------------------------------------------------
# GET /api/v1/operations/groups
# ---------------------------------------------------------------------------


def test_get_groups_requires_authentication(client: TestClient) -> None:
    """No Bearer header -> 401."""
    response = client.get("/api/v1/operations/groups?connector_id=vault-1.x")
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_get_groups_returns_meta_tool_payload(
    client: TestClient,
    stub_embedding_service: AsyncMock,
) -> None:
    """The route returns the same shape :func:`list_operation_groups` produces."""
    await _seed_group(group_key="kv", name="KV v2", when_to_use="use for kv.")

    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/groups?connector_id=vault-1.x",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200
    body = response.json()
    assert body["connector_id"] == "vault-1.x"
    assert any(g["group_key"] == "kv" for g in body["groups"])


def test_get_groups_unknown_connector_returns_404(client: TestClient) -> None:
    """G0.8-T5: an unknown connector_id is a 404 (was a misleading 200 []).

    The empty-200 conflated "unknown connector" with "known connector,
    no enabled groups" — a real dogfood evaluator concluded the catalog
    was empty when 40 descriptors existed; the id was just mis-shaped.
    """
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/groups?connector_id=ghost-9.9",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 404
    detail = response.json()["detail"]
    assert "ghost-9.9" in detail
    assert "<impl_id>-<version>" in detail


def test_get_groups_bare_product_name_returns_404(client: TestClient) -> None:
    """AC: a bare product slug (`vault`) names no connector -> 404, not 200 []."""
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/groups?connector_id=vault",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 404
    assert "vault" in response.json()["detail"]


class _GhostRestConnector(Connector):
    """v2-registered class whose ``connector_id`` round-trips losslessly.

    ``ghost-rest-9.0`` → ``(product="ghost", version="9.0",
    impl_id="ghost-rest")``. No DB rows seeded → State-0.5
    registered-but-not-ingested (#1482).
    """

    product = "ghost"
    version = "9.0"
    impl_id = "ghost-rest"

    async def fingerprint(self, target, operator=None):  # type: ignore[no-untyped-def]
        raise NotImplementedError

    async def probe(self, target):  # type: ignore[no-untyped-def]
        raise NotImplementedError

    async def execute(self, target, op_id, params):  # type: ignore[no-untyped-def]
        raise NotImplementedError


def test_get_groups_registered_not_ingested_returns_typed_404(client: TestClient) -> None:
    """#1482: a registered-but-0-row connector → 404 with a typed detail.

    The detail is a structured object carrying
    ``reason="connector_not_ingested"`` and the ``meho connector ingest …``
    next_step hint — distinct from the plain-string detail an *unknown*
    connector_id returns, so the two 404s stay distinguishable on REST.
    """
    register_connector_v2(
        product="ghost",
        version="9.0",
        impl_id="ghost-rest",
        cls=_GhostRestConnector,
    )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/groups?connector_id=ghost-rest-9.0",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 404
    detail = response.json()["detail"]
    assert isinstance(detail, dict)
    assert detail["reason"] == "connector_not_ingested"
    assert detail["connector_id"] == "ghost-rest-9.0"
    assert detail["next_step"] is not None
    assert "ingest" in detail["next_step"]["verb"]


@pytest.mark.asyncio
async def test_get_groups_known_connector_zero_enabled_returns_empty_200(
    client: TestClient,
) -> None:
    """Regression guard: a KNOWN connector with no *enabled* groups still
    returns 200 [] — the "meaningful empty" case must be preserved."""
    # A staged (not enabled) group makes the connector known-as-data
    # while leaving zero enabled groups for the operator to see.
    await _seed_group(group_key="staged")
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s, s.begin():
        # Flip the seeded group to a non-enabled review status so the
        # connector exists but exposes no enabled groups.
        from sqlalchemy import update

        await s.execute(
            update(OperationGroup)
            .where(OperationGroup.group_key == "staged")
            .values(review_status="staged")
        )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/groups?connector_id=vault-1.x",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200
    # G0.18-T5 #1358 — `next_cursor: null` is the documented "end of
    # listing" sentinel under keyset pagination on `group_key`.
    assert response.json() == {
        "connector_id": "vault-1.x",
        "groups": [],
        "next_cursor": None,
    }


# ---------------------------------------------------------------------------
# GET /api/v1/operations/search
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_search_returns_hits(
    client: TestClient,
    stub_embedding_service: AsyncMock,
) -> None:
    """A query against a seeded descriptor returns a ranked hit."""
    await _seed_descriptor(op_id="vault.kv.read", summary="Read a secret.")
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/search?connector_id=vault-1.x&query=read",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200
    body = response.json()
    assert len(body["hits"]) == 1
    assert body["hits"][0]["op_id"] == "vault.kv.read"
    assert "query_duration_ms" in body


@pytest.mark.asyncio
async def test_get_search_canonical_q_returns_hits(
    client: TestClient,
    stub_embedding_service: AsyncMock,
) -> None:
    """The canonical ``q`` free-text param (#1854) drives the search like ``query``."""
    await _seed_descriptor(op_id="vault.kv.read", summary="Read a secret.")
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/search?connector_id=vault-1.x&q=read",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200
    assert response.json()["hits"][0]["op_id"] == "vault.kv.read"


def test_get_search_missing_query_returns_422(client: TestClient) -> None:
    """Neither ``q`` nor the deprecated ``query`` supplied -> typed 422 (#1854)."""
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/search?connector_id=vault-1.x",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 422
    assert "missing_query" in response.json()["detail"]


def test_get_search_q_and_query_conflict_returns_422(client: TestClient) -> None:
    """``q`` and the deprecated ``query`` disagreeing is a 422, not a silent pick (#1854)."""
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/search?connector_id=vault-1.x&q=read&query=write",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 422
    assert "ambiguous_free_text_filter" in response.json()["detail"]


def test_get_search_unknown_connector_returns_404(client: TestClient) -> None:
    """AC: /search behaves identically to /groups for an unknown connector."""
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/search?connector_id=ghost-9.9&query=read",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 404
    assert "ghost-9.9" in response.json()["detail"]


@pytest.mark.asyncio
async def test_get_search_known_connector_no_match_returns_empty_200(
    client: TestClient,
    stub_embedding_service: AsyncMock,
) -> None:
    """AC: a KNOWN connector with no matching ops returns 200 with [] hits
    (the known-empty case, distinct from unknown→404)."""
    # Connector is known-as-data (a seeded group) but has no descriptors,
    # so the query matches nothing.
    await _seed_group(group_key="kv")
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/search?connector_id=vault-1.x&query=nonexistent",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200
    assert response.json()["hits"] == []


def test_get_search_rejects_limit_over_50(client: TestClient) -> None:
    """``limit=51`` violates the Pydantic Query ``le=50`` constraint -> 422."""
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/search?connector_id=vault-1.x&query=read&limit=51",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 422


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("admin", "expect_scores"),
    [(False, False), (True, True)],
)
async def test_get_search_scores_only_for_admin_opt_in(
    client: TestClient,
    stub_embedding_service: AsyncMock,
    admin: bool,
    expect_scores: bool,
) -> None:
    """#3668: ``include_scores`` adds ranking scores only for a tenant_admin."""
    await _seed_descriptor(op_id="vault.kv.read", summary="Read a secret.")
    key = make_rsa_keypair("kid-A")
    token = _admin_token(key) if admin else _operator_token(key)
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/search?connector_id=vault-1.x&q=read&include_scores=true",
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 200
    hit = response.json()["hits"][0]
    assert ("fused_score" in hit) is expect_scores
    assert ("bm25_score" in hit) is expect_scores
    assert ("cosine_score" in hit) is expect_scores


@pytest.mark.asyncio
async def test_get_search_exact_op_returns_contract(client: TestClient) -> None:
    """#3668: ``op_id`` returns one call contract; no ``q`` needed."""
    await _seed_descriptor(op_id="vault.kv.read", summary="Read a secret.")
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/search?connector_id=vault-1.x&op_id=vault.kv.read",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200
    body = response.json()
    assert "hits" not in body
    assert body["operation"]["op_id"] == "vault.kv.read"
    assert body["operation"]["parameter_schema"] == {"type": "object"}


@pytest.mark.asyncio
async def test_get_search_exact_op_unknown_op_returns_structured_404(
    client: TestClient,
) -> None:
    """#3668: an unknown op on a known connector is a 404 with ``reason=unknown_op``."""
    await _seed_descriptor(op_id="vault.kv.read")
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            "/api/v1/operations/search?connector_id=vault-1.x&op_id=vault.nope",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 404
    detail = response.json()["detail"]
    assert detail["reason"] == "unknown_op"
    assert detail["op_id"] == "vault.nope"
    assert detail["connector_id"] == "vault-1.x"


# ---------------------------------------------------------------------------
# POST /api/v1/operations/call
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("surface", ["call", "preview"])
@pytest.mark.parametrize(
    ("connector_id", "op_id"),
    [
        ("vault-1.x", "vault.kv.read"),
        ("bind9-ssh-9.x", "bind9.zone.list"),
        ("gcloud-rest-1.0", "gcloud.about"),
    ],
    ids=["vault", "bind9", "gcloud"],
)
@pytest.mark.parametrize(
    ("target_value", "expected_code"),
    [
        ("", "target_required"),
        ({}, "target_required"),
        (12345, "target_invalid_type"),
        ("nonexistent-target", "no_target"),
        ({"name": "nonexistent-target"}, "no_target"),
    ],
    ids=[
        "empty_string",
        "empty_object",
        "wrong_json_type",
        "nonexistent_string",
        "nonexistent_dict",
    ],
)
def test_target_failure_rides_envelope(
    client: TestClient,
    surface: str,
    connector_id: str,
    op_id: str,
    target_value: object,
    expected_code: str,
) -> None:
    """#136 + #2110: every supplied-target failure mode on ``/call`` +
    ``/preview`` is a 200 dispatcher envelope with a switch-able
    ``extras.error_code`` — not a 400 (empty/empty-object), 422 (wrong JSON
    type), or 404 (unresolvable name). The sixth mode — ``target`` absent —
    is covered by
    ``test_post_call_absent_target_rides_target_required_envelope``.

    A consumer error-handler is a single switch on ``extras.error_code``:
    no HTTP-code branching, no ``detail``-shape parsing. ``/call`` and
    ``/preview`` behave identically, and the behavior is invariant across
    typed connectors (the #2110 cross-connector matrix: target handling
    lives in the shared meta-tool seam, ahead of any connector dispatch).
    """
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            f"/api/v1/operations/{surface}",
            json={
                "connector_id": connector_id,
                "op_id": op_id,
                "target": target_value,
                "params": {},
            },
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "error"
    assert body["extras"]["error_code"] == expected_code
    if expected_code == "no_target":
        # Information-equivalent to the old 404 body: near-miss candidates ride
        # the envelope so the consumer keeps them without a 404 to parse.
        assert isinstance(body["extras"]["matches"], list)


@pytest.mark.parametrize("surface", ["call", "preview"])
@pytest.mark.parametrize(
    ("target_value", "expected_type"),
    [
        (12345, "integer"),
        (12.5, "number"),
        (True, "boolean"),
        ([{"name": "x"}], "array"),
    ],
    ids=["integer", "number", "boolean", "array"],
)
def test_target_wrong_json_type_rides_target_invalid_type_envelope(
    client: TestClient,
    surface: str,
    target_value: object,
    expected_type: str,
) -> None:
    """#2110 Option A: a wrong-JSON-typed ``target`` no longer 422s — it rides
    the envelope as ``target_invalid_type``, with the offending JSON-type name
    in ``extras.received_type`` so an agent can name what it sent. The body
    models keep the documented ``string | object | null`` OpenAPI schema
    (codegen unchanged) while the runtime accepts any JSON value.
    """
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            f"/api/v1/operations/{surface}",
            json={
                "connector_id": "vault-1.x",
                "op_id": "vault.kv.read",
                "target": target_value,
                "params": {},
            },
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "error"
    assert body["error"].startswith("target_invalid_type:")
    assert body["extras"]["error_code"] == "target_invalid_type"
    assert body["extras"]["received_type"] == expected_type


@pytest.mark.parametrize("surface", ["call", "preview"])
def test_openapi_description_documents_uniform_target_envelope(surface: str) -> None:
    """#2110 AC: the published OpenAPI description matches the implemented
    behavior — it names every target-failure ``error_code`` (including the
    new ``target_invalid_type``), states the HTTP-200 envelope contract, and
    no longer claims a target-shaped 422 boundary.
    """
    app = _build_app()
    spec = app.openapi()
    raw = spec["paths"][f"/api/v1/operations/{surface}"]["post"]["description"]
    # Docstrings hard-wrap at the line width; collapse whitespace so the
    # assertions match phrases across line breaks.
    description = " ".join(raw.split())
    for code in ("target_required", "target_invalid_type", "no_target", "ambiguous_target"):
        assert code in description
    assert "HTTP 200" in description
    assert "422" not in description


@pytest.mark.asyncio
async def test_post_call_absent_target_rides_target_required_envelope(
    client: TestClient,
) -> None:
    """#136 mode 1 (unchanged): a target-requiring op invoked with ``target`` absent
    returns the ``target_required`` envelope through the route (200), not a 4xx.

    Seeds a self-first (connector-bound) typed op — ``target=None`` short-circuits
    to ``target_required`` at connector resolution (the dispatcher path proven by
    ``test_dispatch_self_first_handler_no_target_returns_target_required``); this
    asserts the route surfaces it as the envelope, consistent with the other
    resolution failures.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s, s.begin():
        s.add(
            EndpointDescriptor(
                id=uuid.uuid4(),
                tenant_id=None,  # global row — found for any operator's tenant
                product="ghost",
                version="9.0",
                impl_id="ghost-rest",
                op_id="ghost.self.first",
                source_kind="typed",
                method=None,
                path=None,
                # self-first handler: first param is ``self`` → requires a target.
                handler_ref="tests.test_api_v1_operations._GhostRestConnector.execute",
                summary="Self-first op.",
                description="Requires a target to bind its connector instance.",
                group_id=None,
                tags=[],
                parameter_schema={"type": "object"},
                response_schema=None,
                llm_instructions=None,
                safety_level="safe",
                requires_approval=False,
                is_enabled=True,
                embedding=None,
                custom_description=None,
                custom_notes=None,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
        )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/call",
            json={
                "connector_id": "ghost-rest-9.0",
                "op_id": "ghost.self.first",
                "target": None,
                "params": {},
            },
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "error"
    assert body["extras"]["error_code"] == "target_required"


def test_post_call_refuses_undeliverable_receipt_before_dispatch(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#3641: an op_id whose receipt cannot fit the wire ceiling never runs.

    The ceiling is set to its floor. A 256-character non-ASCII op_id is
    escaped twice in the MCP text block, so even the receipt of a completed
    run would be over the ceiling. The REST twin shares ``call_operation``,
    so it returns the same ``receipt_too_large`` envelope (HTTP 200, the
    dispatcher contract) and the dispatcher is never called.
    """
    monkeypatch.setenv(
        "RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES", str(RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES)
    )
    get_settings.cache_clear()
    dispatch_mock = AsyncMock()
    monkeypatch.setattr("meho_backplane.operations.meta_tools.dispatch", dispatch_mock)
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/call",
            json={
                "connector_id": "ghost-rest-9.0",
                "op_id": "\u00e9" * 256,
                "target": None,
                "params": {},
            },
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "error"
    assert body["extras"]["error_code"] == "receipt_too_large"
    assert body["extras"]["receipt_bytes"] > RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES
    assert body["extras"]["delivery_max_bytes"] == RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES
    assert body["audit_id"] is None
    assert "did not run" in body["error"]
    dispatch_mock.assert_not_awaited()


@pytest.mark.asyncio
async def test_post_call_unknown_op_returns_200_with_error_envelope(client: TestClient) -> None:
    """The dispatcher's structured-error envelope rides on a 200 body."""
    await _seed_descriptor(op_id="vault.kv.read")
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/call",
            json={
                "connector_id": "vault-1.x",
                "op_id": "vault.does.not.exist",
                "target": None,
                "params": {},
            },
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "error"
    assert body["error"].startswith("unknown_op:")


def test_post_call_not_found_result_rides_200_envelope(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#3653: a missing resource is a ``not_found`` envelope on HTTP 200.

    When a typed op raises ``ConnectorResourceNotFoundError`` (for example
    ``vmware.vm.info`` with a VM name that does not exist), the dispatcher
    returns the structured ``not_found`` result. The route delivers it the
    same way as every other dispatcher result: HTTP 200 with the envelope
    in the body. The HTTP code never says 404 here; callers read
    ``status`` and ``extras.error_code``.
    """
    missing = ConnectorResourceNotFoundError(
        ["missing-vm"], "vmware.vm.info: no VM named 'missing-vm'"
    )
    dispatch_mock = AsyncMock(
        return_value=result_connector_not_found("vmware.vm.info", missing, duration_ms=1.0)
    )
    monkeypatch.setattr("meho_backplane.operations.meta_tools.dispatch", dispatch_mock)
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/call",
            json={
                "connector_id": "vmware-rest-9.0",
                "op_id": "vmware.vm.info",
                "target": None,
                "params": {"name": "missing-vm"},
            },
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "not_found"
    assert body["error"].startswith("not_found:")
    assert body["extras"]["error_code"] == "not_found"
    assert body["extras"]["resource_id"] == "missing-vm"
    dispatch_mock.assert_awaited_once()
    assert dispatch_mock.await_args.kwargs["op_id"] == "vmware.vm.info"


def test_post_call_never_marks_a_web_session(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#3980: a REST call with a person's token is never a web interface call.

    Only the web interface session counts as a person. A token claim, a
    header or a body field cannot turn the flag on, so the call follows the
    token rule (only ``safe`` operations run at once).
    """
    missing = ConnectorResourceNotFoundError(["x"], "stub: not found")
    dispatch_mock = AsyncMock(
        return_value=result_connector_not_found("vmware.vm.info", missing, duration_ms=1.0)
    )
    monkeypatch.setattr("meho_backplane.operations.meta_tools.dispatch", dispatch_mock)
    key = make_rsa_keypair("kid-A")
    token = mint_token(
        key,
        sub="op-1",
        tenant_role=TenantRole.OPERATOR.value,
        extra_claims={"web_session": True},
    )
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/call",
            json={
                "connector_id": "vmware-rest-9.0",
                "op_id": "vmware.vm.info",
                "target": None,
                "params": {"name": "x"},
            },
            headers={"Authorization": f"Bearer {token}", "Web-Session": "true"},
        )
    assert response.status_code == 200, response.text
    dispatch_mock.assert_awaited_once()
    operator = dispatch_mock.await_args.kwargs["operator"]
    assert operator.principal_kind.value == "user"
    assert operator.web_session is False


@pytest.mark.asyncio
async def test_post_call_rate_limited_rides_200_envelope(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#3500: a rate-limited dispatch is a ``rate_limited`` envelope on HTTP 200.

    The real dispatcher runs with the per-principal rate limit forced over
    its cap. The route keeps the #136/#2110 always-200 contract: no HTTP
    429 on ``/call``. The agent's back-off signal is the envelope itself,
    ``status="rate_limited"`` with ``extras.retry_after_seconds``.
    """
    import meho_backplane.operations.dispatcher as dispatcher

    await _seed_descriptor(op_id="vault.kv.read")
    monkeypatch.setattr(dispatcher, "resolve_dispatch_rate_limit", lambda s, t: 5)
    monkeypatch.setattr(dispatcher, "check_dispatch_rate_limit", AsyncMock(return_value=30))
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/call",
            json={
                "connector_id": "vault-1.x",
                "op_id": "vault.kv.read",
                "target": None,
                "params": {},
            },
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "rate_limited", body
    assert body["extras"]["error_code"] == "rate_limited"
    assert body["extras"]["retry_after_seconds"] == 30


@pytest.mark.asyncio
async def test_post_call_invalid_params_rides_enriched_envelope(client: TestClient) -> None:
    """#3669: REST returns the same enriched ``invalid_params`` entries.

    The route returns the dispatcher's ``OperationResult`` as is, so each
    ``validation_errors`` entry carries ``path``, ``validator``,
    ``expected`` and ``remediation``, plus the ``validation_errors_suppressed``
    count. The CLI prints ``extras`` verbatim, so it shows the same keys.
    """
    await _seed_descriptor(
        op_id="vault.kv.read",
        parameter_schema={
            "type": "object",
            "properties": {"version": {"type": "integer"}},
            "additionalProperties": False,
        },
    )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/call",
            json={
                "connector_id": "vault-1.x",
                "op_id": "vault.kv.read",
                "target": None,
                "params": {"version": "not-a-number"},
            },
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "error"
    assert body["extras"]["error_code"] == "invalid_params"
    assert body["extras"]["validation_errors"] == [
        {
            "path": "$.version",
            "validator": "type",
            "expected": "type: integer",
            "remediation": "send a value of type integer at this path",
        }
    ]
    assert body["extras"]["validation_errors_suppressed"] == 0
    assert "not-a-number" not in response.text


@pytest.mark.asyncio
async def test_post_call_accepts_bare_string_target(
    client: TestClient, stub_embedding_service: AsyncMock
) -> None:
    """G0.13-T2 #1132: ``target: "<name>"`` passes Pydantic body validation.

    The REST body's :class:`CallOperationBody` was widened from
    ``dict | None`` to ``str | dict | None``. A bare-string target must
    not surface as 422 (Pydantic body rejection). With a real target
    row seeded under the operator's tenant, the bare-string form
    reaches the dispatcher and returns the same structured-error
    envelope the dict form would (``unknown_op`` for the fake op_id).
    Both shapes round-trip to the same dispatch -- the acceptance
    criterion for this task.
    """
    from meho_backplane.db.models import Target as TargetORM

    sessionmaker = get_sessionmaker()
    target_id = uuid.uuid4()
    async with sessionmaker() as s, s.begin():
        s.add(
            TargetORM(
                id=target_id,
                tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
                name="vault-a",
                aliases=[],
                product="vault",
                host="vault.example.com",
                port=8200,
                fqdn=None,
                secret_ref=None,
                auth_model="shared_service_account",
                vpn_required=False,
                extras={},
                notes=None,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
        )
    await _seed_descriptor(op_id="vault.kv.read")

    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/call",
            json={
                "connector_id": "vault-1.x",
                "op_id": "vault.does.not.exist",
                "target": "vault-a",
                "params": {},
            },
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    # 200 with a structured-error envelope; the body layer did not 422
    # and the resolver found the seeded target by name.
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "error"
    assert body["extras"]["error_code"] == "unknown_op"


# ---------------------------------------------------------------------------
# GET /api/v1/operations/{descriptor_id}
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_descriptor_returns_full_row_for_admin(
    client: TestClient,
) -> None:
    """An admin token sees the full descriptor incl. ``llm_instructions``."""
    descriptor_id = await _seed_descriptor(
        op_id="vault.kv.read",
        llm_instructions={"when_to_call": "use after search."},
    )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            f"/api/v1/operations/{descriptor_id}",
            headers={"Authorization": f"Bearer {_admin_token(key)}"},
        )
    assert response.status_code == 200
    body = response.json()
    assert body["op_id"] == "vault.kv.read"
    assert body["llm_instructions"] == {"when_to_call": "use after search."}


def test_get_descriptor_requires_admin_role(client: TestClient) -> None:
    """An operator-role token gets 403 on the descriptor inspection route."""
    descriptor_id = uuid.uuid4()
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            f"/api/v1/operations/{descriptor_id}",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 403


def test_get_descriptor_unknown_id_returns_404(client: TestClient) -> None:
    """A descriptor id that doesn't exist returns 404."""
    descriptor_id = uuid.uuid4()
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.get(
            f"/api/v1/operations/{descriptor_id}",
            headers={"Authorization": f"Bearer {_admin_token(key)}"},
        )
    assert response.status_code == 404


# ---------------------------------------------------------------------------
# POST /api/v1/operations/result-query  (#3179 — REST parity for result_query)
# ---------------------------------------------------------------------------


@pytest.fixture
def fake_result_store(monkeypatch: pytest.MonkeyPatch) -> MemoryResultStore:
    """Replace the production store getter (on the shared core) with a fake."""
    store = MemoryResultStore()
    monkeypatch.setattr(result_query_core, "get_result_handle_store", lambda: store)
    return store


def test_post_result_query_requires_authentication(client: TestClient) -> None:
    """No Bearer header -> 401 (before any handle lookup)."""
    response = client.post(
        "/api/v1/operations/result-query",
        json={"handle_id": str(uuid.uuid4())},
    )
    assert response.status_code == 401


def test_post_result_query_returns_window_beyond_inline_sample(
    client: TestClient,
    fake_result_store: MemoryResultStore,
) -> None:
    """A >50-row spilled set is fully retrievable over REST by paging.

    The REST twin of ``test_result_query_returns_window_beyond_inline_sample``
    in the MCP tool suite: rows past the inline sample and the tail are both
    reachable, and the envelope carries the same metadata keys.
    """
    handle = uuid.uuid4()
    rows = [{"i": i, "name": f"row-{i}"} for i in range(60)]
    fake_result_store.seed(
        tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
        operator_sub="op-1",
        handle_id=handle,
        rows=rows,
    )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(handle), "offset": 5, "limit": 50},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
        assert response.status_code == 200
        body = response.json()
        assert body["handle_id"] == str(handle)
        assert body["total_rows"] == 60
        assert body["returned_rows"] == 50
        assert body["truncated"] is False
        assert [r["i"] for r in body["rows"]] == list(range(5, 55))

        # The tail (rows 55..59) is reachable too — the full set, not a sample.
        tail = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(handle), "offset": 55, "limit": 50},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert tail.status_code == 200
    assert [r["i"] for r in tail.json()["rows"]] == list(range(55, 60))


def test_post_result_query_defaults_offset_and_limit(
    client: TestClient,
    fake_result_store: MemoryResultStore,
) -> None:
    """Omitting offset/limit windows [0:50] — the documented defaults."""
    handle = uuid.uuid4()
    rows = [{"i": i} for i in range(120)]
    fake_result_store.seed(
        tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
        operator_sub="op-1",
        handle_id=handle,
        rows=rows,
    )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(handle)},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200
    body = response.json()
    assert body["offset"] == 0
    assert body["limit"] == 50
    assert body["returned_rows"] == 50
    assert [r["i"] for r in body["rows"]] == list(range(50))


def test_post_result_query_paging_over_budget_returns_422(
    client: TestClient,
    fake_result_store: MemoryResultStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A paging window over the byte budget -> 422 with reason=output_too_large.

    The REST twin of the MCP tool's recoverable over-budget error and the same
    shape as the query branch's over-budget 422 (#3387).
    """
    monkeypatch.setenv("RESULT_QUERY_MAX_OUTPUT_BYTES", "2048")
    get_settings.cache_clear()
    handle = uuid.uuid4()
    rows = [{"i": i, "blob": "x" * 5000} for i in range(50)]
    fake_result_store.seed(
        tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
        operator_sub="op-1",
        handle_id=handle,
        rows=rows,
    )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(handle), "offset": 0, "limit": 50},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 422
    detail = response.json()["detail"]
    assert detail["reason"] == "output_too_large"
    # Paging remediation names a smaller `limit`, not `select` / `filter`.
    assert "limit" in detail["message"].lower()


def _nested_app_row(i: int, pad: int = 0) -> dict[str, Any]:
    """One row shaped like a full nested object (metadata / spec / status)."""
    return {
        "metadata": {"name": f"app-{i}", "namespace": "apps", "labels": {"team": "a"}},
        "spec": {
            "source": {"repoURL": "https://example.invalid/repo.git", "path": f"apps/{i}"},
            "destination": {"namespace": f"ns-{i}"},
        },
        "status": {
            "sync": {"status": "Synced"},
            "health": {"status": "Healthy"},
            "resources": [{"kind": "Deployment", "name": f"d-{i}", "note": "x" * pad}],
        },
    }


def test_post_result_query_default_page_returns_nested_object_rows(
    client: TestClient,
    fake_result_store: MemoryResultStore,
) -> None:
    """A collection of deeply nested objects pages back on the default page (#3704).

    No offset, no limit, no query: the 43 nested rows come back verbatim.
    """
    handle = uuid.uuid4()
    rows = [_nested_app_row(i) for i in range(43)]
    fake_result_store.seed(
        tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
        operator_sub="op-1",
        handle_id=handle,
        rows=rows,
    )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(handle)},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 200
    body = response.json()
    assert body["returned_rows"] == 43
    assert body["total_rows"] == 43
    assert body["rows"] == rows


def test_post_result_query_default_page_too_large_nested_rows_says_how_to_read(
    client: TestClient,
    fake_result_store: MemoryResultStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Over-budget nested rows on the default page get a readable 422 (#3704).

    ``detail`` is an object with ``reason`` and ``message``. The message names
    the shape (large nested objects), the largest ``limit`` that fits, and the
    top-level fields a ``select`` query can return.
    """
    monkeypatch.setenv("RESULT_QUERY_MAX_OUTPUT_BYTES", "20000")
    get_settings.cache_clear()
    handle = uuid.uuid4()
    rows = [_nested_app_row(i, pad=1500) for i in range(43)]
    fake_result_store.seed(
        tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
        operator_sub="op-1",
        handle_id=handle,
        rows=rows,
    )
    fit = max(
        n
        for n in range(1, 44)
        if len(json.dumps(rows[:n], separators=(",", ":")).encode()) <= 20000
    )
    assert 1 < fit < 43
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(handle)},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
        assert response.status_code == 422
        detail = response.json()["detail"]
        assert detail["reason"] == "output_too_large"
        message = detail["message"]
        assert "large nested objects" in message
        assert f"set `limit` to {fit}" in message
        assert f"`offset` {fit}" in message
        assert "metadata, spec, status" in message

        # Following the advice works.
        retry = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(handle), "limit": fit},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert retry.status_code == 200
    assert retry.json()["rows"] == rows[:fit]


def test_post_result_query_over_wire_ceiling_returns_422(
    client: TestClient,
    fake_result_store: MemoryResultStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A read under the row budget but over the wire ceiling -> 422 (#3641).

    ``detail.reason`` is ``output_too_large`` and ``detail.delivery`` is
    ``unavailable``: the read was refused whole, not cut.
    """
    monkeypatch.setenv("RESULT_QUERY_RESPONSE_WIRE_MAX_BYTES", "1024")
    get_settings.cache_clear()
    handle = uuid.uuid4()
    fake_result_store.seed(
        tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
        operator_sub="op-1",
        handle_id=handle,
        rows=[{"i": i, "note": 'a "quoted" value'} for i in range(40)],
    )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(handle), "offset": 0, "limit": 40},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 422
    detail = response.json()["detail"]
    assert detail["reason"] == "output_too_large"
    assert detail["delivery"] == "unavailable"
    assert "1024-byte delivery limit" in detail["message"]


def test_post_result_query_unknown_handle_returns_typed_404(
    client: TestClient,
    fake_result_store: MemoryResultStore,
) -> None:
    """An unknown/expired handle -> 404 with reason=handle_not_found.

    The REST twin of the MCP tool's recoverable ``-32602`` /
    ``data.reason=handle_not_found`` miss.
    """
    handle = uuid.uuid4()
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(handle)},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 404
    detail = response.json()["detail"]
    assert isinstance(detail, dict)
    assert detail["reason"] == "handle_not_found"
    assert detail["handle_id"] == str(handle)


def test_post_result_query_cross_operator_is_a_miss(
    client: TestClient,
    fake_result_store: MemoryResultStore,
) -> None:
    """A handle spilled by a different operator in the same tenant -> 404.

    Principal scoping: the store keys on the spilling operator's ``sub``, so a
    stranger in the same tenant gets the same not-found miss (no existence
    signal leaks across the operator boundary).
    """
    handle = uuid.uuid4()
    fake_result_store.seed(
        tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
        operator_sub="some-other-operator",
        handle_id=handle,
        rows=[{"i": i} for i in range(60)],
    )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(handle)},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 404
    assert response.json()["detail"]["reason"] == "handle_not_found"


def test_post_result_query_cross_tenant_is_a_miss(
    client: TestClient,
    fake_result_store: MemoryResultStore,
) -> None:
    """A handle spilled under a different tenant -> 404 (tenant scoping).

    The tenant comes from the JWT, never the body, so an operator in tenant B
    cannot read tenant A's handle even with the right handle_id + sub.
    """
    handle = uuid.uuid4()
    other_tenant = uuid.UUID("00000000-0000-0000-0000-0000000000b0")
    fake_result_store.seed(
        tenant_id=other_tenant,
        operator_sub="op-1",
        handle_id=handle,
        rows=[{"i": i} for i in range(60)],
    )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(handle)},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 404
    assert response.json()["detail"]["reason"] == "handle_not_found"


def test_post_result_query_invalid_uuid_returns_422(
    client: TestClient,
    fake_result_store: MemoryResultStore,
) -> None:
    """A malformed handle_id is a 422 at the Pydantic layer (before the handler)."""
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": "not-a-uuid"},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 422


def test_post_result_query_negative_offset_returns_422(
    client: TestClient,
    fake_result_store: MemoryResultStore,
) -> None:
    """offset < 0 is rejected at the Pydantic bound (ge=0)."""
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(uuid.uuid4()), "offset": -1},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 422


def test_post_result_query_zero_limit_returns_422(
    client: TestClient,
    fake_result_store: MemoryResultStore,
) -> None:
    """limit < 1 is rejected at the Pydantic bound (ge=1)."""
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(uuid.uuid4()), "limit": 0},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 422


def test_post_result_query_over_max_limit_returns_422(
    client: TestClient,
    fake_result_store: MemoryResultStore,
) -> None:
    """limit above the shared MAX_LIMIT ceiling is rejected (le=MAX_LIMIT)."""
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(uuid.uuid4()), "limit": MAX_LIMIT + 1},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 422


def test_post_result_query_rejects_extra_body_field(
    client: TestClient,
    fake_result_store: MemoryResultStore,
) -> None:
    """#3366 relaxed this to reject only *genuinely* unknown body fields.

    A bogus top-level field is still a 422 (``extra="forbid"``), but the
    newly-legal ``query`` field is accepted — the schema widened for the real
    query surface, not for arbitrary fields.
    """
    handle = uuid.uuid4()
    fake_result_store.seed(
        tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
        operator_sub="op-1",
        handle_id=handle,
        rows=[{"id": 1}],
    )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        bogus = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(uuid.uuid4()), "bogus": 1},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
        assert bogus.status_code == 422
        ok = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(handle), "query": {"select": ["id"]}},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert ok.status_code == 200


def test_post_result_query_query_mode_filters_server_side(
    client: TestClient,
    fake_result_store: MemoryResultStore,
) -> None:
    """A ``query`` body filters + aggregates server-side (REST twin of MCP)."""
    handle = uuid.uuid4()
    rows = [
        {"id": i, "severity": "high" if i % 2 else "low", "project": f"p{i % 3}"} for i in range(30)
    ]
    fake_result_store.seed(
        tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
        operator_sub="op-1",
        handle_id=handle,
        rows=rows,
    )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        filtered = client.post(
            "/api/v1/operations/result-query",
            json={
                "handle_id": str(handle),
                "query": {"filter": [{"field": "severity", "op": "=", "value": "high"}]},
            },
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
        grouped = client.post(
            "/api/v1/operations/result-query",
            json={
                "handle_id": str(handle),
                "query": {"group_by": ["project"], "aggregate": [{"func": "COUNT"}]},
            },
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert filtered.status_code == 200
    fbody = filtered.json()
    assert fbody["returned_rows"] == 15
    assert fbody["coverage"] == "complete"
    assert grouped.status_code == 200
    counts = {r["project"]: r["count"] for r in grouped.json()["rows"]}
    assert counts == {"p0": 10, "p1": 10, "p2": 10}


def test_post_result_query_query_mode_unknown_field_is_422(
    client: TestClient,
    fake_result_store: MemoryResultStore,
) -> None:
    """A field not on the handle's schema is a 422 with reason=invalid_query."""
    handle = uuid.uuid4()
    fake_result_store.seed(
        tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
        operator_sub="op-1",
        handle_id=handle,
        rows=[{"id": 1}],
    )
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={"handle_id": str(handle), "query": {"select": ["nope"]}},
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 422
    assert response.json()["detail"]["reason"] == "invalid_query"


def test_post_result_query_query_mode_bad_operator_is_422(
    client: TestClient,
    fake_result_store: MemoryResultStore,
) -> None:
    """An operator outside the allow-list fails Pydantic body validation (422)."""
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/operations/result-query",
            json={
                "handle_id": str(uuid.uuid4()),
                "query": {"filter": [{"field": "id", "op": "LIKE", "value": 1}]},
            },
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# GET /api/v1/operations/governed-subops (#3349)
# ---------------------------------------------------------------------------


@pytest.fixture
def _governed_subop_registry() -> Iterator[None]:
    """Register a synthetic composite child-op surface; tear it down after."""
    from meho_backplane.operations.governed_subops import register_governed_subops

    with own_step_lists():
        register_governed_subops(
            composite_op_id="vmware.composite.vm.create",
            connector_id="vault-1.x",  # matches _seed_descriptor's connector natural key
            sub_op_ids=(
                "vault.kv.write",
                "DELETE:/vcenter/vm/{vm}",  # rollback leg — delete-shaped
            ),
        )
        yield


def test_governed_subops_lists_children_and_flags_rollback(
    client: TestClient, _governed_subop_registry: None
) -> None:
    """The surface returns each child with grantability; the delete leg is flagged."""
    import functools

    import anyio

    key = make_rsa_keypair("kid-gsub")
    # Seed a descriptor so one child resolves a best-effort safety_level.
    anyio.run(functools.partial(_seed_descriptor, op_id="vault.kv.write"))
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_operator_token(key)}"}
        response = client.get(
            "/api/v1/operations/governed-subops",
            headers=headers,
            params={"op_id": "vmware.composite.vm.create"},
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["op_id"] == "vmware.composite.vm.create"
    by_op = {s["op_id"]: s for s in body["governed_subops"]}

    assert by_op["vault.kv.write"]["grantable"] is True
    assert by_op["vault.kv.write"]["safety_level"] == "safe"

    delete_leg = by_op["DELETE:/vcenter/vm/{vm}"]
    assert delete_leg["grantable"] is False
    assert "delete-shaped" in delete_leg["ungrantable_reason"]


def test_governed_subops_404_for_unregistered_op(
    client: TestClient, _governed_subop_registry: None
) -> None:
    """An op with no registered child surface returns a structured 404."""
    key = make_rsa_keypair("kid-gsub2")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_operator_token(key)}"}
        response = client.get(
            "/api/v1/operations/governed-subops",
            headers=headers,
            params={"op_id": "vmware.composite.does.not.exist"},
        )
    assert response.status_code == 404, response.text
    assert response.json()["detail"]["reason"] == "no_governed_subops"


def _post_document_read(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, body: dict[str, Any]
) -> Any:
    store = MemoryResultStore()
    store.seed_document(
        tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
        operator_sub="op-1",
        handle_id=uuid.UUID(body["handle_id"]),
        document={"name": "pod-1", "items": [{"i": i} for i in range(5)]},
    )
    monkeypatch.setattr(result_query_core, "get_result_handle_store", lambda: store)
    key = make_rsa_keypair("kid-A")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        return client.post(
            "/api/v1/operations/result-query",
            json=body,
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )


def test_post_result_query_path_pages_an_array(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A `path` read over REST pages an array value with offset/limit (#3633)."""
    body = {"handle_id": str(uuid.uuid4()), "query": {"path": "/items"}, "offset": 3, "limit": 2}
    response = _post_document_read(client, monkeypatch, body)
    assert response.status_code == 200
    assert response.json()["rows"] == [{"i": 3}, {"i": 4}]
    assert response.json()["total_rows"] == 5


@pytest.mark.parametrize(
    ("query", "reason"),
    [
        ({"path": "/name", "limit": 5}, None),
        ({"path": "/missing"}, "invalid_query"),
        (None, "invalid_query"),
    ],
    ids=["path-with-limit", "unresolvable", "paging-a-document"],
)
def test_post_result_query_document_errors_are_422(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    query: dict[str, Any] | None,
    reason: str | None,
) -> None:
    """Path misuse is a 422 on REST, like the MCP `-32602` (#3633)."""
    body: dict[str, Any] = {"handle_id": str(uuid.uuid4())}
    if query is not None:
        body["query"] = query
    response = _post_document_read(client, monkeypatch, body)
    assert response.status_code == 422
    if reason is not None:
        assert response.json()["detail"]["reason"] == reason


def test_post_result_query_path_over_wire_ceiling_returns_422(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A `path` read over the wire ceiling -> 422 output_too_large (#3641)."""
    monkeypatch.setenv("RESULT_QUERY_RESPONSE_WIRE_MAX_BYTES", "256")
    get_settings.cache_clear()
    body = {"handle_id": str(uuid.uuid4()), "query": {"path": "/items"}}
    response = _post_document_read(client, monkeypatch, body)
    assert response.status_code == 422
    detail = response.json()["detail"]
    assert detail["reason"] == "output_too_large"
    assert detail["delivery"] == "unavailable"
    assert "256-byte delivery limit" in detail["message"]


def test_post_result_query_reads_a_large_text_value_in_parts(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A string over the output budget comes back part by part over REST (#4994)."""
    handle_id = uuid.uuid4()
    text = "".join(f"<item n='{i}'/>\n" for i in range(400))
    store = MemoryResultStore()
    store.seed_document(
        tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
        operator_sub="op-1",
        handle_id=handle_id,
        document={"config_xml": text},
    )
    monkeypatch.setattr(result_query_core, "get_result_handle_store", lambda: store)
    monkeypatch.setenv("RESULT_QUERY_MAX_OUTPUT_BYTES", "2048")
    get_settings.cache_clear()
    key = make_rsa_keypair("kid-A")
    parts: list[str] = []
    offset = 0
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        for _ in range(100):
            response = client.post(
                "/api/v1/operations/result-query",
                json={
                    "handle_id": str(handle_id),
                    "query": {"path": "/config_xml"},
                    "offset": offset,
                },
                headers={"Authorization": f"Bearer {_operator_token(key)}"},
            )
            assert response.status_code == 200
            payload = response.json()
            assert payload["value_type"] == "string"
            assert payload["total_chars"] == len(text)
            assert payload["returned_chars"] == len(payload["value"]) <= 2048
            parts.append(payload["value"])
            offset += payload["returned_chars"]
            if not payload["truncated"]:
                break
    assert len(parts) > 1
    assert "".join(parts) == text


def test_post_result_query_text_limit_above_the_row_cap_is_accepted(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`limit` counts characters for a text value: 1500 is fine on a `path` read."""
    body = {
        "handle_id": str(uuid.uuid4()),
        "query": {"path": "/name"},
        "offset": 1,
        "limit": 1500,
    }
    response = _post_document_read(client, monkeypatch, body)
    assert response.status_code == 200
    payload = response.json()
    assert payload["value"] == "od-1"
    assert payload["returned_chars"] == 4
    assert payload["total_chars"] == 5
    assert payload["truncated"] is False
