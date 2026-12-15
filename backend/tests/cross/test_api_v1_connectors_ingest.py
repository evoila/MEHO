# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for :mod:`meho_backplane.api.v1.connectors_ingest`.

Coverage matrix (G0.7-T6 / Task #406 acceptance criteria):

* **Route mounting.** All seven routes appear in the FastAPI app's
  route table; the OpenAPI document the test client builds advertises
  them.
* **POST /ingest.** Happy path runs the full pipeline; ``dry_run=true``
  short-circuits both the DB writes and the LLM call.
* **GET /.** Status filter narrows the list; built-ins surface
  alongside the operator's-tenant rows; cross-tenant rows are
  filtered out.
* **GET /{id}/review.** Operator-level read; cross-tenant probe → 404.
* **PATCH /{id}/groups/{key}.** Edit writes one audit row.
* **PATCH /{id}/operations/{op}.** Edit writes one audit row; the
  op_id path converter handles colon-prefixed natural keys.
* **POST /{id}/enable.** Idempotent transition; cascade to children.
* **POST /{id}/disable.** Idempotent transition; cascade.
* **RBAC.** Unauthenticated → 401; ``operator`` role on a mutating
  route → 403; ``tenant_admin`` → 200 / 204.
* **Tenant isolation.** Tenant A cannot read tenant B's connector;
  the response is 404, not 403.

Tests boot the FastAPI app with the production middleware stack
(``RequestContextMiddleware`` + ``AuditMiddleware``) so audit rows
are inserted into the autouse-migrated SQLite engine. The LLM client
is replaced via :func:`set_llm_client_factory` with a deterministic
stub so the ingest test paths don't need a real Anthropic key.
"""

from __future__ import annotations

import asyncio
import socket
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch
from urllib.parse import urlparse
from uuid import UUID

import httpx
import pytest
import respx
from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.api.request_validation import request_validation_exception_handler
from meho_backplane.api.v1.connectors_ingest import (
    router as connectors_ingest_router,
)
from meho_backplane.api.v1.connectors_ingest import (
    set_llm_client_factory,
)
from meho_backplane.audit import AuditMiddleware
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AuditLog,
    Base,
    EndpointDescriptor,
    OperationGroup,
    OperationPolicyOverride,
    Sensor,
    SensorCadenceKind,
    Tenant,
)
from meho_backplane.mcp.server import McpInvalidParamsError
from meho_backplane.mcp.tools.connector_ingest import _ingest_handler as _mcp_ingest_handler
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.operations.ingest import (
    GroupingResult,
    IngestionPipelineService,
    IngestionResult,
    InvalidSchemaError,
    InvalidSpecError,
    LlmClient,
    LlmOutputInvalid,
    OpIdCollision,
    ReviewService,
    UncoveredVersionLabel,
    UnsupportedSpecError,
    build_invalid_schema_detail,
    build_invalid_spec_detail,
    build_llm_output_invalid_detail,
    build_op_id_collision_detail,
    build_uncovered_version_label_detail,
    build_unsupported_spec_detail,
    default_llm_client_factory,
    ensure_connector_class_registered,
)
from meho_backplane.settings import get_settings
from tests._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from tests._oidc_jwt_helpers import ISSUER as _ISSUER
from tests._oidc_jwt_helpers import make_rsa_keypair as _make_rsa_keypair
from tests._oidc_jwt_helpers import mint_token as _mint_token
from tests._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from tests._oidc_jwt_helpers import public_jwks as _public_jwks
from tests._time_limits import coverage_time_limit
from tests.fixtures.catalog import (
    FIXTURE_PROFILE_RESOURCE,
    FIXTURE_SPEC_RESOURCE,
    catalog_with_fixture_files,
)

# ---------------------------------------------------------------------------
# Settings + JWKS cache + LLM-client fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` reads."""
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
    """Empty the module-level JWKS cache around every test."""
    clear_jwks_cache()
    yield
    clear_jwks_cache()


@pytest.fixture(autouse=True)
def _reset_llm_client_factory() -> Iterator[None]:
    """Reset the module-level LLM-client factory between tests.

    Tests that exercise the ingest happy path install their own stub
    via :func:`set_llm_client_factory`; the fixture restores the
    default fail-closed factory after each test so a missing
    reset doesn't leak across the file.
    """
    yield
    set_llm_client_factory(default_llm_client_factory)


@pytest.fixture(autouse=True)
def _reset_ingest_job_registry() -> Iterator[None]:
    """Wipe the in-memory ingest job registry between tests.

    G0.16-T1 (#1303). The async ingest path stores job rows on a
    process-wide :class:`IngestJobRegistry` singleton; without this
    reset, a job_id minted by one test could collide with one
    expected to be 404 in another (test ordering is unstable under
    parallel pytest invocations). The reset runs before and after
    every test so a flaky teardown still hands the next test a
    clean slate.
    """
    from meho_backplane.operations.ingest import reset_job_registry_for_tests

    reset_job_registry_for_tests()
    yield
    reset_job_registry_for_tests()


# ---------------------------------------------------------------------------
# SSRF guard helpers (G0.16-T8, #95)
# ---------------------------------------------------------------------------

# A public IP used for mock getaddrinfo responses — ``93.184.216.34`` is
# IANA's example.com assignment; it is globally routable and non-special
# per the ipaddress module so the SSRF destination guard passes.
_INGEST_TEST_PUBLIC_IP = "93.184.216.34"

# The genuine ``socket.getaddrinfo``, captured at import time before any
# fixture patches the global attribute. The stand-ins below delegate to it
# for non-test hosts. They must NOT re-reference ``socket.getaddrinfo`` for
# that delegation: the autouse fixture patches the *global* module attribute
# (``openapi.socket`` is the shared ``socket`` module), so ``socket.getaddrinfo``
# is the mock itself while a patch is active — delegating through it recurses
# infinitely. A leaked/active patch reaching an unrelated caller (e.g. the
# embedding-model load resolving a HuggingFace CDN host) must resolve through
# the real function to stay a transparent no-op (evoila/meho#574, #2385).
_REAL_GETADDRINFO = socket.getaddrinfo

# Hostname for all spec mock endpoints in this module.
_SPEC_HOST = "specs.example.test"
_SPEC_BASE = f"https://{_SPEC_HOST}"

# On-disk OpenAPI fixtures served through the respx HTTPS mock.
_OPENAPI_FIXTURES = Path(__file__).parents[1] / "fixtures" / "openapi"

# All test hostnames that must resolve to a public IP via the mock.
_INGEST_TEST_HOSTS = frozenset(
    {
        "specs.example.test",
        "example.lab",
        "developer.broadcom.com",
        "keycloak.test",
        "vault.test",
    }
)


def _ingest_getaddrinfo(
    host: str, port: object, *args: object, **kwargs: object
) -> list[tuple[int, int, int, str, tuple[str, int]]]:
    """Mock for ``socket.getaddrinfo`` in the SSRF guard.

    Returns a public IP for test hostnames so the destination guard
    accepts them; delegates to the real function for everything else so
    that the discovery/JWKS mock routes wired by respx still resolve.

    The trailing ``*args``/``**kwargs`` mirror the full ``getaddrinfo``
    arity (``family``, ``type``, ``proto``, ``flags``). ``mock.patch`` here
    rebinds the *global* ``socket.getaddrinfo`` attribute, so a resolution
    that runs outside this module -- e.g. the embedding-model load, which
    calls ``getaddrinfo`` positionally as
    ``getaddrinfo(host, port, family, type, proto, flags)`` -- can hit the
    patch if it is still active on the worker. Accepting all positional args
    and delegating to the captured real function (never the re-looked-up,
    still-patched ``socket.getaddrinfo``, which would recurse) makes such a
    leaked call a transparent no-op rather than a ``TypeError`` or a
    ``RecursionError`` (evoila/meho#574, #2385).
    """
    if host in _INGEST_TEST_HOSTS:
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (_INGEST_TEST_PUBLIC_IP, 443))]
    return _REAL_GETADDRINFO(host, port, *args, **kwargs)  # type: ignore[arg-type]


@pytest.fixture(autouse=True)
def _mock_ssrf_getaddrinfo() -> Iterator[None]:
    """Patch the SSRF guard's getaddrinfo for the duration of every test.

    Since G0.16-T8 (#95) the spec fetcher resolves the hostname before
    opening any socket. Tests that pass ``https://specs.example.test/…``
    URIs would fail DNS resolution without this patch.
    """
    with patch(
        "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
        side_effect=_ingest_getaddrinfo,
    ):
        yield


def _register_spec_at_https(
    router: respx.MockRouter,
    spec_path: Path,
    *,
    path: str = "spec.yaml",
    content_type: str = "application/yaml",
) -> str:
    """Register spec file content at an HTTPS mock URL and return the URL.

    Reads ``spec_path`` from disk, registers the bytes at
    ``https://specs.example.test/<path>`` on ``router``, and returns
    the URL. All ingest tests that formerly passed a local file path to
    the ``uri`` field now call this helper instead.
    """
    url = f"{_SPEC_BASE}/{path}"
    router.get(url).mock(
        return_value=httpx.Response(
            200,
            content=spec_path.read_bytes(),
            headers={"content-type": content_type},
        )
    )
    return url


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    """An :class:`AsyncMock` standing in for the fastembed singleton.

    Ingest happy-path tests patch the chassis embedding singleton to
    this stub so :func:`register_ingested_operations` doesn't try to
    download the ONNX model from huggingface.co. ``encode_one``
    returns a 384-dim vector of ``0.25`` — same shape
    :mod:`tests.test_operations_register_ingested` uses.
    """
    service = AsyncMock()
    service.encode_one.return_value = [0.25] * 384
    service.encode.return_value = [[0.25] * 384]
    service.dimension = 384
    return service


class _StubLlmClient:
    """Deterministic :class:`LlmClient` for ingest happy-path tests.

    Returns valid Pass-1 / Pass-2 JSON payloads keyed on prompt
    content so :func:`run_llm_grouping` accepts the output verbatim
    and the test doesn't need to mock the upstream Anthropic
    Messages API.

    Not a Pydantic / dataclass — a thin class is enough to satisfy
    the :class:`LlmClient` Protocol's single async method.
    """

    def __init__(self, *, propose_response: str, assign_response: str) -> None:
        self._propose_response = propose_response
        self._assign_response = assign_response

    async def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        max_output_tokens: int,
    ) -> str:
        # The grouping pass uses two distinct system prompts; route
        # off them rather than parsing user_prompt structure.
        if "Propose" in system_prompt or "propose" in system_prompt:
            return self._propose_response
        return self._assign_response


# ---------------------------------------------------------------------------
# App construction
# ---------------------------------------------------------------------------


def _build_app() -> FastAPI:
    """Return a :class:`FastAPI` mounting only the connectors-ingest router.

    Mirrors prod middleware so the AuditMiddleware writes its row
    into the autouse-migrated SQLite engine for audit-payload
    assertions.
    """
    app = FastAPI()
    app.add_middleware(AuditMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(connectors_ingest_router)
    return app


@pytest.fixture
def client() -> Iterator[TestClient]:
    """``TestClient`` driving a fresh app per test."""
    yield TestClient(_build_app())


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _admin_token(
    *,
    tenant_id: UUID | None = None,
    sub: str = "op-admin",
    kid: str = "kid-admin",
    platform_admin: bool = True,
) -> tuple[Any, str]:
    """Mint a JWT for a ``tenant_admin`` operator.

    The operator holds ``platform_admin`` by default: most tests here
    write the built-in scope (an ingest without ``tenant_id``), which
    needs it. A test about a plain tenant_admin passes
    ``platform_admin=False``.

    ``kid`` defaults to ``"kid-admin"``; pass a distinct value when a
    single test mints multiple tokens for distinct tenants and pins
    both keys into one JWKS document. Two keys sharing a ``kid``
    collide in the JWKS lookup (the validator picks the first match
    and rejects the second token as a signature mismatch).
    """
    key = _make_rsa_keypair(kid)
    tid = tenant_id if tenant_id is not None else uuid.uuid4()
    token = _mint_token(
        key,
        sub=sub,
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(tid),
        platform_admin=platform_admin,
    )
    return key, token


def _operator_token(*, tenant_id: UUID | None = None, sub: str = "op-operator") -> tuple[Any, str]:
    """Mint a JWT for an ``operator`` role (not admin)."""
    key = _make_rsa_keypair("kid-operator")
    tid = tenant_id if tenant_id is not None else uuid.uuid4()
    token = _mint_token(
        key,
        sub=sub,
        tenant_role=TenantRole.OPERATOR.value,
        tenant_id=str(tid),
    )
    return key, token


async def _seed_connector(
    *,
    tenant_id: UUID | None,
    product: str = "vmware",
    version: str = "9.0",
    impl_id: str = "vmware-rest",
    group_count: int = 2,
    ops_per_group: int = 3,
    review_status: str = "staged",
    op_is_enabled: bool = False,
    source_kind: str = "ingested",
) -> list[uuid.UUID]:
    """Seed a connector with *group_count* groups + ops per group.

    ``source_kind`` defaults to ``"ingested"`` (the G0.7 spec-driven
    path the bulk of these tests exercise); pass ``"typed"`` or
    ``"composite"`` to seed a G3.x typed / composite connector. For
    typed/composite rows ``method`` / ``path`` are left ``None`` (per
    the dispatcher contract -- those columns are populated for ingested
    rows only).
    """
    sessionmaker = get_sessionmaker()
    is_ingested = source_kind == "ingested"
    group_ids: list[uuid.UUID] = []
    async with sessionmaker() as session:
        for g_index in range(group_count):
            group_id = uuid.uuid4()
            group_key = f"group-{g_index}"
            session.add(
                OperationGroup(
                    id=group_id,
                    tenant_id=tenant_id,
                    product=product,
                    version=version,
                    impl_id=impl_id,
                    group_key=group_key,
                    name=f"Group {g_index}",
                    when_to_use=f"Use group {g_index} for things.",
                    review_status=review_status,
                ),
            )
            group_ids.append(group_id)
            for o_index in range(ops_per_group):
                session.add(
                    EndpointDescriptor(
                        tenant_id=tenant_id,
                        product=product,
                        version=version,
                        impl_id=impl_id,
                        op_id=f"GET:/api/v1/{group_key}/{o_index}",
                        source_kind=source_kind,
                        method="GET" if is_ingested else None,
                        path=f"/api/v1/{group_key}/{o_index}" if is_ingested else None,
                        group_id=group_id,
                        summary=f"Operation {o_index} in {group_key}",
                        is_enabled=op_is_enabled,
                    ),
                )
        await session.commit()
    return group_ids


async def _group_statuses(
    *,
    tenant_id: UUID | None,
    product: str = "vmware",
    version: str = "9.0",
    impl_id: str = "vmware-rest",
) -> dict[str, str]:
    """Return ``{group_key: review_status}`` for every group under the connector."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        stmt = select(OperationGroup).where(
            OperationGroup.product == product,
            OperationGroup.version == version,
            OperationGroup.impl_id == impl_id,
        )
        if tenant_id is None:
            stmt = stmt.where(OperationGroup.tenant_id.is_(None))
        else:
            stmt = stmt.where(OperationGroup.tenant_id == tenant_id)
        result = await session.execute(stmt)
        return {group.group_key: group.review_status for group in result.scalars().all()}


async def _audit_row_count(*, op_id: str) -> int:
    """Count audit_log rows whose ``path`` equals *op_id*."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(select(AuditLog).where(AuditLog.path == op_id))
        return len(list(result.scalars().all()))


async def _receipt_row_path(response: Any) -> str | None:
    """Return the ``path`` (op id) of the audit row the ``Meho-Audit-Id`` header names (#4976)."""
    async with get_sessionmaker()() as session:
        row = await session.get(AuditLog, uuid.UUID(response.headers["meho-audit-id"]))
        return None if row is None else row.path


def _authed(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Route mounting
# ---------------------------------------------------------------------------


def test_all_routes_mounted_on_main_app() -> None:
    """The connectors-ingest routes show up in :mod:`meho_backplane.main`'s app.

    Acceptance criterion: ``OpenAPI surface visible at
    /api/v1/openapi.json``. Verified here by introspecting the
    main app's route table; the per-test fixture builds an
    isolated app and would miss a wire-up regression in main.py.

    G0.16-T1 (#1303) added the async-job polling route
    ``/api/v1/connectors/ingest/jobs/{job_id}``; the assertion
    pins it alongside the original seven.
    """
    from meho_backplane.main import app

    openapi_paths = app.openapi()["paths"]

    expected_paths = {
        "/api/v1/connectors/ingest",
        "/api/v1/connectors/ingest/jobs/{job_id}",
        "/api/v1/connectors",
        "/api/v1/connectors/{connector_id}/review",
        "/api/v1/connectors/{connector_id}/groups/{group_key}",
        # FastAPI 0.137 strips the `:path` converter in OpenAPI path keys
        "/api/v1/connectors/{connector_id}/operations/{op_id}",
        "/api/v1/connectors/{connector_id}/operation-overrides/{op_id}",
        "/api/v1/connectors/{connector_id}/enable",
        "/api/v1/connectors/{connector_id}/disable",
    }
    missing = expected_paths - openapi_paths.keys()
    assert not missing, f"missing routes: {missing}"


# ---------------------------------------------------------------------------
# RBAC: unauthenticated + insufficient role
# ---------------------------------------------------------------------------


def test_ingest_unauthenticated_returns_401(client: TestClient) -> None:
    """No Authorization header → 401."""
    response = client.post(
        "/api/v1/connectors/ingest",
        json={
            "product": "vmware",
            "version": "9.0",
            "impl_id": "vmware-rest",
            "specs": [{"uri": "/tmp/spec.yaml"}],
        },
    )
    assert response.status_code == 401


def test_ingest_operator_role_returns_403(client: TestClient) -> None:
    """``operator`` role on the tenant_admin-gated /ingest → 403."""
    key, token = _operator_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "vmware",
                "version": "9.0",
                "impl_id": "vmware-rest",
                "specs": [{"uri": "/tmp/spec.yaml"}],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 403
    assert response.json()["detail"] == "insufficient_role"


def test_enable_operator_role_returns_403(client: TestClient) -> None:
    """``operator`` role on /enable → 403."""
    key, token = _operator_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/vmware-rest-9.0/enable",
            headers=_authed(token),
        )
    assert response.status_code == 403


def test_disable_operator_role_returns_403(client: TestClient) -> None:
    """``operator`` role on /disable → 403."""
    key, token = _operator_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/vmware-rest-9.0/disable",
            headers=_authed(token),
        )
    assert response.status_code == 403


def test_edit_group_operator_role_returns_403(client: TestClient) -> None:
    """``operator`` role on PATCH /groups → 403."""
    key, token = _operator_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.patch(
            "/api/v1/connectors/vmware-rest-9.0/groups/group-0",
            json={"when_to_use": "Updated text."},
            headers=_authed(token),
        )
    assert response.status_code == 403


def test_edit_op_operator_role_returns_403(client: TestClient) -> None:
    """``operator`` role on PATCH /operations → 403."""
    key, token = _operator_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.patch(
            "/api/v1/connectors/vmware-rest-9.0/operations/GET:/api/v1/group-0/0",
            json={"safety_level": "dangerous"},
            headers=_authed(token),
        )
    assert response.status_code == 403


def test_list_operator_role_returns_200(client: TestClient) -> None:
    """``operator`` role can call GET / (operator minimum).

    Asserts the RBAC contract only: response payload shape varies
    with whatever v2-registered connectors are present at test time
    (T5 #733 unions the class-side registry into the response), so
    the test pins the §2 wire shape (``{"items": [...], "next_cursor":
    null}``) and the 200 status code rather than the exact row set.
    """
    key, token = _operator_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    body = response.json()
    assert isinstance(body["items"], list)
    assert "next_cursor" in body


# ---------------------------------------------------------------------------
# GET / -- list connectors + tenant isolation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_returns_operator_tenant_and_builtins(
    client: TestClient,
) -> None:
    """An operator sees their tenant's connectors + built-ins (NULL tenant)."""
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a, product="vmware", impl_id="vmware-rest")
    await _seed_connector(tenant_id=None, product="nsx", impl_id="nsx")
    await _seed_connector(tenant_id=tenant_b, product="harbor", impl_id="harbor")

    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    connectors = response.json()["items"]
    # T5 #733: filter to DB-backed rows; class-only v2 registrations
    # (``group_count == 0``) leak into the response from other tests'
    # lifespan boots and aren't the subject of this assertion.
    seen_ids = {c["connector_id"] for c in connectors if c["group_count"] > 0}
    assert seen_ids == {"vmware-rest-9.0", "nsx-9.0"}
    # tenant_b's harbor must not surface.
    assert "harbor-9.0" not in seen_ids


@pytest.mark.asyncio
async def test_list_scope_twin_rows_are_disambiguated(
    client: TestClient,
) -> None:
    """Scope twins stay distinct rows carrying ``scope`` + shadow marker.

    The #2085 re-ingest trap can leave the same ``(product, version,
    impl_id)`` seeded once built-in (``tenant_id IS NULL``) and once
    tenant-scoped. ``connector_id`` encodes only ``(impl_id, version)``,
    so both render the same id. #2474 keeps both rows but makes them
    self-describing: an additive ``scope`` field on every row and a
    ``shadowed_by_tenant_scope`` marker on the built-in copy, mirroring
    the tenant-wins dispatch precedence.
    """
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=None, product="vmware", impl_id="vmware-rest")
    await _seed_connector(tenant_id=tenant_a, product="vmware", impl_id="vmware-rest")

    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    connectors = response.json()["items"]

    # Both scope copies survive -- no DISTINCT collapse (each carries
    # real, scope-specific review state).
    twins = [c for c in connectors if c["connector_id"] == "vmware-rest-9.0"]
    assert len(twins) == 2
    by_scope = {c["scope"]: c for c in twins}
    assert set(by_scope) == {"builtin", "tenant"}
    # Every row carries the additive scope field.
    assert all("scope" in c for c in connectors)
    # The built-in copy is shadowed by the tenant-scoped twin that
    # ``lookup_descriptor`` resolves first; the tenant copy is not.
    assert by_scope["builtin"]["shadowed_by_tenant_scope"] is True
    assert by_scope["tenant"]["shadowed_by_tenant_scope"] is False
    assert by_scope["builtin"]["tenant_id"] is None
    assert by_scope["tenant"]["tenant_id"] == str(tenant_a)
    # Invariant: within one response no two rows share (connector_id, scope).
    pairs = [(c["connector_id"], c["scope"]) for c in connectors]
    assert len(pairs) == len(set(pairs))


@pytest.mark.asyncio
async def test_list_single_scope_row_carries_scope_but_no_shadow(
    client: TestClient,
) -> None:
    """A connector present in a single scope is unchanged bar the additive ``scope``."""
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=None, product="nsx", impl_id="nsx")

    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    connectors = response.json()["items"]
    nsx = [c for c in connectors if c["connector_id"] == "nsx-9.0"]
    assert len(nsx) == 1
    assert nsx[0]["scope"] == "builtin"
    assert nsx[0]["shadowed_by_tenant_scope"] is False


@pytest.mark.asyncio
async def test_list_status_staged_filters_by_aggregate_state(
    client: TestClient,
) -> None:
    """``?status=staged`` returns connectors with ≥1 staged group."""
    tenant_a = uuid.uuid4()
    # vmware: all staged
    await _seed_connector(
        tenant_id=tenant_a,
        product="vmware",
        impl_id="vmware-rest",
        review_status="staged",
    )
    # nsx: all enabled
    await _seed_connector(
        tenant_id=tenant_a,
        product="nsx",
        impl_id="nsx",
        review_status="enabled",
    )

    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/connectors?status=staged",
            headers=_authed(token),
        )
    assert response.status_code == 200
    seen_ids = {c["connector_id"] for c in response.json()["items"]}
    assert seen_ids == {"vmware-rest-9.0"}


@pytest.mark.asyncio
async def test_list_status_enabled_requires_uniform_state(
    client: TestClient,
) -> None:
    """``?status=enabled`` returns only connectors with every group enabled."""
    tenant_a = uuid.uuid4()
    await _seed_connector(
        tenant_id=tenant_a,
        product="vmware",
        impl_id="vmware-rest",
        review_status="enabled",
    )
    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/connectors?status=enabled",
            headers=_authed(token),
        )
    assert response.status_code == 200
    connectors = response.json()["items"]
    assert len(connectors) == 1
    item = connectors[0]
    assert item["connector_id"] == "vmware-rest-9.0"
    assert item["enabled_group_count"] == item["group_count"]
    assert item["operation_count"] == 6  # 2 groups x 3 ops
    # The op rollup reads the per-op ``is_enabled`` bit, not the
    # group review_status: every group is enabled here but the
    # seeded ops carry ``is_enabled=False`` (G0.23-T5 / #1636).
    assert item["enabled_operation_count"] == 0


@pytest.mark.asyncio
async def test_list_operation_count_includes_typed_and_composite(
    client: TestClient,
) -> None:
    """The ``operation_count`` rollup counts typed + composite rows, not only ingested.

    Regression for Signal #4 in the 2026-05-20 consumer v0.3.0 dogfood (#728):
    ``_operation_count_by_connector`` used to filter ``source_kind ==
    "ingested"``, so typed connectors like ``bind9-ssh-9.x`` /
    ``k8s-1.x`` / ``vault-1.x`` -- whose groups surface (the groups
    aggregator has no source-kind filter) -- rolled up to
    ``operation_count: 0`` while their groups reported the real op
    counts. The paired queries must count the same universe of rows.

    Seeds one connector per ``source_kind`` value -- ingested (3 ops),
    typed (4 ops), composite (2 ops) -- and asserts each connector's
    ``operation_count`` matches the seeded total.
    """
    tenant_a = uuid.uuid4()
    await _seed_connector(
        tenant_id=tenant_a,
        product="vmware",
        impl_id="vmware-rest",
        group_count=1,
        ops_per_group=3,
        source_kind="ingested",
    )
    await _seed_connector(
        tenant_id=tenant_a,
        product="bind9",
        impl_id="bind9-ssh",
        group_count=2,
        ops_per_group=2,
        source_kind="typed",
    )
    await _seed_connector(
        tenant_id=tenant_a,
        product="vmware",
        impl_id="vmware-composite",
        group_count=1,
        ops_per_group=2,
        source_kind="composite",
    )

    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    by_id = {c["connector_id"]: c for c in response.json()["items"]}
    assert by_id["vmware-rest-9.0"]["operation_count"] == 3
    assert by_id["bind9-ssh-9.0"]["operation_count"] == 4
    assert by_id["vmware-composite-9.0"]["operation_count"] == 2


@pytest.mark.asyncio
async def test_list_splits_enabled_vs_total_operation_count(
    client: TestClient,
) -> None:
    """``enabled_operation_count`` counts ``is_enabled`` rows; ``operation_count`` counts all.

    G0.23-T5 (#1636): the v0.12.0 vmware campaign observed
    ``vmware-rest-9.0`` listing ~2,211 ingested ops of which only a
    small fraction were enabled (dispatchable), and nothing on the
    listing row said which of the two numbers ``operation_count``
    was. Seeds the same connector with 6 ops all disabled, flips 2
    to ``is_enabled=True``, and asserts the row splits 6-total /
    2-enabled -- the two numbers differing is the point of the test.
    """
    tenant_a = uuid.uuid4()
    await _seed_connector(
        tenant_id=tenant_a,
        product="vmware",
        impl_id="vmware-rest",
        group_count=2,
        ops_per_group=3,
        op_is_enabled=False,
    )
    # Flip two ops to enabled so the two rollups must differ;
    # deterministic pick via op_id ordering.
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(
            select(EndpointDescriptor)
            .where(EndpointDescriptor.tenant_id == tenant_a)
            .order_by(EndpointDescriptor.op_id)
            .limit(2),
        )
        for descriptor in result.scalars().all():
            descriptor.is_enabled = True
        await session.commit()

    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    # The unfiltered listing unions class-side "registered" rows for
    # every v2-registered connector; key on connector_id like the
    # sibling rollup tests instead of expecting a single row.
    by_id = {c["connector_id"]: c for c in response.json()["items"]}
    item = by_id["vmware-rest-9.0"]
    assert item["state"] == "ingested"
    assert item["operation_count"] == 6
    assert item["enabled_operation_count"] == 2


@pytest.fixture
def _registered_class_only_connectors() -> Iterator[None]:
    """Ensure harbor is registered against the v2 registry.

    The autouse ``_isolate_global_registries`` fixture in conftest
    snapshots the registry before each test and restores after, so the
    direct ``register_connector_v2`` calls here are scoped to the
    enclosing test. We bypass the connector subpackages'
    ``__init__.py`` (whose import-time registration only fires once
    per process, after which subsequent tests would see an empty
    registry post-snapshot-restore) and call ``register_connector_v2``
    directly so every test that uses this fixture gets a deterministic
    registration. The ``key in registry`` guards make the fixture
    idempotent against the case where an earlier test in the same
    process already imported the subpackage and the snapshot kept
    the entry alive — without the guard the second call would raise
    ``RuntimeError: connector already registered``.
    """
    from meho_backplane.connectors.harbor.connector import HarborConnector
    from meho_backplane.connectors.registry import (
        all_connectors_v2,
        register_connector_v2,
    )

    existing = all_connectors_v2()
    if ("harbor", "2.x", "harbor-rest") not in existing:
        register_connector_v2(
            product="harbor",
            version="2.x",
            impl_id="harbor-rest",
            cls=HarborConnector,
        )
    yield


@pytest.mark.asyncio
async def test_list_surfaces_register_connector_v2_only_entries(
    client: TestClient,
    _registered_class_only_connectors: None,
) -> None:
    """``register_connector_v2``-only connectors appear with zero counts.

    T5 (#733): connectors registered against the v2 registry but
    without any rows in ``operation_group`` / ``endpoint_descriptor``
    yet should surface in ``GET /api/v1/connectors`` so operators
    see "connector registered ⇒ visible in list". Built-in
    (``tenant_id IS NULL``); ``group_count`` / ``operation_count``
    both ``0``.

    G0.9.1-T1 (#773) extends T5 with two refinements:

    * Class-side-only rows carry ``state="registered"`` so an LLM /
      operator browsing the catalog distinguishes
      *registered-but-not-yet-dispatchable* from *ingested-and-ready*.
    * The emitted ``product`` is what
      :func:`~meho_backplane.operations._lookup.parse_connector_id`
      derives from the ``connector_id``, which — since #1814
      (Initiative #1810) realigned the SDDC connector to register under
      the short token — equals the v2 registry's ``product`` field. For
      SDDC the registry stores ``product="sddc"`` and the listing emits
      ``"sddc"``, consistent with what the dispatcher derives from
      ``parse_connector_id("sddc-rest-9.0")`` and with
      ``SDDC_PRODUCT="sddc"`` writing into ``endpoint_descriptor``
      rows. When DB rows land under the parser-derived product the
      row transitions cleanly from ``state="registered"`` to
      ``state="ingested"`` without a ``connector_id`` change.

    #1814 (Initiative #1810) — the SDDC connector registers under the
    short, dispatch-canonical ``"sddc"`` token (a consumer report's
    original ``"sddc" -> "sddc-manager"`` alias, added in G0.18-T2
    #1355, was dropped). So an operator copying ``product`` out of this
    listing into ``POST /api/v1/targets`` succeeds directly: ``"sddc"``
    is a registered product token, no canonicalisation needed, and the
    stored row carries ``"sddc"``. The round-trip closure for the
    operator is end-to-end on one spelling.
    """
    tenant_a = uuid.uuid4()
    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    connectors = response.json()["items"]
    by_id = {c["connector_id"]: c for c in connectors}

    assert "harbor-rest-2.x" in by_id
    harbor = by_id["harbor-rest-2.x"]
    assert harbor["product"] == "harbor"
    assert harbor["version"] == "2.x"
    assert harbor["impl_id"] == "harbor-rest"
    assert harbor["tenant_id"] is None
    assert harbor["group_count"] == 0
    assert harbor["staged_group_count"] == 0
    assert harbor["enabled_group_count"] == 0
    assert harbor["disabled_group_count"] == 0
    assert harbor["operation_count"] == 0
    assert harbor["enabled_operation_count"] == 0
    assert harbor["state"] == "registered"
    # G0.28-T6 (#1979): the authoring-mode kind reflects the registered
    # class (HarborConnector is hand-coded ⇒ "typed"), but a registered
    # row has no descriptor rows yet, so it is not dispatchable.
    assert harbor["kind"] == "typed"
    assert harbor["dispatchable"] is False


@pytest.fixture
def _registered_profiled_connector() -> Iterator[None]:
    """Register a ProfiledRestConnector for an ingested triple under test.

    The autouse ``_isolate_global_registries`` conftest fixture snapshots
    + restores the registry around the test, so this direct
    ``register_connector_v2`` call is test-scoped.
    """
    from meho_backplane.connectors.profiled import ProfiledRestConnector
    from meho_backplane.connectors.registry import register_connector_v2

    class _AcmeProfiled(ProfiledRestConnector):
        product = "acme"
        version = "1.0"
        impl_id = "acme-rest"
        supported_version_range = ">=1.0,<2.0"

    register_connector_v2(product="acme", version="1.0", impl_id="acme-rest", cls=_AcmeProfiled)
    yield


@pytest.mark.asyncio
async def test_list_surfaces_profiled_kind_gated_then_dispatchable(
    client: TestClient,
    _registered_profiled_connector: None,
) -> None:
    """A profiled DB-backed connector reads profiled-but-unreviewed until an op is enabled.

    G0.28-T6 (#1979). The list surface distinguishes a working profiled
    connector from a dead bare shim via the additive ``kind`` /
    ``dispatchable`` fields. Before any op is enabled the review gate
    (#1971) is closed: ``kind="profiled-but-unreviewed"`` /
    ``dispatchable=False``. Enabling an op clears the gate:
    ``kind="profiled"`` / ``dispatchable=True``.
    """
    tenant_a = uuid.uuid4()

    # Gate closed: ops staged + disabled.
    await _seed_connector(
        tenant_id=tenant_a,
        product="acme",
        version="1.0",
        impl_id="acme-rest",
        review_status="staged",
        op_is_enabled=False,
    )
    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    item = {c["connector_id"]: c for c in response.json()["items"]}["acme-rest-1.0"]
    assert item["state"] == "ingested"
    assert item["kind"] == "profiled-but-unreviewed"
    assert item["dispatchable"] is False


@pytest.mark.asyncio
async def test_list_surfaces_profiled_kind_dispatchable_when_enabled(
    client: TestClient,
    _registered_profiled_connector: None,
) -> None:
    """An enabled op clears the review gate ⇒ kind="profiled" / dispatchable=True (#1979)."""
    tenant_a = uuid.uuid4()
    await _seed_connector(
        tenant_id=tenant_a,
        product="acme",
        version="1.0",
        impl_id="acme-rest",
        review_status="enabled",
        op_is_enabled=True,
    )
    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    item = {c["connector_id"]: c for c in response.json()["items"]}["acme-rest-1.0"]
    assert item["kind"] == "profiled"
    assert item["dispatchable"] is True


@pytest.mark.asyncio
async def test_review_payload_surfaces_authoring_kind(
    client: TestClient,
    _registered_profiled_connector: None,
) -> None:
    """``GET /{id}/review`` carries the same authoring-mode kind / dispatchable (#1979)."""
    tenant_a = uuid.uuid4()
    await _seed_connector(
        tenant_id=tenant_a,
        product="acme",
        version="1.0",
        impl_id="acme-rest",
        review_status="enabled",
        op_is_enabled=True,
    )
    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors/acme-rest-1.0/review", headers=_authed(token))
    assert response.status_code == 200
    body = response.json()
    assert body["kind"] == "profiled"
    assert body["dispatchable"] is True


@pytest.mark.asyncio
async def test_list_surfaces_classless_typed_as_dispatchable(
    client: TestClient,
) -> None:
    """The class-less typed mold reads ``typed`` / ``dispatchable=True`` (#2496).

    ``net-probe-1.x`` / ``secret-broker-1.x`` register their ops as
    module-level ``source_kind='typed'`` handlers and deliberately back
    them with **no** connector class, so the resolver-replay in
    :func:`resolve_authoring_kind` misses. The regression: that miss was
    projected as ``kind='ingested-shim'`` / ``dispatchable=False``, so a
    live operator concluded a working, code-shipped connector was dead
    (#2468 finding 3a). The row carries code-shipped ops the dispatcher
    routes with ``connector_instance=None``, so it must read as the typed
    surface it is. Seeded as built-ins (``tenant_id IS NULL``) with no
    class registered, mirroring the real image-time registration.
    """
    for product, version, impl_id in (
        ("net", "1.x", "net-probe"),
        ("secret", "1.x", "secret-broker"),
    ):
        await _seed_connector(
            tenant_id=None,
            product=product,
            version=version,
            impl_id=impl_id,
            review_status="enabled",
            op_is_enabled=True,
            source_kind="typed",
        )

    key, token = _operator_token(tenant_id=uuid.uuid4())
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    items = {c["connector_id"]: c for c in response.json()["items"]}
    for connector_id in ("net-probe-1.x", "secret-broker-1.x"):
        item = items[connector_id]
        assert item["state"] == "ingested"
        assert item["kind"] == "typed", connector_id
        assert item["dispatchable"] is True, connector_id


@pytest.mark.asyncio
async def test_review_payload_surfaces_classless_typed_as_dispatchable(
    client: TestClient,
) -> None:
    """``GET /{id}/review`` reports the class-less typed mold as dispatchable typed (#2496).

    The ``meho_connector_review`` surface (MCP) and this REST review
    route share :func:`resolve_authoring_kind` via
    :func:`_authoring_kind_for_payload`, so the projection fix must hold
    on the review path too, not only the listing.
    """
    await _seed_connector(
        tenant_id=None,
        product="net",
        version="1.x",
        impl_id="net-probe",
        review_status="enabled",
        op_is_enabled=True,
        source_kind="typed",
    )
    key, token = _operator_token(tenant_id=uuid.uuid4())
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors/net-probe-1.x/review", headers=_authed(token))
    assert response.status_code == 200
    body = response.json()
    assert body["kind"] == "typed"
    assert body["dispatchable"] is True


@pytest.mark.asyncio
async def test_list_class_only_entries_excluded_under_status_narrowing(
    client: TestClient,
    _registered_class_only_connectors: None,
) -> None:
    """Class-only v2 entries are excluded under ``?status=staged``.

    A connector with zero groups has nothing to review; surfacing it
    under the review-queue filter would dilute the queue view. The
    union is for the default / ``?status=all`` listing only.
    """
    tenant_a = uuid.uuid4()
    # Seed one staged DB-backed connector so the result isn't empty.
    await _seed_connector(
        tenant_id=tenant_a,
        product="vmware",
        impl_id="vmware-rest",
        review_status="staged",
    )
    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/connectors?status=staged",
            headers=_authed(token),
        )
    assert response.status_code == 200
    seen_ids = {c["connector_id"] for c in response.json()["items"]}
    assert "vmware-rest-9.0" in seen_ids
    assert "harbor-rest-2.x" not in seen_ids


# ---------------------------------------------------------------------------
# G0.13-T3 (#1133) next_step hint contract
# ---------------------------------------------------------------------------


@pytest.fixture
def _registered_class_only_with_uncatalogued_entry() -> Iterator[None]:
    """Register one v2 connector whose ``(product, version)`` is NOT in the catalog.

    Drives the not-in-catalog branch of :func:`_next_step_for_registered`.
    Uses a deliberately synthetic ``("customvendor", "1.0")`` triple — no
    catalog entry exists under that pair (the catalog ships seven curated
    products and ``customvendor`` is not one of them), so the hint must
    fall through to the manual-mode rationale. The triple is aligned
    (``customvendor-rest-1.0`` parses back to ``customvendor``): since
    #1816 promoted the registration round-trip check to a hard-fail, a
    divergent ``(product, impl_id)`` can no longer be registered at all, so
    the catalog-miss branch is exercised with a round-tripping product.

    Re-uses :class:`HarborConnector` as the placeholder class because it
    has a no-arg construct path and the test only exercises the listing —
    the class is never instantiated.
    """
    from meho_backplane.connectors.harbor.connector import HarborConnector
    from meho_backplane.connectors.registry import (
        all_connectors_v2,
        register_connector_v2,
    )

    existing = all_connectors_v2()
    if ("customvendor", "1.0", "customvendor-rest") not in existing:
        register_connector_v2(
            product="customvendor",
            version="1.0",
            impl_id="customvendor-rest",
            cls=HarborConnector,
        )
    yield


@pytest.mark.asyncio
async def test_list_registered_row_carries_catalog_next_step_hint(
    client: TestClient,
    _registered_class_only_connectors: None,
) -> None:
    """Catalog-hit + ``catalog_ingest="supported"``: row carries the ``--catalog`` verb.

    G0.13-T3 (#1133) AC #1 + #3 (catalog-hit half):
    rows with ``state="registered"`` include a ``next_step`` field with
    ``verb`` + ``rationale``, and the hint correctly distinguishes "catalog
    has it" — the verb points at ``meho connector ingest --catalog
    <product>/<version>``.

    Harbor exercises the catalog-supported branch: its row's
    ``catalog_ingest`` defaults to ``"supported"`` (the upstream is
    `raw.githubusercontent.com` JSON, directly fetchable), so the hint
    points at the ``--catalog`` verb. The SDDC-as-catalog-hit case has
    moved to ``test_list_registered_row_spec_only_catalog_entry_points_at_spec``
    after G0.18-T8 (#1361) reclassified VCF-family rows as
    ``catalog_ingest: spec-only``.
    """
    tenant_a = uuid.uuid4()
    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    by_id = {c["connector_id"]: c for c in response.json()["items"]}

    harbor = by_id["harbor-rest-2.x"]
    assert harbor["state"] == "registered"
    assert harbor["next_step"] is not None
    assert harbor["next_step"]["verb"] == "meho connector ingest --catalog harbor/2.x"
    assert "catalog" in harbor["next_step"]["rationale"]
    assert "ingest" in harbor["next_step"]["rationale"]


@pytest.fixture
def _registered_addon_profiled_connector() -> Iterator[None]:
    """Register a profile-backed class for the meho-automation catalog row.

    The row ships ``catalog_ingest: spec-only`` (no vendored spec; the
    OpenAPI is ingested at registration from the add-on's own
    ``/openapi.json``). The class is synthesised at registration in
    production; here a test-local subclass stands in so the listing shows
    the registered row.
    """
    from meho_backplane.connectors.profiled import ProfiledRestConnector
    from meho_backplane.connectors.registry import register_connector_v2

    class _AddonProfiled(ProfiledRestConnector):
        product = "mehoauto"
        version = "0.1.0"
        impl_id = "mehoauto-rest"
        supported_version_range = ">=0.1.0,<1.0"

    register_connector_v2(
        product="mehoauto", version="0.1.0", impl_id="mehoauto-rest", cls=_AddonProfiled
    )
    yield


@pytest.mark.asyncio
async def test_list_registered_row_spec_only_catalog_entry_points_at_spec(
    client: TestClient,
    _registered_addon_profiled_connector: None,
) -> None:
    """Catalog-hit + ``catalog_ingest="spec-only"``: row carries the ``--spec`` verb.

    G0.18-T8 (#1361), from a consumer report. The meho-automation add-on row ships
    with ``catalog_ingest: spec-only`` because no MEHO-authored spec ships
    for it (the OpenAPI is read from the live add-on at registration), so
    it cannot drive ``meho connector ingest --catalog`` server-side. The
    refined hint points at the explicit-quadruple ``--spec`` form using the
    catalog's native triple so the verb still copies-and-runs once the
    operator has the spec file in hand.
    """
    tenant_a = uuid.uuid4()
    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    by_id = {c["connector_id"]: c for c in response.json()["items"]}

    row = by_id["mehoauto-rest-0.1.0"]
    assert row["state"] == "registered"
    assert row["next_step"] is not None
    verb = row["next_step"]["verb"]
    # The refined hint must NOT promise the broken ``--catalog`` path.
    assert "--catalog" not in verb
    # And must direct the operator at ``--spec`` with the catalog's
    # native triple (so the registered class resolves at ingest time).
    assert "--product mehoauto" in verb
    assert "--version 0.1.0" in verb
    assert "--impl mehoauto-rest" in verb
    assert "--spec" in verb
    rationale = row["next_step"]["rationale"]
    # Rationale names the reason so an operator (or LLM agent) knows
    # the catalog row isn't broken, it's just upstream-shape-bound.
    assert "HTML-portal" in rationale or "fqdn-templated" in rationale
    assert "--spec" in rationale


@pytest.mark.asyncio
async def test_list_registered_row_without_catalog_entry_points_at_manual_mode(
    client: TestClient,
    _registered_class_only_with_uncatalogued_entry: None,
) -> None:
    """Catalog-miss branch: not-in-catalog rows point at manual-mode ingest.

    G0.13-T3 (#1133) AC #2 + #3 (catalog-miss half): when the catalog
    doesn't carry the registered connector, the rationale says so and
    points at manual-mode ``meho connector ingest`` with ``--spec``.

    Uses a synthetic ``("customvendor", "1.0", "customvendor-rest")`` v2
    registration with no catalog entry. The triple is aligned
    (``parse_connector_id("customvendor-rest-1.0") -> "customvendor"``):
    since #1816 promoted the registration round-trip check to a hard-fail,
    a long↔short split registration (the shape the VCF family used to
    carry) can no longer be registered at all, so the registry product and
    the parser-derived listing token always agree. The hint must:

    * point at ``meho connector ingest --product customvendor --version
      1.0 --impl customvendor-rest --spec <upstream-openapi-uri>`` (the
      manual-mode invocation), emitting the registry ``--product`` so the
      operator's ingest finds the real class and runs a real
      version-coverage pre-flight;
    * carry a rationale that says the catalog has no entry so the
      operator knows they need to source the OpenAPI spec themselves;
    * name the hand-authored on-ramp (#1533 / ci-07) so a spec-less
      product whose vendor publishes no OpenAPI at all doesn't read as
      a dead end — the operator can author a minimal OpenAPI 3.x and
      pass it via ``--spec file://…``.
    """
    tenant_a = uuid.uuid4()
    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    by_id = {c["connector_id"]: c for c in response.json()["items"]}

    custom = by_id["customvendor-rest-1.0"]
    assert custom["state"] == "registered"
    # The listing row advertises the parser-derived product, which for an
    # aligned registration equals the registry product.
    assert custom["product"] == "customvendor"
    assert custom["next_step"] is not None
    verb = custom["next_step"]["verb"]
    assert "--catalog" not in verb
    # The verb emits the registry product so the operator's ingest finds
    # the real class + runs a real version-coverage pre-flight.
    assert "--product customvendor " in verb
    assert "--version 1.0" in verb
    assert "--impl customvendor-rest" in verb
    assert "--spec" in verb
    rationale = custom["next_step"]["rationale"]
    assert "not in catalog" in rationale
    assert "--spec" in rationale
    # The widened rationale (#1533) must name the hand-authored route so
    # a spec-less product doesn't read as a dead end.
    assert "author a minimal OpenAPI 3.x" in rationale
    assert "file://" in rationale


@pytest.mark.asyncio
async def test_list_ingested_row_omits_next_step_hint(
    client: TestClient,
) -> None:
    """``state="ingested"`` rows set ``next_step=None`` (no operator action remains).

    G0.13-T3 (#1133) AC #1 (ingested-rows half): an ingested connector's
    dispatcher resolves operations against it, so there is no workflow-
    completion verb to surface. The contract is ``next_step=null`` (we
    chose the null shape, documented in the schema, rather than the
    field-omission alternative — both were called out as
    implementer's-call in the task body).
    """
    tenant_a = uuid.uuid4()
    await _seed_connector(
        tenant_id=tenant_a,
        product="vmware",
        version="9.0",
        impl_id="vmware-rest",
        group_count=1,
        ops_per_group=2,
    )
    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    by_id = {c["connector_id"]: c for c in response.json()["items"]}

    vmware = by_id["vmware-rest-9.0"]
    assert vmware["state"] == "ingested"
    # Field is present in the wire shape (Pydantic emits the default) and
    # explicitly null — the catalog-completion verb only applies to the
    # registered-but-not-yet-ingested branch.
    assert "next_step" in vmware
    assert vmware["next_step"] is None


# ---------------------------------------------------------------------------
# G0.9.1-T1 (#773) listing-integrity contract
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_drops_stale_impl_id_rows_whose_connector_id_will_not_resolve(
    client: TestClient,
) -> None:
    """A stale-rename row that won't round-trip is filtered out.

    G0.9.1-T1 (#773) regression for Signal #6 in the 2026-05-21 consumer
    v0.3.1 dogfood. The consumer deploy carried ``operation_group`` /
    ``endpoint_descriptor`` rows under ``impl_id="kubernetes-asyncio"``
    from the G3.2 (#320) ship, but the connector now registers under
    ``impl_id="k8s"``. ``GET /api/v1/connectors`` emitted
    ``"kubernetes-asyncio-1.x"`` for the stale rows; every dispatcher
    call against that id then returned ``HTTP 404 UnknownConnector``
    because the parser derives ``product="kubernetes"`` from
    ``connector_id``, but the seeded rows are under
    ``product="k8s"``. Round-trip lost.

    The fix: drop any DB-backed row whose emitted ``connector_id``
    doesn't round-trip through
    :func:`~meho_backplane.operations._lookup.connector_exists`. The
    listing now never advertises an id the dispatcher cannot resolve.
    """
    tenant_a = uuid.uuid4()
    # Stale-rename row matching the consumer's deploy: rows live under
    # product="k8s" but with the pre-rename impl_id="kubernetes-asyncio".
    # build_connector_id emits "kubernetes-asyncio-1.x"; parse_connector_id
    # derives product="kubernetes", which connector_exists won't find.
    await _seed_connector(
        tenant_id=None,
        product="k8s",
        version="1.x",
        impl_id="kubernetes-asyncio",
        group_count=1,
        ops_per_group=2,
        source_kind="typed",
    )
    # Healthy control row so the listing isn't empty.
    await _seed_connector(
        tenant_id=tenant_a,
        product="vmware",
        version="9.0",
        impl_id="vmware-rest",
        group_count=1,
        ops_per_group=1,
    )

    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    connectors = response.json()["items"]
    seen_ids = {c["connector_id"] for c in connectors}

    assert "vmware-rest-9.0" in seen_ids
    assert "kubernetes-asyncio-1.x" not in seen_ids


@pytest.mark.asyncio
async def test_list_every_connector_id_round_trips_through_dispatcher(
    client: TestClient,
    _registered_class_only_connectors: None,
) -> None:
    """Every emitted ``connector_id`` resolves through ``connector_exists``.

    G0.9.1-T1 (#773) acceptance criterion #2 (verbatim):

        every ``connector_id`` returned by ``list_ingested_connectors``
        resolves true through
        ``connector_exists(parse_connector_id(connector_id))`` —
        asserted over a seeded DB that includes a stale-impl_id row
        and a class-side-only opless connector.

    Seeds a stale-rename row (filtered out), a healthy DB-backed row
    (kept, ``state="ingested"``), and exercises the class-side-only
    registered-but-empty path via the ``_registered_class_only_connectors``
    fixture (kept, ``state="registered"``). The assertion: for every
    row the listing returns where ``state == "ingested"``, the
    dispatcher's
    :func:`~meho_backplane.operations._lookup.connector_exists` returns
    ``True`` for the parsed triple. ``state == "registered"`` rows are
    explicitly *not* dispatchable yet; they're surfaced as a discovery
    signal, and the operator / agent reads ``state`` to know they
    can't call ops against them.
    """
    from meho_backplane.auth.operator import Operator, TenantRole
    from meho_backplane.operations._lookup import (
        connector_exists,
        parse_connector_id,
    )

    tenant_a = uuid.uuid4()
    # Stale-rename row — dispatcher cannot resolve emitted connector_id.
    await _seed_connector(
        tenant_id=None,
        product="k8s",
        version="1.x",
        impl_id="kubernetes-asyncio",
        group_count=1,
        ops_per_group=1,
        source_kind="typed",
    )
    # Healthy ingested row — dispatcher resolves cleanly.
    await _seed_connector(
        tenant_id=tenant_a,
        product="vmware",
        version="9.0",
        impl_id="vmware-rest",
        group_count=1,
        ops_per_group=2,
    )

    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get("/api/v1/connectors", headers=_authed(token))
    assert response.status_code == 200
    connectors = response.json()["items"]
    operator = Operator(
        sub="op-roundtrip",
        name="Round-Trip Probe",
        email=None,
        raw_jwt="header.payload.signature",
        tenant_id=tenant_a,
        tenant_role=TenantRole.OPERATOR,
    )

    # Stale id must not surface.
    seen_ids = {c["connector_id"] for c in connectors}
    assert "kubernetes-asyncio-1.x" not in seen_ids
    # Healthy ingested row must surface as ingested.
    by_id = {c["connector_id"]: c for c in connectors}
    assert by_id["vmware-rest-9.0"]["state"] == "ingested"
    # Class-only registered rows must surface as registered.
    assert by_id["harbor-rest-2.x"]["state"] == "registered"

    # Round-trip every emitted id through the dispatcher resolve path.
    # ``state="ingested"`` rows must resolve through connector_exists;
    # ``state="registered"`` rows are documented not-yet-dispatchable
    # and the assertion below pins that contract too.
    for item in connectors:
        parsed = parse_connector_id(item["connector_id"])
        product, version, impl_id = parsed
        exists = await connector_exists(
            tenant_id=operator.tenant_id,
            product=product,
            version=version,
            impl_id=impl_id,
        )
        if item["state"] == "ingested":
            assert exists, (
                f"ingested row {item['connector_id']!r} did not round-trip — "
                f"parsed={parsed}, but connector_exists returned False"
            )
        else:
            assert item["state"] == "registered"
            assert not exists, (
                f"registered (class-only) row {item['connector_id']!r} "
                f"unexpectedly resolves through connector_exists — the "
                f"row should be ingested, not registered"
            )


@pytest.fixture
def _every_v2_connector_registered() -> Iterator[None]:
    """Register every production v2 connector for the round-trip test.

    Each production connector subpackage performs its
    ``register_connector_v2`` call at import time, but the autouse
    ``_isolate_global_registries`` fixture snapshots-and-restores the
    registry around each test, so only the entries present at session
    start (i.e. none, post-restore) survive. Re-register the full
    production set directly so the round-trip test sees every entry
    rather than a partial slice.
    """
    from meho_backplane.connectors.bind9.connector import Bind9Connector
    from meho_backplane.connectors.harbor.connector import HarborConnector
    from meho_backplane.connectors.hetzner_robot.connector import HetznerRobotConnector
    from meho_backplane.connectors.kubernetes.connector import KubernetesConnector
    from meho_backplane.connectors.registry import (
        all_connectors_v2,
        register_connector_v2,
    )
    from meho_backplane.connectors.vault.connector import VaultConnector

    existing = all_connectors_v2()
    entries: tuple[tuple[str, str, str, type], ...] = (
        ("bind9", "9.x", "bind9-ssh", Bind9Connector),
        ("harbor", "2.x", "harbor-rest", HarborConnector),
        ("hetzner", "2026.04", "hetzner-rest", HetznerRobotConnector),
        ("k8s", "1.x", "k8s", KubernetesConnector),
        ("vault", "1.x", "vault", VaultConnector),
    )
    for product, version, impl_id, cls in entries:
        if (product, version, impl_id) not in existing:
            register_connector_v2(
                product=product,
                version=version,
                impl_id=impl_id,
                cls=cls,
            )
    yield


@pytest.mark.asyncio
async def test_register_connector_v2_round_trip_lossless_for_every_entry(
    _every_v2_connector_registered: None,
) -> None:
    """The build/parse round-trip is lossless for every registered v2 entry.

    G0.9.1-T1 (#773) acceptance criterion #1 (verbatim):

        Round-trip unit test:
        ``parse_connector_id(build_connector_id(p, v, i)) == (p, v, i)``
        holds for every connector registered via ``register_connector_v2``
        / typed registration, including a case where
        ``product != impl_id.split("-")[0]``.

    The check is *operationally* strict: the parser must recover
    ``(version, impl_id)`` losslessly — these are the natural-key
    columns the dispatcher matches on. Since #1814 (Initiative #1810)
    realigned the ``_PRODUCT_SPLITS`` family (SDDC was the last
    historical ``product != impl_id.split("-")[0]`` case — registry
    ``product="sddc-manager"`` vs derived ``"sddc"``), every connector's
    registry ``product`` now equals its parser-derived product, so the
    registry product, the parser-derived product, and the
    ``endpoint_descriptor`` row product all agree and a DB-backed row
    lookup succeeds for every connector.

    The test pins the impl_id-prefix convention
    (``parsed_product == impl_id.split("-")[0]``) so a future
    registration that reintroduces a divergence — registering under a
    product the parser can't derive from the connector_id — is caught
    here at unit-test time.

    This test exhaustively enumerates ``all_connectors_v2()`` and
    pins the property; new connectors added to the registry are
    automatically covered.
    """
    from meho_backplane.connectors.registry import all_connectors_v2
    from meho_backplane.operations._lookup import parse_connector_id
    from meho_backplane.operations.ingest._llm_grouping_internals import (
        build_connector_id,
    )

    registry = all_connectors_v2()
    for (product, version, impl_id), _cls in registry.items():
        if not version or not impl_id:
            # v1-compat shim (e.g. ("vault", "", "")) — not separately
            # registered, see _class_side_only_items docstring.
            continue
        connector_id = build_connector_id(product, version, impl_id)
        parsed_product, parsed_version, parsed_impl_id = parse_connector_id(
            connector_id,
        )
        # (version, impl_id) must round-trip losslessly — these are
        # the dispatcher's natural-key columns.
        assert parsed_version == version, (
            f"version round-trip lost for {(product, version, impl_id)}: "
            f"build={connector_id!r} parsed_version={parsed_version!r}"
        )
        assert parsed_impl_id == impl_id, (
            f"impl_id round-trip lost for {(product, version, impl_id)}: "
            f"build={connector_id!r} parsed_impl_id={parsed_impl_id!r}"
        )
        # product is allowed to differ from the registry's friendly
        # name only when the parser's derivation matches what DB
        # writes use (the SDDC convention). Catch any future registration
        # that quietly breaks this contract.
        derived_product = impl_id.split("-")[0]
        assert parsed_product == derived_product, (
            f"parser-derived product disagrees with impl_id-prefix "
            f"convention for {(product, version, impl_id)}: "
            f"derived={derived_product!r} parsed={parsed_product!r}"
        )


# ---------------------------------------------------------------------------
# GET /{id}/review -- read + tenant isolation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_review_returns_payload_for_operator_tenant(
    client: TestClient,
) -> None:
    """Operator-level read returns the review payload."""
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a, group_count=2, ops_per_group=3)
    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/connectors/vmware-rest-9.0/review",
            headers=_authed(token),
        )
    assert response.status_code == 200
    body = response.json()
    assert body["connector_id"] == "vmware-rest-9.0"
    assert body["product"] == "vmware"
    assert body["total_op_count"] == 6
    assert len(body["groups"]) == 2


@pytest.mark.asyncio
async def test_get_review_cross_tenant_returns_404(
    client: TestClient,
) -> None:
    """Tenant A cannot see tenant B's connector — 404, not 403."""
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_b, product="vmware", impl_id="vmware-rest")
    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/connectors/vmware-rest-9.0/review",
            headers=_authed(token),
        )
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_get_review_builtin_connector_visible_to_non_admin_operator(
    client: TestClient,
) -> None:
    """G0.13-T5 (#1135): GET /{id}/review on a global (``tenant_id IS NULL``) row.

    The listing endpoint promises "operator's-tenant rows +
    built-ins" and surfaces them; the review endpoint must honour
    the same scope rather than 404 on every global. Verifies the
    full HTTP-to-service two-pass round-trip for a non-admin
    operator role (the role that hit the bug on the daily-driver
    path).
    """
    operator_tenant = uuid.uuid4()
    await _seed_connector(
        tenant_id=None,
        product="vmware",
        impl_id="vmware-rest",
        group_count=2,
        ops_per_group=3,
    )
    key, token = _operator_token(tenant_id=operator_tenant)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/connectors/vmware-rest-9.0/review",
            headers=_authed(token),
        )
    assert response.status_code == 200
    body = response.json()
    assert body["connector_id"] == "vmware-rest-9.0"
    assert body["tenant_id"] is None
    assert body["total_op_count"] == 6


@pytest.mark.asyncio
async def test_get_review_ambiguous_scope_returns_409(
    client: TestClient,
) -> None:
    """G0.26-T1 (#1801): a label mapping to a tenant row AND a built-in row → 409.

    The read counterpart of the enable-reads ambiguity test: rather
    than silently returning the tenant row (the pre-#1801 behaviour),
    the route returns a structured ``connector_scope_ambiguous`` 409
    enumerating both candidate scopes — the identical shape ``POST
    /{id}/enable-reads`` returns on the same input, since both routes
    share the service resolver.
    """
    operator_tenant = uuid.uuid4()
    # Tenant-curated row + a built-in row at the same triple.
    await _seed_connector(tenant_id=operator_tenant, group_count=1, ops_per_group=3)
    await _seed_connector(tenant_id=None, group_count=1, ops_per_group=5)
    key, token = _operator_token(tenant_id=operator_tenant)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/connectors/vmware-rest-9.0/review",
            headers=_authed(token),
        )
    assert response.status_code == 409, response.text
    detail = response.json()["detail"]
    assert detail["detail"] == "connector_scope_ambiguous"
    assert detail["connector_id"] == "vmware-rest-9.0"
    assert [c["tenant_id"] for c in detail["candidates"]] == [
        None,
        str(operator_tenant),
    ]


@pytest.mark.asyncio
async def test_get_review_prefer_tenant_returns_tenant_row(
    client: TestClient,
) -> None:
    """#2029: ``GET /{id}/review?prefer=tenant`` resolves the tenant row (200).

    Same ambiguous seed as the 409 test, but the ``prefer=tenant`` query
    param targets the tenant-curated row directly — 200 with the tenant
    payload (3 ops) rather than the 409.
    """
    operator_tenant = uuid.uuid4()
    await _seed_connector(tenant_id=operator_tenant, group_count=1, ops_per_group=3)
    await _seed_connector(tenant_id=None, group_count=1, ops_per_group=5)
    key, token = _operator_token(tenant_id=operator_tenant)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/connectors/vmware-rest-9.0/review",
            params={"prefer": "tenant"},
            headers=_authed(token),
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["tenant_id"] == str(operator_tenant)
    assert body["total_op_count"] == 3


@pytest.mark.asyncio
async def test_get_review_prefer_builtin_returns_builtin_row(
    client: TestClient,
) -> None:
    """#2029: ``GET /{id}/review?prefer=builtin`` resolves the built-in row (200)."""
    operator_tenant = uuid.uuid4()
    await _seed_connector(tenant_id=operator_tenant, group_count=1, ops_per_group=3)
    await _seed_connector(tenant_id=None, group_count=1, ops_per_group=5)
    key, token = _operator_token(tenant_id=operator_tenant)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/connectors/vmware-rest-9.0/review",
            params={"prefer": "builtin"},
            headers=_authed(token),
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["tenant_id"] is None
    assert body["total_op_count"] == 5


@pytest.mark.asyncio
async def test_get_review_prefer_rejects_out_of_vocabulary_value(
    client: TestClient,
) -> None:
    """#2029: an unknown ``prefer`` value is a 422 (the closed-set contract).

    The selector is a closed ``Literal["tenant", "builtin", "legacy"]``; FastAPI
    rejects any other value at validation time, so the closed-set
    guarantee holds at the wire.
    """
    operator_tenant = uuid.uuid4()
    await _seed_connector(tenant_id=operator_tenant, group_count=1, ops_per_group=3)
    key, token = _operator_token(tenant_id=operator_tenant)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/connectors/vmware-rest-9.0/review",
            params={"prefer": "global"},
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text


# ---------------------------------------------------------------------------
# PATCH /{id}/groups/{key}
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_edit_group_updates_and_writes_audit_row(
    client: TestClient,
) -> None:
    """PATCH on a group updates the row + writes one audit row."""
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a)
    key, token = _admin_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.patch(
            "/api/v1/connectors/vmware-rest-9.0/groups/group-0",
            json={"when_to_use": "New description text.", "name": "Renamed"},
            headers=_authed(token),
        )
    assert response.status_code == 204
    audit_count = await _audit_row_count(op_id="meho_connector_edit_group")
    assert audit_count == 1
    assert await _receipt_row_path(response) == "meho_connector_edit_group"


@pytest.mark.asyncio
async def test_edit_group_empty_body_returns_400(
    client: TestClient,
) -> None:
    """PATCH with no fields → 400."""
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a)
    key, token = _admin_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.patch(
            "/api/v1/connectors/vmware-rest-9.0/groups/group-0",
            json={},
            headers=_authed(token),
        )
    assert response.status_code == 400


@pytest.mark.asyncio
async def test_edit_group_cross_tenant_returns_404(
    client: TestClient,
) -> None:
    """Cross-tenant PATCH → 404."""
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_b)
    key, token = _admin_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.patch(
            "/api/v1/connectors/vmware-rest-9.0/groups/group-0",
            json={"name": "Renamed"},
            headers=_authed(token),
        )
    assert response.status_code == 404


# ---------------------------------------------------------------------------
# PATCH /{id}/operations/{op_id}
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_edit_op_turns_an_op_off_and_writes_audit_row(
    client: TestClient,
) -> None:
    """PATCH on an op turns it off + writes one audit row.

    Exercises the ``:path`` converter on the ``op_id`` segment so a
    colon-prefixed natural key (``"GET:/api/v1/group-0/0"``) survives
    URL routing intact. Since G0.23-T4 (#1630) the route returns 200
    with an ``EditOpResponse`` envelope (``warnings`` empty here — no
    enable in the body, no advisory to carry).
    """
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a)
    key, token = _admin_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.patch(
            "/api/v1/connectors/vmware-rest-9.0/operations/GET:/api/v1/group-0/0",
            json={"is_enabled": False},
            headers=_authed(token),
        )
    assert response.status_code == 200
    assert response.json() == {"warnings": []}
    audit_count = await _audit_row_count(op_id="meho_connector_edit_op")
    assert audit_count == 1


@pytest.mark.asyncio
async def test_edit_op_with_a_risk_level_runs_nothing_at_once(
    client: TestClient,
) -> None:
    """PATCH with ``safety_level`` asks through ``policy.op_edit``; it never writes at once.

    The policy operations are not registered in this test, so the ask has
    no operation to call: the answer is an error, and no override is stored.
    The waiting path with the operations registered is in
    ``tests/test_policy_op_edit.py``.
    """
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a)
    key, token = _admin_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.patch(
            "/api/v1/connectors/vmware-rest-9.0/operations/GET:/api/v1/group-0/0",
            json={"safety_level": "dangerous", "requires_approval": True},
            headers=_authed(token),
        )
    assert response.status_code == 400, response.text
    assert response.json()["changed_operations"] == 0
    async with get_sessionmaker()() as session:
        assert (await session.execute(select(OperationPolicyOverride))).scalars().all() == []


@pytest.mark.asyncio
async def test_edit_op_omitted_custom_description_preserves_existing_value(
    client: TestClient,
) -> None:
    """PATCH omitting ``custom_description`` leaves an existing value intact (#2488).

    The service now reads an explicit ``None`` as a clear-to-NULL; the
    REST route forwards ``custom_description`` only when the body supplied
    a value, so an unrelated edit (here ``is_enabled`` only) must not
    clobber a previously-set description. Guards the route's conditional
    forwarding against the sentinel default.
    """
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a)
    op_path = "GET:/api/v1/group-0/0"
    key, token = _admin_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        first = client.patch(
            f"/api/v1/connectors/vmware-rest-9.0/operations/{op_path}",
            json={"custom_description": "Operator-authored summary."},
            headers=_authed(token),
        )
        assert first.status_code == 200
        second = client.patch(
            f"/api/v1/connectors/vmware-rest-9.0/operations/{op_path}",
            json={"is_enabled": False},
            headers=_authed(token),
        )
    assert second.status_code == 200

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        stmt = select(EndpointDescriptor).where(
            EndpointDescriptor.tenant_id == tenant_a,
            EndpointDescriptor.op_id == op_path,
        )
        op_row = (await session.execute(stmt)).scalar_one()
        assert op_row.custom_description == "Operator-authored summary."
        assert op_row.is_enabled is False


@pytest.mark.asyncio
async def test_edit_op_enable_on_auto_shim_connector_returns_structured_warning(
    client: TestClient,
) -> None:
    """``is_enabled=true`` on a shim-backed op → 200 + ``unreplaced_auto_shim`` warning.

    G0.23-T4 (#1630): the connector triple resolves to the synthesised
    ``GenericRestConnector`` auto-shim, so dispatch is a guaranteed
    ``connector_unsupported`` dead end — the REST response must carry
    the structured advisory naming the missing per-product subclass
    while the write itself still lands (audit row included).
    """
    tenant_a = uuid.uuid4()
    assert ensure_connector_class_registered(
        product="acme",
        version="1.2",
        impl_id="acme-rest",
        base_url=None,
    ), "expected a fresh auto-shim registration for the acme triple"
    await _seed_connector(
        tenant_id=tenant_a,
        product="acme",
        version="1.2",
        impl_id="acme-rest",
        group_count=1,
        ops_per_group=1,
    )
    key, token = _admin_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.patch(
            "/api/v1/connectors/acme-rest-1.2/operations/GET:/api/v1/group-0/0",
            json={"is_enabled": True},
            headers=_authed(token),
        )
    assert response.status_code == 200
    body = response.json()
    assert len(body["warnings"]) == 1
    warning = body["warnings"][0]
    assert warning["code"] == "unreplaced_auto_shim"
    assert warning["connector_class"] == "AutoShim_acme_1_2_acme_rest"
    assert "per-product Connector subclass" in warning["message"]
    assert await _audit_row_count(op_id="meho_connector_edit_op") == 1


@pytest.mark.asyncio
async def test_edit_op_enable_on_hand_rolled_connector_no_warning(
    client: TestClient,
) -> None:
    """``is_enabled=true`` on a hand-rolled connector's op → 200 + empty warnings.

    Regression guard for G0.23-T4 (#1630): ``vmware-rest-9.0``
    resolves to ``VmwareRestConnector`` (priority 1, hand-rolled), so
    enabling stays advisory-free.
    """
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a)
    key, token = _admin_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.patch(
            "/api/v1/connectors/vmware-rest-9.0/operations/GET:/api/v1/group-0/0",
            json={"is_enabled": True},
            headers=_authed(token),
        )
    assert response.status_code == 200
    assert response.json() == {"warnings": []}


@pytest.mark.asyncio
async def test_edit_op_invalid_safety_level_returns_422(
    client: TestClient,
) -> None:
    """``safety_level`` outside the enum → 422 (Pydantic-level rejection)."""
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a)
    key, token = _admin_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.patch(
            "/api/v1/connectors/vmware-rest-9.0/operations/GET:/api/v1/group-0/0",
            json={"safety_level": "nuclear"},
            headers=_authed(token),
        )
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# POST /{id}/enable + POST /{id}/disable
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_enable_transitions_all_groups_and_cascades(
    client: TestClient,
) -> None:
    """POST /enable transitions every group to ``enabled`` + cascades ops."""
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a)
    key, token = _admin_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/vmware-rest-9.0/enable",
            headers=_authed(token),
        )
    assert response.status_code == 204
    statuses = await _group_statuses(tenant_id=tenant_a)
    assert set(statuses.values()) == {"enabled"}
    audit_count = await _audit_row_count(op_id="meho_connector_enable")
    assert audit_count == 1
    assert await _receipt_row_path(response) == "meho_connector_enable"


@pytest.mark.asyncio
async def test_enable_is_idempotent(client: TestClient) -> None:
    """Second POST /enable writes no additional audit row."""
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a, review_status="enabled", op_is_enabled=True)
    key, token = _admin_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/vmware-rest-9.0/enable",
            headers=_authed(token),
        )
    assert response.status_code == 204
    audit_count = await _audit_row_count(op_id="meho_connector_enable")
    assert audit_count == 0


@pytest.mark.asyncio
async def test_disable_transitions_and_writes_audit_row(
    client: TestClient,
) -> None:
    """POST /disable transitions every group to ``disabled``."""
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a, review_status="enabled", op_is_enabled=True)
    key, token = _admin_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/vmware-rest-9.0/disable",
            headers=_authed(token),
        )
    assert response.status_code == 204
    statuses = await _group_statuses(tenant_id=tenant_a)
    assert set(statuses.values()) == {"disabled"}
    audit_count = await _audit_row_count(op_id="meho_connector_disable")
    assert audit_count == 1


@pytest.mark.asyncio
async def test_disable_is_idempotent(client: TestClient) -> None:
    """Second POST /disable writes no additional audit row.

    Mirrors :func:`test_enable_is_idempotent` so both transitions
    carry the same documented contract: replaying the call after
    every group is already in the target state is a no-op at the
    service-level audit row.
    """
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a, review_status="enabled", op_is_enabled=True)
    key, token = _admin_token(tenant_id=tenant_a)
    headers = _authed(token)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        first = client.post(
            "/api/v1/connectors/vmware-rest-9.0/disable",
            headers=headers,
        )
        assert first.status_code == 204
        second = client.post(
            "/api/v1/connectors/vmware-rest-9.0/disable",
            headers=headers,
        )
    assert second.status_code == 204
    statuses = await _group_statuses(tenant_id=tenant_a)
    assert set(statuses.values()) == {"disabled"}
    audit_count = await _audit_row_count(op_id="meho_connector_disable")
    assert audit_count == 1


@pytest.mark.asyncio
async def test_enable_cross_tenant_returns_404(client: TestClient) -> None:
    """Cross-tenant enable → 404 (and no state changes leak to the other tenant)."""
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_b)
    key, token = _admin_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/vmware-rest-9.0/enable",
            headers=_authed(token),
        )
    assert response.status_code == 404
    # tenant_b's connector untouched
    statuses = await _group_statuses(tenant_id=tenant_b)
    assert set(statuses.values()) == {"staged"}


# ---------------------------------------------------------------------------
# Built-in (global) connector writes: platform_admin gate (#3616 parity)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_enable_builtin_only_forbidden_for_tenant_admin(client: TestClient) -> None:
    """The reported defect's RBAC floor: a plain ``tenant_admin`` enabling a
    built-in-only connector gets a clear 403 (not the historical 404).

    A freshly ingested built-in (global, ``tenant_id IS NULL``) connector
    is resolvable via the tenant-preferring fall-back, but enabling it
    affects every tenant, so the route refuses a ``tenant_admin`` without
    ``platform_admin`` with a structured ``builtin_connector_write_forbidden``
    403 rather than the 404 v0.35.0 returned. Nothing transitions.
    """
    operator_tenant = uuid.uuid4()
    await _seed_connector(tenant_id=None)  # built-in / global rows only
    key, token = _admin_token(tenant_id=operator_tenant, platform_admin=False)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/vmware-rest-9.0/enable",
            headers=_authed(token),
        )
    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    assert detail["error"] == "builtin_connector_write_forbidden"
    assert detail["connector_id"] == "vmware-rest-9.0"
    # The built-in connector is untouched.
    statuses = await _group_statuses(tenant_id=None)
    assert set(statuses.values()) == {"staged"}


@pytest.mark.asyncio
async def test_enable_builtin_only_succeeds_for_platform_admin(client: TestClient) -> None:
    """The fix: a ``platform_admin`` enables a built-in-only connector (204, not 404).

    The route calls ``enable_connector(..., tenant_id=operator.tenant_id)``,
    so the built-in-only label must resolve through the tenant-preferring
    fall-back to the built-in row and enable it for a platform_admin.
    """
    operator_tenant = uuid.uuid4()
    await _seed_connector(tenant_id=None)  # built-in / global rows only
    key, token = _admin_token(tenant_id=operator_tenant, platform_admin=True)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/vmware-rest-9.0/enable",
            headers=_authed(token),
        )
    assert response.status_code == 204, response.text
    statuses = await _group_statuses(tenant_id=None)
    assert set(statuses.values()) == {"enabled"}
    assert await _audit_row_count(op_id="meho_connector_enable") == 1


@pytest.mark.asyncio
async def test_edit_op_builtin_only_forbidden_for_tenant_admin(client: TestClient) -> None:
    """``PATCH /operations/{op_id}`` on a built-in-only row → 403 for tenant_admin."""
    operator_tenant = uuid.uuid4()
    await _seed_connector(tenant_id=None)
    key, token = _admin_token(tenant_id=operator_tenant, platform_admin=False)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.patch(
            "/api/v1/connectors/vmware-rest-9.0/operations/GET:/api/v1/group-0/0",
            json={"is_enabled": True},
            headers=_authed(token),
        )
    assert response.status_code == 403, response.text
    assert response.json()["detail"]["error"] == "builtin_connector_write_forbidden"


@pytest.mark.asyncio
async def test_edit_group_builtin_only_forbidden_for_tenant_admin(client: TestClient) -> None:
    """``PATCH /groups/{group_key}`` on a built-in-only row → 403 for tenant_admin."""
    operator_tenant = uuid.uuid4()
    await _seed_connector(tenant_id=None)
    key, token = _admin_token(tenant_id=operator_tenant, platform_admin=False)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.patch(
            "/api/v1/connectors/vmware-rest-9.0/groups/group-0",
            json={"when_to_use": "tenant admin must not curate the built-in row"},
            headers=_authed(token),
        )
    assert response.status_code == 403, response.text
    assert response.json()["detail"]["error"] == "builtin_connector_write_forbidden"


@pytest.mark.asyncio
async def test_edit_op_builtin_only_succeeds_for_platform_admin(client: TestClient) -> None:
    """``PATCH /operations/{op_id}`` on a built-in-only row lands for platform_admin."""
    operator_tenant = uuid.uuid4()
    await _seed_connector(tenant_id=None)
    key, token = _admin_token(tenant_id=operator_tenant, platform_admin=True)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.patch(
            "/api/v1/connectors/vmware-rest-9.0/operations/GET:/api/v1/group-0/0",
            json={"is_enabled": True},
            headers=_authed(token),
        )
    assert response.status_code == 200, response.text


# ---------------------------------------------------------------------------
# POST /ingest happy path
# ---------------------------------------------------------------------------


def test_ingest_returns_503_when_llm_client_unavailable(
    client: TestClient,
    tmp_path: Any,
    stub_embedding_service: AsyncMock,
) -> None:
    """No LLM-client factory wired → 503 from the route's mapper.

    The stub embedding service is injected so the parse + register
    phases run without hitting the network; the unmocked LLM client
    factory is what triggers the 503.
    """
    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: t
  version: '1'
paths:
  /items:
    get:
      summary: list items
      responses:
        '200':
          description: ok
""",
    )
    key, token = _admin_token()
    with (
        respx.mock as mock_router,
        patch(
            "meho_backplane.operations.ingest._upsert.encode_endpoint_text",
            AsyncMock(return_value=[0.25] * 384),
        ),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="spec-503.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "test",
                "version": "1.0",
                "impl_id": "test-impl",
                "specs": [{"uri": spec_url}],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 503
    assert "LLM client" in response.json()["detail"]


def test_ingest_refuses_an_overlay_that_differs_from_the_floors(
    client: TestClient,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A pack overlay with another credential class than the floors is a 422 with the op id."""
    from meho_backplane.operations.ingest import catalog as catalog_module

    catalog = catalog_module.parse_catalog(
        """
entries:
  - product: overlaytest
    version: "1.0"
    impl_id: overlaytest-impl
    requires_connector_class: OverlayTestConnector
    attributes_overlay:
      - method: GET
        path: /items
        effect: read
        credential: read
        changes_rights: false
        caller_address: false
        cannot_be_undone: false
        runs_caller_code: false
        turns_off_safeguard: false
        interrupts_service: false
        deletes: false
"""
    )
    monkeypatch.setattr(catalog_module, "load_catalog", lambda: catalog)
    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: t
  version: '1'
paths:
  /items:
    get:
      summary: list items
      responses:
        '200':
          description: ok
""",
    )
    key, token = _admin_token()
    with (
        respx.mock as mock_router,
        patch(
            "meho_backplane.operations.ingest._upsert.encode_endpoint_text",
            AsyncMock(return_value=[0.25] * 384),
        ),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="spec-overlay.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "overlaytest",
                "version": "1.0",
                "impl_id": "overlaytest-impl",
                "specs": [{"uri": spec_url}],
                "async": False,
            },
            headers=_authed(token),
        )

    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["detail"] == "attributes_not_confirmable"
    assert detail["op_id"] == "GET:/items"
    assert "GET:/items" in detail["message"]


def test_ingest_dry_run_of_a_first_import_counts_inserts_and_registers_nothing(
    client: TestClient, tmp_path: Any
) -> None:
    """A dry run of a first import counts the operations the real import inserts.

    It runs the register step and rolls it back, so it registers no
    connector class and runs no grouping.
    """
    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: t
  version: '1'
paths:
  /items:
    get:
      summary: list items
      responses:
        '200':
          description: ok
  /items/{id}:
    get:
      summary: get item
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
      responses:
        '200':
          description: ok
""",
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="spec-dryrun.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "test",
                "version": "1.0",
                "impl_id": "test-impl",
                "specs": [{"uri": spec_url}],
                "dry_run": True,
            },
            headers=_authed(token),
        )
    assert response.status_code == 200
    body = response.json()
    assert body["ingestion"]["inserted_count"] == 2
    assert body["ingestion"]["connector_registered"] is False
    assert body["grouping"] is None


_DRY_RUN_SPEC = """openapi: 3.0.3
info:
  title: t
  version: '1'
paths:
  /items:
    get:
      summary: list items
      responses:
        '200':
          description: ok
  /items/{id}:
    get:
      summary: get item
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
      responses:
        '200':
          description: ok
"""

#: The same API, one summary changed and one operation added: an update.
_DRY_RUN_SPEC_UPDATED = (
    _DRY_RUN_SPEC.replace("summary: get item", "summary: get one item")
    + """  /things:
    get:
      summary: list things
      responses:
        '200':
          description: ok
"""
)

_COUNT_KEYS = (
    "inserted_count",
    "updated_count",
    "skipped_count",
    "refused_ops",
    "dropped_count",
    "safety_changes",
)


def _ingest_counts(response: Any) -> dict[str, Any]:
    """The counts of an ingest answer that the dry run must equal."""
    assert response.status_code == 200, response.text
    ingestion = response.json()["ingestion"]
    return {key: ingestion[key] for key in _COUNT_KEYS}


async def _all_rows() -> dict[str, list[str]]:
    """Every row of every table, so a test can see that nothing changed.

    The audit middleware logs each HTTP request (class ``legacy_request``),
    a dry run too. That row is the request log, not a record of an import,
    so it is left out.
    """
    snapshot: dict[str, list[str]] = {}
    async with get_sessionmaker()() as session:
        for table in Base.metadata.sorted_tables:
            stmt = select(table)
            if table.name == AuditLog.__tablename__:
                stmt = stmt.where(table.c.event_class != "legacy_request")
            rows = (await session.execute(stmt)).all()
            snapshot[table.name] = sorted(repr(tuple(row)) for row in rows)
    return snapshot


class _DryRunHarness:
    """Posts ingests of one connector through the real route."""

    def __init__(self, client: TestClient, router: respx.MockRouter, token: str, tmp_path: Path):
        self._client = client
        self._router = router
        self._token = token
        self._tmp_path = tmp_path

    def spec_url(self, name: str, text: str) -> str:
        spec_path = self._tmp_path / name
        spec_path.write_text(text)
        return _register_spec_at_https(self._router, spec_path, path=name)

    def ingest(self, spec_url: str, *, dry_run: bool, replaces: str | None = None) -> Any:
        spec: dict[str, Any] = {"uri": spec_url}
        if replaces is not None:
            spec["replaces"] = replaces
        body: dict[str, Any] = {
            "product": "dryrun",
            "version": "1.0",
            "impl_id": "dryrun-impl",
            "specs": [spec],
        }
        body["dry_run" if dry_run else "async"] = dry_run
        return self._client.post(
            "/api/v1/connectors/ingest", json=body, headers=_authed(self._token)
        )

    def ingest_via_tool(self, spec_url: str, *, dry_run: bool) -> dict[str, Any]:
        """The same ingest through the tool ``meho_connector_ingest``, real pipeline."""
        operator = Operator(
            sub="op-admin",
            raw_jwt="header.payload.signature",
            tenant_id=uuid.uuid4(),
            tenant_role=TenantRole.TENANT_ADMIN,
            platform_admin=True,
        )
        arguments: dict[str, Any] = {
            "product": "dryrun",
            "version": "1.0",
            "impl_id": "dryrun-impl",
            "specs": [{"uri": spec_url}],
            "dry_run": dry_run,
        }
        payload: dict[str, Any] = asyncio.run(_mcp_ingest_handler(operator, arguments))
        return payload


@pytest.fixture
def dry_run_harness(client: TestClient, tmp_path: Path) -> Iterator[_DryRunHarness]:
    """A harness with a stub LLM and embedding, and a logged-in admin."""
    set_llm_client_factory(
        lambda: _StubLlmClient(
            propose_response=(
                '[{"group_key": "items", "name": "Items", '
                '"when_to_use": "Use these operations to manage items."}]'
            ),
            assign_response=(
                '{"GET:/items": "items", "GET:/items/{id}": "items", "GET:/things": "items"}'
            ),
        ),
    )
    key, token = _admin_token()
    with (
        respx.mock as mock_router,
        patch(
            "meho_backplane.operations.ingest._upsert.encode_endpoint_text",
            AsyncMock(return_value=[0.25] * 384),
        ),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        yield _DryRunHarness(client, mock_router, token, tmp_path)


def test_dry_run_gives_the_refusal_of_the_real_import(dry_run_harness: _DryRunHarness) -> None:
    """A changed API file from another address: both runs refuse the same way."""
    first = dry_run_harness.spec_url("first.yaml", _DRY_RUN_SPEC)
    assert dry_run_harness.ingest(first, dry_run=False).status_code == 200
    other = dry_run_harness.spec_url("other.yaml", _DRY_RUN_SPEC_UPDATED)

    dry = dry_run_harness.ingest(other, dry_run=True)
    real = dry_run_harness.ingest(other, dry_run=False)

    assert real.status_code == 400, real.text
    assert real.json()["detail"]["detail"] == "op_id_collision"
    assert (dry.status_code, dry.json()) == (real.status_code, real.json())


def test_dry_run_counts_equal_the_real_first_import(dry_run_harness: _DryRunHarness) -> None:
    """A first import: the dry run counts what the real import then does."""
    url = dry_run_harness.spec_url("spec.yaml", _DRY_RUN_SPEC)

    dry = _ingest_counts(dry_run_harness.ingest(url, dry_run=True))
    real = _ingest_counts(dry_run_harness.ingest(url, dry_run=False))

    assert real["inserted_count"] == 2
    assert dry == real


def test_dry_run_counts_equal_the_real_update(dry_run_harness: _DryRunHarness) -> None:
    """An update from the same address: one new, one changed, one same."""
    url = dry_run_harness.spec_url("spec.yaml", _DRY_RUN_SPEC)
    assert dry_run_harness.ingest(url, dry_run=False).status_code == 200
    dry_run_harness.spec_url("spec.yaml", _DRY_RUN_SPEC_UPDATED)

    dry = _ingest_counts(dry_run_harness.ingest(url, dry_run=True))
    real = _ingest_counts(dry_run_harness.ingest(url, dry_run=False))

    assert (real["inserted_count"], real["updated_count"], real["skipped_count"]) == (1, 1, 1)
    assert dry == real


def test_dry_run_counts_equal_the_real_import_of_the_same_file(
    dry_run_harness: _DryRunHarness,
) -> None:
    """The same file again: both runs skip every operation."""
    url = dry_run_harness.spec_url("spec.yaml", _DRY_RUN_SPEC)
    assert dry_run_harness.ingest(url, dry_run=False).status_code == 200

    dry = _ingest_counts(dry_run_harness.ingest(url, dry_run=True))
    real = _ingest_counts(dry_run_harness.ingest(url, dry_run=False))

    assert (real["inserted_count"], real["skipped_count"]) == (0, 2)
    assert dry == real


def test_dry_run_leaves_every_table_as_it_was(dry_run_harness: _DryRunHarness) -> None:
    """A dry run of an update and of a refused import writes no row."""
    url = dry_run_harness.spec_url("spec.yaml", _DRY_RUN_SPEC)
    assert dry_run_harness.ingest(url, dry_run=False).status_code == 200
    dry_run_harness.spec_url("spec.yaml", _DRY_RUN_SPEC_UPDATED)
    other = dry_run_harness.spec_url("other.yaml", _DRY_RUN_SPEC_UPDATED)
    before = asyncio.run(_all_rows())

    assert dry_run_harness.ingest(url, dry_run=True).status_code == 200
    assert dry_run_harness.ingest(other, dry_run=True).status_code == 400

    assert asyncio.run(_all_rows()) == before


@pytest.mark.parametrize(
    ("text", "names_earlier_source"),
    [(_DRY_RUN_SPEC, False), (_DRY_RUN_SPEC_UPDATED, True)],
    ids=["same-file-new-address", "changed-file-replaces"],
)
def test_dry_run_of_a_replacement_gives_the_real_answer_and_writes_no_row(
    dry_run_harness: _DryRunHarness, text: str, names_earlier_source: bool
) -> None:
    """A file from a new address that replaces the earlier source.

    The same file (same checksum), or a changed file with ``replaces``: the
    dry run gives the counts of the real import, and it changes no row.
    """
    first = dry_run_harness.spec_url("first.yaml", _DRY_RUN_SPEC)
    assert dry_run_harness.ingest(first, dry_run=False).status_code == 200
    other = dry_run_harness.spec_url("other.yaml", text)
    replaces = first if names_earlier_source else None
    before = asyncio.run(_all_rows())

    dry = dry_run_harness.ingest(other, dry_run=True, replaces=replaces)
    assert asyncio.run(_all_rows()) == before
    real = dry_run_harness.ingest(other, dry_run=False, replaces=replaces)

    assert _ingest_counts(real)["updated_count"] >= 1
    assert _ingest_counts(dry) == _ingest_counts(real)


#: One operation the delete-name rule leaves at ``caution``.
_SENSOR_SPEC = """openapi: 3.0.3
info:
  title: t
  version: '1'
paths:
  /items:
    post:
      operationId: createItem
      summary: add item
      responses:
        '200':
          description: ok
"""

#: The same operation with a delete name: its level rises to ``dangerous``.
_SENSOR_SPEC_DANGEROUS = _SENSOR_SPEC.replace("createItem", "RemoveItem")


async def _seed_sensor_on_post_items() -> None:
    """A sensor that pins ``POST:/items`` of the connector the harness imports."""
    tenant_id = uuid.uuid4()
    async with get_sessionmaker()() as session:
        session.add(Tenant(id=tenant_id, slug="t-dryrun", name="Tenant dryrun"))
        await session.flush()
        session.add(
            Sensor(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                name="items-watch",
                connector_id="dryrun-impl-1.0",
                op_id="POST:/items",
                assertion={
                    "select": {"path": "$.count"},
                    "compare": {"type": "threshold", "op": "lt", "critical": 10},
                },
                cadence_kind=SensorCadenceKind.INTERVAL.value,
                interval_seconds=60,
                created_by_sub="user-admin",
            )
        )
        await session.commit()


@pytest.mark.parametrize("via", ["rest", "tool"])
def test_dry_run_of_a_level_change_gives_counts_and_no_sensor(
    dry_run_harness: _DryRunHarness, via: str
) -> None:
    """A dry run that raises the level of an operation with a sensor.

    It gives the counts of the real import and an empty list of safety
    changes, on REST and through the tool ``meho_connector_ingest``. The
    real import lists the change with its sensor.
    """
    url = dry_run_harness.spec_url("spec.yaml", _SENSOR_SPEC)
    assert dry_run_harness.ingest(url, dry_run=False).status_code == 200
    asyncio.run(_seed_sensor_on_post_items())
    dry_run_harness.spec_url("spec.yaml", _SENSOR_SPEC_DANGEROUS)

    if via == "rest":
        dry = _ingest_counts(dry_run_harness.ingest(url, dry_run=True))
        real = _ingest_counts(dry_run_harness.ingest(url, dry_run=False))
    else:
        dry = dry_run_harness.ingest_via_tool(url, dry_run=True)["ingestion"]
        real = dry_run_harness.ingest_via_tool(url, dry_run=False)["ingestion"]

    [change] = real["safety_changes"]
    assert (change["op_id"], change["new_safety_level"]) == ("POST:/items", "dangerous")
    assert [sensor["name"] for sensor in change["affected_sensors"]] == ["items-watch"]
    assert dry["safety_changes"] == []
    for key in _COUNT_KEYS:
        if key != "safety_changes":
            assert dry[key] == real[key], key


def test_tool_dry_run_counts_equal_the_real_import(dry_run_harness: _DryRunHarness) -> None:
    """Through the tool, the dry run of an update counts what the real import does."""
    url = dry_run_harness.spec_url("spec.yaml", _DRY_RUN_SPEC)
    assert dry_run_harness.ingest_via_tool(url, dry_run=False)["ingestion"]["inserted_count"] == 2
    dry_run_harness.spec_url("spec.yaml", _DRY_RUN_SPEC_UPDATED)

    dry = dry_run_harness.ingest_via_tool(url, dry_run=True)
    real = dry_run_harness.ingest_via_tool(url, dry_run=False)

    assert dry["grouping"] is None
    assert (
        real["ingestion"]["inserted_count"],
        real["ingestion"]["updated_count"],
        real["ingestion"]["skipped_count"],
    ) == (1, 1, 1)
    assert {key: dry["ingestion"][key] for key in _COUNT_KEYS} == {
        key: real["ingestion"][key] for key in _COUNT_KEYS
    }


def test_tool_dry_run_gives_the_refusal_of_the_real_import(
    dry_run_harness: _DryRunHarness,
) -> None:
    """Through the tool, a clash gives the same refusal in the dry run and the real import."""
    first = dry_run_harness.spec_url("first.yaml", _DRY_RUN_SPEC)
    dry_run_harness.ingest_via_tool(first, dry_run=False)
    other = dry_run_harness.spec_url("other.yaml", _DRY_RUN_SPEC_UPDATED)

    with pytest.raises(McpInvalidParamsError) as dry:
        dry_run_harness.ingest_via_tool(other, dry_run=True)
    with pytest.raises(McpInvalidParamsError) as real:
        dry_run_harness.ingest_via_tool(other, dry_run=False)

    assert real.value.data is not None
    assert real.value.data["detail"] == "op_id_collision"
    assert (str(dry.value), dry.value.data) == (str(real.value), real.value.data)


@pytest.mark.parametrize("dry_run", [False, True])
def test_ingest_non_serializable_example_fails_identically_on_both_legs(
    client: TestClient, dry_run: bool
) -> None:
    """A spec whose proto isn't JSON-serializable fails the same on both legs (#2272).

    Before the proto-build serializability guard, the effectful ingest
    leg crashed at ``session.flush()`` with an opaque ``StatementError``
    while the parse-only ``dry_run`` leg green-lit the identical spec —
    a false green. Both legs now surface the same structured
    ``invalid_schema`` 400 at parse time. The fixture carries a
    ``!!binary`` example (``bytes``) so it stays non-serializable
    independently of the timestamp loader fix.
    """
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(
            mock_router,
            _OPENAPI_FIXTURES / "nonserializable_example_30.yaml",
            path="nonserializable-example.yaml",
        )
        request_body: dict[str, Any] = {
            "product": "blobsvc",
            "version": "1.0",
            "impl_id": "blobsvc-rest",
            "specs": [{"uri": spec_url}],
        }
        if dry_run:
            request_body["dry_run"] = True
        else:
            request_body["async"] = False
        response = client.post(
            "/api/v1/connectors/ingest",
            json=request_body,
            headers=_authed(token),
        )
    assert response.status_code == 400, response.text
    assert response.json()["detail"]["detail"] == "invalid_schema"


def test_ingest_happy_path_runs_full_pipeline(
    client: TestClient,
    tmp_path: Any,
    stub_embedding_service: AsyncMock,
) -> None:
    """End-to-end: parse + register + group all run; response carries both
    blocks.

    The LLM client is stubbed via :func:`set_llm_client_factory` so
    the grouping pass doesn't need a real Anthropic key; the
    embedding pipeline is patched at the leaf
    :func:`encode_endpoint_text` site so the test doesn't pull
    fastembed from the network.
    """
    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: t
  version: '1'
paths:
  /items:
    get:
      summary: list items
      responses:
        '200':
          description: ok
  /items/{id}:
    get:
      summary: get item
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
      responses:
        '200':
          description: ok
""",
    )
    propose_json = (
        '[{"group_key": "items", "name": "Items", '
        '"when_to_use": "Use these operations to manage items."}]'
    )
    assign_json = '{"GET:/items": "items", "GET:/items/{id}": "items"}'
    set_llm_client_factory(
        lambda: _StubLlmClient(
            propose_response=propose_json,
            assign_response=assign_json,
        ),
    )

    key, token = _admin_token()
    with (
        respx.mock as mock_router,
        patch(
            "meho_backplane.operations.ingest._upsert.encode_endpoint_text",
            AsyncMock(return_value=[0.25] * 384),
        ),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="spec-happy.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "test",
                "version": "1.0",
                "impl_id": "test-impl",
                "specs": [{"uri": spec_url}],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["ingestion"]["inserted_count"] == 2
    # connector_registered may be False when a prior test (503-path)
    # already auto-registered the shim against the module-level
    # connectors registry; the v2 registry is process-global. The
    # load-bearing assertion is that the pipeline returned 200 with
    # the grouping pass populated.
    grouping = body["grouping"]
    assert grouping is not None
    assert grouping["groups_created"] == 1
    assert grouping["operations_assigned"] == 2


def test_reingest_surfaces_safety_changes_in_response(
    client: TestClient,
    tmp_path: Any,
) -> None:
    """A re-ingest keeps an operator's safety edit, so it reports no change (#2702, #4711).

    Ingest over REST → an operator's edit of an op to ``dangerous`` is
    stored → re-ingest over REST. Before #4711 the re-ingest wrote
    ``safe`` over the edit and ``ingestion.safety_changes`` named that
    diff. Now the edit is an override kept apart from the row, so the
    stored classification does not change, ``safety_changes`` stays the
    empty list, and the override still says ``dangerous``.
    """
    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: t
  version: '1'
paths:
  /items:
    get:
      summary: list items
      responses:
        '200':
          description: ok
""",
    )
    propose_json = (
        '[{"group_key": "items", "name": "Items", '
        '"when_to_use": "Use these operations to manage items."}]'
    )
    assign_json = '{"GET:/items": "items"}'
    set_llm_client_factory(
        lambda: _StubLlmClient(
            propose_response=propose_json,
            assign_response=assign_json,
        ),
    )

    tenant_id = uuid.uuid4()
    key, token = _admin_token(tenant_id=tenant_id)
    ingest_body: dict[str, Any] = {
        "product": "reingest",
        "version": "1.0",
        "impl_id": "reingest-impl",
        "specs": [{"uri": None}],  # filled in once the mock URL exists
        "tenant_id": str(tenant_id),
        "async": False,
    }
    with (
        respx.mock as mock_router,
        patch(
            "meho_backplane.operations.ingest._upsert.encode_endpoint_text",
            AsyncMock(return_value=[0.25] * 384),
        ),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="spec-reingest.yaml")
        ingest_body["specs"] = [{"uri": spec_url}]

        first = client.post(
            "/api/v1/connectors/ingest",
            json=ingest_body,
            headers=_authed(token),
        )
        assert first.status_code == 200, first.text
        assert first.json()["ingestion"]["safety_changes"] == []

        asyncio.run(
            ReviewService(
                Operator(
                    sub="op-admin",
                    raw_jwt="fixture-jwt-not-real",
                    tenant_id=tenant_id,
                    tenant_role=TenantRole.TENANT_ADMIN,
                )
            ).edit_op(
                "reingest-impl-1.0", "GET:/items", tenant_id=tenant_id, safety_level="dangerous"
            )
        )

        second = client.post(
            "/api/v1/connectors/ingest",
            json=ingest_body,
            headers=_authed(token),
        )
    assert second.status_code == 200, second.text
    assert second.json()["ingestion"]["safety_changes"] == []

    async def _override_level() -> str | None:
        async with get_sessionmaker()() as session:
            row = (await session.execute(select(OperationPolicyOverride))).scalar_one()
        return row.safety_level

    assert asyncio.run(_override_level()) == "dangerous"


@pytest.mark.asyncio
async def test_omitted_tenant_id_resolves_global_on_both_surfaces(
    client: TestClient,
    tmp_path: Any,
) -> None:
    """REST then MCP ingest, both with ``tenant_id`` omitted, land in ONE scope (#2085).

    Pins the cross-surface tenant-scope parity on the ingest surface:

    1. ``POST /api/v1/connectors/ingest`` with **no** ``tenant_id`` in
       the body resolves to the built-in / global scope
       (``tenant_id IS NULL``) — before #2085 it silently minted rows
       under the calling operator's JWT tenant, diverging from the MCP
       surface's documented "omit = global".
    2. The MCP sibling ``meho_connector_ingest`` with ``tenant_id``
       *omitted* targets the same built-in / global scope.
    3. Re-ingesting the **same spec** over the other surface is
       therefore an idempotent dedup hit (``inserted_count == 0``,
       every op skipped): both writes address the same namespace, so
       no caller-tenant shadow copy is minted (the failure mode the
       v0.14.0 cycle-10 dogfood hit as a 136-op duplicate row).

    Lives here rather than in ``test_mcp_tools_connector_ingest.py``
    because the REST leg needs this module's real-pipeline machinery
    (JWT mint + SSRF mock + LLM stub); the MCP-side behaviour tests use
    a *fake* pipeline service, which cannot exercise the scope-aware
    dedup. The MCP leg follows that file's established convention of
    driving the handler coroutine directly.
    """
    from meho_backplane.mcp.tools import connector_ingest as ci_mod
    from tests.mcp_test_fixtures import OPERATOR_TENANT_ID, build_operator

    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: t
  version: '1'
paths:
  /items:
    get:
      summary: list items
      responses:
        '200':
          description: ok
  /items/{id}:
    get:
      summary: get item
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
      responses:
        '200':
          description: ok
""",
    )
    propose_json = (
        '[{"group_key": "items", "name": "Items", '
        '"when_to_use": "Use these operations to manage items."}]'
    )
    assign_json = '{"GET:/items": "items", "GET:/items/{id}": "items"}'
    set_llm_client_factory(
        lambda: _StubLlmClient(
            propose_response=propose_json,
            assign_response=assign_json,
        ),
    )

    key, token = _admin_token(tenant_id=OPERATOR_TENANT_ID)
    triple = {"product": "scopeprobe", "version": "1.0", "impl_id": "scopeprobe-rest"}
    with (
        respx.mock as mock_router,
        patch(
            "meho_backplane.operations.ingest._upsert.encode_endpoint_text",
            AsyncMock(return_value=[0.25] * 384),
        ),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="spec-scopeprobe.yaml")

        # Leg 1 — REST with the operator's JWT and NO tenant_id in the
        # body → the built-in / global scope (#2085), not the caller's
        # JWT tenant.
        rest_response = client.post(
            "/api/v1/connectors/ingest",
            json={**triple, "specs": [{"uri": spec_url}], "async": False},
            headers=_authed(token),
        )
        assert rest_response.status_code == 200, rest_response.text
        rest_ingestion = rest_response.json()["ingestion"]
        assert rest_ingestion["inserted_count"] == 2
        assert rest_ingestion["skipped_count"] == 0

        # Leg 2 — the MCP handler with ``tenant_id`` omitted → the same
        # global scope. Same spec, same triple, real pipeline service
        # (the handler reads the stub LLM factory installed above via
        # ``get_llm_client_factory``).
        mcp_payload = await ci_mod._ingest_handler(
            build_operator(TenantRole.TENANT_ADMIN, platform_admin=True),
            {**triple, "specs": [{"uri": spec_url}]},
        )

    # Parity: both writes addressed the global namespace, so the second
    # pass is an idempotent dedup hit — no op re-inserted, no shadow copy.
    mcp_ingestion = mcp_payload["ingestion"]
    assert mcp_ingestion["inserted_count"] == 0
    assert mcp_ingestion["skipped_count"] == 2
    assert mcp_ingestion["updated_count"] == 0

    # The DB carries exactly ONE copy of the two op rows, under the
    # global scope; the caller's tenant namespace stays empty. This is
    # the row-count assertion #2085's acceptance criteria require:
    # exactly one (impl_id, version) row set post-ingest.
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(
            select(EndpointDescriptor).where(EndpointDescriptor.product == "scopeprobe"),
        )
        rows = result.scalars().all()
    by_scope: dict[str | None, set[str]] = {}
    for row in rows:
        scope = str(row.tenant_id) if row.tenant_id is not None else None
        by_scope.setdefault(scope, set()).add(row.op_id)
    assert by_scope == {
        None: {"GET:/items", "GET:/items/{id}"},
    }
    assert str(OPERATOR_TENANT_ID) not in by_scope


@pytest.mark.asyncio
async def test_ingest_explicit_own_tenant_id_mints_tenant_scoped_rows(
    client: TestClient,
    tmp_path: Any,
) -> None:
    """An explicit own-tenant ``tenant_id`` in the body scopes the rows to that tenant.

    The tenant-curated write path stays reachable after #2085 flipped
    the *omission* default to global: passing the calling operator's
    own tenant UUID lands the rows under that tenant (the same
    semantics the MCP tool documents for an explicit ``tenant_id``).
    """
    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: t
  version: '1'
paths:
  /items:
    get:
      summary: list items
      responses:
        '200':
          description: ok
""",
    )
    propose_json = (
        '[{"group_key": "items", "name": "Items", '
        '"when_to_use": "Use these operations to manage items."}]'
    )
    assign_json = '{"GET:/items": "items"}'
    set_llm_client_factory(
        lambda: _StubLlmClient(
            propose_response=propose_json,
            assign_response=assign_json,
        ),
    )
    tenant_a = uuid.uuid4()
    key, token = _admin_token(tenant_id=tenant_a)
    with (
        respx.mock as mock_router,
        patch(
            "meho_backplane.operations.ingest._upsert.encode_endpoint_text",
            AsyncMock(return_value=[0.25] * 384),
        ),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="spec-owntenant.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "scopetenant",
                "version": "1.0",
                "impl_id": "scopetenant-rest",
                "specs": [{"uri": spec_url}],
                "tenant_id": str(tenant_a),
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 200, response.text
    assert response.json()["ingestion"]["inserted_count"] == 1

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(
            select(EndpointDescriptor).where(EndpointDescriptor.product == "scopetenant"),
        )
        rows = result.scalars().all()
    assert {row.tenant_id for row in rows} == {tenant_a}


@pytest.mark.asyncio
async def test_ingest_yaml_timestamp_examples_persist_as_strings(
    client: TestClient,
) -> None:
    """A YAML spec with unquoted date/timestamp examples ingests + persists verbatim (#2272).

    The descriptor INSERT used to crash with ``StatementError: Object of
    type datetime is not JSON serializable`` because YAML 1.1 typed the
    unquoted ``example:`` scalars as ``datetime`` / ``date``. The ingest
    loader now keeps them as the author's raw strings, so the row lands
    and the persisted ``parameter_schema`` / ``response_schema`` carry the
    exact strings the spec author wrote.
    """
    propose_json = (
        '[{"group_key": "events", "name": "Events", '
        '"when_to_use": "Use these operations to inspect events."}]'
    )
    assign_json = '{"GET:/events": "events"}'
    set_llm_client_factory(
        lambda: _StubLlmClient(
            propose_response=propose_json,
            assign_response=assign_json,
        ),
    )
    key, token = _admin_token()
    with (
        respx.mock as mock_router,
        patch(
            "meho_backplane.operations.ingest._upsert.encode_endpoint_text",
            AsyncMock(return_value=[0.25] * 384),
        ),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(
            mock_router,
            _OPENAPI_FIXTURES / "timestamp_examples_30.yaml",
            path="timestamp-examples.yaml",
        )
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "tsexample",
                "version": "1.0",
                "impl_id": "tsexample-rest",
                "specs": [{"uri": spec_url}],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 200, response.text
    assert response.json()["ingestion"]["inserted_count"] == 1

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(
            select(EndpointDescriptor).where(EndpointDescriptor.product == "tsexample"),
        )
        rows = result.scalars().all()
    assert len(rows) == 1
    row = rows[0]

    since = row.parameter_schema["properties"]["since"]
    assert since["example"] == "2000-01-23T04:56:07.000+00:00"
    assert isinstance(since["example"], str)
    assert row.parameter_schema["properties"]["on_date"]["example"] == "2024-01-15"

    assert row.response_schema is not None
    resp_props = row.response_schema["properties"]
    assert resp_props["observed_on"]["example"] == "2024-01-15"
    assert resp_props["observed_at"]["example"] == "2000-01-23T04:56:07.000+00:00"
    assert resp_props["quoted_at"]["example"] == "2019-07-21T17:32:28Z"


def test_ingest_cross_tenant_tenant_id_rejected_403(client: TestClient) -> None:
    """A ``tenant_id`` that is not the caller's own tenant is rejected 403.

    The scope guard (:meth:`IngestionPipelineService.authorize_scope`,
    run eagerly at the route since #2208 and re-run inside the service)
    fires before any spec fetch or DB write, so the probe needs no
    reachable spec — the dummy https URI is never dereferenced. This is
    the cross-tenant-write hole #2085's body field must NOT open.
    """
    tenant_a = uuid.uuid4()
    other_tenant = uuid.uuid4()
    key, token = _admin_token(tenant_id=tenant_a, platform_admin=False)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "scopedenied",
                "version": "1.0",
                "impl_id": "scopedenied-rest",
                "specs": [{"uri": "https://specs.test/never-fetched.yaml"}],
                "tenant_id": str(other_tenant),
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 403, response.text
    assert "cannot ingest into" in response.json()["detail"]


def test_ingest_platform_admin_foreign_tenant_id_passes_scope_gate(
    client: TestClient,
) -> None:
    """A ``platform_admin`` naming another tenant passes the route gate (#3800).

    Driven as a dry run with inline spec content, so the request passes
    the eager :func:`_authorize_write_scope_or_403` gate and the
    service-layer re-check without any fetch or DB write.
    """
    tenant_a = uuid.uuid4()
    other_tenant = uuid.uuid4()
    key, token = _admin_token(tenant_id=tenant_a, platform_admin=True)
    spec = (
        'openapi: "3.1.0"\n'
        "info: {title: Scope fixture, version: '1.0.0'}\n"
        "paths:\n"
        "  /things:\n"
        "    get:\n"
        "      operationId: listThings\n"
        "      responses: {'200': {description: ok}}\n"
    )
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "scopeallowed",
                "version": "1.0",
                "impl_id": "scopeallowed-rest",
                "specs": [{"uri": "fixture://scopeallowed/spec.yaml", "content": spec}],
                "tenant_id": str(other_tenant),
                "dry_run": True,
            },
            headers=_authed(token),
        )
    assert response.status_code == 200, response.text
    assert response.json()["ingestion"]["inserted_count"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("run_async", [False, True], ids=["sync", "async"])
async def test_ingest_builtin_scope_rejected_403_for_tenant_admin(
    client: TestClient,
    run_async: bool,
) -> None:
    """An omitted ``tenant_id`` is the built-in scope, which needs ``platform_admin``.

    The rows of a built-in connector are shared by every tenant, so a
    tenant_admin without ``platform_admin`` gets a 403 on both branches,
    before any spec fetch, job row or row write. An existing built-in
    connector keeps its rows as they are.
    """
    from meho_backplane.api.v1.connectors_ingest import _background_tasks
    from meho_backplane.operations.ingest import get_job_registry

    await _seed_connector(tenant_id=None, product="scopedenied", impl_id="scopedenied-rest")
    before = await _group_statuses(tenant_id=None)
    key, token = _admin_token(platform_admin=False)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "scopedenied",
                "version": "9.0",
                "impl_id": "scopedenied-rest",
                "specs": [{"uri": "https://specs.test/never-fetched.yaml"}],
                "async": run_async,
            },
            headers=_authed(token),
        )
    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    assert detail.startswith("built-in connector ingest requires platform_admin")
    assert await _group_statuses(tenant_id=None) == before
    assert get_job_registry()._jobs == {}
    assert not _background_tasks


def test_ingest_async_cross_tenant_tenant_id_rejected_403_no_job(
    client: TestClient,
) -> None:
    """Async branch: a foreign ``tenant_id`` 403s synchronously; no job row (#2208).

    Before the route-level eager :meth:`IngestionPipelineService.authorize_scope`
    check, the async branch minted the job row and detached the
    pipeline *before* the service-layer guard ran — the caller got a
    202 plus a ``failed`` job scoped to the foreign tenant, which
    their poll on ``GET /ingest/jobs/{id}`` could never see (the job
    read gate is tenant-scoped). The fix makes both branches fail the
    same request the same way: a synchronous 403 with the sync path's
    exact plain-string detail, and nothing minted or detached.
    """
    from meho_backplane.api.v1.connectors_ingest import _background_tasks
    from meho_backplane.operations.ingest import get_job_registry

    tenant_a = uuid.uuid4()
    other_tenant = uuid.uuid4()
    key, token = _admin_token(tenant_id=tenant_a, platform_admin=False)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "scopedenied",
                "version": "1.0",
                "impl_id": "scopedenied-rest",
                "specs": [{"uri": "https://specs.test/never-fetched.yaml"}],
                "tenant_id": str(other_tenant),
                # Explicit for readability — async=true is also the
                # default, i.e. the exact shape the consumer hit.
                "async": True,
            },
            headers=_authed(token),
        )
    assert response.status_code == 403, response.text
    # Same body shape as the sync branch: a plain-string ``detail``
    # carrying the shared PermissionError message.
    assert response.json() == {
        "detail": (f"operator tenant_id={tenant_a} cannot ingest into tenant_id={other_tenant}"),
    }
    # The load-bearing #2208 assertions: the 403 fired BEFORE the async
    # branch created its job row or detached the pipeline task — there
    # is nothing to poll and nothing running. (The autouse
    # ``_reset_ingest_job_registry`` fixture guarantees the registry
    # started this test empty.)
    assert get_job_registry()._jobs == {}
    assert _background_tasks == {}


@pytest.mark.asyncio
async def test_pipeline_service_authorize_scope_stays_defence_in_depth() -> None:
    """The service-layer scope guard survives the #2208 route hoist.

    The eager route-level check means HTTP traffic never reaches the
    service layer with a foreign ``tenant_id`` — so this test drives
    :meth:`IngestionPipelineService.ingest` directly (the CLI / MCP
    siblings' path, no route gate) and proves the in-service
    :meth:`~IngestionPipelineService.authorize_scope` re-check still
    raises :class:`PermissionError` before any spec fetch or DB write
    (the dummy https URI is never dereferenced; no respx mock is
    active, so a fetch attempt would error differently).
    """
    from meho_backplane.auth.operator import Operator
    from meho_backplane.operations.ingest import SpecSource

    operator = Operator(
        sub="op-direct",
        raw_jwt="test-jwt",
        tenant_id=uuid.uuid4(),
        tenant_role=TenantRole.TENANT_ADMIN,
    )
    service = IngestionPipelineService(operator=operator)
    with pytest.raises(PermissionError, match="cannot ingest into"):
        await service.ingest(
            product="scopedenied",
            version="1.0",
            impl_id="scopedenied-rest",
            specs=[SpecSource(uri="https://specs.test/never-fetched.yaml")],
            tenant_id=uuid.uuid4(),
        )


def test_ingest_tenant_id_omission_semantics_documented_cross_surface() -> None:
    """The omit-equals-global semantics is documented identically on both surfaces (#2085).

    Acceptance criteria 4 + 5 of the task: the ingest request schema
    carries a non-empty ``description`` for ``tenant_id`` (it renders
    into the generated ``openapi.json`` / CLI snapshot via
    ``model_json_schema``), and the MCP tool description states the
    same omission semantics, so the two surfaces can no longer
    contradict each other on what an omitted ``tenant_id`` means.
    """
    from meho_backplane.mcp.tools.connector_ingest import _INGEST_DESCRIPTION
    from meho_backplane.operations.ingest import IngestRequest

    field = IngestRequest.model_fields["tenant_id"]
    assert field.description, "IngestRequest.tenant_id must carry a schema description"
    # Both surfaces state the same resolution: omission → global scope.
    for surface_text in (field.description, _INGEST_DESCRIPTION):
        lowered = surface_text.lower()
        assert "omit" in lowered
        assert "global" in lowered
    # The description flows into the OpenAPI request schema (and from
    # there into the committed CLI snapshot on regen).
    schema = IngestRequest.model_json_schema()
    assert schema["properties"]["tenant_id"]["description"] == field.description


def test_ingest_bad_spec_returns_400(client: TestClient, tmp_path: Any) -> None:
    """Unparseable spec → 400 from the InvalidSpecError mapper."""
    spec_path = tmp_path / "bad.yaml"
    spec_path.write_text("not: a: valid spec")
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="bad-spec.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "test",
                "version": "1.0",
                "impl_id": "test-impl",
                "specs": [{"uri": spec_url}],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 400


def test_ingest_swagger_2_spec_returns_structured_unsupported_spec_400(
    client: TestClient, tmp_path: Any
) -> None:
    """Swagger 2.0 spec → 400 carrying the ``unsupported_spec`` envelope.

    #1610 regression (REST half of the MCP parity #1534 closed): the
    route used to collapse the typed :exc:`UnsupportedSpecError` to a
    bare ``detail="<str(exc)>"`` 400, so a REST/SDK caller had to
    re-parse prose to learn the spec flavour was the problem. The
    body now carries the shared builder's envelope — the stable
    ``unsupported_spec`` classifier plus the message that names the
    declared ``swagger`` version and the conversion remediation (the
    CLI path first, #5028).
    """
    spec_path = tmp_path / "swagger2.yaml"
    spec_path.write_text(
        """swagger: '2.0'
info:
  title: legacy harbor
  version: '1.0'
paths:
  /items:
    get:
      summary: list items
      responses:
        '200':
          description: ok
""",
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="swagger2.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "legacy",
                "version": "1.0",
                "impl_id": "legacy-impl",
                "specs": [{"uri": spec_url}],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert detail["detail"] == "unsupported_spec"
    assert "swagger='2.0'" in detail["message"]
    assert "meho connector ingest" in detail["message"]
    assert "file://" in detail["message"]
    assert "converter.swagger.io" not in detail["message"]


#: One case per parser-family ``SpecError`` sibling the REST 400 handler
#: maps (#1610): the exception instance the stubbed pipeline raises and
#: the shared builder whose envelope the wire body must equal verbatim.
#: Builders are imported from ``operations/ingest/error_envelopes`` via
#: the package root — the same single source of truth the MCP dispatch
#: table uses — so this test fails if the route ever re-grows a local
#: envelope shape.
_SPEC_ERROR_FAMILY_CASES = [
    pytest.param(
        InvalidSpecError("OpenAPI document must parse to a mapping, got list"),
        build_invalid_spec_detail,
        id="invalid_spec",
    ),
    pytest.param(
        UnsupportedSpecError("OpenAPI version '4.0.0' is not supported (expected 3.0.x or 3.1.x)"),
        build_unsupported_spec_detail,
        id="unsupported_spec",
    ),
    pytest.param(
        InvalidSchemaError("$ref '#/components/schemas/Missing' does not resolve"),
        build_invalid_schema_detail,
        id="invalid_schema",
    ),
    pytest.param(
        OpIdCollision(
            op_ids=["GET:/api/items"],
            product="test",
            version="1.0",
            impl_id="test-impl",
            existing_spec_source="a.yaml",
            incoming_spec_source="b.yaml",
        ),
        build_op_id_collision_detail,
        id="op_id_collision",
    ),
    pytest.param(
        LlmOutputInvalid(
            pass_name="propose_groups",
            raw_output="not json",
            parse_error=ValueError("invalid JSON"),
        ),
        build_llm_output_invalid_detail,
        id="llm_output_invalid",
    ),
]


@pytest.mark.parametrize(("exc", "builder"), _SPEC_ERROR_FAMILY_CASES)
def test_ingest_spec_error_family_returns_structured_400(
    client: TestClient,
    exc: Exception,
    builder: Callable[[Any], dict[str, Any]],
) -> None:
    """Every parser-family ``SpecError`` → 400 with its builder's envelope.

    #1610 — route-mapping test for the five-way dispatch in
    ``_spec_error_http_exception``. The pipeline is stubbed to raise
    each sibling so the test pins the route boundary only (the
    parser/registration/grouping triggers have their own tests); the
    load-bearing assertion is wire-body == builder output, which keeps
    the REST 400 ``detail`` and the MCP ``-32602`` ``error.data``
    member (same builders, see ``raise_invalid_params_for_spec_error``)
    from drifting.
    """
    key, token = _admin_token()
    with (
        respx.mock as mock_router,
        patch.object(IngestionPipelineService, "ingest", AsyncMock(side_effect=exc)),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "test",
                "version": "1.0",
                "impl_id": "test-impl",
                "specs": [{"uri": "https://specs.example.test/never-fetched.yaml"}],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 400, response.text
    assert response.json()["detail"] == builder(exc)


def test_ingest_op_id_collision_400_detail_names_remediation(client: TestClient) -> None:
    """#2273 — the REST 400 ``detail`` names the collision's remediation.

    A cross-call ``OpIdCollision`` (the shape a crashed ingest's stranded
    debris leaves) surfaces on the wire with a structured ``remediation``
    field and a ``message`` that names both remedies: re-ingest under the
    original spec URI, or ``meho_connector_delete`` to clear the debris.
    """
    exc = OpIdCollision(
        op_ids=["GET:/api/items"],
        product="test",
        version="1.0",
        impl_id="test-impl",
        existing_spec_source="https://specs.example.test/a.yaml",
        incoming_spec_source="file:///tmp/a.yaml",
    )
    key, token = _admin_token()
    with (
        respx.mock as mock_router,
        patch.object(IngestionPipelineService, "ingest", AsyncMock(side_effect=exc)),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "test",
                "version": "1.0",
                "impl_id": "test-impl",
                "specs": [{"uri": "https://specs.example.test/never-fetched.yaml"}],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert "original spec URI" in detail["remediation"]
    assert "meho_connector_delete" in detail["remediation"]
    assert "meho_connector_delete" in detail["message"]


def test_ingest_vcenter_9_under_label_8_returns_422(client: TestClient, tmp_path: Any) -> None:
    """G0.9-T8 regression — operator labels a vCenter-9 spec as ``version=8.0``.

    The spec-vs-label cross-check fires before the parser does its
    full operation walk and returns ``422 Unprocessable Entity`` with
    a structured detail naming both ``spec_info_versions`` (with the
    spec's ``9.0.3``) and ``requested_version`` (the operator's
    ``8.0``) so the error message tells the operator exactly what to
    fix.
    """
    spec_path = tmp_path / "vcenter.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: vCenter
  version: '9.0.3'
paths:
  /vcenter/vm:
    get:
      summary: list VMs
      responses:
        '200':
          description: ok
""",
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="vcenter-9.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "vmware",
                "version": "8.0",
                "impl_id": "vmware-rest",
                "specs": [{"uri": spec_url}],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["kind"] == "spec_label_mismatch"
    assert detail["requested_version"] == "8.0"
    assert detail["spec_info_versions"] == [{"spec_uri": spec_url, "info_version": "9.0.3"}]
    # The operator-facing message must mention both versions.
    assert "9.0.3" in detail["message"]
    assert "8.0" in detail["message"]


def test_ingest_compatible_version_drift_succeeds(
    client: TestClient,
    tmp_path: Any,
    stub_embedding_service: AsyncMock,
) -> None:
    """Spec ``info.version=9.0.3`` + label ``9.1`` → inexact-compatible.

    The cross-check classifies this as ``compatible`` (same major,
    different minor) and proceeds — only the cross-major mismatches
    raise 422. The product round-trips its connector_id
    (``drift-9.1`` parses to ``drift``) so the #1817 boundary guard is a
    no-op and the version cross-check is what's under test here.
    """
    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: t
  version: '9.0.3'
paths:
  /items:
    get:
      summary: list items
      responses:
        '200':
          description: ok
""",
    )
    propose_json = (
        '[{"group_key": "items", "name": "Items", '
        '"when_to_use": "Use these operations to manage items."}]'
    )
    assign_json = '{"GET:/items": "items"}'
    set_llm_client_factory(
        lambda: _StubLlmClient(
            propose_response=propose_json,
            assign_response=assign_json,
        ),
    )

    key, token = _admin_token()
    with (
        respx.mock as mock_router,
        patch(
            "meho_backplane.operations.ingest._upsert.encode_endpoint_text",
            AsyncMock(return_value=[0.25] * 384),
        ),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="spec-drift.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "drift",
                "version": "9.1",
                "impl_id": "drift",
                "specs": [{"uri": spec_url}],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 200, response.text


def test_ingest_divergent_product_rejected_with_422(
    client: TestClient,
    tmp_path: Any,
    stub_embedding_service: AsyncMock,
) -> None:
    """A supplied product that does not round-trip its connector_id → 422.

    G0.27 / T3 (#1817). ``--product drift-test --impl-id drift-impl``
    renders ``drift-impl-9.1``, which the dispatcher parses to product
    ``drift`` — so rows ingested under ``drift-test`` would be invisible
    to every dispatch probe and the auto-shim would trip
    ``register_connector_v2``'s round-trip hard-fail. The ingest route
    rejects the divergence up front with a 422
    ``product_impl_id_mismatch`` naming the supplied and derived products,
    before any spec is fetched. This is the operator-facing contract
    change that let the long↔short row-reconciliation helpers be retired:
    a divergent ingest that returned 200 (and silently reconciled) now
    fails loud.
    """
    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: t
  version: '9.0.3'
paths:
  /items:
    get:
      summary: list items
      responses:
        '200':
          description: ok
""",
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="spec-divergent.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "drift-test",  # diverges from the parser-derived "drift"
                "version": "9.1",
                "impl_id": "drift-impl",
                "specs": [{"uri": spec_url}],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["kind"] == "product_impl_id_mismatch"
    assert detail["product"] == "drift-test"
    assert detail["derived_product"] == "drift"
    # The message names both spellings so the operator knows the fix.
    assert "drift-test" in detail["message"]
    assert "drift" in detail["message"]


# ---------------------------------------------------------------------------
# T1 (#1646) — manual --spec spec_info_versions_compatible opt-in
#
# The vRLI catch-22 (a consumer repository): the version-stable
# vRLI ``/api/v2`` surface self-identifies as ``info.version="v2"``
# while the seeded ``VcfLogsConnector`` label is ``9.0``
# (supported_version_range ``>=9.0,<10.0``). Ingesting under ``9.0``
# clears the class-range check (9.0 ∈ the range), so the only gate is
# the spec-vs-label cross-check — which the explicit-quadruple
# ``spec_info_versions_compatible`` band now decouples, exactly as the
# catalog opt-in (#1307) does on the catalog path.
# ---------------------------------------------------------------------------


def _vrli_v2_spec_yaml() -> str:
    """A minimal vRLI-shaped spec that self-versions as ``info.version=v2``.

    Stands in for the pinned 136-op vRLI artifact: the cross-check only
    reads ``info.version`` (via the lightweight ``read_spec_info_version``
    helper), so a single-op spec exercises the same label-vs-spec gate
    the real spec trips. ``packaging`` normalizes ``v2`` to ``2``, which
    is why a ``2.x`` band (→ ``>=2,<3``) covers it while a bare ``v2``
    token is not a valid pattern.
    """
    return """openapi: 3.0.3
info:
  title: VMware Aria Operations for Logs
  version: 'v2'
paths:
  /api/v2/events:
    get:
      summary: query events
      responses:
        '200':
          description: ok
"""


def test_ingest_manual_spec_info_versions_compatible_accepts_self_versioned_spec(
    client: TestClient,
    tmp_path: Any,
    stub_embedding_service: AsyncMock,
) -> None:
    """vRLI ``info.version=v2`` under ``--version 9.0`` + compat ``["2.x"]`` ingests.

    The manual ``--spec`` opt-in (T1 #1646) carries an operator-declared
    compatibility band to ``_validate_spec_versions``, which widens the
    label-vs-spec cross-check against it: ``v2`` normalizes to ``2``,
    inside the ``2.x`` (→ ``>=2,<3``) band, so the otherwise-fatal
    spec/label major mismatch is decoupled and the pipeline runs to
    completion (ops inserted). The seeded ``VcfLogsConnector``
    (``supported_version_range='>=9.0,<10.0'``) covers ``9.0``, so the
    class-range pre-flight stays green — only the cross-check needed the
    opt-in.
    """
    spec_path = tmp_path / "vrli.yaml"
    spec_path.write_text(_vrli_v2_spec_yaml())
    propose_json = (
        '[{"group_key": "events", "name": "Events", '
        '"when_to_use": "Use these operations to query log events."}]'
    )
    assign_json = '{"GET:/api/v2/events": "events"}'
    set_llm_client_factory(
        lambda: _StubLlmClient(
            propose_response=propose_json,
            assign_response=assign_json,
        ),
    )

    key, token = _admin_token()
    with (
        respx.mock as mock_router,
        patch(
            "meho_backplane.operations.ingest._upsert.encode_endpoint_text",
            AsyncMock(return_value=[0.25] * 384),
        ),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="vrli-v2.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "vrli",
                "version": "9.0",
                "impl_id": "vrli-rest",
                "specs": [{"uri": spec_url}],
                "spec_info_versions_compatible": ["2.x"],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 200, response.text
    body = response.json()
    # The cross-check did not raise: the single op was parsed + inserted.
    assert body["ingestion"]["inserted_count"] == 1


def test_ingest_manual_self_versioned_spec_without_opt_in_returns_422(
    client: TestClient, tmp_path: Any
) -> None:
    """Same ingest **without** the opt-in still raises the spec/label mismatch.

    Regression guard: the opt-in is explicit and never default. Omitting
    ``spec_info_versions_compatible`` leaves the historical strict
    cross-check in force, so ``info.version=v2`` under ``--version 9.0``
    is a cross-major mismatch → 422 ``spec_label_mismatch`` naming both
    versions, exactly as it did before T1.
    """
    spec_path = tmp_path / "vrli.yaml"
    spec_path.write_text(_vrli_v2_spec_yaml())
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="vrli-v2-noopt.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "vrli",
                "version": "9.0",
                "impl_id": "vrli-rest",
                "specs": [{"uri": spec_url}],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["kind"] == "spec_label_mismatch"
    assert detail["requested_version"] == "9.0"
    assert detail["spec_info_versions"] == [{"spec_uri": spec_url, "info_version": "v2"}]
    assert "v2" in detail["message"]
    assert "9.0" in detail["message"]


def test_ingest_manual_invalid_compat_pattern_returns_422(
    client: TestClient, tmp_path: Any
) -> None:
    """A bare ``["v2"]`` compat token is rejected at request validation.

    ``v2`` is neither a glob nor a PEP 440 specifier set, so the
    ``IngestRequest`` field validator (mirroring the catalog row's)
    rejects it before any spec is fetched — the operator hears about the
    bad band immediately rather than mid-pipeline. FastAPI surfaces the
    ``ValueError`` as a 422 whose body names the offending field.
    """
    spec_path = tmp_path / "vrli.yaml"
    spec_path.write_text(_vrli_v2_spec_yaml())
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="vrli-v2-badpat.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "vrli",
                "version": "9.0",
                "impl_id": "vrli-rest",
                "specs": [{"uri": spec_url}],
                "spec_info_versions_compatible": ["v2"],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    messages = [err.get("msg", "") for err in response.json()["detail"]]
    assert any("spec_info_versions_compatible" in m for m in messages), messages


# ---------------------------------------------------------------------------
# set_llm_client_factory contract
# ---------------------------------------------------------------------------


def test_set_llm_client_factory_returns_previous_and_restores(
    client: TestClient,
) -> None:
    """The factory setter returns the previous value so callers can restore."""

    def custom_factory() -> LlmClient:  # type: ignore[empty-body]
        ...  # never called in this test

    previous = set_llm_client_factory(custom_factory)
    assert previous is default_llm_client_factory
    restored = set_llm_client_factory(previous)
    assert restored is custom_factory


# ---------------------------------------------------------------------------
# G0.9-T9 (#741) — version label coverage pre-flight at the HTTP layer
# ---------------------------------------------------------------------------


class _RangedTestConnector(Connector):
    """Hand-rolled :class:`Connector` for the 422 pre-flight HTTP tests.

    Pinned ``supported_version_range`` mirrors the real
    ``VmwareRestConnector`` shape so the operator-facing 422 detail
    looks like what a real misconfigured ingest produces.
    """

    product = "t9vmware"
    version = "9.0"
    impl_id = "t9vmware-rest"
    supported_version_range = ">=8.5,<10.0"
    priority = 1

    async def fingerprint(self, target: Any) -> Any:
        raise NotImplementedError

    async def probe(self, target: Any) -> Any:
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> Any:
        raise NotImplementedError


@pytest.fixture
def _registered_ranged_connector() -> Iterator[None]:
    """Register :class:`_RangedTestConnector` for the duration of the test.

    The v2 registry has no per-entry unregister API; this fixture
    inspects the underlying dict and pops the entry on teardown so
    the registration is scoped to the test rather than leaking into
    later cases. The product / impl_id are namespaced (``t9-…``) to
    avoid colliding with any prior auto-shim a happy-path ingest
    test may have left behind.
    """
    from meho_backplane.connectors import registry as _registry_mod
    from meho_backplane.connectors.registry import register_connector_v2

    register_connector_v2(
        product="t9vmware",
        version="9.0",
        impl_id="t9vmware-rest",
        cls=_RangedTestConnector,
    )
    try:
        yield
    finally:
        _registry_mod._REGISTRY_V2.pop(("t9vmware", "9.0", "t9vmware-rest"), None)


def test_ingest_returns_422_when_version_outside_registered_class_range(
    client: TestClient,
    tmp_path: Any,
    stub_embedding_service: AsyncMock,
    _registered_ranged_connector: None,
) -> None:
    """A registered class with ``">=8.5,<10.0"`` + label ``"7.0"`` → 422.

    The pre-flight raises :exc:`UncoveredVersionLabel` (mapped to
    422); the response detail is the structured envelope from
    ``build_uncovered_version_label_detail`` (#1624) — the same dict
    the MCP path ships — naming the submitted triple and each existing
    class's ``supported_version_range`` so the operator (or agent) can
    pick a covered label and retry. The human-readable substrings the
    bare-string body used to carry now live on ``detail["message"]``.
    """
    spec_path = tmp_path / "vcenter.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: vcenter
  version: '7.0'
paths:
  /api/vcenter/cluster:
    get:
      summary: list clusters
      responses:
        '200':
          description: ok
""",
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="vcenter-7.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "t9vmware",
                "version": "7.0",
                "impl_id": "t9vmware-rest",
                "specs": [{"uri": spec_url}],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["product"] == "t9vmware"
    assert detail["version"] == "7.0"
    assert detail["impl_id"] == "t9vmware-rest"
    assert detail["registered_classes"] == [
        {
            "class_name": "_RangedTestConnector",
            "version": "9.0",
            "impl_id": "t9vmware-rest",
            "supported_version_range": ">=8.5,<10.0",
        },
    ]
    # The human-readable substrings the bare-string body carried now
    # live on the structured ``message`` member.
    assert "version='7.0'" in detail["message"]
    assert ">=8.5,<10.0" in detail["message"]
    assert "_RangedTestConnector" in detail["message"]


def test_ingest_uncovered_version_label_wire_body_matches_builder(
    client: TestClient,
    tmp_path: Any,
    stub_embedding_service: AsyncMock,
    _registered_ranged_connector: None,
) -> None:
    """The REST 422 wire body equals ``build_uncovered_version_label_detail``.

    #1624 route-boundary test (the #1610 ``test_ingest_spec_error_family_
    returns_structured_400`` pattern, one status-family over). Pins
    ``response.json()["detail"] == builder(exc)`` for the exception the
    pre-flight raises in this fixture's scenario, so the REST 422 detail
    and the MCP ``-32602`` ``error.data`` member (same shared builder)
    can't drift.
    """
    spec_path = tmp_path / "vcenter.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: vcenter
  version: '7.0'
paths:
  /api/vcenter/cluster:
    get:
      summary: list clusters
      responses:
        '200':
          description: ok
""",
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="vcenter-7-wire.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "t9vmware",
                "version": "7.0",
                "impl_id": "t9vmware-rest",
                "specs": [{"uri": spec_url}],
                "async": False,
            },
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    # The same exception the pre-flight raises for this triple + registered
    # class. ``candidates`` is ``(version, impl_id, class_name, range)``.
    expected_exc = UncoveredVersionLabel(
        product="t9vmware",
        version="7.0",
        impl_id="t9vmware-rest",
        candidates=[("9.0", "t9vmware-rest", "_RangedTestConnector", ">=8.5,<10.0")],
    )
    assert response.json()["detail"] == build_uncovered_version_label_detail(expected_exc)


def test_ingest_dry_run_returns_422_when_version_outside_registered_class_range(
    client: TestClient,
    tmp_path: Any,
    _registered_ranged_connector: None,
) -> None:
    """``dry_run=true`` runs the same pre-flight → 422.

    Catches the orphan-at-ingest mistake during validation so
    operators don't ship a misconfigured ingest by trusting a
    successful dry-run.
    """
    spec_path = tmp_path / "vcenter.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: vcenter
  version: '7.0'
paths:
  /api/vcenter/cluster:
    get:
      summary: list clusters
      responses:
        '200':
          description: ok
""",
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="vcenter-7-dryrun.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "t9vmware",
                "version": "7.0",
                "impl_id": "t9vmware-rest",
                "specs": [{"uri": spec_url}],
                "dry_run": True,
            },
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["version"] == "7.0"
    assert detail["registered_classes"][0]["supported_version_range"] == ">=8.5,<10.0"
    assert "version='7.0'" in detail["message"]


def test_ingest_second_version_under_same_name_passes_pre_flight(
    client: TestClient,
    tmp_path: Any,
) -> None:
    """A dry run of a second label is accepted when only a stand-in class exists (#4728)."""
    from meho_backplane.connectors import registry as _registry_mod
    from meho_backplane.operations.ingest.connector_registration import (
        ensure_connector_class_registered,
    )

    ensure_connector_class_registered(
        product="t4728nw", version="19.14", impl_id="t4728nw-rest", base_url=None
    )
    spec_path = tmp_path / "nw.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: nw
  version: '19.12'
paths:
  /nw/clients:
    get:
      summary: list clients
      responses:
        '200':
          description: ok
""",
    )
    key, token = _admin_token()
    try:
        with respx.mock as mock_router:
            _mock_discovery_and_jwks(mock_router, _public_jwks(key))
            spec_url = _register_spec_at_https(mock_router, spec_path, path="nw-1912.yaml")
            response = client.post(
                "/api/v1/connectors/ingest",
                json={
                    "product": "t4728nw",
                    "version": "19.12",
                    "impl_id": "t4728nw-rest",
                    "specs": [{"uri": spec_url}],
                    "dry_run": True,
                },
                headers=_authed(token),
            )
    finally:
        _registry_mod._REGISTRY_V2.pop(("t4728nw", "19.14", "t4728nw-rest"), None)
    assert response.status_code == 200, response.text


def test_ingest_impl_id_with_dash_then_digit_returns_422(client: TestClient) -> None:
    """An impl_id such as ``t4728nw-rest-1912`` is refused with a clear 422 (#4728)."""
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "t4728nw",
                "version": "19.12",
                "impl_id": "t4728nw-rest-1912",
                "specs": [{"uri": "https://example.test/nw.yaml"}],
                "dry_run": True,
            },
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["kind"] == "impl_id_ends_in_digits"
    assert "t4728nw-rest-1912" in detail["message"]


# ---------------------------------------------------------------------------
# #2977 — reject epoch-versioned (non-idempotent probe) registrations
# ---------------------------------------------------------------------------


def test_ingest_request_rejects_epoch_version() -> None:
    """``IngestRequest`` rejects a bare Unix-epoch ``version`` (#2977).

    The one validator both the REST route and the MCP tool construct
    through — so the guard fires on every surface. A 10-digit epoch is
    the signature of the consumer probe-then-ingest loop that minted the
    unbounded ``fleet-rest-probe-<epoch>`` catalog rows.
    """
    from pydantic import ValidationError

    from meho_backplane.operations.ingest import IngestRequest, SpecSource

    with pytest.raises(ValidationError) as exc_info:
        IngestRequest(
            product="fleet",
            version="1699999999",
            impl_id="fleet-rest-probe",
            specs=[SpecSource(uri="https://specs.test/never-fetched.yaml")],
        )
    assert "connector_version_epoch_rejected" in str(exc_info.value)


def test_ingest_request_accepts_stable_version() -> None:
    """A legitimate product-line ``version`` passes untouched."""
    from meho_backplane.operations.ingest import IngestRequest, SpecSource

    req = IngestRequest(
        product="fleet",
        version="9.0",
        impl_id="fleet-rest",
        specs=[SpecSource(uri="https://specs.test/never-fetched.yaml")],
    )
    assert req.version == "9.0"


def test_ingest_request_catalog_shape_unaffected_by_epoch_guard() -> None:
    """The catalog-driven shape (``version`` unset) is not touched.

    ``version`` is resolved server-side from the packaged catalog after
    validation, so the epoch guard has nothing to check here.
    """
    from meho_backplane.operations.ingest import IngestRequest

    req = IngestRequest(catalog_entry="vmware/9.0")
    assert req.version is None


@pytest.mark.parametrize(
    ("version", "rejected"),
    [
        ("1699999999", True),  # 10-digit epoch seconds
        ("169999999", True),  # 9-digit — at the floor, still an epoch
        ("16999999", False),  # 8-digit — below the floor
        ("2026", False),  # calendar-year-ish short integer
        ("9.0", False),  # dotted product-line version
        ("2026-04", False),  # date-style version with a dash
        ("2.x", False),  # glob-style version
    ],
)
def test_ingest_request_epoch_version_boundary(version: str, rejected: bool) -> None:
    """Lock the 9-digit epoch floor: >= 9 bare digits rejected, else accepted."""
    from pydantic import ValidationError

    from meho_backplane.operations.ingest import IngestRequest, SpecSource

    def _build() -> IngestRequest:
        return IngestRequest(
            product="widget",
            version=version,
            impl_id="widget-rest",
            specs=[SpecSource(uri="https://specs.test/never-fetched.yaml")],
        )

    if rejected:
        with pytest.raises(ValidationError, match="connector_version_epoch_rejected"):
            _build()
    else:
        assert _build().version == version


def test_ingest_returns_422_on_epoch_version(client: TestClient) -> None:
    """End-to-end: POST with an epoch ``version`` → 422 with the classifier.

    Validation fails at body-parse (before the handler, so no spec is
    fetched); the ``snake_case`` classifier surfaces in the 422 body.
    """
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "fleet",
                "version": "1699999999",
                "impl_id": "fleet-rest-probe",
                "specs": [{"uri": "https://specs.test/never-fetched.yaml"}],
            },
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    assert "connector_version_epoch_rejected" in response.text


# ---------------------------------------------------------------------------
# #3061 — reject probe-epoch impl_id (epoch in the impl_id tail, not version)
# ---------------------------------------------------------------------------


def test_ingest_request_rejects_probe_epoch_impl_id() -> None:
    """``IngestRequest`` rejects an ``impl_id`` ending in ``-probe-<epoch>`` (#3061).

    The shape ``0075`` missed: the epoch rides the ``impl_id`` tail while
    the ``version`` is a legitimate ``9.0``, so the version-keyed guard
    never fires. The impl_id guard fires on the one validator both the REST
    route and the MCP tool construct through, so every surface fails closed.
    """
    from pydantic import ValidationError

    from meho_backplane.operations.ingest import IngestRequest, SpecSource

    with pytest.raises(ValidationError) as exc_info:
        IngestRequest(
            product="fleet",
            version="9.0",
            impl_id="fleet-rest-probe-1784123249",
            specs=[SpecSource(uri="https://specs.test/never-fetched.yaml")],
        )
    assert "connector_impl_id_probe_epoch_rejected" in str(exc_info.value)


def test_ingest_request_accepts_stable_probe_impl_id() -> None:
    """A bare ``-probe`` impl_id (no epoch tail) passes untouched.

    ``fleet-rest-probe`` is the stable "one probe registration per impl"
    pattern #2977 asked for; it must not trip the ``-probe-<epoch>`` guard.
    """
    from meho_backplane.operations.ingest import IngestRequest, SpecSource

    req = IngestRequest(
        product="fleet",
        version="9.0",
        impl_id="fleet-rest-probe",
        specs=[SpecSource(uri="https://specs.test/never-fetched.yaml")],
    )
    assert req.impl_id == "fleet-rest-probe"


@pytest.mark.parametrize(
    ("impl_id", "rejected"),
    [
        ("fleet-rest-probe-1784123249", True),  # 10-digit epoch tail — the defect
        ("fleet-rest-probe-169999999", True),  # 9-digit — at the floor, still an epoch
        ("fleet-rest-probe-16999999", False),  # 8-digit — below the floor
        ("fleet-rest-probe", False),  # bare -probe, no epoch tail
        ("fleet-rest", False),  # stable dispatch-canonical impl_id
        ("net-probe", False),  # sibling stable probe impl
        ("vmware-rest-probe", False),  # sibling stable probe impl
        ("vcd", False),  # single-token impl_id
        ("fleet-rest-probe-1784123249-extra", False),  # epoch not at the tail
    ],
)
def test_ingest_request_probe_epoch_impl_id_boundary(impl_id: str, rejected: bool) -> None:
    """Lock the ``-probe-<epoch>`` shape: 9+ trailing digits after ``-probe-`` rejected."""
    from pydantic import ValidationError

    from meho_backplane.operations.ingest import IngestRequest, SpecSource

    def _build() -> IngestRequest:
        return IngestRequest(
            product="fleet",
            version="9.0",
            impl_id=impl_id,
            specs=[SpecSource(uri="https://specs.test/never-fetched.yaml")],
        )

    if rejected:
        with pytest.raises(ValidationError, match="connector_impl_id_probe_epoch_rejected"):
            _build()
    else:
        assert _build().impl_id == impl_id


def test_probe_epoch_guard_spares_every_registered_impl_id() -> None:
    """No shipped connector's ``impl_id`` matches the ``-probe-<epoch>`` guard.

    The guard is a blanket predicate on the ingest boundary, so a
    false-positive would reject a legitimate re-ingest. Enumerate every
    registered ``(product, version, impl_id)`` triple in the v2 registry
    and assert none of the impl_ids trip the predicate — a live regression
    fence over the whole connector catalog (``vcd`` / ``vrops8`` /
    ``vmware-rest`` / the stable ``*-probe`` impls all included).
    """
    from meho_backplane.connectors.registry import (
        _eager_import_connectors,
        list_connector_impls,
    )
    from meho_backplane.operations.ingest.api_schemas import _impl_id_looks_like_probe_epoch

    _eager_import_connectors()
    impls = list_connector_impls()
    assert impls, "expected a populated v2 connector registry"

    offenders = [
        impl_id
        for (_product, _version, impl_id) in impls
        if _impl_id_looks_like_probe_epoch(impl_id)
    ]
    assert not offenders, f"registered impl_ids must not match the probe-epoch guard: {offenders}"


def test_ingest_returns_422_on_probe_epoch_impl_id(client: TestClient) -> None:
    """End-to-end: POST with a ``-probe-<epoch>`` impl_id → 422 with the classifier.

    Validation fails at body-parse (before the handler, so no spec is
    fetched); the ``snake_case`` classifier surfaces in the 422 body.
    """
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "product": "fleet",
                "version": "9.0",
                "impl_id": "fleet-rest-probe-1784123249",
                "specs": [{"uri": "https://specs.test/never-fetched.yaml"}],
            },
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    assert "connector_impl_id_probe_epoch_rejected" in response.text


# ---------------------------------------------------------------------------
# G0.14-T9 (#1150) — catalog-driven REST ingest shape
# ---------------------------------------------------------------------------


def _patch_catalog(
    monkeypatch: pytest.MonkeyPatch,
    *,
    entries: list[dict[str, Any]],
    with_fixture_files: bool = False,
) -> None:
    """Install a fake packaged catalog for the route's resolver.

    With *with_fixture_files*, the rows read their ``spec_resource`` and
    ``profile_resource`` from the test catalog folder
    (``tests/fixtures/catalog/``) instead of MEHO's own packages.

    The route handler calls :func:`load_catalog`, which is cached with
    ``functools.lru_cache``. The cleanest swap is to drop the cache and
    monkey-patch the module-level callable on the symbol the route
    actually imports — without that, an earlier test in the file may
    have warmed the cache against the on-disk catalog and the patched
    entries never reach the resolver.
    """
    from meho_backplane.operations.ingest import catalog as _catalog_mod
    from meho_backplane.operations.ingest.catalog import (
        ConnectorSpecCatalog,
        ConnectorSpecEntry,
    )

    if with_fixture_files:
        fake = catalog_with_fixture_files(*entries)
    else:
        fake = ConnectorSpecCatalog(entries=tuple(ConnectorSpecEntry(**e) for e in entries))
    _catalog_mod.load_catalog.cache_clear()
    # The route imports ``load_catalog`` via the
    # ``meho_backplane.operations.ingest`` package; patching the
    # package attribute is what the handler resolves at call time.
    import meho_backplane.api.v1.connectors_ingest as _route_mod

    monkeypatch.setattr(_route_mod, "load_catalog", lambda: fake)


def test_ingest_catalog_entry_resolves_and_ingests_successfully(
    client: TestClient,
    tmp_path: Any,
    stub_embedding_service: AsyncMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """G0.14-T9: ``{catalog_entry: "vmware/9.0"}`` resolves server-side and ingests.

    The packaged catalog is patched to a single entry pointing at a
    local-file spec so the request body can stay minimal. The
    response carries the same shape an explicit-quadruple request
    against the resolved triple would produce — the catalog-driven
    shape is sugar over the existing ingest path.
    """
    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: catalog
  version: '9.0'
paths:
  /items:
    get:
      summary: list items
      responses:
        '200':
          description: ok
""",
    )
    catalog_spec_url = f"{_SPEC_BASE}/catalog-spec.yaml"
    # Synthetic catalog entry whose product round-trips its connector_id
    # (``vmwaret9-rest-9.0`` parses to ``vmwaret9``) so the #1817 ingest
    # boundary guard is a no-op; the ``t9`` suffix keeps it distinct from
    # the real ``vmware`` / ``vmware-rest`` registration.
    _patch_catalog(
        monkeypatch,
        entries=[
            {
                "product": "vmwaret9",
                "version": "9.0",
                "impl_id": "vmwaret9-rest",
                "requires_connector_class": "VmwareRestConnector",
                "upstream": (catalog_spec_url,),
            },
        ],
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        mock_router.get(catalog_spec_url).mock(
            return_value=httpx.Response(
                200,
                content=spec_path.read_bytes(),
                headers={"content-type": "application/yaml"},
            )
        )
        response = client.post(
            "/api/v1/connectors/ingest",
            json={"catalog_entry": "vmwaret9/9.0", "dry_run": True},
            headers=_authed(token),
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["ingestion"]["inserted_count"] == 1
    # The resolved triple round-trips into the connector_id the response
    # echoes (`<impl_id>-<version>`) so a REST client sees the resolved
    # identity without needing to re-derive it.
    assert body["ingestion"]["connector_id"] == "vmwaret9-rest-9.0"


def test_ingest_catalog_entry_shipped_spec_loads_content_and_ingests(
    client: TestClient,
    stub_embedding_service: AsyncMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#1964 T1 #1975: a ``spec_resource`` row ingests with a null upstream.

    The row carries no ``upstream`` (the on-ramp serves products whose
    upstream the backend can't dereference) but names a packaged
    ``spec_resource``. The route must load the spec bytes from package
    data into ``SpecSource.content`` and ingest WITHOUT any HTTP fetch —
    so the dry-run succeeds even though no respx mock is installed for an
    upstream URL (there is none).
    """
    _patch_catalog(
        monkeypatch,
        entries=[
            {
                "product": "shippedt1",
                "version": "1.0",
                "impl_id": "shippedt1-rest",
                # Profile-backed naming, but the route only needs the spec
                # to ingest; class-presence is a boot-time validator concern.
                "requires_connector_class": "ProfiledRestConnector_shippedt1",
                "upstream": None,
                "spec_resource": FIXTURE_SPEC_RESOURCE,
                "profile_resource": FIXTURE_PROFILE_RESOURCE,
            },
        ],
        with_fixture_files=True,
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        # No upstream mock — the shipped spec must be used inline; any
        # fetch attempt would raise an unmocked-request error.
        response = client.post(
            "/api/v1/connectors/ingest",
            json={"catalog_entry": "shippedt1/1.0", "dry_run": True},
            headers=_authed(token),
        )
    assert response.status_code == 200, response.text
    body = response.json()
    # The test spec carries exactly one operation.
    assert body["ingestion"]["inserted_count"] == 1
    assert body["ingestion"]["connector_id"] == "shippedt1-rest-1.0"


def test_ingest_catalog_entry_shipped_spec_reingest_is_idempotent(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#2274: a second non-dry-run catalog ingest skips its own rows, not 400.

    The catalog shipped-spec route labels its source ``spec:<resource>``;
    the parser persists that verbatim as a tag and the upsert appends its
    own ``spec:<spec_source>`` marker, so the row carries two ``spec:``
    tags. A first-match extractor recovered the shadowing verbatim tag
    (one ``spec:`` layer short of the real source) and the second ingest
    of the same catalog entry collided with its own rows -- a 400
    ``op_id_collision`` that made the unbacked-composite remediation loop
    (which prints exactly this command) circular. The persisted-then-
    re-ingested, non-dry-run catalog leg is the path CI never covered.
    """
    _patch_catalog(
        monkeypatch,
        entries=[
            {
                "product": "shippedt1",
                "version": "1.0",
                "impl_id": "shippedt1-rest",
                "requires_connector_class": "ProfiledRestConnector_shippedt1",
                "upstream": None,
                "spec_resource": FIXTURE_SPEC_RESOURCE,
                "profile_resource": FIXTURE_PROFILE_RESOURCE,
            },
        ],
        with_fixture_files=True,
    )
    # The test spec carries exactly one op (``GET /things``); the
    # deterministic grouping stub only needs to place that one op.
    set_llm_client_factory(
        lambda: _StubLlmClient(
            propose_response=(
                '[{"group_key": "things", "name": "Things", '
                '"when_to_use": "Use these operations to work with things."}]'
            ),
            assign_response='{"GET:/things": "things"}',
        ),
    )
    key, token = _admin_token()
    with (
        respx.mock as mock_router,
        patch(
            "meho_backplane.operations.ingest._upsert.encode_endpoint_text",
            AsyncMock(return_value=[0.25] * 384),
        ),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        # No upstream mock — the shipped spec is served inline from
        # package data; any fetch attempt would raise an unmocked request.
        first = client.post(
            "/api/v1/connectors/ingest",
            json={"catalog_entry": "shippedt1/1.0", "async": False},
            headers=_authed(token),
        )
        second = client.post(
            "/api/v1/connectors/ingest",
            json={"catalog_entry": "shippedt1/1.0", "async": False},
            headers=_authed(token),
        )
    assert first.status_code == 200, first.text
    assert first.json()["ingestion"]["inserted_count"] == 1
    # The re-ingest is idempotent: success with nothing inserted, not a
    # 400 op_id_collision against the rows the first call just wrote.
    assert second.status_code == 200, second.text
    second_ingestion = second.json()["ingestion"]
    assert second_ingestion["inserted_count"] == 0
    assert second_ingestion["skipped_count"] == 1


def test_ingest_catalog_entry_unknown_returns_structured_422(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """G0.14-T9: unknown ``catalog_entry`` → structured 422 per T11 convention.

    The detail body carries ``detail="catalog_entry_not_found"`` plus
    the offending value and the list of valid alternatives so an agent
    can branch + retry without re-fetching the catalog.
    """
    _patch_catalog(
        monkeypatch,
        entries=[
            {
                "product": "vmware-t9",
                "version": "9.0",
                "impl_id": "vmware-rest-t9",
                "requires_connector_class": "VmwareRestConnector",
                "upstream": ("https://example.lab/spec.yaml",),
            },
        ],
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={"catalog_entry": "nope/1.0"},
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["detail"] == "catalog_entry_not_found"
    assert detail["catalog_entry"] == "nope/1.0"
    assert detail["available_entries"] == ["vmware-t9/9.0"]
    assert "error-message-shape" in detail["message"]


def test_ingest_catalog_entry_and_quadruple_supplied_returns_422_conflict(
    client: TestClient,
) -> None:
    """G0.14-T9: both request shapes supplied → 422 ``catalog_entry_conflict``.

    The validator on :class:`IngestRequest` rejects the mixed body at
    the framework boundary (FastAPI surfaces validator failures as 422
    with the message in ``detail[0]["msg"]``); per T11 convention the
    stable classifier is embedded in the message so clients can branch.
    """
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                "catalog_entry": "vmware/9.0",
                "product": "vmware",
                "version": "9.0",
                "impl_id": "vmware-rest",
                "specs": [{"uri": "/abs/spec.yaml"}],
            },
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    # FastAPI renders validator failures as a list of error objects;
    # the message carries the convention's snake_case classifier so a
    # client can branch on ``catalog_entry_conflict`` without parsing
    # prose.
    messages = [e["msg"] for e in detail]
    assert any("catalog_entry_conflict" in m for m in messages), messages


def test_ingest_empty_body_returns_422_underspecified(
    client: TestClient,
) -> None:
    """G0.14-T9: neither request shape supplied → 422
    ``ingest_request_underspecified``.

    The empty-body shape used to fail "Field required" four times
    (one per quadruple field). The new validator collapses that into
    one classifier-bearing message so the operator's error is
    actionable: pick a shape.
    """
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={},
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    messages = [e["msg"] for e in detail]
    assert any("ingest_request_underspecified" in m for m in messages), messages


_INGEST_QUADRUPLE: dict[str, Any] = {
    "product": "vmware",
    "version": "9.0",
    "impl_id": "vmware-rest",
    "specs": [{"uri": "/abs/spec.yaml"}],
}


@pytest.mark.parametrize(
    ("body", "error_name"),
    [
        ({"catalog_entry": "vmware/9.0", **_INGEST_QUADRUPLE}, "catalog_entry_conflict"),
        (
            {"catalog_entry": "vmware/9.0", "spec_info_versions_compatible": [">=9.0"]},
            "catalog_entry_conflict",
        ),
        ({"catalog_entry": "vmware/9.0", "auth_scheme": "basic"}, "catalog_entry_conflict"),
        ({}, "ingest_request_underspecified"),
        (
            {**_INGEST_QUADRUPLE, "auth_secret_fields": ["password"]},
            "ingest_request_underspecified",
        ),
        ({"product": "vmware", "version": "9.0"}, "ingest_request_underspecified"),
    ],
)
def test_ingest_request_check_keeps_its_error_name_in_the_422(
    body: dict[str, Any],
    error_name: str,
) -> None:
    """Each check of the request shape keeps its documented error name in ``detail[].msg``."""
    app = _build_app()
    app.add_exception_handler(RequestValidationError, request_validation_exception_handler)
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = TestClient(app).post(
            "/api/v1/connectors/ingest", json=body, headers=_authed(token)
        )
    assert response.status_code == 422, response.text
    messages = [error["msg"] for error in response.json()["detail"]]
    assert any(error_name in message for message in messages), messages


@pytest.mark.parametrize(
    ("field", "sent", "error_name"),
    [
        ("version", "1699999999", "connector_version_epoch_rejected"),
        ("impl_id", "fleet-rest-probe-1784123249", "connector_impl_id_probe_epoch_rejected"),
    ],
)
def test_ingest_field_check_keeps_its_error_name_in_the_422(
    field: str,
    sent: str,
    error_name: str,
) -> None:
    """The version and impl_id checks keep their error name in the 422, without the sent value."""
    body: dict[str, Any] = {
        "product": "fleet",
        "version": "9.0",
        "impl_id": "fleet-rest",
        "specs": [{"uri": "https://specs.test/never-fetched.yaml"}],
        field: sent,
    }
    app = _build_app()
    app.add_exception_handler(RequestValidationError, request_validation_exception_handler)
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = TestClient(app).post(
            "/api/v1/connectors/ingest", json=body, headers=_authed(token)
        )
    assert response.status_code == 422, response.text
    messages = [error["msg"] for error in response.json()["detail"]]
    assert any(error_name in message for message in messages), messages
    assert not any(sent in message for message in messages), messages


def test_ingest_catalog_entry_malformed_ref_returns_422(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """G0.14-T9: ``catalog_entry`` without a ``/`` separator → structured 422.

    A reference shape miss is distinct from "valid shape, not in
    catalog" so an agent can branch differently — the first means
    "fix the slash"; the second means "pick a different entry".
    """
    _patch_catalog(
        monkeypatch,
        entries=[
            {
                "product": "vmware-t9",
                "version": "9.0",
                "impl_id": "vmware-rest-t9",
                "requires_connector_class": "VmwareRestConnector",
                "upstream": ("https://example.lab/spec.yaml",),
            },
        ],
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={"catalog_entry": "vmware9.0"},
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["detail"] == "catalog_entry_malformed"
    assert detail["catalog_entry"] == "vmware9.0"
    assert "error-message-shape" in detail["message"]


def test_ingest_catalog_entry_typed_connector_returns_422(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """G0.14-T9: a typed-connector entry (``upstream=null``) → structured 422.

    The catalog ships typed connectors (vault, k8s, bind9) with
    ``upstream=null`` — there is no spec to ingest, but the entry
    exists in the catalog. The detail names the resolved triple so an
    interactive operator sees the entry exists but is intentionally
    typed.
    """
    _patch_catalog(
        monkeypatch,
        entries=[
            {
                "product": "vault-t9",
                "version": "1.x",
                "impl_id": "vault-t9",
                "requires_connector_class": "VaultConnector",
                "upstream": None,
            },
        ],
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={"catalog_entry": "vault-t9/1.x"},
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["detail"] == "catalog_entry_typed_connector"
    assert detail["catalog_entry"] == "vault-t9/1.x"
    assert detail["product"] == "vault-t9"
    assert detail["impl_id"] == "vault-t9"


def test_ingest_catalog_entry_templated_upstream_returns_422(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """G0.14-T9: an fqdn-templated upstream URL → structured 422.

    Appliance-served catalog entries (NSX manager's
    ``https://<nsx-mgr-fqdn>/...``) cannot be dereferenced server-side
    — the placeholder needs an operator-supplied FQDN. The detail
    names the templated URL so the operator sees what to fill in and
    points at the explicit-quadruple fallback.
    """
    _patch_catalog(
        monkeypatch,
        entries=[
            {
                "product": "nsx-t9",
                "version": "4.2",
                "impl_id": "nsx-rest-t9",
                "requires_connector_class": "NsxConnector",
                "upstream": ("https://<nsx-mgr-fqdn>/api/v1/spec/openapi/nsx_api.yaml",),
            },
        ],
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/connectors/ingest",
            json={"catalog_entry": "nsx-t9/4.2"},
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["detail"] == "catalog_entry_templated_upstream"
    assert detail["catalog_entry"] == "nsx-t9/4.2"
    assert detail["templated_upstream"] == [
        "https://<nsx-mgr-fqdn>/api/v1/spec/openapi/nsx_api.yaml",
    ]


def test_ingest_catalog_entry_vmware_9_0_html_portal_returns_422(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """G0.15-T2 (#1211): ``catalog_entry: vmware/9.0`` whose upstream serves
    HTML returns a structured 422 ``catalog_entry_upstream_not_spec`` envelope.

    Before this Task, the Broadcom Developer Portal landing page bytes fell
    through to the YAML decoder and surfaced as ``could not decode spec:
    while scanning for the next token found character that cannot start
    any token in '<file>', line 33, column 1`` -- the HTML doctype on line
    1, opening tags around line 33. The structured envelope replaces that
    with a T11-compliant detail body the operator can act on without
    cross-referencing the byte stream.
    """
    portal_url = "https://developer.broadcom.com/xapis/vsphere-automation-api/latest/"
    # Synthetic entry whose product round-trips (``vmwaret1211-rest-9.0``
    # parses to ``vmwaret1211``) so the test exercises the HTML-portal
    # content-type guard, not the #1817 round-trip guard.
    _patch_catalog(
        monkeypatch,
        entries=[
            {
                "product": "vmwaret1211",
                "version": "9.0",
                "impl_id": "vmwaret1211-rest",
                "requires_connector_class": "VmwareRestConnector",
                "upstream": (portal_url,),
            },
        ],
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        # The Broadcom Developer Portal returns HTML with a 200, not a
        # spec-shaped media type. Mock the fetch so the test exercises
        # the content-type guard without hitting the public internet.
        mock_router.get(portal_url).mock(
            return_value=httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                content=(
                    b"<!doctype html><html><head><title>Broadcom</title></head><body></body></html>"
                ),
            ),
        )
        response = client.post(
            "/api/v1/connectors/ingest",
            json={"catalog_entry": "vmwaret1211/9.0", "async": False},
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["detail"] == "catalog_entry_upstream_not_spec"
    assert detail["catalog_entry"] == "vmwaret1211/9.0"
    assert detail["upstream_url"] == portal_url
    assert detail["content_type"] == "text/html"
    # T11 convention: the human-readable message names the values, the
    # remediation imperative, and the doc reference.
    assert "explicit-quadruple shape" in detail["message"]
    assert "error-message-shape" in detail["message"]


def test_ingest_catalog_entry_sddc_manager_9_0_html_portal_returns_422(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """G0.15-T2 (#1211): ``catalog_entry: sddc-manager/9.0`` has the same
    HTML-portal trap as ``vmware/9.0`` and surfaces the same structured 422.

    The two entries are the cycle's two confirmed offenders per
    a consumer repository sub-signal B; pinning both shapes in
    distinct tests guards against a future refactor that splits the
    detection logic by product.
    """
    portal_url = "https://developer.broadcom.com/xapis/sddc-manager-api/latest/"
    # Synthetic entry whose product round-trips (``sddct1211-rest-9.0``
    # parses to ``sddct1211``) so the HTML-portal guard is what's under
    # test, not the #1817 round-trip guard.
    _patch_catalog(
        monkeypatch,
        entries=[
            {
                "product": "sddct1211",
                "version": "9.0",
                "impl_id": "sddct1211-rest",
                "requires_connector_class": "SddcManagerConnector",
                "upstream": (portal_url,),
            },
        ],
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        mock_router.get(portal_url).mock(
            return_value=httpx.Response(
                200,
                headers={"content-type": "text/html; charset=utf-8"},
                content=b"<!doctype html><html></html>",
            ),
        )
        response = client.post(
            "/api/v1/connectors/ingest",
            json={"catalog_entry": "sddct1211/9.0", "async": False},
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["detail"] == "catalog_entry_upstream_not_spec"
    assert detail["catalog_entry"] == "sddct1211/9.0"
    assert detail["upstream_url"] == portal_url
    assert detail["content_type"] == "text/html"


def test_ingest_explicit_quadruple_html_upstream_returns_422_without_catalog_field(
    client: TestClient,
) -> None:
    """G0.15-T2 (#1211): an explicit-quadruple request whose spec URL serves
    HTML returns the bare ``upstream_not_spec`` envelope (no ``catalog_entry``).

    Same guard, different envelope shape -- the route layer picks
    :func:`build_upstream_not_spec_detail` vs
    :func:`build_catalog_entry_upstream_not_spec_detail` based on
    whether the request started as catalog-driven. This test pins the
    bare shape; the catalog-driven shape is covered by the two tests
    above.
    """
    portal_url = "https://example.lab/not-a-spec.html"
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        mock_router.get(portal_url).mock(
            return_value=httpx.Response(
                200,
                headers={"content-type": "text/html"},
                content=b"<!doctype html><html></html>",
            ),
        )
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                # Single-segment product == impl_id round-trips its
                # connector_id (``explicitquad-1.0`` parses to
                # ``explicitquad``) so the test hits the HTML-upstream
                # guard, not the #1817 round-trip guard.
                "product": "explicitquad",
                "version": "1.0",
                "impl_id": "explicitquad",
                "specs": [{"uri": portal_url}],
                "dry_run": True,
            },
            headers=_authed(token),
        )
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["detail"] == "upstream_not_spec"
    assert "catalog_entry" not in detail
    assert detail["upstream_url"] == portal_url
    assert detail["content_type"] == "text/html"


def test_ingest_packaged_catalog_no_broadcom_portal_fetch_entries_remain() -> None:
    """G0.15-T2 (#1211) audit, revised by #1964 T2 (#1976).

    The original audit asserted ``vmware/9.0`` + ``sddc/9.0`` reached the
    HTTP fetch path with a Broadcom Developer Portal HTML upstream and
    therefore carried the ``catalog_entry_upstream_not_spec`` warning in
    ``notes``. #1976 made both rows PROFILE-BACKED: they now carry
    ``upstream: null`` (the MEHO-authored minimal spec ships as package
    data) so they never reach the fetch-path HTML-portal guard at all.

    The sweep is inverted accordingly: no packaged catalog row still
    points its ``upstream`` at a directly-fetchable Broadcom Developer
    Portal page (the only remaining Broadcom reference, ``nsx/9.0``, is
    fqdn-templated and refused earlier by ``catalog_entry_templated_
    upstream``). A future contributor re-adding a fetchable Broadcom-portal
    upstream without a shipped spec trips here. Pairs with
    ``test_shipped_vmware_sddc_rows_are_profile_backed`` in
    ``test_operations_ingest_catalog.py`` which asserts the positive shape.
    """
    from meho_backplane.operations.ingest.catalog import load_catalog

    catalog = load_catalog()

    # An entry reaches the HTTP fetch path only if it has an upstream and
    # every upstream URL is non-templated; entries with any FQDN-templated
    # URL (NSX) are refused earlier by ``catalog_entry_templated_upstream``
    # (422) before ``_load_spec_bytes`` runs.
    def _reaches_fetch_path(urls: tuple[str, ...]) -> bool:
        return all(("<" not in url and ">" not in url) for url in urls)

    broadcom_fetch_entries = {
        (e.product, e.version)
        for e in catalog.entries
        if e.upstream is not None
        and _reaches_fetch_path(e.upstream)
        and any(url.startswith("https://developer.broadcom.com/") for url in e.upstream)
    }
    assert broadcom_fetch_entries == set(), (
        "a packaged catalog row points its upstream at a directly-fetchable "
        "Broadcom Developer Portal page (which serves text/html, not raw "
        f"OpenAPI): {broadcom_fetch_entries}. Ship a MEHO-authored minimal "
        "spec via spec_resource (the #1976 on-ramp) instead of a fetchable "
        "HTML-portal upstream."
    )


# ---------------------------------------------------------------------------
# CI dry-run fixture over EVERY packaged catalog entry (G0.31-T #2334)
#
# The signal (#2334) was a packaged catalog row whose ``upstream`` pointed
# at an HTML developer-portal page: the resolver fetched it, YAML-decoded the
# HTML, and surfaced an opaque bare-400 ("could not decode spec ... line 33")
# that told the operator nothing actionable. The structured
# ``catalog_entry_upstream_not_spec`` guard (G0.15-T2 #1211) closes that for a
# text/html upstream; this fixture is the CI trip-wire that keeps EVERY
# packaged entry -- present and future -- inside the success-or-structured
# contract so a new row (or a URL edit) can never regress into a bare-400.
#
# Determinism: every fetchable ``upstream`` is mocked (respx) to serve the
# worst case -- an HTML portal page with a 200 -- so no live network is
# touched and the outcome is fixed by the catalog + guard alone. An entry
# that never reaches the fetch path (typed connector -> null upstream;
# fqdn-templated upstream; shipped ``spec_resource``) resolves on its own
# deterministic branch. Whatever the branch, the assertion is uniform:
# the route answers 200 (dry-run parsed a real spec) or a STRUCTURED error
# envelope -- never the opaque YAML/JSON decode 400.
# ---------------------------------------------------------------------------

# Markers of the bare, unstructured decode-error 400 the fixture forbids.
_BARE_DECODE_MARKERS = ("could not decode spec", "invalid yaml", "invalid json")

# A worst-case HTML developer-portal body. The doctype sits on line 1 and
# markup runs well past line 33 -- the exact "line 33, column 1" coordinate
# the original bare-400 reported when the HTML fell through the YAML decoder.
_HTML_PORTAL_BODY = (
    b"<!doctype html>\n<html>\n<head><title>Developer Portal</title></head>\n<body>\n"
    + b"<p>API reference landing page (not a machine-readable spec).</p>\n" * 40
    + b"</body>\n</html>\n"
)


_AddrInfo = list[tuple[int, int, int, str, tuple[str, int]]]


def _resolver_allowing(hosts: set[str]) -> Callable[..., _AddrInfo]:
    """Return a ``getaddrinfo`` stand-in that maps *hosts* to a public IP.

    The SSRF destination guard (#95) resolves the upstream host before it
    opens a socket. respx intercepts the HTTP itself, so the resolver only
    has to hand back a public, non-special address for the catalog entry's
    upstream host(s) (plus the module's fixed test hosts) so the guard lets
    the (already-mocked) fetch proceed -- no live DNS, no live network.
    """

    allowed = set(hosts) | _INGEST_TEST_HOSTS

    # ``*args``/``**kwargs`` mirror the full ``getaddrinfo`` positional arity,
    # and the delegation targets the captured real function (not the still-
    # patched ``socket.getaddrinfo``), so a leaked/active patch on an unrelated
    # caller is a transparent no-op, never a ``TypeError`` or ``RecursionError``
    # (evoila/meho#574, #2385).
    def _resolver(host: str, port: object, *args: object, **kwargs: object) -> _AddrInfo:
        if host in allowed:
            return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (_INGEST_TEST_PUBLIC_IP, 443))]
        return _REAL_GETADDRINFO(host, port, *args, **kwargs)  # type: ignore[arg-type]

    return _resolver


def _packaged_catalog_entries() -> list[tuple[str, str]]:
    """``(product, version)`` for every entry in the real packaged catalog."""
    from meho_backplane.operations.ingest.catalog import load_catalog

    return [(entry.product, entry.version) for entry in load_catalog().entries]


@pytest.mark.parametrize(
    ("product", "version"),
    _packaged_catalog_entries(),
    ids=[f"{p}/{v}" for p, v in _packaged_catalog_entries()],
)
def test_dry_run_every_packaged_catalog_entry_is_success_or_structured_never_bare_400(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    product: str,
    version: str,
) -> None:
    """Every packaged catalog entry dry-run-resolves without a bare-400 (#2334).

    Drives ``POST /connectors/ingest {catalog_entry, dry_run: true}`` against
    each shipped ``(product, version)`` with every fetchable ``upstream``
    mocked to serve an HTML developer-portal page (the worst case). The
    contract, asserted uniformly, is: the route returns 200 (a real spec
    dry-run-parsed) or a STRUCTURED error body (``detail`` is an envelope
    dict carrying a snake_case classifier -- ``catalog_entry_typed_connector``,
    ``catalog_entry_templated_upstream``, ``catalog_entry_upstream_not_spec``,
    ``product_impl_id_mismatch``, ``version_mismatch``, ...), NEVER the opaque
    ``could not decode spec ... line 33`` YAML/JSON decode 400 that the signal
    filed and never an unhandled 500. A future row whose ``upstream`` drifts
    to an HTML portal (or any non-spec content-type) trips here at CI time
    instead of on an operator's first POST.
    """
    from meho_backplane.operations.ingest.catalog import load_catalog

    entry = load_catalog().get(product, version)
    assert entry is not None, f"{product}/{version} vanished from the packaged catalog"

    # Only non-templated upstreams reach the HTTP fetch path; an
    # fqdn-templated URL (``<nsx-mgr-fqdn>``) is refused earlier by
    # ``catalog_entry_templated_upstream`` before any fetch.
    fetch_urls = [u for u in (entry.upstream or ()) if "<" not in u and ">" not in u]
    hosts = {host for u in fetch_urls if (host := urlparse(u).hostname)}
    monkeypatch.setattr(
        "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
        _resolver_allowing(hosts),
    )

    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        for url in fetch_urls:
            mock_router.get(url).mock(
                return_value=httpx.Response(
                    200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    content=_HTML_PORTAL_BODY,
                ),
            )
        response = client.post(
            "/api/v1/connectors/ingest",
            json={"catalog_entry": f"{product}/{version}", "dry_run": True, "async": False},
            headers=_authed(token),
        )

    ref = f"{product}/{version}"
    assert response.status_code != 500, f"{ref} raised an unhandled 500: {response.text}"
    body = response.json()
    detail = body.get("detail") if isinstance(body, dict) else None

    # A bare, unstructured string ``detail`` is exactly the failure mode
    # #2334 targets -- forbid it regardless of the status code.
    if isinstance(detail, str):
        low = detail.lower()
        assert not any(marker in low for marker in _BARE_DECODE_MARKERS), (
            f"{ref} dry-run returned a BARE decode error: {detail!r}. A packaged "
            "catalog entry must resolve to a dry-run success or a structured "
            "error envelope, never the opaque 'could not decode spec' 400 (#2334)."
        )

    if response.status_code == 200:
        return
    # Any non-2xx must be a structured envelope with a snake_case classifier.
    assert response.status_code in (400, 422), f"{ref} unexpected status: {response.text}"
    assert isinstance(detail, dict), (
        f"{ref} dry-run returned a bare-{response.status_code} (unstructured "
        f"detail): {detail!r}. Expected a structured error envelope (#2334)."
    )
    # The envelope must carry a machine-branchable snake_case classifier. The
    # catalog-side 422s key it under ``detail`` (``catalog_entry_*``); the
    # pipeline round-trip / version 422s key it under ``kind``
    # (``product_impl_id_mismatch``, ``version_mismatch``). Accept either so
    # the fixture pins "structured + branchable" without coupling to one shape.
    classifier = detail.get("detail") or detail.get("kind")
    assert isinstance(classifier, str) and classifier, (
        f"{ref} structured error is missing its snake_case classifier "
        f"(no ``detail``/``kind`` key): {detail!r}"
    )


def test_ingest_explicit_quadruple_still_works_regression(
    client: TestClient,
    tmp_path: Any,
) -> None:
    """G0.14-T9 regression guard: the historical explicit-quadruple shape
    still parses + validates after the schema gained ``catalog_entry``.

    The MCP admin tool and any pre-G0.14-T9 REST client send this
    shape; a regression here would break both. The smoke is just the
    dry-run happy path; the rest of the test file covers the deep
    ingest mechanics.
    """
    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: t
  version: '1'
paths:
  /items:
    get:
      summary: list items
      responses:
        '200':
          description: ok
""",
    )
    key, token = _admin_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="spec-quadruple.yaml")
        response = client.post(
            "/api/v1/connectors/ingest",
            json={
                # Product round-trips its connector_id
                # (``testquad-impl-1.0`` parses to ``testquad``) so the
                # #1817 boundary guard is a no-op and the regression under
                # test is the explicit-quadruple shape's parse + dry-run.
                "product": "testquad",
                "version": "1.0",
                "impl_id": "testquad-impl",
                "specs": [{"uri": spec_url}],
                "dry_run": True,
            },
            headers=_authed(token),
        )
    assert response.status_code == 200, response.text
    assert response.json()["ingestion"]["inserted_count"] == 1


# ---------------------------------------------------------------------------
# G0.16-T1 (#1303) — async ingest must not block the request thread
# ---------------------------------------------------------------------------


_PER_OP_PADDING_LINES = "\n".join(
    f"        Resource paragraph {i}: exposes a vendor-shape OpenAPI surface the"
    " consumer dogfood reproduced; padding so the per-op YAML size lands"
    " in the representative-size band."
    for i in range(60)
)


def _build_large_openapi_fixture(spec_path: Any, *, op_count: int) -> int:
    """Write a representative-size OpenAPI fixture; return the file size in bytes.

    Generates *op_count* GET operations under
    ``/api/v{n}/resource_{i}/{id}``, each with a verbose summary, two
    parameters, a JSON-schema response body, plus a multi-paragraph
    description block (:data:`_PER_OP_PADDING_LINES`, ~5 KB) so the
    per-op serialised footprint matches the real-world
    ``vmware/9.0.0.0`` spec (~5-8 KB per op once description blocks
    land). The fixture is YAML so the parser walks the same code
    path as the live spec.

    The repro target from
    a consumer repository Finding 20 is **7.55 MB / 1275 ops**.
    A 1500-op fixture lands ≥ 7 MB which is representative enough for
    the non-blocking-budget assertion -- the issue body's
    "≥ 7 MB / ≥ 1000 ops" guidance applies. Live ingest of the actual
    vmware spec is reserved for the consumer-side dogfood in
    a consumer repository (Finding 20's signal directory).

    Per-op padding lives in a module-level constant rather than a
    per-op-derived string so the builder stays O(op_count) on
    operator count rather than O(op_count * padding_size) on byte
    count -- regenerating the same ~5 KB block per op would
    dominate the fixture builder's wall-clock budget for nothing.
    """
    chunks = [
        "openapi: 3.0.3\n",
        "info:\n",
        "  title: representative-size-stress-fixture\n",
        '  version: "9.0.0.0"\n',
        "  description: |\n",
        "    Stress fixture for G0.16-T1 (#1303).\n",
        "    See backend/tests/cross/test_api_v1_connectors_ingest.py for the\n",
        "    non-blocking-budget assertion this fixture lands.\n",
        "paths:\n",
    ]
    for i in range(op_count):
        chunks.append(f"  /api/v1/resource_{i}/{{resource_id}}:\n")
        chunks.append("    get:\n")
        chunks.append(
            f"      summary: |\n"
            f"        Return the resource_{i} row identified by resource_id. The\n"
            f"        summary intentionally runs across multiple lines so the\n"
            f"        per-op YAML footprint matches the bulky real-world spec\n"
            f"        the consumer dogfood reproduces with.\n"
        )
        chunks.append("      description: |\n")
        chunks.append(
            f"        resource_{i} is a synthetic stand-in for one of the 1275\n"
            f"        typed REST operations in the vmware/9.0.0.0 OpenAPI spec.\n"
        )
        chunks.append(_PER_OP_PADDING_LINES)
        chunks.append("\n")
        chunks.append("      parameters:\n")
        chunks.append("        - name: resource_id\n")
        chunks.append("          in: path\n")
        chunks.append("          required: true\n")
        chunks.append(
            "          schema:\n"
            "            type: string\n"
            "            description: opaque resource identifier\n"
        )
        chunks.append("        - name: filter\n")
        chunks.append("          in: query\n")
        chunks.append("          required: false\n")
        chunks.append(
            "          schema:\n"
            "            type: string\n"
            "            description: optional vendor-shape filter string\n"
        )
        chunks.append("      responses:\n")
        chunks.append("        '200':\n")
        chunks.append("          description: ok\n")
        chunks.append("          content:\n")
        chunks.append("            application/json:\n")
        chunks.append("              schema:\n")
        chunks.append("                type: object\n")
        chunks.append("                properties:\n")
        chunks.append("                  resource_id: { type: string }\n")
        chunks.append("                  metadata: { type: object }\n")
        chunks.append("                  status: { type: string }\n")
        chunks.append("                  created_at: { type: string, format: date-time }\n")
    spec_path.write_text("".join(chunks))
    return spec_path.stat().st_size


@pytest.mark.asyncio
async def test_ingest_async_default_returns_202_with_job_handle(
    tmp_path: Any,
    stub_embedding_service: AsyncMock,
) -> None:
    """G0.16-T1 (#1303): the default ``async=true`` shape returns 202 + handle.

    Acceptance criterion: ``Non-dry-run ingest of a 7.5 MB / 1275-op
    spec completes without crashing the pod (liveness probe never
    times out, restartCount does not increment, pod stays Ready)``.
    The kubelet liveness probe deadline is the asymptotic version
    of "the request returns inside a budget". The integration check
    is the consumer-side dogfood in a consumer repository --
    here we mirror the repro with a representative-size fixture
    (≥ 7 MB / ≥ 1000 ops) and assert the request completes in a
    non-blocking budget that's well under the 25-second probe
    deadline.

    The fixture is generated on the fly so the test file doesn't
    ship a 7 MB spec; ``op_count=1500`` lands around the right
    order of magnitude for the per-op count + total spec size that
    triggered the pod restart in production.

    Driven over an :class:`httpx.AsyncClient` + :class:`ASGITransport`
    rather than the sync :class:`TestClient`. The sync ``TestClient``
    runs each request inside its own short-lived anyio portal, which
    tears the background task down on the POST's return *and* drives
    the route handler under a portal that synchronously waits on the
    task before declaring the response sent -- both effects defeat
    the "the route returns immediately, the task runs off-thread"
    contract this acceptance test exists to pin. The
    :class:`ASGITransport` path is the production-shape loop:
    durable background task, response sent the moment the handler
    awaits :class:`JSONResponse.__call__`. The
    ``test_async_run_returns_handle_then_poll`` test in
    ``test_api_v1_agent_runs.py`` uses the same pattern for the same
    reason.

    The async path's design property: the route returns 202 + handle
    immediately and the heavy pipeline work runs off the request
    thread. The test asserts the route returns in well under 1
    second (a generous bound -- in practice it returns in tens of
    milliseconds because the parser only runs inside the background
    task) regardless of how long the actual pipeline takes.
    """
    import time as _time

    from httpx import ASGITransport

    from meho_backplane.main import app

    spec_path = tmp_path / "stress.yaml"
    spec_size = _build_large_openapi_fixture(spec_path, op_count=1500)
    # Sanity: the fixture lands in the representative-size regime.
    # The real-world target is 7.5 MB; we accept anything ≥ 5 MB so
    # an OpenAPI-emitter tweak that compresses the YAML still keeps
    # the test honest about "representative size".
    assert spec_size >= 5 * 1024 * 1024, (
        f"stress fixture too small ({spec_size} bytes); fail closed so a "
        "future contributor shrinking the fixture trips this assertion "
        "rather than silently weakening the budget guard"
    )
    propose_json = (
        '[{"group_key": "resources", "name": "Resources", '
        '"when_to_use": "Use these to manage synthetic stress resources."}]'
    )
    assign_json = "{}"
    set_llm_client_factory(
        lambda: _StubLlmClient(
            propose_response=propose_json,
            assign_response=assign_json,
        ),
    )
    key, token = _admin_token()
    with (
        respx.mock as mock_router,
        patch(
            "meho_backplane.operations.ingest._upsert.encode_endpoint_text",
            AsyncMock(return_value=[0.25] * 384),
        ),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="stress-spec.yaml")
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://testserver",
        ) as ac:
            request_start = _time.monotonic()
            response = await ac.post(
                "/api/v1/connectors/ingest",
                json={
                    "product": "stressvmware",
                    "version": "9.0.0.0",
                    "impl_id": "stressvmware-rest",
                    "specs": [{"uri": spec_url}],
                    # Default is ``async=true``; the assertion below
                    # is what the issue's "must not crash the pod"
                    # framing protects against. No need to set it
                    # explicitly.
                },
                headers=_authed(token),
            )
            request_duration_seconds = _time.monotonic() - request_start

    assert response.status_code == 202, response.text
    body = response.json()
    assert body["status"] == "running"
    assert "job_id" in body
    # ``poll_url`` is a relative path so a REST client can append it
    # to the same base url it POSTed to. The shape is documented in
    # docs/codebase/spec-ingestion.md.
    assert body["poll_url"] == f"/api/v1/connectors/ingest/jobs/{body['job_id']}"
    # The load-bearing assertion. The route returned long before the
    # background pipeline finishes, so the request thread is free to
    # serve liveness probes. The kubelet liveness deadline is 25 s
    # (default values for the helm chart's ``meho-backplane``
    # deployment); 3 s as a test budget is ~8x more headroom than
    # we need, ~10x faster than the legacy ~30 s blocking path that
    # tripped the probe in production. The asymmetry is for
    # SQLite contention in the test environment: the audit
    # middleware writes its row while the background task hammers
    # the same single-writer DB, so the response's middleware-side
    # tail is dominated by the test DB's connection contention.
    # In production with Postgres + pool size 10, the audit row
    # write grabs its own connection and the path returns in tens
    # of milliseconds (see docs/codebase/spec-ingestion.md
    # "Async ingest mode"). The budget gives us a clean
    # "the route did NOT serially-wait on the 30-second pipeline"
    # signal without false-positives on shared-CI machine load.
    assert request_duration_seconds < coverage_time_limit(3.0), (
        f"async ingest request blocked the event loop for "
        f"{request_duration_seconds:.2f} s; the route is supposed to "
        "fire the pipeline off the request thread and return 202 + "
        "handle inside the kubelet liveness-probe budget. See "
        "a consumer repository Finding 20 for the pod-crash repro."
    )


def test_ingest_async_job_poll_returns_404_for_unknown_id(
    client: TestClient,
) -> None:
    """An unknown job_id returns 404 (mirrors the cross-tenant conflation).

    The polling endpoint reuses the
    :class:`ConnectorNotFoundError`-style 404 conflation -- an
    unknown id and a cross-tenant probe both surface as 404 so an
    operator cannot enumerate other tenants by status-code
    differential.
    """
    key, token = _admin_token()
    bogus_id = uuid.uuid4()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            f"/api/v1/connectors/ingest/jobs/{bogus_id}",
            headers=_authed(token),
        )
    assert response.status_code == 404, response.text
    assert response.json()["detail"] == "ingest_job_not_found"


@pytest.mark.asyncio
async def test_ingest_async_job_poll_cross_tenant_is_404_not_403(
    tmp_path: Any,
    stub_embedding_service: AsyncMock,
) -> None:
    """Tenant B polling tenant A's ingest job sees 404, not 403.

    Same conflation :class:`ReviewService` enforces on the read
    surfaces -- an operator must not be able to enumerate other
    tenants by status-code differential. The test seeds a job under
    tenant A (real flow: POST /ingest under tenant A's admin token
    with an explicit body ``tenant_id`` — since #2085 an *omitted*
    ``tenant_id`` mints a built-in / global job, which tenant B's
    admin may legitimately poll) and then polls it under tenant B's
    admin token.

    Driven over :class:`ASGITransport` (not :class:`TestClient`)
    because the POST + the cross-tenant GET share a single event
    loop only that way -- see
    :func:`test_ingest_async_default_returns_202_with_job_handle`
    for the load-bearing rationale.
    """
    from httpx import ASGITransport

    from meho_backplane.main import app

    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(
        """openapi: 3.0.3
info:
  title: t
  version: '1'
paths:
  /items:
    get:
      summary: list items
      responses:
        '200':
          description: ok
""",
    )
    propose_json = (
        '[{"group_key": "items", "name": "Items", "when_to_use": "Use these to manage items."}]'
    )
    assign_json = '{"GET:/items": "items"}'
    set_llm_client_factory(
        lambda: _StubLlmClient(
            propose_response=propose_json,
            assign_response=assign_json,
        ),
    )

    tenant_a_id = uuid.uuid4()
    tenant_b_id = uuid.uuid4()
    key_a, token_a = _admin_token(tenant_id=tenant_a_id, sub="op-admin-a", kid="kid-admin-a")
    key_b, token_b = _admin_token(
        tenant_id=tenant_b_id, sub="op-admin-b", kid="kid-admin-b", platform_admin=False
    )
    with (
        respx.mock as mock_router,
        patch(
            "meho_backplane.operations.ingest._upsert.encode_endpoint_text",
            AsyncMock(return_value=[0.25] * 384),
        ),
    ):
        # Both keys in one JWKS so the chassis JWT validator can
        # resolve either token's ``kid`` -- calling
        # ``_mock_discovery_and_jwks`` twice would have the second
        # call shadow the first, dropping key A from the published
        # JWKS and 401-ing the POST on the very signature it
        # produced.
        _mock_discovery_and_jwks(mock_router, _public_jwks(key_a, key_b))
        spec_url = _register_spec_at_https(mock_router, spec_path, path="spec-tenant-iso.yaml")
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://testserver",
        ) as ac:
            response = await ac.post(
                "/api/v1/connectors/ingest",
                json={
                    # Product round-trips its connector_id
                    # (``tenantiso-impl-1.0`` parses to ``tenantiso``) so
                    # the #1817 boundary guard is a no-op; this test is
                    # about cross-tenant job-poll isolation.
                    "product": "tenantiso",
                    "version": "1.0",
                    "impl_id": "tenantiso-impl",
                    "specs": [{"uri": spec_url}],
                    # Explicit tenant scope: an omitted tenant_id would
                    # mint a GLOBAL job (#2085) that tenant B's admin
                    # can poll by design.
                    "tenant_id": str(tenant_a_id),
                },
                headers=_authed(token_a),
            )
            assert response.status_code == 202, response.text
            job_id = response.json()["job_id"]

            cross_response = await ac.get(
                f"/api/v1/connectors/ingest/jobs/{job_id}",
                headers=_authed(token_b),
            )
    assert cross_response.status_code == 404, cross_response.text
    assert cross_response.json()["detail"] == "ingest_job_not_found"


# Silence unused-import lints on test seams reserved for sibling tasks.
_ = (AsyncMock, patch, GroupingResult, IngestionResult)


# ---------------------------------------------------------------------------
# #137 — registered-but-not-ingested → structured connector_not_ingested 404
# ---------------------------------------------------------------------------


class _GhostReviewConnector(Connector):
    """v2-registered class with no DB rows — the registered-but-not-ingested case."""

    product = "ghostreview"
    version = "9.0"
    impl_id = "ghostreview-rest"

    async def fingerprint(self, target, operator=None):  # type: ignore[no-untyped-def]
        raise NotImplementedError

    async def probe(self, target):  # type: ignore[no-untyped-def]
        raise NotImplementedError

    async def execute(self, target, op_id, params):  # type: ignore[no-untyped-def]
        raise NotImplementedError


def test_get_review_registered_not_ingested_returns_typed_404(client: TestClient) -> None:
    """#137 AC1: a registered-but-0-ops connector → structured connector_not_ingested 404."""
    from meho_backplane.connectors.registry import register_connector_v2

    register_connector_v2(
        product="ghostreview",
        version="9.0",
        impl_id="ghostreview-rest",
        cls=_GhostReviewConnector,
    )
    key, token = _operator_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/connectors/ghostreview-rest-9.0/review",
            headers=_authed(token),
        )
    assert response.status_code == 404
    detail = response.json()["detail"]
    assert isinstance(detail, dict), detail
    assert detail["reason"] == "connector_not_ingested"
    assert detail["connector_id"] == "ghostreview-rest-9.0"
    assert detail["next_step"] is not None
    assert "ingest" in detail["next_step"]["verb"]


def test_get_review_unknown_connector_keeps_plain_404(client: TestClient) -> None:
    """#137 AC3: a genuinely-unknown connector_id keeps the plain-string 404."""
    key, token = _operator_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/connectors/nope-not-a-connector-9.9/review",
            headers=_authed(token),
        )
    assert response.status_code == 404
    # Unknown (not class-registered) → the deliberate plain-string conflation.
    assert isinstance(response.json()["detail"], str)


def test_review_and_groups_same_not_ingested_shape() -> None:
    """#137 AC2: /review and /operations/groups emit the same not_ingested reason + next_step."""
    from fastapi import FastAPI

    from meho_backplane.api.v1.operations import router as operations_router
    from meho_backplane.connectors.registry import register_connector_v2

    register_connector_v2(
        product="ghostreview",
        version="9.0",
        impl_id="ghostreview-rest",
        cls=_GhostReviewConnector,
    )
    app = FastAPI()
    app.add_middleware(AuditMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(connectors_ingest_router)
    app.include_router(operations_router)
    both = TestClient(app)

    key, token = _operator_token()
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        review = both.get(
            "/api/v1/connectors/ghostreview-rest-9.0/review",
            headers=_authed(token),
        )
        groups = both.get(
            "/api/v1/operations/groups?connector_id=ghostreview-rest-9.0",
            headers=_authed(token),
        )
    assert review.status_code == 404
    assert groups.status_code == 404
    r_detail = review.json()["detail"]
    g_detail = groups.json()["detail"]
    # Byte-identical reason + next_step (shared mapper + shared next_step builder).
    assert r_detail["reason"] == g_detail["reason"] == "connector_not_ingested"
    assert r_detail["next_step"] == g_detail["next_step"]
    assert r_detail["connector_id"] == g_detail["connector_id"] == "ghostreview-rest-9.0"


# ---------------------------------------------------------------------------
# #125 — review total_op_count reconciles with the listing operation_count
# ---------------------------------------------------------------------------


async def _seed_ungrouped_op(
    *,
    tenant_id: UUID | None,
    product: str = "vmware",
    version: str = "9.0",
    impl_id: str = "vmware-rest",
    op_id: str = "GET:/api/v1/ungrouped/0",
) -> None:
    """Seed one EndpointDescriptor with a NULL group_id (excluded from review groups)."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        session.add(
            EndpointDescriptor(
                tenant_id=tenant_id,
                product=product,
                version=version,
                impl_id=impl_id,
                op_id=op_id,
                source_kind="ingested",
                method="GET",
                path="/api/v1/ungrouped/0",
                group_id=None,
                summary="An ungrouped op.",
                is_enabled=False,
            ),
        )
        await session.commit()


@pytest.mark.asyncio
async def test_review_total_reconciles_with_ungrouped_ops(client: TestClient) -> None:
    """#125 AC1: total_op_count + ungrouped_op_count == listing operation_count.

    Seed 2 groups x 3 ops (grouped) + 1 ungrouped descriptor. The review's
    grouped total is 6; the ungrouped remainder is 1; the listing counts all 7.
    """
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a, group_count=2, ops_per_group=3)
    await _seed_ungrouped_op(tenant_id=tenant_a)

    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        review = client.get(
            "/api/v1/connectors/vmware-rest-9.0/review",
            headers=_authed(token),
        )
        listing = client.get("/api/v1/connectors", headers=_authed(token))
    assert review.status_code == 200
    r = review.json()
    assert r["total_op_count"] == 6
    assert r["ungrouped_op_count"] == 1

    listed = {c["connector_id"]: c for c in listing.json()["items"]}
    op_count = listed["vmware-rest-9.0"]["operation_count"]
    assert op_count == 7
    # The reconciliation contract: review total + ungrouped == listing total.
    assert r["total_op_count"] + r["ungrouped_op_count"] == op_count


@pytest.mark.asyncio
async def test_review_all_grouped_counts_match_listing(client: TestClient) -> None:
    """#125 AC2: with every op grouped, review total == listing total, ungrouped == 0."""
    tenant_a = uuid.uuid4()
    await _seed_connector(tenant_id=tenant_a, group_count=2, ops_per_group=3)

    key, token = _operator_token(tenant_id=tenant_a)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        review = client.get(
            "/api/v1/connectors/vmware-rest-9.0/review",
            headers=_authed(token),
        )
        listing = client.get("/api/v1/connectors", headers=_authed(token))
    r = review.json()
    assert r["ungrouped_op_count"] == 0
    listed = {c["connector_id"]: c for c in listing.json()["items"]}
    assert r["total_op_count"] == listed["vmware-rest-9.0"]["operation_count"] == 6
