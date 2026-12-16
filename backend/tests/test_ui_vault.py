# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for the Vault KV browser UI surface.

Initiative #1942 (G10.18 Vault / secrets console), Task #1956 (T1). The
acceptance criteria on issue #1956 are:

* ``GET /ui/vault/list`` for a tenant-scoped mount/path renders the child
  key NAMES; no secret value text appears in the response body (list never
  returns values).
* ``GET /ui/vault/read`` renders the secret values reveal-gated, AND no
  secret value string is written to a log/audit row during the request --
  the value lands only in the response template.
* a ``vault.kv.list`` envelope with ``handle is not None`` renders the
  handle metadata (``handle_id`` present) and does NOT inline the full
  list blob.
* the picker emits ``vault-1.x`` (the bare slug ``vault`` is NOT a
  selectable value); a list/read request outside
  ``secret/tenants/{tenant_id}/`` renders the "outside your tenant scope"
  message, not a raw 403.
* ``build_vault_router`` is included before ``build_stubs_router()``;
  ``/ui/vault/list`` resolves to the list handler, not a ``{param}`` route.

Suite shape mirrors :mod:`backend.tests.test_ui_operations`: a minimal
FastAPI app with the UI session + CSRF middlewares, a ``web_session`` row
carrying a real Keycloak-minted access token (so the operator lift
re-verifies the token and the vault handler forwards it to Vault), seeded
``operation_group`` / ``endpoint_descriptor`` rows (so the picker resolves
``vault-1.x`` as ingested), the registered vault typed ops + connector,
and the shared in-process Vault fake (``install_fake_client``) so the real
in-process dispatch reaches a deterministic Vault.
"""

from __future__ import annotations

import asyncio
import logging
import re
import types
import uuid
import warnings
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from meho_backplane import audit as request_audit
from meho_backplane.audit import AuditMiddleware
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.vault import VaultConnector
from meho_backplane.connectors.vault.ops import register_vault_typed_operations
from meho_backplane.connectors.vault.ops_sys import register_vault_sys_typed_operations
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import AuditLog, EndpointDescriptor, OperationGroup, Tenant
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.no_store import mark_answer_holds_secret
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.approved_reveal import WAITING_FOR_REQUESTER
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth import SESSION_COOKIE_NAME, UISessionMiddleware
from meho_backplane.ui.auth import build_router as build_ui_auth_router
from meho_backplane.ui.auth.flow import (
    clear_discovery_cache,
    reset_verifier_store_for_testing,
)
from meho_backplane.ui.auth.session_store import (
    create_session,
    reset_fernet_cache_for_testing,
)
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, CSRFMiddleware, mint_csrf_token
from meho_backplane.ui.paths import static_root_dir
from meho_backplane.ui.routes import build_router as build_ui_router
from meho_backplane.ui.routes.vault import value_read as vault_value_read
from meho_backplane.ui.templating import get_templates, reset_templating_for_testing
from tests._oidc_jwt_helpers import AUDIENCE as _DEFAULT_AUDIENCE
from tests._oidc_jwt_helpers import ISSUER as _DEFAULT_ISSUER
from tests._oidc_jwt_helpers import make_rsa_keypair as _make_rsa_keypair
from tests._oidc_jwt_helpers import mint_token as _mint_token
from tests._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from tests._oidc_jwt_helpers import public_jwks as _public_jwks
from tests._secret_value_sign_in import (
    audit_write_takes,
    keep_second_sign_in,
    second_sign_in_token,
    secret_value_row_status_codes,
    sign_in_clock_stopped,
    time_passes_during,
)
from tests._vault_fakes import install_fake_client
from tests.conftest import MehoLogs

# The fixture of the stopped sign-in clock runs for every test of this module (autouse).
__all__ = ["sign_in_clock_stopped"]

_BACKPLANE_URL = "https://meho.test"
_TENANT_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
_OP_OPERATOR = "op-operator"
_OP_READ_ONLY = "op-read-only"

#: A secret value sentinel: a list response must never carry it, and a
#: read response must never write it to a log/audit row.
_SECRET_VALUE = "SUPER-SECRET-VALUE-do-not-leak-9f3a"


@pytest.fixture(autouse=True)
def _bff_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin chassis + BFF + Vault env vars (mirrors the UI + vault suites)."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _DEFAULT_ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _DEFAULT_AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    # Default-on tenant scope (the v0.15.0 #1725 production default). The
    # mount-pinned prefix is what the browser defaults the picker into.
    monkeypatch.setenv("VAULT_KV_TENANT_SCOPE_PREFIX", "secret/tenants/{tenant_id}/")
    monkeypatch.setenv("BACKPLANE_URL", _BACKPLANE_URL)
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", "test-client-secret")
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    reset_templating_for_testing()
    clear_discovery_cache()
    clear_jwks_cache()
    reset_engine_for_testing()
    clear_registry()
    reset_dispatcher_caches()
    yield
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    reset_templating_for_testing()
    clear_discovery_cache()
    clear_jwks_cache()
    reset_engine_for_testing()
    clear_registry()
    reset_dispatcher_caches()


@pytest.fixture
def _stub_embedding_service() -> AsyncMock:
    """Deterministic embedding stub so ``register_typed_operation`` skips ONNX."""
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


def _build_app() -> FastAPI:
    """Construct a minimal FastAPI app wired for the vault UI tests."""
    app = FastAPI()
    # The production audit middleware: it sends each answer, as the last step.
    app.add_middleware(AuditMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(CSRFMiddleware)
    app.add_middleware(UISessionMiddleware)
    app.mount(
        "/ui/static",
        StaticFiles(directory=str(static_root_dir()), check_dir=False),
        name="ui_static",
    )
    app.include_router(build_ui_auth_router())
    app.include_router(build_ui_router())
    return app


def _seed_tenant(tenant_id: uuid.UUID, slug: str) -> None:
    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(Tenant(id=tenant_id, slug=slug, name=f"Tenant {slug}"))

    asyncio.run(_do())


def _seed_vault_descriptor() -> None:
    """Seed an enabled vault ``operation_group`` + ``endpoint_descriptor``.

    Makes the connector listing report ``vault-1.x`` as ``state="ingested"``
    so the picker resolves it (the listing keys "ingested" off DB-backed
    descriptor rows). The actual dispatch goes through the registered typed
    ops, not this row -- this seed only feeds the picker.
    """
    group_id = uuid.uuid4()
    desc_id = uuid.uuid4()

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                OperationGroup(
                    id=group_id,
                    tenant_id=None,
                    product="vault",
                    version="1.x",
                    impl_id="vault",
                    group_key="kv",
                    name="KV secrets",
                    when_to_use="browse the KV secret tree",
                    review_status="enabled",
                ),
            )
            session.add(
                EndpointDescriptor(
                    id=desc_id,
                    tenant_id=None,
                    product="vault",
                    version="1.x",
                    impl_id="vault",
                    op_id="vault.kv.read",
                    source_kind="typed",
                    method="GET",
                    path="/v1/secret",
                    summary="Read a KV secret.",
                    description="reads a secret value",
                    group_id=group_id,
                    parameter_schema={
                        "type": "object",
                        "properties": {"path": {"type": "string"}},
                    },
                    llm_instructions=None,
                    safety_level="safe",
                    requires_approval=False,
                    is_enabled=True,
                    # A high-risk target: the made-up operation declares no change of rights.
                    changes_rights=False,
                ),
            )

    asyncio.run(_do())


def _register_vault(stub_embedding_service: AsyncMock) -> None:
    """Register the vault v2 connector + upsert the typed-op descriptors.

    The real in-process dispatch (``call_operation`` -> dispatcher ->
    ``VaultConnector`` typed handlers) needs both: the registry entry so
    the resolver finds :class:`VaultConnector`, and the typed-op rows so
    ``vault.kv.read/list/versions`` resolve to their handlers.
    """
    register_connector_v2(product="vault", version="1.x", impl_id="vault", cls=VaultConnector)

    async def _do() -> None:
        await register_vault_typed_operations(embedding_service=stub_embedding_service)

    asyncio.run(_do())


def _register_vault_sys(stub_embedding_service: AsyncMock) -> None:
    """Register the vault v2 connector + upsert the ``vault.sys.*`` op rows.

    The status surface (T3 #1958) dispatches ``vault.sys.seal_status`` /
    ``vault.sys.health`` / ``vault.sys.mounts.list`` / ``vault.sys.auth.list``;
    those handlers live behind the SEPARATE ``register_vault_sys_typed_operations``
    registrar (the KV registrar :func:`_register_vault` calls does not upsert
    them). This helper registers the connector class + the sys op rows so the
    in-process dispatch reaches the real ``vault_sys_*`` handlers (which hit
    the shared in-process Vault fake's ``sys`` backend).
    """
    register_connector_v2(product="vault", version="1.x", impl_id="vault", cls=VaultConnector)

    async def _do() -> None:
        await register_vault_sys_typed_operations(embedding_service=stub_embedding_service)

    asyncio.run(_do())


def _seed_session_sync(*, tenant_id: uuid.UUID, access_token: str, operator_sub: str) -> uuid.UUID:
    async def _do() -> uuid.UUID:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            decrypted = await create_session(
                session,
                operator_sub=operator_sub,
                tenant_id=tenant_id,
                access_token=access_token,
                refresh_token="refresh-token-plaintext",
                lifetime=timedelta(hours=1),
            )
            return decrypted.id

    return asyncio.run(_do())


def _make_keypair_and_jwks() -> tuple[Any, dict[str, Any]]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        keypair = _make_rsa_keypair(f"ui-vault-test-kid-{uuid.uuid4().hex[:8]}")
    return keypair, _public_jwks(keypair)


def _client_with_role(
    *,
    tenant_id: uuid.UUID,
    operator_sub: str,
    role: TenantRole,
    second_sign_in_age: int | None = 0,
    app: FastAPI | None = None,
) -> tuple[TestClient, respx.MockRouter]:
    """Return a TestClient + respx mock for the session-gated vault routes.

    The operator lift re-validates the BFF session's access token through
    the JWT chain; the chain needs the JWKS endpoint mocked. The caller
    enters ``mock`` as a context manager.

    *second_sign_in_age* keeps the console's second sign-in, made that many
    seconds ago, on the session; ``None`` keeps none. A read that shows a
    value needs one of at most 300 seconds. *app* is the app under test; the
    default is the small app of this module.
    """
    keypair, jwks = _make_keypair_and_jwks()
    access_token = _mint_token(
        keypair,
        sub=operator_sub,
        tenant_id=str(tenant_id),
        tenant_role=role.value,
    )
    session_id = _seed_session_sync(
        tenant_id=tenant_id,
        access_token=access_token,
        operator_sub=operator_sub,
    )
    if second_sign_in_age is not None:
        keep_second_sign_in(
            session_id,
            second_sign_in_token(
                keypair,
                sub=operator_sub,
                tenant_id=tenant_id,
                tenant_role=role.value,
                age_seconds=second_sign_in_age,
            ),
        )
    mock = respx.mock(assert_all_called=False)
    _mock_discovery_and_jwks(mock, jwks)
    client = TestClient(app or _build_app(), follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    return client, mock


def _tenant_path(tenant_id: uuid.UUID, suffix: str = "") -> str:
    """The in-scope KV path for *tenant_id* under the default-on guard."""
    base = f"tenants/{tenant_id}"
    return f"{base}/{suffix}" if suffix else base


def _count_audit_rows() -> int:
    async def _do() -> int:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            result = await session.execute(select(func.count()).select_from(AuditLog))
            return int(result.scalar_one())

    return asyncio.run(_do())


def _audit_visible_payloads() -> list[str]:
    """Return the audit-trail-VISIBLE ``payload`` JSON of every audit row.

    ``AuditLog.payload`` is the redacted, audit-trail-visible record (op
    id / params_hash / result_status -- value-free for a vault read); the
    separate ``raw_payload`` column carries the verbatim record the
    redaction engine re-derives from at read time, governed by
    ``redaction_manifest`` -- by design, not a leak, and the dispatcher's
    concern, not this BFF's. The redaction invariant this surface owns is
    that no secret value reaches a *visible* audit field or a log.
    """

    async def _do() -> list[str]:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            rows = (await session.execute(select(AuditLog.payload))).scalars().all()
            return [str(row) for row in rows]

    return asyncio.run(_do())


# ---------------------------------------------------------------------------
# Picker: connector_id shape footgun (vault-1.x, never the bare slug)
# ---------------------------------------------------------------------------


def test_vault_ui_index_picker_emits_connector_id_not_product_slug(
    _stub_embedding_service: AsyncMock,
) -> None:
    """``GET /ui/vault`` emits ``vault-1.x``; the bare slug ``vault`` is not selectable."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault(_stub_embedding_service)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get("/ui/vault")
    assert response.status_code == 200, response.text
    body = response.text
    # The dispatchable id is carried as a selectable value.
    assert 'value="vault-1.x"' in body
    # The bare product slug must NOT be a selectable connector_id value.
    assert 'value="vault"' not in body
    # The mount/path picker defaults into the tenant prefix (default-on guard).
    assert f"tenants/{_TENANT_A}" in body


def test_vault_ui_index_no_connector_renders_hint_not_dead_form(
    _stub_embedding_service: AsyncMock,
) -> None:
    """With no ingested vault connector, the index renders a hint, not a form."""
    _seed_tenant(_TENANT_A, "tenant-a")
    # No descriptor seeded + no connector registered -> the picker resolves
    # to None.
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get("/ui/vault")
    assert response.status_code == 200, response.text
    assert 'data-vault-error="no_vault_connector"' in response.text


# ---------------------------------------------------------------------------
# vault.kv.list: child key NAMES, no secret values
# ---------------------------------------------------------------------------


def test_vault_ui_list_renders_key_names_no_secret_value(
    monkeypatch: pytest.MonkeyPatch,
    _stub_embedding_service: AsyncMock,
) -> None:
    """``GET /ui/vault/list`` renders child key names; no secret value text leaks."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault(_stub_embedding_service)
    # The list endpoint returns only names; the fake's secret carries the
    # sentinel so the assertion proves the value is not in the list render.
    install_fake_client(
        monkeypatch,
        keys=["db-creds", "api-token", "nested/"],
        secret={"password": _SECRET_VALUE},
    )
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get(
            "/ui/vault/list",
            params={"mount": "secret", "path": _tenant_path(_TENANT_A, "app")},
            headers={"HX-Request": "true"},
        )
    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-vault-keys="inline"' in body
    assert "db-creds" in body
    assert "api-token" in body
    # The list endpoint never returns secret values: the sentinel must be
    # absent from the rendered key list.
    assert _SECRET_VALUE not in body


def test_vault_ui_list_handle_renders_metadata_not_blob(
    monkeypatch: pytest.MonkeyPatch,
    _stub_embedding_service: AsyncMock,
) -> None:
    """A set-shaped ``vault.kv.list`` (handle present) renders metadata, not the blob.

    Patches the route module's ``call_operation`` to return an envelope
    carrying a ``handle`` -- the JSONFlux set-shape spill. The list partial
    must render the handle metadata (``handle_id``) and NOT inline the full
    key list.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault(_stub_embedding_service)
    handle_id = uuid.uuid4()
    sentinel_blob = "DO-NOT-INLINE-1000-KEYS"
    handle_envelope = {
        "status": "ok",
        "op_id": "vault.kv.list",
        "result": {"row_count": 1000, "total": 1000, "sample": [{"value": "k0"}]},
        "error": None,
        "duration_ms": 12.0,
        "handle": {
            "handle_id": str(handle_id),
            "summary_md": "1000 keys matched",
            "schema_": {"type": "array"},
            "total_rows": 1000,
            "sample_rows": [{"value": sentinel_blob}],
            "ttl_seconds": 3600,
            "fetch_more": None,
        },
        "extras": {},
    }

    async def _fake_call(operator: Any, arguments: dict[str, Any]) -> dict[str, Any]:
        return handle_envelope

    monkeypatch.setattr(
        "meho_backplane.ui.routes.vault.routes.call_operation",
        _fake_call,
    )
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get(
            "/ui/vault/list",
            params={"mount": "secret", "path": _tenant_path(_TENANT_A, "app")},
            headers={"HX-Request": "true"},
        )
    assert response.status_code == 200, response.text
    body = response.text
    # The handle metadata branch -- handle_id present, full sample NOT.
    assert 'data-vault-keys="handle"' in body
    assert str(handle_id) in body
    assert "1000" in body
    assert sentinel_blob not in body
    assert 'data-vault-keys="inline"' not in body


# ---------------------------------------------------------------------------
# vault.kv.read: reveal-gated values, NEVER logged / audited
# ---------------------------------------------------------------------------


def test_vault_ui_read_waits_for_approval_and_shows_no_value(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    meho_logs: MehoLogs,
    _stub_embedding_service: AsyncMock,
) -> None:
    """``GET /ui/vault/read`` asks to see the values, so it waits for approval.

    The partial says so and links to the request. No secret value reaches
    the response body, a log record or a visible audit payload.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault(_stub_embedding_service)
    install_fake_client(monkeypatch, secret={"password": _SECRET_VALUE}, kv_version=4)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    audit_before = _count_audit_rows()
    with caplog.at_level(logging.DEBUG), mock:
        response = client.get(
            "/ui/vault/read",
            params={"mount": "secret", "path": _tenant_path(_TENANT_A, "app/db")},
            headers={"HX-Request": "true"},
        )
    assert response.status_code == 200, response.text
    body = response.text
    # The read waits for a second person's approval; nothing ran yet.
    assert 'data-vault-error="awaiting_approval"' in body
    assert "data-approval-request-id" in body
    assert "data-approval-deep-link" in body
    assert 'data-vault-secret="ok"' not in body
    assert _SECRET_VALUE not in body
    # REDACTION INVARIANT (1): the secret value must NOT appear in any
    # MEHO application log record emitted during the request -- the BFF
    # route logs only the op-id / status / handle-presence, never the
    # envelope ``result``; the dispatcher's structured logs likewise carry
    # no value. The DB-driver loggers (``aiosqlite`` / ``sqlalchemy``) echo
    # the raw parameterised INSERT SQL at DEBUG -- which contains the audit
    # row's ``raw_payload`` (the redaction engine's verbatim re-derivation
    # source, governed by ``redaction_manifest``, the dispatcher's concern,
    # never DEBUG-enabled in production) -- so they are excluded as a
    # library-level echo, not application telemetry.
    _driver_loggers = ("aiosqlite", "sqlalchemy")
    for record in caplog.records:
        if record.name.split(".")[0] in _driver_loggers:
            continue
        assert _SECRET_VALUE not in record.getMessage(), (
            f"secret value leaked into a log record message: {record.name}/{record.levelname}"
        )
        for value in vars(record).values():
            assert _SECRET_VALUE not in str(value), (
                f"secret value leaked into a log record attribute on {record.name}"
            )
    # MEHO's structured log lines go to stdout, not to ``caplog``.
    assert _SECRET_VALUE not in meho_logs.output()
    # REDACTION INVARIANT (2): the secret value must NOT appear in the
    # audit-trail-VISIBLE ``payload`` of any audit row. (The dispatcher
    # writes one DISPATCH audit row whose redacted ``payload`` carries
    # only op-id / params_hash / result_status; the separate ``raw_payload``
    # column is the redaction engine's verbatim re-derivation source,
    # governed by ``redaction_manifest`` -- by design, the dispatcher's
    # concern, not this BFF's.)
    for payload in _audit_visible_payloads():
        assert _SECRET_VALUE not in payload, "secret value leaked into a visible audit payload"
    assert _count_audit_rows() > audit_before
    # The console's own row says the read waits for approval.
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [
        ("failed", "run_awaiting_approval")
    ]


def _approve(request_id: str) -> None:
    """A second person approves the waiting read. The approve runs nothing."""

    async def _do() -> None:
        reviewer = Operator(
            sub="op-reviewer",
            raw_jwt="header.payload.signature",
            tenant_id=_TENANT_A,
            # ``vault.kv.read`` is ``dangerous``: an Admin approves another person's call.
            tenant_role=TenantRole.TENANT_ADMIN,
            principal_kind=PrincipalKind.USER,
        )
        async with get_sessionmaker()() as session:
            approved = await approve_request(session, uuid.UUID(request_id), operator=reviewer)
            await session.commit()
        result = await resume_dispatch_after_approval(
            operator=reviewer, request=approved, params=None
        )
        assert result.status == WAITING_FOR_REQUESTER, result.error
        assert _SECRET_VALUE not in result.model_dump_json()

    asyncio.run(_do())


def _show_value(client: TestClient, request_id: str) -> Any:
    """Click "Show value" on the value page: the POST carries the CSRF token."""
    token = mint_csrf_token(str(client.cookies.get(SESSION_COOKIE_NAME)))
    client.cookies.set(CSRF_COOKIE_NAME, token)
    return client.post(
        f"/ui/secret-values/{request_id}",
        headers={"X-CSRF-Token": token, "HX-Request": "true"},
    )


def test_vault_ui_read_shows_the_value_to_the_requester_after_approval(
    monkeypatch: pytest.MonkeyPatch,
    _stub_embedding_service: AsyncMock,
) -> None:
    """Request, approval, then the value page runs the read once for the person who asked.

    The waiting panel links to the value page. Before the approval the page
    shows that the request waits. A second click is refused with no value.
    Another person gets a 404, not the value.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault(_stub_embedding_service)
    install_fake_client(monkeypatch, secret={"password": _SECRET_VALUE}, kv_version=4)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    path = _tenant_path(_TENANT_A, "app/db")
    with mock:
        waiting = client.get(
            "/ui/vault/read",
            params={"mount": "secret", "path": path},
            headers={"HX-Request": "true"},
        )
        assert waiting.status_code == 200, waiting.text
        assert "data-vault-show-value" in waiting.text
        match = re.search(r"data-approval-request-id>([0-9a-f-]{36})<", waiting.text)
        assert match is not None, waiting.text
        request_id = match.group(1)
        assert f'href="/ui/secret-values/{request_id}"' in waiting.text

        early = _show_value(client, request_id)
        assert early.status_code == 200, early.text
        assert "data-secret-value-refused" in early.text
        assert "The request is pending" in early.text
        assert _SECRET_VALUE not in early.text

        _approve(request_id)

        shown = _show_value(client, request_id)
        assert shown.status_code == 200, shown.text
        assert 'data-vault-secret="ok"' in shown.text
        assert _SECRET_VALUE in shown.text
        assert path in shown.text
        # The answer with the value is never kept by a cache (#6273).
        assert shown.headers["cache-control"] == "no-store"
        assert shown.headers["pragma"] == "no-cache"
        assert 'hx-history="false"' in shown.text
        released = [row for row in _secret_value_rows() if row["outcome"] == "released"]
        assert len(released) == 1
        assert released[0]["approval_request_id"] == request_id
        assert "fields" not in released[0]

        again = _show_value(client, request_id)
        assert again.status_code == 200, again.text
        assert "data-secret-value-refused" in again.text
        assert "already fetched" in again.text
        assert _SECRET_VALUE not in again.text
        assert "pragma" not in again.headers
        assert "pragma" not in early.headers
        assert again.headers.get("cache-control") != "no-store"
        assert early.headers.get("cache-control") != "no-store"

    other, other_mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub="op-someone-else", role=TenantRole.OPERATOR
    )
    with other_mock:
        refused = _show_value(other, request_id)
    assert refused.status_code == 404
    assert _SECRET_VALUE not in refused.text


def test_vault_ui_show_value_of_a_failed_read_keeps_usual_headers(
    monkeypatch: pytest.MonkeyPatch,
    _stub_embedding_service: AsyncMock,
) -> None:
    """The approved read runs but fails: the page shows no value and says no no-store."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault(_stub_embedding_service)
    install_fake_client(monkeypatch, read_exc=RuntimeError("secret missing"))
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        waiting = client.get(
            "/ui/vault/read",
            params={"mount": "secret", "path": _tenant_path(_TENANT_A, "app/db")},
            headers={"HX-Request": "true"},
        )
        assert waiting.status_code == 200, waiting.text
        assert "pragma" not in waiting.headers
        match = re.search(r"data-approval-request-id>([0-9a-f-]{36})<", waiting.text)
        assert match is not None, waiting.text
        _approve(match.group(1))

        failed = _show_value(client, match.group(1))
    assert failed.status_code == 200, failed.text
    assert 'data-vault-secret="ok"' not in failed.text
    assert "pragma" not in failed.headers
    assert failed.headers.get("cache-control") != "no-store"


def test_vault_ui_show_value_needs_the_csrf_token() -> None:
    """The "Show value" POST uses up the permission, so it is CSRF-checked."""
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            f"/ui/secret-values/{uuid.uuid4()}",
            headers={"HX-Request": "true"},
        )
    assert response.status_code == 403


def _secret_value_rows() -> list[dict[str, Any]]:
    """The payloads of the ``secret_value.web_console`` audit rows, oldest first."""

    async def _do() -> list[dict[str, Any]]:
        async with get_sessionmaker()() as session:
            rows = (
                await session.execute(
                    select(AuditLog.payload)
                    .where(AuditLog.path == "secret_value.web_console")
                    .order_by(AuditLog.occurred_at)
                )
            ).scalars()
            return [dict(row) for row in rows]

    return asyncio.run(_do())


@pytest.mark.parametrize("second_sign_in_age", [None, 301], ids=["none", "too-old"])
def test_vault_ui_read_without_fresh_sign_in_runs_nothing(
    monkeypatch: pytest.MonkeyPatch,
    _stub_embedding_service: AsyncMock,
    second_sign_in_age: int | None,
) -> None:
    """Without a second sign-in of at most 300 seconds the read does not run.

    The partial shows the link to sign in again and no value. No approval
    request is made. One audit row records the refused try.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault(_stub_embedding_service)
    install_fake_client(monkeypatch, secret={"password": _SECRET_VALUE}, kv_version=4)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=second_sign_in_age,
    )
    with mock:
        response = client.get(
            "/ui/vault/read",
            params={"mount": "secret", "path": _tenant_path(_TENANT_A, "app/db")},
            headers={"HX-Request": "true"},
        )
    assert response.status_code == 200, response.text
    assert "data-secret-sign-in-needed" in response.text
    assert 'href="/ui/auth/approval-sign-in?return_to=%2Fui%2Fvault"' in response.text
    assert "data-approval-request-id" not in response.text
    assert _SECRET_VALUE not in response.text
    assert response.headers.get("cache-control") != "no-store"
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("refused", "sign_in_too_old")]
    assert rows[0]["shown_in"] == "web_console"
    assert rows[0]["op_id"] == "vault.kv.read"


#: A made-up value, built at run time so no scanner reads it as a credential.
_ODD_VALUE = "made-up-" + "value-7752"

#: Results with no plain secret field, and whether the page has a place for
#: the value. The row follows the mark of the dispatcher, not the shape of
#: the result, so each gives the same row.
_ODD_RESULTS: dict[str, tuple[Any, bool]] = {
    "data-null": ({"data": None, "version": 2}, False),
    "data-empty": ({"data": {}, "version": 2}, False),
    "top-level-list": ([{"password": _ODD_VALUE}], False),
    "key-with-a-dot": ({"data": {"db.password": _ODD_VALUE}, "version": 2}, True),
}


def _read_marked(
    monkeypatch: pytest.MonkeyPatch, envelope: dict[str, Any], *, app: FastAPI | None = None
) -> Any:
    """Read once; the dispatcher stand-in marks the answer. Return the response."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()

    async def _revealing_read(*args: Any, **kwargs: Any) -> dict[str, Any]:
        mark_answer_holds_secret()
        return envelope

    monkeypatch.setattr(vault_value_read, "_dispatch", _revealing_read)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=200,
        app=app,
    )
    with mock:
        return client.get(
            "/ui/vault/read",
            params={"mount": "secret", "path": _tenant_path(_TENANT_A, "app/db")},
            headers={"HX-Request": "true"},
        )


@pytest.mark.parametrize(("result", "on_page"), list(_ODD_RESULTS.values()), ids=list(_ODD_RESULTS))
def test_vault_ui_read_with_an_odd_result_writes_the_same_released_row(
    monkeypatch: pytest.MonkeyPatch, result: Any, on_page: bool
) -> None:
    """A marked answer gives one ``released`` row, whatever shape its result has.

    The page renders each shape. A result with no data fields, or one that
    is not an object, shows the "no data fields" view.
    """
    envelope = {"status": "ok", "op_id": "vault.kv.read", "result": result}
    response = _read_marked(monkeypatch, envelope)
    assert response.status_code == 200, response.text
    assert (_ODD_VALUE in response.text) is on_page
    assert ('data-vault-secret="empty"' in response.text) is not on_page
    assert response.headers["cache-control"] == "no-store"
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("released", None)]
    assert "fields" not in rows[0]
    assert rows[0]["op_id"] == "vault.kv.read"
    assert _ODD_VALUE not in str(rows)


def test_vault_ui_read_through_the_production_app_says_no_store_and_no_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One read through the real app, with the real order of its middlewares.

    The value goes out with ``Cache-Control: no-store`` and
    ``Pragma: no-cache``, and the one row says ``released``.
    """
    from meho_backplane.main import app as production_app

    result = {"data": {"password": _ODD_VALUE}, "version": 2}
    envelope = {"status": "ok", "op_id": "vault.kv.read", "result": result}
    response = _read_marked(monkeypatch, envelope, app=production_app)
    assert response.status_code == 200, response.text
    assert _ODD_VALUE in response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("released", None)]


def test_vault_ui_marked_read_that_ended_with_an_error_writes_a_released_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The row follows the mark: a marked answer of a failed read is ``released`` too."""
    envelope = {
        "status": "error",
        "op_id": "vault.kv.read",
        "result": None,
        "error": {"code": "upstream_error", "message": "the store answered 500"},
    }
    response = _read_marked(monkeypatch, envelope)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("released", None)]


@pytest.mark.parametrize("status", ["error", "denied"])
def test_vault_ui_error_view_of_a_marked_read_has_no_history(
    monkeypatch: pytest.MonkeyPatch, status: str
) -> None:
    """The error view of a marked answer says ``hx-history="false"``, as the good view does."""
    envelope = {"status": status, "op_id": "vault.kv.read", "error": "the store failed"}
    response = _read_marked(monkeypatch, envelope)
    assert response.status_code == 200, response.text
    assert f'data-vault-error="{status}"' in response.text
    assert 'hx-history="false"' in response.text
    assert response.headers["cache-control"] == "no-store"


def test_vault_ui_error_view_of_an_unmarked_read_keeps_history(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An error answer without the mark keeps the usual view and headers."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()

    async def _failed_read(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {"status": "error", "op_id": "vault.kv.read", "error": "the store failed"}

    monkeypatch.setattr(vault_value_read, "_dispatch", _failed_read)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=200,
    )
    with mock:
        response = client.get(
            "/ui/vault/read",
            params={"mount": "secret", "path": _tenant_path(_TENANT_A, "app/db")},
            headers={"HX-Request": "true"},
        )
    assert response.status_code == 200, response.text
    assert 'data-vault-error="error"' in response.text
    assert 'hx-history="false"' not in response.text
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("failed", "run_error")]


#: The slow steps after the stored ``released`` row: a correction row follows it.
_AFTER_WRITE = ("audit-commit", "request-audit-write")


@pytest.mark.parametrize("slow", ["read", "audit-write", "audit-commit", "request-audit-write"])
def test_vault_ui_read_shows_nothing_when_the_sign_in_gets_too_old_during_the_read(
    monkeypatch: pytest.MonkeyPatch, slow: str
) -> None:
    """The limit passes during the read, the audit write or its commit: no value is shown."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()

    async def _revealing_read(*args: Any, **kwargs: Any) -> dict[str, Any]:
        mark_answer_holds_secret()
        return {
            "status": "ok",
            "op_id": "vault.kv.read",
            "result": {"data": {"password": _SECRET_VALUE}},
        }

    monkeypatch.setattr(vault_value_read, "_dispatch", _revealing_read)
    if slow == "read":
        time_passes_during(monkeypatch, vault_value_read, "_dispatch", 20)
    elif slow == "request-audit-write":
        # The request's own row, written by the audit middleware after the route.
        time_passes_during(monkeypatch, request_audit, "_write_audit_row", 20)
    else:
        audit_write_takes(monkeypatch, 20, "commit" if slow == "audit-commit" else "flush")
    client, mock = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=290,
    )
    with mock:
        response = client.get(
            "/ui/vault/read",
            params={"mount": "secret", "path": _tenant_path(_TENANT_A, "app/db")},
            headers={"HX-Request": "true"},
        )
    assert response.status_code == 200, response.text
    assert _SECRET_VALUE not in response.text
    assert "Your sign-in got too old while MEHO read the value" in response.text
    rows = _secret_value_rows()
    late = "sign_in_too_old_after_write" if slow in _AFTER_WRITE else "sign_in_too_old_during_read"
    assert [(row["outcome"], row["reason"]) for row in rows][-1] == ("refused", late)
    assert len(rows) == (2 if slow in _AFTER_WRITE else 1)


#: A made-up value, joined at run time so no scanner reads it as a credential.
_TABLE_VALUE_PARTS = ("made-up-", "table-", "value")
_TABLE_VALUE = "".join(_TABLE_VALUE_PARTS)

_TENANT_B = uuid.UUID("22222222-2222-2222-2222-222222222222")

#: A target name that resolves in no tenant of the person.
_HIDDEN_TARGET = "vault-hidden"

#: Each try on the Vault page, and the one row it writes: (outcome, reason).
_VAULT_ROW_TABLE: dict[str, tuple[str, str | None]] = {
    "released": ("released", None),
    "sign-in-too-old": ("refused", "sign_in_too_old"),
    "sign-in-too-old-during-read": ("refused", "sign_in_too_old_during_read"),
    "unknown-target": ("failed", "run_error"),
    "target-of-another-tenant": ("failed", "run_error"),
    "run-error": ("failed", "run_error"),
    "run-denied": ("failed", "run_denied"),
    "run-awaiting-approval": ("failed", "run_awaiting_approval"),
    "ok-without-mark": ("failed", "run_ok_nothing_released"),
}

#: The run status of each stand-in read, and whether the dispatcher marked it.
_VAULT_STAND_IN_RUNS: dict[str, tuple[str, bool]] = {
    "released": ("ok", True),
    "sign-in-too-old": ("ok", True),
    "sign-in-too-old-during-read": ("ok", True),
    "run-error": ("error", False),
    "run-denied": ("denied", False),
    "run-awaiting-approval": ("awaiting_approval", False),
    "ok-without-mark": ("ok", False),
}


def _seed_vault_target(tenant_id: uuid.UUID, name: str) -> None:
    """Seed a vault target row named *name* in *tenant_id*."""

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                TargetORM(
                    id=uuid.uuid4(),
                    tenant_id=tenant_id,
                    name=name,
                    aliases=[],
                    product="vault",
                    version="1.x",
                    host="vault.test",
                    port=443,
                    auth_model="shared_service_account",
                    vpn_required=False,
                    extras={},
                )
            )

    asyncio.run(_do())


def _stand_in_read(monkeypatch: pytest.MonkeyPatch, status: str, *, marked: bool) -> None:
    """The read ends with *status*; the dispatcher marks the answer when *marked*."""

    async def _read(*args: Any, **kwargs: Any) -> dict[str, Any]:
        if marked:
            mark_answer_holds_secret()
        return {
            "status": status,
            "op_id": "vault.kv.read",
            "result": {"data": {"password": _TABLE_VALUE}},
            "error": None if status == "ok" else "the read did not run",
        }

    monkeypatch.setattr(vault_value_read, "_dispatch", _read)


@pytest.mark.parametrize("case", list(_VAULT_ROW_TABLE))
def test_vault_ui_read_with_reveal_writes_exactly_one_row(
    monkeypatch: pytest.MonkeyPatch, _stub_embedding_service: AsyncMock, case: str
) -> None:
    """Every read with ``reveal_secret`` writes exactly one row with its outcome and reason.

    A read that released nothing gets its reason from the run status only.
    A target of another tenant gets the same answer and row as an unknown one.
    The made-up value is in no row.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    target = ""
    if case in _VAULT_STAND_IN_RUNS:
        status, marked = _VAULT_STAND_IN_RUNS[case]
        _stand_in_read(monkeypatch, status, marked=marked)
    else:
        _register_vault(_stub_embedding_service)
        install_fake_client(monkeypatch, secret={"password": _TABLE_VALUE}, kv_version=4)
        target = _HIDDEN_TARGET
        if case == "target-of-another-tenant":
            _seed_tenant(_TENANT_B, "tenant-b")
            _seed_vault_target(_TENANT_B, _HIDDEN_TARGET)
    if case == "sign-in-too-old-during-read":
        time_passes_during(monkeypatch, vault_value_read, "_dispatch", 20)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age={"sign-in-too-old": 301, "sign-in-too-old-during-read": 290}.get(
            case, 200
        ),
    )
    with mock:
        response = client.get(
            "/ui/vault/read",
            params={"mount": "secret", "path": _tenant_path(_TENANT_A, "app/db"), "target": target},
            headers={"HX-Request": "true"},
        )
    assert response.status_code == 200, response.text
    if case == "released":
        assert _TABLE_VALUE in response.text
    if target:
        assert f"no target matches &#39;{_HIDDEN_TARGET}&#39; in the tenant" in response.text
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [_VAULT_ROW_TABLE[case]]
    assert rows[0]["op_id"] == "vault.kv.read"
    assert rows[0]["target"] == (target or None)
    assert _TABLE_VALUE not in str(rows)


def _recorded_reads(monkeypatch: pytest.MonkeyPatch) -> list[tuple[Any, ...]]:
    """Stand in for the read; return the list that gets the arguments of each read."""
    reads: list[tuple[Any, ...]] = []

    async def _read(*args: Any, **kwargs: Any) -> dict[str, Any]:
        reads.append(args)
        mark_answer_holds_secret()
        return {
            "status": "ok",
            "op_id": "vault.kv.read",
            "result": {"data": {"password": _TABLE_VALUE}},
        }

    monkeypatch.setattr(vault_value_read, "_dispatch", _read)
    return reads


def _get_read(client: TestClient, headers: dict[str, str] | None = None) -> Any:
    """One ``GET /ui/vault/read``; an htmx request unless *headers* say otherwise."""
    return client.get(
        "/ui/vault/read",
        params={"mount": "secret", "path": _tenant_path(_TENANT_A, "app/db")},
        headers={"HX-Request": "true"} if headers is None else headers,
    )


@pytest.mark.parametrize("second_sign_in_age", [200, 301], ids=["fresh", "too-old"])
def test_vault_ui_read_without_a_vault_connector_writes_one_row(
    monkeypatch: pytest.MonkeyPatch, second_sign_in_age: int
) -> None:
    """No Vault connector: the page says so, nothing runs, and one row names the reason.

    The reason does not depend on the sign-in: MEHO looks for the connector first.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    reads = _recorded_reads(monkeypatch)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=second_sign_in_age,
    )
    with mock:
        response = _get_read(client)
    assert response.status_code == 200, response.text
    assert 'data-vault-error="no_vault_connector"' in response.text
    assert reads == []
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("failed", "no_connector")]
    assert rows[0]["op_id"] == "vault.kv.read"
    assert rows[0]["connector_id"] is None
    assert secret_value_row_status_codes() == [404]


def _stop_with_an_error(monkeypatch: pytest.MonkeyPatch, owner: Any, name: str) -> None:
    """``owner.name`` raises when the route calls it."""

    def _raise(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("the route stopped here")

    monkeypatch.setattr(owner, name, _raise)


#: Where the route body of the Vault read stops, and the connector id of its row.
_VAULT_ROUTE_STOPS: dict[str, tuple[str, str | None]] = {
    "connector-lookup": ("_vault_connector_id", None),
    "sign-in-check": ("has_fresh_secret_sign_in", "vault-1.x"),
    "read": ("_dispatch", "vault-1.x"),
    "after-a-marked-read": ("set_no_store", "vault-1.x"),
}


@pytest.mark.parametrize("stop", list(_VAULT_ROUTE_STOPS))
def test_vault_ui_read_that_stops_on_an_exception_writes_one_failed_row(
    monkeypatch: pytest.MonkeyPatch, stop: str
) -> None:
    """An exception in the route body gives one row: ``failed`` with the reason ``error``.

    Also after a read whose answer holds the value: the answer was not
    built, so the row does not say ``released``.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _recorded_reads(monkeypatch)
    name, connector_id = _VAULT_ROUTE_STOPS[stop]
    _stop_with_an_error(monkeypatch, vault_value_read, name)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=200,
    )
    with mock, pytest.raises(RuntimeError, match="the route stopped here"):
        _get_read(client)
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("failed", "error")]
    assert rows[0]["op_id"] == "vault.kv.read"
    assert rows[0]["connector_id"] == connector_id
    assert secret_value_row_status_codes() == [500]
    assert _TABLE_VALUE not in str(rows)


#: The headers of a browser that opens an address as a whole page.
_WHOLE_PAGE_HEADERS: dict[str, dict[str, str]] = {
    "sec-fetch-dest": {"Sec-Fetch-Dest": "document"},
    "accept-html": {"Accept": "text/html,application/xhtml+xml"},
}


@pytest.mark.parametrize("production", [False, True], ids=["small-app", "production-app"])
@pytest.mark.parametrize("sent", list(_WHOLE_PAGE_HEADERS))
def test_vault_ui_read_opened_as_a_whole_page_runs_no_read(
    monkeypatch: pytest.MonkeyPatch, sent: str, production: bool
) -> None:
    """A whole-page open gets a redirect (303) to the Vault page before anything runs.

    The read is not called and no ``secret_value.web_console`` row is
    written, because nothing was tried. The same request from htmx runs the read.
    """
    from meho_backplane.main import app as production_app

    headers = _WHOLE_PAGE_HEADERS[sent]
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    reads = _recorded_reads(monkeypatch)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=200,
        app=production_app if production else None,
    )
    with mock:
        response = _get_read(client, headers)
        assert response.status_code == 303, response.text
        assert response.headers["location"] == "/ui/vault"
        assert _TABLE_VALUE not in response.text
        assert reads == []
        assert _secret_value_rows() == []

        from_htmx = _get_read(client, {**headers, "HX-Request": "true"})
    assert from_htmx.status_code == 200, from_htmx.text
    assert len(reads) == 1
    assert [(row["outcome"], row["reason"]) for row in _secret_value_rows()] == [("released", None)]


def test_no_constant_of_this_module_holds_the_made_up_value() -> None:
    """The made-up value exists only at run time: no constant of the compiled module holds it."""
    code = compile(Path(__file__).read_text(encoding="utf-8"), __file__, "exec")
    constants: list[object] = []
    todo = [code]
    while todo:
        for const in todo.pop().co_consts:
            if isinstance(const, types.CodeType):
                todo.append(const)
            else:
                constants.append(const)
    assert constants
    assert not [const for const in constants if _TABLE_VALUE in repr(const)]


def test_vault_secret_value_does_not_break_out_of_x_data_attr() -> None:
    """A ``"``-containing secret value cannot break out of the ``x-data`` attribute.

    Regression for the reflected-XSS / attribute-breakout class fixed on PR
    #1044 for the broadcast templates: the secret value is rendered via
    ``{{ v | tojson }}`` into Alpine's ``x-data`` initialiser, and ``tojson``
    does NOT escape the double-quote (it emits a raw ``"`` as ``\\"``). With a
    DOUBLE-quoted ``x-data="..."`` a value of ``"><img src=x onerror=...>``
    would terminate the attribute and inject live markup. The attribute is
    SINGLE-quoted, so ``tojson``'s ``'`` -> ``\\u0027`` escaping makes the
    value breakout-proof and the payload rides harmlessly inside the
    initialiser.

    A KV value is operator-writable, so any tenant writer controls this
    reflection point -- on a secrets console this is high severity. The
    console read waits for approval, so this renders the partial's value
    branch directly.
    """
    payload = '"><img src=x onerror=alert(1)>'
    envelope = {"status": "ok", "result": {"data": {"breakout": payload}, "version": 1}}
    body = (
        get_templates()
        .get_template("vault/_secret.html")
        .render(error=None, envelope=envelope, mount="secret", path="app/db", target="")
    )
    assert 'data-vault-secret="ok"' in body

    # The reveal-gated row is rendered with a SINGLE-quoted x-data initialiser
    # (the breakout-proof form). The double-quoted form is the vulnerable one.
    assert "x-data='{ shown: false, value: " in body
    assert 'x-data="{ shown: false, value: ' not in body

    # The raw breakout payload must NOT appear verbatim in the body: ``tojson``
    # JSON-string-escapes the leading ``"`` to ``\\"`` and Jinja's
    # ``htmlsafe_json_dumps`` escapes ``<`` / ``>`` to ``\\u003c`` / ``\\u003e``,
    # so no live ``<img`` tag is emitted and the attribute is never closed
    # early.
    assert payload not in body
    # The decisive breakout signature: a literal ``"><img`` would mean the
    # attribute was terminated and a live element injected. It must be absent.
    assert '"><img' not in body
    # No live ``<img`` element reaches the markup at all (the payload's ``<``
    # is unicode-escaped inside the JS string, not emitted as a tag).
    assert "<img" not in body


# ---------------------------------------------------------------------------
# vault.kv.versions: metadata table, no values
# ---------------------------------------------------------------------------


def test_vault_ui_versions_renders_metadata_table(
    monkeypatch: pytest.MonkeyPatch,
    _stub_embedding_service: AsyncMock,
) -> None:
    """``GET /ui/vault/versions`` renders the version-history metadata table."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault(_stub_embedding_service)
    install_fake_client(
        monkeypatch,
        secret={"password": _SECRET_VALUE},
        kv_version=2,
        versions_meta={
            "1": {"created_time": "2026-01-01T00:00:00Z", "deletion_time": "", "destroyed": False},
            "2": {"created_time": "2026-02-01T00:00:00Z", "deletion_time": "", "destroyed": False},
        },
    )
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get(
            "/ui/vault/versions",
            params={"mount": "secret", "path": _tenant_path(_TENANT_A, "app/db")},
            headers={"HX-Request": "true"},
        )
    assert response.status_code == 200, response.text
    body = response.text
    assert "data-vault-versions-table" in body
    assert 'data-vault-version-row="1"' in body
    assert 'data-vault-version-row="2"' in body
    assert "current: 2" in body
    # Version metadata only -- no secret value.
    assert _SECRET_VALUE not in body


# ---------------------------------------------------------------------------
# Tenant-scope guard: out-of-scope path -> friendly message, not a raw 403
# ---------------------------------------------------------------------------


def test_vault_ui_list_outside_tenant_scope_renders_friendly_message(
    monkeypatch: pytest.MonkeyPatch,
    _stub_embedding_service: AsyncMock,
) -> None:
    """A list outside ``secret/tenants/{tenant_id}/`` renders the scope message.

    The default-on guard raises ``VaultTenantScopeError`` before any Vault
    round-trip; the dispatcher wraps it as ``status="error"`` with
    ``extras.exception_class == "VaultTenantScopeError"``. The render must
    surface the "outside your tenant scope" message, NOT a raw 403 envelope
    nor an HTTP 4xx (the structured fault rides on a 200 body).
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault(_stub_embedding_service)
    fake = install_fake_client(monkeypatch, secret={"password": _SECRET_VALUE})
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get(
            "/ui/vault/list",
            # A path under another tenant's namespace -- outside scope.
            params={"mount": "secret", "path": "tenants/99999999-0000-0000-0000-000000000000/x"},
            headers={"HX-Request": "true"},
        )
    # The structured fault rides on a 200 body (not a 403/4xx).
    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-vault-error="tenant_scope"' in body
    assert "Outside your tenant scope" in body
    # Defense-in-depth: no Vault round-trip happened (guard short-circuited).
    assert fake.auth.jwt.login_calls == []


# ---------------------------------------------------------------------------
# Route ordering: literal ``list`` resolves to the list handler
# ---------------------------------------------------------------------------


def test_vault_ui_route_ordering_list_not_param(
    monkeypatch: pytest.MonkeyPatch,
    _stub_embedding_service: AsyncMock,
) -> None:
    """``/ui/vault/list`` resolves to the list handler, not a ``{param}`` route.

    There is no ``{param}`` route on the vault router today, but the literal
    ``list`` segment must resolve to the list handler (a 200 render), not a
    404/422 from a hypothetical slug route -- the ordering discipline the
    router pins for when a ``{param}`` route lands.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault(_stub_embedding_service)
    install_fake_client(monkeypatch, keys=["k1"], secret={"password": _SECRET_VALUE})
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get(
            "/ui/vault/list",
            params={"mount": "secret", "path": _tenant_path(_TENANT_A)},
            headers={"HX-Request": "true"},
        )
    # The list partial rendered (the inline keys branch), not a 404/422.
    assert response.status_code == 200, response.text
    assert "data-vault-keys" in response.text


def test_vault_ui_routes_require_session() -> None:
    """The vault routes are session-gated: an unauthenticated GET is redirected."""
    _seed_tenant(_TENANT_A, "tenant-a")
    client = TestClient(_build_app(), follow_redirects=False)
    # No session cookie -> the middleware bounces an HTML GET to login.
    response = client.get("/ui/vault")
    assert response.status_code in (302, 303, 307), response.status_code
    assert "/ui/auth/login" in response.headers.get("location", "")


# ===========================================================================
# T3 (#1958): read-only status view -- seal / health / mounts + auth glance
# ===========================================================================

#: A canonical healthy-unsealed seal-status payload. ``vault.sys.seal_status``
#: returns this object verbatim as the envelope ``result``.
_SEAL_STATUS_OK = {
    "type": "shamir",
    "initialized": True,
    "sealed": False,
    "t": 3,
    "n": 5,
    "progress": 0,
    "version": "1.15.6",
    "cluster_name": "vault-cluster-status",
}

#: A health payload shaped so ``_classify_health_response`` returns
#: ``ok=True, detail="sealed=False"`` and the handler echoes the descriptive
#: fields (version / cluster_name / sealed) from the HTTP-200 dict body.
_HEALTH_OK = {
    "initialized": True,
    "sealed": False,
    "standby": False,
    "version": "1.15.6",
    "cluster_name": "vault-cluster-status",
}

#: A mounts payload in the full Vault envelope shape the hvac fake returns;
#: ``vault.sys.mounts.list`` unwraps ``data`` into ``{"mounts": <data>}``.
_MOUNTS_OK = {
    "data": {
        "secret/": {"type": "kv", "description": "key/value store", "accessor": "kv_abc"},
        "cubbyhole/": {"type": "cubbyhole", "description": "per-token private", "accessor": "cb_x"},
    }
}

#: An auth-methods payload in the full Vault envelope shape; the handler
#: unwraps ``data`` into ``{"auth_methods": <data>}``.
_AUTH_METHODS_OK = {
    "data": {
        "token/": {"type": "token", "description": "token based credentials", "accessor": "auth_t"},
        "userpass/": {"type": "userpass", "description": "user/pass", "accessor": "auth_up"},
    }
}


def test_vault_ui_status_renders_seal_health_mounts(
    monkeypatch: pytest.MonkeyPatch,
    _stub_embedding_service: AsyncMock,
) -> None:
    """``GET /ui/vault/status`` renders the seal status, health, and mounts table.

    Drives the three ``vault.sys.*`` reads through the shared in-process Vault
    fake and asserts each card rendered from its envelope: the seal verdict
    (unsealed), the health verdict (serving) + version, and the mount rows.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault_sys(_stub_embedding_service)
    install_fake_client(
        monkeypatch,
        seal_status_payload=_SEAL_STATUS_OK,
        health_payload=_HEALTH_OK,
        mounts_payload=_MOUNTS_OK,
    )
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get("/ui/vault/status", headers={"HX-Request": "true"})
    assert response.status_code == 200, response.text
    body = response.text
    # Seal card: the unsealed verdict + the seal metadata.
    assert 'data-vault-status-card="seal"' in body
    assert 'data-vault-seal="unsealed"' in body
    assert "3 of 5" in body  # threshold t of n
    # Health card: the serving verdict + the version.
    assert 'data-vault-status-card="health"' in body
    assert 'data-vault-health="ok"' in body
    assert "1.15.6" in body
    # Mounts card: the mount table with both mount paths + their types.
    assert 'data-vault-status-card="mounts"' in body
    assert 'data-vault-mounts="inline"' in body
    assert 'data-vault-mount="secret/"' in body
    assert 'data-vault-mount="cubbyhole/"' in body
    assert "kv" in body


def test_vault_ui_status_full_page_renders_chrome_and_panel(
    monkeypatch: pytest.MonkeyPatch,
    _stub_embedding_service: AsyncMock,
) -> None:
    """A non-HTMX ``GET /ui/vault/status`` renders the full page + the status panel.

    Content negotiation: without ``HX-Request`` the route renders the full
    page (sidebar chrome + the auto-loading auth region) with the seal/health/
    mounts panel server-rendered inline (populated on first paint, not blank).
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault_sys(_stub_embedding_service)
    install_fake_client(
        monkeypatch,
        seal_status_payload=_SEAL_STATUS_OK,
        health_payload=_HEALTH_OK,
        mounts_payload=_MOUNTS_OK,
    )
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get("/ui/vault/status")
    assert response.status_code == 200, response.text
    body = response.text
    # Full-page chrome (the shared top bar the base layout renders) is present.
    assert "data-meho-topbar" in body
    # The status panel is server-rendered inline on first paint.
    assert 'data-vault-status-card="seal"' in body
    assert 'data-vault-seal="unsealed"' in body
    # The auth region auto-loads its partial via an HTMX load trigger.
    assert 'hx-get="/ui/vault/auth"' in body
    assert 'hx-trigger="load"' in body


def test_vault_ui_auth_renders_method_names_no_credentials(
    monkeypatch: pytest.MonkeyPatch,
    _stub_embedding_service: AsyncMock,
) -> None:
    """``GET /ui/vault/auth`` renders auth-method NAMES + types; no credential text.

    The glance is over ``vault.sys.auth.list`` -- a method-metadata map. It
    must surface the mount paths + types and never a credential/value field.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault_sys(_stub_embedding_service)
    install_fake_client(monkeypatch, auth_methods_payload=_AUTH_METHODS_OK)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get("/ui/vault/auth", headers={"HX-Request": "true"})
    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-vault-auth="inline"' in body
    # The auth-method mount paths (NAMES) + their types render.
    assert 'data-vault-auth-method="token/"' in body
    assert 'data-vault-auth-method="userpass/"' in body
    assert "userpass" in body
    # Names-only: the glance must not surface any credential/secret field.
    # ``accessor`` ids are not credentials, but no token/password text leaks.
    assert "client_token" not in body
    assert "password" not in body
    assert "secret_id" not in body


def test_vault_ui_auth_handle_renders_metadata_not_blob(
    monkeypatch: pytest.MonkeyPatch,
    _stub_embedding_service: AsyncMock,
) -> None:
    """A set-shaped ``vault.sys.auth.list`` (handle present) renders metadata, not the blob.

    Patches the status module's ``call_operation`` to return an envelope
    carrying a ``handle`` -- the JSONFlux set-shape spill. The glance must
    render the handle metadata (``handle_id``) and NOT inline the full map.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault_sys(_stub_embedding_service)
    handle_id = uuid.uuid4()
    sentinel_blob = "DO-NOT-INLINE-2000-METHODS"
    handle_envelope = {
        "status": "ok",
        "op_id": "vault.sys.auth.list",
        "result": {"row_count": 2000, "sample": [{"value": "token/"}]},
        "error": None,
        "duration_ms": 9.0,
        "handle": {
            "handle_id": str(handle_id),
            "summary_md": "2000 auth methods matched",
            "schema_": {"type": "object"},
            "total_rows": 2000,
            "sample_rows": [{"value": sentinel_blob}],
            "ttl_seconds": 3600,
            "fetch_more": None,
        },
        "extras": {},
    }

    async def _fake_call(operator: Any, arguments: dict[str, Any]) -> dict[str, Any]:
        return handle_envelope

    monkeypatch.setattr(
        "meho_backplane.ui.routes.vault.status.call_operation",
        _fake_call,
    )
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get("/ui/vault/auth", headers={"HX-Request": "true"})
    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-vault-auth="handle"' in body
    assert str(handle_id) in body
    assert "2000" in body
    assert sentinel_blob not in body
    assert 'data-vault-auth="inline"' not in body


def test_vault_ui_status_dispatches_connector_id_not_product_slug(
    monkeypatch: pytest.MonkeyPatch,
    _stub_embedding_service: AsyncMock,
) -> None:
    """The status dispatch carries ``connector_id="vault-1.x"``; the bare slug is never sent.

    Captures every ``call_operation`` argument the status route makes and
    asserts the dispatchable ``<impl_id>-<version>`` id is used for all three
    sys reads, and that the bare product slug ``vault`` is never dispatched
    (it would 404 through ``parse_connector_id``).
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault_sys(_stub_embedding_service)

    captured: list[dict[str, Any]] = []

    async def _capturing_call(operator: Any, arguments: dict[str, Any]) -> dict[str, Any]:
        captured.append(dict(arguments))
        return {
            "status": "ok",
            "op_id": arguments["op_id"],
            "result": {},
            "error": None,
            "duration_ms": 1.0,
            "handle": None,
            "extras": {},
        }

    monkeypatch.setattr(
        "meho_backplane.ui.routes.vault.status.call_operation",
        _capturing_call,
    )
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get("/ui/vault/status", headers={"HX-Request": "true"})
    assert response.status_code == 200, response.text
    # All three sys reads dispatched.
    op_ids = sorted(arg["op_id"] for arg in captured)
    assert op_ids == ["vault.sys.health", "vault.sys.mounts.list", "vault.sys.seal_status"]
    # Every dispatch carries the dispatchable id, never the bare slug.
    assert {arg["connector_id"] for arg in captured} == {"vault-1.x"}
    assert all(arg["connector_id"] != "vault" for arg in captured)


def test_vault_ui_status_route_ordering_status_not_param(
    monkeypatch: pytest.MonkeyPatch,
    _stub_embedding_service: AsyncMock,
) -> None:
    """``/ui/vault/status`` resolves to the status handler, not a ``{param}`` route.

    There is no ``{param}`` route on the vault surface today, but the literal
    ``status`` segment must resolve to the status handler (a 200 render with
    the status panel), not a 404/422 from a hypothetical slug route -- the
    ordering discipline the router pins for when a ``{param}`` route lands.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault_sys(_stub_embedding_service)
    install_fake_client(
        monkeypatch,
        seal_status_payload=_SEAL_STATUS_OK,
        health_payload=_HEALTH_OK,
        mounts_payload=_MOUNTS_OK,
    )
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get("/ui/vault/status", headers={"HX-Request": "true"})
    # The status panel rendered (not a 404/422 from a slug route).
    assert response.status_code == 200, response.text
    assert "data-vault-status" in response.text


def test_vault_ui_status_no_connector_renders_hint(
    _stub_embedding_service: AsyncMock,
) -> None:
    """With no ingested vault connector, ``/ui/vault/status`` renders a hint, not a dead panel."""
    _seed_tenant(_TENANT_A, "tenant-a")
    # No descriptor seeded + no connector registered -> the picker resolves None.
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get("/ui/vault/status", headers={"HX-Request": "true"})
    assert response.status_code == 200, response.text
    assert 'data-vault-error="no_vault_connector"' in response.text


def test_vault_ui_status_routes_require_session() -> None:
    """The status routes are session-gated: an unauthenticated GET is redirected."""
    _seed_tenant(_TENANT_A, "tenant-a")
    client = TestClient(_build_app(), follow_redirects=False)
    for path in ("/ui/vault/status", "/ui/vault/auth"):
        response = client.get(path)
        assert response.status_code in (302, 303, 307), (path, response.status_code)
        assert "/ui/auth/login" in response.headers.get("location", "")


def test_vault_ui_index_links_to_status_view(
    _stub_embedding_service: AsyncMock,
) -> None:
    """The KV-browser index links to the status view (shared ``vault`` nav entry).

    The status surface is reached from the existing ``/ui/vault`` console via
    a header link, NOT a second top-level sidebar entry.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    _register_vault(_stub_embedding_service)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get("/ui/vault")
    assert response.status_code == 200, response.text
    body = response.text
    assert 'href="/ui/vault/status"' in body
    assert "data-vault-status-link" in body
    # The vault sidebar entry exists once; the status link is NOT a second
    # top-level nav surface (no ``/ui/vault/status`` href in the sidebar nav,
    # which would duplicate the surface). The header link is the only one.
    assert body.count('href="/ui/vault/status"') == 1


# ===========================================================================
# Role floor: read_only gets 403 on every vault page, and nothing is dispatched
# ===========================================================================


@pytest.mark.parametrize(
    "path",
    [
        "/ui/vault",
        "/ui/vault/list",
        "/ui/vault/read",
        "/ui/vault/versions",
        "/ui/vault/status",
        "/ui/vault/auth",
    ],
)
def test_vault_ui_pages_read_only_forbidden_403_no_dispatch(
    monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    """A ``read_only`` session gets ``403 operator_required``; no operation runs.

    Every vault console page sits on the same ``operator`` floor as the
    REST ``/api/v1/operations/call`` route. The recording ``call_operation``
    double sees no call, so no secret value and no run row can come out of
    a read-only session.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    received: list[dict[str, Any]] = []

    async def _recording_call(operator: Any, arguments: dict[str, Any]) -> dict[str, Any]:
        received.append(arguments)
        return {"status": "ok", "result": {}, "handle": None, "error": None}

    monkeypatch.setattr("meho_backplane.ui.routes.vault.routes.call_operation", _recording_call)
    monkeypatch.setattr("meho_backplane.ui.routes.vault.status.call_operation", _recording_call)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_READ_ONLY, role=TenantRole.READ_ONLY
    )
    with mock:
        response = client.get(
            path,
            params={"mount": "secret", "path": _tenant_path(_TENANT_A, "app/db")},
            headers={"HX-Request": "true"},
        )
    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "operator_required"}
    assert received == []
