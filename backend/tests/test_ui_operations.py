# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for the Operations launcher UI surface.

Initiative #1835 (G10.9 Operations console), Task #1879 (G10.9-T1). The
acceptance criteria on issue #1879 are:

* ``GET /ui/operations`` lists connectors by their ``<impl_id>-<version>``
  id; the bare product slug (``vault``) is NOT emitted as a selectable
  picker value.
* ``GET /ui/operations/search?connector_id=<id>&q=<term>`` returns ranked
  hits carrying ``safety_level`` + ``requires_approval`` badges; an unknown
  ``connector_id`` renders the 404 / ``next_step`` ingest hint, not an
  empty 200.
* ``GET /ui/operations/descriptor/{id}`` as a plain operator renders the
  drawer WITHOUT any ``llm_instructions`` content; as tenant_admin the
  ``llm_instructions`` block IS present.
* ``build_operations_router`` is included before ``build_stubs_router()``;
  ``/ui/operations/search`` resolves to the search handler, not a
  ``{param}`` route.

Suite shape mirrors :mod:`backend.tests.test_ui_connectors_view`: a minimal
FastAPI app with the UI session + CSRF middlewares, a ``web_session`` row
carrying a real Keycloak-minted access token (so the operator lift + role
probe re-verify the token and pick up the right :class:`TenantRole`), and
seeded ``operation_group`` / ``endpoint_descriptor`` rows.
"""

from __future__ import annotations

import asyncio
import json
import re
import types
import uuid
import warnings
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import quote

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
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.role_refusal import RoleRefusedError, role_refused_handler
from meho_backplane.connectors.adapters import HttpConnector
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import (
    ApprovalRequest,
    AuditLog,
    EndpointDescriptor,
    OperationGroup,
    OperationPolicyOverride,
    Tenant,
)
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.no_store import mark_answer_holds_secret
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._handler_resolve import get_or_create_connector_instance
from meho_backplane.operations._preview import PreviewContext, register_preview_builder
from meho_backplane.operations.role_floors import READER_CHANGE_SENTENCE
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
from meho_backplane.ui.routes.operations import routes as operations_routes
from meho_backplane.ui.routes.operations.routes import operations_page_path
from meho_backplane.ui.templating import reset_templating_for_testing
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

_BACKPLANE_URL = "https://meho.test"
_TENANT_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
_OP_OPERATOR = "op-operator"
_OP_ADMIN = "op-admin"
_OP_READ_ONLY = "op-read-only"

# The fixture of the stopped sign-in clock runs for every test of this module (autouse).
__all__ = ["sign_in_clock_stopped"]

#: The per-op agent prompt text the operator-render must never carry. Used
#: as the substring grep both ways in the RBAC drawer tests.
_LLM_PROMPT_TEXT = "SECRET-AGENT-PROMPT-do-not-leak"


@pytest.fixture(autouse=True)
def _wait_for_the_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let a Run call finish inside its own response, however slow the machine is.

    The Run button answers "running" when the call is not done after
    ``ANSWER_WAIT_SECONDS`` (1 s in production). A loaded CI machine can need
    longer to reach the approval request, so a test that reads the final
    answer from the same response would fail by chance. The wait ends as soon
    as the run ends, so a high value costs nothing when the call is quick.
    """
    monkeypatch.setattr("meho_backplane.ui.routes.operations.routes.ANSWER_WAIT_SECONDS", 120.0)


@pytest.fixture(autouse=True)
def _bff_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin chassis + BFF env vars for every test (mirrors the UI suites)."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _DEFAULT_ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _DEFAULT_AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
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


def _build_app(*, audit: bool = False) -> FastAPI:
    """Construct a minimal FastAPI app wired for the operations UI tests."""
    app = FastAPI()
    if audit:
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
    app.add_exception_handler(RoleRefusedError, role_refused_handler)
    return app


def _seed_tenant(tenant_id: uuid.UUID, slug: str) -> None:
    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(Tenant(id=tenant_id, slug=slug, name=f"Tenant {slug}"))

    asyncio.run(_do())


def _seed_group_and_op(
    *,
    tenant_id: uuid.UUID | None,
    product: str,
    version: str,
    impl_id: str,
    group_key: str,
    group_name: str,
    op_id: str,
    summary: str = "test op",
    safety_level: str = "safe",
    requires_approval: bool = False,
    llm_instructions: dict[str, Any] | None = None,
) -> tuple[uuid.UUID, uuid.UUID]:
    """Seed one enabled ``operation_group`` + one ``endpoint_descriptor`` row."""
    group_id = uuid.uuid4()
    desc_id = uuid.uuid4()

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                OperationGroup(
                    id=group_id,
                    tenant_id=tenant_id,
                    product=product,
                    version=version,
                    impl_id=impl_id,
                    group_key=group_key,
                    name=group_name,
                    when_to_use="when you need the test op",
                    review_status="enabled",
                ),
            )
            session.add(
                EndpointDescriptor(
                    id=desc_id,
                    tenant_id=tenant_id,
                    product=product,
                    version=version,
                    impl_id=impl_id,
                    op_id=op_id,
                    source_kind="typed",
                    method="GET",
                    path="/v1/secret",
                    summary=summary,
                    description="reads a secret value",
                    group_id=group_id,
                    parameter_schema={"type": "object", "properties": {"path": {"type": "string"}}},
                    llm_instructions=llm_instructions,
                    safety_level=safety_level,
                    requires_approval=requires_approval,
                    is_enabled=True,
                ),
            )

    asyncio.run(_do())
    return group_id, desc_id


def _seed_session_sync(
    *,
    tenant_id: uuid.UUID,
    access_token: str,
    operator_sub: str,
) -> uuid.UUID:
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
    # Unique kid per call so a JWKS cached in a prior test (keyed by the
    # constant JWKS URL) cannot shadow this token's signing key -- the
    # ``jws_signature_mismatch`` failure mode when every test reuses one kid.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        keypair = _make_rsa_keypair(f"ui-operations-test-kid-{uuid.uuid4().hex[:8]}")
    return keypair, _public_jwks(keypair)


def _client_with_role(
    *,
    tenant_id: uuid.UUID,
    operator_sub: str,
    role: TenantRole,
) -> tuple[TestClient, respx.MockRouter]:
    """Return a TestClient + respx mock for the role-gated operations routes.

    The operator lift + role probe re-validate the BFF session's access
    token through the JWT chain; the chain needs the JWKS endpoint mocked.
    The caller enters ``mock`` as a context manager.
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
    # Return the mock UN-started: the caller enters it via ``with mock:``,
    # which starts AND stops it exactly once. Starting here as well would
    # leave the global httpx patch active after the test's ``with`` block
    # exits (start-twice / stop-once), so the NEXT test's JWKS fetch would
    # be intercepted by this test's stale routes -> ``invalid_token`` 401.
    mock = respx.mock(assert_all_called=False)
    _mock_discovery_and_jwks(mock, jwks)
    client = TestClient(_build_app(), follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    return client, mock


def _client_with_role_and_csrf(
    *,
    tenant_id: uuid.UUID,
    operator_sub: str,
    role: TenantRole,
    second_sign_in_age: int | None = None,
    app: FastAPI | None = None,
) -> tuple[TestClient, respx.MockRouter, str]:
    """Return a TestClient + respx mock + a minted CSRF token for a POST.

    Mirrors :func:`_client_with_role` but also sets the ``meho_csrf``
    double-submit cookie and returns the matching token so a state-changing
    ``POST /ui/operations/preview`` can echo it via ``X-CSRF-Token``. A
    request omitting the header gets a 403 from the CSRF middleware.

    *second_sign_in_age* keeps the console's second sign-in, made that many
    seconds ago, on the session; ``None`` keeps none. A call with
    ``reveal_secret`` needs one of at most 300 seconds. *app* is the app
    under test; the default is the small app of this module.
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
    app = app or _build_app(audit=second_sign_in_age is not None)
    client = TestClient(app, follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    csrf_token = mint_csrf_token(str(session_id))
    client.cookies.set(CSRF_COOKIE_NAME, csrf_token)
    return client, mock, csrf_token


def _csrf_headers(token: str) -> dict[str, str]:
    """Headers for an HTMX state-changing request -- CSRF echo + HX-Request."""
    return {"X-CSRF-Token": token, "HX-Request": "true"}


# ---------------------------------------------------------------------------
# Picker: connector_id shape footgun
# ---------------------------------------------------------------------------


def test_operations_ui_picker_lists_connector_id_not_product_slug() -> None:
    """``GET /ui/operations`` picker emits ``<impl_id>-<version>``, not the slug."""
    _seed_tenant(_TENANT_A, "tenant-a")
    # Vault: connector_id is ``vault-1.x``; the bare slug ``vault`` is the
    # footgun value an operator reaches for and must NOT be selectable.
    _seed_group_and_op(
        tenant_id=None,
        product="vault",
        version="1.x",
        impl_id="vault",
        group_key="secrets",
        group_name="Secrets",
        op_id="vault.kv.read",
    )
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get("/ui/operations")
    assert response.status_code == 200
    body = response.text
    # The full connector_id is a selectable option value.
    assert 'value="vault-1.x"' in body
    # The bare product slug must NOT appear as a selectable option value.
    assert 'value="vault"' not in body


# ---------------------------------------------------------------------------
# Search: ranked hits + unknown-connector / not-ingested hint
# ---------------------------------------------------------------------------


def test_operations_ui_search_returns_ranked_hits_with_badges() -> None:
    """Search returns hits carrying safety_level + requires_approval badges."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_group_and_op(
        tenant_id=None,
        product="vault",
        version="1.x",
        impl_id="vault",
        group_key="secrets",
        group_name="Secrets",
        op_id="vault.kv.read",
        summary="read a secret value",
        safety_level="caution",
        requires_approval=True,
    )
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get(
            "/ui/operations/search", params={"connector_id": "vault-1.x", "q": "secret"}
        )
    assert response.status_code == 200
    body = response.text
    assert "vault.kv.read" in body
    # safety_level badge text + the requires_approval badge.
    assert "caution" in body
    assert "approval" in body
    # The drawer link target must be a descriptor UUID, not the op_id.
    assert "/ui/operations/descriptor/" in body


def test_operations_ui_search_unknown_connector_renders_hint_not_empty_200() -> None:
    """An unknown ``connector_id`` renders the 404-class hint, not an empty 200."""
    _seed_tenant(_TENANT_A, "tenant-a")
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        # ``no-such-connector-9.0`` parses to a triple with no rows + no
        # registered class -> UnknownConnectorError -> the unknown-connector
        # panel (NOT a silent empty results region).
        response = client.get(
            "/ui/operations/search",
            params={"connector_id": "no-such-connector-9.0", "q": "anything"},
        )
    assert response.status_code == 200
    body = response.text
    assert 'data-ops-error="unknown_connector"' in body


# ---------------------------------------------------------------------------
# Drawer RBAC: the same-template-both-roles trap
# ---------------------------------------------------------------------------


def test_operations_ui_drawer_operator_has_no_llm_instructions() -> None:
    """A plain operator's drawer render carries NO ``llm_instructions`` text."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _, desc_id = _seed_group_and_op(
        tenant_id=None,
        product="vault",
        version="1.x",
        impl_id="vault",
        group_key="secrets",
        group_name="Secrets",
        op_id="vault.kv.read",
        llm_instructions={"system": _LLM_PROMPT_TEXT},
    )
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get(f"/ui/operations/descriptor/{desc_id}")
    assert response.status_code == 200
    body = response.text
    # Operator-safe fields render.
    assert "vault.kv.read" in body
    # The per-op agent prompt must be ABSENT from the operator render.
    assert _LLM_PROMPT_TEXT not in body
    assert 'data-llm-instructions="true"' not in body


def test_operations_ui_drawer_tenant_admin_has_llm_instructions() -> None:
    """A tenant_admin's drawer render DOES carry the ``llm_instructions`` block."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _, desc_id = _seed_group_and_op(
        tenant_id=None,
        product="vault",
        version="1.x",
        impl_id="vault",
        group_key="secrets",
        group_name="Secrets",
        op_id="vault.kv.read",
        llm_instructions={"system": _LLM_PROMPT_TEXT},
    )
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_ADMIN, role=TenantRole.TENANT_ADMIN
    )
    with mock:
        response = client.get(f"/ui/operations/descriptor/{desc_id}")
    assert response.status_code == 200
    body = response.text
    assert _LLM_PROMPT_TEXT in body
    assert 'data-llm-instructions="true"' in body


# ---------------------------------------------------------------------------
# Route ordering: literal ``search`` resolves to the search handler
# ---------------------------------------------------------------------------


def test_operations_ui_route_ordering_search_not_param() -> None:
    """``/ui/operations/search`` resolves to the search handler, not a {param}.

    The only ``{param}`` route is ``/ui/operations/descriptor/{id}``; the
    literal ``search`` segment must resolve to ``operations_search``. With
    no connector_id the search handler renders the "select a connector"
    prompt -- a 200, not a descriptor-id 422/404.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get("/ui/operations/search")
    assert response.status_code == 200
    # The search partial's empty-connector branch, not a descriptor 404/422.
    assert "Select a connector" in response.text


# ---------------------------------------------------------------------------
# Preview panel (Task #1880, T2): the read-only would-be-request action
# ---------------------------------------------------------------------------


class _RecordingHttpConnector(HttpConnector):
    """Connector whose transport records calls instead of sending.

    The preview path must resolve the literal request WITHOUT touching the
    HTTP transport; a non-empty ``calls`` list after a preview is the "it
    dispatched" failure signal. Mirrors the sibling
    ``test_operations_request_preview`` recording connector.
    """

    product = "gh"
    accepts_ingested_operations = True
    version = "3"
    impl_id = "gh-rest"
    supported_version_range = ">=3,<4"
    priority = 1

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[dict[str, Any]] = []

    async def _request_json(
        self,
        target: Any,
        method: str,
        path: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        self.calls.append({"verb": method, "path": path, "params": params, "json": json})
        return {"sent": True}

    async def _post_json(
        self,
        target: Any,
        path: str,
        *,
        operator: Operator,
        verb: str = "POST",
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        self.calls.append({"verb": "POST", "path": path, "json": json})
        return {"sent": True}

    async def fingerprint(  # type: ignore[override]
        self, target: Any, operator: Operator | None = None
    ) -> FingerprintResult:
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(  # type: ignore[override]
        self, target: Any, op_id: str, params: dict[str, Any]
    ) -> dict[str, Any]:
        raise NotImplementedError


def _register_recording_gh_connector() -> _RecordingHttpConnector:
    """Register :class:`_RecordingHttpConnector` under ``gh-rest-3``."""
    register_connector_v2(product="gh", version="3", impl_id="gh-rest", cls=_RecordingHttpConnector)
    connector = get_or_create_connector_instance(_RecordingHttpConnector)
    assert isinstance(connector, _RecordingHttpConnector)
    return connector


def _confirmed_facts(method: str) -> dict[str, Any]:
    """The facts a person confirms for a plain imported read or change."""
    facts: dict[str, Any] = dict.fromkeys(
        (
            "changes_rights",
            "deletes",
            "cannot_be_undone",
            "runs_caller_code",
            "turns_off_safeguard",
            "interrupts_service",
        ),
        False,
    )
    facts["effect"] = "read" if method.upper() in ("GET", "HEAD") else "change"
    return facts


def _seed_ingested_op(
    *,
    tenant_id: uuid.UUID | None,
    op_id: str = "POST:/repos/{owner}/{repo}/issues",
    method: str = "POST",
    path: str = "/repos/{owner}/{repo}/issues",
    parameter_schema: dict[str, Any] | None = None,
    safety_level: str = "caution",
    requires_approval: bool = False,
    confirmed: bool = True,
) -> uuid.UUID:
    """Seed one enabled ``source_kind='ingested'`` gh-rest descriptor row.

    *confirmed* stores the facts a person confirms (a read for ``GET``, a
    change otherwise, nothing else), so the level in force is the level of
    the rule table. An unconfirmed row waits on every call (release 0.50).

    Returns the descriptor id (so the drawer + preview / run forms can be
    exercised end to end through the BFF). The default schema models a
    gh-rest issue-create -- ``owner`` / ``repo`` path params + a ``body``
    container. ``requires_approval=True`` routes a dispatch through the
    policy gate's approval-queue branch (the T3 awaiting_approval path).
    """
    if parameter_schema is None:
        parameter_schema = {
            "type": "object",
            "properties": {
                "owner": {"type": "string", "x-meho-param-loc": "path"},
                "repo": {"type": "string", "x-meho-param-loc": "path"},
                "body": {"type": "object", "x-meho-param-loc": "body"},
            },
        }
    desc_id = uuid.uuid4()

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                EndpointDescriptor(
                    id=desc_id,
                    tenant_id=tenant_id,
                    product="gh",
                    version="3",
                    impl_id="gh-rest",
                    op_id=op_id,
                    source_kind="ingested",
                    method=method,
                    path=path,
                    summary="Create issue.",
                    description="Ingested write test op.",
                    parameter_schema=parameter_schema,
                    llm_instructions=None,
                    safety_level=safety_level,
                    requires_approval=requires_approval,
                    is_enabled=True,
                    **(_confirmed_facts(method) if confirmed else {}),
                )
            )

    asyncio.run(_do())
    return desc_id


def _seed_gh_target(*, tenant_id: uuid.UUID, name: str = "gh-prod") -> None:
    """Seed a gh target row ``resolve_target`` can find by name."""

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                TargetORM(
                    id=uuid.uuid4(),
                    tenant_id=tenant_id,
                    name=name,
                    aliases=[],
                    product="gh",
                    version="3",
                    host="api.github.com",
                    port=443,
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

    asyncio.run(_do())


def _count_audit_rows() -> int:
    """Return the total ``AuditLog`` row count (the no-dispatch assertion)."""

    async def _do() -> int:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            result = await session.execute(select(func.count()).select_from(AuditLog))
            return int(result.scalar_one())

    return asyncio.run(_do())


def test_operations_ui_preview_renders_literal_request_no_audit_row() -> None:
    """A valid ingested-op preview renders method + path + redacted body, no audit row."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    audit_before = _count_audit_rows()
    with mock:
        response = client.post(
            "/ui/operations/preview",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                "target": "gh-prod",
                "params": '{"owner": "evoila", "repo": "meho", "body": {"title": "diagnose me"}}',
            },
        )
    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-preview-status="ok"' in body
    # The literal request line: method + the substituted path.
    assert "POST" in body
    assert "/repos/evoila/meho/issues" in body
    # The redacted-body block + the masked note are present.
    assert "data-preview-body" in body
    assert "diagnose me" in body
    assert "redacted" in body
    # The preview wrote no audit row (it never dispatched).
    assert _count_audit_rows() == audit_before


def test_operations_ui_preview_invalid_params_renders_in_envelope_error() -> None:
    """Params failing the schema render the in-envelope status=error inline (HTTP 200)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(
        tenant_id=None,
        parameter_schema={
            "type": "object",
            "properties": {"owner": {"type": "string", "x-meho-param-loc": "path"}},
            "required": ["owner"],
            "additionalProperties": False,
        },
    )
    _seed_gh_target(tenant_id=_TENANT_A)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/preview",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                "target": "gh-prod",
                "params": '{"unexpected": "field"}',
            },
        )
    # An operator-input fault is INSIDE the envelope -- HTTP 200, not 4xx.
    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-preview-status="error"' in body
    assert "invalid_params" in body


def test_operations_ui_preview_missing_target_name_is_inline_400() -> None:
    """A blank target surfaces the meta-tool's ``target_required`` envelope inline.

    The route forwards the whitespace-stripped target verbatim, so a blank /
    whitespace-only field strips to the empty string the meta-tool now returns
    as the ``target_required`` envelope (#136, was a ``ValueError``). The BFF
    detects the target-resolution envelope and renders it as an inline form
    error (HTTP 400, ``form_error`` marker) instead of tearing the operator out
    of the drawer — the drawer's UX contract is preserved even though the
    meta-tool no longer raises.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/preview",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                # Whitespace-only target -> strips to "" -> the meta-tool's
                # ``target_required`` envelope -> the BFF's inline form error.
                "target": "   ",
                "params": "{}",
            },
        )
    assert response.status_code == 400, response.text
    body = response.text
    assert 'data-preview-status="form_error"' in body
    assert "needs a target" in body


def test_operations_ui_preview_malformed_params_json_is_inline_400() -> None:
    """A malformed ``params`` JSON renders an inline 400 form error, not a 422/500."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/preview",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                "target": "gh-prod",
                "params": "{not valid json",
            },
        )
    assert response.status_code == 400, response.text
    assert 'data-preview-status="form_error"' in response.text


def test_operations_ui_preview_without_csrf_token_is_403() -> None:
    """A preview POST omitting the CSRF header is rejected by the middleware (403)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    client, mock, _csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/preview",
            # No X-CSRF-Token header -> the double-submit pair is incomplete.
            headers={"HX-Request": "true"},
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                "target": "gh-prod",
                "params": "{}",
            },
        )
    assert response.status_code == 403, response.text


def test_operations_ui_preview_operator_role_can_preview() -> None:
    """RBAC: a plain operator session can preview (no tenant_admin required)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/preview",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                "target": "gh-prod",
                "params": '{"owner": "evoila", "repo": "meho", "body": {"title": "ok"}}',
            },
        )
    # Operator (not tenant_admin) renders the ok preview -- no 403.
    assert response.status_code == 200, response.text
    assert 'data-preview-status="ok"' in response.text


def test_operations_ui_drawer_renders_preview_form_for_ingested_op() -> None:
    """The detail drawer carries the preview form for an HTTP-ingested op."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    desc_id = _seed_ingested_op(tenant_id=None)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get(f"/ui/operations/descriptor/{desc_id}")
    assert response.status_code == 200, response.text
    body = response.text
    # The preview form posts to the preview route and seeds the connector_id.
    assert 'hx-post="/ui/operations/preview"' in body
    assert 'value="gh-rest-3"' in body
    assert 'id="operations-preview-region"' in body
    # The drawer GET re-set the CSRF cookie so the form's double-submit lines up.
    assert CSRF_COOKIE_NAME in response.cookies


# ---------------------------------------------------------------------------
# Run modal + confirm-gated POST /ui/operations/call (Task #1881, T3)
# ---------------------------------------------------------------------------


def _patch_call_operation(
    monkeypatch: pytest.MonkeyPatch, envelope: dict[str, Any]
) -> list[dict[str, Any]]:
    """Patch the dispatcher's ``call_operation`` to return *envelope*.

    The Run button starts a background run (#5111), which calls it from
    :mod:`meho_backplane.operations.meta_tools`.

    Records the ``arguments`` dict each call receives so a test can assert the
    BFF threaded the form fields (connector_id / op_id / target / params /
    work_ref) through unchanged. The dispatch contract itself --
    ``call_operation`` returning the structured envelope -- is exhaustively
    covered by ``test_api_v1_operations`` / ``test_operations_meta_tools``;
    these BFF tests verify the route wiring + the inline-render branches.
    """
    received: list[dict[str, Any]] = []

    async def _fake_call_operation(
        operator: Any, arguments: dict[str, Any], **_kwargs: Any
    ) -> dict[str, Any]:
        received.append(arguments)
        return envelope

    monkeypatch.setattr(
        "meho_backplane.operations.meta_tools.call_operation",
        _fake_call_operation,
    )
    return received


def test_operations_ui_run_call_ok_renders_result_inline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A confirmed call for a successful op renders the result inline (status=ok)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    ok_envelope = {
        "status": "ok",
        "op_id": "POST:/repos/{owner}/{repo}/issues",
        "result": {"number": 7, "html_url": "https://github.com/evoila/meho/issues/7"},
        "error": None,
        "duration_ms": 42.0,
        "handle": None,
        "extras": {},
    }
    received = _patch_call_operation(monkeypatch, ok_envelope)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                "target": "gh-prod",
                "params": '{"owner": "evoila", "repo": "meho", "body": {"title": "go"}}',
                "work_ref": "gh:evoila/meho#7",
            },
        )
    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-run-status="ok"' in body
    # The result payload renders inline (not a handle metadata branch).
    assert 'data-run-result="inline"' in body
    assert "html_url" in body
    # The BFF threaded the form fields through to the meta-tool unchanged.
    assert len(received) == 1
    args = received[0]
    assert args["connector_id"] == "gh-rest-3"
    assert args["op_id"] == "POST:/repos/{owner}/{repo}/issues"
    assert args["target"] == "gh-prod"
    assert args["params"] == {"owner": "evoila", "repo": "meho", "body": {"title": "go"}}
    assert args["work_ref"] == "gh:evoila/meho#7"


def test_operations_ui_run_counts_work_ref_length_after_nfc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ticket id longer than 512 code points in NFD form but within the rule is taken."""
    import unicodedata

    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    received = _patch_call_operation(
        monkeypatch,
        {
            "status": "ok",
            "op_id": "POST:/repos/{owner}/{repo}/issues",
            "result": {"number": 7},
            "error": None,
            "duration_ms": 1.0,
            "handle": None,
            "extras": {},
        },
    )
    ticket = "\u1ec7" * 200  # three code points each in NFD form
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                "target": "gh-prod",
                "params": '{"owner": "evoila", "repo": "meho", "body": {"title": "go"}}',
                "work_ref": unicodedata.normalize("NFD", ticket),
            },
        )
    assert response.status_code == 200, response.text
    assert received[0]["work_ref"] == ticket


@pytest.mark.parametrize("reveal", [True, False], ids=["reveal", "no-reveal"])
def test_operations_ui_run_call_says_no_store_only_when_it_reveals(
    monkeypatch: pytest.MonkeyPatch, reveal: bool
) -> None:
    """A page with revealed values says no-store; the same call without them does not.

    The stand-in marks the answer the way the dispatcher does when it puts
    revealed values into it (:func:`mark_answer_holds_secret`).
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)

    async def _fake_call_operation(
        operator: Any, arguments: dict[str, Any], **_kwargs: Any
    ) -> dict[str, Any]:
        if arguments["params"].get("reveal_secret"):
            mark_answer_holds_secret()
        return {"status": "ok", "op_id": "GET:/user", "result": {}, "extras": {}}

    # A reveal call runs inline in the route; any other call runs in the
    # background run, which calls the dispatcher itself (#5111).
    monkeypatch.setattr(
        "meho_backplane.ui.routes.operations.routes.call_operation", _fake_call_operation
    )
    monkeypatch.setattr("meho_backplane.operations.meta_tools.call_operation", _fake_call_operation)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=0,
    )
    params = '{"reveal_secret": true}' if reveal else "{}"
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "GET:/user",
                "target": "gh-prod",
                "params": params,
            },
        )
    assert response.status_code == 200, response.text
    assert (response.headers.get("cache-control") == "no-store") is reveal
    assert (response.headers.get("pragma") == "no-cache") is reveal


@pytest.mark.parametrize("reveal", [True, False], ids=["reveal", "no-reveal"])
def test_operations_ui_run_call_sends_the_page_mark_only_when_it_reveals(
    monkeypatch: pytest.MonkeyPatch, reveal: bool
) -> None:
    """A call with ``reveal_secret`` says that it comes from a value page; no other call does."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    marks: list[bool] = []

    async def _recording_call(
        operator: Any, arguments: dict[str, Any], *, console_value_page: bool = False
    ) -> dict[str, Any]:
        marks.append(console_value_page)
        return {"status": "ok", "op_id": "GET:/user", "result": {}, "extras": {}}

    # A reveal call runs inline in the route; any other call runs in the
    # background run, which calls the dispatcher itself.
    monkeypatch.setattr(operations_routes, "call_operation", _recording_call)
    monkeypatch.setattr("meho_backplane.operations.meta_tools.call_operation", _recording_call)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=0,
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "GET:/user",
                "target": "gh-prod",
                "params": '{"reveal_secret": true}' if reveal else "{}",
            },
        )
    assert response.status_code == 200, response.text
    if reveal:
        assert marks == [True]
    else:
        assert True not in marks


def _secret_value_rows() -> list[dict[str, Any]]:
    """The payloads of the ``secret_value.web_console`` audit rows."""

    async def _do() -> list[dict[str, Any]]:
        async with get_sessionmaker()() as session:
            rows = (
                await session.execute(
                    select(AuditLog.payload).where(AuditLog.path == "secret_value.web_console")
                )
            ).scalars()
            return [dict(row) for row in rows]

    return asyncio.run(_do())


@pytest.mark.parametrize("second_sign_in_age", [None, 301], ids=["none", "too-old"])
def test_operations_ui_reveal_call_without_fresh_sign_in_runs_nothing(
    monkeypatch: pytest.MonkeyPatch, second_sign_in_age: int | None
) -> None:
    """A call with ``reveal_secret`` needs a second sign-in of at most 300 seconds.

    Without it nothing runs. The result shows the link to sign in again,
    which comes back to the Operations page with the same connector,
    operation and target, and no params. One audit row records the try.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    received: list[dict[str, Any]] = []

    async def _recording_call(
        operator: Any, arguments: dict[str, Any], **_kwargs: Any
    ) -> dict[str, Any]:
        received.append(arguments)
        return {"status": "ok", "op_id": "GET:/user", "result": {}, "extras": {}}

    monkeypatch.setattr(
        "meho_backplane.ui.routes.operations.routes.call_operation", _recording_call
    )
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=second_sign_in_age,
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "GET:/user",
                "target": "gh-prod",
                "params": '{"reveal_secret": true, "note": "kept-out-of-the-address"}',
            },
        )
    assert response.status_code == 200, response.text
    assert received == []
    assert "data-secret-sign-in-needed" in response.text
    return_to = quote(operations_page_path("gh-rest-3", "GET:/user", "gh-prod"), safe="")
    assert f'href="/ui/auth/approval-sign-in?return_to={return_to}"' in response.text
    assert "kept-out-of-the-address" not in response.text
    assert response.headers.get("cache-control") != "no-store"
    rows = _secret_value_rows()
    assert len(rows) == 1
    assert (rows[0]["outcome"], rows[0]["reason"]) == ("refused", "sign_in_too_old")
    assert rows[0]["shown_in"] == "web_console"
    assert rows[0]["target"] == "gh-prod"


def test_operations_ui_reveal_call_with_fresh_sign_in_writes_one_released_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A released value writes one row: web console, no field names, never the value."""
    _seed_tenant(_TENANT_A, "tenant-a")
    value = "made-up-" + "token-7616"

    async def _revealing_call(
        operator: Any, arguments: dict[str, Any], **_kwargs: Any
    ) -> dict[str, Any]:
        mark_answer_holds_secret()
        result = {"name": "app", "password": value}
        return {"status": "ok", "op_id": "GET:/user", "result": result, "extras": {}}

    monkeypatch.setattr(
        "meho_backplane.ui.routes.operations.routes.call_operation", _revealing_call
    )
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=200,
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "GET:/user",
                "target": "gh-prod",
                "params": '{"reveal_secret": true}',
            },
        )
    assert response.status_code == 200, response.text
    assert value in response.text
    assert response.headers["cache-control"] == "no-store"
    assert 'hx-history="false"' in response.text
    rows = _secret_value_rows()
    assert len(rows) == 1
    assert (rows[0]["outcome"], rows[0]["reason"]) == ("released", None)
    assert "fields" not in rows[0]
    assert rows[0]["approval_request_id"] is None
    assert value not in str(rows)


#: A made-up value, built at run time so no scanner reads it as a credential.
_ODD_VALUE = "made-up-" + "value-7752"

#: Results with no plain secret field. The row follows the mark of the
#: dispatcher, not the shape of the result, so each gives the same row.
_ODD_RESULTS: dict[str, Any] = {
    "data-null": {"data": None, "note": _ODD_VALUE},
    "data-empty": {"data": {}, "note": _ODD_VALUE},
    "top-level-list": [{"password": _ODD_VALUE}],
    "key-with-a-dot": {"data": {"db.password": _ODD_VALUE}},
}


def _post_marked_reveal_call(
    monkeypatch: pytest.MonkeyPatch,
    envelope: dict[str, Any],
    *,
    second_sign_in_age: int = 200,
    app: FastAPI | None = None,
) -> Any:
    """Post one reveal call whose answer the dispatcher marked; return the response."""

    async def _revealing_call(
        operator: Any, arguments: dict[str, Any], **_kwargs: Any
    ) -> dict[str, Any]:
        mark_answer_holds_secret()
        return envelope

    monkeypatch.setattr(
        "meho_backplane.ui.routes.operations.routes.call_operation", _revealing_call
    )
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=second_sign_in_age,
        app=app,
    )
    with mock:
        return client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "GET:/user",
                "target": "gh-prod",
                "params": '{"reveal_secret": true}',
            },
        )


@pytest.mark.parametrize("result", list(_ODD_RESULTS.values()), ids=list(_ODD_RESULTS))
def test_operations_ui_reveal_call_with_an_odd_result_writes_the_same_released_row(
    monkeypatch: pytest.MonkeyPatch, result: Any
) -> None:
    """A marked answer gives one ``released`` row, whatever shape its result has."""
    _seed_tenant(_TENANT_A, "tenant-a")
    envelope = {"status": "ok", "op_id": "GET:/user", "result": result, "extras": {}}
    response = _post_marked_reveal_call(monkeypatch, envelope)
    assert response.status_code == 200, response.text
    assert _ODD_VALUE in response.text
    assert response.headers["cache-control"] == "no-store"
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("released", None)]
    assert "fields" not in rows[0]
    assert _ODD_VALUE not in str(rows)


def test_operations_ui_reveal_call_through_the_production_app_says_no_store_and_no_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One call through the real app, with the real order of its middlewares.

    The value goes out with ``Cache-Control: no-store`` and
    ``Pragma: no-cache``, and the one row says ``released``.
    """
    from meho_backplane.main import app as production_app

    _seed_tenant(_TENANT_A, "tenant-a")
    result = {"name": "app", "password": _ODD_VALUE}
    envelope = {"status": "ok", "op_id": "GET:/user", "result": result, "extras": {}}
    response = _post_marked_reveal_call(monkeypatch, envelope, app=production_app)
    assert response.status_code == 200, response.text
    assert _ODD_VALUE in response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("released", None)]


def test_operations_ui_marked_reveal_call_that_ended_with_an_error_writes_a_released_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The row follows the mark: a marked answer of a failed run is ``released`` too."""
    _seed_tenant(_TENANT_A, "tenant-a")
    envelope = {
        "status": "error",
        "op_id": "GET:/user",
        "result": None,
        "error": {"code": "upstream_error", "message": "the system answered 500"},
        "extras": {},
    }
    response = _post_marked_reveal_call(monkeypatch, envelope)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("released", None)]


#: A marked answer of a multi-step operation whose target did not resolve.
_MARKED_NO_TARGET: dict[str, Any] = {
    "status": "no_target",
    "op_id": "GET:/user",
    "result": None,
    "error": "no target named gh-prod",
    "extras": {"error_code": "no_target"},
}


@pytest.mark.parametrize(
    ("status", "code", "view"), [("error", 400, "form_error"), ("no_target", 200, "no_target")]
)
def test_operations_ui_marked_no_target_answer_writes_a_released_row(
    monkeypatch: pytest.MonkeyPatch, status: str, code: int, view: str
) -> None:
    """A marked ``no_target`` answer gets its ``released`` row before its view."""
    _seed_tenant(_TENANT_A, "tenant-a")
    envelope = {**_MARKED_NO_TARGET, "status": status}
    response = _post_marked_reveal_call(monkeypatch, envelope)
    assert response.status_code == code, response.text
    assert f'data-run-status="{view}"' in response.text
    assert 'hx-history="false"' in response.text
    assert "no target named gh-prod" in response.text
    assert response.headers["cache-control"] == "no-store"
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("released", None)]


@pytest.mark.parametrize("status", ["error", "no_target"])
def test_operations_ui_marked_no_target_answer_gets_the_last_sign_in_check(
    monkeypatch: pytest.MonkeyPatch, status: str
) -> None:
    """The sign-in gets too old after the ``released`` row: the last check holds the answer."""
    _seed_tenant(_TENANT_A, "tenant-a")
    time_passes_during(monkeypatch, request_audit, "_write_audit_row", 20)
    envelope = {**_MARKED_NO_TARGET, "status": status}
    response = _post_marked_reveal_call(monkeypatch, envelope, second_sign_in_age=290)
    assert response.status_code == 200, response.text
    assert "no target named gh-prod" not in response.text
    assert "Your sign-in got too old while MEHO read the value" in response.text
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [
        ("released", None),
        ("refused", "sign_in_too_old_after_write"),
    ]


@pytest.mark.parametrize(
    ("status", "view"),
    [("error", "error"), ("denied", "denied"), ("awaiting_approval", "awaiting_approval")],
)
def test_operations_ui_every_view_of_a_marked_answer_has_no_history(
    monkeypatch: pytest.MonkeyPatch, status: str, view: str
) -> None:
    """Each view of a marked answer, also an error view, says ``hx-history="false"``."""
    _seed_tenant(_TENANT_A, "tenant-a")
    envelope = {"status": status, "op_id": "GET:/user", "error": "it failed", "extras": {}}
    response = _post_marked_reveal_call(monkeypatch, envelope)
    assert response.status_code == 200, response.text
    assert f'data-run-status="{view}"' in response.text
    assert 'hx-history="false"' in response.text
    assert response.headers["cache-control"] == "no-store"


#: The slow steps after the stored ``released`` row: a correction row follows it.
_AFTER_WRITE = ("audit-commit", "request-audit-write")


@pytest.mark.parametrize("slow", ["run", "audit-write", "audit-commit", "request-audit-write"])
def test_operations_ui_reveal_call_shows_nothing_when_the_sign_in_gets_too_old_during_the_run(
    monkeypatch: pytest.MonkeyPatch, slow: str
) -> None:
    """The limit passes during the run, the audit write or its commit: no value is shown."""
    _seed_tenant(_TENANT_A, "tenant-a")
    value = "made-up-" + "token-7616"

    async def _revealing_call(
        operator: Any, arguments: dict[str, Any], **_kwargs: Any
    ) -> dict[str, Any]:
        mark_answer_holds_secret()
        return {"status": "ok", "op_id": "GET:/user", "result": {"password": value}}

    monkeypatch.setattr(operations_routes, "call_operation", _revealing_call)
    if slow == "run":
        time_passes_during(monkeypatch, operations_routes, "call_operation", 20)
    elif slow == "request-audit-write":
        # The request's own row, written by the audit middleware after the route.
        time_passes_during(monkeypatch, request_audit, "_write_audit_row", 20)
    else:
        audit_write_takes(monkeypatch, 20, "commit" if slow == "audit-commit" else "flush")
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=290,
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "GET:/user",
                "params": '{"reveal_secret": true}',
            },
        )
    assert response.status_code == 200, response.text
    assert value not in response.text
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
_HIDDEN_TARGET = "gh-hidden"

#: Each call with ``reveal_secret``, and the one row it writes: (outcome, reason).
_OPERATIONS_ROW_TABLE: dict[str, tuple[str, str | None]] = {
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

#: The run status of each stand-in run, and whether the dispatcher marked it.
_OPERATIONS_STAND_IN_RUNS: dict[str, tuple[str, bool]] = {
    "released": ("ok", True),
    "sign-in-too-old": ("ok", True),
    "sign-in-too-old-during-read": ("ok", True),
    "run-error": ("error", False),
    "run-denied": ("denied", False),
    "run-awaiting-approval": ("awaiting_approval", False),
    "ok-without-mark": ("ok", False),
}


def _stand_in_run(monkeypatch: pytest.MonkeyPatch, status: str, *, marked: bool) -> None:
    """The run ends with *status*; the dispatcher marks the answer when *marked*."""

    async def _run(operator: Any, arguments: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
        if marked:
            mark_answer_holds_secret()
        return {
            "status": status,
            "op_id": "GET:/user",
            "result": {"password": _TABLE_VALUE},
            "error": None if status == "ok" else "the run did not end well",
            "extras": {},
        }

    monkeypatch.setattr(operations_routes, "call_operation", _run)


@pytest.mark.parametrize("case", list(_OPERATIONS_ROW_TABLE))
def test_operations_ui_reveal_call_writes_exactly_one_row(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """Every call with ``reveal_secret`` writes exactly one row with its outcome and reason.

    A call that released nothing gets its reason from the run status only.
    A target of another tenant gets the same answer and row as an unknown one.
    The made-up value is in no row.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    target = "gh-prod"
    if case in _OPERATIONS_STAND_IN_RUNS:
        status, marked = _OPERATIONS_STAND_IN_RUNS[case]
        _stand_in_run(monkeypatch, status, marked=marked)
    else:
        _register_recording_gh_connector()
        _seed_ingested_op(tenant_id=None)
        target = _HIDDEN_TARGET
        if case == "target-of-another-tenant":
            _seed_tenant(_TENANT_B, "tenant-b")
            _seed_gh_target(tenant_id=_TENANT_B, name=_HIDDEN_TARGET)
    if case == "sign-in-too-old-during-read":
        time_passes_during(monkeypatch, operations_routes, "call_operation", 20)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age={"sign-in-too-old": 301, "sign-in-too-old-during-read": 290}.get(
            case, 200
        ),
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                "target": target,
                "params": '{"reveal_secret": true}',
            },
        )
    if target == _HIDDEN_TARGET:
        assert response.status_code == 400, response.text
        assert f"no target matches &#39;{_HIDDEN_TARGET}&#39; in the tenant" in response.text
    else:
        assert response.status_code == 200, response.text
    if case == "released":
        assert _TABLE_VALUE in response.text
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [_OPERATIONS_ROW_TABLE[case]]
    assert rows[0]["target"] == target
    assert _TABLE_VALUE not in str(rows)


def _recorded_runs(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Stand in for the inline run; return the list that gets the arguments of each run."""
    runs: list[dict[str, Any]] = []

    async def _run(operator: Any, arguments: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
        runs.append(arguments)
        mark_answer_holds_secret()
        result = {"password": _TABLE_VALUE}
        return {"status": "ok", "op_id": "GET:/user", "result": result, "extras": {}}

    monkeypatch.setattr(operations_routes, "call_operation", _run)
    return runs


def _post_call(client: TestClient, csrf: str, *, params: str, work_ref: str = "") -> Any:
    """One ``POST /ui/operations/call`` for the target ``gh-prod``."""
    return client.post(
        "/ui/operations/call",
        headers=_csrf_headers(csrf),
        data={
            "connector_id": "gh-rest-3",
            "op_id": "GET:/user",
            "target": "gh-prod",
            "params": params,
            "work_ref": work_ref,
        },
    )


#: A ticket id that is one character longer than the rule allows.
_TOO_LONG_TICKET_ID = "t" * 257


@pytest.mark.parametrize("second_sign_in_age", [200, 301], ids=["fresh", "too-old"])
def test_operations_ui_reveal_call_with_a_too_long_ticket_id_keeps_its_422_and_writes_one_row(
    monkeypatch: pytest.MonkeyPatch, second_sign_in_age: int
) -> None:
    """The route refuses a ticket id that is too long: the same 422, nothing runs, one row.

    The answer and the row do not depend on the sign-in: the ticket id is checked first.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    runs = _recorded_runs(monkeypatch)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=second_sign_in_age,
    )
    with mock:
        response = _post_call(
            client, csrf, params='{"reveal_secret": true}', work_ref=_TOO_LONG_TICKET_ID
        )
    assert response.status_code == 422, response.text
    assert "at most 256 characters" in response.text
    assert runs == []
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("refused", "request_refused")]
    assert rows[0]["op_id"] == "GET:/user"
    assert rows[0]["connector_id"] == "gh-rest-3"
    assert rows[0]["target"] == "gh-prod"
    assert secret_value_row_status_codes() == [422]


def test_operations_ui_call_without_reveal_and_a_too_long_ticket_id_writes_no_value_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A call that asks for no secret value is no try: the 422 comes with no value row."""
    _seed_tenant(_TENANT_A, "tenant-a")
    received = _patch_call_operation(monkeypatch, {"status": "ok", "op_id": "GET:/user"})
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=200,
    )
    with mock:
        response = _post_call(client, csrf, params="{}", work_ref=_TOO_LONG_TICKET_ID)
    assert response.status_code == 422, response.text
    assert received == []
    assert _secret_value_rows() == []


def _stop_with_an_error(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """The function *name* of the Operations routes raises when the route calls it."""

    def _raise(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("the route stopped here")

    monkeypatch.setattr(operations_routes, name, _raise)


@pytest.mark.parametrize(
    "name",
    ["has_fresh_secret_sign_in", "call_operation", "_render_call_envelope", "set_no_store"],
    ids=["sign-in-check", "run", "after-a-marked-run", "after-the-answer-is-drawn"],
)
def test_operations_ui_reveal_call_that_stops_on_an_exception_writes_one_failed_row(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """An exception in the route body gives one row: ``failed`` with the reason ``error``.

    Also after a run whose answer holds the value: the answer was not
    built, so the row does not say ``released``.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _recorded_runs(monkeypatch)
    _stop_with_an_error(monkeypatch, name)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=200,
    )
    with mock, pytest.raises(RuntimeError, match="the route stopped here"):
        _post_call(client, csrf, params='{"reveal_secret": true}')
    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("failed", "error")]
    assert rows[0]["op_id"] == "GET:/user"
    assert rows[0]["target"] == "gh-prod"
    assert secret_value_row_status_codes() == [500]
    assert _TABLE_VALUE not in str(rows)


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


def test_operations_ui_address_opens_the_run_window_with_the_target() -> None:
    """``?connector_id=..&op=..&target=..`` opens that run window, target filled in."""
    _seed_tenant(_TENANT_A, "tenant-a")
    desc_id = _seed_ingested_op(tenant_id=None, op_id="GET:/user", method="GET", path="/user")
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    address = operations_page_path("gh-rest-3", "GET:/user", "gh-prod")
    assert address == "/ui/operations?connector_id=gh-rest-3&op=GET%3A%2Fuser&target=gh-prod"
    with mock:
        page = client.get(address)
        modal = client.get(f"/ui/operations/run/{desc_id}", params={"target": "gh-prod"})
        unknown = client.get(operations_page_path("gh-rest-3", "GET:/nope", "gh-prod"))
    assert page.status_code == 200, page.text
    assert f'data-operations-open-run="{desc_id}"' in page.text
    assert f'hx-get="/ui/operations/run/{desc_id}?target=gh-prod"' in page.text
    assert modal.status_code == 200, modal.text
    assert 'value="gh-prod"' in modal.text
    assert unknown.status_code == 200, unknown.text
    assert "data-operations-open-run" not in unknown.text


def test_operations_ui_run_call_tenant_admin_can_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ``tenant_admin`` session passes the operator floor and dispatches."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    received = _patch_call_operation(monkeypatch, {"status": "ok", "result": {}, "extras": {}})
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_ADMIN, role=TenantRole.TENANT_ADMIN
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                "target": "gh-prod",
                "params": '{"owner": "evoila", "repo": "meho"}',
            },
        )
    assert response.status_code == 200, response.text
    assert len(received) == 1


@pytest.mark.parametrize("path", ["/ui/operations/call", "/ui/operations/preview"])
def test_operations_ui_call_and_preview_read_only_forbidden_403_no_dispatch(
    monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    """A ``read_only`` session's change is refused on call; nothing is dispatched on either.

    The POST clears the CSRF gate (valid token) and the real JWT carries
    ``read_only``. The call form refuses a Reader's change before the handler
    body runs, the same as REST ``/api/v1/operations/call`` and the MCP
    ``call_operation`` tool. The preview takes every role and shows the
    request without sending it. The patched ``call_operation`` records no
    call, the stand-in transport records no vendor request, and no audit row
    lands.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    connector = _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    received = _patch_call_operation(monkeypatch, {"status": "ok", "result": {}, "extras": {}})
    audit_before = _count_audit_rows()
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_READ_ONLY, role=TenantRole.READ_ONLY
    )
    with mock:
        response = client.post(
            path,
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                "target": "gh-prod",
                "params": '{"owner": "evoila", "repo": "meho", "body": {"title": "go"}}',
            },
        )
    if path == "/ui/operations/preview":
        assert response.status_code == 200, response.text
        assert "data-preview-status" in response.text
    else:
        assert response.status_code == 403, response.text
        # A Reader who asks for a change reads the plain sentence.
        assert response.json() == {
            "detail": "insufficient_role",
            "message": READER_CHANGE_SENTENCE,
        }
    # Not a CSRF rejection: the middleware stamps no reason header.
    assert "x-csrf-rejection-reason" not in response.headers
    assert received == []
    assert connector.calls == []
    assert _count_audit_rows() == audit_before


def test_operations_ui_run_call_awaiting_approval_deep_links_to_approvals() -> None:
    """A ``requires_approval`` op renders the approval banner + a /ui/approvals link.

    End-to-end through the real dispatch: a human OPERATOR running a
    ``requires_approval`` op is routed to the approval queue (G11.7-T1
    #1401), which creates a durable ``ApprovalRequest`` row and returns
    ``status="awaiting_approval"`` with ``extras["approval_request_id"]``.
    The fragment must surface that id with a deep-link, NEVER a silent
    empty success.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(
        tenant_id=None,
        op_id="POST:/repos/{owner}/{repo}/locks",
        path="/repos/{owner}/{repo}/locks",
        requires_approval=True,
        safety_level="dangerous",
    )
    _seed_gh_target(tenant_id=_TENANT_A)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/locks",
                "target": "gh-prod",
                "params": '{"owner": "evoila", "repo": "meho", "body": {}}',
            },
        )
    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-run-status="awaiting_approval"' in body
    # The pending-row id is surfaced + the deep-link targets the approvals
    # surface (and ideally the per-id detail).
    assert "data-approval-request-id" in body
    assert "/ui/approvals/" in body
    assert "data-approval-deep-link" in body
    # The recording connector must NOT have executed -- the op was parked.
    connector = get_or_create_connector_instance(_RecordingHttpConnector)
    assert isinstance(connector, _RecordingHttpConnector)
    assert connector.calls == []
    # One pending request has no step to show and no grouped link.
    assert "data-approval-chain-step" not in body
    assert "data-approval-chain-link" not in body


def test_operations_ui_run_call_second_step_of_change_ticket_links_to_ordered_view() -> None:
    """#3596: a parked step k of N names the step and links to the oldest-first view.

    Real dispatch, twice, under one change ticket (``work_ref``). The first
    run parks the only request of the ticket: no step, the plain per-request
    link. The second run parks step 2 of 2: the result names the step and
    its first link opens the Pending tab filtered to the ticket, oldest
    first, so the approver meets step 1 before step 2. The per-request link
    stays as the second link.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(
        tenant_id=None,
        op_id="POST:/repos/{owner}/{repo}/locks",
        path="/repos/{owner}/{repo}/locks",
        requires_approval=True,
        safety_level="dangerous",
    )
    _seed_gh_target(tenant_id=_TENANT_A)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    ticket = "gh:evoila/meho#7"

    def _run(repo: str) -> str:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/locks",
                "target": "gh-prod",
                "params": json.dumps({"owner": "evoila", "repo": repo, "body": {}}),
                "work_ref": ticket,
            },
        )
        assert response.status_code == 200, response.text
        assert 'data-run-status="awaiting_approval"' in response.text
        return response.text

    with mock:
        first = _run("meho")
        second = _run("meho-docs")

    assert "data-approval-chain-step" not in first
    assert "data-approval-chain-link" not in first

    assert 'data-approval-chain-step="2"' in second
    assert "Step 2 of 2 waiting in change ticket" in second
    assert "Earlier steps of this ticket still wait" in second
    grouped = 'href="/ui/approvals?tab=pending&order=oldest&work_ref=gh%3Aevoila/meho%237"'
    assert grouped in second
    # The grouped link comes first; the per-request link stays after it.
    assert second.index("data-approval-chain-link") < second.index("data-approval-deep-link")
    rows = _approval_requests()
    assert [row.work_ref for row in rows] == [ticket, ticket]


_DESTRUCTIVE_OP_ID = "DELETE:/repos/{owner}/{repo}"


@pytest.mark.parametrize(
    ("safety_level", "expected_status", "executes"),
    [("caution", "ok", True), ("dangerous", "awaiting_approval", False)],
)
def test_operations_ui_run_call_web_session_rule(
    safety_level: str, expected_status: str, executes: bool
) -> None:
    """#3980: in the web interface ``caution`` runs at once and ``dangerous`` waits.

    Real dispatch, no stub. The web interface is the only path that counts as
    a person, so a ``caution`` op runs; a ``dangerous`` op waits for an
    approval click. (The same ``caution`` op sent with a token would wait.)
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    op_id = f"POST:/repos/{{owner}}/{{repo}}/{safety_level}"
    _seed_ingested_op(
        tenant_id=None,
        op_id=op_id,
        path=f"/repos/{{owner}}/{{repo}}/{safety_level}",
        safety_level=safety_level,
    )
    _seed_gh_target(tenant_id=_TENANT_A)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": op_id,
                "target": "gh-prod",
                "params": '{"owner": "evoila", "repo": "meho", "body": {}}',
            },
        )
    assert response.status_code == 200, response.text
    assert f'data-run-status="{expected_status}"' in response.text
    connector = get_or_create_connector_instance(_RecordingHttpConnector)
    assert isinstance(connector, _RecordingHttpConnector)
    assert bool(connector.calls) is executes
    assert len(_approval_requests()) == (0 if executes else 1)


async def _destructive_blast_radius_builder(ctx: PreviewContext) -> dict[str, Any]:
    """Blast-radius block a destructive op must carry to wait for approval (#3197)."""
    return {
        "blast_radius": {
            "object": {"kind": "repo", "id": ctx.params.get("repo")},
            "children": [],
            "irreversibility": "permanent",
        },
    }


def _seed_destructive_op() -> uuid.UUID:
    """Seed a ``destructive`` gh-rest delete op and its blast-radius builder."""
    register_preview_builder(_DESTRUCTIVE_OP_ID, _destructive_blast_radius_builder)
    return _seed_ingested_op(
        tenant_id=None,
        op_id=_DESTRUCTIVE_OP_ID,
        method="DELETE",
        path="/repos/{owner}/{repo}",
        parameter_schema={
            "type": "object",
            "properties": {
                "owner": {"type": "string", "x-meho-param-loc": "path"},
                "repo": {"type": "string", "x-meho-param-loc": "path"},
            },
        },
        safety_level="destructive",
    )


def _approval_requests() -> list[ApprovalRequest]:
    """Return every stored ``ApprovalRequest`` row."""

    async def _do() -> list[ApprovalRequest]:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            result = await session.execute(select(ApprovalRequest))
            return list(result.scalars().all())

    return asyncio.run(_do())


def test_operations_ui_run_destructive_preview_then_call_awaits_approval() -> None:
    """#5015: preview, then run, a destructive op from the console -> it waits for approval.

    Real dispatch, no stub. The preview fragment carries the hidden
    ``preview_hash`` input; the run form posts it to ``/ui/operations/call``,
    and the dispatcher stores one approval request bound to that hash.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_destructive_op()
    _seed_gh_target(tenant_id=_TENANT_A)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    form = {
        "connector_id": "gh-rest-3",
        "op_id": _DESTRUCTIVE_OP_ID,
        "target": "gh-prod",
        "params": '{"owner": "evoila", "repo": "old-repo"}',
    }
    with mock:
        preview = client.post("/ui/operations/preview", headers=_csrf_headers(csrf), data=form)
        assert preview.status_code == 200, preview.text
        assert 'data-preview-status="ok"' in preview.text
        match = re.search(r'name="preview_hash" value="([0-9a-f]{64})"', preview.text)
        assert match is not None, preview.text
        preview_hash = match.group(1)
        assert "data-preview-hash" in preview.text

        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={**form, "preview_hash": preview_hash},
        )
    assert response.status_code == 200, response.text
    assert 'data-run-status="awaiting_approval"' in response.text
    rows = _approval_requests()
    assert len(rows) == 1
    assert rows[0].preview_hash == preview_hash
    # Nothing reached the vendor system: the op waits for a second person.
    connector = get_or_create_connector_instance(_RecordingHttpConnector)
    assert isinstance(connector, _RecordingHttpConnector)
    assert connector.calls == []


def test_operations_ui_run_destructive_without_preview_hash_is_denied() -> None:
    """A destructive run without a preview hash is still refused; nothing is stored."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_destructive_op()
    _seed_gh_target(tenant_id=_TENANT_A)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": _DESTRUCTIVE_OP_ID,
                "target": "gh-prod",
                "params": '{"owner": "evoila", "repo": "old-repo"}',
            },
        )
    assert response.status_code == 200, response.text
    assert 'data-run-status="denied"' in response.text
    assert "preview_binding_required" in response.text
    assert _approval_requests() == []


def test_operations_ui_run_modal_destructive_has_preview_step_and_red_banner() -> None:
    """The run window of a destructive op carries the preview step and the red banner."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    desc_id = _seed_destructive_op()
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        modal = client.get(f"/ui/operations/run/{desc_id}")
        drawer = client.get(f"/ui/operations/descriptor/{desc_id}")
    assert modal.status_code == 200, modal.text
    body = modal.text
    assert "data-run-preview-step" in body
    assert 'id="operations-run-preview-region"' in body
    assert 'hx-post="/ui/operations/preview"' in body
    assert 'data-safety-level="destructive"' in body
    assert "alert-error" in body
    assert "Destructive operation" in body
    assert "Run (request approval)" in body
    assert drawer.status_code == 200, drawer.text
    assert "Destructive — deletes something that cannot be undone" in drawer.text
    assert "Safe — read or non-impacting" not in drawer.text


class _FormFieldAttrs(HTMLParser):
    """Collect the attributes of every ``input`` / ``textarea`` / ``button`` by name or action."""

    def __init__(self) -> None:
        super().__init__()
        self.fields: dict[str, dict[str, str | None]] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in {"input", "textarea", "button"}:
            return
        attr_map = dict(attrs)
        key = attr_map.get("name") or attr_map.get("data-action")
        if key:
            self.fields[key] = attr_map


def test_operations_ui_run_modal_destructive_edit_aborts_pending_preview() -> None:
    """#5015: editing the target or the params cancels a preview still in flight.

    Scenario: the person clicks Preview, then edits before the response
    arrives. Without the abort, the late response fills the region with the
    old preview and its hidden hash, and the next Run sends changed values
    with that stale hash. The input handler must send ``htmx:abort`` to the
    Preview button (htmx drops an aborted request, nothing is swapped) BEFORE
    it clears the region. There is no browser in this suite, so the test
    checks the handler the template renders.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    desc_id = _seed_destructive_op()
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        modal = client.get(f"/ui/operations/run/{desc_id}")
    assert modal.status_code == 200, modal.text
    parser = _FormFieldAttrs()
    parser.feed(modal.text)
    fields = parser.fields
    # The Preview button is the element that owns the in-flight request, so
    # it is the element the abort event must be sent to.
    assert fields["run-preview"]["hx-post"] == "/ui/operations/preview"
    for name in ("target", "params"):
        handler = fields[name].get("hx-on:input")
        assert handler, f"{name} has no input handler"
        assert "data-clears-preview" in fields[name]
        abort_at = handler.find("htmx:abort")
        clear_at = handler.find("replaceChildren")
        assert abort_at >= 0, handler
        assert clear_at >= 0, handler
        assert abort_at < clear_at, "abort the pending preview before clearing the region"
        assert "[data-action=run-preview]" in handler
        assert "operations-run-preview-region" in handler
    # The work ref is not part of the previewed call, so editing it keeps the preview.
    assert "hx-on:input" not in fields["work_ref"]


def test_operations_ui_run_modal_non_destructive_has_no_preview_step() -> None:
    """Only a destructive op gets the preview step in the run window."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    desc_id = _seed_ingested_op(tenant_id=None, safety_level="dangerous")
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get(f"/ui/operations/run/{desc_id}")
    assert response.status_code == 200, response.text
    assert "data-run-preview-step" not in response.text


def test_operations_ui_run_call_handle_renders_metadata_not_blob(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An ``ok`` result carrying a ``handle`` renders the handle metadata, not a blob."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    handle_id = uuid.uuid4()
    sentinel_blob = "DO-NOT-INLINE-THIS-HUGE-BLOB"
    handle_envelope = {
        "status": "ok",
        "op_id": "POST:/repos/{owner}/{repo}/issues",
        # ``result`` carries the reduced summary, never the full set; the
        # handle is the signal the full payload spilled out-of-band.
        "result": {"summary": "1000 rows"},
        "error": None,
        "duration_ms": 88.0,
        "handle": {
            "handle_id": str(handle_id),
            "summary_md": "1000 issues matched",
            "schema_": {"type": "object"},
            "total_rows": 1000,
            "sample_rows": [{"hidden": sentinel_blob}],
            "ttl_seconds": 3600,
            "fetch_more": None,
        },
        "extras": {},
    }
    _patch_call_operation(monkeypatch, handle_envelope)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                "target": "gh-prod",
                "params": "{}",
            },
        )
    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-run-status="ok"' in body
    # The handle metadata branch -- handle_id present, full sample rows NOT.
    assert 'data-run-result="handle"' in body
    assert str(handle_id) in body
    assert "1000" in body
    # The full payload blob must NOT be dumped into the modal.
    assert sentinel_blob not in body
    assert 'data-run-result="inline"' not in body


def test_operations_ui_run_call_error_envelope_renders_error_code() -> None:
    """An unknown op's structured-error envelope renders inline (HTTP 200)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/does/not/exist",
                "target": "gh-prod",
                "params": "{}",
            },
        )
    # The dispatcher's structured-error envelope rides on a 200 body.
    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-run-status="error"' in body
    assert "data-run-error-code" in body


def test_operations_ui_run_modal_requires_approval_renders_safety_banner() -> None:
    """The run modal for a ``requires_approval`` op renders the unmissable banner."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    desc_id = _seed_ingested_op(tenant_id=None, requires_approval=True)
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.get(f"/ui/operations/run/{desc_id}")
    assert response.status_code == 200, response.text
    body = response.text
    # The confirm gate is rendered for a requires_approval op.
    assert 'data-run-gate="confirm"' in body
    assert "data-run-requires-approval" in body
    assert "can run at once" not in " ".join(body.split())
    # The confirm POST targets the call route and carries its own CSRF echo.
    assert 'hx-post="/ui/operations/call"' in body
    assert "X-CSRF-Token" in body
    # The drawer GET re-set the CSRF cookie so the double-submit lines up.
    assert CSRF_COOKIE_NAME in response.cookies


def test_operations_ui_run_call_without_csrf_token_is_403() -> None:
    """A call POST omitting the CSRF header is rejected by the middleware (403)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    client, mock, _csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            # No X-CSRF-Token header -> the double-submit pair is incomplete.
            headers={"HX-Request": "true"},
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                "target": "gh-prod",
                "params": "{}",
            },
        )
    assert response.status_code == 403, response.text


def test_operations_ui_run_call_with_csrf_token_is_200(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A call POST carrying the CSRF header passes the middleware (200)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    _patch_call_operation(
        monkeypatch,
        {
            "status": "ok",
            "op_id": "POST:/repos/{owner}/{repo}/issues",
            "result": {"ok": True},
            "error": None,
            "duration_ms": 1.0,
            "handle": None,
            "extras": {},
        },
    )
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                "target": "gh-prod",
                "params": "{}",
            },
        )
    assert response.status_code == 200, response.text


def test_operations_ui_run_call_operator_role_can_run_tenant_scoped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RBAC: a plain operator can run; tenant scoping comes from the session.

    The route lifts the operator from the validated session and passes
    ``operator`` (carrying ``tenant_id``) to ``call_operation`` -- there is
    no tenant field on the form. A plain operator (not tenant_admin) runs
    without a 403.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    received = _patch_call_operation(
        monkeypatch,
        {
            "status": "ok",
            "op_id": "POST:/repos/{owner}/{repo}/issues",
            "result": {"ok": True},
            "error": None,
            "duration_ms": 1.0,
            "handle": None,
            "extras": {},
        },
    )
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                # No tenant field on the form -- scoping is session-derived.
                "target": "gh-prod",
                "params": "{}",
            },
        )
    assert response.status_code == 200, response.text
    assert 'data-run-status="ok"' in response.text
    # The lifted operator (the run's tenant scope) reached the meta-tool; the
    # form carried no tenant field for the caller to spoof.
    assert len(received) == 1


def test_operations_ui_run_call_malformed_params_json_is_inline_400() -> None:
    """A malformed ``params`` JSON renders an inline 400 form error, not a 422/500."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=_csrf_headers(csrf),
            data={
                "connector_id": "gh-rest-3",
                "op_id": "POST:/repos/{owner}/{repo}/issues",
                "target": "gh-prod",
                "params": "{not valid json",
            },
        )
    assert response.status_code == 400, response.text
    assert 'data-run-status="form_error"' in response.text


def _seed_override(*, tenant_id: uuid.UUID | None, op_id: str, safety_level: str) -> None:
    """Store an operator override that raises *op_id* (#4711)."""

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                OperationPolicyOverride(
                    tenant_id=tenant_id,
                    product="vault",
                    version="1.x",
                    impl_id="vault",
                    op_id=op_id,
                    safety_level=safety_level,
                    set_by_sub="admin",
                )
            )

    asyncio.run(_do())


def test_operations_ui_typed_op_raised_to_destructive_shows_preview() -> None:
    """#4711: the drawer and the run window use the risk level after overrides.

    A typed op raised to ``destructive`` by an override must show the
    preview control (a destructive call needs a preview) and the
    destructive values, not the stored classification.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _, desc_id = _seed_group_and_op(
        tenant_id=None,
        product="vault",
        version="1.x",
        impl_id="vault",
        group_key="secrets",
        group_name="Secrets",
        op_id="vault.kv.delete",
        safety_level="caution",
    )
    _seed_override(tenant_id=_TENANT_A, op_id="vault.kv.delete", safety_level="destructive")
    client, mock = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    with mock:
        drawer = client.get(f"/ui/operations/descriptor/{desc_id}")
        modal = client.get(f"/ui/operations/run/{desc_id}")
    assert drawer.status_code == 200, drawer.text
    assert 'hx-post="/ui/operations/preview"' in drawer.text
    assert "Destructive — deletes something that cannot be undone" in drawer.text
    assert modal.status_code == 200, modal.text
    assert "data-run-preview-step" in modal.text
    assert 'data-safety-level="destructive"' in modal.text


def test_connector_detail_ops_matrix_uses_overrides() -> None:
    """#4711: the operations list on the connector page shows the values after overrides."""
    from meho_backplane.ui.routes.connectors.detail import _load_ops_matrix

    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_group_and_op(
        tenant_id=None,
        product="vault",
        version="1.x",
        impl_id="vault",
        group_key="secrets",
        group_name="Secrets",
        op_id="vault.kv.delete",
        safety_level="caution",
    )
    _seed_override(tenant_id=_TENANT_A, op_id="vault.kv.delete", safety_level="destructive")

    async def _load(tenant_id: uuid.UUID) -> tuple[str, bool]:
        async with get_sessionmaker()() as session:
            (group,) = await _load_ops_matrix(
                session, tenant_id=tenant_id, product="vault", version="1.x", impl_id="vault"
            )
        (op,) = group.operations
        return op.safety_level, op.requires_approval

    assert asyncio.run(_load(_TENANT_A)) == ("destructive", True)
    assert asyncio.run(_load(uuid.uuid4())) == ("caution", False)
