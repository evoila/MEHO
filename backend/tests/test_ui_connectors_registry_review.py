# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for the connector **review drawer** surface.

Initiative #1839 (G10.13 Connector ingest & curation registry UI),
Task #1887 (T3). Covers the lazy per-group accordion drawer
(``GET /ui/connectors/registry/{connector_id}/review`` +
``.../review/groups/{group_key}``) and the inline per-op edit
(``PATCH .../review/operation``, the op id in the form field ``op_id``).

Acceptance criteria on issue #1887:

* The drawer for a seeded multi-group connector renders the group
  ``<details>`` with ``name`` / ``review_status`` / ``op_count`` but does
  NOT include the per-op rows in the initial HTML (lazy); each group body
  carries an ``hx-get`` to its group-body route; the group-body route
  renders that group's ops only (``test_drawer_is_lazy`` /
  ``test_group_body_renders_ops``).
* A per-op edit with a slash-containing ``op_id`` (``GET:/api/v1/resource``)
  round-trips through the form field ``op_id`` and the re-rendered row
  reflects the new ``safety_level`` / ``is_enabled``
  (``test_op_id_with_slash_round_trips``).
* An ``is_enabled=true`` edit whose ``EditOpResponse`` carries
  ``warnings=[{code:"unreplaced_auto_shim"}]`` renders the advisory inline
  and the edit still applied (``test_enable_warning_renders_inline``).
* The per-op edit requires TENANT_ADMIN (403 for an operator); the edit
  controls are soft-hidden for a non-admin and present for a tenant_admin;
  the PATCH requires the CSRF double-submit
  (``test_op_edit_rbac_softhide`` / ``test_op_edit_requires_csrf``).
* A loosening edit (``is_enabled=true``) is confirm-gated in the rendered
  HTML while a tightening edit (``is_enabled=false``) is not; a
  ``409 connector_scope_ambiguous`` on the review fetch renders the
  candidate panel (``test_loosening_edit_confirm_gated`` /
  ``test_review_scope_ambiguous_panel``).
* The literal ``registry`` segment + these sub-routes register BEFORE
  ``/ui/connectors/{name}`` (first-match-wins)
  (``test_review_routes_registered_before_detail``).

Harness mirrors :mod:`backend.tests.test_ui_connectors_registry_list`
(a real Keycloak-minted token so ``resolve_role_probe`` /
``resolve_operator_or_403`` re-verify the role; rows seeded into the
autouse SQLite engine via ``OperationGroup`` / ``EndpointDescriptor`` --
the same resolvable triple the registry list tests use).
"""

from __future__ import annotations

import asyncio
import re
import time
import uuid
import warnings
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import respx
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import (
    AuditLog,
    EndpointDescriptor,
    OperationGroup,
    Tenant,
    TenantOperationSetting,
)
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.operations.change_reason import REASON_HOLDS_SECRET
from meho_backplane.operations.ingest import ensure_connector_class_registered
from meho_backplane.operations.ingest._internals import ConnectorScope
from meho_backplane.operations.ingest.bulk_confirm import waiting_groups
from meho_backplane.operations.op_policy import OpKey, effective_policy_map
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
from meho_backplane.ui.routes.connectors import build_router as build_connectors_router
from meho_backplane.ui.routes.connectors.review_drawer import REVIEW_EDIT_REFUSED_HEADER
from meho_backplane.ui.templating import get_templates, reset_templating_for_testing
from tests._oidc_jwt_helpers import AUDIENCE as _DEFAULT_AUDIENCE
from tests._oidc_jwt_helpers import ISSUER as _DEFAULT_ISSUER
from tests._oidc_jwt_helpers import make_rsa_keypair as _make_rsa_keypair
from tests._oidc_jwt_helpers import mint_token as _mint_token
from tests._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from tests._oidc_jwt_helpers import public_jwks as _public_jwks
from tests._route_tree_helpers import iter_routes
from tests._secret_reason import assert_no_trace, made_up_key
from tests.conftest import MehoLogs

_BACKPLANE_URL = "https://meho.test"

#: The trigger of a group's ``<details>``: each open, and a bulk confirmation.
_GROUP_TRIGGER = 'hx-trigger="toggle[this.open], meho:review-groups-confirmed[this.open] from:body"'

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")

_OP_OPERATOR = "op-operator"
_OP_ADMIN = "op-admin"

#: The hand-rolled connector triple of the registry tests; it
#: resolves to ``VmwareRestConnector`` (priority 1) so enabling stays
#: advisory-free -- the round-trip + RBAC + lazy tests use it.
_PRODUCT = "harbor"
_VERSION = "2.x"
_IMPL_ID = "harbor-rest"
_CONNECTOR_ID = f"{_IMPL_ID}-{_VERSION}"

#: A slash-containing natural op_id (``f"{method}:{path}"``) -- the
#: round-trip vector of the form field ``op_id``.
_OP_ID = "GET:/api/v1/resource"

#: A deliberately-synthetic triple that resolves to the GenericRestConnector
#: auto-shim (no hand-rolled class), so an ``is_enabled=true`` edit returns
#: the ``unreplaced_auto_shim`` advisory.
_SHIM_PRODUCT = "acme"
_SHIM_VERSION = "1.2"
_SHIM_IMPL_ID = "acme-rest"
_SHIM_CONNECTOR_ID = f"{_SHIM_IMPL_ID}-{_SHIM_VERSION}"


@pytest.fixture(autouse=True)
def _bff_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin chassis + BFF env vars for every test (mirrors the list suite)."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _DEFAULT_ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _DEFAULT_AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", _BACKPLANE_URL)
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", "test-client-secret")
    monkeypatch.setenv("APPROVAL_SIGN_IN_LEVEL", "observe")
    get_settings_cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    reset_templating_for_testing()
    clear_discovery_cache()
    clear_jwks_cache()
    reset_engine_for_testing()
    yield
    get_settings_cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    reset_templating_for_testing()
    clear_discovery_cache()
    clear_jwks_cache()
    reset_engine_for_testing()


def get_settings_cache_clear() -> None:
    """Clear the settings cache (kept a function so the fixture reads cleanly)."""
    from meho_backplane.settings import get_settings

    get_settings.cache_clear()


def _seed_tenant(tenant_id: uuid.UUID, slug: str) -> None:
    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(Tenant(id=tenant_id, slug=slug, name=f"Tenant {slug}"))

    asyncio.run(_do())


def _seed_connector(
    *,
    tenant_id: uuid.UUID | None,
    product: str = _PRODUCT,
    version: str = _VERSION,
    impl_id: str = _IMPL_ID,
    groups: tuple[tuple[str, str, str], ...] = (
        ("resources", "Resources", "staged"),
        ("clusters", "Clusters", "enabled"),
    ),
    op_ids: tuple[str, ...] = (_OP_ID,),
    safety_level: str = "safe",
    requires_approval: bool = False,
    enabled: bool = False,
) -> None:
    """Seed *groups* under *tenant_id*; the FIRST group carries *op_ids*.

    ``tenant_id=None`` seeds a built-in / global connector. The triple
    must resolve through the dispatcher (a registered connector class) so
    the rows surface in the review payload. An op belongs to exactly one
    group (the ``EndpointDescriptor`` unique key is
    ``(tenant_id, product, version, impl_id, op_id)`` -- it does NOT
    include the group, so the same op_id cannot live in two groups). The
    first group carries the requested ``op_ids`` (with the governance
    fields the edit tests read); any further groups carry one distinct
    synthetic op each so the multi-group lazy test has a non-empty body to
    lazy-fetch per group.
    """

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            for index, (group_key, name, review_status) in enumerate(groups):
                group_id = uuid.uuid4()
                session.add(
                    OperationGroup(
                        id=group_id,
                        tenant_id=tenant_id,
                        product=product,
                        version=version,
                        impl_id=impl_id,
                        group_key=group_key,
                        name=name,
                        when_to_use=f"Use for {name.lower()} ops.",
                        review_status=review_status,
                    ),
                )
                # The first group gets the caller-specified op_ids (+ the
                # governance fields the edit tests read); later groups get
                # one distinct synthetic op each (unique op_id per group).
                if index == 0:
                    group_op_ids = op_ids
                    group_enabled = enabled
                    group_safety = safety_level
                    group_approval = requires_approval
                else:
                    group_op_ids = (f"GET:/api/v1/{group_key}/item",)
                    group_enabled = review_status == "enabled"
                    group_safety = "safe"
                    group_approval = False
                for op_id in group_op_ids:
                    method, path = op_id.split(":", 1)
                    session.add(
                        EndpointDescriptor(
                            tenant_id=tenant_id,
                            product=product,
                            version=version,
                            impl_id=impl_id,
                            op_id=op_id,
                            source_kind="ingested",
                            method=method,
                            path=path,
                            summary=f"{method} {path}",
                            group_id=group_id,
                            tags=["test"],
                            parameter_schema={"type": "object"},
                            safety_level=group_safety,
                            requires_approval=group_approval,
                            is_enabled=group_enabled,
                            deletes_at_import=method == "DELETE",
                        ),
                    )

    asyncio.run(_do())


def _build_app() -> FastAPI:
    app = FastAPI()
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
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        keypair = _make_rsa_keypair("ui-connectors-review-test-kid")
    return keypair, _public_jwks(keypair)


def _client_with_role(
    *,
    tenant_id: uuid.UUID,
    operator_sub: str,
    role: TenantRole,
    platform_admin: bool | None = None,
    principal_kind: str | None = None,
    signed_in_seconds_ago: int | None = 0,
) -> tuple[TestClient, respx.MockRouter, str]:
    """Return a TestClient + respx mock + csrf token for the role-gated routes.

    *signed_in_seconds_ago* is the age of the session's sign-in: ``0`` is
    a sign-in of just now, ``None`` a token with no sign-in time.
    """
    keypair, jwks = _make_keypair_and_jwks()
    sign_in: dict[str, Any] = {"fresh_sign_in": signed_in_seconds_ago is not None}
    if signed_in_seconds_ago:
        sign_in["extra_claims"] = {"auth_time": int(time.time()) - signed_in_seconds_ago}
    access_token = _mint_token(
        keypair,
        sub=operator_sub,
        tenant_id=str(tenant_id),
        tenant_role=role.value,
        platform_admin=platform_admin,
        principal_kind=principal_kind,
        **sign_in,
    )
    session_id = _seed_session_sync(
        tenant_id=tenant_id,
        access_token=access_token,
        operator_sub=operator_sub,
    )
    clear_jwks_cache()
    mock = respx.mock(assert_all_called=False)
    mock.start()
    _mock_discovery_and_jwks(mock, jwks)
    client = TestClient(_build_app(), follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    csrf_token = mint_csrf_token(str(session_id))
    client.cookies.set(CSRF_COOKIE_NAME, csrf_token)
    return client, mock, csrf_token


def _edit_headers(token: str) -> dict[str, str]:
    """Headers for an HTMX per-op edit -- CSRF + HX-Request."""
    return {"X-CSRF-Token": token, "HX-Request": "true"}


def _read_op_governance(op_id: str = _OP_ID) -> tuple[str, bool, bool]:
    """Return the effective ``(safety_level, requires_approval, is_enabled)`` of *op_id*.

    Risk level and approval are the values with operator overrides applied
    (#4711): an edit stores them apart from the row.
    """

    async def _do() -> tuple[str, bool, bool]:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            row = (
                await session.execute(
                    select(EndpointDescriptor).where(
                        EndpointDescriptor.tenant_id == _TENANT_A,
                        EndpointDescriptor.impl_id == _IMPL_ID,
                        EndpointDescriptor.op_id == op_id,
                    ),
                )
            ).scalar_one()
            policy = (await effective_policy_map(session, tenant_id=_TENANT_A, rows=[row]))[
                OpKey.of(row)
            ]
            return policy.safety_level, policy.requires_approval, row.is_enabled

    return asyncio.run(_do())


# ---------------------------------------------------------------------------
# Authentication boundary
# ---------------------------------------------------------------------------


def test_review_drawer_unauthenticated_redirects_to_login() -> None:
    """``GET .../review`` without a session 302s to login."""
    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get(f"/ui/connectors/registry/{_CONNECTOR_ID}/review")
    assert response.status_code == 302
    assert response.headers["location"].startswith("/ui/auth/login?return_to=")


# ---------------------------------------------------------------------------
# AC: the drawer is lazy -- groups but NOT ops in the initial HTML
# ---------------------------------------------------------------------------


def test_drawer_is_lazy() -> None:
    """The drawer renders the group ``<details>`` (name/status/op_count) but NOT ops.

    The big-payload guard: a multi-group connector's drawer shell must
    carry each group's ``<details>`` summary + an ``hx-get`` to the
    group-body route, but the per-op rows (the op_id markup) must NOT be in
    the initial HTML -- they lazy-load on ``<details>`` open.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.get(f"/ui/connectors/registry/{_CONNECTOR_ID}/review")
    finally:
        mock.stop()

    assert response.status_code == 200, response.text
    body = response.text
    # Each group's <details> summary is present: name + review_status + op_count.
    assert "Resources" in body
    assert "Clusters" in body
    assert 'data-group-key="resources"' in body
    assert 'data-group-key="clusters"' in body
    assert "data-review-status" in body
    assert "data-op-count" in body
    # Each group body carries an hx-get to its group-body route (lazy).
    assert f'hx-get="/ui/connectors/registry/{_CONNECTOR_ID}/review/groups/resources"' in body
    assert f'hx-get="/ui/connectors/registry/{_CONNECTOR_ID}/review/groups/clusters"' in body
    assert _GROUP_TRIGGER in body
    # The per-op rows are NOT in the initial paint (the big-payload guard):
    # neither the op_id markup nor the per-op row marker ships.
    assert _OP_ID not in body
    assert "data-review-op-row" not in body
    assert "data-op-id" not in body


def test_group_body_renders_ops() -> None:
    """The group-body route renders that group's ops ONLY (the lazy half)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.get(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/groups/resources",
            headers={"HX-Request": "true"},
        )
    finally:
        mock.stop()

    assert response.status_code == 200, response.text
    body = response.text
    # The group's op rows render now.
    assert _OP_ID in body
    assert "data-review-op-row" in body
    assert f'data-op-id="{_OP_ID}"' in body
    # An unknown group_key renders a 404 panel, not a 500.
    try:
        bad = client.get(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/groups/nope",
            headers={"HX-Request": "true"},
        )
    finally:
        pass
    assert bad.status_code == 404, bad.text
    assert "Traceback" not in bad.text


def test_group_body_shows_install_default_and_tenant_setting() -> None:
    """A built-in op the tenant turned off shows both values (#5029)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=None, enabled=True)

    async def _turn_off_for_tenant() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                TenantOperationSetting(
                    tenant_id=_TENANT_A,
                    product=_PRODUCT,
                    version=_VERSION,
                    impl_id=_IMPL_ID,
                    op_id=_OP_ID,
                    enabled=False,
                    set_by_sub=_OP_ADMIN,
                    set_at=datetime.now(UTC),
                )
            )

    asyncio.run(_turn_off_for_tenant())
    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.get(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/groups/resources",
            headers={"HX-Request": "true"},
        )
    finally:
        mock.stop()

    assert response.status_code == 200, response.text
    assert 'data-op-tenant-setting="off"' in response.text
    assert "Install default: on." in response.text
    assert "This tenant: off." in response.text


# ---------------------------------------------------------------------------
# AC: op_id with a slash round-trips through the form field
# ---------------------------------------------------------------------------


def test_op_id_with_slash_round_trips() -> None:
    """A slash-bearing op_id PATCHes in the form field ``op_id`` + the row reflects it.

    ``GET:/api/v1/resource`` contains a slash; the per-op PATCH route must
    read it intact from the form and the re-rendered row must show the new
    ``safety_level`` + ``is_enabled``.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(
        tenant_id=_TENANT_A,
        safety_level="safe",
        enabled=False,
    )

    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.patch(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation",
            data={"op_id": _OP_ID, "safety_level": "caution", "is_enabled": "true"},
            headers=_edit_headers(csrf),
        )
    finally:
        mock.stop()

    assert response.status_code == 200, response.text
    body = response.text
    # The re-rendered row is for the exact op_id (round-tripped intact).
    assert f'data-op-id="{_OP_ID}"' in body
    assert f'id="review-op-row-{_OP_ID}"' in body
    # The new state is reflected: the read-only risk badge reads caution.
    assert 'data-current-safety="caution"' in body
    # The is_enabled control now reads "enabled" (the edit applied).
    assert 'data-control="is_enabled"' in body
    assert 'data-current="true"' in body


def test_op_edit_persists_and_reread_reflects_it() -> None:
    """The edit persists: a fresh group-body re-read shows the new state."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, safety_level="safe", enabled=False)

    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        edit = client.patch(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation",
            data={"op_id": _OP_ID, "safety_level": "dangerous"},
            headers=_edit_headers(csrf),
        )
        reread = client.get(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/groups/resources",
            headers={"HX-Request": "true"},
        )
    finally:
        mock.stop()

    assert edit.status_code == 200, edit.text
    assert reread.status_code == 200, reread.text
    # The re-read group body shows ``dangerous`` on the op's read-only badge.
    assert 'data-current-safety="dangerous"' in reread.text


# ---------------------------------------------------------------------------
# AC (#4961): an edit that sends only one field leaves the other flags alone
# ---------------------------------------------------------------------------


def _patch_op(data: dict[str, str]) -> int:
    """PATCH the seeded op as a tenant_admin with *data*; return the status code."""
    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.patch(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation",
            data={"op_id": _OP_ID, **data},
            headers=_edit_headers(csrf),
        )
    finally:
        mock.stop()
    return response.status_code


def test_op_edit_safety_level_only_keeps_approval_and_enabled() -> None:
    """A risk-level-only edit must not touch ``requires_approval`` / ``is_enabled``.

    Each micro-form in the row sends only its own field. FastAPI 0.147+
    turns an omitted ``bool`` form field into ``False``, so the toggles are
    read as text and an omitted toggle stays "no edit" on every FastAPI
    version.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(
        tenant_id=_TENANT_A,
        safety_level="safe",
        requires_approval=True,
        enabled=True,
    )

    status = _patch_op({"safety_level": "dangerous"})

    assert status == 200
    assert _read_op_governance() == ("dangerous", True, True)


def test_op_edit_requires_approval_only_keeps_enabled() -> None:
    """Flipping ``requires_approval`` alone leaves ``is_enabled`` as it was.

    "Approval on" is stored as a raise to ``destructive``: the level where
    every call waits for a person.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(
        tenant_id=_TENANT_A,
        safety_level="caution",
        requires_approval=False,
        enabled=True,
    )

    status = _patch_op({"requires_approval": "true"})

    assert status == 200
    assert _read_op_governance() == ("destructive", True, True)


def test_op_edit_tenant_admin_cannot_turn_approval_off() -> None:
    """#4711: a tenant admin turning approval off gets the refusal panel."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, safety_level="caution", requires_approval=True)

    status = _patch_op({"requires_approval": "false", "reason": "read-only in practice"})

    assert status == 403
    assert _read_op_governance() == ("caution", True, False)


def test_op_edit_lower_than_classification_is_refused() -> None:
    """#4711: the console refuses a level below the classification."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, safety_level="dangerous")

    assert _patch_op({"safety_level": "safe"}) == 400
    assert _read_op_governance()[0] == "dangerous"


def test_op_edit_approval_off_by_a_platform_admin_needs_a_reason_and_stores_nothing() -> None:
    """In the console the web session is the person; a reason is still needed.

    The edit passes the checks, but MEHO stores no "approval off": the
    policy gate reads only the risk level of an edit, so the operation
    keeps its approval.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, safety_level="caution", requires_approval=True)
    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
        platform_admin=True,
    )
    url = f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation"
    try:
        without_reason = client.patch(
            url, data={"op_id": _OP_ID, "requires_approval": "false"}, headers=_edit_headers(csrf)
        )
        with_reason = client.patch(
            url,
            data={"op_id": _OP_ID, "requires_approval": "false", "reason": "read-only in practice"},
            headers=_edit_headers(csrf),
        )
    finally:
        mock.stop()

    assert without_reason.status_code == 400
    assert "reason" in without_reason.text
    assert with_reason.status_code == 200, with_reason.text
    assert _read_op_governance() == ("caution", True, False)

    async def _last_edit_reason() -> Any:
        async with get_sessionmaker()() as session:
            rows = (
                (
                    await session.execute(
                        select(AuditLog).where(AuditLog.path == "meho_connector_edit_op")
                    )
                )
                .scalars()
                .all()
            )
        return sorted(rows, key=lambda r: r.occurred_at)[-1].payload["reason"]

    assert asyncio.run(_last_edit_reason()) == "read-only in practice"


def test_op_edit_refuses_a_reason_that_looks_like_a_secret(meho_logs: MehoLogs) -> None:
    """A reason that looks like a secret is refused and nothing is stored."""
    key = made_up_key()
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, safety_level="caution", requires_approval=True)
    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
        platform_admin=True,
    )
    url = f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation"
    try:
        with meho_logs.caplog.at_level("DEBUG"):
            refused = client.patch(
                url,
                data={"op_id": _OP_ID, "requires_approval": "false", "reason": key},
                headers=_edit_headers(csrf),
            )
    finally:
        mock.stop()

    assert refused.status_code == 400, refused.text
    assert REASON_HOLDS_SECRET in refused.text
    assert _read_op_governance() == ("caution", True, False)

    async def _stored() -> list[Any]:
        async with get_sessionmaker()() as session:
            rows = (await session.execute(select(AuditLog))).scalars().all()
            return [r.payload for r in rows]

    assert_no_trace(key, refused.text, asyncio.run(_stored()), meho_logs.text())


@pytest.mark.parametrize(
    "data",
    [
        {"requires_approval": "yes"},
        {"is_enabled": "1"},
        {"is_enabled": "True"},
    ],
)
def test_op_edit_rejects_non_literal_flag_text(data: dict[str, str]) -> None:
    """A toggle value other than ``"true"`` / ``"false"`` is refused with 422."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(
        tenant_id=_TENANT_A,
        safety_level="safe",
        requires_approval=True,
        enabled=True,
    )

    status = _patch_op(data)

    assert status == 422
    # Nothing was written.
    assert _read_op_governance() == ("safe", True, True)


@pytest.mark.parametrize("flag", ["requires_approval", "is_enabled"])
def test_op_edit_rejects_empty_flag_next_to_valid_field(flag: str) -> None:
    """An empty toggle value is refused with 422, even next to a valid edit.

    FastAPI hands an empty form value to the handler as ``None``, the same
    as an omitted field. The handler must still tell the two apart: the
    whole request is refused and the valid ``safety_level`` is not saved.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(
        tenant_id=_TENANT_A,
        safety_level="safe",
        requires_approval=True,
        enabled=True,
    )

    status = _patch_op({"safety_level": "dangerous", flag: ""})

    assert status == 422
    assert _read_op_governance() == ("safe", True, True)


# ---------------------------------------------------------------------------
# AC: is_enabled=true on a shim connector surfaces the warning inline
# ---------------------------------------------------------------------------


def test_enable_warning_renders_inline() -> None:
    """``is_enabled=true`` on a shim op renders the advisory + the edit still applied.

    The ``acme-rest-1.2`` triple resolves to the GenericRestConnector
    auto-shim, so enabling an op returns
    ``warnings=[{code:"unreplaced_auto_shim", ...}]``. The re-rendered row
    must surface that advisory inline AND show the op as enabled (warnings
    never block the write).
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    assert ensure_connector_class_registered(
        product=_SHIM_PRODUCT,
        version=_SHIM_VERSION,
        impl_id=_SHIM_IMPL_ID,
        base_url=None,
    ), "expected a fresh auto-shim registration for the acme triple"
    _seed_connector(
        tenant_id=_TENANT_A,
        product=_SHIM_PRODUCT,
        version=_SHIM_VERSION,
        impl_id=_SHIM_IMPL_ID,
        groups=(("resources", "Resources", "staged"),),
        enabled=False,
    )

    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.patch(
            f"/ui/connectors/registry/{_SHIM_CONNECTOR_ID}/review/operation",
            data={"op_id": _OP_ID, "is_enabled": "true"},
            headers=_edit_headers(csrf),
        )
    finally:
        mock.stop()

    assert response.status_code == 200, response.text
    body = response.text
    # The advisory renders inline on the row.
    assert 'data-op-warning="unreplaced_auto_shim"' in body
    assert "AutoShim_acme_1_2_acme_rest" in body
    # The edit still applied: the op now reads enabled.
    assert 'data-control="is_enabled"' in body
    assert "enabled" in body


# ---------------------------------------------------------------------------
# AC: per-op edit RBAC (403 for operator) + soft-hide + CSRF
# ---------------------------------------------------------------------------


def test_op_edit_rbac_softhide() -> None:
    """Operator: 403 on PATCH + no edit controls in the group body. Admin: controls present."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    # --- a plain operator: PATCH 403s, and the edit controls are hidden ---
    op_client, op_mock, op_csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
    )
    try:
        drawer = op_client.get(f"/ui/connectors/registry/{_CONNECTOR_ID}/review")
        group_body = op_client.get(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/groups/resources",
            headers={"HX-Request": "true"},
        )
        patch_403 = op_client.patch(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation",
            data={"op_id": _OP_ID, "is_enabled": "true"},
            headers=_edit_headers(op_csrf),
        )
    finally:
        op_mock.stop()

    assert drawer.status_code == 200, drawer.text
    # The drawer renders a read-only note for the operator.
    assert "data-readonly-note" in drawer.text
    assert group_body.status_code == 200, group_body.text
    # Soft-hide: the edit controls are absent for a plain operator; the
    # read-only badges render instead.
    assert "data-op-edit-controls" not in group_body.text
    assert "data-op-readonly" in group_body.text
    assert "data-op-policy-link" in group_body.text
    # The PATCH is the security authority: 403 for a non-admin.
    assert patch_403.status_code == 403, patch_403.text

    # --- a tenant_admin: the edit controls are present ---
    admin_client, admin_mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        admin_body = admin_client.get(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/groups/resources",
            headers={"HX-Request": "true"},
        )
    finally:
        admin_mock.stop()
    assert admin_body.status_code == 200, admin_body.text
    body = admin_body.text
    assert "data-op-edit-controls" in body
    assert 'data-control="is_enabled"' in body
    assert 'data-control="custom_description"' in body
    # The Policy sets the risk level and approval: the row shows them
    # read-only with a link there, and has no form for them.
    assert 'data-control="safety_level"' not in body
    assert 'data-control="requires_approval"' not in body
    assert 'name="safety_level"' not in body
    assert 'name="requires_approval"' not in body
    assert 'name="reason"' not in body
    assert 'data-current-safety="safe"' in body
    assert 'href="/ui/policy" data-op-policy-link' in body


def test_op_edit_requires_csrf() -> None:
    """A PATCH without ``X-CSRF-Token`` is rejected by CSRFMiddleware (403)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        # No X-CSRF-Token header + no csrf_token form field -> middleware 403
        # before the route (and its RBAC gate) even runs.
        no_csrf = client.patch(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation",
            data={"op_id": _OP_ID, "is_enabled": "true"},
            headers={"HX-Request": "true"},
        )
    finally:
        mock.stop()

    assert no_csrf.status_code == 403, no_csrf.text
    # The CSRF rejection is the middleware's, not the route's RBAC 403.
    assert no_csrf.headers.get("x-csrf-rejection-reason") is not None


# ---------------------------------------------------------------------------
# Turning approval off or lowering a level needs a recent sign-in
# ---------------------------------------------------------------------------

#: The sign-in of the session: two hours old, no sign-in time, just now.
_TWO_HOURS = 7200
_SIGN_INS = pytest.mark.parametrize(
    ("signed_in_seconds_ago", "stored"),
    [(_TWO_HOURS, False), (None, False), (0, True)],
    ids=["two-hours-old", "no-sign-in-time", "fresh"],
)


def _patch_as(data: dict[str, str], *, signed_in_seconds_ago: int | None, **role: Any) -> Any:
    """PATCH the seeded op in a console session whose sign-in is that old."""
    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
        signed_in_seconds_ago=signed_in_seconds_ago,
        **role,
    )
    try:
        return client.patch(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation",
            data={"op_id": _OP_ID, **data},
            headers=_edit_headers(csrf),
        )
    finally:
        mock.stop()


def _assert_sign_in_again(response: Any) -> None:
    """The "Sign in again" panel, in the row's error slot, with the sign-in link."""
    assert response.status_code == 403, response.text
    assert response.headers.get(REVIEW_EDIT_REFUSED_HEADER) == "1"
    assert "Sign in again" in response.text
    assert "Nothing was stored." in response.text
    assert 'data-action="sign-in-to-confirm"' in response.text


@_SIGN_INS
def test_console_turning_approval_off_needs_a_recent_sign_in(
    signed_in_seconds_ago: int | None, stored: bool
) -> None:
    """A platform admin turns approval off with a reason; only a recent sign-in stores it."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, safety_level="caution")
    admin: dict[str, Any] = {"platform_admin": True}
    raised = _patch_as({"requires_approval": "true"}, signed_in_seconds_ago=0, **admin)
    assert raised.status_code == 200, raised.text
    assert _read_op_governance() == ("destructive", True, False)

    response = _patch_as(
        {"requires_approval": "false", "reason": "read-only in practice"},
        signed_in_seconds_ago=signed_in_seconds_ago,
        **admin,
    )

    if stored:
        assert response.status_code == 200, response.text
        assert _read_op_governance() == ("caution", False, False)
    else:
        _assert_sign_in_again(response)
        assert _read_op_governance() == ("destructive", True, False)


@_SIGN_INS
def test_console_taking_back_a_raise_needs_a_recent_sign_in(
    signed_in_seconds_ago: int | None, stored: bool
) -> None:
    """A tenant admin sets a raised level back; only a recent sign-in stores it."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, safety_level="caution")
    raised = _patch_as({"safety_level": "dangerous"}, signed_in_seconds_ago=signed_in_seconds_ago)
    assert raised.status_code == 200, raised.text
    assert _read_op_governance()[0] == "dangerous"

    response = _patch_as({"safety_level": "caution"}, signed_in_seconds_ago=signed_in_seconds_ago)

    if stored:
        assert response.status_code == 200, response.text
        assert _read_op_governance()[0] == "caution"
    else:
        _assert_sign_in_again(response)
        assert _read_op_governance()[0] == "dangerous"


# ---------------------------------------------------------------------------
# AC: loosening edit confirm-gated; tightening not; scope-ambiguous panel
# ---------------------------------------------------------------------------


def test_loosening_edit_confirm_gated() -> None:
    """A loosening control (enable) carries ``hx-confirm``; a tightening one does not.

    Rendered against a DISABLED op (enable loosens -> confirm) and an
    ENABLED op (disable tightens -> no confirm). The confirm is on the
    is_enabled control's form, scoped to the toggle direction.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    # Group "resources" op is disabled (enable loosens -> confirm); group
    # "clusters" is review_status=enabled so its synthetic op is seeded
    # enabled (disable tightens -> no confirm). One seed call -- an op_id is
    # unique per connector, so both groups land in a single insert.
    _seed_connector(
        tenant_id=_TENANT_A,
        groups=(
            ("resources", "Resources", "staged"),
            ("clusters", "Clusters", "enabled"),
        ),
        enabled=False,
    )

    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        disabled_body = client.get(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/groups/resources",
            headers={"HX-Request": "true"},
        )
        enabled_body = client.get(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/groups/clusters",
            headers={"HX-Request": "true"},
        )
    finally:
        mock.stop()

    assert disabled_body.status_code == 200, disabled_body.text
    assert enabled_body.status_code == 200, enabled_body.text
    # The disabled op's enable control is confirm-gated (loosening).
    assert "hx-confirm" in disabled_body.text
    assert "Enable" in disabled_body.text
    # The enabled op's is_enabled control (disable = tightening) carries NO
    # hx-confirm on its form. Isolate the is_enabled form block and assert
    # the confirm is absent there.
    enabled_html = enabled_body.text
    marker = 'data-control-form="is_enabled"'
    assert marker in enabled_html
    start = enabled_html.index(marker)
    end = enabled_html.index("</form>", start)
    is_enabled_form = enabled_html[start:end]
    assert "hx-confirm" not in is_enabled_form, (
        "a tightening (disable) edit must NOT be confirm-gated"
    )


def test_review_scope_ambiguous_lists_the_copies() -> None:
    """A label mapping to both a tenant + built-in row answers 409 with the copies to pick."""
    _seed_tenant(_TENANT_A, "tenant-a")
    # Seed BOTH a tenant-A row and a built-in row for the same triple so the
    # label resolves ambiguously (the #1801 scope-ambiguous case) on the
    # review fetch.
    _seed_connector(tenant_id=_TENANT_A, groups=(("resources", "Resources", "staged"),))
    _seed_connector(tenant_id=None, groups=(("resources", "Resources", "staged"),))

    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.get(f"/ui/connectors/registry/{_CONNECTOR_ID}/review")
    finally:
        mock.stop()

    assert response.status_code == 409, response.text
    assert response.headers["Meho-Review-Pick-Copy"] == "1"
    body = response.text
    assert "data-review-pick-copy" in body
    assert "Traceback" not in body
    review = f"/ui/connectors/registry/{_CONNECTOR_ID}/review"
    assert f'hx-get="{review}?prefer=tenant"' in body
    assert f'hx-get="{review}?prefer=builtin"' in body


def test_review_unknown_connector_panel() -> None:
    """An unknown connector_id renders the 404 panel inline (not a 500)."""
    _seed_tenant(_TENANT_A, "tenant-a")

    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.get("/ui/connectors/registry/ghost-connector-0.0/review")
    finally:
        mock.stop()

    assert response.status_code == 404, response.text
    assert "data-registry-error" in response.text
    assert "Traceback" not in response.text


# ---------------------------------------------------------------------------
# AC: route ordering -- the review/op routes register before {name} detail
# ---------------------------------------------------------------------------


def test_review_routes_registered_before_detail() -> None:
    """First-match-wins: the review + op routes precede ``/ui/connectors/{name}``."""
    router = build_connectors_router()
    # 0.137+ nests included routers; iter_routes flattens the tree in
    # registration order so the first-match-wins ordering check still holds.
    leaves = list(iter_routes(router.routes))
    paths = [route.path for route in leaves]

    detail_index = next(
        i
        for i, route in enumerate(leaves)
        if route.path == "/ui/connectors/{name}" and "GET" in (route.methods or set())
    )
    review_index = paths.index("/ui/connectors/registry/{connector_id}/review")
    group_index = paths.index("/ui/connectors/registry/{connector_id}/review/groups/{group_key}")
    op_index = paths.index("/ui/connectors/registry/{connector_id}/review/operation")
    assert review_index < detail_index, (
        "the review drawer route must register before the parametrised "
        "/ui/connectors/{name} detail route (first-match-wins)"
    )
    assert group_index < detail_index
    assert op_index < detail_index


def test_no_review_route_takes_an_op_id_in_its_path() -> None:
    """Every route of one operation reads the op id from the form, not from the path.

    A browser and a proxy change signs like ``./``, ``//`` and ``%2F`` in a
    path, so two op ids could become one request. ``connector_id`` and
    ``group_key`` are slash-free plain string params.
    """
    router = build_connectors_router()
    paths = [route.path for route in iter_routes(router.routes)]
    registry = "/ui/connectors/registry/{connector_id}"
    # The three routes of one operation: the edit, the tenant setting, the switch in no group.
    assert f"{registry}/review/operation" in paths
    assert f"{registry}/review/tenant-setting/operation" in paths
    assert f"{registry}/review/ungrouped/operation" in paths
    assert [path for path in paths if path.startswith(registry) and "op_id" in path] == []
    # The drawer + group-body routes use plain params (no :path).
    assert "/ui/connectors/registry/{connector_id}/review" in paths
    assert "/ui/connectors/registry/{connector_id}/review/groups/{group_key}" in paths
    # No stray :path on connector_id / group_key anywhere in the review family.
    assert "/ui/connectors/registry/{connector_id:path}/review" not in paths


# ---------------------------------------------------------------------------
# AC (#1980): the drawer badges the connector's authoring kind distinctly
# ---------------------------------------------------------------------------


def test_drawer_renders_kind_badge_for_typed() -> None:
    """The drawer header carries the authoring-mode kind badge (#1980).

    ``harbor-rest`` is a hand-coded v2 class, so ``get_review_endpoint``
    surfaces ``kind="typed"`` and the drawer badges it as typed (dispatchable).
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
    )
    try:
        response = client.get(f"/ui/connectors/registry/{_CONNECTOR_ID}/review")
    finally:
        mock.stop()

    assert response.status_code == 200, response.text
    assert 'data-connector-kind="typed"' in response.text


def test_drawer_badges_profiled_but_staged_distinctly() -> None:
    """The drawer badges a profiled-but-unreviewed connector distinctly (#1980).

    Renders the ``_review_drawer.html`` template directly with a crafted
    context (a full-pipeline profiled-connector seed is out of scope for a
    display-only template branch): the profiled-but-unreviewed sub-state gets
    a ``badge-warning`` "profiled — staged" badge, NOT the plain profiled one.
    """
    from starlette.requests import Request

    from meho_backplane.ui.templating import get_templates

    request = Request(
        {
            "type": "http",
            "method": "GET",
            "path": f"/ui/connectors/registry/{_CONNECTOR_ID}/review",
            "headers": [],
            "query_string": b"",
            "state": {},
        }
    )
    response = get_templates().TemplateResponse(
        request,
        "connectors/_review_drawer.html",
        {
            "connector_id": _CONNECTOR_ID,
            "product": _PRODUCT,
            "version": _VERSION,
            "impl_id": _IMPL_ID,
            "total_op_count": 2,
            "groups": [],
            "kind": "profiled-but-unreviewed",
            "dispatchable": False,
            "is_tenant_admin": False,
            "csrf_token": "t",
        },
    )
    body = response.body.decode()
    assert 'data-connector-kind="profiled-but-unreviewed"' in body
    assert "badge-warning" in body
    assert "profiled — staged" in body
    # The distinct sub-state must NOT read as a plain dispatchable "profiled".
    assert 'data-connector-kind="profiled"' not in body


def test_overrides_report_page_lists_no_reduced_approval_after_an_approval_off_edit() -> None:
    """An "approval off" edit stores nothing, so the console report stays empty."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, safety_level="caution", requires_approval=True)
    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
        platform_admin=True,
    )
    try:
        empty = client.get("/ui/connectors/overrides")
        edit = client.patch(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation",
            data={"op_id": _OP_ID, "requires_approval": "false", "reason": "read-only in practice"},
            headers=_edit_headers(csrf),
        )
        report = client.get("/ui/connectors/overrides")
    finally:
        mock.stop()

    assert empty.status_code == 200, empty.text
    assert "data-overrides-empty" in empty.text
    assert edit.status_code == 200, edit.text
    assert report.status_code == 200, report.text
    assert "data-overrides-empty" in report.text
    assert f'data-op-id="{_OP_ID}"' not in report.text


def test_overrides_report_page_shows_the_category() -> None:
    _register_classify_operation()
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, safety_level="caution", requires_approval=True)
    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
        platform_admin=True,
    )
    try:
        client.patch(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation",
            data={"op_id": _OP_ID, "safety_level": "dangerous"},
            headers=_edit_headers(csrf),
        )
        report = client.get("/ui/connectors/overrides?show=all")
    finally:
        mock.stop()
    assert report.status_code == 200, report.text
    assert f'data-op-id="{_OP_ID}"' in report.text
    assert "<th>Category</th>" in report.text
    assert "data-override-category" in report.text


# ---------------------------------------------------------------------------
# #6038: the classify page and the category in the review drawer
# ---------------------------------------------------------------------------


def _register_classify_operation() -> None:
    from unittest.mock import AsyncMock

    from meho_backplane.connectors.policy.classify import register_policy_classify_operation

    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.25] * 384
    embedding.encode.return_value = [[0.25] * 384]
    embedding.dimension = 384
    asyncio.run(register_policy_classify_operation(embedding_service=embedding))


def _approval_request_count() -> int:
    from meho_backplane.db.models import ApprovalRequest

    async def _do() -> int:
        async with get_sessionmaker()() as session:
            return len((await session.execute(select(ApprovalRequest))).scalars().all())

    return asyncio.run(_do())


def test_group_body_has_no_category() -> None:
    """The review drawer shows no category and no link to the classify page."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)
    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_ADMIN, role=TenantRole.TENANT_ADMIN
    )
    try:
        response = client.get(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/groups/resources",
            headers={"HX-Request": "true"},
        )
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    assert "data-op-category" not in response.text
    assert "classify" not in response.text


def test_classify_page_shows_the_form_on_a_default_install() -> None:
    """No policy switch is set: the page has the form and no "off" text."""
    _seed_tenant(_TENANT_A, "tenant-a")
    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_ADMIN, role=TenantRole.TENANT_ADMIN
    )
    try:
        response = client.get("/ui/policy/classify")
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    assert "data-classify-form" in response.text
    assert "data-classify-off" not in response.text
    assert "Classification is off" not in response.text


def test_classify_page_needs_tenant_admin() -> None:
    _register_classify_operation()
    _seed_tenant(_TENANT_A, "tenant-a")
    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_OPERATOR, role=TenantRole.OPERATOR
    )
    try:
        page = client.get("/ui/policy/classify")
        preview = client.post(
            "/ui/policy/classify/preview",
            data={"connector": _CONNECTOR_ID, "category": "network"},
            headers=_edit_headers(csrf),
        )
    finally:
        mock.stop()
    assert page.status_code == 403
    assert preview.status_code == 403
    assert "Classifying operations needs the tenant_admin role." in page.text
    assert "re-probe" not in page.text


def test_classify_page_dry_run_then_request() -> None:
    """The dry run writes nothing; a tenant admin's change in the console waits for approval."""
    _register_classify_operation()
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)
    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_ADMIN, role=TenantRole.TENANT_ADMIN
    )
    form = {"connector": _CONNECTOR_ID, "group": "resources", "category": "network"}
    try:
        page = client.get(f"/ui/policy/classify?connector={_CONNECTOR_ID}&group=resources")
        preview = client.post("/ui/policy/classify/preview", data=form, headers=_edit_headers(csrf))
        count_after_preview = _approval_request_count()
        requested = client.post(
            "/ui/policy/classify/request", data=form, headers=_edit_headers(csrf)
        )
        bad = client.post(
            "/ui/policy/classify/preview",
            data={**form, "labels": "no-equals-sign"},
            headers=_edit_headers(csrf),
        )
    finally:
        mock.stop()
    assert page.status_code == 200, page.text
    assert "data-classify-form" in page.text
    assert f'value="{_CONNECTOR_ID}"' in page.text
    assert '<option value="network">' in page.text
    assert preview.status_code == 200, preview.text
    assert 'data-matched="1"' in preview.text
    assert f'data-op-id="{_OP_ID}"' in preview.text
    assert "data-classify-request" in preview.text
    assert "data-classify-in-force" in preview.text
    assert count_after_preview == 0
    assert requested.status_code == 200, requested.text
    assert "data-classify-requested" in requested.text
    assert "operation(s) waits for approval." in " ".join(requested.text.split())
    assert "tenant admin approves" not in requested.text
    assert "data-classify-done" not in requested.text
    assert _approval_request_count() == 1
    assert "data-classify-error" in bad.text
    assert "key=value" in bad.text


# ---------------------------------------------------------------------------
# #7327: the attributes of the group's imported operations
# ---------------------------------------------------------------------------


def _read_attributes(
    tenant_id: uuid.UUID | None = _TENANT_A,
) -> tuple[str | None, str | None]:
    """Return ``(effect of _OP_ID, attributes_confirmed_by of its group)``."""

    async def _do() -> tuple[str | None, str | None]:
        async with get_sessionmaker()() as session:
            row = (
                await session.execute(
                    select(EndpointDescriptor).where(
                        EndpointDescriptor.tenant_id.is_(None)
                        if tenant_id is None
                        else EndpointDescriptor.tenant_id == tenant_id,
                        EndpointDescriptor.op_id == _OP_ID,
                    )
                )
            ).scalar_one()
            group = await session.get(OperationGroup, row.group_id)
            assert group is not None
            return row.effect, group.attributes_confirmed_by

    return asyncio.run(_do())


def _confirm_click(
    monkeypatch: pytest.MonkeyPatch,
    *,
    fresh: bool,
    role: TenantRole = TenantRole.TENANT_ADMIN,
    group_key: str = "resources",
    platform_admin: bool | None = None,
    connector_id: str = _CONNECTOR_ID,
) -> Any:
    import meho_backplane.ui.routes.connectors.review_attributes as attrs_mod

    async def _sign_in(_operator: Any) -> object | None:
        return object() if fresh else None

    monkeypatch.setattr(attrs_mod, "console_run_auth", _sign_in)
    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=role,
        platform_admin=platform_admin,
    )
    try:
        return client.post(
            f"/ui/connectors/registry/{connector_id}/review/groups/{group_key}/confirm-attributes",
            headers=_edit_headers(csrf),
        )
    finally:
        mock.stop()


def test_group_body_shows_not_confirmed_and_the_suggestion() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)
    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.get(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/groups/resources",
            headers={"HX-Request": "true"},
        )
    finally:
        mock.stop()

    assert response.status_code == 200, response.text
    assert "data-attributes-not-confirmed" in response.text
    assert "This group needs a confirm by an Admin" in response.text
    assert "waits for an Admin" not in response.text
    assert "Suggested: read" in response.text
    assert 'data-action="confirm-attributes"' in response.text


def test_confirm_as_suggested_with_a_fresh_sign_in_stores_the_attributes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    response = _confirm_click(monkeypatch, fresh=True)

    assert response.status_code == 200, response.text
    assert "data-attributes-confirmed" in response.text
    assert _OP_ADMIN in response.text
    assert _read_attributes() == ("read", _OP_ADMIN)


def _forget_import_decisions() -> None:
    """Make every row look like one imported before the delete decision was stored."""

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            for row in (await session.execute(select(EndpointDescriptor))).scalars():
                row.deletes_at_import = None

    asyncio.run(_do())


def test_confirm_as_suggested_with_an_unknown_delete_decision_shows_the_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)
    _forget_import_decisions()

    response = _confirm_click(monkeypatch, fresh=True)

    assert response.status_code == 200, response.text
    assert response.headers["HX-Retarget"] == "next [data-confirm-result]"
    assert "Not confirmed" in response.text
    assert _OP_ID in response.text
    assert "Import the API file again" in response.text
    assert _read_attributes() == (None, None)


def test_confirm_without_a_fresh_sign_in_asks_to_sign_in_and_stores_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    response = _confirm_click(monkeypatch, fresh=False)

    assert response.status_code == 200, response.text
    assert response.headers["HX-Retarget"] == "next [data-confirm-result]"
    assert "Sign in again" in response.text
    assert 'data-action="sign-in-to-confirm"' in response.text
    assert _read_attributes() == (None, None)


def test_confirm_with_a_group_key_outside_latin_1_asks_to_sign_in_and_stores_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    response = _confirm_click(monkeypatch, fresh=False, group_key="r\u2713")

    assert response.status_code == 200, response.text
    assert response.headers["HX-Retarget"] == "next [data-confirm-result]"
    assert "Sign in again" in response.text
    assert _read_attributes() == (None, None)


def test_platform_admin_with_the_reader_role_confirms_an_install_import(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=None)

    response = _confirm_click(
        monkeypatch, fresh=True, role=TenantRole.READ_ONLY, platform_admin=True
    )

    assert response.status_code == 200, response.text
    assert "data-attributes-confirmed" in response.text
    assert _read_attributes(None) == ("read", _OP_ADMIN)


def _get_review(path: str, *, role: TenantRole, platform_admin: bool | None) -> Any:
    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=role,
        platform_admin=platform_admin,
    )
    try:
        return client.get(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review{path}",
            headers={"HX-Request": "true"},
        )
    finally:
        mock.stop()


def test_platform_admin_with_the_reader_role_opens_the_install_drawer_and_confirms(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=None)

    drawer = _get_review("", role=TenantRole.READ_ONLY, platform_admin=True)
    body = _get_review("/groups/resources", role=TenantRole.READ_ONLY, platform_admin=True)
    confirmed = _confirm_click(
        monkeypatch, fresh=True, role=TenantRole.READ_ONLY, platform_admin=True
    )

    assert drawer.status_code == 200, drawer.text
    assert body.status_code == 200, body.text
    assert 'data-action="confirm-attributes"' in body.text
    assert confirmed.status_code == 200, confirmed.text
    assert _read_attributes(None) == ("read", _OP_ADMIN)


@pytest.mark.parametrize("install", [True, False], ids=["install-import", "tenant-import"])
def test_review_drawer_refuses_a_reader_who_is_no_platform_admin(install: bool) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=None if install else _TENANT_A)

    drawer = _get_review("", role=TenantRole.READ_ONLY, platform_admin=None)

    assert drawer.status_code == 403
    assert "operator_required" in drawer.text


@pytest.mark.parametrize("role", [TenantRole.READ_ONLY, TenantRole.OPERATOR])
def test_platform_admin_below_admin_opens_the_drawer_of_a_tenant_import_and_confirms(
    monkeypatch: pytest.MonkeyPatch, role: TenantRole
) -> None:
    """A platform admin counts as an Admin of the tenant, whatever their role group is."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    drawer = _get_review("", role=role, platform_admin=True)
    body = _get_review("/groups/resources", role=role, platform_admin=True)
    confirmed = _confirm_click(monkeypatch, fresh=True, role=role, platform_admin=True)

    assert drawer.status_code == 200, drawer.text
    assert body.status_code == 200, body.text
    assert 'data-action="confirm-attributes"' in body.text
    assert confirmed.status_code == 200, confirmed.text
    assert "data-attributes-confirmed" in confirmed.text
    assert _read_attributes() == ("read", _OP_ADMIN)


def test_confirm_click_by_an_operator_on_a_tenant_import_stores_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    response = _confirm_click(monkeypatch, fresh=True, role=TenantRole.OPERATOR)

    assert response.status_code == 200, response.text
    assert response.headers["HX-Retarget"] == "next [data-confirm-result]"
    assert "Admin role" in response.text
    assert _read_attributes() == (None, None)


# ---------------------------------------------------------------------------
# Console fixes: group open, op ids with dots, refused edit in the row
# ---------------------------------------------------------------------------


def _start_tags(body: str, tag: str) -> list[str]:
    """Return every ``<tag ...>`` start tag in *body*."""
    return re.findall(rf"<{tag}\b[^>]*>", body)


def test_group_details_carries_the_lazy_load_trigger() -> None:
    """Each group's ``<details>`` itself carries the lazy-load request.

    The browser sends ``toggle`` to the ``<details>`` element only; a child
    never gets it. So ``hx-get`` + the ``toggle`` trigger must sit on the
    ``<details>``, with the inner body as the target. The trigger fires on
    each open, and for an open group after a bulk confirmation stored.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.get(f"/ui/connectors/registry/{_CONNECTOR_ID}/review")
    finally:
        mock.stop()

    assert response.status_code == 200, response.text
    details = _start_tags(response.text, "details")
    assert len(details) == 2
    for group_key in ("resources", "clusters"):
        (tag,) = [tag for tag in details if f'data-group-key="{group_key}"' in tag]
        assert f'hx-get="/ui/connectors/registry/{_CONNECTOR_ID}/review/groups/{group_key}"' in tag
        assert _GROUP_TRIGGER in tag
        assert 'hx-target="find [data-group-body]"' in tag
        assert 'hx-swap="innerHTML"' in tag
    bodies = [tag for tag in _start_tags(response.text, "div") if "data-group-body" in tag]
    assert len(bodies) == 2
    assert all("hx-get" not in tag and "hx-trigger" not in tag for tag in bodies)


def test_edit_forms_find_their_row_for_an_op_id_with_dots() -> None:
    """An op id with dots never goes into an ``hx-target`` selector.

    ``#review-op-row-vault.kv.read`` reads as one id and two CSS classes, so
    htmx would find no element and send nothing. The forms target the
    closest row instead.
    """
    op_id = "vault.kv.read"
    template = get_templates().env.get_template("connectors/_review_op_row.html")
    body = template.render(
        connector_id="vault-1.x",
        op={
            "op_id": op_id,
            "summary": "Read a secret",
            "custom_description": None,
            "safety_level": "caution",
            "requires_approval": True,
            "is_enabled": True,
            "tenant_enabled": None,
            "category": None,
        },
        is_tenant_admin=True,
        csrf_token="token",
    )

    targets = re.findall(r'hx-target="([^"]*)"', body)
    assert len(targets) == 2
    assert all(target == "closest [data-review-op-row]" for target in targets)
    assert all(op_id not in target for target in targets)
    forms = _start_tags(body, "form")
    assert len(forms) == 2
    assert all("data-review-op-edit" in form for form in forms)
    assert "data-review-op-row" in body
    assert "data-review-op-error" in body


def _render_row(op: dict[str, Any], *, is_tenant_admin: bool) -> str:
    """Render one op row straight from the template, as the group body includes it."""
    template = get_templates().env.get_template("connectors/_review_op_row.html")
    return template.render(
        connector_id="vault-1.x",
        op={
            "summary": None,
            "custom_description": None,
            "is_enabled": True,
            "tenant_enabled": None,
            "category": None,
            **op,
        },
        is_tenant_admin=is_tenant_admin,
        csrf_token="token",
    )


@pytest.mark.parametrize("is_tenant_admin", [True, False])
@pytest.mark.parametrize(
    ("level", "approval", "colour", "approval_text"),
    [
        ("safe", False, "badge-ghost", "approval: by policy"),
        ("caution", False, "badge-warning", "approval: by policy"),
        ("dangerous", True, "badge-error", "every call waits for approval"),
        ("destructive", True, "badge-error", "every call waits for approval"),
    ],
)
def test_row_shows_risk_and_approval_read_only_with_a_link_to_the_policy(
    is_tenant_admin: bool, level: str, approval: bool, colour: str, approval_text: str
) -> None:
    """Every row shows the risk level and approval as badges, never as a form.

    The Policy is the one place that sets them, so the row links there. An
    Admin keeps only the catalog controls: the enabled switch and the
    custom description.
    """
    body = _render_row(
        {"op_id": "vault.kv.read", "safety_level": level, "requires_approval": approval},
        is_tenant_admin=is_tenant_admin,
    )

    policy = body[body.index("data-op-policy>") :]
    policy = policy[: policy.index("</div>")]
    assert f'data-current-safety="{level}"' in policy
    assert f'data-current-approval="{str(approval).lower()}"' in policy
    assert colour in policy
    assert approval_text in policy
    assert 'href="/ui/policy" data-op-policy-link' in policy
    for gone in ('name="safety_level"', 'name="requires_approval"', 'name="reason"', "<select"):
        assert gone not in body
    controls = re.findall(r'data-control-form="([a-z_]+)"', body)
    assert controls == (["is_enabled", "custom_description"] if is_tenant_admin else [])


def test_row_with_an_unknown_risk_level_shows_it_plainly() -> None:
    """A level the row has no colour for still shows, as a plain badge, not a crash."""
    body = _render_row(
        {"op_id": "GET:/x", "safety_level": "unknown", "requires_approval": False},
        is_tenant_admin=True,
    )

    assert 'data-current-safety="unknown"' in body
    assert "badge-ghost" in body


def test_row_escapes_an_op_id_and_a_level_with_html_in_them() -> None:
    """The badges and the row escape what an imported API file can put in an op id."""
    op_id = 'GET:/a"><script>alert(1)</script>'
    body = _render_row(
        {"op_id": op_id, "safety_level": '"><b>x', "requires_approval": False},
        is_tenant_admin=True,
    )

    assert "<script>" not in body
    assert "<b>x" not in body
    assert "&lt;script&gt;" in body


def test_row_shows_the_risk_level_of_the_own_tenant_not_of_a_second_tenant() -> None:
    """Tenant B's own copy of the connector never colours tenant A's row.

    Both tenants hold a copy under the same connector id. Tenant B's copy
    is ``destructive`` and every call waits; tenant A's is ``safe``.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    _seed_connector(tenant_id=_TENANT_A, safety_level="safe", requires_approval=False)
    _seed_connector(tenant_id=_TENANT_B, safety_level="destructive", requires_approval=True)

    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        body = client.get(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/groups/resources",
            headers={"HX-Request": "true"},
        )
    finally:
        mock.stop()

    assert body.status_code == 200, body.text
    assert 'data-current-safety="safe"' in body.text
    assert 'data-current-approval="false"' in body.text
    assert "destructive" not in body.text


def test_refused_edit_panel_is_marked_for_the_row_swap() -> None:
    """A refused edit keeps its 403 and names itself for the drawer's swap rule.

    htmx does not swap a 4xx answer by itself. The answer carries the
    ``Meho-Review-Edit-Refused`` header, and ``review-op-edit-refused.js``
    (loaded on the registry page) swaps only such an answer into the row's
    error slot.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, safety_level="caution", requires_approval=True)

    client, mock, csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        refused = client.patch(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation",
            data={"op_id": _OP_ID, "requires_approval": "false", "reason": "read-only in practice"},
            headers=_edit_headers(csrf),
        )
        invalid = client.patch(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation",
            data={"op_id": _OP_ID, "safety_level": "nonsense"},
            headers=_edit_headers(csrf),
        )
        page = client.get("/ui/connectors/registry")
        script = client.get("/ui/static/src/app/review-op-edit-refused.js")
    finally:
        mock.stop()

    assert refused.status_code == 403, refused.text
    assert refused.headers["content-type"].startswith("text/html")
    assert "Edit rejected" in refused.text
    assert "data-registry-error" in refused.text
    assert refused.headers[REVIEW_EDIT_REFUSED_HEADER] == "1"
    assert invalid.status_code == 400, invalid.text
    assert "Edit rejected" in invalid.text
    assert invalid.headers[REVIEW_EDIT_REFUSED_HEADER] == "1"
    assert _read_op_governance() == ("caution", True, False)

    assert page.status_code == 200, page.text
    assert '<script src="/ui/static/src/app/review-op-edit-refused.js" defer></script>' in page.text
    assert script.status_code == 200
    source = script.text
    assert f'"{REVIEW_EDIT_REFUSED_HEADER}"' in source
    assert '"data-review-op-edit"' in source
    assert '"data-review-op-error"' in source
    assert "htmx:beforeSwap" in source


def test_empty_error_slot_takes_no_room() -> None:
    """The row's error slot hides itself while it is empty.

    The row is a flex column with a gap, so an empty child would add one
    more gap under every row. ``empty:hidden`` only matches when nothing,
    not even white space, sits between the start tag and the end tag.
    """
    template = get_templates().env.get_template("connectors/_review_op_row.html")
    body = template.render(
        connector_id="vault-1.x",
        op={
            "op_id": "vault.kv.read",
            "summary": "Read a secret",
            "custom_description": None,
            "safety_level": "caution",
            "classified_safety_level": "safe",
            "requires_approval": True,
            "is_enabled": True,
            "tenant_enabled": None,
            "category": None,
        },
        is_tenant_admin=False,
        csrf_token="token",
    )

    match = re.search(r"(<div\b[^>]*\bdata-review-op-error\b[^>]*>)(</div>)?", body)
    assert match is not None
    start_tag, end_tag = match.groups()
    assert re.search(r'class="[^"]*\bempty:hidden\b', start_tag)
    assert end_tag == "</div>"


@pytest.mark.parametrize("path", ["/groups/resources", "/groups/unknown"])
def test_platform_admin_with_the_reader_role_picks_from_both_copies_not_the_ambiguous_panel(
    path: str,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=(("resources", "Resources", "staged"),))
    _seed_connector(tenant_id=None, groups=(("resources", "Resources", "staged"),))

    response = _get_review(path, role=TenantRole.READ_ONLY, platform_admin=True)

    assert response.status_code == 409
    assert re.findall(r'data-pick-copy="([a-z]+)"', response.text) == ["tenant", "builtin"]
    assert "ambiguous" not in response.text.lower()
    assert "data-registry-error" not in response.text


def _get_missing_review(path: str, *, platform_admin: bool | None) -> Any:
    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.READ_ONLY,
        platform_admin=platform_admin,
    )
    try:
        return client.get(
            f"/ui/connectors/registry/ghost-connector-0.0/review{path}",
            headers={"HX-Request": "true"},
        )
    finally:
        mock.stop()


@pytest.mark.parametrize("path", ["", "/groups/resources"])
def test_platform_admin_with_the_reader_role_gets_the_not_found_panel(path: str) -> None:
    """The panel of a failed read is for an Operator or an Admin; a platform admin is one."""
    _seed_tenant(_TENANT_A, "tenant-a")

    response = _get_missing_review(path, platform_admin=True)

    assert response.status_code == 404
    assert "data-registry-error" in response.text


@pytest.mark.parametrize("path", ["", "/groups/resources"])
def test_reader_who_is_no_platform_admin_gets_the_refusal_not_the_not_found_panel(
    path: str,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")

    response = _get_missing_review(path, platform_admin=None)

    assert response.status_code == 403
    assert "data-registry-error" not in response.text


# ---------------------------------------------------------------------------
# Many groups confirmed in one step: the "not confirmed" table
# ---------------------------------------------------------------------------

_THREE_GROUPS = (
    ("resources", "Resources", "staged"),
    ("clusters", "Clusters", "enabled"),
    ("nodes", "Nodes", "staged"),
)


def _confirmed_by_group(tenant_id: uuid.UUID = _TENANT_A) -> dict[str, str | None]:
    """Return ``{group_key: attributes_confirmed_by}`` of the tenant's groups."""

    async def _do() -> dict[str, str | None]:
        async with get_sessionmaker()() as session:
            groups = (
                await session.execute(
                    select(OperationGroup).where(OperationGroup.tenant_id == tenant_id)
                )
            ).scalars()
            return {group.group_key: group.attributes_confirmed_by for group in groups}

    return asyncio.run(_do())


def _waiting_table(
    role: TenantRole = TenantRole.TENANT_ADMIN,
    *,
    platform_admin: bool | None = None,
    principal_kind: str | None = None,
) -> Any:
    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=role,
        platform_admin=platform_admin,
        principal_kind=principal_kind,
    )
    try:
        return client.get(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/waiting-groups",
            headers={"HX-Request": "true"},
        )
    finally:
        mock.stop()


def _ticked(table: str, *group_keys: str) -> list[str]:
    """The tick box values of *group_keys* in the rendered table."""
    values = {
        value.partition(":")[2]: value
        for value in re.findall(r'name="group"\s+value="([^"]+)"', table)
    }
    return [values[key] for key in group_keys]


def _bulk_click(
    monkeypatch: pytest.MonkeyPatch,
    ticked: list[str],
    *,
    fresh: bool = True,
    csrf: bool = True,
    role: TenantRole = TenantRole.TENANT_ADMIN,
    platform_admin: bool | None = None,
    principal_kind: str | None = None,
    connector_id: str = _CONNECTOR_ID,
) -> Any:
    import meho_backplane.ui.routes.connectors.review_bulk as bulk_mod

    async def _sign_in(_operator: Any) -> object | None:
        return object() if fresh else None

    monkeypatch.setattr(bulk_mod, "console_run_auth", _sign_in)
    client, mock, token = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=role,
        platform_admin=platform_admin,
        principal_kind=principal_kind,
    )
    try:
        return client.post(
            f"/ui/connectors/registry/{connector_id}/review/confirm-groups",
            data={"group": ticked},
            headers=_edit_headers(token) if csrf else {"HX-Request": "true"},
        )
    finally:
        mock.stop()


def test_drawer_loads_the_not_confirmed_table() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    drawer = _get_review("", role=TenantRole.TENANT_ADMIN, platform_admin=None)

    assert drawer.status_code == 200, drawer.text
    assert f'hx-get="/ui/connectors/registry/{_CONNECTOR_ID}/review/waiting-groups"' in drawer.text


def test_not_confirmed_table_lists_each_waiting_group_with_its_counts() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)

    response = _waiting_table()

    assert response.status_code == 200, response.text
    assert "Groups not confirmed (3)" in response.text
    for key in ("resources", "clusters", "nodes"):
        assert f'data-waiting-group="{key}"' in response.text
    assert "data-bulk-select-all" in response.text
    assert "Confirm 0 groups (0 operations) as suggested" in response.text
    assert len(_ticked(response.text, "resources", "clusters", "nodes")) == 3


def test_not_confirmed_table_has_no_tick_boxes_for_an_operator() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)

    response = _waiting_table(TenantRole.OPERATOR)

    assert response.status_code == 200, response.text
    assert "Groups not confirmed (3)" in response.text
    assert 'name="group"' not in response.text
    assert "data-bulk-confirm-button" not in response.text


#: Who gets the tick boxes of the table of an install import: ``(role, platform
#: admin claim, kind of login)``, then the HTTP code and whether the boxes show.
_TICK_BOX_CASES = [
    ("admin", TenantRole.TENANT_ADMIN, None, None, 200, True),
    ("platform-admin-reader", TenantRole.READ_ONLY, True, None, 200, True),
    ("platform-admin-operator", TenantRole.OPERATOR, True, None, 200, True),
    ("operator", TenantRole.OPERATOR, None, None, 200, False),
    ("reader", TenantRole.READ_ONLY, None, None, 403, False),
    ("service-operator-with-the-claim", TenantRole.OPERATOR, True, "service", 200, False),
    ("service-reader-with-the-claim", TenantRole.READ_ONLY, True, "service", 403, False),
    ("agent-operator-with-the-claim", TenantRole.OPERATOR, True, "agent", 200, False),
]


@pytest.mark.parametrize(
    ("role", "platform_admin", "kind", "status", "boxes"),
    [case[1:] for case in _TICK_BOX_CASES],
    ids=[case[0] for case in _TICK_BOX_CASES],
)
def test_the_tick_boxes_show_for_an_admin_and_a_platform_admin_as_before(
    role: TenantRole, platform_admin: bool | None, kind: str | None, status: int, boxes: bool
) -> None:
    """The check "an Admin by the one role helper" gives the answers the table gave before."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=None, groups=_THREE_GROUPS)

    response = _waiting_table(role, platform_admin=platform_admin, principal_kind=kind)

    assert response.status_code == status, response.text
    assert ('name="group"' in response.text) is boxes
    assert ("data-bulk-confirm-button" in response.text) is boxes


def test_bulk_confirm_stores_the_two_ticked_groups_and_not_the_third(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    ticked = _ticked(_waiting_table().text, "resources", "nodes")

    response = _bulk_click(monkeypatch, ticked)

    assert response.status_code == 200, response.text
    assert "Confirmed 2 groups" in response.text
    assert "Groups not confirmed (1)" in response.text
    assert _confirmed_by_group() == {"resources": _OP_ADMIN, "clusters": None, "nodes": _OP_ADMIN}
    assert _read_attributes() == ("read", _OP_ADMIN)


def test_bulk_confirm_without_a_fresh_sign_in_asks_to_sign_in_and_stores_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    ticked = _ticked(_waiting_table().text, "resources", "nodes")

    response = _bulk_click(monkeypatch, ticked, fresh=False)

    assert response.status_code == 200, response.text
    assert response.headers["HX-Retarget"] == "find [data-bulk-confirm-result]"
    assert 'data-action="sign-in-to-confirm"' in response.text
    assert set(_confirmed_by_group().values()) == {None}


def test_bulk_confirm_with_a_stale_group_stores_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    resources, nodes = _ticked(_waiting_table().text, "resources", "nodes")
    stale = "0" * 64 + ":nodes"
    assert stale != nodes

    response = _bulk_click(monkeypatch, [resources, stale])

    assert response.status_code == 200, response.text
    assert response.headers["HX-Retarget"] == "find [data-bulk-confirm-result]"
    assert "the groups changed since this page was built" in response.text
    assert set(_confirmed_by_group().values()) == {None}


def test_bulk_confirm_needs_the_csrf_token(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    ticked = _ticked(_waiting_table().text, "resources")

    response = _bulk_click(monkeypatch, ticked, csrf=False)

    assert response.status_code == 403
    assert set(_confirmed_by_group().values()) == {None}


_MISSING_CONNECTOR_ID = "nosuch-rest-9.9"


@pytest.mark.parametrize("connector_id", [_CONNECTOR_ID, _MISSING_CONNECTOR_ID])
def test_bulk_confirm_by_a_reader_gets_the_same_refusal_for_an_existing_and_a_missing_connector(
    monkeypatch: pytest.MonkeyPatch, connector_id: str
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    ticked = _ticked(_waiting_table().text, "resources")

    response = _bulk_click(
        monkeypatch, ticked, role=TenantRole.READ_ONLY, connector_id=connector_id
    )

    assert response.status_code == 403
    assert "operator_required" in response.text
    assert "Admin role" not in response.text
    assert "not found" not in response.text.lower()
    assert set(_confirmed_by_group().values()) == {None}


@pytest.mark.parametrize("connector_id", [_CONNECTOR_ID, _MISSING_CONNECTOR_ID])
def test_single_confirm_by_a_reader_gets_the_same_refusal_for_an_existing_and_a_missing_connector(
    monkeypatch: pytest.MonkeyPatch, connector_id: str
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    response = _confirm_click(
        monkeypatch, fresh=True, role=TenantRole.READ_ONLY, connector_id=connector_id
    )

    assert response.status_code == 403
    assert "operator_required" in response.text
    assert "Admin role" not in response.text
    assert _read_attributes() == (None, None)


@pytest.mark.parametrize("role", [TenantRole.READ_ONLY, TenantRole.OPERATOR])
def test_platform_admin_below_admin_bulk_confirms_a_tenant_import(
    monkeypatch: pytest.MonkeyPatch, role: TenantRole
) -> None:
    """The table after the stored step answers 200, with the confirmed groups."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    table = _waiting_table(role, platform_admin=True)
    assert table.status_code == 200, table.text

    response = _bulk_click(
        monkeypatch, _ticked(table.text, "resources"), role=role, platform_admin=True
    )

    assert response.status_code == 200, response.text
    assert "Not confirmed" not in response.text
    confirmed = _confirmed_by_group()
    assert confirmed["resources"] == _OP_ADMIN
    assert {confirmed["clusters"], confirmed["nodes"]} == {None}


def test_platform_admin_reader_gets_the_not_confirmed_panel_for_a_missing_connector(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    ticked = _ticked(_waiting_table().text, "resources")

    response = _bulk_click(
        monkeypatch,
        ticked,
        role=TenantRole.READ_ONLY,
        platform_admin=True,
        connector_id=_MISSING_CONNECTOR_ID,
    )

    assert response.status_code == 200, response.text
    assert "Not confirmed" in response.text
    assert set(_confirmed_by_group().values()) == {None}


def test_platform_admin_with_the_reader_role_bulk_confirms_an_install_import(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=None, groups=_THREE_GROUPS)
    table = _waiting_table(TenantRole.READ_ONLY, platform_admin=True)
    assert table.status_code == 200, table.text

    response = _bulk_click(
        monkeypatch,
        _ticked(table.text, "resources"),
        role=TenantRole.READ_ONLY,
        platform_admin=True,
    )

    assert response.status_code == 200, response.text
    assert "Confirmed 1 group" in response.text
    assert _read_attributes(None) == ("read", _OP_ADMIN)


def test_bulk_confirm_by_a_machine_login_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    ticked = _ticked(_waiting_table().text, "resources")

    response = _bulk_click(monkeypatch, ticked, principal_kind="agent")

    assert response.status_code == 200, response.text
    assert response.headers["HX-Retarget"] == "find [data-bulk-confirm-result]"
    assert "a person confirms the attributes of a group" in response.text
    assert set(_confirmed_by_group().values()) == {None}


def test_not_confirmed_table_loads_again_after_a_single_group_is_confirmed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    table = _waiting_table().text
    (section,) = [
        tag for tag in _start_tags(table, "section") if "data-bulk-confirm-section" in tag
    ]
    assert f'hx-get="/ui/connectors/registry/{_CONNECTOR_ID}/review/waiting-groups"' in section
    assert 'hx-trigger="meho:review-group-confirmed from:body"' in section

    response = _confirm_click(monkeypatch, fresh=True)

    assert response.status_code == 200, response.text
    assert response.headers["HX-Trigger"] == "meho:review-group-confirmed"
    reloaded = _waiting_table().text
    assert "Groups not confirmed (2)" in reloaded
    assert 'data-waiting-group="resources"' not in reloaded


def test_open_group_details_load_again_after_a_bulk_confirm(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    drawer = _get_review("", role=TenantRole.TENANT_ADMIN, platform_admin=None).text
    details = [tag for tag in _start_tags(drawer, "details") if "data-group-key" in tag]
    assert details and all(_GROUP_TRIGGER in tag for tag in details)
    before = _get_review("/groups/resources", role=TenantRole.TENANT_ADMIN, platform_admin=None)
    assert "data-attributes-not-confirmed" in before.text

    response = _bulk_click(monkeypatch, _ticked(_waiting_table().text, "resources"))

    assert response.status_code == 200, response.text
    assert response.headers["HX-Trigger"] == "meho:review-groups-confirmed"
    after = _get_review("/groups/resources", role=TenantRole.TENANT_ADMIN, platform_admin=None)
    assert "data-attributes-confirmed" in after.text


def _forget_import_decision(op_id: str) -> None:
    """Make the row *op_id* look like one imported before the delete decision was stored."""

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = (
                await session.execute(
                    select(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id)
                )
            ).scalar_one()
            row.deletes_at_import = None

    asyncio.run(_do())


def test_a_group_with_no_delete_answer_has_no_tick_box_and_is_counted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    _forget_import_decision("GET:/api/v1/nodes/item")

    table = _waiting_table().text

    assert "Groups not confirmed (3)" in table
    assert "data-bulk-unconfirmable" in table
    assert "1 group" in table
    assert "Needs a new import of the API file, or your own answers" in table
    values = re.findall(r'name="group"\s+value="([^"]+)"', table)
    assert sorted(value.partition(":")[2] for value in values) == ["clusters", "resources"]


def test_a_request_naming_a_group_with_no_delete_answer_is_refused_by_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    _forget_import_decision("GET:/api/v1/nodes/item")
    ticked = _ticked(_waiting_table().text, "resources")

    response = _bulk_click(monkeypatch, [*ticked, "0" * 64 + ":nodes"])

    assert response.status_code == 200, response.text
    assert response.headers["HX-Retarget"] == "find [data-bulk-confirm-result]"
    assert "group &#39;nodes&#39;" in response.text
    assert "GET:/api/v1/nodes/item" in response.text
    assert "Import the API file again" in response.text
    assert set(_confirmed_by_group().values()) == {None}


def _set_owner_package(op_id: str, package: str) -> None:
    """Give the row *op_id* an owner package; a package of that name is not installed."""

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = (
                await session.execute(
                    select(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id)
                )
            ).scalar_one()
            row.owner_package = package

    asyncio.run(_do())


def test_a_row_of_a_package_that_is_not_installed_is_not_in_the_table() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    _set_owner_package("GET:/api/v1/nodes/item", "meho-connector-not-installed")

    table = _waiting_table().text

    assert "Groups not confirmed (2)" in table
    assert 'data-waiting-group="nodes"' not in table
    values = re.findall(r'name="group"\s+value="([^"]+)"', table)
    assert sorted(value.partition(":")[2] for value in values) == ["clusters", "resources"]


def _seed_old_copy_only() -> None:
    """The tenant holds the connector only under a former product name."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, product="oldharbor", groups=_THREE_GROUPS)


def test_the_table_of_an_old_copy_gives_the_409_of_the_drawer() -> None:
    _seed_old_copy_only()

    drawer = _get_review("", role=TenantRole.TENANT_ADMIN, platform_admin=None)
    table = _waiting_table()

    assert drawer.status_code == 409, drawer.text
    assert table.status_code == 409, table.text
    assert table.json() == drawer.json()
    assert table.json()["detail"]["detail"] == "connector_legacy_tenant_copy"


def test_a_reader_gets_the_same_refusal_for_the_table_of_an_old_copy_and_a_missing_one() -> None:
    _seed_old_copy_only()

    old_copy = _waiting_table(TenantRole.READ_ONLY)
    client, mock, _csrf = _client_with_role(
        tenant_id=_TENANT_A, operator_sub=_OP_ADMIN, role=TenantRole.READ_ONLY
    )
    try:
        missing = client.get(
            "/ui/connectors/registry/ghost-connector-0.0/review/waiting-groups",
            headers={"HX-Request": "true"},
        )
    finally:
        mock.stop()

    assert old_copy.status_code == missing.status_code == 403
    assert old_copy.text == missing.text


def test_select_all_skips_a_group_with_a_row_of_a_package_that_is_not_installed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(
        tenant_id=_TENANT_A,
        groups=_THREE_GROUPS,
        op_ids=(_OP_ID, "GET:/api/v1/resource/hidden"),
    )
    _set_owner_package("GET:/api/v1/resource/hidden", "meho-connector-not-installed")

    table = _waiting_table().text
    select_all = re.findall(r'name="group"\s+value="([^"]+)"', table)
    response = _bulk_click(monkeypatch, select_all)

    assert "Groups not confirmed (3)" in table
    assert "data-bulk-unconfirmable" in table
    assert "1 group" in table
    assert "belongs to a connector package that is not installed" in table
    assert sorted(value.partition(":")[2] for value in select_all) == ["clusters", "nodes"]
    assert response.status_code == 200, response.text
    assert "Confirmed 2 groups" in response.text
    assert _confirmed_by_group() == {"resources": None, "clusters": _OP_ADMIN, "nodes": _OP_ADMIN}

    async def _audited_groups() -> list[str]:
        async with get_sessionmaker()() as session:
            rows = (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.path == "meho_connector_confirm_group_attributes"
                    )
                )
            ).scalars()
            return sorted(row.payload["group_key"] for row in rows)

    assert asyncio.run(_audited_groups()) == ["clusters", "nodes"]


def _effects() -> dict[str, str | None]:
    """Return ``{op_id: effect}`` of every stored row."""

    async def _do() -> dict[str, str | None]:
        async with get_sessionmaker()() as session:
            rows = (await session.execute(select(EndpointDescriptor))).scalars()
            return {row.op_id: row.effect for row in rows}

    return asyncio.run(_do())


def test_single_confirm_of_a_group_with_a_row_of_a_missing_package_shows_the_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(
        tenant_id=_TENANT_A,
        groups=_THREE_GROUPS,
        op_ids=(_OP_ID, "GET:/api/v1/resource/hidden"),
    )
    _set_owner_package("GET:/api/v1/resource/hidden", "meho-connector-not-installed")

    response = _confirm_click(monkeypatch, fresh=True)

    assert response.status_code == 200, response.text
    assert response.headers["HX-Retarget"] == "next [data-confirm-result]"
    assert (
        "group &#39;resources&#39;: 1 operation of this group belongs to a connector "
        "package that is not installed, so the group cannot be confirmed. "
        "Install the missing package, or remove the import. Nothing was stored."
    ) in " ".join(response.text.split())
    assert "GET:/api/v1/resource/hidden" not in response.text
    assert _confirmed_by_group()["resources"] is None
    effects = _effects()
    assert effects[_OP_ID] is None
    assert effects["GET:/api/v1/resource/hidden"] is None


def _check_of(group_key: str) -> str:
    """The check value MEHO builds for *group_key* of the tenant's connector."""

    async def _do() -> str:
        scope = ConnectorScope(
            product=_PRODUCT, version=_VERSION, impl_id=_IMPL_ID, tenant_id=_TENANT_A
        )
        async with get_sessionmaker()() as session:
            waiting = await waiting_groups(session, scope)
        return next(group.check for group in waiting if group.group_key == group_key)

    return asyncio.run(_do())


def test_the_table_and_the_bulk_click_give_the_missing_package_refusal_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(
        tenant_id=_TENANT_A,
        groups=_THREE_GROUPS,
        op_ids=(_OP_ID, "GET:/api/v1/resource/hidden"),
    )
    _forget_import_decisions()
    _set_owner_package("GET:/api/v1/resource/hidden", "meho-connector-not-installed")

    table = " ".join(_waiting_table().text.split())
    row = table.partition('data-waiting-group="resources"')[2].partition("</tr>")[0]
    response = _bulk_click(monkeypatch, [f"{_check_of('resources')}:resources"])

    assert 'name="group"' not in row
    assert (
        "1 operation of this group belongs to a connector package that is not installed, "
        "so the group cannot be confirmed. Install the missing package, or remove the import."
    ) in row
    assert "your own answers" not in row
    assert response.status_code == 200, response.text
    refusal = " ".join(response.text.split())
    assert "group &#39;resources&#39;: 1 operation of this group belongs to a connector" in refusal
    assert "Install the missing package, or remove the import." in refusal
    assert "explicit answers" not in refusal
    assert _confirmed_by_group()["resources"] is None
    assert _effects()[_OP_ID] is None
