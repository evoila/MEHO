# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for the approvals UI surface.

Initiative #1775 (G10.7 Operator-console hardening), Task #1778.
Acceptance criteria on issue #1778:

* A bell in the app-shell shows a count badge fed by ``/ui/approvals/badge``
  (the live count); ``GET /ui/approvals/badge`` returns the tenant's pending
  count, and the badge bubble appears only when there is at least one.
* Clicking the bell opens a panel (``GET /ui/approvals``) listing pending
  requests; a request opens a modal (``GET /ui/approvals/{id}``) showing
  op_id / connector_id / proposed_effect / requester principal_sub /
  created_at.
* **Approve** -> ``POST /ui/approvals/{id}/approve`` (session + CSRF) calls
  ``approve_request`` in-process and re-dispatches the parked op; **Deny**
  -> ``POST /ui/approvals/{id}/reject`` calls ``reject_request``.
* Self-approval: when ``operator.sub == request.principal_sub`` and the
  one approve rule does not let the person approve the request, the Approve
  button is disabled in the UI **and** the BFF rejects a forced
  self-approve (403); Deny stays allowed.
* Tenant isolation: the bell + modal only surface the session tenant's
  requests; a cross-tenant id is a 404 on the read surfaces **and** on the
  approve/reject decision POST, so an operator can only see and decide
  requests in the tenant its session token carries.
* No write goes to the Bearer ``/api/v1/approvals/*`` from the browser --
  the surface POSTs to the ``/ui/approvals`` BFF, which calls the service
  in-process.
* CSRF: a decision POST without the double-submit token is rejected 403.

The tests share one console app per test process
(:func:`tests._console_app.console_app`): StaticFiles + the BFF auth router
+ the UI surface router (approvals ahead of stubs) + ``UISessionMiddleware``
outermost + ``CSRFMiddleware`` next.
``ApprovalRequest`` rows are seeded into the autouse SQLite engine; the
operator-reconstruction seam
(:func:`~meho_backplane.ui.routes.approvals.routes.lift_ui_operator`) is
patched to return a constructed :class:`Operator` so the tests do not need
a live Keycloak / JWKS round-trip, and the post-approve re-dispatch
(:func:`~meho_backplane.ui.routes.approvals.routes.resume_dispatch_after_approval`)
is mocked (its behaviour is covered by the service + REST suites).
"""

from __future__ import annotations

import asyncio
import html
import re
import time
import uuid
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch
from urllib.parse import quote

import httpx
import pytest
import respx
from cryptography.fernet import Fernet
from fastapi import FastAPI, HTTPException, status
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.principal_block import BLOCK_SCOPE_ALL, reset_block_cache
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import (
    ApprovalRequest,
    ApprovalRequestStatus,
    AuditLog,
    EndpointDescriptor,
    GraphEdge,
    GraphNode,
    PrincipalBlock,
    Target,
    Tenant,
)
from meho_backplane.operations._errors import (
    result_already_resumed,
    result_target_gone_since_approval,
)
from meho_backplane.operations._lookup import parse_connector_id
from meho_backplane.operations.approval_context import ReviewerContext, resolve_reviewer_context
from meho_backplane.operations.approval_queue import claim_resume, persist_resume_result
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth import SESSION_COOKIE_NAME
from meho_backplane.ui.auth.flow import (
    clear_discovery_cache,
    reset_verifier_store_for_testing,
)
from meho_backplane.ui.auth.session_store import (
    create_session,
    reset_fernet_cache_for_testing,
)
from meho_backplane.ui.csrf import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    mint_csrf_token,
)
from meho_backplane.ui.paths import static_root_dir
from meho_backplane.ui.routes.approvals import routes as approvals_routes
from meho_backplane.ui.routes.work_ref_form import WORK_REF_REFUSED_HEADER
from meho_backplane.ui.templating import reset_templating_for_testing
from tests._console_app import (  # noqa: F401 -- autouse guard
    build_console_app,
    console_app,
    console_app_guard,
)
from tests.conftest import DEFAULT_AUDIENCE, DEFAULT_ISSUER

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_BACKPLANE_URL = "https://meho.test"

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")

_REQUESTER_SUB = "agent-7"
_REVIEWER_SUB = "op-42"

#: HTMX request headers. The bell's modal-open ``hx-get /ui/approvals``
#: carries ``HX-Request: true``; the content-negotiated index route returns
#: the pending **panel** fragment for an HTMX fetch and the full-page
#: console for a normal navigation (#1827).
_HX_HEADERS = {"HX-Request": "true"}

#: The route-module symbol patched so the handlers get a reconstructed
#: operator without a live JWKS round-trip.
_RESOLVE_OPERATOR = "meho_backplane.ui.routes.approvals.routes.lift_ui_operator"
#: The shared soft lift the Pending tab uses to put "waiting for you" first.
_SOFT_LIFT = "meho_backplane.ui.roles.lift_ui_operator"

#: The route-module symbol the approve handler calls after committing the
#: decision; mocked so the test does not drive the live dispatcher.
_RESUME_DISPATCH = "meho_backplane.operations.approval_queue.resume_dispatch_after_approval"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _bff_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin chassis + BFF env vars for every test (mirrors the corpus UI suite)."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", DEFAULT_ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", DEFAULT_AUDIENCE)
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
    yield
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    reset_templating_for_testing()
    clear_discovery_cache()
    clear_jwks_cache()
    reset_engine_for_testing()


@pytest.fixture(autouse=True)
def _checked_operator() -> Iterator[None]:
    """Give every session a checked ``operator`` login of the session's own tenant.

    Every ``/ui/approvals*`` route checks the login of the session (the
    badge too), and these tests have no sign-in service. A test that needs
    another login patches :data:`_RESOLVE_OPERATOR` itself, inside this
    one. A Reader's refusal and a login that cannot be checked are covered
    in ``tests/test_reader_approval_pages_parity.py``.
    """
    with patch(
        _RESOLVE_OPERATOR,
        new_callable=AsyncMock,
        side_effect=lambda session: _operator(tenant_id=session.tenant_id),
    ):
        yield


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _build_app() -> FastAPI:
    """A new console app for other test files that import this helper."""
    return build_console_app()


def _seed_tenant(tenant_id: uuid.UUID, slug: str) -> None:
    """Insert one ``tenant`` row so session + approval FKs resolve."""

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(Tenant(id=tenant_id, slug=slug, name=f"Tenant {slug}"))

    asyncio.run(_do())


def _seed_request(
    *,
    tenant_id: uuid.UUID,
    request_id: uuid.UUID | None = None,
    op_id: str = "vsphere.vm.create",
    connector_id: str = "vsphere-1.x",
    target_id: uuid.UUID | None = None,
    principal_sub: str = _REQUESTER_SUB,
    status_value: str = ApprovalRequestStatus.PENDING.value,
    proposed_effect: dict[str, object] | None = None,
    reviewed_by: str | None = None,
    decided_at: datetime | None = None,
    work_ref: str | None = None,
    expires_at: datetime | None = None,
    resumed_at: datetime | None = None,
    resume_result: dict[str, object] | None = None,
    release_id: str | None = None,
    withdrawn_at: datetime | None = None,
    withdraw_reason: str | None = None,
    created_at: datetime | None = None,
    preview_hash: str | None = None,
    policy_rule: dict[str, object] | None = None,
    policy_version: int | None = None,
    reveal_secret: bool = False,
) -> uuid.UUID:
    """Insert one ``approval_request`` row; return its id."""
    rid = request_id or uuid.uuid4()
    effect = proposed_effect or {
        "op_id": op_id,
        "connector_id": connector_id,
        "safety_level": "caution",
        "registered_level": "caution",
    }
    # A live pending request carries a future deadline. The decision-time
    # deadline gate (F12 / #274) refuses an overdue row on the approve path,
    # so a decision-flow test must seed a non-expired deadline; ``None`` (the
    # default) means "live" here. The expired-banner test passes a concrete
    # past ``expires_at`` to override this.
    stored_expires_at = (
        expires_at if expires_at is not None else datetime.now(UTC) + timedelta(days=1)
    )

    async def _do() -> uuid.UUID:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                ApprovalRequest(
                    id=rid,
                    tenant_id=tenant_id,
                    run_id=None,
                    principal_sub=principal_sub,
                    op_id=op_id,
                    connector_id=connector_id,
                    target_id=target_id,
                    params_hash="0" * 64,
                    params={"flavor": "small"},
                    proposed_effect=effect,
                    status=status_value,
                    reviewed_by=reviewed_by,
                    decided_at=decided_at,
                    work_ref=work_ref,
                    created_at=created_at or datetime(2026, 6, 15, 12, 0, tzinfo=UTC),
                    expires_at=stored_expires_at,
                    resumed_at=resumed_at,
                    resume_result=resume_result,
                    release_id=release_id,
                    withdrawn_at=withdrawn_at,
                    withdraw_reason=withdraw_reason,
                    preview_hash=preview_hash,
                    policy_rule=policy_rule,
                    policy_version=policy_version,
                    reveal_secret=reveal_secret,
                ),
            )
        return rid

    return asyncio.run(_do())


def _request_status(request_id: uuid.UUID) -> str:
    """Read back the persisted status of an approval request (decision proof)."""

    async def _do() -> str:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            row = await session.get(ApprovalRequest, request_id)
            assert row is not None
            return row.status

    return asyncio.run(_do())


def _seed_session_sync(
    *,
    tenant_id: uuid.UUID,
    operator_sub: str = _REVIEWER_SUB,
    lifetime: timedelta = timedelta(hours=1),
) -> uuid.UUID:
    """Create a ``web_session`` row and return its UUID (bypasses OAuth)."""

    async def _do() -> uuid.UUID:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            decrypted = await create_session(
                session,
                operator_sub=operator_sub,
                tenant_id=tenant_id,
                access_token="access-token-plaintext",
                refresh_token="refresh-token-plaintext",
                lifetime=lifetime,
            )
            return decrypted.id

    return asyncio.run(_do())


def _authenticated_client(session_id: uuid.UUID) -> TestClient:
    """Return a TestClient with the session cookie pre-set."""
    client = TestClient(console_app(), follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    return client


def _csrf_token(session_id: uuid.UUID) -> str:
    """Return a valid CSRF token for *session_id*."""
    return mint_csrf_token(str(session_id))


def _operator(
    *,
    tenant_id: uuid.UUID,
    sub: str = _REVIEWER_SUB,
    role: TenantRole = TenantRole.OPERATOR,
    approver: bool = False,
    sign_in_age: int | None = 0,
    acr: str | None = "1",
    sid: str = "kc-sid-1",
) -> Operator:
    """Build an :class:`Operator` the patched ``lift_ui_operator`` returns.

    ``approver`` sets the orthogonal approve-only capability (#3243) that
    ``_operator_from_claims`` lifts from the JWT ``approver`` claim, so a
    dedicated approver principal is expressed as ``role=READ_ONLY`` +
    ``approver=True`` — the parity fixture #3282 pins for the console BFF.

    By default the session's sign-in is from just now and asked for the
    password (``acr`` ``"1"``). ``sign_in_age`` is how many seconds ago the
    person signed in; ``None`` means the token has no ``auth_time``. An
    approve asks nothing about it, except for the person's own change of
    rights.
    """
    auth_time = None if sign_in_age is None else int(time.time()) - sign_in_age
    return Operator(
        sub=sub,
        raw_jwt="header.payload.signature",
        tenant_id=tenant_id,
        tenant_role=role,
        approver=approver,
        auth_time=auth_time,
        acr=acr,
        sid=sid,
    )


def _dispatch_result() -> dict[str, object]:
    """A minimal stand-in for the result of the approved run (its JSON form)."""
    return {"status": "ok", "op_id": "vsphere.vm.create", "result": {}, "error": None}


# ---------------------------------------------------------------------------
# Authentication boundary
# ---------------------------------------------------------------------------


def test_badge_unauthenticated_redirects_to_login() -> None:
    """``GET /ui/approvals/badge`` without a session 302s to the BFF login."""
    with respx.mock(assert_all_called=False):
        client = TestClient(console_app(), follow_redirects=False)
        response = client.get("/ui/approvals/badge")
    assert response.status_code == 302
    assert response.headers["location"].startswith("/ui/auth/login?return_to=")


def test_approve_unauthenticated_is_blocked() -> None:
    """``POST /ui/approvals/{id}/approve`` without a session never reaches the handler.

    The CSRF middleware rejects a state-changing request with no session
    cookie at 403; either way an unauthenticated caller cannot decide.
    """
    rid = uuid.uuid4()
    with respx.mock(assert_all_called=False):
        client = TestClient(console_app(), follow_redirects=False)
        response = client.post(f"/ui/approvals/{rid}/approve")
    assert response.status_code in (302, 403)


# ---------------------------------------------------------------------------
# GET /ui/approvals/badge -- live count
# ---------------------------------------------------------------------------


def test_badge_zero_when_no_pending() -> None:
    """An empty queue renders a zero count with no badge bubble."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/badge")

    assert response.status_code == 200, response.text
    normalised = " ".join(response.text.split())
    assert 'data-pending-count="0"' in normalised
    # No badge bubble at zero.
    assert "badge-error" not in normalised


def test_badge_counts_pending_for_tenant() -> None:
    """The badge counts the tenant's pending requests and shows the bubble."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A)
    _seed_request(tenant_id=_TENANT_A, op_id="k8s.deploy.scale")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/badge")

    assert response.status_code == 200, response.text
    normalised = " ".join(response.text.split())
    assert 'data-pending-count="2"' in normalised
    assert "badge-error" in normalised
    assert ">2<" in normalised


def test_badge_excludes_decided_and_cross_tenant() -> None:
    """Only this tenant's *pending* requests count toward the badge."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    _seed_request(tenant_id=_TENANT_A)  # counts
    _seed_request(tenant_id=_TENANT_A, status_value=ApprovalRequestStatus.APPROVED.value)
    _seed_request(tenant_id=_TENANT_B)  # other tenant -- invisible
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/badge")

    assert response.status_code == 200, response.text
    assert 'data-pending-count="1"' in " ".join(response.text.split())


# ---------------------------------------------------------------------------
# GET /ui/approvals -- pending panel (bell modal; HX-Request fragment, #1827)
# ---------------------------------------------------------------------------


def test_panel_lists_pending_requests() -> None:
    """The bell's HX-Request fetch lists pending requests with a Review action."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert "Pending approvals" in body
    assert "vsphere.vm.create" in body
    assert _REQUESTER_SUB in body
    # The Review button opens the detail modal for this id.
    assert f'hx-get="/ui/approvals/{rid}"' in body
    # Fragment, not a full page.
    assert "<!doctype html>" not in body.lower()


def test_page_heading_names_the_current_tenant() -> None:
    """The full approvals page names the current tenant, not "this tenant" (#5238)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals")

    assert response.status_code == 200, response.text
    body = response.text
    assert '<span class="font-mono" data-tenant>Tenant tenant-a</span>' in body
    assert "history for this tenant" not in body


def test_panel_empty_state() -> None:
    """An empty queue renders the no-pending-approvals state in the bell modal."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    assert "No pending approvals" in response.text


def test_panel_hides_cross_tenant_requests() -> None:
    """A request owned by another tenant never appears in the bell panel."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    _seed_request(tenant_id=_TENANT_B, op_id="secret.cross.tenant")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    assert "secret.cross.tenant" not in response.text
    assert "No pending approvals" in response.text


# ---------------------------------------------------------------------------
# GET /ui/approvals/{id} -- detail modal
# ---------------------------------------------------------------------------


def test_detail_modal_renders_request_fields() -> None:
    """The detail modal shows op_id, connector_id, proposed_effect, requester, created_at."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        op_id="vsphere.vm.create",
        connector_id="vsphere-1.x",
        proposed_effect={
            "op_id": "vsphere.vm.create",
            "host": "esx-3",
            "safety_level": "caution",
            "registered_level": "caution",
        },
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 200, response.text
    body = response.text
    assert "vsphere.vm.create" in body
    assert "vsphere-1.x" in body
    assert _REQUESTER_SUB in body
    # proposed_effect rendered (the host field is in the JSON dump).
    assert "esx-3" in body
    # The approve + deny forms post to the BFF, carrying the CSRF header.
    assert f'hx-post="/ui/approvals/{rid}/approve"' in body
    assert f'hx-post="/ui/approvals/{rid}/reject"' in body
    assert "X-CSRF-Token" in body
    # CSRF cookie re-set on the modal render so the pair lines up.
    assert CSRF_COOKIE_NAME in response.cookies


@pytest.mark.parametrize("with_summary", [True, False], ids=["summary", "no-summary"])
def test_detail_modal_shows_the_realm_in_the_opening_summary(with_summary: bool) -> None:
    """The realm of a Keycloak target stands in the first block, before the detail rows (#6418)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        op_id="keycloak.realm.update",
        connector_id="keycloak-admin-26.x",
        proposed_effect={
            "op_id": "keycloak.realm.update",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
            "target_realm": "example-realm",
        },
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    async def _context(session: AsyncSession, row: ApprovalRequest) -> ReviewerContext:
        found = await resolve_reviewer_context(session, row)
        return replace(found, summary="Update a realm." if with_summary else None)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(f"{approvals_routes.__name__}.resolve_reviewer_context", _context),
        ):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 200, response.text
    body = response.text
    assert body.count('data-testid="approval-target-realm"') == 1
    box = body.index('aria-label="What this request does"')
    realm = body.index('data-testid="approval-target-realm"')
    assert box < realm < body.index(">Operation</dt>") < body.index(">Proposed effect</p>")
    assert "example-realm" in body[realm : body.index(">Operation</dt>")]
    assert ("Update a realm." in body[box:realm]) is with_summary


def test_detail_modal_shows_the_realm_of_a_write_that_takes_no_realm_value() -> None:
    """``keycloak.user.create`` has no ``realm`` value; its card still shows the managed realm."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        op_id="keycloak.user.create",
        connector_id="keycloak-admin-26.x",
        proposed_effect={
            "op_id": "keycloak.user.create",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
            "target_realm": "example-realm",
        },
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 200, response.text
    body = response.text
    assert body.count('data-testid="approval-target-realm"') == 1
    realm = body.index('data-testid="approval-target-realm"')
    assert "example-realm" in body[realm : body.index(">Operation</dt>")]


def _seed_target_sync(
    *,
    tenant_id: uuid.UUID,
    target_id: uuid.UUID,
    name: str,
    product: str,
    version: str | None,
) -> None:
    """Insert one target row so the reviewer-context resolver can name it."""

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                Target(
                    id=target_id,
                    tenant_id=tenant_id,
                    name=name,
                    product=product,
                    version=version,
                    host=f"{name}.lab.example",
                )
            )

    asyncio.run(_do())


def _seed_pathvar_request_sync(
    *,
    tenant_id: uuid.UUID,
    request_id: uuid.UUID,
    op_id: str,
    target_id: uuid.UUID,
    params: dict[str, object],
) -> None:
    """Insert a pending path-variable request carrying identity params."""

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                ApprovalRequest(
                    id=request_id,
                    tenant_id=tenant_id,
                    run_id=None,
                    principal_sub=_REQUESTER_SUB,
                    op_id=op_id,
                    connector_id="vmware-rest-9.0",
                    target_id=target_id,
                    params_hash="0" * 64,
                    params=params,
                    proposed_effect={"op_id": op_id, "connector_id": "vmware-rest-9.0"},
                    status=ApprovalRequestStatus.PENDING.value,
                    work_ref="gh:evoila/meho#42",
                    created_at=datetime(2026, 6, 15, 12, 0, tzinfo=UTC),
                )
            )

    asyncio.run(_do())


def test_detail_modal_renders_reviewer_context() -> None:
    """The modal resolves target name, subject, run context (#3353).

    Parity with ``meho approvals show``: both surfaces render from the one
    :func:`~meho_backplane.operations.approval_context.resolve_reviewer_context`
    resolver, so the console shows the resolved target name, the concrete
    subject of the path-variable op (instead of the unresolved ``{vm}``),
    and the change-ticket ref -- the substance a human needs to judge it.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = uuid.uuid4()
    _seed_target_sync(
        tenant_id=_TENANT_A,
        target_id=target_id,
        name="lab-vcenter",
        product="vmware",
        version="9.0",
    )
    rid = uuid.uuid4()
    _seed_pathvar_request_sync(
        tenant_id=_TENANT_A,
        request_id=rid,
        op_id="POST:/vcenter/vm/{vm}/power?action=start",
        target_id=target_id,
        params={"vm": "vm-1042", "name": "web-01"},
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 200, response.text
    body = response.text
    # Resolved target name + product/version alongside (not the bare GUID).
    assert "lab-vcenter" in body
    assert "vmware" in body
    # Resolved subject of the path-variable op.
    assert "web-01 (vm-1042)" in body
    # Run context: the change-ticket ref.
    assert "gh:evoila/meho#42" in body


def test_detail_modal_reviewer_context_omits_secret_param() -> None:
    """A secret-keyed param never reaches the modal's reviewer context (#3353)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = uuid.uuid4()
    _seed_target_sync(
        tenant_id=_TENANT_A,
        target_id=target_id,
        name="lab-vcenter",
        product="vmware",
        version="9.0",
    )
    rid = uuid.uuid4()
    _seed_pathvar_request_sync(
        tenant_id=_TENANT_A,
        request_id=rid,
        op_id="POST:/vcenter/vm/{vm}/power?action=start",
        target_id=target_id,
        params={"password": "hunter2", "token": "sk-abcdef0123456789"},  # gitleaks:allow
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 200, response.text
    body = response.text
    # No secret param value is echoed anywhere in the rendered modal.
    assert "hunter2" not in body
    assert "sk-abcdef0123456789" not in body


def test_detail_modal_approve_enabled_for_other_operator() -> None:
    """A reviewer who is NOT the requester sees an enabled Approve button."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 200, response.text
    # The Approve button is not disabled for a non-requester reviewer.
    approve_button = response.text.split('data-action="approve"')[1].split("</button>")[0]
    assert "disabled" not in approve_button


#: Words an own-change refusal never holds: it names who may approve and
#: where to ask, and no setting or other way to approve the change.
_OWN_CHANGE_REFUSAL_FORBIDDEN_WORDS = (
    "APPROVAL_ALLOW_SELF_APPROVAL",
    "agent-requester",
    "break-glass",
    "re-park",
)


def _assert_names_only_who_may_approve(text: str) -> None:
    """Assert *text* holds none of :data:`_OWN_CHANGE_REFUSAL_FORBIDDEN_WORDS`."""
    for word in _OWN_CHANGE_REFUSAL_FORBIDDEN_WORDS:
        assert word.lower() not in text.lower(), word


def test_detail_modal_unknown_id_is_404() -> None:
    """A detail request for an id in another tenant (or absent) is 404."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    # Owned by tenant B; tenant-A operator must not see it.
    rid = _seed_request(tenant_id=_TENANT_B)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 404, response.text


# ---------------------------------------------------------------------------
# POST /ui/approvals/{id}/approve -- in-process approve + re-dispatch
# ---------------------------------------------------------------------------


def test_approve_through_bff_decides_and_redispatches() -> None:
    """Approve POSTs to the BFF, flips the row to approved, and re-dispatches."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    resume_mock = AsyncMock(return_value=_dispatch_result())

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, resume_mock),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/approve",
                data={"reason": "looks safe"},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    # Terminal confirmation fragment + the bell-driving trigger header.
    assert "Request approved" in response.text
    assert response.headers.get("HX-Trigger") == "meho:approval-decided"
    # The row is durably approved.
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value
    # The parked op was re-dispatched via the shared resume helper.
    resume_mock.assert_awaited_once()


def _decision_approval_auth(request_id: uuid.UUID) -> object:
    """Read ``payload["approval_auth"]`` off the request's decision audit row."""

    async def _do() -> object:
        async with get_sessionmaker()() as session:
            rows = (
                await session.execute(
                    select(AuditLog.payload).where(AuditLog.path == "approval.decision")
                )
            ).scalars()
            for payload in rows:
                if payload.get("approval_request_id") == str(request_id):
                    return payload.get("approval_auth")
        raise AssertionError("no approval.decision audit row")

    return asyncio.run(_do())


_SIGN_IN_URL = "/ui/auth/login?return_to=%2Fui%2Fapprovals&amp;fresh_sign_in=1"


def _post_decision(
    operator: Operator,
    rid: uuid.UUID,
    *,
    action: str = "approve",
    resume_mock: AsyncMock | None = None,
) -> httpx.Response:
    """POST an approve or reject through the console as *operator*."""
    session_id = _seed_session_sync(tenant_id=operator.tenant_id, operator_sub=operator.sub)
    csrf = _csrf_token(session_id)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, resume_mock or AsyncMock(return_value=_dispatch_result())),
        ):
            return client.post(
                f"/ui/approvals/{rid}/{action}",
                data={"reason": "checked"},
                headers={CSRF_HEADER_NAME: csrf},
            )


def _assert_sign_in_asked(response: httpx.Response, rid: uuid.UUID, resume_mock: AsyncMock) -> None:
    """The approve was refused: the modal asks for a new sign-in, the row waits."""
    assert response.status_code == 200, response.text
    text = response.text
    assert 'data-testid="approval-fresh-sign-in"' in text
    assert "Sign in again to approve" in text
    assert f'href="{_SIGN_IN_URL}"' in text
    assert _request_status(rid) == ApprovalRequestStatus.PENDING.value
    resume_mock.assert_not_awaited()


#: Two hours: far older than every sign-in limit MEHO has.
_TWO_HOURS = 2 * 3600


def _get_modal(operator: Operator, rid: uuid.UUID) -> httpx.Response:
    """GET the approval window of *rid* as *operator*."""
    session_id = _seed_session_sync(tenant_id=operator.tenant_id, operator_sub=operator.sub)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            return client.get(f"/ui/approvals/{rid}")


def _assert_no_sign_in_asked(text: str) -> None:
    """The page has the Approve button and no sign-in link, note or banner."""
    assert 'data-action="sign-in-to-approve"' not in text
    assert 'data-testid="approval-sign-in-note"' not in text
    assert 'data-testid="approval-fresh-sign-in"' not in text
    assert "Sign in to approve" not in text
    assert "Sign in again to approve" not in text


def _seed_dangerous_request() -> uuid.UUID:
    """A pending ``dangerous`` request of another person."""
    return _seed_request(
        tenant_id=_TENANT_A,
        principal_sub=_REQUESTER_SUB,
        op_id="vsphere.vm.reconfigure",
        proposed_effect={
            "op_id": "vsphere.vm.reconfigure",
            "connector_id": "vsphere-1.x",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
        },
    )


def test_a_session_two_hours_old_approves_a_dangerous_request_with_one_click() -> None:
    """The approval window shows Approve and no sign-in link, and the click approves.

    The proof on the approval row is the session's own sign-in:
    ``channel: web`` and the method ``session``.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_dangerous_request()
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, sign_in_age=_TWO_HOURS)

    modal = _get_modal(operator, rid)

    assert modal.status_code == 200, modal.text
    assert 'data-action="approve"' in modal.text
    _assert_no_sign_in_asked(modal.text)

    resume_mock = AsyncMock(return_value=_dispatch_result())
    response = _post_decision(operator, rid, resume_mock=resume_mock)

    assert response.status_code == 200, response.text
    assert "Request approved" in response.text
    _assert_no_sign_in_asked(response.text)
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value
    resume_mock.assert_awaited_once()
    recorded = _decision_approval_auth(rid)
    assert isinstance(recorded, dict)
    assert recorded == {
        "channel": "web",
        "method": "session",
        "auth_time": operator.auth_time,
        "acr": "1",
        "sign_in_key": recorded["sign_in_key"],
    }
    assert len(recorded["sign_in_key"]) == 32


@pytest.mark.parametrize(
    ("sign_in_age", "acr"),
    [
        pytest.param(10 * 24 * 3600, "1", id="ten-days-old"),
        pytest.param(None, "1", id="no-auth-time"),
        pytest.param(5, None, id="no-acr"),
        pytest.param(5, "0", id="acr-0-no-password-asked"),
    ],
)
def test_approve_through_bff_asks_nothing_about_the_session_sign_in(
    sign_in_age: int | None, acr: str | None
) -> None:
    """Not the age, not ``auth_time`` and not ``acr``: the session's sign-in is enough."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, sign_in_age=sign_in_age, acr=acr)
    resume_mock = AsyncMock(return_value=_dispatch_result())

    response = _post_decision(operator, rid, resume_mock=resume_mock)

    assert response.status_code == 200, response.text
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value
    resume_mock.assert_awaited_once()
    recorded = _decision_approval_auth(rid)
    assert isinstance(recorded, dict)
    assert recorded["method"] == "session"
    assert recorded["auth_time"] == (operator.auth_time or 0)
    assert recorded["acr"] == acr


def _seed_destructive_request() -> uuid.UUID:
    """A pending ``destructive`` request with its preview binding."""
    return _seed_request(
        tenant_id=_TENANT_A,
        principal_sub=_REQUESTER_SUB,
        op_id="vsphere.vm.destroy",
        proposed_effect={
            "op_id": "vsphere.vm.destroy",
            "connector_id": "vsphere-1.x",
            "safety_level": "destructive",
            "registered_level": "destructive",
        },
        preview_hash="preview-hash",
    )


def test_an_admin_approves_two_destructive_requests_one_after_the_other() -> None:
    """One session, two ``destructive`` requests, one click each: both are approved."""
    _seed_tenant(_TENANT_A, "tenant-a")
    first, second = _seed_destructive_request(), _seed_destructive_request()
    # An admin may approve another person's destructive change (#3328).
    admin = _operator(
        tenant_id=_TENANT_A,
        sub=_REVIEWER_SUB,
        role=TenantRole.TENANT_ADMIN,
        sign_in_age=_TWO_HOURS,
        sid="kc-sid-a",
    )

    for rid in (first, second):
        modal = _get_modal(admin, rid)
        assert 'data-action="approve"' in modal.text
        _assert_no_sign_in_asked(modal.text)
        response = _post_decision(admin, rid)
        assert response.status_code == 200, response.text
        _assert_no_sign_in_asked(response.text)
        assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value

    keys = set()
    for rid in (first, second):
        recorded = _decision_approval_auth(rid)
        assert isinstance(recorded, dict)
        assert "single_use" not in recorded
        keys.add(recorded["sign_in_key"])
    # Both rows name the same sign-in.
    assert len(keys) == 1


def test_a_plain_request_then_a_destructive_one_need_one_session() -> None:
    """A session that approved a plain request approves a ``destructive`` one next."""
    _seed_tenant(_TENANT_A, "tenant-a")
    plain = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    destructive = _seed_destructive_request()
    admin = _operator(
        tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=TenantRole.TENANT_ADMIN, sign_in_age=400
    )

    assert _post_decision(admin, plain).status_code == 200
    assert _post_decision(admin, destructive).status_code == 200

    assert _request_status(plain) == ApprovalRequestStatus.APPROVED.value
    assert _request_status(destructive) == ApprovalRequestStatus.APPROVED.value


def test_reject_through_bff_decides_without_redispatch() -> None:
    """Deny POSTs to the BFF, flips the row to rejected, and does NOT re-dispatch.

    A reject needs no new sign-in: this session's token has no ``auth_time``
    at all, as on REST.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, sign_in_age=None, acr=None)
    resume_mock = AsyncMock(return_value=_dispatch_result())

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, resume_mock),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/reject",
                data={"reason": "too risky"},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    assert "Request denied" in response.text
    assert response.headers.get("HX-Trigger") == "meho:approval-decided"
    assert _request_status(rid) == ApprovalRequestStatus.REJECTED.value
    # A rejection never re-dispatches the parked op.
    resume_mock.assert_not_awaited()


def test_decide_cross_tenant_id_is_404_and_leaves_the_row_pending() -> None:
    """A decision POST for another tenant's request is 404 and never decides it.

    The read surfaces already 404 a cross-tenant id -- the bell count, the
    panel, and the detail modal never render another tenant's request
    (``test_badge_excludes_decided_and_cross_tenant`` /
    ``test_panel_hides_cross_tenant_requests`` /
    ``test_detail_modal_unknown_id_is_404``). This pins the **write** side:
    a forged approve/reject POST for a request owned by another tenant --
    bypassing the modal the operator could never open -- is refused 404 by
    the same ``_load_for_tenant`` guard the service applies on
    ``operator.tenant_id``, and the target row stays ``pending`` in its
    owning tenant. This is the write side of the console's single-tenant
    binding: an operator can only decide requests in the tenant its session
    token carries, so opening the console under one tenant can never surface
    or decide another tenant's approvals.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    # Pending request owned by tenant B; the tenant-A operator must not decide it.
    rid = _seed_request(tenant_id=_TENANT_B, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    resume_mock = AsyncMock(return_value=_dispatch_result())

    for action in ("approve", "reject"):
        with respx.mock(assert_all_called=False):
            client = _authenticated_client(session_id)
            client.cookies.set(CSRF_COOKIE_NAME, csrf)
            with (
                patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
                patch(_RESUME_DISPATCH, resume_mock),
            ):
                response = client.post(
                    f"/ui/approvals/{rid}/{action}",
                    data={"reason": "forged cross-tenant decision"},
                    headers={CSRF_HEADER_NAME: csrf},
                )

        assert response.status_code == 404, (action, response.text)

    # The request is untouched: still pending, in its owning tenant.
    assert _request_status(rid) == ApprovalRequestStatus.PENDING.value
    # No cross-tenant approve ever re-dispatched the parked op.
    resume_mock.assert_not_awaited()


def test_approve_already_decided_surfaces_conflict_in_modal() -> None:
    """Approving an already-decided request re-renders the modal with a 409 banner."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        principal_sub=_REQUESTER_SUB,
        status_value=ApprovalRequestStatus.REJECTED.value,
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, new_callable=AsyncMock, return_value=_dispatch_result()),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/approve",
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    body = response.text
    assert "409" in body
    assert "already" in body.lower()
    # Still on the modal, not the success fragment.
    assert "Request approved" not in body


def _block_everywhere(sub: str) -> None:
    """Block the login *sub* in every tenant."""

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                PrincipalBlock(
                    sub=sub,
                    scope=BLOCK_SCOPE_ALL,
                    reason="blocked for the test",
                    blocked_by_sub="other-admin",
                    blocked_at=datetime.now(UTC),
                )
            )

    asyncio.run(_do())
    reset_block_cache()


def test_approve_of_a_blocked_askers_request_shows_the_banner_and_the_request_waits() -> None:
    """The console refuses the approve with a 409 banner; nothing runs, the request is pending."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    _block_everywhere(_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(
                _RESUME_DISPATCH, new_callable=AsyncMock, return_value=_dispatch_result()
            ) as resume_mock,
        ):
            response = client.post(
                f"/ui/approvals/{rid}/approve",
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    body = html.unescape(response.text)
    assert "409" in body
    assert "The login that asked is blocked, so this request is not approved." in body
    assert "It waits: approve it when the block is lifted, or reject it." in body
    assert "Request approved" not in body
    resume_mock.assert_not_awaited()
    assert _request_status(rid) == ApprovalRequestStatus.PENDING.value


# ---------------------------------------------------------------------------
# Self-approval -- server-side enforcement (never trust the disabled button)
# ---------------------------------------------------------------------------


_TOKEN_CAUTION_EFFECT: dict[str, object] = {
    "op_id": "vsphere.vm.create",
    "connector_id": "vsphere-1.x",
    "safety_level": "caution",
    "registered_level": "caution",
    "waits_because": "token_call",
}


def test_self_approve_of_token_caution_with_web_click_is_allowed() -> None:
    """#3980: a person's own ``caution`` change that waited only for the token.

    The change came with a token, so it waited. The same person may approve
    it with a click in the web interface: the Approve button is enabled and
    the approval goes through.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A, principal_sub=_REVIEWER_SUB, proposed_effect=_TOKEN_CAUTION_EFFECT
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB).model_copy(
        update={"web_session": True}
    )
    resume_mock = AsyncMock(return_value=_dispatch_result())

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, resume_mock),
        ):
            modal = client.get(f"/ui/approvals/{rid}")
            response = client.post(
                f"/ui/approvals/{rid}/approve",
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert modal.status_code == 200, modal.text
    approve_button = modal.text.split('data-action="approve"')[1].split("</button>")[0]
    assert "disabled" not in approve_button
    assert response.status_code == 200, response.text
    assert "Request approved" in response.text
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value
    resume_mock.assert_awaited_once()


def test_self_deny_is_allowed_server_side() -> None:
    """An operator may deny their own request at a level the approve rule lets them approve."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REVIEWER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.post(
                f"/ui/approvals/{rid}/reject",
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    assert "Request denied" in response.text
    assert _request_status(rid) == ApprovalRequestStatus.REJECTED.value


def test_self_approve_allowed_when_the_approve_rule_lets_the_person_approve() -> None:
    """An Operator approves the own request at a level the one approve rule allows."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REVIEWER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    resume_mock = AsyncMock(return_value=_dispatch_result())

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, resume_mock),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/approve",
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    assert "Request approved" in response.text
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value
    resume_mock.assert_awaited_once()


# ---------------------------------------------------------------------------
# Approver capability parity (#3282 — console parity with the #3243/#3270
# REST decoupling). The console decide path runs the same shared service
# gate ``_check_reviewer_role`` the REST plane does, so it admits a
# principal that is operator-or-higher OR carries the orthogonal
# ``approver`` capability, refuses ``read_only`` without it, and keeps the
# self-approval refusal (#1401) orthogonal to the capability.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("role", "approver"),
    [(TenantRole.OPERATOR, False)],
    ids=["operator"],
)
def test_console_decide_admits_operator_or_approver(role: TenantRole, approver: bool) -> None:
    """A console approve of an Operator succeeds and the parked op re-dispatches.

    A Reader approves nothing, also with the ``approver`` flag (the one
    approve rule).
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=role, approver=approver)
    resume_mock = AsyncMock(return_value=_dispatch_result())

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, resume_mock),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/approve",
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    assert "Request approved" in response.text
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value
    resume_mock.assert_awaited_once()


def test_approver_read_only_cannot_reject_via_bff() -> None:
    """A ``read_only`` + ``approver`` principal cannot reject via the console.

    Reject asks the one approve rule, as approve does: a Reader decides
    nothing, also with the flag. The request stays pending.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(
        tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=TenantRole.READ_ONLY, approver=True
    )
    resume_mock = AsyncMock(return_value=_dispatch_result())

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, resume_mock),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/reject",
                data={"reason": "not now"},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    assert "Request denied" not in response.text
    assert "approve:reader_never" in response.text
    assert _request_status(rid) == ApprovalRequestStatus.PENDING.value
    resume_mock.assert_not_awaited()


@pytest.mark.parametrize("action", ["approve", "reject"])
def test_console_decide_refuses_read_only_without_approver(action: str) -> None:
    """A ``read_only`` principal WITHOUT ``approver`` cannot decide on the console.

    The role check of the REST approvals plane runs before the click is
    counted and before the dialog is built, so the answer is ``403
    insufficient_role``, as on REST, and shows no part of the request. The
    row stays pending and nothing re-dispatches. Covers both decision verbs.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(
        tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=TenantRole.READ_ONLY, approver=False
    )
    resume_mock = AsyncMock(return_value=_dispatch_result())

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, resume_mock),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/{action}",
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "insufficient_role"}
    assert "vsphere.vm.create" not in response.text
    assert _request_status(rid) == ApprovalRequestStatus.PENDING.value
    resume_mock.assert_not_awaited()


def test_approver_read_only_cannot_self_approve_via_bff() -> None:
    """The ``approver`` capability does NOT bypass the self-approval refusal (#1401).

    An approver who parked the request (``operator.sub == principal_sub``) is
    still refused a forged self-approve — the ``sub``-keyed guard is orthogonal
    to the role/approver gate, exactly as the REST plane enforces. The row
    stays pending; nothing re-dispatches; break-glass is the only override.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    # Requester == the approver-capable reviewer; break-glass OFF (default).
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REVIEWER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(
        tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=TenantRole.READ_ONLY, approver=True
    )
    resume_mock = AsyncMock(return_value=_dispatch_result())

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, resume_mock),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/approve",
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    assert "cannot approve or deny your own request" in response.text.lower()
    assert _request_status(rid) == ApprovalRequestStatus.PENDING.value
    resume_mock.assert_not_awaited()


def test_approver_read_only_sees_badge_and_history() -> None:
    """A ``read_only`` + ``approver`` session reaches the read surfaces (AC1).

    The read surfaces (badge / panel / history / detail) ask the check of
    the REST approvals plane, which lets in a login with the ``approver``
    capability, so an approver-provisioned principal reaches the same
    tenant-scoped queue the REST list/show routes return and the badge
    shows its count. A check that asked for the ``operator`` role alone
    would regress here (and would wrongly hide the queue from an approver
    whose role is ``read_only``).
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    operator = _operator(tenant_id=_TENANT_A, role=TenantRole.READ_ONLY, approver=True)
    with (
        respx.mock(assert_all_called=False),
        patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
    ):
        client = _authenticated_client(session_id)
        badge = client.get("/ui/approvals/badge")
        history = client.get("/ui/approvals/list", headers=_HX_HEADERS)

    assert badge.status_code == 200, badge.text
    assert 'data-pending-count="1"' in " ".join(badge.text.split())
    assert history.status_code == 200, history.text
    assert "vsphere.vm.create" in history.text


# ---------------------------------------------------------------------------
# CSRF
# ---------------------------------------------------------------------------


def test_approve_rejected_without_csrf_token() -> None:
    """A decision POST without the CSRF header is rejected 403 by the middleware.

    The decision never reaches the handler, so the row stays pending.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        # No X-CSRF-Token header -> the double-submit pair is incomplete.
        response = client.post(f"/ui/approvals/{rid}/approve")

    assert response.status_code == 403
    assert _request_status(rid) == ApprovalRequestStatus.PENDING.value


def test_reject_rejected_without_csrf_token() -> None:
    """A deny POST without the CSRF header is rejected 403; the row stays pending."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        response = client.post(f"/ui/approvals/{rid}/reject")

    assert response.status_code == 403
    assert _request_status(rid) == ApprovalRequestStatus.PENDING.value


# ---------------------------------------------------------------------------
# App-shell wiring -- bell, nav, dashboard tile, SSE filter
# ---------------------------------------------------------------------------


def test_app_shell_renders_bell_with_polled_badges() -> None:
    """Every console page carries the bell; its badge refreshes on one body event (#3758)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/")

    assert response.status_code == 200, response.text
    body = response.text
    # The bell button loads the panel into the shared modal container.
    assert 'hx-get="/ui/approvals"' in body
    assert 'id="meho-approvals-modal-container"' in body
    # The bell icon is present.
    assert 'data-icon="bell"' in body
    # The badge target seeds itself from the live count endpoint.
    assert 'hx-get="/ui/approvals/badge"' in body
    # No Broadcast SSE subscription: the bell polls the badge endpoint.
    assert "/ui/broadcast/stream" not in body
    assert "sse-before-message" not in body
    # The one badge, in the shared top bar's notification slot,
    # re-fetches on the one body event the shell timer dispatches, with no
    # inline htmx filter expression.
    assert 'id="topbar-approvals-badge"' in body
    assert (
        body.count(
            'hx-trigger="load, meho:approval-badge-poll from:body, meho:approval-bump from:body"'
        )
        == 1
    )
    assert "[document" not in body
    # Exactly one bell controller root, so exactly one timer per page.
    assert body.count('x-data="approvalsBell()"') == 1
    # The app-shell controller script is loaded on every page.
    assert "/ui/static/src/app/approvals-bell.js" in body


def test_dashboard_surface_grid_and_nav_include_approvals() -> None:
    """The dashboard surface-tile grid + sidebar nav link to ``/ui/approvals``."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/")

    assert response.status_code == 200, response.text
    body = response.text
    assert 'href="/ui/approvals"' in body
    assert "Approvals" in body


# ---------------------------------------------------------------------------
# GET /ui/approvals -- full-page console (#1827)
# ---------------------------------------------------------------------------


def test_index_normal_navigation_renders_full_page() -> None:
    """A normal navigation (no HX-Request) renders the chrome'd console page."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals")

    assert response.status_code == 200, response.text
    body = response.text
    # Full page: the base-layout chrome is present, not the bare modal.
    assert "<!doctype html>" in body.lower()
    assert "MEHO Operator Console" in body
    # Status tabs + history list + the request row.
    assert 'role="tablist"' in body
    assert 'hx-get="/ui/approvals/list?tab=approved"' in body
    assert "vsphere.vm.create" in body
    # Sidebar highlights the Approvals surface.
    assert 'aria-current="page"' in body


def test_index_bell_click_returns_panel_fragment() -> None:
    """The bell's HX-Request fetch still returns the pending panel modal fragment."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    # The unchanged pending-panel modal fragment, not the full page.
    assert "Pending approvals" in body
    assert "<!doctype html>" not in body.lower()
    assert f'hx-get="/ui/approvals/{rid}"' in body
    # The console's status tabs do NOT leak into the bell fragment.
    assert 'role="tablist"' not in body


# ---------------------------------------------------------------------------
# GET /ui/approvals/list -- decision-history partial (#1827)
# ---------------------------------------------------------------------------


def test_history_default_tab_is_pending_only() -> None:
    """The list partial defaults to the Pending tab (decided rows excluded)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="pending.op")
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="approved.op",
        status_value=ApprovalRequestStatus.APPROVED.value,
        reviewed_by=_REVIEWER_SUB,
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert "pending.op" in body
    assert "approved.op" not in body


def test_history_approved_tab_shows_decided_rows_with_reviewer() -> None:
    """The Approved tab lists decided rows with the reviewer + status pill."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="pending.op")
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="approved.op",
        status_value=ApprovalRequestStatus.APPROVED.value,
        reviewed_by=_REVIEWER_SUB,
        decided_at=datetime(2026, 6, 16, 9, 0, tzinfo=UTC),
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list?tab=approved", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert "approved.op" in body
    assert "pending.op" not in body
    # The reviewer (who decided) is surfaced.
    assert _REVIEWER_SUB in body
    # Approved rows carry the success pill.
    assert "badge-success" in body


def test_history_all_tab_includes_every_status() -> None:
    """The All tab passes status=None and returns pending + decided rows."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="pending.op")
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="rejected.op",
        status_value=ApprovalRequestStatus.REJECTED.value,
        reviewed_by=_REVIEWER_SUB,
    )
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="expired.op",
        status_value=ApprovalRequestStatus.EXPIRED.value,
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list?tab=all", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert "pending.op" in body
    assert "rejected.op" in body
    assert "expired.op" in body


def test_history_work_ref_filter_narrows_results() -> None:
    """A work_ref filter narrows the list to that change ticket."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="ticketed.op", work_ref="gh:evoila/meho#1")
    _seed_request(tenant_id=_TENANT_A, op_id="unticketed.op", work_ref=None)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(
            "/ui/approvals/list?tab=all&work_ref=gh:evoila/meho%231",
            headers=_HX_HEADERS,
        )

    assert response.status_code == 200, response.text
    body = response.text
    assert "ticketed.op" in body
    assert "unticketed.op" not in body


# A ticket id that is valid only after cleaning: 256 characters with
# spaces around it, and 130 decomposed letters (260 before NFC, 130 after).
_PADDED_LONG_REF = "  " + "x" * 256 + "  "
_DECOMPOSED_REF = "A\u0308" * 130


@pytest.mark.parametrize(
    ("typed", "stored"),
    [(_PADDED_LONG_REF, "x" * 256), (_DECOMPOSED_REF, "\u00c4" * 130)],
    ids=["padded-256", "decomposed-130"],
)
def test_history_work_ref_filter_counts_length_after_cleaning(typed: str, stored: str) -> None:
    """The search box cleans first, then checks the length, like the REST filter."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="ticketed.op", work_ref=stored)
    _seed_request(tenant_id=_TENANT_A, op_id="other.op", work_ref="gh:evoila/meho#99")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(
            "/ui/approvals/list",
            params={"tab": "all", "work_ref": typed},
            headers=_HX_HEADERS,
        )

    assert response.status_code == 200, response.text
    assert "ticketed.op" in response.text
    assert "other.op" not in response.text


@pytest.mark.parametrize(
    ("typed", "message"),
    [("CHG\u200b1", "control or invisible characters"), ("x" * 257, "at most 256 characters")],
    ids=["invisible", "too-long"],
)
@pytest.mark.parametrize(
    ("path", "headers"),
    [("/ui/approvals/list", _HX_HEADERS), ("/ui/approvals", {})],
    ids=["list", "page"],
)
def test_history_work_ref_filter_refuses_a_bad_ticket_id(
    typed: str, message: str, path: str, headers: dict[str, str]
) -> None:
    """A refused value is a 422 page or list that shows the rule, not an empty list."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(path, params={"tab": "all", "work_ref": typed}, headers=headers)

    assert response.status_code == 422, response.text
    assert response.headers[WORK_REF_REFUSED_HEADER] == "1"
    assert "data-work-ref-refused" in response.text
    assert message in response.text
    assert "No  requests for" not in response.text


def test_history_load_more_refusal_replaces_the_console() -> None:
    """A refused value during "Load more" replaces the console, not the rows list.

    The pager appends its answer into the rows list. The refused answer is the
    whole console, so the htmx headers send it to the console instead.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        paged = client.get(
            "/ui/approvals/list",
            params={"tab": "all", "offset": "25", "partial": "rows", "work_ref": "CHG\u200b1"},
            headers=_HX_HEADERS,
        )
        searched = client.get(
            "/ui/approvals/list",
            params={"tab": "all", "work_ref": "CHG\u200b1"},
            headers=_HX_HEADERS,
        )

    assert paged.status_code == 422, paged.text
    assert paged.headers[WORK_REF_REFUSED_HEADER] == "1"
    assert paged.headers["HX-Retarget"] == "#approvals-history"
    assert paged.headers["HX-Reswap"] == "outerHTML"
    assert paged.text.count('id="approvals-history"') == 1
    assert "data-work-ref-refused" in paged.text
    # The search box already swaps the console; its answer needs no new target.
    assert searched.status_code == 422, searched.text
    assert "HX-Retarget" not in searched.headers
    assert "HX-Reswap" not in searched.headers


def test_history_push_url_preserves_work_ref_filter() -> None:
    """``hx-push-url`` carries the active ``work_ref`` so the filtered view round-trips.

    Regression guard for #1827 M1: the tab buttons and the work_ref input
    pushed ``/ui/approvals?tab=...`` WITHOUT the active filter, so switching
    tabs / bookmarking lost it. ``GET /ui/approvals`` already accepts
    ``work_ref``, so the restored URL must carry the url-encoded value.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="ticketed.op", work_ref="gh:evoila/meho#1")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(
            "/ui/approvals/list?tab=all&work_ref=gh:evoila/meho%231",
            headers=_HX_HEADERS,
        )

    assert response.status_code == 200, response.text
    body = response.text
    # The pushed URL preserves the (url-encoded) work_ref alongside the tab,
    # so a tab switch / bookmark keeps the filter. ``#`` -> ``%23``.
    assert "work_ref=gh%3Aevoila/meho%231" in body
    # And it is not pushed bare (would drop the filter on navigation).
    assert 'hx-push-url="/ui/approvals?tab=all"' not in body


def test_history_push_url_is_filter_free_when_no_work_ref() -> None:
    """With no ``work_ref`` filter the pushed URL is the bare tab URL.

    The work_ref segment is conditional, so an unfiltered view does not push
    an empty ``&work_ref=`` that would round-trip as a blank filter box.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="ticketed.op")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list?tab=all", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert 'hx-push-url="/ui/approvals?tab=all"' in body
    assert "work_ref=" not in body.split('hx-push-url="/ui/approvals?tab=all"')[1].split('"')[0]


def test_history_offset_pager_is_not_capped_at_the_badge_limit() -> None:
    """The history pager uses offset; page 2 surfaces rows past the first page.

    The page size is 25, so seeding 26 pending requests must spill onto a
    second page reachable via ``offset`` -- proving the history is NOT
    silently truncated at the badge's 50-row glance cap.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    # 26 rows: page 1 = 25, page 2 = 1. created_at is constant in the seed,
    # so order is stable for the assertion on count, not identity.
    for i in range(26):
        _seed_request(tenant_id=_TENANT_A, op_id=f"op.{i:02d}")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        page1 = client.get("/ui/approvals/list?tab=pending", headers=_HX_HEADERS)
        page2 = client.get(
            "/ui/approvals/list?tab=pending&offset=25&partial=rows", headers=_HX_HEADERS
        )

    assert page1.status_code == 200, page1.text
    assert page2.status_code == 200, page2.text
    # Page 1 offers "Load more" whose URL advances the offset to the next page.
    assert "Load more" in page1.text
    assert "offset=25" in page1.text
    # Page 2 is the tail: exactly one row, no further "Load more".
    assert page2.text.count("<li ") == 1
    assert "Load more" not in page2.text


def test_history_load_more_partial_returns_rows_only_not_a_nested_console() -> None:
    """The ``partial=rows`` append response is rows + an OOB pager, never a console.

    Regression guard for the #1827 B1 defect: the "Load more" button targets
    the rows ``<ul>`` with ``hx-swap="beforeend"``. If the offset fetch
    returned the full ``_history.html`` console (tabs + filter + a nested
    ``<ul id="approvals-history-rows">`` + pager), HTMX would append a whole
    second console *inside* the list and duplicate every id. The
    ``partial=rows`` response must therefore carry ONLY the page's ``<li>``
    rows plus an out-of-band pager re-render -- no second
    ``id="approvals-history"`` and no second ``id="approvals-history-rows"``.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    for i in range(26):
        _seed_request(tenant_id=_TENANT_A, op_id=f"op.{i:02d}")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        # Page 1 (full console) then the "Load more" append fetch.
        page1 = client.get("/ui/approvals/list?tab=pending", headers=_HX_HEADERS)
        rows = client.get(
            "/ui/approvals/list?tab=pending&offset=25&partial=rows", headers=_HX_HEADERS
        )

    assert page1.status_code == 200, page1.text
    assert rows.status_code == 200, rows.text
    body = rows.text
    # No nested console / list region -- the defect would leak these ids in.
    assert 'id="approvals-history"' not in body
    assert 'id="approvals-history-rows"' not in body
    # No tabs / filter leak into the append payload either.
    assert 'role="tablist"' not in body
    assert "Change ticket" not in body
    # Exactly one page-2 <li> row IS present (it appends onto the existing
    # list). All 26 rows share a constant created_at in the seed, so the
    # second page's identity is order-dependent -- assert the count, not a
    # particular op_id.
    assert body.count("<li ") == 1
    # The pager is re-rendered out of band so the button updates by id.
    assert 'id="approvals-history-pager"' in body
    assert 'hx-swap-oob="outerHTML"' in body
    # The first page's full console DID carry the list region (sanity).
    assert 'id="approvals-history-rows"' in page1.text


def test_history_load_more_partial_advances_offset_then_ends() -> None:
    """Each ``partial=rows`` append re-renders the pager with the NEXT offset.

    The #1827 B1 fix moves the pager out of the rows ``<ul>`` and re-renders
    it out of band on every append, so repeated "Load more" clicks advance
    the offset (page 2 -> page 3) instead of re-requesting the same page
    forever, and the affordance collapses to "No more requests" on the last
    page.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    # 60 rows -> 3 pages of 25 / 25 / 10.
    for i in range(60):
        _seed_request(tenant_id=_TENANT_A, op_id=f"op.{i:02d}")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        # Append page 2 (offset 25): its OOB pager must point at offset 50.
        page2 = client.get(
            "/ui/approvals/list?tab=pending&offset=25&partial=rows", headers=_HX_HEADERS
        )
        # Append page 3 (offset 50): the tail, no further "Load more".
        page3 = client.get(
            "/ui/approvals/list?tab=pending&offset=50&partial=rows", headers=_HX_HEADERS
        )

    assert page2.status_code == 200, page2.text
    assert page3.status_code == 200, page3.text
    # Page 2's re-rendered pager advances the Load-more URL to offset 50.
    assert "Load more" in page2.text
    assert "offset=50" in page2.text
    assert "offset=25" not in page2.text
    # Page 3 is the tail: 10 rows, the pager collapses to "No more requests".
    assert page3.text.count("<li ") == 10
    assert "Load more" not in page3.text
    assert "No more requests" in page3.text


def test_history_unknown_partial_is_422() -> None:
    """An unknown ``partial`` query value fails loud (422), not a silent default."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list?tab=pending&partial=bogus", headers=_HX_HEADERS)

    assert response.status_code == 422, response.text


def test_history_unknown_tab_is_422() -> None:
    """An unknown status-tab query value fails loud (422), not a silent default."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list?tab=bogus", headers=_HX_HEADERS)

    assert response.status_code == 422, response.text


def test_history_empty_state_per_tab() -> None:
    """An empty tab renders a tab-specific empty state."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list?tab=rejected", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    assert "No rejected requests" in response.text


def test_history_hides_cross_tenant_rows() -> None:
    """The history list never surfaces another tenant's decided rows."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    _seed_request(
        tenant_id=_TENANT_B,
        op_id="secret.cross.tenant",
        status_value=ApprovalRequestStatus.APPROVED.value,
        reviewed_by="op-other",
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list?tab=all", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    assert "secret.cross.tenant" not in response.text


def test_history_re_fetches_on_live_decision_events() -> None:
    """The history region re-fetches its active tab on the bell's live events."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="pending.op")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list?tab=pending", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    # The region re-fetches the ACTIVE tab (not just the badge) on the
    # body-wide events the app-shell bell dispatches.
    assert "meho:approval-bump from:body" in body
    assert "meho:approval-decided from:body" in body
    assert 'hx-get="/ui/approvals/list?tab=pending"' in body


# ---------------------------------------------------------------------------
# Badge stays pending-only (#1827 -- a hard requirement)
# ---------------------------------------------------------------------------


def test_badge_stays_pending_only_after_console_upgrade() -> None:
    """The badge still counts ONLY pending requests, never decided history."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A)  # pending -> counts
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="approved.op",
        status_value=ApprovalRequestStatus.APPROVED.value,
        reviewed_by=_REVIEWER_SUB,
    )
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="rejected.op",
        status_value=ApprovalRequestStatus.REJECTED.value,
        reviewed_by=_REVIEWER_SUB,
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/badge")

    assert response.status_code == 200, response.text
    # Exactly one pending request -> count is 1, not 3.
    assert 'data-pending-count="1"' in " ".join(response.text.split())


# ---------------------------------------------------------------------------
# Detail modal -- decided rows render read-only (#1827)
# ---------------------------------------------------------------------------


def test_detail_modal_decided_row_is_read_only() -> None:
    """A decided request renders a decision banner and NO approve/deny forms."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        op_id="approved.op",
        status_value=ApprovalRequestStatus.APPROVED.value,
        reviewed_by=_REVIEWER_SUB,
        decided_at=datetime(2026, 6, 16, 9, 0, tzinfo=UTC),
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub="op-99")

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 200, response.text
    body = response.text
    # Decision banner names the outcome + reviewer.
    assert "Approved" in body
    assert _REVIEWER_SUB in body
    # No decision forms on a closed request.
    assert f'hx-post="/ui/approvals/{rid}/approve"' not in body
    assert f'hx-post="/ui/approvals/{rid}/reject"' not in body


def test_detail_modal_shows_release_changed_reason_and_release() -> None:
    """A request ended by an update says so and tells the requester to ask again (#5030).

    Only the start-up expiry ends a request before its deadline, so an
    expired row with ``decided_at < expires_at`` reads as "MEHO was updated".
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        op_id="release.op",
        status_value=ApprovalRequestStatus.EXPIRED.value,
        decided_at=datetime(2026, 6, 16, 8, 0, tzinfo=UTC),
        expires_at=datetime(2026, 6, 20, 8, 0, tzinfo=UTC),
        release_id="feedfacefeedfacefeedfacefeedfacefeedface",
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub="op-99")

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-expired-reason="release_changed"' in body
    assert "MEHO was updated while the request waited" in body
    assert "Ask again." in body
    assert "MEHO release" in body
    assert "feedfacefeedfacefeedfacefeedfacefeedface" in body
    # The banner shows when the update ended the request (``decided_at``),
    # not the deadline it never reached. Prefix match, as the SQLite
    # round-trip may drop the tz offset.
    assert 'datetime="2026-06-16T08:00:00' in body
    assert "2026-06-20T08:00:00" not in body


def test_detail_modal_expired_row_shows_expiry_timestamp() -> None:
    """An expired request's banner renders the ``expires_at`` deadline as its "when".

    Regression guard for #1827 m1: an expired row is closed by timeout, not a
    decision, so ``decided_at`` is null and ``expires_at`` carries the time.
    The banner previously checked only ``decided_at``, so the expired branch
    read "Expired" with no timestamp. The fix falls back to ``expires_at``.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    expiry = datetime(2026, 6, 17, 8, 30, tzinfo=UTC)
    rid = _seed_request(
        tenant_id=_TENANT_A,
        op_id="expired.op",
        status_value=ApprovalRequestStatus.EXPIRED.value,
        decided_at=None,
        expires_at=expiry,
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub="op-99")

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 200, response.text
    body = response.text
    # The banner names the outcome AND its time (the expiry deadline). The
    # date+time-of-day substring is asserted (not the full isoformat) so the
    # test is robust to whether the SQLite round-trip preserves the tz offset.
    assert "Expired" in body
    assert "2026-06-17T08:30:00" in body
    # The timestamp is rendered inside a <time> element for the expired branch.
    assert 'datetime="2026-06-17T08:30:00' in body
    # Read-only: no decision forms on a closed request.
    assert f'hx-post="/ui/approvals/{rid}/approve"' not in body
    assert f'hx-post="/ui/approvals/{rid}/reject"' not in body


@pytest.mark.parametrize("reviewed_by", [_REVIEWER_SUB, None])
def test_expired_request_names_its_reviewer_as_the_approver(reviewed_by: str | None) -> None:
    """An expired request names its reviewer as the approver, not as the one who ended it.

    An approved request that nobody started in time ends as ``expired`` and
    keeps ``reviewed_by``. The detail page and the list row say "approved
    by" that person. An expired request without a reviewer names nobody.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        op_id="expired.op",
        status_value=ApprovalRequestStatus.EXPIRED.value,
        reviewed_by=reviewed_by,
        decided_at=datetime(2026, 6, 17, 8, 30, tzinfo=UTC),
        expires_at=datetime(2026, 6, 17, 8, 30, tzinfo=UTC),
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub="op-99")

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            modal = client.get(f"/ui/approvals/{rid}")
            row = client.get(f"/ui/approvals/{rid}/row", headers=_HX_HEADERS)

    assert modal.status_code == 200, modal.text
    assert row.status_code == 200, row.text
    banner = re.search(r'<h4 class="font-semibold">(.*?)</h4>', modal.text, re.S)
    assert banner is not None
    banner_text = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", banner.group(1))).split())
    row_text = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", row.text)).split())
    if reviewed_by is None:
        assert banner_text == "Expired"
        assert " by " not in banner_text
        assert "approved by" not in row_text
    else:
        assert banner_text == f"Expired \u00b7 approved by {reviewed_by}"
        assert "Expired by" not in banner_text
        assert f"approved by {reviewed_by}" in row_text
        assert f"\u00b7 by {reviewed_by}" not in row_text


def _shown_text(markup: str) -> str:
    """Return the text as a browser shows it: tags go, white space folds to one space."""
    return " ".join(html.unescape(re.sub(r"<[^>]+>", "", markup)).split())


@pytest.mark.parametrize(
    ("status_value", "reviewed_by", "banner_phrase", "row_phrase"),
    [
        (
            ApprovalRequestStatus.APPROVED.value,
            _REVIEWER_SUB,
            f"Approved by {_REVIEWER_SUB}",
            f"\u00b7 by {_REVIEWER_SUB}",
        ),
        (
            ApprovalRequestStatus.REJECTED.value,
            _REVIEWER_SUB,
            f"Rejected by {_REVIEWER_SUB}",
            f"\u00b7 by {_REVIEWER_SUB}",
        ),
        (
            ApprovalRequestStatus.EXPIRED.value,
            _REVIEWER_SUB,
            f"Expired \u00b7 approved by {_REVIEWER_SUB}",
            f"\u00b7 approved by {_REVIEWER_SUB}",
        ),
        (ApprovalRequestStatus.EXPIRED.value, None, "Expired", None),
    ],
)
def test_closed_request_words_keep_their_spaces(
    status_value: str,
    reviewed_by: str | None,
    banner_phrase: str,
    row_phrase: str | None,
) -> None:
    """The banner and the list row of a closed request read as full phrases in a browser."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        op_id="closed.op",
        status_value=status_value,
        reviewed_by=reviewed_by,
        decided_at=datetime(2026, 6, 17, 8, 30, tzinfo=UTC),
        expires_at=datetime(2026, 6, 17, 8, 30, tzinfo=UTC),
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub="op-99")

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            modal = client.get(f"/ui/approvals/{rid}")
            row = client.get(f"/ui/approvals/{rid}/row", headers=_HX_HEADERS)

    assert modal.status_code == 200, modal.text
    assert row.status_code == 200, row.text
    banner = re.search(r'<h4 class="font-semibold">(.*?)</h4>', modal.text, re.S)
    assert banner is not None
    assert _shown_text(banner.group(1)) == banner_phrase
    row_text = _shown_text(row.text)
    if row_phrase is None:
        assert "approved by" not in row_text
        assert "· by" not in row_text
    else:
        assert row_phrase in row_text


def _seed_withdrawn(op_id: str = "withdrawn.op") -> uuid.UUID:
    return _seed_request(
        tenant_id=_TENANT_A,
        op_id=op_id,
        status_value=ApprovalRequestStatus.WITHDRAWN.value,
        withdrawn_at=datetime(2026, 6, 18, 7, 15, tzinfo=UTC),
        withdraw_reason="plan changed",
    )


def test_detail_modal_withdrawn_row_names_the_sender_and_has_no_decisions() -> None:
    """A withdrawn request (#4987) shows who took it back, when and why; no buttons."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_withdrawn()
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub="op-99")

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 200, response.text
    body = response.text
    assert "Withdrawn by the sender" in body
    assert 'datetime="2026-06-18T07:15:00' in body
    assert "plan changed" in body
    assert f'hx-post="/ui/approvals/{rid}/approve"' not in body
    assert f'hx-post="/ui/approvals/{rid}/reject"' not in body


def test_history_withdrawn_tab_lists_withdrawn_rows() -> None:
    """The Withdrawn tab (#4987) lists only withdrawn rows, with time and reason."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="pending.op")
    _seed_withdrawn()
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list?tab=withdrawn", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert "withdrawn.op" in body
    assert "pending.op" not in body
    assert "withdrawn by the sender" in body
    assert "plan changed" in body
    assert 'datetime="2026-06-18T07:15:00' in body


def test_detail_modal_pending_row_still_offers_decisions() -> None:
    """A pending request still renders the approve/deny forms (regression guard)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 200, response.text
    body = response.text
    assert f'hx-post="/ui/approvals/{rid}/approve"' in body
    assert f'hx-post="/ui/approvals/{rid}/reject"' in body


# ---------------------------------------------------------------------------
# Detail modal -- structured proposed_effect envelope (#2447)
# ---------------------------------------------------------------------------


def _render_modal_of(rid: uuid.UUID) -> str:
    """Return the rendered modal HTML of the seeded request *rid*."""
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")
    assert response.status_code == 200, response.text
    return response.text


def _render_modal(effect: dict[str, object]) -> str:
    """Seed a pending request with *effect* and return the rendered modal HTML."""
    _seed_tenant(_TENANT_A, "tenant-a")
    return _render_modal_of(_seed_request(tenant_id=_TENANT_A, proposed_effect=effect))


def test_modal_shows_the_policy_rule_marked_as_shadow() -> None:
    """The modal names the matched policy rule and says it did not decide (#6044)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        policy_rule={
            "source": "default",
            "rule_id": "person.token",
            "text": "a token call waits",
            "decided": False,
        },
        policy_version=3,
    )
    body = _render_modal_of(rid)
    block = body.split('data-testid="approval-policy-rule"')[1].split("</div>")[0]
    assert "default:person.token" in block
    assert "policy version 3" in block
    assert "a token call waits" in block
    assert "data-policy-rule-shadow" in block


def test_modal_shows_no_policy_rule_without_one() -> None:
    """A request made with the switch off has no policy rule line (#6044)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    body = _render_modal_of(_seed_request(tenant_id=_TENANT_A))
    assert 'data-testid="approval-policy-rule"' not in body


def test_modal_bespoke_preview_renders_as_a_field_table() -> None:
    """A populated bespoke ``preview`` (k8s.apply-style) renders as a table, not raw JSON."""
    body = _render_modal(
        {
            "op_id": "k8s.apply",
            "connector_id": "kubernetes-1.x",
            "op_class": "config_write",
            "preview": {
                "kind": "Deployment",
                "name": "web",
                "namespace": "prod",
                "resourceVersion": "421",
            },
            "preview_populated": True,
            "safety_level": "caution",
            "registered_level": "caution",
        }
    )
    # The preview fields land in a structured table, not one opaque blob.
    assert 'aria-label="Proposed effect fields"' in body
    table = body.split('aria-label="Proposed effect fields"')[1].split("</table>")[0]
    assert "resourceVersion" in table
    assert "web" in table
    # The op_class chip is present.
    assert ">config_write<" in body
    # The raw envelope stays available but collapsed (no ``open`` attribute).
    assert "Show raw JSON" in body
    assert "<details open" not in body
    assert 'aria-label="Proposed effect raw JSON"' in body


def test_modal_generic_params_echo_renders_as_a_field_table() -> None:
    """A generic ``params_echo`` (no bespoke builder) renders as a table too."""
    body = _render_modal(
        {
            "op_id": "some.write.op",
            "connector_id": "generic-1.x",
            "op_class": "generic_write",
            "params_echo": {"name": "widget", "replicas": 3},
            "preview_populated": True,
            "safety_level": "caution",
            "registered_level": "caution",
        }
    )
    assert 'aria-label="Proposed effect fields"' in body
    table = body.split('aria-label="Proposed effect fields"')[1].split("</table>")[0]
    assert "widget" in table
    assert "replicas" in table
    assert "<details open" not in body


def test_modal_k8s_apply_shows_manifest_and_subject() -> None:
    """A ``k8s.apply`` card shows the echoed manifest and names the objects (#3877)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        op_id="k8s.apply",
        connector_id="kubernetes-1.x",
        proposed_effect={
            "op_id": "k8s.apply",
            "connector_id": "kubernetes-1.x",
            "op_class": "other",
            "preview": {
                "dry_run": True,
                "applied": [{"kind": "Secret", "namespace": "prod", "name": "db"}],
                "subject": "Secret/prod/db",
                "manifest": [
                    {
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "metadata": {"name": "db", "namespace": "prod"},
                        "data": {"pw": "***REDACTED***"},
                    }
                ],
            },
            "preview_populated": True,
            "safety_level": "dangerous",
            "registered_level": "dangerous",
        },
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")
    assert response.status_code == 200, response.text
    body = response.text

    table = body.split('aria-label="Proposed effect fields"')[1].split("</table>")[0]
    assert ">manifest<" in table
    assert '"kind": "Secret"' in table
    assert "***REDACTED***" in table
    # The reviewer context names the object the apply touches.
    assert ">Subject<" in body
    assert "Secret/prod/db" in body


def test_modal_credential_redacted_shows_elevated_risk_notice_and_no_table() -> None:
    """An identifier-only credential-class envelope surfaces the redaction notice.

    Synthetic envelope: since #2332 landed the bespoke vault KV builder,
    live ``vault.kv.*`` no longer collapses to this shape -- but a
    credential-class op *without* a bespoke builder still does, and the
    reviewer surface must style the blind case as elevated risk.
    """
    body = _render_modal(
        {
            "op_id": "vault.kv.put",
            "connector_id": "vault-1.x",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
            "preview_populated": False,
            "preview_reason": "credential_write_redacted",
        }
    )
    assert "Values deliberately redacted" in body
    assert "elevated risk" in body
    assert 'role="note"' in body
    # No field table -- there is neither a preview nor a params_echo.
    assert 'aria-label="Proposed effect fields"' not in body
    # Raw envelope still available, collapsed.
    assert "Show raw JSON" in body
    assert "<details open" not in body


def test_modal_connector_did_not_populate_shows_a_plain_notice() -> None:
    """A non-credential op with no populated preview shows the neutral notice."""
    body = _render_modal(
        {
            "op_id": "some.op",
            "connector_id": "generic-1.x",
            "safety_level": "caution",
            "registered_level": "caution",
            "preview_populated": False,
            "preview_reason": "connector_did_not_populate",
        }
    )
    assert "No preview was populated by the connector" in body
    assert "elevated risk" not in body
    assert 'aria-label="Proposed effect fields"' not in body


def test_modal_write_capability_warning_renders_a_denial_alert() -> None:
    """A ``write_capability_warning`` envelope renders a role=alert denial banner."""
    body = _render_modal(
        {
            "op_id": "keycloak.user.create",
            "connector_id": "keycloak-1.x",
            "op_class": "config_write",
            "preview": {"username": "alice"},
            "preview_populated": True,
            "safety_level": "caution",
            "registered_level": "caution",
            "permission_preflight": {"will_be_denied": True, "missing": ["manage-users"]},
            "write_capability_warning": "connector_identity_may_lack_write",
        }
    )
    assert 'role="alert"' in body
    warning = body.split("Write may be denied")[1].split("</div>")[0]
    assert "may still be denied" in warning


def test_modal_shows_the_classification() -> None:
    """The category badge, the labels and the classification rule (#6041)."""
    body = _render_modal(
        {
            "op_id": "switch.port.disable",
            "connector_id": "switch-1.x",
            "safety_level": "caution",
            "registered_level": "caution",
            "category": "network",
            "labels": {"team": "net", "env": "prod"},
            "classification_rule": "tenant:classifications[1]",
        }
    )
    assert 'title="Category">network<' in body
    block = body.split('data-testid="approval-classification"')[1].split("</dl>")[0]
    assert "env=prod, team=net" in block
    assert "tenant:classifications[1]" in block
    assert "disagree" not in block


def test_modal_names_a_classification_conflict() -> None:
    """A null category says that two classification rules disagree."""
    conflict = _render_modal(
        {
            "op_id": "switch.port.disable",
            "connector_id": "switch-1.x",
            "safety_level": "caution",
            "registered_level": "caution",
            "category": None,
            "labels": {},
            "classification_rule": "tenant:classifications[0]",
        }
    )
    assert "two classification rules disagree" in conflict
    assert "tenant:classifications[0]" in conflict


def test_modal_says_in_one_line_why_a_credential_call_waits() -> None:
    from meho_backplane.operations.service_grants import CREDENTIAL_CARD_LINE

    body = _render_modal(
        {
            "op_id": "k8s.exec",
            "connector_id": "kubernetes-1.x",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
            "credential_wait": CREDENTIAL_CARD_LINE,
        }
    )
    line = body.split('data-testid="approval-credential-wait">')[1].split("</p>")[0]
    assert line == CREDENTIAL_CARD_LINE
    plain = _render_modal_of(
        _seed_request(
            tenant_id=_TENANT_A,
            proposed_effect={
                "op_id": "k8s.delete",
                "connector_id": "kubernetes-1.x",
                "safety_level": "dangerous",
                "registered_level": "dangerous",
            },
        )
    )
    assert 'data-testid="approval-credential-wait"' not in plain


def test_modal_names_what_each_container_runs_after_a_failed_dry_run() -> None:
    """The card lists the commands next to the warning that the preview failed."""
    body = _render_modal(
        {
            "op_id": "k8s.apply",
            "connector_id": "kubernetes-1.x",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
            "op_class": "kubernetes_write",
            "preview_unavailable": True,
            "preview_error": "dry run refused",
            "run_commands": [
                {
                    "object": "Pod/apps/a",
                    "container": "web",
                    "image": "registry.example.test/web:1",
                    "command": ["sh", "-c", "serve"],
                    "args": ["--token", "***REDACTED***"],
                    "exec_commands": {"livenessProbe": ["check", "--alive"]},
                },
                {"omitted_containers": 2, "echo_omitted": "2 more container(s) not shown"},
            ],
        }
    )
    assert "Blast radius unknown" in body
    block = body.split('data-testid="approval-run-commands"')[1].split("</ul>")[0]
    assert "Pod/apps/a" in block
    assert "registry.example.test/web:1" in block
    assert "serve" in block
    assert "livenessProbe" in block
    assert "--alive" in block
    assert "REDACTED" in block
    assert "2 more container(s) not shown" in block

    plain = _render_modal_of(
        _seed_request(
            tenant_id=_TENANT_A,
            proposed_effect={
                "op_id": "k8s.delete",
                "connector_id": "kubernetes-1.x",
                "safety_level": "dangerous",
                "registered_level": "dangerous",
            },
        )
    )
    assert 'data-testid="approval-run-commands"' not in plain


def test_modal_summarises_each_object_of_an_apply() -> None:
    """The card says for each object: new or exists, other writers, risky fields."""
    summary = [
        {
            "api_group": "apps",
            "kind": "Deployment",
            "namespace": "prod",
            "name": "web",
            "state": "exists",
            "built_in": True,
            "cluster_wide": False,
            "other_writers": [{"manager": "helm", "operation": "Update"}],
            "risky_fields": [
                "uses Secret web-creds",
                "runs as service account web-runner",
                "a container asks for full access to its host",
            ],
        },
        {
            "api_group": "core",
            "kind": "ConfigMap",
            "namespace": "prod",
            "name": "settings",
            "state": "not_read",
            "state_note": (
                "The live object was not read: the login that asked has a role below Operator."
            ),
            "built_in": True,
            "cluster_wide": False,
            "other_writers": None,
            "risky_fields": [],
        },
        {
            "api_group": "example.test",
            "kind": "Widget",
            "namespace": None,
            "name": "w1",
            "state": "new",
            "built_in": False,
            "cluster_wide": True,
            "other_writers": [],
            "risky_fields": [],
        },
    ]
    body = _render_modal(
        {
            "op_id": "k8s.apply",
            "connector_id": "kubernetes-1.x",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
            "op_class": "kubernetes_write",
            "preview": {"dry_run": True, "object_summary": summary},
            "preview_populated": True,
        }
    )
    block = body.split('data-testid="approval-object-summary"')[1].split("</ul>\n        </div>")[0]
    assert "apps / Deployment prod/web" in block
    assert "exists already" in block
    assert "helm (Update)" in block
    assert "uses Secret web-creds" in block
    assert "runs as service account web-runner" in block
    assert "not a built-in kind" in block
    assert "cluster-wide" in block
    assert "a container asks for full access to its host" in block
    assert "It does not change who must approve." in block
    assert (
        "This is what the cluster held when the request was made. The run does not check it again."
        in block
    )
    assert "not read" in block
    assert "has a role below Operator." in block
    # The list is shown by its own block, not again as raw JSON in the field table.
    table = body.split('aria-label="Proposed effect fields"')[1].split("</table>")[0]
    assert "object_summary" not in table


def test_modal_keeps_the_manifest_and_says_the_summary_could_not_be_made() -> None:
    """A failed dry run of an apply shows the manifest, the stop and the summary sentence."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        op_id="k8s.apply",
        proposed_effect={
            "op_id": "k8s.apply",
            "connector_id": "kubernetes-1.x",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
            "op_class": "kubernetes_write",
            "preview_unavailable": True,
            "preview_error": "dry run refused",
            "subject": "Namespace/web, Deployment/web/api",
            "dry_run_stop": "The dry run stopped at document 2 of 2 (Deployment/web/api).",
            "manifest": [{"kind": "Namespace"}, {"kind": "Deployment", "spec": {"replicas": 7}}],
        },
    )
    body = _render_modal_of(rid)
    sends = body.split('data-testid="approval-failed-apply-manifest"')[1].split("</div>")[0]
    assert "Namespace/web, Deployment/web/api" in sends
    assert "The dry run stopped at document 2 of 2 (Deployment/web/api)." in sends
    assert "&#34;replicas&#34;: 7" in sends or '"replicas": 7' in sends
    block = body.split('data-testid="approval-object-summary"')[1].split("</div>")[0]
    assert "The summary of the objects could not be made, because the dry run failed." in block


def test_modal_of_another_failed_preview_has_no_apply_summary_line() -> None:
    body = _render_modal(
        {
            "op_id": "vsphere.vm.create",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
            "preview_unavailable": True,
            "preview_error": "builder failed",
        }
    )
    assert 'data-testid="approval-object-summary"' not in body


def test_modal_shows_no_classification_without_one() -> None:
    """A request made with the switch off has no classification block."""
    plain = _render_modal(
        {
            "op_id": "switch.port.disable",
            "connector_id": "switch-1.x",
            "safety_level": "caution",
            "registered_level": "caution",
        }
    )
    assert 'data-testid="approval-classification"' not in plain
    assert 'title="Category"' not in plain


def test_modal_says_meho_could_not_build_the_preview() -> None:
    """A request whose preview build failed says so plainly on its card."""
    body = _render_modal(
        {
            "op_id": "argocd.app.sync",
            "connector_id": "argocd-1.x",
            "op_class": "config_write",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
            "preview_populated": False,
            "preview_failed": True,
        }
    )
    assert "MEHO could not build the preview of this change." in body
    assert "data-preview-failed" in body
    assert "No preview was populated" not in body


def test_modal_with_a_preview_has_no_preview_failed_notice() -> None:
    """A request with a built preview shows no preview-failed notice."""
    body = _render_modal(
        {
            "op_id": "argocd.app.sync",
            "connector_id": "argocd-1.x",
            "safety_level": "caution",
            "registered_level": "caution",
            "preview": {"would_change": ["app/web"]},
            "preview_populated": True,
        }
    )
    assert "MEHO could not build the preview" not in body


def test_modal_preview_unavailable_renders_blast_radius_unknown() -> None:
    """A ``preview_unavailable`` envelope renders the error string + unknown copy."""
    body = _render_modal(
        {
            "op_id": "argocd.app.sync",
            "connector_id": "argocd-1.x",
            "op_class": "config_write",
            "preview_unavailable": True,
            "preview_error": "connector timed out",
            "preview_populated": False,
            "safety_level": "caution",
            "registered_level": "caution",
        }
    )
    assert "Blast radius unknown" in body
    assert "connector timed out" in body
    assert "the effect of this write is" in body
    assert 'role="alert"' in body
    # The failed-preview marker wins over the sparse-preview reason notice.
    assert "No preview was populated" not in body


def test_modal_dangerous_safety_level_is_an_error_badge() -> None:
    """A ``dangerous`` ``safety_level`` renders a ``badge-error`` modifier.

    Consistent with the ops-launcher ``safety_badge`` mold
    (``operations/_results.html``).
    """
    body = _render_modal(
        {
            "op_id": "d.op",
            "connector_id": "c-1.x",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
            "preview_populated": False,
            "preview_reason": "connector_did_not_populate",
        }
    )
    badge = body.split("Proposed effect")[1].split("</div>")[0]
    assert "badge-error" in badge
    assert ">dangerous<" in badge


def test_modal_caution_safety_level_is_a_warning_badge() -> None:
    """A ``caution`` ``safety_level`` renders a ``badge-warning`` modifier."""
    body = _render_modal(
        {
            "op_id": "c.op",
            "connector_id": "c-1.x",
            "safety_level": "caution",
            "registered_level": "caution",
            "preview_populated": False,
            "preview_reason": "connector_did_not_populate",
        }
    )
    badge = body.split("Proposed effect")[1].split("</div>")[0]
    assert "badge-warning" in badge
    assert ">caution<" in badge


# ---------------------------------------------------------------------------
# Detail modal -- confirm-gate: consequence banner + arm-then-confirm (#2446)
# ---------------------------------------------------------------------------


def _render_pending_modal(
    *,
    effect: dict[str, object] | None = None,
    self_approval: bool = False,
) -> tuple[str, uuid.UUID]:
    """Render the pending decision modal; return (html, request_id).

    ``self_approval`` makes the reviewer the requester so the Approve button
    renders in its #1401 blocked state.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    principal = _REVIEWER_SUB if self_approval else _REQUESTER_SUB
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=principal, proposed_effect=effect)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 200, response.text
    return response.text, rid


def _opening_tag(html: str, marker: str) -> str:
    """Return the ``<tag ...>`` opening tag whose attributes contain *marker*."""
    pos = html.index(marker)
    start = html.rfind("<", 0, pos)
    end = html.index(">", pos)
    return html[start : end + 1]


def test_modal_pending_shows_consequence_banner_naming_safety_level() -> None:
    """AC1: a pending modal carries a ``data-approval-gate="confirm"`` banner
    whose text names the envelope ``safety_level`` value."""
    body, _ = _render_pending_modal(
        effect={
            "op_id": "vsphere.vm.delete",
            "connector_id": "vsphere-1.x",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
        }
    )
    assert 'data-approval-gate="confirm"' in body
    banner = body.split('data-approval-gate="confirm"')[1].split("</div>\n    </div>")[0]
    # The banner's text includes the safety_level value.
    assert "dangerous" in banner
    # A dangerous level escalates the banner styling to error.
    assert "alert-error" in _opening_tag(body, 'data-approval-gate="confirm"')
    # It states each consequence plainly.
    assert "no un-approve" in banner
    assert "re-file" in banner


def test_modal_pending_says_a_second_person_is_a_second_login() -> None:
    """A pending card tells the reader that a second person means a second login."""
    body, _ = _render_pending_modal(effect={"op_id": "some.op", "connector_id": "generic-1.x"})
    assert 'data-testid="approval-second-login"' in body
    assert "A second person means a second login." in body


def test_modal_decided_row_has_no_second_login_line() -> None:
    """A decided card offers no decision, so it does not carry the line."""
    _seed_tenant(_TENANT_A, "tenant-a")
    body = _render_modal_of(_seed_withdrawn())
    assert "approval-second-login" not in body


def test_modal_consequence_banner_is_generic_warning_when_safety_absent() -> None:
    """AC1 (absent case): with no ``safety_level`` the banner is generic warning."""
    body, _ = _render_pending_modal(effect={"op_id": "some.op", "connector_id": "generic-1.x"})
    assert 'data-approval-gate="confirm"' in body
    tag = _opening_tag(body, 'data-approval-gate="confirm"')
    assert "alert-warning" in tag
    # No safety level to name -> the attribute is empty, not a stray "None".
    assert 'data-safety-level=""' in tag
    assert "None" not in body.split('data-approval-gate="confirm"')[1].split("</div>")[0]


def test_modal_decisions_are_two_phase_armers_not_direct_posts() -> None:
    """AC2: the ``data-action`` elements are ``type="button"`` armers, and the
    ``hx-post`` submits sit behind the armed confirm state (unreachable at rest)."""
    body, rid = _render_pending_modal()

    # The Approve / Deny elements are armers: type=button, Alpine state only,
    # and they carry NO hx-post of their own.
    approve_armer = _opening_tag(body, 'data-action="approve"')
    reject_armer = _opening_tag(body, 'data-action="reject"')
    for armer, state in ((approve_armer, "approve"), (reject_armer, "reject")):
        assert 'type="button"' in armer
        assert f"armed = '{state}'" in armer
        assert "hx-post" not in armer

    # The decision POSTs live inside the armed confirm containers: the
    # ``x-show="armed === '...'"`` gate opens BEFORE the hx-post form, and the
    # confirm block is x-cloak'd so it is display:none until armed.
    for state in ("approve", "reject"):
        gate = f"x-show=\"armed === '{state}'\""
        post = f'hx-post="/ui/approvals/{rid}/{state}"'
        assert gate in body
        assert post in body
        assert body.index(gate) < body.index(post), state
        # The gated block is cloaked (hidden until Alpine arms it).
        assert "x-cloak" in body.split(gate)[1].split("</div>")[0]


def test_modal_confirm_posts_to_existing_routes_no_new_endpoints() -> None:
    """AC3: the armed confirm buttons post to the existing approve/reject routes;
    the ``/ui/approvals`` route inventory gains no new endpoint for the confirm."""
    body, rid = _render_pending_modal()
    assert f'hx-post="/ui/approvals/{rid}/approve"' in body
    assert f'hx-post="/ui/approvals/{rid}/reject"' in body

    # Route-inventory guard: the approvals surface exposes exactly the known
    # path set -- the confirm gate is template-only and adds no endpoint.
    from meho_backplane.ui.routes.approvals.routes import build_approvals_router

    router = build_approvals_router()
    approval_routes = {
        (route.path, frozenset(route.methods))
        for route in router.routes
        if getattr(route, "path", "").startswith("/ui/approvals")
    }
    assert approval_routes == {
        ("/ui/approvals/badge", frozenset({"GET"})),
        ("/ui/approvals/list", frozenset({"GET"})),
        ("/ui/approvals", frozenset({"GET"})),
        ("/ui/approvals/{request_id}", frozenset({"GET"})),
        # The script block's page links of a long ``linux.script.run`` script.
        ("/ui/approvals/{request_id}/script", frozenset({"GET"})),
        ("/ui/approvals/{request_id}/approve", frozenset({"POST"})),
        ("/ui/approvals/{request_id}/reject", frozenset({"POST"})),
    }


def test_modal_armed_deny_state_states_denial_is_terminal_and_refile() -> None:
    """AC5: the armed Deny confirm copy states the denial is terminal / re-file."""
    body, _ = _render_pending_modal()
    assert 'data-approval-confirm="reject"' in body
    deny_confirm = body.split('data-approval-confirm="reject"')[1].split("</p>")[0]
    assert "terminal" in deny_confirm
    assert "re-file" in deny_confirm


# ---------------------------------------------------------------------------
# params / params_hash never leak (#1827 -- a hard requirement)
# ---------------------------------------------------------------------------


def test_internal_params_never_reach_the_history_view() -> None:
    """The internal params / params_hash columns are never projected to the UI."""
    _seed_tenant(_TENANT_A, "tenant-a")
    # The seed sets params={"flavor": "small"} + params_hash="0"*64.
    _seed_request(tenant_id=_TENANT_A, op_id="op.with.params")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        list_resp = client.get("/ui/approvals/list?tab=all", headers=_HX_HEADERS)
        page_resp = client.get("/ui/approvals")

    for response in (list_resp, page_resp):
        assert response.status_code == 200, response.text
        body = response.text
        assert "flavor" not in body
        assert "params_hash" not in body
        assert "0" * 64 not in body


# ---------------------------------------------------------------------------
# #3692 -- delegated decisions: the approver acted on another human's
# written instruction. The console shows who instructed, their words, and
# the refs; an incomplete trailer block is refused and the row stays pending.
# ---------------------------------------------------------------------------

_DELEGATED_REASON = (
    "Denied after the change review.\n"
    "\n"
    "Instructed-by: lead@example.com\n"
    'Instruction: "deny this one, wrong cluster"\n'
    "Refs: #12, CHG-9"
)


def _post_console_decision(rid: uuid.UUID, action: str, reason: str) -> tuple[str, int]:
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, new_callable=AsyncMock, return_value=_dispatch_result()),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/{action}",
                data={"reason": reason},
                headers={CSRF_HEADER_NAME: csrf},
            )
    return response.text, response.status_code


def test_delegated_reject_renders_delegation_on_outcome_and_detail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A delegated deny shows the delegation on the outcome card and the decided modal."""
    monkeypatch.setenv("YOLO_MODE", "true")
    monkeypatch.setenv("YOLO_MODE_ROBOT_SUB", "robot-sub")
    get_settings.cache_clear()
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)

    body, status_code = _post_console_decision(rid, "reject", _DELEGATED_REASON)

    assert status_code == 200, body
    assert "Request denied" in body
    assert 'data-testid="approval-delegation"' in body
    assert "Instructed by" in body
    assert "lead@example.com" in body
    assert "deny this one, wrong cluster" in body
    assert "#12, CHG-9" in body

    # The decided modal reads the block back off the decision audit row.
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub="op-99")
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            detail = client.get(f"/ui/approvals/{rid}")

    assert detail.status_code == 200, detail.text
    assert 'data-testid="approval-delegation"' in detail.text
    assert "lead@example.com" in detail.text
    assert "deny this one, wrong cluster" in detail.text
    assert "#12, CHG-9" in detail.text


def test_ordinary_decided_modal_has_no_delegation_block() -> None:
    """A decided row with a plain reason renders no delegation block."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)

    body, status_code = _post_console_decision(rid, "reject", "too risky")

    assert status_code == 200, body
    assert 'data-testid="approval-delegation"' not in body


@pytest.mark.parametrize("action", ["approve", "reject"])
def test_delegated_reason_missing_instruction_is_refused_in_modal(action: str) -> None:
    """An ``Instructed-by:`` reason without ``Instruction:`` is a 422 banner; row stays pending."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)

    body, status_code = _post_console_decision(
        rid, action, "ok\n\nInstructed-by: lead@example.com\nRefs: #12"
    )

    assert status_code == 200, body
    assert "422" in body
    assert "Instruction" in body
    assert "Request approved" not in body
    assert "Request denied" not in body
    assert _request_status(rid) == ApprovalRequestStatus.PENDING.value


@pytest.mark.parametrize("action", ["approve", "reject"])
def test_delegated_decision_on_production_is_refused_in_modal(action: str) -> None:
    """#3693: setting off, a valid delegated decision is a 403 banner; row stays pending."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)

    body, status_code = _post_console_decision(rid, action, _DELEGATED_REASON)

    assert status_code == 200, body
    assert "403" in body
    assert "someone else&#39;s instruction" in body
    assert "Request approved" not in body
    assert "Request denied" not in body
    assert _request_status(rid) == ApprovalRequestStatus.PENDING.value


def test_pending_modal_reason_field_is_multiline() -> None:
    """The shared reason field is a textarea, so a pasted trailer keeps its line breaks.

    A single-line text input joins the ``Instructed-by:`` / ``Instruction:`` /
    ``Refs:`` lines on paste, and the parser then records an ordinary reason
    with no delegation. Both confirm forms must still pull the field by id.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 200, response.text
    body = response.text
    before, after = body.split('id="meho-approval-reason"')
    assert before.rsplit("<", 1)[1].strip().startswith("textarea")
    reason_field = after.split(">")[0]
    assert 'name="reason"' in reason_field
    assert 'maxlength="2000"' in reason_field
    assert all('name="reason"' not in tag.split(">")[0] for tag in body.split("<input")[1:])
    assert body.count('hx-include="#meho-approval-reason"') == 2


# ---------------------------------------------------------------------------
# Approved, but the run failed (#3543)
# ---------------------------------------------------------------------------

_RUN_AUDIT_ID = "44444444-4444-4444-4444-444444444444"

#: The stored envelope of a run that a connector error ended.
_FAILED_ENVELOPE: dict[str, object] = {
    "status": "error",
    "op_id": "vsphere.vm.create",
    "error": "connector_error: RuntimeError",
    "duration_ms": 7.0,
    "audit_id": _RUN_AUDIT_ID,
    "extras": {"error_code": "connector_error", "exception_message": "secret detail"},
}


def _seed_ran_request(*, op_id: str, resume_result: dict[str, object]) -> uuid.UUID:
    return _seed_request(
        tenant_id=_TENANT_A,
        op_id=op_id,
        status_value=ApprovalRequestStatus.APPROVED.value,
        reviewed_by=_REVIEWER_SUB,
        decided_at=datetime(2026, 6, 16, 9, 0, tzinfo=UTC),
        resumed_at=datetime(2026, 6, 16, 9, 0, 1, tzinfo=UTC),
        resume_result=resume_result,
    )


def test_history_tells_a_failed_run_from_a_run_that_landed() -> None:
    """The Approved tab shows a run badge next to the ``approved`` pill."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_ran_request(op_id="failed.op", resume_result=_FAILED_ENVELOPE)
    _seed_ran_request(op_id="landed.op", resume_result={"status": "ok", "op_id": "landed.op"})
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list?tab=approved", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-result-state="failed"' in body
    assert "run failed" in body
    assert 'data-result-state="executed"' in body
    assert "ran OK" in body


def test_detail_modal_renders_the_failed_run() -> None:
    """The decided modal names the failed run, its error code and audit row."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_ran_request(op_id="failed.op", resume_result=_FAILED_ENVELOPE)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-testid="approval-outcome"' in body
    assert "alert-error" in body
    assert "did not succeed" in body
    assert "connector_error" in body
    assert f'href="/ui/audit?audit_id={_RUN_AUDIT_ID}"' in body
    # The free-text error detail stays on the owner-only /result read.
    assert "secret detail" not in body


#: The stored envelope of a run MEHO refused because it was updated (#5030).
_RELEASE_REFUSED_ENVELOPE: dict[str, object] = {
    "status": "denied",
    "op_id": "vsphere.vm.create",
    "error": "release_changed_while_waiting: MEHO was updated after this request was made.",
    "duration_ms": 0.0,
    "audit_id": _RUN_AUDIT_ID,
    "extras": {
        "error_code": "release_changed_while_waiting",
        "request_release": "feedfacefeedfacefeedfacefeedfacefeedface",
        "running_release": "0123456789abcdef0123456789abcdef01234567",
    },
}


def test_detail_modal_release_refusal_says_the_run_did_not_happen() -> None:
    """A run MEHO refused because it was updated is not described as a run (#5030).

    The stored refusal reads as ``result_state = "failed"`` like any other
    failed run, but nothing ran and the vendor got no call. The banner must
    say MEHO was updated, the operation did not run, and the requester must
    ask again, not "the approved operation ran".
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_ran_request(op_id="refused.op", resume_result=_RELEASE_REFUSED_ENVELOPE)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-testid="approval-run-refused"' in body
    assert "MEHO was updated after this request was made" in body
    assert "The operation did not run." in body
    assert "The requester must ask again." in body
    assert "The approved operation ran" not in body
    assert "did not succeed" not in body
    # The outcome block still names the error code and the audit row.
    assert 'data-result-state="failed"' in body
    assert "release_changed_while_waiting" in body
    assert f'href="/ui/audit?audit_id={_RUN_AUDIT_ID}"' in body


def test_approve_refused_by_release_change_says_nothing_ran() -> None:
    """An approve that MEHO refuses because it was updated does not say the run failed (#5030)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    refused = {
        "status": "denied",
        "op_id": "vsphere.vm.create",
        "audit_id": _RUN_AUDIT_ID,
        "extras": {"error_code": "release_changed_while_waiting"},
    }

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, AsyncMock(return_value=refused)),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/approve",
                data={"reason": "looks safe"},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    body = response.text
    assert "Approved, but MEHO did not run it" in body
    assert "The operation did not run." in body
    assert "Approved, but the run failed" not in body
    assert "was approved and ran" not in body
    assert "Request approved" not in body
    assert "release_changed_while_waiting" in body
    assert f'href="/ui/audit?audit_id={_RUN_AUDIT_ID}"' in body


#: The stored envelope of a run MEHO refused because the target changed.
_TARGET_REFUSED_ENVELOPE: dict[str, object] = {
    "status": "denied",
    "op_id": "vsphere.vm.create",
    "error": "target_changed_since_approval: the target changed.",
    "duration_ms": 0.0,
    "audit_id": _RUN_AUDIT_ID,
    "extras": {
        "error_code": "target_changed_since_approval",
        "target_id": "11111111-1111-1111-1111-111111111111",
    },
}


def test_detail_modal_target_refusal_says_the_run_did_not_happen() -> None:
    """A run MEHO refused because the target changed is not described as a run."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_ran_request(op_id="refused.op", resume_result=_TARGET_REFUSED_ENVELOPE)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-testid="approval-run-refused"' in body
    assert 'data-error-code="target_changed_since_approval"' in body
    assert "The connection settings of the target changed" in body
    assert "The operation did not run." in body
    assert "The requester must ask again." in body
    assert "The approved operation ran" not in body
    assert "did not succeed" not in body
    assert 'data-result-state="failed"' in body
    assert f'href="/ui/audit?audit_id={_RUN_AUDIT_ID}"' in body


def test_approve_refused_by_target_gone_says_nothing_ran() -> None:
    """An approve MEHO refuses because the target is gone does not say the run failed."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    refused = {
        "status": "denied",
        "op_id": "vsphere.vm.create",
        "audit_id": _RUN_AUDIT_ID,
        "extras": {"error_code": "target_gone_since_approval"},
    }

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, AsyncMock(return_value=refused)),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/approve",
                data={"reason": "looks safe"},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    body = response.text
    assert "Approved, but MEHO did not run it" in body
    assert "The target of this request no longer exists" in body
    assert "The operation did not run." in body
    assert "Approved, but the run failed" not in body
    assert "was approved and ran" not in body
    assert "Request approved" not in body
    assert "target_gone_since_approval" in body
    assert f'href="/ui/audit?audit_id={_RUN_AUDIT_ID}"' in body


def test_approve_whose_run_fails_shows_a_failed_card() -> None:
    """An approve whose run errors does not render the plain success card."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    failed = {
        "status": "error",
        "op_id": "vsphere.vm.create",
        "audit_id": _RUN_AUDIT_ID,
        "extras": {"error_code": "connector_vault_forbidden"},
    }

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, AsyncMock(return_value=failed)),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/approve",
                data={"reason": "looks safe"},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    body = response.text
    assert "Approved, but the run failed" in body
    assert "Request approved" not in body
    assert "connector_vault_forbidden" in body
    assert f'href="/ui/audit?audit_id={_RUN_AUDIT_ID}"' in body


def _post_approve_with_resume(rid: uuid.UUID, resume_mock: AsyncMock) -> str:
    """Approve *rid* in the console with *resume_mock* as the resume; return the card."""
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, resume_mock),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/approve",
                data={"reason": "looks safe"},
                headers={CSRF_HEADER_NAME: csrf},
            )
    assert response.status_code == 200, response.text
    return response.text


def _resume_lost_to(rid: uuid.UUID, stored: object | None) -> AsyncMock:
    """A resume that loses the run claim to another caller.

    Plays the waiting requester: before the console's resume answers
    ``already_resumed``, it takes the claim and, when *stored* is given,
    records that result on the row, as the agent waiter does.
    """

    async def _lose(**_: object) -> object:
        assert await claim_resume(rid)
        if stored is not None:
            await persist_resume_result(rid, stored, parked_op_id="vsphere.vm.create")
        return result_already_resumed("vsphere.vm.create", rid, 1.0)

    return AsyncMock(side_effect=_lose)


def test_approve_already_resumed_elsewhere_says_the_run_is_still_going() -> None:
    """Another resumer won the run claim and no result is stored yet.

    The card must not say the operation was re-dispatched: it says the run
    is still going and where its result will show.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)

    body = _post_approve_with_resume(rid, _resume_lost_to(rid, None))

    assert 'data-testid="approval-run-started"' in body
    assert "Approved, the run is still going" in body
    assert "Request approved" not in body
    assert "re-dispatched" not in body
    assert "the run failed" not in body
    assert 'data-testid="approval-outcome"' not in body


def test_approve_already_resumed_by_a_target_refusal_says_nothing_ran() -> None:
    """The waiting requester recorded a target refusal before the console resumed.

    The console's resume loses the claim and answers ``already_resumed``.
    The card reads the stored result off the row and says MEHO did not run
    the operation and why, instead of "Request approved".
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    refusal = result_target_gone_since_approval(
        "vsphere.vm.create", approval_request_id=rid, target_id=uuid.uuid4()
    ).model_copy(update={"audit_id": uuid.UUID(_RUN_AUDIT_ID)})

    body = _post_approve_with_resume(rid, _resume_lost_to(rid, refusal))

    assert "Approved, but MEHO did not run it" in body
    assert 'data-testid="approval-run-refused"' in body
    assert "The target of this request no longer exists" in body
    assert "The operation did not run." in body
    assert "target_gone_since_approval" in body
    assert f'href="/ui/audit?audit_id={_RUN_AUDIT_ID}"' in body
    assert "Request approved" not in body
    assert "re-dispatched" not in body
    assert "Approved, but the run failed" not in body


def test_approve_already_resumed_elsewhere_and_landed_shows_the_approved_card() -> None:
    """The waiting requester ran the operation and it landed: a plain approved card."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    landed = {"status": "ok", "op_id": "vsphere.vm.create", "result": {"vm": "vm-1"}}

    body = _post_approve_with_resume(rid, _resume_lost_to(rid, landed))

    assert "Request approved" in body
    assert "the run failed" not in body
    assert 'data-testid="approval-run-started"' not in body
    assert 'data-testid="approval-outcome"' not in body


# ---------------------------------------------------------------------------
# The next step a failed multi-step operation names (#5377)
# ---------------------------------------------------------------------------

_CDROM_OP_ID = "vmware.composite.vm.device.cdrom"
_CDROM_GUIDANCE = (
    "The change did not answer in time and may still run (vCenter tasks: task-7). "
    "Do not start it again yet. The VM waits on question _vmx1: show it to the user "
    "and answer it with vmware.vm.question.answer."
)

#: The stored envelope of a CD-ROM change that timed out while the VM waits on a
#: question, with the guidance stamp the approval store writes (#5377).
_RESULT_UNKNOWN_ENVELOPE: dict[str, object] = {
    "status": "error",
    "op_id": _CDROM_OP_ID,
    "error": "result_unknown: the device change timed out; its result is unknown",
    "duration_ms": 30175.0,
    "audit_id": _RUN_AUDIT_ID,
    "extras": {"error_code": "result_unknown", "approval_guidance": _CDROM_GUIDANCE},
    "result": {
        "status": "result_unknown",
        "vm_question": {"id": "_vmx1", "text": "The guest has locked the CD-ROM door."},
        "guidance": _CDROM_GUIDANCE,
    },
}

#: A VM resize result an older MEHO stored, before the guidance stamp existed:
#: the body's ``guidance`` carries vendor error text, and there is no stamp.
_OLD_PARTIAL_ENVELOPE: dict[str, object] = {
    "status": "error",
    "op_id": "vmware.composite.vm.resize",
    "error": "partial: CPU applied; memory update failed",
    "duration_ms": 900.0,
    "audit_id": _RUN_AUDIT_ID,
    "extras": {"error_code": "partial"},
    "result": {
        "status": "partial",
        "guidance": "CPU applied; memory update failed: 500 at https://vc.example/api/vcenter/vm",
    },
}


def test_detail_modal_shows_the_next_step_of_a_failed_run() -> None:
    """The decided modal shows the guidance line, also to a later reader (#5377)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_ran_request(op_id=_CDROM_OP_ID, resume_result=_RESULT_UNKNOWN_ENVELOPE)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-testid="approval-guidance"' in body
    assert "The VM waits on question _vmx1" in body
    assert "result_unknown" in body
    # The question text from vCenter stays on the owner-only /result read.
    assert "locked the CD-ROM door" not in body


def test_detail_modal_of_a_result_stored_before_the_stamp_has_no_next_step() -> None:
    """Regression: an older stored result never shows its body text as the next step."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_ran_request(op_id="vmware.composite.vm.resize", resume_result=_OLD_PARTIAL_ENVELOPE)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert "partial" in body
    assert 'data-testid="approval-guidance"' not in body
    assert "vc.example" not in body


def test_detail_modal_of_a_plain_failed_run_has_no_next_step() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_ran_request(op_id="failed.op", resume_result=_FAILED_ENVELOPE)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    assert 'data-testid="approval-guidance"' not in response.text


def test_approve_card_shows_the_next_step_of_a_failed_run() -> None:
    """The card after an approve shows the guidance of the run it just started (#5377)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, op_id=_CDROM_OP_ID, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    failed = {
        "status": "error",
        "op_id": _CDROM_OP_ID,
        "audit_id": _RUN_AUDIT_ID,
        "extras": {"error_code": "result_unknown"},
        "result": _RESULT_UNKNOWN_ENVELOPE["result"],
    }

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, AsyncMock(return_value=failed)),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/approve",
                data={"reason": "looks safe"},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    body = response.text
    assert "Approved, but the run failed" in body
    assert 'data-testid="approval-guidance"' in body
    assert "The VM waits on question _vmx1" in body
    assert "locked the CD-ROM door" not in body


# ---------------------------------------------------------------------------
# #3596 -- oldest-first + "step k of N" for a change ticket's pending chain,
# and one more confirm before approving a later step out of order.
# ---------------------------------------------------------------------------

_CHAIN_REF = "gh:evoila/meho#7"


def _seed_chain() -> list[uuid.UUID]:
    """Seed three pending steps under one change ticket plus an unrelated
    request that is newer than all of them; return the step ids, oldest first.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    base = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    steps = [
        _seed_request(
            tenant_id=_TENANT_A,
            op_id=f"chain.step{n}",
            work_ref=_CHAIN_REF,
            created_at=base + timedelta(minutes=n),
        )
        for n in (1, 2, 3)
    ]
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="unrelated.op",
        created_at=base + timedelta(hours=1),
    )
    return steps


def _positions(body: str, *markers: str) -> list[int]:
    return [body.index(marker) for marker in markers]


def test_panel_lists_newest_first_even_with_a_chain() -> None:
    """The bell panel stays newest first when a change ticket has pending
    steps, so a new request shows at the top; each step keeps its
    "Step k of N" badge."""
    _seed_chain()
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    unrelated, third, second, first = _positions(
        body, "unrelated.op", "chain.step3", "chain.step2", "chain.step1"
    )
    assert unrelated < third < second < first
    assert "Step 1 of 3" in body
    assert "Step 2 of 3" in body
    assert "Step 3 of 3" in body
    # The unrelated request has no step.
    assert body.count("data-approval-chain-step=") == 3


def test_panel_stays_newest_first_without_a_chain() -> None:
    """With no change ticket holding two pending requests, nothing changes."""
    _seed_tenant(_TENANT_A, "tenant-a")
    base = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    _seed_request(tenant_id=_TENANT_A, op_id="older.op", work_ref=_CHAIN_REF, created_at=base)
    _seed_request(tenant_id=_TENANT_A, op_id="newer.op", created_at=base + timedelta(minutes=5))
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals", headers=_HX_HEADERS)

    body = response.text
    newer, older = _positions(body, "newer.op", "older.op")
    assert newer < older
    assert "data-approval-chain-step=" not in body


def test_pending_tab_lists_newest_first_by_default_even_with_a_chain() -> None:
    """The unfiltered Pending tab stays newest first when a change ticket
    has pending steps; the steps keep their numbers and the toggle shows
    newest as the active order."""
    _seed_chain()
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals")

    assert response.status_code == 200, response.text
    body = response.text
    unrelated, third, second, first = _positions(
        body, "unrelated.op", "chain.step3", "chain.step2", "chain.step1"
    )
    assert unrelated < third < second < first
    assert "Step 2 of 3" in body
    assert 'aria-pressed="true"' in _opening_tag(body, 'data-approval-order="newest"')
    assert 'aria-pressed="false"' in _opening_tag(body, 'data-approval-order="oldest"')


def test_pending_tab_blank_ticket_filter_stays_newest_first() -> None:
    """A blank or space-only ticket box is no filter: newest first."""
    _seed_chain()
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        bodies = [
            client.get(f"/ui/approvals/list?tab=pending&work_ref={value}", headers=_HX_HEADERS)
            for value in ("", "%20%20")
        ]

    for response in bodies:
        assert response.status_code == 200, response.text
        unrelated, first = _positions(response.text, "unrelated.op", "chain.step1")
        assert unrelated < first


def test_pending_tab_filtered_to_a_chain_lists_oldest_first() -> None:
    """Filtered to a change ticket with two or more pending steps, the
    Pending tab reads the steps oldest first."""
    _seed_chain()
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals", params={"work_ref": _CHAIN_REF})

    assert response.status_code == 200, response.text
    body = response.text
    first, second, third = _positions(body, "chain.step1", "chain.step2", "chain.step3")
    assert first < second < third
    assert "unrelated.op" not in body
    assert 'aria-pressed="true"' in _opening_tag(body, 'data-approval-order="oldest"')


def test_pending_tab_filtered_to_a_chain_can_pick_newest_first() -> None:
    """``order=newest`` wins over the oldest-first default of a ticket filter."""
    _seed_chain()
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals", params={"work_ref": _CHAIN_REF, "order": "newest"})

    assert response.status_code == 200, response.text
    body = response.text
    third, second, first = _positions(body, "chain.step3", "chain.step2", "chain.step1")
    assert third < second < first
    assert 'aria-pressed="true"' in _opening_tag(body, 'data-approval-order="newest"')


def test_pending_tab_filtered_to_a_lone_request_stays_newest_first() -> None:
    """A ticket filter with one pending request has no chain: newest first."""
    _seed_tenant(_TENANT_A, "tenant-a")
    base = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    _seed_request(tenant_id=_TENANT_A, op_id="lone.op", work_ref=_CHAIN_REF, created_at=base)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals", params={"work_ref": _CHAIN_REF})

    assert response.status_code == 200, response.text
    body = response.text
    assert "lone.op" in body
    assert 'aria-pressed="true"' in _opening_tag(body, 'data-approval-order="newest"')


def test_pending_tab_unfiltered_can_pick_oldest_first() -> None:
    """``order=oldest`` still works on the unfiltered Pending tab."""
    _seed_chain()
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals", params={"order": "oldest"})

    assert response.status_code == 200, response.text
    body = response.text
    first, second, third, unrelated = _positions(
        body, "chain.step1", "chain.step2", "chain.step3", "unrelated.op"
    )
    assert first < second < third < unrelated
    assert 'aria-pressed="true"' in _opening_tag(body, 'data-approval-order="oldest"')


def test_other_tenant_chain_does_not_change_the_order() -> None:
    """Tenant B's pending chain under the same ticket id never shows in, or
    reorders, tenant A's panel or Pending tab, filtered or not."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    base = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    for n in (1, 2):
        _seed_request(
            tenant_id=_TENANT_B,
            op_id=f"other.step{n}",
            work_ref=_CHAIN_REF,
            created_at=base + timedelta(minutes=n),
        )
    _seed_request(tenant_id=_TENANT_A, op_id="a.older", work_ref=_CHAIN_REF, created_at=base)
    _seed_request(tenant_id=_TENANT_A, op_id="a.newer", created_at=base + timedelta(hours=1))
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        panel = client.get("/ui/approvals", headers=_HX_HEADERS)
        page = client.get("/ui/approvals")
        filtered = client.get("/ui/approvals", params={"work_ref": _CHAIN_REF})

    for response in (panel, page):
        assert response.status_code == 200, response.text
        newer, older = _positions(response.text, "a.newer", "a.older")
        assert newer < older
    assert filtered.status_code == 200, filtered.text
    assert "a.older" in filtered.text
    assert 'aria-pressed="true"' in _opening_tag(filtered.text, 'data-approval-order="newest"')
    for response in (panel, page, filtered):
        assert "other.step" not in response.text
        assert "data-approval-chain-step=" not in response.text


def test_history_toggle_can_pick_newest_first() -> None:
    """The explicit toggle wins over the default on the Pending tab."""
    _seed_chain()
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list?tab=pending&order=newest", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    unrelated, third, first = _positions(body, "unrelated.op", "chain.step3", "chain.step1")
    assert unrelated < third < first
    assert 'aria-pressed="true"' in _opening_tag(body, 'data-approval-order="newest"')
    # The live refresh keeps the operator's choice.
    assert 'hx-get="/ui/approvals/list?tab=pending&order=newest"' in body


def test_history_toggle_can_pick_oldest_first_on_a_decided_tab() -> None:
    """The All tab is newest first by default; ``order=oldest`` flips it."""
    _seed_chain()
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        default = client.get("/ui/approvals/list?tab=all", headers=_HX_HEADERS).text
        oldest = client.get("/ui/approvals/list?tab=all&order=oldest", headers=_HX_HEADERS).text

    unrelated, first = _positions(default, "unrelated.op", "chain.step1")
    assert unrelated < first
    first, unrelated = _positions(oldest, "chain.step1", "unrelated.op")
    assert first < unrelated


def test_history_load_more_keeps_the_order() -> None:
    """The pager's "Load more" URL carries the order of the first page."""
    _seed_tenant(_TENANT_A, "tenant-a")
    base = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    for n in range(26):
        _seed_request(tenant_id=_TENANT_A, op_id=f"op{n}", created_at=base + timedelta(minutes=n))
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list?tab=pending&order=oldest", headers=_HX_HEADERS)

    assert "/ui/approvals/list?tab=pending&order=oldest&offset=25&partial=rows" in response.text


def test_history_unknown_order_is_422() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list?order=random", headers=_HX_HEADERS)

    assert response.status_code == 422


def _render_chain_modal(request_id: uuid.UUID) -> str:
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{request_id}")
    assert response.status_code == 200, response.text
    return response.text


def test_modal_out_of_order_step_needs_one_more_confirm() -> None:
    """Opening step 2 directly (as a deep link does) names the step and puts
    one more confirm in front of the approve confirm."""
    steps = _seed_chain()

    body = _render_chain_modal(steps[1])

    assert 'data-approval-chain-step="2"' in body
    assert "2 of 3" in body
    # The group link opens the oldest-first Pending view for this ticket.
    link = _opening_tag(body, "data-approval-chain-link")
    assert 'href="/ui/approvals?tab=pending&order=oldest&work_ref=gh%3Aevoila/meho%237"' in link
    # The Approve armer goes to the extra confirm, not straight to approve.
    armer = _opening_tag(body, 'data-action="approve"')
    assert "armed = 'approve-early'" in armer
    early = body.split('data-approval-confirm="out-of-order"')[1].split("</p>")[0]
    assert "step 2 of 3" in early
    assert "before the earlier steps" in early
    assert "cannot be un-approved" in early
    # Only the extra confirm's button moves on to the approve confirm.
    assert "armed = 'approve'" in _opening_tag(body, 'data-confirm="out-of-order"')
    assert "data-approval-out-of-order" in body


def test_modal_first_step_has_no_extra_confirm() -> None:
    """Step 1 is the oldest waiting step: the normal approve flow applies."""
    steps = _seed_chain()

    body = _render_chain_modal(steps[0])

    assert 'data-approval-chain-step="1"' in body
    assert "armed = 'approve'" in _opening_tag(body, 'data-action="approve"')
    assert 'data-approval-confirm="out-of-order"' not in body
    assert "data-approval-out-of-order" not in body


def test_modal_step_numbers_move_up_once_an_earlier_step_ran() -> None:
    """Step numbers count pending requests only: once step 1 has been
    approved and has run, the old step 2 is the oldest waiting step and the
    normal approve flow applies.

    The earlier step here ran OK. That is the one finished state that takes
    nothing away from the steps after it -- see the tests below for the
    states that do.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    base = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.step1",
        work_ref=_CHAIN_REF,
        status_value=ApprovalRequestStatus.APPROVED.value,
        reviewed_by=_REVIEWER_SUB,
        resumed_at=base,
        resume_result={"status": "ok"},
        created_at=base,
    )
    second = _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.step2",
        work_ref=_CHAIN_REF,
        created_at=base + timedelta(minutes=1),
    )
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.step3",
        work_ref=_CHAIN_REF,
        created_at=base + timedelta(minutes=2),
    )

    body = _render_chain_modal(second)

    assert 'data-approval-chain-step="1"' in body
    assert "1 of 2" in body
    assert 'data-approval-confirm="out-of-order"' not in body
    assert "data-approval-chain-blocked" not in body
    assert "armed = 'approve'" in _opening_tag(body, 'data-action="approve"')


# ---------------------------------------------------------------------------
# An earlier step of the change ticket did not run
# ---------------------------------------------------------------------------
#
# The incident behind this: a chain was parked as separate requests under one
# change ticket, and an approver working the plain list approved a dependant
# after its prerequisite had already been refused. The step numbers cannot
# carry that warning -- a refused request is not pending, so it leaves them
# and the dependant is numbered step 1, the one number that reads as "nothing
# earlier to worry about". These tests are the reverse-order case end to end.


def _seed_broken_chain(
    *,
    status_value: str = ApprovalRequestStatus.REJECTED.value,
    resumed_at: datetime | None = None,
    resume_result: dict[str, object] | None = None,
) -> uuid.UUID:
    """One finished step that did not run OK, then one pending step after it.

    Deliberately only one pending request: the step numbers are drawn only
    for a ticket with two or more of them, so this ticket gets none at all,
    and the warning is the only thing that can speak.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    base = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.writesecret",
        work_ref=_CHAIN_REF,
        status_value=status_value,
        reviewed_by=_REVIEWER_SUB if status_value != "withdrawn" else None,
        decided_at=base,
        resumed_at=resumed_at,
        resume_result=resume_result,
        created_at=base,
    )
    return _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.readsecret",
        work_ref=_CHAIN_REF,
        created_at=base + timedelta(minutes=1),
    )


def test_modal_of_a_step_after_a_refused_one_asks_one_more_time() -> None:
    """The dependant of a refused step: the approver is told before deciding.

    Without this the modal shows nothing at all -- the ticket has one
    pending request, so there are no step numbers, and the plain approve
    confirm is one click away from dispatching the operation.
    """
    dependant = _seed_broken_chain()

    body = _render_chain_modal(dependant)

    # The consequence banner names the earlier step and what happened to it.
    assert 'data-approval-chain-blocked="rejected"' in body
    assert "chain.writesecret" in body
    assert "was rejected, so it never ran" in body
    # Approve arms the extra confirm, not the plain one.
    assert "armed = 'approve-early'" in _opening_tag(body, 'data-action="approve"')
    blocked = body.split('data-approval-confirm="blocked-step"')[1].split("</p>")[0]
    assert "cannot be un-approved" in blocked
    # Only the second click reaches the normal approve confirm.
    assert "armed = 'approve'" in _opening_tag(body, 'data-confirm="out-of-order"')


def test_modal_of_a_step_after_a_failed_run_asks_one_more_time() -> None:
    """Approved and dispatched is not the same as "it worked"."""
    dependant = _seed_broken_chain(
        status_value=ApprovalRequestStatus.APPROVED.value,
        resumed_at=datetime(2026, 6, 1, 9, 0, tzinfo=UTC),
        resume_result={"status": "error", "error": "connect failed"},
    )

    body = _render_chain_modal(dependant)

    assert 'data-approval-chain-blocked="failed"' in body
    assert "its run did not end OK" in body
    assert "armed = 'approve-early'" in _opening_tag(body, 'data-action="approve"')


def test_modal_names_a_waiting_step_and_a_broken_one_together() -> None:
    """Both reasons to stop are shown; one click cannot skip either.

    A step can be both out of order (an earlier step still waits) and after
    a step that already failed. The approver reads both before the second
    click, and the single gate means neither can be clicked past.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    base = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.first",
        work_ref=_CHAIN_REF,
        status_value=ApprovalRequestStatus.REJECTED.value,
        reviewed_by=_REVIEWER_SUB,
        created_at=base,
    )
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.second",
        work_ref=_CHAIN_REF,
        created_at=base + timedelta(minutes=1),
    )
    third = _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.third",
        work_ref=_CHAIN_REF,
        created_at=base + timedelta(minutes=2),
    )

    body = _render_chain_modal(third)

    assert 'data-approval-chain-step="2"' in body
    assert 'data-approval-confirm="out-of-order"' in body
    assert 'data-approval-confirm="blocked-step"' in body
    assert "armed = 'approve-early'" in _opening_tag(body, 'data-action="approve"')


def test_the_pending_row_warns_about_the_earlier_step() -> None:
    """The list is where the approver works, so the row says it too."""
    _seed_broken_chain()
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals")

    assert response.status_code == 200, response.text
    assert 'data-approval-chain-blocked="1"' in response.text
    assert "Earlier step did not run" in response.text


def test_the_bell_panel_warns_about_the_earlier_step() -> None:
    """The panel is the surface an approver reaches first."""
    _seed_broken_chain()
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    assert 'data-approval-chain-blocked="rejected"' in response.text
    assert "was rejected, so it never ran" in response.text


def test_a_refreshed_row_keeps_the_step_number_and_the_warning() -> None:
    """The list re-asks for a row on a timer and swaps this answer in.

    A row rendered without the chain would take the step badge and the
    warning off the screen on the next refresh, which is the moment the
    approver is most likely to be reading it.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    base = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.first",
        work_ref=_CHAIN_REF,
        status_value=ApprovalRequestStatus.REJECTED.value,
        reviewed_by=_REVIEWER_SUB,
        created_at=base,
    )
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.second",
        work_ref=_CHAIN_REF,
        created_at=base + timedelta(minutes=1),
    )
    third = _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.third",
        work_ref=_CHAIN_REF,
        created_at=base + timedelta(minutes=2),
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/approvals/{third}/row", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    assert 'data-approval-chain-step="2"' in response.text
    assert 'data-approval-chain-blocked="1"' in response.text


def test_a_healthy_chain_says_nothing_about_a_broken_step() -> None:
    """Every step of a chain that is going fine must stay quiet.

    A warning on a healthy chain would be read past within a day, and then
    it would be read past on the chain that is actually broken.
    """
    _seed_chain()
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        page = client.get("/ui/approvals").text
        panel = client.get("/ui/approvals", headers=_HX_HEADERS).text

    assert "data-approval-chain-blocked" not in page
    assert "data-approval-chain-blocked" not in panel
    assert "Earlier step did not run" not in page


def test_the_row_does_not_claim_a_failed_step_never_ran() -> None:
    """A run that failed may have changed something before it failed.

    "Earlier step did not run" there tells the approver the change is
    still to make, and the obvious next move is to make it again.
    """
    _seed_broken_chain(
        status_value=ApprovalRequestStatus.APPROVED.value,
        resumed_at=datetime(2026, 6, 1, 9, 0, tzinfo=UTC),
        resume_result={"status": "error", "error": "connect failed"},
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        page = client.get("/ui/approvals").text
        panel = client.get("/ui/approvals", headers=_HX_HEADERS).text

    for body in (page, panel):
        assert "Check earlier step" in body
        assert "Earlier step did not run" not in body


def test_the_row_still_says_a_refused_step_never_ran() -> None:
    """The other half: a refusal really does mean it never ran."""
    _seed_broken_chain()
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        page = client.get("/ui/approvals").text

    assert "Earlier step did not run" in page
    assert "Check earlier step" not in page


def test_a_reveal_request_is_not_told_it_runs_at_once() -> None:
    """Approving a reveal does not run it: the requester fetching does.

    The warning and the extra confirm both describe what the click does,
    so both have to carry the real timing or the approver is told the
    wrong consequence.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    base = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.writesecret",
        work_ref=_CHAIN_REF,
        status_value=ApprovalRequestStatus.REJECTED.value,
        reviewed_by=_REVIEWER_SUB,
        created_at=base,
    )
    reveal = _seed_request(
        tenant_id=_TENANT_A,
        op_id="vault.kv.get",
        work_ref=_CHAIN_REF,
        reveal_secret=True,
        created_at=base + timedelta(minutes=1),
    )

    body = _render_chain_modal(reveal)

    blocked = body.split('data-approval-chain-blocked="rejected"')[1].split("</p>")[0]
    assert "runs at once" not in blocked
    assert "when the requester gets the values" in blocked


def test_the_dialog_opened_from_the_filtered_list_still_warns() -> None:
    """One ticket stored in two forms is one chain on both surfaces.

    The filtered list matches the text as typed; the dialog looks the
    ticket up by the text on its own row. If those disagreed, an approver
    could follow the warning into a dialog offering the ordinary confirm.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    base = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.writesecret",
        work_ref=f" {_CHAIN_REF} ",
        status_value=ApprovalRequestStatus.REJECTED.value,
        reviewed_by=_REVIEWER_SUB,
        created_at=base,
    )
    dependant = _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.readsecret",
        work_ref=_CHAIN_REF,
        created_at=base + timedelta(minutes=1),
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        listed = client.get(
            f"/ui/approvals/list?tab=pending&work_ref={quote(f' {_CHAIN_REF} ')}",
            headers=_HX_HEADERS,
        ).text

    assert "data-approval-chain-blocked" in listed, "the filtered list lost the warning"
    assert "data-approval-chain-blocked" in _render_chain_modal(dependant), (
        "the warning on the list does not survive opening the request"
    )


def test_another_tenants_refused_step_does_not_warn() -> None:
    """The same change-ticket text in another tenant is another chain."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    base = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    _seed_request(
        tenant_id=_TENANT_B,
        op_id="other.tenant.step",
        work_ref=_CHAIN_REF,
        status_value=ApprovalRequestStatus.REJECTED.value,
        reviewed_by=_REVIEWER_SUB,
        created_at=base,
    )
    mine = _seed_request(
        tenant_id=_TENANT_A,
        op_id="chain.mine",
        work_ref=_CHAIN_REF,
        created_at=base + timedelta(minutes=1),
    )

    body = _render_chain_modal(mine)

    assert "data-approval-chain-blocked" not in body
    assert "other.tenant.step" not in body


# ---------------------------------------------------------------------------
# Approved, but MEHO does not know if the change happened (#5025)
# ---------------------------------------------------------------------------

#: The stored envelope of a run whose audit write failed after the change ran.
_UNCERTAIN_ENVELOPE: dict[str, object] = {
    "status": "error",
    "op_id": "vsphere.vm.create",
    "error": "audit_commit_failed: the operation ran, but MEHO could not save its audit record.",
    "duration_ms": 7.0,
    "audit_id": None,
    "extras": {
        "error_code": "audit_commit_failed",
        "execution_outcome": "uncertain",
        "retry": False,
    },
}


def test_history_shows_an_uncertain_run_not_a_failed_one() -> None:
    """The Approved tab badge says the outcome is unknown, and a real error still says failed."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_ran_request(op_id="uncertain.op", resume_result=_UNCERTAIN_ENVELOPE)
    _seed_ran_request(op_id="failed.op", resume_result=_FAILED_ENVELOPE)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list?tab=approved", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-result-state="uncertain"' in body
    assert "outcome unknown" in body
    assert 'data-result-state="failed"' in body
    assert "run failed" in body


def test_detail_modal_renders_the_uncertain_run() -> None:
    """The decided modal gives the advice, and never says the run failed."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_ran_request(op_id="uncertain.op", resume_result=_UNCERTAIN_ENVELOPE)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert 'data-testid="approval-run-uncertain"' in body
    assert body.count("Do not run it again. Check the target first.") == 1
    assert 'data-testid="approval-guidance"' not in body
    assert "alert-warning" in body
    assert "did not succeed" not in body
    assert "run failed" not in body
    assert "alert-error" not in body


def test_approve_whose_outcome_is_unknown_shows_an_uncertain_card() -> None:
    """An approve whose audit write failed says the outcome is unknown, not failed."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    uncertain = {
        "status": "error",
        "op_id": "vsphere.vm.create",
        "audit_id": None,
        "extras": {
            "error_code": "audit_commit_failed",
            "execution_outcome": "uncertain",
            "retry": False,
        },
    }

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME_DISPATCH, AsyncMock(return_value=uncertain)),
        ):
            response = client.post(
                f"/ui/approvals/{rid}/approve",
                data={"reason": "looks safe"},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    body = response.text
    assert "Approved, but the outcome is unknown" in body
    assert "Do not run it again." in body
    assert "Approved, but the run failed" not in body
    assert "did not succeed" not in body
    assert "Request approved" not in body


# ---------------------------------------------------------------------------
# New requests appear without a reload (#6932)
# ---------------------------------------------------------------------------


def _new_notice_baseline(body: str) -> int | None:
    """The ``data-baseline`` of the list's new-requests line, or None without one."""
    match = re.search(r"<div hidden data-approvals-new-notice[^>]*>", body)
    assert match is not None, "the list has no new-requests line"
    baseline = re.search(r'data-baseline="(\d+)"', match.group(0))
    return int(baseline.group(1)) if baseline else None


def _badge_count_of(body: str) -> int:
    match = re.search(r'data-pending-count="(\d+)"', body)
    assert match is not None
    return int(match.group(1))


def test_list_baseline_is_the_bell_count_for_the_same_session() -> None:
    """The Pending list carries the bell's count as ``data-baseline``."""
    tabs = ("pending",)
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="pending.one")
    _seed_request(tenant_id=_TENANT_A, op_id="pending.two")
    _seed_request(tenant_id=_TENANT_A, op_id="own.request", principal_sub=_REVIEWER_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A)

    with (
        respx.mock(assert_all_called=False),
        patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
    ):
        client = _authenticated_client(session_id)
        badge = _badge_count_of(client.get("/ui/approvals/badge", headers=_HX_HEADERS).text)
        bodies = [
            client.get(f"/ui/approvals/list?tab={tab}", headers=_HX_HEADERS).text for tab in tabs
        ]
        bodies.append(client.get(f"/ui/approvals?tab={tabs[-1]}").text)

    assert badge == 3
    for body in bodies:
        assert _new_notice_baseline(body) == badge
        # "Show" fetches the same list a tab does; nothing is polled for it.
        assert body.count('hx-trigger="meho:approval-bump from:body, meho:approval-decided') == 1


def test_other_views_have_no_new_requests_line() -> None:
    """Decided tabs, and the "Load more" rows get no new-requests line."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="pending.op")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        approved = client.get("/ui/approvals/list?tab=approved", headers=_HX_HEADERS)
        rows = client.get("/ui/approvals/list?tab=pending&partial=rows", headers=_HX_HEADERS)

    assert "data-approvals-new-notice" not in approved.text
    assert "data-approvals-new-notice" not in rows.text


def test_bell_script_shows_the_line_from_the_polled_count_only() -> None:
    """The script reads the badge swap; it adds no timer, no request and no count."""
    script = (static_root_dir() / "src" / "app" / "approvals-bell.js").read_text(encoding="utf-8")
    assert script.count("setInterval(") == 1
    assert "htmx:afterSwap" in script
    assert "data-approvals-new-notice" in script
    # The starting count comes from the server; the script never sets one.
    assert re.search(r"dataset\.baseline\s*=[^=]", script) is None
    for request_marker in ("fetch(", "XMLHttpRequest", "htmx.ajax", "hx-get"):
        assert request_marker not in script.split("// Show the new-requests line", 1)[1]


# ---------------------------------------------------------------------------
# What a request is, not only what it is called (P5.1)
# ---------------------------------------------------------------------------


def _seed_descriptor(
    *,
    tenant_id: uuid.UUID | None,
    op_id: str,
    connector_id: str = "vsphere-1.x",
    summary: str | None = None,
    description: str | None = None,
    custom_description: str | None = None,
) -> None:
    """Insert the catalogue row a resolved operation name comes from.

    The triple is derived from ``connector_id`` rather than written out, so
    a seed cannot drift from the parse the lookup actually performs.
    """
    product, version, impl_id = parse_connector_id(connector_id)

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                EndpointDescriptor(
                    id=uuid.uuid4(),
                    tenant_id=tenant_id,
                    product=product,
                    version=version,
                    impl_id=impl_id,
                    op_id=op_id,
                    source_kind="typed",
                    summary=summary,
                    description=description,
                    custom_description=custom_description,
                    tags=[],
                    parameter_schema={},
                    safety_level="caution",
                    requires_approval=True,
                    is_enabled=True,
                    needs_reingest=False,
                )
            )

    asyncio.run(_do())


def _history_body(tenant_id: uuid.UUID) -> str:
    session_id = _seed_session_sync(tenant_id=tenant_id)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals/list", headers=_HX_HEADERS)
    assert response.status_code == 200, response.text
    return str(response.text)


def test_a_row_says_what_the_operation_does() -> None:
    """The summary is the headline; the id stays, below it."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_descriptor(
        tenant_id=_TENANT_A, op_id="vsphere.vm.create", summary="Create a virtual machine"
    )
    _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")

    body = _history_body(_TENANT_A)

    assert "Create a virtual machine" in body
    # The id is still reachable -- it is what a person quotes in a ticket.
    assert "vsphere.vm.create" in body
    assert "data-approval-op-summary>" in body


def test_a_row_with_no_catalogue_entry_says_so() -> None:
    """The case a later change breaks silently.

    With no descriptor row there is no name. The row has to say that,
    rather than showing the id in the name's place and leaving an approver
    to read it as one.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="http.get:/unknown")

    body = _history_body(_TENANT_A)

    assert 'data-approval-op-summary="unnamed"' in body
    assert "has no description in the catalogue" in body
    assert "http.get:/unknown" in body


def test_a_name_from_another_tenant_is_not_used() -> None:
    """Resolution is tenant-scoped, so a name cannot cross a tenant."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    _seed_descriptor(
        tenant_id=_TENANT_B, op_id="vsphere.vm.create", summary="Words from the other tenant"
    )
    _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")

    body = _history_body(_TENANT_A)

    assert "Words from the other tenant" not in body
    assert 'data-approval-op-summary="unnamed"' in body


def test_an_operator_written_description_wins_over_the_shipped_summary() -> None:
    """The same preference the audit drawer applies."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_descriptor(
        tenant_id=_TENANT_A,
        op_id="vsphere.vm.create",
        summary="Shipped words",
        custom_description="What we call it here",
    )
    _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")

    body = _history_body(_TENANT_A)

    assert "What we call it here" in body
    assert "Shipped words" not in body


def test_a_change_ticket_with_a_known_shape_becomes_a_link() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, work_ref="gh:evoila/meho#123")

    body = _history_body(_TENANT_A)

    assert "https://github.com/evoila/meho/issues/123" in body
    assert "evoila/meho#123" in body
    # The link carries nothing about where it was clicked from: no referrer
    # policy is set anywhere, so without this the browser default sends
    # this console's origin to the other site on every click.
    link = re.search(r'<a[^>]*href="https://github\.com/evoila/meho/issues/123"[^>]*>', body)
    assert link, "the change-ticket link is gone"
    rel = re.search(r'rel="([^"]*)"', link.group(0))
    assert rel, "the link carries no rel"
    assert set(rel.group(1).split()) >= {"noopener", "noreferrer"}, rel.group(1)


def test_an_opaque_change_ticket_is_shown_as_written() -> None:
    """Never guessed into a URL."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, work_ref="CHG0001234")

    body = _history_body(_TENANT_A)

    region = re.search(r"<span data-approval-work-ref>.*?</span>\s*</span>", body, re.DOTALL)
    assert region, "the change-ticket region is gone"
    assert "CHG0001234" in region.group(0)
    assert "<a" not in region.group(0), "an opaque reference was turned into a link"
    assert "https://github.com/" not in body


def test_another_connectors_words_do_not_describe_this_request() -> None:
    """An op id is unique per connector, not globally.

    Only the registry connector has a ``reset``. The request is the virtual
    machine connector's, so nothing names it -- and the row must say that
    rather than borrow the registry's sentence, which an approver would
    then decide on.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_descriptor(
        tenant_id=_TENANT_A,
        connector_id="harbor-rest-2.x",
        op_id="reset",
        summary="Reset a registry robot account",
    )
    _seed_request(tenant_id=_TENANT_A, op_id="reset", connector_id="vsphere-1.x")

    body = _history_body(_TENANT_A)

    assert "Reset a registry robot account" not in body
    assert 'data-approval-op-summary="unnamed"' in body


def test_two_connectors_with_the_same_op_id_keep_their_own_words() -> None:
    """The positive half: each row carries its own connector's sentence."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_descriptor(
        tenant_id=_TENANT_A,
        connector_id="vsphere-1.x",
        op_id="reset",
        summary="Reset a virtual machine",
    )
    _seed_descriptor(
        tenant_id=_TENANT_A,
        connector_id="harbor-rest-2.x",
        op_id="reset",
        summary="Reset a registry robot account",
    )
    _seed_request(tenant_id=_TENANT_A, op_id="reset", connector_id="vsphere-1.x")
    _seed_request(tenant_id=_TENANT_A, op_id="reset", connector_id="harbor-rest-2.x")

    body = _history_body(_TENANT_A)

    assert "Reset a virtual machine" in body
    assert "Reset a registry robot account" in body


def test_the_tenants_own_row_wins_over_the_built_in_one() -> None:
    """The same rule dispatch applies, so the page cannot describe an
    operation the dispatcher would not run.

    Where a tenant has its own rows for a connector, the built-in rows are
    not used at all -- even one carrying an operator-written description.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_descriptor(
        tenant_id=None,
        connector_id="vsphere-1.x",
        op_id="vsphere.vm.create",
        custom_description="Built-in words",
    )
    _seed_descriptor(
        tenant_id=_TENANT_A,
        connector_id="vsphere-1.x",
        op_id="vsphere.vm.create",
        summary="Words the tenant wrote",
    )
    _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")

    body = _history_body(_TENANT_A)

    assert "Words the tenant wrote" in body
    assert "Built-in words" not in body


def test_an_entry_with_only_a_description_is_still_read() -> None:
    """An imported entry can carry its prose in ``description`` alone.

    Reading only two of the three columns would report an explanation that
    exists as absent.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_descriptor(
        tenant_id=_TENANT_A,
        op_id="vsphere.vm.create",
        description="Creates a virtual machine from a template",
    )
    _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")

    body = _history_body(_TENANT_A)

    assert "Creates a virtual machine from a template" in body
    assert 'data-approval-op-summary="unnamed"' not in body


def test_a_refreshed_row_keeps_its_headline() -> None:
    """The list and the row refresh must say the same thing.

    ``/ui/approvals/{id}/row`` re-renders one row on a timer. Resolving the
    operation only on the list path would make a running request lose its
    description on the first refresh.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_descriptor(
        tenant_id=_TENANT_A, op_id="vsphere.vm.create", summary="Create a virtual machine"
    )
    request_id = _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        listed = client.get("/ui/approvals/list", headers=_HX_HEADERS)
        refreshed = client.get(f"/ui/approvals/{request_id}/row", headers=_HX_HEADERS)

    assert listed.status_code == 200, listed.text
    assert refreshed.status_code == 200, refreshed.text
    assert "Create a virtual machine" in listed.text
    assert "Create a virtual machine" in refreshed.text, "the row lost its description on refresh"


def test_a_ticket_with_an_extra_path_segment_stays_plain_text() -> None:
    """``gh:`` names one owner and one repository, nothing deeper.

    A deeper path is not that shape, so it is shown as written rather than
    linked to an address built by guessing where the repository ends.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, work_ref="gh:team/project/subgroup#12")

    body = _history_body(_TENANT_A)

    region = re.search(r"<span data-approval-work-ref>.*?</span>\s*</span>", body, re.DOTALL)
    assert region, "the change-ticket region is gone"
    assert "<a" not in region.group(0), "a reference outside the known shape was linked"
    assert "gh:team/project/subgroup#12" in region.group(0)


def _seed_target_topology_dependent(
    *,
    tenant_id: uuid.UUID,
    target_id: uuid.UUID,
    target_name: str,
    vm_name: str,
) -> None:
    """Seed a target root topology node and one dependent VM node."""
    now = datetime.now(UTC)
    root_node_id = uuid.uuid4()
    vm_node_id = uuid.uuid4()

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add_all(
                [
                    GraphNode(
                        id=root_node_id,
                        tenant_id=tenant_id,
                        kind="target",
                        name=target_name,
                        target_id=target_id,
                        source="auto",
                        properties={},
                        discovered_by="test",
                        first_seen=now,
                        last_seen=now,
                    ),
                    GraphNode(
                        id=vm_node_id,
                        tenant_id=tenant_id,
                        kind="vm",
                        name=vm_name,
                        target_id=target_id,
                        source="auto",
                        properties={},
                        discovered_by="test",
                        first_seen=now,
                        last_seen=now,
                    ),
                    GraphEdge(
                        id=uuid.uuid4(),
                        tenant_id=tenant_id,
                        from_node_id=vm_node_id,
                        to_node_id=root_node_id,
                        kind="runs-on",
                        source="auto",
                        properties={},
                        discovered_by="test",
                        first_seen=now,
                        last_seen=now,
                    ),
                ]
            )

    asyncio.run(_do())


def test_approval_modal_resolves_target_id_for_affected_systems_note(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An approval row with ``target_id`` (and no ``proposed_effect['target']``) renders
    the affected-systems banner only when ``TOPOLOGY_ESTATE_GRAPH=true``."""
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = uuid.uuid4()
    _seed_target_sync(
        tenant_id=_TENANT_A,
        target_id=target_id,
        name="vc-prod-01",
        product="vmware",
        version="9.0",
    )
    _seed_target_topology_dependent(
        tenant_id=_TENANT_A,
        target_id=target_id,
        target_name="vc-prod-01",
        vm_name="db-prod-01",
    )
    request_id = _seed_request(
        tenant_id=_TENANT_A,
        target_id=target_id,
        op_id="vsphere.host.reboot",
        proposed_effect={
            "op_id": "vsphere.host.reboot",
            "connector_id": "vsphere-1.x",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
        },
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    reviewer = _operator(tenant_id=_TENANT_A)

    # Off by default: no affected-systems banner.
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "false")
    get_settings.cache_clear()
    with (
        respx.mock(assert_all_called=False),
        patch(_RESOLVE_OPERATOR, AsyncMock(return_value=reviewer)),
    ):
        client = _authenticated_client(session_id)
        off_resp = client.get(f"/ui/approvals/{request_id}", headers=_HX_HEADERS)
    assert off_resp.status_code == 200, off_resp.text
    assert 'data-testid="approval-topology-impact"' not in off_resp.text

    # Enabled: resolves saved approval.target_id and renders plain-language heading.
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    with (
        respx.mock(assert_all_called=False),
        patch(_RESOLVE_OPERATOR, AsyncMock(return_value=reviewer)),
    ):
        client = _authenticated_client(session_id)
        on_resp = client.get(f"/ui/approvals/{request_id}", headers=_HX_HEADERS)
    assert on_resp.status_code == 200, on_resp.text
    assert 'data-testid="approval-topology-impact"' in on_resp.text
    assert "Affected systems" in on_resp.text
    assert "Topology blast radius" not in on_resp.text
    assert "vc-prod-01" in on_resp.text
    assert "1 downstream" in on_resp.text


def test_approval_modal_target_id_is_tenant_isolated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ``target_id`` owned by another tenant must never surface in the modal banner."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    other_target_id = uuid.uuid4()
    _seed_target_sync(
        tenant_id=_TENANT_B,
        target_id=other_target_id,
        name="vc-tenant-b",
        product="vmware",
        version="9.0",
    )
    _seed_target_topology_dependent(
        tenant_id=_TENANT_B,
        target_id=other_target_id,
        target_name="vc-tenant-b",
        vm_name="secret-vm-b",
    )
    request_id = _seed_request(
        tenant_id=_TENANT_A,
        target_id=other_target_id,
        op_id="vsphere.host.reboot",
        proposed_effect={
            "op_id": "vsphere.host.reboot",
            "connector_id": "vsphere-1.x",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
        },
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    reviewer = _operator(tenant_id=_TENANT_A)

    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    with (
        respx.mock(assert_all_called=False),
        patch(_RESOLVE_OPERATOR, AsyncMock(return_value=reviewer)),
    ):
        client = _authenticated_client(session_id)
        resp = client.get(f"/ui/approvals/{request_id}", headers=_HX_HEADERS)
    assert resp.status_code == 200, resp.text
    assert 'data-testid="approval-topology-impact"' not in resp.text
    assert "vc-tenant-b" not in resp.text


def test_modal_names_the_steps_of_the_run_that_ask_for_their_own_approval() -> None:
    """The same operation on two connectors: each line names its connector and reads "may ask"."""
    from meho_backplane.operations.card_ask_again import ASK_AGAIN_NOTE

    effect: dict[str, object] = {
        "op_id": "cardpack.composite.vm_deploy",
        "connector_id": "cardpack-1.x",
        "safety_level": "dangerous",
        "registered_level": "caution",
        "card_steps": [
            ["cardpack-1.x", "cardpack.vm.delete"],
            ["sidepack-1.x", "cardpack.vm.delete"],
        ],
    }
    body = _render_modal(
        {
            **effect,
            "card_steps_ask_again": [
                ["cardpack-1.x", "cardpack.vm.delete"],
                ["sidepack-1.x", "cardpack.vm.delete"],
            ],
            "card_ask_again_note": ASK_AGAIN_NOTE,
        }
    )
    steps = [
        part.split("</p>")[0] for part in body.split('data-testid="approval-ask-again-step">')[1:]
    ]
    assert steps == [
        "cardpack.vm.delete on cardpack-1.x: may ask",
        "cardpack.vm.delete on sidepack-1.x: may ask",
    ]
    note = body.split('data-testid="approval-ask-again-note">')[1].split("</p>")[0]
    assert note == ASK_AGAIN_NOTE
    old = _render_modal_of(_seed_request(tenant_id=_TENANT_A, proposed_effect=effect))
    assert 'data-testid="approval-ask-again' not in old


# ---------------------------------------------------------------------------
# Pending tab order: a swapped or dead session fails closed
# ---------------------------------------------------------------------------

#: The token check inside the shared lift.
_VERIFY_TOKEN = "meho_backplane.ui.roles.verify_access_token_with_refresh"
_PENDING_LIST = "/ui/approvals/list?tab=pending"


def test_pending_tab_token_of_a_second_tenant_answers_401() -> None:
    """A token for another tenant is not the session's: 401, not a list in plain order."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    other_tenant = _operator(tenant_id=_TENANT_B)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_VERIFY_TOKEN, new_callable=AsyncMock, return_value=(None, other_tenant)):
            response = client.get(_PENDING_LIST, headers=_HX_HEADERS)

    assert response.status_code == 401
    assert "vsphere.vm.create" not in response.text


@pytest.mark.parametrize(
    "detail", ["session_expired", "ui_session_required", "ui_session_identity_mismatch"]
)
def test_pending_tab_dead_or_swapped_session_answers_401(detail: str) -> None:
    """A dead, gone or swapped session is passed on as 401, not shown in plain order."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(
            _SOFT_LIFT,
            new_callable=AsyncMock,
            side_effect=HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail),
        ):
            response = client.get(_PENDING_LIST, headers=_HX_HEADERS)

    assert response.status_code == 401
    assert "vsphere.vm.create" not in response.text


def test_pending_tab_token_check_outage_shows_plain_order() -> None:
    """When the token check cannot finish, the list still shows, with no 'waiting for you' mark."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_SOFT_LIFT, new_callable=AsyncMock, side_effect=RuntimeError("key server down")):
            response = client.get(_PENDING_LIST, headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    assert "vsphere.vm.create" in response.text
