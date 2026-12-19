# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for the KB UI editor modal + mobile reflow.

Initiative #339 (G10.2 Knowledge base UI), Task #872 (T3). Acceptance
criteria on issue #872:

* The editor modal template renders with CodeMirror 6 wiring and live
  server-rendered preview via ``POST /ui/kb/editor-preview``.
* ``POST /ui/kb/new`` saves to the KB service; the new entry appears in the
  list; ``tenant_admin`` RBAC enforced (operator role → 403).
* Entry-view Markdown reflows at narrow widths — asserted via a
  render/snapshot check that the mobile-reflow CSS rules are present in
  the detail page.
* Cross-tenant isolation: preview and save are tenant-scoped.
* ``ruff`` + ``mypy`` clean; ``pytest -n auto backend/tests/test_ui_kb_editor.py``
  passes.

Suite shape:

* :func:`_build_app` is the same minimal FastAPI wiring as
  :mod:`tests.test_ui_kb_search._build_app` (shared helper via local
  import to avoid circular deps).
* :func:`_seed_session_sync` creates a session with the fake access token
  used across all UI unit tests.
* For the ``POST /ui/kb/new`` RBAC gate, ``_require_tenant_admin`` calls
  :func:`~meho_backplane.ui.auth.refresh.verify_access_token_with_refresh`
  (the refresh-on-401 seam); tests patch it to return
  ``(session, operator)`` so the fake "access-token-plaintext" session
  token does not trip the real JWKS chain.
* The preview endpoint (``POST /ui/kb/editor-preview``) is read-only; no
  mocking needed beyond the standard session setup.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import respx
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import Tenant
from meho_backplane.kb.schemas import KbEntry
from meho_backplane.kb.service import KbService
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth import (
    SESSION_COOKIE_NAME,
    UISessionMiddleware,
)
from meho_backplane.ui.auth import build_router as build_ui_auth_router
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
    CSRFMiddleware,
    mint_csrf_token,
)
from meho_backplane.ui.paths import static_root_dir
from meho_backplane.ui.routes import build_router as build_ui_router
from meho_backplane.ui.templating import reset_templating_for_testing
from tests._kb_embedding_stub import fake_embedding_service
from tests._kb_ingest_root import use_shared_ingest_root
from tests.conftest import DEFAULT_AUDIENCE, DEFAULT_ISSUER

from ._ui_role_helpers import allow_ui_operator_role


@pytest.fixture(autouse=True)
def _ui_operator_role(monkeypatch: pytest.MonkeyPatch) -> None:
    """The console pages under test sit behind the ``operator`` role check."""
    allow_ui_operator_role(monkeypatch)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_BACKPLANE_URL = "https://meho.test"

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _bff_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin chassis + BFF env vars for every test in this suite.

    Same baseline as :mod:`tests.test_ui_kb_search._bff_env`.
    """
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


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _build_app() -> FastAPI:
    """Minimal FastAPI app wired for KB UI editor tests.

    Mirrors the production wiring: StaticFiles at ``/ui/static``, BFF
    auth router, UI surface router (which includes the KB routes ahead of
    the stubs), ``UISessionMiddleware`` outermost + ``CSRFMiddleware`` next.
    """
    app = FastAPI()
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
    """Insert one ``tenant`` row so Document FK constraints resolve."""

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(Tenant(id=tenant_id, slug=slug, name=f"Tenant {slug}"))

    asyncio.run(_do())


def _seed_kb_entry(
    *,
    tenant_id: uuid.UUID,
    slug: str,
    body: str = "# Hello\n\nWorld.",
    metadata: dict[str, object] | None = None,
) -> KbEntry:
    """Insert a kb entry via the KbService and return the KbEntry.

    Patches out the embedding service so no ONNX / fastembed is needed.
    """
    from meho_backplane.kb.service import KbService

    fake_service = fake_embedding_service()
    fake_service.dimension = 384

    created_entry: KbEntry | None = None

    async def _do() -> None:
        nonlocal created_entry
        with patch(
            "meho_backplane.retrieval.indexer.get_embedding_service",
            return_value=fake_service,
        ):
            service = KbService()
            created_entry, _ = await service.create_entry(
                tenant_id,
                slug,
                body,
                metadata=metadata or {},
            )

    asyncio.run(_do())
    assert created_entry is not None
    return created_entry


def _seed_session_sync(
    *,
    tenant_id: uuid.UUID,
    operator_sub: str = "op-42",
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
            return uuid.UUID(str(decrypted.id))

    return asyncio.run(_do())


def _authenticated_client(session_id: uuid.UUID) -> TestClient:
    """Return a TestClient with the session cookie pre-set."""
    client = TestClient(_build_app(), follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    return client


def _csrf_token(session_id: uuid.UUID) -> str:
    """Return a valid CSRF token for *session_id*."""
    return str(mint_csrf_token(str(session_id)))


def _make_fake_admin_operator(tenant_id: uuid.UUID) -> Operator:
    """Return an :class:`Operator` with the ``TENANT_ADMIN`` role."""
    return Operator(
        sub="op-admin",
        raw_jwt="",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
    )


def _make_fake_operator_operator(tenant_id: uuid.UUID) -> Operator:
    """Return an :class:`Operator` with the plain ``OPERATOR`` role."""
    return Operator(
        sub="op-regular",
        raw_jwt="",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
    )


# ---------------------------------------------------------------------------
# KB index renders "New entry" button
# ---------------------------------------------------------------------------


def test_kb_index_renders_new_entry_button() -> None:
    """``GET /ui/kb`` includes a "New entry" button that opens the editor modal."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/kb")
    assert response.status_code == 200, response.text
    body = response.text
    assert "New entry" in body
    assert "kb-editor-modal" in body
    # CodeMirror bundle script tag present.
    assert "codemirror-bundle.min.js" in body
    # Negative assertion (#2384): a fresh render carries no error banner --
    # the ``alert-error`` block only appears when the save handler
    # re-renders the modal with an ``error_message`` set.
    assert "alert-error" not in body


# ---------------------------------------------------------------------------
# POST /ui/kb/editor-preview — live preview partial
# ---------------------------------------------------------------------------


def test_editor_preview_renders_markdown() -> None:
    """``POST /ui/kb/editor-preview`` renders Markdown body to HTML."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    csrf = _csrf_token(session_id)

    md_body = "# My Heading\n\nSome **bold** text.\n\n```python\ndef foo(): pass\n```\n"

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        response = client.post(
            "/ui/kb/editor-preview",
            data={"body": md_body},
            headers={CSRF_HEADER_NAME: csrf},
        )

    assert response.status_code == 200, response.text
    html = response.text
    # Heading rendered as <h1>.
    assert "<h1>" in html
    assert "My Heading" in html
    # Bold text rendered as <strong>.
    assert "<strong>bold</strong>" in html
    # Code block rendered with pygments class.
    assert "kb-code" in html
    # Fragment does not include the base-shell chrome.
    assert "<!doctype html>" not in html.lower()


def test_editor_preview_empty_body_renders_safely() -> None:
    """Empty body preview returns an empty-but-valid HTML fragment (no error)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    csrf = _csrf_token(session_id)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        response = client.post(
            "/ui/kb/editor-preview",
            data={"body": ""},
            headers={CSRF_HEADER_NAME: csrf},
        )

    assert response.status_code == 200, response.text


def test_editor_preview_requires_session() -> None:
    """``POST /ui/kb/editor-preview`` without a session 302s to login."""
    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        csrf = "x" * 64
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        response = client.post(
            "/ui/kb/editor-preview",
            data={"body": "hello"},
            headers={CSRF_HEADER_NAME: csrf},
        )
    assert response.status_code == 302
    assert "/ui/auth/login" in response.headers["location"]


# ---------------------------------------------------------------------------
# POST /ui/kb/new — editor save (tenant_admin required)
# ---------------------------------------------------------------------------


def test_editor_save_creates_entry_and_redirects() -> None:
    """``POST /ui/kb/new`` with tenant_admin role creates the entry and returns HX-Redirect."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    csrf = _csrf_token(session_id)

    fake_entry = MagicMock(spec=KbEntry)
    fake_entry.slug = "new-entry-slug"

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(
                "meho_backplane.ui.routes.kb.routes.verify_access_token_with_refresh",
                new_callable=AsyncMock,
                return_value=(None, _make_fake_admin_operator(_TENANT_A)),
            ),
            patch(
                "meho_backplane.ui.routes.kb.routes.KbService.create_entry",
                new_callable=AsyncMock,
                return_value=(fake_entry, True),
            ),
        ):
            response = client.post(
                "/ui/kb/new",
                data={"slug": "new-entry-slug", "body": "# Hello", "tags": "ops"},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 204, response.text
    assert response.headers.get("HX-Redirect") == "/ui/kb/new-entry-slug"


def test_editor_save_refuses_an_existing_slug_and_links_to_it() -> None:
    """``POST /ui/kb/new`` for a slug that exists changes nothing and shows a link."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    csrf = _csrf_token(session_id)
    existing = _seed_kb_entry(tenant_id=_TENANT_A, slug="taken-slug", body="# Original")

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(
                "meho_backplane.ui.routes.kb.routes.verify_access_token_with_refresh",
                new_callable=AsyncMock,
                return_value=(None, _make_fake_admin_operator(_TENANT_A)),
            ),
            patch(
                "meho_backplane.retrieval.indexer.get_embedding_service",
                return_value=fake_embedding_service(),
            ),
        ):
            response = client.post(
                "/ui/kb/new",
                data={"slug": "taken-slug", "body": "# Replacement", "tags": ""},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    assert "exists already" in response.text
    assert "current revision 1" in response.text
    assert 'href="/ui/kb/taken-slug"' in response.text

    from meho_backplane.kb.service import KbService

    kept = asyncio.run(KbService().get_entry(_TENANT_A, "taken-slug"))
    assert kept is not None
    assert kept.body == "# Original"
    assert kept.revision_id == existing.revision_id


def test_editor_save_operator_role_returns_403() -> None:
    """``POST /ui/kb/new`` with plain operator role returns 403."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    csrf = _csrf_token(session_id)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with patch(
            "meho_backplane.ui.routes.kb.routes.verify_access_token_with_refresh",
            new_callable=AsyncMock,
            return_value=(None, _make_fake_operator_operator(_TENANT_A)),
        ):
            response = client.post(
                "/ui/kb/new",
                data={"slug": "some-slug", "body": "body text", "tags": ""},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 403, response.text


def test_editor_save_invalid_slug_returns_200_with_error() -> None:
    """``POST /ui/kb/new`` with an invalid slug re-renders the modal with an error.

    The re-render returns 200, not 422: the form posts with
    ``hx-swap="outerHTML"`` and HTMX 2 does not swap a non-2xx response,
    so a 4xx error fragment would be computed but silently dropped
    (#2384, the 200-on-recoverable-error mold from #2346).
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    csrf = _csrf_token(session_id)

    from meho_backplane.kb.schemas import InvalidKbSlugError

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(
                "meho_backplane.ui.routes.kb.routes.verify_access_token_with_refresh",
                new_callable=AsyncMock,
                return_value=(None, _make_fake_admin_operator(_TENANT_A)),
            ),
            patch(
                "meho_backplane.ui.routes.kb.routes.KbService.create_entry",
                new_callable=AsyncMock,
                side_effect=InvalidKbSlugError("invalid slug: 'BAD SLUG'"),
            ),
        ):
            response = client.post(
                "/ui/kb/new",
                data={"slug": "BAD SLUG", "body": "body text", "tags": ""},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    assert "BAD SLUG" in response.text or "invalid slug" in response.text.lower()
    # The error banner is rendered in the swapped fragment.
    assert "alert-error" in response.text
    # Re-renders the editor modal (not full page).
    assert "kb-editor-modal" in response.text
    assert "<!doctype html>" not in response.text.lower()


def test_editor_save_requires_session() -> None:
    """``POST /ui/kb/new`` without a session 302s to login."""
    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        csrf = "x" * 64
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        response = client.post(
            "/ui/kb/new",
            data={"slug": "some-slug", "body": "body", "tags": ""},
            headers={CSRF_HEADER_NAME: csrf},
        )
    assert response.status_code == 302
    assert "/ui/auth/login" in response.headers["location"]


# ---------------------------------------------------------------------------
# Cross-tenant isolation
# ---------------------------------------------------------------------------


def test_editor_save_is_tenant_scoped() -> None:
    """Save uses the session's tenant, not a user-supplied value."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    session_id_a = _seed_session_sync(tenant_id=_TENANT_A)
    csrf = _csrf_token(session_id_a)

    captured_tenant: list[uuid.UUID] = []

    async def _capture_create(
        tenant_id: object, slug: str, body: str, **_: object
    ) -> tuple[KbEntry, bool]:
        captured_tenant.append(tenant_id)  # type: ignore[arg-type]
        entry = MagicMock(spec=KbEntry)
        entry.slug = slug
        return entry, True

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id_a)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(
                "meho_backplane.ui.routes.kb.routes.verify_access_token_with_refresh",
                new_callable=AsyncMock,
                return_value=(None, _make_fake_admin_operator(_TENANT_A)),
            ),
            patch(
                "meho_backplane.ui.routes.kb.routes.KbService.create_entry",
                side_effect=_capture_create,
            ),
        ):
            response = client.post(
                "/ui/kb/new",
                data={"slug": "cross-tenant-test", "body": "body", "tags": ""},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 204, response.text
    assert len(captured_tenant) == 1
    # Tenant comes from the session (tenant A), not user input.
    assert captured_tenant[0] == _TENANT_A


# ---------------------------------------------------------------------------
# Mobile reflow CSS — detail page
# ---------------------------------------------------------------------------


def test_detail_page_has_mobile_reflow_css() -> None:
    """Entry detail page includes the mobile-reflow CSS rules for kb-body."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_kb_entry(
        tenant_id=_TENANT_A,
        slug="mobile-test-entry",
        body=(
            "# Long heading that might overflow\n\n"
            "A paragraph with a very long URL: https://example.com/very/long/path/that/does/not/break\n\n"
            "```python\n"
            "x = 'a' * 200  # very long line that exercises horizontal scroll\n"
            "```\n\n"
            "| Col A | Col B | Col C |\n|-------|-------|-------|\n| val 1 | val 2 | val 3 |\n"
        ),
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/kb/mobile-test-entry")

    assert response.status_code == 200, response.text
    html = response.text
    # Mobile reflow rules present in the injected <style> block.
    assert "overflow-wrap: break-word" in html
    assert "word-break: break-word" in html
    # Code blocks scroll horizontally inside their own box.
    assert "overflow-x: auto" in html
    # Table overflow handling.
    assert "display: block" in html


def test_detail_page_kb_body_class_present() -> None:
    """The Markdown prose container carries the ``kb-body`` CSS hook."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_kb_entry(tenant_id=_TENANT_A, slug="reflow-check")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/kb/reflow-check")

    assert response.status_code == 200, response.text
    assert 'class="prose prose-sm max-w-none kb-body"' in response.text


def test_detail_page_shows_the_lesson_header_of_an_imported_note(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Every lesson header field of a note from a directory import is on the page."""
    monkeypatch.setenv("KB_INGEST_ROOT", str(tmp_path))
    use_shared_ingest_root(monkeypatch)
    get_settings.cache_clear()
    (tmp_path / "snap-lesson.md").write_text(
        "---\n"
        "type: lesson\n"
        "applies_to: product-and-version\n"
        "status: candidate\n"
        "product: vcenter\n"
        "version: 9.0\n"
        "source: team wiki\n"
        "author: ops team\n"
        "summary: Snapshots block a clone.\n"
        "learned_at: 2026-11-01\n"
        "confirmed_at: 2026-11-02\n"
        "expires_at: 2027-05-01\n"
        "tags: [vm, snapshot]\n"
        "---\n"
        "Body.\n"
    )
    _seed_tenant(_TENANT_A, "tenant-a")

    async def _import() -> None:
        with patch(
            "meho_backplane.retrieval.indexer.get_embedding_service",
            return_value=fake_embedding_service(),
        ):
            result = await KbService().ingest_directory(tmp_path, _TENANT_A)
        assert result.inserted_count == 1

    asyncio.run(_import())
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/kb/snap-lesson")

    assert response.status_code == 200, response.text
    html = response.text
    assert 'aria-label="Lesson header"' in html
    for name, value in [
        ("type", "lesson"),
        ("applies_to", "product-and-version"),
        ("status", "candidate"),
        ("summary", "Snapshots block a clone."),
        ("product", "vcenter"),
        ("version", "9.0"),
        ("source", "team wiki"),
        ("author", "ops team"),
        ("learned_at", "2026-11-01T00:00:00+00:00"),
        ("confirmed_at", "2026-11-02T00:00:00+00:00"),
        ("expires_at", "2027-05-01T00:00:00+00:00"),
        ("tags", "vm, snapshot"),
    ]:
        assert f">{name}</dt>" in html
        assert f">{value}</dd>" in html


# ---------------------------------------------------------------------------
# B1 — CSRF cookie refreshed on error re-render (fix verification)
# ---------------------------------------------------------------------------


def test_editor_save_error_rerender_sets_fresh_csrf_cookie() -> None:
    """Error re-render must set a fresh CSRF cookie so subsequent POSTs succeed.

    Without the fix, ``kb_editor_save`` minted a fresh token for the
    template context but never called ``response.set_cookie``.  The browser
    continued to send the *old* cookie value, which no longer matched the
    new token embedded in the re-rendered modal's ``hx-headers``, causing
    every follow-up HTMX POST to receive 403 from CSRFMiddleware.

    This test asserts:
    1. The error re-render carries a ``Set-Cookie`` header for ``csrf_token``.
    2. The cookie value is a non-empty string (a freshly minted token).
    3. A subsequent ``POST /ui/kb/editor-preview`` using the new token
       succeeds (200), proving the refreshed cookie round-trips correctly.

    The re-render returns 200 (the #2384 mold) so HTMX swaps the fragment
    back into the modal; the CSRF cookie refresh is preserved.
    """
    from meho_backplane.kb.schemas import InvalidKbSlugError

    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    csrf = _csrf_token(session_id)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)

        # --- Step 1: trigger a validation-error re-render ---
        with (
            patch(
                "meho_backplane.ui.routes.kb.routes.verify_access_token_with_refresh",
                new_callable=AsyncMock,
                return_value=(None, _make_fake_admin_operator(_TENANT_A)),
            ),
            patch(
                "meho_backplane.ui.routes.kb.routes.KbService.create_entry",
                new_callable=AsyncMock,
                side_effect=InvalidKbSlugError("invalid slug: 'BAD'"),
            ),
        ):
            r_err = client.post(
                "/ui/kb/new",
                data={"slug": "BAD", "body": "body text", "tags": ""},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert r_err.status_code == 200, r_err.text

    # The response must set a fresh CSRF cookie.
    new_csrf = r_err.cookies.get(CSRF_COOKIE_NAME)
    assert new_csrf is not None, "error re-render did not set a fresh CSRF cookie"
    assert len(new_csrf) > 0

    # --- Step 2: use the new token for a follow-up preview POST ---
    with respx.mock(assert_all_called=False):
        client2 = _authenticated_client(session_id)
        client2.cookies.set(CSRF_COOKIE_NAME, new_csrf)
        r_preview = client2.post(
            "/ui/kb/editor-preview",
            data={"body": "## Hello"},
            headers={CSRF_HEADER_NAME: new_csrf},
        )

    assert r_preview.status_code == 200, r_preview.text


# ---------------------------------------------------------------------------
# B2 — Re-rendered modal (200) contains editor anchor and fresh CSRF token
# ---------------------------------------------------------------------------


def test_editor_save_error_rerenders_modal_with_editor_anchor_and_csrf() -> None:
    """Error fragment must contain ``#kb-editor-cm`` and a non-empty CSRF token.

    This verifies the server side of the B2 fix: after a failed save the
    re-rendered ``_editor_modal.html`` fragment must include the CodeMirror
    mount point (``id="kb-editor-cm"``) and a non-empty ``csrf_token`` in
    the ``hx-headers`` attributes so the JS ``htmx:afterSwap`` handler can
    destroy the stale view and mount a fresh one.
    """
    from meho_backplane.kb.schemas import InvalidKbSlugError

    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    csrf = _csrf_token(session_id)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(
                "meho_backplane.ui.routes.kb.routes.verify_access_token_with_refresh",
                new_callable=AsyncMock,
                return_value=(None, _make_fake_admin_operator(_TENANT_A)),
            ),
            patch(
                "meho_backplane.ui.routes.kb.routes.KbService.create_entry",
                new_callable=AsyncMock,
                side_effect=InvalidKbSlugError("invalid slug: 'BAD'"),
            ),
        ):
            response = client.post(
                "/ui/kb/new",
                data={"slug": "BAD", "body": "some body", "tags": ""},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    html = response.text

    # Modal root element present (HTMX outerHTML swap target).
    assert 'id="kb-editor-modal"' in html
    # CodeMirror mount point present — JS needs this to re-mount the editor.
    assert 'id="kb-editor-cm"' in html
    # A non-placeholder CSRF token is embedded in the hx-headers attributes.
    # The token is rendered by Jinja2 into the two hx-headers strings;
    # it must be non-empty so the re-mounted editor can POST successfully.
    new_csrf_cookie = response.cookies.get(CSRF_COOKIE_NAME)
    assert new_csrf_cookie, "error fragment must carry a fresh CSRF cookie"
    assert new_csrf_cookie in html, (
        "Fresh CSRF token must appear inside the re-rendered modal fragment"
    )


_OLD_REVISION = uuid.UUID("00000000-0000-4000-8000-0000000000aa")
_SHARED_REVISION = uuid.UUID("00000000-0000-4000-8000-0000000000bb")


def _similar_check() -> object:
    """A check with one entry the operator may change and one shared entry it may not."""
    from meho_backplane.kb.similar import KbSimilarCheck, KbSimilarEntry

    return KbSimilarCheck(
        slug="new-entry-slug",
        reason="similar_entries",
        would_write=False,
        slug_exists=False,
        similar=[
            KbSimilarEntry(
                slug="old-entry",
                entry_id=uuid.uuid4(),
                revision_id=_OLD_REVISION,
                summary="The old summary",
                product="vcenter",
                version="8.0",
                status="candidate",
                snippet="old text of the entry",
                score=0.93,
                match="same_product_version",
                may_change=True,
            ),
            KbSimilarEntry(
                slug="shared-entry",
                entry_id=uuid.uuid4(),
                revision_id=_SHARED_REVISION,
                summary="The shared summary",
                product=None,
                version=None,
                status=None,
                snippet="shared text",
                score=0.88,
                match="close_meaning",
                may_change=False,
            ),
        ],
        min_score=0.85,
        next_step="n",
    )


def test_editor_save_with_similar_entries_saves_nothing_and_shows_them() -> None:
    """A new slug next to similar entries is not saved; the modal shows them in full."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    csrf = _csrf_token(session_id)
    fake_create = AsyncMock()

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(
                "meho_backplane.ui.routes.kb.routes.verify_access_token_with_refresh",
                new_callable=AsyncMock,
                return_value=(None, _make_fake_admin_operator(_TENANT_A)),
            ),
            patch(
                "meho_backplane.ui.routes.kb.routes.check_new_entry",
                new_callable=AsyncMock,
                return_value=_similar_check(),
            ) as fake_check,
            patch("meho_backplane.ui.routes.kb.routes.KbService.create_entry", fake_create),
        ):
            response = client.post(
                "/ui/kb/new",
                data={"slug": "new-entry-slug", "body": "# Hello", "tags": ""},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 200, response.text
    html = response.text
    assert "Similar entries exist" in html
    assert 'name="create_anyway"' in html
    # Every field of each entry, and whether the operator may change it.
    assert "/ui/kb/old-entry" in html
    assert "The old summary" in html
    assert "vcenter" in html
    assert "8.0" in html
    assert "candidate" in html
    assert str(_OLD_REVISION) in html
    assert "old text of the entry" in html
    assert "0.93" in html
    assert "same product and version" in html
    assert "You can update this entry" in html
    assert "/ui/kb/shared-entry" in html
    assert "The shared summary" in html
    assert str(_SHARED_REVISION) in html
    assert "shared text" in html
    assert "0.88" in html
    assert "you cannot change it" in html
    fake_create.assert_not_awaited()
    assert fake_check.await_args.kwargs["create_anyway"] is False


def test_editor_save_create_anyway_is_passed_on() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    csrf = _csrf_token(session_id)
    fake_entry = MagicMock(spec=KbEntry)
    fake_entry.slug = "new-entry-slug"

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(
                "meho_backplane.ui.routes.kb.routes.verify_access_token_with_refresh",
                new_callable=AsyncMock,
                return_value=(None, _make_fake_admin_operator(_TENANT_A)),
            ),
            patch(
                "meho_backplane.ui.routes.kb.routes.check_new_entry",
                new_callable=AsyncMock,
                return_value=None,
            ) as fake_check,
            patch(
                "meho_backplane.ui.routes.kb.routes.KbService.create_entry",
                new_callable=AsyncMock,
                return_value=(fake_entry, True),
            ),
        ):
            response = client.post(
                "/ui/kb/new",
                data={"slug": "new-entry-slug", "body": "# Hello", "create_anyway": "true"},
                headers={CSRF_HEADER_NAME: csrf},
            )

    assert response.status_code == 204, response.text
    assert fake_check.await_args.kwargs["create_anyway"] is True
