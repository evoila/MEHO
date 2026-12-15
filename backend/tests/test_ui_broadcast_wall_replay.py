# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for the Broadcast wall-monitor + Last-24h replay.

Initiative #338 (G10.1 Activity broadcast UI), Task #869 (G10.1-T3).
Acceptance criteria on issue #869:

* ``GET /ui/broadcast?wall=1`` hides the sidebar + top bar, maximises the
  feed, auto-scrolls.
* Wall mode survives an access-token expiry without logging out (the
  server-side sliding-session extension in ``load_session``) -- asserted
  across a forced near-expiry.
* The "Last 24h" replay tab reads the tenant's stored agent
  announcements of the last 24 hours from the archive (#3758) and renders
  them with the same row partial.
* Cross-tenant isolation holds in wall + replay (tenant-A events absent
  from tenant-B).
* ``ruff`` + ``mypy`` clean; ``pytest -n auto`` passes.

Three test surfaces:

* **Wall page** -- HTTP edge: a minimal app wired with the UI session +
  CSRF middlewares; asserts the wall layout drops the base.html chrome
  and embeds the same feed fragment.
* **History fragment** -- HTTP edge over seeded archive rows: the
  rendered rows, the empty state, the row cap, cross-tenant isolation,
  and markup breakout.
* **Sliding-session extension** -- drives ``load_session`` directly: a
  near-expiry session is extended on an active load; an at-cap session
  is not; ``sliding=0`` disables the extension.
"""

from __future__ import annotations

import asyncio
import html
import json
import shutil
import socket
import subprocess
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from typing import Any
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest
import respx
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

from meho_backplane.agent.invoke import current_agent_run_id_var
from meho_backplane.api.v1.feed import (
    AnnouncementFilter,
    StreamLiveness,
    announcement_feed_frames,
    resolve_feed_start,
)
from meho_backplane.auth.agent_admission import AgentAdmission, resolve_agent_admission
from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.broadcast import (
    archive_reader,
    get_broadcast_client,
    reset_broadcast_client_for_testing,
)
from meho_backplane.broadcast.announcement_claims import build_trusted_announcement
from meho_backplane.broadcast.archive_cursor import (
    decode_watch_checkpoint,
    encode_watch_checkpoint,
)
from meho_backplane.broadcast.archive_sequence import next_announcement_seq
from meho_backplane.broadcast.publisher import _announcement_row
from meho_backplane.db.engine import get_raw_session, get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import AgentAnnouncement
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
    load_session,
    reset_fernet_cache_for_testing,
)
from meho_backplane.ui.csrf import CSRFMiddleware
from meho_backplane.ui.paths import static_root_dir
from meho_backplane.ui.routes import build_router as build_ui_router
from meho_backplane.ui.routes.broadcast.feed import IN_DOM_ROW_CAP
from meho_backplane.ui.templating import reset_templating_for_testing
from tests.broadcast_admission_helpers import (
    seed_agent_principal,
    seed_agent_run,
    seed_announcement,
    trusted_event,
)
from tests.conftest import DEFAULT_AUDIENCE, DEFAULT_ISSUER

from ._ui_role_helpers import allow_ui_operator_role


@pytest.fixture(autouse=True)
def _ui_operator_role(monkeypatch: pytest.MonkeyPatch) -> None:
    """The console pages under test sit behind the ``operator`` role check."""
    allow_ui_operator_role(monkeypatch)


# ---------------------------------------------------------------------------
# Fixtures + helpers
# ---------------------------------------------------------------------------

_BACKPLANE_URL = "https://meho.test"

_TENANT_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
_TENANT_B = uuid.UUID("22222222-2222-2222-2222-222222222222")

#: The ``since`` of the stream address in a tenant with no announcement: the
#: watch checkpoint of stream position 0.
_SINCE_EMPTY = "since=" + encode_watch_checkpoint(_TENANT_A, 0)


@pytest.fixture(autouse=True)
def _bff_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin chassis + BFF + broadcast env vars for every test.

    Mirrors :func:`backend.tests.test_ui_broadcast_feed._bff_env`. Cache
    + global-state resets run on setup and teardown so a failing test
    cannot leak templating / session-engine / broadcast-client state
    into the next case.
    """
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", DEFAULT_ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", DEFAULT_AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", _BACKPLANE_URL)
    monkeypatch.setenv("BROADCAST_REDIS_URL", "redis://broadcast.test:6379")
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", "test-client-secret")
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    reset_templating_for_testing()
    reset_broadcast_client_for_testing()
    clear_discovery_cache()
    clear_jwks_cache()
    reset_engine_for_testing()
    yield
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    reset_templating_for_testing()
    reset_broadcast_client_for_testing()
    clear_discovery_cache()
    clear_jwks_cache()
    reset_engine_for_testing()


class _DownValkey:
    """The Valkey client of the stream tests: its wake-up call fails at once, with no name lookup.

    A stream of these tests lives for one second. Its wait for new rows
    first asks Valkey for the newest stream entry. With the made-up Valkey
    address of :func:`_bff_env`, that call starts with a name lookup, and
    how long the lookup takes depends on the resolver of the machine. A
    lookup of more than one second ends the stream with nothing sent. The
    stand-in fails like a Valkey that is down, without the network, so the
    stream goes on to read the archive at once and waits by polling, as it
    does when the lookup fails. Only :func:`_stream_text` uses it.
    """

    xrevrange = AsyncMock(side_effect=RedisConnectionError("no Valkey in this test"))


def _build_app() -> FastAPI:
    """Construct a minimal FastAPI app wired for the broadcast UI tests."""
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


def _seed_session_sync(
    *,
    tenant_id: uuid.UUID,
    operator_sub: str = "op-42",
    lifetime: timedelta = timedelta(hours=1),
) -> uuid.UUID:
    """Create a ``web_session`` row directly and return its UUID."""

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


async def _seed_session_async(
    *,
    tenant_id: uuid.UUID,
    operator_sub: str = "op-42",
    lifetime: timedelta = timedelta(hours=1),
) -> uuid.UUID:
    """Async counterpart of :func:`_seed_session_sync` for ``async def`` tests.

    The sync helper wraps :func:`asyncio.run`, which cannot be called
    from inside a running event loop (the ``asyncio_mode = "auto"`` test
    methods already run on one). The sliding-session tests drive
    ``load_session`` with ``await``, so they seed via this helper
    instead.
    """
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


def _authenticated_client(session_id: uuid.UUID) -> TestClient:
    """Return a TestClient with the session cookie pre-set."""
    client = TestClient(_build_app(), follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    return client


# ---------------------------------------------------------------------------
# Wall-monitor mode (work item #5)
# ---------------------------------------------------------------------------


class TestWallMode:
    """``GET /ui/broadcast?wall=1`` -- the no-chrome wall view."""

    def test_wall_view_drops_base_chrome(self) -> None:
        """The wall layout hides the sidebar + top bar + filter bar."""
        session_id = _seed_session_sync(tenant_id=_TENANT_A)
        with respx.mock(assert_all_called=False):
            client = _authenticated_client(session_id)
            response = client.get("/ui/broadcast?wall=1")
        assert response.status_code == 200, response.text
        body = response.text
        # The wall page is a standalone document, not the base.html shell:
        # no DaisyUI drawer chrome, no shared top bar, no sidebar
        # "Surfaces" nav, no filter bar.
        assert "drawer-toggle" not in body
        assert "data-meho-topbar" not in body
        assert "Surfaces" not in body
        assert "Filter broadcast events" not in body
        # It is its own <title>, distinct from the in-chrome view.
        assert "Broadcast wall" in body

    def test_wall_view_maximises_and_autoscrolls_the_feed(self) -> None:
        """The wall view embeds the feed fragment in auto-scroll mode."""
        session_id = _seed_session_sync(tenant_id=_TENANT_A)
        with respx.mock(assert_all_called=False):
            client = _authenticated_client(session_id)
            response = client.get("/ui/broadcast?wall=1")
        body = response.text
        # The same SSE bridge wiring as the in-chrome feed (reused fragment).
        stream = f'sse-connect="/ui/broadcast/stream?{_SINCE_EMPTY}&amp;meho_tenant={_TENANT_A}"'
        assert stream in body
        # The standalone page carries the page tenant marker too (#5240).
        assert f'data-meho-tenant="{_TENANT_A}"' in body
        assert 'sse-swap="broadcast"' in body
        # Wall mode flips the controller's auto-scroll on + makes the list
        # scrollable (the feed fragment forwards ``wall=True``).
        assert "autoScroll: true" in body
        assert 'x-ref="list"' in body
        # The shared controller script is loaded.
        assert "/ui/static/src/app/broadcast-feed.js" in body

    def test_wall_view_loads_controller_before_alpine(self) -> None:
        """The controller script tag precedes the Alpine bundle (#1692).

        The wall page is a standalone document, so it places the
        controller ``<script>`` in its own head, before the
        ``_head_assets.html`` include that loads ``alpine.min.js`` --
        the same document-order contract base.html's
        ``component_scripts`` block gives the in-chrome view. Deferred
        scripts execute in document order, and the Alpine CDN bundle
        fires ``alpine:init`` from a microtask at the end of its own
        script task; a body-end controller registers too late and the
        wall renders permanently empty with no auto-scroll.
        """
        session_id = _seed_session_sync(tenant_id=_TENANT_A)
        with respx.mock(assert_all_called=False):
            client = _authenticated_client(session_id)
            response = client.get("/ui/broadcast?wall=1")
        body = response.text
        controller_pos = body.index("/ui/static/src/app/broadcast-feed.js")
        alpine_pos = body.index("/ui/static/src/vendor/alpine.min.js")
        assert controller_pos < alpine_pos

    def test_in_chrome_view_keeps_chrome_and_no_autoscroll(self) -> None:
        """The default (non-wall) view still renders base.html chrome."""
        session_id = _seed_session_sync(tenant_id=_TENANT_A)
        with respx.mock(assert_all_called=False):
            client = _authenticated_client(session_id)
            response = client.get("/ui/broadcast")
        body = response.text
        # Base chrome present; auto-scroll off (the default feed density).
        assert "Surfaces" in body
        assert "autoScroll: false" in body
        # The in-chrome view links to the wall view + offers the Last-24h tab.
        assert "/ui/broadcast?wall=1" in body
        assert "Last 24h" in body

    def test_wall_view_unauthenticated_redirects_to_login(self) -> None:
        """``?wall=1`` is still gated by the session middleware."""
        with respx.mock(assert_all_called=False):
            client = TestClient(_build_app(), follow_redirects=False)
            response = client.get("/ui/broadcast?wall=1")
        assert response.status_code == 302
        assert response.headers["location"].startswith("/ui/auth/login?return_to=")


# ---------------------------------------------------------------------------
# Long-display session refresh -- sliding-session extension
# ---------------------------------------------------------------------------


class TestSlidingSessionExtension:
    """``load_session`` slides a near-expiry session forward (work item #5)."""

    async def _load(self, session_id: uuid.UUID) -> object:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            return await load_session(session, session_id)

    async def test_near_expiry_session_is_extended_on_active_load(self) -> None:
        """A session within the sliding window has its expiry pushed out.

        This is the long-display durability guarantee: a wall monitor's
        SSE reconnect is an active ``/ui/*`` load, so an about-to-expire
        session is kept alive rather than lapsing into a 302-to-login
        that would permanently kill the browser ``EventSource``.
        """
        # 90s lifetime, default sliding window 3600s -> the session is
        # already inside the window at creation, so the next load slides
        # ``expires_at`` out to ~now + 3600s.
        session_id = await _seed_session_async(tenant_id=_TENANT_A, lifetime=timedelta(seconds=90))
        before = datetime.now(UTC) + timedelta(seconds=90)
        decrypted = await self._load(session_id)
        assert decrypted is not None
        # Extended well past the original ~90s expiry.
        assert decrypted.expires_at > before + timedelta(seconds=60)

    async def test_extension_never_exceeds_absolute_cap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The sliding extension is bounded by the absolute lifetime cap."""
        # Tiny absolute cap so a single slide hits the ceiling.
        monkeypatch.setenv("UI_SESSION_ABSOLUTE_LIFETIME_SECONDS", "120")
        monkeypatch.setenv("UI_SESSION_SLIDING_EXTENSION_SECONDS", "3600")
        get_settings.cache_clear()
        session_id = await _seed_session_async(tenant_id=_TENANT_A, lifetime=timedelta(seconds=30))
        decrypted = await self._load(session_id)
        assert decrypted is not None
        # created_at + 120s is the ceiling; the slide cannot pass it.
        ceiling = decrypted.created_at + timedelta(seconds=120)
        assert decrypted.expires_at <= ceiling + timedelta(seconds=1)

    async def test_sliding_disabled_leaves_expiry_untouched(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``sliding=0`` disables the extension entirely."""
        monkeypatch.setenv("UI_SESSION_SLIDING_EXTENSION_SECONDS", "0")
        get_settings.cache_clear()
        session_id = await _seed_session_async(tenant_id=_TENANT_A, lifetime=timedelta(seconds=90))
        decrypted = await self._load(session_id)
        assert decrypted is not None
        # Within ~90s of now (clock skew margin), not pushed to +3600s.
        assert decrypted.expires_at < datetime.now(UTC) + timedelta(seconds=300)


# ---------------------------------------------------------------------------
# Last-24h replay pane (work item #6)
# ---------------------------------------------------------------------------


def _seed(tenant_id: uuid.UUID, **fields: Any) -> None:
    asyncio.run(seed_announcement(tenant_id, **fields))


class TestHistoryReplay:
    """``GET /ui/broadcast/history`` -- the archive-backed replay fragment (#3758)."""

    def test_history_renders_the_session_tenants_announcements(self) -> None:
        session_id = _seed_session_sync(tenant_id=_TENANT_A)
        _seed(_TENANT_A, activity="rolling the cluster")
        with respx.mock(assert_all_called=False):
            client = _authenticated_client(session_id)
            response = client.get("/ui/broadcast/history")
        assert response.status_code == 200, response.text
        body = response.text
        assert "rolling the cluster" in body
        assert "broadcastFeed(" in body
        assert "of agent announcements" in body

    def test_history_empty_window_renders_empty_state(self) -> None:
        session_id = _seed_session_sync(tenant_id=_TENANT_A)
        with respx.mock(assert_all_called=False):
            client = _authenticated_client(session_id)
            response = client.get("/ui/broadcast/history")
        assert response.status_code == 200, response.text
        assert "No agent announcements in the last" in response.text

    def test_history_is_bounded_by_window_and_cap(self) -> None:
        """Rows older than the window are left out; at most the row cap renders."""
        session_id = _seed_session_sync(tenant_id=_TENANT_A)
        _seed(_TENANT_A, activity="too old", ts=datetime.now(UTC) - timedelta(days=3))
        for index in range(IN_DOM_ROW_CAP + 2):
            _seed(_TENANT_A, activity=f"row-{index:04d}")
        with respx.mock(assert_all_called=False):
            client = _authenticated_client(session_id)
            response = client.get("/ui/broadcast/history")
        body = response.text
        assert "too old" not in body
        assert "row-0001" not in body
        assert f"row-{IN_DOM_ROW_CAP + 1:04d}" in body

    def test_history_cross_tenant_isolation(self) -> None:
        """A tenant-B session never sees tenant A's announcements."""
        session_id = _seed_session_sync(tenant_id=_TENANT_B)
        _seed(_TENANT_A, activity="tenant a secret plan")
        with respx.mock(assert_all_called=False):
            client = _authenticated_client(session_id)
            response = client.get("/ui/broadcast/history")
        assert response.status_code == 200, response.text
        assert "tenant a secret plan" not in response.text

    def test_history_event_fields_cannot_break_out_of_markup(self) -> None:
        """A quote-/markup-bearing announcement field renders harmlessly (B1).

        The pane emits events as JSON in the single-quoted ``data-events``
        attribute, rendered through Jinja ``| tojson`` (which writes ``'``
        ``<`` ``>`` ``&`` as ``\\u`` escapes). An announcement whose
        free-text fields contain ``"`` ``'`` ``<`` ``>`` ``&`` and a literal
        ``</script>`` must not break out of the attribute, and must still
        round-trip into it.
        """
        session_id = _seed_session_sync(tenant_id=_TENANT_A)
        injection = (
            "</script><img src=x onerror=alert(1)>\" autofocus onfocus=alert(2) ' < > & done"
        )
        _seed(_TENANT_A, activity=injection, target=injection, principal_sub=injection)
        with respx.mock(assert_all_called=False):
            client = _authenticated_client(session_id)
            response = client.get("/ui/broadcast/history")
        assert response.status_code == 200, response.text
        body = response.text
        assert "<img src=x onerror=" not in body
        assert "</script><img" not in body
        assert "</script>" not in body
        assert "<script" not in body
        assert "data-events='[" in body
        assert "\\u003c/script\\u003e" in body
        assert "\\u003cimg" in body
        assert "\\u0027 \\u003c \\u003e \\u0026 done" in body

    def test_history_unauthenticated_redirects_to_login(self) -> None:
        """The history fragment is gated by the session middleware."""
        with respx.mock(assert_all_called=False):
            client = TestClient(_build_app(), follow_redirects=False)
            response = client.get("/ui/broadcast/history")
        assert response.status_code == 302
        assert response.headers["location"].startswith("/ui/auth/login?return_to=")

    def test_history_does_not_need_valkey(self) -> None:
        """The pane reads the archive; a Valkey outage does not affect it."""
        session_id = _seed_session_sync(tenant_id=_TENANT_A)
        _seed(_TENANT_A, activity="stored while valkey is down")
        broadcast_client = get_broadcast_client()
        mock = AsyncMock(side_effect=RedisConnectionError("simulated valkey teardown"))
        with (
            respx.mock(assert_all_called=False),
            patch.object(broadcast_client, "xrange", new=mock),
            patch.object(broadcast_client, "xrevrange", new=mock),
        ):
            client = _authenticated_client(session_id)
            response = client.get("/ui/broadcast/history")
        assert response.status_code == 200, response.text
        assert "stored while valkey is down" in response.text
        assert mock.await_count == 0


def _live_events(body: str) -> list[dict[str, Any]]:
    """The preloaded Live rows: the JSON in the feed's ``data-events`` attribute."""
    feed = body.split('id="broadcast-feed"', 1)[1]
    raw = feed.split("data-events='", 1)[1].split("'", 1)[0]
    events: list[dict[str, Any]] = json.loads(raw)
    return events


_FEED_JS = static_root_dir() / "src" / "app" / "broadcast-feed.js"


def _stream_params(body: str) -> dict[str, str]:
    """The query of the feed's ``sse-connect`` address, one value per key."""
    raw = body.split('sse-connect="', 1)[1].split('"', 1)[0]
    query = parse_qs(urlsplit(html.unescape(raw)).query)
    return {key: values[0] for key, values in query.items()}


def _seed_unreadable(tenant_id: uuid.UUID, activity: str) -> None:
    """Store an announcement row whose phase no event model accepts."""

    async def _do() -> None:
        event = trusted_event(tenant_id=tenant_id, activity=activity)
        async with get_sessionmaker()() as session:
            seq = await next_announcement_seq(session, tenant_id)
            row = _announcement_row(event, None, seq)
            row.phase = "not-a-phase"
            session.add(row)
            await session.commit()

    asyncio.run(_do())


def _reads_announcement_rows(stmt: object) -> bool:
    descriptions = getattr(stmt, "column_descriptions", None)
    return bool(descriptions) and descriptions[0].get("expr") is AgentAnnouncement


def _client_with_row_read_hook(
    session_id: uuid.UUID, after_first_row_read: Callable[[], Awaitable[None]]
) -> TestClient:
    """A client whose page session runs *after_first_row_read* once, after its first row read."""

    class _HookedSession(AsyncSession):
        done = False

        async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
            result = await super().execute(statement, *args, **kwargs)
            if not self.done and _reads_announcement_rows(statement):
                self.done = True
                await after_first_row_read()
            return result

    async def _session() -> AsyncIterator[AsyncSession]:
        async with _HookedSession(**get_sessionmaker().kw) as session:
            yield session

    app = _build_app()
    app.dependency_overrides[get_raw_session] = _session
    client = TestClient(app, follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    return client


async def _seed_in_order(tenant_id: uuid.UUID, rows: list[dict[str, Any]]) -> None:
    """Store *rows* oldest first, one second apart, ending a minute ago."""
    start = datetime.now(UTC) - timedelta(minutes=1, seconds=len(rows))
    for index, fields in enumerate(rows):
        await seed_announcement(tenant_id, ts=start + timedelta(seconds=index), **fields)


class TestLivePreload:
    """``GET /ui/broadcast`` opens the Live tab with recent announcements."""

    def _get(self, path: str, *, tenant: uuid.UUID = _TENANT_A) -> Any:
        session_id = _seed_session_sync(tenant_id=tenant)
        with respx.mock(assert_all_called=False):
            return _authenticated_client(session_id).get(path)

    def test_target_filter_runs_before_the_row_limit(self) -> None:
        """One matching row behind 50 rows of another target still shows."""
        _seed(
            _TENANT_A,
            activity="rare target row",
            target="rare-target",
            ts=datetime.now(UTC) - timedelta(hours=2),
        )
        for index in range(50):
            _seed(_TENANT_A, activity=f"busy-{index:02d}", target="busy-target")
        response = self._get("/ui/broadcast?target=rare-target")

        assert response.status_code == 200, response.text
        events = _live_events(response.text)
        assert [ev["activity"] for ev in events] == ["rare target row"]

    def test_principal_filter_runs_in_the_query(self) -> None:
        _seed(_TENANT_A, activity="from the other agent", principal_sub="agent-b")
        for index in range(50):
            _seed(_TENANT_A, activity=f"a-{index:02d}", principal_sub="agent-a")
        _seed(_TENANT_A, activity="newest from agent b", principal_sub="agent-b")
        response = self._get("/ui/broadcast?principal=agent-b")

        events = _live_events(response.text)
        assert [ev["activity"] for ev in events] == [
            "newest from agent b",
            "from the other agent",
        ]

    def test_preload_is_newest_first_by_the_stream_timestamp(self) -> None:
        now = datetime.now(UTC)
        _seed(_TENANT_A, activity="two hours ago", ts=now - timedelta(hours=2))
        _seed(_TENANT_A, activity="just now", ts=now)
        _seed(_TENANT_A, activity="one hour ago", ts=now - timedelta(hours=1))
        response = self._get("/ui/broadcast")

        events = _live_events(response.text)
        assert [ev["activity"] for ev in events] == ["just now", "one hour ago", "two hours ago"]
        stamps = [datetime.fromisoformat(ev["ts"]) for ev in events]
        assert stamps == sorted(stamps, reverse=True)

    def test_preload_holds_only_the_session_tenants_rows(self) -> None:
        _seed(_TENANT_A, activity="tenant a row")
        _seed(_TENANT_B, activity="tenant b row")
        response = self._get("/ui/broadcast", tenant=_TENANT_B)

        assert [ev["activity"] for ev in _live_events(response.text)] == ["tenant b row"]
        assert "tenant a row" not in response.text

    def test_an_unreadable_row_is_logged_and_left_out(self) -> None:
        _seed(_TENANT_A, activity="a readable row")
        _seed_unreadable(_TENANT_A, "an unreadable row")
        with capture_logs() as logs:
            response = self._get("/ui/broadcast")

        assert response.status_code == 200, response.text
        assert [ev["activity"] for ev in _live_events(response.text)] == ["a readable row"]
        assert any(log["event"] == "ui_broadcast_live_seed_row_unreadable" for log in logs)

    def test_a_database_error_gives_an_empty_list_and_the_page_opens(self) -> None:
        _seed(_TENANT_A, activity="stored row")

        async def _drop() -> None:
            async with get_sessionmaker()() as session:
                await session.execute(text("DROP TABLE agent_announcement"))
                await session.commit()

        asyncio.run(_drop())
        with capture_logs() as logs:
            response = self._get("/ui/broadcast")

        assert response.status_code == 200, response.text
        assert _live_events(response.text) == []
        assert any(log["event"] == "ui_broadcast_live_seed_unavailable" for log in logs)

    def test_the_rows_carry_no_script_element(self) -> None:
        """The Live rows go to the page in a data attribute, never in a script element."""
        _seed(_TENANT_A, activity="</script><b>bold</b> it's done")
        response = self._get("/ui/broadcast/feed")

        assert response.status_code == 200, response.text
        assert "<script" not in response.text
        assert "\\u003c/script\\u003e\\u003cb\\u003ebold\\u003c/b\\u003e it\\u0027s done" in (
            response.text
        )

    def test_the_stream_starts_at_the_newest_preloaded_row(self) -> None:
        """The stream address carries the preload position; a row stored after it arrives."""
        _seed(_TENANT_A, activity="older row", ts=datetime.now(UTC) - timedelta(minutes=5))
        _, newest_seq = asyncio.run(seed_announcement(_TENANT_A, activity="newest preloaded row"))
        response = self._get("/ui/broadcast")

        assert response.status_code == 200, response.text
        assert _live_events(response.text)[0]["activity"] == "newest preloaded row"
        since = _stream_params(response.text)["since"]
        assert decode_watch_checkpoint(since, _TENANT_A) == newest_seq

        _seed(_TENANT_A, activity="stored after the preload")

        sent = _stream_text(since, AnnouncementFilter())
        assert "stored after the preload" in sent
        assert "newest preloaded row" not in sent

    def test_the_wall_preloads_and_streams_with_the_same_filters(self) -> None:
        _seed(_TENANT_A, activity="row for target a", target="target-a")
        _seed(_TENANT_A, activity="row for target b", target="target-b")
        response = self._get("/ui/broadcast?wall=1&target=target-a")

        assert response.status_code == 200, response.text
        assert [ev["activity"] for ev in _live_events(response.text)] == ["row for target a"]
        assert _stream_params(response.text)["target"] == "target-a"

    def test_the_stream_sends_a_filtered_row_after_an_empty_preload(self) -> None:
        """An empty filtered preload still gives the stream the tenant's position."""
        _seed(_TENANT_A, activity="before the page", principal_sub="agent-a")
        response = self._get("/ui/broadcast?principal=agent-b")

        assert response.status_code == 200, response.text
        assert _live_events(response.text) == []
        since = _stream_params(response.text).get("since")
        assert since is not None
        _seed(_TENANT_A, activity="the one row of agent b", principal_sub="agent-b")
        for index in range(50):
            _seed(_TENANT_A, activity=f"other-{index:02d}", principal_sub="agent-a")

        sent = _stream_text(since, AnnouncementFilter(principal="agent-b"))
        assert "the one row of agent b" in sent
        assert "before the page" not in sent
        assert "other-" not in sent

    def test_a_row_stored_between_two_reads_does_not_move_the_list(self) -> None:
        """50 matching rows span two reads; a row stored between them goes to the stream."""
        rows = [{"activity": f"match-{index:02d}", "target": "target-a"} for index in range(50)]
        rows += [{"activity": f"other-{index:03d}", "target": "target-b"} for index in range(151)]
        # Newest first: 151 other rows, then the 50 matches; the first read
        # of 200 rows ends on the 49th match.
        asyncio.run(_seed_in_order(_TENANT_A, rows))

        async def _store_other() -> None:
            await seed_announcement(_TENANT_A, activity="stored during the load", target="target-b")

        session_id = _seed_session_sync(tenant_id=_TENANT_A)
        with respx.mock(assert_all_called=False):
            response = _client_with_row_read_hook(session_id, _store_other).get(
                "/ui/broadcast?target=target-a"
            )

        assert response.status_code == 200, response.text
        shown = [ev["activity"] for ev in _live_events(response.text)]
        assert len(shown) == 50
        assert set(shown) == {f"match-{index:02d}" for index in range(50)}
        since = _stream_params(response.text)["since"]
        sent = _stream_text(since, AnnouncementFilter())
        assert "stored during the load" in sent
        assert "match-" not in sent

    def test_a_failed_row_read_keeps_the_stream_position(self) -> None:
        """The row read fails once; the stream still starts at the page's position."""
        _seed(_TENANT_A, activity="before the page", principal_sub="agent-b")

        async def _fail() -> None:
            raise OperationalError("SELECT", {}, Exception("row read failed"))

        session_id = _seed_session_sync(tenant_id=_TENANT_A)
        with respx.mock(assert_all_called=False), capture_logs() as logs:
            response = _client_with_row_read_hook(session_id, _fail).get(
                "/ui/broadcast?principal=agent-b"
            )

        assert response.status_code == 200, response.text
        assert _live_events(response.text) == []
        assert any(log["event"] == "ui_broadcast_live_seed_unavailable" for log in logs)
        since = _stream_params(response.text).get("since")
        assert since is not None
        _seed(_TENANT_A, activity="the one row of agent b", principal_sub="agent-b")
        for index in range(50):
            _seed(_TENANT_A, activity=f"other-{index:02d}", principal_sub="agent-a")

        sent = _stream_text(since, AnnouncementFilter(principal="agent-b"))
        assert "the one row of agent b" in sent
        assert "before the page" not in sent

    def test_a_row_stored_without_a_number_shows_once(self) -> None:
        """A row an older server stored with no number shows; the stream does not send it."""

        async def _store_unnumbered() -> None:
            event = trusted_event(tenant_id=_TENANT_A, activity="stored with no number")
            row = _announcement_row(event, None, 0)
            row.seq = None
            async with get_sessionmaker()() as session:
                session.add(row)
                await session.commit()

        asyncio.run(_store_unnumbered())
        response = self._get("/ui/broadcast")

        assert response.status_code == 200, response.text
        shown = [ev["activity"] for ev in _live_events(response.text)]
        assert shown == ["stored with no number"]
        since = _stream_params(response.text)["since"]
        assert decode_watch_checkpoint(since, _TENANT_A) == 1
        _seed(_TENANT_A, activity="stored after the page")

        sent = _stream_text(since, AnnouncementFilter())
        assert "stored after the page" in sent
        assert "stored with no number" not in sent

    def test_the_agent_badge_is_no_link(self) -> None:
        """No Audit filter finds a hosted run's agent, so the badge links nowhere."""
        _seed(_TENANT_A, activity="a row")
        response = self._get("/ui/broadcast")

        assert response.status_code == 200, response.text
        before, after = response.text.split("data-broadcast-publisher", 1)
        assert before.rsplit("<", 1)[1].startswith("span")
        assert "href" not in before.rsplit("<", 1)[1]
        assert 'x-text="publisherOf(ev)"' in after
        assert "auditUrlForPrincipal" not in _FEED_JS.read_text()


# ---------------------------------------------------------------------------
# What a row shows: stored rows through the real script and the row markup
# ---------------------------------------------------------------------------

_AGENT_CLIENT = "agent:night-shift"
_AGENT_LOGIN = "service-account-night-shift"
_TRIAGE_LOGIN = "service-account-triage"
_PERSON = "person-p"

# The attributes of the row whose value is an expression that prints text.
_TEXT_BINDINGS = ("x-text", ":title", ":aria-label")


class _RowMarkup(HTMLParser):
    """Reads the announcement row of a page: its fixed words and its text expressions."""

    def __init__(self) -> None:
        super().__init__()
        self.words: list[str] = []
        self.bindings: list[str] = []
        self._inside: bool | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._inside is None and tag == "li" and ":data-event-id" in dict(attrs):
            self._inside = True
        if self._inside:
            self.bindings += [value for name, value in attrs if name in _TEXT_BINDINGS and value]

    def handle_endtag(self, tag: str) -> None:
        if self._inside and tag == "li":
            self._inside = False

    def handle_data(self, data: str) -> None:
        if self._inside:
            self.words += data.split()


def _row_markup(body: str) -> _RowMarkup:
    markup = _RowMarkup()
    markup.feed(body)
    assert markup.bindings, "the page has no announcement row"
    return markup


# Loads broadcast-feed.js with a fake Alpine, seeds the component from the
# page's data-events attribute, adds each stream frame as the browser does,
# and prints, per row, the agent and every text the row's expressions give.
# An expression under an x-if is read too, so a hidden text counts as shown.
_ROW_DRIVER = r"""
"use strict";
const fs = require("fs");
const vm = require("vm");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
let onInit = null;
const factories = {};
const sandbox = {
  document: { addEventListener: (name, fn) => { if (name === "alpine:init") onInit = fn; } },
  Alpine: {
    store: () => ({ q: "", phase: "all" }),
    data: (name, factory) => { factories[name] = factory; },
  },
  window: {},
};
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(input.script, "utf8"), sandbox);
onInit();
const readers = input.bindings.map((expression) => new Function(
  "ev", "tgt", "detailsOpen", "copyState", "with (this) { return (" + expression + "); }",
));
function rows(feed) {
  return feed.events.map((ev) => ({
    activity: ev.activity,
    agent: feed.publisherOf(ev),
    texts: readers.map((read) => String(read.call(feed, ev, "", true, ""))),
  }));
}
function component() {
  const feed = factories.broadcastFeed({ cap: 1000 });
  feed.$refs = {};
  feed.$nextTick = (fn) => fn();
  return feed;
}
const preload = component();
preload.$el = { dataset: { events: input.events } };
preload.init();
const live = component();
for (const data of input.frames) {
  live.onSseMessage({ preventDefault: () => {}, detail: { data } });
}
process.stdout.write(JSON.stringify({ preload: rows(preload), live: rows(live) }));
"""


def _stream_text(since: str | None, flt: AnnouncementFilter) -> str:
    """Everything the stream sends for one second from *since*."""
    reader = Operator(
        sub="op-test",
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
    )

    async def _collect() -> list[str]:
        frames = announcement_feed_frames(
            reader,
            start=resolve_feed_start(reader, None, since),
            flt=flt,
            surface="ui",
            liveness=StreamLiveness(ends_at=time.monotonic() + 1.0),
        )
        return [frame async for frame in frames]

    with patch.object(archive_reader, "get_broadcast_client", _DownValkey):
        return "".join(asyncio.run(_collect()))


def test_the_stream_sends_a_stored_row_with_no_name_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The one-second stream asks no resolver, so a slow resolver cannot end it with no row."""
    lookups: list[str] = []
    real_lookup = socket.getaddrinfo

    def _noted_lookup(host: Any, *args: Any, **kwargs: Any) -> Any:
        lookups.append(str(host))
        return real_lookup(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", _noted_lookup)
    _seed(_TENANT_A, activity="a stored row")

    sent = _stream_text(encode_watch_checkpoint(_TENANT_A, 0), AnnouncementFilter())

    assert "a stored row" in sent
    assert lookups == []


async def _store_announcement(admission: AgentAdmission, activity: str) -> None:
    """Store an announcement with the identity the server stamps for *admission*."""
    event = build_trusted_announcement(
        admission,
        tenant_id=_TENANT_A,
        activity=activity,
        target=None,
        targets=[],
        scope=None,
        planned_op_class=None,
        ttl_minutes=None,
        work_ref=None,
        run_id=None,
        phase="start",
        claim_id=None,
        idempotency_key=None,
        ts=datetime.now(UTC),
    )
    async with get_sessionmaker()() as session:
        seq = await next_announcement_seq(session, _TENANT_A)
        session.add(_announcement_row(event, None, seq))
        await session.commit()


async def _announce_from_a_hosted_run(starter: Operator, activity: str) -> None:
    """A hosted run of agent night-shift, started by *starter*."""
    run_id = await seed_agent_run(_TENANT_A, identity_sub=starter.sub, identity_act=_AGENT_CLIENT)
    token = current_agent_run_id_var.set(run_id)
    try:
        with actor_delegation(_AGENT_CLIENT):
            admission = await resolve_agent_admission(starter)
    finally:
        current_agent_run_id_var.reset(token)
    await _store_announcement(admission, activity)


def _a_person() -> Operator:
    return Operator(
        sub=_PERSON,
        raw_jwt="x",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )


def _the_agent_on_its_own_login() -> Operator:
    """Agent night-shift, signed in with its own service account."""
    return Operator(
        sub=_AGENT_LOGIN,
        raw_jwt="x",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
        client_id=_AGENT_CLIENT,
    )


async def _announce_from_a_registered_agent(activity: str) -> None:
    """A registered agent on its own login: its token sub differs from its client id."""
    await seed_agent_principal(_TENANT_A, "agent:triage")
    agent = Operator(
        sub=_TRIAGE_LOGIN,
        raw_jwt="x",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
        client_id="agent:triage",
    )
    await _store_announcement(await resolve_agent_admission(agent), activity)


def _rows_as_shown() -> dict[str, list[dict[str, Any]]]:
    """The stored rows as the Live tab shows them: preloaded, and sent by the stream."""
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        response = _authenticated_client(session_id).get("/ui/broadcast")
    assert response.status_code == 200, response.text
    events_attr = html.unescape(
        response.text.split('id="broadcast-feed"', 1)[1].split("data-events='", 1)[1]
    ).split("'", 1)[0]
    sent = _stream_text(None, AnnouncementFilter())
    frames = [
        line.removeprefix("data: ") for line in sent.splitlines() if line.startswith("data: ")
    ]
    node = shutil.which("node")
    assert node is not None, "these tests run the real script in node"
    run = subprocess.run(
        [node, "-e", _ROW_DRIVER],
        input=json.dumps(
            {
                "script": str(_FEED_JS),
                "events": events_attr,
                "frames": frames,
                "bindings": _row_markup(response.text).bindings,
            }
        ),
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    shown: dict[str, list[dict[str, Any]]] = json.loads(run.stdout)
    return shown


def _assert_the_row_names_only(agent: str, activity: str) -> None:
    """The one stored row shows *agent*, and no login name, preloaded and streamed."""
    shown = _rows_as_shown()
    for view in ("preload", "live"):
        assert [(row["activity"], row["agent"]) for row in shown[view]] == [(activity, agent)], view
        texts = shown[view][0]["texts"]
        assert agent in texts, view
        for login in (_PERSON, _AGENT_LOGIN, _TRIAGE_LOGIN):
            assert [text for text in texts if login in text] == [], (view, login)


class TestRowNamesOnlyTheAgent:
    """The row names the agent that published, and no one the agent acts for."""

    def test_a_hosted_run_the_agent_started_with_its_own_login(self) -> None:
        asyncio.run(_announce_from_a_hosted_run(_the_agent_on_its_own_login(), "own run note"))

        _assert_the_row_names_only(_AGENT_CLIENT, "own run note")

    def test_a_hosted_run_a_person_started(self) -> None:
        asyncio.run(_announce_from_a_hosted_run(_a_person(), "hosted run note"))

        _assert_the_row_names_only(_AGENT_CLIENT, "hosted run note")

    def test_a_registered_agent_on_its_own_login(self) -> None:
        asyncio.run(_announce_from_a_registered_agent("registered agent note"))

        _assert_the_row_names_only("agent:triage", "registered agent note")

    @pytest.mark.parametrize(
        "path", ["/ui/broadcast", "/ui/broadcast?wall=1", "/ui/broadcast/history"]
    )
    def test_the_row_has_no_for_text_and_no_acts_for_field(self, path: str) -> None:
        """Live, wall and history share the row: none says "for" or "Acts for"."""
        session_id = _seed_session_sync(tenant_id=_TENANT_A)
        with respx.mock(assert_all_called=False):
            response = _authenticated_client(session_id).get(path)
        assert response.status_code == 200, response.text
        markup = _row_markup(response.text)

        assert [word for word in markup.words if word.lower() in {"for", "acts"}] == []
        assert [text for text in markup.bindings if "acts for" in text.lower()] == []
        assert "Agent" in markup.words
        assert "publisherOf(ev)" in markup.bindings
        assert "actingfor" not in response.text.lower().replace("-", "").replace("_", "")
        assert "actingFor" not in _FEED_JS.read_text()
