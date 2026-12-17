# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Fixtures for the browser tests of the console.

These start the real console the way ``dev/run.sh`` does -- the dev
server, which is the app plus a sign-in shortcut -- against a database
made for the test and removed with it. A developer's own
``dev/meho-dev.db`` is never opened, so running these changes nothing
they were looking at.

The parts that are the same in all three MEHO web interfaces come from
``meho_ui.testkit``: starting an app, driving its sign-in shortcut,
waiting for htmx and reading the shared top bar. The kit does not know
how to start the console, so this file passes the start command, the
database and the settings; the kit does the rest.

The tests are marked ``e2e`` and the default options leave that marker
out, because they need a browser that a plain checkout does not have.
``make e2e`` is what runs them.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

playwright_sync = pytest.importorskip("playwright.sync_api")

from meho_ui.testkit import (  # noqa: E402
    AppUnderTest,
    StubUser,
    app_under_test,
    free_port,
    stub_identity_provider,
)

#: ``backend/``: the dev server is imported as ``dev.devserver``, so the
#: app has to start with this directory on the path.
BACKEND = Path(__file__).resolve().parents[2]


#: Who the browser tests are signed in as. The ``sub`` is the one
#: ``dev/devserver.py`` writes into the session row, and the two have to
#: agree: the console compares the token's ``sub`` and ``tenant_id``
#: against the row and lifts no role at all when they differ.
_DEV_SUB = "dev-operator"
_ROLE = "tenant_admin"
_AUDIENCE = "meho"


def _dev_tenant_id(db_path: Path) -> uuid.UUID:
    """The id of the ``default`` tenant, as the migrations minted it.

    Migration 0028 seeds the tenant with a fresh id in every database,
    so the id cannot be written here. ``dev/tenant.py`` looks it up by
    slug for the same reason.
    """
    with sqlite3.connect(db_path) as connection:
        row = connection.execute("SELECT id FROM tenant WHERE slug = 'default'").fetchone()
    if row is None:
        raise AssertionError("the migrated database has no tenant with the slug 'default'")
    stored = row[0]
    return uuid.UUID(bytes=stored) if isinstance(stored, bytes) else uuid.UUID(str(stored))


def _settings(db_path: Path, port: int, issuer: str, access_token: str) -> dict[str, str]:
    """The settings the console needs to start.

    The issuer is the throwaway one the kit runs, and *access_token* is
    a token it signed. The console re-verifies the session's token to
    lift the operator's role, and that lift fails soft -- so without a
    token it can verify the console still opens and then answers 401 on
    every surface that asks for a role, which is most of the menu.
    """
    return {
        "DATABASE_URL": f"sqlite+aiosqlite:///{db_path}",
        "KEYCLOAK_ISSUER_URL": issuer,
        "KEYCLOAK_AUDIENCE": _AUDIENCE,
        "MEHO_DEV_ACCESS_TOKEN": access_token,
        "BACKPLANE_URL": f"http://127.0.0.1:{port}",
        # Both are URL-safe base64 32-byte keys. Made per run: nothing
        # outlives the test, so nothing has to be kept.
        "UI_SESSION_ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "APPROVAL_HANDOFF_ENCRYPTION_KEY": Fernet.generate_key().decode(),
        # Keeps the descriptor embedding off the real model, which would
        # otherwise download weights the first time the app starts.
        "MEHO_TEST_STUB_DESCRIPTOR_EMBEDDING": "1",
    }


@pytest.fixture(scope="session")
def console(tmp_path_factory: pytest.TempPathFactory) -> Iterator[AppUnderTest]:
    """The console, started once for the module and stopped afterwards."""
    db_path = tmp_path_factory.mktemp("console-e2e") / "console.db"
    port = free_port()
    migrate_env = {
        "DATABASE_URL": f"sqlite+aiosqlite:///{db_path}",
        "KEYCLOAK_ISSUER_URL": "http://127.0.0.1:1/realms/meho",
        "KEYCLOAK_AUDIENCE": _AUDIENCE,
        "UI_SESSION_ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "APPROVAL_HANDOFF_ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "MEHO_TEST_STUB_DESCRIPTOR_EMBEDDING": "1",
    }

    migrate = subprocess.run(
        [sys.executable, "-m", "meho_backplane.db.migrate"],
        cwd=BACKEND,
        env={**os.environ, **migrate_env, "MIGRATION_DB_WAIT_SECONDS": "0"},
        capture_output=True,
        text=True,
    )
    if migrate.returncode != 0:
        pytest.fail(
            f"the database for the test could not be migrated "
            f"(exit {migrate.returncode})\n{migrate.stdout}\n{migrate.stderr}"
        )

    command = [
        sys.executable,
        "-m",
        "uvicorn",
        "dev.devserver:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
    ]
    operator = StubUser(sub=_DEV_SUB, name="Dev Operator", role=_ROLE)
    with stub_identity_provider(users=(operator,)) as issuer:
        token = issuer.token(
            _ROLE,
            audience=_AUDIENCE,
            role_claim="tenant_role",
            extra={"tenant_id": str(_dev_tenant_id(db_path))},
        )
        env = {**migrate_env, **_settings(db_path, port, issuer.issuer, token)}
        # The kit waits 60s by default, which is not enough here: a cold
        # start writes every connector's operations into the fresh
        # database before the app answers, and that alone takes longer
        # than a minute on a laptop. Started once per session, so the
        # wait is paid once.
        with app_under_test(
            command,
            port=port,
            env=env,
            cwd=BACKEND,
            ready_path="/healthz",
            ready_timeout=300.0,
        ) as running:
            yield running


@pytest.fixture(scope="session")
def browser() -> Iterator[object]:
    """One browser for the whole run; each test gets its own page."""
    with playwright_sync.sync_playwright() as play:
        try:
            launched = play.chromium.launch()
        except Exception as exc:  # the browser binaries are not installed
            pytest.skip(f"chromium not available: {exc}")
        try:
            yield launched
        finally:
            launched.close()


@pytest.fixture
def page(browser: object) -> Iterator[object]:
    """A fresh page, with the htmx tracker installed before it navigates."""
    from meho_ui.testkit import install_htmx_tracker

    context = browser.new_context(viewport={"width": 1440, "height": 900})  # type: ignore[attr-defined]
    install_htmx_tracker(context)
    opened = context.new_page()
    try:
        yield opened
    finally:
        context.close()
