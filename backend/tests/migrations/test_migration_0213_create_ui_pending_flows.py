# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Migration ``0213`` and the pending-flow store on a real PostgreSQL.

The store takes a flow with ``DELETE ... RETURNING``. On PostgreSQL two
replicas that take the same ``state`` at the same moment must get the
flow once. The downgrade drops the table; a second upgrade makes it again.

Needs Docker (testcontainers). CI has it; a sandbox without it skips.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from cryptography.fernet import Fernet
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from meho_backplane.db.engine import reset_engine_for_testing
from meho_backplane.db.migrations import alembic_config
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.session_store import reset_fernet_cache_for_testing
from meho_backplane.ui.auth.verifier_store import PKCEVerifierStore
from tests._container_ready import start_test_container
from tests._pgvector_image import pgvector_test_image


def _docker_socket_present() -> bool:
    """Same Docker heuristic as the other testcontainers-PG suites."""
    return Path("/var/run/docker.sock").exists() or os.environ.get("DOCKER_HOST") is not None


pytestmark = pytest.mark.skipif(
    not _docker_socket_present(),
    reason=(
        "Docker socket unavailable in this sandbox; runs in CI where containers are provisioned."
    ),
)


def _alembic(async_url: str, action: str, revision: str) -> None:
    """Run ``alembic upgrade|downgrade <revision>`` against *async_url*."""
    cfg = alembic_config()
    cfg.set_main_option("sqlalchemy.url", async_url)
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("DATABASE_URL", async_url)
        getattr(command, action)(cfg, revision)


@pytest.fixture(scope="module")
def async_url() -> Iterator[str]:
    """One PostgreSQL migrated to ``0213``."""
    from testcontainers.postgres import PostgresContainer

    image = pgvector_test_image()
    container = start_test_container(lambda: PostgresContainer(image), image=image, what="pgvector")
    try:
        url = container.get_connection_url().replace(
            "postgresql+psycopg2://", "postgresql+asyncpg://"
        )
        _alembic(url, "upgrade", "0213")
        yield url
    finally:
        container.stop()


@pytest.fixture
def _on_postgres(async_url: str, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("DATABASE_URL", async_url)
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_engine_for_testing()
    yield
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_engine_for_testing()


async def _scalar(url: str, sql: str) -> object:
    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:
            return (await conn.execute(text(sql))).scalar()
    finally:
        await engine.dispose()


@pytest.mark.usefixtures("_on_postgres")
async def test_two_replicas_taking_one_state_get_each_flow_once() -> None:
    first, second = PKCEVerifierStore(), PKCEVerifierStore()
    states = [f"pg-state-{n}" for n in range(20)]
    for state in states:
        await first.put(state, code_verifier="v", return_to="/ui/", browser_binding="b")
    results = await asyncio.gather(
        *(store.pop(state) for state in states for store in (first, second))
    )
    assert sum(result is not None for result in results) == len(states)
    assert await first.size() == 0


@pytest.mark.usefixtures("_on_postgres")
async def test_put_back_and_the_size_limit_work_on_postgres(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("meho_backplane.ui.auth.verifier_store.MAX_PENDING_FLOWS", 3)
    store = PKCEVerifierStore()
    for n in range(5):
        await store.put(f"cap-{n}", code_verifier="v", return_to="/ui/", browser_binding="b")
    assert await store.size() == 3
    assert await store.pop("cap-0") is None
    kept = await store.pop("cap-4")
    assert kept is not None
    await store.put_back("cap-4", kept)
    assert await store.pop("cap-4") == kept


def test_downgrade_drops_the_table_and_upgrade_makes_it_again(async_url: str) -> None:
    exists = "SELECT to_regclass('public.ui_pending_flows') IS NOT NULL"
    _alembic(async_url, "downgrade", "0212")
    assert asyncio.run(_scalar(async_url, exists)) is False
    _alembic(async_url, "upgrade", "0213")
    assert asyncio.run(_scalar(async_url, exists)) is True
