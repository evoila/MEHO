# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""SQLAlchemy 2.x async engine + per-request session factory.

The backplane uses **async** SQLAlchemy paired with the ``asyncpg``
driver (per ADR 0004); every
database I/O path off the request hot loop must be ``await``-able so
the FastAPI event loop never blocks on PostgreSQL. This module owns
three responsibilities:

* **Engine creation** — :func:`get_engine` returns a process-wide
  :class:`sqlalchemy.ext.asyncio.AsyncEngine`. The engine is built
  lazily on first call so that test code can patch ``DATABASE_URL``
  via env vars before the first DB-using request fires; it is cached
  for the lifetime of the process so connection pooling actually
  pools.
* **Session factory** — :func:`get_sessionmaker` returns the
  :func:`sqlalchemy.ext.asyncio.async_sessionmaker` bound to the
  process engine. ``expire_on_commit=False`` matches the SQLAlchemy
  2.x async-doc recommendation: with the default value, attribute
  access on a committed ORM object lazily emits I/O, which inside an
  async route is a footgun (the implicit reload would need its own
  ``await``).
* **Per-request dependency** — :func:`get_session` is the FastAPI
  ``Depends`` used by every authenticated route that touches the
  database (audit middleware in T28; product routes from G3 onward).
  It opens a session, hands it to the route, commits on success, and
  rolls back on any exception. The route never sees ``session.begin``
  directly.

Pool sizing is governed by ``DATABASE_POOL_SIZE`` and
``DATABASE_POOL_TIMEOUT`` (see :mod:`meho_backplane.settings`); the
defaults (10 / 30s) match SQLAlchemy 2.x's published guidance for a
single-replica web service. ``pool_pre_ping=True`` is enabled
unconditionally — the cost is one extra ``SELECT 1`` round-trip per
checkout, the benefit is silent recovery from PG restarts and idle
TCP timeouts which are common in cloud environments. The trade-off is
documented at length in the SQLAlchemy 2.x async docs.

References
----------
* https://docs.sqlalchemy.org/en/20/orm/extensions/asyncio.html
* https://docs.sqlalchemy.org/en/20/core/pooling.html#disconnect-handling-pessimistic
"""

from __future__ import annotations

import os
import sqlite3
import weakref
from collections.abc import AsyncIterator
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from meho_backplane.settings import get_settings

__all__ = [
    "create_engine_for_url",
    "dispose_engine",
    "get_engine",
    "get_raw_session",
    "get_session",
    "get_sessionmaker",
    "reset_engine_for_testing",
]


_engine: AsyncEngine | None = None
_sessionmaker: async_sessionmaker[AsyncSession] | None = None


def create_engine_for_url(url: str, *, pool_size: int, pool_timeout: float) -> AsyncEngine:
    """Build a configured :class:`AsyncEngine` for *url*.

    Factored out of :func:`get_engine` so tests (and Alembic's
    ``env.py``) can construct one-off engines without hitting the
    process-wide cache. ``pool_pre_ping=True`` is non-negotiable —
    every checkout pays an extra ``SELECT 1`` round-trip in exchange
    for transparent recovery from idle-TCP-timeouts and PG restarts.

    SQLite (the v0.1 dev / test driver via aiosqlite) uses
    :class:`sqlalchemy.pool.StaticPool` and rejects ``pool_size`` /
    ``pool_timeout`` kwargs at engine-construction time. The kwargs
    are pruned out for SQLite URLs so the same factory function works
    for both the production Postgres pool and the local-dev SQLite
    pool. The pruning is keyed on the SQLAlchemy dialect prefix, not
    on a feature-flag, because the asyncpg vs aiosqlite split is
    deterministic from the URL. A SQLite connection closes its open
    cursors when it closes (:class:`_CursorClosingConnection`).
    """
    pool_kwargs: dict[str, Any] = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        pool_kwargs["connect_args"] = {"factory": _CursorClosingConnection}
    else:
        pool_kwargs["pool_size"] = pool_size
        pool_kwargs["pool_timeout"] = pool_timeout
    engine = create_async_engine(url, future=True, **pool_kwargs)

    if url.startswith("sqlite"):
        _begin_real_sqlite_transactions(engine)

    if url.startswith("sqlite") and os.environ.get("MEHO_SQLITE_FOREIGN_KEYS") == "1":
        # SQLite enforces foreign-key constraints only when ``PRAGMA
        # foreign_keys = ON`` is issued on every connection (the default
        # is OFF, even on aiosqlite). Production runs on PG where FKs
        # are always enforced; the dev/test driver is SQLite, where the
        # default-off behaviour means a test suite cannot catch PG-vs-
        # SQLite divergences like the G9.3-T2 ``graph_edge_history.
        # edge_id`` ``ON DELETE SET NULL`` cascade, which silently
        # nulled the column on PG and left it untouched on SQLite.
        #
        # The PRAGMA is gated on an **opt-in env var** rather than
        # being on by default for SQLite. A blanket enable surfaces a
        # large pre-existing tape of test fixtures that insert
        # FK-referencing rows without seeding the parent (the
        # SQLite-doesn't-enforce-FKs default has masked them since the
        # chassis adopted the per-test SQLite template at #793).
        # Tearing that out is a chassis-wide refactor; the diff-on-
        # write hook does not need it. Tests that *do* exercise the
        # cascade semantics (currently :mod:`tests.test_topology_history_hook`)
        # opt in via the ``_enforce_sqlite_foreign_keys`` autouse
        # fixture, which sets the env var, resets the engine cache,
        # and tears down on yield.
        #
        # Registering on the underlying sync engine fires once per new
        # connection in the async pool. ``sync_engine`` is the
        # documented async-side event-attachment surface (SQLAlchemy
        # 2.x async docs § "Synopsis - Core").
        @event.listens_for(engine.sync_engine, "connect")
        def _sqlite_enable_foreign_keys(
            dbapi_connection: Any,
            _connection_record: Any,
        ) -> None:
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("PRAGMA foreign_keys=ON")
            finally:
                cursor.close()

    return engine


class _CursorClosingConnection(sqlite3.Connection):
    """A SQLite connection that closes its open cursors when it closes.

    A task cancelled during a query (for example a background loop at the
    end of the app) leaves its cursor open: the cancel skips the fetch and
    the close of the cursor. SQLAlchemy then closes the connection. But
    while the cursor lives, the closed connection keeps its read lock on
    the file, and every write of another connection fails with "database
    is locked". The cancel's traceback can keep the cursor alive until the
    garbage collector runs. Closing the cursors first frees the lock at
    once.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._open_cursors: weakref.WeakSet[sqlite3.Cursor] = weakref.WeakSet()

    def _keep(self, made: sqlite3.Cursor) -> sqlite3.Cursor:
        self._open_cursors.add(made)
        return made

    def cursor(self, factory: Any = sqlite3.Cursor) -> Any:
        return self._keep(super().cursor(factory))

    # The C code of execute(), executemany() and executescript() makes its
    # cursor without calling cursor(), so each one is kept here too.
    def execute(self, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
        return self._keep(super().execute(*args, **kwargs))

    def executemany(self, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
        return self._keep(super().executemany(*args, **kwargs))

    def executescript(self, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
        return self._keep(super().executescript(*args, **kwargs))

    def close(self) -> None:
        """Close every open cursor, then the connection, even if a cursor fails.

        The list is emptied first, so a second close() does not touch the
        cursors of a closed connection. The first cursor error is raised
        after the connection is closed.
        """
        open_cursors = list(self._open_cursors)
        self._open_cursors.clear()
        first_error: Exception | None = None
        try:
            for open_cursor in open_cursors:
                try:
                    open_cursor.close()
                except Exception as error:
                    first_error = first_error or error
        finally:
            super().close()
        if first_error is not None:
            raise first_error


def _begin_real_sqlite_transactions(engine: AsyncEngine) -> None:
    """Start a real SQLite transaction before the first savepoint.

    The ``sqlite3`` driver sends ``BEGIN`` only before the first INSERT /
    UPDATE / DELETE. A ``SAVEPOINT`` (from ``session.begin_nested()``)
    outside a transaction opens a transaction of its own, which its
    ``RELEASE`` commits (SQLAlchemy SQLite dialect docs, "Transactions with
    SQLite and the sqlite3 driver"). So when no transaction is open yet,
    MEHO sends ``BEGIN`` before the ``SAVEPOINT``. The savepoint then sits
    inside the outer transaction, and a rollback of that transaction undoes
    every write of it, as on PostgreSQL.

    Reads and ``PRAGMA`` statements before the first write or savepoint
    still run outside a transaction, as the driver does by default.
    """

    @event.listens_for(engine.sync_engine, "savepoint")
    def _sqlite_begin_before_savepoint(conn: Any, _name: str | None) -> None:
        if not conn.connection.driver_connection.in_transaction:
            conn.exec_driver_sql("BEGIN")


def get_engine() -> AsyncEngine:
    """Return the process-wide :class:`AsyncEngine`, creating on first call.

    The engine is cached at module scope; subsequent callers in the
    same process share the connection pool. Tests that need to drop
    the cache (e.g. after monkeypatching ``DATABASE_URL``) should call
    :func:`reset_engine_for_testing`.
    """
    global _engine
    if _engine is None:
        settings = get_settings()
        _engine = create_engine_for_url(
            settings.database_url,
            pool_size=settings.database_pool_size,
            pool_timeout=settings.database_pool_timeout,
        )
    return _engine


def get_sessionmaker() -> async_sessionmaker[AsyncSession]:
    """Return the process-wide :class:`async_sessionmaker`.

    ``expire_on_commit=False`` matches the SQLAlchemy 2.x async-doc
    recommendation: with the default ``True``, post-commit attribute
    access lazily emits I/O, which inside an ``async def`` route turns
    into an implicit blocking reload — a footgun the async docs flag
    explicitly.
    """
    global _sessionmaker
    if _sessionmaker is None:
        _sessionmaker = async_sessionmaker(get_engine(), expire_on_commit=False)
    return _sessionmaker


async def get_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency yielding a transactional :class:`AsyncSession`.

    Wraps the route handler in an outer transaction: SQLAlchemy commits
    when the ``async with session.begin()`` block exits cleanly, rolls
    back on any exception. The session is closed by the
    ``async_sessionmaker`` context manager regardless of outcome.

    Routes consume this via::

        from fastapi import Depends
        from meho_backplane.db.engine import get_session

        @router.get("/widgets")
        async def list_widgets(session: AsyncSession = Depends(get_session)):
            result = await session.execute(select(Widget))
            return result.scalars().all()

    The audit-write middleware (T28) reuses the same factory but does
    its own session lifecycle management because it must commit *before*
    the route handler returns — synchronous-audit semantics are part of
    Goal #11's DoD.

    Service-owned-transaction routes (currently the G9.2 curated-edge
    handlers at :mod:`meho_backplane.api.v1.topology`, whose
    :func:`~meho_backplane.topology.annotate.annotate_edge` /
    :func:`~meho_backplane.topology.annotate.unannotate_edge` callees open
    their own ``async with session.begin()`` blocks) must use
    :func:`get_raw_session` instead; opening a second nested
    ``session.begin()`` on a session that already has one raises
    ``InvalidRequestError: A transaction is already begun on this Session``
    at request time.
    """
    async with get_sessionmaker()() as session, session.begin():
        yield session


async def get_raw_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency yielding a non-transactional :class:`AsyncSession`.

    Same lifecycle as :func:`get_session` (session created by the
    sessionmaker context manager, closed on exit regardless of outcome)
    **minus** the outer ``async with session.begin()`` block. The route
    handler — or, more commonly, the service function the route delegates
    to — is then free to open its own transaction via
    ``async with session.begin():`` without colliding with one already
    pinned by the dependency.

    Use this in lieu of :func:`get_session` whenever the service-layer
    callee manages its own transaction. The G9.2 curated-edge handlers
    (:mod:`meho_backplane.api.v1.topology`) are the current consumers:
    :func:`~meho_backplane.topology.annotate.annotate_edge` and
    :func:`~meho_backplane.topology.annotate.unannotate_edge` open
    ``async with session.begin()`` themselves so the resolve / upsert /
    conflict-scan / audit-write all commit-or-roll-back together;
    layering :func:`get_session`'s implicit ``begin()`` on top of those
    would trigger SQLAlchemy 2.x's
    :class:`~sqlalchemy.exc.InvalidRequestError`
    ("A transaction is already begun on this Session"). The read routes
    on the same module (``GET /edges``) also use this dep for shape
    parity — a read-only flow runs fine without an explicit transaction
    and the consistent shape keeps the four curated-edge routes
    grep-aligned.

    Routes consume this exactly like :func:`get_session`::

        from fastapi import Depends
        from meho_backplane.db.engine import get_raw_session

        @router.post("/edges")
        async def annotate_edge_route(
            session: AsyncSession = Depends(get_raw_session),
        ) -> ...:
            return await annotate_edge(session, ...)
    """
    async with get_sessionmaker()() as session:
        yield session


async def dispose_engine() -> None:
    """Tear down the process-wide engine and reset the cached factory.

    Called from the FastAPI ``lifespan`` shutdown phase so the pool's
    connections are closed cleanly when the worker exits. The
    SQLAlchemy 2.x async docs are emphatic that ``AsyncEngine.dispose``
    must be ``await``\\ ed in async contexts; calling the sync variant
    leaves underlying asyncpg connections reachable only from a
    different event loop, which the GC cannot reliably reach.
    """
    global _engine, _sessionmaker
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _sessionmaker = None


def reset_engine_for_testing() -> None:
    """Clear the cached engine + sessionmaker. Test-only.

    Production code never calls this — :func:`dispose_engine` is the
    correct shutdown path. The cache reset is needed in tests that
    swap ``DATABASE_URL`` between cases (e.g. one case using
    aiosqlite, another using a testcontainers PG); without it the
    second case would silently reuse the first case's pool.
    """
    global _engine, _sessionmaker
    _engine = None
    _sessionmaker = None
