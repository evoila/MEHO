# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the read-only PostgreSQL wire-protocol connector (#2236).

Coverage matrix (per Task #2236 acceptance criteria):

* **Registration** -- ``postgres`` resolves via ``register_connector_v2``
  (versioned triple + wildcard), appears in ``all_connectors_v2()`` and
  ``registered_product_tokens()``; every op is safe/read-only/no-approval with
  a closed schema.
* **Double read-only enforcement** -- a non-allowlisted first keyword
  (``INSERT`` / ``UPDATE`` / ``DELETE`` / ``CREATE`` / ...) is rejected by
  :func:`assert_read_only_sql` *before* a connection is opened; the
  server-enforced half (``default_transaction_read_only=on``) is asserted at
  connect time (the session flag is a startup parameter) and exercised
  live in :mod:`tests.integration.test_connectors_postgres_container`.
* **Optional auth** -- a ``secret_ref=None`` (trust-auth) target connects with
  no password; a credentialled target passes the password to asyncpg and it
  never appears in logs (``capture_logs`` assertion).
* **Op payloads** -- ``list_tables`` returns vacuum/analyze stats; the row
  normaliser coerces temporals to ISO-8601; ``fingerprint`` returns the
  version/recovery/encoding/checksum fields + per-database sizes.
* **Live dispatch** -- the connector registers, an unknown op returns the
  ``unknown_op`` envelope, and a curated op dispatches end-to-end.

The wire is faked with an in-memory connection double; the in-process Vault
fake exercises the real credential loader. Mirrors
:mod:`tests.test_connectors_loki`.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import re
import threading
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import asyncpg
import pytest
import structlog
from packaging.specifiers import SpecifierSet
from packaging.version import Version
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors._shared.dial_guard import DialHostUnresolvedError
from meho_backplane.connectors._shared.gsm_creds import GcpSecretManagerReadError
from meho_backplane.connectors.postgres import (
    PG_OPS,
    PostgresConnector,
    PostgresReadOnlyError,
    assert_read_only_sql,
)
from meho_backplane.connectors.postgres import connector as connector_module
from meho_backplane.connectors.postgres import queries as queries_module
from meho_backplane.connectors.postgres import session as session_module
from meho_backplane.connectors.postgres.connector import _classify_fingerprint_error
from meho_backplane.connectors.postgres.queries import CURATED_SETTINGS
from meho_backplane.connectors.postgres.session import (
    ALLOWED_FIRST_KEYWORDS,
    DEFAULT_STATEMENT_TIMEOUT_MS,
    DEFAULT_TRUST_USER,
    MAX_SQL_LENGTH,
    connect_read_only,
    first_significant_keyword,
)
from meho_backplane.connectors.registry import (
    all_connectors_v2,
    clear_registry,
    register_connector_v2,
    registered_product_tokens,
)
from meho_backplane.connectors.resolver import resolve_connector
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._handler_resolve import reset_handler_cache
from meho_backplane.settings import get_settings
from meho_backplane.targets.ssrf_guard import TargetDestinationBlockedError
from tests._time_limits import coverage_time_limit

from ._vault_fakes import install_fake_client

_PRODUCT = "postgres"
_VERSION = "16"
_IMPL_ID = "postgres-wire"
_CONNECTOR_ID = "postgres-wire-16"

_PG_HOST = "pg.test.invalid"
_PG_PORT = 5432

#: A clearly-fake password that must never reach a log line.
_CANARY_PASSWORD = "pg-canary-must-not-leak-12345"  # trufflehog:ignore


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin chassis env vars Settings reads (Vault client + dispatcher)."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    """Reset dispatcher/handler caches + connector registry around every test."""
    reset_dispatcher_caches()
    reset_handler_cache()
    clear_registry()
    register_connector_v2(
        product=_PRODUCT, version=_VERSION, impl_id=_IMPL_ID, cls=PostgresConnector
    )
    register_connector_v2(product=_PRODUCT, version="", impl_id="", cls=PostgresConnector)
    yield
    reset_dispatcher_caches()
    reset_handler_cache()
    clear_registry()


@pytest.fixture
def _stub_embedding(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    """Deterministic embedding stub so registration doesn't pull ONNX."""
    monkeypatch.setattr(
        "meho_backplane.operations.typed_register.encode_endpoint_text",
        AsyncMock(return_value=[0.1] * 384),
    )
    return AsyncMock()


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    """AsyncSession against the autouse-migrated per-worker SQLite engine."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        yield s


class _PgTarget:
    """Target satisfying both the connector shape and the resolver shape."""

    def __init__(
        self,
        *,
        secret_ref: str | None = None,
        host: str = _PG_HOST,
        port: int | None = _PG_PORT,
    ) -> None:
        self.product = _PRODUCT
        self.fingerprint = type("_FP", (), {"version": _VERSION})()
        self.preferred_impl_id: str | None = None
        self.id: UUID = uuid.uuid4()
        self.tenant_id: UUID = uuid.UUID("00000000-0000-0000-0000-0000000000c0")
        self.name = "pg-reads"
        self.host = host
        self.port = port
        self.secret_ref = secret_ref
        self.auth_model = None
        self.verify_tls = True
        self.tls_ca_pin = None
        self.tls_server_name = None
        self.extras: dict[str, Any] = {}


def _make_operator() -> Operator:
    """Operator carrying a non-empty raw_jwt (the fail-closed gate passes)."""
    return Operator(
        sub="op-reads-pg",
        name="PG Reads Operator",
        email=None,
        raw_jwt="op.reads.pg.jwt",
        tenant_id=UUID("00000000-0000-0000-0000-0000000000c4"),
        tenant_role=TenantRole.OPERATOR,
    )


class _FakeCursor:
    def __init__(self, records: list[dict[str, Any]]) -> None:
        self._records = records

    async def fetch(self, n: int) -> list[dict[str, Any]]:
        return self._records[:n]


class _FakeTxn:
    def __init__(self, conn: _FakeConn) -> None:
        self._conn = conn

    async def __aenter__(self) -> _FakeTxn:
        return self

    async def __aexit__(self, *exc: object) -> bool:
        return False


class _FakeConn:
    """Minimal asyncpg.Connection double for the query surface."""

    def __init__(
        self,
        *,
        fetch_result: list[dict[str, Any]] | None = None,
        fetchrow_result: dict[str, Any] | None = None,
        fetchval_result: Any = 1,
        cursor_records: list[dict[str, Any]] | None = None,
        fetch_by_sql: dict[str, list[dict[str, Any]]] | None = None,
        fetchrow_by_sql: dict[str, dict[str, Any] | None] | None = None,
    ) -> None:
        self._fetch_result = fetch_result or []
        self._fetchrow_result = fetchrow_result
        self._fetchval_result = fetchval_result
        self._cursor_records = cursor_records or []
        # Optional per-query routing for ops that issue several reads over one
        # connection (postgres.replication): the first marker that is a
        # substring of the executed SQL selects the canned result. Unset =>
        # the single-result fields above (every other op's shape).
        self._fetch_by_sql = fetch_by_sql
        self._fetchrow_by_sql = fetchrow_by_sql
        self.closed = False
        self.readonly_txn: bool | None = None
        self.cursor_sql: str | None = None

    async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        if self._fetch_by_sql is not None:
            for marker, records in self._fetch_by_sql.items():
                if marker in sql:
                    return records
        return self._fetch_result

    async def fetchrow(self, sql: str, *args: Any) -> dict[str, Any] | None:
        if self._fetchrow_by_sql is not None:
            for marker, record in self._fetchrow_by_sql.items():
                if marker in sql:
                    return record
        return self._fetchrow_result

    async def fetchval(self, sql: str, *args: Any) -> Any:
        return self._fetchval_result

    def transaction(self, *, readonly: bool = False) -> _FakeTxn:
        self.readonly_txn = readonly
        return _FakeTxn(self)

    async def cursor(self, sql: str) -> _FakeCursor:
        self.cursor_sql = sql
        return _FakeCursor(self._cursor_records)

    async def close(self) -> None:
        self.closed = True


def _patch_connection(monkeypatch: pytest.MonkeyPatch, conn: _FakeConn) -> AsyncMock:
    """Patch the connector's ``connect_read_only`` to yield *conn*."""
    mock = AsyncMock(return_value=conn)
    monkeypatch.setattr(connector_module, "connect_read_only", mock)
    return mock


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def test_postgres_resolves_versioned_and_wildcard_and_appears_in_registry() -> None:
    """AC: postgres resolves via register_connector_v2 (versioned + wildcard)."""
    registry = all_connectors_v2()
    assert registry[("postgres", "16", "postgres-wire")] is PostgresConnector
    assert registry[("postgres", "", "")] is PostgresConnector
    assert "postgres" in registered_product_tokens()

    assert resolve_connector(_PgTarget()) is PostgresConnector
    fresh = _PgTarget()
    fresh.fingerprint = type("_FP", (), {"version": None})()
    assert resolve_connector(fresh) is PostgresConnector


def test_supported_version_range_follows_vendor_support() -> None:
    """AC: the range is 15 to 18, the releases the vendor still supports.

    Matched with the same ``SpecifierSet`` the resolver applies. 13 and 14 are
    out of vendor support, and 19 is not tested yet.
    """
    version_range = PostgresConnector.supported_version_range
    assert version_range is not None
    spec = SpecifierSet(version_range)
    for version in ("12", "13", "14", "19"):
        assert Version(version) not in spec, version
    for version in ("15", "16", "17", "18"):
        assert Version(version) in spec, version


@pytest.mark.parametrize(
    "version",
    [
        "13",
        "14.12",
        "19",
        "13.16 (Debian 13.16-1.pgdg120+1)",
        "14.13 (Ubuntu 14.13-0ubuntu0.22.04.1)",
    ],
)
def test_resolver_does_not_pick_postgres_outside_the_range(version: str) -> None:
    """AC: a target with a detected version outside the range is not picked.

    The fallback registration still serves an unknown version, and a probe
    still finds the connector, so the target can be probed after an upgrade.
    """
    from meho_backplane.connectors.resolver import NoMatchingConnector

    target = _PgTarget()
    target.fingerprint = type("_FP", (), {"version": version})()
    with pytest.raises(NoMatchingConnector, match=r"postgres-wire supports >=15,<19"):
        resolve_connector(target)
    assert resolve_connector(target, for_probe=True) is PostgresConnector


@pytest.mark.parametrize("version", ["15", "18.1", "16.4 (Debian 16.4-1.pgdg120+2)"])
def test_resolver_picks_postgres_inside_the_range(version: str) -> None:
    """A detected version inside the range still resolves."""
    target = _PgTarget()
    target.fingerprint = type("_FP", (), {"version": version})()
    assert resolve_connector(target) is PostgresConnector


@pytest.mark.asyncio
@pytest.mark.parametrize("version", ["13", "13.16 (Debian 13.16-1.pgdg120+1)"])
async def test_dispatch_on_old_postgres_returns_no_connector_naming_the_range(
    _stub_embedding: AsyncMock, session: AsyncSession, version: str
) -> None:
    """AC: a call on a PostgreSQL 13 target is refused; the error names the range.

    The version as the probe stores it, with the distribution's build text,
    is refused too.
    """
    await PostgresConnector.register_operations()
    target = _PgTarget(secret_ref=None)
    target.fingerprint = type("_FP", (), {"version": version})()
    result = await dispatch(
        operator=_make_operator(),
        connector_id=_CONNECTOR_ID,
        op_id="postgres.databases",
        target=target,
        params={},
    )
    assert result.status == "error"
    assert result.error.startswith("no_connector")
    assert ">=15,<19" in str(result.extras["exception_message"])


def test_connector_fit_names_the_range_for_an_old_postgres() -> None:
    """AC: a target on PostgreSQL 13 is not served; the warning names the range."""
    from meho_backplane.checks.connector_fit import connector_fit

    target = _PgTarget()
    target.fingerprint = type("_FP", (), {"version": "13"})()
    fit = connector_fit("postgres-wire-16", target)
    assert fit.warning is not None
    assert PostgresConnector.supported_version_range in fit.warning


def test_every_op_is_safe_read_only_with_closed_schema() -> None:
    """AC: no write op -- every registered op is safe/read-only/no-approval."""
    assert {op.op_id for op in PG_OPS} == {
        "postgres.databases",
        "postgres.schemas",
        "postgres.tables",
        "postgres.indexes",
        "postgres.activity",
        "postgres.settings",
        "postgres.replication",
        "postgres.query",
    }
    for op in PG_OPS:
        assert op.safety_level == "safe", op.op_id
        assert op.requires_approval is False, op.op_id
        assert "read-only" in op.tags, op.op_id
        assert op.parameter_schema.get("additionalProperties") is False, op.op_id


# ---------------------------------------------------------------------------
# Read-only keyword gate -- rejected before a connection is opened
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO t VALUES (1)",
        "update t set x = 1",
        "DELETE FROM t",
        "CREATE TABLE t (i int)",
        "DROP TABLE t",
        "ALTER TABLE t ADD COLUMN c int",
        "TRUNCATE t",
        "GRANT SELECT ON t TO r",
        "COPY t FROM STDIN",
        "CALL do_thing()",
        "DO $$ BEGIN END $$",
        "REFRESH MATERIALIZED VIEW mv",
        "",
        "   ",
        ";;;",
    ],
)
def test_read_only_gate_rejects_non_read_first_keyword(sql: str) -> None:
    """AC: a non-allowlisted first keyword is rejected before execution."""
    with pytest.raises(PostgresReadOnlyError):
        assert_read_only_sql(sql)


@pytest.mark.parametrize(
    ("sql", "keyword"),
    [
        ("SELECT 1", "SELECT"),
        ("  select now()", "SELECT"),
        ("/* audit */ (SELECT 1)", "SELECT"),
        ("-- lead comment\nSHOW all", "SHOW"),
        ("WITH x AS (SELECT 1) SELECT * FROM x", "WITH"),
        ("EXPLAIN SELECT 1", "EXPLAIN"),
        ("TABLE pg_class", "TABLE"),
        ("VALUES (1), (2)", "VALUES"),
    ],
)
def test_read_only_gate_accepts_read_verbs(sql: str, keyword: str) -> None:
    """The six read verbs (with comments/parens skipped) pass the gate."""
    assert first_significant_keyword(sql) == keyword
    assert keyword in ALLOWED_FIRST_KEYWORDS
    assert_read_only_sql(sql)  # returns None; raises on violation


@pytest.mark.parametrize(
    ("sql", "keyword"),
    [
        ("/* a /* b */ c */ SELECT 1", "SELECT"),
        ("/* a /* b /* c */ d */ e */ SHOW all", "SHOW"),
        ("/* a /* b */ SELECT */ DO $$ BEGIN END $$", "DO"),
        ("/* a /* b /* c */ SELECT */ d */ SET x = 1", "SET"),
        ("/* -- not a line comment\n */ SELECT 1", "SELECT"),
        ("/* a -- b */ c */ VALUES (1)", "C"),
        ("/**/ /*/ x */ TABLE t", "TABLE"),
        ("/* a /* b */ SELECT 1", ""),
        ("/* a /* b /* c */ d */ SELECT 1", ""),
        ("-- x\rSELECT 1", "SELECT"),
        ("-- x\rZAP a = 'x' /*\nSELECT */", "ZAP"),
        ("-- x\rZAP $$BEGIN PERFORM 1; END$$ /*\nSELECT */", "ZAP"),
        ("-- x\rZAP FROM t /*\nSELECT */", "ZAP"),
    ],
)
def test_first_keyword_skips_nested_block_comments_like_the_server(sql: str, keyword: str) -> None:
    """Block comments nest: the first word is the one PostgreSQL runs."""
    assert first_significant_keyword(sql) == keyword


@pytest.mark.parametrize("line_end", ["\n", "\r"])
def test_first_keyword_reads_many_line_comments_in_one_pass(line_end: str) -> None:
    """Many leading line comments are read in time that grows with the text length."""
    sql = f"-- x{line_end}" * 300_000 + "SELECT 1"
    started = time.perf_counter()
    assert first_significant_keyword(sql) == "SELECT"
    assert time.perf_counter() - started < coverage_time_limit(2.0)


@pytest.mark.parametrize(
    "sql",
    [
        "/* a /* b */ SELECT */ DO $$ BEGIN PERFORM 1; END $$",
        "/* a /* b */ SELECT */ SET work_mem = '1GB'",
        "/* a /* b */ SELECT */ COPY t TO PROGRAM 'cat'",
        "/* a /* b */ SELECT 1",
        "-- x\rZAP a = 'x' /*\nSELECT */",
        "-- x\rZAP $$BEGIN PERFORM 1; END$$ /*\nSELECT */",
        "-- x\rZAP FROM t /*\nSELECT */",
    ],
)
@pytest.mark.asyncio
async def test_query_op_after_nested_comment_is_refused_before_connecting(
    _stub_embedding: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    sql: str,
) -> None:
    """postgres.query reads the first word after nested comments and opens no connection."""
    await PostgresConnector.register_operations()
    mock = _patch_connection(monkeypatch, _FakeConn())
    result = await dispatch(
        operator=_make_operator(),
        connector_id=_CONNECTOR_ID,
        op_id="postgres.query",
        target=_PgTarget(secret_ref=None),
        params={"sql": sql},
    )
    assert result.status == "error"
    assert "read-only" in str(result.extras.get("exception_message", result.error))
    assert mock.await_count == 0


@pytest.mark.parametrize(
    "sql",
    ["/* audit */ SELECT 1", "/* a /* b */ c */ SELECT 1", "-- x\rSELECT 1"],
)
@pytest.mark.asyncio
async def test_query_op_after_closed_comments_reaches_the_connection(
    _stub_embedding: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    sql: str,
) -> None:
    """A read with a plain or nested comment in front runs on the connection."""
    await PostgresConnector.register_operations()
    conn = _FakeConn(cursor_records=[{"x": 1}], fetchval_result=False)
    mock = _patch_connection(monkeypatch, conn)
    result = await dispatch(
        operator=_make_operator(),
        connector_id=_CONNECTOR_ID,
        op_id="postgres.query",
        target=_PgTarget(secret_ref=None),
        params={"sql": sql},
    )
    assert result.status == "ok", result.error
    assert mock.await_count == 1
    assert conn.cursor_sql == sql


async def _count_approval_requests(session: AsyncSession) -> int:
    return int(
        (await session.execute(select(func.count()).select_from(ApprovalRequest))).scalar_one()
    )


@pytest.mark.asyncio
async def test_query_op_text_over_the_length_limit_returns_invalid_params(
    _stub_embedding: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A text one character over the limit gets invalid_params, opens nothing, stores nothing."""
    await PostgresConnector.register_operations()
    mock = _patch_connection(monkeypatch, _FakeConn())
    sql = "SELECT 1" + " " * (MAX_SQL_LENGTH + 1 - len("SELECT 1"))
    assert len(sql) == MAX_SQL_LENGTH + 1
    result = await dispatch(
        operator=_make_operator(),
        connector_id=_CONNECTOR_ID,
        op_id="postgres.query",
        target=_PgTarget(secret_ref=None),
        params={"sql": sql},
    )
    assert result.status == "error"
    assert result.error.startswith("invalid_params"), result.error
    assert mock.await_count == 0
    assert await _count_approval_requests(session) == 0


@pytest.mark.asyncio
async def test_query_op_text_at_the_length_limit_runs(
    _stub_embedding: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A text of exactly the limit passes the schema and runs on the connection."""
    await PostgresConnector.register_operations()
    conn = _FakeConn(cursor_records=[{"x": 1}], fetchval_result=False)
    mock = _patch_connection(monkeypatch, conn)
    sql = "SELECT 1" + " " * (MAX_SQL_LENGTH - len("SELECT 1"))
    result = await dispatch(
        operator=_make_operator(),
        connector_id=_CONNECTOR_ID,
        op_id="postgres.query",
        target=_PgTarget(secret_ref=None),
        params={"sql": sql},
    )
    assert result.status == "ok", result.error
    assert mock.await_count == 1
    assert conn.cursor_sql == sql


@pytest.mark.parametrize(
    "sql",
    [
        "/*" + "x" * (MAX_SQL_LENGTH - 2),
        "--" + "x" * (MAX_SQL_LENGTH - 2),
        "/* " + "a " * ((MAX_SQL_LENGTH - 3) // 2),
    ],
    ids=["one-block-comment", "one-line-comment", "block-comment-of-short-words"],
)
@pytest.mark.asyncio
async def test_statement_checks_of_the_longest_text_end_quickly(
    monkeypatch: pytest.MonkeyPatch, sql: str
) -> None:
    """The longest comment-only text is refused within a wide time bound."""
    assert len(sql) <= MAX_SQL_LENGTH
    mock = _patch_connection(monkeypatch, _FakeConn())
    started = time.perf_counter()
    with pytest.raises(PostgresReadOnlyError):
        await PostgresConnector().run_query(_make_operator(), _PgTarget(), {"sql": sql})
    assert time.perf_counter() - started < coverage_time_limit(5.0)
    mock.assert_not_awaited()


@pytest.mark.asyncio
async def test_statement_checks_run_off_the_event_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """While the statement checks run, the event loop keeps running other tasks."""
    loop_ran = threading.Event()
    seen_by_check: list[bool] = []

    def _waiting_gate(sql: str) -> None:
        seen_by_check.append(loop_ran.wait(timeout=5.0))
        assert_read_only_sql(sql)

    async def _mark_loop_ran() -> None:
        loop_ran.set()

    monkeypatch.setattr(connector_module, "assert_read_only_sql", _waiting_gate)
    _patch_connection(monkeypatch, _FakeConn())
    marker = asyncio.create_task(_mark_loop_ran())
    with pytest.raises(PostgresReadOnlyError):
        await PostgresConnector().run_query(_make_operator(), _PgTarget(), {"sql": "DELETE FROM t"})
    await marker
    assert seen_by_check == [True]


@pytest.mark.asyncio
async def test_run_query_rejects_write_without_opening_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A write via postgres.query is refused before any connection is opened."""
    mock = _patch_connection(monkeypatch, _FakeConn())
    connector = PostgresConnector()
    with pytest.raises(PostgresReadOnlyError):
        await connector.run_query(_make_operator(), _PgTarget(), {"sql": "DELETE FROM t"})
    mock.assert_not_awaited()


# ---------------------------------------------------------------------------
# Server-enforced read-only + optional auth (connect_read_only)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_connect_trust_auth_sends_no_password_and_read_only_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC: a secret_ref=None (trust-auth) target connects with no password.

    Also asserts the server-enforced half of read-only: the connection is
    opened with ``default_transaction_read_only=on`` as a startup parameter.
    """
    fake_connect = AsyncMock(return_value=_FakeConn())
    monkeypatch.setattr(session_module.asyncpg, "connect", fake_connect)

    conn = await connect_read_only(_PgTarget(secret_ref=None), None)
    assert conn is not None

    kwargs = fake_connect.await_args.kwargs
    assert kwargs["user"] == DEFAULT_TRUST_USER
    assert "password" not in kwargs
    assert kwargs["server_settings"]["default_transaction_read_only"] == "on"
    assert kwargs["server_settings"]["statement_timeout"] == str(DEFAULT_STATEMENT_TIMEOUT_MS)
    assert kwargs["port"] == _PG_PORT


@pytest.mark.asyncio
async def test_connect_credentialled_passes_password_and_never_logs_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC: a credentialled target passes the password to asyncpg, unlogged."""
    fake_connect = AsyncMock(return_value=_FakeConn())
    monkeypatch.setattr(session_module.asyncpg, "connect", fake_connect)
    install_fake_client(monkeypatch, secret={"username": "pg_ro", "password": _CANARY_PASSWORD})

    with structlog.testing.capture_logs() as logs:
        await connect_read_only(_PgTarget(secret_ref="targets/op-reads/pg"), _make_operator())

    kwargs = fake_connect.await_args.kwargs
    assert kwargs["user"] == "pg_ro"
    assert kwargs["password"] == _CANARY_PASSWORD
    assert kwargs["server_settings"]["default_transaction_read_only"] == "on"

    # The password must not appear anywhere in the captured structured logs.
    serialized = repr(logs)
    assert _CANARY_PASSWORD not in serialized


@pytest.mark.asyncio
async def test_connect_credentialled_without_operator_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A credentialled target on an operator-less path fails closed (no connect)."""
    fake_connect = AsyncMock(return_value=_FakeConn())
    monkeypatch.setattr(session_module.asyncpg, "connect", fake_connect)

    with pytest.raises(ValueError, match="no authenticated operator"):
        await connect_read_only(_PgTarget(secret_ref="targets/x/pg"), None)
    fake_connect.assert_not_awaited()


# ---------------------------------------------------------------------------
# Op payloads -- row shaping + JSON coercion
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_tables_returns_vacuum_stats_and_iso_timestamps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC: list_tables returns vacuum/analyze stats; temporals become ISO-8601."""
    last_vacuum = dt.datetime(2026, 7, 9, 12, 0, tzinfo=dt.UTC)
    conn = _FakeConn(
        fetch_result=[
            {
                "schema": "public",
                "name": "orders",
                "live_tuples": 1000,
                "dead_tuples": 42,
                "mods_since_analyze": 7,
                "last_vacuum": last_vacuum,
                "last_autovacuum": None,
                "last_analyze": last_vacuum,
                "last_autoanalyze": None,
                "vacuum_count": 3,
                "autovacuum_count": 9,
                "analyze_count": 2,
                "autoanalyze_count": 8,
                "total_bytes": 8192,
                "table_bytes": 4096,
                "indexes_bytes": 4096,
            }
        ]
    )
    _patch_connection(monkeypatch, conn)

    result = await PostgresConnector().list_tables(
        _make_operator(), _PgTarget(), {"schema": "public"}
    )
    row = result["tables"][0]
    assert row["dead_tuples"] == 42
    assert row["autovacuum_count"] == 9
    assert row["last_vacuum"] == last_vacuum.isoformat()
    assert row["last_autovacuum"] is None
    assert conn.closed is True


@pytest.mark.asyncio
async def test_activity_omits_query_text(monkeypatch: pytest.MonkeyPatch) -> None:
    """postgres.activity returns sessions but never the in-flight query text."""
    conn = _FakeConn(
        fetch_result=[{"pid": 42, "database": "app", "username": "svc", "state": "active"}]
    )
    _patch_connection(monkeypatch, conn)
    result = await PostgresConnector().activity(_make_operator(), _PgTarget(), {})
    assert result["sessions"][0]["pid"] == 42
    assert "query" not in result["sessions"][0]


def test_activity_sql_reads_only_a_hidden_flag_from_the_query_text() -> None:
    """The query text is compared on the server; only a boolean comes back."""
    selected = queries_module._ACTIVITY_SQL.split("FROM", 1)[0]
    assert "AS details_hidden" in selected
    assert not re.search(r"^\s*query\s*,?$", selected, re.MULTILINE)


@pytest.mark.asyncio
async def test_activity_with_hidden_sessions_is_not_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A login without pg_read_all_stats sees other sessions with no state.

    Those rows must not read as "not idle": the answer says it is not complete.
    """
    conn = _FakeConn(
        fetch_result=[
            {"pid": 1, "state": "active", "details_hidden": False},
            {"pid": 2, "state": None, "details_hidden": True},
            {"pid": 3, "state": None, "details_hidden": True},
        ]
    )
    _patch_connection(monkeypatch, conn)
    result = await PostgresConnector().activity(_make_operator(), _PgTarget(), {})
    assert result["hidden_sessions"] == 2
    assert result["complete"] is False


@pytest.mark.parametrize(
    "rows",
    [
        [],
        [{"pid": 1, "state": "idle", "details_hidden": False}],
        # A NULL flag is not a hidden session (the SQL folds NULL to false).
        [{"pid": 1, "state": "idle", "details_hidden": None}],
    ],
)
@pytest.mark.asyncio
async def test_activity_with_every_session_visible_is_complete(
    monkeypatch: pytest.MonkeyPatch, rows: list[dict[str, Any]]
) -> None:
    """No hidden session (also an empty list) gives complete=true."""
    _patch_connection(monkeypatch, _FakeConn(fetch_result=rows))
    result = await PostgresConnector().activity(_make_operator(), _PgTarget(), {})
    assert result["hidden_sessions"] == 0
    assert result["complete"] is True


@pytest.mark.asyncio
async def test_settings_lists_names_the_server_did_not_return(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unknown or unreadable name is listed in missing, never dropped silently."""
    conn = _FakeConn(fetch_result=[{"name": "work_mem", "setting": "4096"}])
    _patch_connection(monkeypatch, conn)
    result = await PostgresConnector().settings(
        _make_operator(),
        _PgTarget(),
        {"names": ["work_mem", "no_such_setting", "Work_Mem", "no_such_setting"]},
    )
    assert [row["name"] for row in result["settings"]] == ["work_mem"]
    # Names are matched as written, and an asked name is listed once.
    assert result["missing"] == ["no_such_setting", "Work_Mem"]
    assert result["complete"] is False


@pytest.mark.asyncio
async def test_settings_curated_set_with_an_empty_answer_is_not_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An empty pg_settings answer is never a complete curated read."""
    _patch_connection(monkeypatch, _FakeConn(fetch_result=[]))
    result = await PostgresConnector().settings(_make_operator(), _PgTarget(), {})
    assert result["settings"] == []
    assert result["missing"] == list(CURATED_SETTINGS)
    assert result["complete"] is False


@pytest.mark.asyncio
async def test_settings_with_every_name_returned_is_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every asked name has a row: complete=true and nothing missing."""
    rows = [{"name": name, "setting": "x"} for name in CURATED_SETTINGS]
    _patch_connection(monkeypatch, _FakeConn(fetch_result=rows))
    result = await PostgresConnector().settings(_make_operator(), _PgTarget(), {})
    assert result["missing"] == []
    assert result["complete"] is True


@pytest.mark.asyncio
async def test_second_tenant_reads_with_its_own_operator_and_own_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two tenants on one connector: each call connects as its own operator.

    The second tenant's partial answer does not change the first tenant's.
    """
    other = Operator(
        sub="op-reads-pg-b",
        name="PG Reads Operator B",
        email=None,
        raw_jwt="op.reads.pg.b.jwt",
        tenant_id=UUID("00000000-0000-0000-0000-0000000000d4"),
        tenant_role=TenantRole.OPERATOR,
    )
    target_b = _PgTarget(secret_ref="targets/b/pg")
    target_b.tenant_id = other.tenant_id
    conn_a = _FakeConn(fetch_result=[{"name": "work_mem", "setting": "4096"}])
    conn_b = _FakeConn(fetch_result=[])
    connect = AsyncMock(side_effect=[conn_a, conn_b])
    monkeypatch.setattr(connector_module, "connect_read_only", connect)

    operator_a = _make_operator()
    result_a = await PostgresConnector().settings(
        operator_a, _PgTarget(secret_ref="targets/a/pg"), {"names": ["work_mem"]}
    )
    result_b = await PostgresConnector().settings(other, target_b, {"names": ["work_mem"]})

    assert result_a["complete"] is True
    assert result_b["complete"] is False
    assert result_b["missing"] == ["work_mem"]
    assert connect.await_args_list[0].args[1] is operator_a
    assert connect.await_args_list[1].args[1] is other
    assert connect.await_args_list[1].args[0].tenant_id == other.tenant_id


@pytest.mark.asyncio
async def test_activity_and_settings_never_carry_the_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A made-up password reaches asyncpg only, never a result or a log line."""
    conn = _FakeConn(fetch_result=[{"pid": 1, "name": "work_mem", "details_hidden": True}])
    monkeypatch.setattr(session_module.asyncpg, "connect", AsyncMock(return_value=conn))
    install_fake_client(monkeypatch, secret={"username": "pg_ro", "password": _CANARY_PASSWORD})
    target = _PgTarget(secret_ref="targets/op-reads/pg")

    with structlog.testing.capture_logs() as logs:
        activity = await PostgresConnector().activity(_make_operator(), target, {})
        settings = await PostgresConnector().settings(
            _make_operator(), target, {"names": ["work_mem", "ssl"]}
        )

    assert activity["complete"] is False
    assert settings["missing"] == ["ssl"]
    assert _CANARY_PASSWORD not in repr(activity) + repr(settings) + repr(logs)


@pytest.mark.asyncio
async def test_replication_primary_reports_standbys_with_lag_seconds_and_lsn_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC: a primary reports per-standby rows; interval lag -> float seconds.

    ``pg_stat_replication`` is populated, ``pg_stat_wal_receiver`` is empty
    (a primary has no receiver), ``pg_is_in_recovery()`` is false. The lag
    columns are ``interval`` -> ``timedelta`` -> float seconds, LSNs keep their
    canonical ``X/Y`` text form, and ``reply_time`` becomes ISO-8601.
    """
    reply_time = dt.datetime(2026, 8, 12, 10, 30, tzinfo=dt.UTC)
    conn = _FakeConn(
        fetch_by_sql={
            "pg_stat_replication": [
                {
                    "pid": 5140,
                    "usename": "replicator",
                    "application_name": "standby1",
                    "client_addr": "10.0.0.7",
                    "state": "streaming",
                    "sent_lsn": "0/16CC63C",
                    "write_lsn": "0/16CC63C",
                    "flush_lsn": "0/16CC63C",
                    "replay_lsn": "0/16CC600",
                    "write_lag": dt.timedelta(milliseconds=5),
                    "flush_lag": dt.timedelta(milliseconds=12),
                    "replay_lag": dt.timedelta(seconds=2, microseconds=250000),
                    "sync_state": "sync",
                    "sync_priority": 1,
                    "reply_time": reply_time,
                }
            ]
        },
        fetchrow_by_sql={
            "pg_is_in_recovery": {"in_recovery": False, "last_xact_replay_timestamp": None},
            "pg_stat_wal_receiver": None,
        },
    )
    _patch_connection(monkeypatch, conn)

    result = await PostgresConnector().replication(_make_operator(), _PgTarget(), {})

    assert result["in_recovery"] is False
    assert result["last_xact_replay_timestamp"] is None
    assert result["wal_receiver"] is None
    standby = result["standbys"][0]
    assert standby["state"] == "streaming"
    assert standby["sync_state"] == "sync"
    assert standby["replay_lsn"] == "0/16CC600"  # canonical LSN text preserved
    assert standby["replay_lag"] == 2.25  # interval -> float seconds
    assert standby["write_lag"] == 0.005
    assert standby["reply_time"] == reply_time.isoformat()
    assert standby["client_addr"] == "10.0.0.7"
    assert conn.closed is True


@pytest.mark.asyncio
async def test_replication_standby_reports_wal_receiver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A standby reports its WAL receiver + replay staleness, empty standbys.

    ``pg_is_in_recovery()`` is true, ``pg_stat_wal_receiver`` has its one row,
    ``pg_stat_replication`` is empty. ``conninfo`` is omitted at the SQL level
    (it carries the primary DSN), so it never appears in the response shape.
    """
    last_replay = dt.datetime(2026, 8, 12, 10, 29, 58, tzinfo=dt.UTC)
    send_time = dt.datetime(2026, 8, 12, 10, 30, tzinfo=dt.UTC)
    conn = _FakeConn(
        fetch_by_sql={"pg_stat_replication": []},
        fetchrow_by_sql={
            "pg_is_in_recovery": {
                "in_recovery": True,
                "last_xact_replay_timestamp": last_replay,
            },
            "pg_stat_wal_receiver": {
                "status": "streaming",
                "receive_start_lsn": "0/16000000",
                "written_lsn": "0/16CC63C",
                "flushed_lsn": "0/16CC63C",
                "latest_end_lsn": "0/16CC63C",
                "last_msg_send_time": send_time,
                "last_msg_receipt_time": send_time,
                "slot_name": "standby1_slot",
                "sender_host": "primary.internal",
                "sender_port": 5432,
            },
        },
    )
    _patch_connection(monkeypatch, conn)

    result = await PostgresConnector().replication(_make_operator(), _PgTarget(), {})

    assert result["in_recovery"] is True
    assert result["last_xact_replay_timestamp"] == last_replay.isoformat()
    assert result["standbys"] == []
    receiver = result["wal_receiver"]
    assert receiver["status"] == "streaming"
    assert receiver["sender_host"] == "primary.internal"
    assert receiver["last_msg_send_time"] == send_time.isoformat()
    assert "conninfo" not in receiver
    assert conn.closed is True


@pytest.mark.asyncio
async def test_replication_standalone_reports_both_views_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC: a standalone instance -> standbys == [] and wal_receiver is None."""
    conn = _FakeConn(
        fetch_by_sql={"pg_stat_replication": []},
        fetchrow_by_sql={
            "pg_is_in_recovery": {"in_recovery": False, "last_xact_replay_timestamp": None},
            "pg_stat_wal_receiver": None,
        },
    )
    _patch_connection(monkeypatch, conn)

    result = await PostgresConnector().replication(_make_operator(), _PgTarget(), {})

    assert result == {
        "in_recovery": False,
        "last_xact_replay_timestamp": None,
        "standbys": [],
        "wal_receiver": None,
    }
    assert conn.closed is True


@pytest.mark.asyncio
async def test_run_query_bounds_rows_and_flags_truncation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """postgres.query caps rows at max_rows and flags truncation."""
    records = [{"n": i} for i in range(5)]
    conn = _FakeConn(cursor_records=records, fetchval_result=False)
    _patch_connection(monkeypatch, conn)

    result = await PostgresConnector().run_query(
        _make_operator(),
        _PgTarget(),
        {"sql": "SELECT n FROM generate_series(1,100) n", "max_rows": 3},
    )
    assert result["row_count"] == 3
    assert result["truncated"] is True
    assert conn.readonly_txn is True


@pytest.mark.asyncio
async def test_fingerprint_returns_version_recovery_encoding_checksums(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC: fingerprint returns version/recovery/encoding/checksum + db sizes."""
    conn = _FakeConn(
        fetchrow_result={
            "server_version": "16.3",
            "version_full": "PostgreSQL 16.3 on x86_64-pc-linux-gnu",
            "in_recovery": False,
            "encoding": "UTF8",
            "data_checksums": "on",
        },
        fetch_result=[{"name": "app", "size_bytes": 12345}],
    )
    _patch_connection(monkeypatch, conn)

    fp = await PostgresConnector().fingerprint(_PgTarget(), _make_operator())
    assert fp.reachable is True
    assert fp.vendor == "postgresql"
    assert fp.product == "postgres"
    assert fp.version == "16.3"
    assert fp.build.startswith("PostgreSQL 16.3")
    assert fp.extras["in_recovery"] is False
    assert fp.extras["encoding"] == "UTF8"
    assert fp.extras["data_checksums"] == "on"
    assert fp.extras["database_sizes"] == [{"name": "app", "size_bytes": 12345}]


@pytest.mark.asyncio
async def test_fingerprint_unreachable_maps_to_not_reachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A connect failure maps to reachable=False with the error under extras."""
    monkeypatch.setattr(
        connector_module,
        "connect_read_only",
        AsyncMock(side_effect=OSError("connection refused")),
    )
    fp = await PostgresConnector().fingerprint(_PgTarget(), _make_operator())
    assert fp.reachable is False
    # type name + classified reason only -- never the raw driver message (#3297).
    assert fp.extras["error"] == "OSError: connect_failed"
    assert fp.reason == "connect_failed"
    assert "connection refused" not in fp.extras["error"]


@pytest.mark.asyncio
async def test_fingerprint_with_no_row_is_not_reachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No fingerprint row is a broken answer, never a reachable server with no version."""
    conn = _FakeConn(fetchrow_result=None, fetch_result=[{"name": "app", "size_bytes": 1}])
    _patch_connection(monkeypatch, conn)
    fp = await PostgresConnector().fingerprint(_PgTarget(), _make_operator())
    assert fp.reachable is False
    assert fp.version is None
    assert fp.extras["error"].startswith("ValueError")
    assert conn.closed is True


@pytest.mark.asyncio
async def test_fingerprint_degrades_on_gsm_credential_read_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ``gsm:`` credential-read failure degrades, it does not escape (#2642)."""
    monkeypatch.setattr(
        connector_module,
        "connect_read_only",
        AsyncMock(side_effect=GcpSecretManagerReadError("gsm read failed")),
    )
    fp = await PostgresConnector().fingerprint(_PgTarget(), _make_operator())
    assert fp.reachable is False
    assert fp.extras["error"] == "GcpSecretManagerReadError: other"
    assert fp.reason == "other"


@pytest.mark.asyncio
async def test_fingerprint_auth_failure_never_leaks_username(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#3297: an asyncpg auth rejection echoes the connecting username; it must

    never reach ``extras['error']`` or the ``postgres_fingerprint_unreachable``
    warning log verbatim -- only the type name + classified ``auth_failed``.
    """
    monkeypatch.setattr(
        connector_module,
        "connect_read_only",
        AsyncMock(
            side_effect=asyncpg.InvalidPasswordError(
                'password authentication failed for user "pg_svc_acct"'
            )
        ),
    )
    with capture_logs() as captured:
        fp = await PostgresConnector().fingerprint(_PgTarget(), _make_operator())

    assert fp.reachable is False
    assert fp.extras["error"] == "InvalidPasswordError: auth_failed"
    assert "pg_svc_acct" not in fp.extras["error"]

    warnings = [e for e in captured if e.get("event") == "postgres_fingerprint_unreachable"]
    assert warnings, "expected a postgres_fingerprint_unreachable warning"
    assert warnings[0]["error"] == "InvalidPasswordError: auth_failed"
    assert "pg_svc_acct" not in warnings[0]["error"]


@pytest.mark.parametrize(
    ("exc", "reason"),
    [
        (asyncpg.InvalidPasswordError("bad password"), "auth_failed"),
        (asyncpg.InvalidAuthorizationSpecificationError("no pg_hba entry"), "auth_failed"),
        (GcpSecretManagerReadError("gsm read failed"), "other"),
        (ValueError("operator-less"), "other"),
        (TargetDestinationBlockedError("refused"), "address_refused"),
        (DialHostUnresolvedError("no address"), "name_unresolved"),
        (OSError("no route to host"), "connect_failed"),
        (asyncpg.PostgresError("startup failed"), "other"),
    ],
)
def test_classify_fingerprint_error_mirrors_probe(exc: Exception, reason: str) -> None:
    """Only a login error of the server is ``auth_failed``; the rest by class."""
    assert _classify_fingerprint_error(exc) == reason


# ---------------------------------------------------------------------------
# Probe reasons
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_probe_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    """A reachable target with a working SELECT 1 probes ok."""
    _patch_connection(monkeypatch, _FakeConn(fetchval_result=1))
    result = await PostgresConnector().probe(_PgTarget(secret_ref=None))
    assert result.ok is True
    assert result.reason is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("exc", "reason"),
    [
        (__import__("asyncpg").InvalidPasswordError("bad password"), "auth_failed"),
        (GcpSecretManagerReadError("gsm read failed"), "auth_failed"),
        (OSError("no route to host"), "tcp_unreachable"),
        (__import__("asyncpg").PostgresError("startup failed"), "connect_failed"),
    ],
)
async def test_probe_failure_reasons(
    monkeypatch: pytest.MonkeyPatch, exc: Exception, reason: str
) -> None:
    """Each connect failure maps to its distinct probe reason."""
    monkeypatch.setattr(connector_module, "connect_read_only", AsyncMock(side_effect=exc))
    result = await PostgresConnector().probe(_PgTarget(secret_ref=None))
    assert result.ok is False
    assert result.reason == reason


# ---------------------------------------------------------------------------
# Live dispatch
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_unknown_op_returns_unknown_op_envelope(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    """After registration, an unknown op_id returns the unknown_op envelope."""
    await PostgresConnector.register_operations()
    result = await dispatch(
        operator=_make_operator(),
        connector_id=_CONNECTOR_ID,
        op_id="postgres.nonexistent",
        target=_PgTarget(secret_ref=None),
        params={},
    )
    assert result.status == "error"
    assert result.error.startswith("unknown_op")


@pytest.mark.asyncio
async def test_databases_op_dispatches_live_and_returns_payload(
    _stub_embedding: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC: a curated op dispatches end-to-end and returns its payload."""
    await PostgresConnector.register_operations()
    conn = _FakeConn(
        fetch_result=[{"name": "app", "owner": "postgres", "encoding": "UTF8", "size_bytes": 999}]
    )
    _patch_connection(monkeypatch, conn)

    result = await dispatch(
        operator=_make_operator(),
        connector_id=_CONNECTOR_ID,
        op_id="postgres.databases",
        target=_PgTarget(secret_ref=None),
        params={},
    )
    assert result.status == "ok", result.error
    assert result.result == {
        "databases": [{"name": "app", "owner": "postgres", "encoding": "UTF8", "size_bytes": 999}]
    }
    assert conn.closed is True


@pytest.mark.asyncio
async def test_query_op_with_invalid_params_returns_invalid_params(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    """postgres.query without the required 'sql' param returns invalid_params."""
    await PostgresConnector.register_operations()
    result = await dispatch(
        operator=_make_operator(),
        connector_id=_CONNECTOR_ID,
        op_id="postgres.query",
        target=_PgTarget(secret_ref=None),
        params={"max_rows": 10},
    )
    assert result.status == "error"
    assert result.error.startswith("invalid_params")
