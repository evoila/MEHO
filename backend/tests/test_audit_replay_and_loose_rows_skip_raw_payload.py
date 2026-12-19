# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The session replay and the loose-row list do not read ``raw_payload``.

The same rule as the audit list (``tests/test_audit_list_skips_raw_payload.py``):
one audit row can hold many megabytes of raw answer, and neither read shows
it. A replay of a long agent session, or a loose-row list of up to 1,000
rows, must not pull all of it into memory.

Each test seeds rows with a raw answer of about 5 MB, in two tenants with
the same agent session id, and checks that no SQL statement names the
column, that a read of it by mistake fails, and that the answer holds only
the rows of the caller's tenant.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import InvalidRequestError
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.audit_query import loose_rows as loose_rows_module
from meho_backplane.audit_query import replay as replay_module
from meho_backplane.audit_query.loose_rows import find_loose_rows
from meho_backplane.audit_query.query import _build_audit_entry
from meho_backplane.audit_query.replay import replay_session
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditEventClass, AuditLog, Tenant
from meho_backplane.settings import get_settings
from tests._audit_large_raw_seed import LARGE_RAW
from tests.test_audit_list_skips_raw_payload import _SqlLog

_SESSION = uuid.uuid4()


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    async with get_sessionmaker()() as s:
        yield s


async def _seed(tenant_id: uuid.UUID) -> list[uuid.UUID]:
    """Three rows of one agent session; the child and the loose row hold a large raw answer.

    Oldest first: a root, its child, and a loose row whose parent id names
    no row.
    """
    base = datetime(2026, 11, 20, 12, 0, 0, tzinfo=UTC)
    root, child, loose = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    parents = {root: None, child: root, loose: uuid.uuid4()}
    async with get_sessionmaker()() as s:
        s.add(Tenant(id=tenant_id, slug=f"t-{tenant_id.hex[:8]}", name="Replay Tenant"))
        for i, (row_id, parent) in enumerate(parents.items()):
            s.add(
                AuditLog(
                    id=row_id,
                    occurred_at=base + timedelta(seconds=i),
                    operator_sub="replay-operator",
                    tenant_id=tenant_id,
                    method="POST",
                    path=f"demo.list.{i}",
                    status_code=200,
                    duration_ms=Decimal("1.5"),
                    payload={"op_id": f"demo.list.{i}", "op_class": "read"},
                    raw_payload=LARGE_RAW if i else None,
                    agent_session_id=_SESSION,
                    parent_audit_id=parent,
                    event_class=AuditEventClass.OPERATION_EXECUTION.value,
                )
            )
        await s.commit()
    return list(parents)


def _assert_raw_payload_not_loaded(row: AuditLog) -> None:
    assert "raw_payload" in sa.inspect(row).unloaded
    with pytest.raises(InvalidRequestError):
        _ = row.raw_payload


def _ids(nodes: list) -> set[uuid.UUID]:  # type: ignore[type-arg]
    found: set[uuid.UUID] = set()
    for node in nodes:
        found.add(node.id)
        found |= _ids(node.children)
    return found


async def test_replay_does_not_load_raw_payload(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    tenant_a, tenant_b = uuid.uuid4(), uuid.uuid4()
    mine = await _seed(tenant_a)
    theirs = await _seed(tenant_b)
    loaded: list[AuditLog] = []

    def _record(row: AuditLog, *args: object, **kwargs: object) -> object:
        loaded.append(row)
        return _build_audit_entry(row, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(replay_module, "_build_audit_entry", _record)
    with _SqlLog() as sql:
        forest = await replay_session(_SESSION, tenant_id=tenant_a, session=session)
    sql.assert_no_raw_payload()

    assert _ids(forest) == set(mine)
    assert not _ids(forest) & set(theirs)
    assert {row.id for row in loaded} == set(mine)
    for row in loaded:
        _assert_raw_payload_not_loaded(row)


async def test_replay_of_an_unknown_session_is_empty(session: AsyncSession) -> None:
    await _seed(uuid.uuid4())

    with _SqlLog() as sql:
        forest = await replay_session(uuid.uuid4(), tenant_id=uuid.uuid4(), session=session)
    sql.assert_no_raw_payload()

    assert forest == []


async def test_loose_rows_do_not_load_raw_payload(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    tenant_a, tenant_b = uuid.uuid4(), uuid.uuid4()
    mine = await _seed(tenant_a)
    await _seed(tenant_b)
    loaded: list[AuditLog] = []
    original = loose_rows_module._to_loose_row

    def _record(row: AuditLog) -> object:
        loaded.append(row)
        return original(row)

    monkeypatch.setattr(loose_rows_module, "_to_loose_row", _record)
    with _SqlLog() as sql:
        result = await find_loose_rows(tenant_id=tenant_a, session=session)
    sql.assert_no_raw_payload()

    # Only the loose row of the caller's tenant; the counts stay exact.
    assert [row.id for row in result.rows] == [mine[2]]
    assert (result.count, result.truncated) == (1, False)
    (row,) = loaded
    _assert_raw_payload_not_loaded(row)
