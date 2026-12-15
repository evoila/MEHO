# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The audit mark ``audit_log.sandbox_mode`` records whether test mode is on.

The column keeps its old name. One model default sets the mark for every
writer: the ORM insert hook on the model reads test mode (``YOLO_MODE``),
so no writer names it. This file proves:

* no ``AuditLog(...)`` construction in ``src/`` passes ``sandbox_mode``
  (the inventory of ``test_audit_event_class.py``), so the one default is
  the only source;
* a row built through the model reads ``true`` with test mode on and
  ``false`` with it off, through the shared writers too;
* a value that is not a true value leaves test mode off, and so the mark;
* a row inserted without the column, as an older build writes it, reads
  ``false``;
* the audit answers show the mark of each row (#5312).
"""

from __future__ import annotations

import ast
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest
from sqlalchemy import select, text

from meho_backplane.audit_query import AuditQueryFilters, query_audit
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditEventClass, AuditLog, EndpointDescriptor
from meho_backplane.operations._audit import audit_safe
from meho_backplane.settings import get_settings

_SRC_ROOT = Path(__file__).resolve().parents[2] / "src" / "meho_backplane"
_TENANT = uuid.UUID("00000000-0000-0000-0000-000000004622")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.delenv("YOLO_MODE", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _test_mode(monkeypatch: pytest.MonkeyPatch, value: str | None) -> None:
    """Set ``YOLO_MODE`` to *value* (``None`` takes it out) and read the settings again."""
    if value is None:
        monkeypatch.delenv("YOLO_MODE", raising=False)
    else:
        monkeypatch.setenv("YOLO_MODE", value)
        monkeypatch.setenv("YOLO_MODE_ROBOT_SUB", "robot-login")
    get_settings.cache_clear()


def _audit_log_calls_passing_sandbox_mode() -> list[str]:
    hits: list[str] = []
    for path in sorted(_SRC_ROOT.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if name != "AuditLog":
                continue
            if any(keyword.arg == "sandbox_mode" for keyword in node.keywords):
                hits.append(f"{path.relative_to(_SRC_ROOT)}:{node.lineno}")
    return hits


def test_no_writer_names_the_mark() -> None:
    """Every writer in the inventory relies on the one model default."""
    assert _audit_log_calls_passing_sandbox_mode() == []


def test_model_default_is_the_insert_hook() -> None:
    """The column has no Core default; the ORM insert hook is the one default."""
    from sqlalchemy import event

    from meho_backplane.db.models import _stamp_audit_sandbox_mode

    column = AuditLog.__table__.c.sandbox_mode
    assert column.nullable is False
    assert column.default is None
    assert column.server_default is not None
    assert event.contains(AuditLog, "before_insert", _stamp_audit_sandbox_mode)


async def _marks() -> dict[str, bool]:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog))).scalars().all()
    return {row.operator_sub: bool(row.sandbox_mode) for row in rows}


def _row(sub: str, *, work_ref: str | None = None) -> AuditLog:
    return AuditLog(
        id=uuid.uuid4(),
        work_ref=work_ref,
        event_class=AuditEventClass.OPERATION_EXECUTION,
        occurred_at=datetime.now(UTC),
        operator_sub=sub,
        tenant_id=_TENANT,
        method="POST",
        path="/x",
        status_code=200,
        duration_ms=Decimal("1.00"),
        payload={},
    )


@pytest.mark.asyncio
async def test_rows_carry_the_mode_they_were_written_in(monkeypatch: pytest.MonkeyPatch) -> None:
    _test_mode(monkeypatch, None)
    async with get_sessionmaker()() as session:
        session.add(_row("off"))
        await session.commit()
    _test_mode(monkeypatch, "true")
    async with get_sessionmaker()() as session:
        session.add(_row("on"))
        await session.commit()
    assert await _marks() == {"off": False, "on": True}


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["false", "", "0", "maybe"])
async def test_a_value_that_is_not_true_leaves_the_mark_off(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    _test_mode(monkeypatch, value)
    async with get_sessionmaker()() as session:
        session.add(_row("not-on"))
        await session.commit()
    assert await _marks() == {"not-on": False}


@pytest.mark.asyncio
async def test_the_old_sandbox_variable_sets_no_mark(monkeypatch: pytest.MonkeyPatch) -> None:
    """MEHO no longer reads the old sandbox variable: only test mode sets the mark."""
    monkeypatch.setenv("MEHO_SANDBOX_MODE", "true")
    get_settings.cache_clear()
    async with get_sessionmaker()() as session:
        session.add(_row("old-variable"))
        await session.commit()
    assert await _marks() == {"old-variable": False}


@pytest.mark.asyncio
async def test_shared_writer_carries_the_mark(monkeypatch: pytest.MonkeyPatch) -> None:
    """``audit_safe`` (the dispatcher's writer) builds the row through the model."""
    descriptor = EndpointDescriptor(
        product="vmware",
        version="9.0",
        impl_id="vmware-rest",
        op_id="GET:/vcenter/vm",
        source_kind="ingested",
        safety_level="safe",
        requires_approval=False,
        parameter_schema={},
    )
    for mode, sub in ((None, "writer-off"), ("true", "writer-on")):
        _test_mode(monkeypatch, mode)
        operator = Operator(
            sub=sub,
            raw_jwt="<jwt>",
            tenant_id=_TENANT,
            tenant_role=TenantRole.OPERATOR,
            principal_kind=PrincipalKind.USER,
        )
        await audit_safe(
            audit_id=uuid.uuid4(),
            event_class=AuditEventClass.OPERATION_EXECUTION,
            operator=operator,
            descriptor=descriptor,
            target=None,
            params_hash="x",
            result_status="ok",
            duration_ms=1.0,
        )
    assert await _marks() == {"writer-off": False, "writer-on": True}


@pytest.mark.asyncio
async def test_row_written_without_the_column_reads_false(monkeypatch: pytest.MonkeyPatch) -> None:
    """An older build does not know the column; the database default covers it."""
    _test_mode(monkeypatch, "true")
    async with get_sessionmaker()() as session:
        await session.execute(
            text(
                "INSERT INTO audit_log (id, occurred_at, operator_sub, method, path, "
                "status_code, payload) VALUES (:id, :now, 'older-build', 'GET', '/y', 200, '{}')"
            ),
            {"id": uuid.uuid4().hex, "now": datetime.now(UTC)},
        )
        await session.commit()
    assert await _marks() == {"older-build": False}


@pytest.mark.asyncio
async def test_a_row_of_an_older_release_keeps_its_sandbox_mode_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An older release wrote ``true`` for sandbox mode, with test mode off.

    No stored row is changed. So the audit answer still shows ``true`` for
    that row, and it does not mean test mode. The audit guide says both
    meanings (``test_policy_switch_texts.py`` checks the guide).
    """
    _test_mode(monkeypatch, None)
    async with get_sessionmaker()() as session:
        await session.execute(
            text(
                "INSERT INTO audit_log (id, occurred_at, operator_sub, tenant_id, method, path, "
                "status_code, payload, event_class, sandbox_mode) VALUES (:id, :now, "
                "'older-release', :tenant, 'GET', '/y', 200, '{}', 'operation_execution', true)"
            ),
            {"id": uuid.uuid4().hex, "now": datetime.now(UTC), "tenant": _TENANT.hex},
        )
        session.add(_row("this-release"))
        await session.commit()
    assert await _marks() == {"older-release": True, "this-release": False}
    async with get_sessionmaker()() as session:
        result = await query_audit(AuditQueryFilters(), tenant_id=_TENANT, session=session)
    assert {entry.principal_sub: entry.sandbox_mode for entry in result.rows} == {
        "older-release": True,
        "this-release": False,
    }


@pytest.mark.asyncio
async def test_audit_answers_show_the_mark(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each audit answer carries the mark of its row (#5312).

    The REST routes (query, show, by work reference, who touched, my
    recent) and the MCP tool all build their rows through ``query_audit``.
    """
    _test_mode(monkeypatch, None)
    off_row = _row("off", work_ref="CHG-5312")
    async with get_sessionmaker()() as session:
        session.add(off_row)
        await session.commit()
    _test_mode(monkeypatch, "true")
    on_row = _row("on", work_ref="CHG-5312")
    async with get_sessionmaker()() as session:
        session.add(on_row)
        await session.commit()

    async def _answer(filters: AuditQueryFilters) -> dict[str, bool]:
        async with get_sessionmaker()() as session:
            result = await query_audit(filters, tenant_id=_TENANT, session=session)
        return {entry.principal_sub: entry.sandbox_mode for entry in result.rows}

    assert await _answer(AuditQueryFilters()) == {"off": False, "on": True}
    assert await _answer(AuditQueryFilters(work_ref="CHG-5312")) == {"off": False, "on": True}
    assert await _answer(AuditQueryFilters(audit_id=on_row.id, limit=1)) == {"on": True}
    assert await _answer(AuditQueryFilters(audit_id=off_row.id, limit=1)) == {"off": False}
