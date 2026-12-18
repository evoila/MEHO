# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Policy reads ``cannot_be_undone``, never the old mark ``hard_to_undo``.

``hard_to_undo`` stays accepted at registration and stays on the row, so a
connector package that still passes it keeps working. It changes no answer:

* An operation with ``cannot_be_undone=True`` gets the same level in force,
  with ``hard_to_undo`` and without it.
* An operation with only ``hard_to_undo`` (no ``cannot_be_undone``) gets the
  level of an operation with no mark at all. Registration does not turn the
  old mark into the fact: a connector package operation with a missing fact
  keeps its registered level (the policy record, 9 December 2026).
* A standing grant covers a call in its own tenant only, with the old mark
  and without it.

The first part is pure. The second part goes the whole path: a service login
sends ``POST /api/v1/operations/call``, the real gate decides. The connector,
the product, the target and the logins are made up.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, ServicePrincipalGrant, Target
from meho_backplane.operations.attribute_rules import facts_of, lowest_level
from meho_backplane.policy.level import LevelInForce, level_in_force
from tests._grant_rows import (
    grant_use_rows,
    seed_grant_row,
)
from tests._hard_to_undo_helpers import (
    RUNS,
    SERVICE,
    TENANT,
    add_connector,
    finish,
    register_op,
    request_op_ids,
    seed_target,
    service_client,
    start,
)
from tests._hard_to_undo_helpers import call as call_op

_KINDS = (None, "deletes", "stops", "overwrites")
_LEVELS = ("safe", "caution", "dangerous", "destructive")
_FACT_ANSWERS = (None, False, True)


def _row(level: str, *, source_kind: str = "typed", **columns: Any) -> EndpointDescriptor:
    values: dict[str, Any] = {
        "product": "undo",
        "version": "1.0",
        "impl_id": "undo-api",
        "op_id": "undo.widget.reset",
        "source_kind": source_kind,
        "safety_level": level,
        "requires_approval": False,
        "parameter_schema": {"type": "object", "properties": {}},
        "tags": [],
    }
    values.update(columns)
    return EndpointDescriptor(**values)


def _level(row: EndpointDescriptor, *, has_preview: bool) -> LevelInForce:
    return level_in_force(row, high_risk=False, has_preview=has_preview)


# --- Pure: the level in force -------------------------------------------------------


@pytest.mark.parametrize("has_preview", [True, False])
@pytest.mark.parametrize("cannot_be_undone", _FACT_ANSWERS)
@pytest.mark.parametrize("level", _LEVELS)
def test_the_old_mark_changes_no_level(
    level: str, cannot_be_undone: bool | None, has_preview: bool
) -> None:
    """Every old mark gives the level of the same row without it."""
    without = _level(_row(level, cannot_be_undone=cannot_be_undone), has_preview=has_preview)
    for kind in _KINDS[1:]:
        row = _row(level, cannot_be_undone=cannot_be_undone, hard_to_undo=kind)
        assert _level(row, has_preview=has_preview) == without, kind


@pytest.mark.parametrize("kind", _KINDS)
def test_cannot_be_undone_raises_a_typed_row_to_destructive(kind: str | None) -> None:
    row = _row("caution", cannot_be_undone=True, hard_to_undo=kind)
    assert _level(row, has_preview=True) == LevelInForce("destructive", ("cannot_be_undone",))
    no_preview = _level(row, has_preview=False)
    assert no_preview.level == "dangerous"
    assert no_preview.always_waits is True


@pytest.mark.parametrize("kind", _KINDS[1:])
@pytest.mark.parametrize("cannot_be_undone", [None, False])
def test_the_old_mark_alone_keeps_the_registered_level(
    kind: str, cannot_be_undone: bool | None
) -> None:
    """``deletes`` or ``overwrites`` without the fact is no ``cannot_be_undone``."""
    row = _row("dangerous", hard_to_undo=kind, cannot_be_undone=cannot_be_undone)
    assert _level(row, has_preview=False) == LevelInForce("dangerous", ("code_level",))


def test_an_unknown_old_mark_changes_no_level() -> None:
    """A word the database would refuse still changes nothing here."""
    row = _row("caution", hard_to_undo="wipes")
    assert _level(row, has_preview=True) == LevelInForce("caution", ("code_level",))


@pytest.mark.parametrize("kind", _KINDS[1:])
def test_the_old_mark_changes_no_fact_and_no_rule_of_the_table(kind: str) -> None:
    for source_kind in ("typed", "ingested"):
        plain = _row("caution", source_kind=source_kind)
        marked = _row("caution", source_kind=source_kind, hard_to_undo=kind)
        assert facts_of(marked) == facts_of(plain)
        assert lowest_level(facts_of(marked)) == lowest_level(facts_of(plain))
        assert _level(marked, has_preview=True) == _level(plain, has_preview=True)


# --- The whole path -----------------------------------------------------------------

_CONNECTOR = "undo-api-1.0"
_OP = "undo.widget.wipe"
_TARGET = "undo-widget-02"
_OTHER_TENANT = uuid.UUID("00000000-0000-0000-0000-000000007057")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    add_connector("undo", "1.0", "undo-api")
    yield
    finish()


@pytest.fixture
async def client() -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    async with service_client() as c:
        yield c


async def _stored_row() -> EndpointDescriptor:
    async with get_sessionmaker()() as session:
        row = await session.scalar(
            select(EndpointDescriptor).where(
                EndpointDescriptor.op_id == _OP, EndpointDescriptor.tenant_id.is_(None)
            )
        )
    assert row is not None
    return row


async def _grant(tenant_id: uuid.UUID) -> uuid.UUID:
    """A grant row in *tenant_id* that names the caller's target by its id."""
    async with get_sessionmaker()() as session:
        target_id = (await session.scalars(select(Target.id).where(Target.name == _TARGET))).one()
    return await seed_grant_row(
        model=ServicePrincipalGrant,
        tenant_id=tenant_id,
        principal_sub=SERVICE,
        op_id=_OP,
        connector_id=_CONNECTOR,
        target_id=target_id,
    )


async def _call(client: tuple[httpx.AsyncClient, Any]) -> dict[str, Any]:
    return await call_op(client, connector_id=_CONNECTOR, op_id=_OP, target=_TARGET)


@pytest.mark.parametrize("kind", ["deletes", "overwrites"])
async def test_the_old_mark_is_stored_and_not_turned_into_facts(kind: str) -> None:
    await register_op(_OP, kind)
    row = await _stored_row()
    assert row.hard_to_undo == kind
    assert row.cannot_be_undone is None
    assert row.deletes is None


async def test_the_fact_is_stored_with_no_old_mark() -> None:
    await register_op(_OP, None, deletes=True, cannot_be_undone=True)
    row = await _stored_row()
    assert row.hard_to_undo is None
    assert (row.cannot_be_undone, row.deletes) == (True, True)


@pytest.mark.parametrize("kind", [None, "deletes"])
async def test_a_grant_does_not_cover_a_call_that_cannot_be_undone(
    client: tuple[httpx.AsyncClient, Any], kind: str | None
) -> None:
    """With no preview, every call waits for a person: the same with the old mark."""
    await register_op(_OP, kind, deletes=True, cannot_be_undone=True)
    await seed_target(_TARGET)
    grant_id = await _grant(TENANT)

    result = await _call(client)

    assert result["status"] == "awaiting_approval", result
    assert RUNS == []
    assert await request_op_ids() == [_OP]
    assert await grant_use_rows(grant_id) == []


@pytest.mark.parametrize("kind", [None, "deletes"])
async def test_a_grant_of_another_tenant_covers_no_call(
    client: tuple[httpx.AsyncClient, Any], kind: str | None
) -> None:
    """The same grant in the caller's own tenant would cover the call (next test)."""
    await register_op(_OP, kind)
    await seed_target(_TARGET)
    other_grant = await _grant(_OTHER_TENANT)

    result = await _call(client)

    assert result["status"] == "awaiting_approval", result
    assert RUNS == []
    assert await grant_use_rows(other_grant) == []


@pytest.mark.parametrize("kind", [None, "deletes"])
async def test_a_grant_of_the_own_tenant_covers_the_call(
    client: tuple[httpx.AsyncClient, Any], kind: str | None
) -> None:
    await register_op(_OP, kind)
    await seed_target(_TARGET)
    await _grant(_OTHER_TENANT)
    own_grant = await _grant(TENANT)

    result = await _call(client)

    assert result["status"] == "ok", result
    assert len(RUNS) == 1
    assert len(await grant_use_rows(own_grant)) == 1
