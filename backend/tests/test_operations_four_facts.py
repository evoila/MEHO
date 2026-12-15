# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Four yes/no facts on an operation's own definition.

``cannot_be_undone``, ``runs_caller_code``, ``turns_off_safeguard`` and
``interrupts_service``. The rules: a typed and a multi-step operation store
all four on their row; an operation that leaves them out stores NULL ("not
declared"); registration refuses a value other than True, False or None,
with a message that names the operation and the field; an operation with
``deletes=True`` and no ``cannot_be_undone`` answer is left out, with a log
line that names it. No rule reads them yet.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations import _left_out
from meho_backplane.operations._errors import result_operation_left_out
from meho_backplane.operations.typed_register import (
    register_composite_operation,
    register_typed_operation,
)
from meho_backplane.settings import get_settings
from tests.fixtures.composites.handlers import composite_dispatch_child_handler

_PRODUCT, _VERSION, _IMPL = "facts-demo", "1.x", "facts-demo"
_FIELDS = ("cannot_be_undone", "runs_caller_code", "turns_off_safeguard", "interrupts_service")
_POLICY: dict[str, Any] = {"safety_level": "dangerous", "requires_approval": True}

Facts = tuple[bool | None, bool | None, bool | None, bool | None]


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setattr(_left_out, "_LEFT_OUT", frozenset())
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def embedding() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    async with get_sessionmaker()() as s:
        yield s


async def widget_handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"ok": True}


async def _register(
    session: AsyncSession, embedding: AsyncMock, kind: str, op_id: str, **facts: Any
) -> None:
    common: dict[str, Any] = {
        "product": _PRODUCT,
        "version": _VERSION,
        "impl_id": _IMPL,
        "op_id": op_id,
        "summary": "Work on a widget.",
        "description": "Works on one widget of a made-up product.",
        "parameter_schema": {"type": "object", "properties": {}},
        "when_to_use": None,
        "session": session,
        "embedding_service": embedding,
        **_POLICY,
        **facts,
    }
    if kind == "typed":
        await register_typed_operation(handler=widget_handler, **common)
    else:
        await register_composite_operation(handler=composite_dispatch_child_handler, **common)
    await session.commit()


async def _stored(session: AsyncSession, op_id: str) -> Facts | None:
    session.expire_all()
    row = (
        await session.execute(
            select(EndpointDescriptor).where(
                EndpointDescriptor.product == _PRODUCT, EndpointDescriptor.op_id == op_id
            )
        )
    ).scalar_one_or_none()
    if row is None:
        return None
    return (
        row.cannot_be_undone,
        row.runs_caller_code,
        row.turns_off_safeguard,
        row.interrupts_service,
    )


_KINDS = pytest.mark.parametrize("kind", ["typed", "multi-step"])


@pytest.mark.asyncio
@_KINDS
@pytest.mark.parametrize(
    "values",
    [(True, False, True, False), (False, True, False, True), (True, True, True, True)],
)
async def test_an_op_stores_all_four_facts(
    session: AsyncSession, embedding: AsyncMock, kind: str, values: Facts
) -> None:
    op_id = f"facts-demo.widget.{kind}"
    await _register(session, embedding, kind, op_id, **dict(zip(_FIELDS, values, strict=True)))
    assert await _stored(session, op_id) == values


@pytest.mark.asyncio
async def test_a_multi_step_op_without_a_session_stores_all_four_facts(
    session: AsyncSession, embedding: AsyncMock
) -> None:
    op_id = "facts-demo.composite.restart"
    await register_composite_operation(
        product=_PRODUCT,
        version=_VERSION,
        impl_id=_IMPL,
        op_id=op_id,
        handler=composite_dispatch_child_handler,
        summary="Restart a widget.",
        description="Restarts one widget in two steps.",
        parameter_schema={"type": "object", "properties": {}},
        when_to_use=None,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=True,
        embedding_service=embedding,
    )
    assert await _stored(session, op_id) == (False, False, False, True)


@pytest.mark.asyncio
@_KINDS
async def test_an_op_without_the_four_keywords_stores_null(
    session: AsyncSession, embedding: AsyncMock, kind: str
) -> None:
    op_id = f"facts-demo.widget.plain-{kind}"
    await _register(session, embedding, kind, op_id)
    assert await _stored(session, op_id) == (None, None, None, None)


@pytest.mark.asyncio
@_KINDS
async def test_each_start_writes_the_four_facts_from_the_code_again(
    session: AsyncSession, embedding: AsyncMock, kind: str
) -> None:
    op_id = f"facts-demo.widget.again-{kind}"
    await _register(session, embedding, kind, op_id, **dict.fromkeys(_FIELDS, True))
    assert await _stored(session, op_id) == (True, True, True, True)
    await _register(session, embedding, kind, op_id, **dict.fromkeys(_FIELDS, False))
    assert await _stored(session, op_id) == (False, False, False, False)
    await _register(session, embedding, kind, op_id)
    assert await _stored(session, op_id) == (None, None, None, None)


@pytest.mark.asyncio
@_KINDS
@pytest.mark.parametrize("field", _FIELDS)
@pytest.mark.parametrize("value", ["yes", 1, 0, ["x"], {"k": True}])
async def test_registration_refuses_a_wrong_value_and_names_the_op_and_the_field(
    session: AsyncSession, embedding: AsyncMock, kind: str, field: str, value: Any
) -> None:
    op_id = "facts-demo.widget.wrong"
    with pytest.raises(ValueError, match=rf"facts-demo\.widget\.wrong.*{field} must be True"):
        await _register(session, embedding, kind, op_id, **{field: value})
    assert await _stored(session, op_id) is None


@pytest.mark.asyncio
async def test_runs_caller_code_yes_is_refused_with_the_op_name(
    session: AsyncSession, embedding: AsyncMock
) -> None:
    with pytest.raises(ValueError) as refused:
        await _register(session, embedding, "typed", "facts-demo.shell.run", runs_caller_code="yes")
    assert str(refused.value) == (
        "op 'facts-demo.shell.run': runs_caller_code must be True, False or None (received 'yes')"
    )


@pytest.mark.asyncio
@_KINDS
async def test_a_delete_without_an_undo_answer_is_left_out(
    session: AsyncSession, embedding: AsyncMock, kind: str
) -> None:
    op_id = f"facts-demo.widget.remove-{kind}"
    with capture_logs() as logs:
        await _register(session, embedding, kind, op_id, effect="change", deletes=True)
    assert await _stored(session, op_id) is None
    left_out = [entry for entry in logs if entry["event"] == "operation_left_out"]
    assert len(left_out) == 1, logs
    assert left_out[0]["op_id"] == op_id
    assert left_out[0]["reason"] == "a delete must answer cannot_be_undone with True or False"


@pytest.mark.asyncio
async def test_the_log_line_names_every_reason_an_op_is_left_out(
    session: AsyncSession, embedding: AsyncMock
) -> None:
    op_id = "facts-demo.widget.remove-rights"
    with capture_logs() as logs:
        await _register(
            session,
            embedding,
            "typed",
            op_id,
            safety_level="safe",
            requires_approval=False,
            changes_rights=True,
            deletes=True,
        )
    assert await _stored(session, op_id) is None
    left_out = [entry for entry in logs if entry["event"] == "operation_left_out"]
    assert len(left_out) == 1, logs
    assert "cannot change rights" in left_out[0]["reason"]
    assert "a delete must answer cannot_be_undone with True or False" in left_out[0]["reason"]


def test_the_left_out_error_names_no_risk_level_as_the_cause() -> None:
    error = result_operation_left_out("facts-demo.widget.remove", "facts-demo-1.x", None, 1.0).error
    assert error is not None
    assert "left out at the start: a mark in its code is not allowed" in error
    assert "The MEHO log line 'operation_left_out' names the reason." in error
    assert "risk level" not in error


@pytest.mark.asyncio
@_KINDS
@pytest.mark.parametrize("answer", [True, False])
async def test_a_delete_with_an_undo_answer_registers(
    session: AsyncSession, embedding: AsyncMock, kind: str, answer: bool
) -> None:
    op_id = f"facts-demo.widget.remove-{kind}-{answer}"
    with capture_logs() as logs:
        await _register(session, embedding, kind, op_id, deletes=True, cannot_be_undone=answer)
    assert await _stored(session, op_id) == (answer, None, None, None)
    assert not [entry for entry in logs if entry["event"] == "operation_left_out"]


@pytest.mark.asyncio
@pytest.mark.parametrize("deletes", [False, None])
async def test_an_op_that_does_not_delete_needs_no_undo_answer(
    session: AsyncSession, embedding: AsyncMock, deletes: bool | None
) -> None:
    op_id = f"facts-demo.widget.edit-{deletes}"
    await _register(session, embedding, "typed", op_id, deletes=deletes)
    assert await _stored(session, op_id) == (None, None, None, None)
