# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Real-Postgres check: the setup file comes from one read moment.

The export reads the operations of an import first and its groups after.
A person confirms the group and commits between those two reads. The file
must hold either the state before the confirmation (no confirmed mark, the
old answers) or the state after it (the mark and the new answers), never
the new mark next to the old answers.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationGroup
from meho_backplane.operations.ingest import setup_file as setup_file_module
from meho_backplane.operations.ingest._internals import ConnectorScope
from meho_backplane.operations.ingest.declared_attributes import DeclaredAttributes
from meho_backplane.operations.ingest.group_attributes import confirm_group
from meho_backplane.operations.ingest.service import ReviewService

from .conftest import pg_engine

__all__ = ["pg_engine"]

_PRODUCT = "example"
_VERSION = "1.0"
_IMPL_ID = "example-rest"
_CONNECTOR_ID = f"{_IMPL_ID}-{_VERSION}"
_METHODS = ("GET", "POST")


def _answers() -> dict[str, DeclaredAttributes]:
    return {
        f"{method}:/items": DeclaredAttributes.model_validate(
            {
                "effect": "change",
                "credential": None,
                "changes_rights": False,
                "caller_address": False,
                "cannot_be_undone": False,
                "runs_caller_code": False,
                "turns_off_safeguard": False,
                "interrupts_service": False,
                "deletes": True,
            }
        )
        for method in _METHODS
    }


async def _seed() -> None:
    async with get_sessionmaker()() as session:
        group_id = uuid.uuid4()
        session.add(
            OperationGroup(
                id=group_id,
                tenant_id=None,
                product=_PRODUCT,
                version=_VERSION,
                impl_id=_IMPL_ID,
                group_key="items",
                name="Items",
                when_to_use="Use for items.",
                review_status="staged",
            )
        )
        await session.flush()
        for method in _METHODS:
            session.add(
                EndpointDescriptor(
                    tenant_id=None,
                    product=_PRODUCT,
                    version=_VERSION,
                    impl_id=_IMPL_ID,
                    op_id=f"{method}:/items",
                    source_kind="ingested",
                    method=method,
                    path="/items",
                    summary=f"{method} items",
                    group_id=group_id,
                    tags=["test"],
                    parameter_schema={"type": "object"},
                    safety_level="safe",
                    requires_approval=False,
                    is_enabled=False,
                )
            )
        await session.commit()


async def _confirm() -> None:
    async with get_sessionmaker()() as session:
        group = (
            await session.execute(select(OperationGroup).where(OperationGroup.product == _PRODUCT))
        ).scalar_one()
        await confirm_group(
            session,
            group,
            confirmed_by="person-b",
            now=datetime(2026, 12, 1, tzinfo=UTC),
            answers=_answers(),
        )
        await session.commit()


def _operator() -> Operator:
    return Operator(
        sub="exporter",
        name="Exporter",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=uuid.uuid4(),
        tenant_role=TenantRole.TENANT_ADMIN,
    )


async def _export() -> dict[str, Any]:
    content = await ReviewService(_operator()).get_setup_file(
        _CONNECTOR_ID, None, with_agent_instructions=True
    )
    loaded: dict[str, Any] = json.loads(content)
    return loaded


async def test_a_confirmation_during_the_export_is_in_the_file_whole_or_not_at_all(
    pg_engine: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _seed()
    read_rows = setup_file_module._imported_rows

    async def _rows_then_confirm(session: Any, scope: ConnectorScope) -> Sequence[Any]:
        rows = await read_rows(session, scope)
        await _confirm()
        return rows

    monkeypatch.setattr(setup_file_module, "_imported_rows", _rows_then_confirm)
    during = await _export()
    monkeypatch.setattr(setup_file_module, "_imported_rows", read_rows)
    after = await _export()

    assert during["groups"][0]["confirmed"] is None
    assert {op["attributes"]["deletes"] for op in during["operations"]} == {None}
    assert after["groups"][0]["confirmed"] == {"at": "2026-12-01T00:00:00+00:00", "by": "person"}
    assert {op["attributes"]["deletes"] for op in after["operations"]} == {True}
