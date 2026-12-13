# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Real-PostgreSQL check: a console write that names no copy holds its copy through its commit.

The confirm of a group, the confirm of the line "Operations in no group"
and the edit of one operation take the lock an import of the connector
holds until its commit, before they read the copies of the connector id.
So an import of a second copy commits before the write reads the copies,
or after the write commits, never in between:

* An import that holds the lock when the write starts makes the write
  wait. The write then sees both copies, answers ``409``, and both copies
  are unchanged.
* An import that starts while the write reads the copies waits for the
  write. The write sees one copy through its commit, and the tenant copy
  comes after it.

Each test opens two sessions, one for the write and one for the import.
SQLite runs one write at a time and has no advisory lock, so this check
needs a real PostgreSQL.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Awaitable
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select, text

from meho_backplane.api.v1.connectors_group_attributes import (
    ConfirmGroupAttributesBody,
    confirm_group_attributes,
)
from meho_backplane.api.v1.connectors_ingest import apply_op_edit
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    EndpointDescriptor,
    OperationGroup,
    OperationPolicyOverride,
    Tenant,
)
from meho_backplane.operations.ingest import AmbiguousConnectorScopeError, register_ingested
from meho_backplane.operations.ingest import connector_copies as copies_module
from meho_backplane.operations.ingest._internals import ConnectorScope
from meho_backplane.operations.ingest.api_schemas import EditOpBody, SpecSource
from meho_backplane.operations.ingest.pipeline import IngestionPipelineService
from meho_backplane.operations.ingest.service import ReviewService

_VERSION = "1.0"
_TENANT = uuid.UUID("22222222-2222-2222-2222-222222222222")
_GROUPED = "GET:/items"
_LOOSE = "GET:/loose"
_SPEC = """
openapi: 3.0.3
info: {title: Items, version: "1.0"}
paths:
  /items:
    get:
      operationId: listItems
      summary: List the items
      responses: {"200": {description: The items.}}
  /loose:
    get:
      operationId: listLoose
      summary: List the loose items
      responses: {"200": {description: The loose items.}}
"""
_PROPOSE = json.dumps(
    [
        {
            "group_key": "items",
            "name": "Items",
            "when_to_use": (
                "Use when the operator lists the items of the service. "
                "Covers every read of the item list."
            ),
        }
    ]
)
_ASSIGN = json.dumps({_GROUPED: "items", _LOOSE: "none"})


class _GroupingModel:
    """The grouping model of the import: the group, then the assignment, then no new group."""

    def __init__(self) -> None:
        self._answers = [_PROPOSE, _ASSIGN]

    async def generate_json(
        self, *, system_prompt: str, user_prompt: str, max_output_tokens: int
    ) -> str:
        return self._answers.pop(0) if self._answers else "[]"


def _person(*, platform_admin: bool, sub: str = "person") -> Operator:
    return Operator(
        sub=sub,
        name="Person",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        platform_admin=platform_admin,
    )


async def _import(product: str, tenant_id: uuid.UUID | None) -> None:
    """Import the API file as the tenant's copy, or as the install-wide copy for ``None``."""
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.25] * 384
    embedding.encode.return_value = [[0.25] * 384, [0.25] * 384]
    embedding.dimension = 384
    model = _GroupingModel()
    await IngestionPipelineService(
        _person(platform_admin=tenant_id is None, sub="importer"),
        sessionmaker=get_sessionmaker(),
        embedding_service=embedding,
        llm_client_factory=lambda: model,
    ).ingest(
        product=product,
        version=_VERSION,
        impl_id=f"{product}-rest",
        specs=[SpecSource(uri="items.yaml", content=_SPEC)],
        tenant_id=tenant_id,
    )


async def _only_install_copy() -> str:
    """The tenant and the install-wide copy of a new connector id; returns the id."""
    product = f"items{uuid.uuid4().hex[:8]}"
    async with get_sessionmaker()() as session, session.begin():
        if await session.get(Tenant, _TENANT) is None:
            session.add(Tenant(id=_TENANT, slug="tenant-race", name="Tenant race"))
    await _import(product, None)
    return f"{product}-rest-{_VERSION}"


async def _wait_for_a_waiting_lock() -> None:
    """Return once a session waits for an advisory lock another session holds."""
    for _ in range(400):
        async with get_sessionmaker()() as session:
            waiting = (
                await session.execute(
                    text(
                        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted"
                    )
                )
            ).scalar_one()
        if waiting:
            return
        await asyncio.sleep(0.025)
    raise AssertionError("no session waits for the lock of the connector")


def _hold_the_import_after_its_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[asyncio.Event, asyncio.Event]:
    """Stop an import right after it took the lock of the connector.

    Returns two events: the first is set when the import holds the lock, as
    it does while it writes its rows; the import goes on when the test sets
    the second.
    """
    real = register_ingested.lock_connector_groups
    locked = asyncio.Event()
    go_on = asyncio.Event()

    async def _lock_connector_groups(session: Any, **kwargs: Any) -> None:
        await real(session, **kwargs)
        locked.set()
        await go_on.wait()

    monkeypatch.setattr(register_ingested, "lock_connector_groups", _lock_connector_groups)
    return locked, go_on


async def _refused_while_an_import_holds_the_lock(
    monkeypatch: pytest.MonkeyPatch, product: str, write: Awaitable[Any]
) -> BaseException | None:
    """Run *write* while a tenant import of *product* holds the lock; return what it raised.

    The import takes the lock first; the write starts and waits for it; the
    import then commits the tenant copy, and the write goes on after it.
    """
    locked, go_on = _hold_the_import_after_its_lock(monkeypatch)
    importing = asyncio.create_task(_import(product, _TENANT))
    await asyncio.wait_for(locked.wait(), timeout=30)
    writing = asyncio.ensure_future(write)
    await _wait_for_a_waiting_lock()
    assert not writing.done()
    go_on.set()
    await importing
    results = await asyncio.gather(writing, return_exceptions=True)
    return results[0] if isinstance(results[0], BaseException) else None


async def _state(product: str, tenant_id: uuid.UUID | None) -> tuple[Any, ...]:
    """Who confirmed the group of the copy, the effect of its loose operation, its overrides."""
    async with get_sessionmaker()() as session:
        group_tenant = (
            OperationGroup.tenant_id.is_(None)
            if tenant_id is None
            else OperationGroup.tenant_id == tenant_id
        )
        row_tenant = (
            EndpointDescriptor.tenant_id.is_(None)
            if tenant_id is None
            else EndpointDescriptor.tenant_id == tenant_id
        )
        confirmed_by = (
            await session.execute(
                select(OperationGroup.attributes_confirmed_by).where(
                    group_tenant, OperationGroup.product == product
                )
            )
        ).scalar_one()
        effect = (
            await session.execute(
                select(EndpointDescriptor.effect).where(
                    row_tenant,
                    EndpointDescriptor.product == product,
                    EndpointDescriptor.op_id == _LOOSE,
                )
            )
        ).scalar_one()
        overrides = (
            await session.execute(
                select(func.count())
                .select_from(OperationPolicyOverride)
                .where(OperationPolicyOverride.product == product)
            )
        ).scalar_one()
        return confirmed_by, effect, overrides


def _product(connector_id: str) -> str:
    return connector_id.removesuffix(f"-rest-{_VERSION}")


async def _assert_both_unchanged(connector_id: str) -> None:
    product = _product(connector_id)
    assert await _state(product, None) == (None, None, 0)
    assert await _state(product, _TENANT) == (None, None, 0)


async def test_a_group_confirm_waits_for_an_import_and_refuses_its_second_copy(
    pg_engine: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    connector_id = await _only_install_copy()

    refused = await _refused_while_an_import_holds_the_lock(
        monkeypatch,
        _product(connector_id),
        confirm_group_attributes(
            connector_id,
            "items",
            ConfirmGroupAttributesBody(as_suggested=True),
            _person(platform_admin=True),
            one_copy_only=True,
        ),
    )

    assert isinstance(refused, HTTPException)
    assert refused.status_code == 409
    assert refused.detail["detail"] == "connector_scope_ambiguous"
    await _assert_both_unchanged(connector_id)


async def test_a_line_confirm_waits_for_an_import_and_refuses_its_second_copy(
    pg_engine: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    connector_id = await _only_install_copy()
    person = _person(platform_admin=True)
    _scope, _groups, line = await ReviewService(person).waiting_groups(connector_id, _TENANT)
    assert line is not None

    refused = await _refused_while_an_import_holds_the_lock(
        monkeypatch,
        _product(connector_id),
        ReviewService(person).confirm_groups_as_suggested(
            connector_id,
            {},
            tenant_id=_TENANT,
            ungrouped_check=line.check,
            one_copy_only=True,
        ),
    )

    assert isinstance(refused, AmbiguousConnectorScopeError)
    await _assert_both_unchanged(connector_id)


async def test_an_operation_edit_waits_for_an_import_and_refuses_its_second_copy(
    pg_engine: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    connector_id = await _only_install_copy()

    refused = await _refused_while_an_import_holds_the_lock(
        monkeypatch,
        _product(connector_id),
        apply_op_edit(
            connector_id,
            _GROUPED,
            EditOpBody(requires_approval=True),
            _person(platform_admin=True),
            one_copy_only=True,
        ),
    )

    assert isinstance(refused, HTTPException)
    assert refused.status_code == 409
    await _assert_both_unchanged(connector_id)


async def test_an_import_that_starts_during_the_copy_lookup_commits_after_the_edit(
    pg_engine: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The import starts after the lookup read the tenant rows and before it reads the others.

    It waits for the lock the edit holds, so the edit sees one copy through
    its commit, and the tenant copy comes after the edit.
    """
    connector_id = await _only_install_copy()
    product = _product(connector_id)
    real = copies_module.scope_has_rows
    importing: list[asyncio.Task[None]] = []
    tenant_rows_seen: list[bool] = []

    async def _scope_has_rows(session: Any, scope: ConnectorScope) -> bool:
        found = await real(session, scope)
        if scope.tenant_id is not None:
            tenant_rows_seen.append(found)
        if scope.tenant_id is not None and not importing:
            importing.append(asyncio.create_task(_import(product, _TENANT)))
            await _wait_for_a_waiting_lock()
        return found

    monkeypatch.setattr(copies_module, "scope_has_rows", _scope_has_rows)

    await apply_op_edit(
        connector_id,
        _GROUPED,
        EditOpBody(requires_approval=True),
        _person(platform_admin=True),
        one_copy_only=True,
    )
    seen_by_the_edit = list(tenant_rows_seen)
    await importing[0]

    assert seen_by_the_edit == [False, False]
    assert (await _state(product, None))[2] == 1
    assert (await _state(product, _TENANT))[:2] == (None, None)
