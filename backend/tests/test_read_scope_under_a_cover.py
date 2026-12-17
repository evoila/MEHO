# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The read scope of a service login is asked for every read, also under a cover.

A person can limit the reads of a service login to named targets (the read
scope). A standing grant or a run approval lets a waiting call of the login
run. It never widens the targets the login may read:

* a ``dangerous`` read on a target outside the scope, under a live standing
  grant or a live run approval, is refused with the rule ``model:read_scope``,
  over REST and MCP, and the cover is not used;
* the same read on a target inside the scope runs under the cover;
* a ``safe`` read outside the scope, with no cover, is refused;
* a step of a multi-step operation under a run approval gets the same check;
* a change under a cover keeps the rules of the cover;
* a scope of another tenant limits nothing here.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, RunApproval, Target
from meho_backplane.operations._audit import work_ref_var
from meho_backplane.operations._errors import READ_SCOPE_DENIED_CODE
from meho_backplane.operations.composite import enforce_subop_policy
from meho_backplane.operations.service_read_scope_schemas import (
    ReadScopeEntry,
    ServiceReadScopeSet,
)
from meho_backplane.operations.service_read_scopes import ServiceReadScopeService
from meho_backplane.settings import get_settings
from tests._hard_to_undo_helpers import (
    TENANT,
    add_connector,
    finish,
    seed_target,
    service_client,
    start,
)
from tests.test_policy_switch_cells import (
    _CONNECTOR,
    _CREDENTIAL_READ,
    _FACTS,
    _NONE,
    _PRODUCT,
    _SERVICE,
    _caller,
    _op_id,
    _register,
)
from tests.test_policy_switch_cells_routes import (
    _MCP_RESOURCE,
    _RUN,
    _TARGET,
    _body,
    _grant,
    _mcp,
    _post,
    _rows,
    _token,
)

#: A target of the tenant that the read scope leaves out. ``_TARGET`` is inside it.
_OUTSIDE = "cell-box-02"
_OTHER_TENANT = uuid.UUID("00000000-0000-0000-0000-00000000e2b1")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    monkeypatch.setenv("MCP_RESOURCE_URI", _MCP_RESOURCE)
    get_settings.cache_clear()
    add_connector(_PRODUCT["product"], _PRODUCT["version"], _PRODUCT["impl_id"])
    yield
    finish()


@pytest.fixture
async def inside() -> uuid.UUID:
    """The made-up operations and the target inside the scope. Gives the target id."""
    for level, facts in _FACTS.items():
        await _register(_op_id(level), level, **facts)
    await _register(
        _CREDENTIAL_READ, "dangerous", **{**_NONE, "effect": "read", "credential": "read"}
    )
    return await seed_target(_TARGET, product="cellbox", version="1.x")


async def _scope(inside: uuid.UUID, *, tenant: uuid.UUID = TENANT) -> uuid.UUID:
    """Limit the service login's reads to *inside*; give the id of a target outside the scope."""
    await ServiceReadScopeService().set(
        tenant,
        _SERVICE,
        "op-admin",
        ServiceReadScopeSet(entries=[ReadScopeEntry(target_id=inside)]),
    )
    return await seed_target(_OUTSIDE, product="cellbox", version="1.x")


async def _run_approval(op_id: str, *target_ids: uuid.UUID) -> None:
    """A live run approval of the service login for *op_id* on each of *target_ids*."""
    now = datetime.now(UTC)
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            RunApproval(
                id=uuid.uuid4(),
                tenant_id=TENANT,
                principal_sub=_SERVICE,
                work_ref=_RUN,
                entries=[
                    {"connector_id": _CONNECTOR, "op_id": op_id, "target_id": str(target_id)}
                    for target_id in target_ids
                ],
                reason="test: a run approval for reads",
                requested_at=now,
                expires_at=now + timedelta(hours=1),
                approved_at=now,
                approved_by_sub="person-approver",
                approver_role="Platform Admin",
                approver_relation="any_agent",
            )
        )


async def _cover(cover: str, op_id: str, *target_ids: uuid.UUID) -> dict[str, Any]:
    """Make the cover; give the extra fields a call needs to use it."""
    if cover == "standing_grant":
        await _grant(op_id)
        return {}
    await _run_approval(op_id, *target_ids)
    return {"work_ref": _RUN}


async def _call(door: str, op_id: str, target: str, **extra: Any) -> dict[str, Any]:
    body = {**_body(op_id, **extra), "target": target}
    async with service_client() as client:
        token = _token(client[1], "service_agent", "Admin", mcp=door == "mcp")
        if door == "mcp":
            return await _mcp(client, token, "call_operation", body)
        return await _post(client, "/api/v1/operations/call", token, body)


async def _covers_used() -> list[AuditLog]:
    """The audit rows that say a standing grant or a run approval was used."""
    async with get_sessionmaker()() as session:
        return list(
            await session.scalars(select(AuditLog).where(AuditLog.path == "approval.decision"))
        )


def _assert_refused_by_the_scope(called: dict[str, Any]) -> None:
    assert called["status"] == "denied", called
    assert READ_SCOPE_DENIED_CODE in str(called), called
    assert _OUTSIDE in str(called), called


@pytest.mark.asyncio
@pytest.mark.parametrize("door", ["rest", "mcp"])
@pytest.mark.parametrize("cover", ["standing_grant", "run_approval"])
async def test_a_dangerous_read_outside_the_scope_is_refused_under_a_cover(
    inside: uuid.UUID,
    door: str,
    cover: str,
) -> None:
    """Fails on main, passes here: the cover does not let the read run outside the scope."""
    outside = await _scope(inside)
    op_id = _CREDENTIAL_READ
    extra = await _cover(cover, op_id, inside, outside)

    called = await _call(door, op_id, _OUTSIDE, **extra)

    _assert_refused_by_the_scope(called)
    (row,) = [r for r in await _rows(op_id) if r.path == op_id]
    assert (row.policy_rule, row.caller_kind) == ("model:read_scope", "service_agent")
    assert await _covers_used() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("door", ["rest", "mcp"])
@pytest.mark.parametrize("cover", ["standing_grant", "run_approval"])
async def test_the_same_read_inside_the_scope_runs_under_the_cover(
    inside: uuid.UUID,
    door: str,
    cover: str,
) -> None:
    await _scope(inside)
    op_id = _CREDENTIAL_READ
    extra = await _cover(cover, op_id, inside)

    called = await _call(door, op_id, _TARGET, **extra)

    assert called["status"] == "ok", called
    (row,) = [r for r in await _rows(op_id) if r.path == op_id]
    assert (row.policy_rule, row.caller_kind) == (f"model:{cover}_runs", "service_agent")
    assert len(await _covers_used()) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("door", ["rest", "mcp"])
async def test_a_safe_read_outside_the_scope_is_refused_with_no_cover(
    inside: uuid.UUID,
    door: str,
) -> None:
    await _scope(inside)
    op_id = _op_id("safe")

    called = await _call(door, op_id, _OUTSIDE)

    _assert_refused_by_the_scope(called)
    (row,) = [r for r in await _rows(op_id) if r.path == op_id]
    assert row.policy_rule == "model:read_scope"


@pytest.mark.asyncio
async def test_a_dangerous_read_outside_the_scope_with_no_cover_still_waits(
    inside: uuid.UUID,
) -> None:
    """The scope does not turn a call that waits for a person into a refusal."""
    await _scope(inside)
    op_id = _CREDENTIAL_READ

    called = await _call("rest", op_id, _OUTSIDE)

    assert called["status"] == "awaiting_approval", called


@pytest.mark.asyncio
async def test_the_preview_under_a_standing_grant_shows_the_refusal(
    inside: uuid.UUID,
) -> None:
    await _scope(inside)
    op_id = _CREDENTIAL_READ
    await _grant(op_id)
    async with service_client() as client:
        token = _token(client[1], "service_agent", "Admin")
        preview = await _post(
            client, "/api/v1/operations/preview", token, {**_body(op_id), "target": _OUTSIDE}
        )
    assert preview["policy_verdict"] == "deny", preview
    assert await _covers_used() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("cover", ["standing_grant", "run_approval"])
async def test_a_change_outside_the_scope_keeps_the_rules_of_the_cover(
    inside: uuid.UUID,
    cover: str,
) -> None:
    """The scope limits reads; a ``dangerous`` change under a cover runs as before."""
    outside = await _scope(inside)
    op_id = _op_id("dangerous")
    extra = await _cover(cover, op_id, outside)

    called = await _call("rest", op_id, _OUTSIDE, **extra)

    assert called["status"] == "ok", called
    (row,) = [r for r in await _rows(op_id) if r.path == op_id]
    assert row.policy_rule == f"model:{cover}_runs"


@pytest.mark.asyncio
@pytest.mark.parametrize("cover", ["standing_grant", "run_approval"])
async def test_a_scope_of_another_tenant_limits_no_read_here(
    inside: uuid.UUID,
    cover: str,
) -> None:
    """The same login name has a scope in a second tenant; in this tenant the cover runs."""
    outside = await _scope(inside, tenant=_OTHER_TENANT)
    op_id = _CREDENTIAL_READ
    extra = await _cover(cover, op_id, outside)

    called = await _call("rest", op_id, _OUTSIDE, **extra)

    assert called["status"] == "ok", called


async def _step(target_id: uuid.UUID, op_id: str) -> Any:
    """Ask the step gate of a multi-step operation for a read step under the run reference."""
    async with get_sessionmaker()() as session:
        target = await session.get(Target, target_id)
        session.expunge_all()
    token = work_ref_var.set(_RUN)
    try:
        return await enforce_subop_policy(
            operator=_caller("service_agent", "Admin"),
            connector_id=_CONNECTOR,
            op_id=op_id,
            safety_level="dangerous",
            requires_approval=False,
            target=target,
            params={},
        )
    finally:
        work_ref_var.reset(token)


@pytest.mark.asyncio
async def test_a_step_under_a_run_approval_that_reads_outside_the_scope_is_refused(
    inside: uuid.UUID,
) -> None:
    """Fails on main, passes here: the step gets the check of the direct call."""
    outside = await _scope(inside)
    op_id = _CREDENTIAL_READ
    await _run_approval(op_id, inside, outside)

    refused = await _step(outside, op_id)
    assert refused is not None
    assert refused.status == "denied"
    assert refused.extras["error_code"] == READ_SCOPE_DENIED_CODE
    assert await _covers_used() == []

    # The guard: the same step on a target inside the scope goes ahead.
    assert await _step(inside, op_id) is None
    assert len(await _covers_used()) == 1
