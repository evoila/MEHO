# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The stored risk level of a step's operation, for a step and for a child call.

The whole path: a service login starts the multi-step operation
``probe.composite.remote_steps`` (connector ``probehub-1.x``). Its first
step waits for a person, who approves it with a token, and the run goes on
(``resume_dispatch_after_approval``). Its second step,
``POST:/probe/things/{id}/wipe``, is checked under connector ``probe-1.x``.
It declares level ``safe`` and no approval flag; no stored row has another
mark. The same operation also runs as a child call of
``probe.composite.remote_child`` in the same kind of run.

The step rule reads no stored row of a step-gate step's operation, so the
step goes ahead under the run's approval in each case, as on main.

A child call reads the stored row of its operation:

* L1, a stored ``destructive`` level on the built-in row, and L2, on the
  caller's tenant's own row: the child call does not go ahead under the
  run's approval. A ``destructive`` call cannot wait without a preview
  hash, so it gets the refusal ``preview_binding_required``.
* L3, both rows ``safe``: the child call goes ahead under the run's
  approval.

All names and values are made up.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from tests import _composite_wait_audit_helpers as h
from tests import _custom_policy_remote_steps_helpers as r
from tests import _custom_policy_run_steps_helpers as c
from tests._custom_policy_run_steps_helpers import Step

pytestmark = pytest.mark.asyncio

_WIPE = Step("POST:/probe/things/{id}/wipe", "safe", False)
_SAFE = {"level": "safe", "typed": True}
_DESTRUCTIVE = {"level": "destructive", "typed": True}
#: Cases L1 to L3: the stored level of the built-in row and of the tenant's own row.
_L1 = pytest.param(_DESTRUCTIVE, None, id="L1-destructive-on-the-built-in-row")
_L2 = pytest.param(_SAFE, _DESTRUCTIVE, id="L2-destructive-on-the-tenant-row")
_L3 = pytest.param(_SAFE, _SAFE, id="L3-safe-on-both-rows")
_MEMBER_ADD = Step("probe.things.member_add", "safe", False)
_BOTH_PATHS = pytest.mark.parametrize("child", [False, True], ids=["step", "child-call"])


@pytest.fixture(autouse=True)
def _state(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from c.reset(monkeypatch)


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    async with get_sessionmaker()() as s:
        yield s


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = h.EMBEDDING
    service.encode.return_value = [h.EMBEDDING]
    service.dimension = 384
    return service


@pytest.mark.parametrize(("built_in", "tenant_row"), [_L1, _L2])
async def test_a_stored_destructive_level_refuses_the_child_call(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    built_in: dict[str, Any],
    tenant_row: dict[str, Any] | None,
) -> None:
    """A child call of the operation gets the refusal."""
    result = await r.run_remote(
        session, stub_embedding_service, _WIPE, built_in, tenant_row, child=True
    )
    assert result.status == "denied", result
    assert result.extras["error_code"] == "preview_binding_required"
    assert c.ran == [h.STEP_A]
    assert len(await c.requests()) == 1
    [step_row] = await h.rows(_WIPE.op_id)
    assert step_row.payload["result_status"] == "denied"
    assert step_row.payload["error"]["error_code"] == "preview_binding_required"


@_BOTH_PATHS
async def test_both_rows_safe_the_step_goes_ahead(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    child: bool,
) -> None:
    result = await r.run_remote(session, stub_embedding_service, _WIPE, _SAFE, _SAFE, child=child)
    assert result.status == "ok", result.error
    run_op_id = r.REMOTE_CHILD_RUN if child else r.REMOTE_RUN
    await c.assert_went_ahead(_WIPE, child=child, run_op_id=run_op_id)


@pytest.mark.parametrize(("built_in", "tenant_row"), [_L1, _L2, _L3])
async def test_the_step_goes_ahead_whatever_the_stored_level(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    built_in: dict[str, Any],
    tenant_row: dict[str, Any] | None,
) -> None:
    result = await r.run_remote(session, stub_embedding_service, _WIPE, built_in, tenant_row)
    assert result.status == "ok", result.error
    await c.assert_went_ahead(_WIPE, child=False, run_op_id=r.REMOTE_RUN)


async def test_a_step_whose_stored_row_changes_rights_goes_ahead(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """A ``safe`` step whose stored row has ``changes_rights`` goes ahead.

    A tenant admin approves the run. A change of rights in a target system
    adds no wait by itself.
    """
    rights = {"level": "safe", "typed": True, "changes_rights": True}
    result = await r.run_remote(
        session,
        stub_embedding_service,
        _MEMBER_ADD,
        rights,
        None,
        approver_role=TenantRole.TENANT_ADMIN,
    )
    assert result.status == "ok", result.error
    await c.assert_went_ahead(_MEMBER_ADD, child=False, run_op_id=r.REMOTE_RUN)
