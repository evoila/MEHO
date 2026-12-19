# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An operation that is hard to undo has no delete sign.

Each call goes the whole path: a service login sends
``POST /api/v1/operations/call`` with a signed token, the real gate decides,
and the test reads the audit rows.

* A standing grant and a run approval cover an operation with
  ``hard_to_undo``, and a new grant for it is made.
* They cover an operation with no ``hard_to_undo`` and no other delete
  sign too.

The connector, the product and the target are made up.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import pytest

from meho_backplane.db.models import ServicePrincipalGrant
from meho_backplane.operations.service_grant_schemas import ServiceGrantCreate
from meho_backplane.operations.service_grants import ServicePrincipalGrantService
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from tests._grant_rows import grant_use_rows, seed_grant_row
from tests._hard_to_undo_helpers import (
    RUNS,
    SERVICE,
    TENANT,
    add_connector,
    finish,
    register_op,
    request_op_ids,
    run_approval_uses,
    seed_run_approval,
    seed_target,
    service_client,
    start,
)
from tests._hard_to_undo_helpers import call as call_op

_CONNECTOR = "undo-api-1.0"
_OP = "undo.widget.reset"
_PLAIN_OP = "undo.widget.reboot"
_TARGET = "undo-widget-01"
_RUN = "run-undo-widget"
_KINDS = ("deletes", "stops", "overwrites")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    add_connector("undo", "1.0", "undo-api")
    yield
    finish()


async def _register(hard_to_undo: str | None, op_id: str = _OP) -> None:
    await register_op(op_id, hard_to_undo)


async def _seed_target() -> Any:
    return await seed_target(_TARGET)


async def _seed_grant(target_id: Any, op_id: str = _OP) -> Any:
    """A standing grant of the service login on the one target."""
    return await seed_grant_row(
        model=ServicePrincipalGrant,
        tenant_id=TENANT,
        principal_sub=SERVICE,
        op_id=op_id,
        connector_id=_CONNECTOR,
        target_id=target_id,
    )


async def _seed_run_approval(target_id: Any, op_id: str = _OP) -> Any:
    return await seed_run_approval(
        target_id, work_ref=_RUN, connector_id=_CONNECTOR, op_ids=(op_id,)
    )


@pytest.fixture
async def client() -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    async with service_client() as c:
        yield c


async def _call(
    client: tuple[httpx.AsyncClient, Any], *, work_ref: str | None = None, op_id: str = _OP
) -> dict[str, Any]:
    return await call_op(
        client, connector_id=_CONNECTOR, op_id=op_id, target=_TARGET, work_ref=work_ref
    )


# --- An operation without hard_to_undo ----------------------------------------------


async def test_a_standing_grant_covers_an_op_without_it(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    await _register(None, _PLAIN_OP)
    grant_id = await _seed_grant(await _seed_target(), _PLAIN_OP)

    result = await _call(client, op_id=_PLAIN_OP)
    assert result["status"] == "ok", result
    assert len(RUNS) == 1
    assert await request_op_ids() == []
    assert len(await grant_use_rows(grant_id)) == 1


async def test_a_run_approval_covers_an_op_without_it(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    await _register(None, _PLAIN_OP)
    approval_id = await _seed_run_approval(await _seed_target(), _PLAIN_OP)

    result = await _call(client, work_ref=_RUN, op_id=_PLAIN_OP)
    assert result["status"] == "ok", result
    assert len(RUNS) == 1
    assert await request_op_ids() == []
    assert await run_approval_uses(approval_id) == 1


# --- An operation with hard_to_undo: the grant and the run approval cover the call ---


@pytest.mark.parametrize("kind", _KINDS)
async def test_a_standing_grant_still_covers_it(
    client: tuple[httpx.AsyncClient, Any], kind: str
) -> None:
    await _register(kind)
    grant_id = await _seed_grant(await _seed_target())

    result = await _call(client)
    assert result["status"] == "ok", result
    assert len(RUNS) == 1
    assert len(await grant_use_rows(grant_id)) == 1


async def test_a_run_approval_still_covers_it(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    await _register("overwrites")
    approval_id = await _seed_run_approval(await _seed_target())

    result = await _call(client, work_ref=_RUN)
    assert result["status"] == "ok", result
    assert len(RUNS) == 1
    assert await run_approval_uses(approval_id) == 1


async def test_a_new_grant_for_it_is_made() -> None:
    await _register("stops")
    target_id = await _seed_target()
    payload = ServiceGrantCreate(
        principal_sub=SERVICE,
        op_id=_OP,
        connector_id=_CONNECTOR,
        target_ids=[target_id],
        reason="reset widgets at night",
    )
    with bound_target_view(WHOLE_TENANT):
        (entry,) = await ServicePrincipalGrantService().create(TENANT, "op-admin", payload)
    assert entry.target_id == target_id
    assert entry.op_id == _OP
