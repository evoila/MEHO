# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The re-run of a call that only its params make a credential call.

A ``safe`` typed read with no approval flag. Its connector marks a call with
the key ``secret`` in its params as a credential call. Such a call waits for
a person on every call. A person sends it with ``secret``; an Operator
approves it on the REST approve route; the first run fails; the person then
asks for a re-run (``POST /api/v1/approvals/{id}/rerun``). The level of the
call did not change between the approval and the re-run, so the re-run runs.

All names and values are made up.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator, Mapping
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from meho_backplane import op_classes
from meho_backplane.auth.operator import Operator
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.op_classes import declare_credential_check
from meho_backplane.operations import dispatch, register_typed_operation
from tests.test_agent_grant_required import _reset_state, stub_embedding_service
from tests.test_approved_run_level_in_force import (
    _headers,
    _person,
    _request,
    _seed_target,
    _settings_env,
    client,
)
from tests.test_operations_dispatcher import _NoOpVaultConnector

#: The fixtures of the shared modules, used here by name.
__all__ = ["_reset_state", "_settings_env", "client", "stub_embedding_service"]

pytestmark = pytest.mark.asyncio

_OP = "levelpack.params.read"
_CONNECTOR = "levelpack-1.x"
_SECRET: dict[str, Any] = {"path": "x", "secret": "made-up"}
_RUNS: list[dict[str, Any]] = []


class _PackConnector(_NoOpVaultConnector):
    product = "levelpack"
    version = "1.x"
    impl_id = "levelpack"


def _secret_in_params(params: Mapping[str, Any]) -> bool:
    return "secret" in params


async def _handler(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del operator, target
    _RUNS.append(params)
    if len(_RUNS) == 1:
        raise RuntimeError("the first run fails on purpose")
    return {"done": True}


@pytest.fixture
async def op(stub_embedding_service: AsyncMock) -> Iterator[None]:
    """The ``safe`` read; a call with ``secret`` in its params is a credential call."""
    _RUNS.clear()
    register_connector_v2(product="levelpack", version="", impl_id="", cls=_PackConnector)
    declare_credential_check(_OP, _secret_in_params)
    await register_typed_operation(
        product="levelpack",
        version="1.x",
        impl_id="levelpack",
        op_id=_OP,
        handler=_handler,
        summary="Made-up read.",
        description="Counts its runs.",
        parameter_schema={"type": "object"},
        safety_level="safe",
        requires_approval=False,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        changes_rights=False,
    )
    yield
    op_classes._CREDENTIAL_CHECKS.pop(_OP, None)
    _RUNS.clear()


@pytest.mark.usefixtures("op")
async def test_a_rerun_of_a_credential_call_by_its_params_runs(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = client
    target = await _seed_target()
    parked = await dispatch(
        operator=_person("person-1"),
        connector_id=_CONNECTOR,
        op_id=_OP,
        target=target,
        params=dict(_SECRET),
    )
    assert parked.status == "awaiting_approval", parked
    request_id = uuid.UUID(parked.extras["approval_request_id"])
    effect = (await _request(request_id)).proposed_effect or {}
    # The card holds the level in force of the call and the row's own level.
    assert (effect.get("safety_level"), effect.get("registered_level")) == ("dangerous", "safe")

    first = await ac.post(
        f"/api/v1/approvals/{request_id}/approve",
        json={"params": dict(_SECRET)},
        headers=_headers(key, "reviewer-1"),
    )
    assert first.status_code == 200, first.text
    assert len(_RUNS) == 1

    response = await ac.post(
        f"/api/v1/approvals/{request_id}/rerun",
        json={"params": dict(_SECRET)},
        headers=_headers(key, "person-1"),
    )

    assert response.status_code == 200, response.text
    assert response.json()["dispatch_status"] == "ok"
    assert len(_RUNS) == 2
