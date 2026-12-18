# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Reading an approval request over MCP keeps to the session's tool profile.

``call_operation(connector_id, op_id, approval_request_id)`` reads the state
of the caller's own approval request. A session whose MCP tool profile has a
connector list (``MCP_PROFILE_CONNECTOR_LISTS``) reads only the requests that
were asked under that same profile, the same rule as an async ``run_id`` and
a stored result (#6099). These tests check:

* a session reads a request asked under its own profile;
* a request asked under another profile, under no profile, or with no
  recorded profile gets the one ``approval_request_not_found`` answer, with
  one audit row, and the request stays as it was;
* a session with no such profile reads a request asked under a built-in
  profile, and every request while the switch is off;
* a caller in a second tenant with the same login and profile gets the same
  ``not found`` answer;
* a request id sent as ``run_id`` from another profile gets the plain
  ``unknown_run`` answer, not a pointer to the request.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import func, select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus, AuditLog
from meho_backplane.mcp.tools._call_operation_async import _unknown_run_for
from meho_backplane.mcp.tools._call_operation_status import read_own_request_over_mcp
from meho_backplane.operations._preview import (
    AGENT_REQUESTER_RECORD_KEY,
    REQUESTER_RECORD_KEY,
)
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import create_pending_request
from meho_backplane.operations.secondary_target_policy import MCP_PROFILE_KEY
from meho_backplane.settings import get_settings
from tests.mcp_test_fixtures import (
    build_operator,
    isolated_registry,  # noqa: F401 -- pytest-discovered autouse fixture
    required_settings_env,  # noqa: F401 -- pytest-discovered autouse fixture
)

_CONNECTOR = "demo-1.x"
_OP = "demo.vm.delete"
_NOT_FOUND = "approval_request_not_found"
_PROFILES = {
    "demo-ops": {"tools": "investigate", "connectors": ["demo"]},
    "demo-watch": {"tools": "investigate", "connectors": ["demo"]},
}
_ARGS = {"connector_id": _CONNECTOR, "op_id": _OP}


@pytest.fixture(autouse=True)
def switches(
    monkeypatch: pytest.MonkeyPatch,
    required_settings_env: None,  # noqa: F811
) -> Iterator[None]:
    monkeypatch.setenv("MCP_OWN_REQUEST_STATUS", "true")
    monkeypatch.setenv("MCP_PROFILE_CONNECTOR_LISTS", "true")
    monkeypatch.setenv("MCP_CONNECTOR_PROFILES", json.dumps(_PROFILES))
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _caller(profile: str | None, **update: Any) -> Operator:
    base = build_operator(TenantRole.OPERATOR, scopes=frozenset())
    return base.model_copy(update={"mcp_tool_profile": profile, **update})


async def _park(asker: Operator) -> uuid.UUID:
    params = {"vm": "vm-1"}
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=asker,
            connector_id=_CONNECTOR,
            op_id=_OP,
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
        )
        await session.commit()
        return request.id


async def _drop_recorded_profile(request_id: uuid.UUID) -> None:
    """Take the profile out of the stored record, as on a request made before it was recorded."""
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        effect = dict(row.proposed_effect or {})
        for key in (REQUESTER_RECORD_KEY, AGENT_REQUESTER_RECORD_KEY):
            record = effect.get(key)
            if isinstance(record, dict):
                effect[key] = {k: v for k, v in record.items() if k != MCP_PROFILE_KEY}
        row.proposed_effect = effect
        await session.commit()


async def _status(request_id: uuid.UUID) -> str:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        return row.status


async def _not_found_rows() -> int:
    async with get_sessionmaker()() as session:
        rows = await session.scalars(select(AuditLog).where(AuditLog.path == "approval.status"))
        return sum(1 for row in rows if (row.payload or {}).get("outcome") == _NOT_FOUND)


async def _result_rows() -> int:
    async with get_sessionmaker()() as session:
        count = await session.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.path == "approval.result")
        )
        return int(count or 0)


async def _read(caller: Operator, request_id: uuid.UUID) -> dict[str, Any]:
    return await read_own_request_over_mcp(
        caller, {**_ARGS, "approval_request_id": str(request_id)}
    )


async def test_a_session_reads_a_request_asked_under_its_own_profile() -> None:
    request_id = await _park(_caller("demo-ops"))

    answer = await _read(_caller("demo-ops"), request_id)

    assert answer["status"] == "awaiting_approval"
    assert answer["extras"]["approval_request_id"] == str(request_id)


@pytest.mark.parametrize(
    ("asked_under", "read_under"),
    [
        ("demo-watch", "demo-ops"),
        (None, "demo-ops"),
        ("investigate", "demo-ops"),
        ("demo-ops", None),
        ("demo-ops", "investigate"),
    ],
    ids=[
        "other-list-profile",
        "no-profile-to-list-profile",
        "built-in-to-list-profile",
        "list-profile-to-no-profile",
        "list-profile-to-built-in",
    ],
)
async def test_a_request_of_another_profile_is_not_found(
    asked_under: str | None, read_under: str | None
) -> None:
    request_id = await _park(_caller(asked_under))
    rows_before = await _not_found_rows()
    results_before = await _result_rows()

    answer = await _read(_caller(read_under), request_id)

    assert answer["status"] == "denied"
    assert answer["extras"]["error_code"] == _NOT_FOUND
    assert "awaiting" not in json.dumps(answer)
    assert await _not_found_rows() == rows_before + 1
    assert await _result_rows() == results_before
    assert await _status(request_id) == ApprovalRequestStatus.PENDING.value


async def test_a_request_with_no_recorded_profile_is_not_found_under_a_list_profile() -> None:
    request_id = await _park(_caller("demo-ops"))
    await _drop_recorded_profile(request_id)

    refused = await _read(_caller("demo-ops"), request_id)
    read = await _read(_caller(None), request_id)

    assert refused["extras"]["error_code"] == _NOT_FOUND
    assert read["status"] == "awaiting_approval"


async def test_a_built_in_profile_and_no_profile_read_each_others_requests() -> None:
    request_id = await _park(_caller("investigate"))

    answer = await _read(_caller(None), request_id)

    assert answer["status"] == "awaiting_approval"


async def test_with_the_switch_off_the_profile_does_not_limit_the_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_id = await _park(_caller("demo-ops"))
    monkeypatch.setenv("MCP_PROFILE_CONNECTOR_LISTS", "false")
    get_settings.cache_clear()

    answer = await _read(_caller(None), request_id)

    assert answer["status"] == "awaiting_approval"


async def test_the_same_login_and_profile_in_a_second_tenant_get_not_found() -> None:
    request_id = await _park(_caller("demo-ops"))
    elsewhere = _caller("demo-ops", tenant_id=uuid.UUID("00000000-0000-0000-0000-00000000b069"))

    answer = await _read(elsewhere, request_id)

    assert answer["extras"]["error_code"] == _NOT_FOUND


@pytest.mark.parametrize(
    ("read_under", "reason"),
    [("demo-ops", "run_id_is_approval_request"), ("demo-watch", "unknown_run")],
)
async def test_a_request_id_sent_as_run_id_points_to_it_only_in_its_profile(
    read_under: str, reason: str
) -> None:
    request_id = await _park(_caller("demo-ops"))

    error = await _unknown_run_for(_caller(read_under), request_id)

    assert error.data is not None
    assert error.data["reason"] == reason
