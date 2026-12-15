# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Real-Postgres check: a call with a NUL character in a text param is refused as bad input.

PostgreSQL refuses a NUL character in a text or JSON column. SQLite (the
unit-suite driver) stores it, so only a real Postgres shows what the rule
is for:

* the control: without the params check, PostgreSQL does not store an
  approval request whose params hold the character;
* a change that waits for approval: the bad-input answer, and no request
  row;
* a read that runs at once: the bad-input answer, and it does not run;
* the tool-call row of each refusal is stored and read back;
* a text with a newline or a tab is handled as before.

The calls are the ones of ``tests/test_params_nul_character.py``.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from meho_backplane.connectors.registry import clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import create_pending_request
from tests import _params_nul_character_helpers as helpers
from tests._params_nul_character_helpers import (
    CHANGE_OP,
    CONNECTOR_ID,
    READ_OP,
    approval_requests,
    call,
    call_tool,
    holds_nul,
    person,
    refused_paths,
    tool_rows,
)
from tests.mcp_test_fixtures import (
    isolated_registry,  # noqa: F401 -- pytest-discovered autouse fixture
)

# ``pg_engine`` (imported for its side effect of being a discoverable
# fixture) points the process sessionmaker at the testcontainer and seeds
# the two pinned tenant rows this suite scopes to.
from .conftest import pg_engine  # noqa: F401 — pytest-discovered fixture

pytestmark = pytest.mark.asyncio

#: One of the two tenants ``pg_engine`` seeds on entry.
_TENANT: uuid.UUID = uuid.UUID("11111111-1111-1111-1111-111111111111")
_BAD_PARAMS = {"name": "a\x00b"}
_STORABLE_TEXT = "line one\nline two\tend"


def _docker_socket_present() -> bool:
    """Docker usable when the unix socket (or ``DOCKER_HOST``) is present."""
    return Path("/var/run/docker.sock").exists() or os.environ.get("DOCKER_HOST") is not None


_skip_no_docker = pytest.mark.skipif(
    not _docker_socket_present(),
    reason="Docker socket unavailable in this sandbox; runs in CI where Postgres is provisioned.",
)


@pytest.fixture
async def stand_in_ops(
    pg_engine: None,  # noqa: F811 — fixture
    isolated_registry: None,  # noqa: F811 — the tools must be registered first
) -> AsyncIterator[None]:
    clear_registry()
    reset_dispatcher_caches()
    helpers.ran.clear()
    await helpers.register_stand_in_ops()
    yield
    clear_registry()
    reset_dispatcher_caches()


@_skip_no_docker
async def test_postgres_refuses_a_request_whose_params_hold_the_character(
    pg_engine: None,  # noqa: F811 — fixture
) -> None:
    """The control: stored without the params check, the request is not saved."""
    with pytest.raises(Exception, match=r"0000|0x00"):
        async with get_sessionmaker()() as session:
            await create_pending_request(
                session,
                operator=person(_TENANT),
                connector_id=CONNECTOR_ID,
                op_id=CHANGE_OP,
                target=None,
                params=_BAD_PARAMS,
                params_hash=compute_params_hash(_BAD_PARAMS),
                proposed_effect={"safety_level": "dangerous"},
            )
            await session.commit()


@_skip_no_docker
async def test_a_change_that_waits_gets_the_bad_input_answer_and_no_request_row(
    stand_in_ops: None,
) -> None:
    result = await call(person(_TENANT), CHANGE_OP, _BAD_PARAMS)

    assert result.status == "error", result.error
    assert refused_paths(result.extras) == ["$.name"]
    assert not holds_nul(result.model_dump(mode="json"))
    assert await approval_requests(_TENANT) == []
    assert helpers.ran == []


@_skip_no_docker
async def test_a_read_that_runs_at_once_gets_the_bad_input_answer(
    stand_in_ops: None,
) -> None:
    result = await call(person(_TENANT), READ_OP, _BAD_PARAMS)

    assert result.status == "error", result.error
    assert refused_paths(result.extras) == ["$.name"]
    assert helpers.ran == []


@_skip_no_docker
@pytest.mark.parametrize("op_id", [CHANGE_OP, READ_OP])
async def test_the_tool_call_row_of_the_refusal_is_stored_and_read_back(
    stand_in_ops: None, op_id: str
) -> None:
    result = await call_tool(person(_TENANT), op_id, _BAD_PARAMS)

    assert refused_paths(result["extras"]) == ["$.name"]
    [row] = await tool_rows(_TENANT)
    assert row.status_code == 400
    assert row.payload["result_status"] == "error"
    assert row.payload["error_code"] == "invalid_params"
    assert not holds_nul(row.payload)
    assert await approval_requests(_TENANT) == []


@_skip_no_docker
async def test_a_text_with_a_newline_and_a_tab_is_handled_as_before(
    stand_in_ops: None,
) -> None:
    read = await call(person(_TENANT), READ_OP, {"name": _STORABLE_TEXT})
    change = await call(person(_TENANT), CHANGE_OP, {"name": _STORABLE_TEXT})

    assert read.status == "ok", read.error
    assert helpers.ran == [{"name": _STORABLE_TEXT}]
    assert change.status == "awaiting_approval", change.error
    [request] = await approval_requests(_TENANT)
    assert request.params == {"name": _STORABLE_TEXT}
