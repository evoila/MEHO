# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The code's approval table is the checked-in table (docs/codebase/approvals.md).

``tests/snapshots/approval_table.json`` lists every built-in typed
operation, one row each. A row holds the operation id and connector id, its
class, risk level and approval need, the never-covered kind,
its role floor, its requester check, its
``hard_to_undo`` mark and its nine facts (``tests/approval_table.py``,
``build_rows``). A change of any of them must show up in the diff of that
file. This test
fails when the code and the file differ, names the rows, and prints the
command that writes the file again.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations.call_level import call_level
from meho_backplane.operations.governed_subops import governed_subops_for
from meho_backplane.operations.typed_register import clear_typed_op_snapshot
from meho_backplane.operations.write_steps import write_steps
from meho_backplane.policy.store import connector_id_of
from meho_backplane.settings import get_settings
from tests.approval_table import (
    _TABLE_TENANT,
    WRITE_COMMAND,
    WRITE_ENV,
    build_rows,
    describe_difference,
    register_all_descriptors,
    render,
)

_TABLE = Path(__file__).parents[1] / "snapshots" / "approval_table.json"


def _use_built_in_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """The settings of the table: the built-in defaults, with every operation registered."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    _use_built_in_settings(monkeypatch)
    # The suite keeps the rows of its first registration pass, which may
    # have run with other switches. Run a fresh pass, and drop its rows after.
    clear_typed_op_snapshot()
    yield
    clear_typed_op_snapshot()
    get_settings.cache_clear()


_FIELDS = {
    "op_id",
    "connector_id",
    "class",
    "risk_level",
    "needs_approval",
    "never_covered",
    "role_floor",
    "requester_check",
    "effect",
    "deletes",
    "credential",
    "changes_rights",
    "caller_address",
    "hard_to_undo",
    "cannot_be_undone",
    "runs_caller_code",
    "turns_off_safeguard",
    "interrupts_service",
    "level_by_table",
    "level_in_force",
    "answer",
    "rule",
}


@pytest.mark.asyncio
async def test_code_matches_the_checked_in_table() -> None:
    actual = await build_rows(await register_all_descriptors())
    if os.environ.get(WRITE_ENV) == "1":
        _TABLE.write_text(render(actual), encoding="utf-8")
    expected = json.loads(_TABLE.read_text(encoding="utf-8"))
    if expected == actual:
        return
    lines = describe_difference(expected, actual)
    shown = "\n".join(lines[:50])
    more = f"\n... and {len(lines) - 50} more" if len(lines) > 50 else ""
    pytest.fail(
        f"The approval table of the code differs from {_TABLE.name} "
        f"({len(lines)} row(s)):\n{shown}{more}\n"
        f"Write the file again, from backend/, and commit it:\n  {WRITE_COMMAND}"
    )


@pytest.mark.asyncio
async def test_a_local_delete_name_list_does_not_change_the_table(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The delete names are built in: the removed install variable changes no row."""
    monkeypatch.setenv("SERVICE_GRANT_DELETE_SHAPED_PATTERNS", "*")
    get_settings.cache_clear()
    descriptors = await register_all_descriptors()
    assert await build_rows(descriptors) == json.loads(_TABLE.read_text(encoding="utf-8"))


@pytest.mark.asyncio
async def test_no_built_in_operation_rises_by_a_declared_write_step() -> None:
    """The built-in operations that a declared write step raises to ``dangerous``: none.

    A run of the level code of a call (``call_level``) over every built-in
    operation. The list is pinned: a built-in multi-step operation that gets
    a write step below ``dangerous`` shows up here, and its level in force
    then differs from the level its row says. No built-in operation has a
    declared step with no stored row either.
    """
    built_in = [row for row in await register_all_descriptors() if row.tenant_id is None]
    with_steps = [row.op_id for row in built_in if governed_subops_for(row.op_id)]
    assert with_steps, "no built-in operation declares steps: the run below checks nothing"
    raised, no_row = [], []
    async with get_sessionmaker()() as session:
        for row in built_in:
            level = await call_level(_TABLE_TENANT, row, None, session=session)
            name = f"{row.op_id} ({connector_id_of(row)})"
            if "declared_write_step" in level.reasons:
                raised.append(name)
            if "step_row_missing_in_package" in level.reasons:
                no_row.append(name)
    assert sorted(raised) == []
    assert sorted(no_row) == []
    assert [op_id for op_id in with_steps if await write_steps(_TABLE_TENANT, op_id)] == []


def test_the_checked_in_table_is_sorted_and_whole() -> None:
    rows = json.loads(_TABLE.read_text(encoding="utf-8"))
    assert len(rows) > 500
    assert all(set(row) == _FIELDS for row in rows)
    keys = [(row["op_id"], row["connector_id"]) for row in rows]
    assert keys == sorted(keys)
    assert len(set(keys)) == len(keys)
    assert _TABLE.read_text(encoding="utf-8") == render(rows)


def test_the_difference_names_a_key_that_is_new_or_gone() -> None:
    before = [{"op_id": "a.b", "connector_id": "c", "class": "read", "effect": None}]
    after = [{"op_id": "a.b", "connector_id": "c", "class": "write", "deletes": True}]
    assert describe_difference(before, after) == [
        "changed row: a.b (c): new key deletes = True, key effect gone (was None), "
        "class 'read' -> 'write'"
    ]


def _made_up(op_id: str, *, cannot_be_undone: bool, deletes: bool) -> EndpointDescriptor:
    return EndpointDescriptor(
        product="table-demo",
        version="1.x",
        impl_id="table-demo",
        op_id=op_id,
        source_kind="typed",
        safety_level="dangerous",
        requires_approval=True,
        parameter_schema={"type": "object", "properties": {}},
        tags=[],
        effect="change",
        changes_rights=False,
        cannot_be_undone=cannot_be_undone,
        deletes=deletes,
    )


@pytest.mark.asyncio
async def test_each_row_reads_cannot_be_undone_and_deletes_from_their_own_column() -> None:
    rows = await build_rows(
        [
            _made_up("table-demo.widget.a-reset", cannot_be_undone=True, deletes=False),
            _made_up("table-demo.widget.b-remove", cannot_be_undone=False, deletes=True),
        ]
    )
    assert [(row["cannot_be_undone"], row["deletes"]) for row in rows] == [
        (True, False),
        (False, True),
    ]
