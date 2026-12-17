# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approval table: one row for each built-in typed operation.

``tests/snapshots/approval_table.json`` lists, for every operation that the
typed connectors of this repository register: the operation id, the
connector id, the op class, the risk level (``safety_level``), whether the
call needs approval, and why no grant can cover it (the kind, or ``null``).
Each row also shows ten facts the operation declares in its code:
``effect``, ``deletes``, ``credential``, ``changes_rights``,
``caller_address``, ``hard_to_undo``, ``cannot_be_undone``,
``runs_caller_code``, ``turns_off_safeguard`` and ``interrupts_service``.
They come only from declared sources: the stored columns, and the address
mark of the parameter schema. The nine attributes are read through
``facts_of`` (``meho_backplane.operations.attribute_rules``); only
``hard_to_undo`` is read from its column here.
Two more columns say who may call:
``role_floor`` (the lowest role a person needs, or ``null``) and
``requester_check`` (the operation has its own check of who may ask for a
call).
Four columns show the policy model of release 0.50:
``level_by_table`` (the level the rule table gives for the declared facts,
``lowest_level``) and ``level_in_force`` (``policy/level.py``, with the
preview fact of ``has_blast_radius_preview`` and the declared steps of a
multi-step operation): ``normal`` for a normal target, ``high_risk`` for a
high-risk target, and ``every_call_waits`` when every call waits for a person.
``answer`` gives, for each caller column (``person``, ``personal_agent``,
``service_agent``), what the call gets for an Operator with no grant, with
no target and no params, under the default policy file: ``run``, ``wait``
or ``refuse``. ``rule`` names the rule that gave each answer (``model:*``,
or ``gate:*`` for a refusal in front of the model). Both come from the
policy gate itself (``gate_decision`` in ``operations/_validate.py``), the
function a real call asks.
``tests/cross/test_approval_table_snapshot.py`` fails when the code and the file
differ. The CI job "Secret hiding compared with the base branch" also judges
the file against the base branch (``scripts/ci/approval_table_judge.py``).

Write the file again, from ``backend/``::

    MEHO_WRITE_APPROVAL_TABLE=1 uv run pytest -o tmp_path_retention_policy=failed \\
        tests/cross/test_approval_table_snapshot.py

The table is the built-in default only: no tenant policy row and no
operation made from an API file at run time.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict
from typing import Any
from unittest.mock import AsyncMock

from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.broadcast.events import resolve_op_class
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict
from meho_backplane.operations._preview import has_blast_radius_preview
from meho_backplane.operations._validate import gate_decision
from meho_backplane.operations.attribute_rules import facts_of, lowest_level
from meho_backplane.operations.card_reads import one_request
from meho_backplane.operations.decide_call import CallFacts, PolicyDocuments
from meho_backplane.operations.governed_subops import governed_subops_for
from meho_backplane.operations.role_floors import has_requester_check, role_floor_for
from meho_backplane.operations.service_grants import never_covered_reason
from meho_backplane.operations.typed_register import run_typed_op_registrars
from meho_backplane.policy.level import LevelInForce, Step, level_in_force
from meho_backplane.policy.model import CallerColumn
from meho_backplane.policy.service import builtin_install_document
from meho_backplane.policy.stamp import forget_rule
from meho_backplane.policy.store import connector_id_of

WRITE_ENV = "MEHO_WRITE_APPROVAL_TABLE"
WRITE_COMMAND = (
    f"{WRITE_ENV}=1 uv run pytest -o tmp_path_retention_policy=failed "
    "tests/cross/test_approval_table_snapshot.py"
)

Row = dict[str, Any]


async def register_all_descriptors() -> list[EndpointDescriptor]:
    """Register every typed operation in the test database and read the rows back."""
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    await run_typed_op_registrars(embedding_service=embedding)
    async with get_sessionmaker()() as session:
        rows = list((await session.execute(select(EndpointDescriptor))).scalars())
        session.expunge_all()
    return rows


def _never_kind(descriptor: EndpointDescriptor) -> str | None:
    never = never_covered_reason(descriptor)
    return never[0] if never else None


type _ByKey = dict[tuple[str, str], EndpointDescriptor]


type Call = tuple[str, bool]


def declared_calls(descriptor: EndpointDescriptor) -> tuple[str, list[Call]] | None:
    """The connector id and the declared calls of a multi-step *descriptor*, or ``None``.

    Each call is its op id and the high-risk mark of the target it runs on.
    The register of steps names no target for a call, and a multi-step
    operation may send any call to another target (the ``target`` argument of
    ``DispatchChild``). So the table counts each declared call on a high-risk
    target: the highest level the call can have.
    """
    lists = governed_subops_for(descriptor.op_id)
    if not lists:
        return None
    return lists[0].connector_id, [(op_id, True) for s in lists for op_id in s.sub_op_ids]


def steps_of_calls(
    connector_id: str, calls: list[Call], by_key: _ByKey, seen: frozenset[str]
) -> list[tuple[str, Step | None]]:
    """One step for each call in *calls*, with the mark of that call's target.

    Two calls of the same operation are two steps. A call with no built-in
    row, or one that calls an operation that is in *seen*, is ``None``.
    """
    steps: list[tuple[str, Step | None]] = []
    for op_id, high_risk in calls:
        row = by_key.get((connector_id, op_id))
        if row is None or op_id in seen:
            steps.append((op_id, None))
            continue
        step = Step(
            row,
            high_risk=high_risk,
            steps=_steps(row, by_key, seen | {op_id}),
            has_preview=has_blast_radius_preview(op_id),
        )
        steps.append((op_id, step))
    return steps


def _steps(
    descriptor: EndpointDescriptor, by_key: _ByKey, seen: frozenset[str]
) -> list[tuple[str, Step | None]] | None:
    """The declared steps of a multi-step *descriptor*, one for each declared call."""
    declared = declared_calls(descriptor)
    if declared is None:
        return None
    connector_id, calls = declared
    return steps_of_calls(connector_id, calls, by_key, seen)


def _levels(descriptor: EndpointDescriptor, by_key: _ByKey) -> tuple[LevelInForce, LevelInForce]:
    """The level in force on a normal target and on a high-risk target."""
    steps = _steps(descriptor, by_key, frozenset({descriptor.op_id}))
    has_preview = has_blast_radius_preview(descriptor.op_id)
    normal = level_in_force(descriptor, high_risk=False, steps=steps, has_preview=has_preview)
    high_risk = level_in_force(descriptor, high_risk=True, steps=steps, has_preview=has_preview)
    return normal, high_risk


def _level_in_force(normal: LevelInForce, high_risk: LevelInForce) -> dict[str, Any]:
    return {
        "normal": normal.level,
        "high_risk": high_risk.level,
        "every_call_waits": normal.always_waits or high_risk.always_waits,
    }


_COLUMNS: tuple[CallerColumn, ...] = ("person", "personal_agent", "service_agent")

#: The tenant of the made-up callers that the table asks the gate with.
_TABLE_TENANT = uuid.UUID("00000000-0000-4000-8000-0000000a11ce")

_ANSWER_OF: dict[PermissionVerdict, str] = {
    PermissionVerdict.AUTO_EXECUTE: "run",
    PermissionVerdict.NEEDS_APPROVAL: "wait",
    PermissionVerdict.DENY: "refuse",
}


def table_caller(column: CallerColumn, role: TenantRole = TenantRole.OPERATOR) -> Operator:
    """A made-up login of *role* with no grant, for the caller column *column*.

    ``person`` is a person in the web console, ``personal_agent`` a person
    who calls with a token, ``service_agent`` a service login.
    """
    service = column == "service_agent"
    return Operator(
        sub=f"table-{column}",
        tenant_id=_TABLE_TENANT,
        tenant_role=role,
        principal_kind=PrincipalKind.SERVICE if service else PrincipalKind.USER,
        client_id=f"table-{column}" if service else None,
        web_session=column == "person",
        raw_jwt="",
        in_code_kind=None if service else column,
    )


async def _answers(descriptor: EndpointDescriptor) -> dict[str, dict[str, str]]:
    """``answer`` and ``rule`` for each caller column, from the policy gate.

    An Operator with no grant asks about a call with no target and no
    params, under the default policy file. The gate only decides: it writes
    nothing.
    """
    documents = PolicyDocuments(builtin_install_document(), None)
    answers: dict[str, str] = {}
    rules: dict[str, str] = {}
    for column in _COLUMNS:
        decision = await gate_decision(
            CallFacts(
                operator=table_caller(column),
                descriptor=descriptor,
                target=None,
                connector_id=connector_id_of(descriptor),
                decide_only=True,
                documents=documents,
            )
        )
        answers[column] = _ANSWER_OF[decision.verdict]
        rules[column] = decision.rule
    forget_rule()
    return {"answer": answers, "rule": rules}


async def build_rows(descriptors: list[EndpointDescriptor]) -> list[Row]:
    """One row for each built-in descriptor, sorted by operation id, then connector id.

    The table is one request: the gate works out each level once per kind of caller.
    """
    with one_request():
        return await _build_rows(descriptors)


async def _build_rows(descriptors: list[EndpointDescriptor]) -> list[Row]:
    rows: list[Row] = []
    built_in = [descriptor for descriptor in descriptors if descriptor.tenant_id is None]
    by_key = {(connector_id_of(row), row.op_id): row for row in built_in}
    for descriptor in built_in:
        op_class = resolve_op_class(descriptor.op_id, descriptor.op_class)
        role = role_floor_for(descriptor.op_id)
        normal, high_risk = _levels(descriptor, by_key)
        rows.append(
            {
                "op_id": descriptor.op_id,
                "connector_id": connector_id_of(descriptor),
                "class": op_class,
                "risk_level": descriptor.safety_level,
                "needs_approval": bool(descriptor.requires_approval),
                "never_covered": _never_kind(descriptor),
                "role_floor": role.value if role is not None else None,
                "requester_check": has_requester_check(descriptor.op_id),
                "hard_to_undo": descriptor.hard_to_undo,
                **asdict(facts_of(descriptor)),
                "level_by_table": lowest_level(facts_of(descriptor)).level,
                "level_in_force": _level_in_force(normal, high_risk),
                **await _answers(descriptor),
            }
        )
    return sorted(rows, key=lambda row: (row["op_id"], row["connector_id"]))


def render(rows: list[Row]) -> str:
    """The file text: a JSON list with one row on each line, so a diff shows one row."""
    lines = [json.dumps(row, sort_keys=True) for row in rows]
    return "[\n" + ",\n".join(f"  {line}" for line in lines) + "\n]\n"


def _key(row: Row) -> tuple[str, str]:
    return row["connector_id"], row["op_id"]


def describe_difference(expected: list[Row], actual: list[Row]) -> list[str]:
    """Plain lines that name the rows that were added, removed or changed.

    A changed row names each changed value, and each key that is new or gone.
    """
    before = {_key(row): row for row in expected}
    after = {_key(row): row for row in actual}
    lines = [f"new row: {key[1]} ({key[0]})" for key in sorted(after.keys() - before.keys())]
    lines += [f"removed row: {key[1]} ({key[0]})" for key in sorted(before.keys() - after.keys())]
    for key in sorted(before.keys() & after.keys()):
        old, new = before[key], after[key]
        changes = [f"new key {field} = {new[field]!r}" for field in new if field not in old]
        changes += [f"key {field} gone (was {old[field]!r})" for field in old if field not in new]
        changes += [
            f"{field} {old[field]!r} -> {new[field]!r}"
            for field in old
            if field in new and old[field] != new[field]
        ]
        if changes:
            lines.append(f"changed row: {key[1]} ({key[0]}): " + ", ".join(changes))
    return lines
