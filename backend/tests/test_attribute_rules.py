# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The rule table turns the nine attributes into the lowest risk level.

Also checks that ``facts_of`` reads each attribute from its declared source,
and prints the review list: every built-in operation whose level today is
not what the table gives. Registration checks the level against the table
(``tests/test_level_fit.py``); the policy gate does not use it.

Print the review list, from ``backend/``::

    uv run pytest -s -o tmp_path_retention_policy=failed \\
        tests/test_attribute_rules.py::test_print_the_review_list
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict, replace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select
from structlog.testing import capture_logs

from meho_backplane.connectors.inventory.ops import inventory_export
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations.attribute_rules import (
    LEVELS,
    RULES,
    Decision,
    OperationFacts,
    facts_of,
    lowest_level,
)
from meho_backplane.operations.caller_address import CALLER_ADDRESS_MARKER
from meho_backplane.operations.level_fit import is_built_in
from meho_backplane.operations.typed_register import (
    clear_typed_op_snapshot,
    register_typed_operation,
)
from meho_backplane.policy.store import connector_id_of
from meho_backplane.settings import get_settings
from tests.approval_table import register_all_descriptors


@pytest.fixture(autouse=True)
def _built_in_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    from tests.cross.test_approval_table_snapshot import _use_built_in_settings

    _use_built_in_settings(monkeypatch)
    clear_typed_op_snapshot()
    yield
    clear_typed_op_snapshot()
    get_settings.cache_clear()


#: Every attribute declared, and every yes-or-no attribute declared as no.
_ALL_NO = OperationFacts(
    effect="read",
    credential="none",
    changes_rights=False,
    caller_address=False,
    cannot_be_undone=False,
    runs_caller_code=False,
    turns_off_safeguard=False,
    interrupts_service=False,
    deletes=False,
)

#: For each rule: the smallest facts that fit only that rule (and the effect
#: rule that every operation has), with the level the rule gives.
_ONE_RULE: list[tuple[str, dict[str, Any], str]] = [
    ("read", {}, "safe"),
    ("change", {"effect": "change"}, "caution"),
    ("credential", {"credential": "mint"}, "dangerous"),
    ("changes_rights", {"changes_rights": True}, "dangerous"),
    ("caller_address", {"caller_address": True}, "dangerous"),
    ("runs_caller_code", {"runs_caller_code": True}, "dangerous"),
    ("turns_off_safeguard", {"turns_off_safeguard": True}, "dangerous"),
    ("interrupts_service", {"interrupts_service": True}, "dangerous"),
    ("deletes", {"deletes": True}, "dangerous"),
    ("cannot_be_undone", {"cannot_be_undone": True}, "destructive"),
    ("effect_not_declared", {"effect": None}, "destructive"),
    ("credential_not_declared", {"credential": None}, "destructive"),
    ("changes_rights_not_declared", {"changes_rights": None}, "destructive"),
    ("caller_address_not_declared", {"caller_address": None}, "destructive"),
    ("runs_caller_code_not_declared", {"runs_caller_code": None}, "destructive"),
    ("turns_off_safeguard_not_declared", {"turns_off_safeguard": None}, "destructive"),
    ("interrupts_service_not_declared", {"interrupts_service": None}, "destructive"),
    ("deletes_not_declared", {"deletes": None}, "destructive"),
    ("cannot_be_undone_not_declared", {"cannot_be_undone": None}, "destructive"),
]

#: Every fact can be "not declared", in the order of the table's rules.
_CAN_BE_NOT_DECLARED = [
    "effect",
    "credential",
    "changes_rights",
    "caller_address",
    "runs_caller_code",
    "turns_off_safeguard",
    "interrupts_service",
    "deletes",
    "cannot_be_undone",
]


def test_every_rule_of_the_table_has_a_test() -> None:
    assert [name for name, _, _ in _ONE_RULE] == [rule.name for rule in RULES]


@pytest.mark.parametrize(("rule", "changes", "level"), _ONE_RULE, ids=[r[0] for r in _ONE_RULE])
def test_one_rule_gives_its_level(rule: str, changes: dict[str, Any], level: str) -> None:
    assert lowest_level(replace(_ALL_NO, **changes)) == Decision(level, rule)


@pytest.mark.parametrize("credential", ["read", "mint", "write", "use"])
def test_each_credential_kind_is_dangerous(credential: str) -> None:
    facts = replace(_ALL_NO, credential=credential)
    assert lowest_level(facts) == Decision("dangerous", "credential")


def test_the_highest_rule_wins_and_a_tie_names_the_first_rule() -> None:
    read_secret_at_address = replace(_ALL_NO, credential="read", caller_address=True)
    assert lowest_level(read_secret_at_address) == Decision("dangerous", "credential")

    lost_rights = replace(
        _ALL_NO, effect="change", changes_rights=True, deletes=True, cannot_be_undone=True
    )
    assert lowest_level(lost_rights) == Decision("destructive", "cannot_be_undone")

    delete_that_can_be_undone = replace(_ALL_NO, effect="change", deletes=True)
    assert lowest_level(delete_that_can_be_undone) == Decision("dangerous", "deletes")


@pytest.mark.parametrize("fact", _CAN_BE_NOT_DECLARED)
def test_one_fact_not_declared_makes_the_level_destructive(fact: str) -> None:
    assert lowest_level(replace(_ALL_NO, **{fact: None})) == Decision(
        "destructive", f"{fact}_not_declared"
    )


def test_each_of_the_nine_facts_can_be_not_declared() -> None:
    assert set(_CAN_BE_NOT_DECLARED) == set(OperationFacts.__annotations__)
    assert len(_CAN_BE_NOT_DECLARED) == 9


def test_no_credential_is_not_the_same_as_not_declared() -> None:
    assert lowest_level(replace(_ALL_NO, credential="none")) == Decision("safe", "read")
    assert lowest_level(replace(_ALL_NO, credential=None)) == Decision(
        "destructive", "credential_not_declared"
    )


def test_a_declared_yes_names_its_own_rule_before_a_fact_not_declared() -> None:
    assert lowest_level(replace(_ALL_NO, effect="change", deletes=None)) == Decision(
        "destructive", "deletes_not_declared"
    )
    lost = replace(_ALL_NO, effect=None, cannot_be_undone=True)
    assert lowest_level(lost) == Decision("destructive", "cannot_be_undone")
    nothing_declared = OperationFacts(
        effect=None,
        credential=None,
        changes_rights=None,
        caller_address=None,
        cannot_be_undone=None,
        runs_caller_code=None,
        turns_off_safeguard=None,
        interrupts_service=None,
        deletes=None,
    )
    assert lowest_level(nothing_declared) == Decision("destructive", "effect_not_declared")


# --- facts_of: each attribute comes from its declared source ---------------------


def _row(op_id: str = "facts-demo.widget.get", **columns: Any) -> EndpointDescriptor:
    values: dict[str, Any] = {
        "product": "facts-demo",
        "version": "1.x",
        "impl_id": "facts-demo",
        "op_id": op_id,
        "source_kind": "typed",
        "safety_level": "safe",
        "requires_approval": False,
        "parameter_schema": {"type": "object", "properties": {}},
        "tags": [],
    }
    values.update(columns)
    return EndpointDescriptor(**values)


async def _stored(row: EndpointDescriptor) -> EndpointDescriptor:
    """Write *row* to the test database and read it back."""
    async with get_sessionmaker()() as session:
        session.add(row)
        await session.commit()
        stored = (
            await session.execute(select(EndpointDescriptor).where(EndpointDescriptor.id == row.id))
        ).scalar_one()
        session.expunge_all()
    return stored


_ADDRESS_SCHEMA = {
    "type": "object",
    "properties": {"url": {"type": "string", CALLER_ADDRESS_MARKER: True}},
}

_FROM_ONE_SOURCE: list[tuple[str, dict[str, Any], str, object]] = [
    ("effect", {"effect": "change"}, "effect", "change"),
    ("deletes", {"deletes": True}, "deletes", True),
    ("changes_rights", {"changes_rights": True}, "changes_rights", True),
    ("caller_address", {"caller_address": True}, "caller_address", True),
    ("cannot_be_undone", {"cannot_be_undone": False}, "cannot_be_undone", False),
    ("runs_caller_code", {"runs_caller_code": True}, "runs_caller_code", True),
    ("turns_off_safeguard", {"turns_off_safeguard": True}, "turns_off_safeguard", True),
    ("interrupts_service", {"interrupts_service": False}, "interrupts_service", False),
    ("credential", {"credential": "mint"}, "credential", "mint"),
]


def test_each_attribute_has_a_source_test() -> None:
    assert {field for _, _, field, _ in _FROM_ONE_SOURCE} == set(OperationFacts.__annotations__)


@pytest.mark.parametrize(
    ("name", "columns", "field", "expected"),
    _FROM_ONE_SOURCE,
    ids=[r[0] for r in _FROM_ONE_SOURCE],
)
@pytest.mark.asyncio
async def test_facts_of_reads_each_attribute_from_its_stored_source(
    name: str, columns: dict[str, Any], field: str, expected: object
) -> None:
    empty = facts_of(await _stored(_row(f"facts-demo.widget.empty-{name}")))
    facts = facts_of(await _stored(_row(f"facts-demo.widget.{name}", **columns)))
    assert getattr(facts, field) == expected
    assert getattr(empty, field) != expected


@pytest.mark.asyncio
async def test_an_empty_row_declares_nothing() -> None:
    facts = facts_of(await _stored(_row()))
    assert facts == OperationFacts(
        effect=None,
        credential=None,
        changes_rights=None,
        caller_address=None,
        cannot_be_undone=None,
        runs_caller_code=None,
        turns_off_safeguard=None,
        interrupts_service=None,
        deletes=None,
    )
    assert lowest_level(facts) == Decision("destructive", "effect_not_declared")


def test_an_address_mark_on_a_parameter_makes_a_declared_no_yes() -> None:
    facts = facts_of(_row(parameter_schema=_ADDRESS_SCHEMA, caller_address=False))
    assert facts.caller_address is True


def test_an_address_mark_does_not_hide_a_caller_address_that_is_not_declared() -> None:
    """A read with the other eight facts declared and a marked URL stays ``destructive``."""
    declared = {
        "effect": "read",
        "credential": "none",
        "changes_rights": False,
        "cannot_be_undone": False,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": False,
        "deletes": False,
    }
    facts = facts_of(_row(parameter_schema=_ADDRESS_SCHEMA, caller_address=None, **declared))
    assert facts.caller_address is None
    assert lowest_level(facts) == Decision("destructive", "caller_address_not_declared")


@pytest.mark.parametrize("op_id", ["vault.kv.read", "vault.kv.put", "vault.token.create"])
def test_a_typed_row_takes_no_credential_from_its_op_id(op_id: str) -> None:
    assert facts_of(_row(op_id)).credential is None
    assert facts_of(_row(op_id, credential="none")).credential == "none"


@pytest.mark.parametrize("op_id", ["audit.widget.read", "vault.kv.list", "demo.widget.get"])
def test_a_declared_credential_read_is_dangerous_whatever_the_op_id(op_id: str) -> None:
    """``audit.`` gives an audit class, ``vault.kv.list`` a read with no secret value.

    No name lowers a declared credential read, and no list of op ids is needed.
    """
    declared = {
        "effect": "read",
        "credential": "read",
        "changes_rights": False,
        "caller_address": False,
        "cannot_be_undone": False,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": False,
        "deletes": False,
    }
    assert lowest_level(facts_of(_row(op_id, **declared))) == Decision("dangerous", "credential")


def test_an_imported_row_keeps_its_sources() -> None:
    """An imported row: the op class, the parameter schema, and an empty "changes rights" as no."""
    assert facts_of(_row("vault.kv.list", source_kind="ingested")).credential == "none"
    assert facts_of(_row("vault.kv.read", source_kind="ingested")).credential == "read"
    imported = facts_of(_row(source_kind="ingested", parameter_schema=_ADDRESS_SCHEMA))
    assert imported.caller_address is True
    assert imported.changes_rights is False
    assert facts_of(_row(source_kind="ingested")).caller_address is False


def test_an_unknown_credential_is_refused_not_guessed() -> None:
    with pytest.raises(ValueError, match="unknown credential 'secret'"):
        facts_of(_row(credential="secret"))


@pytest.mark.asyncio
async def test_hard_to_undo_is_not_read_as_cannot_be_undone() -> None:
    facts = facts_of(await _stored(_row(hard_to_undo="overwrites", cannot_be_undone=None)))
    assert facts.cannot_be_undone is None


def test_an_unknown_effect_is_refused_not_guessed() -> None:
    with pytest.raises(ValueError, match="unknown effect 'write'"):
        facts_of(_row(effect="write"))


# --- The review list -------------------------------------------------------------

_HEADER = "op id | connector id | level today | level by the table | rule"


def review_list(descriptors: list[EndpointDescriptor]) -> str:
    """The three parts: would go up, would come down, not declared yet."""
    up: list[tuple[str, str, str, str, str]] = []
    down: list[tuple[str, str, str, str, str]] = []
    not_declared: Counter[str] = Counter()
    for descriptor in descriptors:
        if descriptor.tenant_id is not None:
            continue
        decision = lowest_level(facts_of(descriptor))
        if decision.rule.endswith("_not_declared"):
            not_declared[decision.rule] += 1
            continue
        today = LEVELS.index(descriptor.safety_level)
        table = LEVELS.index(decision.level)
        line = (
            decision.rule,
            descriptor.op_id,
            connector_id_of(descriptor),
            descriptor.safety_level,
            decision.level,
        )
        if today < table:
            up.append(line)
        elif today > table:
            down.append(line)

    def part(title: str, lines: list[tuple[str, str, str, str, str]]) -> list[str]:
        rows = [
            f"{op_id} | {connector} | {today} | {level} | {rule}"
            for rule, op_id, connector, today, level in sorted(lines)
        ]
        return [f"## {title} ({len(rows)})", _HEADER, *rows, ""]

    counted = [f"{rule}: {count}" for rule, count in sorted(not_declared.items())]
    return "\n".join(
        [
            *part("Would go up", up),
            *part("Would come down", down),
            f"## Not declared yet ({sum(not_declared.values())})",
            *counted,
        ]
    )


def test_the_review_list_sorts_by_rule_then_op_id_and_counts_not_declared() -> None:
    declared = {
        "effect": "change",
        "credential": "none",
        "changes_rights": False,
        "caller_address": False,
        "cannot_be_undone": False,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": False,
        "deletes": False,
    }
    rows = [
        _row("demo.b", safety_level="safe", **{**declared, "deletes": True}),
        _row("demo.a", safety_level="safe", **{**declared, "deletes": True}),
        _row("demo.c", safety_level="safe", **{**declared, "changes_rights": True}),
        _row("demo.d", safety_level="destructive", **declared),
        _row("demo.e", safety_level="caution", **declared),
        _row("demo.f"),
        _row("demo.g", **{**declared, "deletes": None}),
        _row("demo.h", tenant_id=uuid.uuid4(), **{**declared, "deletes": True}),
    ]
    text = review_list(rows)
    assert text.splitlines() == [
        "## Would go up (3)",
        _HEADER,
        "demo.c | facts-demo-1.x | safe | dangerous | changes_rights",
        "demo.a | facts-demo-1.x | safe | dangerous | deletes",
        "demo.b | facts-demo-1.x | safe | dangerous | deletes",
        "",
        "## Would come down (1)",
        _HEADER,
        "demo.d | facts-demo-1.x | destructive | caution | change",
        "",
        "## Not declared yet (2)",
        "deletes_not_declared: 1",
        "effect_not_declared: 1",
    ]


@pytest.mark.asyncio
async def test_print_the_review_list() -> None:
    """Every built-in operation goes through the table. Only an error fails the test."""
    descriptors = await register_all_descriptors()
    assert descriptors
    print("\n" + review_list(descriptors))


#: The built-in operations whose level is above the table, each with its reason.
#: The key is the connector id and the op id: two connector versions may
#: register the same op id.
_ABOVE_THE_TABLE = {
    ("mssql-tds-2022.x", "mssql.databases.create"): (
        "creates a database on a shared server; set on purpose, a move down needs the owner's word"
    ),
    ("vault-1.x", "vault.sys.mounts.enable"): (
        "turns on a new store for secrets; set on purpose, a move down needs the owner's word"
    ),
    ("wsfc-ssh-2022.x", "wsfc.groups.online"): (
        "forcing a clustered role online can make two nodes run the same role; "
        "the rule table has no fact for this"
    ),
}

type _Key = tuple[str, str]


def _reasons_by_operation(logs: list[dict[str, Any]]) -> dict[_Key, str | None]:
    """The reason of each registered operation above the table, by connector id and op id.

    The warning ``operation_level_above_table`` names only the op id. The
    line that ends the same registration, ``operation_registered``, names the
    connector too. So each warning is read together with the line that ends
    its registration.
    """
    waiting: dict[str, str | None] = {}
    reasons: dict[_Key, str | None] = {}
    for entry in logs:
        op_id = entry.get("op_id")
        if entry["event"] == "operation_level_above_table":
            assert op_id not in waiting, entry
            waiting[op_id] = entry["level_reason"]
        elif entry["event"] == "operation_left_out":
            waiting.pop(op_id, None)
        elif entry["event"] == "operation_registered" and op_id in waiting:
            reasons[(f"{entry['impl_id']}-{entry['version']}", op_id)] = waiting.pop(op_id)
    assert not waiting, waiting
    return reasons


def built_in_above_the_table(
    descriptors: list[EndpointDescriptor], logs: list[dict[str, Any]]
) -> dict[_Key, tuple[str, str | None]]:
    """Each built-in operation above the table, with its level and the reason it gave.

    Every row and every warning is matched by connector id and op id.
    """
    built_in = {
        (connector_id_of(d), d.op_id): d
        for d in descriptors
        if d.tenant_id is None and is_built_in(d.handler_ref or "")
    }
    above = {
        key: d.safety_level
        for key, d in built_in.items()
        if LEVELS.index(d.safety_level) > LEVELS.index(lowest_level(facts_of(d)).level)
    }
    reasons = {
        key: reason for key, reason in _reasons_by_operation(logs).items() if key in built_in
    }
    assert set(reasons) == set(above)
    return {key: (level, reasons[key]) for key, level in above.items()}


@pytest.mark.asyncio
async def test_every_built_in_operation_above_the_table_gives_its_reason() -> None:
    """No built-in operation is left out, and each one above the table says why."""
    with capture_logs() as logs:
        descriptors = await register_all_descriptors()
    assert not [entry for entry in logs if entry["event"] == "operation_left_out"]

    above = built_in_above_the_table(descriptors, logs)
    assert all(reason for _, reason in above.values()), above
    assert {key: above.get(key) for key in _ABOVE_THE_TABLE} == {
        key: ("dangerous", reason) for key, reason in _ABOVE_THE_TABLE.items()
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("registered_first", ["above the table", "at the table"])
async def test_one_op_id_in_two_connector_versions_is_told_apart(registered_first: str) -> None:
    """Version 1.x is above the table and version 2.x is at it, in both row orders."""
    op_id = "inventory.widget.work"
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    change = {**asdict(_ALL_NO), "effect": "change"}
    versions: dict[str, dict[str, Any]] = {
        "1.x": {"safety_level": "dangerous", "level_reason": "A made-up reason."},
        "2.x": {"safety_level": "caution"},
    }
    order = ["1.x", "2.x"] if registered_first == "above the table" else ["2.x", "1.x"]
    with capture_logs() as logs:
        for version in order:
            await register_typed_operation(
                product="facts-demo",
                version=version,
                impl_id="facts-demo",
                op_id=op_id,
                handler=inventory_export,
                summary="Work on a widget.",
                description="Works on one widget of a made-up product.",
                parameter_schema={"type": "object", "properties": {}},
                when_to_use=None,
                embedding_service=embedding,
                requires_approval=True,
                **versions[version],
                **change,
            )
    async with get_sessionmaker()() as session:
        rows = list(
            (
                await session.execute(
                    select(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id)
                )
            ).scalars()
        )
    assert sorted(row.version for row in rows) == ["1.x", "2.x"]

    expected = {("facts-demo-1.x", op_id): ("dangerous", "A made-up reason.")}
    assert built_in_above_the_table(rows, logs) == expected
    assert built_in_above_the_table(rows[::-1], logs) == expected
