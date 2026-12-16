# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The level in force of one operation (``policy/level.py``): pure, no database."""

from __future__ import annotations

import inspect
import itertools
import json
import uuid
from dataclasses import MISSING, dataclass, fields, replace
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from scripts.write_policy_plan_tables import load_plan

from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations.attribute_rules import facts_of, lowest_level
from meho_backplane.policy.approvals_part import ROLES
from meho_backplane.policy.level import LevelInForce, Step, level_in_force
from meho_backplane.policy.meho_itself import MEHO_OWN_CONNECTORS
from meho_backplane.policy.model import (
    AgentLimits,
    ModelAnswer,
    PolicyCells,
    column_of,
    decide,
)
from tests.approval_table import steps_of_calls

_TABLE = Path(__file__).parent / "snapshots" / "approval_table.json"


@dataclass(frozen=True)
class _Override:
    tenant_id: uuid.UUID | None
    safety_level: str | None
    requires_approval: bool | None = None


_INSTALL = None
_TENANT = uuid.uuid4()

#: Every fact declared, and every yes-or-no fact declared as no.
_ALL_NO: dict[str, Any] = {
    "effect": "read",
    "changes_rights": False,
    "cannot_be_undone": False,
    "runs_caller_code": False,
    "turns_off_safeguard": False,
    "interrupts_service": False,
    "deletes": False,
}


def _row(
    level: str = "caution", op_id: str = "lvl.widget.get", **columns: Any
) -> EndpointDescriptor:
    values: dict[str, Any] = {
        "product": "lvl",
        "version": "1.x",
        "impl_id": "lvl",
        "op_id": op_id,
        "source_kind": "typed",
        "safety_level": level,
        "requires_approval": False,
        "parameter_schema": {"type": "object", "properties": {}},
        "tags": [],
    }
    values.update(columns)
    return EndpointDescriptor(**values)


def test_no_override_gives_the_code_level() -> None:
    assert level_in_force(_row("caution"), high_risk=False) == LevelInForce(
        "caution", ("code_level",)
    )


def test_an_install_and_a_tenant_raise_the_higher_wins() -> None:
    answer = level_in_force(
        _row("safe"),
        high_risk=False,
        overrides=[_Override(_TENANT, "dangerous"), _Override(_INSTALL, "caution")],
    )
    assert answer.level == "dangerous"
    assert answer.reasons == ("code_level", "raised_by_tenant")

    answer = level_in_force(
        _row("safe"),
        high_risk=False,
        overrides=[_Override(_INSTALL, "dangerous"), _Override(_TENANT, "caution")],
    )
    assert answer == LevelInForce("dangerous", ("code_level", "raised_by_install"))


def test_a_raise_below_the_code_level_changes_nothing() -> None:
    answer = level_in_force(
        _row("dangerous"),
        high_risk=False,
        overrides=[_Override(_INSTALL, "safe"), _Override(_TENANT, "caution")],
    )
    assert answer == LevelInForce("dangerous", ("code_level",))


def test_an_approval_off_override_changes_nothing() -> None:
    off = _Override(_INSTALL, None, requires_approval=False)
    assert level_in_force(_row("dangerous"), high_risk=False, overrides=[off]) == LevelInForce(
        "dangerous", ("code_level",)
    )


def test_a_multi_step_operation_takes_its_highest_step() -> None:
    answer = level_in_force(
        _row("caution", "lvl.flow.run"),
        high_risk=False,
        steps=[
            (
                "lvl.widget.delete",
                Step(_row("dangerous", "lvl.widget.delete"), high_risk=False, has_preview=True),
            ),
            ("lvl.widget.get", Step(_row("safe"), high_risk=False, has_preview=True)),
        ],
    )
    assert answer == LevelInForce("dangerous", ("code_level", "highest_step:lvl.widget.delete"))


def test_a_step_is_worked_out_with_its_own_overrides() -> None:
    step = Step(
        _row("caution", "lvl.widget.set"),
        high_risk=False,
        has_preview=True,
        overrides=[_Override(_TENANT, "dangerous")],
    )
    answer = level_in_force(
        _row("caution", "lvl.flow.run"), high_risk=False, steps=[("lvl.widget.set", step)]
    )
    assert answer.level == "dangerous"


def test_a_step_of_a_step_counts() -> None:
    disk_list = Step(
        _row("safe", "lvl.disk.list"),
        high_risk=False,
        has_preview=True,
        steps=[
            (
                "lvl.disk.wipe",
                Step(_row("destructive", "lvl.disk.wipe"), high_risk=False, has_preview=True),
            )
        ],
    )
    answer = level_in_force(
        _row("safe", "lvl.flow.run"), high_risk=False, steps=[("lvl.disk.list", disk_list)]
    )
    assert answer == LevelInForce("destructive", ("code_level", "highest_step:lvl.disk.list"))


def _no_facts(level: str, op_id: str, **facts: Any) -> EndpointDescriptor:
    return _row(level, op_id, **{**_ALL_NO, "effect": "change", "credential": "none", **facts})


_KV_PUT = "lvl.kv.put"


def _kv_put(high_risk: bool) -> Step:
    """A credential write into a store, on a target with the mark *high_risk*."""
    return Step(
        _no_facts("caution", _KV_PUT, credential="write"), high_risk=high_risk, has_preview=True
    )


def test_a_step_on_another_high_risk_target_is_destructive() -> None:
    answer = level_in_force(
        _no_facts("caution", "lvl.flow.run"),
        high_risk=False,
        steps=[(_KV_PUT, _kv_put(True))],
    )
    assert answer == LevelInForce("destructive", ("code_level", f"highest_step:{_KV_PUT}"))


def test_a_step_on_the_parent_target_has_the_parent_mark() -> None:
    parent = _no_facts("caution", "lvl.flow.run")
    assert level_in_force(
        parent, high_risk=False, steps=[(_KV_PUT, _kv_put(False))]
    ) == LevelInForce("caution", ("code_level",))
    assert level_in_force(parent, high_risk=True, steps=[(_KV_PUT, _kv_put(True))]) == LevelInForce(
        "destructive", ("code_level", f"highest_step:{_KV_PUT}")
    )


def test_the_same_step_on_two_targets_is_destructive_in_both_orders() -> None:
    """Each call of the same operation counts on its own, with the mark of its own target."""
    parent = _no_facts("caution", "lvl.flow.run")
    high_first = [(_KV_PUT, _kv_put(True)), (_KV_PUT, _kv_put(False))]
    normal_first = [(_KV_PUT, _kv_put(False)), (_KV_PUT, _kv_put(True))]
    expected = LevelInForce("destructive", ("code_level", f"highest_step:{_KV_PUT}"))
    assert level_in_force(parent, high_risk=False, steps=high_first) == expected
    assert level_in_force(parent, high_risk=False, steps=normal_first) == expected


def test_the_table_builder_counts_each_call_on_its_own_in_both_orders() -> None:
    """The approval table builds one step for each call, with the mark of that call's target."""
    by_key = {("lvl-1", _KV_PUT): _no_facts("caution", _KV_PUT, credential="write")}
    parent = _no_facts("caution", "lvl.flow.run")
    expected = LevelInForce("destructive", ("code_level", f"highest_step:{_KV_PUT}"))
    for calls in ([(_KV_PUT, True), (_KV_PUT, False)], [(_KV_PUT, False), (_KV_PUT, True)]):
        steps = steps_of_calls("lvl-1", calls, by_key, frozenset({parent.op_id}))
        assert [(op_id, step and step.high_risk) for op_id, step in steps] == calls
        assert level_in_force(parent, high_risk=False, steps=steps) == expected


def test_a_high_risk_parent_takes_its_raise_and_the_step_keeps_its_level() -> None:
    """The parent runs on a high-risk target and stores a credential; its step does not."""
    step_row = _no_facts("caution", "lvl.widget.set")
    answer = level_in_force(
        _no_facts("caution", "lvl.flow.run", credential="write"),
        high_risk=True,
        steps=[("lvl.widget.set", Step(step_row, high_risk=False, has_preview=True))],
    )
    assert answer == LevelInForce("destructive", ("code_level", "high_risk_target"))
    assert level_in_force(step_row, high_risk=False) == LevelInForce("caution", ("code_level",))


def test_a_step_marked_not_high_risk_under_a_high_risk_parent() -> None:
    """The step keeps the level of its own target; the parent's raise is its own.

    The step runs on a target without the mark, so it stays ``caution``. The
    parent runs on a high-risk target, but it neither changes rights nor
    stores a credential, so the high-risk raise does not reach it either.
    """
    answer = level_in_force(
        _no_facts("safe", "lvl.flow.run", effect="read"),
        high_risk=True,
        steps=[(_KV_PUT, _kv_put(False))],
    )
    assert answer == LevelInForce("caution", ("code_level", f"highest_step:{_KV_PUT}"))


def test_a_step_of_a_step_takes_the_mark_of_its_own_target() -> None:
    inner = Step(
        _no_facts("safe", "lvl.flow.inner", effect="read"),
        high_risk=True,
        has_preview=True,
        steps=[(_KV_PUT, _kv_put(True))],
    )
    answer = level_in_force(
        _no_facts("safe", "lvl.flow.run", effect="read"),
        high_risk=False,
        steps=[("lvl.flow.inner", inner)],
    )
    assert answer.level == "destructive"


def test_the_step_mark_has_no_default() -> None:
    (mark,) = [f for f in fields(Step) if f.name == "high_risk"]
    assert mark.default is MISSING
    assert mark.default_factory is MISSING


def test_a_declared_step_with_no_row_is_destructive() -> None:
    answer = level_in_force(
        _row("caution", "lvl.flow.run"), high_risk=False, steps=[("lvl.widget.gone", None)]
    )
    assert answer == LevelInForce(
        "destructive",
        ("code_level", "highest_step:lvl.widget.gone", "unknown_is_destructive"),
    )


def test_an_unknown_stored_level_is_destructive() -> None:
    assert level_in_force(_row("weird"), high_risk=False) == LevelInForce(
        "destructive", ("unknown_is_destructive",)
    )
    raised = level_in_force(_row("safe"), high_risk=False, overrides=[_Override(_INSTALL, "weird")])
    assert raised == LevelInForce("destructive", ("code_level", "unknown_is_destructive"))


def test_an_imported_row_with_no_facts_is_destructive() -> None:
    row = _row("safe", source_kind="ingested", changes_rights=None)
    assert level_in_force(row, high_risk=False) == LevelInForce(
        "destructive", ("imported_by_table",)
    )


def test_an_imported_row_with_an_empty_changes_rights_is_destructive() -> None:
    row = _row("caution", source_kind="ingested", **{**_ALL_NO, "changes_rights": None})
    assert level_in_force(row, high_risk=False) == LevelInForce(
        "destructive", ("imported_by_table",)
    )


def test_an_imported_post_that_declares_a_read_keeps_its_stored_level() -> None:
    row = _row("caution", "lvl.search.post", source_kind="ingested", **_ALL_NO)
    assert level_in_force(row, high_risk=False) == LevelInForce(
        "caution", ("imported_stored_level",)
    )


def test_an_imported_read_stored_as_safe_is_safe_by_the_table() -> None:
    row = _row("safe", "lvl.widget.get", source_kind="ingested", **_ALL_NO)
    assert level_in_force(row, high_risk=False) == LevelInForce("safe", ("imported_by_table",))


def test_the_facts_of_an_imported_row_raise_its_stored_level() -> None:
    row = _row("safe", source_kind="ingested", **{**_ALL_NO, "effect": "change"})
    assert level_in_force(row, high_risk=False) == LevelInForce("caution", ("imported_by_table",))


def test_an_imported_row_with_an_unknown_stored_level_is_destructive() -> None:
    row = _row("weird", source_kind="ingested", **_ALL_NO)
    assert level_in_force(row, high_risk=False) == LevelInForce(
        "destructive", ("unknown_is_destructive",)
    )


_STORED_ANSWERS = (
    "changes_rights",
    "cannot_be_undone",
    "runs_caller_code",
    "turns_off_safeguard",
    "interrupts_service",
    "deletes",
)
_LEVELS = ("safe", "caution", "dangerous", "destructive")


def test_no_confirm_result_puts_an_imported_row_below_its_stored_level() -> None:
    """Every stored level, every answer a confirm can store, with and without the floors."""
    floors = [
        {"op_class": None, "parameter_schema": {"type": "object", "properties": {}}},
        {"op_class": "credential_write", "parameter_schema": {"type": "object", "properties": {}}},
        {
            "op_class": None,
            "parameter_schema": {
                "type": "object",
                "properties": {"url": {"type": "string", "x-meho-caller-address": True}},
            },
        },
    ]
    checked = 0
    for stored in _LEVELS:
        for floor in floors:
            for effect in ("read", "change", None):
                for flags in itertools.product((True, False, None), repeat=len(_STORED_ANSWERS)):
                    answers = dict(zip(_STORED_ANSWERS, flags, strict=True))
                    row = _row(stored, source_kind="ingested", effect=effect, **answers, **floor)
                    by_table = lowest_level(
                        replace(facts_of(row), changes_rights=row.changes_rights)
                    )
                    level = level_in_force(row, high_risk=False).level
                    expected = max(stored, by_table.level, key=_LEVELS.index)
                    if answers["changes_rights"] is True:
                        expected = "destructive"
                    assert _LEVELS.index(level) >= _LEVELS.index(stored), (stored, effect, answers)
                    assert level == expected, (stored, effect, answers)
                    checked += 1
    assert checked == 4 * 3 * 3 * 3 ** len(_STORED_ANSWERS)


@cache
def _table() -> tuple[dict[str, Any], ...]:
    return tuple(json.loads(_TABLE.read_text(encoding="utf-8")))


def _built_in(table_row: dict[str, Any]) -> EndpointDescriptor:
    """A row with the declared facts of one built-in operation of the approval table."""
    impl_id, version = table_row["connector_id"].rsplit("-", 1)
    return _row(
        table_row["risk_level"],
        table_row["op_id"],
        product=impl_id.split("-")[0],
        version=version,
        impl_id=impl_id,
        op_class=table_row["class"],
        changes_rights=table_row["changes_rights"],
        credential=table_row["credential"],
    )


def _op(op_id: str) -> EndpointDescriptor:
    (table_row,) = [r for r in _table() if r["op_id"] == op_id]
    return _built_in(table_row)


@pytest.mark.parametrize(
    ("op_id", "fact", "value"),
    [
        ("mssql.backup.database", "caller_address", True),
        ("mssql.backup.restore", "caller_address", True),
        ("k8s.apply", "credential", "write"),
        ("secret.move", "credential", "write"),
        ("argocd.app.set", "credential", "write"),
        ("k8s.label", "changes_rights", True),
        ("k8s.secret.read_to_ref", "credential", "write"),
    ],
)
def test_the_registered_row_declares_the_fact_of_its_handler(
    op_id: str, fact: str, value: object
) -> None:
    """The level and the approval mark stay; a rights or credential write is raised on high risk."""
    (table_row,) = [r for r in _table() if r["op_id"] == op_id]
    assert table_row[fact] == value
    assert (table_row["risk_level"], table_row["needs_approval"]) == ("dangerous", True)
    if fact != "caller_address":
        assert level_in_force(_built_in(table_row), high_risk=True).level == "destructive"


def test_high_risk_has_no_default_and_is_keyword_only() -> None:
    parameter = inspect.signature(level_in_force).parameters["high_risk"]
    assert parameter.default is inspect.Parameter.empty
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY


def test_a_change_of_rights_on_a_high_risk_target_is_destructive() -> None:
    row = _op("keycloak.group.member.add")
    assert level_in_force(row, high_risk=True) == LevelInForce(
        "destructive", ("code_level", "high_risk_target")
    )
    assert level_in_force(row, high_risk=False) == LevelInForce("dangerous", ("code_level",))


def test_a_credential_write_on_a_high_risk_target_is_destructive() -> None:
    put = _op("vault.kv.put")
    assert level_in_force(put, high_risk=True) == LevelInForce(
        "destructive", ("code_level", "high_risk_target")
    )
    assert level_in_force(put, high_risk=False).level == "dangerous"


def test_a_credential_mint_on_a_high_risk_target_is_destructive() -> None:
    generate = _op("vault.kv.generate")
    assert generate.changes_rights is False
    assert level_in_force(generate, high_risk=True).level == "destructive"


def test_a_typed_row_with_no_declared_credential_takes_the_kind_of_its_op_class() -> None:
    """A credential-write class with no ``credential`` column is ``destructive`` on high risk."""
    row = _row("dangerous", "lvl.secret.put", op_class="credential_write", changes_rights=False)
    assert row.credential is None
    assert level_in_force(row, high_risk=True) == LevelInForce(
        "destructive", ("code_level", "high_risk_target")
    )
    assert level_in_force(row, high_risk=False) == LevelInForce("dangerous", ("code_level",))


def test_a_declared_credential_wins_over_the_kind_of_the_op_class() -> None:
    row = _row(
        "dangerous",
        "lvl.secret.put",
        op_class="credential_write",
        changes_rights=False,
        credential="none",
    )
    assert level_in_force(row, high_risk=True) == LevelInForce("dangerous", ("code_level",))


def test_a_read_and_a_credential_read_or_use_keep_their_level_on_a_high_risk_target() -> None:
    assert level_in_force(_op("vault.kv.list"), high_risk=True) == LevelInForce(
        "safe", ("code_level",)
    )
    read = _row("dangerous", "vault.kv.read", op_class="credential_read", changes_rights=False)
    assert level_in_force(read, high_risk=True) == LevelInForce("dangerous", ("code_level",))
    use = _row("caution", "lvl.token.use", op_class="credential_use", changes_rights=False)
    assert level_in_force(use, high_risk=True) == LevelInForce("caution", ("code_level",))


def test_a_power_off_keeps_its_level_on_a_high_risk_target() -> None:
    power_off = _row("dangerous", "lvl.vm.power_off", changes_rights=False, interrupts_service=True)
    assert level_in_force(power_off, high_risk=True) == LevelInForce("dangerous", ("code_level",))


def test_changes_rights_not_declared_counts_as_yes_on_a_high_risk_target() -> None:
    row = _row("caution", "lvl.widget.set", changes_rights=None)
    assert level_in_force(row, high_risk=True) == LevelInForce(
        "destructive", ("code_level", "high_risk_target")
    )
    assert level_in_force(row, high_risk=False).level == "caution"


def test_a_change_of_rights_inside_meho_is_destructive_without_a_target() -> None:
    assert level_in_force(_op("policy.apply"), high_risk=False) == LevelInForce(
        "destructive", ("code_level", "inside_meho")
    )
    assert level_in_force(_op("policy.apply"), high_risk=True) == LevelInForce(
        "destructive", ("code_level", "inside_meho")
    )
    assert level_in_force(_op("topology.annotate"), high_risk=False) == LevelInForce(
        "dangerous", ("code_level",)
    )


def test_the_raise_never_lowers_and_names_no_rule_when_it_changes_nothing() -> None:
    row = _row("destructive", "lvl.realm.delete", changes_rights=True)
    assert level_in_force(row, high_risk=True) == LevelInForce("destructive", ("code_level",))


def test_a_step_is_worked_out_with_the_same_high_risk() -> None:
    flow = _row("caution", "lvl.flow.run", changes_rights=False)
    reset = _op("keycloak.user.reset_password")
    high = [("keycloak.user.reset_password", Step(reset, high_risk=True, has_preview=True))]
    normal = [("keycloak.user.reset_password", Step(reset, high_risk=False, has_preview=True))]
    assert level_in_force(flow, high_risk=True, steps=high) == LevelInForce(
        "destructive", ("code_level", "highest_step:keycloak.user.reset_password")
    )
    assert level_in_force(flow, high_risk=False, steps=normal).level == "dangerous"


def test_a_step_on_a_meho_connector_counts_as_inside_meho() -> None:
    flow = _row("caution", "lvl.flow.run", changes_rights=False)
    steps = [("secret.move", Step(_op("secret.move"), high_risk=False, has_preview=True))]
    assert level_in_force(flow, high_risk=False, steps=steps) == LevelInForce(
        "destructive", ("code_level", "highest_step:secret.move")
    )


def _raised(table_row: dict[str, Any]) -> bool:
    return table_row["changes_rights"] is True or table_row["credential"] in ("write", "mint")


@pytest.mark.parametrize("high_risk", [False, True])
def test_on_the_built_in_operations_only_rights_and_credential_writes_move(
    high_risk: bool,
) -> None:
    moved = set()
    for table_row in _table():
        answer = level_in_force(_built_in(table_row), high_risk=high_risk)
        reaches = high_risk or table_row["connector_id"] in MEHO_OWN_CONNECTORS
        if reaches and _raised(table_row):
            assert answer.level == "destructive", table_row["op_id"]
        else:
            assert answer == LevelInForce(table_row["risk_level"], ("code_level",)), table_row
        if answer.level != table_row["risk_level"]:
            moved.add(table_row["op_id"])
    if not high_risk:
        assert moved == {
            "policy.apply",
            "policy.classify",
            "policy.op_edit",
            "policy.op_remove_override",
            "secret.handoff.export",
            "secret.handoff.import",
            "secret.move",
            "targets.remove",
            "targets.update",
            "tools.sign_out",
        }


#: Confirmed facts of an imported operation that give each level in the rule table.
_FACTS_FOR_LEVEL: dict[str, dict[str, Any]] = {
    "safe": {"effect": "read"},
    "caution": {"effect": "change"},
    "dangerous": {"effect": "change", "deletes": True},
    "destructive": {"effect": "change", "deletes": True, "cannot_be_undone": True},
}


def _imported_row(stored: str, by_facts: str) -> EndpointDescriptor:
    facts = {**_ALL_NO, **_FACTS_FOR_LEVEL[by_facts]}
    return _row(stored, "POST:/plan/items", source_kind="ingested", **facts)


def test_every_imported_level_cell_of_the_plan_is_what_the_level_code_gives() -> None:
    for row in load_plan()["imported_level"]["rows"]:
        for by_facts in _LEVELS:
            operation = _imported_row(row["stored"], by_facts)
            assert lowest_level(facts_of(operation)).level == by_facts
            answer = level_in_force(operation, high_risk=False)
            assert answer.level == row[by_facts], (row["stored"], by_facts, answer)


_ALL_RUN = PolicyCells(
    personal_agent_caution="run",
    personal_agent_dangerous="run",
    service_agent_caution="run",
    service_agent_dangerous="run",
)
_WIDE = AgentLimits(personal_agent="dangerous", service_agent="dangerous")
#: Every kind of caller that has a column.
_CALLER_KINDS = ("person", "personal_agent", "service_agent", "system")


def _answers(answer: LevelInForce) -> set[tuple[str, str]]:
    """Every answer of the call, for every caller kind, role, agent cell, limit and grant."""
    found = set()
    for kind in _CALLER_KINDS:
        column = column_of(kind)
        assert column is not None
        for role in ROLES:
            for cells in (PolicyCells.default(), _ALL_RUN):
                for limits in (AgentLimits(), _WIDE):
                    for cover in (None, "standing_grant", "run_approval"):
                        found.add(
                            decide(
                                answer.level,
                                column,
                                role,
                                cells,
                                limits,
                                None,
                                cover,  # type: ignore[arg-type]
                                always_waits=answer.always_waits,
                            )
                        )
    return found


def test_an_imported_row_raised_to_destructive_with_no_preview_is_dangerous_and_waits() -> None:
    """Every stored level below ``destructive`` whose facts give ``destructive``."""
    checked = 0
    for stored in _LEVELS[:3]:
        operation = _imported_row(stored, "destructive")
        with_preview = level_in_force(operation, high_risk=False, has_preview=True)
        assert with_preview.level == "destructive", stored
        assert with_preview.always_waits is False
        assert _answers(with_preview) == {ModelAnswer("wait", "model:destructive_waits")}
        answer = level_in_force(operation, high_risk=False, has_preview=False)
        assert answer.level == "dangerous", stored
        assert answer.reasons == ("imported_by_table", "imported_no_preview")
        assert answer.always_waits is True
        assert _answers(answer) == {ModelAnswer("wait", "model:always_waits")}
        checked += 1
    assert checked == 3


def test_an_imported_row_stored_as_destructive_stays_destructive_with_no_preview() -> None:
    """The stored level is a floor: a row a connector rule stored as ``destructive``.

    With no preview its level stays ``destructive``, so MEHO refuses the call
    without a preview, as today. Every level of the facts, both previews.
    """
    for by_facts in _LEVELS:
        operation = _imported_row("destructive", by_facts)
        for has_preview in (True, False):
            answer = level_in_force(operation, high_risk=False, has_preview=has_preview)
            assert answer.level == "destructive", (by_facts, has_preview)
            assert answer.always_waits is False
            assert "imported_no_preview" not in answer.reasons
            assert _answers(answer) == {ModelAnswer("wait", "model:destructive_waits")}


def test_without_the_preview_argument_both_imported_rows_keep_their_level() -> None:
    """Without the preview argument the level code keeps the stored or the table level."""
    stored_destructive = level_in_force(_imported_row("destructive", "safe"), high_risk=False)
    assert stored_destructive == LevelInForce("destructive", ("imported_stored_level",))
    for stored in _LEVELS[:3]:
        raised = level_in_force(_imported_row(stored, "destructive"), high_risk=False)
        assert raised == LevelInForce("destructive", ("imported_by_table",)), stored


def test_the_no_preview_rule_counts_only_for_a_destructive_imported_row() -> None:
    for by_facts in _LEVELS[:3]:
        operation = _imported_row("safe", by_facts)
        assert level_in_force(operation, high_risk=False, has_preview=False) == level_in_force(
            operation, high_risk=False
        )
    typed = _row("destructive", "lvl.disk.wipe")
    assert level_in_force(typed, high_risk=False, has_preview=False) == LevelInForce(
        "destructive", ("code_level",)
    )
    unknown = _row("weird", source_kind="ingested", **_ALL_NO)
    assert level_in_force(unknown, high_risk=False, has_preview=False) == LevelInForce(
        "destructive", ("unknown_is_destructive",)
    )


def test_a_raise_to_destructive_still_counts_for_an_imported_row_with_no_preview() -> None:
    operation = _imported_row("dangerous", "destructive")
    answer = level_in_force(
        operation, high_risk=False, overrides=[_Override(_TENANT, "destructive")], has_preview=False
    )
    assert answer.level == "destructive"
    assert answer.reasons == ("imported_by_table", "imported_no_preview", "raised_by_tenant")


def test_an_imported_step_with_no_preview_keeps_destructive() -> None:
    step = Step(_imported_row("dangerous", "destructive"), high_risk=False, has_preview=True)
    answer = level_in_force(
        _row("caution", "lvl.flow.run"),
        high_risk=False,
        steps=[("POST:/plan/items", step)],
        has_preview=False,
    )
    assert answer.level == "destructive"
    assert answer.always_waits is False


def test_every_imported_no_preview_row_of_the_plan_is_what_the_code_gives() -> None:
    """Each row, for every level of the facts that the row's stored level allows.

    A row with the answer ``refused`` gets the model's ``destructive`` answer
    here; the dispatcher's refusal is checked in
    ``tests/test_destructive_preview_binding.py``.
    """
    for row in load_plan()["imported_no_preview"]["rows"]:
        if row["stored"] == "destructive":
            cases = [("destructive", by_facts) for by_facts in _LEVELS]
        else:
            cases = [(stored, "destructive") for stored in _LEVELS[:3]]
        for stored, by_facts in cases:
            operation = _imported_row(stored, by_facts)
            answer = level_in_force(operation, high_risk=False, has_preview=row["preview"])
            assert answer.level == row["level"], (row, stored, by_facts)
            if row["answer"] == "refused":
                expected = ModelAnswer("wait", "model:destructive_waits")
            else:
                expected = ModelAnswer(row["answer"], row["rule"])
            assert _answers(answer) == {expected}, (row, stored, by_facts)
            assert not row["grant_runs"]
