# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Run or wait (``policy/model.py``): the grid of the default policy, cell by cell.

The default grid is one table in this file (:data:`DEFAULT_GRID`). The test
checks every cell (4 levels x 3 caller columns x 4 roles) against it, and
checks that the table in ``docs/codebase/policy.md`` says the same.
"""

from __future__ import annotations

import inspect
import re
from dataclasses import replace
from pathlib import Path
from typing import Any, get_args

import pytest

from meho_backplane.policy.approvals_part import ROLES, OperationRule, Stricter
from meho_backplane.policy.model import (
    AgentLimits,
    CallerColumn,
    ModelAnswer,
    PolicyCells,
    cells_for_call,
    cells_of,
    column_of,
    decide,
    stricter,
)

_LEVELS = ("safe", "caution", "dangerous", "destructive")
_COLUMNS: tuple[CallerColumn, ...] = get_args(CallerColumn)

_RUN_SAFE = ModelAnswer("run", "model:safe_runs")
_WAIT = ModelAnswer("wait", "model:waits_for_person")
_DESTRUCTIVE = ModelAnswer("wait", "model:destructive_waits")

#: The default policy: level -> caller column -> answer. The role does not
#: change it.
DEFAULT_GRID: dict[str, dict[str, ModelAnswer]] = {
    "safe": {"person": _RUN_SAFE, "personal_agent": _RUN_SAFE, "service_agent": _RUN_SAFE},
    "caution": {
        "person": ModelAnswer("run", "model:person_runs_caution"),
        "personal_agent": _WAIT,
        "service_agent": _WAIT,
    },
    "dangerous": {"person": _WAIT, "personal_agent": _WAIT, "service_agent": _WAIT},
    "destructive": {
        "person": _DESTRUCTIVE,
        "personal_agent": _DESTRUCTIVE,
        "service_agent": _DESTRUCTIVE,
    },
}

_DOCS = Path(__file__).resolve().parents[2] / "docs" / "codebase" / "policy.md"

_ALL_RUN = PolicyCells(
    personal_agent_caution="run",
    personal_agent_dangerous="run",
    service_agent_caution="run",
    service_agent_dangerous="run",
)
_WIDE = AgentLimits(personal_agent="dangerous", service_agent="dangerous")


def _default(level: str, column: CallerColumn, role: Any, **changes: Any) -> ModelAnswer:
    values: dict[str, Any] = {
        "cells": PolicyCells.default(),
        "limits": AgentLimits(),
        "op_rule": None,
        "cover": None,
        "always_waits": False,
    }
    values.update(changes)
    return decide(level, column, role, **values)


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("column", _COLUMNS)
@pytest.mark.parametrize("level", _LEVELS)
def test_every_cell_of_the_default_grid(level: str, column: CallerColumn, role: Any) -> None:
    assert _default(level, column, role) == DEFAULT_GRID[level][column]


def _docs_grid() -> dict[str, dict[str, ModelAnswer]]:
    text = _DOCS.read_text()
    part = text[text.index("## The default policy") :]
    rows = re.findall(r"^\| `(\w+)` \|(.+)\|$", part, flags=re.MULTILINE)
    grid: dict[str, dict[str, ModelAnswer]] = {}
    for level, cells in rows[:4]:
        answers = re.findall(r"(run|wait) \(`(model:\w+)`\)", cells)
        grid[level] = {
            column: ModelAnswer(answer, rule)  # type: ignore[arg-type]
            for column, (answer, rule) in zip(_COLUMNS, answers, strict=True)
        }
    return grid


def test_the_docs_table_is_the_default_grid() -> None:
    assert _docs_grid() == DEFAULT_GRID


def test_the_default_cells_all_wait() -> None:
    cells = PolicyCells.default()
    for column in ("personal_agent", "service_agent"):
        for level in ("caution", "dangerous"):
            assert cells.cell(column, level) == "wait"  # type: ignore[arg-type]


def test_destructive_waits_with_every_cell_run_and_every_cover() -> None:
    for column in _COLUMNS:
        for cover in (None, "standing_grant", "run_approval"):
            answer = _default(
                "destructive", column, "Platform Admin", cells=_ALL_RUN, limits=_WIDE, cover=cover
            )
            assert answer == _DESTRUCTIVE


def test_an_unknown_level_counts_as_destructive() -> None:
    assert _default("weird", "person", "Admin") == _DESTRUCTIVE


def test_an_operation_rule_waits_for_every_caller_also_at_safe() -> None:
    rule = OperationRule("kb.create", "Admin", True)
    for column in _COLUMNS:
        answer = _default(
            "safe", column, "Admin", cells=_ALL_RUN, op_rule=rule, cover="standing_grant"
        )
        assert answer == ModelAnswer("wait", "model:operation_waits")


@pytest.mark.parametrize(
    ("role", "expected"),
    [
        ("Reader", ModelAnswer("wait", "model:above_limit_waits")),
        ("Operator", ModelAnswer("wait", "model:above_limit_waits")),
        ("Admin", ModelAnswer("run", "model:agent_cell_runs")),
        ("Platform Admin", ModelAnswer("run", "model:agent_cell_runs")),
    ],
)
def test_a_personal_agent_cell_runs_only_inside_the_role_limit(
    role: Any, expected: ModelAnswer
) -> None:
    cells = replace(PolicyCells.default(), personal_agent_dangerous="run")
    assert _default("dangerous", "personal_agent", role, cells=cells, limits=_WIDE) == expected


def test_a_cell_run_above_the_outer_limit_waits() -> None:
    cells = replace(PolicyCells.default(), service_agent_caution="run")
    inside = AgentLimits(service_agent="caution")
    assert _default("caution", "service_agent", "Operator", cells=cells, limits=inside) == (
        ModelAnswer("run", "model:agent_cell_runs")
    )
    assert _default("caution", "service_agent", "Operator", cells=cells) == ModelAnswer(
        "wait", "model:above_limit_waits"
    )


@pytest.mark.parametrize(
    ("cover", "rule"),
    [("standing_grant", "model:standing_grant_runs"), ("run_approval", "model:run_approval_runs")],
)
def test_a_service_agent_call_that_would_wait_runs_with_a_cover(cover: Any, rule: str) -> None:
    assert _default("dangerous", "service_agent", "Operator", cover=cover) == ModelAnswer(
        "run", rule
    )


def test_a_cover_counts_only_for_a_service_agent() -> None:
    for column in ("person", "personal_agent"):
        answer = _default("dangerous", column, "Admin", cover="standing_grant")  # type: ignore[arg-type]
        assert answer == _WAIT


@pytest.mark.parametrize("cover", [None, "standing_grant", "run_approval"])
@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("column", _COLUMNS)
@pytest.mark.parametrize("level", _LEVELS[:3])
def test_a_call_that_always_waits_waits_for_every_cell_and_cover(
    level: str, column: CallerColumn, role: Any, cover: Any
) -> None:
    answer = _default(
        level, column, role, cells=_ALL_RUN, limits=_WIDE, cover=cover, always_waits=True
    )
    assert answer == ModelAnswer("wait", "model:always_waits")


def test_always_waits_has_no_default_and_is_keyword_only() -> None:
    parameter = inspect.signature(decide).parameters["always_waits"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty


def test_a_destructive_call_that_always_waits_names_the_destructive_rule() -> None:
    assert _default("destructive", "person", "Admin", always_waits=True) == _DESTRUCTIVE


def test_stricter_takes_the_wait() -> None:
    run = ModelAnswer("run", "model:agent_cell_runs")
    assert stricter(run, _WAIT) == _WAIT
    assert stricter(_WAIT, run) == _WAIT
    assert stricter(run, _RUN_SAFE) == run


@pytest.mark.parametrize(
    ("kind", "column"),
    [
        ("person", "person"),
        ("personal_agent", "personal_agent"),
        ("service_agent", "service_agent"),
        ("system", "personal_agent"),
        ("runner", None),
    ],
)
def test_the_column_of_each_kind_of_caller(kind: str, column: str | None) -> None:
    assert column_of(kind) == column


# ---------------------------------------------------------------------------
# cells_of: the stored parts ``agents``, ``limits`` and ``approvals``
# ---------------------------------------------------------------------------


def test_without_a_stored_policy_the_default_policy_counts() -> None:
    assert cells_of(None, None) == (PolicyCells.default(), AgentLimits(), Stricter())


def test_the_cells_the_limits_and_the_stricter_approvals_are_read() -> None:
    install = {
        "limits": {"personal_agent": "caution", "service_agent": "dangerous"},
        "approvals": {"levels": {"dangerous": "Admin"}},
    }
    tenant = {
        "agents": [
            {
                "name": "ops",
                "caller": "service_agent",
                "roles": ["Operator", "Admin"],
                "up_to": "dangerous",
            },
            {
                "name": "mine",
                "caller": "personal_agent",
                "roles": ["Operator", "Admin"],
                "up_to": "caution",
            },
        ],
        "approvals": {"levels": {"destructive": "Platform Admin"}},
    }
    cells, limits, approvals = cells_of(install, tenant)
    assert cells == PolicyCells(
        personal_agent_caution="run",
        personal_agent_dangerous="wait",
        service_agent_caution="run",
        service_agent_dangerous="run",
    )
    assert limits == AgentLimits(personal_agent="caution", service_agent="dangerous")
    assert approvals == Stricter(levels={"dangerous": "Admin", "destructive": "Platform Admin"})


def test_a_cell_runs_only_when_every_role_that_reaches_it_may_run_it() -> None:
    admins_only = {
        "agents": [
            {"name": "a", "caller": "personal_agent", "roles": ["Admin"], "up_to": "dangerous"}
        ]
    }
    cells, _, _ = cells_of(None, admins_only)
    assert cells.personal_agent_caution == "wait"
    assert cells.personal_agent_dangerous == "run"


def test_a_stricter_rule_for_one_connector_keeps_the_cell_waiting() -> None:
    tenant = {
        "agents": [
            {"name": "all", "caller": "personal_agent", "roles": ["Admin"], "up_to": "dangerous"},
            {
                "name": "vm",
                "caller": "personal_agent",
                "roles": ["Admin"],
                "up_to": "caution",
                "connectors": ["vmware-rest-9.0"],
            },
        ]
    }
    cells, _, _ = cells_of(None, tenant)
    assert cells.personal_agent_dangerous == "wait"


def test_a_rule_for_one_connector_alone_runs_no_cell() -> None:
    tenant = {
        "agents": [
            {
                "name": "vm",
                "caller": "service_agent",
                "roles": ["Admin"],
                "up_to": "dangerous",
                "connectors": ["vmware-rest-9.0"],
            }
        ]
    }
    cells, _, _ = cells_of(None, tenant)
    assert cells == PolicyCells.default()


# ---------------------------------------------------------------------------
# cells_for_call: per-role, per-connector evaluation
# ---------------------------------------------------------------------------


def test_cells_for_call_enforces_connector_and_role_scope() -> None:
    install = {"limits": {"personal_agent": "dangerous", "service_agent": "dangerous"}}
    tenant = {
        "agents": [
            {
                "name": "admin-k8s",
                "caller": "personal_agent",
                "roles": ["Admin"],
                "connectors": ["k8s-1.x"],
                "up_to": "caution",
            }
        ]
    }
    admin_k8s, limits = cells_for_call(install, tenant, role="Admin", connector_id="k8s-1.x")
    assert admin_k8s == PolicyCells(personal_agent_caution="run")
    assert limits == AgentLimits(personal_agent="dangerous", service_agent="dangerous")

    pa_k8s, _ = cells_for_call(install, tenant, role="Platform Admin", connector_id="k8s-1.x")
    assert pa_k8s == PolicyCells(personal_agent_caution="run")

    op_k8s, _ = cells_for_call(install, tenant, role="Operator", connector_id="k8s-1.x")
    assert op_k8s == PolicyCells.default()

    admin_other, _ = cells_for_call(install, tenant, role="Admin", connector_id="vmware-rest-9.0")
    assert admin_other == PolicyCells.default()

    # Empty or None connector fails closed: never matches a connector-scoped rule.
    assert (
        cells_for_call(install, tenant, role="Admin", connector_id=None)[0] == PolicyCells.default()
    )
    assert (
        cells_for_call(install, tenant, role="Admin", connector_id="")[0] == PolicyCells.default()
    )


def test_cells_for_call_stricter_connector_rule_overrides_general_rule() -> None:
    tenant = {
        "agents": [
            {"name": "general", "caller": "personal_agent", "roles": ["Admin"], "up_to": "caution"},
            {
                "name": "strict-vm",
                "caller": "personal_agent",
                "roles": ["Admin"],
                "connectors": ["vmware-rest-9.0"],
                "up_to": "safe",
            },
        ]
    }
    assert cells_for_call(None, tenant, role="Admin", connector_id="k8s-1.x")[0] == PolicyCells(
        personal_agent_caution="run"
    )
    assert (
        cells_for_call(None, tenant, role="Admin", connector_id="vmware-rest-9.0")[0]
        == PolicyCells.default()
    )


def test_cells_for_call_scopes_service_agent_independently() -> None:
    tenant = {
        "agents": [
            {
                "name": "svc-k8s",
                "caller": "service_agent",
                "roles": ["Operator"],
                "connectors": ["k8s-1.x"],
                "up_to": "caution",
            }
        ]
    }
    cells, _ = cells_for_call(None, tenant, role="Operator", connector_id="k8s-1.x")
    assert cells == PolicyCells(service_agent_caution="run")
    assert cells.personal_agent_caution == "wait"


def test_cells_for_call_keeps_legacy_stored_rights_changes_readable() -> None:
    tenant = {
        "agents": [
            {
                "name": "legacy",
                "caller": "personal_agent",
                "roles": ["Admin"],
                "connectors": ["k8s-1.x"],
                "up_to": "caution",
                "rights_changes": "allow",
            }
        ]
    }
    cells, _ = cells_for_call(None, tenant, role="Admin", connector_id="k8s-1.x")
    assert cells == PolicyCells(personal_agent_caution="run")


def test_cells_for_call_fails_closed_on_missing_connector_unknown_role_and_corrupt_docs() -> None:
    # Missing/blank connector must fail closed EVEN when an unscoped general rule exists
    # alongside a stricter connector rule (never bypass the stricter connector rule).
    mixed_tenant = {
        "agents": [
            {"name": "general", "caller": "personal_agent", "roles": ["Admin"], "up_to": "caution"},
            {
                "name": "strict-vm",
                "caller": "personal_agent",
                "roles": ["Admin"],
                "connectors": ["vmware-rest-9.0"],
                "up_to": "safe",
            },
        ]
    }
    install = {"limits": {"personal_agent": "dangerous", "service_agent": "dangerous"}}
    for blank in (None, "", "   "):
        assert cells_for_call(install, mixed_tenant, role="Admin", connector_id=blank)[0] == (
            PolicyCells.default()
        )

    # Unknown role string fails closed.
    assert cells_for_call(install, mixed_tenant, role="UnknownRole", connector_id="k8s-1.x")[0] == (  # type: ignore[arg-type]
        PolicyCells.default()
    )

    # Corrupt stored tenant_document and install_document fail closed.
    cells, limits = cells_for_call(
        {"limits": "not-a-mapping"},
        {"agents": "not-a-list"},
        role="Admin",
        connector_id="k8s-1.x",
    )
    assert cells == PolicyCells.default()
    assert limits == AgentLimits(personal_agent="safe", service_agent="safe")
