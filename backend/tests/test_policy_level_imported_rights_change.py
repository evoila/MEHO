# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An imported operation that declares "changes rights" is ``destructive``.

On every target, with a preview and without one, at every stored level.
No caller, no agent rule and no cover lets its call run. A typed row that
declares the same fact keeps its level, and an imported row that declares
no change of rights keeps the level of the rule table.
"""

from __future__ import annotations

import pytest

from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.policy.level import LevelInForce, Step, level_in_force
from meho_backplane.policy.model import ModelAnswer
from tests.test_policy_level import _ALL_NO, _LEVELS, _answers, _row

_OP = "POST:/plan/members"


def _imported(stored: str, **facts: object) -> EndpointDescriptor:
    return _row(stored, _OP, source_kind="ingested", **{**_ALL_NO, "effect": "change", **facts})


@pytest.mark.parametrize("stored", _LEVELS[:3])
@pytest.mark.parametrize("has_preview", [True, False])
@pytest.mark.parametrize("high_risk", [True, False])
def test_an_imported_change_of_rights_is_destructive_and_always_waits_for_a_person(
    stored: str, has_preview: bool, high_risk: bool
) -> None:
    row = _imported(stored, changes_rights=True)

    answer = level_in_force(row, high_risk=high_risk, has_preview=has_preview)

    assert answer.level == "destructive"
    assert answer.always_waits is False
    assert answer.reasons[-1] == ("high_risk_target" if high_risk else "imported_changes_rights")
    assert _answers(answer) == {ModelAnswer("wait", "model:destructive_waits")}


def test_an_imported_change_of_rights_stored_as_destructive_keeps_its_reason() -> None:
    answer = level_in_force(_imported("destructive", changes_rights=True), high_risk=False)

    assert answer == LevelInForce("destructive", ("imported_stored_level",))


def test_an_imported_row_that_declares_no_change_of_rights_keeps_the_table_level() -> None:
    answer = level_in_force(_imported("safe", changes_rights=False), high_risk=False)

    assert answer == LevelInForce("caution", ("imported_by_table",))


def test_an_imported_row_with_no_answer_on_rights_stays_destructive_by_the_table() -> None:
    answer = level_in_force(_imported("caution", changes_rights=None), high_risk=False)

    assert answer.level == "destructive"
    assert "imported_changes_rights" not in answer.reasons


@pytest.mark.parametrize("source_kind", ["typed", "composite"])
def test_a_typed_or_multi_step_change_of_rights_keeps_its_level(source_kind: str) -> None:
    row = _row(
        "dangerous",
        "lvl.member.add",
        source_kind=source_kind,
        **{**_ALL_NO, "effect": "change", "changes_rights": True},
    )

    assert level_in_force(row, high_risk=False) == LevelInForce("dangerous", ("code_level",))


def test_a_multi_step_operation_with_an_imported_change_of_rights_step_is_destructive() -> None:
    step = Step(_imported("dangerous", changes_rights=True), high_risk=False, has_preview=False)

    answer = level_in_force(
        _row("caution", "lvl.flow.run", **{**_ALL_NO, "effect": "change"}),
        high_risk=False,
        steps=[(_OP, step)],
    )

    assert answer.level == "destructive"
    assert f"highest_step:{_OP}" in answer.reasons
