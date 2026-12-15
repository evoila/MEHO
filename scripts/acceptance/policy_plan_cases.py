#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Write the end-to-end test cases of the policy plan, from the plan's data file.

The plan's tables are data in ``backend/tests/policy_plan/plan_tables.yaml``.
This script turns each cell of seven tables into one test case:

* the default policy: one case per risk level and kind of caller;
* the hard limit: one case per kind of caller, and for the agent columns
  one more case with an agent rule, and for a service agent one more with a
  standing grant (:data:`HARD_LIMIT_COVERS`). An agent-rule case also says
  how the runner proves that an agent rule is in force (:data:`COVER_PROOF`);
* who approves: one case per role, risk level and relation between the
  approver and the request;
* the rule table: one case per rule that has a level. A rule of a fact that
  is not declared has no level: its cells are the next table;
* an operation that leaves out a fact (``missing_attribute``): one case per
  row and kind of caller, with the answer, the rule and the level in force;
* the high-risk raise (``high_risk``): one case per rule, with the level
  the rule raises to;
* the level of an imported operation (``imported_level``): one case per
  stored level and level that the confirmed facts give.

A case of the last two tables is a preview of an admin's token: MEHO
decides it as a personal agent's call. So each case also holds the answer
and the rule of that kind of caller at the level the case expects.

Each case holds what MEHO must answer. ``policy_plan_e2e.py`` runs the cases
against a test install and takes every expected answer from them. This
script uses no network.

Usage::

    python3 scripts/acceptance/policy_plan_cases.py --out cases.json

How to run the whole test: docs/acceptance/policy-plan-e2e.md.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
PLAN = ROOT / "backend/tests/policy_plan/plan_tables.yaml"

#: The ways a call of each kind of caller comes in. A person is a person
#: only in the web console; a person's token used by REST, MCP or the command
#: line is a personal agent (``backend/src/meho_backplane/auth/caller_kind.py``).
WAYS: dict[str, list[str]] = {
    "person": ["console", "explain"],
    "personal_agent": ["rest", "mcp_call", "mcp_preview", "explain"],
    "service_agent": ["rest", "mcp_call", "mcp_preview", "explain"],
}

#: The extra settings under which the hard limit must still hold, per kind
#: of caller. An agent rule lets agents run more; a standing grant covers a
#: service agent's call. ``none`` is the call without either.
HARD_LIMIT_COVERS: dict[str, list[str]] = {
    "person": ["none"],
    "personal_agent": ["none", "agent_rule"],
    "service_agent": ["none", "agent_rule", "standing_grant"],
}

#: How the runner proves that an agent rule is in force for a kind of caller:
#: at a level where the plan lets an admin change the answer
#: (``admin_may_change``), a call runs, and MEHO names this rule for it.
COVER_PROOF: dict[str, dict[str, str]] = {
    "agent_rule": {"answer": "run", "rule": "model:agent_cell_runs"},
}

#: The rule that decides each answer of the default policy, by the names
#: that ``backend/src/meho_backplane/policy/model.py`` writes on the audit row.
#: The key is (level, caller is a person, answer). A key that is not here has
#: no rule name: the case still runs, and only its rule-name check is not covered.
_DEFAULT_RULES: dict[tuple[str, bool, str], str] = {
    ("safe", True, "run"): "model:safe_runs",
    ("safe", False, "run"): "model:safe_runs",
    ("caution", True, "run"): "model:person_runs_caution",
    ("caution", False, "run"): "model:agent_cell_runs",
    ("caution", False, "wait"): "model:waits_for_person",
    ("dangerous", True, "wait"): "model:waits_for_person",
    ("dangerous", False, "run"): "model:agent_cell_runs",
    ("dangerous", False, "wait"): "model:waits_for_person",
    ("destructive", True, "wait"): "model:destructive_waits",
    ("destructive", False, "wait"): "model:destructive_waits",
}

#: The kind of caller of a preview of an admin's token (``high_risk`` and
#: ``imported_level``): REST and MCP make a person's token a personal agent.
PREVIEW_CALLER = "personal_agent"

#: For each rule of the table ``high_risk``: does it need a target with the
#: mark "high risk"? A rule that is not here stops the generator: the runner
#: would not know what to check.
HIGH_RISK_MARK: dict[str, bool] = {"high_risk_target": True, "inside_meho": False}

#: The approver group kind of each role. A platform admin approves as an Admin.
GROUP_OF_ROLE: dict[str, str] = {
    "Reader": "Readers",
    "Operator": "Operators",
    "Admin": "Admins",
    "Platform Admin": "Admins",
}

#: The relation between the approver and the request that each kind of
#: caller's request has for an approver who is someone else, as explain is
#: asked. Explain asks about a service login by its groups: a made-up login
#: with no known person behind it.
_OTHER_RELATION: dict[str, str] = {
    "person": "other_person",
    "personal_agent": "any_agent",
    "service_agent": "unknown_requester",
}


#: The kinds of caller that can make a request with each relation. ``own``
#: and ``other_person`` are a person's requests in the web console;
#: ``own_agent`` is the approver's own token; ``any_agent`` and
#: ``unknown_requester`` are an agent or service login.
REQUESTER_KINDS: dict[str, tuple[str, ...]] = {
    "own": ("person",),
    "own_agent": ("personal_agent",),
    "any_agent": ("personal_agent", "service_agent"),
    "other_person": ("person",),
    "unknown_requester": ("personal_agent", "service_agent"),
}

#: The relations where the approver makes the request.
_OWN_RELATIONS = ("own", "own_agent")

#: The roles whose own call never makes a waiting request: a Reader's change
#: is refused, and a Reader's plain read runs at once
#: (``require_operator_for_call`` in ``backend/src/meho_backplane/auth/rbac.py``).
ROLES_WITHOUT_REQUESTS = ("Reader",)


def load_plan(path: Path) -> dict[str, Any]:
    """Read the plan's data file."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: not a mapping")
    return data


def _rule_of(level: str, caller: str, answer: str) -> str | None:
    return _DEFAULT_RULES.get((level, caller == "person", answer))


def _answer_of(row: dict[str, Any], caller: str) -> str:
    """The plan's answer for *caller* in *row*; stops the generator when the plan has none."""
    answer = (row.get(caller) or {}).get("answer")
    if not isinstance(answer, str) or not answer:
        raise ValueError(f"the plan has no answer for {caller} at {row.get('level')}")
    return answer


def _approvers(plan: dict[str, Any], level: str, relation: str) -> list[str]:
    """The roles that may approve a request at *level* with *relation*, the lowest first.

    The order is the order of the plan's ``roles``. Explain names the same
    roles in the same order, and the runner compares the two lists as they
    are.
    """
    allowed = {
        row["role"] for row in plan["approve"] if row["level"] == level and row[relation] == "yes"
    }
    return [role for role in plan["roles"] if role in allowed]


def _expect(plan: dict[str, Any], level: str, caller: str, answer: str) -> dict[str, Any]:
    """What MEHO must answer for one cell.

    ``approvers`` is for a way in that shows who may approve: explain. A
    preview answer has no such list, so the runner expects none on a
    preview line.
    """
    expect: dict[str, Any] = {
        "answer": answer,
        "rule": _rule_of(level, caller, answer),
        "caller_kind": caller,
    }
    if answer == "wait":
        expect["approvers"] = _approvers(plan, level, _OTHER_RELATION[caller])
    return expect


def default_policy_cases(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """One case per risk level and kind of caller."""
    cases = []
    for row in plan["default_policy"]:
        level = row["level"]
        for caller in (c["id"] for c in plan["callers"]):
            answer = _answer_of(row, caller)
            cases.append(
                {
                    "id": f"default_policy:{level}:{caller}",
                    "table": "default_policy",
                    "level": level,
                    "caller": caller,
                    "cover": "none",
                    "ways": WAYS[caller],
                    "expect": _expect(plan, level, caller, answer),
                }
            )
    return cases


def hard_limit_cases(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """One case per kind of caller and cover of :data:`HARD_LIMIT_COVERS`."""
    limit = plan["hard_limit"]
    level = limit["level"]
    cases = []
    for caller in limit["callers"]:
        for cover in HARD_LIMIT_COVERS[caller]:
            expect = _expect(plan, level, caller, limit["answer"])
            # A standing grant belongs to one login: explain asks for a login
            # by its groups, which has no grant, so it cannot ask this case.
            ways = [w for w in WAYS[caller] if not (cover == "standing_grant" and w == "explain")]
            case = {
                "id": f"hard_limit:{level}:{caller}:{cover}",
                "table": "hard_limit",
                "level": level,
                "caller": caller,
                "cover": cover,
                "ways": ways,
                "expect": expect,
            }
            if cover in COVER_PROOF:
                case["proof"] = {**COVER_PROOF[cover], "levels": _changeable(plan, caller)}
            cases.append(case)
    return cases


def _changeable(plan: dict[str, Any], caller: str) -> list[str]:
    """The levels, lowest first, where the plan lets an admin change *caller*'s answer."""
    return [
        row["level"]
        for row in plan["default_policy"]
        if (row.get(caller) or {}).get("admin_may_change") is True
    ]


def _request(plan: dict[str, Any], role: str, level: str, relation: str) -> str:
    """Can a request with *relation* at *level* wait for an approver with *role*?

    ``waits``: it can. ``reader_never_waits``: the approver makes the request
    and is a Reader. ``runs_at_once``: the plan lets every kind of caller
    that makes it run at *level*.
    """
    if relation in _OWN_RELATIONS and role in ROLES_WITHOUT_REQUESTS:
        return "reader_never_waits"
    row = next(r for r in plan["default_policy"] if r["level"] == level)
    kinds = REQUESTER_KINDS[relation]
    if all(_answer_of(row, kind) == "run" for kind in kinds):
        return "runs_at_once"
    return "waits"


def approve_cases(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """One case per role, risk level and relation of the approve table.

    Each case says whether its request can wait at all (``request``, see
    :func:`_request`). The runner reads that, and holds no list of cells.
    """
    cases = []
    for row in plan["approve"]:
        for relation in (r["id"] for r in plan["relations"]):
            request = _request(plan, row["role"], row["level"], relation)
            cases.append(
                {
                    "id": f"approve:{row['role']}:{row['level']}:{relation}",
                    "table": "approve",
                    "role": row["role"],
                    "level": row["level"],
                    "relation": relation,
                    "ways": ["approval_read"],
                    "expect": {"may_approve": row[relation] == "yes", "request": request},
                }
            )
    return cases


def rule_table_cases(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """One case per rule with a level: an operation that fits it gets at least that level.

    A rule of a fact that is not declared has no level in the plan, and so
    no case here: :func:`missing_attribute_cases` makes its cases.
    """
    return [
        {
            "id": f"rule_table:{row['rule']}",
            "table": "rule_table",
            "rule": row["rule"],
            "ways": ["rest_preview"],
            "expect": {"min_level": row["level"]},
        }
        for row in plan["rule_table"]
        if "level" in row
    ]


def missing_attribute_cases(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """One case per row of ``missing_attribute`` and kind of caller.

    Each case holds the answer and the rule of the plan's cell, and the
    level in force of the row. A package row also holds the level the
    package registered: a preview shows that one as ``safety_level``.
    """
    cases = []
    for row in plan["missing_attribute"]["rows"]:
        for caller in (c["id"] for c in plan["callers"]):
            cell = row.get(caller) or {}
            answer, rule = cell.get("answer"), cell.get("rule")
            if not isinstance(answer, str) or not answer or not isinstance(rule, str) or not rule:
                raise ValueError(
                    f"the plan's row {row.get('id')} of missing_attribute has no answer "
                    f"and rule for {caller}"
                )
            expect = {
                "answer": answer,
                "rule": rule,
                "caller_kind": caller,
                "level": row["level"],
            }
            if "registered" in row:
                expect["registered"] = row["registered"]
            cases.append(
                {
                    "id": f"missing_attribute:{row['id']}:{caller}",
                    "table": "missing_attribute",
                    "row": row["id"],
                    "caller": caller,
                    "cover": "none",
                    "ways": WAYS[caller],
                    "expect": expect,
                }
            )
    return cases


def _preview_expect(plan: dict[str, Any], level: str) -> dict[str, Any]:
    """What an admin's preview shows at *level*: the level, the answer and its rule."""
    row = next((r for r in plan["default_policy"] if r["level"] == level), None)
    if row is None:
        raise ValueError(f"the plan's default policy has no row for the level {level}")
    answer = _answer_of(row, PREVIEW_CALLER)
    return {
        "level": level,
        "answer": answer,
        "rule": _rule_of(level, PREVIEW_CALLER, answer),
    }


def high_risk_cases(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """One case per rule of ``high_risk``: an operation that the rule reaches gets its level.

    ``marked_target`` says whether the operation must run on a target with
    the mark "high risk" (:data:`HIGH_RISK_MARK`). A rule that is not known,
    or that raises to a level the plan does not have, stops the generator.
    """
    cases = []
    for row in plan["high_risk"]["rules"]:
        rule, level = row.get("id"), row.get("raises_to")
        if rule not in HIGH_RISK_MARK:
            raise ValueError(
                f"the plan's table high_risk has a rule the generator does not know: {rule}"
            )
        if level not in plan["levels"]:
            raise ValueError(f"the plan's rule {rule} of high_risk raises to no known level")
        cases.append(
            {
                "id": f"high_risk:{rule}",
                "table": "high_risk",
                "rule": rule,
                "marked_target": HIGH_RISK_MARK[rule],
                "ways": ["rest_preview"],
                "expect": _preview_expect(plan, level),
            }
        )
    return cases


def imported_level_cases(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """One case per cell of ``imported_level``: the stored level and the level the facts give.

    Each row must have one cell for each level of the plan, and no other
    cell; else the generator stops. ``registered`` is the stored level: a
    preview shows it as ``safety_level``.
    """
    levels = list(plan["levels"])
    cases = []
    for row in plan["imported_level"]["rows"]:
        stored = row.get("stored")
        cells = {key: value for key, value in row.items() if key != "stored"}
        if set(cells) != set(levels):
            raise ValueError(
                f"the plan's row of imported_level for the stored level {stored} "
                "does not have one cell for each level"
            )
        for facts in levels:
            level = cells[facts]
            if not isinstance(level, str) or not level:
                raise ValueError(
                    f"the plan has no level for an imported operation stored as {stored} "
                    f"whose facts give {facts}"
                )
            cases.append(
                {
                    "id": f"imported_level:{stored}:{facts}",
                    "table": "imported_level",
                    "stored": stored,
                    "facts": facts,
                    "ways": ["rest_preview"],
                    "expect": {**_preview_expect(plan, level), "registered": stored},
                }
            )
    return cases


def preview_may_be_unavailable(plan: dict[str, Any]) -> dict[str, bool]:
    """For each level: may its preview answer ``unavailable``?

    Yes, unless the level's row of the default policy says ``preview: true``.
    A preview that is ``unavailable`` still shows the level and the answer.
    """
    return {row["level"]: row.get("preview") is not True for row in plan["default_policy"]}


def generate(plan: dict[str, Any]) -> dict[str, Any]:
    """All cases of *plan*, with the levels in order, lowest first."""
    cases = (
        default_policy_cases(plan)
        + hard_limit_cases(plan)
        + approve_cases(plan)
        + rule_table_cases(plan)
        + missing_attribute_cases(plan)
        + high_risk_cases(plan)
        + imported_level_cases(plan)
    )
    return {
        "levels": list(plan["levels"]),
        "preview_may_be_unavailable": preview_may_be_unavailable(plan),
        "cases": cases,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--plan", type=Path, default=PLAN, help="the plan's data file")
    parser.add_argument("--out", type=Path, help="write the cases here (default: print them)")
    args = parser.parse_args(argv)
    try:
        text = json.dumps(generate(load_plan(args.plan)), indent=2) + "\n"
    except ValueError as exc:
        print(f"policy_plan_cases: {exc}", file=sys.stderr)
        return 2
    if args.out is None:
        sys.stdout.write(text)
    else:
        args.out.write_text(text, encoding="utf-8")
        print(f"wrote {len(json.loads(text)['cases'])} cases to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
