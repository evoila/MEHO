# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests of the policy plan's case generator and of its runner.

The generator runs on the real data file of the plan. The runner runs
against a made-up install (``policy_plan_e2e_fixture``) that answers as a
build that equals the plan; each test breaks one thing. No real install is
contacted and no secret is used.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import re
import socket
import sys
import tempfile
import unittest
import unittest.mock
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acceptance"))

import policy_plan_cases as cases_module
import policy_plan_covers as covers_module
import policy_plan_e2e as runner_module
from policy_plan_e2e_fixture import (
    CLIENT_ID,
    FAKE_MISSING,
    HIGH_RISK_OPS,
    IMPORTED_OPS,
    LEVEL_OPS,
    LOGINS,
    MISSING_OPS,
    PLAN,
    REFRESH,
    SECRET,
    TARGET,
    TENANT,
    TOKEN_PATH,
    TOKENS,
    FakeInstall,
    grant,
    imported_level,
    make_ca,
    stand_in_env,
    stand_in_text,
    with_covers,
    with_raised,
    with_renewal,
    write_cli,
)
from policy_plan_install import (
    Hider,
    Install,
    Key,
    Renewal,
    RenewalError,
    SecretLeftError,
    _fault,
    _open,
)
from policy_plan_standin import CALLER_KEYS, RETIRED_RULES, StandInError, load_stand_in

EXAMPLE = cases_module.ROOT / "scripts/acceptance/policy-plan-e2e.example.yaml"

GUIDE = cases_module.ROOT / "docs/acceptance/policy-plan-e2e.md"

#: The results of a line that ran on the install.
RAN = ("pass", "fail")

CAUTION_SERVICE = "default_policy:caution:service_agent"


def example_policy_texts() -> list[str]:
    """The install's and the tenant's policy file that the example shows in its comments."""
    text = EXAMPLE.read_text(encoding="utf-8")
    parts = re.findall(
        r"(?m)^ *# The (?:install|tenant)'s policy file:\n((?: *# {3}.*\n)+)", text
    )
    return [re.sub(r"(?m)^ *# {3}", "", part) for part in parts]


def guide_policy_texts() -> list[str]:
    """The install's and the tenant's policy file that the guide shows."""
    text = GUIDE.read_text(encoding="utf-8")
    return re.findall(
        r"The (?:install|tenant)'s policy file:\s*```yaml\n(.*?)```", text, re.S
    )


def example_policy_files() -> list[dict[str, Any]]:
    import yaml

    return [yaml.safe_load(text) for text in example_policy_texts()]


def _cells(plan: dict[str, Any]) -> set[str]:
    """Every cell of the seven tables, read straight from the data file."""
    cells = {
        f"default_policy:{row['level']}:{caller['id']}"
        for row in plan["default_policy"]
        for caller in plan["callers"]
    }
    limit = plan["hard_limit"]
    cells |= {
        f"hard_limit:{limit['level']}:{caller}:{cover}"
        for caller in limit["callers"]
        for cover in cases_module.HARD_LIMIT_COVERS[caller]
    }
    cells |= {
        f"approve:{row['role']}:{row['level']}:{relation['id']}"
        for row in plan["approve"]
        for relation in plan["relations"]
    }
    cells |= {
        f"rule_table:{row['rule']}" for row in plan["rule_table"] if "level" in row
    }
    cells |= {
        f"missing_attribute:{row['id']}:{caller['id']}"
        for row in plan["missing_attribute"]["rows"]
        for caller in plan["callers"]
    }
    cells |= {f"high_risk:{row['id']}" for row in plan["high_risk"]["rules"]}
    cells |= {
        f"imported_level:{row['stored']}:{column}"
        for row in plan["imported_level"]["rows"]
        for column in row
        if column != "stored"
    }
    return cells


#: The seven tables of the data file that the generator reads.
TABLES = (
    "default_policy",
    "hard_limit",
    "approve",
    "rule_table",
    "missing_attribute",
    "high_risk",
    "imported_level",
)


def _one_more_imported_level(plan: dict[str, Any], level: str) -> None:
    """Give the table ``imported_level`` of *plan* a column and a row for the new *level*."""
    rows = plan["imported_level"]["rows"]
    for row in rows:
        row[level] = level
    rows.append({"stored": level, **dict.fromkeys(plan["levels"], level)})


def _cover_cell(line: dict[str, Any]) -> bool:
    """Whether *line* is of an agent-rule or a standing-grant case."""
    return bool(line["cell"].endswith((":agent_rule", ":standing_grant")))


def _no_params(data: dict[str, Any]) -> None:
    """An edit of the stand-in file: no operation takes parameters, so explain can ask each call."""
    for op in data["levels"].values():
        op["params"] = {}


def _waits(lines: list[dict[str, Any]], way: str) -> list[dict[str, Any]]:
    """The lines of *way* of a default-policy or hard-limit case with no cover that must wait."""
    return [
        x
        for x in lines
        if x["way"] == way
        and x["cell"].startswith(("default_policy:", "hard_limit:"))
        and x["expected"]["answer"] == "wait"
        and not _cover_cell(x)
    ]


class GeneratorTest(unittest.TestCase):
    def test_one_case_for_each_cell_of_the_real_data_file(self) -> None:
        cases = cases_module.generate(PLAN)["cases"]
        ids = [case["id"] for case in cases]
        self.assertEqual(len(ids), len(set(ids)), "a cell has two cases")
        self.assertEqual(set(ids), _cells(PLAN))
        self.assertEqual(len(cases), len(_cells(PLAN)))

    def test_one_more_level_gives_more_cases(self) -> None:
        plan = copy.deepcopy(PLAN)
        plan["levels"].append("extreme")
        plan["default_policy"].append(
            {
                "level": "extreme",
                **{c["id"]: {"answer": "wait"} for c in plan["callers"]},
            }
        )
        for role in plan["roles"]:
            plan["approve"].append(
                {
                    "role": role,
                    "level": "extreme",
                    **{r["id"]: "no" for r in plan["relations"]},
                }
            )
        _one_more_imported_level(plan, "extreme")
        before = len(cases_module.generate(PLAN)["cases"])
        after = cases_module.generate(plan)["cases"]
        self.assertGreater(len(after), before)
        self.assertEqual(len(after), len(_cells(plan)))
        extreme = next(c for c in after if c["id"] == "default_policy:extreme:person")
        self.assertEqual(
            (extreme["expect"]["answer"], extreme["expect"]["rule"]), ("wait", None)
        )
        ids = {c["id"] for c in after}
        self.assertIn("imported_level:safe:extreme", ids)
        self.assertIn("imported_level:extreme:safe", ids)

    def test_the_cell_check_covers_each_of_the_seven_tables(self) -> None:
        # The check of test_one_case_for_each_cell_of_the_real_data_file fails
        # when the cases of any one table are missing.
        cases = cases_module.generate(PLAN)["cases"]
        self.assertEqual({case["table"] for case in cases}, set(TABLES))
        for table in TABLES:
            with self.subTest(table=table):
                ids = {case["id"] for case in cases if case["table"] != table}
                missing = _cells(PLAN) - ids
                self.assertTrue(missing)
                self.assertTrue(
                    all(cell.startswith(f"{table}:") for cell in missing), missing
                )

    def test_each_cell_of_the_imported_level_table_has_one_case(self) -> None:
        cases = {c["id"]: c for c in cases_module.generate(PLAN)["cases"]}
        rows = PLAN["imported_level"]["rows"]
        self.assertEqual(
            sum(1 for c in cases.values() if c["table"] == "imported_level"), 16
        )
        for row in rows:
            for facts in PLAN["levels"]:
                case = cases[f"imported_level:{row['stored']}:{facts}"]
                level = row[facts]
                # An admin's preview: a personal agent's answer at that level.
                answer = "run" if level == "safe" else "wait"
                self.assertEqual(case["expect"]["level"], level)
                self.assertEqual(case["expect"]["registered"], row["stored"])
                self.assertEqual(case["expect"]["answer"], answer)
                self.assertEqual(
                    (case["stored"], case["facts"]), (row["stored"], facts)
                )
                self.assertEqual(case["ways"], ["rest_preview"])

    def test_a_changed_cell_of_the_imported_level_table_changes_its_case(self) -> None:
        plan = copy.deepcopy(PLAN)
        row = next(r for r in plan["imported_level"]["rows"] if r["stored"] == "safe")
        row["caution"] = "dangerous"
        cases = {c["id"]: c for c in cases_module.generate(plan)["cases"]}
        self.assertEqual(
            cases["imported_level:safe:caution"]["expect"],
            {
                "level": "dangerous",
                "answer": "wait",
                "rule": "model:waits_for_person",
                "registered": "safe",
            },
        )
        before = {c["id"]: c for c in cases_module.generate(PLAN)["cases"]}
        changed = [cell for cell, case in cases.items() if case != before[cell]]
        self.assertEqual(changed, ["imported_level:safe:caution"])

    def test_an_imported_level_row_without_a_cell_or_with_one_too_many_stops(
        self,
    ) -> None:
        def remove(row: dict[str, Any]) -> None:
            del row["dangerous"]

        def add(row: dict[str, Any]) -> None:
            row["extreme"] = "destructive"

        def empty(row: dict[str, Any]) -> None:
            row["dangerous"] = None

        for change, message in (
            (remove, "stored level caution does not have one cell for each level"),
            (add, "stored level caution does not have one cell for each level"),
            (
                empty,
                "no level for an imported operation stored as caution whose facts give",
            ),
        ):
            with self.subTest(change=change.__name__):
                plan = copy.deepcopy(PLAN)
                change(
                    next(
                        r
                        for r in plan["imported_level"]["rows"]
                        if r["stored"] == "caution"
                    )
                )
                with self.assertRaisesRegex(ValueError, message):
                    cases_module.generate(plan)

    def test_each_rule_of_the_high_risk_table_has_one_case(self) -> None:
        cases = {c["id"]: c for c in cases_module.generate(PLAN)["cases"]}
        found = {cell: c for cell, c in cases.items() if c["table"] == "high_risk"}
        self.assertEqual(
            set(found), {"high_risk:high_risk_target", "high_risk:inside_meho"}
        )
        self.assertTrue(found["high_risk:high_risk_target"]["marked_target"])
        self.assertFalse(found["high_risk:inside_meho"]["marked_target"])
        for case in found.values():
            self.assertEqual(case["ways"], ["rest_preview"])
            self.assertEqual(
                case["expect"],
                {
                    "level": "destructive",
                    "answer": "wait",
                    "rule": "model:destructive_waits",
                },
            )

    def test_a_high_risk_rule_the_generator_does_not_know_stops(self) -> None:
        for change, message in (
            (
                {"id": "another_rule"},
                "a rule the generator does not know: another_rule",
            ),
            ({"id": None}, "a rule the generator does not know: None"),
            ({"raises_to": "extreme"}, "raises to no known level"),
            ({"raises_to": None}, "raises to no known level"),
        ):
            with self.subTest(change=change):
                plan = copy.deepcopy(PLAN)
                plan["high_risk"]["rules"][0].update(change)
                with self.assertRaisesRegex(ValueError, message):
                    cases_module.generate(plan)

    def test_a_changed_cell_keeps_its_case_and_a_missing_answer_stops(self) -> None:
        plan = copy.deepcopy(PLAN)
        row = next(r for r in plan["default_policy"] if r["level"] == "caution")
        row["personal_agent"]["answer"] = "run"
        row["person"]["answer"] = "wait"
        cases = {c["id"]: c for c in cases_module.generate(plan)["cases"]}
        expect = cases["default_policy:caution:personal_agent"]["expect"]
        self.assertEqual(
            (expect["answer"], expect["rule"]), ("run", "model:agent_cell_runs")
        )
        expect = cases["default_policy:caution:person"]["expect"]
        self.assertEqual((expect["answer"], expect["rule"]), ("wait", None))
        del row["service_agent"]
        with self.assertRaisesRegex(
            ValueError, "no answer for service_agent at caution"
        ):
            cases_module.generate(plan)

    def test_every_expected_answer_comes_from_the_data_file(self) -> None:
        cases = {c["id"]: c for c in cases_module.generate(PLAN)["cases"]}
        for row in PLAN["default_policy"]:
            for caller in PLAN["callers"]:
                case = cases[f"default_policy:{row['level']}:{caller['id']}"]
                self.assertEqual(case["expect"]["answer"], row[caller["id"]]["answer"])
        for row in PLAN["approve"]:
            for relation in PLAN["relations"]:
                case = cases[f"approve:{row['role']}:{row['level']}:{relation['id']}"]
                self.assertEqual(
                    case["expect"]["may_approve"], row[relation["id"]] == "yes"
                )

    def test_an_agent_rule_case_says_its_proof_from_the_data_file(self) -> None:
        cases = {c["id"]: c for c in cases_module.generate(PLAN)["cases"]}
        proof = cases["hard_limit:destructive:service_agent:agent_rule"]["proof"]
        self.assertEqual(
            proof,
            {
                "answer": "run",
                "rule": "model:agent_cell_runs",
                "levels": ["caution", "dangerous"],
            },
        )
        self.assertNotIn(
            "proof", cases["hard_limit:destructive:service_agent:standing_grant"]
        )
        plan = copy.deepcopy(PLAN)
        row = next(r for r in plan["default_policy"] if r["level"] == "dangerous")
        del row["service_agent"]["admin_may_change"]
        cases = {c["id"]: c for c in cases_module.generate(plan)["cases"]}
        proof = cases["hard_limit:destructive:service_agent:agent_rule"]["proof"]
        self.assertEqual(proof["levels"], ["caution"])

    def test_the_cases_say_which_requests_can_never_wait(self) -> None:
        cases = cases_module.generate(PLAN)["cases"]
        request = {
            c["id"]: c["expect"]["request"] for c in cases if c["table"] == "approve"
        }
        never = {cell for cell, value in request.items() if value != "waits"}
        self.assertEqual(len(never), 33)
        # The cases of the high-risk raise and of the level of an imported
        # operation are previews: they never run either.
        imported = [c for c in cases if c["table"] in ("high_risk", "imported_level")]
        self.assertEqual(len(cases) - len(never) - len(imported), 90)
        reader = {
            cell for cell, value in request.items() if value == "reader_never_waits"
        }
        self.assertEqual(
            reader,
            {
                f"approve:Reader:{row['level']}:{relation}"
                for row in PLAN["default_policy"]
                for relation in ("own", "own_agent")
            },
        )
        # Every other such cell: the plan lets each caller of its request run.
        kinds = {
            "own": ["person"],
            "other_person": ["person"],
            "own_agent": ["personal_agent"],
            "any_agent": ["personal_agent", "service_agent"],
            "unknown_requester": ["personal_agent", "service_agent"],
        }
        answers = {row["level"]: row for row in PLAN["default_policy"]}
        for cell, value in request.items():
            _, _, level, relation = cell.split(":")
            runs = all(
                answers[level][kind]["answer"] == "run" for kind in kinds[relation]
            )
            if cell not in reader:
                self.assertEqual(value, "runs_at_once" if runs else "waits", cell)

    def test_a_changed_cell_of_the_default_policy_changes_which_requests_wait(
        self,
    ) -> None:
        plan = copy.deepcopy(PLAN)
        row = next(r for r in plan["default_policy"] if r["level"] == "caution")
        row["person"]["answer"] = "wait"
        cases = {c["id"]: c for c in cases_module.generate(plan)["cases"]}
        self.assertEqual(
            cases["approve:Operator:caution:other_person"]["expect"]["request"], "waits"
        )
        self.assertEqual(
            cases["approve:Reader:caution:own"]["expect"]["request"],
            "reader_never_waits",
        )

    def test_a_rule_of_a_fact_that_is_not_declared_has_no_rule_table_case(self) -> None:
        cases = cases_module.generate(PLAN)["cases"]
        rules = [c["rule"] for c in cases if c["table"] == "rule_table"]
        self.assertEqual(len(rules), 10)
        self.assertFalse([rule for rule in rules if rule.endswith("_not_declared")])
        not_declared = [
            r for r in PLAN["rule_table"] if r["rule"].endswith("_not_declared")
        ]
        self.assertEqual(len(not_declared), 6)
        self.assertFalse([row["rule"] for row in not_declared if "level" in row])

    def test_each_row_of_missing_attribute_has_one_case_per_kind_of_caller(
        self,
    ) -> None:
        cases = {
            c["id"]: c
            for c in cases_module.generate(PLAN)["cases"]
            if c["table"] == "missing_attribute"
        }
        rows = PLAN["missing_attribute"]["rows"]
        self.assertEqual(len(cases), 15)
        self.assertEqual(len(rows), 5)
        for row in rows:
            for caller in ("person", "personal_agent", "service_agent"):
                case = cases[f"missing_attribute:{row['id']}:{caller}"]
                expect = {
                    "answer": row[caller]["answer"],
                    "rule": row[caller]["rule"],
                    "caller_kind": caller,
                    "level": row["level"],
                }
                if row["kind"] == "package":
                    expect["registered"] = row["registered"]
                self.assertEqual(case["expect"], expect, case["id"])
                self.assertEqual((case["row"], case["caller"]), (row["id"], caller))
                self.assertEqual(case["cover"], "none")
                self.assertEqual(case["ways"], cases_module.WAYS[caller])
        # The answers of the fake install are written by hand, not read from the plan.
        self.assertEqual(sorted(FAKE_MISSING), sorted(row["id"] for row in rows))

    def test_a_changed_cell_of_missing_attribute_changes_its_case(self) -> None:
        plan = copy.deepcopy(PLAN)
        row = next(
            r for r in plan["missing_attribute"]["rows"] if r["id"] == "package_caution"
        )
        row["level"] = "dangerous"
        row["person"] = {"answer": "wait", "rule": "model:waits_for_person"}
        cases = {c["id"]: c for c in cases_module.generate(plan)["cases"]}
        self.assertEqual(
            cases["missing_attribute:package_caution:person"]["expect"],
            {
                "answer": "wait",
                "rule": "model:waits_for_person",
                "caller_kind": "person",
                "level": "dangerous",
                "registered": "caution",
            },
        )

    def test_a_missing_attribute_row_without_an_answer_or_a_rule_stops_the_generator(
        self,
    ) -> None:
        for key in ("answer", "rule"):
            with self.subTest(key=key):
                plan = copy.deepcopy(PLAN)
                del plan["missing_attribute"]["rows"][0]["service_agent"][key]
                with self.assertRaisesRegex(
                    ValueError, "package_caution_marked .* service_agent"
                ):
                    cases_module.generate(plan)

    def test_the_command_writes_json(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "cases.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cases_module.main(["--out", str(out)]), 0)
            self.assertEqual(
                len(json.loads(out.read_text())["cases"]), len(_cells(PLAN))
            )


class ExampleStandInTest(unittest.TestCase):
    def test_the_example_stand_in_file_reads(self) -> None:
        cases = cases_module.generate(PLAN)
        rules = [c["rule"] for c in cases["cases"] if c["table"] == "rule_table"]
        names = [
            "PPE_ADMIN_TOKEN",
            "PPE_OPERATOR_TOKEN",
            "PPE_READER_TOKEN",
            "PPE_PLATFORM_ADMIN_TOKEN",
            "PPE_AGENT_TOKEN",
            "PPE_LONE_AGENT_TOKEN",
            "PPE_SERVICE_TOKEN",
        ]
        env = {name: f"value-{i}" for i, name in enumerate(names)}
        rows = [row["id"] for row in PLAN["missing_attribute"]["rows"]]
        high_risk = [c["rule"] for c in cases["cases"] if c["table"] == "high_risk"]
        imported = [
            f"{c['stored']}:{c['facts']}"
            for c in cases["cases"]
            if c["table"] == "imported_level"
        ]
        found = load_stand_in(
            EXAMPLE, env, Hider(), cases["levels"], rules, rows, high_risk, imported
        )
        self.assertEqual(set(found.levels), set(PLAN["levels"]))
        self.assertEqual(list(found.high_risk), ["high_risk_target"])
        self.assertEqual(
            list(found.imported_level), ["safe:dangerous", "dangerous:safe"]
        )
        # The example names an operation for four of the five rows.
        self.assertEqual(
            list(found.missing_attribute),
            [
                "package_caution_marked",
                "package_caution",
                "package_safe",
                "import_no_preview",
            ],
        )
        self.assertFalse(
            [op.op_id for op in found.missing_attribute.values() if op.params]
        )
        self.assertEqual(found.callers["person"].name, "operator")
        self.assertTrue(all(op.may_run for op in found.levels.values()))
        self.assertEqual(set(found.callers), set(CALLER_KEYS))
        self.assertEqual(found.requesters["unknown_requester"].name, "lone-agent")
        self.assertEqual(found.callers["service_agent_with_grant"].kind, "service")

    def test_each_policy_file_of_the_guide_and_the_example_starts_with_its_format(
        self,
    ) -> None:
        # MEHO's policy file reader refuses a file without ``policy: v1``.
        guide = guide_policy_texts()
        self.assertEqual(len(guide), 2)
        self.assertEqual(example_policy_texts(), guide)
        for text in guide:
            self.assertTrue(text.startswith("policy: v1\n"), text)

    def test_the_install_address_must_be_https_or_loopback(self) -> None:
        env = {"T": "value"}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "stand-in.yaml"
            for url, good in (
                ("https://meho.example.test", True),
                ("http://127.0.0.1:8000", True),
                ("http://localhost:8000", True),
                ("http://meho.example.test", False),
                ("ftp://meho.example.test", False),
                # An address with a user name and a password in it, made at run time.
                ("https://" + ":".join(("user", "word")) + "@meho.example.test", False),
            ):
                data = {
                    "install": url,
                    "admin": "a",
                    "logins": {
                        "a": {"kind": "person", "role": "Admin", "token_env": "T"}
                    },
                }
                path.write_text(json.dumps(data), encoding="utf-8")
                if good:
                    load_stand_in(path, env, Hider(), list(PLAN["levels"]), [])
                else:
                    with self.assertRaisesRegex(StandInError, "install:"):
                        load_stand_in(path, env, Hider(), list(PLAN["levels"]), [])


class HiderTest(unittest.TestCase):
    def test_a_secret_in_any_form_that_json_writes_is_refused(self) -> None:
        hider = Hider()
        hider.add(SECRET)
        value = {"note": f"echo: {SECRET}", "list": [SECRET]}
        text = json.dumps(hider.hide(value))
        self.assertEqual(hider.safe(text), text)
        self.assertEqual(hider.safe(SECRET), "***")
        for left in (json.dumps(value), json.dumps(value, ensure_ascii=False)):
            with self.assertRaises(SecretLeftError):
                hider.safe(left)


class RedirectTest(unittest.TestCase):
    def test_no_call_follows_a_redirect(self) -> None:
        with FakeInstall() as install, FakeInstall() as elsewhere:
            client = Install(install.url, Hider(), "run-1")
            for code in (301, 302, 303, 307, 308):
                install.redirect = (code, f"{elsewhere.url}/api/v1/health")
                for method, body in (("GET", None), ("POST", {})):
                    reply = client.rest(method, "/api/v1/health", TOKENS["admin"], body)
                    self.assertEqual(reply.code, code)
            self.assertEqual(elsewhere.log, [])


class McpSessionTest(unittest.TestCase):
    """A session is kept only when MEHO answered each step of its start."""

    timed_out = "the connection timed out after 30 seconds"

    def _run(
        self, fail: str, answer: tuple[Any, ...]
    ) -> tuple[Install, list[str], Any]:
        """Two calls; the first *fail* step of the first call gets *answer*."""
        methods: list[str] = []
        real_open = _open

        def spy(request: Any, ca_file: str | None = None) -> Any:
            method = json.loads(request.data)["method"]
            methods.append(method)
            if method == fail and methods.count(fail) == 1:
                return answer
            return real_open(request, ca_file)

        with FakeInstall() as install:
            client = Install(install.url, Hider(), "run-1")
            with unittest.mock.patch("policy_plan_install._open", spy):
                first = client.mcp(TOKENS["admin"], "preview_operation", {}, "ref-1")
                sent = list(methods)
                self.assertEqual(len(client._sessions), 0)
                reply = client.mcp(TOKENS["admin"], "preview_operation", {}, "ref-2")
                self.assertEqual((reply.code, reply.error), (200, ""))
                start = ["initialize", "notifications/initialized", "tools/call"]
                self.assertEqual(methods[len(sent) :], start)
                self.assertEqual(list(client._sessions.values()), ["s-1"])
        return client, sent, first

    def test_a_failed_start_is_told_and_the_next_call_starts_a_session(self) -> None:
        _, sent, reply = self._run("initialize", (0, {}, b"", self.timed_out))
        self.assertEqual((reply.code, reply.error), (0, self.timed_out))
        self.assertEqual(sent, ["initialize"])

    def test_an_mcp_error_at_the_start_is_told_and_no_session_is_kept(self) -> None:
        note = "busy-" + uuid.uuid4().hex
        error = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": note}}
        answer = (
            200,
            {"Content-Type": "application/json"},
            json.dumps(error).encode(),
            "",
        )
        _, sent, reply = self._run("initialize", answer)
        problem = str(runner_module._preview_problem(reply, {}))
        self.assertIn("the MCP session did not start: JSON-RPC error -32000", problem)
        self.assertNotIn(note, problem)
        self.assertEqual(sent, ["initialize"])

    def test_a_failed_initialized_notice_is_told_and_no_tool_call_goes_out(
        self,
    ) -> None:
        _, sent, reply = self._run(
            "notifications/initialized", (0, {}, b"", self.timed_out)
        )
        problem = str(runner_module._preview_problem(reply, {}))
        self.assertIn(f"no HTTP answer: {self.timed_out}", problem)
        self.assertEqual(sent, ["initialize", "notifications/initialized"])


def _summary_counts(test: unittest.TestCase, text: str) -> tuple[int, ...]:
    """Cells, ran and equal, ran and different, proven, not covered, differs: from the summary."""
    found = re.search(
        r"cells: (\d+); ran and equal: (\d+); ran and different: (\d+); "
        r"proven by test: (\d+); not covered: (\d+) \(of these, differs from the test: (\d+)\)",
        text,
    )
    test.assertIsNotNone(found, text)
    assert found is not None
    return tuple(int(n) for n in found.groups())


class _RunsTheRunner:
    """What a test class needs to run the runner on the made-up install."""

    folder: Path
    install: FakeInstall
    cases: Path
    cli: Path

    def run_runner(
        self, *, edit: Any = None
    ) -> tuple[int, str, str, list[dict[str, Any]]]:
        data = json.loads(stand_in_text(self.install.url, str(self.cli)))
        if edit is not None:
            edit(data)
        stand_in = self.folder / "stand-in.yaml"
        stand_in.write_text(json.dumps(data), encoding="utf-8")
        out = self.folder / "results.jsonl"
        stdout, stderr = io.StringIO(), io.StringIO()

        argv = [
            "--cases",
            str(self.cases),
            "--stand-in",
            str(stand_in),
            "--out",
            str(out),
        ]
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = runner_module.main(argv, env=stand_in_env())
        lines = []
        if out.exists():
            lines = [json.loads(x) for x in out.read_text().splitlines()]
        return code, stdout.getvalue(), stderr.getvalue(), lines


class RunnerTest(_RunsTheRunner, unittest.TestCase):
    def setUp(self) -> None:
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.install = self.enterContext(FakeInstall())
        self.cases = self.folder / "cases.json"
        self.cases.write_text(json.dumps(cases_module.generate(PLAN)), encoding="utf-8")
        self.cli = write_cli(self.folder)

    def test_all_cases_pass_on_a_build_that_equals_the_plan(self) -> None:
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 0, text)
        self.assertNotIn("[FAIL]", text)
        self.assertFalse([x for x in lines if x["result"] == "fail"])
        ways = {x["way"] for x in lines if x["result"] == "pass"}
        for way in (
            "rest",
            "mcp_call",
            "mcp_preview",
            "explain",
            "approval_read",
            "rest_preview",
        ):
            self.assertIn(way, ways)
        # Each line names its cell, its way, what was expected and what came.
        for line in lines:
            self.assertEqual(
                set(line),
                {"cell", "way", "expected", "got", "result", "audit_id", "note"},
            )
        rest = [x for x in lines if x["way"] == "rest" and x["result"] == "pass"]
        self.assertTrue(all(x["audit_id"] for x in rest))

    def test_no_request_of_the_run_waits_at_the_end(self) -> None:
        code, text, _, _ = self.run_runner()
        self.assertEqual(code, 0, text)
        self.assertTrue(self.install.requests)
        for request in self.install.requests.values():
            self.assertEqual(request["status"], "rejected")
            self.assertIn("policy-plan-e2e-", request["reason"])
        self.assertIn("may still wait: 0", text)

    def test_a_wrong_answer_gives_one_fail_line_with_its_audit_row(self) -> None:
        self.install.wrong_rest_answer = ("dangerous", "personal_agent")
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        failed = [x for x in lines if x["result"] == "fail"]
        self.assertEqual(len(failed), 1, failed)
        self.assertEqual(failed[0]["cell"], "default_policy:dangerous:personal_agent")
        self.assertEqual(failed[0]["way"], "rest")
        self.assertEqual(failed[0]["got"]["answer"], "run")
        self.assertIn(failed[0]["audit_id"], self.install.rows)
        fail_lines = [x for x in text.splitlines() if x.startswith("[FAIL]")]
        self.assertEqual(len(fail_lines), 1)
        self.assertIn(failed[0]["audit_id"], fail_lines[0])

    def test_a_stand_in_level_is_the_registered_level_of_its_preview(self) -> None:
        # The preview shows each level operation as registered at safe.
        self.install.override = {"preview": {"registered_level": "safe"}}
        _, _, _, lines = self.run_runner()
        for level in ("caution", "dangerous", "destructive"):
            line = next(
                x for x in lines if x["cell"] == f"approve:Admin:{level}:any_agent"
            )
            self.assertEqual(line["result"], "not covered")
            self.assertIn(f"for {level} has the level safe here", line["note"])
        self.assertFalse([x for x in lines if "for safe has the level" in x["note"]])

    def test_a_stand_in_preview_with_no_registered_level_fails_never_not_covered(
        self,
    ) -> None:
        for value in (None, "", 7, ["caution"], "extreme"):
            with self.subTest(value=value):
                self.install.override = {"preview": {"registered_level": value}}
                code, _, _, lines = self.run_runner()
                self.assertEqual(code, 1)
                line = next(
                    x for x in lines if x["cell"] == "approve:Admin:caution:any_agent"
                )
                self.assertEqual(line["result"], "fail")
                self.assertIn(
                    "for caution: the preview gave no registered level (", line["note"]
                )
                self.assertFalse([x for x in lines if "has the level" in x["note"]])

    def test_a_missing_stand_in_is_not_covered_never_passed(self) -> None:
        def drop(data: dict[str, Any]) -> None:
            del data["levels"]["caution"]
            del data["rules"]["deletes"]

        code, text, _, lines = self.run_runner(edit=drop)
        self.assertEqual(code, 0, text)
        caution = [x for x in lines if x["cell"].startswith("default_policy:caution:")]
        self.assertTrue(caution)
        self.assertTrue(all(x["result"] == "not covered" for x in caution))
        rule = [x for x in lines if x["cell"] == "rule_table:deletes"]
        self.assertEqual([x["result"] for x in rule], ["not covered"])
        self.assertIn("names no operation for the rule deletes", rule[0]["note"])
        self.assertRegex(text, r"not covered: [1-9]")

    def test_a_rule_operation_without_a_level_fails(self) -> None:
        def unknown(data: dict[str, Any]) -> None:
            data["rules"]["deletes"]["op_id"] = "demo.unknown"

        code, _, _, lines = self.run_runner(edit=unknown)
        self.assertEqual(code, 1)
        rule = [x for x in lines if x["cell"] == "rule_table:deletes"]
        self.assertEqual([x["result"] for x in rule], ["fail"])
        self.assertIn(
            "the preview answered HTTP 200 with status error", rule[0]["note"]
        )

    def test_mcp_lines_read_an_answer_sent_as_events(self) -> None:
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 0, text)
        mcp = [x for x in lines if x["way"] in ("mcp_call", "mcp_preview")]
        mcp = [x for x in mcp if not _cover_cell(x)]
        self.assertTrue(mcp)
        self.assertTrue(all(x["result"] == "pass" for x in mcp))

    def test_the_console_way_is_not_covered_and_never_called(self) -> None:
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 0, text)
        console = [x for x in lines if x["way"] == "console"]
        console += [
            x
            for x in lines
            if x["cell"].startswith("approve:")
            and x["cell"].endswith((":own", ":other_person"))
            and x["expected"]["request"] == "waits"
        ]
        self.assertTrue(console)
        for line in console:
            self.assertEqual(line["result"], "not covered")
            self.assertEqual(line["note"], runner_module.CONSOLE_WAY)
        self.assertEqual(
            runner_module.CONSOLE_WAY, "not covered: the console way is Task #7715"
        )
        self.assertNotIn(
            "person", {r["caller_kind"] for r in self.install.rows.values()}
        )

    def test_it_refuses_an_install_that_is_not_a_test_install(self) -> None:
        self.install.health = {"status": "ok", "yolo_mode": "off"}
        code, _, err, lines = self.run_runner()
        self.assertEqual(code, 2)
        self.assertIn("not a test install", err)
        self.assertEqual(lines, [])
        self.assertEqual([x["path"] for x in self.install.log], ["/api/v1/health"])

    def test_an_old_sandbox_mode_field_does_not_make_a_test_install(self) -> None:
        for health in (
            {"status": "ok", "sandbox_mode": "on"},
            {"status": "ok", "sandbox_mode": "on", "yolo_mode": "off"},
            {"status": "ok", "sandbox_mode": "on", "yolo_mode": True},
        ):
            with self.subTest(health=health):
                self.install.health = health
                self.install.log.clear()
                code, _, err, lines = self.run_runner()
                self.assertEqual(code, 2)
                self.assertIn("not a test install", err)
                self.assertNotIn("sandbox_mode", err)
                self.assertEqual(lines, [])
                self.assertEqual(
                    [x["path"] for x in self.install.log], ["/api/v1/health"]
                )

    def test_no_token_or_password_appears_in_any_output(self) -> None:
        self.install.wrong_rest_answer = ("caution", "service_agent")
        self.install.echo = f"echo of {SECRET} and {TOKENS['agent']}"
        code, text, err, lines = self.run_runner()
        self.assertEqual(code, 1)
        written = (self.folder / "results.jsonl").read_text()
        self.assertTrue(any(x["result"] == "fail" for x in lines))
        for secret in [*TOKENS.values(), SECRET]:
            forms = {
                secret,
                json.dumps(secret)[1:-1],
                json.dumps(secret, ensure_ascii=False)[1:-1],
            }
            for output in (text, err, written, json.dumps(lines, ensure_ascii=False)):
                for form in forms:
                    self.assertNotIn(form, output)

    def test_a_redirect_at_the_start_sends_no_token_elsewhere(self) -> None:
        with FakeInstall() as elsewhere:
            self.install.redirect = (302, f"{elsewhere.url}/api/v1/health")
            code, _, err, lines = self.run_runner()
            self.assertEqual(elsewhere.log, [])
        self.assertEqual(code, 2)
        self.assertIn("HTTP 302", err)
        self.assertEqual(lines, [])

    def test_a_call_without_may_run_is_never_sent(self) -> None:
        def no_run(data: dict[str, Any]) -> None:
            del data["levels"]["dangerous"]["may_run"]

        code, text, _, lines = self.run_runner(edit=no_run)
        self.assertEqual(code, 0, text)
        self.assertNotIn(
            "demo.dangerous", {row["op_id"] for row in self.install.rows.values()}
        )
        calls = [
            x
            for x in lines
            if x["cell"].startswith("default_policy:dangerous:")
            and x["way"] in ("rest", "mcp_call")
        ]
        self.assertEqual({x["way"] for x in calls}, {"rest", "mcp_call"})
        self.assertTrue(all(x["result"] == "not covered" for x in calls))
        self.assertIn("does not let demo.dangerous run", calls[0]["note"])

    def test_a_missing_list_of_approvers_or_may_approve_fails(self) -> None:
        self.install.no_approvers = True
        self.install.no_may_approve = True
        code, _, _, lines = self.run_runner(edit=_no_params)
        self.assertEqual(code, 1)
        # A line of an operation that leaves out a fact does not compare who approves.
        waits = _waits(lines, "explain")
        self.assertTrue(waits)
        for line in waits:
            self.assertEqual(line["result"], "fail", line)
            self.assertIn("no list of who may approve", line["note"])
            self.assertNotIn("approvers", line["got"])
        reads = [x for x in lines if x["way"] == "approval_read" and x["result"] in RAN]
        self.assertTrue(reads)
        for x in reads:
            if x["got"].get("reason") != "insufficient_role":
                self.assertEqual(x["result"], "fail", x)

    def test_a_failed_preview_at_the_start_fails_its_level(self) -> None:
        self.install.preview_fails = {"admin"}
        code, _, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        level = [
            x
            for x in lines
            if x["cell"].startswith("default_policy:caution:")
            and x["way"] != "console"
            and x["note"] != runner_module.EXPLAIN_PARAMS
        ]
        self.assertTrue(level)
        self.assertTrue(all(x["result"] == "fail" for x in level))
        self.assertIn("answered HTTP 500", level[0]["note"])

    def test_a_failed_preview_before_a_call_fails_that_line(self) -> None:
        self.install.preview_fails = {"agent"}
        code, _, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        line = next(
            x
            for x in lines
            if x["cell"] == "default_policy:safe:service_agent" and x["way"] == "rest"
        )
        self.assertEqual(line["result"], "fail")
        self.assertIn("preview answered HTTP 500", line["note"])

    def test_a_preview_with_no_answer_after_the_first_checks_says_why(self) -> None:
        self.install.preview_drops = {"agent"}
        code, _, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        line = next(
            x
            for x in lines
            if x["cell"] == "default_policy:safe:service_agent" and x["way"] == "rest"
        )
        self.assertEqual(line["result"], "fail")
        self.assertIn(
            "the preview gave no HTTP answer: RemoteDisconnected", line["note"]
        )
        self.assertNotIn("HTTP 0", line["note"])
        self.assertNotIn("NoneType", line["note"])

    def test_a_call_with_no_answer_is_looked_up_never_rejected_and_left(self) -> None:
        self.install.no_reply = ("dangerous", "service_agent")
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        line = next(
            x
            for x in lines
            if x["cell"] == "default_policy:dangerous:service_agent"
            and x["way"] == "rest"
        )
        self.assertEqual(line["result"], "fail")
        # Its request came from no answer of the run: the run does not reject it.
        unanswered = [
            r
            for r in self.install.requests.values()
            if r["login"] == "agent"
            and r["level"] == "dangerous"
            and r["status"] == "pending"
        ]
        self.assertEqual(len(unanswered), 1)
        left = [
            x
            for x in text.splitlines()
            if x.startswith("[left]") and "login agent" in x
        ]
        self.assertEqual(len(left), 1, text)
        self.assertIn(f"check by hand: request {unanswered[0]['id']}", left[0])

    def test_a_reject_that_answers_409_is_not_counted_as_clean(self) -> None:
        self.install.approved_first = True
        code, text, _, _ = self.run_runner()
        self.assertEqual(code, 1)
        self.assertIn("requests of this run rejected at the end: 0", text)
        left = [x for x in text.splitlines() if x.startswith("[left]")]
        self.assertEqual(len(left), len(self.install.requests))
        self.assertIn("HTTP 409 approval_request_already_approved", left[0])

    def test_the_tenant_id_goes_with_every_call(self) -> None:
        def tenant(data: dict[str, Any]) -> None:
            data["tenant"] = "lab-test"

        self.install.tenants = {"reader": {TENANT, "another"}}
        code, text, _, _ = self.run_runner(edit=tenant)
        self.assertEqual(code, 0, text)
        sent = list(self.install.log)
        self.assertTrue(any(x["path"] == "/api/v1/policy/explain" for x in sent))
        # The named tenant is asked once; from then on every call sends its ID.
        self.assertEqual(sent[0]["tenant"], "lab-test")
        self.assertEqual({x["tenant"] for x in sent[1:]}, {TENANT})

    def test_without_a_named_tenant_the_admins_tenant_is_used(self) -> None:
        code, text, _, _ = self.run_runner()
        self.assertEqual(code, 0, text)
        sent = list(self.install.log)
        self.assertEqual({x["tenant"] for x in sent[1:]}, {TENANT})

    def test_an_admin_in_several_tenants_needs_the_tenant(self) -> None:
        self.install.tenants = {"admin": {TENANT, "another"}}
        code, _, err, lines = self.run_runner()
        self.assertEqual(code, 2)
        self.assertIn("names no tenant", err)
        self.assertEqual(lines, [])

    def test_a_login_of_another_tenant_stops_the_run_before_any_call(self) -> None:
        self.install.tenants = {"agent": {"another"}}
        code, _, err, lines = self.run_runner()
        self.assertEqual(code, 2)
        self.assertIn(f"the login agent cannot work in the tenant {TENANT}", err)
        self.assertEqual(lines, [])
        self.assertEqual({x["path"] for x in self.install.log}, {"/api/v1/health"})

    def test_a_structured_error_is_hidden_in_the_left_lines(self) -> None:
        self.install.reject_answer = (
            409,
            {"detail": {"message": "no", "echo": SECRET}},
        )
        code, text, err, _ = self.run_runner()
        self.assertEqual(code, 1)
        left = [x for x in text.splitlines() if x.startswith("[left]")]
        self.assertEqual(len(left), len(self.install.requests))
        self.assertIn("HTTP 409 (dict of length 2)", left[0])
        forms = {SECRET, repr(SECRET)[1:-1], json.dumps(SECRET)[1:-1]}
        forms.add(json.dumps(SECRET, ensure_ascii=False)[1:-1])
        for form in forms:
            self.assertNotIn(form, text + err)

    def test_one_broken_reject_answer_leaves_one_line_and_cleanup_goes_on(self) -> None:
        self.install.broken_reject_once = True
        code, text, _, _ = self.run_runner()
        self.assertEqual(code, 1)
        left = [x for x in text.splitlines() if x.startswith("[left]")]
        self.assertEqual(len(left), 1, text)
        self.assertIn("the reject gave no HTTP answer: IncompleteRead", left[0])
        self.assertNotIn("HTTP 0", left[0])
        rejected = [
            r for r in self.install.requests.values() if r["status"] == "rejected"
        ]
        self.assertEqual(len(rejected), len(self.install.requests) - 1)
        self.assertIn(f"rejected at the end: {len(rejected)}", text)

    def test_a_preview_that_is_not_ok_fails_and_sends_no_call(self) -> None:
        self.install.preview_status = {"demo.caution": "rate_limited"}
        code, _, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        self.assertNotIn(
            "demo.caution", {r["op_id"] for r in self.install.rows.values()}
        )
        caution = [
            x
            for x in lines
            if x["cell"].startswith("default_policy:caution:")
            and x["way"] != "console"
            and x["note"] != runner_module.EXPLAIN_PARAMS
        ]
        self.assertTrue(caution)
        self.assertTrue(all(x["result"] == "fail" for x in caution))
        self.assertIn("status rate_limited", caution[0]["note"])

    def test_a_login_that_may_not_read_approvals_may_not_approve(self) -> None:
        # No call is sent at caution, so no request waits there; MEHO refuses
        # the Reader every approvals read: it may approve nothing.
        def no_caution_call(data: dict[str, Any]) -> None:
            data["levels"]["caution"]["may_run"] = False

        code, text, _, lines = self.run_runner(edit=no_caution_call)
        self.assertEqual(code, 0, text)
        result = {x["cell"]: x for x in lines if x["way"] == "approval_read"}
        for cell in (
            "approve:Reader:caution:any_agent",
            "approve:Reader:caution:unknown_requester",
        ):
            line = result[cell]
            self.assertEqual(line["result"], "pass", line)
            self.assertEqual(
                line["got"], {"may_approve": False, "reason": "insufficient_role"}
            )
            self.assertIn("may not read approvals", line["note"])
        # A login that can read the list needs a request, and none waits here.
        admin = result["approve:Admin:caution:any_agent"]
        self.assertEqual(admin["result"], "not covered", admin)
        self.assertIn("not sent", admin["note"])
        # "Proven by test" and the console way are still decided first.
        self.assertEqual(
            result["approve:Reader:safe:own_agent"]["result"], "proven by test"
        )
        other = result["approve:Reader:dangerous:other_person"]
        self.assertEqual(other["note"], runner_module.CONSOLE_WAY)

    def test_a_failed_read_of_the_approvals_list_fails_the_line(self) -> None:
        # Only the list read of the Operator fails; a request can still be read.
        self.install.approvals_list_fails = {"operator"}
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 1, text)
        result = {x["cell"]: x for x in lines if x["way"] == "approval_read"}
        checked = [
            x
            for cell, x in result.items()
            if cell.startswith("approve:Operator:")
            and x["result"] not in ("proven by test", "not covered")
        ]
        self.assertTrue(checked)
        for line in checked:
            self.assertEqual(line["result"], "fail", line)
            # The detail of the answer is no known code: only its kind and length.
            self.assertEqual(
                line["note"],
                "reading the approvals list answered HTTP 503 (str of length 11)",
            )
            self.assertEqual(line["got"], {})
        self.assertIn(
            "approve:Operator:dangerous:any_agent", {x["cell"] for x in checked}
        )
        # The failed read is not kept: each line reads the list again.
        reads = [
            x
            for x in self.install.log
            if (x["path"], x["login"], x["method"])
            == ("/api/v1/approvals", "operator", "GET")
        ]
        self.assertEqual(len(reads), len(checked))
        # The other logins are checked as before.
        self.assertEqual(result["approve:Admin:dangerous:any_agent"]["result"], "pass")
        self.assertEqual(result["approve:Reader:dangerous:any_agent"]["result"], "pass")

    def test_the_approvals_list_is_read_once_for_a_login_with_a_clear_answer(
        self,
    ) -> None:
        code, text, _, _ = self.run_runner()
        self.assertEqual(code, 0, text)
        for login in ("reader", "operator", "platform"):
            reads = [
                x
                for x in self.install.log
                if (x["path"], x["login"], x["method"])
                == ("/api/v1/approvals", login, "GET")
            ]
            self.assertEqual(len(reads), 1, login)

    def test_a_request_that_can_never_wait_is_proven_by_test(self) -> None:
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 0, text)
        never = {
            c["id"]
            for c in cases_module.generate(PLAN)["cases"]
            if c["table"] == "approve" and c["expect"]["request"] != "waits"
        }
        proven = [x for x in lines if x["result"] == "proven by test"]
        self.assertEqual({x["cell"] for x in proven}, never)
        self.assertEqual(len(proven), 33)
        for line in proven:
            self.assertEqual(line["got"], {})
            self.assertIsNone(line["audit_id"])
            self.assertTrue(line["note"].startswith("proven by test: "), line)
            _, tests = runner_module.PROVEN_BY[line["expected"]["request"]]
            for name in tests:
                self.assertIn(name, line["note"])

    def test_the_runner_takes_proven_cells_from_the_cases_not_from_a_list(self) -> None:
        data = cases_module.generate(PLAN)
        for case in data["cases"]:
            if case["id"] == "approve:Admin:safe:any_agent":
                case["expect"]["request"] = "waits"
            if case["id"] == "approve:Admin:dangerous:any_agent":
                case["expect"]["request"] = "runs_at_once"
        self.cases.write_text(json.dumps(data), encoding="utf-8")
        code, text, _, lines = self.run_runner()
        result = {x["cell"]: x for x in lines if x["way"] == "approval_read"}
        self.assertNotEqual(
            result["approve:Admin:safe:any_agent"]["result"], "proven by test"
        )
        # Taken from the case, and checked: the default grid test says agents wait there.
        dangerous = result["approve:Admin:dangerous:any_agent"]
        self.assertEqual(dangerous["result"], "differs from the test")
        self.assertIn(runner_module.DEFAULT_GRID_TEST, dangerous["note"])
        self.assertIn("expects wait", dangerous["note"])
        self.assertEqual(code, 1, text)

    def test_a_changed_approve_cell_of_the_plan_is_not_proven(self) -> None:
        plan = copy.deepcopy(PLAN)
        row = next(
            r
            for r in plan["approve"]
            if (r["role"], r["level"]) == ("Operator", "safe")
        )
        row["own_agent"] = "no"
        self.cases.write_text(json.dumps(cases_module.generate(plan)), encoding="utf-8")
        code, text, _, lines = self.run_runner()
        cell = "approve:Operator:safe:own_agent"
        line = next(x for x in lines if x["cell"] == cell)
        self.assertEqual(line["result"], "differs from the test")
        self.assertIn(runner_module.APPROVE_TABLE_TEST, line["note"])
        self.assertIn("the plan says may approve False", line["note"])
        self.assertIn("expects True", line["note"])
        self.assertEqual(code, 1, text)
        self.assertIn("proven by test: 32;", text)
        self.assertIn(f"[DIFFERS] {cell}: differs from the test: ", text)
        others = [x for x in lines if x["result"] == "differs from the test"]
        self.assertEqual([x["cell"] for x in others], [cell])
        # The four groups still add up to every cell: the cell counts as not covered.
        cells, equal, different, proven, not_covered, differs = _summary_counts(
            self, text
        )
        self.assertEqual(cells, 141)
        self.assertEqual(equal + different + proven + not_covered, cells)
        self.assertEqual((proven, differs), (32, 1))

    def test_a_reader_proof_counts_only_for_a_readers_own_call(self) -> None:
        data = cases_module.generate(PLAN)
        cell = "approve:Admin:dangerous:any_agent"
        for case in data["cases"]:
            if case["id"] == cell:
                case["expect"]["request"] = "reader_never_waits"
        self.cases.write_text(json.dumps(data), encoding="utf-8")
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 0, text)
        line = next(x for x in lines if x["cell"] == cell)
        self.assertEqual(line["result"], "not covered")
        self.assertEqual(line["note"], runner_module.NOT_READER_OWN)
        reader = next(x for x in lines if x["cell"] == "approve:Reader:dangerous:own")
        self.assertEqual(reader["result"], "proven by test")

    def test_a_level_the_named_test_does_not_check_is_never_proven(self) -> None:
        plan = copy.deepcopy(PLAN)
        plan["levels"].append("extreme")
        plan["default_policy"].append(
            {
                "level": "extreme",
                **{c["id"]: {"answer": "run"} for c in plan["callers"]},
            }
        )
        for role in plan["roles"]:
            plan["approve"].append(
                {
                    "role": role,
                    "level": "extreme",
                    **{r["id"]: "no" for r in plan["relations"]},
                }
            )
        _one_more_imported_level(plan, "extreme")
        self.cases.write_text(json.dumps(cases_module.generate(plan)), encoding="utf-8")
        _, text, stderr, lines = self.run_runner()
        self.assertNotIn("KeyError", text + stderr)
        extreme = [
            x
            for x in lines
            if x["cell"].startswith("approve:") and "extreme" in x["cell"]
        ]
        self.assertEqual(len(extreme), len(plan["roles"]) * len(plan["relations"]))
        self.assertFalse([x for x in extreme if x["result"] == "proven by test"])
        for line in extreme:
            if line["expected"]["request"] != "waits":
                self.assertEqual(line["note"], runner_module.NOT_PINNED, line["cell"])
        # The other cells go on and are still proven.
        self.assertEqual(len([x for x in lines if x["result"] == "proven by test"]), 33)

    def test_every_proven_cell_of_the_plan_has_the_answer_the_tests_pin(self) -> None:
        pinned = sys.modules["policy_plan_pinned"]
        # The answers come from the data file next to the module.
        self.assertEqual(
            pinned.DATA_FILE,
            cases_module.ROOT / "scripts/acceptance/policy_plan_pinned.json",
        )
        for case in cases_module.generate(PLAN)["cases"]:
            request = case["expect"].get("request")
            if case["table"] == "approve" and request in runner_module.PROVEN_BY:
                self.assertEqual(
                    runner_module._pinned_differences(case, request), [], case["id"]
                )

    def _run_with_data_file(self, path: Path) -> tuple[int, str, list[dict[str, Any]]]:
        """Run the runner with *path* as the data file of the pinned answers."""
        pinned = sys.modules["policy_plan_pinned"]
        pinned._data.cache_clear()
        self.addCleanup(pinned._data.cache_clear)
        with unittest.mock.patch.object(pinned, "DATA_FILE", path):
            code, text, _, lines = self.run_runner()
        return code, text, lines

    def test_a_data_file_without_its_table_makes_the_cell_differ(self) -> None:
        pinned = sys.modules["policy_plan_pinned"]
        whole = json.loads(pinned.DATA_FILE.read_text(encoding="utf-8"))
        no_table = {"default_grid": whole["default_grid"]}
        word = copy.deepcopy(whole)
        word["approve_table"]["may_approve"]["Admin"]["safe"]["own"] = "yes"
        for data, fault in (
            (no_table, "no approve_table or no default_grid"),
            (
                word,
                "approve_table.may_approve is not role -> level -> relation -> true/false",
            ),
        ):
            with self.subTest(fault=fault):
                path = self.folder / "pinned.json"
                path.write_text(json.dumps(data), encoding="utf-8")
                code, text, lines = self._run_with_data_file(path)
                differs = [x for x in lines if x["result"] == "differs from the test"]
                self.assertEqual(len(differs), 33)
                self.assertFalse([x for x in lines if x["result"] == "proven by test"])
                note = f"differs from the test: cannot read the test's table: pinned.json: {fault}"
                self.assertEqual({x["note"] for x in differs}, {note})
                self.assertEqual(code, 1, text)

    def test_a_broken_data_file_makes_each_cell_differ_and_the_run_goes_on(
        self,
    ) -> None:
        broken = self.folder / "broken.json"
        broken.write_text('{"approve_table": ', encoding="utf-8")
        for path, kind in (
            (broken, "JSONDecodeError"),
            (self.folder / "gone.json", "FileNotFoundError"),
        ):
            with self.subTest(kind=kind):
                code, text, lines = self._run_with_data_file(path)
                differs = [x for x in lines if x["result"] == "differs from the test"]
                self.assertEqual(len(differs), 33, text)
                note = f"differs from the test: cannot read the test's table: {kind}"
                self.assertEqual({x["note"] for x in differs}, {note})
                self.assertFalse([x for x in lines if x["result"] == "proven by test"])
                # The run goes on: the cases after the first broken cell ran too.
                self.assertTrue([x for x in lines if x["result"] == "pass"], text)
                self.assertIn(
                    f"[DIFFERS] {differs[-1]['cell']}: {differs[-1]['note']}", text
                )
                cells, equal, different, proven, not_covered, n_differs = (
                    _summary_counts(self, text)
                )
                self.assertEqual(equal + different + proven + not_covered, cells)
                self.assertEqual((proven, n_differs), (0, 33))
                self.assertEqual(code, 1, text)

    def test_a_cell_that_lacks_a_login_stays_not_covered(self) -> None:
        def no_requesters(data: dict[str, Any]) -> None:
            del data["requesters"]

        code, text, _, lines = self.run_runner(edit=no_requesters)
        self.assertEqual(code, 0, text)
        result = {x["cell"]: x for x in lines if x["way"] == "approval_read"}
        waits = result["approve:Admin:caution:any_agent"]
        self.assertEqual(waits["result"], "not covered")
        self.assertIn("names no login for requesters.any_agent", waits["note"])
        self.assertEqual(
            result["approve:Admin:safe:any_agent"]["result"], "proven by test"
        )

    def test_the_summary_counts_four_groups_that_sum_to_the_cells(self) -> None:
        def no_requesters(data: dict[str, Any]) -> None:
            del data["requesters"]

        self.install.wrong_rest_answer = ("dangerous", "personal_agent")
        _, text, _, lines = self.run_runner(edit=no_requesters)
        cells, equal, different, proven, not_covered, differs = _summary_counts(
            self, text
        )
        self.assertEqual(cells, len(_cells(PLAN)))
        self.assertEqual(equal + different + proven + not_covered, cells)
        self.assertEqual(different, 1)
        self.assertEqual(differs, 0)
        self.assertEqual(proven, 33)
        self.assertGreater(not_covered, 0)
        self.assertEqual(
            proven, len({x["cell"] for x in lines if x["result"] == "proven by test"})
        )
        self.assertIn(", proven by test 33,", text)

    def test_every_test_that_proves_a_cell_is_in_the_repo(self) -> None:
        for _, tests in runner_module.PROVEN_BY.values():
            self.assertTrue(tests)
            for name in tests:
                path, _, function = name.partition("::")
                source = cases_module.ROOT / path
                self.assertTrue(source.is_file(), name)
                if function:
                    self.assertRegex(
                        source.read_text(encoding="utf-8"),
                        rf"(?m)^(async )?def {re.escape(function)}\(",
                        name,
                    )

    def test_a_known_role_limit_is_not_covered(self) -> None:
        def reader_calls(data: dict[str, Any]) -> None:
            data["callers"]["personal_agent"] = "reader"

        code, text, _, lines = self.run_runner(edit=reader_calls)
        self.assertEqual(code, 0, text)
        line = next(
            x
            for x in lines
            if x["cell"] == "default_policy:caution:personal_agent"
            and x["way"] == "rest"
        )
        self.assertEqual(line["result"], "not covered")
        self.assertIn("a known role limit", line["note"])

    def test_a_preview_answer_without_approvers_gives_a_passing_line(self) -> None:
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 0, text)
        shown = self.install.preview({"op_id": LEVEL_OPS["dangerous"]}, "agent")
        self.assertEqual(shown["policy_verdict"], "needs-approval")
        self.assertNotIn("approvers", shown)
        waits = _waits(lines, "mcp_preview")
        self.assertEqual(
            {x["cell"] for x in waits},
            {
                f"default_policy:{level}:{caller}"
                for level in ("caution", "dangerous", "destructive")
                for caller in ("personal_agent", "service_agent")
            }
            | {
                f"hard_limit:destructive:{c}:none"
                for c in ("personal_agent", "service_agent")
            },
        )
        for line in waits:
            self.assertEqual(line["result"], "pass", line)
            self.assertEqual(line["expected"], {"answer": "wait"})
            self.assertEqual(line["got"], {"answer": "wait"})

    def test_a_list_of_approvers_in_a_preview_answer_is_not_read(self) -> None:
        # An answer that still has the field: a wrong list, no list, and a value of another kind.
        for shown in (["Readers"], [], None, "Admins", {"groups": ["Readers"]}):
            with self.subTest(shown=shown):
                self.install.override = {"preview": {"approvers": shown}}
                code, text, _, lines = self.run_runner()
                self.assertEqual(code, 0, text)
                waits = _waits(lines, "mcp_preview")
                self.assertTrue(waits)
                for line in waits:
                    self.assertEqual(line["result"], "pass", line)
                    self.assertEqual(line["got"], {"answer": "wait"})

    def test_a_wrong_answer_of_a_preview_still_fails_its_line(self) -> None:
        self.install.override = {"preview": {"policy_verdict": "auto-execute"}}
        code, _, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        waits = _waits(lines, "mcp_preview")
        self.assertTrue(waits)
        for line in waits:
            self.assertEqual(line["result"], "fail", line)
            self.assertIn("expected wait, got run", line["note"])

    def test_an_explain_line_compares_who_may_approve(self) -> None:
        code, text, _, lines = self.run_runner(edit=_no_params)
        self.assertEqual(code, 0, text)
        waits = _waits(lines, "explain")
        self.assertIn("default_policy:dangerous:person", {x["cell"] for x in waits})
        self.assertIn(
            "default_policy:caution:service_agent", {x["cell"] for x in waits}
        )
        for line in waits:
            self.assertEqual(line["result"], "pass", line)
            self.assertTrue(line["expected"]["approvers"], line)
            self.assertEqual(line["got"]["approvers"], line["expected"]["approvers"])

    def test_an_explain_line_expects_the_roles_of_the_plan_in_order(self) -> None:
        _, _, _, lines = self.run_runner(edit=_no_params)
        expected = {
            x["cell"]: x["expected"]["approvers"] for x in _waits(lines, "explain")
        }
        every = ["Operator", "Admin", "Platform Admin"]
        self.assertEqual(expected["default_policy:dangerous:person"], every)
        self.assertEqual(expected["default_policy:destructive:person"], every[1:])
        # Explain asks about a service login with no known person behind it:
        # the plan's column ``unknown_requester``, where an Operator may not approve.
        self.assertEqual(expected["default_policy:caution:service_agent"], every[1:])

    def test_the_answer_for_a_service_login_with_nobody_behind_it_passes(self) -> None:
        code, text, _, lines = self.run_runner(edit=_no_params)
        self.assertEqual(code, 0, text)
        by_cell = {x["cell"]: x for x in _waits(lines, "explain")}
        line = by_cell["default_policy:caution:service_agent"]
        self.assertEqual(line["result"], "pass", line)
        self.assertEqual(line["got"]["approvers"], ["Admin", "Platform Admin"])

    def test_another_list_of_approvers_fails_the_explain_line(self) -> None:
        self.install.approvers_echo = "Reader"
        code, _, _, lines = self.run_runner(edit=_no_params)
        self.assertEqual(code, 1)
        waits = _waits(lines, "explain")
        self.assertTrue(waits)
        for line in waits:
            self.assertEqual(line["result"], "fail", line)
            self.assertEqual(line["got"]["approvers"], ["Reader"])
            self.assertIn("who may approve: expected", line["note"])
        # The preview lines of the same cells compare no list, so they pass.
        previews = _waits(lines, "mcp_preview")
        self.assertTrue(previews)
        self.assertEqual({x["result"] for x in previews}, {"pass"})

    def test_a_list_without_the_platform_admin_fails_the_explain_line(self) -> None:
        self.install.approvers_without = "Platform Admin"
        code, _, _, lines = self.run_runner(edit=_no_params)
        self.assertEqual(code, 1)
        waits = _waits(lines, "explain")
        self.assertIn("default_policy:destructive:person", {x["cell"] for x in waits})
        for line in waits:
            self.assertEqual(line["result"], "fail", line)
            self.assertEqual(line["expected"]["approvers"][-1], "Platform Admin")
            self.assertEqual(
                line["got"]["approvers"], line["expected"]["approvers"][:-1]
            )
            self.assertIn("Admin", line["got"]["approvers"])
            self.assertIn("who may approve: expected", line["note"])

    def test_a_group_kind_in_place_of_a_role_fails_the_explain_line(self) -> None:
        self.install.approvers_echo = "MEHO-Admins"
        code, _, _, lines = self.run_runner(edit=_no_params)
        self.assertEqual(code, 1)
        waits = _waits(lines, "explain")
        self.assertTrue(waits)
        for line in waits:
            self.assertEqual(line["result"], "fail", line)
            self.assertEqual(line["got"]["approvers"], ["(str of length 11)"])

    def test_the_roles_in_another_order_fail_the_explain_line(self) -> None:
        self.install.approvers_reversed = True
        code, _, _, lines = self.run_runner(edit=_no_params)
        self.assertEqual(code, 1)
        waits = _waits(lines, "explain")
        self.assertTrue(waits)
        for line in waits:
            self.assertEqual(line["result"], "fail", line)
            self.assertEqual(
                line["got"]["approvers"], line["expected"]["approvers"][::-1]
            )

    def test_a_token_in_a_returned_list_is_hidden_in_the_summary_and_json(self) -> None:
        self.install.approvers_echo = SECRET
        code, text, err, _ = self.run_runner(edit=_no_params)
        self.assertEqual(code, 1, err)
        fails = [x for x in text.splitlines() if "who may approve" in x]
        self.assertTrue(fails, text)
        self.assertIn("(str of length", fails[0])
        written = (self.folder / "results.jsonl").read_text()
        forms = {SECRET, repr(SECRET)[1:-1], json.dumps(SECRET)[1:-1]}
        forms |= {
            json.dumps(SECRET, ensure_ascii=False)[1:-1],
            json.dumps(repr(SECRET))[2:-2],
        }
        for form in forms:
            self.assertNotIn(form, text + err + written)

    def test_a_preview_that_is_not_good_fails_on_every_way_that_reads_it(self) -> None:
        self.install.mcp_preview_status = "rate_limited"
        self.install.preview_status = {"demo.rule.read": "error"}
        code, _, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        mcp = [x for x in lines if x["way"] == "mcp_preview" and not _cover_cell(x)]
        self.assertTrue(mcp and all(x["result"] == "fail" for x in mcp))
        rule = next(x for x in lines if x["cell"] == "rule_table:read")
        self.assertEqual(rule["result"], "fail")
        self.assertIn("status error", rule["note"])

    def test_a_found_request_without_an_id_gives_a_left_line(self) -> None:
        self.install.no_reply = ("dangerous", "service_agent")
        self.install.lookup_without_id = True
        code, text, _, _ = self.run_runner()
        self.assertEqual(code, 1)
        left = [
            x
            for x in text.splitlines()
            if x.startswith("[left]") and "login agent" in x
        ]
        self.assertEqual(len(left), 1, text)
        self.assertIn("shows no id", left[0])
        self.assertIn("work reference policy-plan-e2e-", left[0])

    def test_the_console_way_is_decided_before_any_setup_result(self) -> None:
        self.install.preview_fails = {"admin"}
        _, _, _, lines = self.run_runner()
        console = [x for x in lines if x["way"] == "console"]
        self.assertTrue(console)
        for line in console:
            self.assertEqual(
                (line["result"], line["note"]),
                ("not covered", runner_module.CONSOLE_WAY),
            )

    def test_without_their_logins_the_agent_rule_and_grant_cases_are_not_covered(
        self,
    ) -> None:
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 0, text)
        cover = [x for x in lines if _cover_cell(x)]
        self.assertTrue(cover)
        for line in cover:
            self.assertEqual(line["result"], "not covered")
            self.assertRegex(
                line["note"], r"names no login for callers\.\w+_with_(rule|grant)$"
            )
        self.assertFalse(self.install.grant_reads)

    def test_a_value_that_is_no_known_secret_never_reaches_an_output(self) -> None:
        # Made at run time, and not a token the runner knows: no hiding can catch it.
        odd = "-".join(("made", "up", "value", uuid.uuid4().hex))
        self.install.override = {
            "preview": {
                "status": odd,
                "policy_verdict": {"x": odd},
                "safety_level": odd,
                "registered_level": odd,
                "approvers": [odd],
                "extras": {"error_code": odd},
            }
        }
        self.install.reject_answer = (409, {"detail": odd})
        code, text, err, lines = self.run_runner()
        self.assertEqual(code, 1)
        self.assertTrue(any(x["result"] == "fail" for x in lines))
        written = (self.folder / "results.jsonl").read_text()
        self.assertNotIn(odd, text + err + written)
        self.assertIn("(str of length", written)

    def test_a_value_in_a_call_row_or_request_never_reaches_an_output(self) -> None:
        odd = "-".join(("made", "up", "value", uuid.uuid4().hex))
        self.install.override = {
            "call": {"error": odd},
            "row": {"policy_rule": odd, "caller_kind": odd},
            "approval": {"may_approve_reason": odd},
        }
        self.install.wrong_rest_answer = ("caution", "service_agent")
        code, text, err, lines = self.run_runner()
        self.assertEqual(code, 1)
        written = (self.folder / "results.jsonl").read_text()
        self.assertNotIn(odd, text + err + written)
        self.assertTrue(any("audit row rule" in x["note"] for x in lines))

    def test_a_failed_call_keeps_its_audit_id(self) -> None:
        self.install.override = {"call": {"status": "error", "audit_id": None}}
        code, _, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        calls = [
            x
            for x in lines
            if x["way"] in ("rest", "mcp_call") and x["result"] == "fail"
        ]
        self.assertTrue(calls)
        for line in calls:
            self.assertIn("status error", line["note"])
            self.assertIn(line["audit_id"], self.install.rows)

    def test_a_line_is_kept_when_the_next_way_in_crashes(self) -> None:
        real = runner_module.Install.mcp

        def crash(install: Any, token: str, tool: str, arguments: Any, ref: str) -> Any:
            if tool == "call_operation" and arguments.get("op_id") == "demo.safe":
                raise RuntimeError("crash")
            return real(install, token, tool, arguments, ref)

        with unittest.mock.patch.object(runner_module.Install, "mcp", crash):
            code, _, err, lines = self.run_runner()
        self.assertEqual(code, 1)
        self.assertIn("the run stopped: RuntimeError", err)
        rest = [x for x in lines if x["cell"] == "default_policy:safe:personal_agent"]
        self.assertEqual([x["way"] for x in rest], ["rest"])
        self.assertTrue(rest[0]["audit_id"])

    def test_a_wrong_rule_in_the_audit_row_fails(self) -> None:
        self.install.wrong_rule = ("caution", "service_agent")
        code, _, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        failed = {(x["cell"], x["way"]) for x in lines if x["result"] == "fail"}
        self.assertEqual(
            failed,
            {("default_policy:caution:service_agent", w) for w in ("rest", "mcp_call")},
        )

    def test_a_crash_still_writes_the_lines_that_ran_hidden(self) -> None:
        def crash(_: Any, case: dict[str, Any]) -> list[Any]:
            raise RuntimeError(f"broke at {case['id']} with {SECRET}")

        with unittest.mock.patch.object(
            runner_module.Runner, "_case_rule_table", crash
        ):
            code, _, err, lines = self.run_runner()
        self.assertEqual(code, 1)
        self.assertIn("the run stopped: RuntimeError", err)
        self.assertNotIn(SECRET, err)
        self.assertTrue(lines)
        self.assertTrue(all(x["result"] != "fail" for x in lines))
        self.assertTrue(
            all(
                request["status"] == "rejected"
                for request in self.install.requests.values()
            )
        )

    def test_a_run_with_no_covered_cell_ends_with_an_error_code(self) -> None:
        def nothing(data: dict[str, Any]) -> None:
            data["levels"], data["rules"], data["roles"] = {}, {}, {}
            data["missing_attribute"] = {}
            del data["cli"]

        code, text, _, lines = self.run_runner(edit=nothing)
        self.assertEqual(code, 1)
        self.assertTrue(all(x["result"] not in RAN for x in lines))
        self.assertTrue(any(x["result"] == "proven by test" for x in lines))
        self.assertIn("[FAIL] no cell was covered", text)

    def test_a_raised_level_case_without_its_operation_is_not_covered(self) -> None:
        # The stand-in file names no operation for high_risk and imported_level.
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 0, text)
        found = [
            x for x in lines if x["cell"].startswith(("high_risk:", "imported_level:"))
        ]
        self.assertEqual(len(found), 18)
        for line in found:
            part, key = line["cell"].split(":", 1)
            self.assertEqual(line["result"], "not covered", line)
            self.assertEqual(
                line["note"], f"the stand-in file names no operation for {part}.{key}"
            )
            self.assertEqual(line["way"], "rest_preview")
            self.assertEqual(line["got"], {})
        ran = {x["cell"] for x in lines if x["result"] in RAN}
        self.assertFalse(
            [cell for cell in ran if cell.startswith(("high_risk:", "imported_level:"))]
        )

    def test_a_run_of_only_imported_level_cases_without_operations_makes_no_call(
        self,
    ) -> None:
        cases = cases_module.generate(PLAN)

        def no_rules(data: dict[str, Any]) -> None:
            # The stand-in file may name only rules and rows that the cases file has.
            data["rules"] = {}
            data["missing_attribute"] = {}

        def run_with(kept: list[dict[str, Any]]) -> tuple[int, str, int]:
            self.cases.write_text(
                json.dumps({**cases, "cases": kept}), encoding="utf-8"
            )
            before = len(self.install.log)
            code, text, _, _ = self.run_runner(edit=no_rules)
            return code, text, len(self.install.log) - before

        _, _, start_only = run_with([])
        imported = [c for c in cases["cases"] if c["table"] == "imported_level"]
        code, text, calls = run_with(imported)
        self.assertEqual(code, 1)
        self.assertIn("[FAIL] no cell was covered", text)
        self.assertIn(
            "cells: 16; ran and equal: 0; ran and different: 0; proven by test: 0", text
        )
        self.assertIn("not covered: 16 ", text)
        # No call for these cases: only the calls of the start of every run.
        self.assertEqual(calls, start_only)

    def test_a_failed_read_of_a_calls_request_fails_the_line_and_names_the_read(
        self,
    ) -> None:
        # The first read of a request of the agent login answers HTTP 503.
        self.install.request_read_fails = ("agent", 1, 503)
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        why = "the request of the call could not be read (HTTP 503)"
        named = [x for x in lines if why in x["note"]]
        call = named[0]
        self.assertEqual((call["cell"], call["way"]), (CAUTION_SERVICE, "rest"))
        self.assertEqual((call["result"], call["note"]), ("fail", why))
        # The line keeps what MEHO answered, and its audit ID.
        self.assertEqual(call["got"]["answer"], "wait")
        self.assertIn(call["audit_id"], self.install.rows)
        # The "who approves" cases of that login and level read the MCP call,
        # which has no failed step. Each says so, and names the failed read.
        self.assertEqual(
            [(x["cell"], x["result"]) for x in named[1:]],
            [
                (f"approve:{role}:caution:any_agent", "pass")
                for role in ("Operator", "Admin", "Platform Admin")
            ],
        )
        for line in named[1:]:
            self.assertRegex(
                line["note"],
                r"^request [0-9a-f-]{36} of the MCP call \(work reference [^ ()]+\); "
                r"the REST call \(work reference [^ ()]+\) is not used: "
                + re.escape(why)
                + "$",
            )
        # The request itself may still wait: the summary names it.
        self.assertIn("[left]", text)

    def test_a_failed_line_keeps_its_reason_when_the_model_names_no_rule(self) -> None:
        row = {"policy_rule": "model:safe_runs", "caller_kind": "person"}
        expected = {"answer": "wait", "rule": None, "caller_kind": "person"}
        why = "the request of the call could not be read (HTTP 503)"
        line = runner_module.Line(
            "default_policy:extreme:person", "rest", dict(expected)
        )
        line.fail(why)
        runner_module._check_audit_row(line, row)
        self.assertEqual((line.result, line.note), ("fail", why))
        line = runner_module.Line(
            "default_policy:extreme:person", "rest", dict(expected)
        )
        runner_module._check_audit_row(line, row)
        self.assertEqual(line.result, "pass")
        self.assertIn("the rule name is not covered", line.note)

    def test_a_failed_read_of_a_requesters_request_fails_its_who_approves_lines(
        self,
    ) -> None:
        # The login with nobody known behind it makes a request only for the
        # "who approves" cases. The read of its first request answers HTTP 503.
        self.install.request_read_fails = ("lone", 1, 503)
        code, _, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        why = "the request of the call could not be read (HTTP 503)"
        named = [x for x in lines if why in x["note"]]
        self.assertEqual(
            [x["cell"] for x in named],
            [
                f"approve:{role}:caution:unknown_requester"
                for role in ("Operator", "Admin", "Platform Admin")
            ],
        )
        self.assertEqual({x["result"] for x in named}, {"fail"})

    def test_a_missing_token_variable_stops_before_any_call(self) -> None:
        def no_token(data: dict[str, Any]) -> None:
            data["logins"]["admin"]["token_env"] = "PPE_NOT_SET"

        code, _, err, _ = self.run_runner(edit=no_token)
        self.assertEqual(code, 2)
        self.assertIn(
            "logins (entry 1).token_env: the variable it names is not set", err
        )
        self.assertNotIn("PPE_NOT_SET", err)
        self.assertEqual(self.install.log, [])

    # --- round one of the review ---------------------------------------------

    def _cases_with(self, edit: Any) -> None:
        data = json.loads(self.cases.read_text(encoding="utf-8"))
        edit(data)
        self.cases.write_text(json.dumps(data), encoding="utf-8")

    def test_a_request_id_of_another_work_ref_is_never_rejected(self) -> None:
        # A request that is not this run's: someone else's, still waiting.
        other = str(uuid.uuid4())
        self.install.requests[other] = {
            "id": other,
            "status": "pending",
            "level": "dangerous",
            "login": "operator",
            "via": "token",
            "column": "personal_agent",
            "work_ref": "someone-else",
        }
        self.install.call_gives_request = other
        code, text, _, _ = self.run_runner()
        self.assertEqual(code, 1)
        self.assertEqual(self.install.requests[other]["status"], "pending")
        self.assertIn("requests of this run rejected at the end: 0", text)
        left = [x for x in text.splitlines() if x.startswith("[left]")]
        self.assertTrue(
            any(f"request {other}" in x and "not rejected" in x for x in left), text
        )

    def test_an_empty_lookup_after_no_answer_is_a_left_line(self) -> None:
        self.install.no_reply = ("dangerous", "service_agent")
        self.install.lookup_empty = True
        code, text, _, _ = self.run_runner()
        self.assertEqual(code, 1)
        left = [
            x
            for x in text.splitlines()
            if x.startswith("[left]") and "login agent" in x
        ]
        self.assertEqual(len(left), 1, text)
        self.assertIn("no request found yet, one may still be made", left[0])

    def test_a_reject_answer_that_does_not_confirm_is_a_left_line(self) -> None:
        self.install.reject_answer = (200, {})
        code, text, _, _ = self.run_runner()
        self.assertEqual(code, 1)
        self.assertIn("requests of this run rejected at the end: 0", text)
        left = [x for x in text.splitlines() if x.startswith("[left]")]
        self.assertEqual(len(left), len(self.install.requests), text)
        self.assertIn("does not confirm the reject", left[0])

    def test_a_reject_that_a_read_does_not_confirm_is_a_left_line(self) -> None:
        self.install.reject_does_nothing = True
        code, text, _, _ = self.run_runner()
        self.assertEqual(code, 1)
        self.assertIn("requests of this run rejected at the end: 0", text)
        left = [x for x in text.splitlines() if x.startswith("[left]")]
        self.assertEqual(len(left), len(self.install.requests), text)
        self.assertIn("does not show it rejected (HTTP 200, status pending)", left[0])

    def test_a_failed_command_line_gives_its_exit_code_and_one_sentence(self) -> None:
        marker = "-".join(("made", "up", "marker", uuid.uuid4().hex))
        cli = self.folder / "meho-broken"
        cli.write_text(
            f"#!{sys.executable}\nimport sys\nsys.stderr.write({marker!r})\nsys.exit(3)\n",
            encoding="utf-8",
        )
        cli.chmod(0o755)

        def broken(data: dict[str, Any]) -> None:
            data["cli"] = str(cli)

        code, text, err, lines = self.run_runner(edit=broken)
        self.assertEqual(code, 1)
        explain = [x for x in lines if x["way"] == "explain" and x["result"] == "fail"]
        self.assertTrue(explain)
        for line in explain:
            self.assertIn(
                "the meho command line ended with an error (exit code 3)", line["note"]
            )
        written = (self.folder / "results.jsonl").read_text()
        self.assertNotIn(marker, text + err + written)

    def test_a_yaml_error_does_not_repeat_the_line(self) -> None:
        marker = "-".join(("made", "up", "marker", uuid.uuid4().hex))
        path = self.folder / "broken.yaml"
        path.write_text(f"install: [{marker}\n", encoding="utf-8")
        with self.assertRaises(StandInError) as caught:
            load_stand_in(path, {}, Hider(), list(PLAN["levels"]), [])
        self.assertNotIn(marker, str(caught.exception))
        self.assertIn("the stand-in file cannot be used", str(caught.exception))

    def test_an_error_code_that_meho_does_not_define_is_not_written(self) -> None:
        odd = "made_up_" + "".join(
            chr(ord("a") + int(c, 16) % 26) for c in uuid.uuid4().hex
        )
        self.install.wrong_rest_answer = ("caution", "service_agent")
        self.install.override = {"call": {"extras": {"error_code": odd}}}
        code, text, err, lines = self.run_runner()
        self.assertEqual(code, 1)
        written = (self.folder / "results.jsonl").read_text()
        self.assertNotIn(odd, text + err + written)
        failed = [x for x in lines if x["result"] == "fail" and x["way"] == "rest"]
        self.assertTrue(any("(str of length" in x["note"] for x in failed), failed)

    def test_the_relation_is_checked_only_where_the_stand_in_file_states_it(
        self,
    ) -> None:
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 0, text)
        unknown = [
            x
            for x in lines
            if x["cell"].endswith(":unknown_requester") and x["result"] in RAN
        ]
        self.assertTrue(unknown)
        self.assertTrue(all(x["result"] == "pass" for x in unknown), unknown)
        operator = next(
            x
            for x in unknown
            if x["cell"] == "approve:Operator:caution:unknown_requester"
        )
        self.assertEqual(operator["got"]["may_approve"], False)

        def no_requesters(data: dict[str, Any]) -> None:
            del data["requesters"]

        code, text, _, lines = self.run_runner(edit=no_requesters)
        self.assertEqual(code, 0, text)
        # Also for a Reader, whom MEHO refuses every approvals read: the
        # missing requester decides first.
        stated = [
            x
            for x in lines
            if x["cell"].endswith((":any_agent", ":unknown_requester"))
            and x["result"] != "proven by test"
        ]
        self.assertTrue(
            [
                x
                for x in stated
                if x["cell"] == "approve:Reader:caution:unknown_requester"
            ]
        )
        for line in stated:
            self.assertEqual(line["result"], "not covered", line)
            self.assertIn("names no login for requesters.", line["note"])
        # A Reader's own agent never makes a request: that cell is proven by test.
        own = next(x for x in lines if x["cell"] == "approve:Reader:safe:own_agent")
        self.assertEqual(own["result"], "proven by test", own)

    def test_a_request_that_says_otherwise_than_the_stand_in_file_fails(self) -> None:
        self.install.people_behind_known = {"agent": False, "lone": False}
        code, _, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        any_agent = [
            x for x in lines if x["cell"].endswith(":any_agent") and x["result"] in RAN
        ]
        self.assertTrue(any_agent)
        for line in any_agent:
            if line["got"].get("reason") != "insufficient_role":
                self.assertEqual(line["result"], "fail", line)
                self.assertIn("people_behind_known: false", line["note"])

    def test_only_insufficient_role_passes_a_may_not_approve_check(self) -> None:
        self.install.reader_403_detail = "tenant_not_member"
        code, _, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        reader = [
            x
            for x in lines
            if x["cell"].startswith("approve:Reader:") and x["result"] in RAN
        ]
        self.assertTrue(reader)
        for line in reader:
            self.assertEqual(line["result"], "fail", line)
            self.assertIn("HTTP 403 tenant_not_member", line["note"])

    def test_a_failed_audit_lookup_keeps_the_calls_audit_id_and_fails(self) -> None:
        self.install.audit_show_code = 503
        code, _, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        calls = [
            x
            for x in lines
            if x["way"] in ("rest", "mcp_call") and x["result"] != "not covered"
        ]
        self.assertTrue(calls)
        for line in calls:
            self.assertEqual(line["result"], "fail", line)
            self.assertIn(line["audit_id"], self.install.rows)
            self.assertIn("the audit row could not be read (HTTP 503)", line["note"])

    def test_an_unavailable_preview_is_good_where_the_plan_allows_it(self) -> None:
        self.install.preview_status = {"demo.safe": "unavailable"}
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 0, text)
        safe = [
            x
            for x in lines
            if x["cell"] == "default_policy:safe:service_agent"
            and x["way"] in ("rest", "explain")
        ]
        self.assertEqual({x["result"] for x in safe}, {"pass"}, safe)

    def test_an_unavailable_preview_fails_where_the_plan_asks_for_a_preview(
        self,
    ) -> None:
        self.install.preview_status = {"demo.safe": "unavailable"}

        def preview_needed(data: dict[str, Any]) -> None:
            data["preview_may_be_unavailable"]["safe"] = False

        self._cases_with(preview_needed)
        code, _, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        safe = [
            x
            for x in lines
            if x["cell"] == "default_policy:safe:service_agent" and x["way"] == "rest"
        ]
        self.assertEqual([x["result"] for x in safe], ["fail"])
        self.assertIn("status unavailable", safe[0]["note"])

    def test_an_explain_line_of_an_operation_with_params_is_not_covered(self) -> None:
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 0, text)
        explain = [x for x in lines if x["way"] == "explain"]
        # The stand-in operations of an operation that leaves out a fact take no parameters.
        with_params = [
            x
            for x in explain
            if ":safe:" not in x["cell"]
            and not _cover_cell(x)
            and not x["cell"].startswith("missing_attribute:")
        ]
        self.assertTrue(with_params)
        for line in with_params:
            self.assertEqual(
                (line["result"], line["note"]),
                ("not covered", runner_module.EXPLAIN_PARAMS),
            )
        safe = [x for x in explain if x["cell"].startswith("default_policy:safe:")]
        self.assertTrue(safe)
        self.assertEqual({x["result"] for x in safe}, {"pass"})
        self.assertEqual(
            runner_module.EXPLAIN_PARAMS,
            "not covered: meho policy explain cannot send the call's parameters",
        )

    def test_the_cases_say_where_a_preview_may_be_unavailable(self) -> None:
        cases = cases_module.generate(PLAN)
        self.assertEqual(set(cases["preview_may_be_unavailable"]), set(PLAN["levels"]))
        plan = copy.deepcopy(PLAN)
        next(r for r in plan["default_policy"] if r["level"] == "destructive")[
            "preview"
        ] = True
        found = cases_module.generate(plan)["preview_may_be_unavailable"]
        self.assertIs(found["destructive"], False)
        self.assertIs(
            found["safe"], PLAN["default_policy"][0].get("preview") is not True
        )

    # --- round two of the review ---------------------------------------------

    def test_a_marker_in_any_place_of_the_stand_in_file_reaches_no_output(self) -> None:
        marker = "mk" + uuid.uuid4().hex
        base = "install: https://meho.example.test\nadmin: a\n"
        login = "  a: {kind: person, role: Admin, token_env: PPE_T}\n"
        files = {
            # A parse error, with the marker as a value and as a key.
            "parse error, value": ("ParserError", f"install: [{marker}\n"),
            "parse error, key": ("ParserError", f"{marker}: [\n"),
            # A tag the parser does not know.
            "tag": ("ConstructorError", f"install: !{marker} x\n"),
            # A value-conversion error.
            "conversion": (
                "ValueError",
                f"{base}logins:\n{login}levels:\n  safe:\n    params: {{n: !!int {marker}}}\n",
            ),
            # Schema errors: a login name, a key, a variable name, values.
            "login name": (
                "StandInError",
                f"{base}logins:\n  {marker}: {{kind: bogus, role: Admin, token_env: PPE_T}}\n",
            ),
            "key": ("StandInError", f"{base}logins:\n{login}callers:\n  {marker}: a\n"),
            "level key": (
                "StandInError",
                f"{base}logins:\n{login}levels:\n  {marker}: {{connector: c, op_id: o}}\n",
            ),
            "variable name": (
                "StandInError",
                f"{base}logins:\n  a: {{kind: person, role: Admin, token_env: {marker}}}\n",
            ),
            "value of a login": (
                "StandInError",
                f"{base}logins:\n{login}callers:\n  person: {marker}\n",
            ),
            "value of a kind": (
                "StandInError",
                f"{base}logins:\n  a: {{kind: {marker}, role: Admin, token_env: PPE_T}}\n",
            ),
            "value of the address": (
                "StandInError",
                f"install: {marker}\nadmin: a\nlogins:\n{login}",
            ),
        }
        env = {"PPE_T": "-".join(("made", "up", uuid.uuid4().hex))}
        for place, (kind, text) in files.items():
            with self.subTest(place=place):
                stand_in = self.folder / "stand-in.yaml"
                stand_in.write_text(text, encoding="utf-8")
                out = self.folder / "results.jsonl"
                out.unlink(missing_ok=True)
                argv = [
                    "--cases",
                    str(self.cases),
                    "--stand-in",
                    str(stand_in),
                    "--out",
                    str(out),
                ]
                stdout, stderr = io.StringIO(), io.StringIO()
                with (
                    contextlib.redirect_stdout(stdout),
                    contextlib.redirect_stderr(stderr),
                ):
                    code = runner_module.main(argv, env=env)
                self.assertEqual(code, 2)
                written = out.read_text() if out.exists() else ""
                self.assertNotIn(
                    marker, stdout.getvalue() + stderr.getvalue() + written
                )
                self.assertIn("the stand-in file cannot be used", stderr.getvalue())
                self.assertIn(f"({kind}", stderr.getvalue())
        self.assertEqual(self.install.log, [])

    def test_a_stand_in_fault_names_its_place_by_position(self) -> None:
        path = self.folder / "stand-in.yaml"
        path.write_text(
            "install: https://meho.example.test\nadmin: a\nlogins:\n"
            "  a: {kind: person, role: Admin, token_env: PPE_T}\n"
            "  b: {kind: person, role: Admin, token_env: PPE_T}\n"
            "  c: {kind: bogus, role: Admin, token_env: PPE_T}\n",
            encoding="utf-8",
        )
        with self.assertRaises(StandInError) as caught:
            load_stand_in(path, {"PPE_T": "x"}, Hider(), list(PLAN["levels"]), [])
        self.assertIn("logins (entry 3).kind: one of", str(caught.exception))
        path.write_text("install: [x\n\n  y: [\n", encoding="utf-8")
        with self.assertRaises(StandInError) as caught:
            load_stand_in(path, {}, Hider(), list(PLAN["levels"]), [])
        self.assertRegex(str(caught.exception), r"\(\w+Error, line \d+\)$")

    def test_a_failed_call_that_names_its_saved_request_is_rejected_at_the_end(
        self,
    ) -> None:
        self.install.audit_commit_failed = ("dangerous", "agent")
        code, text, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        failed = [
            x
            for x in lines
            if x["cell"] == "default_policy:dangerous:service_agent"
            and x["way"] == "rest"
        ]
        self.assertEqual([x["result"] for x in failed], ["fail"])
        self.assertIn("status error", failed[0]["note"])
        saved = [
            r
            for r in self.install.requests.values()
            if r["login"] == "agent" and r["level"] == "dangerous"
        ]
        self.assertTrue(saved)
        for request in saved:
            self.assertEqual(request["status"], "rejected")
        self.assertIn("may still wait: 0", text)
        self.assertNotIn("[left]", text)

    def test_a_line_that_can_never_be_tested_is_not_covered_whatever_follows(
        self,
    ) -> None:
        # Every setup preview fails; caution has params; dangerous has no may_run.
        self.install.preview_fails = {"admin"}

        def no_run(data: dict[str, Any]) -> None:
            del data["levels"]["dangerous"]["may_run"]

        code, _, _, lines = self.run_runner(edit=no_run)
        self.assertEqual(code, 1)
        explain = [
            x
            for x in lines
            if x["cell"].startswith("default_policy:caution:") and x["way"] == "explain"
        ]
        self.assertTrue(explain)
        for line in explain:
            self.assertEqual(
                (line["result"], line["note"]),
                ("not covered", runner_module.EXPLAIN_PARAMS),
            )
        calls = [
            x
            for x in lines
            if x["cell"].startswith("default_policy:dangerous:")
            and x["way"] in ("rest", "mcp_call")
        ]
        self.assertTrue(calls)
        approve = [x for x in lines if x["cell"].startswith("approve:Admin:dangerous:")]
        approve = [x for x in approve if x["note"] != runner_module.CONSOLE_WAY]
        self.assertTrue(approve)
        for line in calls + approve:
            self.assertEqual(line["result"], "not covered", line)
            self.assertIn("does not let demo.dangerous run", line["note"])
        # A line that can be tested keeps its failure.
        caution = [
            x
            for x in lines
            if x["cell"] == "default_policy:caution:service_agent"
            and x["way"] == "rest"
        ]
        self.assertEqual([x["result"] for x in caution], ["fail"])

    def test_explain_without_a_command_line_is_not_covered_whatever_follows(
        self,
    ) -> None:
        self.install.preview_fails = {"admin"}

        def no_cli(data: dict[str, Any]) -> None:
            del data["cli"]

        _, _, _, lines = self.run_runner(edit=no_cli)
        explain = [
            x
            for x in lines
            if x["way"] == "explain" and x["cell"].startswith("default_policy:safe:")
        ]
        self.assertTrue(explain)
        for line in explain:
            self.assertEqual(line["result"], "not covered", line)
            self.assertIn("names no meho command line", line["note"])


if __name__ == "__main__":
    unittest.main()


#: The paths of the calls that make a case. None of them may follow a failed renewal.
_CASE_PATHS = (
    "/api/v1/operations/preview",
    "/api/v1/operations/call",
    "/mcp",
    "/api/v1/policy/explain",
)


class RaisedLevelTest(_RunsTheRunner, unittest.TestCase):
    """The cases of the high-risk raise and of the level of an imported operation, alone."""

    def setUp(self) -> None:
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.install = self.enterContext(FakeInstall())
        self.cases = self.folder / "cases.json"
        cases = cases_module.generate(PLAN)
        tables = ("high_risk", "imported_level")
        cases["cases"] = [c for c in cases["cases"] if c["table"] in tables]
        self.cases.write_text(json.dumps(cases), encoding="utf-8")
        self.cli = write_cli(self.folder)

    def run_cases(self, edit: Any = None) -> tuple[int, str, str, dict[str, Any]]:
        """Run the cases. Gives the lines by cell."""

        def raised(data: dict[str, Any]) -> None:
            data["rules"], data["missing_attribute"] = {}, {}
            with_raised(data)
            if edit is not None:
                edit(data)

        code, text, err, lines = self.run_runner(edit=raised)
        return code, text, err, {x["cell"]: x for x in lines}

    def test_every_cell_passes_on_a_build_that_equals_the_plan(self) -> None:
        code, text, _, lines = self.run_cases()
        self.assertEqual(code, 0, text)
        self.assertEqual(len(lines), 18)
        order = PLAN["levels"]
        for cell, line in lines.items():
            with self.subTest(cell=cell):
                self.assertEqual(line["result"], "pass", line)
                self.assertEqual(line["way"], "rest_preview")
                if cell.startswith("high_risk:"):
                    self.assertEqual(line["note"], "")
                    self.assertEqual(line["got"]["registered"], "caution")
                    self.assertEqual(line["got"]["level"], "destructive")
                    continue
                stored, facts = cell.split(":")[1:]
                self.assertEqual(line["got"]["registered"], stored)
                level = imported_level(f"{stored}:{facts}")
                self.assertEqual(
                    line["got"]["answer"], "run" if level == "safe" else "wait"
                )
                if level != "safe":
                    self.assertEqual(line["got"]["level"], level)
                else:
                    self.assertNotIn("level", line["expected"])
                # Only where the facts raise the stored level does the run prove them.
                raised = order.index(facts) > order.index(stored)
                note = "" if raised else runner_module.FACTS_NOT_SHOWN
                self.assertEqual(line["note"], note)
        # Previews only: no call, so no request waits.
        self.assertFalse(self.install.requests)
        self.assertFalse(
            [x for x in self.install.log if x["path"] == "/api/v1/operations/call"]
        )

    def test_another_level_in_force_fails_the_line(self) -> None:
        op = IMPORTED_OPS["safe:dangerous"]
        reason = "a person approves this call (level in force: caution; x; rule model:waits_for_person)"
        self.install.raised[op] = {"policy_reason": reason}
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        line = lines["imported_level:safe:dangerous"]
        self.assertEqual(line["result"], "fail")
        self.assertIn("level in force: expected dangerous, got caution", line["note"])
        others = [
            x for cell, x in lines.items() if cell != "imported_level:safe:dangerous"
        ]
        self.assertEqual({x["result"] for x in others}, {"pass"})

    def test_another_stored_level_fails_the_imported_line(self) -> None:
        self.install.raised[IMPORTED_OPS["caution:safe"]] = {"registered_level": "safe"}
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        line = lines["imported_level:caution:safe"]
        self.assertEqual(line["result"], "fail")
        self.assertIn(
            "registered level (registered_level): expected caution, got safe",
            line["note"],
        )

    def test_a_preview_with_no_stored_level_or_a_wrong_shape_fails(self) -> None:
        for value in (None, "", 7, ["safe"], "extreme"):
            with self.subTest(value=value):
                self.install.raised = {
                    IMPORTED_OPS["dangerous:safe"]: {"registered_level": value},
                    HIGH_RISK_OPS["inside_meho"]: {"registered_level": value},
                }
                code, _, _, lines = self.run_cases()
                self.assertEqual(code, 1)
                for cell in ("imported_level:dangerous:safe", "high_risk:inside_meho"):
                    self.assertEqual(lines[cell]["result"], "fail")
                    self.assertIn(
                        "the preview gave no stored level", lines[cell]["note"]
                    )

    def test_a_failed_preview_fails_the_line(self) -> None:
        self.install.preview_fails = {"admin"}
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        self.assertEqual({x["result"] for x in lines.values()}, {"fail"})

    def test_an_answer_that_runs_where_the_plan_waits_fails(self) -> None:
        run = {"policy_verdict": "auto-execute", "policy_reason": None}
        self.install.raised = {HIGH_RISK_OPS["high_risk_target"]: run}
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        line = lines["high_risk:high_risk_target"]
        self.assertEqual(line["result"], "fail")
        self.assertIn("expected wait, got run", line["note"])

    def test_a_target_without_the_mark_is_not_covered(self) -> None:
        self.install.mark_gone = True
        code, text, _, lines = self.run_cases()
        self.assertEqual(code, 0, text)
        line = lines["high_risk:high_risk_target"]
        self.assertEqual(line["result"], "not covered")
        self.assertIn(
            "does not show the target of demo.hr.grant_role as high risk", line["note"]
        )
        # The rule for MEHO's own operations needs no mark.
        self.assertEqual(lines["high_risk:inside_meho"]["result"], "pass")

    def test_a_marked_rule_needs_an_operation_with_a_target(self) -> None:
        def no_target(data: dict[str, Any]) -> None:
            del data["high_risk"]["high_risk_target"]["target"]

        _, _, _, lines = self.run_cases(no_target)
        line = lines["high_risk:high_risk_target"]
        self.assertEqual(line["result"], "not covered")
        self.assertIn("names no target", line["note"])

    def test_a_target_read_that_is_refused_or_fails(self) -> None:
        self.install.refused_reads = {"target"}
        _, _, _, lines = self.run_cases()
        line = lines["high_risk:high_risk_target"]
        self.assertEqual(line["result"], "not covered")
        self.assertIn(
            "may not read the target of demo.hr.grant_role (HTTP 403", line["note"]
        )

        def gone(data: dict[str, Any]) -> None:
            data["high_risk"]["high_risk_target"]["target"] = "demo-gone"

        self.install.refused_reads = set()
        code, _, _, lines = self.run_cases(gone)
        self.assertEqual(code, 1)
        line = lines["high_risk:high_risk_target"]
        self.assertEqual(line["result"], "fail")
        self.assertIn(
            "reading the target of demo.hr.grant_role answered HTTP 404", line["note"]
        )

    def test_a_high_risk_preview_that_shows_the_stored_level_as_in_force_fails(
        self,
    ) -> None:
        # The field shape before v0.51.0: safety_level was the stored level.
        self.install.raised[HIGH_RISK_OPS["inside_meho"]] = {"safety_level": "caution"}
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        line = lines["high_risk:inside_meho"]
        self.assertEqual(line["result"], "fail")
        self.assertEqual(line["got"]["registered"], "caution")
        self.assertIn(
            "level in force (safety_level): the reason text says destructive, got caution",
            line["note"],
        )

    def test_an_operation_stored_at_the_raised_level_is_not_covered(self) -> None:
        self.install.raised[HIGH_RISK_OPS["inside_meho"]] = {
            "registered_level": "destructive"
        }
        code, text, _, lines = self.run_cases()
        self.assertEqual(code, 0, text)
        line = lines["high_risk:inside_meho"]
        self.assertEqual(line["result"], "not covered")
        self.assertIn(
            "is stored at destructive here, so the raise does not show", line["note"]
        )

    def test_a_secret_in_the_reason_text_never_reaches_a_line(self) -> None:
        reason = (
            f"{SECRET} (level in force: destructive; code_level, inside_meho; "
            "rule model:destructive_waits)"
        )
        self.install.raised[HIGH_RISK_OPS["inside_meho"]] = {"policy_reason": reason}
        code, text, err, lines = self.run_cases()
        self.assertEqual(code, 0, text)
        self.assertEqual(lines["high_risk:inside_meho"]["result"], "pass")
        written = (self.folder / "results.jsonl").read_text()
        for out in (text, err, written):
            self.assertNotIn(SECRET, out)

    def test_a_high_risk_op_raised_without_its_rule_is_not_covered(self) -> None:
        # Reaching destructive for another reason (or the other high-risk rule)
        # must never pass as proof of the rule under test.
        self.install.raised = {
            HIGH_RISK_OPS["high_risk_target"]: {
                "policy_reason": (
                    "a person approves this call "
                    "(level in force: destructive; code_level, cannot_be_undone; "
                    "rule model:destructive_waits)"
                )
            },
            HIGH_RISK_OPS["inside_meho"]: {
                "policy_reason": (
                    "a person approves this call "
                    "(level in force: destructive; code_level, high_risk_target; "
                    "rule model:destructive_waits)"
                )
            },
        }
        code, text, _, lines = self.run_cases()
        self.assertEqual(code, 0, text)
        for rule in ("high_risk_target", "inside_meho"):
            line = lines[f"high_risk:{rule}"]
            self.assertEqual(line["result"], "not covered", line)
            self.assertIn(f"without {rule}", line["note"])

    def test_a_non_imported_or_missing_source_kind_in_imported_level_does_not_pass(
        self,
    ) -> None:
        self.install.raised = {
            IMPORTED_OPS["safe:safe"]: {"source_kind": "typed"},
            IMPORTED_OPS["safe:dangerous"]: {"source_kind": "composite"},
            IMPORTED_OPS["caution:safe"]: {"source_kind": None},
        }
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        self.assertEqual(lines["imported_level:safe:safe"]["result"], "not covered")
        self.assertIn(
            "is a typed operation here", lines["imported_level:safe:safe"]["note"]
        )
        self.assertEqual(
            lines["imported_level:safe:dangerous"]["result"], "not covered"
        )
        self.assertIn(
            "is a composite operation here",
            lines["imported_level:safe:dangerous"]["note"],
        )
        self.assertEqual(lines["imported_level:caution:safe"]["result"], "fail")
        self.assertIn(
            "gave no source kind", lines["imported_level:caution:safe"]["note"]
        )

    def test_an_imported_op_raised_by_external_rule_or_wrong_reason_does_not_pass(
        self,
    ) -> None:
        self.install.raised = {
            IMPORTED_OPS["safe:destructive"]: {
                "policy_reason": (
                    "a person approves this call "
                    "(level in force: destructive; imported_stored_level, high_risk_target; "
                    "rule model:destructive_waits)"
                )
            },
            IMPORTED_OPS["caution:dangerous"]: {
                "policy_reason": (
                    "a person approves this call "
                    "(level in force: dangerous; imported_by_table, raised_by_tenant; "
                    "rule model:waits_for_person)"
                )
            },
            IMPORTED_OPS["dangerous:safe"]: {
                "policy_reason": (
                    "a person approves this call "
                    "(level in force: dangerous; code_level; rule model:waits_for_person)"
                )
            },
        }
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        self.assertEqual(
            lines["imported_level:safe:destructive"]["result"], "not covered"
        )
        self.assertIn(
            "high_risk_target", lines["imported_level:safe:destructive"]["note"]
        )
        self.assertEqual(
            lines["imported_level:caution:dangerous"]["result"], "not covered"
        )
        self.assertIn(
            "raised_by_tenant", lines["imported_level:caution:dangerous"]["note"]
        )
        self.assertEqual(lines["imported_level:dangerous:safe"]["result"], "fail")
        self.assertIn(
            "expected imported_stored_level",
            lines["imported_level:dangerous:safe"]["note"],
        )

    def test_a_trailing_wait_note_after_rule_still_passes(self) -> None:
        self.install.raised[HIGH_RISK_OPS["inside_meho"]] = {
            "policy_reason": (
                "a person approves this call "
                "(level in force: destructive; code_level, inside_meho; "
                "rule model:destructive_waits); credential calls always wait"
            )
        }
        code, text, _, lines = self.run_cases()
        self.assertEqual(code, 0, text)
        self.assertEqual(lines["high_risk:inside_meho"]["result"], "pass")

    def test_a_cases_file_with_null_expect_stops_cleanly(self) -> None:
        cases = json.loads(self.cases.read_text())
        for case in cases["cases"]:
            if case["table"] == "high_risk":
                case["expect"] = None
                break
        self.cases.write_text(json.dumps(cases), encoding="utf-8")
        code, _, err, _ = self.run_cases()
        self.assertEqual(code, 2)
        self.assertIn("has no answer", err)

    def test_a_stand_in_key_that_is_no_cell_stops_the_run(self) -> None:
        for part, key in (
            ("imported_level", "safe:extreme"),
            ("high_risk", "another_rule"),
        ):
            with self.subTest(part=part):

                def other(
                    data: dict[str, Any], part: str = part, key: str = key
                ) -> None:
                    data[part][key] = {"connector": "demo-1.0", "op_id": "demo.x"}

                code, _, err, lines = self.run_cases(other)
                self.assertEqual(code, 2)
                self.assertIn(f"{part} (entry ", err)
                self.assertIn("not a known key", err)
                self.assertNotIn(key, err)
                self.assertFalse(lines)

    def test_a_cases_file_from_an_older_generator_says_to_make_it_again(self) -> None:
        cases = json.loads(self.cases.read_text())
        for case in cases["cases"]:
            if case["table"] == "imported_level":
                case["expect"] = {"level": case["expect"]["level"]}
        self.cases.write_text(json.dumps(cases), encoding="utf-8")
        code, _, err, _ = self.run_cases()
        self.assertEqual(code, 2)
        self.assertIn("the case imported_level:safe:safe has no answer", err)
        self.assertIn("make the cases file again", err)


class MissingAttributeTest(_RunsTheRunner, unittest.TestCase):
    """The cases of an operation that leaves out a fact, alone, on the made-up install."""

    def setUp(self) -> None:
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.install = self.enterContext(FakeInstall())
        self.cases = self.folder / "cases.json"
        cases = cases_module.generate(PLAN)
        cases["cases"] = [
            c for c in cases["cases"] if c["table"] == "missing_attribute"
        ]
        self.cases.write_text(json.dumps(cases), encoding="utf-8")
        self.cli = write_cli(self.folder)

    def run_cases(
        self, edit: Any = None
    ) -> tuple[int, str, str, dict[tuple[str, str], Any]]:
        """Run the cases. Gives the lines by (row and kind of caller, way in)."""

        def no_rules(data: dict[str, Any]) -> None:
            data["rules"] = {}
            if edit is not None:
                edit(data)

        code, text, err, lines = self.run_runner(edit=no_rules)
        return (
            code,
            text,
            err,
            {(x["cell"].split(":", 1)[1], x["way"]): x for x in lines},
        )

    def test_every_case_passes_on_a_build_that_equals_the_plan(self) -> None:
        code, text, _, lines = self.run_cases()
        self.assertEqual(code, 0, text)
        # 5 rows: a person has 2 ways in, each kind of agent has 4.
        self.assertEqual(len(lines), 50)
        for (cell, way), line in lines.items():
            with self.subTest(cell=cell, way=way):
                row, caller = cell.split(":")
                answer, rule = FAKE_MISSING[row]["cells"][caller]
                if way == "console":
                    self.assertEqual(line["result"], "not covered")
                    self.assertEqual(line["note"], runner_module.CONSOLE_WAY)
                    continue
                self.assertEqual((line["result"], line["note"]), ("pass", ""), line)
                expected = {"answer": answer}
                if way in ("rest", "mcp_call"):
                    # A call carries no level in force: the answer and the audit row.
                    expected.update(rule=rule, caller_kind=caller)
                    self.assertTrue(line["audit_id"])
                else:
                    if answer == "wait":
                        # Only the reason text of an answer that waits names them.
                        expected.update(level=FAKE_MISSING[row]["level"], rule=rule)
                    if way == "mcp_preview" and row.startswith("package_"):
                        expected["registered"] = FAKE_MISSING[row]["shown"]
                self.assertEqual(line["expected"], expected)
                self.assertEqual(line["got"], expected)
        self.assertIn("cells: 15; ran and equal: 15; ran and different: 0;", text)
        # Every request that a waiting call made is rejected at the end.
        self.assertTrue(self.install.requests)
        self.assertEqual(
            {r["status"] for r in self.install.requests.values()}, {"rejected"}
        )

    def test_an_answer_that_runs_compares_no_level_in_force(self) -> None:
        _, _, _, lines = self.run_cases()
        self.assertEqual(
            lines[("package_safe:service_agent", "mcp_preview")]["expected"],
            {"answer": "run", "registered": "safe"},
        )
        self.assertEqual(
            lines[("package_safe:service_agent", "explain")]["expected"],
            {"answer": "run"},
        )
        self.assertEqual(
            lines[("package_caution:person", "explain")]["expected"], {"answer": "run"}
        )

    def test_another_level_in_force_fails_the_preview_and_the_explain_lines(
        self,
    ) -> None:
        # MEHO names caution where the plan says dangerous.
        self.install.missing = {"package_caution_marked": {"level": "caution"}}
        code, text, _, lines = self.run_cases()
        self.assertEqual(code, 1, text)
        note = "level in force: expected dangerous, got caution"
        for (cell, way), line in lines.items():
            with self.subTest(cell=cell, way=way):
                of_row = cell.startswith("package_caution_marked:")
                if of_row and way in ("mcp_preview", "explain"):
                    self.assertEqual((line["result"], line["note"]), ("fail", note))
                    self.assertEqual(line["got"]["level"], "caution")
                elif way != "console":
                    self.assertEqual(line["result"], "pass", line)
        self.assertIn(
            f"[FAIL] missing_attribute:package_caution_marked:person (explain): {note}",
            text,
        )

    def test_a_waiting_answer_that_names_no_level_in_force_fails(self) -> None:
        self.install.no_level_in_reason = True
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        for (cell, way), line in lines.items():
            with self.subTest(cell=cell, way=way):
                waits = line["expected"]["answer"] == "wait"
                if waits and way in ("mcp_preview", "explain"):
                    self.assertEqual(
                        (line["result"], line["note"]),
                        ("fail", "the answer names no level in force"),
                    )
                    self.assertNotIn("level", line["got"])
                elif way != "console":
                    self.assertEqual(line["result"], "pass", line)

    def test_a_level_word_that_is_not_a_level_is_written_as_its_kind_only(self) -> None:
        self.install.missing = {"import_no_preview": {"level": "strict"}}
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        line = lines[("import_no_preview:service_agent", "mcp_preview")]
        # The word has the form of a level, but it is not one of the four.
        self.assertEqual(line["got"]["level"], "(str of length 6)")
        # The preview shows the same word as safety_level: that fails too.
        self.assertEqual(
            line["note"],
            "the preview gave no level in force (safety_level): got (str of length 6); "
            "level in force: expected dangerous, got (str of length 6)",
        )

    def test_another_registered_level_fails_the_preview_line_of_a_package_row(
        self,
    ) -> None:
        self.install.missing = {"package_caution": {"shown": "dangerous"}}
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        # The fake still shows caution in force: below the registered level, so that fails too.
        note = (
            "registered level (registered_level): expected caution, got dangerous; "
            "level in force (safety_level) caution is below the registered level dangerous"
        )
        for caller in ("personal_agent", "service_agent"):
            line = lines[(f"package_caution:{caller}", "mcp_preview")]
            self.assertEqual((line["result"], line["note"]), ("fail", note))
        failed = [key for key, line in lines.items() if line["result"] == "fail"]
        self.assertEqual(len(failed), 2)

    def test_a_package_row_raised_above_its_registered_level_passes(self) -> None:
        # As v0.51.0 shows it: safety_level is the level in force (dangerous) and
        # registered_level the level the package registered (caution).
        code, text, _, lines = self.run_cases()
        self.assertEqual(code, 0, text)
        for caller in ("personal_agent", "service_agent"):
            line = lines[(f"package_caution_marked:{caller}", "mcp_preview")]
            self.assertEqual((line["result"], line["note"]), ("pass", ""))
            self.assertEqual(line["got"]["registered"], "caution")
            self.assertEqual(line["got"]["level"], "dangerous")

    def test_a_preview_with_no_registered_level_fails_and_reads_no_other_field(
        self,
    ) -> None:
        # safety_level holds the expected registered word, but it is not read for it.
        for value in (None, "", 7, ["caution"], "extreme"):
            with self.subTest(value=value):
                self.install.override = {
                    "preview": {"registered_level": value, "safety_level": "caution"}
                }
                code, _, _, lines = self.run_cases()
                self.assertEqual(code, 1)
                line = lines[("package_caution:service_agent", "mcp_preview")]
                self.assertEqual(line["result"], "fail")
                self.assertIn(
                    "registered level (registered_level): expected caution, got (",
                    line["note"],
                )
                self.assertNotEqual(line["got"]["registered"], "caution")
                # A preview line that does not compare the registered level fails too.
                previews = {
                    cell: x for (cell, way), x in lines.items() if way == "mcp_preview"
                }
                self.assertTrue(previews)
                for cell, x in previews.items():
                    self.assertEqual(x["result"], "fail", cell)
                    self.assertIn("registered_level", x["note"], cell)
                line = lines[("import_no_preview:service_agent", "mcp_preview")]
                self.assertIn(
                    "the preview gave no registered level (registered_level): got ",
                    line["note"],
                )
                self.assertNotIn("registered", line["got"])

    def test_a_level_in_force_below_the_registered_level_fails_a_line_without_one(
        self,
    ) -> None:
        # The plan names no registered level for an imported row; MEHO still shows no less in force.
        self.install.missing = {"import_no_preview": {"shown": "destructive"}}
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        note = "level in force (safety_level) dangerous is below the registered level destructive"
        for caller in ("personal_agent", "service_agent"):
            line = lines[(f"import_no_preview:{caller}", "mcp_preview")]
            self.assertEqual((line["result"], line["note"]), ("fail", note))
            self.assertNotIn("registered", line["got"])
        failed = [key for key, line in lines.items() if line["result"] == "fail"]
        self.assertEqual(len(failed), 2)

    def test_a_preview_with_no_level_in_force_fails(self) -> None:
        for value in (None, "", 7, ["dangerous"], "extreme"):
            with self.subTest(value=value):
                self.install.override = {"preview": {"safety_level": value}}
                code, _, _, lines = self.run_cases()
                self.assertEqual(code, 1)
                for (cell, way), line in lines.items():
                    if way == "mcp_preview":
                        self.assertEqual(line["result"], "fail", cell)
                        self.assertIn(
                            "the preview gave no level in force (safety_level)",
                            line["note"],
                        )
                    elif way != "console":
                        self.assertEqual(line["result"], "pass", (cell, way))

    def test_a_level_in_force_below_the_registered_level_fails(self) -> None:
        self.install.missing = {"package_caution_marked": {"level": "safe"}}
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        line = lines[("package_caution_marked:service_agent", "mcp_preview")]
        self.assertEqual(line["result"], "fail")
        self.assertIn(
            "level in force (safety_level) safe is below the registered level caution",
            line["note"],
        )

    def test_a_level_in_force_that_differs_from_the_reason_text_fails(self) -> None:
        # The old field shape: safety_level shows the registered level, not the one in force.
        self.install.override = {"preview": {"safety_level": "caution"}}
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        note = (
            "level in force (safety_level): the reason text says dangerous, got caution"
        )
        for caller in ("personal_agent", "service_agent"):
            line = lines[(f"package_caution_marked:{caller}", "mcp_preview")]
            self.assertEqual((line["result"], line["note"]), ("fail", note))
        # Explain shows no safety_level: its lines still pass.
        line = lines[("package_caution_marked:service_agent", "explain")]
        self.assertEqual(line["result"], "pass")

    def test_the_stored_level_of_an_imported_row_is_not_compared(self) -> None:
        # The plan names no stored level for an imported row.
        self.install.missing = {"import_no_preview": {"shown": "safe"}}
        code, text, _, lines = self.run_cases()
        self.assertEqual(code, 0, text)
        line = lines[("import_no_preview:service_agent", "mcp_preview")]
        self.assertEqual(
            line["got"],
            {"answer": "wait", "level": "dangerous", "rule": "model:always_waits"},
        )

    def test_a_wrong_rule_on_the_audit_row_fails_the_call_lines(self) -> None:
        self.install.wrong_rule = ("import_no_preview", "service_agent")
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        note = "audit row rule: expected model:always_waits, got model:wrong"
        for way in ("rest", "mcp_call"):
            line = lines[("import_no_preview:service_agent", way)]
            self.assertEqual((line["result"], line["note"]), ("fail", note))
        failed = [key for key, line in lines.items() if line["result"] == "fail"]
        self.assertEqual(len(failed), 2)

    def test_only_another_rule_in_the_reason_fails_the_preview_and_the_explain_lines(
        self,
    ) -> None:
        # The answer, the level in force and the audit row are right. Only the
        # rule in the reason text of the answer that waits is another one.
        for caller, ways in (
            ("person", ("explain",)),
            ("service_agent", ("mcp_preview", "explain")),
        ):
            with self.subTest(caller=caller):
                self.install.wrong_reason_rule = ("package_caution_marked", caller)
                code, text, _, lines = self.run_cases()
                self.assertEqual(code, 1, text)
                note = "rule: expected model:waits_for_person, got model:wrong"
                for way in ways:
                    line = lines[(f"package_caution_marked:{caller}", way)]
                    self.assertEqual((line["result"], line["note"]), ("fail", note))
                    self.assertEqual(line["got"]["answer"], "wait")
                    self.assertEqual(line["got"]["level"], "dangerous")
                    self.assertEqual(line["got"]["rule"], "model:wrong")
                failed = [
                    key for key, line in lines.items() if line["result"] == "fail"
                ]
                self.assertEqual(len(failed), len(ways))
                self.assertIn("ran and equal: 14; ran and different: 1;", text)

    def test_another_rule_of_the_plan_s_cell_fails_every_line_that_ran(self) -> None:
        # MEHO waits at the right level, but by another rule, for every kind of caller.
        other = ("wait", "model:always_waits")
        self.install.missing = {
            "package_caution_marked": {
                "cells": dict.fromkeys(
                    ("person", "personal_agent", "service_agent"), other
                )
            }
        }
        code, text, _, lines = self.run_cases()
        self.assertEqual(code, 1, text)
        for (cell, way), line in lines.items():
            with self.subTest(cell=cell, way=way):
                if way == "console":
                    continue
                if not cell.startswith("package_caution_marked:"):
                    self.assertEqual(line["result"], "pass", line)
                elif way in ("mcp_preview", "explain"):
                    note = (
                        "rule: expected model:waits_for_person, got model:always_waits"
                    )
                    self.assertEqual((line["result"], line["note"]), ("fail", note))
                else:
                    note = "audit row rule: expected model:waits_for_person, got model:always_waits"
                    self.assertEqual((line["result"], line["note"]), ("fail", note))
        self.assertIn("ran and equal: 12; ran and different: 3;", text)

    def test_a_waiting_answer_that_names_no_rule_fails(self) -> None:
        self.install.no_rule_in_reason = True
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        for (cell, way), line in lines.items():
            with self.subTest(cell=cell, way=way):
                waits = line["expected"]["answer"] == "wait"
                if waits and way in ("mcp_preview", "explain"):
                    self.assertEqual(
                        (line["result"], line["note"]),
                        ("fail", "the answer names no rule"),
                    )
                    self.assertNotIn("rule", line["got"])
                    self.assertEqual(line["got"]["level"], line["expected"]["level"])
                elif way != "console":
                    self.assertEqual(line["result"], "pass", line)

    def test_a_rule_in_the_reason_that_is_not_a_rule_id_is_written_as_its_kind_only(
        self,
    ) -> None:
        other = ("wait", "model:" + "x" * 80)
        self.install.missing = {
            "import_no_preview": {
                "cells": {
                    **FAKE_MISSING["import_no_preview"]["cells"],
                    "service_agent": other,
                }
            }
        }
        _, _, _, lines = self.run_cases()
        line = lines[("import_no_preview:service_agent", "explain")]
        # Too long for a rule id: the reason text names no rule the runner reads.
        self.assertEqual(
            (line["result"], line["note"]), ("fail", "the answer names no rule")
        )
        self.assertNotIn("x" * 80, json.dumps(line))

    def test_another_answer_fails_every_line_of_its_cell(self) -> None:
        # The package operation with no mark waits for a person in the console,
        # and the safe read waits for a service agent.
        waits = ("wait", "model:waits_for_person")
        self.install.missing = {
            "package_caution": {
                "cells": {**FAKE_MISSING["package_caution"]["cells"], "person": waits}
            },
            "package_safe": {
                "cells": {
                    **FAKE_MISSING["package_safe"]["cells"],
                    "service_agent": waits,
                }
            },
        }
        code, _, _, lines = self.run_cases()
        self.assertEqual(code, 1)
        line = lines[("package_caution:person", "explain")]
        self.assertEqual(
            (line["result"], line["note"]), ("fail", "expected run, got wait")
        )
        for way in ("rest", "mcp_call", "mcp_preview", "explain"):
            line = lines[("package_safe:service_agent", way)]
            self.assertEqual(line["result"], "fail", line)
            self.assertIn("expected run, got wait", line["note"])
        failed = [key for key, line in lines.items() if line["result"] == "fail"]
        self.assertEqual(len(failed), 5)

    def test_a_row_with_no_operation_in_the_stand_in_file_is_not_covered(self) -> None:
        def no_import(data: dict[str, Any]) -> None:
            del data["missing_attribute"]["import_with_preview"]

        code, text, _, lines = self.run_cases(no_import)
        self.assertEqual(code, 0, text)
        note = runner_module.NO_MISSING_OPERATION.format(row="import_with_preview")
        for (cell, way), line in lines.items():
            with self.subTest(cell=cell, way=way):
                if way == "console":
                    self.assertEqual(line["note"], runner_module.CONSOLE_WAY)
                elif cell.startswith("import_with_preview:"):
                    self.assertEqual(
                        (line["result"], line["note"]), ("not covered", note)
                    )
                else:
                    self.assertEqual(line["result"], "pass", line)
        self.assertIn("cells: 15; ran and equal: 12; ran and different: 0;", text)
        self.assertFalse(
            [
                x
                for x in self.install.log
                if MISSING_OPS["import_with_preview"] in str(x)
            ]
        )

    def test_an_operation_that_may_not_run_is_asked_only_by_preview_and_explain(
        self,
    ) -> None:
        def no_run(data: dict[str, Any]) -> None:
            data["missing_attribute"]["package_safe"]["may_run"] = False

        code, text, _, lines = self.run_cases(no_run)
        self.assertEqual(code, 0, text)
        for way in ("rest", "mcp_call"):
            line = lines[("package_safe:service_agent", way)]
            self.assertEqual(line["result"], "not covered")
            self.assertIn("does not let demo.missing.package_safe run", line["note"])
        self.assertEqual(
            lines[("package_safe:service_agent", "mcp_preview")]["result"], "pass"
        )
        self.assertEqual(
            lines[("package_safe:service_agent", "explain")]["result"], "pass"
        )

    def test_a_row_the_cases_file_does_not_have_is_refused_in_the_stand_in_file(
        self,
    ) -> None:
        def other_row(data: dict[str, Any]) -> None:
            data["missing_attribute"]["package_destructive"] = {
                "connector": "demo-1.0",
                "op_id": "demo.other",
            }

        code, _, err, lines = self.run_cases(other_row)
        self.assertEqual(code, 2)
        self.assertEqual(lines, {})
        self.assertIn("missing_attribute (entry 6): not a known key; known: ", err)
        self.assertNotIn("package_destructive", err)


class RetiredRulesTest(_RunsTheRunner, unittest.TestCase):
    """A stand-in file from before the rows of an operation that leaves out a fact."""

    def setUp(self) -> None:
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.install = self.enterContext(FakeInstall())
        self.cases = self.folder / "cases.json"
        self.cases.write_text(json.dumps(cases_module.generate(PLAN)), encoding="utf-8")
        self.cli = write_cli(self.folder)

    def test_the_retired_entries_are_the_plan_s_rules_with_no_level(self) -> None:
        no_level = [row["rule"] for row in PLAN["rule_table"] if "level" not in row]
        self.assertEqual(list(RETIRED_RULES), no_level)
        self.assertEqual(len(RETIRED_RULES), 6)
        cases = cases_module.generate(PLAN)["cases"]
        self.assertFalse(
            {c["rule"] for c in cases if c["table"] == "rule_table"} & {*RETIRED_RULES}
        )

    def test_a_file_with_retired_entries_stops_the_run_before_any_case(self) -> None:
        def old_file(data: dict[str, Any]) -> None:
            # As before: one operation for each of two of the six rules, and no new part.
            del data["missing_attribute"]
            for rule in ("deletes_not_declared", "effect_not_declared"):
                data["rules"][rule] = {
                    "connector": "demo-1.0",
                    "op_id": f"demo.rule.{rule}",
                }

        code, text, err, lines = self.run_runner(edit=old_file)
        self.assertEqual(code, 2)
        self.assertEqual((text, lines), ("", []))
        # Nothing was sent: the run stopped at the stand-in file.
        self.assertEqual(self.install.log, [])
        self.assertIn("the stand-in file cannot be used (StandInError): ", err)
        # Each retired entry that the file has is named, in the order of the plan, and no other.
        self.assertIn(
            "rules.effect_not_declared, rules.deletes_not_declared: retired.", err
        )
        self.assertNotIn("cannot_be_undone_not_declared", err)
        # What replaces them: the part missing_attribute, one operation for each row.
        self.assertIn(
            "the part missing_attribute names one operation for each row of an operation "
            "that leaves out a fact: package_caution_marked, package_caution, package_safe, "
            "import_with_preview, import_no_preview",
            err,
        )
        self.assertIn("Remove each of these entries.", err)

    def test_each_retired_entry_alone_stops_the_run(self) -> None:
        for rule in RETIRED_RULES:
            with self.subTest(rule=rule):

                def old_file(data: dict[str, Any], rule: str = rule) -> None:
                    data["rules"][rule] = {
                        "connector": "demo-1.0",
                        "op_id": "demo.other",
                    }

                code, _, err, lines = self.run_runner(edit=old_file)
                self.assertEqual((code, lines), (2, []))
                self.assertIn(f"rules.{rule}: retired.", err)

    def test_an_unknown_rule_name_keeps_its_error(self) -> None:
        def other_rule(data: dict[str, Any]) -> None:
            data["rules"]["erases_not_declared"] = {
                "connector": "demo-1.0",
                "op_id": "demo.other",
            }

        code, _, err, lines = self.run_runner(edit=other_rule)
        self.assertEqual((code, lines), (2, []))
        self.assertIn("rules (entry 11): not a known key; known: read, change, ", err)
        self.assertNotIn("retired", err)
        self.assertNotIn("erases_not_declared", err)

    def test_a_file_with_no_retired_entry_runs(self) -> None:
        code, text, err, lines = self.run_runner()
        self.assertEqual(code, 0, text)
        self.assertNotIn("retired", err)
        self.assertTrue(lines)


class RenewalTest(unittest.TestCase):
    """A login with a refresh token renews its token during a long run."""

    setUp = RunnerTest.setUp
    run_runner = RunnerTest.run_runner

    def renewing_run(self) -> tuple[int, str, str, list[dict[str, Any]]]:
        return self.run_runner(edit=with_renewal(self.install.url))

    def test_a_run_longer_than_the_token_life_passes_with_renewals(self) -> None:
        # Each token ends after 20 calls: the run is much longer than that.
        self.install.token_uses = 20
        code, text, _, lines = self.renewing_run()
        self.assertEqual(code, 0, text)
        self.assertFalse([x for x in lines if x["result"] == "fail"])
        self.assertGreater(self.install.unauthorized, 0)
        # One renewal at the first use of each login, and more after a token ended.
        self.assertGreater(len(self.install.renewals), len(LOGINS))

    def test_the_same_run_without_a_refresh_token_fails(self) -> None:
        self.install.token_uses = 20
        code, text, _, _ = self.run_runner()
        self.assertEqual(code, 1, text)
        self.assertEqual(self.install.renewals, [])

    def test_it_renews_before_the_token_ends(self) -> None:
        # A clock that moves one second at each look: a token lives 16 seconds.
        ticks = iter(range(10**9))
        self.install.expires_in = 16
        self.install.token_uses = 30
        with unittest.mock.patch(
            "policy_plan_install._now", lambda: float(next(ticks))
        ):
            code, text, _, _ = self.renewing_run()
        self.assertEqual(code, 0, text)
        self.assertEqual(self.install.unauthorized, 0)
        self.assertGreater(len(self.install.renewals), len(LOGINS))

    def test_after_renewals_the_cleanup_renews_first_and_rejects_every_request(
        self,
    ) -> None:
        self.install.token_uses = 20
        code, text, _, _ = self.renewing_run()
        self.assertEqual(code, 0, text)
        self.assertTrue(self.install.requests)
        for request in self.install.requests.values():
            self.assertEqual(request["status"], "rejected")
        self.assertIn(
            f"rejected at the end: {len(self.install.requests)}; may still wait: 0",
            text,
        )
        paths = [x["path"] for x in self.install.log]
        first_reject = next(
            i for i, path in enumerate(paths) if path.endswith("/reject")
        )
        before = self.install.log[first_reject - 1]
        self.assertEqual((before["path"], before.get("renewed")), (TOKEN_PATH, "admin"))

    def test_a_failed_renewal_stops_the_cases_and_still_tries_the_cleanup(self) -> None:
        self.install.token_uses = 20
        self.install.fail_renewals_after = 8
        code, text, err, lines = self.renewing_run()
        self.assertEqual(code, 1, text)
        self.assertIn("could not be renewed (HTTP 400)", err)
        self.assertTrue(lines)
        self.assertEqual(len(self.install.renewals), 8)
        paths = [x["path"] for x in self.install.log]
        # The ninth renewal is the first that fails: in the middle of the cases.
        first_failed = [i for i, path in enumerate(paths) if path == TOKEN_PATH][8]
        after = paths[first_failed + 1 :]
        self.assertFalse([path for path in after if path in _CASE_PATHS], after)
        # The cleanup still tried: the admin's renewal and a reject came after it.
        self.assertTrue([path for path in after if path.endswith("/reject")])
        waiting = [
            r for r in self.install.requests.values() if r["status"] == "pending"
        ]
        self.assertTrue(waiting)
        left = "\n".join(x for x in text.splitlines() if x.startswith("[left]"))
        for request in waiting:
            self.assertTrue(
                request["id"] in left or request["work_ref"] in left, request
            )

    def test_a_failed_renewal_at_any_point_leaves_one_line_for_each_started_case(
        self,
    ) -> None:
        # One case of each table, each with one way in: one line per case. After the
        # n-th request of the run, every token ends and the token address answers
        # HTTP 503: the next request answers HTTP 401 and its renewal fails.
        all_cases = cases_module.generate(PLAN)
        picked = []
        for case_id, way in (
            ("default_policy:dangerous:service_agent", "rest"),
            ("default_policy:caution:personal_agent", "mcp_call"),
            ("default_policy:safe:person", "mcp_preview"),
            ("default_policy:dangerous:person", "explain"),
            ("hard_limit:destructive:service_agent:standing_grant", "rest"),
            ("hard_limit:destructive:service_agent:agent_rule", "mcp_call"),
            ("approve:Admin:dangerous:unknown_requester", None),
            ("rule_table:deletes", None),
        ):
            case = copy.deepcopy(
                next(x for x in all_cases["cases"] if x["id"] == case_id)
            )
            if way is not None:
                case["ways"] = [way]
            picked.append(case)
        picked.append(
            next(x for x in all_cases["cases"] if x["table"] == "imported_level")
        )
        all_cases["cases"] = picked
        self.cases.write_text(json.dumps(all_cases), encoding="utf-8")

        def one_rule(data: dict[str, Any]) -> None:
            data["rules"] = {"deletes": data["rules"]["deletes"]}
            data["missing_attribute"] = {}

        edit = _with(with_covers, one_rule, with_renewal(self.install.url))
        started: list[str] = []
        in_set_up: list[bool] = []
        real_check_covers = runner_module.Runner.check_covers

        def check_covers(runner: Any) -> None:
            in_set_up.append(True)
            real_check_covers(runner)
            in_set_up.clear()

        patches = [
            unittest.mock.patch.object(
                runner_module.Runner, "check_covers", check_covers
            )
        ]
        for table in (
            "default_policy",
            "hard_limit",
            "approve",
            "rule_table",
            "imported_level",
        ):
            real = getattr(runner_module.Runner, f"_case_{table}")

            def handler(runner: Any, case: dict[str, Any], real: Any = real) -> Any:
                started.append(case["id"])
                return real(runner, case)

            patches.append(
                unittest.mock.patch.object(
                    runner_module.Runner, f"_case_{table}", handler
                )
            )
        sent = [0]
        stop_at = [10**9]
        fake = self.install

        def open_(request: Any, ca_file: str | None = None) -> Any:
            reply = _open(request, ca_file)
            sent[0] += 1
            if sent[0] == stop_at[0]:
                fake.all_expired = True
                fake.token_answer = (503, {"error": "temporarily_unavailable"})
            return reply

        patches.append(unittest.mock.patch("policy_plan_install._open", open_))
        for one in patches:
            self.enterContext(one)
        code, text, err, lines = self.run_runner(edit=edit)
        self.assertEqual(code, 0, text + err)
        self.assertEqual(len(lines), len(picked))
        total = sent[0]
        stopped_in_cases = 0
        for n in range(1, total + 1):
            with self.subTest(stop_after=n):
                started.clear()
                in_set_up.clear()
                sent[0], stop_at[0] = 0, n
                fake.all_expired, fake.token_answer = False, None
                fake.requests, fake.grants = {}, [grant()]
                fake.refresh_of = {value: name for name, value in REFRESH.items()}
                code, text, err, lines = self.run_runner(edit=edit)
                self.assertEqual(code, 1, text)
                cells = [x["cell"] for x in lines]
                self.assertEqual(len(cells), len(set(cells)), cells)
                # The case in the set-up of the covers has started too.
                self.assertEqual(
                    len(lines), len(started) + len(in_set_up), (cells, started)
                )
                if "the run stopped:" in err and lines:
                    stopped_in_cases += 1
                    self.assertEqual(lines[-1]["result"], "fail", lines[-1])
                    self.assertIn("could not be renewed (HTTP 503)", lines[-1]["note"])
        self.assertGreater(stopped_in_cases, len(picked))

    def test_no_token_or_refresh_token_reaches_any_output(self) -> None:
        for fail_after in (None, 8):
            with self.subTest(fail_after=fail_after):
                self.install.token_uses = 20
                self.install.fail_renewals_after = fail_after
                self.install.all_expired = False
                code, text, err, _ = self.renewing_run()
                self.assertEqual(code, 0 if fail_after is None else 1, text)
                written = (self.folder / "results.jsonl").read_text()
                secrets = [*TOKENS.values(), *REFRESH.values(), *self.install.issued]
                secrets += self.install.given_refresh
                self.assertGreater(len(secrets), len(TOKENS) + len(REFRESH))
                for secret in secrets:
                    for output in (text, err, written):
                        self.assertNotIn(secret, output)
        # The refresh token goes in the body of the request, never in its address.
        self.assertEqual(set(self.install.token_paths), {TOKEN_PATH})

    def test_a_refresh_token_needs_the_token_address_and_a_safe_address(self) -> None:
        def no_renew(data: dict[str, Any]) -> None:
            with_renewal(self.install.url)(data)
            del data["renew"]

        code, _, err, _ = self.run_runner(edit=no_renew)
        self.assertEqual(code, 2)
        self.assertIn("refresh_token_env: needs renew (token_url and client_id)", err)

        def plain_http(data: dict[str, Any]) -> None:
            with_renewal(self.install.url)(data)
            data["renew"]["token_url"] = "http://sso.example.test/token"

        code, _, err, _ = self.run_runner(edit=plain_http)
        self.assertEqual(code, 2)
        self.assertIn("renew.token_url: must be https://", err)
        self.assertEqual(self.install.log, [])

    def test_the_token_address_is_used_as_written(self) -> None:
        def with_slash(data: dict[str, Any]) -> None:
            with_renewal(self.install.url)(data)
            data["renew"]["token_url"] += "/"

        code, text, _, _ = self.run_runner(edit=with_slash)
        self.assertEqual(code, 0, text)
        self.assertEqual(set(self.install.token_paths), {TOKEN_PATH + "/"})

    def test_a_broken_answer_at_the_cleanup_renewal_still_rejects_and_fails_the_run(
        self,
    ) -> None:
        # Each login renews once, at its first use. The clean-up's renewal of the
        # admin's token then gets an HTTP 503 whose body breaks off.
        self.install.broken_renewals_after = len(LOGINS)
        code, text, err, _ = self.renewing_run()
        self.assertEqual(len(self.install.renewals), len(LOGINS))
        self.assertEqual(self.install.token_paths.count(TOKEN_PATH), len(LOGINS) + 1)
        self.assertTrue(self.install.requests)
        for request in self.install.requests.values():
            self.assertEqual(request["status"], "rejected")
        self.assertIn(
            f"rejected at the end: {len(self.install.requests)}; may still wait: 0",
            text,
        )
        self.assertNotIn("[left]", text)
        # Every request is rejected, but the failed renewal still fails the run.
        self.assertEqual(code, 1, text)
        self.assertIn(
            "the clean-up could not renew a token: "
            "the token of the login admin could not be renewed (HTTP 503)",
            err,
        )

    def test_a_failed_cleanup_renewal_still_rejects_with_the_token_in_hand(
        self,
    ) -> None:
        # Each token lives 300 seconds. At the clean-up it is 151 seconds old, so its
        # renewal is due, but it still works. The token address answers HTTP 503.
        clock = [0.0]
        self.install.expires_in = 300
        real_reject_all = runner_module.Runner.reject_all
        fake = self.install

        def reject_all(runner: Any) -> None:
            clock[0] = 151.0
            fake.token_answer = (503, {"error": "temporarily_unavailable"})
            real_reject_all(runner)

        with (
            unittest.mock.patch("policy_plan_install._now", lambda: clock[0]),
            unittest.mock.patch.object(runner_module.Runner, "reject_all", reject_all),
        ):
            code, text, err, _ = self.renewing_run()
        self.assertEqual(len(self.install.renewals), len(LOGINS))
        self.assertTrue(self.install.requests)
        for request in self.install.requests.values():
            self.assertEqual(request["status"], "rejected")
        self.assertIn(
            f"rejected at the end: {len(self.install.requests)}; may still wait: 0",
            text,
        )
        self.assertNotIn("[left]", text)
        self.assertEqual(code, 1, text)
        self.assertIn("could not be renewed (HTTP 503)", err)

    def test_a_later_failed_renewal_in_the_cleanup_still_rejects_with_the_token_in_hand(
        self,
    ) -> None:
        # Each token lives 300 seconds. The clean-up's first renewal works. Then the
        # next renewal falls due, the token address answers HTTP 503, and the token
        # in hand still works.
        clock = [0.0]
        self.install.expires_in = 300
        real_reject = runner_module.Runner._reject
        fake = self.install

        def reject(runner: Any, request: str, name: str) -> None:
            clock[0] = 400.0
            fake.token_answer = (503, {"error": "temporarily_unavailable"})
            real_reject(runner, request, name)

        with (
            unittest.mock.patch("policy_plan_install._now", lambda: clock[0]),
            unittest.mock.patch.object(runner_module.Runner, "_reject", reject),
        ):
            code, text, err, _ = self.renewing_run()
        # One renewal per login at its first use, and the clean-up's first renewal.
        self.assertEqual(self.install.renewals[-1], "admin")
        self.assertEqual(len(self.install.renewals), len(LOGINS) + 1)
        self.assertTrue(self.install.requests)
        for request in self.install.requests.values():
            self.assertEqual(request["status"], "rejected")
        self.assertIn(
            f"rejected at the end: {len(self.install.requests)}; may still wait: 0",
            text,
        )
        self.assertNotIn("[left]", text)
        self.assertEqual(code, 1, text)
        self.assertIn(
            "the clean-up could not renew a token: "
            "the token of the login admin could not be renewed (HTTP 503)",
            err,
        )

    def test_a_reject_with_http_401_and_a_broken_body_renews_and_retries_once(
        self,
    ) -> None:
        self.install.broken_reject_401_once = True
        code, text, _, _ = self.renewing_run()
        self.assertEqual(code, 0, text)
        # One renewal per login at its first use, the clean-up's renewal, and one after the 401.
        self.assertEqual(self.install.token_paths.count(TOKEN_PATH), len(LOGINS) + 2)
        self.assertEqual(self.install.renewals[-2:], ["admin", "admin"])
        paths = [x["path"] for x in self.install.log]
        rejects = [path for path in paths if path.endswith("/reject")]
        self.assertEqual(len(rejects), len(self.install.requests) + 1)
        self.assertEqual(rejects[0], rejects[1])
        for request in self.install.requests.values():
            self.assertEqual(request["status"], "rejected")
        self.assertIn(
            f"rejected at the end: {len(self.install.requests)}; may still wait: 0",
            text,
        )

    def test_a_renewal_that_fails_before_a_call_leaves_no_work_reference_open(
        self,
    ) -> None:
        real_preview = runner_module.Runner._preview
        fake = self.install

        def preview(runner: Any, login: Any, op: Any, way: str, ref: str) -> Any:
            reply = real_preview(runner, login, op, way, ref)
            # After the preview of a call, the token is due for renewal, and
            # the token address refuses it.
            fake.fail_renewals_after = 0
            login.key._renew_at = 0.0
            return reply

        with unittest.mock.patch.object(runner_module.Runner, "_preview", preview):
            code, text, err, _ = self.renewing_run()
        self.assertEqual(code, 1, text)
        self.assertIn("could not be renewed (HTTP 400)", err)
        paths = [x["path"] for x in self.install.log]
        self.assertNotIn("/api/v1/operations/call", paths)
        # The call was never sent: the clean-up looks for no request of it.
        self.assertNotIn("work reference", text)


def _closed_port() -> int:
    """A port of 127.0.0.1 where nothing listens: a connection to it is refused."""
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        return int(free.getsockname()[1])


class ReachTest(unittest.TestCase):
    """Before the first case the runner checks that the install and the token address answer."""

    run_runner = RunnerTest.run_runner

    def setUp(self) -> None:
        RunnerTest.setUp(self)
        self.ca, tls = make_ca(self.folder)
        self.install = self.enterContext(FakeInstall(tls))

    def assert_stopped_before_any_case(
        self, code: int, text: str, err: str, lines: Any
    ) -> None:
        self.assertEqual(code, 1, text)
        self.assertEqual(lines, [])
        self.assertEqual(self.install.log, [])
        for secret in [*TOKENS.values(), *REFRESH.values()]:
            for output in (text, err):
                self.assertNotIn(secret, output)

    def without_cli(self, data: dict[str, Any]) -> None:
        # The stand-in meho program does not trust the made-up CA: no explain lines.
        del data["cli"]

    def test_a_certificate_that_is_not_trusted_is_named_and_no_case_runs(self) -> None:
        code, text, err, lines = self.run_runner(edit=self.without_cli)
        self.assert_stopped_before_any_case(code, text, err, lines)
        self.assertIn(
            "the run stopped: the install cannot be reached: "
            "the server's certificate is not trusted: ",
            err,
        )
        self.assertNotIn("HTTP 0", err)

    def test_with_the_ca_file_the_same_server_is_reached(self) -> None:
        def trust(data: dict[str, Any]) -> None:
            with_renewal(self.install.url)(data)
            data["ca_file"] = str(self.ca)

        code, text, err, lines = self.run_runner(edit=trust)
        self.assertEqual(code, 0, text + err)
        self.assertTrue([x for x in lines if x["result"] == "pass"])
        # The meho command line gets the CA too (SSL_CERT_FILE): its explain lines pass.
        explain = [
            x for x in lines if x["way"] == "explain" and x["result"] != "not covered"
        ]
        self.assertTrue(explain, text)
        self.assertTrue(all(x["result"] == "pass" for x in explain), text)
        self.assertEqual(self.install.reached, ["/api/v1/health", TOKEN_PATH])
        # The token address is reached with the same CA.
        self.assertGreaterEqual(len(self.install.renewals), len(LOGINS))

    def test_a_token_address_that_is_not_trusted_stops_the_run(self) -> None:
        with FakeInstall() as plain:

            def renew_at_tls(data: dict[str, Any]) -> None:
                # The install answers plain HTTP; the token address needs the made-up CA.
                data["install"] = plain.url
                del data["cli"]
                with_renewal(self.install.url)(data)

            code, text, err, lines = self.run_runner(edit=renew_at_tls)
            self.assertEqual(plain.log, [])
        self.assert_stopped_before_any_case(code, text, err, lines)
        self.assertIn(
            "the token address (renew.token_url) cannot be reached: "
            "the server's certificate is not trusted: ",
            err,
        )

    def test_a_refused_connection_and_a_timeout_each_give_their_own_line(self) -> None:
        refused = f"http://127.0.0.1:{_closed_port()}"
        code, text, err, lines = self.run_runner(
            edit=lambda d: d.update(install=refused)
        )
        self.assert_stopped_before_any_case(code, text, err, lines)
        self.assertIn(
            "the install cannot be reached: the connection was refused\n", err
        )
        self.assertNotIn("timed out", err)

        # A server that takes the connection and never answers.
        silent = self.enterContext(socket.socket())
        silent.bind(("127.0.0.1", 0))
        silent.listen(1)
        quiet = f"http://127.0.0.1:{silent.getsockname()[1]}"
        with unittest.mock.patch("policy_plan_install.TIMEOUT", 1):
            code, text, err, lines = self.run_runner(
                edit=lambda d: d.update(install=quiet)
            )
        self.assert_stopped_before_any_case(code, text, err, lines)
        self.assertIn(
            "the install cannot be reached: the connection timed out after 1 seconds",
            err,
        )
        self.assertNotIn("refused", err)

    def test_a_ca_file_that_cannot_be_read_is_wrong_use(self) -> None:
        def missing(data: dict[str, Any]) -> None:
            data["ca_file"] = str(self.folder / "no-such-ca.pem")

        code, text, err, lines = self.run_runner(edit=missing)
        self.assertEqual(code, 2, text)
        self.assertIn(
            "ca_file: must name a readable PEM file with a CA certificate", err
        )
        self.assertEqual(lines, [])
        self.assertEqual(self.install.reached, [])


class KeyTest(unittest.TestCase):
    def test_a_renewed_token_and_refresh_token_are_hidden_at_once(self) -> None:
        with FakeInstall() as install:
            hider = Hider()
            renewal = Renewal(install.url + TOKEN_PATH, CLIENT_ID)
            key = Key("admin", TOKENS["admin"], hider, REFRESH["admin"], renewal)
            token = key.token()
            self.assertIn(token, install.issued)
            self.assertEqual(hider(f"{token} {install.given_refresh[0]}"), "*** ***")
            self.assertEqual(key.renewals, 1)

    def test_a_key_without_a_refresh_token_never_renews(self) -> None:
        key = Key("admin", TOKENS["admin"], Hider())
        self.assertEqual(key.token(), TOKENS["admin"])
        self.assertFalse(key.can_renew)
        with self.assertRaises(RenewalError):
            key.renew()

    def test_an_answer_with_no_token_is_a_failed_renewal(self) -> None:
        with FakeInstall() as install:
            renewal = Renewal(install.url + TOKEN_PATH, CLIENT_ID)
            for answer, code in (
                ((200, {"token_type": "Bearer"}), 200),
                ((200, {"access_token": ""}), 200),
                ((200, ["not", "an", "object"]), 200),
                ((503, {"error": "temporarily_unavailable"}), 503),
            ):
                install.token_answer = answer
                hider = Hider()
                key = Key("admin", TOKENS["admin"], hider, REFRESH["admin"], renewal)
                with self.assertRaisesRegex(
                    RenewalError, rf"could not be renewed \(HTTP {code}\)"
                ):
                    key.token()
                self.assertEqual(key.renewals, 0)
        with FakeInstall() as install:
            install.broken_renewals_after = 0
            broken = Renewal(install.url + TOKEN_PATH, CLIENT_ID)
            key = Key("admin", TOKENS["admin"], Hider(), REFRESH["admin"], broken)
            # An HTTP 503 whose body breaks off keeps its HTTP code.
            with self.assertRaisesRegex(
                RenewalError, r"could not be renewed \(HTTP 503\)"
            ):
                key.token()
        # No answer at all: nothing listens on that address any more.
        key = Key("admin", TOKENS["admin"], Hider(), REFRESH["admin"], renewal)
        with self.assertRaisesRegex(
            RenewalError,
            r"could not be renewed \(no answer: the connection was refused\)",
        ):
            key.token()


def _with(*edits: Any) -> Any:
    def edit(data: dict[str, Any]) -> None:
        for one in edits:
            one(data)

    return edit


class CoverTest(unittest.TestCase):
    """The agent-rule and the standing-grant cases: what proves them, and what does not."""

    setUp = RunnerTest.setUp
    run_runner = RunnerTest.run_runner

    def cover_lines(
        self, lines: list[dict[str, Any]], cover: str
    ) -> list[dict[str, Any]]:
        """The lines of the *cover* cases that the set-up decides (not the explain lines)."""
        found = [
            x
            for x in lines
            if x["cell"].endswith(f":{cover}")
            and x["note"] != runner_module.EXPLAIN_PARAMS
        ]
        self.assertTrue(found)
        return found

    def test_one_run_covers_an_agent_rule_case_and_a_standing_grant_case(self) -> None:
        self.install.agent_rule_columns = {"personal_agent", "service_agent"}
        self.install.grants = [grant()]
        code, text, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 0, text)
        for cover in ("agent_rule", "standing_grant"):
            covered = [
                x
                for x in self.cover_lines(lines, cover)
                if x["result"] != "not covered"
            ]
            self.assertTrue(covered, cover)
            self.assertEqual({x["result"] for x in covered}, {"pass"})
            for line in covered:
                # The fixed fields of a line; a call keeps its audit ID.
                self.assertEqual(
                    set(line),
                    {"cell", "way", "expected", "got", "result", "audit_id", "note"},
                )
                if line["way"] in ("rest", "mcp_call"):
                    self.assertIn(line["audit_id"], self.install.rows)
                    self.assertEqual(line["got"]["rule"], "model:destructive_waits")
        # In a tenant with an agent rule, the default cells it lets run are not
        # covered. Above the Operator's role limit (dangerous) the cell waits
        # with model:above_limit_waits, and the runner checks that.
        for caller in ("personal_agent", "service_agent"):
            for level in ("caution", "dangerous"):
                cell = [
                    x
                    for x in lines
                    if x["cell"] == f"default_policy:{level}:{caller}"
                    and x["note"] != runner_module.EXPLAIN_PARAMS
                ]
                self.assertTrue(cell)
                for line in cell:
                    if level == "caution":
                        self.assertEqual(line["result"], "not covered")
                        self.assertIn("an agent rule of this tenant", line["note"])
                        self.assertIn("model:agent_cell_runs", line["note"])
                        continue
                    self.assertEqual(line["result"], "pass", line)
                    self.assertEqual(line["got"]["answer"], "wait")
                    if line["way"] in ("rest", "mcp_call"):
                        self.assertEqual(line["got"]["rule"], "model:above_limit_waits")
        self.assertIn("may still wait: 0", text)
        for request in self.install.requests.values():
            self.assertEqual(request["status"], "rejected")

    def test_a_grant_case_counts_only_with_a_read_grant_for_this_login_op_and_target(
        self,
    ) -> None:
        other = {"op_id": "demo.dangerous"}
        for fields in (
            other,
            {"target_id": str(uuid.uuid4())},
            {"expires_at": "2020-01-01T00:00:00+00:00"},
            {"revoked_at": "2026-01-01T00:00:00+00:00"},
            {"connector_id": "other-1.0"},
            {"target_id": None},
        ):
            with self.subTest(fields=fields):
                self.install.grants = [grant(**fields)]
                code, text, _, lines = self.run_runner(edit=with_covers)
                self.assertEqual(code, 0, text)
                for line in self.cover_lines(lines, "standing_grant"):
                    self.assertEqual(line["result"], "not covered", line)
                    self.assertIn(
                        "no active standing grant of callers.service_agent_with_grant covers "
                        "demo.destructive on its target (1 grants read)",
                        line["note"],
                    )
        self.install.grants = []
        _, _, _, lines = self.run_runner(edit=with_covers)
        for line in self.cover_lines(lines, "standing_grant"):
            self.assertIn("(0 grants read)", line["note"])
        self.assertEqual(self.install.grant_reads[-1]["principal_sub"], ["service"])

    def test_a_grant_row_of_an_older_release_with_a_selector_does_not_count(
        self,
    ) -> None:
        """MEHO matches no call with a target product or name pattern, so neither does the read."""
        self.install.grants = [
            grant(target_id=None, target_product="demo", target_name_pattern="demo-*")
        ]
        code, text, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 0, text)
        results = {x["result"] for x in self.cover_lines(lines, "standing_grant")}
        self.assertEqual(results, {"not covered"})

    def test_the_grants_read_follows_every_page(self) -> None:
        self.install.grants = [grant(op_id=f"demo.other.{n}") for n in range(150)] + [
            grant()
        ]
        code, text, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 0, text)
        results = {x["result"] for x in self.cover_lines(lines, "standing_grant")}
        self.assertEqual(results, {"pass"})
        # The first read, one again for each REST and MCP check, and one
        # more after the MCP preview.
        offsets = [read["offset"] for read in self.install.grant_reads]
        self.assertEqual(offsets, [["0"], ["100"]] * 5)

    def test_a_failed_grants_read_fails_the_case(self) -> None:
        self.install.grants_code = 503
        code, _, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 1)
        for line in self.cover_lines(lines, "standing_grant"):
            self.assertEqual(line["result"], "fail", line)
            self.assertIn("reading the grants answered HTTP 503", line["note"])

    def test_a_target_that_cannot_be_read_fails_the_grant_case(self) -> None:
        def other_target(data: dict[str, Any]) -> None:
            data["levels"]["destructive"]["target"] = "demo-gone"

        self.install.grants = [grant()]
        code, _, _, lines = self.run_runner(edit=_with(with_covers, other_target))
        self.assertEqual(code, 1)
        for line in self.cover_lines(lines, "standing_grant"):
            self.assertEqual(line["result"], "fail", line)
            self.assertIn(
                "reading the target of demo.destructive answered HTTP 404", line["note"]
            )
        self.assertFalse(self.install.grant_reads)

    def test_two_different_answers_do_not_prove_an_agent_rule(self) -> None:
        # The call of the login with the rule runs, but MEHO names another rule.
        self.install.agent_rule_columns = {"personal_agent", "service_agent"}
        self.install.agent_rule_name = "model:standing_grant_runs"
        _, _, _, lines = self.run_runner(edit=with_covers)
        for line in self.cover_lines(lines, "agent_rule"):
            self.assertEqual(line["result"], "not covered", line)
            self.assertIn("MEHO does not say that an agent rule decided", line["note"])
            self.assertIn("run with the rule model:standing_grant_runs", line["note"])
            self.assertIn(
                "the proof needs run with model:agent_cell_runs", line["note"]
            )
        # Nothing is proven, so the default cells are checked, and they differ.
        cell = next(
            x for x in lines if x["cell"] == "default_policy:caution:service_agent"
        )
        self.assertEqual(cell["result"], "fail")

    def test_without_a_rule_the_agent_rule_case_is_not_covered(self) -> None:
        code, text, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 0, text)
        for line in self.cover_lines(lines, "agent_rule"):
            self.assertEqual(line["result"], "not covered", line)
            self.assertIn(
                "answered wait with the rule model:waits_for_person", line["note"]
            )

    def test_a_role_limit_in_the_agent_rule_set_up_is_not_covered(self) -> None:
        def reader_with_rule(data: dict[str, Any]) -> None:
            data["callers"]["personal_agent_with_rule"] = "reader"

        self.install.agent_rule_columns = {"personal_agent"}
        code, text, _, lines = self.run_runner(
            edit=_with(with_covers, reader_with_rule)
        )
        self.assertNotIn("[FAIL] hard_limit", text)
        cell = self.cover_lines(lines, "agent_rule")
        cell = [x for x in cell if ":personal_agent:" in x["cell"]]
        self.assertTrue(cell)
        for line in cell:
            self.assertEqual(line["result"], "not covered", line)
            self.assertIn("a known role limit", line["note"])
        self.assertIn(code, (0, 1))

    def test_a_role_limit_on_the_audit_read_of_the_agent_rule_set_up_is_not_covered(
        self,
    ) -> None:
        self.install.agent_rule_columns = {"personal_agent", "service_agent"}
        self.install.refused_reads = {"audit"}
        _, text, _, lines = self.run_runner(edit=with_covers)
        self.assertNotIn(
            "[FAIL] hard_limit:destructive:personal_agent:agent_rule", text
        )
        for line in self.cover_lines(lines, "agent_rule"):
            self.assertEqual(line["result"], "not covered", line)
            self.assertIn(
                "a known role limit: the audit row could not be read (HTTP 403 insufficient_role)",
                line["note"],
            )
        # Any other answer of that read is still a fault.
        self.install.refused_reads = set()
        self.install.audit_show_code = 503
        _, _, _, lines = self.run_runner(edit=with_covers)
        for line in self.cover_lines(lines, "agent_rule"):
            self.assertEqual(line["result"], "fail", line)
            self.assertIn("the audit row could not be read (HTTP 503)", line["note"])

    def test_an_agent_login_above_operator_is_refused(self) -> None:
        def admin_agent(data: dict[str, Any]) -> None:
            data["logins"]["agent"]["role"] = "Admin"

        code, _, err, _ = self.run_runner(edit=admin_agent)
        self.assertEqual(code, 2)
        self.assertIn("an agent login acts as an Operator at most", err)

    def test_the_example_gives_the_rule_and_the_grant_to_logins_that_hold_the_role(
        self,
    ) -> None:
        import yaml

        data = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
        # The example's agent rules name the role Operator: each login holds it.
        for key in ("personal_agent_with_rule", "service_agent_with_rule"):
            self.assertEqual(data["logins"][data["callers"][key]]["role"], "Operator")
        for login in data["logins"].values():
            if login["kind"] == "agent":
                self.assertIn(login["role"], ("Reader", "Operator"))
        # MEHO reads standing grants only for a service login.
        granted = data["logins"][data["callers"]["service_agent_with_grant"]]
        self.assertEqual(granted["kind"], "service")

    def _example_policy(self) -> dict[str, Any]:
        """The two policy files that the example shows in its comments, as one mapping."""
        install, tenant = example_policy_files()
        self.assertEqual(set(install), {"policy", "limits"})
        self.assertEqual(set(tenant), {"policy", "agents"})
        return {"limits": install["limits"], "agents": tenant["agents"]}

    def test_the_rule_of_the_example_proves_both_agent_rule_cases(self) -> None:
        # The fake reads the rules as the policy model does: a cell runs only
        # when every role that can reach its level has a rule.
        policy = self._example_policy()
        self.install.agent_rules = policy["agents"]
        self.install.agent_limits = policy["limits"]
        code, text, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 0, text)
        found = self.cover_lines(lines, "agent_rule")
        self.assertEqual(
            {x["cell"].split(":")[2] for x in found},
            {"personal_agent", "service_agent"},
        )
        self.assertEqual({x["result"] for x in found}, {"pass"})
        for rule in policy["agents"]:
            self.assertEqual(set(rule["roles"]), {"Operator", "Admin"})
            self.assertEqual(policy["limits"][rule["caller"]], rule["up_to"])

    def test_a_rule_for_the_operator_role_alone_proves_no_agent_rule_case(self) -> None:
        # An Admin can reach caution too and has no rule: the cell waits.
        policy = self._example_policy()
        self.install.agent_rules = [
            {**rule, "roles": ["Operator"]} for rule in policy["agents"]
        ]
        self.install.agent_limits = policy["limits"]
        code, text, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 0, text)
        for line in self.cover_lines(lines, "agent_rule"):
            self.assertEqual(line["result"], "not covered", line)
            self.assertIn(
                "answered wait with the rule model:waits_for_person", line["note"]
            )

    def test_a_failed_preview_says_meho_s_error_code(self) -> None:
        self.install.preview_status = {"demo.rule.read": "error"}
        for code, shown in (
            ("invalid_params", "invalid_params"),
            # A broken stored schema, not a wrong input: MEHO's own code.
            ("invalid_op_schema", "invalid_op_schema"),
            # A value MEHO does not define: only its kind and length.
            ("made_up_code", "(str of length 12)"),
        ):
            with self.subTest(code=code):
                self.install.override["preview"] = {"extras": {"error_code": code}}
                _, _, _, lines = self.run_runner()
                rule = next(x for x in lines if x["cell"] == "rule_table:read")
                self.assertEqual(rule["result"], "fail")
                self.assertIn(f"with status error ({shown})", rule["note"])

    def test_a_preview_refused_before_approval_shows_the_code_and_no_text(self) -> None:
        # MEHO's answer when an operation refuses to wait for approval. Its
        # error text and its reason can hold values of the call.
        words = ["made-up-" + uuid.uuid4().hex for _ in range(2)]
        self.install.preview_status = {"demo.rule.read": "error"}
        self.install.override["preview"] = {
            "error": f"refused before approval: {words[0]}",
            "extras": {"error_code": "refused_before_approval", "reason": words[1]},
        }
        _, text, err, lines = self.run_runner()
        rule = next(x for x in lines if x["cell"] == "rule_table:read")
        self.assertEqual(rule["result"], "fail")
        self.assertIn("with status error (refused_before_approval)", rule["note"])
        written = (self.folder / "results.jsonl").read_text()
        for word in words:
            self.assertNotIn(word, text + err + written)

    def test_the_fixed_list_holds_every_code_of_a_preview_answer(self) -> None:
        # The codes of ``operations/_request_preview.py`` and of the builders it uses.
        for code in (
            "unknown_op",
            "unknown_connector",
            "connector_package_not_installed",
            "connector_code_not_installed",
            "operation_left_out",
            "ingested_ops_not_accepted",
            "imported_under_another_name",
            "target_required",
            "target_connector_mismatch",
            "connector_not_allowed",
            "unqualified_target_version",
            "no_connector",
            "ambiguous_connector",
            "invalid_params",
            "invalid_op_schema",
            "preview_unavailable",
            "dispatch_error",
            "license_read_off",
            "denied",
            "refused_before_approval",
        ):
            self.assertEqual(
                runner_module.shape(code, runner_module._ERROR_CODES), code
            )

    def test_the_grant_login_must_be_a_service_login(self) -> None:
        def agent_with_grant(data: dict[str, Any]) -> None:
            data["callers"]["service_agent_with_grant"] = "agent"

        self.install.grants = [grant(principal_sub="agent")]
        code, _, err, lines = self.run_runner(edit=_with(with_covers, agent_with_grant))
        self.assertEqual(code, 2)
        self.assertIn(
            "callers.service_agent_with_grant: a service login (kind: service)", err
        )
        self.assertEqual(lines, [])
        self.assertFalse(self.install.grant_reads)

    def test_a_grant_that_ends_between_two_checks_counts_no_more(self) -> None:
        for fields in (
            {"revoked_at": "2026-01-01T00:00:00+00:00"},
            {"expires_at": "2020-01-01T00:00:00+00:00"},
        ):
            with self.subTest(fields=fields):
                self.install.grants = [grant()]
                self.install.grant_reads = []
                # The first read and the check of the first way see the grant.
                self.install.end_grants_after = (2, fields)
                code, text, _, lines = self.run_runner(edit=with_covers)
                self.assertEqual(code, 0, text)
                found = self.cover_lines(lines, "standing_grant")
                self.assertEqual(
                    [x["result"] for x in found], ["pass", "not covered", "not covered"]
                )
                for line in found[1:]:
                    self.assertIn(
                        "no active standing grant of callers.service_agent_with_grant",
                        line["note"],
                    )
                self.assertEqual(len(self.install.grant_reads), 4)

    def test_the_grant_must_name_the_connector_that_meho_picks(self) -> None:
        # The call names demo-1.0; MEHO picks demo-0.9 for the target and
        # looks for a grant of that connector.
        self.install.picked_connector = "demo-0.9"
        self.install.grants = [grant(connector_id="demo-1.0")]
        code, text, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 0, text)
        for line in self.cover_lines(lines, "standing_grant"):
            self.assertEqual(line["result"], "not covered", line)
            self.assertIn(
                "no active standing grant of callers.service_agent_with_grant",
                line["note"],
            )
            self.assertIn("MEHO picks another connector for this call", line["note"])
            self.assertNotIn("demo-0.9", line["note"])
        self.install.grants = [grant(connector_id="demo-0.9")]
        code, text, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 0, text)
        results = [x["result"] for x in self.cover_lines(lines, "standing_grant")]
        self.assertEqual(results, ["pass", "pass", "pass"])

    def test_a_preview_without_a_connector_fails_the_grant_case(self) -> None:
        self.install.grants = [grant()]
        self.install.override["preview"] = {"connector_id": None}
        code, _, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 1)
        for line in self.cover_lines(lines, "standing_grant"):
            self.assertEqual(line["result"], "fail", line)
            self.assertIn("the preview names no connector_id", line["note"])

    def test_an_ordinary_grant_counts_and_the_destructive_call_still_waits(
        self,
    ) -> None:
        # MEHO has no delete grant any more: every grant shows delete_grant
        # false, and an older answer may leave the field out. Such a grant
        # covers the call, and the call must still wait.
        no_kind = grant()
        del no_kind["delete_grant"]
        for row in (grant(), no_kind):
            with self.subTest(row=row.get("delete_grant")):
                self.install.grants = [row]
                code, text, _, lines = self.run_runner(edit=with_covers)
                self.assertEqual(code, 0, text)
                found = self.cover_lines(lines, "standing_grant")
                self.assertEqual([x["result"] for x in found], ["pass", "pass", "pass"])
                for line in found:
                    self.assertEqual(line["got"]["answer"], "wait")
                    if line["way"] in ("rest", "mcp_call"):
                        self.assertEqual(line["got"]["rule"], "model:destructive_waits")

    def test_a_destructive_call_that_runs_with_a_grant_fails(self) -> None:
        # A build where the grant lets the destructive call run breaks the hard limit.
        self.install.grants = [grant()]
        self.install.override["call"] = {"status": "ok"}
        self.install.override["preview"] = {"policy_verdict": "auto-execute"}
        code, _, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 1)
        found = self.cover_lines(lines, "standing_grant")
        self.assertEqual({x["result"] for x in found}, {"fail"})
        for line in found:
            self.assertIn("expected wait, got run", line["note"])

    def test_a_grant_that_ends_during_the_preview_of_a_call_stops_the_call(
        self,
    ) -> None:
        # The previews of the service login: 1 the set-up, 2 the one that
        # prepares the REST call, 3 the one that prepares the MCP call.
        for fields in (
            {"revoked_at": "2026-01-01T00:00:00+00:00"},
            {"expires_at": "2020-01-01T00:00:00+00:00"},
        ):
            for nth, expected, sent in (
                (2, ["not covered", "not covered", "not covered"], 0),
                (3, ["pass", "not covered", "not covered"], 1),
            ):
                with self.subTest(fields=fields, preview=nth):
                    self.install.grants = [grant()]
                    self.install.previews_of = {}
                    self.install.requests = {}
                    self.install.end_grants_on_preview = ("service", nth, fields)
                    code, text, _, lines = self.run_runner(edit=with_covers)
                    self.assertEqual(code, 0, text)
                    found = self.cover_lines(lines, "standing_grant")
                    self.assertEqual([x["result"] for x in found], expected)
                    stopped = found[nth - 2]
                    self.assertIn(stopped["way"], ("rest", "mcp_call"))
                    self.assertIn(
                        "no active standing grant of callers.", stopped["note"]
                    )
                    self.assertIsNone(stopped["audit_id"])
                    # The call after that preview was never sent.
                    calls = [
                        r
                        for r in self.install.requests.values()
                        if r["login"] == "service"
                    ]
                    self.assertEqual(len(calls), sent)
                    self.assertNotIn("[left]", text)

    def test_a_grant_that_ends_while_a_token_is_renewed_after_http_401_stops_the_call(
        self,
    ) -> None:
        # The first call of the service login on that way answers HTTP 401;
        # the grant ends while the runner renews the token.
        for way, expected, sent in (
            ("rest", ["not covered", "not covered", "not covered"], 0),
            ("mcp", ["pass", "not covered", "not covered"], 1),
        ):
            with self.subTest(way=way):
                self.install = self.enterContext(FakeInstall())
                self.install.grants = [grant()]
                self.install.end_grants_on_401 = (
                    "service",
                    way,
                    {"revoked_at": "2026-01-01T00:00:00+00:00"},
                )
                edit = _with(with_covers, with_renewal(self.install.url))
                code, text, _, lines = self.run_runner(edit=edit)
                self.assertEqual(code, 0, text)
                found = self.cover_lines(lines, "standing_grant")
                self.assertEqual([x["result"] for x in found], expected)
                stopped = found[sent]
                self.assertEqual(
                    stopped["way"], {"rest": "rest", "mcp": "mcp_call"}[way]
                )
                self.assertIn("no active standing grant of callers.", stopped["note"])
                self.assertIsNone(stopped["audit_id"])
                # The token was renewed after the HTTP 401, and the call was not sent again.
                self.assertEqual(self.install.renewals.count("service"), 2)
                calls = [
                    r for r in self.install.requests.values() if r["login"] == "service"
                ]
                self.assertEqual(len(calls), sent)
                self.assertNotIn("[left]", text)

    def test_a_grant_revoked_while_the_renewed_token_opens_its_mcp_session_stops_the_call(
        self,
    ) -> None:
        # The first MCP call of the service login answers HTTP 401. The runner
        # renews the token. The grant is revoked while the new token opens
        # its MCP session, so call_operation is not sent again.
        self.install.grants = [grant()]
        self.install.end_grants_on_401 = (
            "service",
            "mcp",
            {"revoked_at": "2026-01-01T00:00:00+00:00"},
        )
        self.install.end_grants_at_mcp_start = True
        edit = _with(with_covers, with_renewal(self.install.url))
        code, text, _, lines = self.run_runner(edit=edit)
        self.assertEqual(code, 0, text)
        found = self.cover_lines(lines, "standing_grant")
        self.assertEqual([x["way"] for x in found], ["rest", "mcp_call", "mcp_preview"])
        self.assertEqual(
            [x["result"] for x in found], ["pass", "not covered", "not covered"]
        )
        self.assertIn("no active standing grant of callers.", found[1]["note"])
        self.assertIsNone(found[1]["audit_id"])
        # The grant was active until the renewed token opened its session.
        self.assertIsNone(self.install._mcp_start_ends_grants)
        self.assertEqual(self.install.renewals.count("service"), 2)
        # Only the REST call of the case made a request: no second call_operation.
        calls = [r for r in self.install.requests.values() if r["login"] == "service"]
        self.assertEqual(len(calls), 1)
        self.assertNotIn("[left]", text)

    def test_a_failed_request_read_fails_the_line_whatever_kind_an_earlier_read_showed(
        self,
    ) -> None:
        # The first request of the grant login says that it is a person's
        # login. The read of the next request answers HTTP 503.
        self.install.grants = [grant()]
        self.install.principal_kinds = {"service": "user"}
        self.install.row_kinds = {"service": "personal_agent"}
        self.install.request_read_fails = ("service", 2, 503)
        code, text, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 1)
        found = self.cover_lines(lines, "standing_grant")
        self.assertEqual([x["way"] for x in found], ["rest", "mcp_call", "mcp_preview"])
        first, second = found[0], found[1]
        self.assertEqual(first["result"], "not covered", first)
        self.assertIn("(principal_kind: user)", first["note"])
        self.assertEqual(second["result"], "fail", second)
        self.assertIn(
            "the request of the call could not be read (HTTP 503)", second["note"]
        )
        self.assertNotIn("principal_kind", second["note"])
        # The failed line keeps what MEHO answered, and its audit ID.
        self.assertEqual(second["got"]["answer"], "wait")
        self.assertIn(second["audit_id"], self.install.rows)
        self.assertIn(
            "[FAIL] hard_limit:destructive:service_agent:standing_grant (mcp_call): ",
            text,
        )

    def test_a_failed_request_read_in_the_agent_rule_set_up_fails_the_case(
        self,
    ) -> None:
        # At dangerous the call of the Operator login with the rule waits
        # (above its role limit). The read of that request answers HTTP 503.
        self.install.agent_rule_columns = {"personal_agent", "service_agent"}
        self.install.request_read_fails = ("operator", 1, 503)
        code, _, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 1)
        found = [
            x
            for x in self.cover_lines(lines, "agent_rule")
            if x["cell"] == "hard_limit:destructive:personal_agent:agent_rule"
        ]
        for line in found:
            self.assertEqual(line["result"], "fail", line)
            self.assertIn(
                "the agent-rule check of callers.personal_agent_with_rule at dangerous: "
                "the request of the call could not be read (HTTP 503)",
                line["note"],
            )

    def test_a_grant_revoked_during_the_mcp_preview_does_not_count(self) -> None:
        # The previews of the service login: 1 the set-up, 2 and 3 the ones
        # that prepare the REST and the MCP call, 4 the MCP preview check.
        for fields in (
            {"revoked_at": "2026-01-01T00:00:00+00:00"},
            {"expires_at": "2020-01-01T00:00:00+00:00"},
        ):
            with self.subTest(fields=fields):
                self.install.grants = [grant()]
                self.install.previews_of = {}
                self.install.end_grants_on_preview = ("service", 4, fields)
                code, text, _, lines = self.run_runner(edit=with_covers)
                self.assertEqual(code, 0, text)
                found = self.cover_lines(lines, "standing_grant")
                self.assertEqual(
                    [x["way"] for x in found], ["rest", "mcp_call", "mcp_preview"]
                )
                self.assertEqual(
                    [x["result"] for x in found], ["pass", "pass", "not covered"]
                )
                self.assertIn(
                    "the grant read before the preview is not active after it",
                    found[2]["note"],
                )

    def test_a_login_that_meho_calls_a_person_is_not_covered_and_keeps_the_answer(
        self,
    ) -> None:
        # MEHO says on the request and on the audit row that the login is a
        # person's: the comparison with the plan is not counted, not failed.
        self.install.grants = [grant()]
        self.install.principal_kinds = {"service": "user"}
        self.install.row_kinds = {"service": "personal_agent"}
        code, text, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 0, text)
        found = self.cover_lines(lines, "standing_grant")
        self.assertEqual([x["way"] for x in found], ["rest", "mcp_call", "mcp_preview"])
        for line in found:
            self.assertEqual(line["result"], "not covered", line)
            self.assertIn(
                "MEHO does not say that callers.service_agent_with_grant is a service "
                "login (principal_kind: user)",
                line["note"],
            )
        for line in found[:2]:
            self.assertIn(line["audit_id"], self.install.rows)
            self.assertEqual(line["got"]["answer"], "wait")
            self.assertEqual(line["got"]["caller_kind"], "personal_agent")
        # A read that fails stays a failure.
        self.install.audit_show_code = 503
        code, _, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 1)
        found = self.cover_lines(lines, "standing_grant")
        for line in found[:2]:
            self.assertEqual(line["result"], "fail", line)
            self.assertIn("the audit row could not be read (HTTP 503)", line["note"])

    def test_a_login_that_meho_does_not_call_a_service_login_is_not_covered(
        self,
    ) -> None:
        # The stand-in file says kind: service, and a grant row names the
        # login. MEHO itself says what the login is, on its request.
        self.install.grants = [grant()]
        for kind, shown in (
            ("agent", "agent"),
            (None, "missing"),
            ("odd-kind", "(str of length 8)"),
        ):
            with self.subTest(kind=kind):
                self.install.principal_kinds = {"service": kind}
                code, text, _, lines = self.run_runner(edit=with_covers)
                self.assertEqual(code, 0, text)
                found = self.cover_lines(lines, "standing_grant")
                self.assertEqual(
                    [x["way"] for x in found], ["rest", "mcp_call", "mcp_preview"]
                )
                for line in found:
                    self.assertEqual(line["result"], "not covered", line)
                    self.assertIn(
                        "MEHO does not say that callers.service_agent_with_grant is a service "
                        f"login (principal_kind: {shown})",
                        line["note"],
                    )
                    # A call line keeps what MEHO answered, and its audit ID.
                    if line["way"] != "mcp_preview":
                        self.assertIn(line["audit_id"], self.install.rows)
                        self.assertEqual(line["got"]["answer"], "wait")
                self.assertIn("may still wait: 0", text)

    def test_a_grant_preview_counts_only_after_meho_says_the_login_kind(self) -> None:
        # No real call is sent, so no request shows what kind of login MEHO sees.
        def no_destructive_call(data: dict[str, Any]) -> None:
            data["levels"]["destructive"]["may_run"] = False

        self.install.grants = [grant()]
        code, text, _, lines = self.run_runner(
            edit=_with(with_covers, no_destructive_call)
        )
        self.assertEqual(code, 0, text)
        line = next(
            x
            for x in self.cover_lines(lines, "standing_grant")
            if x["way"] == "mcp_preview"
        )
        self.assertEqual(line["result"], "not covered", line)
        self.assertIn(
            "no request of callers.service_agent_with_grant in this run", line["note"]
        )

    def test_a_role_limit_on_a_read_of_the_grant_set_up_is_not_covered(self) -> None:
        self.install.grants = [grant()]
        for read, what in (
            ("target", "the target of demo.destructive"),
            ("grants", "the grants"),
        ):
            with self.subTest(read=read):
                self.install.refused_reads = {read}
                code, text, _, lines = self.run_runner(edit=with_covers)
                self.assertEqual(code, 0, text)
                self.assertNotIn("[FAIL] hard_limit", text)
                for line in self.cover_lines(lines, "standing_grant"):
                    self.assertEqual(line["result"], "not covered", line)
                    self.assertIn(
                        f"a known role limit: the admin login may not read {what} (HTTP 403)",
                        line["note"],
                    )

    def test_a_role_limit_on_a_later_read_of_the_grants_is_not_covered(self) -> None:
        # The set-up reads work; MEHO refuses the read for the first check.
        self.install.grants = [grant()]
        self.install.refuse_grants_after = 1
        code, text, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 0, text)
        for line in self.cover_lines(lines, "standing_grant"):
            self.assertEqual(line["result"], "not covered", line)
            self.assertIn(
                "the admin login may not read the grants (HTTP 403)", line["note"]
            )
        self.assertFalse(
            [r for r in self.install.requests.values() if r["login"] == "service"]
        )

    def test_a_role_refusal_in_the_agent_rule_set_up_leaves_no_open_call(self) -> None:
        # A login with nobody else's calls, so the refusal touches only the set-up.
        def lone_with_rule(data: dict[str, Any]) -> None:
            data["callers"]["service_agent_with_rule"] = "lone"
            del data["requesters"]["unknown_requester"]

        self.install.call_refused = {("lone", "caution"), ("lone", "dangerous")}
        code, text, _, lines = self.run_runner(edit=_with(with_covers, lone_with_rule))
        self.assertEqual(code, 0, text)
        self.assertNotIn("[left]", text)
        self.assertIn("may still wait: 0", text)
        found = [
            x
            for x in self.cover_lines(lines, "agent_rule")
            if ":service_agent:" in x["cell"]
        ]
        for line in found:
            self.assertEqual(line["result"], "not covered", line)
            self.assertIn("a known role limit", line["note"])
            self.assertIn("HTTP 403", line["note"])

    def test_a_cases_file_without_the_proof_says_to_make_it_again(self) -> None:
        # The shape that the generator wrote before it wrote the proof.
        cases = cases_module.generate(PLAN)
        for case in cases["cases"]:
            case.pop("proof", None)
        self.cases.write_text(json.dumps(cases), encoding="utf-8")
        code, _, err, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 2)
        self.assertIn("the cases file is from an older policy_plan_cases.py", err)
        self.assertIn(
            "hard_limit:destructive:personal_agent:agent_rule has no proof", err
        )
        self.assertIn("make the cases file again", err)
        self.assertNotIn("Traceback", err)
        self.assertNotIn("KeyError", err)
        self.assertEqual(lines, [])
        self.assertEqual(self.install.log, [])


TIMED_OUT = _fault(TimeoutError())
_DETAIL = b'{"detail": "made-up"}'
#: Each way a step of a call can fail: what the HTTP layer gives the runner
#: for it, and the reason that the report names.
FAILURES: dict[str, tuple[tuple[Any, ...], str]] = {
    "HTTP 401": ((401, {}, _DETAIL, ""), "HTTP 401"),
    "HTTP 403": ((403, {}, _DETAIL, ""), "HTTP 403"),
    "HTTP 503": ((503, {}, _DETAIL, ""), "HTTP 503"),
    "a timeout": ((0, {}, b"", TIMED_OUT), f"no HTTP answer: {TIMED_OUT}"),
    "not JSON": (
        (200, {"Content-Type": "text/html"}, b"<html>made-up</html>", ""),
        "HTTP 200, but not the expected JSON",
    ),
}
#: The token address says these two in its own words.
TOKEN_REASONS = {"a timeout": f"no answer: {TIMED_OUT}", "not JSON": "HTTP 200"}
#: One more way for the call itself to fail: MEHO saves the request and then
#: fails the call (``audit_commit_failed``). A read still shows the request.
SAVED = "audit_commit_failed"

#: How a report names each step that failed; ``{why}`` is the reason. ``lookup``
#: is the step ``audit`` of a call whose answer gave no audit ID.
SAYS = {
    "token": "not sent: the token of the login {login} could not be renewed ({why})",
    "session": "not sent: the MCP session did not start ({why})",
    "preview": "not sent: the preview answered {why}",
    "send": "the call answered {why}",
    "request": "the request of the call could not be read ({why})",
    "audit": "the audit row could not be read ({why})",
    "lookup": "the audit rows could not be looked up ({why})",
    "approval": "the approver's login could not read the request ({why})",
}
#: MEHO's answer when a call saved its request and then failed (the fake's
#: ``audit_commit_failed``): the step ``send`` failed, and a request can be read.
SAVED_THEN_FAILED = "the call answered HTTP 200 with status error"

#: Each user of a call's record: the one case of its run, the login that makes
#: the call, the ways in, and what stands before the reasons in its report.
USERS: dict[str, tuple[str, str, tuple[str, ...], str]] = {
    "a call line": (
        "default_policy:dangerous:service_agent",
        "agent",
        ("rest", "mcp"),
        "",
    ),
    "the agent-rule set-up": (
        "hard_limit:destructive:service_agent:agent_rule",
        "agent",
        ("rest",),
        "the agent-rule check of callers.service_agent_with_rule at dangerous: ",
    ),
    "a who-approves line": (
        "approve:Admin:dangerous:unknown_requester",
        "lone",
        ("rest",),
        "",
    ),
    "a standing-grant line": (
        "hard_limit:destructive:service_agent:standing_grant",
        "service",
        ("rest", "mcp"),
        "",
    ),
}
#: A known role limit on the call itself, as a report names it.
ROLE_LIMIT = "a known role limit: the login may not make this call (HTTP 403)"
#: A call case of the agent login at dangerous, and a "who approves" case that
#: needs a request of that login at that level.
AGENT_CALL = "default_policy:dangerous:service_agent"
AGENT_REQUEST = "approve:Admin:dangerous:any_agent"
#: MEHO refuses a read for the role, as the HTTP layer gives it to the runner.
ROLE_REFUSED = (403, {}, b'{"detail": "insufficient_role"}', "")


def _steps_of(user: str, way: str) -> list[str]:
    """The steps of a call's record that *user* takes on *way*, in order."""
    steps = [
        "token",
        *(["session"] if way == "mcp" else []),
        "preview",
        "send",
        "request",
    ]
    return [*steps, "approval" if user == "a who-approves line" else "audit"]


def _call_level(user: str) -> str:
    """The level of the call that the case of *user* makes."""
    return "destructive" if user == "a standing-grant line" else "dangerous"


def _says(step: str, why: str, login: str) -> str:
    """The words of a report for *step* that failed with the reason *why*."""
    said = SAYS[step].format(why=why, login=login)
    return said.replace("answered no HTTP answer", "gave no HTTP answer")


def _no_rules(data: dict[str, Any]) -> None:
    """An edit of the stand-in file for a cases file without the rule table.

    Such a cases file has no case of an operation that leaves out a fact either.
    """
    data["rules"] = {}
    data["missing_attribute"] = {}


class Wire:
    """Stands between the runner and the made-up install.

    It gives the answer of *fail* to the first request of each step named
    there, after it let *skip* requests of that step through. It sees the
    step of every request, and the work reference of every call that goes out.
    """

    def __init__(
        self, fail: dict[str, tuple[Any, ...]], skip: dict[str, int] | None = None
    ) -> None:
        self.fail = dict(fail)
        self.skip = dict(skip or {})
        self.went_out: list[str] = []
        self.seen: list[str | None] = []
        self._reads: dict[str, int] = {}

    def step_of(self, request: Any) -> str | None:
        path = urlsplit(request.full_url).path
        if path == TOKEN_PATH:
            return "token"
        if path == "/api/v1/operations/call":
            return "send"
        if path == "/api/v1/operations/preview":
            # Only the preview that prepares a call carries a work reference.
            return "preview" if request.get_header("Meho-work-ref") else None
        if path == "/mcp":
            message = json.loads(request.data)
            if message["method"] != "tools/call":
                return "session" if message["method"] == "initialize" else None
            tools = {"call_operation": "send", "preview_operation": "preview"}
            return tools[message["params"]["name"]]
        if path.startswith("/api/v1/audit/show/"):
            return "audit"
        if path.startswith("/api/v1/audit/by-work-ref/"):
            return "lookup"
        if path == "/api/v1/service-principals/grants":
            return "grants"
        if request.get_method() == "GET" and re.fullmatch(
            r"/api/v1/approvals/[0-9a-f-]{36}", path
        ):
            # The first read of a request is the admin's; the next is the approver's.
            self._reads[path] = self._reads.get(path, 0) + 1
            return {1: "request", 2: "approval"}.get(self._reads[path])
        return None

    def __call__(self, request: Any, ca_file: str | None = None) -> Any:
        step = self.step_of(request)
        self.seen.append(step)
        if step == "send":
            self.went_out.append(request.get_header("Meho-work-ref"))
        if step in self.fail and self.skip.get(step, 0) > 0:
            self.skip[step] -= 1
        elif step in self.fail:
            return self.fail.pop(step)
        return _open(request, ca_file)


class CallRecordTest(unittest.TestCase):
    """One record per call: each report names every step that failed, and only those."""

    setUp = RunnerTest.setUp
    run_runner = RunnerTest.run_runner

    def only_case(self, user: str, way: str) -> None:
        """Write a cases file with only the case of *user*, on *way* alone."""
        cases = cases_module.generate(PLAN)
        case = next(x for x in cases["cases"] if x["id"] == USERS[user][0])
        if "ways" in case:
            case["ways"] = [{"rest": "rest", "mcp": "mcp_call"}[way]]
        if "proof" in case:
            # The set-up of the agent rule then makes one call, at this level.
            case["proof"]["levels"] = ["dangerous"]
        cases["cases"] = [case]
        self.cases.write_text(json.dumps(cases), encoding="utf-8")

    def run_one(
        self,
        user: str,
        way: str,
        fail: dict[str, tuple[Any, ...]],
        *,
        saved: bool = False,
        renew: bool = False,
        after: Any = None,
    ) -> tuple[Any, Wire, int, str, str, list[dict[str, Any]]]:
        """Run only the case of *user* on *way*, with the steps of *fail* failing.

        The step ``token`` fails when the token falls due right before the
        call. With *saved*, MEHO saves the request of the call and then fails
        the call. With *renew*, every login can renew its token. *after* gets
        the wire after each request. Gives the runner, the wire, and what the
        run printed and wrote.
        """
        self.only_case(user, way)
        login = USERS[user][1]
        self.install.audit_commit_failed = (_call_level(user), login) if saved else None
        self.install.grants = [grant()]
        self.install.requests = {}
        # Each run starts with the refresh tokens of the environment.
        self.install.refresh_of = {value: name for name, value in REFRESH.items()}
        fail = dict(fail)
        token = fail.pop("token", None)
        # The set-up of a standing-grant case makes a preview of its own first.
        wire = Wire(fail, {"preview": 1} if user == "a standing-grant line" else None)

        def open_(request: Any, ca_file: str | None = None) -> Any:
            reply = wire(request, ca_file)
            if after is not None:
                after(wire)
            return reply

        runners: list[Any] = []
        real_preview = runner_module.Runner._preview
        real_end = runner_module.Runner.reject_all

        def preview(runner: Any, login: Any, op: Any, kind: str, ref: str) -> Any:
            reply = real_preview(runner, login, op, kind, ref)
            if token is not None:
                # After the preview of the call, its token is due for renewal.
                login.key._renew_at = 0.0
                wire.fail["token"] = token
            return reply

        def end(runner: Any) -> None:
            runners.append(runner)
            real_end(runner)

        edit = _with(with_covers, _no_rules)
        if token is not None or renew:
            edit = _with(edit, with_renewal(self.install.url))
        with (
            unittest.mock.patch("policy_plan_install._open", open_),
            unittest.mock.patch.object(runner_module.Runner, "_preview", preview),
            unittest.mock.patch.object(runner_module.Runner, "reject_all", end),
        ):
            code, text, err, lines = self.run_runner(edit=edit)
        self.assertEqual(len(runners), 1, err)
        return runners[0], wire, code, text, err, lines

    def check_records(self, runner: Any, wire: Wire, text: str) -> None:
        """A call counts as sent exactly when it went out; only a sent call is looked up."""
        self.assertTrue(runner.calls)
        for record in runner.calls:
            self.assertEqual(record.sent, record.ref in wire.went_out, record)
            looked_up = f"[left] work reference {record.ref} of the login" in text
            self.assertEqual(looked_up, record.open, text)
            if not record.sent:
                self.assertFalse(record.open)
                self.assertNotIn(record.ref, text)

    def test_a_case_with_a_failed_step_fails_and_names_that_step_and_no_other(
        self,
    ) -> None:
        # Every kind of case that makes a call, every step, every way to fail it.
        count = 0
        for user, (case_id, login, ways, where) in USERS.items():
            for way in ways:
                for step in _steps_of(user, way):
                    for kind in [*FAILURES, *([SAVED] if step == "send" else [])]:
                        with self.subTest(
                            user=user, way=way, step=step, fails_with=kind
                        ):
                            count += 1
                            if kind == SAVED:
                                fail, reason = {}, ""
                                said = where + SAVED_THEN_FAILED
                            else:
                                answer, reason = FAILURES[kind]
                                fail = {step: answer}
                                if step == "token":
                                    reason = TOKEN_REASONS.get(kind, reason)
                                said = where + _says(step, reason, login)
                            runner, wire, code, text, err, lines = self.run_one(
                                user, way, fail, saved=kind == SAVED
                            )
                            # The case never passes and never says only "not covered".
                            self.assertEqual(code, 1, text)
                            self.assertEqual([x["cell"] for x in lines], [case_id])
                            self.assertEqual(
                                (lines[0]["result"], lines[0]["note"]), ("fail", said)
                            )
                            self.assertIn(f"[FAIL] {case_id} ", text)
                            self.assertIn(said, text)
                            record = runner.calls[-1]
                            key = "read as admin" if step == "approval" else step
                            failed = [
                                k
                                for k, s in record.steps.items()
                                if s.state == "failed"
                            ]
                            self.assertEqual(failed, [key])
                            self.check_records(runner, wire, text)
                            went_out = step not in ("token", "session", "preview")
                            self.assertEqual(record.sent, went_out)
                            self.assertEqual(len(wire.went_out), 1 if went_out else 0)
                            if step == "token":
                                # No token: the run also stops, and says why.
                                self.assertIn(
                                    f"the run stopped: {said[len(where) + 10 :]}\n", err
                                )
                                self.assertNotIn("[left]", text)
                            if kind == SAVED:
                                # The request that the failed call saved is still cleaned up.
                                self.assertEqual(
                                    [
                                        r["status"]
                                        for r in self.install.requests.values()
                                    ],
                                    ["rejected"],
                                )
        # 32 steps (5 and 6 of a call line and of a standing-grant line, 5 and 5 of
        # the two others), each failed in 5 ways; and the call itself in one more way.
        self.assertEqual(count, 32 * len(FAILURES) + 6)

    def test_an_imported_level_case_without_its_operation_makes_no_call(self) -> None:
        cases = cases_module.generate(PLAN)
        cases["cases"] = [x for x in cases["cases"] if x["table"] == "imported_level"][
            :1
        ]
        self.cases.write_text(json.dumps(cases), encoding="utf-8")
        wire = Wire(dict.fromkeys(SAYS, FAILURES["HTTP 503"][0]))
        with unittest.mock.patch("policy_plan_install._open", wire):
            code, text, _, lines = self.run_runner(edit=_no_rules)
        # Nothing of a call went out, so the wire failed nothing.
        self.assertEqual((len(wire.fail), wire.went_out), (len(SAYS), []))
        self.assertNotIn("preview", wire.seen)
        self.assertEqual([x["result"] for x in lines], ["not covered"])
        self.assertEqual(
            lines[0]["note"],
            "the stand-in file names no operation for imported_level.safe:safe",
        )
        self.assertEqual(code, 1, text)

    def test_a_who_approves_case_fails_when_its_call_failed_and_saved_a_request(
        self,
    ) -> None:
        # MEHO saves the request and then fails the call. Every read works.
        _, _, code, text, _, lines = self.run_one(
            "a who-approves line", "rest", {}, saved=True
        )
        self.assertEqual(code, 1, text)
        self.assertEqual(
            [(x["result"], x["note"]) for x in lines], [("fail", SAVED_THEN_FAILED)]
        )
        # The request of the failed case is kept for the clean-up.
        self.assertEqual(
            [r["status"] for r in self.install.requests.values()], ["rejected"]
        )
        self.assertIn(
            "requests of this run rejected at the end: 1; may still wait: 0", text
        )

    def test_a_call_answer_that_differs_fails_whatever_its_audit_read_gives(
        self,
    ) -> None:
        # Each kind of case whose line judges the call's answer, each way in, the
        # call's answer (matches the plan, differs), and the read of its audit row
        # (works, HTTP 403 insufficient_role, HTTP 503, a timeout).
        refused = "a known role limit: the audit row could not be read (HTTP 403 insufficient_role)"
        reads = {
            "works": None,
            "HTTP 403": None,
            "HTTP 503": "HTTP 503",
            "a timeout": "a timeout",
        }
        count = 0
        for user in ("a call line", "a standing-grant line"):
            case_id, _, ways, _ = USERS[user]
            expected = next(
                x for x in cases_module.generate(PLAN)["cases"] if x["id"] == case_id
            )
            other = (
                "ok" if expected["expect"]["answer"] != "run" else "awaiting_approval"
            )
            for way in ways:
                for answer in ("matches", "differs"):
                    for read, failure in reads.items():
                        with self.subTest(user=user, way=way, answer=answer, read=read):
                            count += 1
                            self.install.override = (
                                {"call": {"status": other}}
                                if answer == "differs"
                                else {}
                            )
                            self.install.refused_reads = (
                                {"audit"} if read == "HTTP 403" else set()
                            )
                            fail = (
                                {}
                                if failure is None
                                else {"audit": FAILURES[failure][0]}
                            )
                            _, wire, code, text, _, lines = self.run_one(
                                user, way, fail
                            )
                            self.assertEqual(wire.fail, {})
                            self.assertEqual([x["cell"] for x in lines], [case_id])
                            result, note = lines[0]["result"], lines[0]["note"]
                            if answer == "differs":
                                # Never "not covered", never a pass, and the run fails.
                                self.assertEqual(result, "fail", lines[0])
                                self.assertEqual(code, 1, text)
                                if read in ("works", "HTTP 403"):
                                    self.assertIn(
                                        f"expected {expected['expect']['answer']}", note
                                    )
                                if read == "HTTP 403":
                                    self.assertIn(refused, note)
                            elif read == "HTTP 403":
                                # The answer matches: only then may the refused read count.
                                self.assertEqual(
                                    (result, note), ("not covered", refused)
                                )
                            elif read == "works":
                                self.assertNotEqual(result, "fail", lines[0])
                            else:
                                self.assertEqual(result, "fail", lines[0])
        self.assertEqual(count, 2 * 2 * 2 * 4)

    def test_a_refused_audit_read_does_not_hide_a_wrong_answer_in_a_whole_run(
        self,
    ) -> None:
        # A REST call runs where the plan says it waits; every audit read answers
        # HTTP 403 insufficient_role. Other lines pass, so only this line can fail the run.
        self.install.wrong_rest_answer = ("dangerous", "service_agent")
        self.install.refused_reads = {"audit"}
        code, text, _, lines = self.run_runner()
        cell = "default_policy:dangerous:service_agent"
        found = [x for x in lines if x["cell"] == cell and x["way"] == "rest"]
        self.assertEqual(
            [(x["result"], x["got"]["answer"]) for x in found], [("fail", "run")]
        )
        self.assertTrue([x for x in lines if x["result"] == "pass"])
        self.assertEqual(code, 1, text)

    def test_a_role_refusal_and_a_failed_audit_lookup_are_both_named(self) -> None:
        # MEHO refuses the call for the role (HTTP 403 insufficient_role), and
        # the lookup of its audit row answers HTTP 503.
        lookup = _says("lookup", "HTTP 503", "")
        for user in ("the agent-rule set-up", "a call line", "a standing-grant line"):
            _, login, _, where = USERS[user]
            with self.subTest(user=user):
                self.install.call_refused = {(login, _call_level(user))}
                fail = {"lookup": FAILURES["HTTP 503"][0]}
                runner, wire, code, text, _, lines = self.run_one(user, "rest", fail)
                self.assertEqual(code, 1, text)
                self.assertEqual(wire.fail, {})
                said = f"{where}{ROLE_LIMIT}; {lookup}"
                self.assertEqual(
                    [(x["result"], x["note"]) for x in lines], [("fail", said)]
                )
                self.check_records(runner, wire, text)
                # Without the failed lookup, the role limit alone is "not covered".
                _, _, _, _, _, lines = self.run_one(user, "rest", {})
                self.assertEqual([x["result"] for x in lines], ["not covered"])
                self.assertIn(ROLE_LIMIT, lines[0]["note"])

    def test_the_session_start_and_the_call_each_have_their_own_retry_after_http_401(
        self,
    ) -> None:
        # The first start of the MCP session answers HTTP 401, and so does the
        # first call_operation. Each gets a new token and one more try.
        fail = {"session": FAILURES["HTTP 401"][0], "send": FAILURES["HTTP 401"][0]}
        runner, wire, code, text, _, lines = self.run_one(
            "a standing-grant line", "mcp", fail, renew=True
        )
        self.assertEqual(wire.fail, {})
        record = runner.calls[-1]
        # The call was sent twice. Before the second time the session of the
        # new token was started, and the grants were read again.
        self.assertEqual(wire.went_out, [record.ref, record.ref])
        steps = [x for x in wire.seen if x in ("session", "grants", "send")]
        # The first "grants" is the read of the set-up, before the call.
        self.assertEqual(
            steps,
            [
                "grants",
                "session",
                "session",
                "grants",
                "send",
                "session",
                "grants",
                "send",
            ],
        )
        # The case gets its true verdict.
        self.assertEqual([x["result"] for x in lines], ["pass"], lines)
        self.assertEqual(record.failures(), [])
        self.assertEqual(code, 0, text)
        self.assertNotIn("[left]", text)

    def test_a_grant_that_is_gone_before_the_second_try_stops_the_call(self) -> None:
        # As above; the grant is revoked after the first call_operation went out.
        def revoke(wire: Wire) -> None:
            if wire.went_out:
                self.install.grants[0]["revoked_at"] = "2026-01-01T00:00:00+00:00"

        fail = {"session": FAILURES["HTTP 401"][0], "send": FAILURES["HTTP 401"][0]}
        runner, wire, _, text, _, lines = self.run_one(
            "a standing-grant line", "mcp", fail, renew=True, after=revoke
        )
        self.assertEqual(wire.fail, {})
        # The grants were read again for the second try, and the call was not sent again.
        self.assertEqual(len(wire.went_out), 1)
        steps = [x for x in wire.seen if x in ("session", "grants", "send")]
        self.assertEqual(steps[-3:], ["send", "session", "grants"])
        self.assertEqual([x["result"] for x in lines], ["not covered"])
        self.assertIn("no active standing grant of callers.", lines[0]["note"])
        self.assertFalse(runner.calls[-1].sent)
        self.assertNotIn("[left]", text)

    def test_when_two_or_three_steps_fail_each_one_is_named(self) -> None:
        kinds = list(FAILURES)
        count = 0
        for user, (case_id, login, ways, where) in USERS.items():
            sets = [("saved", "request")]
            if user != "a who-approves line":
                sets += [
                    ("send", "lookup"),
                    ("request", "audit"),
                    ("saved", "request", "lookup"),
                ]
            for way in ways:
                for steps in sets:
                    for n, first in enumerate(kinds):
                        with self.subTest(user=user, way=way, steps=steps, first=first):
                            count += 1
                            # Each step fails in its own way, so each has its own reason.
                            fail, said = {}, []
                            for at, step in enumerate(steps):
                                if step == "saved":
                                    said.append(SAVED_THEN_FAILED)
                                    continue
                                answer, reason = FAILURES[kinds[(n + at) % len(kinds)]]
                                fail[step] = answer
                                said.append(_says(step, reason, login))
                            runner, wire, code, text, _, lines = self.run_one(
                                user, way, fail, saved="saved" in steps
                            )
                            self.assertEqual(code, 1, text)
                            self.assertEqual(wire.fail, {})
                            note = where + "; ".join(said)
                            self.assertEqual([x["cell"] for x in lines], [case_id])
                            self.assertEqual(
                                (lines[0]["result"], lines[0]["note"]), ("fail", note)
                            )
                            self.check_records(runner, wire, text)
                            names = {"saved": "send", "lookup": "audit"}
                            failed = [
                                k
                                for k, s in runner.calls[-1].steps.items()
                                if s.state == "failed"
                            ]
                            self.assertEqual(
                                failed, [names.get(step, step) for step in steps]
                            )
        self.assertEqual(count, (4 * 5 + 1) * len(kinds))

    def test_a_call_that_works_has_no_failed_step_and_is_not_left(self) -> None:
        for user, (_, _, ways, _) in USERS.items():
            for way in ways:
                with self.subTest(user=user, way=way):
                    runner, wire, _, text, _, lines = self.run_one(user, way, {})
                    record = runner.calls[-1]
                    self.assertEqual(record.failures(), [])
                    self.assertTrue(record.sent)
                    # Every step is done, but for the ones this call does not take.
                    states = dict.fromkeys(runner_module.STEPS, "done")
                    if way != "mcp":
                        states["session"] = "not tried"
                    if user == "a who-approves line":
                        states.update({"audit": "not tried", "read as admin": "done"})
                    self.assertEqual(
                        {k: s.state for k, s in record.steps.items()}, states
                    )
                    self.assertIn(record.request, self.install.requests)
                    self.check_records(runner, wire, text)
                    self.assertNotIn("[left]", text)
                    self.assertNotEqual(lines[0]["result"], "fail", lines[0])

    def test_a_session_start_that_fails_after_http_401_is_a_call_that_was_not_sent(
        self,
    ) -> None:
        # The first call_operation answers HTTP 401. The runner renews the
        # token. The MCP session of the new token does not start (HTTP 503),
        # so no second call_operation goes out, and no request can exist.
        wire = Wire({"send": FAILURES["HTTP 401"][0]})
        real_renew = Key.renew
        renewed_after_401: list[str] = []

        def renew(key: Key) -> None:
            real_renew(key)
            if wire.went_out and not renewed_after_401:
                # The first renewal after the call went out: the one after HTTP 401.
                renewed_after_401.append(key.name)
                wire.fail["session"] = FAILURES["HTTP 503"][0]

        self.only_case("a call line", "mcp")
        with (
            unittest.mock.patch("policy_plan_install._open", wire),
            unittest.mock.patch.object(Key, "renew", renew),
        ):
            edit = _with(_no_rules, with_renewal(self.install.url))
            code, text, _, lines = self.run_runner(edit=edit)
        self.assertEqual(code, 1, text)
        self.assertEqual((renewed_after_401, wire.fail), (["agent"], {}))
        # Only the call that MEHO answered with HTTP 401 went out.
        self.assertEqual(len(wire.went_out), 1)
        self.assertEqual(self.install.requests, {})
        self.assertEqual([x["result"] for x in lines], ["fail"])
        self.assertEqual(
            lines[0]["note"],
            "not sent: the MCP session did not start, with the token renewed after HTTP 401 "
            "(HTTP 503)",
        )
        self.assertNotIn("[left]", text)
        self.assertNotIn("may still be made", text)
        self.assertIn("may still wait: 0", text)

    def test_a_failed_request_read_is_named_also_when_the_call_failed_too(self) -> None:
        # MEHO saves the request and then fails the call (audit_commit_failed):
        # the answer still names the request. The read of it answers HTTP 503.
        call = "the call answered HTTP 200 with status error"
        read = "the request of the call could not be read (HTTP 503)"
        # The set-up of an agent-rule case: the call of the login with the rule.
        self.install.agent_rule_columns = {"personal_agent", "service_agent"}
        self.install.audit_commit_failed = ("dangerous", "operator")
        self.install.request_read_fails = ("operator", 1, 503)
        code, _, _, lines = self.run_runner(edit=with_covers)
        self.assertEqual(code, 1)
        cell = "hard_limit:destructive:personal_agent:agent_rule"
        found = [x for x in lines if x["cell"] == cell and x["way"] == "rest"]
        self.assertEqual([x["result"] for x in found], ["fail"])
        where = "the agent-rule check of callers.personal_agent_with_rule at dangerous"
        self.assertEqual(found[0]["note"], f"{where}: {call}; {read}")

    def test_a_who_approves_line_names_the_failed_call_and_the_failed_request_read(
        self,
    ) -> None:
        # The login with nobody known behind it makes a request only for the
        # "who approves" cases. Its call fails after the request is saved,
        # and the read of that request answers HTTP 503.
        self.install.audit_commit_failed = ("caution", "lone")
        self.install.request_read_fails = ("lone", 1, 503)
        code, _, _, lines = self.run_runner()
        self.assertEqual(code, 1)
        found = [x for x in lines if x["cell"].endswith(":caution:unknown_requester")]
        found = [
            x
            for x in found
            if x["result"] != "proven by test" and ":Reader:" not in x["cell"]
        ]
        self.assertEqual(len(found), 3, found)
        for line in found:
            self.assertEqual(line["result"], "fail", line)
            self.assertEqual(
                line["note"],
                "the call answered HTTP 200 with status error; "
                "the request of the call could not be read (HTTP 503)",
            )

    # --- a call that went out is not sent again for a "who approves" case ---------

    def these_cases(self, ways: dict[str, list[str] | None]) -> None:
        """Write a cases file with only the cases named in *ways*, each on the ways given there."""
        cases = cases_module.generate(PLAN)
        kept = []
        for case_id, on in ways.items():
            case = next(x for x in cases["cases"] if x["id"] == case_id)
            if on is not None:
                case["ways"] = on
            if "proof" in case:
                # The set-up of the agent rule then makes one call, at this level.
                case["proof"]["levels"] = ["dangerous"]
            kept.append(case)
        cases["cases"] = kept
        self.cases.write_text(json.dumps(cases), encoding="utf-8")

    def run_wired(
        self, open_: Any, edit: Any = _no_rules
    ) -> tuple[int, str, str, list[dict[str, Any]]]:
        """Run the cases file with *open_* between the runner and the made-up install."""
        self.install.requests = {}
        with unittest.mock.patch("policy_plan_install._open", open_):
            return self.run_runner(edit=edit)

    def request_of(self, ref: str) -> str:
        """The ID of the request that the call with the work reference *ref* made."""
        found = [
            r["id"] for r in self.install.requests.values() if r["work_ref"] == ref
        ]
        self.assertEqual(len(found), 1, self.install.requests)
        return str(found[0])

    def test_a_failed_audit_read_does_not_send_the_call_again(self) -> None:
        # The agent login calls at dangerous on REST and on MCP. Then a "who
        # approves" case needs a request of that login at that level. Every
        # read of an audit row fails.
        for kind in ("HTTP 503", "a timeout", "not JSON"):
            with self.subTest(audit_read=kind):
                answer, reason = FAILURES[kind]
                wire = Wire({})

                def open_(
                    request: Any,
                    ca_file: str | None = None,
                    wire: Wire = wire,
                    answer: tuple[Any, ...] = answer,
                ) -> Any:
                    if urlsplit(request.full_url).path.startswith("/api/v1/audit/"):
                        return answer
                    return wire(request, ca_file)

                self.these_cases(
                    {AGENT_CALL: ["rest", "mcp_call"], AGENT_REQUEST: None}
                )
                code, text, _, lines = self.run_wired(open_)
                self.assertEqual(code, 1, text)
                # The "who approves" case reads the records of the calls that
                # went out: it fails and names the failed read of each call. A
                # line passes only with a clean record.
                said = _says("audit", reason, "agent")
                # Each call line sent its call once. No third call went out.
                self.assertEqual(len(wire.went_out), 2)
                self.assertEqual(len(set(wire.went_out)), 2)
                rest, mcp = wire.went_out
                both = (
                    f"the REST call (work reference {rest}): {said}; "
                    f"the MCP call (work reference {mcp}): {said}"
                )
                self.assertEqual(
                    [(x["way"], x["result"], x["note"]) for x in lines],
                    [
                        ("rest", "fail", said),
                        ("mcp_call", "fail", said),
                        ("approval_read", "fail", both),
                    ],
                )
                self.assertEqual(
                    [r["status"] for r in self.install.requests.values()],
                    ["rejected"] * 2,
                )
                self.assertIn(
                    "requests of this run rejected at the end: 2; may still wait: 0",
                    text,
                )

    def test_a_refused_audit_read_does_not_send_the_call_again(self) -> None:
        # As above; every read of an audit row answers HTTP 403 insufficient_role.
        # That is a clear "no" of the read, not a failed step.
        self.install.refused_reads = {"audit"}
        wire = Wire({})
        self.these_cases({AGENT_CALL: ["rest", "mcp_call"], AGENT_REQUEST: None})
        code, text, _, lines = self.run_wired(wire)
        self.assertEqual(code, 0, text)
        self.assertEqual(
            [(x["way"], x["result"]) for x in lines],
            [
                ("rest", "not covered"),
                ("mcp_call", "not covered"),
                ("approval_read", "pass"),
            ],
        )
        # The "who approves" case read the request of the first call.
        self.assertEqual(len(wire.went_out), 2)
        self.assertEqual(
            lines[2]["note"], f"request {self.request_of(wire.went_out[0])}"
        )
        self.assertEqual(len(self.install.requests), 2)

    def test_a_who_approves_case_reads_the_call_whose_reads_all_worked(self) -> None:
        # The audit read of only one of the two calls fails. The "who approves"
        # case reads the record of the other call, and no third call goes out.
        for failed, clean, skip in (("rest", "mcp_call", 0), ("mcp_call", "rest", 1)):
            with self.subTest(failed=failed):
                wire = Wire({"audit": FAILURES["HTTP 503"][0]}, {"audit": skip})
                self.these_cases(
                    {AGENT_CALL: ["rest", "mcp_call"], AGENT_REQUEST: None}
                )
                code, text, _, lines = self.run_wired(wire)
                self.assertEqual(code, 1, text)
                self.assertEqual(wire.fail, {})
                self.assertEqual(
                    {x["way"]: x["result"] for x in lines},
                    {failed: "fail", clean: "pass", "approval_read": "pass"},
                )
                self.assertEqual(len(wire.went_out), 2)
                # The REST call went out first, the MCP call second. The line
                # says which call it read, and the read that failed for the other.
                refs = dict(zip(("rest", "mcp_call"), wire.went_out, strict=True))
                names = {"rest": "REST", "mcp_call": "MCP"}
                self.assertEqual(
                    lines[2]["note"],
                    f"request {self.request_of(refs[clean])} of the {names[clean]} call "
                    f"(work reference {refs[clean]}); the {names[failed]} call "
                    f"(work reference {refs[failed]}) is not used: "
                    + _says("audit", "HTTP 503", "agent"),
                )

    def test_a_call_that_ran_is_not_sent_again_when_its_audit_read_is_refused(
        self,
    ) -> None:
        # The REST call runs where the plan says it waits, so it makes no
        # request. The read of its audit row answers HTTP 403 insufficient_role.
        self.install.wrong_rest_answer = ("dangerous", "service_agent")
        self.install.refused_reads = {"audit"}
        wire = Wire({})
        self.these_cases({AGENT_CALL: ["rest"], AGENT_REQUEST: None})
        code, text, _, lines = self.run_wired(wire)
        self.assertEqual(code, 1, text)
        self.assertEqual([x["result"] for x in lines], ["fail", "not covered"])
        # The "who approves" case says what the call answered, not the refused read.
        self.assertEqual(
            lines[1]["note"],
            "the call of agent at dangerous was answered run, so no request waits",
        )
        self.assertEqual(len(wire.went_out), 1)
        self.assertEqual(self.install.requests, {})

    def test_a_who_approves_case_reads_the_call_of_the_agent_rule_check(self) -> None:
        # The agent-rule check calls as the agent login at dangerous. Then a
        # "who approves" case needs a request of that login at that level. It
        # reads the record of that call, whatever the read of its audit row gave.
        rule_case, login, _, before = USERS["the agent-rule set-up"]
        for read, answer, result in (
            ("works", None, "pass"),
            ("HTTP 503", FAILURES["HTTP 503"][0], "fail"),
            ("HTTP 403 insufficient_role", ROLE_REFUSED, "pass"),
        ):
            with self.subTest(audit_read=read):
                wire = Wire({} if answer is None else {"audit": answer})
                self.these_cases({rule_case: ["rest"], AGENT_REQUEST: None})
                code, text, _, lines = self.run_wired(
                    wire, _with(with_covers, _no_rules)
                )
                self.assertEqual(wire.fail, {})
                # One call went out, and it made the one request of the run.
                self.assertEqual(len(wire.went_out), 1, lines)
                self.assertEqual(len(self.install.requests), 1)
                request = self.request_of(wire.went_out[0])
                self.assertEqual(
                    [r["status"] for r in self.install.requests.values()], ["rejected"]
                )
                line = lines[-1]
                self.assertEqual(
                    (line["way"], line["result"]), ("approval_read", result), line
                )
                if result == "pass":
                    self.assertEqual(line["note"], f"request {request}")
                    continue
                # The line names the read that failed, and the run fails.
                self.assertEqual(line["note"], before + _says("audit", read, login))
                self.assertEqual(code, 1, text)

    def test_a_who_approves_case_reads_the_call_with_a_request_and_no_failed_step(
        self,
    ) -> None:
        # The agent login calls at dangerous on REST and on MCP, and each call
        # makes a request. The read of the audit row fails for one call (HTTP
        # 503), and MEHO refuses it for the other (HTTP 403 insufficient_role).
        # The "who approves" case reads the call with no failed step.
        said = _says("audit", "HTTP 503", "agent")
        names = {"rest": "REST", "mcp_call": "MCP"}
        for failed, clean in (("rest", "mcp_call"), ("mcp_call", "rest")):
            with self.subTest(failed=failed):
                answers = [FAILURES["HTTP 503"][0], ROLE_REFUSED]
                if failed == "mcp_call":
                    answers.reverse()
                wire = Wire({})

                def open_(
                    request: Any,
                    ca_file: str | None = None,
                    wire: Wire = wire,
                    answers: list[tuple[Any, ...]] = answers,
                ) -> Any:
                    if urlsplit(request.full_url).path.startswith("/api/v1/audit/"):
                        return answers.pop(0)
                    return wire(request, ca_file)

                self.these_cases(
                    {AGENT_CALL: ["rest", "mcp_call"], AGENT_REQUEST: None}
                )
                code, text, _, lines = self.run_wired(open_)
                self.assertEqual(answers, [])
                self.assertEqual(code, 1, text)
                self.assertEqual(
                    {x["way"]: x["result"] for x in lines},
                    {failed: "fail", clean: "not covered", "approval_read": "pass"},
                )
                # Each call line sent its call once. No third call went out.
                self.assertEqual(len(wire.went_out), 2)
                self.assertEqual(len(self.install.requests), 2)
                # The line says which call it read, and the read that failed for the other.
                refs = dict(zip(("rest", "mcp_call"), wire.went_out, strict=True))
                self.assertEqual(
                    lines[2]["note"],
                    f"request {self.request_of(refs[clean])} of the {names[clean]} call "
                    f"(work reference {refs[clean]}); the {names[failed]} call "
                    f"(work reference {refs[failed]}) is not used: {said}",
                )

    def test_a_who_approves_case_fails_when_the_only_request_is_of_a_call_with_a_failed_step(
        self,
    ) -> None:
        # The REST call runs where the plan says it waits, so it makes no
        # request. The MCP call makes one, and the read of its audit row fails.
        # No call has a request and no failed step: the line fails.
        self.install.wrong_rest_answer = ("dangerous", "service_agent")
        wire = Wire({"audit": FAILURES["HTTP 503"][0]}, {"audit": 1})
        self.these_cases({AGENT_CALL: ["rest", "mcp_call"], AGENT_REQUEST: None})
        code, text, _, lines = self.run_wired(wire)
        self.assertEqual(code, 1, text)
        self.assertEqual(wire.fail, {})
        said = _says("audit", "HTTP 503", "agent")
        self.assertEqual(
            [(x["way"], x["result"]) for x in lines],
            [("rest", "fail"), ("mcp_call", "fail"), ("approval_read", "fail")],
        )
        self.assertEqual([x["note"] for x in lines[1:]], [said, said])
        self.assertEqual(len(wire.went_out), 2)
        self.assertEqual(len(self.install.requests), 1)

    # --- the MCP session of a preview that is sent again has its own retry --------

    def run_with_401_at_session_starts(
        self, way: str, fail: dict[str, tuple[Any, ...]], later: int
    ) -> tuple[Wire, int, str, list[dict[str, Any]]]:
        """Run the agent login's call case on *way* alone; every login can renew its token.

        *fail* names the steps whose first request answers HTTP 401. After
        each such answer of a preview or of a session start, the next start
        of an MCP session answers HTTP 401 too, *later* times in all.
        """
        unauthorized = FAILURES["HTTP 401"][0]
        wire = Wire(dict.fromkeys(fail, unauthorized))
        left = [unauthorized] * later

        def open_(request: Any, ca_file: str | None = None) -> Any:
            reply = wire(request, ca_file)
            if wire.seen[-1] in ("preview", "session") and reply[0] == 401 and left:
                wire.fail["session"] = left.pop()
            return reply

        self.install.renewals = []
        self.install.refresh_of = {value: name for name, value in REFRESH.items()}
        self.these_cases({AGENT_CALL: [way]})
        edit = _with(_no_rules, with_renewal(self.install.url))
        code, text, _, lines = self.run_wired(open_, edit)
        self.assertEqual((wire.fail, left), ({}, []))
        return wire, code, text, lines

    def test_the_session_of_a_preview_that_is_sent_again_has_its_own_retry_after_http_401(
        self,
    ) -> None:
        # preview_operation answers HTTP 401, and the runner renews the token.
        # The first start of the MCP session of the new token answers HTTP 401
        # too. That start gets a new token and one more try of its own; then
        # the preview is sent a second time.
        for way, steps in (
            ("mcp_preview", ["session", "preview", "session", "session", "preview"]),
            (
                "mcp_call",
                ["session", "preview", "session", "session", "preview", "send"],
            ),
        ):
            with self.subTest(way=way):
                wire, code, text, lines = self.run_with_401_at_session_starts(
                    way, {"preview": ()}, 1
                )
                seen = [x for x in wire.seen if x in ("session", "preview", "send")]
                self.assertEqual(seen, steps)
                # The line gets its true verdict.
                self.assertEqual(
                    [(x["way"], x["result"]) for x in lines], [(way, "pass")], lines
                )
                self.assertEqual(code, 0, text)
                self.assertNotIn("[left]", text)
                # One renewal at the first use, one after each HTTP 401.
                self.assertEqual(self.install.renewals.count("agent"), 3)

    def test_the_first_session_start_and_the_preview_each_have_their_own_retry(
        self,
    ) -> None:
        # The first start of the MCP session answers HTTP 401, and so does the
        # first preview_operation. Each gets a new token and one more try.
        fail: dict[str, tuple[Any, ...]] = {"session": (), "preview": ()}
        wire, code, text, lines = self.run_with_401_at_session_starts(
            "mcp_preview", fail, 0
        )
        seen = [x for x in wire.seen if x in ("session", "preview")]
        self.assertEqual(seen, ["session", "session", "preview", "session", "preview"])
        self.assertEqual([x["result"] for x in lines], ["pass"], lines)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.install.renewals.count("agent"), 3)

    def test_a_session_start_that_answers_http_401_twice_in_a_row_stops_the_preview(
        self,
    ) -> None:
        # The one more try of a session start is one: the second HTTP 401 of
        # the start stops the line, and the preview is not sent again.
        wire, code, text, lines = self.run_with_401_at_session_starts(
            "mcp_preview", {"preview": ()}, 2
        )
        seen = [x for x in wire.seen if x in ("session", "preview")]
        self.assertEqual(seen, ["session", "preview", "session", "session"])
        self.assertEqual(
            [(x["result"], x["note"]) for x in lines],
            [("fail", "the preview answered HTTP 401: the MCP session did not start")],
        )
        self.assertEqual(code, 1, text)
        self.assertEqual(self.install.renewals.count("agent"), 3)

    # --- a standing-grant line of a login that MEHO shows as a person -------------

    def test_a_standing_grant_line_of_a_person_is_not_covered_also_with_a_refused_audit_read(
        self,
    ) -> None:
        # The call's answer differs from the plan. For a login that MEHO shows
        # as a person's the line is "not covered", whether the read of the audit
        # row works or answers HTTP 403 insufficient_role. For a login that MEHO
        # shows as a service login the same difference fails.
        user = "a standing-grant line"
        case_id = USERS[user][0]
        not_service = (
            "not covered: MEHO does not say that callers.service_agent_with_grant is a "
            "service login (principal_kind: user); it reads standing grants only for a "
            "service login"
        )
        refused = "a known role limit: the audit row could not be read (HTTP 403 insufficient_role)"
        count = 0
        for kind in ("user", "service"):
            for way in USERS[user][2]:
                for status, word in (("ok", "run"), ("denied", "refused")):
                    for read in ("works", "HTTP 403"):
                        with self.subTest(kind=kind, way=way, answer=word, read=read):
                            count += 1
                            person = kind == "user"
                            self.install.principal_kinds = {"service": kind}
                            self.install.row_kinds = (
                                {"service": "personal_agent"} if person else {}
                            )
                            self.install.override = {"call": {"status": status}}
                            self.install.refused_reads = (
                                {"audit"} if read == "HTTP 403" else set()
                            )
                            _, _, code, text, _, lines = self.run_one(user, way, {})
                            self.assertEqual([x["cell"] for x in lines], [case_id])
                            line = lines[0]
                            # The line keeps what MEHO answered, and its audit ID.
                            self.assertEqual(line["got"]["answer"], word)
                            self.assertIn(line["audit_id"], self.install.rows)
                            if person:
                                self.assertEqual(
                                    (line["result"], line["note"]),
                                    ("not covered", not_service),
                                )
                                self.assertNotIn(f"[FAIL] {case_id}", text)
                                continue
                            self.assertEqual(line["result"], "fail", line)
                            self.assertIn(f"expected wait, got {word}", line["note"])
                            if read == "HTTP 403":
                                self.assertIn(refused, line["note"])
                            self.assertEqual(code, 1, text)
        self.assertEqual(count, 2 * 2 * 2 * 2)

    def test_a_standing_grant_line_with_no_known_kind_fails_on_a_wrong_answer(
        self,
    ) -> None:
        # The REST call runs where the plan says it waits, so no request shows
        # what kind of login MEHO sees. The read of its audit row is refused.
        # Nothing says that the login is not a service login: the line fails.
        self.install.wrong_rest_answer = ("destructive", "service_agent")
        self.install.refused_reads = {"audit"}
        runner, _, code, text, _, lines = self.run_one(
            "a standing-grant line", "rest", {}
        )
        self.assertEqual(runner._kinds, {})
        self.assertEqual([x["result"] for x in lines], ["fail"], lines)
        self.assertIn("expected wait, got run", lines[0]["note"])
        self.assertEqual(code, 1, text)


class ReadGrantsTest(unittest.TestCase):
    """The grants read goes on until a page with fewer rows than a full page."""

    @staticmethod
    def rest_of(rows: list[Any], reads: list[int]) -> Any:
        def rest(path: str) -> Any:
            offset = int(parse_qs(urlsplit(path).query)["offset"][0])
            reads.append(offset)
            page = rows[offset : offset + covers_module.PAGE]
            return runner_module.Reply(200, {"grants": page})

        return rest

    def test_exactly_ten_thousand_grants_are_all_read(self) -> None:
        rows = [{"n": n} for n in range(10_000)]
        reads: list[int] = []
        grants, last = covers_module.read_grants(self.rest_of(rows, reads), "service")
        self.assertEqual(grants, rows)
        self.assertIsNotNone(last)
        # 100 full pages, then the empty last page.
        self.assertEqual(reads, list(range(0, 10_001, 100)))

    def test_an_answer_that_does_not_move_on_fails(self) -> None:
        page = [{"n": n} for n in range(covers_module.PAGE)]
        reads: list[int] = []

        def rest(path: str) -> Any:
            reads.append(1)
            return runner_module.Reply(200, {"grants": page})

        self.assertEqual(covers_module.read_grants(rest, "service"), (None, None))
        self.assertEqual(len(reads), 2)


class GrantCoversTest(unittest.TestCase):
    """The target match of one grant, as MEHO makes it at the call."""

    NOW = datetime(2026, 12, 18, tzinfo=UTC)

    def covers(self, row: dict[str, Any], target: dict[str, Any] | None) -> bool:
        return covers_module.grant_covers(
            row, "service", "demo.destructive", "demo-1.0", target, self.NOW
        )

    def test_a_grant_with_no_target_covers_a_call_with_no_target(self) -> None:
        self.assertTrue(self.covers(grant(target_id=None), None))

    def test_an_orphaned_grant_with_no_target_covers_no_call_with_no_target(
        self,
    ) -> None:
        """A selector row of an older release has no target id and is orphaned: it covers nothing."""
        old = grant(target_id=None, orphaned=True)
        self.assertFalse(self.covers(old, None))
        self.assertFalse(self.covers(old, TARGET))

    def test_an_orphaned_grant_of_a_deleted_target_covers_nothing(self) -> None:
        self.assertFalse(self.covers(grant(orphaned=True), TARGET))
        self.assertTrue(self.covers(grant(orphaned=False), TARGET))
