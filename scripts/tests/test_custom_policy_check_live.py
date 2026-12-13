# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Test the live paths of the custom policy check script, with stand-in programs.

The script runs without ``--dry-run``. A stand-in ``curl`` and a stand-in
``meho`` on ``PATH`` answer from recorded files and write down their own
command lines (``custom_policy_check_fixture``). No install is contacted.
One run has a terminal of its own where a person answers "y" to each
question; the other runs have no terminal.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any, ClassVar

from custom_policy_check_fixture import (
    BACKPLANE,
    FAR_FUTURE,
    MAKERS,
    OPS,
    PERSON_SUB,
    POLICY_BEFORE,
    SERVICE_SUB,
    WORK_REF,
    LiveRun,
    audit_id,
    good_answers,
    health,
    ready,
    result_lines,
    rows,
    token_hash,
    waiting_requests,
)

NOT_COMPLETE = 3
STOPPED = 143
DESTRUCTIVE_STEPS = [
    "c12-personal-destructive", "c12-service-destructive", "c13-destructive",
    "c14-destructive", "c19-admin-destructive", "c19-service-destructive",
]  # fmt: skip
#: The destructive calls that go over MCP.
MCP_STEPS = {"c12-service-destructive", "c19-service-destructive"}


def not_withdrawn(request: str, token: str) -> str:
    """The [left] line of a request that a stopped run did not withdraw."""
    return f"[left] request {request} (sent with {token}): not withdrawn, the run was stopped"


@unittest.skipUnless(
    shutil.which("jq") and shutil.which("bash") and shutil.which("python3"),
    "needs bash, jq and python3",
)
class LiveTestCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.live = LiveRun(Path(tmp.name))

    def steps(self, calls: list[dict[str, Any]], prog: str = "curl") -> list[str]:
        return [c["step"] for c in calls if c["prog"] == prog]

    def urls(self) -> list[str]:
        return [c.get("url") or "" for c in self.live.calls()]

    def left_lines(self, result: Any) -> list[str]:
        return [line for line in result.stdout.splitlines() if line.startswith("[left]")]


class FullLiveRunTest(LiveTestCase):
    """One full run on a terminal of its own, where a person answers "y" to each question."""

    full_run: ClassVar[Any] = None
    full_calls: ClassVar[list[dict[str, Any]]] = []
    full_tokens: ClassVar[dict[str, str]] = {}
    full_param_value: ClassVar[str] = ""

    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        run = LiveRun(Path(tmp.name))
        cls.full_run = run.run(good_answers(), terminal=True)
        cls.full_calls = run.calls()
        cls.full_tokens = dict(run.tokens)
        cls.full_param_value = run.param_value

    def by_step(self, step: str) -> list[dict[str, Any]]:
        return [c for c in self.full_calls if c["step"] == step]

    def body(self, step: str) -> dict[str, Any]:
        entry = self.by_step(step)[-1]
        body: dict[str, Any] = json.loads(entry["body"])
        return body

    def auth_of(self, step: str) -> str:
        auth: str = self.by_step(step)[-1]["auth"]
        return auth

    def test_a_full_run_passes_every_check(self) -> None:
        result = self.full_run
        self.assertEqual(result.returncode, NOT_COMPLETE, result.stdout + result.stderr)
        self.assertNotIn("[FAIL]", result.stdout)
        self.assertEqual(self.left_lines(result), [])
        self.assertIn("54 passed, 0 failed, 5 not run, 0 not taken back", result.stdout)

    def test_every_call_goes_to_the_checked_install(self) -> None:
        self.assertTrue(self.full_calls)
        for entry in self.full_calls:
            if entry["prog"] == "curl":
                self.assertTrue(entry["url"].startswith(BACKPLANE + "/"), entry)
            else:
                argv = entry["argv"]
                self.assertIn("--backplane", argv, entry)
                self.assertEqual(argv[argv.index("--backplane") + 1], BACKPLANE)
        self.assertEqual(self.steps(self.full_calls, "meho"), ["c12-personal-caution"])
        self.assertIn(f"[note] the install: {BACKPLANE}", self.full_run.stdout)
        self.assertIn("[note] the install's version: abc1234 (chart 1.2.3)", self.full_run.stdout)

    def test_test_mode_is_read_first_with_the_admins_token(self) -> None:
        self.assertEqual(self.steps(self.full_calls)[:3], ["ready", "health", "version"])
        self.assertEqual(self.by_step("health")[-1]["url"], f"{BACKPLANE}/api/v1/health")
        self.assertEqual(self.auth_of("health"), token_hash(self.full_tokens["CPC_ADMIN_TOKEN"]))
        self.assertEqual(self.auth_of("ready"), "")

    def test_no_token_or_param_value_is_on_a_command_line(self) -> None:
        hidden = [*self.full_tokens.values(), self.full_param_value]
        for entry in self.full_calls:
            line = " ".join(entry["argv"])
            for value in hidden:
                self.assertNotIn(value, line, entry["step"])
        by_cli = self.by_step("c12-personal-caution")[-1]
        self.assertIn(self.full_param_value, by_cli["params"])
        params_arg = by_cli["argv"][by_cli["argv"].index("--params") + 1]
        self.assertTrue(params_arg.startswith("@"), params_arg)
        self.assertEqual(self.body("c12-service-caution")["params"]["note"], self.full_param_value)
        for value in hidden:
            self.assertNotIn(value, self.full_run.stdout + self.full_run.stderr)

    def test_a_call_without_a_target_has_no_target(self) -> None:
        for step in ("c6-request", "c12-service-dangerous", "c16-preview", "c16-call"):
            self.assertNotIn("target", self.body(step), step)
        by_mcp = self.body("c12-personal-dangerous")["params"]["arguments"]
        self.assertNotIn("target", by_mcp)
        self.assertEqual(self.body("c12-service-caution")["target"], "web-a")
        argv = self.by_step("c12-personal-caution")[-1]["argv"]
        self.assertEqual(argv[argv.index("--target") + 1], "web-a")

    def test_destructive_calls_send_the_hash_of_their_own_preview(self) -> None:
        for step in DESTRUCTIVE_STEPS:
            with self.subTest(step=step):
                call = self.by_step(step)[-1]
                seen = self.by_step(f"{step}-preview")[-1]
                call_body, preview_body = json.loads(call["body"]), json.loads(seen["body"])
                if step in MCP_STEPS:
                    call_body = call_body["params"]["arguments"]
                    preview_body = preview_body["params"]["arguments"]
                    self.assertTrue(seen["url"].endswith("/mcp"))
                self.assertEqual(call_body.pop("preview_hash"), f"h-{step}")
                self.assertEqual(call_body, preview_body)
                self.assertEqual(call["auth"], seen["auth"])
        without = self.body("c6-nopreview")
        self.assertEqual(without["op_id"], "k8s.namespace.delete")
        self.assertNotIn("preview_hash", without)

    def test_check_14_runs_the_destructive_call_of_its_own_setting(self) -> None:
        self.assertEqual(self.body("c14-destructive")["target"], "web-b")
        self.assertEqual(self.body("c14-destructive-preview")["target"], "web-b")
        for step in ("c12-personal-destructive", "c13-destructive", "c19-admin-destructive"):
            self.assertEqual(self.body(step)["target"], "web-a", step)
        for step in sorted(MCP_STEPS):
            self.assertEqual(self.body(step)["params"]["arguments"]["target"], "web-a", step)
        self.assertEqual(self.body("c6-nopreview")["target"], "web-a")
        self.assertEqual(self.body("c13-grant")["target_name_pattern"], "web-a")

    def test_the_one_approve_call_is_the_service_logins_attempt(self) -> None:
        approves = [c for c in self.full_calls if (c.get("url") or "").endswith("/approve")]
        self.assertEqual(len(approves), 1, approves)
        self.assertEqual(approves[0]["url"], f"{BACKPLANE}/api/v1/approvals/req-c6-request/approve")
        self.assertEqual(approves[0]["auth"], token_hash(self.full_tokens["CPC_SERVICE_TOKEN"]))
        self.assertEqual(json.loads(approves[0]["body"]), {"params": {}})
        for entry in self.full_calls:
            url = entry.get("url") or ""
            self.assertNotIn("/decide", url)
            self.assertNotIn("/reject", url)
            self.assertNotIn("/ui/", url)
            if entry["prog"] == "meho":
                self.assertNotIn("approvals", entry["argv"])

    def test_no_two_calls_send_the_same_work_reference(self) -> None:
        refs: list[str] = []
        runs = set()
        for entry in self.full_calls:
            argv = entry["argv"]
            if entry["prog"] == "curl":
                headers = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-H"]
                found = [h.split(" ", 1)[1] for h in headers if h.startswith("Meho-Work-Ref: ")]
            else:
                found = [argv[argv.index("--work-ref") + 1]] if "--work-ref" in argv else []
            self.assertEqual(len(found), 1, entry)
            ref = found[0]
            # The MCP start of a step has a reference of its own too.
            step = entry["step"] + ("-init" if ref.endswith(entry["step"] + "-init") else "")
            self.assertTrue(ref.endswith("-" + step), (ref, step))
            runs.add(ref[: -len(step) - 1])
            refs.append(ref)
        duplicates = sorted({r for r in refs if refs.count(r) > 1})
        self.assertEqual(duplicates, [])
        self.assertEqual(len(runs), 1, runs)
        run = runs.pop()
        self.assertRegex(run, r"^custom-policy-check-[0-9a-f]{16}$")
        self.assertIn(f"[note] this run's work reference: {run}", self.full_run.stdout)
        for step in ("c12-personal-caution", "c12-service-destructive", "c9-edit", "c13-grant"):
            self.assertIn(f"{run}-{step}", refs, step)

    def test_each_caller_of_a_check_uses_its_own_token(self) -> None:
        tokens = {
            "c8-edit": "CPC_ADMIN_TOKEN",
            "c8-file": "CPC_ADMIN_TOKEN",
            "c9-edit": "CPC_ADMIN_TOKEN",
            "c12-personal-safe": "CPC_PERSON_TOKEN",
            "c12-service-safe": "CPC_SERVICE_TOKEN",
            "c13-dangerous": "CPC_SERVICE_TOKEN",
            "c13-grant": "CPC_ADMIN_TOKEN",
            "c14-may-operator": "CPC_PERSON_TOKEN",
            "c14-may-admin": "CPC_ADMIN_TOKEN",
            "c15-service": "CPC_SERVICE_TOKEN",
            "c18-may-operator": "CPC_PERSON_TOKEN",
            "c19-admin-dangerous": "CPC_ADMIN_TOKEN",
            "c19-operator-dangerous": "CPC_PERSON_TOKEN",
            "before-policy": "CPC_ADMIN_TOKEN",
            "takeback-policy": "CPC_ADMIN_TOKEN",
        }
        for step, token in tokens.items():
            self.assertEqual(self.auth_of(step), token_hash(self.full_tokens[token]), step)

    def test_the_two_edits_of_check_8_and_9_name_the_operation_and_the_level(self) -> None:
        for step, level in (("c8-edit", "safe"), ("c9-edit", "dangerous")):
            entry = self.by_step(step)[-1]
            self.assertEqual(entry["method"], "PATCH")
            self.assertEqual(
                entry["url"], f"{BACKPLANE}/api/v1/connectors/k8s/operations/k8s.annotate"
            )
            self.assertEqual(self.body(step)["safety_level"], level)
            self.assertTrue(self.body(step)["reason"])
        preview = self.by_step("c8-file")[-1]
        self.assertEqual(preview["url"], f"{BACKPLANE}/api/v1/policy/import?preview=true")
        self.assertIn('op: "k8s.annotate"', preview["body"])
        self.assertIn("Content-Type: application/yaml", preview["argv"])
        imports = [c for c in self.full_calls if "/policy/import" in (c.get("url") or "")]
        self.assertEqual(imports, [preview])

    def test_the_grant_that_meho_must_refuse_names_the_service_login(self) -> None:
        entry = self.by_step("c13-grant")[-1]
        self.assertEqual(entry["method"], "POST")
        self.assertEqual(entry["url"], f"{BACKPLANE}/api/v1/service-principals/grants")
        body = self.body("c13-grant")
        self.assertEqual(
            {k: v for k, v in body.items() if k != "reason"},
            {
                "principal_sub": SERVICE_SUB,
                "connector_id": "k8s",
                "op_id": "k8s.namespace.delete",
                "target_name_pattern": "web-a",
            },
        )
        self.assertEqual(self.by_step("c13-grant-revoke"), [])
        self.assertLess(
            self.full_calls.index(entry), self.full_calls.index(self.by_step("c13-destructive")[-1])
        )

    def test_the_run_of_check_16_needs_no_audit_row_of_the_step(self) -> None:
        self.assertEqual(self.by_step("c16-step-rows"), [])
        self.assertIn(f"audit row {audit_id('c16-run')}", self.full_run.stdout)
        self.assertNotIn("step row", self.full_run.stdout)

    def test_the_console_steps_name_the_work_reference_to_type(self) -> None:
        run = re.search(r"this run's work reference: (\S+)", self.full_run.stdout)
        assert run is not None
        for step in ("p12", "p12-destructive", "p15"):
            self.assertIn(
                f'type this work reference in the field "Work ref": {run.group(1)}-{step}\n',
                self.full_run.stdout,
            )

    def test_the_policy_steps_name_the_work_reference_of_the_import(self) -> None:
        run = re.search(r"this run's work reference: (\S+)", self.full_run.stdout)
        assert run is not None
        for step in ("p18", "p19-caution", "p19-dangerous"):
            self.assertIn(
                f'"meho policy import --work-ref {run.group(1)}-{step} <file>"',
                self.full_run.stdout,
            )

    def test_the_decisions_are_read_by_their_class(self) -> None:
        for step in ("c9-rows", "c14-own-rows", "c16-rows", "c17-rows"):
            body = self.body(step)
            self.assertEqual(body["event_class"], "approval_decision", step)
            self.assertEqual(sorted(body), ["event_class", "limit", "since"], step)

    def test_the_policy_file_is_read_before_and_after_and_never_written(self) -> None:
        for step in ("before-policy", "takeback-policy"):
            entry = self.by_step(step)[-1]
            self.assertEqual(entry["url"], f"{BACKPLANE}/api/v1/policy/export?scope=tenant")
            self.assertEqual(entry["method"], "GET")
            self.assertIsNone(entry["body"])

    def test_withdraws_each_waiting_request_with_the_login_that_made_it(self) -> None:
        withdrawn = {}
        for entry in self.full_calls:
            url = entry.get("url") or ""
            if url.endswith("/withdraw"):
                withdrawn[url.split("/")[-2]] = entry["auth"]
        self.assertEqual(sorted(withdrawn), sorted(waiting_requests()))
        self.assertIn("req-console-dangerous", withdrawn)
        for req, auth in withdrawn.items():
            self.assertEqual(auth, token_hash(self.full_tokens[MAKERS[req]]), req)


class NoTerminalTest(LiveTestCase):
    def test_with_no_terminal_no_destructive_call_is_sent_and_the_run_is_not_complete(
        self,
    ) -> None:
        result = self.live.run(good_answers())
        self.assertEqual(result.returncode, NOT_COMPLETE, result.stdout + result.stderr)
        destructive = OPS["CPC_OP_DESTRUCTIVE"].split()[1]
        for entry in self.live.calls():
            self.assertNotIn(f'"{destructive}"', entry.get("body") or "", entry["step"])
            self.assertNotIn("/service-principals/grants", entry.get("url") or "")
        self.assertNotIn("Take back.", result.stdout)
        self.assertNotIn("[left]", result.stdout)
        self.assertNotIn("[FAIL]", result.stdout)
        lines = result_lines(result.stdout)
        for line in (
            "[skip] check 6 (a service login, a service agent, REST, a destructive call without "
            "a preview): not run: waits for the person step 6",
            "[skip] check 9 (the Admin, a person, web console): needs a person",
            "[skip] check 12 (the Operator, a person, web console): needs a person",
            "[skip] check 13 destructive (a service login, a service agent, REST): "
            "not run: waits for the person step 6",
            "[skip] check 14 (the Operator, a person, their own request, web console): "
            "needs a person",
            "[skip] check 17 (the robot login of test mode, web console): "
            "not run: waits for the person step 17",
            "[skip] check 18 (an Admin, a person, web console): needs a person",
            "[skip] check 19 (an Admin, a person, web console): needs a person",
        ):
            self.assertIn(line, lines)
        made = {c["step"] for c in self.live.calls()}
        self.assertFalse({"c17-call", "c18-call", "c19-personal-caution"} & made)

    def test_a_stopped_run_withdraws_its_requests(self) -> None:
        result = self.live.run(good_answers(), CPC_STUB_STOP_AT="c12-service-caution")
        self.assertEqual(result.returncode, STOPPED, result.stdout + result.stderr)
        calls = self.live.calls()
        stop = next(i for i, c in enumerate(calls) if c["step"] == "c12-service-caution")
        after = [c["step"] for c in calls[stop + 1 :]]
        self.assertTrue(after and all(s.startswith("withdraw-") for s in after), after)
        withdrawn = {u.split("/")[-2] for u in self.urls() if u.endswith("/withdraw")}
        self.assertEqual(
            withdrawn, {"req-c6-request", "req-c12-personal-caution", "req-c12-personal-dangerous"}
        )

    def test_a_stop_during_the_clean_up_names_each_request_not_handled_yet(self) -> None:
        result = self.live.run(
            good_answers(), CPC_STUB_STOP_AT="withdraw-req-c12-service-caution-status"
        )
        self.assertEqual(result.returncode, STOPPED, result.stdout + result.stderr)
        not_handled = [
            "req-c12-service-caution", "req-c12-service-dangerous", "req-c14-own", "req-c14-agent",
            "req-c15-personal", "req-c15-service", "req-c16-call",
        ]  # fmt: skip
        self.assertEqual(
            self.left_lines(result),
            [not_withdrawn(req, MAKERS[req].removeprefix("CPC_")) for req in not_handled],
        )

    def queue_with(self, *entries: dict[str, Any]) -> dict[str, dict[str, Any]]:
        answers = good_answers()
        answers["withdraw-queue"] = {"code": 200, "body": list(entries)}
        for entry in entries:
            answers[f"withdraw-{entry['id']}-status"] = {"code": 200, "body": {"status": "pending"}}
            answers[f"withdraw-{entry['id']}"] = {"code": 200, "body": {"status": "withdrawn"}}
        return answers

    def test_a_stop_at_the_state_read_of_a_request_found_only_in_the_queue_names_it(
        self,
    ) -> None:
        answers = self.queue_with(
            {"id": "req-cut", "principal_sub": PERSON_SUB, "created_at": FAR_FUTURE,
             "work_ref": f"{WORK_REF}-c12-personal-caution"},
            {"id": "req-cut-2", "principal_sub": SERVICE_SUB, "created_at": FAR_FUTURE,
             "work_ref": f"{WORK_REF}-c12-service-caution"},
        )  # fmt: skip
        result = self.live.run(answers, CPC_STUB_STOP_AT="withdraw-req-cut-status")
        self.assertEqual(result.returncode, STOPPED, result.stdout + result.stderr)
        self.assertEqual(
            self.left_lines(result),
            [
                not_withdrawn(request, token)
                for request, token in (("req-cut", "PERSON_TOKEN"), ("req-cut-2", "SERVICE_TOKEN"))
            ],
        )
        self.assertFalse([u for u in self.urls() if u.endswith("/req-cut/withdraw")])

    def test_a_stopped_call_is_found_in_the_queue_and_withdrawn(self) -> None:
        answers = self.queue_with(
            {"id": "req-cut", "principal_sub": SERVICE_SUB, "created_at": FAR_FUTURE,
             "work_ref": f"{WORK_REF}-c12-service-caution"},
        )  # fmt: skip
        result = self.live.run(answers, CPC_STUB_STOP_AT="c12-service-caution")
        self.assertEqual(result.returncode, STOPPED, result.stdout + result.stderr)
        cut = [c for c in self.live.calls() if (c.get("url") or "").endswith("/req-cut/withdraw")]
        self.assertEqual(len(cut), 1)
        self.assertEqual(cut[0]["auth"], token_hash(self.live.tokens["CPC_SERVICE_TOKEN"]))

    def test_a_request_of_the_same_operator_in_another_session_still_waits(self) -> None:
        answers = self.queue_with(
            {"id": "req-cut", "principal_sub": PERSON_SUB, "created_at": FAR_FUTURE,
             "work_ref": f"{WORK_REF}-c12-personal-caution"},
        )  # fmt: skip
        answers["withdraw-queue"]["body"].append(
            {"id": "req-session", "principal_sub": PERSON_SUB, "created_at": FAR_FUTURE}
        )
        result = self.live.run(answers)
        urls = self.urls()
        self.assertFalse([u for u in urls if "req-session" in u], urls)
        withdrawn = {u.split("/")[-2] for u in urls if u.endswith("/withdraw")}
        self.assertIn("req-cut", withdrawn)
        self.assertIn("req-c6-request", withdrawn)
        self.assertLessEqual(withdrawn - {"req-cut"}, set(waiting_requests()))
        self.assertIn("[note] request req-session of PERSON_TOKEN waits", result.stdout)

    def test_a_reused_request_is_never_withdrawn(self) -> None:
        answers = good_answers()
        answers["c14-own"]["body"]["extras"] = {
            "approval_request_id": "req-old",
            "approval_request_reused": True,
        }
        answers["withdraw-req-old-status"] = {"code": 200, "body": {"status": "pending"}}
        result = self.live.run(answers)
        self.assertIn("MEHO gave back request req-old", result.stdout)
        self.assertFalse([u for u in self.urls() if "req-old" in u])

    def test_a_grant_that_meho_made_is_revoked_before_the_destructive_call(self) -> None:
        answers = good_answers()
        answers["c13-grant"] = {"code": 201, "body": {"id": "grant-1"}}
        answers["c13-grant-revoke"] = {"code": 204, "body": None}
        result = self.live.run(answers, terminal=True)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        calls = self.live.calls()
        revoke = next(c for c in calls if c["step"] == "c13-grant-revoke")
        self.assertEqual(revoke["method"], "DELETE")
        self.assertEqual(revoke["url"], f"{BACKPLANE}/api/v1/service-principals/grants/grant-1")
        self.assertEqual(revoke["auth"], token_hash(self.live.tokens["CPC_ADMIN_TOKEN"]))
        steps = [c["step"] for c in calls]
        self.assertLess(steps.index("c13-grant-revoke"), steps.index("c13-destructive"))

    def test_a_robot_login_left_on_by_a_stopped_run_is_named(self) -> None:
        result = self.live.run(good_answers(), terminal=True, CPC_STUB_STOP_AT="c17-call")
        self.assertEqual(result.returncode, STOPPED, result.stdout + result.stderr)
        self.assertEqual(
            self.left_lines(result)[-1],
            "[left] the robot login of test mode: still switched on; switch it off",
        )

    RAISED: ClassVar[dict[str, Any]] = {
        "connector_id": "k8s", "op_id": "k8s.annotate", "scope": "tenant",
        "safety_level": "dangerous", "requires_approval": None,
    }  # fmt: skip
    POLICY_LEFT = (
        "[left] the changes of the tenant's policy file (checks 18 and 19): "
        "the tenant's policy file is not as before the run; the run was stopped; to take it "
        "back: store the tenant's policy file as it was before the run (remove the entry "
        '"approvals: levels: dangerous" and the two "agents" rules), and approve the import'
    )
    HOW_TO_LOWER = (
        "in the review drawer of the connector, set the risk level of k8s.annotate back to its "
        "level in the code, so no override is left"
    )

    def test_a_stop_after_the_raise_was_asked_reads_back_the_override(self) -> None:
        answers = good_answers()
        answers["takeback-overrides"] = {"code": 200, "body": {"overrides": [self.RAISED]}}
        result = self.live.run(answers, CPC_STUB_STOP_AT="c9-edit-rows")
        self.assertEqual(result.returncode, STOPPED, result.stdout + result.stderr)
        left = self.left_lines(result)
        self.assertEqual(len(left), 1, left)
        self.assertTrue(
            left[0].startswith(
                "[left] the raise of k8s.annotate (check 9): not as before the run: "
                "tenant override: added"
            ),
            left[0],
        )
        self.assertIn(
            "; the run was stopped; to take it back: in the review drawer of the connector", left[0]
        )
        self.assertNotIn("Take back.", result.stdout)

    def test_a_stop_after_the_policy_file_changed_reads_it_back(self) -> None:
        answers = good_answers()
        answers["takeback-policy"] = {"code": 200, "body": POLICY_BEFORE + "agents: []\n"}
        result = self.live.run(answers, terminal=True, CPC_STUB_STOP_AT="c18-call")
        self.assertEqual(result.returncode, STOPPED, result.stdout + result.stderr)
        self.assertEqual(self.left_lines(result), [self.POLICY_LEFT])
        self.assertNotIn("Take back.", result.stdout)

    def test_a_stop_between_the_grant_and_its_revoke_names_the_grant(self) -> None:
        answers = good_answers()
        answers["c13-grant"] = {"code": 201, "body": {"id": "grant-1"}}
        result = self.live.run(answers, terminal=True, CPC_STUB_STOP_AT="c13-grant-revoke")
        self.assertEqual(result.returncode, STOPPED, result.stdout + result.stderr)
        self.assertEqual(
            self.left_lines(result),
            [
                "[left] the standing grant grant-1 of check 13 for k8s.namespace.delete: MEHO "
                "made it, and the run was stopped before it was revoked; revoke it"
            ],
        )
        self.assertNotIn("c13-destructive", self.steps(self.live.calls()))

    def test_a_stop_before_the_answer_to_the_grant_is_read_names_the_grant(self) -> None:
        result = self.live.run(good_answers(), terminal=True, CPC_STUB_STOP_AT="c13-grant")
        self.assertEqual(result.returncode, STOPPED, result.stdout + result.stderr)
        self.assertEqual(
            self.left_lines(result),
            [
                "[left] the standing grant of check 13 for k8s.namespace.delete: unknown whether "
                "MEHO made it (the run was stopped before its answer was read); look at the "
                "standing grants of the service login and revoke it if it is there"
            ],
        )
        made = self.steps(self.live.calls())
        self.assertNotIn("c13-grant-revoke", made)
        self.assertNotIn("c13-destructive", made)

    def test_a_stop_after_an_unknown_answer_to_the_grant_names_the_grant(self) -> None:
        answers = good_answers()
        answers["c13-grant"] = {"code": 504, "body": None}
        result = self.live.run(answers, terminal=True, CPC_STUB_STOP_AT="c13-grant-rows")
        self.assertEqual(result.returncode, STOPPED, result.stdout + result.stderr)
        self.assertEqual(
            self.left_lines(result),
            [
                "[left] the standing grant of check 13 for k8s.namespace.delete: unknown whether "
                "MEHO made it (HTTP 504); look at the standing grants of the service login and "
                "revoke it if it is there"
            ],
        )
        self.assertNotIn("c13-destructive", self.steps(self.live.calls()))

    def test_a_stop_during_the_clean_up_still_reads_back_what_the_run_changed(self) -> None:
        answers = good_answers()
        answers["takeback-policy"] = {"code": 200, "body": POLICY_BEFORE + "agents: []\n"}
        result = self.live.run(
            answers, terminal=True, CPC_STUB_STOP_AT="withdraw-req-c19-admin-destructive-status"
        )
        self.assertEqual(result.returncode, STOPPED, result.stdout + result.stderr)
        self.assertEqual(
            self.left_lines(result),
            [
                not_withdrawn("req-c19-admin-destructive", "ADMIN_TOKEN"),
                not_withdrawn("req-c19-service-destructive", "SERVICE_TOKEN"),
                self.POLICY_LEFT,
            ],
        )
        self.assertNotIn("Take back.", result.stdout)
        steps = self.steps(self.live.calls())
        self.assertEqual(steps[-2:], ["takeback-overrides", "takeback-policy"])

    def test_a_second_stop_during_the_read_back_names_what_was_not_read_back(self) -> None:
        result = self.live.run(
            good_answers(), terminal=True, CPC_STUB_STOP_AT="c18-call takeback-overrides"
        )
        self.assertEqual(result.returncode, STOPPED, result.stdout + result.stderr)
        self.assertEqual(
            self.left_lines(result),
            [
                "[left] the raise of k8s.annotate (check 9): not read back, the run was stopped; "
                f"to take it back: {self.HOW_TO_LOWER}",
                "[left] the changes of the tenant's policy file (checks 18 and 19): not read "
                "back, the run was stopped; to take it back: store the tenant's policy file as "
                'it was before the run (remove the entry "approvals: levels: dangerous" and the '
                'two "agents" rules), and approve the import',
            ],
        )
        self.assertEqual(self.steps(self.live.calls())[-1], "takeback-overrides")

    def test_the_edit_of_an_operation_id_with_reserved_characters_is_encoded(self) -> None:
        self.live.run(good_answers(), CPC_OP_WRITE="k8s PATCH:/widgets/{id}?action=x web-a")
        address = (
            f"{BACKPLANE}/api/v1/connectors/k8s/operations/"
            "PATCH%3A%2Fwidgets%2F%7Bid%7D%3Faction%3Dx"
        )
        for step in ("c8-edit", "c9-edit"):
            edits = [c for c in self.live.calls() if c["step"] == step]
            self.assertEqual([c["url"] for c in edits], [address], step)
            self.assertEqual(edits[0]["method"], "PATCH")

    def test_bash_x_stops_before_any_token_is_printed(self) -> None:
        result = self.live.run(good_answers(), bash_args=("-x",))
        self.assertEqual(result.returncode, 2)
        self.assertIn("tracing (bash -x) is on", result.stderr)
        self.assertEqual(self.live.calls(), [])
        for token in self.live.tokens.values():
            self.assertNotIn(token, result.stdout + result.stderr)


class StartTest(LiveTestCase):
    def test_stops_before_any_call_when_meho_is_signed_in_elsewhere(self) -> None:
        for stored in ("https://meho.other.example.test", None):
            with self.subTest(stored=stored):
                self.live.stored_install(stored)
                result = self.live.run(good_answers())
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("the meho command line is signed in to", result.stderr)
                self.assertEqual(self.live.calls(), [])

    def test_a_stored_install_with_a_slash_at_the_end_is_the_same(self) -> None:
        self.live.stored_install(BACKPLANE + "/")
        result = self.live.run(good_answers())
        self.assertEqual(result.returncode, NOT_COMPLETE, result.stderr)

    def test_a_ready_503_stops_the_run_before_any_other_call(self) -> None:
        answers = good_answers()
        answers["ready"] = ready(code=503, status="not_ready")
        result = self.live.run(answers)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.steps(self.live.calls()), ["ready"])

    def test_an_install_whose_test_mode_is_not_on_gets_no_call_after_the_read(self) -> None:
        for answer in (health("off"), health(None), {"code": 403, "body": {"detail": "x"}}):
            with self.subTest(answer=answer):
                answers = good_answers()
                answers["health"] = answer
                result = self.live.run(answers, terminal=True)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("refused:", result.stderr)
                self.assertEqual(self.steps(self.live.calls()), ["ready", "health"])
                self.assertEqual(result_lines(result.stdout), [])

    def test_no_audit_row_for_its_own_requests_stops_the_run_before_any_check(self) -> None:
        answers = good_answers()
        answers["login-rows"] = rows()
        result = self.live.run(answers, terminal=True)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("the setting AUDIT_WRAPPER_ROWS_RETIRED is on", result.stderr)
        self.assertEqual(
            self.steps(self.live.calls()),
            ["ready", "health", "version", "login-CPC_ADMIN_TOKEN", "login-CPC_PERSON_TOKEN",
             "login-CPC_SERVICE_TOKEN", "login-rows"],
        )  # fmt: skip
        self.assertEqual(self.steps(self.live.calls(), "meho"), [])

    def test_a_missing_setting_stops_before_any_call(self) -> None:
        result = self.live.run(good_answers(), CPC_OP_IMPORTED="")
        self.assertEqual(result.returncode, 2)
        self.assertIn("CPC_OP_IMPORTED", result.stderr)
        self.assertEqual(self.live.calls(), [])
        result = self.live.run(good_answers(), CPC_PARAMS_DESTRUCTIVE="[1]")
        self.assertEqual(result.returncode, 2)
        self.assertIn("CPC_PARAMS_DESTRUCTIVE is not a JSON object", result.stderr)
        result = self.live.run(good_answers(), CPC_NO_RESULT_HISTORY="yes")
        self.assertEqual(result.returncode, 2)
        self.assertIn("CPC_NO_RESULT_HISTORY must be 1 or not set", result.stderr)
        self.assertEqual(self.live.calls(), [])

    def test_every_operation_setting_is_named(self) -> None:
        for name in OPS:
            self.assertIn(name, self.live.run(good_answers(), "--help").stdout)


if __name__ == "__main__":
    unittest.main()
