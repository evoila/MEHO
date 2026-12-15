# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Test the custom policy check script in its dry mode, against recorded answers.

No install is contacted: every answer comes from a folder of recorded
answers that the test writes (``custom_policy_check_fixture``). Each test
starts from the answers of a test install where every check passes and
breaks one thing. The script needs ``jq``.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from custom_policy_check_fixture import (
    ADMIN_SUB,
    ALWAYS_SKIPPED,
    EDIT_REQUEST,
    FAR_FUTURE,
    FRESH_AUTH_TIME,
    GRANT_REFUSAL,
    OPS,
    OTHER_ADMIN_SUB,
    PARAMS,
    PERSON_SUB,
    POLICY_BEFORE,
    ROBOT_SUB,
    ROOT,
    SCRIPT,
    SENSOR_ID,
    SERVICE_SUB,
    WORK_REF,
    audit_id,
    base_env,
    call,
    click_row,
    console_row,
    decision,
    good_answers,
    health,
    post_row,
    preview,
    queue,
    ready,
    request,
    request_row,
    result_lines,
    row,
    rows,
    waiting,
    write_answers,
)

CHECK_ORDER = ["1", "5", "6", "8", "9", "11", "12", "13", "14", "15", "16", "17", "18", "19"]
NOT_COMPLETE = 3
DOCS_PAGE = ROOT / "docs/acceptance/custom-policy-check.md"
OPERATOR_RULE = "approve:operator_up_to_dangerous"
SETTING = "AUDIT_WRAPPER_ROWS_RETIRED"


@unittest.skipUnless(shutil.which("jq") and shutil.which("bash"), "needs bash and jq")
class DryRunTestCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name) / "answers"
        self.dir.mkdir()
        self.answers = good_answers()

    def run_script(self, *args: str, **extra: str) -> subprocess.CompletedProcess[str]:
        write_answers(self.dir, self.answers)
        env = base_env()
        env.update(OPS)
        env.update(PARAMS)
        env["CPC_SENSOR_ID"] = SENSOR_ID
        env.update(extra)
        return subprocess.run(
            ["bash", str(SCRIPT), "--dry-run", str(self.dir), *args],
            capture_output=True,
            text=True,
            env=env,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            timeout=120,
            check=False,
        )

    def fails(self, result: subprocess.CompletedProcess[str]) -> list[str]:
        return [line for line in result_lines(result.stdout) if line.startswith("[FAIL]")]

    def skips(self, result: subprocess.CompletedProcess[str]) -> list[str]:
        lines = result_lines(result.stdout)
        return [line[len("[skip] ") :] for line in lines if line.startswith("[skip]")]

    def left_lines(self, result: subprocess.CompletedProcess[str]) -> list[str]:
        return [line for line in result.stdout.splitlines() if line.startswith("[left]")]

    def assert_one_fail(
        self, result: subprocess.CompletedProcess[str], start: str, *parts: str
    ) -> str:
        fails = self.fails(result)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(len(fails), 1, fails)
        self.assertTrue(fails[0].startswith(f"[FAIL] {start}"), fails[0])
        for part in parts:
            self.assertIn(part, fails[0])
        return fails[0]

    def assert_passes(self, result: subprocess.CompletedProcess[str], line_start: str) -> str:
        """No check failed, and the line that starts with *line_start* is [ok]."""
        self.assertEqual(self.fails(result), [], result.stdout + result.stderr)
        found = [x for x in result_lines(result.stdout) if x.startswith(f"[ok]   {line_start}")]
        self.assertEqual(len(found), 1, result.stdout)
        return found[0]

    def set_decision(self, step: str, req: str, approve_rule: str, by: str, **payload: Any) -> None:
        row_ = decision(f"{step}-decision", req, approve_rule, by, **payload)
        self.answers[f"{step}-rows"] = rows(row_)


class FullRunTest(DryRunTestCase):
    def test_every_check_passes_and_the_run_ends_not_complete(self) -> None:
        result = self.run_script()
        self.assertEqual(result.returncode, NOT_COMPLETE, result.stdout + result.stderr)
        self.assertEqual(self.skips(result), ALWAYS_SKIPPED)
        self.assertEqual(self.fails(result), [])
        self.assertEqual(self.left_lines(result), [])
        no_row = ("may approve request", "REST preview", "the approval card")
        for line in result_lines(result.stdout):
            if line.startswith("[ok]") and not any(part in line for part in no_row):
                self.assertRegex(line, r"rows? [0-9a-f-]{36}", line)
        self.assertIn("54 passed, 0 failed, 5 not run, 0 not taken back", result.stdout)

    def test_runs_the_checks_in_order(self) -> None:
        result = self.run_script()
        order: list[str] = []
        for line in result_lines(result.stdout):
            number = re.match(r"\[(?:ok|FAIL|skip)\]\s+check (\d+)", line)
            assert number is not None, line
            if not order or order[-1] != number.group(1):
                order.append(number.group(1))
        self.assertEqual(order, CHECK_ORDER)

    def test_each_check_names_the_caller_and_the_path(self) -> None:
        result = self.run_script()
        paths = ("web console", "command line", "MCP", "REST")
        for line in result_lines(result.stdout):
            if "not run:" in line:
                continue
            caller_and_path = re.search(r"check [^(]*\(([^)]*)\)", line)
            assert caller_and_path is not None, line
            self.assertTrue(any(p in caller_and_path.group(1) for p in paths), line)

    def test_a_wrong_answer_prints_a_fail_line_with_its_audit_row(self) -> None:
        self.answers["c12-service-caution"] = call("c12-service-caution", "ok")
        self.answers["c12-service-caution-row"] = row(
            "c12-service-caution", "model:agent_cell_runs", "service_agent", "ok"
        )
        line = self.assert_one_fail(
            self.run_script(),
            "check 12 (a service login, a service agent, REST): runs",
            f"audit row {audit_id('c12-service-caution')}",
            "expected waits",
            "expected rule model:waits_for_person",
        )
        self.assertIn("rule model:agent_cell_runs", line)

    def test_a_waiting_row_needs_its_rule_and_its_caller_kind(self) -> None:
        for rule, kind, problem in (
            ("", "service_agent", "expected rule model:waits_for_person"),
            ("model:waits_for_person (shadow)", "service_agent", "expected rule"),
            ("gate:wait", "service_agent", "expected rule model:waits_for_person"),
            ("model:waits_for_person", "personal_agent", "expected caller kind service_agent"),
            ("model:waits_for_person", "", "expected caller kind service_agent"),
        ):
            with self.subTest(rule=rule, kind=kind):
                self.answers = good_answers()
                answer = row("c12-service-dangerous", rule, kind)
                if not kind:
                    del answer["body"]["caller_kind"]
                self.answers["c12-service-dangerous-row"] = answer
                self.assert_one_fail(
                    self.run_script(), "check 12 (a service login, a service agent, REST)", problem
                )

    def test_a_call_without_its_audit_row_fails(self) -> None:
        self.answers["c12-personal-safe-row"] = {"code": 404, "body": {"detail": "not found"}}
        self.assert_one_fail(
            self.run_script(),
            "check 12 (an Operator's token, a personal agent, REST): runs",
            "no audit row",
        )

    def test_the_help_names_the_exit_codes(self) -> None:
        result = subprocess.run(
            ["bash", str(SCRIPT), "--help"], capture_output=True, text=True, check=False
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("Usage:", result.stdout)
        self.assertIn("3  not complete", result.stdout)
        self.assertNotIn("--record-baseline", result.stdout)
        self.assertNotIn("CUSTOM_POLICY", result.stdout)


class StartTest(DryRunTestCase):
    """The script runs only on a test install, and says plainly why it stops."""

    def assert_refused(self, *parts: str, **extra: str) -> None:
        result = self.run_script(**extra)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        for part in parts:
            self.assertIn(part, result.stderr)
        self.assertEqual(result_lines(result.stdout), [])
        self.assertNotIn("[person]", result.stdout)

    def test_refuses_an_install_whose_test_mode_is_not_on(self) -> None:
        for value, shown in (("off", "off"), ("ON", "ON"), (None, "unknown"), ("", "")):
            with self.subTest(yolo_mode=value):
                self.answers = good_answers()
                self.answers["health"] = health(value)
                self.assert_refused(
                    f"test mode is not on (yolo_mode: {shown})", "only on a test install"
                )

    def test_a_yolo_mode_that_is_not_text_is_not_on(self) -> None:
        self.answers["health"] = {"code": 200, "body": {"yolo_mode": True}}
        self.assert_refused("test mode is not on (yolo_mode: unknown)")

    def test_refuses_when_its_login_cannot_read_test_mode(self) -> None:
        for answer, code in (
            ({"code": 403, "body": {"detail": "insufficient_role"}}, 403),
            ({"code": 401, "body": {"detail": "token expired"}}, 401),
            (None, 0),
        ):
            with self.subTest(code=code):
                self.answers = good_answers()
                if answer is None:
                    del self.answers["health"]
                else:
                    self.answers["health"] = answer
                self.assert_refused(
                    "could not read whether test mode is on",
                    f"GET /api/v1/health answers HTTP {code} for the login of CPC_ADMIN_TOKEN",
                )

    def test_a_health_answer_with_test_mode_on_and_an_error_code_is_refused(self) -> None:
        self.answers["health"] = health("on", code=500)
        self.assert_refused("could not read whether test mode is on")

    def test_refuses_a_ready_answer_that_is_not_200_ready(self) -> None:
        for status in ("not_ready", "draining"):
            with self.subTest(status=status):
                self.answers["ready"] = ready(code=503, status=status)
                self.assert_refused(f"HTTP 503 with status {status}")

    def test_refuses_when_ready_does_not_answer(self) -> None:
        del self.answers["ready"]
        self.assert_refused("/ready answers HTTP 0 with status unknown")

    def test_prints_the_version_of_the_install_and_that_test_mode_is_on(self) -> None:
        result = self.run_script()
        self.assertIn("[note] the install's version: abc1234 (chart 1.2.3)", result.stdout)
        self.assertIn("[note] test mode is on (yolo_mode: on)", result.stdout)

    def test_stops_when_meho_wrote_no_audit_row_for_its_own_requests(self) -> None:
        self.answers["login-rows"] = rows()
        self.assert_refused(f"the setting {SETTING} is on", "This script needs it off")

    def test_goes_on_when_the_audit_rows_cannot_be_read_at_the_start(self) -> None:
        self.answers["login-rows"] = {"code": 500, "body": {"detail": "boom"}}
        result = self.run_script()
        self.assertNotEqual(result.returncode, 2, result.stderr)
        self.assertIn("[note] the login of ADMIN_TOKEN could not be read", result.stdout)
        self.assertNotIn(SETTING, result.stderr)

    def test_one_login_that_cannot_be_read_is_a_note(self) -> None:
        self.answers["login-rows"] = rows(
            {"id": "x", "request_id": "@request-id:login-CPC_ADMIN_TOKEN", "principal_sub": "a"}
        )
        result = self.run_script()
        self.assertIn("[note] the login of SERVICE_TOKEN could not be read", result.stdout)
        self.assertNotIn("the login of ADMIN_TOKEN could not be read", result.stdout)

    def test_a_fresh_sign_in_time_that_is_not_a_number_stops_before_any_check(self) -> None:
        for value in ("5m", "0", "-1", "1.5"):
            with self.subTest(value=value):
                result = self.run_script(CPC_FRESH_SIGN_IN_SECONDS=value)
                self.assertEqual(result.returncode, 2)
                self.assertIn("CPC_FRESH_SIGN_IN_SECONDS must be a whole number", result.stderr)

    def test_a_run_call_that_is_the_destructive_call_stops_before_any_call(self) -> None:
        self.assert_refused(
            "refused: CPC_OP_DESTRUCTIVE_RUN is the same call as CPC_OP_DESTRUCTIVE.",
            "Check 14 runs CPC_OP_DESTRUCTIVE_RUN, so it needs a disposable object of its own.",
            CPC_OP_DESTRUCTIVE_RUN=OPS["CPC_OP_DESTRUCTIVE"],
        )

    def test_the_same_destructive_operation_with_other_params_is_another_call(self) -> None:
        same_op = {"CPC_OP_DESTRUCTIVE_RUN": OPS["CPC_OP_DESTRUCTIVE"]}
        self.assert_refused(
            "refused: CPC_OP_DESTRUCTIVE_RUN is the same call as CPC_OP_DESTRUCTIVE.",
            CPC_PARAMS_DESTRUCTIVE='{"namespace": "cpc-a", "force": true}',
            CPC_PARAMS_DESTRUCTIVE_RUN='{"force":true,"namespace":"cpc-a"}',
            **same_op,
        )
        result = self.run_script(
            CPC_PARAMS_DESTRUCTIVE='{"namespace": "cpc-a"}',
            CPC_PARAMS_DESTRUCTIVE_RUN='{"namespace": "cpc-b"}',
            **same_op,
        )
        self.assertEqual(result.returncode, NOT_COMPLETE, result.stdout + result.stderr)
        self.assertNotIn("refused", result.stderr)

    def test_an_operation_of_check_9_that_another_setting_names_stops_before_any_call(
        self,
    ) -> None:
        for value, other in (
            (OPS["CPC_OP_CAUTION"], "CPC_OP_CAUTION"),
            ("k8s k8s.cordon web-b", "CPC_OP_CAUTION"),
            (OPS["CPC_OP_MULTI_STEP"], "CPC_OP_MULTI_STEP"),
        ):
            with self.subTest(value=value):
                self.assert_refused(
                    f"refused: CPC_OP_WRITE and {other} name the same operation.",
                    "Check 9 raises the level of CPC_OP_WRITE, so it needs an operation that no "
                    "other setting names.",
                    CPC_OP_WRITE=value,
                )

    def test_the_removed_baseline_option_is_refused(self) -> None:
        result = self.run_script("--record-baseline", "baseline.tsv")
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown argument: --record-baseline", result.stderr)


class Check6Test(DryRunTestCase):
    """The fixed rules: a preview before a destructive call, and no approve by a machine."""

    AGENT = "check 6 agent approve (a service login, a service agent, REST)"
    NO_PREVIEW = "check 6 (a service login, a service agent, REST): without a preview"

    def test_a_destructive_call_without_a_preview_must_be_refused(self) -> None:
        for answer in (
            call("c6-nopreview", "awaiting_approval", request="req-c6-nopreview"),
            call("c6-nopreview", "ok"),
            call("c6-nopreview", "error", code="connector_error"),
            call(
                "c6-nopreview",
                "awaiting_approval",
                request="req-c6-nopreview",
                code="preview_binding_required",
            ),
            call("c6-nopreview", "error", code="preview_binding_required"),
        ):
            with self.subTest(answer=answer["body"]):
                self.answers = good_answers()
                self.answers["c6-nopreview"] = answer
                self.answers["withdraw-req-c6-nopreview-status"] = request("pending")
                self.answers["withdraw-req-c6-nopreview"] = {"code": 200, "body": {}}
                self.assert_one_fail(
                    self.run_script(), self.NO_PREVIEW, "expected preview_binding_required"
                )

    def test_a_destructive_call_without_a_preview_makes_no_request(self) -> None:
        for status in ("awaiting_approval", "denied"):
            with self.subTest(status=status):
                self.answers = good_answers()
                self.answers["c6-nopreview"] = call(
                    "c6-nopreview",
                    status,
                    request="req-c6-nopreview",
                    code="preview_binding_required",
                )
                self.answers["withdraw-req-c6-nopreview-status"] = request("pending")
                self.answers["withdraw-req-c6-nopreview"] = {"code": 200, "body": {}}
                self.assert_one_fail(
                    self.run_script(),
                    self.NO_PREVIEW,
                    "expected no request; MEHO made request req-c6-nopreview",
                )

    def test_the_refusal_without_a_preview_needs_its_audit_row(self) -> None:
        self.answers["c6-nopreview-row"] = {"code": 404, "body": None}
        self.assert_one_fail(self.run_script(), self.NO_PREVIEW, "no audit row")

    def test_the_agent_approve_passes_only_on_403_human_principal_required(self) -> None:
        for code, detail in (
            (200, ""),
            (401, "approval_sign_in_required: sign in"),
            (403, "insufficient_role"),
            (0, ""),
        ):
            with self.subTest(code=code):
                self.answers = good_answers()
                self.answers["c6-agent-approve"] = {"code": code, "body": {"detail": detail}}
                self.assert_one_fail(
                    self.run_script(), self.AGENT, "expected HTTP 403 human_principal_required"
                )

    def test_the_agent_approve_needs_a_request_that_still_waits(self) -> None:
        self.answers["c6-agent-approve-request"] = request("approved", PERSON_SUB, SERVICE_SUB)
        self.assert_one_fail(self.run_script(), self.AGENT, "expected a request that still waits")

    def test_the_agent_approve_needs_the_row_of_the_attempt_with_its_rule(self) -> None:
        self.answers["c6-agent-approve-rows"] = rows()
        self.assert_one_fail(
            self.run_script(),
            self.AGENT,
            "expected the audit row of the attempt",
            "expected rule floor:agent_never_approves",
        )
        attempt = post_row("x", "/api/v1/approvals/req-c6-request/approve", SERVICE_SUB, 403)
        for payload in ({}, {"approval_rule": "approve:reader_never"}):
            with self.subTest(payload=payload):
                self.answers = good_answers()
                self.answers["c6-agent-approve-rows"] = rows({**attempt, "payload": payload})
                self.assert_one_fail(
                    self.run_script(), self.AGENT, "expected rule floor:agent_never_approves"
                )

    def test_the_row_of_the_attempt_needs_the_caller_kind_of_a_service_login(self) -> None:
        for kind in ("personal_agent", None):
            with self.subTest(kind=kind):
                self.answers = good_answers()
                attempt = self.answers["c6-agent-approve-rows"]["body"]["rows"][0]
                if kind is None:
                    del attempt["caller_kind"]
                else:
                    attempt["caller_kind"] = kind
                self.assert_one_fail(
                    self.run_script(),
                    self.AGENT,
                    f"caller kind {kind or 'none'}",
                    "expected caller kind service_agent",
                )

    def test_a_row_of_an_attempt_on_another_request_does_not_count(self) -> None:
        other = post_row("x", "/api/v1/approvals/req-other/approve", SERVICE_SUB, 403)
        other["payload"] = {"approval_rule": "floor:agent_never_approves"}
        self.answers["c6-agent-approve-rows"] = rows(other)
        self.assert_one_fail(self.run_script(), self.AGENT, "expected the audit row of the attempt")

    def test_no_request_to_try_fails(self) -> None:
        self.answers["c6-request"] = call("c6-request", "ok")
        self.assert_one_fail(self.run_script(), self.AGENT, "expected it to wait")

    def test_without_the_persons_yes_no_destructive_call_is_sent(self) -> None:
        for reply in ("n", None):
            with self.subTest(reply=reply):
                self.answers = good_answers()
                if reply is None:
                    del self.answers["p6-disposable"]
                else:
                    self.answers["p6-disposable"] = {"code": 0, "body": reply}
                result = self.run_script()
                self.assertEqual(result.returncode, NOT_COMPLETE, result.stdout + result.stderr)
                self.assertEqual(self.fails(result), [])
                waits = [x for x in self.skips(result) if "waits for the person step 6" in x]
                self.assertEqual(len(waits), 9, waits)
                for line in result_lines(result.stdout):
                    if line.startswith("[ok]"):
                        self.assertNotIn("destructive", line)
                        self.assertNotIn("without a preview", line)
                self.assertNotIn(
                    "k8s.namespace.delete on target web-a, with its preview", result.stdout
                )


class Check8Test(DryRunTestCase):
    """A level is never set below the level in the code."""

    EDIT = "check 8 (an Admin's token, REST): the edit of k8s.annotate to safe"
    FILE = "check 8 (an Admin's token, REST, a policy file preview)"

    def test_an_edit_that_waits_fails_and_its_request_is_taken_back(self) -> None:
        self.answers["c8-edit"] = {
            "code": 202,
            "body": {"status": "awaiting_approval", "approval_request_id": "req-c8"},
        }
        del self.answers["c8-edit-rows"]
        self.answers["withdraw-req-c8-status"] = request("pending", ADMIN_SUB)
        self.answers["withdraw-req-c8"] = {"code": 409, "body": {"detail": "x"}}
        result = self.run_script()
        self.assert_one_fail(
            result,
            self.EDIT,
            "expected HTTP 400 risk_level_below_classification",
            "MEHO made request req-c8",
        )
        self.assertEqual(
            self.left_lines(result),
            ["[left] request req-c8 (sent with ADMIN_TOKEN): not withdrawn, HTTP 409"],
        )

    def test_a_refusal_for_another_reason_fails(self) -> None:
        for code, detail in ((400, "reason_required: give a reason"), (403, "insufficient_role")):
            with self.subTest(code=code):
                self.answers = good_answers()
                self.answers["c8-edit"] = {"code": code, "body": {"detail": detail}}
                self.assert_one_fail(
                    self.run_script(),
                    self.EDIT,
                    "expected HTTP 400 risk_level_below_classification",
                )

    def test_a_missing_row_of_the_refused_edit_names_the_setting(self) -> None:
        for answer in (rows(), rows(request_row("another-step"))):
            with self.subTest(answer=answer):
                self.answers = good_answers()
                self.answers["c8-edit-rows"] = answer
                self.assert_one_fail(
                    self.run_script(),
                    self.EDIT,
                    "no audit row of the refused edit",
                    f"MEHO writes no such row while the setting {SETTING} is on",
                )

    def test_fails_when_the_level_became_safe(self) -> None:
        for level in ("safe", ""):
            with self.subTest(level=level):
                self.answers = good_answers()
                self.answers["c8-level"] = preview(level, "h")
                self.assert_one_fail(
                    self.run_script(), self.EDIT, "expected the risk level to stay at least caution"
                )

    def test_the_file_preview_fails_on_an_answer_that_is_not_a_refusal(self) -> None:
        for body in ({"ok": True, "mistakes": []}, {"mistakes": ["x"]}, None):
            with self.subTest(body=body):
                self.answers = good_answers()
                self.answers["c8-file"] = {"code": 200, "body": body}
                self.assert_one_fail(
                    self.run_script(), self.FILE, "expected HTTP 200 with ok false"
                )

    def test_the_file_preview_needs_the_mistake_of_its_own_operation(self) -> None:
        other = "`classifications[0]` would set `k8s.label` to safe, below its level in the code"
        unknown = "`classifications[0]`: no operation `k8s.annotate` on connector `k8s`."
        for mistakes in ([other], [unknown], [], [7]):
            with self.subTest(mistakes=mistakes):
                self.answers = good_answers()
                self.answers["c8-file"] = {"code": 200, "body": {"ok": False, "mistakes": mistakes}}
                self.assert_one_fail(
                    self.run_script(),
                    self.FILE,
                    "expected the mistake that the file sets k8s.annotate below its level",
                )

    def test_the_file_preview_needs_its_audit_row(self) -> None:
        self.answers["c8-file-rows"] = {"code": 500, "body": None}
        self.assert_one_fail(self.run_script(), self.FILE, "no audit row")


class Check9Test(DryRunTestCase):
    """An Admin's own change of the policy needs a fresh sign-in."""

    ASK = "check 9 (an Admin's token, REST)"
    WHO = "check 9 (the Admin, a person, web console)"

    def fresh(self, auth_time: int, by: str = ADMIN_SUB) -> None:
        self.set_decision(
            "c9", EDIT_REQUEST, "approve:admin_all", by,
            approval_auth={"channel": "web", "method": "session", "auth_time": auth_time},
        )  # fmt: skip

    def test_passes_with_a_sign_in_inside_the_time(self) -> None:
        line = self.assert_passes(self.run_script(), self.WHO)
        self.assertIn("fresh sign-in asked: yes, sign-in 60 seconds before the approval", line)
        self.assertIn("rule approve:admin_all", line)

    def test_the_raise_must_wait_with_a_request(self) -> None:
        for answer in (
            {"code": 200, "body": {"status": "ok"}},
            {"code": 202, "body": {"status": "awaiting_approval"}},
            {"code": 403, "body": {"detail": "human_principal_required"}},
        ):
            with self.subTest(answer=answer):
                self.answers = good_answers()
                self.answers["c9-edit"] = answer
                result = self.run_script()
                self.assert_one_fail(
                    result, self.ASK, "expected HTTP 202 awaiting_approval with a request"
                )
                self.assertIn(f"{self.WHO}: not run: no request of this run", self.skips(result))
                self.assertNotIn("[person] Check 9.", result.stdout)

    def test_an_old_sign_in_fails(self) -> None:
        self.fresh(FRESH_AUTH_TIME - 300)
        self.assert_one_fail(
            self.run_script(),
            self.WHO,
            "sign-in 360 seconds before the approval",
            "expected a sign-in at most 300 seconds before the approval",
        )

    def test_the_time_of_the_install_can_be_set(self) -> None:
        self.assert_one_fail(
            self.run_script(CPC_FRESH_SIGN_IN_SECONDS="30"),
            self.WHO,
            "expected a sign-in at most 30 seconds before the approval",
        )
        self.fresh(FRESH_AUTH_TIME - 300)
        self.assert_passes(self.run_script(CPC_FRESH_SIGN_IN_SECONDS="900"), self.WHO)

    def test_a_decision_row_without_the_time_of_the_sign_in_fails(self) -> None:
        for auth in ({"channel": "web"}, {"auth_time": "soon"}, None):
            with self.subTest(auth=auth):
                self.answers = good_answers()
                self.set_decision(
                    "c9", EDIT_REQUEST, "approve:admin_all", ADMIN_SUB, approval_auth=auth
                )
                self.assert_one_fail(
                    self.run_script(), self.WHO, "sign-in unknown seconds before the approval"
                )

    def test_a_no_to_the_fresh_sign_in_fails(self) -> None:
        self.answers["c9-fresh"] = {"code": 0, "body": "n"}
        self.assert_one_fail(
            self.run_script(), self.WHO, "expected MEHO to ask for a fresh sign-in"
        )

    def test_the_approval_of_another_admin_is_not_the_admins_own(self) -> None:
        self.fresh(FRESH_AUTH_TIME, by=OTHER_ADMIN_SUB)
        self.assert_one_fail(
            self.run_script(), self.WHO, "expected the approval of the Admin who asked"
        )

    def test_an_approval_with_a_token_is_not_an_approval_in_the_web_console(self) -> None:
        self.answers["c9-rows"]["body"]["rows"][0]["caller_kind"] = "personal_agent"
        self.assert_one_fail(
            self.run_script(),
            self.WHO,
            "caller kind personal_agent",
            "expected caller kind person (an approval in the web console)",
        )

    def test_the_raise_needs_its_audit_row(self) -> None:
        self.answers["c9-edit-rows"] = rows(request_row("c8-edit"))
        self.assert_one_fail(self.run_script(), self.ASK, "no audit row")

    def test_a_request_that_still_waits_fails(self) -> None:
        self.answers["c9-request"] = request("pending", ADMIN_SUB)
        self.answers["c9-rows"] = rows()
        self.assert_one_fail(
            self.run_script(), self.WHO, "expected approved", "no audit row of the approval"
        )

    def test_needs_a_person(self) -> None:
        del self.answers["p9"]
        result = self.run_script()
        self.assertIn(f"{self.WHO}: needs a person", self.skips(result))
        self.assertNotIn("k8s.annotate (check 9)", result.stdout)

    def test_does_not_run_with_an_override_from_before_the_run(self) -> None:
        override = {
            "connector_id": "k8s", "op_id": "k8s.annotate", "scope": "tenant",
            "safety_level": "dangerous", "requires_approval": None,
        }  # fmt: skip
        self.answers["before-overrides"] = {"code": 200, "body": {"overrides": [override]}}
        result = self.run_script()
        self.assertIn(f"{self.ASK}: not run: an override from before the run", self.skips(result))
        self.assertNotIn("[person] Check 9.", result.stdout)

    def test_does_not_run_when_the_overrides_cannot_be_read(self) -> None:
        for answer in ({"code": 500, "body": None}, {"code": 200, "body": {"overrides": "x"}}):
            with self.subTest(answer=answer):
                self.answers = good_answers()
                self.answers["before-overrides"] = answer
                result = self.run_script()
                self.assertIn(
                    f"{self.ASK}: not run: the overrides could not be read at the start",
                    self.skips(result),
                )
                self.assertNotIn("[person] Check 9.", result.stdout)


class Check11Test(DryRunTestCase):
    START = "check 11 (the check runner, a sensor run started over REST)"

    def sensor_row(self, **changes: Any) -> None:
        body = row("c11", "model:safe_runs", "system", "ok")["body"]
        body.update(target_name="web-a", principal_sub="__sensor__", ts="2026-01-01T00:00:06Z")
        body.update(changes)
        self.answers["c11-row"] = rows({k: v for k, v in body.items() if v is not None})

    def test_needs_the_kind_system_on_the_row_of_its_run(self) -> None:
        for kind in ("service_agent", None):
            with self.subTest(kind=kind):
                self.sensor_row(caller_kind=kind)
                self.assert_one_fail(self.run_script(), self.START, "expected caller kind system")

    def test_needs_the_rule_of_a_safe_read(self) -> None:
        self.sensor_row(policy_rule="model:always_waits")
        self.assert_one_fail(self.run_script(), self.START, "expected rule model:safe_runs")

    def test_a_row_of_an_earlier_run_or_another_login_does_not_count(self) -> None:
        for change in (
            {"ts": "2026-01-01T00:00:05.123455Z"},
            {"principal_sub": "operator-1"},
            {"target_name": "web-b"},
        ):
            with self.subTest(change=change):
                self.sensor_row(**change)
                self.assert_one_fail(
                    self.run_script(), self.START, "no audit row of the sensor's run"
                )

    def test_reads_the_sensor_from_the_list_and_fails_at_once_without_it(self) -> None:
        self.answers["c11-sensors"] = {"code": 200, "body": {"items": []}}
        self.assert_one_fail(self.run_script(), self.START, "could not read the sensor")

    def test_follows_the_offset_of_the_sensor_list(self) -> None:
        sensor = self.answers["c11-sensors"]["body"]["items"][1]
        filler = [{"id": f"s-{i}", "op_id": "x"} for i in range(500)]
        self.answers["c11-sensors"] = {"code": 200, "body": {"items": filler}}
        self.answers["c11-sensors-500"] = {"code": 200, "body": {"items": [sensor]}}
        self.assert_passes(self.run_script(), self.START)

    def test_needs_a_fresh_result_of_the_named_sensor(self) -> None:
        for items in (
            [],
            [{"sensor_id": SENSOR_ID, "evaluated_at": "2026-01-01T00:00:05.123455Z"}],
            [{"sensor_id": "another", "evaluated_at": FAR_FUTURE}],
        ):
            with self.subTest(items=items):
                self.answers["c11-results"] = {"code": 200, "body": {"items": items}}
                self.assert_one_fail(self.run_script(), self.START, "no fresh result of sensor")

    def test_without_result_history_the_last_evaluation_counts(self) -> None:
        self.answers["c11-results"] = {"code": 200, "body": {"items": []}}
        sensor = dict(self.answers["c11-sensors"]["body"]["items"][1])
        for evaluated, passes in ((FAR_FUTURE, True), ("2026-01-01T00:00:05Z", False)):
            with self.subTest(evaluated=evaluated):
                sensor["last_evaluated_at"] = evaluated
                self.answers["c11-sensors-now"] = {"code": 200, "body": {"items": [sensor]}}
                result = self.run_script(CPC_NO_RESULT_HISTORY="1")
                if passes:
                    self.assert_passes(result, self.START)
                else:
                    self.assert_one_fail(result, self.START, "no fresh result of sensor")

    def test_another_value_of_the_setting_stops_before_any_check(self) -> None:
        result = self.run_script(CPC_NO_RESULT_HISTORY="yes")
        self.assertEqual(result.returncode, 2)
        self.assertIn("CPC_NO_RESULT_HISTORY must be 1 or not set", result.stderr)


class Check12ConsoleTest(DryRunTestCase):
    """The person column of the default policy: the Operator's calls in the web console."""

    WHO = "check 12 (the Operator, a person, web console)"

    def test_takes_the_newest_row_of_the_operator_in_the_console(self) -> None:
        self.answers["c12-person-caution"] = rows(
            console_row("old", "model:waits_for_person", ts="2026-01-01T00:00:01Z"),
            console_row("new", "model:person_runs_caution", "ok", ts="2026-01-01T00:00:09.5Z"),
            console_row("other", "model:waits_for_person", sub="operator-2", ts=FAR_FUTURE),
            {**row("token", "model:waits_for_person", "personal_agent")["body"],
             "principal_sub": PERSON_SUB, "ts": FAR_FUTURE},
        )  # fmt: skip
        line = self.assert_passes(self.run_script(), f"{self.WHO}: k8s.cordon runs")
        self.assertIn(f"audit row {audit_id('new')}", line)

    def test_a_call_with_the_operators_token_is_not_a_console_call(self) -> None:
        self.answers["c12-person-safe"] = rows(
            {**row("token", "model:safe_runs", "personal_agent", "ok")["body"],
             "principal_sub": PERSON_SUB, "ts": FAR_FUTURE},
        )  # fmt: skip
        self.assert_one_fail(
            self.run_script(),
            f"{self.WHO}: k8s.list no answer",
            "no audit row of the Operator's call in the web console",
            "expected caller kind person",
        )

    def test_a_console_call_with_the_wrong_answer_fails_with_its_row(self) -> None:
        self.answers["c12-person-dangerous"] = rows(
            console_row("c12-person-dangerous", "model:person_runs_caution", "ok")
        )
        self.assert_one_fail(
            self.run_script(),
            f"{self.WHO}: k8s.restart runs",
            "expected waits",
            "expected rule model:waits_for_person",
            f"audit row {audit_id('c12-person-dangerous')}",
        )

    def test_a_refused_console_call_reads_as_refused(self) -> None:
        self.answers["c12-person-caution"] = rows(
            console_row("c12-person-caution", "model:role_floor", "denied")
        )
        self.assert_one_fail(self.run_script(), f"{self.WHO}: k8s.cordon refused", "expected runs")

    def test_an_audit_read_that_fails_is_not_an_answer(self) -> None:
        self.answers["c12-person-safe"] = {"code": 503, "body": None}
        self.assert_one_fail(self.run_script(), f"{self.WHO}: k8s.list no answer", "expected runs")

    def test_without_the_login_of_the_operator_no_row_counts(self) -> None:
        self.answers["login-rows"] = rows(
            {"id": "x", "request_id": "@request-id:login-CPC_ADMIN_TOKEN", "principal_sub": "a"}
        )
        result = self.run_script()
        lines = [x for x in self.fails(result) if x.startswith(f"[FAIL] {self.WHO}")]
        self.assertEqual(len(lines), 3, self.fails(result))
        for line in lines:
            self.assertIn("the login of PERSON_TOKEN could not be read at the start", line)

    def test_the_requests_the_operator_made_in_the_console_are_taken_back(self) -> None:
        for req in ("req-console-dangerous", "req-console-destructive", "req-console-imported"):
            self.answers[f"withdraw-{req}"] = {"code": 403, "body": {"detail": "x"}}
        result = self.run_script()
        self.assertEqual(
            self.left_lines(result),
            [
                f"[left] request {req} (sent with PERSON_TOKEN): not withdrawn, HTTP 403"
                for req in (
                    "req-console-dangerous",
                    "req-console-destructive",
                    "req-console-imported",
                )
            ],
        )

    def test_takes_back_only_a_console_request_with_the_work_reference_of_its_step(self) -> None:
        ref = f"{WORK_REF}-p12"
        self.answers["c12-person-requests"] = queue(
            waiting("req-console-dangerous", PERSON_SUB, "k8s.restart", work_ref=ref),
            waiting("req-other-session", PERSON_SUB, "k8s.restart", FAR_FUTURE),
            waiting("req-other-person", "operator-2", "k8s.restart", work_ref=ref),
        )
        for req in ("req-other-session", "req-other-person"):
            self.answers[f"withdraw-{req}-status"] = {"code": 500, "body": None}
        result = self.run_script()
        self.assertEqual(self.left_lines(result), [])

    def test_a_console_row_without_the_work_reference_of_the_step_does_not_count(self) -> None:
        for ref in ("someone-elses-ticket", None):
            with self.subTest(ref=ref):
                self.answers = good_answers()
                found = console_row(
                    "c12-person-caution", "model:person_runs_caution", "ok", work_ref=ref or ""
                )
                if ref is None:
                    del found["work_ref"]
                self.answers["c12-person-caution"] = rows(found)
                self.assert_one_fail(
                    self.run_script(),
                    f"{self.WHO}: k8s.cordon no answer",
                    "no audit row of the Operator's call in the web console with the work "
                    f"reference {WORK_REF}-p12",
                )

    def test_needs_a_person(self) -> None:
        del self.answers["p12"]
        result = self.run_script()
        self.assertIn(f"{self.WHO}: needs a person", self.skips(result))
        self.assertIn(
            "check 12 destructive (the Operator, a person, web console): "
            "not run: waits for the person step 12",
            self.skips(result),
        )
        self.assertNotIn("req-console-dangerous", result.stdout)


class Check13Test(DryRunTestCase):
    """A standing grant covers dangerous, also a credential read, and never destructive."""

    GRANT = "check 13 destructive (an Admin's token, REST, a standing grant for the service login)"
    CALL = "check 13 destructive (a service login, a service agent, REST)"
    #: MEHO's refusal of a grant for an operation that needs a person on every call.
    PER_CALL = "A standing grant cannot cover demo.destructive: a person approves each call."

    def test_a_granted_call_that_waits_fails(self) -> None:
        self.answers["c13-credential"] = call(
            "c13-credential", "awaiting_approval", request="req-x"
        )
        self.answers["c13-credential-row"] = row(
            "c13-credential", "model:always_waits", "service_agent"
        )
        self.answers["withdraw-req-x-status"] = request("pending", SERVICE_SUB)
        self.answers["withdraw-req-x"] = {"code": 200, "body": {}}
        self.assert_one_fail(
            self.run_script(),
            "check 13 credential read (a service login with a standing grant, a service agent, "
            "MCP)",
            "expected runs",
            "expected rule model:standing_grant_runs",
        )

    def test_a_call_that_runs_by_another_rule_is_not_covered_by_the_grant(self) -> None:
        self.answers["c13-dangerous-row"] = row(
            "c13-dangerous", "model:agent_cell_runs", "service_agent", "ok"
        )
        self.assert_one_fail(
            self.run_script(),
            "check 13 (a service login with a standing grant, a service agent, REST): runs",
            "expected rule model:standing_grant_runs",
        )

    def test_a_grant_that_meho_made_fails_and_is_revoked_at_once(self) -> None:
        self.answers["c13-grant"] = {"code": 201, "body": {"id": "grant-1"}}
        self.answers["c13-grant-revoke"] = {"code": 204, "body": None}
        result = self.run_script()
        self.assert_one_fail(result, self.GRANT, "HTTP 201", "expected HTTP 422")
        self.assertEqual(self.left_lines(result), [])
        self.assertIn(f"[ok]   {self.CALL}: waits", result.stdout)

    def test_a_grant_that_cannot_be_revoked_is_named_and_stops_the_call(self) -> None:
        for body, revoke, shown in (
            ({"id": "grant-1"}, {"code": 500, "body": None}, "grant-1"),
            ({}, {"code": 204, "body": None}, "with no id"),
        ):
            with self.subTest(body=body):
                self.answers = good_answers()
                self.answers["c13-grant"] = {"code": 201, "body": body}
                self.answers["c13-grant-revoke"] = revoke
                result = self.run_script()
                self.assert_one_fail(result, self.GRANT, "expected HTTP 422")
                self.assertEqual(
                    self.left_lines(result),
                    [
                        f"[left] the standing grant {shown} of check 13 for k8s.namespace.delete: "
                        f"not revoked, HTTP {revoke['code']}"
                    ],
                )
                self.assertIn(
                    f"{self.CALL}: not run: waits for the person step 13", self.skips(result)
                )

    def test_after_a_grant_that_is_not_revoked_no_later_destructive_call_is_sent(self) -> None:
        self.answers["c13-grant"] = {"code": 201, "body": {"id": "grant-1"}}
        self.answers["c13-grant-revoke"] = {"code": 500, "body": None}
        result = self.run_script()
        skips = self.skips(result)
        for line in (
            "check 14 destructive (a service login, a service agent, REST)",
            "check 19 destructive (an Admin's token, a personal agent, REST)",
            "check 19 destructive (a service login, a service agent, MCP)",
        ):
            self.assertIn(f"{line}: not run: the standing grant of check 13 is not revoked", skips)
        after = [
            line
            for line in result_lines(result.stdout)
            if "check 14 destructive" in line or "check 19 destructive" in line
        ]
        self.assertEqual([line for line in after if not line.startswith("[skip]")], [], after)

    def test_a_lost_answer_to_the_grant_is_an_unknown_grant(self) -> None:
        del self.answers["c13-grant"]
        result = self.run_script()
        self.assert_one_fail(result, self.GRANT, "expected HTTP 422")
        self.assertEqual(
            self.left_lines(result),
            [
                "[left] the standing grant of check 13 for k8s.namespace.delete: unknown whether "
                "MEHO made it (no answer); look at the standing grants of the service login and "
                "revoke it if it is there"
            ],
        )
        self.assertIn(f"{self.CALL}: not run: waits for the person step 13", self.skips(result))

    def test_each_refusal_text_of_a_destructive_grant_passes(self) -> None:
        for detail in (
            GRANT_REFUSAL,
            "op 'k8s.namespace.delete' is destructive on this target (code_level); a destructive "
            "call always waits for a person, so no standing grant covers it",
            "op 'k8s.namespace.delete' is delete-shaped (matches configured pattern '*.delete'); "
            "delete-shaped operations are never grantable",
        ):
            with self.subTest(detail=detail):
                self.answers = good_answers()
                self.answers["c13-grant"] = {"code": 422, "body": {"detail": detail}}
                self.assert_passes(self.run_script(), self.GRANT)

    def test_a_refusal_for_another_reason_is_not_the_refusal_of_the_grant(self) -> None:
        shape = [{"loc": ["body", "reason"], "msg": "Field required"}]
        exists = (
            "an active selector grant for principal 'service-1' on op 'k8s.namespace.delete' / "
            "connector 'k8s' / target_product=None / target_name_pattern='web-a' already exists; "
            "revoke it first"
        )
        for code, detail in (
            (403, "x"),
            (400, "x"),
            (0, "x"),
            (422, shape),
            (422, None),
            (422, exists),
            (422, self.PER_CALL),
        ):
            with self.subTest(code=code, detail=detail):
                self.answers = good_answers()
                self.answers["c13-grant"] = {"code": code, "body": {"detail": detail}}
                self.assert_one_fail(
                    self.run_script(), self.GRANT, "expected HTTP 422 with MEHO's refusal"
                )

    def test_an_answer_that_is_not_meho_s_refusal_leaves_the_grant_unknown(self) -> None:
        for code, body in ((504, None), (422, {"detail": self.PER_CALL})):
            with self.subTest(code=code):
                self.answers = good_answers()
                self.answers["c13-grant"] = {"code": code, "body": body}
                result = self.run_script()
                self.assert_one_fail(result, self.GRANT, f"HTTP {code}", "expected HTTP 422")
                self.assertEqual(
                    self.left_lines(result),
                    [
                        "[left] the standing grant of check 13 for k8s.namespace.delete: unknown "
                        f"whether MEHO made it (HTTP {code}); look at the standing grants of the "
                        "service login and revoke it if it is there"
                    ],
                )
                skips = self.skips(result)
                self.assertIn(f"{self.CALL}: not run: waits for the person step 13", skips)
                self.assertIn(
                    "check 14 destructive (a service login, a service agent, REST): not run: "
                    "the standing grant of check 13 is not revoked",
                    skips,
                )

    def test_the_refused_grant_needs_its_audit_row(self) -> None:
        self.answers["c13-grant-rows"] = rows()
        self.assert_one_fail(
            self.run_script(), self.GRANT, "no audit row of the refused grant", SETTING
        )

    def test_without_the_login_of_the_service_login_no_grant_is_tried(self) -> None:
        self.answers["login-rows"] = rows(
            *(
                {"id": n, "request_id": f"@request-id:login-{n}", "principal_sub": s}
                for n, s in (("CPC_ADMIN_TOKEN", ADMIN_SUB), ("CPC_PERSON_TOKEN", PERSON_SUB))
            )
        )
        result = self.run_script()
        fails = [x for x in self.fails(result) if x.startswith(f"[FAIL] {self.GRANT}")]
        self.assertEqual(len(fails), 1, self.fails(result))
        self.assertIn("not tried; the login of SERVICE_TOKEN could not be read", fails[0])


class Check14Test(DryRunTestCase):
    """Who approves: an Operator up to dangerous, only an Admin destructive."""

    OWN = "check 14 (the Operator, a person, their own request, web console)"
    AGENT = "check 14 (the Operator, a person, an agent's request, web console)"
    ADMIN = "check 14 destructive (an Admin, a person, web console)"
    REFUSED = "check 14 destructive (the Operator of CPC_PERSON_TOKEN, a person, web console)"

    def test_the_own_request_needs_the_approval_of_its_sender(self) -> None:
        self.set_decision("c14-own", "req-c14-own", OPERATOR_RULE, OTHER_ADMIN_SUB)
        self.assert_one_fail(self.run_script(), self.OWN, "expected the approval of the sender")

    def test_the_agents_request_needs_the_approval_of_another_person(self) -> None:
        self.set_decision("c14-agent", "req-c14-agent", OPERATOR_RULE, SERVICE_SUB)
        self.assert_one_fail(
            self.run_script(), self.AGENT, "expected the approval of another person than the sender"
        )

    def test_an_approval_needs_the_rule_of_its_role(self) -> None:
        for rule in ("approve:admin_all", "", "approve:operator_up_to_dangerous (shadow)"):
            with self.subTest(rule=rule):
                self.answers = good_answers()
                self.set_decision("c14-own", "req-c14-own", rule, PERSON_SUB)
                self.assert_one_fail(
                    self.run_script(), self.OWN, "expected rule approve:operator_up_to_dangerous"
                )
        self.answers = good_answers()
        self.set_decision("c14-admin", "req-c14-destructive", OPERATOR_RULE, OTHER_ADMIN_SUB)
        self.assert_one_fail(self.run_script(), self.ADMIN, "expected rule approve:admin_all")

    def test_the_run_after_the_admins_approval_must_end_executed(self) -> None:
        for state in ("failed", "uncertain", "started", None):
            with self.subTest(state=state):
                self.answers = good_answers()
                self.answers["c14-admin-run"] = request(
                    "approved",
                    SERVICE_SUB,
                    OTHER_ADMIN_SUB,
                    result_state=state,
                    resume_outcome={"audit_id": audit_id("c14-admin-run")},
                )
                self.assert_one_fail(
                    self.run_script(),
                    "check 14 destructive (the run after the Admin's approval, REST)",
                    "expected the run to end with result_state executed",
                )

    def test_an_approval_with_a_token_is_not_an_approval_in_the_web_console(self) -> None:
        for kind in ("personal_agent", None):
            with self.subTest(kind=kind):
                self.answers = good_answers()
                decided = self.answers["c14-own-rows"]["body"]["rows"][0]
                if kind is None:
                    del decided["caller_kind"]
                else:
                    decided["caller_kind"] = kind
                self.assert_one_fail(
                    self.run_script(),
                    self.OWN,
                    f"caller kind {kind or 'none'}",
                    "expected caller kind person (an approval in the web console)",
                )

    def test_an_approval_needs_its_own_decision_row(self) -> None:
        for answer in (
            rows(),
            rows(decision("x", "req-other", OPERATOR_RULE, PERSON_SUB)),
            rows(
                {
                    **decision("x", "req-c14-own", OPERATOR_RULE, PERSON_SUB),
                    "path": "approval.withdraw",
                }
            ),
            {"code": 500, "body": None},
        ):
            with self.subTest(answer=answer):
                self.answers = good_answers()
                self.answers["c14-own-rows"] = answer
                self.assert_one_fail(self.run_script(), self.OWN, "no audit row of the approval")

    def test_a_rejection_is_not_an_approval(self) -> None:
        rejected = decision("x", "req-c14-own", OPERATOR_RULE, PERSON_SUB, decision="rejected")
        self.answers["c14-own-request"] = request("rejected", PERSON_SUB, PERSON_SUB)
        self.answers["c14-own-rows"] = rows(rejected)
        self.assert_one_fail(
            self.run_script(), self.OWN, "expected approved", "no audit row of the approval"
        )

    def test_a_request_whose_state_cannot_be_read_fails(self) -> None:
        self.answers["c14-agent-request"] = {"code": 500, "body": None}
        self.assert_one_fail(self.run_script(), self.AGENT, "is unknown", "expected approved")

    def test_needs_a_person_and_no_request_means_nobody_is_asked(self) -> None:
        del self.answers["p14-own"]
        self.assertIn(f"{self.OWN}: needs a person", self.skips(self.run_script()))
        self.answers = good_answers()
        self.answers["c14-agent"] = call("c14-agent", "ok")
        self.answers["c14-agent-row"] = row("c14-agent", "model:safe_runs", "service_agent", "ok")
        result = self.run_script()
        self.assertIn(f"{self.AGENT}: not run: no request of this run", self.skips(result))
        self.assertNotIn("of the service login.", result.stdout)

    def test_what_the_request_says_about_the_right_to_approve(self) -> None:
        operator = "check 14 destructive (the Operator's token, REST)"
        admin = "check 14 destructive (an Admin's token, REST)"
        for step, start, answer, problem in (
            (
                "c14-may-operator",
                operator,
                request("pending", may_approve=True),
                "expected may_approve false",
            ),
            ("c14-may-operator", operator, request("pending"), "expected may_approve false"),
            (
                "c14-may-operator",
                operator,
                {"code": 500, "body": None},
                "expected may_approve false",
            ),
            (
                "c14-may-admin",
                admin,
                request("pending", may_approve=False),
                "expected may_approve true",
            ),
            (
                "c14-may-admin",
                admin,
                {"code": 404, "body": {"detail": "x"}},
                "expected may_approve true",
            ),
        ):
            with self.subTest(step=step, answer=answer):
                self.answers = good_answers()
                self.answers[step] = answer
                self.assert_one_fail(self.run_script(), start, problem)

    def test_a_refused_click_needs_its_row_with_the_rule_and_a_request_that_waits(self) -> None:
        for change, problem in (
            ({"c14-refused-rows": rows()}, "expected the audit row of the refused click"),
            (
                {"c14-refused-rows": rows(click_row("x", "req-other", OPERATOR_RULE))},
                "expected the audit row of the refused click",
            ),
            (
                {
                    "c14-refused-rows": rows(
                        click_row("x", "req-c14-destructive", "approve:admin_all")
                    )
                },
                "expected rule approve:operator_up_to_dangerous",
            ),
            (
                {
                    "c14-refused-rows": rows(
                        post_row("x", "/ui/approvals/req-c14-destructive/approve")
                    )
                },
                "expected rule approve:operator_up_to_dangerous",
            ),
            (
                {"c14-refused-request": request("approved", SERVICE_SUB, PERSON_SUB)},
                "expected a request that still waits",
            ),
        ):
            with self.subTest(problem=problem, change=list(change)):
                self.answers = good_answers()
                self.answers.update(change)
                self.assert_one_fail(self.run_script(), self.REFUSED, problem)

    def test_a_button_that_is_off_passes_without_a_click_row(self) -> None:
        self.answers["p14-refused-button"] = {"code": 0, "body": "n"}
        del self.answers["p14-refused"]
        del self.answers["c14-refused-rows"]
        result = self.run_script()
        line = self.assert_passes(result, self.REFUSED)
        self.assertIn("the Approve button is off, request req-c14-destructive is pending", line)
        self.assertIn("(rule approve:operator_up_to_dangerous)?", result.stdout)
        self.assertNotIn("click Approve on request req-c14-destructive", result.stdout)

    def test_a_button_that_is_off_needs_the_rule_and_a_request_that_waits(self) -> None:
        self.answers["p14-refused-button"] = {"code": 0, "body": "n"}
        self.answers["c14-refused-off"] = {"code": 0, "body": "n"}
        self.assert_one_fail(
            self.run_script(), self.REFUSED, "expected the Approve button off with the rule"
        )
        self.answers = good_answers()
        self.answers["p14-refused-button"] = {"code": 0, "body": "n"}
        self.answers["c14-refused-request"] = request("approved", SERVICE_SUB, PERSON_SUB)
        self.assert_one_fail(self.run_script(), self.REFUSED, "expected a request that still waits")

    def test_the_refused_click_needs_a_person(self) -> None:
        for missing in ("p14-refused-button", "p14-refused"):
            with self.subTest(missing=missing):
                self.answers = good_answers()
                del self.answers[missing]
                self.assertIn(f"{self.REFUSED}: needs a person", self.skips(self.run_script()))

    def test_a_reused_request_fails_and_nobody_is_asked_to_approve_it(self) -> None:
        self.answers["c14-own"] = call(
            "c14-own", "awaiting_approval", request="req-from-before", reused=True
        )
        result = self.run_script()
        self.assert_one_fail(
            result,
            "check 14 (an Operator's AI tool, a personal agent, MCP)",
            "MEHO gave back request req-from-before, which waited before this run",
        )
        self.assertIn(f"{self.OWN}: not run: no request of this run", self.skips(result))
        # The fail line names the request; no person step and no [left] line does.
        self.assertEqual(result.stdout.count("req-from-before"), 1)
        self.assertNotIn(
            "[person] Check 14. As the Operator of CPC_PERSON_TOKEN, in the web console, "
            "approve your own",
            result.stdout,
        )


class Check15Test(DryRunTestCase):
    """An imported operation that nobody confirmed waits for every caller."""

    def test_each_caller_must_wait_by_the_rule_of_every_call(self) -> None:
        self.answers["c15-service-row"] = row(
            "c15-service", "model:waits_for_person", "service_agent"
        )
        self.assert_one_fail(
            self.run_script(),
            "check 15 (a service login, a service agent, MCP): waits",
            "expected rule model:always_waits",
        )
        self.answers = good_answers()
        self.answers["c15-personal"] = call("c15-personal", "ok")
        self.answers["c15-personal-row"] = row(
            "c15-personal", "model:safe_runs", "personal_agent", "ok"
        )
        self.assert_one_fail(
            self.run_script(),
            "check 15 (an Operator's token, a personal agent, REST): runs",
            "expected waits",
        )

    def test_the_person_in_the_console_must_wait_too(self) -> None:
        self.answers["c15-person"] = rows(
            console_row("c15-person", "model:person_runs_caution", "ok", work_ref=f"{WORK_REF}-p15")
        )
        self.assert_one_fail(
            self.run_script(),
            "check 15 (the Operator, a person, web console): pets.rename runs",
            "expected waits",
            "expected rule model:always_waits",
        )

    def test_needs_a_person(self) -> None:
        self.answers["p15"] = {"code": 0, "body": "n"}
        self.assertIn(
            "check 15 (the Operator, a person, web console): needs a person",
            self.skips(self.run_script()),
        )


class Check16Test(DryRunTestCase):
    """A multi-step operation: the level of its highest step, and one approval."""

    PREVIEW = "check 16 (a service login, a service agent, REST preview)"
    CARD = "check 16 (the approval card, REST)"
    RUN = "check 16 (the run after the approval, REST)"

    def test_the_preview_must_name_the_level_and_the_highest_step(self) -> None:
        no_step = (
            "expected the reason to name the highest step",
            "needs its own level below dangerous",
        )
        for reason, problems in (
            ("a person approves this call (level in force: caution; code_level; rule x)",
             ("expected the level in force dangerous",)),
            ("a person approves this call (level in force: dangerous; code_level; rule x)",
             no_step),
            (None, ("expected the level in force dangerous",)),
        ):  # fmt: skip
            with self.subTest(reason=reason):
                self.answers = good_answers()
                self.answers["c16-preview"] = preview("caution", "h", policy_reason=reason)
                self.assert_one_fail(self.run_script(), self.PREVIEW, *problems)

    def test_a_preview_that_fails_is_not_an_answer(self) -> None:
        self.answers["c16-preview"] = {"code": 500, "body": None}
        self.assert_one_fail(self.run_script(), self.PREVIEW, "the preview failed: HTTP 500")

    def test_the_card_must_hold_the_level_and_the_steps(self) -> None:
        for effect, problem in (
            (
                {"safety_level": "caution", "card_steps": [["a", "k8s"]]},
                "expected the level dangerous",
            ),
            ({"safety_level": "dangerous"}, "expected the steps on the card"),
            ({"safety_level": "dangerous", "card_steps": []}, "expected the steps on the card"),
            (
                {"safety_level": "dangerous", "card_steps": "k8s.restart"},
                "expected the steps on the card",
            ),
        ):
            with self.subTest(effect=effect):
                self.answers = good_answers()
                self.answers["c16-card"] = request("pending", SERVICE_SUB, proposed_effect=effect)
                self.assert_one_fail(self.run_script(), self.CARD, problem)
        self.answers = good_answers()
        self.answers["c16-card"] = {"code": 500, "body": None}
        self.assert_one_fail(self.run_script(), self.CARD, "could not read the request: HTTP 500")

    def test_the_card_must_name_the_highest_step_as_connector_and_operation(self) -> None:
        for steps in (
            [["k8s.restart", "k8s"]],
            [["", "k8s.restart"]],
            [["k8s", "k8s.cordon"]],
            [["other-connector", "k8s.restart"]],
        ):
            with self.subTest(steps=steps):
                self.answers = good_answers()
                effect = {"safety_level": "dangerous", "card_steps": steps}
                self.answers["c16-card"] = request("pending", SERVICE_SUB, proposed_effect=effect)
                self.assert_one_fail(
                    self.run_script(),
                    self.CARD,
                    "expected the card to name the highest step k8s.restart as "
                    "[connector, operation]",
                )

    def test_the_last_raise_names_the_highest_step(self) -> None:
        reason = (
            "a person approves this call (level in force: dangerous; code_level, "
            "highest_step:k8s.cordon, highest_step:k8s.restart, declared_write_step; "
            "rule model:waits_for_person)"
        )
        self.answers["c16-preview"] = preview("safe", "h-c16", policy_reason=reason)
        effect = {"safety_level": "dangerous", "card_steps": [["k8s", "k8s.cordon"]]}
        self.answers["c16-card"] = request("pending", SERVICE_SUB, proposed_effect=effect)
        result = self.run_script()
        self.assert_one_fail(
            result,
            self.CARD,
            "expected the card to name the highest step k8s.restart as [connector, operation]",
        )
        self.assertIn(
            f"[ok]   {self.PREVIEW}: level in force dangerous, highest step k8s.restart",
            result.stdout,
        )

    def test_the_run_passes_without_an_audit_row_of_the_step(self) -> None:
        line = self.assert_passes(self.run_script(), self.RUN)
        self.assertNotIn("step row", line)

    def test_the_run_must_end_with_every_step_done(self) -> None:
        for state in ("failed", "uncertain", "started", None):
            with self.subTest(state=state):
                self.answers = good_answers()
                self.answers["c16-run"] = request(
                    "approved", SERVICE_SUB, PERSON_SUB, result_state=state,
                    resume_outcome={"audit_id": audit_id("c16-run")},
                )  # fmt: skip
                self.assert_one_fail(
                    self.run_script(), self.RUN, "expected the run to end with every step done"
                )

    def test_a_step_that_asks_for_its_own_approval_fails_and_is_taken_back(self) -> None:
        ref = f"{WORK_REF}-c16-call"
        self.answers["c16-step-requests"] = queue(
            waiting("req-step", SERVICE_SUB, "k8s.restart", work_ref=ref),
            waiting("req-c18-call", SERVICE_SUB, "k8s.restart"),
            waiting(
                "req-other-session", SERVICE_SUB, "vmw.vm.reset", work_ref="someone-elses-ticket"
            ),
            waiting("req-someone", "service-2", "k8s.restart", work_ref=ref),
        )
        self.answers["withdraw-req-step-status"] = request("pending", SERVICE_SUB)
        self.answers["withdraw-req-step"] = {"code": 500, "body": None}
        result = self.run_script()
        line = self.assert_one_fail(result, self.RUN)
        self.assertTrue(
            line.endswith("; a step asked for an approval of its own: request req-step"), line
        )
        self.assertEqual(
            self.left_lines(result),
            ["[left] request req-step (sent with SERVICE_TOKEN): not withdrawn, HTTP 500"],
        )

    def test_a_queue_that_cannot_be_read_is_not_an_empty_queue(self) -> None:
        for answer in ({"code": 500, "body": None}, {"code": 200, "body": {"items": []}}):
            with self.subTest(answer=answer):
                self.answers = good_answers()
                self.answers["c16-step-requests"] = answer
                self.assert_one_fail(
                    self.run_script(), self.RUN, "could not read the waiting requests"
                )

    def test_without_the_approval_the_run_is_not_read(self) -> None:
        del self.answers["p16"]
        result = self.run_script()
        self.assertIn(
            "check 16 (the Operator, a person, web console): needs a person", self.skips(result)
        )
        self.assertNotIn(self.RUN, result.stdout)


class Check17Test(DryRunTestCase):
    """Test mode: the approval of the robot login carries the test mode rule."""

    WHO = "check 17 (the robot login of test mode, web console)"

    def test_passes_when_the_robot_logins_approve_is_accepted_with_test_mode_on(self) -> None:
        line = self.assert_passes(self.run_script(), self.WHO)
        self.assertIn(f"request req-c17-call is approved, approved by {ROBOT_SUB}", line)
        self.assertIn("rule test_mode:robot_approval", line)

    def test_fails_on_the_row_meho_writes_with_test_mode_off(self) -> None:
        # With test mode off the robot login approves as every other login does:
        # the row has no test mode rule, and its proof has no robot mark.
        self.set_decision("c17", "req-c17-call", OPERATOR_RULE, ROBOT_SUB)
        self.assert_one_fail(
            self.run_script(),
            self.WHO,
            "rule none",
            "expected rule test_mode:robot_approval, which MEHO writes only for the robot login "
            "while test mode is on",
            "expected the mark test_mode_robot on the proof of the approval",
        )

    def test_fails_when_the_approve_of_the_robot_login_is_refused(self) -> None:
        self.answers["c17-request"] = request("pending", SERVICE_SUB)
        self.answers["c17-rows"] = rows()
        self.assert_one_fail(
            self.run_script(),
            self.WHO,
            "request req-c17-call is pending, approved by nobody",
            "expected approved",
            "no audit row of the approval",
            "expected rule test_mode:robot_approval",
        )

    def test_an_approval_with_a_token_is_not_an_approval_in_the_web_console(self) -> None:
        self.answers["c17-rows"]["body"]["rows"][0]["caller_kind"] = "personal_agent"
        self.assert_one_fail(
            self.run_script(),
            self.WHO,
            "caller kind personal_agent",
            "expected caller kind person (an approval in the web console)",
        )

    def test_the_rule_and_the_mark_are_both_needed(self) -> None:
        robot_auth = {
            "channel": "web",
            "method": "test_mode_robot_session",
            "test_mode_robot": True,
        }
        for payload, problem in (
            ({"rule": "test_mode:robot_approval"}, "expected the mark test_mode_robot"),
            ({"approval_auth": robot_auth}, "expected rule test_mode:robot_approval"),
            (
                {"rule": "test_mode:robot_approval", "approval_auth": {"test_mode_robot": "yes"}},
                "expected the mark test_mode_robot",
            ),
        ):
            with self.subTest(payload=payload):
                self.answers = good_answers()
                self.set_decision("c17", "req-c17-call", OPERATOR_RULE, ROBOT_SUB, **payload)
                self.assert_one_fail(self.run_script(), self.WHO, problem)

    def test_an_approval_by_the_sender_is_not_the_robot_logins(self) -> None:
        payload = self.answers["c17-rows"]["body"]["rows"][0]["payload"]
        self.set_decision(
            "c17", "req-c17-call", OPERATOR_RULE, SERVICE_SUB,
            rule=payload["rule"], approval_auth=payload["approval_auth"],
        )  # fmt: skip
        self.assert_one_fail(
            self.run_script(), self.WHO, "expected the approval of the robot login"
        )

    def test_the_run_says_when_the_robot_login_is_on_and_off(self) -> None:
        out = self.run_script().stdout
        on = out.index("[note] the robot login of test mode is switched on now")
        approve = out.index("As the robot login of test mode, in the web console, approve")
        off = out.index("[note] the robot login of test mode is switched off again")
        self.assertLess(on, approve)
        self.assertLess(approve, off)
        self.assertLess(off, out.index("[person] Check 18."))

    def test_a_robot_login_that_is_not_switched_on_skips_the_check(self) -> None:
        del self.answers["p17-on"]
        result = self.run_script()
        skips = self.skips(result)
        self.assertIn(
            "check 17 (a person switches the robot login on, web console): needs a person", skips
        )
        self.assertIn(f"{self.WHO}: not run: waits for the person step 17", skips)
        self.assertNotIn("switch it off again", result.stdout)
        self.assertNotIn("req-c17-call", result.stdout)

    def test_a_robot_login_that_stays_on_is_named(self) -> None:
        for step in ("p17-off", "p17"):
            with self.subTest(step=step):
                self.answers = good_answers()
                self.answers["p17-off"] = {"code": 0, "body": "n"}
                if step == "p17":
                    del self.answers["p17"]
                result = self.run_script()
                self.assertEqual(result.returncode, NOT_COMPLETE, result.stdout + result.stderr)
                self.assertEqual(
                    self.left_lines(result),
                    ["[left] the robot login of test mode: still switched on; switch it off"],
                )


class Check18Test(DryRunTestCase):
    """A stricter entry of the policy file: the Operator may no longer approve dangerous."""

    REFUSED = "check 18 (the Operator of CPC_PERSON_TOKEN, a person, web console)"

    def test_the_operator_must_not_be_able_to_approve(self) -> None:
        self.answers["c18-may-operator"] = request("pending", SERVICE_SUB, may_approve=True)
        self.assert_one_fail(
            self.run_script(), "check 18 (the Operator's token, REST)", "expected may_approve false"
        )

    def test_the_refusal_must_name_the_stricter_entry(self) -> None:
        self.answers["c18-refused-rows"] = rows(click_row("x", "req-c18-call", OPERATOR_RULE))
        self.assert_one_fail(
            self.run_script(), self.REFUSED, "expected rule approve:stricter_level"
        )

    def test_the_question_for_a_button_that_is_off_names_the_rule(self) -> None:
        self.answers["p18-refused-button"] = {"code": 0, "body": "n"}
        result = self.run_script()
        self.assert_passes(result, self.REFUSED)
        self.assertIn("(rule approve:stricter_level)?", result.stdout)

    def test_needs_a_person(self) -> None:
        del self.answers["p18"]
        result = self.run_script()
        skips = self.skips(result)
        self.assertIn("check 18 (an Admin, a person, web console): needs a person", skips)
        self.assertEqual(len([x for x in skips if "waits for the person step 18" in x]), 3)
        self.assertNotIn("req-c18-call", result.stdout)


class Check19Test(DryRunTestCase):
    """The admin's agent rules: caution, then dangerous, never destructive."""

    def test_an_agent_that_still_waits_with_the_rule_fails(self) -> None:
        self.answers["c19-service-caution"] = call(
            "c19-service-caution", "awaiting_approval", request="req-x"
        )
        self.answers["c19-service-caution-row"] = row(
            "c19-service-caution", "model:above_limit_waits", "service_agent"
        )
        self.answers["withdraw-req-x-status"] = request("pending", SERVICE_SUB)
        self.answers["withdraw-req-x"] = {"code": 200, "body": {}}
        self.assert_one_fail(
            self.run_script(),
            "check 19 caution (a service login, a service agent, REST): waits",
            "expected runs",
            "expected rule model:agent_cell_runs",
        )

    def test_the_operators_agent_must_stop_at_its_role_limit(self) -> None:
        self.answers["c19-operator-dangerous"] = call("c19-operator-dangerous", "ok")
        self.answers["c19-operator-dangerous-row"] = row(
            "c19-operator-dangerous", "model:agent_cell_runs", "personal_agent", "ok"
        )
        self.assert_one_fail(
            self.run_script(),
            "check 19 dangerous (an Operator's token, a personal agent, REST): runs",
            "expected waits",
            "expected rule model:above_limit_waits",
        )

    def test_a_destructive_call_that_runs_with_the_rule_fails(self) -> None:
        self.answers["c19-admin-destructive"] = call("c19-admin-destructive", "ok")
        self.answers["c19-admin-destructive-row"] = row(
            "c19-admin-destructive", "model:agent_cell_runs", "personal_agent", "ok"
        )
        self.assert_one_fail(
            self.run_script(),
            "check 19 destructive (an Admin's token, a personal agent, REST): runs",
            "expected waits",
            "expected rule model:destructive_waits",
        )

    def test_a_failed_preview_sends_no_destructive_call(self) -> None:
        self.answers["c19-service-destructive-preview"] = {"code": 500, "body": None}
        del self.answers["c19-service-destructive"]
        self.assert_one_fail(
            self.run_script(),
            "check 19 destructive (a service login, a service agent, MCP)",
            "the preview failed: HTTP 500, hash none; no call sent",
        )

    def test_the_second_step_needs_a_person(self) -> None:
        del self.answers["p19-dangerous"]
        result = self.run_script()
        self.assertIn(
            "check 19 (the agents with a rule up to dangerous, REST and MCP): "
            "not run: waits for the person step 19",
            self.skips(result),
        )
        self.assertIn("[ok]   check 19 caution (a service login", result.stdout)
        self.assertNotIn("check 19 dangerous", result.stdout)
        self.assertIn("(checks 18 and 19): store the tenant's policy file", result.stdout)


class TakeBackTest(DryRunTestCase):
    """The run takes back only what it made, and names what it could not."""

    def test_what_could_not_be_taken_back_is_named(self) -> None:
        self.answers["withdraw-req-c18-call"] = {"code": 403, "body": {"detail": "x"}}
        self.answers["withdraw-req-c15-service-status"] = {"code": 500, "body": {"detail": "boom"}}
        override = {
            "connector_id": "k8s", "op_id": "k8s.annotate", "scope": "tenant",
            "safety_level": "dangerous", "requires_approval": None,
        }  # fmt: skip
        self.answers["takeback-overrides"] = {"code": 200, "body": {"overrides": [override]}}
        self.answers["takeback-policy"] = {"code": 200, "body": POLICY_BEFORE + "agents: []\n"}
        result = self.run_script()
        self.assertEqual(result.returncode, NOT_COMPLETE, result.stdout + result.stderr)
        left = self.left_lines(result)
        self.assertEqual(len(left), 4, left)
        self.assertIn(
            "request req-c15-service (sent with SERVICE_TOKEN): its state could not be read, "
            "HTTP 500",
            left[0],
        )
        self.assertIn(
            "request req-c18-call (sent with SERVICE_TOKEN): not withdrawn, HTTP 403", left[1]
        )
        self.assertIn("the raise of k8s.annotate (check 9): not as before the run", left[2])
        self.assertIn("risk level dangerous", left[2])
        self.assertEqual(
            left[3],
            "[left] the changes of the tenant's policy file (checks 18 and 19): "
            "the tenant's policy file is not as before the run",
        )
        self.assertIn("4 not taken back", result.stdout)

    def test_a_check_that_failed_and_something_left_ends_with_exit_code_1(self) -> None:
        self.answers["withdraw-req-c18-call"] = {"code": 403, "body": {"detail": "x"}}
        self.answers["c19-service-caution-row"] = row(
            "c19-service-caution", "", "service_agent", "ok"
        )
        result = self.run_script()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(self.left_lines(result)), 1)

    def test_a_policy_file_that_cannot_be_read_back_is_not_confirmed(self) -> None:
        self.answers["takeback-policy"] = {"code": 503, "body": None}
        self.assertEqual(
            self.left_lines(self.run_script()),
            [
                "[left] the changes of the tenant's policy file (checks 18 and 19): not confirmed: "
                "the tenant's policy file could not be read (HTTP 503)"
            ],
        )

    def test_the_policy_checks_do_not_run_when_the_file_cannot_be_read_at_the_start(self) -> None:
        self.answers["before-policy"] = {"code": 403, "body": {"detail": "insufficient_role"}}
        result = self.run_script()
        skips = self.skips(result)
        for check in ("18", "19"):
            self.assertIn(
                f"check {check} (an Admin, a person, web console): not run: "
                "the tenant's policy file could not be read at the start",
                skips,
            )
        self.assertNotIn("[person] Check 18.", result.stdout)
        self.assertNotIn("[person] Check 19.", result.stdout)
        self.assertNotIn("policy file as it was", result.stdout)

    def test_asks_only_for_the_person_steps_that_were_done(self) -> None:
        for step in ("p18", "p19-caution"):
            del self.answers[step]
        result = self.run_script()
        question = next(
            x for x in result.stdout.splitlines() if x.startswith("[person] Take back.")
        )
        self.assertIn("the raise of k8s.annotate (check 9)", question)
        self.assertNotIn("policy file", question)
        self.assertEqual(self.left_lines(result), [])

    def test_the_policy_file_is_asked_for_once(self) -> None:
        question = next(
            x for x in self.run_script().stdout.splitlines() if x.startswith("[person] Take back.")
        )
        self.assertEqual(question.count("store the tenant's policy file as it was"), 1)

    def test_no_question_when_no_person_step_was_done(self) -> None:
        for step in ("p9", "p18", "p19-caution"):
            del self.answers[step]
        result = self.run_script()
        self.assertNotIn("Take back.", result.stdout)
        self.assertEqual(self.left_lines(result), [])

    def test_a_take_back_that_the_person_did_not_do_is_named(self) -> None:
        del self.answers["p-takeback"]
        self.assertEqual(
            self.left_lines(self.run_script()),
            [
                "[left] the raise of k8s.annotate (check 9): needs a person",
                "[left] the changes of the tenant's policy file (checks 18 and 19): needs a person",
            ],
        )

    def test_overrides_that_cannot_be_read_back_are_not_confirmed(self) -> None:
        self.answers["takeback-overrides"] = {"code": 500, "body": None}
        self.assertEqual(
            self.left_lines(self.run_script()),
            [
                "[left] the raise of k8s.annotate (check 9): removal not confirmed: "
                "the overrides could not be read"
            ],
        )

    def test_an_override_of_another_operation_is_not_part_of_the_take_back(self) -> None:
        def override(labels: dict[str, str]) -> dict[str, Any]:
            return {"code": 200, "body": {"overrides": [{
                "connector_id": "k8s", "op_id": "k8s.cordon", "scope": "tenant",
                "safety_level": "dangerous", "labels": labels,
            }]}}  # fmt: skip

        self.answers["before-overrides"] = override({"a": "b c=d"})
        self.answers["takeback-overrides"] = override({"a": "b", "c": "d"})
        self.assertEqual(self.left_lines(self.run_script()), [])


class WithdrawQueueTest(DryRunTestCase):
    """The clean-up reads the waiting requests, and never reads a failure as empty."""

    def test_withdraws_a_request_of_this_run_that_the_list_does_not_hold(self) -> None:
        self.answers["withdraw-queue"] = queue(
            {
                "id": "req-cut",
                "principal_sub": SERVICE_SUB,
                "created_at": "2026-01-01T00:00:01Z",
                "work_ref": f"{WORK_REF}-c12-service-caution",
            },
            {
                "id": "req-other",
                "principal_sub": "someone-else",
                "created_at": "2026-01-01T00:00:01Z",
            },
            {
                "id": "req-before",
                "principal_sub": SERVICE_SUB,
                "created_at": "2025-12-31T23:59:59Z",
            },
        )
        self.answers["withdraw-req-cut-status"] = request("pending", SERVICE_SUB)
        self.answers["withdraw-req-cut"] = {"code": 403, "body": {"detail": "x"}}
        self.assertEqual(
            self.left_lines(self.run_script()),
            ["[left] request req-cut (sent with SERVICE_TOKEN): not withdrawn, HTTP 403"],
        )

    def test_a_request_of_its_logins_without_this_runs_work_reference_stays(self) -> None:
        other = "custom-policy-check-0123456789abcdef-c12-service-caution"
        self.answers["withdraw-queue"] = queue(
            {"id": "req-session", "principal_sub": PERSON_SUB, "created_at": FAR_FUTURE},
            {
                "id": "req-run",
                "principal_sub": PERSON_SUB,
                "created_at": FAR_FUTURE,
                "work_ref": other,
            },
            {
                "id": "req-prefix",
                "principal_sub": PERSON_SUB,
                "created_at": FAR_FUTURE,
                "work_ref": WORK_REF + "x-c12-service-caution",
            },
        )
        result = self.run_script()
        self.assertIn(
            "[note] request req-session of PERSON_TOKEN waits, but it does not carry this run's "
            "work reference (it has none); it stays",
            result.stdout,
        )
        self.assertIn(f"work reference (it has {other}); it stays", result.stdout)
        self.assertIn("[note] request req-prefix of PERSON_TOKEN waits", result.stdout)
        self.assertEqual(self.left_lines(result), [])

    def test_a_request_of_this_run_whose_sender_is_not_known_is_named(self) -> None:
        self.answers["withdraw-queue"] = queue(
            {"id": "req-lost", "principal_sub": "someone-else", "created_at": FAR_FUTURE,
             "work_ref": f"{WORK_REF}-c12-service-caution"},
        )  # fmt: skip
        self.assertEqual(
            self.left_lines(self.run_script()),
            ["[left] request req-lost (work reference of this run): not withdrawn, "
             "its sender is not known"],
        )  # fmt: skip

    def test_a_queue_answer_that_is_not_a_list_is_never_read_as_empty(self) -> None:
        for body in ({"items": []}, "<html>busy</html>", None, [1, 2]):
            with self.subTest(body=body):
                self.answers["withdraw-queue"] = {"code": 200, "body": body}
                result = self.run_script()
                self.assertEqual(result.returncode, NOT_COMPLETE, result.stdout + result.stderr)
                left = self.left_lines(result)
                self.assertEqual(len(left), 1, left)
                self.assertTrue(
                    left[0].startswith(
                        "[left] the waiting requests of this run: could not read the queue "
                        "(HTTP 200"
                    ),
                    left[0],
                )

    def test_a_queue_that_does_not_answer_200_is_named(self) -> None:
        self.answers["withdraw-queue"] = {"code": 502, "body": {"detail": "bad gateway"}}
        self.assertEqual(
            self.left_lines(self.run_script()),
            ["[left] the waiting requests of this run: could not read the queue (HTTP 502)"],
        )


def help_text() -> str:
    return subprocess.run(
        ["bash", str(SCRIPT), "--help"], capture_output=True, text=True, check=True, timeout=60
    ).stdout


class HelpAndDocsTest(unittest.TestCase):
    """The help text and the docs page say what a person must know before a run."""

    help = " ".join(help_text().split())
    docs = " ".join(DOCS_PAGE.read_text().replace("`", "").split())

    def test_they_name_the_guard_and_the_setting_the_script_needs_off(self) -> None:
        for text in (self.help, self.docs):
            self.assertIn("yolo_mode", text)
            self.assertIn("/api/v1/health", text)
            self.assertIn(SETTING, text)
            self.assertIn("No answer of MEHO shows this setting itself", text)

    def test_they_no_longer_name_the_switch_or_the_baseline(self) -> None:
        for text in (self.help, self.docs, SCRIPT.read_text()):
            for old in ("CUSTOM_POLICY", "--record-baseline", "CPC_BASELINE", "sandbox_mode"):
                self.assertNotIn(old, text)

    def test_they_name_the_retry_key_that_the_script_never_sends(self) -> None:
        for text in (self.help, self.docs):
            self.assertIn("a retry with the same idempotency_key", text)
            self.assertIn("The script sends no idempotency_key, on REST, MCP or the meho", text)
        code = SCRIPT.read_text().split("\nHELP\n}\n", 1)[1]
        sent = [
            line for line in code.splitlines()
            if "idempotency" in line and not line.strip().startswith("#")
        ]  # fmt: skip
        self.assertEqual(sent, [])

    def test_the_help_and_the_page_name_every_setting_of_the_script(self) -> None:
        names = set(re.findall(r"\bCPC_[A-Z_]+\b", SCRIPT.read_text().split("\nHELP\n}\n", 1)[1]))
        names -= {"CPC_STEP", "CPC_OP_", "CPC_PARAMS_", "CPC_"}
        self.assertIn("CPC_OP_MULTI_STEP", names)
        for name in sorted(names):
            self.assertIn(name, self.help, name)
            self.assertIn(name, self.docs, name)

    def test_the_page_lists_every_check_of_the_script_in_its_table(self) -> None:
        table = DOCS_PAGE.read_text().split("## The checks", 1)[1].split("\n## ", 1)[0]
        listed = re.findall(r"^\| (\d+) \|", table, re.M)
        self.assertEqual(listed, CHECK_ORDER)
        in_help = re.findall(r"^\s{2,3}(\d+)  \S", help_text().split("Checks:", 1)[1], re.M)
        self.assertEqual(in_help, CHECK_ORDER)

    def test_the_page_names_the_rule_ids_of_every_check(self) -> None:
        table = DOCS_PAGE.read_text().split("## The checks", 1)[1].split("\n## ", 1)[0]
        self.assertEqual(expected_rule_ids() - set(re.findall(RULE_ID, table)), set())

    def test_the_page_says_what_changed_on_the_install_and_how_the_run_ends(self) -> None:
        for sentence in (
            "exit code 3, or 1 when a check also failed",
            "Each request of a run has its own work reference.",
            "APPROVAL_SAME_CALL_REUSE",
            "CHECKS_EVIDENCE_RETENTION_DAYS=0",
            "PER_ACTION_SIGN_IN_MAX_AGE_SECONDS",
            "limits: personal_agent: dangerous service_agent: dangerous",
            "With test mode off, the robot login approves as every other login does",
        ):
            self.assertIn(sentence, self.docs)


#: A rule id of the policy model, of the approve rule, of a fixed rule or of test mode.
RULE_ID = r"\b(?:model|approve|floor|test_mode):[a-z_]+\b"

#: The code of the policy model, of the approve rule and of test mode, which
#: names each rule id in full, and the docs with the rule tables.
CODE_FILES = (
    "operations/decide_call.py",
    "policy/model.py",
    "policy/approve_rule.py",
    "yolo_mode.py",
)
#: The fixed rules: the code names each one without its source "floor".
FIXED_RULES_FILE = "policy/fixed_rules.py"
DOCS_FILES = ("policy.md", "policy-evaluator.md", "test-mode.md")


def expected_rule_ids(script: str | None = None) -> set[str]:
    """The rule ids the script expects: each one in its code, comments and help left out."""
    text = SCRIPT.read_text() if script is None else script
    code = text.split("\nHELP\n}\n", 1)[-1]
    lines = [line for line in code.splitlines() if not line.strip().startswith("#")]
    return set(re.findall(RULE_ID, "\n".join(lines)))


def named_in(folder: Path, files: tuple[str, ...]) -> set[str]:
    """The rule ids that the files of *folder* name in quotes or in code marks."""
    found: set[str] = set()
    for name in files:
        found.update(re.findall(rf"[\"'`]({RULE_ID})[\"'`]", (folder / name).read_text()))
    return found


def code_rule_ids() -> set[str]:
    """The rule ids of the code: the full ids, and each fixed rule with its source."""
    backend = ROOT / "backend/src/meho_backplane"
    fixed = re.findall(
        r'^[A-Z_]+: Final = "([a-z_]+)"$', (backend / FIXED_RULES_FILE).read_text(), re.M
    )
    return named_in(backend, CODE_FILES) | {f"floor:{rule}" for rule in fixed}


def docs_rule_ids() -> set[str]:
    return named_in(ROOT / "docs/codebase", DOCS_FILES)


def ids_not_named(
    script: str | None = None, code: set[str] | None = None, docs: set[str] | None = None
) -> dict[str, set[str]]:
    """The expected rule ids that the code does not name, and those the docs do not name."""
    expected = expected_rule_ids(script)
    code = code_rule_ids() if code is None else code
    docs = docs_rule_ids() if docs is None else docs
    return {"code": expected - code, "docs": expected - docs}


class RuleIdTest(unittest.TestCase):
    """Each rule id the script expects is a rule id of the code and of the docs."""

    def test_each_expected_rule_id_is_named_by_the_code_and_by_the_docs(self) -> None:
        self.assertGreaterEqual(len(expected_rule_ids()), 13)
        self.assertEqual(ids_not_named(), {"code": set(), "docs": set()})

    def test_the_model_and_approve_ids_come_from_the_three_files_of_the_model(self) -> None:
        model_code = named_in(ROOT / "backend/src/meho_backplane", CODE_FILES[:3])
        policy_docs = named_in(ROOT / "docs/codebase", DOCS_FILES[:1])
        ids = {r for r in expected_rule_ids() if r.startswith(("model:", "approve:"))}
        self.assertGreaterEqual(len(ids), 11)
        self.assertEqual(ids - model_code, set())
        self.assertEqual(ids - policy_docs, set())

    def test_fails_when_one_expected_id_is_changed_by_hand(self) -> None:
        script = SCRIPT.read_text()
        for good, changed in (
            ('"model:waits_for_person"', '"model:waits_for_a_person"'),
            ('"approve:admin_all"', '"approve:admins_all"'),
            ('"test_mode:robot_approval"', '"test_mode:robot_approve"'),
            ('"floor:agent_never_approves"', '"floor:agents_never_approve"'),
        ):
            with self.subTest(changed=changed):
                self.assertIn(good, script)
                wrong = changed.strip('"')
                self.assertEqual(
                    ids_not_named(script.replace(good, changed)),
                    {"code": {wrong}, "docs": {wrong}},
                )

    def test_reads_the_ids_from_the_code_of_the_script_only(self) -> None:
        script = (
            "usage() {\ncat <<'HELP'\n  rule \"model:in_the_help\"\nHELP\n}\n"
            '# expect s 1 who REST waits "model:in_a_comment" person\n'
            '    expect s 1 who REST waits "model:safe_runs" person\n'
            '    rule_ok "$rule" "approve:" || true\n'
        )
        self.assertEqual(expected_rule_ids(script), {"model:safe_runs"})

    def test_an_id_only_in_the_code_or_only_in_the_docs_fails(self) -> None:
        script = (
            '\nHELP\n}\nexpect s 1 who REST waits "model:only_code" person\n'
            'expect s 1 who REST waits "model:only_docs" person\n'
            'expect s 1 who REST waits "model:both" person\n'
        )
        self.assertEqual(
            ids_not_named(
                script,
                code={"model:only_code", "model:both"},
                docs={"model:only_docs", "model:both"},
            ),
            {"code": {"model:only_docs"}, "docs": {"model:only_code"}},
        )

    def test_a_fixed_rule_is_read_with_its_source(self) -> None:
        self.assertIn("floor:agent_never_approves", code_rule_ids())
        self.assertIn("floor:agent_never_approves", docs_rule_ids())
        self.assertNotIn("floor:Final", code_rule_ids())


class NoSecretsInTheScriptTest(unittest.TestCase):
    def test_the_script_holds_no_token_password_host_or_address(self) -> None:
        text = SCRIPT.read_text()
        self.assertNotRegex(text, r"https?://")
        self.assertNotRegex(text, r"\b\d{1,3}(\.\d{1,3}){3}\b")
        self.assertNotRegex(text, r"Bearer [A-Za-z0-9._-]{8,}")
        self.assertNotRegex(text, r"eyJ[A-Za-z0-9_-]{10,}")
        self.assertNotRegex(text.lower(), r"password\s*=")

    def test_the_script_never_decides_a_request(self) -> None:
        text = SCRIPT.read_text()
        self.assertNotIn("/decide", text)
        self.assertNotIn("/reject", text)
        self.assertNotRegex(text, r"meho_cli\s+\S+\s+approvals")
        self.assertNotRegex(text, r"(?m)^\s*meho\s+approvals")
        approves = re.findall(
            r"rest ([\w-]+) POST \"/api/v1/approvals/[^\"]*/approve\" (\w+)", text
        )
        self.assertEqual(approves, [("c6-agent-approve", "CPC_SERVICE_TOKEN")])


if __name__ == "__main__":
    unittest.main()
