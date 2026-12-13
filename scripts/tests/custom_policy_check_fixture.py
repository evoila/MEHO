# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Recorded answers and stand-in programs for the custom policy check tests.

``good_answers`` are the answers of a test install where every check passes.
The same answer files serve the script's dry mode (``--dry-run``) and a
live run against the stand-in ``curl`` and ``meho`` programs, which read
the step name from ``CPC_STEP`` and answer from the same folder. The
stand-ins write one JSON line per start to a log: their command line, the
address, the body, and a short hash of the token they got. The stand-in
``curl`` sends a stop signal to the run at each step that ``CPC_STUB_STOP_AT``
names (step names with a space between them).
"""

from __future__ import annotations

import hashlib
import json
import os
import pty
import subprocess
import tempfile
import termios
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/acceptance/custom-policy-check.sh"
BACKPLANE = "https://meho.test-install.example.test"

#: CPC_OP_* settings of the tests. Two have no target, on purpose.
OPS = {
    "CPC_OP_SAFE": "k8s k8s.list web-a",
    "CPC_OP_CAUTION": "k8s k8s.cordon web-a",
    "CPC_OP_DANGEROUS": "k8s k8s.restart",
    "CPC_OP_DESTRUCTIVE": "k8s k8s.namespace.delete web-a",
    "CPC_OP_DESTRUCTIVE_RUN": "k8s k8s.namespace.delete web-b",
    "CPC_OP_WRITE": "k8s k8s.annotate web-a",
    "CPC_OP_GRANTED": "vmw vmw.vm.reset vc-a",
    "CPC_OP_GRANTED_CREDENTIAL": "vault vault.kv.read vault-a",
    "CPC_OP_IMPORTED": "petstore pets.rename pets-a",
    "CPC_OP_MULTI_STEP": "k8s k8s.rollout",
}

#: Every step where a person answers, in the order of a full run.
PERSON_STEPS = [
    "p6-disposable", "p9", "c9-fresh", "p12", "p12-destructive", "p14-own", "p14-agent",
    "p14-refused-button", "p14-refused", "c14-refused-off", "p14-admin", "p15", "p16",
    "p17-on", "p17", "p17-off", "p18", "p18-refused-button", "p18-refused", "c18-refused-off",
    "p19-caution", "p19-dangerous", "p-takeback",
]  # fmt: skip

#: The [skip] lines of a run where every check passes: they never count as passed.
ALWAYS_SKIPPED = [
    "check 1 (an Admin lowers a risk level, web console): not run: not in release 0.50",
    "check 5 (a custom role approves, web console): not run: not in release 0.50",
    "check 11 (the event intake): not run: the script cannot send an event to the install",
    "check 11 (the findings investigator): not run: "
    + "it needs a sensor change and an AI model on the install",
    "check 11 (the runner executor): not run: it needs a satellite runner",
]

#: CPC_PARAMS_* of the tests: one call has params.
PARAMS = {"CPC_PARAMS_CAUTION": json.dumps({"node": "node-1", "note": "x"})}

#: The login of each token, and the two console-only logins.
SUBS = {
    "CPC_ADMIN_TOKEN": "admin-0",
    "CPC_PERSON_TOKEN": "operator-1",
    "CPC_SERVICE_TOKEN": "service-1",
}
ADMIN_SUB = "admin-0"
PERSON_SUB = "operator-1"
SERVICE_SUB = "service-1"
OTHER_ADMIN_SUB = "admin-1"
ROBOT_SUB = "robot-1"

SENSOR_ID = "11111111-1111-4111-8111-111111111111"
SENSOR_DUE = "2026-01-01T00:00:05.123456Z"
FAR_FUTURE = "2999-01-01T00:00:00Z"
#: The run's work reference of a dry run. Each call sends this reference and
#: its step ("@work-ref-c12-service-caution"). The stand-in curl puts the
#: run's part of the reference that a live run sent in its place.
WORK_REF = "@work-ref"
#: The time of the console calls and of the decisions of the fixture.
CONSOLE_AT = "2026-01-01T00:00:20.750000+00:00"
DECIDED_AT = "2026-01-01T00:10:00+00:00"
#: The sign-in of the Admin's approval of check 9: one minute before it.
FRESH_AUTH_TIME = int(datetime(2026, 1, 1, 0, 9, tzinfo=UTC).timestamp())
POLICY_BEFORE = "policy: v1\n"
LOWER_MISTAKE = (
    "`classifications[0]` would set `k8s.annotate` to safe, below its level in the code "
    "(caution). A file can raise a risk level, not lower it."
)
MULTI_STEP_REASON = (
    "a person approves this call (level in force: dangerous; code_level, "
    "highest_step:k8s.restart, declared_write_step; rule model:waits_for_person)"
)
AGENT_REFUSAL = (
    "human_principal_required: this is a human-only governance decision. "
    "Rule: floor:agent_never_approves."
)
#: MEHO's refusal of a standing grant for a destructive operation.
GRANT_REFUSAL = (
    "op 'k8s.namespace.delete' is safety_level=destructive; delete-shaped operations are "
    "never grantable — a standing grant is the floor of what runs unattended, not a bypass "
    "of a destructive gate"
)
LEVEL_REFUSAL = (
    "risk_level_below_classification: safety_level 'safe' is lower than the "
    "classification of 'k8s.annotate' ('caution')."
)

#: The requests of a full run: the step of the call, the token that made it,
#: and whether a person approved it.
CALL_REQUESTS = {
    "c6-request": ("CPC_PERSON_TOKEN", False),
    "c12-personal-caution": ("CPC_PERSON_TOKEN", False),
    "c12-personal-dangerous": ("CPC_PERSON_TOKEN", False),
    "c12-service-caution": ("CPC_SERVICE_TOKEN", False),
    "c12-service-dangerous": ("CPC_SERVICE_TOKEN", False),
    "c12-personal-destructive": ("CPC_PERSON_TOKEN", False),
    "c12-service-destructive": ("CPC_SERVICE_TOKEN", False),
    "c13-destructive": ("CPC_SERVICE_TOKEN", False),
    "c14-own": ("CPC_PERSON_TOKEN", True),
    "c14-agent": ("CPC_SERVICE_TOKEN", True),
    "c14-destructive": ("CPC_SERVICE_TOKEN", True),
    "c15-personal": ("CPC_PERSON_TOKEN", False),
    "c15-service": ("CPC_SERVICE_TOKEN", False),
    "c16-call": ("CPC_SERVICE_TOKEN", True),
    "c17-call": ("CPC_SERVICE_TOKEN", True),
    "c18-call": ("CPC_SERVICE_TOKEN", False),
    "c19-personal-dangerous": ("CPC_PERSON_TOKEN", False),
    "c19-operator-dangerous": ("CPC_PERSON_TOKEN", False),
    "c19-admin-destructive": ("CPC_ADMIN_TOKEN", False),
    "c19-service-destructive": ("CPC_SERVICE_TOKEN", False),
}
#: The request of the Admin's edit of check 9, and the requests the Operator
#: made in the web console (checks 12 and 15).
EDIT_REQUEST = "req-c9-edit"
CONSOLE_REQUESTS = ["req-console-dangerous", "req-console-destructive", "req-console-imported"]

#: The token each request of a full run is withdrawn with.
MAKERS = {
    **{f"req-{step}": token for step, (token, _) in CALL_REQUESTS.items()},
    EDIT_REQUEST: "CPC_ADMIN_TOKEN",
    **dict.fromkeys(CONSOLE_REQUESTS, "CPC_PERSON_TOKEN"),
}
APPROVED = {f"req-{step}" for step, (_, approved) in CALL_REQUESTS.items() if approved} | {
    EDIT_REQUEST
}


def audit_id(step: str) -> str:
    """A fixed audit row id per step, so the output can be checked."""
    number = sum(ord(c) * (i + 1) for i, c in enumerate(step))
    return f"00000000-0000-4000-8000-{number:012d}"


def call(
    step: str, status: str, *, request: str = "", code: str = "", reused: bool = False
) -> dict[str, Any]:
    extras: dict[str, Any] = {}
    if request:
        extras["approval_request_id"] = request
    if reused:
        extras["approval_request_reused"] = True
    if code:
        extras["error_code"] = code
    return {"code": 200, "body": {"status": status, "audit_id": audit_id(step), "extras": extras}}


def row(step: str, rule: str, kind: str, status: str = "pending") -> dict[str, Any]:
    return {
        "code": 200,
        "body": {
            "id": audit_id(step),
            "policy_rule": rule,
            "caller_kind": kind,
            "result_status": status,
        },
    }


def rows(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"code": 200, "body": {"rows": list(entries)}}


def post_row(
    step: str, path: str, sub: str = "someone", status_code: int = 200, method: str = "POST"
) -> dict[str, Any]:
    return {
        "id": audit_id(step),
        "method": method,
        "path": path,
        "principal_sub": sub,
        "status_code": status_code,
    }


def request_row(step: str) -> dict[str, Any]:
    """The audit row of a request the script sent with a request id of its own."""
    return {"id": audit_id(step), "request_id": f"@request-id:{step}"}


def console_row(
    step: str,
    rule: str,
    status: str = "pending",
    *,
    sub: str = PERSON_SUB,
    ts: str = CONSOLE_AT,
    work_ref: str = f"{WORK_REF}-p12",
) -> dict[str, Any]:
    """The audit row of a call a person made in the web console, with a work reference."""
    body: dict[str, Any] = row(step, rule, "person", status)["body"]
    body.update(ts=ts, principal_sub=sub, work_ref=work_ref)
    return body


def waiting(
    request: str, sub: str, op: str, created: str = FAR_FUTURE, *, work_ref: str | None = None
) -> dict[str, Any]:
    """One request of the list of waiting requests."""
    entry = {"id": request, "principal_sub": sub, "op_id": op, "created_at": created}
    if work_ref is not None:
        entry["work_ref"] = work_ref
    return entry


def queue(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"code": 200, "body": list(entries)}


def step_row(**changes: Any) -> dict[str, Any]:
    """The audit row of the highest step of the multi-step call of check 16."""
    body = {
        "id": audit_id("c16-step"),
        "op_id": "k8s.restart",
        "result_status": "ok",
        "work_ref": f"{WORK_REF}-c16-call",
    }
    body.update(changes)
    return body


def decision(
    step: str, request: str, approve_rule: str, by: str, *, ts: str = DECIDED_AT, **payload: Any
) -> dict[str, Any]:
    """The audit row of the approval of one request, made in the web console."""
    return {
        "id": audit_id(step),
        "ts": ts,
        "method": "APPROVAL",
        "path": "approval.decision",
        "principal_sub": by,
        "caller_kind": "person",
        "payload": {
            "approval_request_id": request,
            "decision": "approved",
            "reviewed_by": by,
            "approval_rule": approve_rule,
            "approval_auth": {"channel": "web", "method": "session", "auth_time": 0},
            **payload,
        },
    }


def click_row(step: str, request: str, rule: str, sub: str = PERSON_SUB) -> dict[str, Any]:
    """The audit row of a refused click on Approve: it names the rule of the refusal."""
    body = post_row(step, f"/ui/approvals/{request}/approve", sub)
    body["payload"] = {"outcome": "refused", "approval_rule": rule}
    return body


def request(
    status: str,
    sub: str = PERSON_SUB,
    reviewer: str | None = None,
    *,
    may_approve: bool | None = None,
    reason: str = "",
    **more: Any,
) -> dict[str, Any]:
    body: dict[str, Any] = {"status": status, "principal_sub": sub, "reviewed_by": reviewer}
    if may_approve is not None:
        body.update(may_approve=may_approve, may_approve_reason=reason)
    body.update(more)
    return {"code": 200, "body": body}


def preview(level: str, hash_: str, **more: Any) -> dict[str, Any]:
    body = {"status": "ok", "preview_hash": hash_, "safety_level": level, **more}
    return {"code": 200, "body": body}


def ready(*, code: int = 200, status: str = "ready") -> dict[str, Any]:
    return {"code": code, "body": {"status": status, "checks": []}}


def health(yolo_mode: str | None = "on", *, code: int = 200) -> dict[str, Any]:
    body: dict[str, Any] = {"operator": {"sub": ADMIN_SUB}}
    if yolo_mode is not None:
        body["yolo_mode"] = yolo_mode
    return {"code": code, "body": body}


def _waits(a: dict[str, dict[str, Any]], step: str, rule: str, kind: str) -> None:
    a[step] = call(step, "awaiting_approval", request=f"req-{step}")
    a[f"{step}-row"] = row(step, rule, kind)


def _runs(a: dict[str, dict[str, Any]], step: str, rule: str, kind: str) -> None:
    a[step] = call(step, "ok")
    a[f"{step}-row"] = row(step, rule, kind, "ok")


def _destructive(a: dict[str, dict[str, Any]], step: str, kind: str) -> None:
    a[f"{step}-preview"] = preview("destructive", f"h-{step}")
    _waits(a, step, "model:destructive_waits", kind)


def _approved(
    a: dict[str, dict[str, Any]],
    step: str,
    req: str,
    sender: str,
    approve_rule: str,
    by: str,
    **more: Any,
) -> None:
    """The answers after a person approved *req*: its state and the decision row."""
    a[f"{step}-request"] = request("approved", sender, by)
    a[f"{step}-rows"] = rows(decision(f"{step}-decision", req, approve_rule, by, **more))


def _first_checks(a: dict[str, dict[str, Any]]) -> None:
    """Checks 6, 8, 9 and 11."""
    a["c6-nopreview"] = call("c6-nopreview", "denied", code="preview_binding_required")
    a["c6-nopreview-row"] = row("c6-nopreview", "", "service_agent", "denied")
    a["c6-request"] = call("c6-request", "awaiting_approval", request="req-c6-request")
    a["c6-agent-approve"] = {"code": 403, "body": {"detail": AGENT_REFUSAL}}
    a["c6-agent-approve-request"] = request("pending")
    attempt = post_row(
        "c6-agent-approve", "/api/v1/approvals/req-c6-request/approve", SERVICE_SUB, 403
    )
    attempt["payload"] = {"approval_rule": "floor:agent_never_approves"}
    attempt["caller_kind"] = "service_agent"
    a["c6-agent-approve-rows"] = rows(attempt)
    a["c8-edit"] = {"code": 400, "body": {"detail": LEVEL_REFUSAL}}
    a["c8-edit-rows"] = rows(request_row("c8-edit"))
    a["c8-level"] = preview("caution", "h-c8")
    a["c8-file"] = {
        "code": 200,
        "body": {"preview": True, "ok": False, "mistakes": [LOWER_MISTAKE], "diff": None},
    }
    a["c8-file-rows"] = rows(request_row("c8-file"))
    a["c9-edit"] = {
        "code": 202,
        "body": {"status": "awaiting_approval", "approval_request_id": EDIT_REQUEST},
    }
    a["c9-edit-rows"] = rows(request_row("c9-edit"))
    _approved(
        a, "c9", EDIT_REQUEST, ADMIN_SUB, "approve:admin_all", ADMIN_SUB,
        approval_auth={"channel": "web", "method": "session", "auth_time": FRESH_AUTH_TIME},
    )  # fmt: skip
    a["c11-sensors"] = {
        "code": 200,
        "body": {
            "items": [
                {"id": "00000000-0000-4000-8000-0000000000aa", "op_id": "k8s.list"},
                {
                    "id": SENSOR_ID,
                    "op_id": "k8s.get",
                    "target": {"name": "web-a"},
                    "identity_sub": "__sensor__",
                },
            ],
            "next_cursor": None,
        },
    }
    a["c11-run"] = {"code": 202, "body": {"sensor_id": SENSOR_ID, "next_fire_at": SENSOR_DUE}}
    a["c11-results"] = {
        "code": 200,
        "body": {
            "items": [
                {
                    "sensor_id": SENSOR_ID,
                    "evaluated_at": "2026-01-01T00:00:05.500000Z",
                    "state": "ok",
                }
            ],
            "next_cursor": None,
        },
    }
    sensor_row = row("c11", "model:safe_runs", "system", "ok")["body"]
    sensor_row.update(target_name="web-a", principal_sub="__sensor__", ts="2026-01-01T00:00:06Z")
    a["c11-row"] = rows(sensor_row)


def _default_policy(a: dict[str, dict[str, Any]]) -> None:
    """Check 12: the default policy, and check 13: a standing grant."""
    _runs(a, "c12-personal-safe", "model:safe_runs", "personal_agent")
    _waits(a, "c12-personal-caution", "model:waits_for_person", "personal_agent")
    _waits(a, "c12-personal-dangerous", "model:waits_for_person", "personal_agent")
    _runs(a, "c12-service-safe", "model:safe_runs", "service_agent")
    _waits(a, "c12-service-caution", "model:waits_for_person", "service_agent")
    _waits(a, "c12-service-dangerous", "model:waits_for_person", "service_agent")
    _destructive(a, "c12-personal-destructive", "personal_agent")
    _destructive(a, "c12-service-destructive", "service_agent")
    a["c12-person-safe"] = rows(console_row("c12-person-safe", "model:safe_runs", "ok"))
    a["c12-person-caution"] = rows(
        console_row("c12-person-caution", "model:person_runs_caution", "ok")
    )
    a["c12-person-dangerous"] = rows(console_row("c12-person-dangerous", "model:waits_for_person"))
    a["c12-person-requests"] = queue(
        waiting("req-console-dangerous", PERSON_SUB, "k8s.restart", work_ref=f"{WORK_REF}-p12")
    )
    destructive_ref = f"{WORK_REF}-p12-destructive"
    a["c12-person-destructive"] = rows(
        console_row("c12-person-destructive", "model:destructive_waits", work_ref=destructive_ref)
    )
    a["c12-person-destructive-requests"] = queue(
        waiting(
            "req-console-destructive", PERSON_SUB, "k8s.namespace.delete", work_ref=destructive_ref
        )
    )
    _runs(a, "c13-dangerous", "model:standing_grant_runs", "service_agent")
    _runs(a, "c13-credential", "model:standing_grant_runs", "service_agent")
    a["c13-grant"] = {"code": 422, "body": {"detail": GRANT_REFUSAL}}
    a["c13-grant-rows"] = rows(request_row("c13-grant"))
    _destructive(a, "c13-destructive", "service_agent")


def _approvals(a: dict[str, dict[str, Any]]) -> None:
    """Checks 14 to 17: who approves, an imported operation, steps and test mode."""
    operator_rule = "approve:operator_up_to_dangerous"
    _waits(a, "c14-own", "model:waits_for_person", "personal_agent")
    _approved(a, "c14-own", "req-c14-own", PERSON_SUB, operator_rule, PERSON_SUB)
    _waits(a, "c14-agent", "model:waits_for_person", "service_agent")
    _approved(a, "c14-agent", "req-c14-agent", SERVICE_SUB, operator_rule, PERSON_SUB)
    _destructive(a, "c14-destructive", "service_agent")
    a["c14-may-operator"] = request(
        "pending", SERVICE_SUB, may_approve=False, reason="role_too_low"
    )
    a["c14-may-admin"] = request("pending", SERVICE_SUB, may_approve=True, reason="ok")
    a["c14-refused-request"] = request("pending", SERVICE_SUB)
    a["c14-refused-rows"] = rows(click_row("c14-refused", "req-c14-destructive", operator_rule))
    _approved(
        a, "c14-admin", "req-c14-destructive", SERVICE_SUB, "approve:admin_all", OTHER_ADMIN_SUB
    )
    _waits(a, "c15-personal", "model:always_waits", "personal_agent")
    _waits(a, "c15-service", "model:always_waits", "service_agent")
    imported_ref = f"{WORK_REF}-p15"
    a["c15-person"] = rows(console_row("c15-person", "model:always_waits", work_ref=imported_ref))
    a["c15-person-requests"] = queue(
        waiting("req-console-imported", PERSON_SUB, "pets.rename", work_ref=imported_ref)
    )
    a["c16-preview"] = preview("caution", "h-c16", policy_reason=MULTI_STEP_REASON)
    _waits(a, "c16-call", "model:waits_for_person", "service_agent")
    a["c16-card"] = request(
        "pending",
        SERVICE_SUB,
        proposed_effect={
            "safety_level": "dangerous",
            "registered_level": "caution",
            "card_steps": [["k8s", "k8s.cordon"], ["k8s", "k8s.restart"]],
        },
    )
    _approved(a, "c16", "req-c16-call", SERVICE_SUB, operator_rule, PERSON_SUB)
    a["c16-run"] = request(
        "approved",
        SERVICE_SUB,
        PERSON_SUB,
        result_state="executed",
        resume_outcome={"result_status": "ok", "audit_id": audit_id("c16-run")},
    )
    a["c16-step-rows"] = rows(step_row())
    a["c16-step-requests"] = queue()
    _waits(a, "c17-call", "model:waits_for_person", "service_agent")
    _approved(
        a, "c17", "req-c17-call", SERVICE_SUB, operator_rule, ROBOT_SUB,
        rule="test_mode:robot_approval",
        approval_auth={
            "channel": "web", "method": "test_mode_robot_session", "auth_time": 0,
            "test_mode_robot": True,
        },
    )  # fmt: skip


def _policy_file(a: dict[str, dict[str, Any]]) -> None:
    """Checks 18 and 19: the two changes of the tenant's policy file."""
    _waits(a, "c18-call", "model:waits_for_person", "service_agent")
    a["c18-may-operator"] = request(
        "pending", SERVICE_SUB, may_approve=False, reason="role_too_low"
    )
    a["c18-may-admin"] = request("pending", SERVICE_SUB, may_approve=True, reason="ok")
    a["c18-refused-request"] = request("pending", SERVICE_SUB)
    a["c18-refused-rows"] = rows(click_row("c18-refused", "req-c18-call", "approve:stricter_level"))
    _runs(a, "c19-personal-caution", "model:agent_cell_runs", "personal_agent")
    _runs(a, "c19-service-caution", "model:agent_cell_runs", "service_agent")
    _waits(a, "c19-personal-dangerous", "model:waits_for_person", "personal_agent")
    _runs(a, "c19-admin-dangerous", "model:agent_cell_runs", "personal_agent")
    _waits(a, "c19-operator-dangerous", "model:above_limit_waits", "personal_agent")
    _destructive(a, "c19-admin-destructive", "personal_agent")
    _destructive(a, "c19-service-destructive", "service_agent")


def _start_and_end(a: dict[str, dict[str, Any]]) -> None:
    """The reads at the start, the person steps and the take-back."""
    for step in PERSON_STEPS:
        a[step] = {"code": 0, "body": "y"}
    for name in SUBS:
        a[f"login-{name}"] = {"code": 200, "body": []}
    a["login-rows"] = rows(
        *({"id": audit_id(f"login-{n}"), "request_id": f"@request-id:login-{n}", "principal_sub": s}
          for n, s in SUBS.items())
    )  # fmt: skip
    a["before-overrides"] = {"code": 200, "body": {"overrides": []}}
    a["takeback-overrides"] = {"code": 200, "body": {"overrides": []}}
    a["before-policy"] = {"code": 200, "body": POLICY_BEFORE}
    a["takeback-policy"] = {"code": 200, "body": POLICY_BEFORE}
    for req in MAKERS:
        a[f"withdraw-{req}-status"] = request("approved" if req in APPROVED else "pending")
        a[f"withdraw-{req}"] = {"code": 200, "body": {"status": "withdrawn"}}
    a["withdraw-queue"] = queue()


def waiting_requests() -> list[str]:
    """The requests of a full run that still wait at its end."""
    return [req for req in MAKERS if req not in APPROVED]


def good_answers() -> dict[str, dict[str, Any]]:
    """The answers of a test install where every check passes."""
    a: dict[str, dict[str, Any]] = {
        "ready": ready(),
        "health": health(),
        "version": {"code": 200, "body": {"git_sha": "abc1234", "chart_version": "1.2.3"}},
    }
    _first_checks(a)
    _default_policy(a)
    _approvals(a)
    _policy_file(a)
    _start_and_end(a)
    return a


def write_answers(folder: Path, answers: dict[str, dict[str, Any]]) -> None:
    for old in folder.glob("*.json"):
        old.unlink()
    for step, answer in answers.items():
        (folder / f"{step}.json").write_text(json.dumps(answer))


def result_lines(stdout: str) -> list[str]:
    return [line for line in stdout.splitlines() if line.startswith(("[ok]", "[FAIL]", "[skip]"))]


def base_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith(("CPC_", "MEHO_", "XDG_"))}


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:12]


STUB_CURL = r"""#!/usr/bin/env python3
import hashlib, json, os, re, signal, sys

args = sys.argv[1:]
values = {"-o": None, "-D": None, "-w": None, "-X": "GET"}
headers, data, url = [], None, None
i = 0
while i < len(args):
    a = args[i]
    if a in ("-o", "-D", "-w", "-X", "-H", "--data-binary"):
        v = args[i + 1]
        i += 2
        if a == "-H":
            if v.startswith("@"):
                with open(v[1:]) as f:
                    headers += [line.strip() for line in f if line.strip()]
            else:
                headers.append(v)
        elif a == "--data-binary":
            data = open(v[1:]).read() if v.startswith("@") else v
        else:
            values[a] = v
        continue
    if not a.startswith("-"):
        url = a
    i += 1
auth = ""
folder = os.environ["CPC_STUB_DIR"]
for h in headers:
    if h.lower().startswith("authorization: bearer "):
        auth = hashlib.sha256(h.split(" ", 2)[2].encode()).hexdigest()[:12]
step = os.environ.get("CPC_STEP", "")
for h in headers:
    if h.lower().startswith("x-request-id: "):
        rid = h.split(" ", 1)[1]
        rid = "-".join([rid[:8], rid[8:12], rid[12:16], rid[16:20], rid[20:]])
        open(os.path.join(folder, ".request-id-" + step), "w").write(rid)
entry = {"prog": "curl", "argv": sys.argv[1:], "step": step, "method": values["-X"],
         "url": url, "auth": auth, "body": data}
with open(os.environ["CPC_STUB_LOG"], "a") as log:
    log.write(json.dumps(entry) + "\n")
if step in os.environ.get("CPC_STUB_STOP_AT", "").split():
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    os.killpg(os.getpgid(0), signal.SIGTERM)
if values["-D"] and not values["-w"]:
    open(values["-D"], "w").write("HTTP/1.1 200 OK\r\nMcp-Session-Id: s-1\r\n\r\n")
    sys.exit(0)
path = os.path.join(folder, step + ".json")
if not os.path.exists(path):
    if values["-w"]:
        sys.stdout.write("000")
    sys.exit(7)
answer = json.load(open(path))
body = json.dumps(answer.get("body"))
def request_id(match):
    path = os.path.join(folder, ".request-id-" + match.group(1))
    return open(path).read() if os.path.exists(path) else match.group(0)
body = re.sub(r"@request-id:([A-Za-z0-9_.-]+)", request_id, body)
for h in headers:
    if h.lower().startswith("meho-work-ref: "):
        ref = h.split(" ", 1)[1]
        if step and ref.endswith("-" + step):
            ref = ref[: -len(step) - 1]
        body = body.replace("@work-ref", ref)
if values["-o"]:
    open(values["-o"], "w").write(body)
else:
    sys.stdout.write(body)
if values["-w"]:
    sys.stdout.write(str(answer.get("code", 0)))
"""

STUB_MEHO = r"""#!/usr/bin/env python3
import json, os, sys

args = sys.argv[1:]
params = None
if "--params" in args:
    value = args[args.index("--params") + 1]
    params = open(value[1:]).read() if value.startswith("@") else value
step = os.environ.get("CPC_STEP", "")
with open(os.environ["CPC_STUB_LOG"], "a") as log:
    log.write(json.dumps({"prog": "meho", "argv": args, "step": step, "params": params}) + "\n")
path = os.path.join(os.environ["CPC_STUB_DIR"], step + ".json")
if not os.path.exists(path):
    sys.exit(3)
answer = json.load(open(path))
sys.stdout.write(json.dumps(answer.get("body")))
sys.exit(answer.get("exit", 0))
"""


class LiveRun:
    """A live run of the script against the stand-in ``curl`` and ``meho``."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.answers_dir = folder / "answers"
        self.answers_dir.mkdir()
        self.bin = folder / "bin"
        self.bin.mkdir()
        for name, text in (("curl", STUB_CURL), ("meho", STUB_MEHO)):
            stub = self.bin / name
            stub.write_text(text)
            stub.chmod(0o755)
        self.log = folder / "calls.jsonl"
        self.config = folder / "config"
        self.tokens = {name: "tok-" + os.urandom(16).hex() for name in SUBS}
        #: A param value of one call: it must never be on a command line.
        self.param_value = "value-" + os.urandom(16).hex()
        self.stored_install(BACKPLANE)

    def stored_install(self, url: str | None) -> None:
        folder = self.config / "meho"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / "config.json"
        if url is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(json.dumps({"backplane_url": url}))

    def env(self, **extra: str) -> dict[str, str]:
        env = base_env()
        env.update(self.tokens)
        env.update(OPS)
        env.update(
            PATH=f"{self.bin}:{env.get('PATH', '')}",
            MEHO_BACKPLANE=BACKPLANE,
            XDG_CONFIG_HOME=str(self.config),
            CPC_SENSOR_ID=SENSOR_ID,
            CPC_PARAMS_CAUTION=json.dumps({"node": "node-1", "note": self.param_value}),
            CPC_STUB_DIR=str(self.answers_dir),
            CPC_STUB_LOG=str(self.log),
        )
        env.update(extra)
        return env

    def run(
        self,
        answers: dict[str, dict[str, Any]],
        *args: str,
        terminal: bool = False,
        bash_args: tuple[str, ...] = (),
        **extra: str,
    ) -> subprocess.CompletedProcess[str]:
        write_answers(self.answers_dir, answers)
        self.log.write_text("")
        cmd = ["bash", *bash_args, str(SCRIPT), *args]
        if not terminal:
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                env=self.env(**extra),
                stdin=subprocess.DEVNULL,
                start_new_session=True,
                timeout=300,
                check=False,
            )
        return _run_on_a_terminal(cmd, self.env(**extra))

    def calls(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.log.read_text().splitlines() if line]


def _run_on_a_terminal(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Run *cmd* with a terminal of its own, where a person answers "y" to each question."""
    import fcntl

    master, slave = pty.openpty()
    attrs = termios.tcgetattr(slave)
    attrs[3] &= ~termios.ECHO
    termios.tcsetattr(slave, termios.TCSANOW, attrs)

    def take_terminal() -> None:
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

    with tempfile.TemporaryFile("w+") as out, tempfile.TemporaryFile("w+") as err:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            env=env,
            text=True,
            preexec_fn=take_terminal,
            pass_fds=(slave,),
        )
        os.write(master, b"y\n" * 64)
        try:
            code = proc.wait(timeout=300)
        finally:
            os.close(slave)
            os.close(master)
        out.seek(0)
        err.seek(0)
        return subprocess.CompletedProcess(cmd, code, out.read(), err.read())
