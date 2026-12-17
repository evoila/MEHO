# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A stored ``approvals`` part that MEHO cannot read counts as the strictest part.

MEHO cannot tell what such a part says, so it acts as if it said the
strictest thing it could say:

* every call of every operation waits for a person
  (``model:policy_not_readable_waits``);
* only a Platform Admin may approve or reject (``approve:policy_not_readable``);
  everybody else is refused, and the lists show the request as not
  approvable (``policy_not_readable``);
* ``meho policy explain`` says so and names the Platform Admins.

The way out needs no database step: a Platform Admin imports a readable
policy, approves the import, and every decision works as before. A part
that the model refuses and a part that names a role MEHO does not know
both count as "cannot be read". The calls go through the real call path,
the approvals through the real web console and REST routes; only the
damaged stored policy row is written by hand, as nothing else can write it.

Fixture values are made up.
"""

from __future__ import annotations

import ast
import asyncio
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.checks.runner import _run_evaluation, _SensorSnapshot
from meho_backplane.connectors.policy.apply import register_policy_apply_operation
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor, TenantPolicy
from meho_backplane.main import app
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.approved_run_rights import (
    approved_run_refusal,
    bind_approved_run,
)
from meho_backplane.operations.dispatcher import dispatch
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.policy.approvals_part import (
    NOT_READABLE,
    NotReadable,
    _readable,
    not_readable_in,
    operation_rule_for,
    stricter_approvals,
)
from meho_backplane.web_push import send as web_push_send
from tests._agent_grants import give_read_everything
from tests._approve_rule_helpers import (
    CONNECTOR,
    OP_ID,
    PARAMS,
    TENANT,
    Approver,
    approve_env,
    attempt_row,
    decision_row,
    status_of,
    store_tenant_policy,
)
from tests._fresh_sign_in_proof import fresh_proof

_READ_OP = "approvebox.read"
_NOT_READABLE_WAITS = "model:policy_not_readable_waits"
_NOT_READABLE_APPROVE = "approve:policy_not_readable"

#: Two stored parts that MEHO cannot read: one the model refuses, one with a
#: role it does not know.
_DAMAGED: dict[str, dict[str, Any]] = {
    "refused_by_the_model": {"approvals": {"levels": {"dangerous": 42}}},
    "unknown_role": {"approvals": {"levels": {"dangerous": "Overlord"}}},
}
_READABLE_FILE = "policy: v1\ndescription: Repaired\n"
_STRICTER_FILE = "policy: v1\napprovals:\n  levels:\n    dangerous: Admin\n"


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"ran": True}


async def _register() -> None:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.25] * 384
    embedding.encode.return_value = [[0.25] * 384]
    embedding.dimension = 384
    await register_policy_apply_operation(embedding_service=embedding)
    common: dict[str, Any] = {
        "product": "approvebox",
        "version": "1.x",
        "impl_id": "approvebox",
        "handler": _handler,
        "summary": "Fixture operation.",
        "description": "Fixture operation.",
        "parameter_schema": {"type": "object", "properties": {"name": {"type": "string"}}},
        "group_key": "fixture",
        "when_to_use": "Fixture group.",
        "embedding_service": embedding,
        "deletes": False,
        "cannot_be_undone": False,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "changes_rights": False,
        "credential": "none",
        "caller_address": False,
    }
    await register_typed_operation(
        op_id=_READ_OP,
        safety_level="safe",
        requires_approval=False,
        effect="read",
        interrupts_service=False,
        **common,
    )
    await register_typed_operation(
        op_id=OP_ID,
        safety_level="dangerous",
        requires_approval=True,
        effect="change",
        interrupts_service=True,
        **common,
    )


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with approve_env(monkeypatch):
        asyncio.run(_register())
        yield


def _damage(document: dict[str, Any], *, install: bool = False) -> None:
    """Write a stored policy row by hand: the one input no route can make."""

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                TenantPolicy(
                    tenant_id=None if install else TENANT,
                    document=dict(document),
                    set_by_sub="fixture",
                )
            )

    asyncio.run(_do())


def _operator() -> Operator:
    return Operator(
        sub="op-person",
        tenant_id=TENANT,
        tenant_role=TenantRole.OPERATOR,
        raw_jwt="header.payload.signature",
    )


def _call(op_id: str) -> Any:
    async def _do() -> Any:
        return await dispatch(
            operator=_operator(), connector_id=CONNECTOR, op_id=op_id, target=None, params=PARAMS
        )

    return asyncio.run(_do())


def _request_row_rule(request_id: str) -> str | None:
    async def _do() -> str | None:
        async with get_sessionmaker()() as session:
            rows = (
                await session.execute(select(AuditLog).where(AuditLog.path == "approval.request"))
            ).scalars()
            for row in rows:
                if (row.payload or {}).get("approval_request_id") == request_id:
                    return row.policy_rule
        return None

    return asyncio.run(_do())


def _run_as_platform_admin(request_id: uuid.UUID) -> Any:
    approver = Operator(
        sub="platform-person",
        tenant_id=TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        platform_admin=True,
        raw_jwt="header.payload.signature",
        web_session=True,
        acr="1",
        auth_time=10**10,
    )

    async def _do() -> Any:
        async with get_sessionmaker()() as session:
            request = await approve_request(
                session, request_id, operator=approver, approval_auth=fresh_proof()
            )
            await session.commit()
        return await resume_dispatch_after_approval(operator=approver, request=request)

    return asyncio.run(_do())


def _waiting_call(op_id: str) -> uuid.UUID:
    result = _call(op_id)
    assert result.status == "awaiting_approval", result
    request_id = str((result.extras or {})["approval_request_id"])
    assert _request_row_rule(request_id) == _NOT_READABLE_WAITS
    return uuid.UUID(request_id)


def _import(scope: str, text: str) -> uuid.UUID:
    """A Platform Admin imports *text* through the REST route; the import waits."""
    person = Approver("Platform Admin", sub="platform-person")
    client = TestClient(app)
    with person.signed_in():
        response = client.post(
            "/api/v1/policy/import",
            params={"scope": scope} if scope == "install" else None,
            content=text.encode(),
            headers={
                "Authorization": f"Bearer {person.rest_token()}",
                "Content-Type": "application/yaml",
            },
        )
    assert response.status_code == 202, response.text
    return uuid.UUID(response.json()["approval_request_id"])


# ---------------------------------------------------------------------------
# The reader
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("damage", sorted(_DAMAGED))
def test_the_reader_answers_cannot_be_read_and_not_no_part(damage: str) -> None:
    document = _DAMAGED[damage]
    assert _readable(document, "tenant:approvals") is NOT_READABLE
    assert stricter_approvals(None, document).not_readable_in == "this tenant"
    assert stricter_approvals(document, None).not_readable_in == "the install"
    assert not_readable_in(document, document) == "the install and this tenant"
    assert not_readable_in(None, {"description": "readable"}) == ""
    rule = operation_rule_for("any.op", None, document)
    assert rule is not None and rule.not_readable == "this tenant"
    assert _readable({"description": "no approvals part"}, "tenant:approvals") is None


# ---------------------------------------------------------------------------
# The call gate and the approve, through the real doors
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("damage", sorted(_DAMAGED))
@pytest.mark.parametrize("door", ["console", "rest"])
def test_a_tenant_part_that_cannot_be_read_makes_calls_wait_for_a_platform_admin(
    damage: str, door: str
) -> None:
    _damage(_DAMAGED[damage])
    request_id = _waiting_call(_READ_OP)

    admin = Approver("Admin")
    assert admin.listed_may_approve(request_id) is False
    view = admin.rest(f"/api/v1/approvals/{request_id}", method="get").json()
    assert (view["may_approve"], view["may_approve_reason"]) == (False, "policy_not_readable")

    admin.approve(door, request_id)
    assert status_of(request_id) == "pending"
    assert decision_row(request_id) is None
    attempt = attempt_row(request_id, door)
    assert attempt is not None and attempt.payload["approval_rule"] == _NOT_READABLE_APPROVE

    result = _run_as_platform_admin(request_id)
    assert result.status == "ok", result
    row = decision_row(request_id)
    assert row is not None and row.payload["approval_rule"] == _NOT_READABLE_APPROVE


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("door", ["console", "rest"])
def test_only_a_platform_admin_may_reject_while_the_part_cannot_be_read(door: str) -> None:
    _damage(_DAMAGED["refused_by_the_model"])
    request_id = _waiting_call(OP_ID)

    Approver("Admin").reject(door, request_id)
    assert status_of(request_id) == "pending"
    attempt = attempt_row(request_id, door, decision="reject")
    assert attempt is not None and attempt.payload["approval_rule"] == _NOT_READABLE_APPROVE

    Approver("Platform Admin", sub="platform-person").reject(door, request_id)
    assert status_of(request_id) == "rejected"


@pytest.mark.usefixtures("env")
def test_explain_says_that_the_stored_policy_cannot_be_read_and_who_repairs_it() -> None:
    _damage(_DAMAGED["refused_by_the_model"])
    answer = (
        Approver("Admin")
        .rest(
            "/api/v1/policy/explain",
            body={"connector_id": CONNECTOR, "op_id": _READ_OP, "me": True},
        )
        .json()
    )
    assert answer["answer"] == "wait"
    reason = answer["today"]["reason"]
    assert "the stored policy of this tenant cannot be read" in reason
    assert "until a Platform Admin has stored the policy again" in reason
    assert f"rule {_NOT_READABLE_WAITS}" in reason
    assert answer["approvers"] == {
        "roles": ["Platform Admin"],
        "rule": _NOT_READABLE_APPROVE,
        "reason": None,
    }


def _check_on_the_target(request_id: uuid.UUID) -> Any:
    """The check of an approved call, as the dispatcher runs it before the handler."""

    async def _do() -> Any:
        async with get_sessionmaker()() as session:
            request = await session.get(ApprovalRequest, request_id)
            descriptor = (
                await session.execute(
                    select(EndpointDescriptor).where(EndpointDescriptor.op_id == OP_ID)
                )
            ).scalar_one()
        assert request is not None
        with bind_approved_run(request):
            return await approved_run_refusal(
                operator=_operator(),
                requester_runs=True,
                descriptor=descriptor,
                connector_id=CONNECTOR,
                target=None,
                params=PARAMS,
                preview_hash=None,
            )

    return asyncio.run(_do())


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize(
    ("approver", "refusal_code"),
    [("Admin", "approver_may_not_approve_now"), ("Platform Admin", None)],
)
def test_the_check_on_the_target_lets_only_a_platform_admins_approval_go_ahead(
    approver: str, refusal_code: str | None
) -> None:
    waiting = _call(OP_ID)
    assert waiting.status == "awaiting_approval", waiting
    request_id = uuid.UUID(str((waiting.extras or {})["approval_request_id"]))
    Approver(approver, sub="approving-person").approve("rest", request_id)
    assert decision_row(request_id) is not None

    _damage(_DAMAGED["refused_by_the_model"])

    refusal = _check_on_the_target(request_id)
    assert (refusal and refusal.code) == refusal_code, refusal


# ---------------------------------------------------------------------------
# The way out: a Platform Admin stores a readable policy again
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("scope", ["tenant", "install"])
def test_a_platform_admin_stores_a_readable_policy_and_every_decision_works_again(
    scope: str,
) -> None:
    _damage(_DAMAGED["unknown_role"], install=scope == "install")
    _waiting_call(_READ_OP)

    import_id = _import(scope, _READABLE_FILE)
    Approver("Admin").approve("rest", import_id)
    assert status_of(import_id) == "pending"
    applied = _run_as_platform_admin(import_id)
    assert applied.status == "ok", applied

    assert _call(_READ_OP).status == "ok"
    waiting = _call(OP_ID)
    assert waiting.status == "awaiting_approval"
    request_id = uuid.UUID(str((waiting.extras or {})["approval_request_id"]))
    Approver("Admin").approve("rest", request_id)
    assert status_of(request_id) == "approved"


def _preview_import(text: str) -> dict[str, Any]:
    """The plan of a tenant import of *text* that a Platform Admin asks for, with no request."""
    person = Approver("Platform Admin", sub="platform-person")
    client = TestClient(app)
    with person.signed_in():
        response = client.post(
            "/api/v1/policy/import",
            params={"preview": "true"},
            content=text.encode(),
            headers={
                "Authorization": f"Bearer {person.rest_token()}",
                "Content-Type": "application/yaml",
            },
        )
    assert response.status_code == 200, response.text
    plan: dict[str, Any] = response.json()
    return plan


@pytest.mark.usefixtures("env")
def test_a_file_with_the_same_hash_repairs_a_part_that_cannot_be_read() -> None:
    _damage({"approvals": []})
    _waiting_call(_READ_OP)

    import_id = _import("tenant", "policy: v1\n")
    applied = _run_as_platform_admin(import_id)

    assert applied.status == "ok", applied
    assert _call(_READ_OP).status == "ok"


@pytest.mark.usefixtures("env")
def test_the_plan_of_a_repair_names_the_calls_that_start_to_run_at_once() -> None:
    _damage({"approvals": {"levels": "Admin"}})

    plan = _preview_import("policy: v1\n")

    assert any(plan["diff"]["runs_at_once"].values()), plan["diff"]


@pytest.mark.usefixtures("env")
def test_a_reader_with_the_approver_capability_is_refused_by_the_unreadable_policy_rule() -> None:
    """The view of the right and the refused approve name the policy, not the group."""
    from meho_backplane.operations.approval_queue import load_approve_policy
    from meho_backplane.operations.approval_rights import approve_right

    _damage(_DAMAGED["refused_by_the_model"])
    request_id = _waiting_call(_READ_OP)
    reader = Operator(
        sub="reader-approver",
        tenant_id=TENANT,
        tenant_role=TenantRole.READ_ONLY,
        approver=True,
        raw_jwt="header.payload.signature",
        web_session=True,
    )

    async def _do() -> tuple[Any, BaseException | None]:
        async with get_sessionmaker()() as session:
            request = await session.get(ApprovalRequest, request_id)
            assert request is not None
            right = approve_right(reader, request, policy=await load_approve_policy(TENANT))
            try:
                await approve_request(session, request_id, operator=reader)
            except Exception as exc:
                return right, exc
        return right, None

    right, refused = asyncio.run(_do())

    assert (right.may_approve, right.reason.value) == (False, "policy_not_readable")
    assert refused is not None and getattr(refused, "rule", None) == _NOT_READABLE_APPROVE
    assert status_of(request_id) == "pending"


# ---------------------------------------------------------------------------
# Controls: a readable part and no part decide as before
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize(("stored", "operator_may"), [("stricter", False), ("none", True)])
def test_a_readable_part_and_no_part_decide_as_before(stored: str, operator_may: bool) -> None:
    if stored == "stricter":
        store_tenant_policy(_STRICTER_FILE)
    assert _call(_READ_OP).status == "ok"
    waiting = _call(OP_ID)
    assert waiting.status == "awaiting_approval"
    request_id = uuid.UUID(str((waiting.extras or {})["approval_request_id"]))
    assert Approver("Operator").listed_may_approve(request_id) is operator_may
    assert Approver("Admin").listed_may_approve(request_id) is True


# ---------------------------------------------------------------------------
# Guard: no caller of the reader takes "cannot be read" for "no part"
# ---------------------------------------------------------------------------

_SRC = Path(__file__).resolve().parents[2] / "src" / "meho_backplane"

#: Every place that reads the stored part, and how it hands "cannot be read" on.
_READER_CALLERS: dict[tuple[str, str], str] = {
    ("policy/approvals_part.py", "stricter_approvals"): "Stricter.not_readable",
    ("policy/approvals_part.py", "operation_rule_for"): "OperationRule.not_readable",
    ("operations/approval_queue.py", "stricter"): "ApprovePolicy.stricter keeps both",
    ("operations/approval_queue.py", "not_readable_in"): "ApprovePolicy.not_readable_in, the fact",
    ("policy/approvals_part.py", "not_readable_in"): "the fact alone, by isinstance",
    ("ui/routes/policy/page.py", "_policy_page"): "shows the alert",
    ("operations/decide_call.py", "_inputs"): "the gate's op_rule: decide() waits",
    ("policy/model.py", "cells_of"): "Stricter.not_readable",
    ("policy/service.py", "_not_readable"): "a repair of the part is a change",
    ("policy/agent_rules_plan.py", "_approvals_change"): "a repair changes what runs at once",
    ("policy/approvals_part.py", "approvals_mistakes"): "an unreadable install part: a mistake",
    ("checks/runner.py", "_safe_tier_floor"): "no Sensor tick starts",
    ("gateway/assignment_service.py", "_stored_policy_not_readable"): "no runner work is issued",
    ("agent/invocation.py", "_stored_policy_not_readable"): "no scheduled run starts",
    ("operations/run_approval_notes.py", "_policy_rule_note"): "a note: each call waits",
}


def _calls_in(tree: ast.AST, names: set[str]) -> Iterator[tuple[str, str]]:
    for func in ast.walk(tree):
        if isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for node in ast.walk(func):
                if isinstance(node, ast.Call):
                    callee = node.func
                    name = (
                        callee.attr
                        if isinstance(callee, ast.Attribute)
                        else getattr(callee, "id", None)
                    )
                    if name in names:
                        yield func.name, name


def test_no_caller_of_the_reader_takes_cannot_be_read_for_no_part() -> None:
    """Each reader of the stored part is on a reviewed list, and each hands the answer on."""
    readers = {"stricter_approvals", "operation_rule_for", "not_readable_in"}
    found: set[tuple[str, str]] = set()
    for path in sorted(_SRC.rglob("*.py")):
        rel = path.relative_to(_SRC).as_posix()
        # The module of the reader calls its own ``_readable``; other modules call the readers.
        names = readers | {"_readable"} if rel == "policy/approvals_part.py" else readers
        for function, _name in _calls_in(ast.parse(path.read_text(encoding="utf-8")), names):
            found.add((rel, function))
    not_reviewed = sorted(found - set(_READER_CALLERS))
    stale = sorted(set(_READER_CALLERS) - found)
    assert (not_reviewed, stale) == ([], []), (
        f"readers of the stored approvals part not reviewed: {not_reviewed}; stale: {stale}"
    )
    source = (_SRC / "policy" / "approvals_part.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    for func in ast.walk(tree):
        if isinstance(func, ast.FunctionDef) and any(
            isinstance(node, ast.Call) and getattr(node.func, "id", None) == "_readable"
            for node in ast.walk(func)
        ):
            assert "NotReadable" in ast.unparse(func), (
                f"{func.name} reads the stored part but never checks for NotReadable"
            )
    assert isinstance(NOT_READABLE, NotReadable)


# ---------------------------------------------------------------------------
# A caller with no person stores no approval request
# ---------------------------------------------------------------------------


def _stored_requests() -> int:
    async def _do() -> int:
        async with get_sessionmaker()() as session:
            return len((await session.execute(select(ApprovalRequest))).scalars().all())

    return asyncio.run(_do())


def _denied_audit_rows(op_id: str) -> int:
    """The ``denied`` audit rows of *op_id*: the store's refusal writes one per call."""

    async def _do() -> int:
        async with get_sessionmaker()() as session:
            rows = (await session.execute(select(AuditLog))).scalars().all()
        return sum(
            1
            for row in rows
            if (row.payload or {}).get("op_id") == op_id
            and (row.payload or {}).get("result_status") == "denied"
        )

    return asyncio.run(_do())


def _pushes(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The push messages of approval steps, recorded instead of sent."""
    sent: list[str] = []

    def _record(*, tenant_id: uuid.UUID, request: ApprovalRequest, decision: str) -> None:
        sent.append(decision)

    monkeypatch.setattr(web_push_send, "notify_approval_step", _record)
    return sent


@pytest.mark.usefixtures("env")
def test_two_sensor_ticks_store_no_request_and_send_no_push(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _damage(_DAMAGED["unknown_role"])
    pushes = _pushes(monkeypatch)
    snap = _SensorSnapshot(
        id=uuid.uuid4(),
        tenant_id=TENANT,
        name="sensor-of-the-test",
        connector_id=CONNECTOR,
        op_id=_READ_OP,
        target=None,
        params=dict(PARAMS),
        assertion={},
        identity_sub="__sensor__",
    )

    outcomes = [asyncio.run(_run_evaluation(snap)) for _ in range(2)]

    for outcome in outcomes:
        assert outcome.state == "unknown"
        assert outcome.evidence["reason"] == "stored_policy_not_readable"
    assert _stored_requests() == 0
    assert pushes == []


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("login", ["code_built", "runner"])
def test_a_call_of_meho_s_own_code_or_a_runner_stores_no_request(login: str) -> None:
    _damage(_DAMAGED["refused_by_the_model"])
    caller = (
        Operator(
            sub="system:policy-test",
            tenant_id=TENANT,
            tenant_role=TenantRole.OPERATOR,
            raw_jwt="",
            in_code_kind="system",
        )
        if login == "code_built"
        else Operator(
            sub="runner-policy-test",
            tenant_id=TENANT,
            tenant_role=TenantRole.OPERATOR,
            raw_jwt="header.payload.signature",
            principal_kind=PrincipalKind.RUNNER,
        )
    )

    async def _do() -> Any:
        return await dispatch(
            operator=caller, connector_id=CONNECTOR, op_id=_READ_OP, target=None, params=PARAMS
        )

    result = asyncio.run(_do())

    assert result.status == "denied", result
    assert (result.extras or {}).get("reason_code") == "policy_not_readable", result
    assert _stored_requests() == 0
    assert _denied_audit_rows(_READ_OP) == 1


@pytest.mark.usefixtures("env")
def test_a_persons_call_still_waits_and_a_platform_admin_approves_it() -> None:
    _damage(_DAMAGED["unknown_role"])

    request_id = _waiting_call(_READ_OP)
    ran = _run_as_platform_admin(request_id)

    assert _stored_requests() == 1
    assert ran.status == "ok", ran


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize(
    "text", [_STRICTER_FILE, "policy: v1\ndescription: Changed\n"], ids=["part", "no_part"]
)
def test_a_tenant_import_while_the_install_part_cannot_be_read_gets_a_plain_mistake(
    text: str,
) -> None:
    _damage({"approvals": {"levels": "Admin"}}, install=True)

    plan = _preview_import(text)

    assert any("install's stored approvals part cannot be read" in m for m in plan["mistakes"])


def _agent_call(caller: Operator) -> dict[str, Any]:
    async def _do() -> dict[str, Any]:
        return await call_operation(
            caller,
            {"connector_id": CONNECTOR, "op_id": _READ_OP, "params": dict(PARAMS), "target": None},
        )

    return asyncio.run(_do())


@pytest.mark.usefixtures("env")
def test_a_hosted_run_that_a_person_started_waits_for_a_person() -> None:
    _damage(_DAMAGED["unknown_role"])
    asyncio.run(give_read_everything(TENANT, "agent-hosted-policy-test"))

    with actor_delegation("agent-hosted-policy-test"):
        result = _agent_call(_operator())

    assert result["status"] == "awaiting_approval", result
    assert _stored_requests() == 1
