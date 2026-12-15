# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approval card says when the level of a call was raised, and why.

* The card shows the reason the policy decision recorded for the request
  (the wait reason of the request's audit row). It does not work the reason
  out again: a row with no record shows no line.
* No line when the two levels of the card are equal, or one is missing or
  unknown.
* A call that a high-risk target raises to ``destructive`` waits, also when
  its operation has no preview; only an Admin approves it; the card says
  "Raised: the target is high risk" and the audit row of the request names
  the same reason. The same call on a plain target shows no line.
* A call on a plain target that is raised because it cannot be undone says
  that, and not that the target is high risk.
* A change of a target is raised because it works inside MEHO.
* A higher level that a tenant stored for an operation is in both levels of
  the card. The card shows the line of that raise, from the same record.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.connectors.targets.update import (
    TARGETS_UPDATE_OP_ID,
    register_targets_update_operation,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import _preview, register_typed_operation
from meho_backplane.operations._preview import (
    BLAST_RADIUS_KEY,
    PreviewContext,
    has_blast_radius_preview,
    register_preview_builder,
)
from meho_backplane.operations.approval_queue import (
    ApprovalGroupForbiddenError,
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.decide_call import recorded_level_reasons
from meho_backplane.operations.ingest import ReviewService
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from meho_backplane.ui.routes.approvals.raised_level import (
    RAISED_LINES,
    raised_line,
    read_recorded_reasons,
)
from meho_backplane.ui.routes.approvals.render import (
    operation_of,
    operations_for,
    project_request_to_view,
)
from tests._hard_to_undo_helpers import TENANT, add_connector, finish, seed_target, start
from tests._people_behind_helpers import give_known_person

_CONNECTOR = "riskbox-1.x"
_OP = "riskbox.member.add"
_NO_UNDO_OP = "riskbox.disk.wipe"
_HIGH_RISK_LINE = "Raised: the target is high risk"
_INSIDE_MEHO_LINE = "Raised: inside MEHO"
_NO_UNDO_LINE = "Raised: the call cannot be undone"
_TENANT_LINE = "Raised: this tenant set a higher level for the operation"
_NOTE_OP = "riskbox.note.set"


def _embedding() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target, params
    return {"done": True}


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    add_connector("riskbox", "1.x", "riskbox")
    yield
    finish()


async def _register_rights_change() -> None:
    """A ``dangerous`` change of rights of a made-up product, with no preview."""
    await register_typed_operation(
        product="riskbox",
        version="1.x",
        impl_id="riskbox",
        op_id=_OP,
        handler=_handler,
        summary="Add a member.",
        description="Adds one member to a group of a made-up product.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="dangerous",
        requires_approval=False,
        effect="change",
        changes_rights=True,
        credential="none",
        caller_address=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        deletes=False,
        cannot_be_undone=False,
        embedding_service=_embedding(),
    )


def _person(sub: str, role: TenantRole = TenantRole.TENANT_ADMIN, *, web: bool = False) -> Operator:
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=TENANT,
        tenant_role=role,
        web_session=web,
    )


async def _mark(target_id: uuid.UUID) -> None:
    async with get_sessionmaker()() as session, session.begin():
        row = await session.get(TargetORM, target_id)
        assert row is not None
        row.high_risk, row.high_risk_source = True, "admin"


async def _request(request_id: Any) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, uuid.UUID(str(request_id)))
    assert row is not None
    return row


async def _wait_reason(request: ApprovalRequest) -> str:
    async with get_sessionmaker()() as session:
        audit = (
            await session.execute(select(AuditLog).where(AuditLog.id == request.request_audit_id))
        ).scalar_one()
    return str(audit.payload["wait_reason"])


async def _card(request: ApprovalRequest) -> dict[str, Any]:
    """The card of *request*, built as every approvals page builds it."""
    operations = await operations_for(get_sessionmaker(), tenant_id=TENANT, rows=[request])
    return project_request_to_view(request, operation=operation_of(operations, request))


# ---------------------------------------------------------------------------
# The line, from the record of the policy decision
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("wait_reason", "expected"),
    [
        (
            "a destructive call waits (level in force: destructive; code_level, "
            "high_risk_target; rule model:destructive_waits)",
            ("code_level", "high_risk_target"),
        ),
        (
            "it waits (level in force: destructive; cannot_be_undone; rule model:destructive_waits)"
            "; a person with the role must approve",
            ("cannot_be_undone",),
        ),
        ("it waits for a person", ()),
        ("", ()),
        (None, ()),
    ],
)
def test_the_recorded_reasons_are_read_back_from_the_wait_reason(
    wait_reason: str | None, expected: tuple[str, ...]
) -> None:
    assert recorded_level_reasons(wait_reason) == expected


def _stored_request(effect: dict[str, Any] | None, audit_id: uuid.UUID | None) -> ApprovalRequest:
    return ApprovalRequest(
        id=uuid.uuid4(),
        tenant_id=TENANT,
        principal_sub="p-asker",
        op_id=_OP,
        connector_id=_CONNECTOR,
        params_hash="0" * 64,
        proposed_effect=effect or {},
        request_audit_id=audit_id,
    )


async def _read(request: ApprovalRequest) -> str | None:
    async with get_sessionmaker()() as session:
        await read_recorded_reasons(session, tenant_id=TENANT, rows=[request])
    return raised_line(request)


@pytest.mark.parametrize(
    "effect",
    [
        {"safety_level": "destructive", "registered_level": "destructive"},
        {"safety_level": "dangerous", "registered_level": "destructive"},
        {"safety_level": "destructive"},
        {"registered_level": "dangerous"},
        {"safety_level": "extreme", "registered_level": "dangerous"},
        {"safety_level": "destructive", "registered_level": 3},
        {},
        None,
    ],
)
async def test_a_card_whose_level_was_not_raised_shows_no_line(
    effect: dict[str, Any] | None,
) -> None:
    assert await _read(_stored_request(effect, uuid.uuid4())) is None


@pytest.mark.parametrize("connector_id", [_CONNECTOR, TARGETS_REGISTRY_CONNECTOR_ID])
async def test_a_raised_card_with_no_record_shows_no_line(connector_id: str) -> None:
    """Nothing is worked out from the levels or the connector when the record is missing."""
    raised = {"safety_level": "destructive", "registered_level": "dangerous"}
    request = _stored_request(raised, None)
    request.connector_id = connector_id

    assert raised_line(request) is None
    assert await _read(request) is None
    assert project_request_to_view(request)["level_raised"] is None


def test_each_reason_of_the_task_has_its_line() -> None:
    assert RAISED_LINES["high_risk_target"] == _HIGH_RISK_LINE
    assert RAISED_LINES["inside_meho"] == _INSIDE_MEHO_LINE
    assert RAISED_LINES["cannot_be_undone"] == _NO_UNDO_LINE


# ---------------------------------------------------------------------------
# A call that the mark raises
# ---------------------------------------------------------------------------


async def test_a_call_raised_by_the_mark_waits_for_an_admin_and_the_card_says_why() -> None:
    await _register_rights_change()
    target_id = await seed_target("risk-box-01", product="riskbox", version="1.x")
    await _mark(target_id)
    args = {"connector_id": _CONNECTOR, "op_id": _OP, "target": "risk-box-01", "params": {}}

    call = await call_operation(_person("p-asker"), args)

    # The operation has no preview, and the raised call waits all the same.
    assert has_blast_radius_preview(_OP) is False
    assert call["status"] == "awaiting_approval", call
    request = await _request(call["extras"]["approval_request_id"])
    assert request.proposed_effect is not None
    assert request.proposed_effect["safety_level"] == "destructive"
    assert request.proposed_effect["registered_level"] == "dangerous"
    assert (await _card(request))["level_raised"] == _HIGH_RISK_LINE
    assert "high_risk_target" in await _wait_reason(request)

    async with get_sessionmaker()() as session:
        with pytest.raises(ApprovalGroupForbiddenError):
            await approve_request(
                session, request.id, operator=_person("p-op", TenantRole.OPERATOR, web=True)
            )
        await session.rollback()
    admin = _person("p-admin", web=True)
    async with get_sessionmaker()() as session:
        approved = await approve_request(session, request.id, operator=admin)
        await session.commit()
    result = await resume_dispatch_after_approval(operator=admin, request=approved)
    assert result.status == "ok", result


async def test_the_same_call_on_a_plain_target_shows_no_line() -> None:
    await _register_rights_change()
    await seed_target("plain-box-01", product="riskbox", version="1.x")
    args = {"connector_id": _CONNECTOR, "op_id": _OP, "target": "plain-box-01", "params": {}}

    call = await call_operation(_person("p-asker"), args)

    assert call["status"] == "awaiting_approval", call
    request = await _request(call["extras"]["approval_request_id"])
    assert request.proposed_effect is not None
    assert request.proposed_effect["safety_level"] == "dangerous"
    assert (await _card(request))["level_raised"] is None
    assert "high_risk_target" not in await _wait_reason(request)


async def _what_else_is_affected(ctx: PreviewContext) -> dict[str, Any]:
    del ctx
    return {
        "action": _NO_UNDO_OP,
        BLAST_RADIUS_KEY: {
            "object": {"kind": "disk", "name": "disk-1"},
            "children": [],
            "irreversibility": "permanent",
        },
    }


async def test_a_call_raised_because_it_cannot_be_undone_says_that_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A plain target: the card must not say that the target is high risk."""
    # The test gets copies of the builder table and the mark set, so the
    # made-up operation is gone from both when the test ends.
    monkeypatch.setattr(_preview, "_PREVIEW_BUILDERS", dict(_preview._PREVIEW_BUILDERS))
    monkeypatch.setattr(_preview, "_BLAST_RADIUS_PREVIEWS", set(_preview._BLAST_RADIUS_PREVIEWS))
    register_preview_builder(_NO_UNDO_OP, _what_else_is_affected, blast_radius=True)
    await register_typed_operation(
        product="riskbox",
        version="1.x",
        impl_id="riskbox",
        op_id=_NO_UNDO_OP,
        handler=_handler,
        summary="Wipe a disk.",
        description="Wipes one disk of a made-up product.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="dangerous",
        requires_approval=False,
        effect="change",
        changes_rights=False,
        credential="none",
        caller_address=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        deletes=False,
        cannot_be_undone=True,
        embedding_service=_embedding(),
    )
    await seed_target("plain-box-02", product="riskbox", version="1.x")
    args = {
        "connector_id": _CONNECTOR,
        "op_id": _NO_UNDO_OP,
        "target": "plain-box-02",
        "params": {},
    }
    asker = _person("p-asker")

    preview = await preview_operation(asker, args)
    call = await call_operation(asker, {**args, "preview_hash": preview.get("preview_hash")})

    assert call["status"] == "awaiting_approval", call
    request = await _request(call["extras"]["approval_request_id"])
    assert request.proposed_effect is not None
    assert request.proposed_effect["safety_level"] == "destructive"
    assert request.proposed_effect["registered_level"] == "dangerous"
    assert "cannot_be_undone" in await _wait_reason(request)
    assert "high_risk_target" not in await _wait_reason(request)
    assert (await _card(request))["level_raised"] == _NO_UNDO_LINE


async def test_a_change_of_a_target_is_raised_because_it_works_inside_meho() -> None:
    await register_targets_update_operation(embedding_service=_embedding())
    target_id = await seed_target("edited-box-01", product="riskbox", version="1.x")
    agent = Operator(
        sub="agent:card",
        name=None,
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.AGENT,
    )
    await give_known_person(agent)

    call = await call_operation(
        agent,
        {
            "connector_id": TARGETS_REGISTRY_CONNECTOR_ID,
            "op_id": TARGETS_UPDATE_OP_ID,
            "params": {"target_id": str(target_id), "notes": "new note"},
        },
    )

    assert call["status"] == "awaiting_approval", call
    request = await _request(call["extras"]["approval_request_id"])
    assert (await _card(request))["level_raised"] == _INSIDE_MEHO_LINE
    assert "inside_meho" in await _wait_reason(request)


# ---------------------------------------------------------------------------
# A higher level that a tenant stored for the operation
# ---------------------------------------------------------------------------


async def _register_note_change() -> None:
    """A ``caution`` change of a made-up product that changes no rights."""
    await register_typed_operation(
        product="riskbox",
        version="1.x",
        impl_id="riskbox",
        op_id=_NOTE_OP,
        handler=_handler,
        summary="Set a note.",
        description="Sets the note of one box of a made-up product.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="caution",
        requires_approval=False,
        effect="change",
        changes_rights=False,
        credential="none",
        caller_address=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        deletes=False,
        cannot_be_undone=False,
        embedding_service=_embedding(),
    )


async def test_a_level_that_the_tenant_raised_shows_the_line_of_that_raise() -> None:
    await _register_note_change()
    await seed_target("plain-box-03", product="riskbox", version="1.x")
    args = {"connector_id": _CONNECTOR, "op_id": _NOTE_OP, "target": "plain-box-03", "params": {}}
    # The tenant's admin stores a higher level for the operation, as the console does.
    await ReviewService(_person("p-admin")).edit_op(
        _CONNECTOR, _NOTE_OP, tenant_id=TENANT, safety_level="dangerous"
    )

    call = await call_operation(_person("p-asker"), args)

    assert call["status"] == "awaiting_approval", call
    request = await _request(call["extras"]["approval_request_id"])
    assert request.proposed_effect is not None
    # The stored raise is in both levels of the card.
    assert request.proposed_effect["safety_level"] == "dangerous"
    assert request.proposed_effect["registered_level"] == "dangerous"
    assert "raised_by_tenant" in await _wait_reason(request)
    assert (await _card(request))["level_raised"] == _TENANT_LINE


def test_a_raise_by_the_installation_has_its_own_line() -> None:
    assert RAISED_LINES["raised_by_tenant"] == _TENANT_LINE
    assert RAISED_LINES["raised_by_install"] == (
        "Raised: this installation set a higher level for the operation"
    )
