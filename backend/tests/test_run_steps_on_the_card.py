# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A person approves a multi-step operation once, for the steps on its approval card.

A person approves a run of a made-up multi-step operation: an Admin at
``dangerous``, an Operator at ``caution`` (an Operator may not approve
another person's ``dangerous`` change).
The run declares four steps, one for each level. Then a service login runs
each step through the step gate
(:func:`~meho_backplane.operations.composite.enforce_subop_policy`) in that
approved run, and once as a child call
(:func:`~meho_backplane.operations.run_step_rules.run_step_wait_reason`,
the rule the dispatcher's child-call block asks):

* a step on the card up to the card's level goes ahead under the
  approval, when the one approve rule lets the person who approved approve
  the step's own level: an Operator's ``dangerous`` card covers a
  ``dangerous`` step, and with the stricter entry "``dangerous``: Platform
  Admin" an Admin's card does not;
* a ``dangerous`` step above an Operator's ``caution`` card waits for its
  own approval: an Operator's approval covers no rise above the card;
* a ``destructive`` step on the card does not run: it gets the refusal a
  ``destructive`` step with no bound preview gets;
* a step that is not on the card waits for its own approval, and its
  stored reason names the rule ``not_on_the_approval_card``;
* the waiting step's own request names the kind of caller and the rule.

A declared step with no stored row makes the whole operation
``destructive``, so its card is ``destructive``. A declared step that a
call raises to ``dangerous`` makes the whole operation ``dangerous``.

All names and values are made up.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    AuditLog,
    EndpointDescriptor,
    PermissionVerdict,
    TenantPolicy,
)
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import approve_request, create_pending_request
from meho_backplane.operations.approved_run_rights import bind_approved_run, card_steps_of
from meho_backplane.operations.call_level import call_level
from meho_backplane.operations.composite import approved_run_var, enforce_subop_policy
from meho_backplane.operations.run_step_rules import WAIT_REASON_PREFIX, run_step_wait_reason
from meho_backplane.policy.document import document_of, parse_policy_file
from meho_backplane.settings import get_settings
from tests._run_after_approval_helpers import as_the_asker
from tests._step_lists import declare_steps

_TENANT = uuid.UUID("00000000-0000-0000-0000-0000000079a1")
_CONNECTOR = "vault-1.x"
_RUN = "vault.composite.card_run"
_STEPS = {
    "safe": "vault.card.step_safe",
    "caution": "vault.card.step_caution",
    "dangerous": "vault.card.step_dangerous",
    "destructive": "vault.card.step_destructive",
}
_RIGHTS_STEP = "vault.card.member_add"
_OFF_CARD = "vault.offcard.step"
_NO_ROW_RUN = "vault.composite.card_run_no_row"
_NO_ROW_STEP = "vault.card.step_without_row"
_PARAMS = {"name": "demo"}


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    declare_steps(monkeypatch, _RUN, _CONNECTOR, (*_STEPS.values(), _RIGHTS_STEP))
    declare_steps(monkeypatch, _NO_ROW_RUN, _CONNECTOR, (_NO_ROW_STEP,))
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _person(sub: str, role: TenantRole) -> Operator:
    return Operator(
        sub=sub,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=role,
        principal_kind=PrincipalKind.USER,
        approver=True,
        web_session=True,
    )


def _service() -> Operator:
    return Operator(
        sub="service:card-runner",
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.SERVICE,
    )


#: The approver's role and the level on the run's approval card.
_APPROVERS = {
    "operator": (TenantRole.OPERATOR, "caution"),
    "admin": (TenantRole.TENANT_ADMIN, "dangerous"),
}


async def _approved_run(approver: str, level: str | None = None) -> ApprovalRequest:
    """A run of :data:`_RUN` that a person approved at the card level of :data:`_APPROVERS`.

    A real request and a real decision. *level* is another card level.
    """
    card = level or _APPROVERS[approver][1]
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=_person("card-requester", TenantRole.OPERATOR),
            connector_id=_CONNECTOR,
            op_id=_RUN,
            target=None,
            params=_PARAMS,
            params_hash=compute_params_hash(_PARAMS),
            proposed_effect={
                "safety_level": card,
                "registered_level": card,
            },
        )
        await session.commit()
        request_id = request.id
    async with get_sessionmaker()() as session:
        await approve_request(
            session,
            request_id,
            operator=_person(f"card-approver-{approver}", _APPROVERS[approver][0]),
            params=_PARAMS,
        )
        await session.commit()
        found = await session.get(ApprovalRequest, request_id)
    assert found is not None
    assert found.status == "approved"
    return found


async def _step(run: ApprovalRequest, op_id: str, level: str) -> Any:
    """Run *op_id* at *level* as a step of the approved *run*, through the step gate."""
    token = approved_run_var.set(True)
    try:
        with bind_approved_run(run):
            return await as_the_asker(
                enforce_subop_policy,
                operator=_service(),
                connector_id=_CONNECTOR,
                op_id=op_id,
                safety_level=level,
                requires_approval=False,
                target=None,
                params={"step": op_id},
            )
    finally:
        approved_run_var.reset(token)


async def _own_request(op_id: str) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        found = (
            await session.execute(select(ApprovalRequest).where(ApprovalRequest.op_id == op_id))
        ).scalar_one()
    return found


async def _assert_waits_with_rule(op_id: str, rule: str) -> None:
    """The step's own request: the service login asked, and its audit row names the rule."""
    own = await _own_request(op_id)
    assert own.status == "pending"
    assert own.principal_kind == PrincipalKind.SERVICE.value
    assert own.request_audit_id is not None
    async with get_sessionmaker()() as session:
        row = await session.get(AuditLog, own.request_audit_id)
    assert row is not None
    assert row.path == "approval.request"
    assert row.payload["wait_reason"] == f"{WAIT_REASON_PREFIX} ({rule})"


async def _store_row(op_id: str, level: str, *, changes_rights: bool = False) -> None:
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            EndpointDescriptor(
                tenant_id=None,
                product="vault",
                version="1.x",
                impl_id="vault",
                op_id=op_id,
                source_kind="typed",
                summary="A declared step.",
                description="A declared step of a made-up multi-step operation.",
                parameter_schema={"type": "object"},
                safety_level=level,
                requires_approval=False,
                is_enabled=True,
                changes_rights=changes_rights,
            )
        )


# ---------------------------------------------------------------------------
# The grid: each level of a step on the card, for an Operator and an Admin
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("approver", "level"),
    [
        ("operator", "safe"),
        ("operator", "caution"),
        ("admin", "safe"),
        ("admin", "caution"),
        ("admin", "dangerous"),
    ],
)
async def test_a_step_on_the_card_up_to_its_level_goes_ahead(approver: str, level: str) -> None:
    run = await _approved_run(approver)
    # The step's stored row, as an install has one: without it the step gate
    # counts the step at least ``dangerous`` (#7998).
    await _store_row(_STEPS[level], level)

    result = await _step(run, _STEPS[level], level)

    assert result is None
    async with get_sessionmaker()() as session:
        stored = (await session.execute(select(ApprovalRequest))).scalars().all()
    assert [row.id for row in stored] == [run.id]


async def test_a_dangerous_step_above_an_operator_s_card_waits() -> None:
    run = await _approved_run("operator")

    result = await _step(run, _STEPS["dangerous"], "dangerous")

    assert result is not None
    assert result.status == "awaiting_approval"
    await _assert_waits_with_rule(_STEPS["dangerous"], "level_above_the_approval")


async def test_a_dangerous_step_on_an_operator_s_dangerous_card_goes_ahead() -> None:
    """The one approve rule lets an Operator approve another person's ``dangerous`` change."""
    run = await _approved_run("operator", "dangerous")

    result = await _step(run, _STEPS["dangerous"], "dangerous")

    assert result is None


async def test_a_stricter_entry_makes_a_step_on_an_admin_s_card_wait() -> None:
    """The stored entry "``dangerous``: Platform Admin": an Admin may not approve the step."""
    parsed = parse_policy_file(
        b"policy: v1\napprovals:\n  levels:\n    dangerous: Platform Admin\n"
    )
    assert parsed.model is not None, parsed.mistakes
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            TenantPolicy(tenant_id=_TENANT, document=document_of(parsed.model), set_by_sub="a")
        )
    run = await _approved_run("admin", "caution")

    result = await _step(run, _STEPS["dangerous"], "dangerous")

    assert result is not None
    assert result.status == "awaiting_approval"
    await _assert_waits_with_rule(_STEPS["dangerous"], "approver_may_not_approve_step_level")


@pytest.mark.parametrize("approver", list(_APPROVERS))
async def test_a_destructive_step_on_the_card_does_not_run(approver: str) -> None:
    run = await _approved_run(approver)

    result = await _step(run, _STEPS["destructive"], "destructive")

    assert result is not None
    assert result.status == "denied"
    async with get_sessionmaker()() as session:
        denied = (
            (await session.execute(select(AuditLog).where(AuditLog.path == _STEPS["destructive"])))
            .scalars()
            .all()
        )
    assert [row.operator_sub for row in denied] == [_service().sub]
    assert denied[0].policy_rule == "model:destructive_waits"


# ---------------------------------------------------------------------------
# On the card or not
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("approver", list(_APPROVERS))
async def test_a_step_not_on_the_card_waits_for_its_own_approval(approver: str) -> None:
    run = await _approved_run(approver)

    result = await _step(run, _OFF_CARD, "caution")

    assert result is not None
    assert result.status == "awaiting_approval"
    await _assert_waits_with_rule(_OFF_CARD, "not_on_the_approval_card")


# ---------------------------------------------------------------------------
# The child-call block asks the same rule
# ---------------------------------------------------------------------------


def _child_row(op_id: str, level: str) -> EndpointDescriptor:
    return EndpointDescriptor(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=op_id,
        source_kind="typed",
        safety_level=level,
        requires_approval=False,
        parameter_schema={},
    )


@pytest.mark.parametrize(
    ("op_id", "level", "why"),
    [
        (_STEPS["caution"], "caution", None),
        (_STEPS["dangerous"], "dangerous", None),
        (_STEPS["destructive"], "destructive", "floor:destructive_waits"),
        (_OFF_CARD, "caution", "not_on_the_approval_card"),
    ],
)
async def test_a_waiting_child_call_asks_the_same_rule(
    op_id: str, level: str, why: str | None
) -> None:
    run = await _approved_run("admin")

    with bind_approved_run(run):
        answer = await run_step_wait_reason(
            PermissionVerdict.NEEDS_APPROVAL,
            None,
            [_child_row(op_id, level)],
            _service(),
            target=None,
            connector_id=_CONNECTOR,
            params={},
        )

    assert answer == (None if why is None else f"{WAIT_REASON_PREFIX} ({why})")


async def test_with_no_bound_approval_no_step_is_covered() -> None:
    answer = await run_step_wait_reason(
        PermissionVerdict.NEEDS_APPROVAL,
        None,
        [_child_row(_STEPS["caution"], "caution")],
        _service(),
        target=None,
        connector_id=_CONNECTOR,
        params={},
    )

    assert answer == f"{WAIT_REASON_PREFIX} (no_approval_of_the_run)"


# ---------------------------------------------------------------------------
# A declared step with no stored row
# ---------------------------------------------------------------------------


async def test_a_declared_step_with_no_stored_row_makes_the_operation_destructive() -> None:
    run_row = _child_row(_NO_ROW_RUN, "safe")
    run_row.source_kind = "composite"

    level = await call_level(_TENANT, run_row, None, machine=True)

    assert level.level == "destructive"


async def test_a_declared_step_raised_when_called_raises_the_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ``caution`` step with the approval flag and an open row is ``dangerous`` when called."""
    raised_run = "vault.composite.card_run_raised"
    declare_steps(monkeypatch, raised_run, _CONNECTOR, (_STEPS["caution"],))
    step = _child_row(_STEPS["caution"], "caution")
    step.tenant_id = None
    step.requires_approval = True
    step.summary = step.description = "A declared step."
    async with get_sessionmaker()() as session, session.begin():
        session.add(step)
    run_row = _child_row(raised_run, "caution")
    run_row.source_kind = "composite"

    run_level = await call_level(_TENANT, run_row, None, machine=True)
    step_level = await call_level(_TENANT, step, None, machine=True)

    assert step_level.level == "dangerous"
    assert run_level.level == "dangerous"
    assert "step_raised_when_called" in run_level.reasons


async def test_a_listed_child_raised_by_its_own_steps_is_checked_at_its_level_in_force(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The child is declared ``caution``; its own declared step makes it ``dangerous``.

    An Operator approved the ``dangerous`` card; the stored entry "``dangerous``:
    Admin" then holds, so the approve rule does not let the Operator approve
    the child at its level in force.
    """
    inner = "vault.card.inner_step"
    declare_steps(monkeypatch, _STEPS["caution"], _CONNECTOR, (inner,))
    await _store_row(_STEPS["caution"], "caution")
    await _store_row(inner, "dangerous")
    run = await _approved_run("operator", "dangerous")
    parsed = parse_policy_file(b"policy: v1\napprovals:\n  levels:\n    dangerous: Admin\n")
    assert parsed.model is not None, parsed.mistakes
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            TenantPolicy(tenant_id=_TENANT, document=document_of(parsed.model), set_by_sub="a")
        )

    result = await _step(run, _STEPS["caution"], "caution")

    assert result is not None
    assert result.status == "awaiting_approval"
    await _assert_waits_with_rule(_STEPS["caution"], "approver_may_not_approve_step_level")


def test_the_card_lists_a_step_once_for_each_connector(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two nested operations declare the same step on two connectors: both are on the card."""
    declare_steps(
        monkeypatch, "vault.composite.nest", "hub-1.x", ("vault.nest.one", "vault.nest.two")
    )
    declare_steps(monkeypatch, "vault.nest.one", "one-1.x", ("vault.nest.step",))
    declare_steps(monkeypatch, "vault.nest.two", "two-1.x", ("vault.nest.step",))

    steps = card_steps_of("vault.composite.nest", "hub-1.x")

    assert ["one-1.x", "vault.nest.step"] in steps
    assert ["two-1.x", "vault.nest.step"] in steps
