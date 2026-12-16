# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A run approval is approved by a person whom the one approve rule allows.

The rule is asked for the highest level in force of the list's entries.
An entry that names a target is checked with that target, so its "high
risk" mark counts: when the request is asked for, when a person approves
it, and on the approval card, which says which calls still wait for their
own approval. The same rule decides who may turn down a pending list.
"""

from __future__ import annotations

import pytest
from sqlalchemy import delete, update

from meho_backplane.auth.operator import PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, Target, TenantPolicy
from meho_backplane.operations.run_approval_notes import target_gone_note
from meho_backplane.operations.run_approval_schemas import RunApprovalCreate, RunApprovalEntry
from meho_backplane.operations.run_approvals import (
    RunApprovalGroupError,
    RunApprovalService,
    RunApprovalValidationError,
)
from meho_backplane.policy.document import document_of, parse_policy_file
from tests._confirmed_facts import confirmed_facts
from tests.test_run_approvals import (
    _CONNECTOR,
    _DANGEROUS_OP,
    _RUN,
    _TENANT_A,
    _descriptors,
    _known_person_behind,
    _operator,
    _person,
    _settings_env,
    _target,
)

__all__ = ["_descriptors", "_known_person_behind", "_settings_env"]

_RAISED_OP = "POST:/vcenter/certificate-store"


async def _seed_raised_op() -> None:
    """A ``dangerous`` change that stores a credential: a high-risk target raises it to destructive.

    It declares no change of rights: an imported change of rights is
    ``destructive`` on every target.
    """
    async with get_sessionmaker()() as session:
        session.add(
            EndpointDescriptor(
                product="vmware",
                version="9.0",
                impl_id="vmware-rest",
                op_id=_RAISED_OP,
                method="POST",
                source_kind="ingested",
                safety_level="dangerous",
                requires_approval=False,
                parameter_schema={},
                tenant_id=None,
                op_class="credential_write",
                **confirmed_facts("POST"),
            )
        )
        await session.commit()


async def _mark_high_risk(target: Target) -> None:
    async with get_sessionmaker()() as session:
        await session.execute(
            update(Target)
            .where(Target.id == target.id)
            .values(high_risk=True, high_risk_source="admin")
        )
        await session.commit()


async def _store_tenant_policy(text: str) -> None:
    parsed = parse_policy_file(text.encode())
    model = parsed.model
    assert model is not None, parsed.mistakes
    async with get_sessionmaker()() as session:
        session.add(TenantPolicy(tenant_id=_TENANT_A, document=document_of(model), set_by_sub="a"))
        await session.commit()


def _ask(*entries: RunApprovalEntry) -> RunApprovalCreate:
    return RunApprovalCreate(work_ref=_RUN, entries=list(entries), reason="one run")


@pytest.mark.asyncio
async def test_an_operator_approves_a_run_with_a_dangerous_entry() -> None:
    service = RunApprovalService()
    entry = RunApprovalEntry(connector_id=_CONNECTOR, op_id=_DANGEROUS_OP)
    read = await service.request(_operator(), _ask(entry))
    approved = await service.approve(_person(), read.id)
    assert approved.status == "approved"


@pytest.mark.asyncio
async def test_a_run_whose_target_now_makes_an_entry_destructive_needs_an_admin() -> None:
    await _seed_raised_op()
    target = await _target("rights-box-01")
    service = RunApprovalService()
    entry = RunApprovalEntry(connector_id=_CONNECTOR, op_id=_RAISED_OP, target_id=target.id)
    read = await service.request(_operator(), _ask(entry))
    await _mark_high_risk(target)
    with pytest.raises(RunApprovalGroupError) as refused:
        await service.approve(_person(), read.id)
    assert "destructive" in refused.value.message
    assert "Only an Admin or a Platform Admin may approve it" in refused.value.message
    admin = _operator(sub="admin-approver", kind=PrincipalKind.USER, role=TenantRole.TENANT_ADMIN)
    approved = await service.approve(admin, read.id)
    assert approved.status == "approved"


@pytest.mark.asyncio
async def test_the_card_names_the_call_that_its_target_makes_destructive() -> None:
    """Before and after the Admin approves, the card says the call still waits for a person."""
    await _seed_raised_op()
    target = await _target("rights-box-04")
    service = RunApprovalService()
    entry = RunApprovalEntry(connector_id=_CONNECTOR, op_id=_RAISED_OP, target_id=target.id)
    read = await service.request(_operator(), _ask(entry))
    assert read.entries_that_wait == []
    await _mark_high_risk(target)

    before = await service.get(read.tenant_id, read.id)
    assert before.status == "pending"
    assert [note.op_id for note in before.entries_that_wait or []] == [_RAISED_OP]
    assert "destructive" in (before.entries_that_wait or [])[0].reason

    admin = _operator(sub="admin-approver", kind=PrincipalKind.USER, role=TenantRole.TENANT_ADMIN)
    approved = await service.approve(admin, read.id)
    assert approved.status == "approved"
    assert [note.op_id for note in approved.entries_that_wait or []] == [_RAISED_OP]

    after = await service.get(read.tenant_id, read.id)
    assert after.status == "approved"
    assert [note.entry for note in after.entries_that_wait or []] == [0]
    assert "destructive" in (after.entries_that_wait or [])[0].reason


_OPEN_RIGHTS_OP = "POST:/vcenter/vm/{vm}/permissions-open"


@pytest.mark.asyncio
async def test_the_card_names_a_call_that_leaves_out_a_fact_and_its_target_raises() -> None:
    """An entry that leaves out a fact is checked at its level in force on its target too."""
    async with get_sessionmaker()() as session:
        session.add(
            EndpointDescriptor(
                product="vmware",
                version="9.0",
                impl_id="vmware-rest",
                op_id=_OPEN_RIGHTS_OP,
                method="POST",
                source_kind="typed",
                safety_level="caution",
                requires_approval=True,
                parameter_schema={},
                tenant_id=None,
                **{**confirmed_facts("POST"), "changes_rights": None},
            )
        )
        await session.commit()
    target = await _target("rights-box-05")
    service = RunApprovalService()
    entry = RunApprovalEntry(connector_id=_CONNECTOR, op_id=_OPEN_RIGHTS_OP, target_id=target.id)
    read = await service.request(_operator(), _ask(entry))
    await _mark_high_risk(target)

    after = await service.get(read.tenant_id, read.id)

    assert [note.op_id for note in after.entries_that_wait or []] == [_OPEN_RIGHTS_OP]
    assert "destructive" in (after.entries_that_wait or [])[0].reason


@pytest.mark.asyncio
async def test_an_operator_may_not_turn_down_a_pending_run_that_needs_an_admin() -> None:
    await _seed_raised_op()
    target = await _target("rights-box-05")
    service = RunApprovalService()
    entry = RunApprovalEntry(connector_id=_CONNECTOR, op_id=_RAISED_OP, target_id=target.id)
    read = await service.request(_operator(), _ask(entry))
    await _mark_high_risk(target)

    with pytest.raises(RunApprovalGroupError) as refused:
        await service.revoke(_person(), read.id, "not now")

    assert "You cannot turn down this destructive change" in refused.value.message
    assert (
        "Only an Admin or a Platform Admin may approve it or turn it down" in refused.value.message
    )
    assert (await service.get(read.tenant_id, read.id)).status == "pending"

    admin = _operator(sub="admin-approver", kind=PrincipalKind.USER, role=TenantRole.TENANT_ADMIN)
    turned_down = await service.revoke(admin, read.id, "not now")
    assert turned_down.status == "revoked"


@pytest.mark.asyncio
async def test_a_stricter_level_entry_decides_who_may_turn_down_a_pending_run() -> None:
    await _store_tenant_policy("policy: v1\napprovals:\n  levels:\n    dangerous: Admin\n")
    service = RunApprovalService()
    entry = RunApprovalEntry(connector_id=_CONNECTOR, op_id=_DANGEROUS_OP)
    read = await service.request(_operator(), _ask(entry))

    with pytest.raises(RunApprovalGroupError, match="approve:stricter_level"):
        await service.revoke(_person(), read.id, None)

    assert (await service.get(read.tenant_id, read.id)).status == "pending"


@pytest.mark.asyncio
async def test_a_pending_run_whose_target_is_gone_is_turned_down_with_the_destructive_role() -> (
    None
):
    """MEHO cannot work out the level of the entry, so it counts as ``destructive``."""
    await _seed_raised_op()
    target = await _target("rights-box-06")
    service = RunApprovalService()
    entry = RunApprovalEntry(connector_id=_CONNECTOR, op_id=_RAISED_OP, target_id=target.id)
    read = await service.request(_operator(), _ask(entry))
    async with get_sessionmaker()() as session:
        await session.execute(delete(Target).where(Target.id == target.id))
        await session.commit()

    with pytest.raises(RunApprovalGroupError, match="You cannot turn down this destructive"):
        await service.revoke(_person(), read.id, None)
    assert (await service.get(read.tenant_id, read.id)).status == "pending"

    admin = _operator(sub="admin-approver", kind=PrincipalKind.USER, role=TenantRole.TENANT_ADMIN)
    assert (await service.revoke(admin, read.id, None)).status == "revoked"


@pytest.mark.asyncio
async def test_the_card_says_that_a_named_target_is_gone_and_the_list_cannot_be_approved() -> None:
    """The note is not worked out as if the entry named no target; the approve refuses the list."""
    await _seed_raised_op()
    target = await _target("rights-box-07")
    service = RunApprovalService()
    entry = RunApprovalEntry(connector_id=_CONNECTOR, op_id=_RAISED_OP, target_id=target.id)
    read = await service.request(_operator(), _ask(entry))
    assert read.entries_that_wait == []
    async with get_sessionmaker()() as session:
        await session.execute(delete(Target).where(Target.id == target.id))
        await session.commit()

    shown = await service.get(read.tenant_id, read.id)

    (note,) = shown.entries_that_wait or []
    assert (note.entry, note.op_id) == (0, _RAISED_OP)
    assert note.reason == target_gone_note(target.id)
    assert f"target {target.id} was not found in this tenant: it is gone" in note.reason
    assert "This list cannot be approved" in note.reason
    admin = _operator(sub="admin-approver", kind=PrincipalKind.USER, role=TenantRole.TENANT_ADMIN)
    with pytest.raises(RunApprovalValidationError, match="was not found in this tenant"):
        await service.approve(admin, read.id)
    assert (await service.get(read.tenant_id, read.id)).status == "pending"


@pytest.mark.asyncio
async def test_an_operator_turns_down_a_pending_run_they_may_approve() -> None:
    service = RunApprovalService()
    entry = RunApprovalEntry(connector_id=_CONNECTOR, op_id=_DANGEROUS_OP)
    read = await service.request(_operator(), _ask(entry))
    turned_down = await service.revoke(_person(), read.id, "not now")
    assert turned_down.status == "revoked"


@pytest.mark.asyncio
async def test_a_request_listing_a_call_destructive_on_its_named_target_is_refused() -> None:
    await _seed_raised_op()
    target = await _target("rights-box-02")
    await _mark_high_risk(target)
    entry = RunApprovalEntry(connector_id=_CONNECTOR, op_id=_RAISED_OP, target_id=target.id)
    with pytest.raises(RunApprovalValidationError, match="destructive on this target"):
        await RunApprovalService().request(_operator(), _ask(entry))


@pytest.mark.asyncio
async def test_the_same_entry_without_the_mark_can_be_asked_for() -> None:
    await _seed_raised_op()
    target = await _target("rights-box-03")
    entry = RunApprovalEntry(connector_id=_CONNECTOR, op_id=_RAISED_OP, target_id=target.id)
    read = await RunApprovalService().request(_operator(), _ask(entry))
    assert read.status == "pending"
