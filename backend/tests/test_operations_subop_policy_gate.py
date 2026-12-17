# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for :func:`meho_backplane.operations.composite.enforce_subop_policy`.

Task #2254 (Initiative #2249, Goal #2247). The seam re-applies the
dispatcher's policy/approval gate around a direct-session write sub-op so
a write composite that has migrated off ``dispatch_child`` keeps property
3 of #508's four guarantees — a now-internal write sub-op that is itself
approval-gated still queues for approval instead of executing.

Coverage
--------

* **queues on needs-approval** -- a ``requires_approval`` sub-op routed
  through the seam writes a durable pending :class:`ApprovalRequest` and
  returns an ``awaiting_approval`` result (the hard acceptance gate).
* **proceeds on auto-execute** -- a ``safe`` / non-approval sub-op
  returns ``None`` so the handler runs its direct session call.
* **denies without lowering governance** -- a ``dangerous`` sub-op with
  no grant (agent principal) returns ``denied``; the write never runs.
* **two-world purity** -- the seam never persists an
  :class:`EndpointDescriptor` row for the synthetic sub-op descriptor.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AgentPermission,
    ApprovalRequest,
    ApprovalRequestStatus,
    EndpointDescriptor,
)
from meho_backplane.operations._preview import approved_preview
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    ResumeRequester,
    composite_resume_binding,
    resume_requester_var,
)
from meho_backplane.operations.composite import (
    CompositeResumeState,
    approved_run_var,
    composite_dispatch_var,
    composite_resume_scope_var,
    composite_resume_state,
    composite_resume_state_var,
    composite_resume_var,
    enforce_subop_policy,
)
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything
from tests._composite_wait_audit_helpers import store_step_rows
from tests._run_after_approval_helpers import as_the_asker

_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-0000000024a4")
_CONNECTOR_ID = "vmware-rest-9.0"
_SUB_OP_ID = "POST:/vcenter/vm"
# Flat VM.CreateSpec params, as the write composite now passes them to the gate
# (top-level /api body shape, #2973) -- the gate records these verbatim onto the
# ApprovalRequest, so the sample mirrors a real dispatch.
_SUB_PARAMS = {"name": "vm-under-test", "guest_OS": "OTHER"}


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` requires."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    """Open a session against the autouse-migrated SQLite engine."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        yield s


def _operator(
    *,
    principal_kind: PrincipalKind = PrincipalKind.USER,
    role: TenantRole = TenantRole.OPERATOR,
) -> Operator:
    return Operator(
        sub="ops-operator-sub",
        name="Ops Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_ID,
        tenant_role=role,
        principal_kind=principal_kind,
    )


async def _store_safe_read() -> None:
    """Store the ``safe`` row of the read step, as an install has one.

    The step gate counts a step with no stored row at least ``dangerous`` (#7998).
    """
    await store_step_rows(_CONNECTOR_ID, ("GET:/vcenter/vm",), level="safe")


@pytest.mark.asyncio
async def test_gated_subop_queues_for_approval(session: AsyncSession) -> None:
    """A ``requires_approval`` write sub-op queues instead of executing.

    The hard acceptance gate for #2254: an approval-gated sub-op called
    via the direct-session seam produces a durable pending
    :class:`ApprovalRequest` and returns ``awaiting_approval`` — the
    handler returns that verbatim, so no write happens.
    """
    result = await as_the_asker(
        enforce_subop_policy,
        operator=_operator(),
        connector_id=_CONNECTOR_ID,
        op_id=_SUB_OP_ID,
        safety_level="dangerous",
        requires_approval=True,
        target=None,
        params=_SUB_PARAMS,
    )

    # The seam signalled "do not execute" by returning a result.
    assert result is not None
    assert result.status == "awaiting_approval"
    assert result.op_id == _SUB_OP_ID
    request_id = uuid.UUID(result.extras["approval_request_id"])

    # A durable pending approval row was written for the sub-op.
    row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    assert row.op_id == _SUB_OP_ID
    assert row.connector_id == _CONNECTOR_ID
    assert row.status == ApprovalRequestStatus.PENDING.value
    assert row.params == _SUB_PARAMS
    assert row.principal_sub == "ops-operator-sub"
    # #294 (security review S06): the parked sub-op row carries its real
    # severity via ``proposed_effect`` -- before the fix the composite seam
    # supplied no ``proposed_effect`` and ``create_pending_request`` defaulted
    # to the identifier-only envelope (no ``safety_level``), silently disabling
    # the tier-keyed self-approval carve-out (#3290) and blanking the reviewer
    # severity (#1855). Stamped now via the dispatcher's shared
    # ``_build_proposed_effect``, exactly as a dispatcher-parked write.
    assert row.proposed_effect is not None
    assert row.proposed_effect["safety_level"] == "dangerous"


@pytest.mark.asyncio
async def test_safe_subop_auto_executes(session: AsyncSession) -> None:
    """A ``safe`` non-approval sub-op clears the gate (returns ``None``)."""
    await _store_safe_read()
    result = await as_the_asker(
        enforce_subop_policy,
        operator=_operator(),
        connector_id=_CONNECTOR_ID,
        op_id="GET:/vcenter/vm",
        safety_level="safe",
        requires_approval=False,
        target=None,
        params={"filter.names": ["vm-under-test"]},
    )
    assert result is None

    # No approval row was created for an auto-execute verdict.
    count = await session.scalar(select(func.count()).select_from(ApprovalRequest))
    assert count == 0


@pytest.mark.asyncio
async def test_dangerous_subop_is_refused_for_agent_without_grant(
    session: AsyncSession,
) -> None:
    """A ``dangerous`` sub-op of an agent with no grant is refused.

    An agent with no grant is refused on every level. The seam refuses the
    step with ``agent_no_grant``, so the write never runs and no approval
    request is written. With a grant the step waits for a person, see
    ``test_dangerous_subop_waits_outside_an_approved_run``.
    """
    result = await as_the_asker(
        enforce_subop_policy,
        operator=_operator(principal_kind=PrincipalKind.AGENT),
        connector_id=_CONNECTOR_ID,
        op_id="DELETE:/vcenter/vm/{vm}",
        safety_level="dangerous",
        requires_approval=False,
        target=None,
        params={"vm": "vm-42"},
    )
    assert result is not None
    assert result.status == "denied"
    assert result.extras["error_code"] == "agent_no_grant"
    assert result.op_id == "DELETE:/vcenter/vm/{vm}"

    count = await session.scalar(select(func.count()).select_from(ApprovalRequest))
    assert count == 0


async def _seed_needs_approval_grant(op_pattern: str) -> None:
    """Insert one ``needs-approval`` grant for the test operator's sub."""
    async with get_sessionmaker()() as s:
        s.add(
            AgentPermission(
                tenant_id=_TENANT_ID,
                principal_sub="ops-operator-sub",
                op_pattern=op_pattern,
                verdict="needs-approval",
                created_by_sub="admin",
            )
        )
        await s.commit()


@pytest.mark.asyncio
async def test_needs_approval_grant_parks_agent_but_not_user(session: AsyncSession) -> None:
    """A grant gates the agent-kind dispatch only; a user-kind one is untouched.

    Pins the ``principal_kind=agent``-only enforcement scope (#2489): a
    ``needs-approval`` grant on a ``safe`` op (whose no-grant default is
    ``auto-execute``) parks the **agent** principal's dispatch, but the
    identical grant has **zero** effect on a ``user`` principal's dispatch
    of the same op — the non-agent branch never loads an
    ``agent_permission`` row (G11.2-T3). If the grant leaked into the
    user branch, the user dispatch would park too and this test would
    fail — exactly the misdiagnosed "grant on my own sub does not gate me"
    dogfood report, held as a contract.
    """
    op_id = "GET:/vcenter/vm"
    await _store_safe_read()
    await _seed_needs_approval_grant(op_pattern="GET:/vcenter/*")

    # Agent-kind principal: the grant is consulted → the dispatch parks.
    agent_result = await as_the_asker(
        enforce_subop_policy,
        operator=_operator(principal_kind=PrincipalKind.AGENT),
        connector_id=_CONNECTOR_ID,
        op_id=op_id,
        safety_level="safe",
        requires_approval=False,
        target=None,
        params={"filter.names": ["vm-under-test"]},
    )
    assert agent_result is not None
    assert agent_result.status == "awaiting_approval"

    # User-kind principal: the grant is NOT consulted → the safe op
    # auto-executes (the seam returns None), and no approval row is written
    # for it.
    user_result = await as_the_asker(
        enforce_subop_policy,
        operator=_operator(principal_kind=PrincipalKind.USER),
        connector_id=_CONNECTOR_ID,
        op_id=op_id,
        safety_level="safe",
        requires_approval=False,
        target=None,
        params={"filter.names": ["vm-under-test"]},
    )
    assert user_result is None

    # Exactly one pending row — from the agent dispatch, never the user one.
    count = await session.scalar(select(func.count()).select_from(ApprovalRequest))
    assert count == 1


@pytest.mark.asyncio
async def test_seam_persists_no_descriptor_row(session: AsyncSession) -> None:
    """The synthetic sub-op descriptor is never written to the catalog.

    Two-world purity (Goal #2247): the in-memory descriptor exists only
    to feed ``policy_gate`` the sub-op's declared governance; it must not
    land as an ``endpoint_descriptor`` row.
    """
    before = await session.scalar(select(func.count()).select_from(EndpointDescriptor))
    await as_the_asker(
        enforce_subop_policy,
        operator=_operator(),
        connector_id=_CONNECTOR_ID,
        op_id=_SUB_OP_ID,
        safety_level="dangerous",
        requires_approval=True,
        target=None,
        params=_SUB_PARAMS,
    )
    after = await session.scalar(select(func.count()).select_from(EndpointDescriptor))
    assert after == before


# ===========================================================================
# #3351 — composite sub-op park records its parent + resume clears it
# ===========================================================================


@pytest.mark.asyncio
async def test_subop_park_captures_parent_composite_for_resume(
    session: AsyncSession,
) -> None:
    """A parked sub-op records its parent composite on ``resume_parent`` (#3351).

    The sub-op's own ``op_id`` + identity-only gate params are not a
    dispatchable descriptor call, so the park stores the composite to
    re-enter on resume — read from ``composite_dispatch_var``, the seam
    ``dispatch_composite`` binds for the handler body.
    """
    parent_op_id = "vmware.composite.vm.create"
    parent_params = {"folder_name": "prod", "name": "web-01", "guest_os": "UBUNTU_64"}
    token = composite_dispatch_var.set((parent_op_id, parent_params))
    try:
        result = await as_the_asker(
            enforce_subop_policy,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_SUB_OP_ID,
            safety_level="dangerous",
            requires_approval=True,
            target=None,
            params=_SUB_PARAMS,
        )
    finally:
        composite_dispatch_var.reset(token)

    assert result is not None
    assert result.status == "awaiting_approval"
    request_id = uuid.UUID(result.extras["approval_request_id"])
    row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    # The parent composite is captured verbatim so the resume re-enters it.
    assert row.resume_parent == {"op_id": parent_op_id, "params": parent_params, "target": None}


@pytest.mark.asyncio
async def test_subop_resume_var_clears_matching_gate(session: AsyncSession) -> None:
    """The approved sub-op auto-executes on resume instead of re-parking (#3351).

    ``composite_resume_var`` carries the approved sub-op's ``(op_id,
    params_hash)``. When the current sub-op matches, the gate clears
    (returns ``None``) — reproducing the approved step on the direct seam —
    *before* ``policy_gate`` runs, so even a would-park request executes and
    no second :class:`ApprovalRequest` is written.
    """
    before = await session.scalar(select(func.count()).select_from(ApprovalRequest))
    token = composite_resume_var.set((_SUB_OP_ID, compute_params_hash(_SUB_PARAMS)))
    try:
        result = await as_the_asker(
            enforce_subop_policy,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_SUB_OP_ID,
            safety_level="dangerous",
            requires_approval=True,
            target=None,
            params=_SUB_PARAMS,
        )
        # The var is consumed on the match, so a later identical sub-op re-gates.
        assert composite_resume_var.get() is None
    finally:
        composite_resume_var.reset(token)

    # Cleared → the handler proceeds with its direct call; nothing parked.
    assert result is None
    after = await session.scalar(select(func.count()).select_from(ApprovalRequest))
    assert after == before


@pytest.mark.asyncio
async def test_subop_resume_var_ignores_non_matching_subop(
    session: AsyncSession,
) -> None:
    """``composite_resume_var`` clears only the exact approved sub-op (#3351).

    In isolation (no resume *scope* active, so the multi-gate guard is not
    engaged) the clear pins to the exact ``(op_id, params_hash)``: a sub-op
    that does not match falls through to the normal gate and parks, and the
    var is left intact for the sub-op it does match. Inside a real resume
    ``composite_resume_scope_var`` is also set, and a second governed sub-op
    reaching this park waits again — see
    ``test_second_waiting_step_during_a_resume_waits_again``.
    """
    token = composite_resume_var.set(("POST:/vcenter/vm/{vm}/power?action=start", "deadbeef"))
    try:
        result = await as_the_asker(
            enforce_subop_policy,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_SUB_OP_ID,
            safety_level="dangerous",
            requires_approval=True,
            target=None,
            params=_SUB_PARAMS,
        )
        # The non-matching var is left intact for the sub-op it does match.
        assert composite_resume_var.get() == (
            "POST:/vcenter/vm/{vm}/power?action=start",
            "deadbeef",
        )
    finally:
        composite_resume_var.reset(token)

    assert result is not None
    assert result.status == "awaiting_approval"


@pytest.mark.asyncio
async def test_second_waiting_step_during_a_resume_waits_again(session: AsyncSession) -> None:
    """A second step that needs its own approval waits again during a resume.

    ``composite_resume_scope_var`` stays set for the whole re-entry, and the
    approved sub-op already cleared. A later ``requires_approval`` sub-op
    parks a second request instead of stopping the run. The steps this run
    already did are stored with that request, so its own resume does not
    send them again (``test_operations_composite_steps_resume.py``).
    """
    approved = ("POST:/vcenter/vm/{vm}/power?action=start", "approvedhash")
    before = await session.scalar(select(func.count()).select_from(ApprovalRequest))
    dispatch_token = composite_dispatch_var.set(("vmware.composite.vm.create", {"name": "vm-x"}))
    scope_token = composite_resume_scope_var.set(approved)
    # The approved sub-op already cleared and consumed ``composite_resume_var``.
    resume_token = composite_resume_var.set(None)
    try:
        result = await as_the_asker(
            enforce_subop_policy,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_SUB_OP_ID,
            safety_level="dangerous",
            requires_approval=True,
            target=None,
            params=_SUB_PARAMS,
        )
    finally:
        composite_resume_var.reset(resume_token)
        composite_resume_scope_var.reset(scope_token)
        composite_dispatch_var.reset(dispatch_token)

    assert result is not None
    assert result.status == "awaiting_approval"
    after = await session.scalar(select(func.count()).select_from(ApprovalRequest))
    assert after == (before or 0) + 1


# ===========================================================================
# #4217 — a step after the main change continues where it stopped. The
# relaxed multi-gate guard and the two checks that keep it safe.
# ===========================================================================

_PARENT_OP_ID = "vmware.composite.vm.deploy_from_library"
_PARENT_PARAMS = {"library_item": "li-1", "name": "web-01", "resource_pool": "rp-1"}
_RENAME_OP_ID = "POST:/VirtualMachine/{moId}/Rename_Task"
_RENAME_PARAMS = {"moId": "vm-1", "body": {"newName": "web-01"}}
_SAVED_STATE = {"deploy_name": "web-01-meho-x", "deployed": {"vm_id": "vm-1", "step": "rename"}}


async def _approval_count(session: AsyncSession) -> int:
    return int(await session.scalar(select(func.count()).select_from(ApprovalRequest)) or 0)


@pytest.mark.asyncio
async def test_after_main_effect_park_saves_its_state_on_the_row(session: AsyncSession) -> None:
    """The park stores the saved state and the ``after_main_effect`` mark (#4217)."""
    token = composite_dispatch_var.set((_PARENT_OP_ID, _PARENT_PARAMS))
    try:
        result = await as_the_asker(
            enforce_subop_policy,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_RENAME_OP_ID,
            safety_level="dangerous",
            requires_approval=True,
            target=None,
            params=_RENAME_PARAMS,
            resume_state=_SAVED_STATE,
            after_main_effect=True,
        )
    finally:
        composite_dispatch_var.reset(token)

    assert result is not None
    assert result.status == "awaiting_approval"
    row = await session.get(ApprovalRequest, uuid.UUID(result.extras["approval_request_id"]))
    assert row is not None
    assert row.resume_parent == {
        "op_id": _PARENT_OP_ID,
        "params": _PARENT_PARAMS,
        "state": _SAVED_STATE,
        "after_main_effect": True,
        "target": None,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("during_resume", [False, True])
async def test_after_main_effect_without_saved_state_is_refused(
    session: AsyncSession, during_resume: bool
) -> None:
    """A step marked ``after_main_effect`` that saved no state never runs or waits (#4217).

    Its approval could only re-run the composite from the start and repeat
    the earlier writes. So the seam refuses it, before the policy check,
    in an ordinary run and during a resume: no write, no approval row.
    """
    before = await _approval_count(session)
    dispatch_token = composite_dispatch_var.set((_PARENT_OP_ID, _PARENT_PARAMS))
    scope_token = composite_resume_scope_var.set(
        ("POST:/vcenter/ovf/library-item/{ovfLibraryItemId}?action=deploy", "h")
        if during_resume
        else None
    )
    try:
        result = await as_the_asker(
            enforce_subop_policy,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_RENAME_OP_ID,
            safety_level="dangerous",
            requires_approval=True,
            target=None,
            params=_RENAME_PARAMS,
            after_main_effect=True,
        )
    finally:
        composite_resume_scope_var.reset(scope_token)
        composite_dispatch_var.reset(dispatch_token)

    assert result is not None
    assert result.status == "error"
    assert result.extras["error_code"] == "composite_resume_state_missing"
    assert result.extras["blocked_op_id"] == _RENAME_OP_ID
    assert await _approval_count(session) == before


@pytest.mark.asyncio
async def test_after_main_effect_step_may_wait_during_a_resume(session: AsyncSession) -> None:
    """The relaxed guard: an ``after_main_effect`` step parks during a resume (#4217).

    The same situation as
    ``test_second_waiting_step_during_a_resume_waits_again``, but the
    second step runs after the main change and saved its state. Its own
    resume continues at this step, so it may wait for approval: a second
    row is written, carrying the state. The re-run runs as the reviewer,
    but the new row names the requester of the request being re-run.
    """
    approved = ("POST:/vcenter/ovf/library-item/{ovfLibraryItemId}?action=deploy", "approved")
    # The agent that acts in the run has a grant: an agent with no grant is refused.
    await give_read_everything(_TENANT_ID, "agent-x")
    before = await _approval_count(session)
    dispatch_token = composite_dispatch_var.set((_PARENT_OP_ID, _PARENT_PARAMS))
    scope_token = composite_resume_scope_var.set(approved)
    resume_token = composite_resume_var.set(None)  # the approved deploy already cleared
    requester_token = resume_requester_var.set(
        ResumeRequester(
            sub="svc-blueprint",
            act="agent-x",
            name="Blueprint",
            subject={
                "sub": "svc-blueprint",
                "principal_kind": "service",
                "tenant_role": "operator",
                "client_id": None,
                "mcp_profile": None,
            },
            caller_kind="service_agent",
        )
    )
    try:
        result = await enforce_subop_policy(
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_RENAME_OP_ID,
            safety_level="dangerous",
            requires_approval=True,
            target=None,
            params=_RENAME_PARAMS,
            resume_state=_SAVED_STATE,
            after_main_effect=True,
        )
    finally:
        resume_requester_var.reset(requester_token)
        composite_resume_var.reset(resume_token)
        composite_resume_scope_var.reset(scope_token)
        composite_dispatch_var.reset(dispatch_token)

    assert result is not None
    assert result.status == "awaiting_approval"
    assert await _approval_count(session) == before + 1
    row = await session.get(ApprovalRequest, uuid.UUID(result.extras["approval_request_id"]))
    assert row is not None
    assert row.resume_parent is not None
    assert row.resume_parent["state"] == _SAVED_STATE
    assert (row.principal_sub, row.principal_act, row.principal_name) == (
        "svc-blueprint",
        "agent-x",
        "Blueprint",
    )


@pytest.mark.asyncio
async def test_resume_refuses_an_earlier_write_before_the_approved_step(
    session: AsyncSession,
) -> None:
    """During the resume of an ``after_main_effect`` park, an earlier write is refused (#4217).

    The approved rename has not run yet (``composite_resume_var`` is still
    set). A composite that wrongly starts from the beginning reaches the
    deploy first. The seam refuses it before it runs — even for a user
    whose policy would auto-execute it — and writes no row. Once the
    approved step has run, later writes are checked as usual.
    """
    before = await _approval_count(session)
    dispatch_token = composite_dispatch_var.set((_PARENT_OP_ID, _PARENT_PARAMS))
    approved = (_RENAME_OP_ID, compute_params_hash(_RENAME_PARAMS))
    scope_token = composite_resume_scope_var.set(approved)
    resume_token = composite_resume_var.set(approved)
    state_token = composite_resume_state_var.set(
        CompositeResumeState(op_id=_PARENT_OP_ID, state=_SAVED_STATE, after_main_effect=True)
    )
    try:
        deploy = await as_the_asker(
            enforce_subop_policy,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id="POST:/vcenter/ovf/library-item/{ovfLibraryItemId}?action=deploy",
            safety_level="dangerous",
            requires_approval=False,
            target=None,
            params={"ovfLibraryItemId": "li-1"},
        )
        rename = await as_the_asker(
            enforce_subop_policy,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_RENAME_OP_ID,
            safety_level="dangerous",
            requires_approval=True,
            target=None,
            params=_RENAME_PARAMS,
            resume_state=_SAVED_STATE,
            after_main_effect=True,
        )
        later = await as_the_asker(
            enforce_subop_policy,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id="POST:/vcenter/vm/{vm}/power?action=start",
            safety_level="dangerous",
            requires_approval=False,
            target=None,
            params={"vm": "vm-1"},
        )
    finally:
        composite_resume_state_var.reset(state_token)
        composite_resume_var.reset(resume_token)
        composite_resume_scope_var.reset(scope_token)
        composite_dispatch_var.reset(dispatch_token)

    assert deploy is not None
    assert deploy.status == "error"
    assert deploy.extras["error_code"] == "composite_resume_repeats_write"
    assert deploy.extras["approved_op_id"] == _RENAME_OP_ID
    assert deploy.extras["composite_op_id"] == _PARENT_OP_ID
    assert rename is None, "the approved step clears"
    # The later write is not on the card of the approved step: it waits.
    assert later is not None
    assert later.status == "awaiting_approval"
    assert await _approval_count(session) == before + 1


@pytest.mark.asyncio
async def test_resume_binding_hands_the_saved_state_to_the_parent_only() -> None:
    """``composite_resume_binding`` binds the saved state for the parent composite (#4217)."""
    resume_parent = {
        "op_id": _PARENT_OP_ID,
        "params": _PARENT_PARAMS,
        "state": _SAVED_STATE,
        "after_main_effect": True,
    }
    requester = ResumeRequester(sub="svc-blueprint", act=None, name=None)
    with composite_resume_binding(
        subop_op_id=_RENAME_OP_ID,
        subop_params_hash="h",
        resume_parent=resume_parent,
        requester=requester,
    ) as parent_call:
        assert parent_call == (_PARENT_OP_ID, _PARENT_PARAMS)
        assert resume_requester_var.get() == requester
        assert composite_resume_state(_PARENT_OP_ID) == _SAVED_STATE
        assert composite_resume_state("vmware.composite.vm.create") is None
        bound = composite_resume_state_var.get()
        assert bound is not None
        assert bound.after_main_effect is True
    assert composite_resume_state(_PARENT_OP_ID) is None
    assert resume_requester_var.get() is None

    # A park that saved no state binds none, so the composite runs as before.
    with composite_resume_binding(
        subop_op_id=_RENAME_OP_ID,
        subop_params_hash="h",
        resume_parent={"op_id": _PARENT_OP_ID, "params": _PARENT_PARAMS},
    ):
        assert composite_resume_state_var.get() is None


def test_resume_binding_hands_the_approved_preview_to_the_parked_op() -> None:
    """``composite_resume_binding`` binds the park-time preview for the approved op (#5202)."""
    preview = {"vm": "vm-1", "library_item": "li-1"}
    # A direct park: the parked op reads its own preview, nothing else does.
    with composite_resume_binding(
        subop_op_id=_PARENT_OP_ID,
        subop_params_hash="h",
        resume_parent=None,
        proposed_effect={"op_class": "write", "preview": preview, "safety_level": "caution"},
    ) as parent_call:
        assert parent_call is None
        assert approved_preview(_PARENT_OP_ID) == preview
        assert approved_preview("vmware.composite.vm.create") is None
    assert approved_preview(_PARENT_OP_ID) is None

    # A sub-op park binds the sub-op's preview, so the parent composite reads none.
    with composite_resume_binding(
        subop_op_id=_RENAME_OP_ID,
        subop_params_hash="h",
        resume_parent={"op_id": _PARENT_OP_ID, "params": _PARENT_PARAMS},
        proposed_effect={"op_class": "write", "preview": {"params": {"name": "x"}}},
    ):
        assert approved_preview(_RENAME_OP_ID) == {"params": {"name": "x"}}
        assert approved_preview(_PARENT_OP_ID) is None
        assert composite_resume_var.get() == (_RENAME_OP_ID, "h")
    assert approved_preview(_RENAME_OP_ID) is None

    # A park without a computed preview binds an empty one: approved, nothing shown.
    for effect in (None, {"op_class": "write", "preview_unavailable": True}):
        with composite_resume_binding(
            subop_op_id=_PARENT_OP_ID,
            subop_params_hash="h",
            resume_parent=None,
            proposed_effect=effect,
        ):
            assert approved_preview(_PARENT_OP_ID) == {}


# ===========================================================================
# #294 (security review S06) -- proposed_effect stamping restores the
# tier-keyed self-approval carve-out + the destructive-binding refusal on
# composite sub-op parks
# ===========================================================================


@pytest.mark.asyncio
async def test_destructive_subop_refused_without_preview_binding(
    session: AsyncSession,
) -> None:
    """A ``destructive``-tier sub-op fails closed instead of parking a weak row (#294).

    The dispatcher refuses to park a ``destructive`` op that carries no
    ``preview_hash`` + blast-radius binding (#3197, ``_destructive_binding_refusal``).
    The composite seam presents no ``preview_hash``, so a destructive sub-op is
    routed through the same refusal here -- fail-closed, no approval row -- rather
    than writing an identifier-only row the tier guards would misread. No shipped
    composite passes ``destructive`` today; this is the defense-in-depth floor.
    """
    result = await as_the_asker(
        enforce_subop_policy,
        operator=_operator(),
        connector_id=_CONNECTOR_ID,
        op_id="DELETE:/vcenter/datacenter/{datacenter}",
        safety_level="destructive",
        requires_approval=True,
        target=None,
        params={"datacenter": "datacenter-42"},
    )
    assert result is not None
    assert result.status == "denied"
    assert result.extras["error_code"] == "preview_binding_required"

    # Fail-closed: no identifier-only pending row was written for the park.
    count = await session.scalar(select(func.count()).select_from(ApprovalRequest))
    assert count == 0


@pytest.mark.asyncio
async def test_destructive_subop_refusal_writes_one_denied_audit_row(
    session: AsyncSession,
) -> None:
    """A refused destructive step is recorded as one ``denied`` audit row (#4647).

    The refusal is the step's own decision, so the gate records it on the
    step's path, through the same writer the dispatcher park uses. The parent
    composite returns the step's result as is and gets its own ``denied``
    execution row from the dispatcher (#4275).
    """
    from meho_backplane.db.models import AuditLog
    from meho_backplane.operations._audit import parent_audit_id_var

    op_id = "DELETE:/vcenter/datacenter/{datacenter}"
    parent_audit_id = uuid.uuid4()
    token = parent_audit_id_var.set(parent_audit_id)
    try:
        result = await as_the_asker(
            enforce_subop_policy,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=op_id,
            safety_level="destructive",
            requires_approval=True,
            target=None,
            params={"datacenter": "datacenter-42"},
        )
    finally:
        parent_audit_id_var.reset(token)
    assert result is not None
    assert result.extras["error_code"] == "preview_binding_required"

    rows = (await session.execute(select(AuditLog).where(AuditLog.path == op_id))).scalars().all()
    assert len(rows) == 1
    assert rows[0].event_class == "policy_decision"
    assert rows[0].status_code == 403
    assert rows[0].payload["result_status"] == "denied"
    assert rows[0].payload["error"]["error_code"] == "preview_binding_required"
    assert rows[0].parent_audit_id == parent_audit_id


@pytest.mark.asyncio
async def test_subop_park_refused_when_preflight_says_write_will_be_denied(
    session: AsyncSession,
) -> None:
    """A sub-op whose permission preflight says the write will be denied does not park (#3542).

    The composite seam reuses the dispatcher's ``_preflight_denied_refusal``,
    so a governed sub-op gets the same ``write_capability_denied`` refusal as
    a top-level dispatch, and no approval row is written. The refusal is
    still recorded: one ``denied`` audit row on the sub-op's path, through
    the same writer the dispatcher park uses.
    """
    from typing import Any

    from meho_backplane.db.models import AuditLog
    from meho_backplane.operations._preview import (
        _PERMISSION_PREFLIGHTS,
        PreviewContext,
        register_permission_preflight,
    )

    op_id = "PUT:/vcenter/preflight-denied"

    async def _preflight(ctx: PreviewContext) -> dict[str, Any]:
        return {
            "check": "vault.capabilities-self",
            "path": "secret/data/example",
            "required": ["create", "update"],
            "granted": ["read"],
            "will_be_denied": True,
        }

    register_permission_preflight(op_id, _preflight)
    try:
        result = await as_the_asker(
            enforce_subop_policy,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=op_id,
            safety_level="caution",
            requires_approval=True,
            target=None,
            params={"value": "x"},
        )
    finally:
        _PERMISSION_PREFLIGHTS.pop(op_id, None)
    assert result is not None
    assert result.status == "denied"
    assert result.extras["error_code"] == "write_capability_denied"
    assert result.extras["granted"] == ["read"]
    count = await session.scalar(select(func.count()).select_from(ApprovalRequest))
    assert count == 0
    rows = (await session.execute(select(AuditLog).where(AuditLog.path == op_id))).scalars().all()
    assert len(rows) == 1
    assert rows[0].status_code == 403
    assert rows[0].payload["result_status"] == "denied"
    assert rows[0].payload["error"]["error_code"] == "write_capability_denied"


# ===========================================================================
# #3980 — one approval covers the internal steps of the approved run
# ===========================================================================


@pytest.mark.parametrize(
    ("principal_kind", "web_session"),
    [(PrincipalKind.USER, False), (PrincipalKind.USER, True), (PrincipalKind.AGENT, False)],
)
@pytest.mark.asyncio
async def test_dangerous_subop_waits_outside_an_approved_run(
    session: AsyncSession, principal_kind: PrincipalKind, web_session: bool
) -> None:
    """A ``dangerous`` step waits for a token call, a web call and an agent."""
    operator = _operator(principal_kind=principal_kind).model_copy(
        update={"web_session": web_session}
    )
    if principal_kind is PrincipalKind.AGENT:
        # The agent has a grant: an agent with no grant is refused.
        await give_read_everything(_TENANT_ID, "ops-operator-sub")
    result = await as_the_asker(
        enforce_subop_policy,
        operator=operator,
        connector_id=_CONNECTOR_ID,
        op_id=_SUB_OP_ID,
        safety_level="dangerous",
        requires_approval=False,
        target=None,
        params=_SUB_PARAMS,
    )
    assert result is not None
    assert result.status == "awaiting_approval"


@pytest.mark.parametrize("web_session", [False, True])
@pytest.mark.asyncio
async def test_a_run_flag_with_no_bound_approval_card_does_not_cover_a_dangerous_subop(
    session: AsyncSession, web_session: bool
) -> None:
    """The run flag alone, with no bound approval card, covers no step.

    A real approved run binds its approval; a step is covered only when it
    is on that approval's card. Here no approval is bound, so the step waits.
    """
    operator = _operator().model_copy(update={"web_session": web_session})
    token = approved_run_var.set(True)
    try:
        result = await as_the_asker(
            enforce_subop_policy,
            operator=operator,
            connector_id=_CONNECTOR_ID,
            op_id=_SUB_OP_ID,
            safety_level="dangerous",
            requires_approval=False,
            target=None,
            params=_SUB_PARAMS,
        )
    finally:
        approved_run_var.reset(token)
    assert result is not None
    assert result.status == "awaiting_approval"
    assert await _approval_count(session) == 1


@pytest.mark.parametrize(
    ("safety_level", "requires_approval"),
    [("dangerous", True), ("caution", True)],
)
@pytest.mark.asyncio
async def test_approved_run_does_not_cover_a_requires_approval_subop(
    session: AsyncSession, safety_level: str, requires_approval: bool
) -> None:
    """A step marked ``requires_approval`` keeps its own approval in an approved run."""
    token = approved_run_var.set(True)
    try:
        result = await as_the_asker(
            enforce_subop_policy,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_SUB_OP_ID,
            safety_level=safety_level,
            requires_approval=requires_approval,
            target=None,
            params=_SUB_PARAMS,
        )
    finally:
        approved_run_var.reset(token)
    assert result is not None
    assert result.status == "awaiting_approval"


@pytest.mark.asyncio
async def test_approved_run_keeps_an_agent_deny_row(session: AsyncSession) -> None:
    """An approved run does not lift a ``deny`` row: a deny stays a deny."""
    async with get_sessionmaker()() as s:
        s.add(
            AgentPermission(
                tenant_id=_TENANT_ID,
                principal_sub="ops-operator-sub",
                op_pattern=_SUB_OP_ID,
                verdict="deny",
                created_by_sub="admin",
            )
        )
        await s.commit()
    token = approved_run_var.set(True)
    try:
        result = await as_the_asker(
            enforce_subop_policy,
            operator=_operator(principal_kind=PrincipalKind.AGENT),
            connector_id=_CONNECTOR_ID,
            op_id=_SUB_OP_ID,
            safety_level="dangerous",
            requires_approval=False,
            target=None,
            params=_SUB_PARAMS,
        )
    finally:
        approved_run_var.reset(token)
    assert result is not None
    assert result.status == "denied"


@pytest.mark.asyncio
async def test_resume_scope_does_not_cover_a_second_step_off_the_card(
    session: AsyncSession,
) -> None:
    """During the re-entry of an approved step, a later ``dangerous`` step waits.

    The approved step already cleared. The later step is not on the card of
    the step's approval (and here no approval is bound), so it waits for its
    own approval.
    """
    approved = ("POST:/vcenter/vm/{vm}/power?action=start", "approvedhash")
    dispatch_token = composite_dispatch_var.set(("vmware.composite.vm.create", {"name": "vm-x"}))
    scope_token = composite_resume_scope_var.set(approved)
    resume_token = composite_resume_var.set(None)
    try:
        result = await as_the_asker(
            enforce_subop_policy,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_SUB_OP_ID,
            safety_level="dangerous",
            requires_approval=False,
            target=None,
            params=_SUB_PARAMS,
        )
    finally:
        composite_resume_var.reset(resume_token)
        composite_resume_scope_var.reset(scope_token)
        composite_dispatch_var.reset(dispatch_token)
    assert result is not None
    assert result.status == "awaiting_approval"
    assert await _approval_count(session) == 1
