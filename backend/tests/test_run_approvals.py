# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Call-time tests for run approvals (#4126).

A person approves the operation list of one automation run once. Then:

* a listed call runs without a new approval, and its audit rows name the
  run approval;
* an unlisted call waits for approval, as before;
* after a revoke, an end or the time limit, the next listed call waits;
* a revoked run approval never covers a call and no use of it is written,
  while a live run approval of the same run still covers; when no run
  approval covers, the wait reason names the revoked one;
* a destructive call waits for a person, even when it is on the list;
* a call that runs a command as root on the host waits too, also a safe one;
* an approval in tenant A does nothing in tenant B;
* a target kind entry works only with the tenant setting on;
* a block of the person who approved revokes their live run approvals in
  the block's scope, and while they are blocked their run approvals cover
  no call: the block list is read with no copy, the wait reason names the
  run approval and does not say that a person is blocked, and a block list
  that cannot be read stops the call.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock

import pytest
import structlog
from sqlalchemy import select, update

from meho_backplane import op_classes
from meho_backplane.auth import principal_block
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.principal_block import (
    block_principal,
    is_principal_blocked,
    reset_block_cache,
)
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AuditLog,
    EndpointDescriptor,
    OperationPolicyOverride,
    PermissionVerdict,
    PrincipalBlock,
    RunApproval,
    Target,
    Tenant,
    TenantPolicy,
)
from meho_backplane.operations import (
    approval_queue,
    decide_call,
    dispatch,
    register_typed_operation,
    reset_dispatcher_caches,
    run_approval_gate,
)
from meho_backplane.operations._audit import work_ref_var
from meho_backplane.operations._principal_block_gate import unavailable_refusal
from meho_backplane.operations._validate import policy_gate
from meho_backplane.operations.grant_approval import _GRANT_OPS, _GrantOp
from meho_backplane.operations.run_approval_schemas import (
    RunApprovalCreate,
    RunApprovalEntry,
    RunApprovalRead,
)
from meho_backplane.operations.run_approvals import (
    BLOCKED_APPROVER_REASON,
    ROOT_SHELL_REFUSAL,
    RunApprovalConflictError,
    RunApprovalGroupError,
    RunApprovalNotFoundError,
    RunApprovalRoleFloorError,
    RunApprovalService,
    RunApprovalValidationError,
)
from meho_backplane.policy.document import document_of, parse_policy_file
from meho_backplane.retrieval.embedding import EMBEDDING_DIMENSION
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from tests._agent_grants import give_read_everything
from tests._confirmed_facts import confirmed_facts
from tests._people_behind_helpers import give_service_a_known_person

_TENANT_A = uuid.UUID("00000000-0000-0000-0000-00000000412a")
_TENANT_B = uuid.UUID("00000000-0000-0000-0000-00000000412b")
_PRINCIPAL = "svc-sub-4126"
_RUN = "run-0001"
_CONNECTOR = "vmware-rest-9.0"
_WRITE_OP = "POST:/vcenter/vm"
_OTHER_OP = "PATCH:/vcenter/vm/{vm}"
_DELETE_OP = "DELETE:/vcenter/vm/{vm}"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    structlog.contextvars.clear_contextvars()
    yield
    structlog.contextvars.clear_contextvars()
    get_settings.cache_clear()


_DANGEROUS_OP = "POST:/vcenter/vm/{vm}/power?action=reset"


async def _seed_descriptor(
    op_id: str,
    *,
    safety_level: str = "caution",
    product: str = "vmware",
    version: str = "9.0",
    impl_id: str = "vmware-rest",
) -> None:
    async with get_sessionmaker()() as s:
        s.add(
            EndpointDescriptor(
                product=product,
                version=version,
                impl_id=impl_id,
                op_id=op_id,
                method="POST",
                source_kind="ingested",
                safety_level=safety_level,
                requires_approval=False,
                parameter_schema={},
                tenant_id=None,
                # A person confirmed its facts, so the call does not wait for that.
                **confirmed_facts("POST"),
            )
        )
        await s.commit()


@pytest.fixture(autouse=True)
async def _descriptors(_settings_env: None) -> None:
    """The operations the tests list; approve reads each one's risk level."""
    await _seed_descriptor(_WRITE_OP)
    await _seed_descriptor(_OTHER_OP)
    await _seed_descriptor(_DANGEROUS_OP, safety_level="dangerous")
    await _seed_descriptor("targets.register", product="meho", version="", impl_id="")


@pytest.fixture(autouse=True)
async def _known_person_behind(_settings_env: None) -> None:
    """The service login has a known person behind it, who approves nothing here."""
    for tenant_id in (_TENANT_A, _TENANT_B):
        await give_service_a_known_person(tenant_id, _PRINCIPAL)


@pytest.fixture
def run_ref() -> Iterator[str]:
    token = work_ref_var.set(_RUN)
    yield _RUN
    work_ref_var.reset(token)


def _operator(
    *,
    tenant_id: uuid.UUID = _TENANT_A,
    sub: str = _PRINCIPAL,
    kind: PrincipalKind = PrincipalKind.SERVICE,
    role: TenantRole = TenantRole.OPERATOR,
) -> Operator:
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=role,
        principal_kind=kind,
    )


def _person(tenant_id: uuid.UUID = _TENANT_A) -> Operator:
    return _operator(tenant_id=tenant_id, sub="person-approver", kind=PrincipalKind.USER)


def _descriptor(
    op_id: str = _WRITE_OP, *, method: str = "POST", safety_level: str = "caution"
) -> EndpointDescriptor:
    return EndpointDescriptor(
        product="vmware",
        version="9.0",
        impl_id="vmware-rest",
        op_id=op_id,
        method=method,
        source_kind="ingested",
        safety_level=safety_level,
        requires_approval=False,
        parameter_schema={},
        # A person confirmed its facts, so the call does not wait for that.
        **confirmed_facts(method),
    )


async def _target(name: str, *, tenant_id: uuid.UUID = _TENANT_A) -> Target:
    async with get_sessionmaker()() as s:
        target = Target(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            name=name,
            aliases=[],
            product="vcenter",
            host=f"{name}.example.test",
            port=443,
        )
        s.add(target)
        await s.commit()
        await s.refresh(target)
        s.expunge(target)
    return target


async def _tenant(tenant_id: uuid.UUID, *, target_kinds: bool) -> None:
    async with get_sessionmaker()() as s:
        s.add(
            Tenant(
                id=tenant_id,
                slug=f"t-{tenant_id.hex[-4:]}",
                name="tenant",
                run_approval_target_kinds_enabled=target_kinds,
            )
        )
        await s.commit()


async def _approved(
    *entries: RunApprovalEntry,
    tenant_id: uuid.UUID = _TENANT_A,
    approver: Operator | None = None,
) -> uuid.UUID:
    service = RunApprovalService()
    with bound_target_view(WHOLE_TENANT):
        read = await service.request(
            _operator(tenant_id=tenant_id),
            RunApprovalCreate(work_ref=_RUN, entries=list(entries), reason="build one VM"),
        )
    assert read.status == "pending"
    with bound_target_view(WHOLE_TENANT):
        approved = await service.approve(approver or _person(tenant_id), read.id)
    assert approved.status == "approved"
    return read.id


async def _verdict(
    target: Target | None,
    *,
    descriptor: EndpointDescriptor | None = None,
    operator: Operator | None = None,
    decide_only: bool = False,
) -> tuple[PermissionVerdict, str | None]:
    return await policy_gate(
        operator=operator or _operator(),
        descriptor=descriptor or _descriptor(),
        target=target,
        connector_id=_CONNECTOR,
        decide_only=decide_only,
    )


async def _use_rows(run_approval_id: uuid.UUID) -> list[AuditLog]:
    async with get_sessionmaker()() as s:
        rows = (
            await s.scalars(
                select(AuditLog).where(
                    AuditLog.method == "APPROVAL", AuditLog.path == "approval.decision"
                )
            )
        ).all()
    return [r for r in rows if r.payload.get("run_approval_id") == str(run_approval_id)]


# ---------------------------------------------------------------------------
# A listed call runs; its audit row names the approval
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_listed_call_runs_and_audit_row_names_the_approval(run_ref: str) -> None:
    target = await _target("vc-a")
    approval_id = await _approved(
        RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP, target_id=target.id)
    )

    verdict, reason = await _verdict(target)

    assert verdict is PermissionVerdict.AUTO_EXECUTE
    assert reason == f"run approval {approval_id} covers this call"
    (row,) = await _use_rows(approval_id)
    assert row.payload["decision"] == "auto-approved"
    assert row.payload["reviewed_by"] == f"run_approval:{approval_id}"
    assert row.payload["approved_by_sub"] == "person-approver"
    assert row.payload["matched_by"] == "target"
    assert row.operator_sub == _PRINCIPAL
    assert row.tenant_id == _TENANT_A
    assert row.target_id == target.id
    assert row.work_ref == run_ref
    bound = structlog.contextvars.get_contextvars()
    assert bound["audit_run_approval_id"] == str(approval_id)


@pytest.mark.asyncio
async def test_the_approval_row_names_the_kind_of_caller(run_ref: str) -> None:
    target = await _target("vc-a")
    approval_id = await _approved(
        RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP, target_id=target.id)
    )

    verdict, _ = await _verdict(target)

    assert verdict is PermissionVerdict.AUTO_EXECUTE
    (row,) = await _use_rows(approval_id)
    assert row.caller_kind == "service_agent"


@pytest.mark.asyncio
async def test_targetless_entry_covers_only_a_call_without_target(run_ref: str) -> None:
    approval_id = await _approved(RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP))

    assert (await _verdict(None))[0] is PermissionVerdict.AUTO_EXECUTE
    # No target is not "any target".
    target = await _target("vc-a")
    assert (await _verdict(target))[0] is PermissionVerdict.NEEDS_APPROVAL
    assert len(await _use_rows(approval_id)) == 1


@pytest.mark.asyncio
async def test_preview_reports_cover_and_writes_nothing(run_ref: str) -> None:
    approval_id = await _approved(RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP))

    verdict, _ = await _verdict(None, decide_only=True)

    assert verdict is PermissionVerdict.AUTO_EXECUTE
    assert await _use_rows(approval_id) == []


# ---------------------------------------------------------------------------
# An unlisted call waits
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_unlisted_call_waits_for_approval(run_ref: str) -> None:
    target = await _target("vc-a")
    other = await _target("vc-b")
    approval_id = await _approved(
        RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP, target_id=target.id)
    )

    # Another operation, another target, another connector.
    assert (await _verdict(target, descriptor=_descriptor(_OTHER_OP, method="PATCH")))[
        0
    ] is PermissionVerdict.NEEDS_APPROVAL
    assert (await _verdict(other))[0] is PermissionVerdict.NEEDS_APPROVAL
    other_connector = await policy_gate(
        operator=_operator(),
        descriptor=_descriptor(),
        target=target,
        connector_id="vmware-rest-8.0",
    )
    assert other_connector[0] is PermissionVerdict.NEEDS_APPROVAL
    assert await _use_rows(approval_id) == []


@pytest.mark.asyncio
async def test_call_of_another_run_or_without_run_waits() -> None:
    await _approved(RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP))

    assert (await _verdict(None))[0] is PermissionVerdict.NEEDS_APPROVAL
    token = work_ref_var.set("run-0002")
    try:
        assert (await _verdict(None))[0] is PermissionVerdict.NEEDS_APPROVAL
    finally:
        work_ref_var.reset(token)


@pytest.mark.asyncio
async def test_non_ascii_run_ref_in_body_matches_same_id_sent_as_utf8_header() -> None:
    """An approval for ``Zadanie-Łódź`` covers a call whose UTF-8 header says the same.

    The approval takes the id from a body field. A call sends it in the
    ``Meho-Work-Ref`` header as UTF-8 bytes; the audit middleware turns
    those bytes back into the same text, so the approval matches. Another
    id does not match.
    """
    from meho_backplane.audit import _extract_work_ref

    ticket = "Zadanie-Łódź"
    service = RunApprovalService()
    read = await service.request(
        _operator(),
        RunApprovalCreate(
            work_ref=ticket,
            entries=[RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP)],
            reason="build one VM",
        ),
    )
    await service.approve(_person(), read.id)

    for header_bytes, expected in (
        (ticket.encode(), PermissionVerdict.AUTO_EXECUTE),
        ("Zadanie-Łódź-2".encode(), PermissionVerdict.NEEDS_APPROVAL),
    ):
        bound = _extract_work_ref({"headers": [(b"meho-work-ref", header_bytes)]})
        token = work_ref_var.set(bound)
        try:
            assert (await _verdict(None, decide_only=True))[0] is expected
        finally:
            work_ref_var.reset(token)


@pytest.mark.asyncio
async def test_other_principal_with_same_run_ref_waits(run_ref: str) -> None:
    await _approved(RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP))

    verdict, _ = await _verdict(None, operator=_operator(sub="svc-other"))

    assert verdict is PermissionVerdict.NEEDS_APPROVAL


@pytest.mark.asyncio
async def test_pending_request_covers_nothing(run_ref: str) -> None:
    await RunApprovalService().request(
        _operator(),
        RunApprovalCreate(
            work_ref=_RUN,
            entries=[RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP)],
            reason="build one VM",
        ),
    )

    assert (await _verdict(None))[0] is PermissionVerdict.NEEDS_APPROVAL


# ---------------------------------------------------------------------------
# Revoke, end and the time limit
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_after_revoke_the_next_listed_call_waits(run_ref: str) -> None:
    approval_id = await _approved(RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP))
    assert (await _verdict(None))[0] is PermissionVerdict.AUTO_EXECUTE

    revoked = await RunApprovalService().revoke(_person(), approval_id, "stop the run")

    assert revoked.status == "revoked"
    assert revoked.revoked_reason == "stop the run"
    assert (await _verdict(None))[0] is PermissionVerdict.NEEDS_APPROVAL
    with pytest.raises(RunApprovalConflictError):
        await RunApprovalService().revoke(_person(), approval_id, None)


@pytest.mark.asyncio
async def test_a_revoked_run_approval_never_covers_and_a_live_one_of_the_same_run_still_does(
    run_ref: str,
) -> None:
    """A person revokes a run approval; the run gets a second one that lists the same call."""
    revoked_id = await _approved(RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP))
    await RunApprovalService().revoke(_person(), revoked_id, "stop the run")
    live_id = await _approved(RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP))
    # The look-up reads the newest approve first: the revoked row comes first.
    async with get_sessionmaker()() as s:
        await s.execute(
            update(RunApproval)
            .where(RunApproval.id == revoked_id)
            .values(approved_at=datetime.now(UTC) + timedelta(seconds=1))
        )
        await s.commit()

    verdict, _ = await _verdict(None)

    assert verdict is PermissionVerdict.AUTO_EXECUTE
    assert len(await _use_rows(live_id)) == 1
    assert await _use_rows(revoked_id) == []

    await RunApprovalService().end(_operator(), live_id)
    verdict, reason = await _verdict(None)

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None
    assert (
        f"run approval {revoked_id} lists this call, but it covers no call at this time" in reason
    )
    assert str(live_id) not in reason
    assert await _use_rows(revoked_id) == []


@pytest.mark.asyncio
async def test_after_run_end_the_next_listed_call_waits(run_ref: str) -> None:
    approval_id = await _approved(RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP))

    # Only the principal that asked ends its run.
    with pytest.raises(RunApprovalNotFoundError):
        await RunApprovalService().end(_operator(sub="svc-other"), approval_id)
    ended = await RunApprovalService().end(_operator(), approval_id)

    assert ended.status == "ended"
    assert (await _verdict(None))[0] is PermissionVerdict.NEEDS_APPROVAL


@pytest.mark.asyncio
async def test_after_the_time_limit_the_next_listed_call_waits(run_ref: str) -> None:
    approval_id = await _approved(RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP))
    async with get_sessionmaker()() as s:
        row = await s.get(RunApproval, approval_id)
        assert row is not None
        row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await s.commit()

    assert (await _verdict(None))[0] is PermissionVerdict.NEEDS_APPROVAL
    assert (await RunApprovalService().get(_TENANT_A, approval_id)).status == "expired"


async def _pending(seconds_left: float) -> uuid.UUID:
    """A pending run approval whose deadline is *seconds_left* away."""
    with bound_target_view(WHOLE_TENANT):
        read = await RunApprovalService().request(
            _operator(),
            RunApprovalCreate(
                work_ref=_RUN,
                entries=[RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP)],
                reason="build one VM",
                expires_at=datetime.now(UTC) + timedelta(seconds=seconds_left),
            ),
        )
    assert read.status == "pending"
    return read.id


async def test_an_approve_that_waits_past_the_deadline_stores_nothing(
    monkeypatch: pytest.MonkeyPatch, run_ref: str
) -> None:
    """The approve waits for the lock of its sign-in until the run has expired: 409."""
    approval_id = await _pending(2)
    real_lock = approval_queue.take_approval_lock

    async def _lock_then_wait(*args: Any, **kwargs: Any) -> None:
        await real_lock(*args, **kwargs)
        await asyncio.sleep(3)

    monkeypatch.setattr(approval_queue, "take_approval_lock", _lock_then_wait)
    commits: list[str] = []

    async def _commit(session: Any) -> None:
        commits.append("stored")
        await session.commit()

    with (
        pytest.raises(RunApprovalConflictError, match="expired"),
        bound_target_view(WHOLE_TENANT),
    ):
        await RunApprovalService().approve(
            _person(), approval_id, sign_in_key="sign-in-1", commit=_commit
        )

    # The route stores the approve's audit row, the use of the sign-in, in this commit.
    assert commits == []
    async with get_sessionmaker()() as s:
        row = await s.get(RunApproval, approval_id)
        assert row is not None
        assert (row.approved_at, row.approved_by_sub) == (None, None)
    assert (await RunApprovalService().get(_TENANT_A, approval_id)).status == "expired"
    assert (await _verdict(None))[0] is PermissionVerdict.NEEDS_APPROVAL


async def test_an_approve_just_before_the_deadline_is_stored(run_ref: str) -> None:
    approval_id = await _pending(5)

    with bound_target_view(WHOLE_TENANT):
        approved = await RunApprovalService().approve(_person(), approval_id)

    assert approved.status == "approved"
    async with get_sessionmaker()() as s:
        row = await s.get(RunApproval, approval_id)
        assert row is not None
        assert row.approved_by_sub == _person().sub
    assert (await _verdict(None))[0] is PermissionVerdict.AUTO_EXECUTE


# ---------------------------------------------------------------------------
# Destructive calls always wait
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_destructive_call_waits_even_when_it_is_on_the_list(run_ref: str) -> None:
    # Written straight to the table, past the request check, as an old row
    # or a later change of the risk level would be.
    approval_id = uuid.uuid4()
    now = datetime.now(UTC)
    async with get_sessionmaker()() as s:
        s.add(
            RunApproval(
                id=approval_id,
                tenant_id=_TENANT_A,
                principal_sub=_PRINCIPAL,
                work_ref=_RUN,
                entries=[
                    {"connector_id": _CONNECTOR, "op_id": _DELETE_OP},
                    {"connector_id": _CONNECTOR, "op_id": _WRITE_OP},
                ],
                reason="build and clean up",
                requested_at=now,
                expires_at=now + timedelta(hours=1),
                approved_at=now,
                approved_by_sub="person-approver",
                approver_role="Platform Admin",
                approver_relation="any_agent",
            )
        )
        await s.commit()

    delete = _descriptor(_DELETE_OP, method="DELETE", safety_level="destructive")
    assert (await _verdict(None, descriptor=delete))[0] is PermissionVerdict.NEEDS_APPROVAL
    renamed = _descriptor(_WRITE_OP, safety_level="destructive")
    assert (await _verdict(None, descriptor=renamed))[0] is PermissionVerdict.NEEDS_APPROVAL
    assert await _use_rows(approval_id) == []


@pytest.mark.asyncio
async def test_request_with_a_delete_operation_is_refused() -> None:
    with pytest.raises(RunApprovalValidationError, match="entries\\[1\\]"):
        await RunApprovalService().request(
            _operator(),
            RunApprovalCreate(
                work_ref=_RUN,
                entries=[
                    RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP),
                    RunApprovalEntry(connector_id=_CONNECTOR, op_id=_DELETE_OP),
                ],
                reason="build and clean up",
            ),
        )


# ---------------------------------------------------------------------------
# A command as root on the host (#6092)
# ---------------------------------------------------------------------------

_ROOT_OP = "linux.script.run"


@pytest.fixture
def root_op() -> Iterator[str]:
    """Mark ``linux.script.run`` the way the linux-ssh connector does, for one test."""
    saved = set(op_classes._ROOT_SHELL)
    op_classes.declare_root_shell((_ROOT_OP,))
    try:
        yield _ROOT_OP
    finally:
        op_classes._ROOT_SHELL.clear()
        op_classes._ROOT_SHELL.update(saved)


@pytest.mark.asyncio
async def test_request_with_a_root_command_is_refused(root_op: str) -> None:
    with pytest.raises(RunApprovalValidationError) as refused:
        await RunApprovalService().request(
            _operator(),
            RunApprovalCreate(
                work_ref=_RUN,
                entries=[
                    RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP),
                    RunApprovalEntry(connector_id="linux-ssh-1.x", op_id=root_op),
                ],
                reason="fix the host",
            ),
        )
    assert "entries[1]" in refused.value.message
    assert ROOT_SHELL_REFUSAL in refused.value.message


@pytest.mark.asyncio
async def test_request_without_a_root_command_is_accepted(root_op: str) -> None:
    read = await RunApprovalService().request(
        _operator(),
        RunApprovalCreate(
            work_ref=_RUN,
            entries=[
                RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP),
                RunApprovalEntry(connector_id=_CONNECTOR, op_id=_DANGEROUS_OP),
            ],
            reason="build one VM",
        ),
    )
    assert read.status == "pending"


_SNAPSHOT_OP = "rke2.etcd-snapshot.save"
_RKE2_CONNECTOR = "rke2-ssh"


def _snapshot_descriptor() -> EndpointDescriptor:
    """The descriptor of ``rke2.etcd-snapshot.save``, from the connector's own op."""
    from meho_backplane.connectors.rke2.ops_snapshot import SNAPSHOT_OPS

    op = next(o for o in SNAPSHOT_OPS if o.op_id == _SNAPSHOT_OP)
    return EndpointDescriptor(
        product="rke2",
        version="1.x",
        impl_id=_RKE2_CONNECTOR,
        op_id=op.op_id,
        method=None,
        source_kind="typed",
        safety_level=op.safety_level,
        requires_approval=op.requires_approval,
        parameter_schema={},
    )


@pytest.fixture
def snapshot_op() -> Iterator[str]:
    """Mark ``rke2.etcd-snapshot.save`` the way the rke2-ssh connector does, for one test."""
    saved = set(op_classes._ROOT_SHELL)
    op_classes.declare_root_shell((_SNAPSHOT_OP,))
    try:
        yield _SNAPSHOT_OP
    finally:
        op_classes._ROOT_SHELL.clear()
        op_classes._ROOT_SHELL.update(saved)


@pytest.mark.asyncio
async def test_safe_root_command_waits_even_when_it_is_on_the_list(
    run_ref: str, snapshot_op: str
) -> None:
    # A "safe" marked operation with no approval flag: only the mark makes
    # it wait for a service login.
    descriptor = _snapshot_descriptor()
    descriptor.safety_level = "safe"
    descriptor.requires_approval = False
    approval_id = uuid.uuid4()
    now = datetime.now(UTC)
    async with get_sessionmaker()() as s:
        s.add(
            RunApproval(
                id=approval_id,
                tenant_id=_TENANT_A,
                principal_sub=_PRINCIPAL,
                work_ref=_RUN,
                entries=[{"connector_id": _RKE2_CONNECTOR, "op_id": snapshot_op}],
                reason="save a snapshot",
                requested_at=now,
                expires_at=now + timedelta(hours=1),
                approved_at=now,
                approved_by_sub="person-approver",
                approver_role="Platform Admin",
                approver_relation="any_agent",
            )
        )
        await s.commit()

    verdict, reason = await policy_gate(
        operator=_operator(),
        descriptor=descriptor,
        target=None,
        connector_id=_RKE2_CONNECTOR,
    )

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    # The operation leaves out a fact, so its root mark keeps it at least dangerous.
    assert reason is not None and "open_row_floor" in reason
    assert await _use_rows(approval_id) == []


@pytest.mark.asyncio
async def test_standing_grant_still_covers_a_safe_root_command(snapshot_op: str) -> None:
    from meho_backplane.db.models import ServicePrincipalGrant

    grant_id = uuid.uuid4()
    async with get_sessionmaker()() as s:
        s.add(
            ServicePrincipalGrant(
                id=grant_id,
                tenant_id=_TENANT_A,
                principal_sub=_PRINCIPAL,
                op_id=snapshot_op,
                connector_id=_RKE2_CONNECTOR,
                target_id=None,
                reason="nightly snapshot",
                created_by_sub="op-admin",
            )
        )
        await s.commit()

    verdict, reason = await policy_gate(
        operator=_operator(),
        descriptor=_snapshot_descriptor(),
        target=None,
        connector_id=_RKE2_CONNECTOR,
    )

    assert verdict is PermissionVerdict.AUTO_EXECUTE
    assert reason == f"standing grant {grant_id} covers this call"


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", [PrincipalKind.AGENT, PrincipalKind.USER], ids=["agent", "person"])
async def test_snapshot_save_waits_for_an_agent_login_and_a_person_token(
    kind: PrincipalKind,
) -> None:
    """``rke2.etcd-snapshot.save`` writes all cluster data as root: each call waits."""
    descriptor = _snapshot_descriptor()
    assert descriptor.safety_level == "caution"
    assert descriptor.requires_approval is True
    if kind is PrincipalKind.AGENT:
        await give_read_everything(_TENANT_A, f"caller-{kind.value}")

    verdict, reason = await policy_gate(
        operator=_operator(sub=f"caller-{kind.value}", kind=kind),
        descriptor=descriptor,
        target=None,
        connector_id=_RKE2_CONNECTOR,
        decide_only=True,
    )

    assert verdict is PermissionVerdict.NEEDS_APPROVAL, reason


# ---------------------------------------------------------------------------
# Tenants
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_approval_in_tenant_a_does_nothing_in_tenant_b(run_ref: str) -> None:
    approval_id = await _approved(RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP))

    verdict, _ = await _verdict(None, operator=_operator(tenant_id=_TENANT_B))

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    with pytest.raises(RunApprovalNotFoundError):
        await RunApprovalService().get(_TENANT_B, approval_id)
    with pytest.raises(RunApprovalNotFoundError):
        await RunApprovalService().revoke(_person(_TENANT_B), approval_id, None)


@pytest.mark.asyncio
async def test_approve_in_tenant_b_is_not_found() -> None:
    read = await RunApprovalService().request(
        _operator(),
        RunApprovalCreate(
            work_ref=_RUN,
            entries=[RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP)],
            reason="build one VM",
        ),
    )

    with pytest.raises(RunApprovalNotFoundError):
        await RunApprovalService().approve(_person(_TENANT_B), read.id)


# ---------------------------------------------------------------------------
# Target kinds (tenant setting)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_target_kind_is_refused_without_the_tenant_setting() -> None:
    await _tenant(_TENANT_A, target_kinds=False)

    with pytest.raises(RunApprovalValidationError, match="target kind"):
        await RunApprovalService().request(
            _operator(),
            RunApprovalCreate(
                work_ref=_RUN,
                entries=[
                    RunApprovalEntry(
                        connector_id=_CONNECTOR, op_id=_WRITE_OP, target_product="vcenter"
                    )
                ],
                reason="build",
            ),
        )


@pytest.mark.asyncio
async def test_target_kind_covers_a_target_found_during_the_run(run_ref: str) -> None:
    await _tenant(_TENANT_A, target_kinds=True)
    approval_id = await _approved(
        RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP, target_product="vcenter")
    )
    found_later = await _target("vc-new")

    assert (await _verdict(found_later))[0] is PermissionVerdict.AUTO_EXECUTE
    (row,) = await _use_rows(approval_id)
    assert row.payload["matched_by"] == "kind"

    # The tenant turns the setting off: the kind entry covers nothing more.
    async with get_sessionmaker()() as s:
        tenant = await s.get(Tenant, _TENANT_A)
        assert tenant is not None
        tenant.run_approval_target_kinds_enabled = False
        await s.commit()
    assert (await _verdict(found_later))[0] is PermissionVerdict.NEEDS_APPROVAL


# ---------------------------------------------------------------------------
# Request and approve rules
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_second_live_request_for_the_same_run_is_refused() -> None:
    entry = RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP)
    await _approved(entry)

    with pytest.raises(RunApprovalConflictError):
        await RunApprovalService().request(
            _operator(), RunApprovalCreate(work_ref=_RUN, entries=[entry], reason="again")
        )


async def _rows_of_run(work_ref: str = _RUN) -> list[RunApproval]:
    async with get_sessionmaker()() as s:
        return list(
            (
                await s.scalars(
                    select(RunApproval)
                    .where(RunApproval.work_ref == work_ref)
                    .order_by(RunApproval.requested_at)
                )
            ).all()
        )


@pytest.mark.asyncio
async def test_two_requests_at_the_same_time_store_one(run_ref: str) -> None:
    """Two requests for the same run arrive together: one is stored, the other gets 409."""
    create = RunApprovalCreate(
        work_ref=_RUN,
        entries=[RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP)],
        reason="at the same time",
    )

    outcomes = await asyncio.gather(
        RunApprovalService().request(_operator(), create),
        RunApprovalService().request(_operator(), create),
        return_exceptions=True,
    )

    stored = [o for o in outcomes if isinstance(o, RunApprovalRead)]
    refused = [o for o in outcomes if isinstance(o, RunApprovalConflictError)]
    assert len(stored) == 1, outcomes
    assert len(refused) == 1, outcomes
    assert str(stored[0].id) in refused[0].message
    assert [row.id for row in await _rows_of_run()] == [stored[0].id]


@pytest.mark.asyncio
async def test_unique_index_refuses_the_second_of_two_racing_inserts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Both requests passed the live check (two workers); only one row gets in."""
    monkeypatch.setattr(
        "meho_backplane.operations.run_approvals._refuse_live_or_record_expired",
        AsyncMock(return_value=None),
    )
    create = RunApprovalCreate(
        work_ref=_RUN,
        entries=[RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP)],
        reason="both passed the check",
    )
    first = await RunApprovalService().request(_operator(), create)

    with pytest.raises(RunApprovalConflictError) as refused:
        await RunApprovalService().request(_operator(), create)

    assert str(first.id) in refused.value.message
    assert [row.id for row in await _rows_of_run()] == [first.id]


@pytest.mark.asyncio
async def test_request_after_the_time_limit_is_stored_and_the_old_row_stays_expired() -> None:
    entry = RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP)
    old_id = await _approved(entry)
    async with get_sessionmaker()() as s:
        row = await s.get(RunApproval, old_id)
        assert row is not None
        row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await s.commit()

    new = await RunApprovalService().request(
        _operator(), RunApprovalCreate(work_ref=_RUN, entries=[entry], reason="again")
    )

    assert new.status == "pending"
    rows = {row.id: row for row in await _rows_of_run()}
    assert set(rows) == {old_id, new.id}
    assert rows[old_id].expired_at is not None
    assert (await RunApprovalService().get(_TENANT_A, old_id)).status == "expired"
    with pytest.raises(RunApprovalConflictError):
        await RunApprovalService().end(_operator(), old_id)


@pytest.mark.asyncio
async def test_approve_only_once() -> None:
    approval_id = await _approved(RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP))

    with pytest.raises(RunApprovalConflictError):
        await RunApprovalService().approve(_person(), approval_id)


@pytest.mark.asyncio
async def test_approver_needs_the_role_floor_of_every_entry() -> None:
    read = await RunApprovalService().request(
        _operator(),
        RunApprovalCreate(
            work_ref=_RUN,
            entries=[RunApprovalEntry(connector_id="meho", op_id="targets.register")],
            reason="register the new appliance",
        ),
    )

    with pytest.raises(RunApprovalRoleFloorError):
        await RunApprovalService().approve(_person(), read.id)
    # Turning the list down asks the same role floor: the Operator is refused.
    with pytest.raises(RunApprovalRoleFloorError):
        await RunApprovalService().revoke(_person(), read.id, "not now")
    assert (await RunApprovalService().get(_TENANT_A, read.id)).status == "pending"
    admin = _operator(sub="admin", kind=PrincipalKind.USER, role=TenantRole.TENANT_ADMIN)
    assert (await RunApprovalService().approve(admin, read.id)).status == "approved"


async def _request_dangerous_list() -> uuid.UUID:
    read = await RunApprovalService().request(
        _operator(),
        RunApprovalCreate(
            work_ref=_RUN,
            entries=[
                RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP),
                RunApprovalEntry(connector_id=_CONNECTOR, op_id=_DANGEROUS_OP),
            ],
            reason="build and reset one VM",
        ),
    )
    return read.id


def _approver(*, role: TenantRole, approver: bool = False, sa: bool = False) -> Operator:
    return Operator(
        sub="person-approver",
        name=None,
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=role,
        principal_kind=PrincipalKind.USER,
        approver=approver,
        self_approver=sa,
    )


@pytest.mark.parametrize(
    "person",
    [
        _approver(role=TenantRole.TENANT_ADMIN),
        _approver(role=TenantRole.OPERATOR, sa=True),
    ],
    ids=["tenant-admin", "sa-operator"],
)
@pytest.mark.asyncio
async def test_high_risk_group_approves_a_list_with_a_dangerous_op(person: Operator) -> None:
    approval_id = await _request_dangerous_list()

    assert (await RunApprovalService().approve(person, approval_id)).status == "approved"


async def _request_rights_change_list(monkeypatch: pytest.MonkeyPatch) -> uuid.UUID:
    monkeypatch.setitem(_GRANT_OPS, _WRITE_OP, _GrantOp((), ()))
    read = await RunApprovalService().request(
        _operator(),
        RunApprovalCreate(
            work_ref=_RUN,
            entries=[RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP)],
            reason="add a person to a group",
        ),
    )
    return read.id


@pytest.mark.parametrize(
    "person",
    [
        _approver(role=TenantRole.READ_ONLY, approver=True),
        _approver(role=TenantRole.OPERATOR),
        _approver(role=TenantRole.OPERATOR, sa=True),
        _approver(role=TenantRole.TENANT_ADMIN),
        _operator(sub=_PRINCIPAL, kind=PrincipalKind.USER, role=TenantRole.TENANT_ADMIN),
    ],
    ids=["approver-flag", "operator", "sa-operator", "another-admin", "the-requester-admin"],
)
@pytest.mark.asyncio
async def test_nobody_approves_a_list_with_a_rights_change(
    person: Operator, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run approval list never covers a change of rights: a person approves each call."""
    approval_id = await _request_rights_change_list(monkeypatch)

    with pytest.raises(
        RunApprovalGroupError, match="rights_change_required: entries\\[0\\]"
    ) as exc:
        await RunApprovalService().approve(person, approval_id)
    assert "A run approval list never covers it" in str(exc.value)
    assert (await RunApprovalService().get(_TENANT_A, approval_id)).status == "pending"


@pytest.mark.asyncio
async def test_list_with_an_unknown_op_is_not_approved() -> None:
    read = await RunApprovalService().request(
        _operator(),
        RunApprovalCreate(
            work_ref=_RUN,
            entries=[
                RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP),
                RunApprovalEntry(connector_id=_CONNECTOR, op_id="POST:/vcenter/not-there"),
            ],
            reason="build one VM",
        ),
    )
    admin = _approver(role=TenantRole.TENANT_ADMIN)

    with pytest.raises(RunApprovalValidationError, match=r"entries\[1\].*not found"):
        await RunApprovalService().approve(admin, read.id)
    assert (await RunApprovalService().get(_TENANT_A, read.id)).status == "pending"


@pytest.mark.parametrize(
    "expires_at",
    [
        datetime.now(UTC) - timedelta(minutes=1),
        datetime.now(UTC) + timedelta(days=8),
        datetime(2030, 1, 1),  # no time zone
    ],
)
@pytest.mark.asyncio
async def test_bad_expiry_is_refused(expires_at: datetime) -> None:
    with pytest.raises(RunApprovalValidationError):
        await RunApprovalService().request(
            _operator(),
            RunApprovalCreate(
                work_ref=_RUN,
                entries=[RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP)],
                reason="build",
                expires_at=expires_at,
            ),
        )


@pytest.mark.asyncio
async def test_wildcard_entry_is_refused() -> None:
    with pytest.raises(RunApprovalValidationError, match="exact value"):
        await RunApprovalService().request(
            _operator(),
            RunApprovalCreate(
                work_ref=_RUN,
                entries=[RunApprovalEntry(connector_id=_CONNECTOR, op_id="POST:/vcenter/*")],
                reason="build",
            ),
        )


# ---------------------------------------------------------------------------
# Through the dispatcher: the call's own audit row names the approval
# ---------------------------------------------------------------------------

_STUB_CONNECTOR = "stub-1.x"
_STUB_OP = "stub.deploy"


class _StubConnector(Connector):
    product = "stub"
    version = "1.x"
    impl_id = "stub"

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(  # type: ignore[override]
        self, target: Any, op_id: str, params: dict[str, Any]
    ) -> OperationResult:
        raise NotImplementedError


async def _stub_deploy(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"deployed": True}


@pytest.fixture
async def stub_op() -> Any:
    clear_registry()
    reset_dispatcher_caches()
    service = AsyncMock()
    service.encode_one.return_value = [0.0] * EMBEDDING_DIMENSION
    service.encode.return_value = [[0.0] * EMBEDDING_DIMENSION]
    service.dimension = EMBEDDING_DIMENSION
    register_connector_v2(product="stub", version="", impl_id="", cls=_StubConnector)
    await register_typed_operation(
        product="stub",
        version="1.x",
        impl_id="stub",
        op_id=_STUB_OP,
        handler=_stub_deploy,
        summary="Stub deploy for run approval tests.",
        description="A caution-level write a service principal needs an approval for.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="caution",
        embedding_service=service,
    )
    yield
    clear_registry()
    reset_dispatcher_caches()


@pytest.mark.asyncio
@pytest.mark.usefixtures("stub_op")
async def test_dispatch_runs_listed_call_and_dispatch_row_names_the_approval(
    run_ref: str,
) -> None:
    approval_id = await _approved(RunApprovalEntry(connector_id=_STUB_CONNECTOR, op_id=_STUB_OP))

    result = await dispatch(
        operator=_operator(), connector_id=_STUB_CONNECTOR, op_id=_STUB_OP, target=None, params={}
    )

    assert result.status == "ok", result
    async with get_sessionmaker()() as s:
        dispatch_row = (
            await s.scalars(
                select(AuditLog).where(AuditLog.method == "DISPATCH", AuditLog.path == _STUB_OP)
            )
        ).one()
    assert dispatch_row.payload["run_approval_id"] == str(approval_id)
    assert len(await _use_rows(approval_id)) == 1
    # The binding belongs to that one call.
    assert "audit_run_approval_id" not in structlog.contextvars.get_contextvars()


@pytest.mark.asyncio
@pytest.mark.usefixtures("stub_op")
async def test_dispatch_after_revoke_waits_for_approval(run_ref: str) -> None:
    approval_id = await _approved(RunApprovalEntry(connector_id=_STUB_CONNECTOR, op_id=_STUB_OP))
    await RunApprovalService().revoke(_person(), approval_id, None)

    result = await dispatch(
        operator=_operator(), connector_id=_STUB_CONNECTOR, op_id=_STUB_OP, target=None, params={}
    )

    assert result.status == "awaiting_approval", result


# ---------------------------------------------------------------------------
# The person who approved must still be allowed to approve the call
# ---------------------------------------------------------------------------

#: A tenant policy in which only an Admin approves a ``dangerous`` call.
_DANGEROUS_ADMIN = "policy: v1\napprovals:\n  levels:\n    dangerous: Admin\n"


async def _store_policy(text: str) -> None:
    parsed = parse_policy_file(text.encode())
    async with get_sessionmaker()() as s:
        s.add(TenantPolicy(tenant_id=_TENANT_A, document=document_of(parsed.model), set_by_sub="a"))
        await s.commit()


async def _raise_stored_level(op_id: str, level: str) -> None:
    async with get_sessionmaker()() as s:
        await s.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.op_id == op_id)
            .values(safety_level=level)
        )
        await s.commit()


def _admin() -> Operator:
    return _operator(sub="admin-approver", kind=PrincipalKind.USER, role=TenantRole.TENANT_ADMIN)


@pytest.mark.asyncio
async def test_the_approve_stores_the_role_and_relation_the_rule_read(run_ref: str) -> None:
    approval_id = await _approved(RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP))

    async with get_sessionmaker()() as s:
        row = await s.get(RunApproval, approval_id)
    assert row is not None
    assert (row.approver_role, row.approver_relation) == ("Operator", "any_agent")


@pytest.mark.asyncio
async def test_a_level_raised_after_an_operators_approve_ends_the_cover(run_ref: str) -> None:
    """Only an Admin approves ``dangerous``: the Operator's list does not cover the raised call."""
    await _store_policy(_DANGEROUS_ADMIN)
    target = await _target("vc-a")
    approval_id = await _approved(
        RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP, target_id=target.id)
    )
    assert (await _verdict(target))[0] is PermissionVerdict.AUTO_EXECUTE

    await _raise_stored_level(_WRITE_OP, "dangerous")
    verdict, _ = await _verdict(target, descriptor=_descriptor(safety_level="dangerous"))

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert len(await _use_rows(approval_id)) == 1
    async with get_sessionmaker()() as s:
        row = await s.get(RunApproval, approval_id)
    assert row is not None
    assert row.revoked_at is None


@pytest.mark.asyncio
async def test_a_stricter_policy_after_an_operators_approve_ends_the_cover(run_ref: str) -> None:
    target = await _target("vc-a")
    dangerous = _descriptor(_DANGEROUS_OP, safety_level="dangerous")
    approval_id = await _approved(
        RunApprovalEntry(connector_id=_CONNECTOR, op_id=_DANGEROUS_OP, target_id=target.id),
        RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP, target_id=target.id),
    )
    assert (await _verdict(target, descriptor=dangerous))[0] is PermissionVerdict.AUTO_EXECUTE

    await _store_policy(_DANGEROUS_ADMIN)

    assert (await _verdict(target, descriptor=dangerous))[0] is PermissionVerdict.NEEDS_APPROVAL
    # The other entry is still covered.
    assert (await _verdict(target))[0] is PermissionVerdict.AUTO_EXECUTE
    assert len(await _use_rows(approval_id)) == 2


@pytest.mark.asyncio
async def test_an_admins_run_approval_covers_a_call_raised_to_dangerous(run_ref: str) -> None:
    await _store_policy(_DANGEROUS_ADMIN)
    target = await _target("vc-a")
    approval_id = await _approved(
        RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP, target_id=target.id),
        approver=_admin(),
    )

    await _raise_stored_level(_WRITE_OP, "dangerous")
    verdict, reason = await _verdict(target, descriptor=_descriptor(safety_level="dangerous"))

    assert verdict is PermissionVerdict.AUTO_EXECUTE
    assert reason == f"run approval {approval_id} covers this call"


@pytest.mark.asyncio
async def test_a_run_approval_with_no_recorded_approver_covers_no_call(run_ref: str) -> None:
    approval_id = uuid.uuid4()
    now = datetime.now(UTC)
    async with get_sessionmaker()() as s:
        s.add(
            RunApproval(
                id=approval_id,
                tenant_id=_TENANT_A,
                principal_sub=_PRINCIPAL,
                work_ref=_RUN,
                entries=[{"connector_id": _CONNECTOR, "op_id": _WRITE_OP}],
                reason="build",
                requested_at=now,
                expires_at=now + timedelta(hours=1),
                approved_at=now,
                approved_by_sub="person-approver",
            )
        )
        await s.commit()

    assert (await _verdict(None))[0] is PermissionVerdict.NEEDS_APPROVAL
    assert await _use_rows(approval_id) == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("stub_op")
async def test_dispatch_of_a_call_raised_after_an_operators_approve_waits(run_ref: str) -> None:
    await _store_policy(_DANGEROUS_ADMIN)
    approval_id = await _approved(RunApprovalEntry(connector_id=_STUB_CONNECTOR, op_id=_STUB_OP))
    await _raise_stored_level(_STUB_OP, "dangerous")

    result = await dispatch(
        operator=_operator(), connector_id=_STUB_CONNECTOR, op_id=_STUB_OP, target=None, params={}
    )

    assert result.status == "awaiting_approval", result
    assert await _use_rows(approval_id) == []


async def _override_level(op_id: str, level: str) -> None:
    """A tenant override that sets the level of *op_id*."""
    async with get_sessionmaker()() as s:
        s.add(
            OperationPolicyOverride(
                tenant_id=_TENANT_A,
                product="vmware",
                version="9.0",
                impl_id="vmware-rest",
                op_id=op_id,
                safety_level=level,
                set_by_sub="admin-a",
            )
        )
        await s.commit()


#: A tenant policy in which only a Platform Admin approves a ``dangerous`` call.
_DANGEROUS_PLATFORM_ADMIN = "policy: v1\napprovals:\n  levels:\n    dangerous: Platform Admin\n"


@pytest.mark.asyncio
async def test_an_override_that_raises_the_level_after_the_approve_ends_the_cover(
    run_ref: str,
) -> None:
    """An override raises a listed ``caution`` operation to ``dangerous``: the call waits."""
    await _store_policy(_DANGEROUS_ADMIN)
    target = await _target("vc-a")
    approval_id = await _approved(
        RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP, target_id=target.id)
    )
    assert (await _verdict(target))[0] is PermissionVerdict.AUTO_EXECUTE
    await _override_level(_WRITE_OP, "dangerous")

    verdict, reason = await _verdict(target)

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None and "level in force: dangerous" in reason
    assert (
        f"run approval {approval_id} lists this call, but the person who approved it "
        "may not approve it at the level dangerous"
    ) in reason
    assert len(await _use_rows(approval_id)) == 1


@pytest.mark.asyncio
async def test_the_cover_asks_the_approve_rule_at_the_level_the_gate_decided_with(
    run_ref: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The level rises to ``destructive`` while the gate decides at ``dangerous``.

    Only a Platform Admin approves ``dangerous``; an Admin approved the list.
    The gate decides with ``dangerous``, so the approve rule answers for
    ``dangerous`` too, and the call waits.
    """
    target = await _target("vc-a")
    approval_id = await _approved(
        RunApprovalEntry(connector_id=_CONNECTOR, op_id=_DANGEROUS_OP, target_id=target.id),
        approver=_admin(),
    )
    await _store_policy(_DANGEROUS_PLATFORM_ADMIN)
    level_of_the_call = decide_call.call_level

    async def raised_right_after_the_read(*args: Any, **kwargs: Any) -> Any:
        # The real level of the call; then an override that raises it lands at once.
        answer = await level_of_the_call(*args, **kwargs)
        await _override_level(_DANGEROUS_OP, "destructive")
        return answer

    monkeypatch.setattr(decide_call, "call_level", raised_right_after_the_read)
    dangerous = _descriptor(_DANGEROUS_OP, safety_level="dangerous")

    verdict, reason = await _verdict(target, descriptor=dangerous)

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None and "level in force: dangerous" in reason
    assert await _use_rows(approval_id) == []


@pytest.mark.asyncio
async def test_the_wait_reason_names_a_run_approval_that_ends_while_the_call_is_decided(
    run_ref: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The run ends its run approval right after the gate looked it up: the reason names it."""
    target = await _target("vc-a")
    approval_id = await _approved(
        RunApprovalEntry(connector_id=_CONNECTOR, op_id=_DANGEROUS_OP, target_id=target.id)
    )
    await _store_policy(_DANGEROUS_ADMIN)
    look_up = run_approval_gate._matching_rows
    ended: list[uuid.UUID] = []

    async def ended_right_after_the_look_up(*args: Any, **kwargs: Any) -> Any:
        rows = await look_up(*args, **kwargs)
        if not ended:
            # The real end of the run approval, by the run, at once.
            await RunApprovalService().end(_operator(), approval_id)
            ended.append(approval_id)
        return rows

    monkeypatch.setattr(run_approval_gate, "_matching_rows", ended_right_after_the_look_up)
    dangerous = _descriptor(_DANGEROUS_OP, safety_level="dangerous")

    verdict, reason = await _verdict(target, descriptor=dangerous)

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert ended == [approval_id]
    assert reason is not None
    assert (
        f"run approval {approval_id} lists this call, but the person who approved it "
        "may not approve it at the level dangerous"
    ) in reason
    assert await _use_rows(approval_id) == []


# ---------------------------------------------------------------------------
# A block of the person who approved
# ---------------------------------------------------------------------------

_APPROVER = "person-approver"


def _blocking_admin(*, platform_admin: bool = False) -> Operator:
    admin = _operator(sub="admin-blocker", kind=PrincipalKind.USER, role=TenantRole.TENANT_ADMIN)
    return admin.model_copy(update={"platform_admin": platform_admin})


async def _approved_run(
    work_ref: str, *, tenant_id: uuid.UUID = _TENANT_A, approver: Operator | None = None
) -> uuid.UUID:
    """A run approval of *work_ref* that lists ``_WRITE_OP`` with no target."""
    service = RunApprovalService()
    with bound_target_view(WHOLE_TENANT):
        read = await service.request(
            _operator(tenant_id=tenant_id),
            RunApprovalCreate(
                work_ref=work_ref,
                entries=[RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP)],
                reason="build one VM",
            ),
        )
        await service.approve(approver or _person(tenant_id), read.id)
    return read.id


async def _status_of(tenant_id: uuid.UUID, run_approval_id: uuid.UUID) -> RunApprovalRead:
    return await RunApprovalService().get(tenant_id, run_approval_id)


async def _revoke_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as s:
        rows = (await s.scalars(select(AuditLog))).all()
    return [r for r in rows if r.payload.get("op_id") == "run_approval.revoke"]


async def _block_row(scope: uuid.UUID) -> None:
    """A block of the approver written straight into the table, with no revoke."""
    await _stored_block(scope)
    reset_block_cache()


async def _stored_block(scope: uuid.UUID) -> None:
    """A block of the approver that another process stored: this copy of the list is kept."""
    async with get_sessionmaker()() as s:
        s.add(
            PrincipalBlock(
                sub=_APPROVER,
                scope=str(scope),
                tenant_id=scope,
                reason="left the team",
                blocked_by_sub="admin-blocker",
                blocked_at=datetime.now(UTC),
            )
        )
        await s.commit()


@pytest.mark.asyncio
async def test_a_block_in_every_tenant_revokes_each_live_run_approval_of_the_approver(
    run_ref: str,
) -> None:
    in_a = await _approved_run(_RUN)
    in_b = await _approved_run(_RUN, tenant_id=_TENANT_B)
    other_person = _operator(sub="person-other", kind=PrincipalKind.USER)
    of_another_person = await _approved_run("run-0002", approver=other_person)
    ended_before = await _approved_run("run-0003")
    await RunApprovalService().end(_operator(), ended_before)
    admin = _blocking_admin(platform_admin=True)

    _, ended = await block_principal(admin, _APPROVER, "left the team")

    assert ended == 2
    for tenant_id, run_approval_id in ((_TENANT_A, in_a), (_TENANT_B, in_b)):
        read = await _status_of(tenant_id, run_approval_id)
        assert read.status == "revoked"
        assert read.revoked_by_sub == "admin-blocker"
        assert read.revoked_reason == BLOCKED_APPROVER_REASON
    assert (await _status_of(_TENANT_A, of_another_person)).status == "approved"
    assert (await _status_of(_TENANT_A, ended_before)).status == "ended"
    rows = await _revoke_rows()
    assert {(r.tenant_id, r.payload["run_approval_id"]) for r in rows} == {
        (_TENANT_A, str(in_a)),
        (_TENANT_B, str(in_b)),
    }
    assert {r.operator_sub for r in rows} == {"admin-blocker"}
    assert {r.payload["approved_by_sub"] for r in rows} == {_APPROVER}
    assert (await _verdict(None))[0] is PermissionVerdict.NEEDS_APPROVAL


@pytest.mark.asyncio
async def test_a_tenant_admins_block_revokes_only_the_run_approvals_of_that_tenant(
    run_ref: str,
) -> None:
    in_a = await _approved_run(_RUN)
    in_b = await _approved_run(_RUN, tenant_id=_TENANT_B)

    _, ended = await block_principal(_blocking_admin(), _APPROVER, "left the team")

    assert ended == 1
    assert (await _status_of(_TENANT_A, in_a)).status == "revoked"
    assert (await _status_of(_TENANT_B, in_b)).status == "approved"
    assert len(await _revoke_rows()) == 1
    assert (await _verdict(None))[0] is PermissionVerdict.NEEDS_APPROVAL
    in_tenant_b = _operator(tenant_id=_TENANT_B)
    assert (await _verdict(None, operator=in_tenant_b))[0] is PermissionVerdict.AUTO_EXECUTE


@pytest.mark.asyncio
async def test_a_blocked_approver_covers_no_call_also_when_the_block_revoked_nothing(
    run_ref: str,
) -> None:
    approval_id = await _approved_run(_RUN)
    assert (await _verdict(None, decide_only=True))[0] is PermissionVerdict.AUTO_EXECUTE
    # A block in another tenant changes nothing here.
    await _block_row(_TENANT_B)
    assert (await _verdict(None, decide_only=True))[0] is PermissionVerdict.AUTO_EXECUTE

    await _block_row(_TENANT_A)

    assert (await _verdict(None))[0] is PermissionVerdict.NEEDS_APPROVAL
    assert await _use_rows(approval_id) == []
    assert (await _status_of(_TENANT_A, approval_id)).status == "approved"


@pytest.mark.asyncio
@pytest.mark.usefixtures("stub_op")
async def test_dispatch_under_a_run_approval_of_a_blocked_approver_waits(run_ref: str) -> None:
    approval_id = await _approved(RunApprovalEntry(connector_id=_STUB_CONNECTOR, op_id=_STUB_OP))
    await _block_row(_TENANT_A)

    result = await dispatch(
        operator=_operator(), connector_id=_STUB_CONNECTOR, op_id=_STUB_OP, target=None, params={}
    )

    assert result.status == "awaiting_approval", result
    assert await _use_rows(approval_id) == []


@pytest.mark.asyncio
async def test_a_block_that_another_process_stored_counts_at_once_with_a_filled_copy(
    run_ref: str,
) -> None:
    approval_id = await _approved_run(_RUN)
    # This process read the block list a moment ago: its copy says "not blocked".
    assert not await is_principal_blocked(_APPROVER, _TENANT_A)

    await _stored_block(_TENANT_A)

    assert (await _verdict(None))[0] is PermissionVerdict.NEEDS_APPROVAL
    assert await _use_rows(approval_id) == []


@pytest.mark.asyncio
async def test_the_wait_reason_names_the_run_approval_of_a_blocked_approver_in_plain_words(
    run_ref: str,
) -> None:
    approval_id = await _approved_run(_RUN)
    await _block_row(_TENANT_A)

    verdict, reason = await _verdict(None)

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None
    assert f"run approval {approval_id} lists this call, but it covers no call at this time" in (
        reason
    )
    # Only admins see blocks.
    assert "blocked" not in reason


@pytest.mark.asyncio
@pytest.mark.usefixtures("stub_op")
async def test_dispatch_under_a_run_approval_does_not_run_when_the_block_list_cannot_be_read(
    run_ref: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    approval_id = await _approved(RunApprovalEntry(connector_id=_STUB_CONNECTOR, op_id=_STUB_OP))
    # The check of the caller at the start of the call reads this copy.
    assert not await is_principal_blocked(_PRINCIPAL, _TENANT_A)

    async def _unreadable(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("the database is down")

    monkeypatch.setattr(principal_block, "_load_entries", _unreadable)

    result = await dispatch(
        operator=_operator(),
        connector_id=_STUB_CONNECTOR,
        op_id=_STUB_OP,
        target=None,
        params={},
    )

    assert result.status == "error", result
    assert result.error == unavailable_refusal(_STUB_OP).error
    assert result.extras["error_code"] == "principal_block_check_unavailable"
    assert result.extras["execution_outcome"] == "not_started"
    assert await _use_rows(approval_id) == []
