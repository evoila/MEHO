# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A run approval and an operation that reads a credential.

* A request is checked by the level in force, the check of grant create: a
  ``dangerous`` credential read (``vault.kv.read``, ``vault.kv.list``) can be
  asked for. An operation whose calls all wait for a person
  (``k8s.secret.read_to_ref``) is refused.
* Show and approve name in ``entries_that_wait`` each listed entry that a
  run approval does not cover: one that the level check refuses, and a read
  that shows a secret only with ``reveal_secret``, for those calls.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
import structlog
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AuditLog,
    EndpointDescriptor,
    PermissionVerdict,
    RunApproval,
    ServicePrincipalGrant,
)
from meho_backplane.operations._audit import work_ref_var
from meho_backplane.operations._lookup import lookup_descriptor
from meho_backplane.operations._validate import policy_gate
from meho_backplane.operations.credential_read import (
    raise_descriptor_for_reveal,
)
from meho_backplane.operations.reveal_console_only import REVEAL_RULE_TEXT
from meho_backplane.operations.run_approval_gate import _never_covered
from meho_backplane.operations.run_approval_schemas import RunApprovalCreate, RunApprovalEntry
from meho_backplane.operations.run_approvals import (
    RunApprovalService,
    RunApprovalValidationError,
)
from meho_backplane.operations.service_grants import (
    credential_grant_reason,
)
from meho_backplane.operations.typed_register import (
    run_typed_op_registrars,
)
from meho_backplane.policy.evaluate import Verdict
from meho_backplane.policy.store import connector_id_of
from meho_backplane.settings import get_settings
from tests._confirmed_facts import confirmed_facts

_TENANT = uuid.uuid4()
_PRINCIPAL = "svc-run-credential-reads"
_RUN = "run-credential-reads"
_K8S_READ = "k8s.secret.read_to_ref"
_ONLY_GRANT = "svc-only-a-standing-grant"
_ONLY_RUN_APPROVAL = "svc-only-a-run-approval"

_FROM_TODAY = {
    PermissionVerdict.AUTO_EXECUTE: Verdict.RUN,
    PermissionVerdict.NEEDS_APPROVAL: Verdict.WAIT,
    PermissionVerdict.DENY: Verdict.DENY,
}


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


def _operator(
    sub: str = _PRINCIPAL, kind: PrincipalKind = PrincipalKind.SERVICE, **extra: bool
) -> Operator:
    return Operator(
        sub=sub,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN if extra else TenantRole.OPERATOR,
        principal_kind=kind,
        **extra,
    )


async def _register_all() -> list[EndpointDescriptor]:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    await run_typed_op_registrars(embedding_service=embedding)
    async with get_sessionmaker()() as session:
        rows = list((await session.execute(select(EndpointDescriptor))).scalars())
        session.expunge_all()
    return rows


def _reads_a_credential(row: EndpointDescriptor) -> bool:
    return credential_grant_reason(row.op_id, row.op_class) is not None


async def _approved_before_upgrade(
    rows: list[EndpointDescriptor], principal_sub: str = _PRINCIPAL
) -> uuid.UUID:
    """A live run approval that lists *rows*, written straight to the table."""
    approval_id = uuid.uuid4()
    now = datetime.now(UTC)
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            RunApproval(
                id=approval_id,
                tenant_id=_TENANT,
                principal_sub=principal_sub,
                work_ref=_RUN,
                entries=[{"connector_id": connector_id_of(r), "op_id": r.op_id} for r in rows],
                reason="test: credential reads and one write",
                requested_at=now,
                expires_at=now + timedelta(hours=1),
                approved_at=now,
                approved_by_sub="person-approver",
                approver_role="Platform Admin",
                approver_relation="any_agent",
            )
        )
    return approval_id


async def _gate(
    row: EndpointDescriptor, work_ref: str | None, *, reveal_secret: bool = False
) -> tuple[PermissionVerdict, str]:
    """The answer of the policy gate, as the dispatcher asks it for one call."""
    descriptor = await lookup_descriptor(
        tenant_id=_TENANT,
        product=row.product,
        version=row.version,
        impl_id=row.impl_id,
        op_id=row.op_id,
    )
    assert descriptor is not None, row.op_id
    raise_descriptor_for_reveal(descriptor, reveal_secret=reveal_secret)
    token = work_ref_var.set(work_ref)
    try:
        verdict, reason = await policy_gate(
            operator=_operator(),
            descriptor=descriptor,
            target=None,
            connector_id=connector_id_of(descriptor),
        )
    finally:
        work_ref_var.reset(token)
    return verdict, reason or ""


async def _use_rows(approval_id: uuid.UUID) -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        rows = (
            await session.scalars(select(AuditLog).where(AuditLog.path == "approval.decision"))
        ).all()
    return [r for r in rows if r.payload.get("run_approval_id") == str(approval_id)]


def _a_covered_write(rows: list[EndpointDescriptor]) -> EndpointDescriptor:
    """A ``caution`` operation that waits for approval and that a run approval covers."""
    for row in sorted(rows, key=lambda r: (r.impl_id, r.op_id)):
        if row.safety_level == "caution" and row.requires_approval and not _never_covered(row):
            return row
    raise AssertionError("the registry has no caution operation that a run approval covers")


def _request_for(write: EndpointDescriptor, secret_read: EndpointDescriptor) -> RunApprovalCreate:
    return RunApprovalCreate(
        work_ref=_RUN,
        entries=[
            RunApprovalEntry(connector_id=connector_id_of(write), op_id=write.op_id),
            RunApprovalEntry(connector_id=connector_id_of(secret_read), op_id=secret_read.op_id),
        ],
        reason="read one secret into a reference",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", ["vault.kv.read", "vault.kv.list"])
async def test_a_request_may_list_a_dangerous_credential_read(op_id: str) -> None:
    rows = await _register_all()
    secret_read = next(row for row in rows if row.op_id == op_id)

    read = await RunApprovalService().request(
        _operator(), _request_for(_a_covered_write(rows), secret_read)
    )

    assert read.status == "pending"
    assert [entry.op_id for entry in read.entries][1] == op_id


@pytest.mark.asyncio
async def test_a_request_that_lists_an_operation_whose_calls_all_wait_is_refused() -> None:
    rows = await _register_all()
    secret_read = next(row for row in rows if row.op_id == _K8S_READ)

    with pytest.raises(RunApprovalValidationError) as refused:
        await RunApprovalService().request(
            _operator(), _request_for(_a_covered_write(rows), secret_read)
        )

    assert refused.value.message.startswith(
        f"entries[1]: every call of op {_K8S_READ!r} waits for a person"
    )
    assert "no run approval covers it" in refused.value.message


async def _pending_before_upgrade(rows: list[EndpointDescriptor]) -> uuid.UUID:
    """A pending request that lists *rows*, written straight to the table."""
    approval_id = uuid.uuid4()
    now = datetime.now(UTC)
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            RunApproval(
                id=approval_id,
                tenant_id=_TENANT,
                principal_sub=_PRINCIPAL,
                work_ref=_RUN,
                entries=[{"connector_id": connector_id_of(r), "op_id": r.op_id} for r in rows],
                reason="test: asked before the upgrade",
                requested_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
    return approval_id


@pytest.mark.asyncio
async def test_show_and_approve_name_each_entry_that_a_run_approval_does_not_cover() -> None:
    rows = await _register_all()
    by_id = {row.op_id: row for row in rows}
    listed = [
        _a_covered_write(rows),
        by_id[_K8S_READ],
        by_id["vault.kv.read"],
        by_id["vault.kv.list"],
        by_id["vault.token.create"],
    ]
    service = RunApprovalService()
    approval_id = await _pending_before_upgrade(listed)

    shown = await service.get(_TENANT, approval_id)
    notes = shown.entries_that_wait or []
    # ``vault.kv.list`` and ``vault.token.create`` are covered by their level: no note.
    assert [(n.entry, n.op_id) for n in notes] == [(1, _K8S_READ), (2, "vault.kv.read")]
    assert notes[0].reason.startswith(f"every call of op '{_K8S_READ}' waits for a person")
    assert notes[0].reason.endswith("so no run approval covers it")
    # Over a token such a call is refused and makes no approval request, so
    # the note says "refused", and "waits" only of a call from the web console.
    assert notes[1].reason == (
        "op 'vault.kv.read' reads a credential. A run approval never covers a call with "
        "reveal_secret. Over a token, the command line or MCP such a call is refused "
        f"before any approval request exists: it does not wait. {REVEAL_RULE_TEXT} "
        "A call from the web console waits for a person"
    )
    assert "each call with reveal_secret waits" not in notes[1].reason
    approver = _operator("person-approver", PrincipalKind.USER, approver=True, self_approver=True)
    approved = await service.approve(approver, approval_id)
    assert approved.status == "approved"
    assert approved.entries_that_wait == notes
    (in_list,) = await service.list_(_TENANT)
    assert in_list.entries_that_wait is None


@pytest.mark.asyncio
async def test_a_request_without_a_credential_entry_has_no_entry_that_waits() -> None:
    rows = await _register_all()
    write = _a_covered_write(rows)
    read = await RunApprovalService().request(
        _operator(),
        RunApprovalCreate(
            work_ref=_RUN,
            entries=[RunApprovalEntry(connector_id=connector_id_of(write), op_id=write.op_id)],
            reason="one write",
        ),
    )
    assert read.entries_that_wait == []


def _ingested_row(op_id: str, **fields: object) -> EndpointDescriptor:
    return EndpointDescriptor(
        product="example",
        version="1.0",
        impl_id="example-rest",
        op_id=op_id,
        method="GET",
        source_kind="ingested",
        safety_level="caution",
        requires_approval=True,
        tenant_id=None,
        **fields,
        # A person confirmed its facts, so the call does not wait for that.
        **confirmed_facts("GET"),
    )


async def _seed_grants(rows: list[EndpointDescriptor], principal_sub: str = _PRINCIPAL) -> None:
    """A live standing grant per row."""
    async with get_sessionmaker()() as session, session.begin():
        for row in rows:
            session.add(
                ServicePrincipalGrant(
                    tenant_id=_TENANT,
                    principal_sub=principal_sub,
                    op_id=row.op_id,
                    connector_id=connector_id_of(row),
                    target_id=None,
                    reason="test: every operation",
                    created_by_sub="test-admin",
                )
            )


async def _seed_grant_and_run_approval(rows: list[EndpointDescriptor]) -> None:
    """A live standing grant per row, and one live run approval that lists every row."""
    await _seed_grants(rows)
    await _approved_before_upgrade(rows)


async def _seed_ingested_rows() -> None:
    """One row that stores the ``credential_read`` class, one with a caller-address field."""
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            _ingested_row(
                "GET:/v1/example/tokens/{name}", op_class="credential_read", parameter_schema={}
            )
        )
        session.add(
            _ingested_row(
                "GET:/v1/example/probe",
                parameter_schema={
                    "type": "object",
                    "properties": {"host": {"type": "string", "x-meho-caller-address": True}},
                },
            )
        )


async def _decide(row: EndpointDescriptor, principal_sub: str) -> tuple[PermissionVerdict, str]:
    """The answer of the policy gate for one call of *row* under the run :data:`_RUN`."""
    descriptor = await lookup_descriptor(
        tenant_id=_TENANT,
        product=row.product,
        version=row.version,
        impl_id=row.impl_id,
        op_id=row.op_id,
    )
    assert descriptor is not None, row.op_id
    token = work_ref_var.set(_RUN)
    try:
        verdict, reason = await policy_gate(
            operator=_operator(principal_sub),
            descriptor=descriptor,
            target=None,
            connector_id=connector_id_of(descriptor),
            decide_only=True,
        )
    finally:
        work_ref_var.reset(token)
    return verdict, reason or ""


async def _never_runs(**_: object) -> dict[str, object]:
    raise AssertionError("a call that waits for a person never runs")


async def _all_rows() -> list[EndpointDescriptor]:
    async with get_sessionmaker()() as session:
        rows = list((await session.execute(select(EndpointDescriptor))).scalars())
        session.expunge_all()
    return rows
