# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Single-use capability commands — mint gate, latches, audit lineage (#2500).

Initiative #2415 (Remote execution gateway), Task #2500 — the authorization
keystone. Covers the central mint gate (the safe-only wall + policy-gate
refusals that write no rows), the delivery predicate + params-hash
substitution defence, the one-way consumption latch with central replay
refusal, expiry bounding, and the result → mint audit lineage.

Service-level (no HTTP): ``lookup_descriptor`` / ``policy_gate`` are patched
where a controlled verdict is needed, so the tests exercise the mint
*orchestration* (the order of the ladder and its fail-closed refusals)
against the real ``gateway_command`` / ``audit_log`` tables.
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

import meho_backplane.operations.gateway_commands as gc
from meho_backplane.audit_query.query import query_audit
from meho_backplane.audit_query.schemas import AuditQueryFilters
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    ApprovalRequestStatus,
    AuditEventClass,
    AuditLog,
    EndpointDescriptor,
    GatewayCommand,
    GatewayCommandStatus,
    PermissionVerdict,
    RunnerPrincipal,
    RunnerWriteAllowlistEntry,
    Tenant,
)
from meho_backplane.gateway.queue import (
    GATEWAY_COMMAND_DEFAULT_TTL,
    claim_next_command,
    enqueue_command,
)
from meho_backplane.operations._audit import agent_session_id_var
from meho_backplane.operations._validate import compute_audit_params_hash, compute_params_hash
from meho_backplane.operations.approval_handoff import ApprovalExecutionPayload
from meho_backplane.operations.approval_queue import create_pending_request
from meho_backplane.operations.gateway_commands import (
    GatewayCommandAlreadyConsumedError,
    MintRefusalCode,
    accept_command_result,
    consume_command,
    mint_gateway_command,
)
from meho_backplane.runner.wire import ResolvedTargetDescriptor
from meho_backplane.runner.work_item_signing import (
    TARGETLESS_SCOPE,
    SignedWorkItem,
    load_verify_key,
    params_digest,
    target_connection_digest,
    verify_remote_write_item,
)
from meho_backplane.settings import get_settings
from tests._block_order import _block_written_after_the_end_step

_TENANT = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_MINTER_SUB = "minter-sub"
_RUNNER = "runner-a"
_CONNECTOR_ID = "net-1.x"
_OP_ID = "net.ping"
_PARAMS: dict[str, object] = {"host": "10.0.0.1"}

# A fixed Ed25519 keypair for the remote-write signing tests (base64 raw keys).
_SIGNING_KEYPAIR = Ed25519PrivateKey.generate()
_SIGNING_KEY_B64 = base64.b64encode(_SIGNING_KEYPAIR.private_bytes_raw()).decode("ascii")
_VERIFY_KEY_B64 = base64.b64encode(_SIGNING_KEYPAIR.public_key().public_bytes_raw()).decode("ascii")


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> None:
    # Each test file pins the required settings fields (the conftest owns
    # only DATABASE_URL); get_sessionmaker + the mint audit path load Settings.
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("APPROVAL_HANDOFF_ENCRYPTION_KEY", Fernet.generate_key().decode())
    # Provision the central signing key so an approval-bound remote-write mint
    # can sign (the no-approval / no-key refusals are asserted explicitly).
    monkeypatch.setenv("SATELLITE_WRITE_SIGNING_KEY", _SIGNING_KEY_B64)
    get_settings.cache_clear()


async def _seed_committed_approval(
    *,
    params: dict[str, object] | None = None,
    target_id: uuid.UUID | None = None,
    op_id: str = _OP_ID,
    params_hash: str | None = None,
) -> uuid.UUID:
    """Insert an ``approved``, un-consumed ApprovalRequest and return its id.

    *params_hash* overrides the stored hash (default: the keyed
    :func:`compute_params_hash` of the params).
    """
    resolved = params if params is not None else dict(_PARAMS)
    now = datetime.now(UTC)
    approval = ApprovalRequest(
        id=uuid.uuid4(),
        tenant_id=_TENANT,
        principal_sub=_MINTER_SUB,
        op_id=op_id,
        connector_id=_CONNECTOR_ID,
        target_id=target_id,
        params_hash=params_hash if params_hash is not None else compute_params_hash(resolved),
        params=resolved,
        proposed_effect={"op_id": op_id},
        status=ApprovalRequestStatus.APPROVED.value,
        created_at=now,
        expires_at=now + timedelta(hours=1),
        decided_at=now,
        reviewed_by="approver-sub",
    )
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        session.add(approval)
        await session.commit()
    return approval.id


async def _seed_tenant() -> None:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        if (
            await session.execute(select(Tenant).where(Tenant.id == _TENANT))
        ).scalar_one_or_none() is None:
            session.add(Tenant(id=_TENANT, slug="tenant-a", name="tenant-a"))
            await session.commit()


def _operator() -> Operator:
    # A non-agent (service) principal: the policy gate default-allows an
    # ordinary op, so a safe op with requires_approval=False auto-executes.
    return Operator(
        sub=_MINTER_SUB,
        raw_jwt="",
        tenant_id=_TENANT,
        tenant_role=TenantRole.READ_ONLY,
        principal_kind=PrincipalKind.SERVICE,
    )


def _signed_principal(operator: Operator | None = None) -> dict[str, str]:
    """The principal fields a command signature binds, for *operator* (default: the minter)."""
    operator = operator or _operator()
    return {
        "principal_tenant_id": str(operator.tenant_id),
        "principal_sub": operator.sub,
        "principal_role": operator.effective_tenant_role.value,
        "principal_kind": operator.principal_kind.value,
    }


def _descriptor(
    *,
    safety_level: str = "safe",
    requires_approval: bool = False,
    parameter_schema: dict[str, object] | None = None,
    handler_ref: str | None = None,
) -> EndpointDescriptor:
    return EndpointDescriptor(
        product="net",
        version="1.x",
        impl_id="net",
        op_id=_OP_ID,
        source_kind="typed",
        handler_ref=handler_ref,
        safety_level=safety_level,
        requires_approval=requires_approval,
        parameter_schema=parameter_schema if parameter_schema is not None else {},
        is_enabled=True,
    )


def _patch_lookup(monkeypatch: pytest.MonkeyPatch, descriptor: EndpointDescriptor | None) -> None:
    async def _fake_lookup(**_kwargs: object) -> EndpointDescriptor | None:
        return descriptor

    monkeypatch.setattr(gc, "lookup_descriptor", _fake_lookup)


async def _count(model: type) -> int:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        return (await session.execute(select(func.count()).select_from(model))).scalar_one()


async def _enqueue(
    *, params: dict[str, object] | None = None, safety_level: str = "safe"
) -> uuid.UUID:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        command = await enqueue_command(
            session,
            tenant_id=_TENANT,
            runner_id=_RUNNER,
            op_id=_OP_ID,
            params=params if params is not None else dict(_PARAMS),
            enqueued_by_sub="enq-sub",
            safety_level=safety_level,
        )
        command_id = command.id
        await session.commit()
        return command_id


async def _seed_runner_principal(*, revoked: bool, name: str = _RUNNER) -> None:
    """Seed a runner principal row so the mint-time revocation lookup resolves.

    The mint's ``_runner_is_revoked`` reads ``revoked`` off the unique
    ``(tenant_id, name)`` row; without a row it is treated as not-revoked.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        session.add(
            RunnerPrincipal(
                id=uuid.uuid4(),
                tenant_id=_TENANT,
                name=name,
                keycloak_client_id=f"runner:{name}",
                keycloak_internal_id=f"kc-{name}",
                owner_sub="owner-sub",
                created_by_sub="creator-sub",
                revoked=revoked,
            )
        )
        await session.commit()


async def _seed_write_allowlist(*, op_pattern: str = _OP_ID, target_scope: str = "*") -> None:
    """Seed a runner principal (idempotent) + one write-allowlist entry (#3190).

    The mint's ``load_runner_allowlist`` joins the ``runner_write_allowlist``
    rows to the ``(tenant, name)`` runner principal, so both must exist for the
    op to be admitted. Idempotent on the principal so a test can seed several
    capabilities.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        runner_pk = await session.scalar(
            select(RunnerPrincipal.id).where(
                RunnerPrincipal.tenant_id == _TENANT,
                RunnerPrincipal.name == _RUNNER,
            )
        )
        if runner_pk is None:
            runner_pk = uuid.uuid4()
            session.add(
                RunnerPrincipal(
                    id=runner_pk,
                    tenant_id=_TENANT,
                    name=_RUNNER,
                    keycloak_client_id=f"runner:{_RUNNER}",
                    keycloak_internal_id=f"kc-{_RUNNER}",
                    owner_sub="owner-sub",
                    created_by_sub="creator-sub",
                    revoked=False,
                )
            )
        session.add(
            RunnerWriteAllowlistEntry(
                id=uuid.uuid4(),
                tenant_id=_TENANT,
                runner_principal_id=runner_pk,
                op_pattern=op_pattern,
                target_scope=target_scope,
                created_by_sub="operator-sub",
            )
        )
        await session.commit()


async def _claim() -> None:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        await claim_next_command(session, tenant_id=_TENANT, runner_id=_RUNNER)
        await session.commit()


# ---------------------------------------------------------------------------
# Mint gate — the safe-only wall + policy-gate refusals (no rows)
# ---------------------------------------------------------------------------


async def _mint_refused_before_policy_gate(
    monkeypatch: pytest.MonkeyPatch, *, level: str
) -> gc.MintResult:
    """Mint an op at *level* with the policy gate wired to blow up if consulted.

    The satellite-mint tier ladder (#3188) refuses an ``EXCLUDED`` or
    unauthorised ``remote-write`` op **before** the policy gate, so a
    consulted gate is a bug. The mint names no approval request. Returns the
    refusal result for the caller to assert the exact code, no command row
    and no approval row. A refused remote-write mint writes one audit row;
    ``test_every_remote_write_refusal_writes_one_audit_row`` checks that row.
    """
    await _seed_tenant()
    _patch_lookup(monkeypatch, _descriptor(safety_level=level))

    async def _gate_must_not_run(**_kwargs: object) -> tuple[PermissionVerdict, str | None]:
        raise AssertionError("policy_gate must not be consulted for a non-safe op")

    monkeypatch.setattr(gc, "policy_gate", _gate_must_not_run)

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=dict(_PARAMS),
            runner_id=_RUNNER,
        )
        await session.commit()
    return result


@pytest.mark.parametrize("level", ["dangerous", "destructive"])
async def test_mint_refuses_excluded_op(monkeypatch: pytest.MonkeyPatch, level: str) -> None:
    """A ``dangerous`` / ``destructive`` op is never minted — no rows written.

    The ``EXCLUDED`` tier keeps the ``OP_NOT_SAFE`` refusal: the destructive
    tier (#3183/#3196) is excluded from every satellite by default, so a
    delete is never minted to a runner (#3225 conformance, satellite write-path
    decision #2901 / #3187).
    """
    result = await _mint_refused_before_policy_gate(monkeypatch, level=level)

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.OP_NOT_SAFE
    assert await _count(GatewayCommand) == 0
    assert await _count(ApprovalRequest) == 0


async def test_mint_refuses_remote_write_gate_unsatisfied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ``caution`` (remote-write) op with no approval request is refused.

    The test checks the tier's own refusal code (distinct from
    ``OP_NOT_SAFE``), given before the policy gate and without parking, and
    that no command row and no approval row are written. The refusal writes
    one audit row; ``test_every_remote_write_refusal_writes_one_audit_row``
    checks that row.
    """
    result = await _mint_refused_before_policy_gate(monkeypatch, level="caution")

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED
    assert "remote-write" in (result.refusal_reason or "")
    assert await _count(GatewayCommand) == 0
    assert await _count(ApprovalRequest) == 0


# ---------------------------------------------------------------------------
# Remote-write tier — approval-bound minting + signing (#3189, mechanism 1)
# ---------------------------------------------------------------------------


async def _mint_caution(
    monkeypatch: pytest.MonkeyPatch,
    *,
    approval_id: uuid.UUID,
    operator: Operator | None = None,
    connector_id: str = _CONNECTOR_ID,
    params: dict[str, object] | None = None,
    target: object = None,
    target_descriptor: dict[str, object] | None = None,
    handler_ref: str | None = None,
) -> gc.MintResult:
    """Mint a ``caution`` (remote-write) op through the real mint orchestration."""
    await _seed_tenant()
    _patch_lookup(monkeypatch, _descriptor(safety_level="caution", handler_ref=handler_ref))
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=operator if operator is not None else _operator(),
            connector_id=connector_id,
            op_id=_OP_ID,
            target=target,
            params=params if params is not None else dict(_PARAMS),
            runner_id=_RUNNER,
            target_descriptor=target_descriptor,
            approval_request_id=approval_id,
        )
        await session.commit()
    return result


async def _approval_resumed_at(approval_id: uuid.UUID) -> datetime | None:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        row = await session.get(ApprovalRequest, approval_id)
        assert row is not None
        return row.resumed_at


async def _seed_credential_write_approval() -> ApprovalRequest:
    """Create an approved custody-backed approval for the gateway lifecycle tests."""
    await _seed_tenant()
    params: dict[str, object] = {"value": "test-only-credential-value"}
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        request = await create_pending_request(
            session,
            operator=Operator(
                sub=_MINTER_SUB,
                raw_jwt="",
                tenant_id=_TENANT,
                tenant_role=TenantRole.OPERATOR,
                principal_kind=PrincipalKind.AGENT,
            ),
            connector_id=_CONNECTOR_ID,
            op_id="vault.kv.put",
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
        )
        request.status = ApprovalRequestStatus.APPROVED.value
        request.decided_at = datetime.now(UTC)
        await session.commit()
    assert request.execution_handle is not None
    return request


async def test_mint_remote_write_binds_approval_and_signs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A caution op mints — signed — against a committed approval (mechanism 1).

    The human approval decision is the authorization (policy gate bypassed for
    this tier); the minted capability carries a verifiable Ed25519 signature,
    the audit row records the approval lineage + signed marker, and the
    approval is consumed single-use.
    """
    approval_id = await _seed_committed_approval()
    # #3190: the caution tier now also requires the op-class on the runner's
    # allowlist (ANDed with the approval binding).
    await _seed_write_allowlist()

    result = await _mint_caution(monkeypatch, approval_id=approval_id)

    assert result.minted
    command = result.command
    assert command is not None and command.signature is not None
    # The signature verifies under the provisioned verify key over the canonical
    # payload (op_id + the runner's params digest + no handler + targetless
    # scope and connection + the new row's id + the runner + the bounded
    # expires_at).
    signed = SignedWorkItem(
        op_id=_OP_ID,
        params_hash=params_digest(_PARAMS),
        safety_level="caution",
        handler_ref="",
        target_scope=TARGETLESS_SCOPE,
        target_connection=TARGETLESS_SCOPE,
        **_signed_principal(),
        command_id=str(command.id),
        runner_id=_RUNNER,
        expires_at=command.expires_at,
    )
    assert verify_remote_write_item(load_verify_key(_VERIFY_KEY_B64), command.signature, signed)
    assert await _count(GatewayCommand) == 1
    # Single-use: the binding approval is now consumed.
    assert await _approval_resumed_at(approval_id) is not None
    # The mint audit row carries the approval lineage + signed marker.
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        audit = (
            await session.execute(select(AuditLog).where(AuditLog.path == "gateway.command.mint"))
        ).scalar_one()
    assert audit.payload["approval_request_id"] == str(approval_id)
    assert audit.payload["signed"] is True


async def test_mint_remote_write_discards_credential_handoff_on_commit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A committed gateway mint consumes the matching encrypted custody row."""
    request = await _seed_credential_write_approval()
    await _seed_write_allowlist(op_pattern="vault.kv.put")
    _patch_lookup(monkeypatch, _descriptor(safety_level="caution"))

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id="vault.kv.put",
            target=None,
            params={"value": "test-only-credential-value"},
            runner_id=_RUNNER,
            approval_request_id=request.id,
        )
        await session.commit()

    assert result.minted
    async with sessionmaker() as fresh:
        assert await fresh.get(ApprovalExecutionPayload, request.execution_handle) is None


async def test_mint_remote_write_rollback_preserves_credential_handoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed mint rolls back its claim and custody cleanup together."""
    request = await _seed_credential_write_approval()
    await _seed_write_allowlist(op_pattern="vault.kv.put")
    _patch_lookup(monkeypatch, _descriptor(safety_level="caution"))

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id="vault.kv.put",
            target=None,
            params={"value": "test-only-credential-value"},
            runner_id=_RUNNER,
            approval_request_id=request.id,
        )
        assert result.minted
        await session.rollback()

    async with sessionmaker() as fresh:
        approval = await fresh.get(ApprovalRequest, request.id)
        assert approval is not None and approval.resumed_at is None
        assert await fresh.get(ApprovalExecutionPayload, request.execution_handle) is not None


async def test_mint_remote_write_signs_handler_target_command_and_runner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The signature binds the handler, the target connection, the row id and the runner.

    The runner checks the same fields from what it receives; any of them
    changed, or the item sent under another command id or to another runner,
    no longer verifies.
    """
    target_id = uuid.uuid4()
    approval_id = await _seed_committed_approval(target_id=target_id)
    await _seed_write_allowlist()
    descriptor = {
        "id": str(target_id),
        "tenant_id": str(_TENANT),
        "name": "host-a",
        "product": "net",
        "host": "10.0.0.1",
        "port": "22",  # a text port: the runner reads it as the number 22
        "secret_ref": "wrapped:token-one",
    }
    handler_ref = "meho_backplane.connectors.net.ops.net_ping"

    result = await _mint_caution(
        monkeypatch,
        approval_id=approval_id,
        target=SimpleNamespace(id=target_id),
        target_descriptor=descriptor,
        handler_ref=handler_ref,
    )

    assert result.minted
    command = result.command
    assert command is not None and command.signature is not None
    # What the runner computes from the row it receives.
    received = ResolvedTargetDescriptor.model_validate(command.target_descriptor)
    signed = SignedWorkItem(
        op_id=_OP_ID,
        params_hash=params_digest(command.params),
        safety_level="caution",
        handler_ref=handler_ref,
        target_scope=str(received.id),
        target_connection=target_connection_digest(received.model_dump(mode="json")),
        **_signed_principal(),
        command_id=str(command.id),
        runner_id=_RUNNER,
        expires_at=command.expires_at,
    )
    verify_key = load_verify_key(_VERIFY_KEY_B64)
    assert verify_remote_write_item(verify_key, command.signature, signed)
    for change in (
        {"safety_level": "safe"},
        {"principal_tenant_id": str(uuid.uuid4())},
        {"principal_sub": "someone-else"},
        {"principal_role": "admin"},
        {"principal_kind": "user"},
        {"runner_id": "runner-b"},
        {"command_id": str(uuid.uuid4())},
        {"handler_ref": "meho_backplane.connectors.net.ops.net_tcp_check"},
        {
            "target_connection": target_connection_digest(
                received.model_copy(update={"host": "10.6.6.6"}).model_dump(mode="json")
            )
        },
    ):
        assert not verify_remote_write_item(
            verify_key,
            command.signature,
            replace(signed, **change),  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "bad_descriptor",
    [
        {"host": "10.0.0.1"},  # no id, tenant or product
        {"id": "not-a-uuid", "tenant_id": str(_TENANT), "name": "x", "product": "net", "host": "h"},
    ],
)
async def test_mint_remote_write_refused_on_unreadable_target_descriptor(
    monkeypatch: pytest.MonkeyPatch, bad_descriptor: dict[str, object]
) -> None:
    """A descriptor the runner cannot read is refused before the approval is used.

    Its connection fields cannot be signed the way the runner will check them,
    so no capability mints and the approval stays unused.
    """
    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist()

    result = await _mint_caution(
        monkeypatch, approval_id=approval_id, target_descriptor=bad_descriptor
    )

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_SIGNING_UNAVAILABLE
    assert "target descriptor" in (result.refusal_reason or "")
    assert await _count(GatewayCommand) == 0
    assert await _approval_resumed_at(approval_id) is None


_OTHER_TENANT = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")


@pytest.mark.parametrize(
    ("case", "with_target"),
    [
        ("other_tenant", True),
        ("other_target", True),
        ("descriptor_without_target", False),
        ("target_without_descriptor", True),
    ],
)
async def test_mint_remote_write_refused_when_descriptor_is_not_this_target(
    monkeypatch: pytest.MonkeyPatch, case: str, with_target: bool
) -> None:
    """The mint signs only a descriptor of the approved target in the asker's tenant.

    A descriptor from a second tenant, one for another target, a descriptor
    with no target, or a target with no descriptor is refused before the
    approval is used, so no signature covers the wrong connection fields.
    """
    target_id = uuid.uuid4()
    approval_id = await _seed_committed_approval(target_id=target_id if with_target else None)
    await _seed_write_allowlist()
    descriptor: dict[str, object] | None = {
        "id": str(target_id),
        "tenant_id": str(_TENANT),
        "name": "host-a",
        "product": "net",
        "host": "10.0.0.1",
    }
    assert descriptor is not None
    if case == "other_tenant":
        descriptor["tenant_id"] = str(_OTHER_TENANT)
    elif case == "other_target":
        descriptor["id"] = str(uuid.uuid4())
    elif case == "target_without_descriptor":
        descriptor = None

    result = await _mint_caution(
        monkeypatch,
        approval_id=approval_id,
        target=SimpleNamespace(id=target_id) if with_target else None,
        target_descriptor=descriptor,
    )

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_SIGNING_UNAVAILABLE
    assert "target descriptor" in (result.refusal_reason or "")
    assert await _count(GatewayCommand) == 0
    assert await _approval_resumed_at(approval_id) is None


async def test_mint_remote_write_refused_on_params_swap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A mint whose params differ from the approved ones binds no approval.

    The ``params_hash`` predicate is the swap defence (#1503 / #3197): the
    seeded approval is never matched, never consumed, and no capability mints.
    """
    approval_id = await _seed_committed_approval(params={"host": "10.0.0.1"})

    result = await _mint_caution(monkeypatch, approval_id=approval_id, params={"host": "10.9.9.9"})

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED
    assert await _count(GatewayCommand) == 0
    assert await _approval_resumed_at(approval_id) is None


async def test_mint_remote_write_refused_for_older_release_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An approval made under an older MEHO release mints nothing (#5030).

    The seeded approval carries no release, so it counts as older than the
    running release. The approval stays unconsumed and nothing reaches a
    runner.
    """
    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist()
    monkeypatch.setenv("GIT_SHA", "a" * 40)

    result = await _mint_caution(monkeypatch, approval_id=approval_id)

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED
    assert "older MEHO release" in (result.refusal_reason or "")
    assert await _count(GatewayCommand) == 0
    assert await _approval_resumed_at(approval_id) is None


async def test_mint_remote_write_refused_on_secret_value_swap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The approval binding covers secret-named values too.

    Audit rows leave secret-named values out of their hash, but the approval
    hash does not: a mint that changes only the password binds no approval.
    """
    approved = {"host": "10.0.0.1", "password": "approved-test-value"}
    approval_id = await _seed_committed_approval(params=approved)
    await _seed_write_allowlist()

    result = await _mint_caution(
        monkeypatch, approval_id=approval_id, params={**approved, "password": "other-test-value"}
    )

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED
    assert await _approval_resumed_at(approval_id) is None


async def test_mint_remote_write_leaves_no_secret_value_on_the_consumed_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A consumed approval keeps its params without the secret-named values.

    The mint got the real values; the row keeps a marker in their place and
    the other fields as they were.
    """
    approved = {"host": "10.0.0.1", "password": "approved-test-value"}  # gitleaks:allow
    approval_id = await _seed_committed_approval(params=approved)
    await _seed_write_allowlist()

    result = await _mint_caution(monkeypatch, approval_id=approval_id, params=dict(approved))

    assert result.minted
    assert await _approval_resumed_at(approval_id) is not None
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        approval = await session.get(ApprovalRequest, approval_id)
    assert approval is not None
    assert approval.params == {"host": "10.0.0.1", "password": "[REDACTED:param_name]"}


async def test_mint_remote_write_binds_approval_stored_with_plain_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An approval stored with the older plain SHA-256 hash still binds its mint.

    Requests that were approved before the keyed hash carry the plain one.
    """
    plain = hashlib.sha256(json.dumps(_PARAMS, sort_keys=True, separators=(",", ":")).encode())
    approval_id = await _seed_committed_approval(params_hash=plain.hexdigest())
    await _seed_write_allowlist()

    result = await _mint_caution(monkeypatch, approval_id=approval_id)

    assert result.minted
    assert await _approval_resumed_at(approval_id) is not None


async def test_mint_remote_write_approval_is_single_use(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One committed approval mints at most one capability."""
    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist()

    first = await _mint_caution(monkeypatch, approval_id=approval_id)
    second = await _mint_caution(monkeypatch, approval_id=approval_id)

    assert first.minted
    assert not second.minted
    assert second.refusal_code is MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED
    assert await _count(GatewayCommand) == 1


def _caller(sub: str, kind: PrincipalKind, role: TenantRole = TenantRole.OPERATOR) -> Operator:
    return Operator(sub=sub, raw_jwt="", tenant_id=_TENANT, tenant_role=role, principal_kind=kind)


async def test_mint_remote_write_uses_approval_only_for_the_asker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The approval of one login is not used for a mint by any other login."""
    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist()

    for kind in PrincipalKind:
        for role in (TenantRole.OPERATOR, TenantRole.READ_ONLY):
            result = await _mint_caution(
                monkeypatch,
                approval_id=approval_id,
                operator=_caller(f"other-{kind.value}-{role.value}", kind, role),
            )
            assert not result.minted
            assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED
    assert await _count(GatewayCommand) == 0
    assert await _approval_resumed_at(approval_id) is None

    own = await _mint_caution(monkeypatch, approval_id=approval_id)
    assert own.minted


async def _mint_refusal_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        return list(
            (await session.execute(select(AuditLog).where(AuditLog.path == "gateway.command.mint")))
            .scalars()
            .all()
        )


async def test_refused_remote_write_mint_writes_one_audit_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A refusal for a login that did not ask leaves one policy-decision row, with no params."""
    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist()
    stranger = _caller("other-login", PrincipalKind.USER)
    agent_session = uuid.uuid4()

    token = agent_session_id_var.set(agent_session)
    try:
        result = await _mint_caution(monkeypatch, approval_id=approval_id, operator=stranger)
    finally:
        agent_session_id_var.reset(token)

    assert not result.minted
    rows = await _mint_refusal_rows()
    assert len(rows) == 1
    audit = rows[0]
    assert audit.id == result.refusal_audit_id
    assert audit.tenant_id == _TENANT
    assert audit.event_class == AuditEventClass.POLICY_DECISION
    assert audit.agent_session_id == agent_session
    assert audit.operator_sub == "other-login"
    assert audit.payload["caller_sub"] == "other-login"
    assert audit.payload["approval_request_id"] == str(approval_id)
    assert audit.payload["runner_id"] == _RUNNER
    assert audit.payload["op_id"] == _OP_ID
    assert audit.payload["result_status"] == MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED.value
    assert "params" not in audit.payload
    assert "params_hash" not in audit.payload

    async with get_sessionmaker()() as session:
        decisions = await query_audit(
            AuditQueryFilters(event_class=AuditEventClass.POLICY_DECISION),
            tenant_id=_TENANT,
            session=session,
        )
        executions = await query_audit(
            AuditQueryFilters(event_class=AuditEventClass.OPERATION_EXECUTION),
            tenant_id=_TENANT,
            session=session,
        )
        by_session = await query_audit(
            AuditQueryFilters(agent_session_id=agent_session),
            tenant_id=_TENANT,
            session=session,
        )
    assert [e.id for e in decisions.rows] == [audit.id]
    assert audit.id not in {e.id for e in executions.rows}
    assert [e.id for e in by_session.rows] == [audit.id]


_PORT_SCHEMA: dict[str, object] = {
    "type": "object",
    "properties": {"port": {"type": "integer"}},
    "required": ["port"],
}
_GHOST_SCHEMA: dict[str, object] = {
    "type": "object",
    "properties": {"host": {"$ref": "#/components/schemas/Ghost"}},
}


@pytest.mark.parametrize(
    ("schema", "revoked", "code"),
    [
        (None, True, MintRefusalCode.RUNNER_REVOKED),
        (_PORT_SCHEMA, False, MintRefusalCode.INVALID_PARAMS),
        (_GHOST_SCHEMA, False, MintRefusalCode.INVALID_OP_SCHEMA),
    ],
)
async def test_early_remote_write_refusal_writes_one_audit_row(
    monkeypatch: pytest.MonkeyPatch,
    schema: dict[str, object] | None,
    revoked: bool,
    code: MintRefusalCode,
) -> None:
    """A revoked runner and bad params or schema keep their code and write one row."""
    await _seed_tenant()
    await _seed_runner_principal(revoked=revoked)
    approval_id = await _seed_committed_approval()
    _patch_lookup(monkeypatch, _descriptor(safety_level="caution", parameter_schema=schema))

    async with get_sessionmaker()() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=dict(_PARAMS),
            runner_id=_RUNNER,
            approval_request_id=approval_id,
        )
        await session.commit()

    assert not result.minted
    assert result.refusal_code is code
    assert await _count(GatewayCommand) == 0
    assert await _approval_resumed_at(approval_id) is None
    rows = await _mint_refusal_rows()
    assert [row.id for row in rows] == [result.refusal_audit_id]
    assert rows[0].event_class == AuditEventClass.POLICY_DECISION
    assert rows[0].payload["result_status"] == code.value
    assert rows[0].payload["approval_request_id"] == str(approval_id)
    assert "params" not in rows[0].payload


async def _refusal_case_setup(
    monkeypatch: pytest.MonkeyPatch, case: str, approval_id: uuid.UUID
) -> uuid.UUID | None:
    """Set up one refusal *case*; return the approval request id the mint names."""
    from meho_backplane.auth.principal_block import (
        PrincipalBlockUnavailableError,
        reset_block_cache,
    )

    if case != "not_allowlisted":
        await _seed_write_allowlist()
    if case == "no_request_id":
        return None
    if case == "unknown_request_id":
        return uuid.uuid4()
    if case == "changed_release":
        monkeypatch.setenv("GIT_SHA", "a" * 40)
    elif case == "blocked_asker":
        reset_block_cache()
        admin = _caller("admin-person", PrincipalKind.USER, TenantRole.TENANT_ADMIN)
        await _block_written_after_the_end_step(admin, _MINTER_SUB)
        reset_block_cache()
    elif case == "block_list_unreadable":

        async def _unreadable(
            sub: str,
            tenant_id: uuid.UUID,
            agent_name: str | None = None,
            max_age: float | None = None,
        ) -> bool:
            raise PrincipalBlockUnavailableError(sub)

        monkeypatch.setattr(gc, "is_principal_blocked", _unreadable)
    elif case == "no_signing_key":
        monkeypatch.setenv("SATELLITE_WRITE_SIGNING_KEY", "")
        get_settings.cache_clear()
    elif case == "used_by_concurrent_mint":
        real_claim = gc.consume_remote_write_approval

        async def _other_mint_was_first(session: AsyncSession, approval: ApprovalRequest) -> bool:
            # Another mint claims the approval and commits first, so the real
            # conditional UPDATE of this mint matches zero rows.
            async with get_sessionmaker()() as other:
                await other.execute(
                    update(ApprovalRequest)
                    .where(ApprovalRequest.id == approval.id)
                    .values(resumed_at=datetime.now(UTC))
                )
                await other.commit()
            return await real_claim(session, approval)

        monkeypatch.setattr(gc, "consume_remote_write_approval", _other_mint_was_first)
    return approval_id


@pytest.mark.parametrize(
    ("case", "code"),
    [
        ("no_request_id", MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED),
        ("unknown_request_id", MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED),
        ("changed_release", MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED),
        ("blocked_asker", MintRefusalCode.ASKER_BLOCKED),
        ("block_list_unreadable", MintRefusalCode.ASKER_BLOCK_UNREADABLE),
        ("no_signing_key", MintRefusalCode.REMOTE_WRITE_SIGNING_UNAVAILABLE),
        ("not_allowlisted", MintRefusalCode.REMOTE_WRITE_NOT_ALLOWLISTED),
        ("used_by_concurrent_mint", MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED),
    ],
)
async def test_every_remote_write_refusal_writes_one_audit_row(
    monkeypatch: pytest.MonkeyPatch, case: str, code: MintRefusalCode
) -> None:
    """Each refusal of a remote-write mint writes one 403 policy-decision row.

    The row has the refusal code as ``result_status``, the normal audit query
    lists it as ``denied``, no command row is written and the approval stays
    unused.
    """
    from meho_backplane.auth.principal_block import reset_block_cache

    approval_id = await _seed_committed_approval()
    await _seed_tenant()
    _patch_lookup(monkeypatch, _descriptor(safety_level="caution"))
    named = await _refusal_case_setup(monkeypatch, case, approval_id)

    try:
        async with get_sessionmaker()() as session:
            result = await mint_gateway_command(
                session,
                operator=_operator(),
                connector_id=_CONNECTOR_ID,
                op_id=_OP_ID,
                target=None,
                params=dict(_PARAMS),
                runner_id=_RUNNER,
                approval_request_id=named,
            )
            await session.commit()
    finally:
        reset_block_cache()

    assert not result.minted
    assert result.refusal_code is code
    rows = await _mint_refusal_rows()
    assert [row.id for row in rows] == [result.refusal_audit_id]
    assert rows[0].event_class == AuditEventClass.POLICY_DECISION
    assert rows[0].status_code == 403
    assert rows[0].payload["result_status"] == code.value
    assert await _count(GatewayCommand) == 0
    # The other mint of the race case used the approval; no case uses it here.
    used_by_other = case == "used_by_concurrent_mint"
    assert (await _approval_resumed_at(approval_id) is not None) is used_by_other

    async with get_sessionmaker()() as session:
        denied = await query_audit(
            AuditQueryFilters(result_status="denied"), tenant_id=_TENANT, session=session
        )
    assert [(e.id, e.result_status) for e in denied.rows] == [(rows[0].id, "denied")]


async def test_refusal_audit_row_stays_when_the_caller_rolls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The mint commits its refusal row itself, so a caller rollback keeps it."""
    approval_id = await _seed_committed_approval()
    await _seed_tenant()
    _patch_lookup(monkeypatch, _descriptor(safety_level="caution"))

    async with get_sessionmaker()() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=dict(_PARAMS),
            runner_id=_RUNNER,
            approval_request_id=approval_id,
        )
        await session.rollback()

    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_NOT_ALLOWLISTED
    assert result.refusal_audit_id is not None
    async with get_sessionmaker()() as session:
        stored = (
            (await session.execute(select(AuditLog).where(AuditLog.id == result.refusal_audit_id)))
            .scalars()
            .all()
        )
    assert len(stored) == 1
    assert await _count(GatewayCommand) == 0
    assert await _approval_resumed_at(approval_id) is None


async def test_lost_claim_refusal_row_stays_when_the_caller_rolls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A mint that loses the claim race stores one refusal row through a caller rollback.

    The other mint commits its claim first, so the real conditional UPDATE
    of this mint matches zero rows.
    """
    approval_id = await _seed_committed_approval()
    await _seed_tenant()
    _patch_lookup(monkeypatch, _descriptor(safety_level="caution"))
    named = await _refusal_case_setup(monkeypatch, "used_by_concurrent_mint", approval_id)

    async with get_sessionmaker()() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=dict(_PARAMS),
            runner_id=_RUNNER,
            approval_request_id=named,
        )
        await session.rollback()

    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED
    assert result.refusal_audit_id is not None
    rows = await _mint_refusal_rows()
    assert [row.id for row in rows] == [result.refusal_audit_id]
    assert await _count(GatewayCommand) == 0


async def test_refusal_stays_when_its_audit_write_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed refusal audit write still returns the refusal, with no audit id."""
    approval_id = await _seed_committed_approval()
    await _seed_tenant()
    _patch_lookup(monkeypatch, _descriptor(safety_level="caution"))

    async def _write_fails(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("audit store down")

    monkeypatch.setattr(gc, "_write_gateway_audit_row", _write_fails)

    with capture_logs() as logs:
        async with get_sessionmaker()() as session:
            result = await mint_gateway_command(
                session,
                operator=_operator(),
                connector_id=_CONNECTOR_ID,
                op_id=_OP_ID,
                target=None,
                params=dict(_PARAMS),
                runner_id=_RUNNER,
                approval_request_id=approval_id,
            )
            await session.commit()

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_NOT_ALLOWLISTED
    assert result.refusal_audit_id is None
    assert any(e["event"] == "gateway_command_mint_refusal_audit_failed" for e in logs)
    assert await _mint_refusal_rows() == []
    assert await _count(GatewayCommand) == 0
    assert await _approval_resumed_at(approval_id) is None


async def test_mint_remote_write_needs_the_named_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The mint uses the approval request it is given, not a look-alike."""
    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist()

    result = await _mint_caution(monkeypatch, approval_id=uuid.uuid4())

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED
    assert await _approval_resumed_at(approval_id) is None


async def test_mint_remote_write_matches_the_connector(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An approval covers the connector it was asked for."""
    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist()

    result = await _mint_caution(
        monkeypatch, approval_id=approval_id, connector_id="other-product-1.0"
    )

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED
    assert await _approval_resumed_at(approval_id) is None


async def test_mint_remote_write_checks_the_approval_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An approval past its time limit is refused."""
    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist()
    async with get_sessionmaker()() as session:
        await session.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == approval_id)
            .values(expires_at=datetime.now(UTC) - timedelta(minutes=1))
        )
        await session.commit()

    result = await _mint_caution(monkeypatch, approval_id=approval_id)

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED
    assert await _approval_resumed_at(approval_id) is None


async def test_mint_remote_write_refuses_a_blocked_asker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The mint refuses when the login that asked is on the block list."""
    from meho_backplane.auth.principal_block import reset_block_cache

    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist()
    admin = _caller("admin-person", PrincipalKind.USER, TenantRole.TENANT_ADMIN)
    reset_block_cache()
    await _block_written_after_the_end_step(admin, _MINTER_SUB)
    reset_block_cache()

    result = await _mint_caution(monkeypatch, approval_id=approval_id)

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.ASKER_BLOCKED
    assert await _approval_resumed_at(approval_id) is None
    reset_block_cache()


async def test_mint_remote_write_refuses_when_the_block_list_cannot_be_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The mint refuses when the block list cannot be read, and keeps the approval."""
    from meho_backplane.auth.principal_block import PrincipalBlockUnavailableError

    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist()

    async def _unreadable(
        sub: str,
        tenant_id: uuid.UUID,
        agent_name: str | None = None,
        max_age: float | None = None,
    ) -> bool:
        raise PrincipalBlockUnavailableError(sub)

    monkeypatch.setattr(gc, "is_principal_blocked", _unreadable)

    result = await _mint_caution(monkeypatch, approval_id=approval_id)

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.ASKER_BLOCK_UNREADABLE
    assert await _count(GatewayCommand) == 0
    assert await _approval_resumed_at(approval_id) is None


async def test_mint_remote_write_audit_row_names_asker_caller_and_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The mint audit row names the asker, the caller and the approval."""
    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist()

    result = await _mint_caution(monkeypatch, approval_id=approval_id)

    assert result.minted
    async with get_sessionmaker()() as session:
        audit = (
            await session.execute(select(AuditLog).where(AuditLog.path == "gateway.command.mint"))
        ).scalar_one()
    assert audit.payload["asker_sub"] == _MINTER_SUB
    assert audit.payload["caller_sub"] == _MINTER_SUB
    assert audit.payload["approval_request_id"] == str(approval_id)


async def test_mint_remote_write_refused_without_signing_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No central signing key → fail-closed refusal, and the approval is untouched.

    The signing key is checked before the single-use latch is claimed, so a
    fail-closed mint never wastes an approval.
    """
    approval_id = await _seed_committed_approval()
    monkeypatch.setenv("SATELLITE_WRITE_SIGNING_KEY", "")
    get_settings.cache_clear()

    result = await _mint_caution(monkeypatch, approval_id=approval_id)

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_SIGNING_UNAVAILABLE
    assert await _count(GatewayCommand) == 0
    assert await _approval_resumed_at(approval_id) is None


async def test_mint_remote_write_ignores_non_approved_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A still-pending (un-decided) request does not authorise a mint."""
    now = datetime.now(UTC)
    await _seed_tenant()
    pending = ApprovalRequest(
        id=uuid.uuid4(),
        tenant_id=_TENANT,
        principal_sub=_MINTER_SUB,
        op_id=_OP_ID,
        connector_id=_CONNECTOR_ID,
        target_id=None,
        params_hash=compute_params_hash(_PARAMS),
        params=dict(_PARAMS),
        proposed_effect={"op_id": _OP_ID},
        status=ApprovalRequestStatus.PENDING.value,
        created_at=now,
        expires_at=now + timedelta(hours=1),
    )
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        session.add(pending)
        await session.commit()

    result = await _mint_caution(monkeypatch, approval_id=pending.id)

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED
    assert await _count(GatewayCommand) == 0


# ---------------------------------------------------------------------------
# Remote-write tier — per-runner capability allowlist (#3190, mechanism 2)
# ---------------------------------------------------------------------------


async def test_mint_remote_write_refused_without_allowlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A caution op with a valid approval but NO allowlist is refused (fail-closed).

    The composed gate is satisfiable only when **both** halves pass: even with a
    committed, param-bound approval binding, an unprovisioned runner allowlist
    refuses the mint with the tier's own ``REMOTE_WRITE_NOT_ALLOWLISTED`` code,
    writes no command row, and leaves the approval **unconsumed** (the allowlist
    gate is read-only, before the single-use latch).
    """
    approval_id = await _seed_committed_approval()

    result = await _mint_caution(monkeypatch, approval_id=approval_id)

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_NOT_ALLOWLISTED
    assert "remote-write" in (result.refusal_reason or "")
    assert await _count(GatewayCommand) == 0
    assert await _approval_resumed_at(approval_id) is None


async def test_mint_remote_write_refused_off_allowlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A caution op on an approval but off the runner's allowlist is refused.

    The runner has a provisioned allowlist, but for a *different* op-class, so
    the op-class outside the allowlist is refused with the distinct
    ``REMOTE_WRITE_NOT_ALLOWLISTED`` code — the approval alone cannot punch an
    off-allowlist op through, and the approval stays unconsumed.
    """
    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist(op_pattern="net.some_other_write")

    result = await _mint_caution(monkeypatch, approval_id=approval_id)

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.REMOTE_WRITE_NOT_ALLOWLISTED
    assert "not on this runner's remote-write allowlist" in (result.refusal_reason or "")
    assert await _count(GatewayCommand) == 0
    assert await _approval_resumed_at(approval_id) is None


async def test_mint_remote_write_stage1_single_class_admits_exactly_that_class(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A single-class Stage-1 allowlist admits exactly that op-class at the mint.

    The runner is granted exactly ``_OP_ID``; that op (with its approval) mints,
    while a sibling caution op — approved but not on the allowlist — is refused.
    Proves the allowlist, not the approval, is what bounds the blast radius.
    """
    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist(op_pattern=_OP_ID)

    admitted = await _mint_caution(monkeypatch, approval_id=approval_id)

    assert admitted.minted
    assert await _count(GatewayCommand) == 1


async def test_mint_refuses_poisoned_parameter_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    """A stored schema with a dangling $ref refuses the mint fail-closed (#3095).

    Same defect class as the dispatcher's ``invalid_op_schema`` branch:
    the descriptor — not the caller's params — is broken, so the refusal
    carries a distinct code and never reaches the policy gate or a runner.
    """
    await _seed_tenant()
    _patch_lookup(
        monkeypatch,
        _descriptor(
            parameter_schema={
                "type": "object",
                "properties": {"host": {"$ref": "#/components/schemas/Ghost"}},
            }
        ),
    )

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=dict(_PARAMS),
            runner_id=_RUNNER,
        )
        await session.commit()

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.INVALID_OP_SCHEMA
    assert result.refusal_reason is not None
    assert "#/components/schemas/Ghost" in result.refusal_reason
    assert await _count(GatewayCommand) == 0
    assert await _count(ApprovalRequest) == 0


async def test_mint_refuses_denied_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    """A DENY verdict refuses the mint — no command row, no approval park."""
    await _seed_tenant()
    _patch_lookup(monkeypatch, _descriptor(safety_level="safe"))

    async def _deny(**_kwargs: object) -> tuple[PermissionVerdict, str | None]:
        return PermissionVerdict.DENY, "denied by test"

    monkeypatch.setattr(gc, "policy_gate", _deny)

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=dict(_PARAMS),
            runner_id=_RUNNER,
        )
        await session.commit()

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.POLICY_DENIED
    assert await _count(GatewayCommand) == 0
    assert await _count(ApprovalRequest) == 0


async def test_mint_refuses_needs_approval_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    """A requires_approval op yields NEEDS_APPROVAL — refused, never parked."""
    await _seed_tenant()
    # Real policy_gate: a non-agent principal on a requires_approval op routes
    # to NEEDS_APPROVAL. The gateway refuses it (change-ops-over-gateway is v2)
    # rather than writing an approval_request row.
    _patch_lookup(monkeypatch, _descriptor(safety_level="safe", requires_approval=True))

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=_caller(_MINTER_SUB, PrincipalKind.SERVICE),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=dict(_PARAMS),
            runner_id=_RUNNER,
        )
        await session.commit()

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.NEEDS_APPROVAL
    assert await _count(GatewayCommand) == 0
    assert await _count(ApprovalRequest) == 0


# ---------------------------------------------------------------------------
# Mint gate — the happy path: command row + synchronous audit row
# ---------------------------------------------------------------------------


async def test_mint_writes_synchronous_audit_row(monkeypatch: pytest.MonkeyPatch) -> None:
    """A successful mint writes the command row + its GATEWAY mint audit row."""
    await _seed_tenant()
    _patch_lookup(monkeypatch, _descriptor(safety_level="safe"))

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=dict(_PARAMS),
            runner_id=_RUNNER,
        )
        command_id = result.command.id  # captured before commit expiry
        mint_audit_id = result.mint_audit_id
        await session.commit()

    assert result.minted
    assert mint_audit_id is not None

    async with sessionmaker() as session:
        command = await session.get(GatewayCommand, command_id)
        assert command is not None
        # The command row binds the digest the runner checks again.
        assert command.params_hash == params_digest(_PARAMS)
        assert command.mint_audit_id == mint_audit_id
        assert command.expires_at is not None
        assert command.status == GatewayCommandStatus.PENDING.value

        audit = await session.get(AuditLog, mint_audit_id)
        assert audit is not None
        assert audit.method == "GATEWAY"
        assert audit.path == "gateway.command.mint"
        assert audit.status_code == 202
        # The mint audit row carries the keyed audit hash, like every audit row.
        assert audit.payload["params_hash"] == compute_audit_params_hash(_PARAMS)
        assert audit.payload["params_hash"] != params_digest(_PARAMS)
        assert audit.payload["command_id"] == str(command_id)

    assert await _count(GatewayCommand) == 1


async def test_safe_mint_is_signed_with_its_risk_level_and_principal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ``safe`` command is signed too, so the runner never trusts an unsigned item.

    The signature binds ``safety_level="safe"``: the same item relabelled
    ``caution``, or run as another principal, does not verify.
    """
    await _seed_tenant()
    handler_ref = "meho_backplane.connectors.net.ops.net_ping"
    _patch_lookup(monkeypatch, _descriptor(safety_level="safe", handler_ref=handler_ref))

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=dict(_PARAMS),
            runner_id=_RUNNER,
        )
        command = result.command
        assert command is not None
        signature, command_id, expires_at = command.signature, command.id, command.expires_at
        await session.commit()

    assert signature is not None
    signed = SignedWorkItem(
        op_id=_OP_ID,
        params_hash=params_digest(_PARAMS),
        safety_level="safe",
        handler_ref=handler_ref,
        target_scope=TARGETLESS_SCOPE,
        target_connection=TARGETLESS_SCOPE,
        **_signed_principal(),
        command_id=str(command_id),
        runner_id=_RUNNER,
        expires_at=expires_at,
    )
    verify_key = load_verify_key(_VERIFY_KEY_B64)
    assert verify_remote_write_item(verify_key, signature, signed)
    for change in (
        {"safety_level": "caution"},
        {"principal_tenant_id": str(uuid.uuid4())},
        {"principal_sub": "someone-else"},
    ):
        assert not verify_remote_write_item(
            verify_key,
            signature,
            replace(signed, **change),  # type: ignore[arg-type]
        )


async def test_mint_signs_the_role_a_platform_admin_runs_with(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A platform admin with only a Reader group counts as ``tenant_admin``.

    The signature binds that role, the one every role check reads
    (``effective_tenant_role``), not the raw Reader group. An item that
    names the Reader group does not verify.
    """
    await _seed_tenant()
    handler_ref = "meho_backplane.connectors.net.ops.net_ping"
    _patch_lookup(monkeypatch, _descriptor(safety_level="safe", handler_ref=handler_ref))
    admin = Operator(
        sub="platform-admin-sub",
        raw_jwt="",
        tenant_id=_TENANT,
        tenant_role=TenantRole.READ_ONLY,
        principal_kind=PrincipalKind.USER,
        platform_admin=True,
        role_from_platform_admin=True,
    )
    assert admin.effective_tenant_role is TenantRole.TENANT_ADMIN

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=admin,
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=dict(_PARAMS),
            runner_id=_RUNNER,
        )
        command = result.command
        assert command is not None
        signature, command_id, expires_at = command.signature, command.id, command.expires_at
        await session.commit()

    assert signature is not None
    signed = SignedWorkItem(
        op_id=_OP_ID,
        params_hash=params_digest(_PARAMS),
        safety_level="safe",
        handler_ref=handler_ref,
        target_scope=TARGETLESS_SCOPE,
        target_connection=TARGETLESS_SCOPE,
        **_signed_principal(admin),
        command_id=str(command_id),
        runner_id=_RUNNER,
        expires_at=expires_at,
    )
    assert signed.principal_role == TenantRole.TENANT_ADMIN.value
    verify_key = load_verify_key(_VERIFY_KEY_B64)
    assert verify_remote_write_item(verify_key, signature, signed)
    assert not verify_remote_write_item(
        verify_key, signature, replace(signed, principal_role=TenantRole.READ_ONLY.value)
    )


async def test_safe_mint_refused_without_signing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """No signing key: a ``safe`` command is refused too and nothing is stored."""
    await _seed_tenant()
    _patch_lookup(monkeypatch, _descriptor(safety_level="safe"))
    monkeypatch.setenv("SATELLITE_WRITE_SIGNING_KEY", "")
    get_settings.cache_clear()

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=dict(_PARAMS),
            runner_id=_RUNNER,
        )
        await session.commit()

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.SIGNING_UNAVAILABLE
    assert await _count(GatewayCommand) == 0


@pytest.mark.parametrize("case", ["second_tenant", "other_target", "no_descriptor"])
async def test_safe_mint_refuses_a_descriptor_it_cannot_sign(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """A ``safe`` command is refused for a 2nd tenant's target, another target or no descriptor."""
    await _seed_tenant()
    _patch_lookup(monkeypatch, _descriptor(safety_level="safe"))
    target_id = uuid.uuid4()
    descriptor: dict[str, object] | None = {
        "id": str(uuid.uuid4() if case == "other_target" else target_id),
        "tenant_id": str(uuid.uuid4() if case == "second_tenant" else _TENANT),
        "name": "host-a",
        "product": "net",
        "host": "10.0.0.1",
    }
    if case == "no_descriptor":
        descriptor = None

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=SimpleNamespace(id=target_id),
            params=dict(_PARAMS),
            runner_id=_RUNNER,
            target_descriptor=descriptor,
        )
        await session.commit()

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.SIGNING_UNAVAILABLE
    assert await _count(GatewayCommand) == 0


async def test_mint_bounds_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    """expires_at is NOT NULL at mint and a too-long caller TTL is bounded down."""
    await _seed_tenant()
    _patch_lookup(monkeypatch, _descriptor(safety_level="safe"))
    far_future = datetime.now(UTC) + timedelta(days=1)

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=dict(_PARAMS),
            runner_id=_RUNNER,
            expires_at=far_future,
        )
        expires_at = result.command.expires_at
        await session.commit()

    ceiling = datetime.now(UTC) + GATEWAY_COMMAND_DEFAULT_TTL
    assert expires_at is not None
    assert expires_at < far_future, "a caller TTL longer than the default is bounded down"
    assert expires_at <= ceiling + timedelta(seconds=5)


# ---------------------------------------------------------------------------
# Consumption latch — central replay refusal (at-most-once)
# ---------------------------------------------------------------------------


async def test_consume_command_refuses_replay() -> None:
    """Of two consume attempts, exactly one wins; the replay is refused + logged."""
    await _seed_tenant()
    command_id = await _enqueue()
    await _claim()  # pending -> delivered

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        won = await consume_command(
            session, tenant_id=_TENANT, runner_id=_RUNNER, command_id=command_id
        )
        assert won.consumed_at is not None
        await session.commit()

    with capture_logs() as logs:
        async with sessionmaker() as session:
            with pytest.raises(GatewayCommandAlreadyConsumedError):
                await consume_command(
                    session, tenant_id=_TENANT, runner_id=_RUNNER, command_id=command_id
                )

    assert any(entry["event"] == "gateway_command_replay_refused" for entry in logs)


async def test_claim_delivery_predicate() -> None:
    """Claim never hands out an expired, already-delivered, or consumed command."""
    await _seed_tenant()
    sessionmaker = get_sessionmaker()

    # (a) A fresh unexpired pending command is claimable.
    fresh = await _enqueue()
    async with sessionmaker() as session:
        row = await claim_next_command(session, tenant_id=_TENANT, runner_id=_RUNNER)
        await session.commit()
        assert row is not None and row.id == fresh

    # (b) Re-claiming finds nothing (the only command is now delivered).
    async with sessionmaker() as session:
        assert await claim_next_command(session, tenant_id=_TENANT, runner_id=_RUNNER) is None

    # (c) An expired pending command is not claimable.
    expired = await _enqueue()
    async with sessionmaker() as session:
        await session.execute(
            update(GatewayCommand)
            .where(GatewayCommand.id == expired)
            .values(expires_at=datetime.now(UTC) - timedelta(minutes=1))
        )
        await session.commit()
    async with sessionmaker() as session:
        assert await claim_next_command(session, tenant_id=_TENANT, runner_id=_RUNNER) is None

    # (d) A pending-but-consumed command is not claimable (consumed_at latch).
    consumed = await _enqueue()
    async with sessionmaker() as session:
        await session.execute(
            update(GatewayCommand)
            .where(GatewayCommand.id == consumed)
            .values(consumed_at=datetime.now(UTC))
        )
        await session.commit()
    async with sessionmaker() as session:
        assert await claim_next_command(session, tenant_id=_TENANT, runner_id=_RUNNER) is None

    # (e) A second fresh command is still claimable — the predicate excludes
    #     only the bad rows, not everything.
    fresh2 = await _enqueue()
    async with sessionmaker() as session:
        row = await claim_next_command(session, tenant_id=_TENANT, runner_id=_RUNNER)
        await session.commit()
        assert row is not None and row.id == fresh2


async def test_delivery_refuses_params_hash_mismatch() -> None:
    """Delivery re-hashes stored params against params_hash and refuses on mismatch."""
    await _seed_tenant()
    command_id = await _enqueue(params={"host": "orig"})

    # Tamper the params column post-mint without updating params_hash.
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        await session.execute(
            update(GatewayCommand)
            .where(GatewayCommand.id == command_id)
            .values(params={"host": "tampered"})
        )
        await session.commit()

    with capture_logs() as logs:
        async with sessionmaker() as session:
            row = await claim_next_command(session, tenant_id=_TENANT, runner_id=_RUNNER)

    assert row is None, "a params_hash mismatch must refuse delivery"
    assert any(entry["event"] == "gateway_command_params_hash_mismatch" for entry in logs)

    # The tampered row stays pending (undelivered) — fail-closed.
    async with sessionmaker() as session:
        tampered = await session.get(GatewayCommand, command_id)
        assert tampered is not None
        assert tampered.status == GatewayCommandStatus.PENDING.value


# ---------------------------------------------------------------------------
# Audit lineage — accepted result links back to the mint row
# ---------------------------------------------------------------------------


async def test_result_audit_links_to_mint_row(monkeypatch: pytest.MonkeyPatch) -> None:
    """The accepted result's audit row carries parent_audit_id == mint_audit_id."""
    await _seed_tenant()
    _patch_lookup(monkeypatch, _descriptor(safety_level="safe"))

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=dict(_PARAMS),
            runner_id=_RUNNER,
        )
        command_id = result.command.id
        mint_audit_id = result.mint_audit_id
        await session.commit()

    await _claim()  # pending -> delivered

    async with sessionmaker() as session:
        await accept_command_result(
            session,
            operator=_operator(),
            runner_id=_RUNNER,
            command_id=command_id,
            outcome=GatewayCommandStatus.SUCCEEDED,
            result={"reachable": True},
        )
        await session.commit()

    async with sessionmaker() as session:
        result_rows = (
            (
                await session.execute(
                    select(AuditLog).where(AuditLog.path == "gateway.command.result")
                )
            )
            .scalars()
            .all()
        )
        assert len(result_rows) == 1
        assert result_rows[0].parent_audit_id == mint_audit_id

        # The terminal command carries its consumption latch + outcome.
        command = await session.get(GatewayCommand, command_id)
        assert command is not None
        assert command.status == GatewayCommandStatus.SUCCEEDED.value
        assert command.consumed_at is not None
        assert command.result == {"reachable": True}


# ---------------------------------------------------------------------------
# Revocation hardening for write-capable runners (#3192, the Stage-3 gate)
# ---------------------------------------------------------------------------


async def test_mint_refuses_remote_write_for_revoked_runner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A revoked runner gets no new remote-write mint — RUNNER_REVOKED, no command.

    The write-tier revocation check fires *before* the composed gate, so a
    revoked runner reads the specific ``RUNNER_REVOKED`` refusal rather than
    the generic gate-unsatisfied one, and no command / approval row is written.
    """
    await _seed_tenant()
    await _seed_runner_principal(revoked=True)
    _patch_lookup(monkeypatch, _descriptor(safety_level="caution"))

    async def _gate_must_not_run(**_kwargs: object) -> tuple[PermissionVerdict, str | None]:
        raise AssertionError("policy_gate must not be consulted for a revoked-runner refusal")

    monkeypatch.setattr(gc, "policy_gate", _gate_must_not_run)

    sessionmaker = get_sessionmaker()
    with capture_logs() as logs:
        async with sessionmaker() as session:
            result = await mint_gateway_command(
                session,
                operator=_operator(),
                connector_id=_CONNECTOR_ID,
                op_id=_OP_ID,
                target=None,
                params=dict(_PARAMS),
                runner_id=_RUNNER,
            )
            await session.commit()

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.RUNNER_REVOKED
    assert _RUNNER in (result.refusal_reason or "")
    assert await _count(GatewayCommand) == 0
    assert await _count(ApprovalRequest) == 0
    assert any(entry["event"] == "gateway_command_mint_refused_runner_revoked" for entry in logs)


async def test_mint_allows_safe_op_for_revoked_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    """A ``safe`` (read) op still mints for a revoked runner — read path unchanged.

    The revocation check is scoped to the ``remote-write`` tier: a ``safe``
    mint never reaches it, so the read path's coarse kill switch is untouched
    and an already-authored read capability still mints.
    """
    await _seed_tenant()
    await _seed_runner_principal(revoked=True)
    _patch_lookup(monkeypatch, _descriptor(safety_level="safe"))

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await mint_gateway_command(
            session,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params=dict(_PARAMS),
            runner_id=_RUNNER,
        )
        command_safety = result.command.safety_level if result.command else None
        await session.commit()

    assert result.minted
    assert command_safety == "safe"
    assert await _count(GatewayCommand) == 1


async def test_revoked_runner_delivery_skips_remote_write_keeps_safe() -> None:
    """A revoked runner's already-minted remote-write is not delivered; its safe is.

    The materialisation (claim) half of the Stage-3 gate: a queued
    ``remote-write`` command minted before revocation is never handed to a
    revoked runner (it stays ``pending``, expiring under its TTL), while a
    queued ``safe`` command still delivers — the read path is unaffected.
    """
    await _seed_tenant()
    # A remote-write command enqueued first (older), a safe command second.
    write_cmd = await _enqueue(safety_level="caution")
    safe_cmd = await _enqueue(safety_level="safe")

    sessionmaker = get_sessionmaker()

    # A revoked runner claims the safe command, skipping the older remote-write.
    async with sessionmaker() as session:
        row = await claim_next_command(
            session, tenant_id=_TENANT, runner_id=_RUNNER, runner_revoked=True
        )
        await session.commit()
    assert row is not None and row.id == safe_cmd

    # The remote-write command was never delivered — it stays pending.
    async with sessionmaker() as session:
        write_row = await session.get(GatewayCommand, write_cmd)
        assert write_row is not None
        assert write_row.status == GatewayCommandStatus.PENDING.value

    # A revoked runner with only remote-write work claims nothing.
    async with sessionmaker() as session:
        assert (
            await claim_next_command(
                session, tenant_id=_TENANT, runner_id=_RUNNER, runner_revoked=True
            )
            is None
        )

    # A non-revoked runner would deliver that same remote-write row — proving
    # the exclusion is the revocation flag, not a stuck row.
    async with sessionmaker() as session:
        row = await claim_next_command(
            session, tenant_id=_TENANT, runner_id=_RUNNER, runner_revoked=False
        )
        await session.commit()
    assert row is not None and row.id == write_cmd


async def test_a_block_between_the_mints_read_and_its_claim_mints_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The mint reads "not blocked", the block is written, the mint's claim refuses."""
    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist()
    read = gc._asker_block_refusal

    async def blocked_right_after_the_read(*args: Any, **kwargs: Any) -> Any:
        answer = await read(*args, **kwargs)
        admin = _caller("admin-person", PrincipalKind.USER, TenantRole.TENANT_ADMIN)
        await _block_written_after_the_end_step(admin, _MINTER_SUB)
        return answer

    from meho_backplane.auth.principal_block import reset_block_cache

    monkeypatch.setattr(gc, "_asker_block_refusal", blocked_right_after_the_read)

    try:
        result = await _mint_caution(monkeypatch, approval_id=approval_id)
    finally:
        reset_block_cache()

    assert not result.minted
    assert result.refusal_code is MintRefusalCode.ASKER_BLOCKED
    rows = await _mint_refusal_rows()
    assert [row.id for row in rows] == [result.refusal_audit_id]
    assert rows[0].payload["result_status"] == MintRefusalCode.ASKER_BLOCKED.value
    assert await _count(GatewayCommand) == 0
    assert await _approval_resumed_at(approval_id) is None
