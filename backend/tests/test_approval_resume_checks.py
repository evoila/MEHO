# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An approved run goes only to the target and preview the person approved.

This suite pins the checks every approved run makes before it starts:

* The request stores a hash of the target's connection settings. The run
  is refused when a connection field of the target changed (for example
  its host), and runs when only the name changed.
* The agent's own resume of a direct request runs against the target the
  request saved by id, never the name the agent used when it parked.
* A request with a preview hash builds the preview again. The run is
  refused when the hash differs, and runs when it matches.
* A run refused because the target changed, or no longer resolves, is
  recorded: one audit row, the refusal as the stored run result, the
  one-resumer claim taken, and the stored run input deleted.
* A waiting agent that loses the one-resumer claim gets the stored
  outcome of the run the other caller made: the refusal, or the result
  of the run. No stored result yet gives an answer that says the outcome
  is not known.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

import meho_backplane.operations._request_preview as preview_module
import meho_backplane.operations.dispatcher as dispatcher_module
import meho_backplane.operations.meta_tools as meta_tools_module
from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus, AuditLog
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_handoff import ApprovalExecutionPayload
from meho_backplane.operations.approval_queue import (
    IdempotencyKeyConflictError,
    claim_resume,
    create_pending_request,
    rehydrate_run_target,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.approval_resume_checks import (
    TARGET_HASH_FIELDS,
    compute_target_hash,
)
from meho_backplane.settings import get_settings

pytestmark = pytest.mark.asyncio

_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-0000000a7a05")
_OP_ID = "resumecheck.op"
_CONNECTOR_ID = "resumecheck-1.x"
_PARAMS: dict[str, Any] = {"vm": "vm-7"}
_PREVIEW: dict[str, Any] = {
    "status": "ok",
    "connector_id": _CONNECTOR_ID,
    "op_id": _OP_ID,
    "method": "DELETE",
    "resolved_path": "/api/vm/vm-7",
    "query": {},
    "redacted_body": None,
}
_PREVIEW["preview_hash"] = preview_module.compute_preview_hash(_PREVIEW)


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("APPROVAL_HANDOFF_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.delenv("GIT_SHA", raising=False)
    monkeypatch.delenv("CHART_VERSION", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _operator(sub: str = "agent-resume-check") -> Operator:
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt="<test>",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
    )


async def _persist_target(name: str) -> uuid.UUID:
    target_id = uuid.uuid4()
    async with get_sessionmaker()() as s:
        s.add(
            TargetORM(
                id=target_id,
                tenant_id=_TENANT_ID,
                name=name,
                product="resumecheck",
                host="first.invalid",
                port=443,
                secret_ref="kv/resumecheck/first",
                aliases=[],
                extras={"vault_role": "first"},
            )
        )
        await s.commit()
    return target_id


async def _update_target(target_id: uuid.UUID, **fields: Any) -> None:
    async with get_sessionmaker()() as s:
        row = await s.get(TargetORM, target_id)
        assert row is not None
        for key, value in fields.items():
            setattr(row, key, value)
        await s.commit()


def _named(target: SimpleNamespace, fqdn: str | None) -> SimpleNamespace:
    """*target* as the name lookup gives it when the call named *fqdn* (none for ``None``)."""
    from meho_backplane.operations.approval_resume_checks import apply_recorded_host

    apply_recorded_host(target, fqdn)
    return target


async def _park_approved(
    target_id: uuid.UUID | None,
    *,
    preview_hash: str | None = None,
    fqdn: str | None = None,
    op_id: str = _OP_ID,
    params: dict[str, Any] | None = None,
) -> ApprovalRequest:
    """Park one request against *target_id* the way the dispatcher does, then approve it.

    The queue gets an in-memory target that may carry a per-call *fqdn*.
    """
    target = (
        _named(SimpleNamespace(id=target_id, fqdn=fqdn), fqdn) if target_id is not None else None
    )
    params = dict(_PARAMS) if params is None else params
    async with get_sessionmaker()() as s:
        request = await create_pending_request(
            s,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=op_id,
            target=target,
            params=params,
            params_hash=compute_params_hash(params),
            run_id=uuid.uuid4(),
            preview_hash=preview_hash,
        )
        request.status = ApprovalRequestStatus.APPROVED.value
        request.decided_at = datetime.now(UTC)
        request.reviewed_by = "op-approver"
        await s.commit()
    return request


async def _row(request_id: uuid.UUID) -> ApprovalRequest:
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        return row


async def _resume_audit_rows(request_id: uuid.UUID) -> list[AuditLog]:
    """The ``approval.resume`` audit rows of one request."""
    async with get_sessionmaker()() as s:
        query = select(AuditLog).where(AuditLog.path == "approval.resume")
        rows = (await s.execute(query)).scalars()
        return [r for r in rows if r.payload.get("approval_request_id") == str(request_id)]


async def _stored_input_count(request_id: uuid.UUID) -> int:
    """How many stored run-input rows the request still has."""
    async with get_sessionmaker()() as s:
        query = select(ApprovalExecutionPayload).where(
            ApprovalExecutionPayload.request_id == request_id
        )
        return len((await s.execute(query)).scalars().all())


async def _assert_refusal_recorded(
    request_id: uuid.UUID, error_code: str, target_id: uuid.UUID
) -> AuditLog:
    """The refusal is on the row, in one audit row, and the claim is taken."""
    (audit,) = await _resume_audit_rows(request_id)
    assert audit.status_code == 409
    assert audit.payload["result_status"] == error_code
    assert audit.payload["target_id"] == str(target_id)
    stored = await _row(request_id)
    assert stored.resumed_at is not None, "the request can never run later"
    assert stored.resume_result is not None
    assert stored.resume_result["status"] == "denied"
    assert stored.resume_result["extras"]["error_code"] == error_code
    assert stored.resume_result["audit_id"] == str(audit.id)
    return audit


def _spy_dispatch(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Replace the dispatcher; every call stands for a call to the vendor."""
    calls: list[dict[str, Any]] = []

    async def _fake_dispatch(**kwargs: Any) -> OperationResult:
        calls.append(kwargs)
        return OperationResult(status="ok", op_id=kwargs["op_id"], data={}, duration_ms=1.0)

    monkeypatch.setattr(dispatcher_module, "dispatch", _fake_dispatch)
    return calls


def _spy_agent_dispatch(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Replace the agent's approved re-dispatch; record arguments and target."""
    seen: list[dict[str, Any]] = []

    async def _spy(
        _operator: Operator, arguments: dict[str, Any], *, resolved_target: Any = None
    ) -> dict[str, Any]:
        seen.append({"arguments": arguments, "target_id": getattr(resolved_target, "id", None)})
        return {"status": "ok"}

    monkeypatch.setattr(meta_tools_module, "call_operation_with_approval", _spy)
    return seen


def _fixed_preview(monkeypatch: pytest.MonkeyPatch, envelope: dict[str, Any]) -> None:
    async def _preview(**_kwargs: Any) -> dict[str, Any]:
        return envelope

    monkeypatch.setattr(preview_module, "preview_dispatch", _preview)


async def _agent_resume(request: ApprovalRequest, target_name: str | None) -> dict[str, Any]:
    return await _resume_approved_or_already_resumed(
        operator=_operator(),
        call_arguments={
            "connector_id": _CONNECTOR_ID,
            "op_id": _OP_ID,
            "params": dict(_PARAMS),
            "target": {"name": target_name} if target_name is not None else None,
        },
        awaiting_envelope={"op_id": _OP_ID, "extras": {}},
        approval_request_id=request.id,
    )


# ---------------------------------------------------------------------------
# The target hash
# ---------------------------------------------------------------------------


async def test_target_hash_covers_connection_fields_only() -> None:
    base: dict[str, Any] = dict.fromkeys(TARGET_HASH_FIELDS)
    base.update(host="a.invalid", port=443, extras={"vault_role": "r"})
    reference = compute_target_hash(base)

    for field, value in {
        "host": "b.invalid",
        "port": 8443,
        "secret_ref": "kv/other",
        "verify_tls": False,
        "extras": {"vault_role": "other"},
    }.items():
        assert compute_target_hash({**base, field: value}) != reference, field
    unrelated = {"name": "renamed", "aliases": ["x"], "notes": "n", "version": "9.0"}
    assert compute_target_hash({**base, **unrelated}) == reference


async def test_request_stores_the_hash_of_the_stored_target_row() -> None:
    target_id = await _persist_target("vc-hash")

    request = await _park_approved(target_id)

    async with get_sessionmaker()() as s:
        stored = await s.get(TargetORM, target_id)
        assert stored is not None
        expected = compute_target_hash({f: getattr(stored, f) for f in TARGET_HASH_FIELDS})
    assert request.target_hash == expected
    assert (request.proposed_effect or {})["call_target"] == {"fqdn": None}


async def test_request_records_the_per_call_host_in_its_hash_and_on_its_card() -> None:
    target_id = await _persist_target("vc-host")

    request = await _park_approved(target_id, fqdn="per-call.invalid")

    async with get_sessionmaker()() as s:
        stored = await s.get(TargetORM, target_id)
        assert stored is not None
        values = {f: getattr(stored, f) for f in TARGET_HASH_FIELDS}
    assert request.target_hash == compute_target_hash({**values, "fqdn": "per-call.invalid"})
    assert (request.proposed_effect or {})["call_target"] == {"fqdn": "per-call.invalid"}


async def test_request_records_a_named_host_that_is_the_stored_one() -> None:
    target_id = await _persist_target("vc-own-host")
    await _update_target(target_id, fqdn="own.invalid")

    request = await _park_approved(target_id, fqdn="own.invalid")

    assert (request.proposed_effect or {})["call_target"] == {"fqdn": "own.invalid"}


async def _keyed_park(target_id: uuid.UUID, fqdn: str | None) -> ApprovalRequest:
    async with get_sessionmaker()() as s:
        request = await create_pending_request(
            s,
            operator=_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=_named(SimpleNamespace(id=target_id, fqdn=fqdn), fqdn),
            params=dict(_PARAMS),
            params_hash=compute_params_hash(dict(_PARAMS)),
            idempotency_key="same-key",
        )
        await s.commit()
    return request


async def test_a_retry_key_gives_back_a_request_only_for_the_same_host() -> None:
    target_id = await _persist_target("vc-retry-host")
    first = await _keyed_park(target_id, "one.invalid")

    again = await _keyed_park(target_id, "one.invalid")
    assert again.id == first.id
    with pytest.raises(IdempotencyKeyConflictError):
        await _keyed_park(target_id, "two.invalid")
    with pytest.raises(IdempotencyKeyConflictError):
        await _keyed_park(target_id, None)


@pytest.mark.parametrize(
    "record",
    [{}, {"fqdn": 5}, {"fqdn": ""}, {"fqdn": None, "extra": 1}, None, "one.invalid"],
)
async def test_a_record_of_the_wrong_shape_does_not_run(record: Any) -> None:
    target_id = await _persist_target("vc-bad-record")
    request = await _park_approved(target_id)
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request.id)
        assert row is not None
        row.proposed_effect = {**(row.proposed_effect or {}), "call_target": record}
        await s.commit()
        await s.refresh(row)

    targets, refusal = await rehydrate_run_target(_operator(), row)

    assert targets is None
    assert refusal is not None and refusal.extras["error_code"] == "target_not_recorded"


def test_the_card_shows_the_host_the_call_named_also_the_stored_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The console card of a call that names its target's own stored host has the Host line."""
    import asyncio

    from tests._approve_rule_helpers import TENANT, Approver, approve_env

    async def _park() -> uuid.UUID:
        target_id = uuid.uuid4()
        async with get_sessionmaker()() as s:
            s.add(
                TargetORM(
                    id=target_id,
                    tenant_id=TENANT,
                    name="vc-card-host",
                    product="resumecheck",
                    host="first.invalid",
                    fqdn="own.invalid",
                    aliases=[],
                )
            )
            await s.commit()
        async with get_sessionmaker()() as s:
            request = await create_pending_request(
                s,
                operator=_operator().model_copy(update={"tenant_id": TENANT}),
                connector_id=_CONNECTOR_ID,
                op_id=_OP_ID,
                target=_named(SimpleNamespace(id=target_id, fqdn="own.invalid"), "own.invalid"),
                params=dict(_PARAMS),
                params_hash=compute_params_hash(dict(_PARAMS)),
            )
            await s.commit()
            return request.id

    with approve_env(monkeypatch):
        request_id = asyncio.run(_park())
        window = Approver("Admin").open(request_id)

    assert window.status_code == 200, window.text
    host_row = window.text.split("data-call-host", 1)[1].split("</div>", 1)[0]
    assert ">Host</dt>" in host_row
    assert "own.invalid" in host_row


async def test_request_without_target_stores_no_hash() -> None:
    request = await _park_approved(None)

    assert request.target_hash is None


# ---------------------------------------------------------------------------
# Operator surfaces
# ---------------------------------------------------------------------------


async def test_operator_resume_is_refused_when_the_target_host_changed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_id = await _persist_target("vc-host")
    request = await _park_approved(target_id)
    calls = _spy_dispatch(monkeypatch)
    await _update_target(target_id, host="second.invalid")

    result = await resume_dispatch_after_approval(
        operator=_operator("op-approver"), request=await _row(request.id)
    )

    assert calls == [], "the vendor must get no call"
    assert result.status == "denied"
    assert result.extras["error_code"] == "target_changed_since_approval"
    assert result.extras["target_id"] == str(target_id)
    audit = await _assert_refusal_recorded(request.id, "target_changed_since_approval", target_id)
    assert result.audit_id == audit.id
    again = await resume_dispatch_after_approval(
        operator=_operator("op-approver"), request=await _row(request.id)
    )
    assert again.status == "already_resumed"
    assert calls == []
    assert len(await _resume_audit_rows(request.id)) == 1


async def test_operator_resume_is_refused_when_the_target_is_gone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A target deleted after the request was made: nothing runs, and it is recorded."""
    target_id = await _persist_target("vc-gone")
    request = await _park_approved(target_id)
    calls = _spy_dispatch(monkeypatch)
    await _update_target(target_id, deleted_at=datetime.now(UTC))

    result = await resume_dispatch_after_approval(
        operator=_operator("op-approver"), request=await _row(request.id)
    )

    assert calls == [], "the vendor must get no call"
    assert result.status == "denied"
    assert result.extras["error_code"] == "target_gone_since_approval"
    assert result.extras["target_id"] == str(target_id)
    assert str(target_id) in (result.error or "")
    audit = await _assert_refusal_recorded(request.id, "target_gone_since_approval", target_id)
    assert result.audit_id == audit.id


async def test_target_refusal_holds_when_the_audit_write_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed audit write is logged; the run is still refused and stored."""
    import meho_backplane.operations.approval_queue as queue_module

    target_id = await _persist_target("vc-audit")
    request = await _park_approved(target_id)
    calls = _spy_dispatch(monkeypatch)
    await _update_target(target_id, host="second.invalid")

    async def _broken_audit(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("audit store down")

    monkeypatch.setattr(queue_module, "_write_audit_row", _broken_audit)
    result = await resume_dispatch_after_approval(
        operator=_operator("op-approver"), request=await _row(request.id)
    )

    assert calls == []
    assert result.status == "denied"
    assert result.extras["error_code"] == "target_changed_since_approval"
    assert result.audit_id is None
    assert await _resume_audit_rows(request.id) == []
    stored = await _row(request.id)
    assert stored.resumed_at is not None
    assert stored.resume_result is not None
    assert stored.resume_result["extras"]["error_code"] == "target_changed_since_approval"


async def test_target_refusal_deletes_the_stored_run_input(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A credential write keeps its input in a stored row until it runs; a refusal deletes it."""
    target_id = await _persist_target("vc-input")
    params = {"path": "app/config", "value": "<test>"}
    request = await _park_approved(target_id, op_id="vault.kv.put", params=params)
    calls = _spy_dispatch(monkeypatch)
    assert request.execution_handle is not None
    assert await _stored_input_count(request.id) == 1
    await _update_target(target_id, host="second.invalid")

    result = await resume_dispatch_after_approval(
        operator=_operator("op-approver"), request=await _row(request.id)
    )

    assert calls == []
    assert result.extras["error_code"] == "target_changed_since_approval"
    assert await _stored_input_count(request.id) == 0


@pytest.mark.parametrize(
    "fields",
    [
        {"secret_ref": "kv/resumecheck/second"},
        {"extras": {"vault_role": "second"}},
        {"verify_tls": False},
    ],
)
async def test_operator_resume_is_refused_when_other_connection_fields_changed(
    monkeypatch: pytest.MonkeyPatch, fields: dict[str, Any]
) -> None:
    target_id = await _persist_target("vc-fields")
    request = await _park_approved(target_id)
    calls = _spy_dispatch(monkeypatch)
    await _update_target(target_id, **fields)

    result = await resume_dispatch_after_approval(
        operator=_operator("op-approver"), request=await _row(request.id)
    )

    assert calls == []
    assert result.extras["error_code"] == "target_changed_since_approval"


async def test_operator_resume_runs_when_only_the_name_changed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_id = await _persist_target("vc-name")
    request = await _park_approved(target_id)
    calls = _spy_dispatch(monkeypatch)
    await _update_target(target_id, name="vc-name-new", notes="moved rack")

    result = await resume_dispatch_after_approval(
        operator=_operator("op-approver"), request=await _row(request.id)
    )

    assert result.status == "ok"
    assert len(calls) == 1
    assert calls[0]["target"].id == target_id


async def test_operator_resume_of_a_row_without_a_target_hash_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_id = await _persist_target("vc-old-row")
    request = await _park_approved(target_id)
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request.id)
        assert row is not None
        row.target_hash = None
        await s.commit()
    calls = _spy_dispatch(monkeypatch)
    await _update_target(target_id, host="second.invalid")

    result = await resume_dispatch_after_approval(
        operator=_operator("op-approver"), request=await _row(request.id)
    )

    assert result.status == "denied"
    assert (result.extras or {})["error_code"] == "target_not_recorded"
    assert calls == []


# ---------------------------------------------------------------------------
# The agent's own resume
# ---------------------------------------------------------------------------


async def test_agent_direct_resume_uses_the_saved_target_not_the_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_id = await _persist_target("vc-a")
    request = await _park_approved(original_id)
    await _update_target(original_id, name="vc-b")
    impostor_id = await _persist_target("vc-a")
    seen = _spy_agent_dispatch(monkeypatch)

    resumed = await _agent_resume(request, "vc-a")

    assert resumed == {"status": "ok"}
    assert len(seen) == 1
    assert seen[0]["target_id"] == original_id
    assert seen[0]["target_id"] != impostor_id
    assert seen[0]["arguments"]["target"] is None


async def test_agent_direct_resume_is_refused_when_the_target_host_changed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_id = await _persist_target("vc-agent-host")
    request = await _park_approved(target_id)
    await _update_target(target_id, host="second.invalid")
    seen = _spy_agent_dispatch(monkeypatch)

    resumed = await _agent_resume(request, "vc-agent-host")

    assert seen == []
    assert resumed["status"] == "denied"
    assert resumed["extras"]["error_code"] == "target_changed_since_approval"
    await _assert_refusal_recorded(request.id, "target_changed_since_approval", target_id)


async def test_agent_direct_resume_is_refused_when_the_target_is_gone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_id = await _persist_target("vc-agent-gone")
    request = await _park_approved(target_id)
    await _update_target(target_id, deleted_at=datetime.now(UTC))
    seen = _spy_agent_dispatch(monkeypatch)

    resumed = await _agent_resume(request, "vc-agent-gone")

    assert seen == []
    assert resumed["status"] == "denied"
    assert resumed["extras"]["error_code"] == "target_gone_since_approval"
    await _assert_refusal_recorded(request.id, "target_gone_since_approval", target_id)


async def test_agent_resume_returns_the_refusal_the_operator_recorded_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The operator refused the run first: the agent gets that refusal, not "already run"."""
    target_id = await _persist_target("vc-operator-first")
    request = await _park_approved(target_id)
    calls = _spy_dispatch(monkeypatch)
    await _update_target(target_id, host="second.invalid")
    refusal = await resume_dispatch_after_approval(
        operator=_operator("op-approver"), request=await _row(request.id)
    )
    assert refusal.status == "denied"
    seen = _spy_agent_dispatch(monkeypatch)

    resumed = await _agent_resume(request, "vc-operator-first")

    assert calls == [] and seen == [], "the vendor must get no call"
    assert resumed["status"] == "denied"
    assert resumed["extras"]["error_code"] == "target_changed_since_approval"
    assert resumed["extras"]["target_id"] == str(target_id)
    audit = await _assert_refusal_recorded(request.id, "target_changed_since_approval", target_id)
    assert resumed["audit_id"] == str(audit.id)
    assert len(await _resume_audit_rows(request.id)) == 1, "the refusal is recorded once"


async def test_agent_resume_returns_the_result_of_the_run_the_operator_made_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The operator ran the op first: the agent gets that run's stored result."""
    target_id = await _persist_target("vc-operator-ran")
    request = await _park_approved(target_id)
    calls = _spy_dispatch(monkeypatch)
    ran = await resume_dispatch_after_approval(
        operator=_operator("op-approver"), request=await _row(request.id)
    )
    assert ran.status == "ok" and len(calls) == 1
    seen = _spy_agent_dispatch(monkeypatch)

    resumed = await _agent_resume(request, "vc-operator-ran")

    assert seen == [] and len(calls) == 1, "the op runs once"
    assert resumed["status"] == "ok"
    assert resumed["op_id"] == _OP_ID
    assert resumed == (await _row(request.id)).resume_result


async def test_agent_resume_says_the_outcome_is_not_known_without_a_stored_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Another caller holds the claim and has stored nothing yet: the agent gets no "executed"."""
    target_id = await _persist_target("vc-claimed")
    request = await _park_approved(target_id)
    assert await claim_resume(request.id) is True
    seen = _spy_agent_dispatch(monkeypatch)

    resumed = await _agent_resume(request, "vc-claimed")

    assert seen == []
    assert resumed["status"] == "already_resumed"
    assert resumed["extras"]["error_code"] == "already_resumed"
    assert "not known" in resumed["error"]
    assert "executed" not in resumed["error"]


async def test_agent_resume_of_tenant_wide_request_has_no_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request = await _park_approved(None)
    seen = _spy_agent_dispatch(monkeypatch)

    resumed = await _agent_resume(request, None)

    assert resumed == {"status": "ok"}
    assert seen[0]["target_id"] is None
    assert seen[0]["arguments"]["target"] is None


# ---------------------------------------------------------------------------
# The two shapes of a target record
# ---------------------------------------------------------------------------

#: Records of neither allowed shape, as a row changed outside MEHO holds them.
_BROKEN_RECORDS = ["id-without-hash", "hash-without-id", "host-without-target", "list-card"]


async def _write_row(request_id: uuid.UUID, **fields: Any) -> ApprovalRequest:
    """Write *fields* straight into the stored request; return it as stored."""
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        for key, value in fields.items():
            setattr(row, key, value)
        await s.commit()
    return await _row(request_id)


async def _broken_record(case: str) -> ApprovalRequest:
    """An approved request whose target record is the broken *case*."""
    if case == "host-without-target":
        request = await _park_approved(None)
        effect = {**(request.proposed_effect or {}), "call_target": {"fqdn": "one.invalid"}}
        return await _write_row(request.id, proposed_effect=effect)
    if case == "list-card":
        request = await _park_approved(None)
        return await _write_row(request.id, proposed_effect=[request.proposed_effect])
    request = await _park_approved(await _persist_target(f"vc-{case}"))
    if case == "id-without-hash":
        return await _write_row(request.id, target_hash=None)
    return await _write_row(request.id, target_id=None)


@pytest.mark.parametrize("case", _BROKEN_RECORDS)
async def test_operator_resume_of_a_broken_target_record_sends_nothing(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    request = await _broken_record(case)
    calls = _spy_dispatch(monkeypatch)

    result = await resume_dispatch_after_approval(
        operator=_operator("op-approver"), request=request
    )

    assert calls == [], "the vendor must get no call"
    assert result.status == "denied"
    assert (result.extras or {})["error_code"] == "target_not_recorded"
    stored = await _row(request.id)
    assert stored.resumed_at is not None, "the request can never run later"
    assert stored.resume_result is not None
    assert stored.resume_result["extras"]["error_code"] == "target_not_recorded"
    # The audit row names the recorded id, and a record with no id names none.
    (audit,) = await _resume_audit_rows(request.id)
    assert audit.payload["result_status"] == "target_not_recorded"
    recorded_id = None if stored.target_id is None else str(stored.target_id)
    assert audit.payload.get("target_id") == recorded_id
    assert "None" not in audit.payload.values()


@pytest.mark.parametrize("case", _BROKEN_RECORDS)
async def test_agent_wait_on_a_broken_target_record_sends_nothing(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    request = await _broken_record(case)
    seen = _spy_agent_dispatch(monkeypatch)

    resumed = await _agent_resume(request, f"vc-{case}")

    assert seen == [], "the vendor must get no call"
    assert resumed["status"] == "denied"
    assert resumed["extras"]["error_code"] == "target_not_recorded"


async def _with_levels(request: ApprovalRequest) -> ApprovalRequest:
    """*request* with the levels of its card, so the final check reaches the target."""
    levels = {"safety_level": "caution", "registered_level": "caution"}
    return await _write_row(
        request.id, proposed_effect={**(request.proposed_effect or {}), **levels}
    )


async def _final_check(request: ApprovalRequest, target: Any) -> str | None:
    """The code of the final check of the approved call on *target*; ``None``: it goes ahead."""
    from meho_backplane.operations.approved_run_rights import (
        CallUnderApproval,
        bind_approved_run,
        may_go_ahead,
    )

    call = CallUnderApproval(
        connector_id=_CONNECTOR_ID,
        op_id=_OP_ID,
        target=target,
        params=dict(_PARAMS),
        row_level="caution",
        level="caution",
        approved_call=True,
    )
    with bind_approved_run(request):
        stop = await may_go_ahead(call)
    return None if stop is None else stop.code


async def _stored_target(target_id: uuid.UUID) -> TargetORM:
    async with get_sessionmaker()() as s:
        target = await s.get(TargetORM, target_id)
        assert target is not None
        return target


async def test_the_final_check_refuses_a_call_of_the_other_shape() -> None:
    """A call with a target against no target, and a call with none against a target."""
    target_id = await _persist_target("vc-final-check")
    target = await _stored_target(target_id)
    on_target = await _with_levels(await _park_approved(target_id))
    no_target = await _with_levels(await _park_approved(None))

    assert await _final_check(no_target, target) == "not_the_approved_call"
    assert await _final_check(on_target, None) == "not_the_approved_call"
    # The call of each record's own shape passes the target compare.
    assert await _final_check(no_target, None) != "not_the_approved_call"
    assert await _final_check(on_target, target) != "not_the_approved_call"


async def test_the_final_check_refuses_a_hash_without_an_id() -> None:
    """A record with its id cleared and its hash kept covers no call, with or without a target."""
    target_id = await _persist_target("vc-final-cleared")
    target = await _stored_target(target_id)
    request = await _with_levels(await _park_approved(target_id))
    cleared = await _write_row(request.id, target_id=None)

    assert await _final_check(cleared, None) == "not_the_approved_call"
    assert await _final_check(cleared, target) == "not_the_approved_call"


async def test_the_final_check_refuses_any_target_object_on_a_record_with_none() -> None:
    """A rebuilt target whose id is the text of a UUID is a target, not "no target"."""
    request = await _with_levels(await _park_approved(None))
    text_id = SimpleNamespace(id=str(uuid.uuid4()), fqdn=None)

    assert await _final_check(request, text_id) == "not_the_approved_call"
    assert await _final_check(request, SimpleNamespace(id=None)) == "not_the_approved_call"


async def test_a_host_with_a_port_in_the_record_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stored host with a port, copied into the record, gives the same hash: it is refused."""
    target_id = await _persist_target("vc-port-host")
    await _update_target(target_id, fqdn="first.invalid:8443")
    request = await _park_approved(target_id)
    effect = {**(request.proposed_effect or {}), "call_target": {"fqdn": "first.invalid:8443"}}
    changed = await _write_row(request.id, proposed_effect=effect)
    calls = _spy_dispatch(monkeypatch)

    approver = _operator("op-approver")
    result = await resume_dispatch_after_approval(operator=approver, request=changed)

    assert calls == [], "the vendor must get no call"
    assert result.status == "denied"
    assert (result.extras or {})["error_code"] == "target_not_recorded"


async def test_a_waiting_request_with_a_list_card_is_not_given_to_a_new_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The same call gets a new request; the lookup reads the broken card and does not fail."""
    monkeypatch.setenv("APPROVAL_SAME_CALL_REUSE", "true")
    get_settings.cache_clear()

    async def _park() -> ApprovalRequest:
        async with get_sessionmaker()() as s:
            request = await create_pending_request(
                s,
                operator=_operator(),
                connector_id=_CONNECTOR_ID,
                op_id=_OP_ID,
                target=None,
                params=dict(_PARAMS),
                params_hash=compute_params_hash(_PARAMS),
            )
            await s.commit()
        return request

    first = await _park()
    assert (await _park()).id == first.id, "a waiting request of the same call is given back"
    await _write_row(first.id, proposed_effect=[{"call_target": {"fqdn": None}}])

    fresh = await _park()

    assert fresh.id != first.id


async def test_the_same_call_gets_a_fresh_request_after_a_port_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """After a change of the target's port, the same call gets a new request that can run."""
    monkeypatch.setenv("APPROVAL_SAME_CALL_REUSE", "true")
    get_settings.cache_clear()
    target_id = await _persist_target("vc-port-change")

    async def _park() -> ApprovalRequest:
        async with get_sessionmaker()() as s:
            # Read for each call, as the dispatcher reads the target.
            target = await s.get(TargetORM, target_id)
            request = await create_pending_request(
                s,
                operator=_operator(),
                connector_id=_CONNECTOR_ID,
                op_id=_OP_ID,
                target=target,
                params=dict(_PARAMS),
                params_hash=compute_params_hash(_PARAMS),
            )
            await s.commit()
        return request

    first = await _park()
    assert (await _park()).id == first.id, "a waiting request of the same call is given back"

    await _update_target(target_id, port=8443)
    fresh = await _park()

    assert fresh.id != first.id
    assert fresh.target_hash != first.target_hash
    assert (await _park()).id == fresh.id, "the new request is the one given back now"


# ---------------------------------------------------------------------------
# The preview
# ---------------------------------------------------------------------------


async def test_operator_resume_is_refused_when_the_preview_changed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_id = await _persist_target("vc-preview")
    request = await _park_approved(target_id, preview_hash="0" * 64)
    _fixed_preview(monkeypatch, _PREVIEW)
    calls = _spy_dispatch(monkeypatch)

    result = await resume_dispatch_after_approval(
        operator=_operator("op-approver"), request=await _row(request.id)
    )

    assert calls == []
    assert result.status == "denied"
    assert result.extras["error_code"] == "preview_changed_since_approval"
    stored = await _row(request.id)
    assert stored.resumed_at is not None, "the request can never run later"
    assert stored.resume_result is not None
    assert stored.resume_result["extras"]["error_code"] == "preview_changed_since_approval"


async def test_operator_resume_is_refused_when_the_preview_no_longer_builds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request = await _park_approved(None, preview_hash=preview_module.compute_preview_hash(_PREVIEW))
    _fixed_preview(monkeypatch, {"status": "error", "error": "unknown_op"})
    calls = _spy_dispatch(monkeypatch)

    result = await resume_dispatch_after_approval(
        operator=_operator("op-approver"), request=await _row(request.id)
    )

    assert calls == []
    assert result.extras["error_code"] == "preview_changed_since_approval"


async def test_operator_resume_runs_when_the_preview_matches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_id = await _persist_target("vc-preview-same")
    request = await _park_approved(
        target_id, preview_hash=preview_module.compute_preview_hash(_PREVIEW)
    )
    _fixed_preview(monkeypatch, _PREVIEW)
    calls = _spy_dispatch(monkeypatch)

    result = await resume_dispatch_after_approval(
        operator=_operator("op-approver"), request=await _row(request.id)
    )

    assert result.status == "ok"
    assert len(calls) == 1


async def test_agent_resume_is_refused_when_the_preview_changed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_id = await _persist_target("vc-agent-preview")
    request = await _park_approved(target_id, preview_hash="0" * 64)
    _fixed_preview(monkeypatch, _PREVIEW)
    seen = _spy_agent_dispatch(monkeypatch)

    resumed = await _agent_resume(request, "vc-agent-preview")

    assert seen == []
    assert resumed["status"] == "denied"
    assert resumed["extras"]["error_code"] == "preview_changed_since_approval"
    stored = await _row(request.id)
    assert stored.resume_result is not None
    assert stored.resume_result["extras"]["error_code"] == "preview_changed_since_approval"
