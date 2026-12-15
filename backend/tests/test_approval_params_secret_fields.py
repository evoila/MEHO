# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A waiting request keeps the secret fields of its params only until it ends.

``approval_request.params`` holds the params of a waiting request, because
MEHO runs the approved call with them. A deployment spec in those params
holds passwords and licence keys. The queue replaces each secret-named
value with a marker as soon as:

* the run claim is won (``claim_resume``): the run got the real values,
  the row does not keep them;
* the request is rejected, withdrawn or expires (``end_run_input``);
* an approved run is refused because MEHO was updated (it wins the claim).

A row whose params hold no secret-named value is not rewritten. A re-run
of a failed run needs the params sent again, as for a credential write.

A marker the requester sent as a value (#6064, an object read from MEHO
and passed back unchanged) is part of the approved params: the run uses
it as sent. An approved request with no params MEHO can run with ends as
a failed run with a reason, not as "approved, not run" for ever.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select

import meho_backplane.operations.dispatcher as dispatcher_module
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus, AuditLog
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_handoff import ApprovalExecutionPayload
from meho_backplane.operations.approval_queue import (
    approval_result_state,
    claim_resume,
    create_pending_request,
    expire_stale_requests,
    expiry_operator,
    get_request,
    reject_request,
    resume_dispatch_after_approval,
    withdraw_request,
)
from meho_backplane.operations.approval_rerun import (
    RerunParamsRequiredError,
    rerun_failed_request,
)
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything
from tests._run_after_approval_helpers import (
    approve_as_an_admin,
    store_made_up_operation,
    with_card_levels,
)

_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-000000000559")
_REQUESTER_SUB = "agent:requester"
_REVIEWER_SUB = "op:reviewer"
_OP_ID = "installer.sddc.bringup.start"
_CONNECTOR_ID = "vcf-installer-9.0"
_PW_SENTINEL = "made-up-pw-value"
_LICENCE = "LIC-SENTINEL-77"
_MARKER = "[REDACTED:param_name]"
_SPEC_PARAMS: dict[str, Any] = {
    "spec": {
        "sddcId": "lab-1",
        "vcenterSpec": {"rootPassword": _PW_SENTINEL, "licenseKey": _LICENCE},
        "hostSpecs": [{"hostname": "esx-1", "credentials": {"password": _PW_SENTINEL}}],
    }
}
_PLAIN_PARAMS: dict[str, Any] = {"vm": "vm-42", "state": "off"}
_NUMERIC_PW = 12345678
_NUMERIC_PARAMS: dict[str, Any] = {
    "spec": {"sddcId": "lab-1", "rootPassword": _NUMERIC_PW, "hostCount": 4}
}
_HIDDEN_NUMERIC_PARAMS: dict[str, Any] = {
    "spec": {"sddcId": "lab-1", "rootPassword": _MARKER, "hostCount": 4}
}


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.delenv("GIT_SHA", raising=False)
    monkeypatch.delenv("CHART_VERSION", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
async def _agents_have_a_grant(_required_settings_env: None) -> None:
    """The agents of these tests have a grant: an agent with no grant is refused."""
    await give_read_everything(_TENANT_ID, _REQUESTER_SUB)


@pytest.fixture(autouse=True)
async def _operation(_required_settings_env: None) -> None:
    """The operation of the requests, stored as the re-run looks it up."""
    await store_made_up_operation(_CONNECTOR_ID, _OP_ID)
    await store_made_up_operation(_FGT_CONNECTOR_ID, _FGT_OP_ID)


def _requester() -> Operator:
    return Operator(
        sub=_REQUESTER_SUB,
        name="Requester",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
    )


def _reviewer(role: TenantRole = TenantRole.OPERATOR) -> Operator:
    return Operator(
        sub=_REVIEWER_SUB,
        name="Reviewer",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_ID,
        tenant_role=role,
        principal_kind=PrincipalKind.USER,
    )


def _admin_reviewer() -> Operator:
    """The stored test request has no level on its card, so only an Admin may reject it."""
    return _reviewer(TenantRole.TENANT_ADMIN)


class _FakeDispatch:
    """Stand-in for ``dispatch``: records the params it was called with."""

    def __init__(self, status: str = "ok") -> None:
        self.status = status
        self.calls: list[dict[str, Any]] = []

    async def __call__(self, **kwargs: Any) -> OperationResult:
        self.calls.append(kwargs)
        return OperationResult(
            status=self.status,
            op_id=kwargs["op_id"],
            result={"done": True} if self.status == "ok" else None,
            error=None if self.status == "ok" else "connector_error: still broken",
            duration_ms=1.0,
        )


@pytest.fixture
def fake_dispatch(monkeypatch: pytest.MonkeyPatch) -> _FakeDispatch:
    fake = _FakeDispatch()
    monkeypatch.setattr(dispatcher_module, "dispatch", fake)
    return fake


async def _persist_target(name: str) -> uuid.UUID:
    target_id = uuid.uuid4()
    async with get_sessionmaker()() as s:
        s.add(
            TargetORM(
                id=target_id,
                tenant_id=_TENANT_ID,
                name=name,
                product="vcf-installer",
                host="first.invalid",
                port=443,
                secret_ref="kv/installer/first",
                aliases=[],
                extras={},
            )
        )
        await s.commit()
    return target_id


async def _park(
    params: dict[str, Any],
    *,
    approved: bool = False,
    release_id: str | None = None,
    expires_at: datetime | None = None,
    target_id: uuid.UUID | None = None,
    connector_id: str = _CONNECTOR_ID,
    op_id: str = _OP_ID,
    old_row: bool = True,
) -> uuid.UUID:
    """Store a request for *params*.

    With *old_row* the row holds *params* in plain form, as an older
    release stored them; such a row still runs and is cleaned at its end.
    A request stored now keeps params with a secret-named value only in the
    one-time store (``test_approval_secret_values_one_time_store.py``).
    """
    target = SimpleNamespace(id=target_id, fqdn=None) if target_id is not None else None
    async with get_sessionmaker()() as s:
        request = await create_pending_request(
            s,
            operator=_requester(),
            connector_id=connector_id,
            op_id=op_id,
            target=target,
            params={} if old_row else params,
            params_hash=compute_params_hash(params),
            proposed_effect=with_card_levels(None),
        )
        if old_row:
            request.params = params
        if release_id is not None:
            request.release_id = release_id
        if expires_at is not None:
            request.expires_at = expires_at
        await s.commit()
        request_id = request.id
    if approved:
        await approve_as_an_admin(request_id, _REVIEWER_SUB)
    return request_id


async def _stored_params(request_id: uuid.UUID) -> dict[str, Any] | None:
    async with get_sessionmaker()() as s:
        row = await get_request(s, tenant_id=_TENANT_ID, request_id=request_id)
        return row.params


async def _load(request_id: uuid.UUID) -> Any:
    async with get_sessionmaker()() as s:
        return await get_request(s, tenant_id=_TENANT_ID, request_id=request_id)


def _assert_hidden(params: dict[str, Any] | None) -> None:
    """The secret fields hold the marker; the other fields keep their value."""
    assert params is not None
    text = json.dumps(params)
    assert _PW_SENTINEL not in text
    assert _LICENCE not in text
    spec = params["spec"]
    assert spec["sddcId"] == "lab-1"
    assert spec["vcenterSpec"] == {"rootPassword": _MARKER, "licenseKey": _MARKER}
    assert spec["hostSpecs"][0] == {"hostname": "esx-1", "credentials": _MARKER}


@pytest.mark.asyncio
async def test_waiting_request_keeps_the_values_its_run_needs() -> None:
    request_id = await _park(_SPEC_PARAMS)

    assert await _stored_params(request_id) == _SPEC_PARAMS


@pytest.mark.asyncio
async def test_run_gets_the_real_values_and_the_row_keeps_none(
    fake_dispatch: _FakeDispatch,
) -> None:
    request_id = await _park(_SPEC_PARAMS, approved=True)

    result = await resume_dispatch_after_approval(
        operator=_requester(), request=await _load(request_id)
    )

    assert result.status == "ok"
    assert fake_dispatch.calls[0]["params"] == _SPEC_PARAMS
    _assert_hidden(await _stored_params(request_id))


@pytest.mark.asyncio
async def test_rerun_after_a_failed_run_needs_the_params_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeDispatch(status="error")
    monkeypatch.setattr(dispatcher_module, "dispatch", fake)
    request_id = await _park(_SPEC_PARAMS, approved=True)
    first = await resume_dispatch_after_approval(
        operator=_requester(), request=await _load(request_id)
    )
    assert first.status == "error"
    _assert_hidden(await _stored_params(request_id))

    with pytest.raises(RerunParamsRequiredError):
        await rerun_failed_request(operator=_requester(), request_id=request_id)
    assert len(fake.calls) == 1, "nothing ran with the hidden values"

    fake.status = "ok"
    outcome = await rerun_failed_request(
        operator=_requester(), request_id=request_id, params=dict(_SPEC_PARAMS)
    )
    assert outcome.result.status == "ok"
    assert fake.calls[1]["params"] == _SPEC_PARAMS
    _assert_hidden(await _stored_params(request_id))


@pytest.mark.asyncio
async def test_params_without_secret_fields_stay_as_they_are(
    fake_dispatch: _FakeDispatch,
) -> None:
    request_id = await _park(_PLAIN_PARAMS, approved=True)

    result = await resume_dispatch_after_approval(
        operator=_requester(), request=await _load(request_id)
    )

    assert result.status == "ok"
    assert await _stored_params(request_id) == _PLAIN_PARAMS


@pytest.mark.asyncio
async def test_password_sent_as_a_number_is_hidden_after_the_run(
    fake_dispatch: _FakeDispatch,
) -> None:
    request_id = await _park(_NUMERIC_PARAMS, approved=True)

    result = await resume_dispatch_after_approval(
        operator=_requester(), request=await _load(request_id)
    )

    assert result.status == "ok"
    assert fake_dispatch.calls[0]["params"] == _NUMERIC_PARAMS
    assert await _stored_params(request_id) == _HIDDEN_NUMERIC_PARAMS


@pytest.mark.asyncio
async def test_rerun_with_a_hidden_numeric_password_needs_the_params_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeDispatch(status="error")
    monkeypatch.setattr(dispatcher_module, "dispatch", fake)
    request_id = await _park(_NUMERIC_PARAMS, approved=True)
    first = await resume_dispatch_after_approval(
        operator=_requester(), request=await _load(request_id)
    )
    assert first.status == "error"

    with pytest.raises(RerunParamsRequiredError):
        await rerun_failed_request(operator=_requester(), request_id=request_id)
    assert len(fake.calls) == 1, "nothing ran with the hidden values"


@pytest.mark.asyncio
async def test_rejected_request_keeps_no_numeric_password() -> None:
    request_id = await _park(_NUMERIC_PARAMS)

    async with get_sessionmaker()() as s:
        await reject_request(s, request_id, operator=_admin_reviewer(), reason="wrong spec")
        await s.commit()

    assert await _stored_params(request_id) == _HIDDEN_NUMERIC_PARAMS


@pytest.mark.asyncio
async def test_lost_claim_leaves_the_row_alone() -> None:
    request_id = await _park(_SPEC_PARAMS, approved=True)
    assert await claim_resume(request_id) is True
    _assert_hidden(await _stored_params(request_id))

    assert await claim_resume(request_id) is False
    _assert_hidden(await _stored_params(request_id))


@pytest.mark.asyncio
async def test_pending_request_cannot_be_claimed_and_keeps_its_values() -> None:
    request_id = await _park(_SPEC_PARAMS)

    assert await claim_resume(request_id) is False
    assert await _stored_params(request_id) == _SPEC_PARAMS


@pytest.mark.asyncio
async def test_rejected_request_keeps_no_secret_values() -> None:
    request_id = await _park(_SPEC_PARAMS)

    async with get_sessionmaker()() as s:
        await reject_request(s, request_id, operator=_admin_reviewer(), reason="wrong spec")
        await s.commit()

    _assert_hidden(await _stored_params(request_id))


@pytest.mark.asyncio
async def test_withdrawn_request_keeps_no_secret_values() -> None:
    request_id = await _park(_SPEC_PARAMS)

    async with get_sessionmaker()() as s:
        await withdraw_request(s, request_id, operator=_requester(), reason="plan changed")
        await s.commit()

    _assert_hidden(await _stored_params(request_id))


@pytest.mark.asyncio
async def test_expired_request_keeps_no_secret_values() -> None:
    request_id = await _park(_SPEC_PARAMS, expires_at=datetime.now(UTC) - timedelta(minutes=1))

    async with get_sessionmaker()() as s:
        expired = await expire_stale_requests(s, operator=expiry_operator(_TENANT_ID))
        await s.commit()

    assert [r.id for r in expired] == [request_id]
    _assert_hidden(await _stored_params(request_id))


@pytest.mark.asyncio
async def test_run_refused_after_a_meho_update_keeps_no_secret_values(
    monkeypatch: pytest.MonkeyPatch, fake_dispatch: _FakeDispatch
) -> None:
    request_id = await _park(_SPEC_PARAMS, approved=True, release_id="1" * 40)
    monkeypatch.setenv("GIT_SHA", "2" * 40)

    result = await resume_dispatch_after_approval(
        operator=_requester(), request=await _load(request_id)
    )

    assert result.extras["error_code"] == "release_changed_while_waiting"
    assert fake_dispatch.calls == []
    _assert_hidden(await _stored_params(request_id))


@pytest.mark.asyncio
async def test_run_refused_after_a_target_change_keeps_no_secret_values(
    fake_dispatch: _FakeDispatch,
) -> None:
    target_id = await _persist_target("installer-1")
    request_id = await _park(_SPEC_PARAMS, approved=True, target_id=target_id)
    async with get_sessionmaker()() as s:
        target = await s.get(TargetORM, target_id)
        assert target is not None
        target.host = "second.invalid"
        await s.commit()

    result = await resume_dispatch_after_approval(
        operator=_requester(), request=await _load(request_id)
    )

    assert result.extras["error_code"] == "target_changed_since_approval"
    assert fake_dispatch.calls == []
    _assert_hidden(await _stored_params(request_id))


# ---------------------------------------------------------------------------
# #6064: markers the requester sent, and a request MEHO cannot run
# ---------------------------------------------------------------------------

#: A FortiGate interface update. ``expected_before`` is the interface object
#: exactly as MEHO's read returned it, so its three password fields already
#: hold the marker. The connector compares them as markers.
_FGT_CONNECTOR_ID = "fortigate-rest-7.x"
_FGT_OP_ID = "fortios.interface.update"
_FGT_PARAMS: dict[str, Any] = {
    "name": "port3",
    "expected_before": {
        "name": "port3",
        "alias": "uplink",
        "password": _MARKER,
        "pptp-password": _MARKER,
        "eap-password": _MARKER,
    },
    "changes": {"alias": "uplink-b"},
}


async def _set_stored_params(request_id: uuid.UUID, params: dict[str, Any] | None) -> None:
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        row.params = params
        await s.commit()


async def _resume_audit_rows(request_id: uuid.UUID) -> list[AuditLog]:
    async with get_sessionmaker()() as s:
        query = select(AuditLog).where(AuditLog.path == "approval.resume")
        rows = (await s.execute(query)).scalars()
        return [r for r in rows if r.payload.get("approval_request_id") == str(request_id)]


@pytest.mark.asyncio
async def test_markers_sent_by_the_requester_run_as_sent(
    fake_dispatch: _FakeDispatch,
) -> None:
    request_id = await _park(
        _FGT_PARAMS, approved=True, connector_id=_FGT_CONNECTOR_ID, op_id=_FGT_OP_ID
    )

    # The console, ``/decide`` and the MCP approve send no params.
    result = await resume_dispatch_after_approval(
        operator=_reviewer(), request=await _load(request_id)
    )

    assert result.status == "ok"
    assert len(fake_dispatch.calls) == 1
    assert fake_dispatch.calls[0]["op_id"] == _FGT_OP_ID
    assert fake_dispatch.calls[0]["params"] == _FGT_PARAMS
    row = await _load(request_id)
    assert row.resumed_at is not None
    assert approval_result_state(row) == "executed"
    assert row.params == _FGT_PARAMS


@pytest.mark.asyncio
async def test_rerun_with_markers_sent_by_the_requester_needs_no_params(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeDispatch(status="error")
    monkeypatch.setattr(dispatcher_module, "dispatch", fake)
    request_id = await _park(
        _FGT_PARAMS, approved=True, connector_id=_FGT_CONNECTOR_ID, op_id=_FGT_OP_ID
    )
    first = await resume_dispatch_after_approval(
        operator=_reviewer(), request=await _load(request_id)
    )
    assert first.status == "error"

    fake.status = "ok"
    outcome = await rerun_failed_request(operator=_requester(), request_id=request_id)

    assert outcome.result.status == "ok"
    assert fake.calls[1]["params"] == _FGT_PARAMS


@pytest.mark.asyncio
async def test_markers_meho_wrote_never_run_and_the_request_fails_with_a_reason(
    fake_dispatch: _FakeDispatch,
) -> None:
    request_id = await _park(_SPEC_PARAMS, approved=True)
    hidden = json.loads(json.dumps(_SPEC_PARAMS))
    hidden["spec"]["vcenterSpec"] = {"rootPassword": _MARKER, "licenseKey": _MARKER}
    hidden["spec"]["hostSpecs"][0]["credentials"] = _MARKER
    await _set_stored_params(request_id, hidden)

    result = await resume_dispatch_after_approval(
        operator=_reviewer(), request=await _load(request_id)
    )

    assert fake_dispatch.calls == [], "params that do not match the approval never run"
    assert result.status == "denied"
    assert result.extras["error_code"] == "approval_resume_params_unavailable"
    assert "did not run" in result.extras["reason"]
    row = await _load(request_id)
    assert row.status == ApprovalRequestStatus.APPROVED.value
    assert row.resumed_at is not None
    assert approval_result_state(row) == "failed"
    (audit,) = await _resume_audit_rows(request_id)
    assert audit.payload["result_status"] == "approval_resume_params_unavailable"
    assert result.audit_id == audit.id


@pytest.mark.asyncio
async def test_request_without_params_fails_with_a_reason_and_can_run_again(
    fake_dispatch: _FakeDispatch,
) -> None:
    request_id = await _park(_PLAIN_PARAMS, approved=True)
    await _set_stored_params(request_id, None)

    result = await resume_dispatch_after_approval(
        operator=_reviewer(), request=await _load(request_id)
    )

    assert fake_dispatch.calls == []
    assert result.extras["error_code"] == "approval_resume_params_unavailable"
    row = await _load(request_id)
    assert approval_result_state(row) == "failed"
    assert len(await _resume_audit_rows(request_id)) == 1

    # A second approval surface finds the run already taken: nothing runs.
    again = await resume_dispatch_after_approval(
        operator=_reviewer(), request=await _load(request_id)
    )
    assert again.status == "already_resumed"
    assert fake_dispatch.calls == []

    # The requester can run it again and send the params.
    with pytest.raises(RerunParamsRequiredError):
        await rerun_failed_request(operator=_requester(), request_id=request_id)
    outcome = await rerun_failed_request(
        operator=_requester(), request_id=request_id, params=dict(_PLAIN_PARAMS)
    )
    assert outcome.result.status == "ok"
    assert fake_dispatch.calls[0]["params"] == _PLAIN_PARAMS


# ---------------------------------------------------------------------------
# k8s.apply: the manifest of a Secret
# ---------------------------------------------------------------------------

_K8S_OP_ID = "k8s.apply"
_K8S_CONNECTOR_ID = "kubernetes-1.x"
_SECRET_VALUE = "made-up-secret-value-91"
_SECRET_MANIFEST_PARAMS: dict[str, Any] = {
    "manifest": (
        "apiVersion: v1\n"
        "kind: ConfigMap\n"
        "metadata: {name: web-settings, namespace: apps}\n"
        "data: {mode: fast}\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: Secret\n"
        "metadata: {name: db-login, namespace: apps}\n"
        f"data: {{token: {_SECRET_VALUE}}}\n"
        f"stringData: {{login: {_SECRET_VALUE}}}\n"
    ),
    "dry_run": "none",
}
_CONFIG_MAP_PARAMS: dict[str, Any] = {
    "manifest": (
        "apiVersion: v1\n"
        "kind: ConfigMap\n"
        "metadata: {name: web-settings, namespace: apps}\n"
        "data: {mode: fast}\n"
    ),
}


@pytest.fixture
def k8s_rules() -> None:
    """The rules the Kubernetes connector declares for its operations."""
    import meho_backplane.connectors.kubernetes.op_classes  # noqa: F401


async def _park_apply(params: dict[str, Any], **kwargs: Any) -> uuid.UUID:
    return await _park(
        params, connector_id=_K8S_CONNECTOR_ID, op_id=_K8S_OP_ID, old_row=False, **kwargs
    )


async def _row_text(request_id: uuid.UUID) -> str:
    """The params and the parent call stored on the row, as one text."""
    async with get_sessionmaker()() as s:
        row = await get_request(s, tenant_id=_TENANT_ID, request_id=request_id)
        return json.dumps({"params": row.params, "resume_parent": row.resume_parent})


async def _handoff_rows(request_id: uuid.UUID) -> int:
    async with get_sessionmaker()() as s:
        rows = await s.scalars(
            select(ApprovalExecutionPayload).where(
                ApprovalExecutionPayload.request_id == request_id
            )
        )
        return len(list(rows))


async def _assert_no_secret_value(request_id: uuid.UUID) -> None:
    assert await _stored_params(request_id) is None
    assert _SECRET_VALUE not in await _row_text(request_id)


@pytest.mark.asyncio
async def test_waiting_apply_of_a_secret_keeps_its_manifest_only_in_the_encrypted_handoff(
    k8s_rules: None,
) -> None:
    request_id = await _park_apply(_SECRET_MANIFEST_PARAMS)

    row = await _load(request_id)
    assert row.execution_handle is not None
    assert await _handoff_rows(request_id) == 1
    await _assert_no_secret_value(request_id)


@pytest.mark.asyncio
async def test_approved_apply_of_a_secret_that_never_runs_keeps_no_secret_value(
    k8s_rules: None,
) -> None:
    request_id = await _park_apply(_SECRET_MANIFEST_PARAMS, approved=True)

    await _assert_no_secret_value(request_id)


@pytest.mark.asyncio
async def test_apply_of_a_secret_runs_with_the_manifest_and_keeps_no_value(
    k8s_rules: None, fake_dispatch: _FakeDispatch
) -> None:
    request_id = await _park_apply(_SECRET_MANIFEST_PARAMS, approved=True)

    result = await resume_dispatch_after_approval(
        operator=_requester(), request=await _load(request_id)
    )

    assert result.status == "ok"
    assert fake_dispatch.calls[0]["params"] == _SECRET_MANIFEST_PARAMS
    await _assert_no_secret_value(request_id)
    assert await _handoff_rows(request_id) == 0


@pytest.mark.asyncio
async def test_rejected_apply_of_a_secret_keeps_no_secret_value(k8s_rules: None) -> None:
    request_id = await _park_apply(_SECRET_MANIFEST_PARAMS)

    async with get_sessionmaker()() as s:
        await reject_request(s, request_id, operator=_admin_reviewer(), reason="wrong manifest")
        await s.commit()

    await _assert_no_secret_value(request_id)
    assert await _handoff_rows(request_id) == 0


@pytest.mark.asyncio
async def test_withdrawn_apply_of_a_secret_keeps_no_secret_value(k8s_rules: None) -> None:
    request_id = await _park_apply(_SECRET_MANIFEST_PARAMS)

    async with get_sessionmaker()() as s:
        await withdraw_request(s, request_id, operator=_requester(), reason="plan changed")
        await s.commit()

    await _assert_no_secret_value(request_id)
    assert await _handoff_rows(request_id) == 0


@pytest.mark.asyncio
async def test_expired_apply_of_a_secret_keeps_no_secret_value(k8s_rules: None) -> None:
    request_id = await _park_apply(
        _SECRET_MANIFEST_PARAMS, expires_at=datetime.now(UTC) - timedelta(minutes=1)
    )

    async with get_sessionmaker()() as s:
        expired = await expire_stale_requests(s, operator=expiry_operator(_TENANT_ID))
        await s.commit()

    assert [r.id for r in expired] == [request_id]
    await _assert_no_secret_value(request_id)
    assert await _handoff_rows(request_id) == 0


@pytest.mark.asyncio
async def test_rerun_of_an_apply_of_a_secret_needs_the_params_again(
    k8s_rules: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _FakeDispatch(status="error")
    monkeypatch.setattr(dispatcher_module, "dispatch", fake)
    request_id = await _park_apply(_SECRET_MANIFEST_PARAMS, approved=True)
    first = await resume_dispatch_after_approval(
        operator=_requester(), request=await _load(request_id)
    )
    assert first.status == "error"

    with pytest.raises(RerunParamsRequiredError):
        await rerun_failed_request(operator=_requester(), request_id=request_id)
    assert len(fake.calls) == 1, "nothing ran without the manifest"


@pytest.mark.asyncio
async def test_a_step_that_applies_a_secret_keeps_the_parent_call_only_in_the_handoff(
    k8s_rules: None,
) -> None:
    parent = {"op_id": "example.deploy", "params": {"bundle": _SECRET_MANIFEST_PARAMS}}
    async with get_sessionmaker()() as s:
        request = await create_pending_request(
            s,
            operator=_requester(),
            connector_id=_K8S_CONNECTOR_ID,
            op_id=_K8S_OP_ID,
            target=None,
            params=_SECRET_MANIFEST_PARAMS,
            params_hash=compute_params_hash(_SECRET_MANIFEST_PARAMS),
            resume_parent=parent,
        )
        await s.commit()
        request_id = request.id

    row = await _load(request_id)
    assert row.resume_parent == {"op_id": "example.deploy"}
    await _assert_no_secret_value(request_id)


@pytest.mark.asyncio
async def test_an_older_row_that_holds_the_manifest_hides_it_at_the_claim(
    k8s_rules: None,
) -> None:
    request_id = await _park_apply(_CONFIG_MAP_PARAMS, approved=True)
    async with get_sessionmaker()() as s:
        row = await get_request(s, tenant_id=_TENANT_ID, request_id=request_id)
        row.params = dict(_SECRET_MANIFEST_PARAMS)
        await s.commit()

    assert await claim_resume(request_id) is True

    params = await _stored_params(request_id)
    assert params == {"manifest": _MARKER, "dry_run": "none"}


@pytest.mark.asyncio
async def test_apply_of_other_kinds_keeps_its_manifest(
    k8s_rules: None, fake_dispatch: _FakeDispatch
) -> None:
    request_id = await _park_apply(_CONFIG_MAP_PARAMS, approved=True)

    result = await resume_dispatch_after_approval(
        operator=_requester(), request=await _load(request_id)
    )

    assert result.status == "ok"
    assert await _stored_params(request_id) == _CONFIG_MAP_PARAMS
