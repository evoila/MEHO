# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An approved run checks the stored params against the approved hash every time.

The console and ``/decide`` send no params, so MEHO runs the
approved call with the params stored on the request row. Before it uses them,
MEHO checks them against the request's ``params_hash``:

* params that match run as stored;
* params that do not match never run, whatever text they hold. The resume
  ends with ``approval_resume_params_unavailable``; the re-run asks for the
  params again (``RerunParamsRequiredError``).

The agent waiter runs with the agent's own copy of the params, not the stored
row, so it is not tested here.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest

import meho_backplane.operations.dispatcher as dispatcher_module
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    approval_result_state,
    create_pending_request,
    get_request,
    resume_dispatch_after_approval,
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

_TENANT_ID = uuid.UUID("f393984b-08c4-401e-adc1-aaf75bbdf70b")
_REQUESTER_SUB = "agent:requester"
_REVIEWER_SUB = "op:reviewer"
_CONNECTOR_ID = "fortigate-rest-7.x"
_OP_ID = "fortios.interface.update"
_MEHO_MARKER = "[REDACTED:param_name]"
_OTHER_MARKER = "[HIDDEN]"
_PLAIN_PARAMS: dict[str, Any] = {"name": "port3", "changes": {"alias": "uplink-b"}}
_SECRET_PARAMS: dict[str, Any] = {
    "name": "port3",
    "changes": {"alias": "uplink-b", "password": "made-up-pw-value"},
}
_SENT_MARKER_PARAMS: dict[str, Any] = {
    "name": "port3",
    "expected_before": {"name": "port3", "password": _MEHO_MARKER},
    "changes": {"alias": "uplink-b"},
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


def _operator(sub: str, kind: PrincipalKind) -> Operator:
    return Operator(
        sub=sub,
        name=sub,
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=kind,
    )


def _requester() -> Operator:
    return _operator(_REQUESTER_SUB, PrincipalKind.AGENT)


def _reviewer() -> Operator:
    return _operator(_REVIEWER_SUB, PrincipalKind.USER)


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


async def _park_approved(params: dict[str, Any]) -> uuid.UUID:
    """Store an approved request whose row holds *params* and their hash."""
    async with get_sessionmaker()() as s:
        request = await create_pending_request(
            s,
            operator=_requester(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params={},
            params_hash=compute_params_hash(params),
            proposed_effect=with_card_levels(None),
        )
        request.params = params
        await s.commit()
        request_id = request.id
    await approve_as_an_admin(request_id, _REVIEWER_SUB)
    return request_id


async def _set_stored_params(request_id: uuid.UUID, params: dict[str, Any]) -> None:
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        row.params = params
        await s.commit()


async def _load(request_id: uuid.UUID) -> Any:
    async with get_sessionmaker()() as s:
        return await get_request(s, tenant_id=_TENANT_ID, request_id=request_id)


async def _resume(request_id: uuid.UUID) -> OperationResult:
    # The console and ``/decide`` send no params.
    return await resume_dispatch_after_approval(
        operator=_reviewer(), request=await _load(request_id)
    )


async def _assert_refused(request_id: uuid.UUID, fake: _FakeDispatch) -> None:
    result = await _resume(request_id)

    assert fake.calls == [], "params that do not match the approval never run"
    assert result.status == "denied"
    assert result.extras["error_code"] == "approval_resume_params_unavailable"
    assert approval_result_state(await _load(request_id)) == "failed"


def _with_alias(params: dict[str, Any], alias: str) -> dict[str, Any]:
    return {**params, "changes": {**params["changes"], "alias": alias}}


# ---------------------------------------------------------------------------
# Resume after an approval
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_stored_params_with_another_mark_text_never_run(
    fake_dispatch: _FakeDispatch,
) -> None:
    request_id = await _park_approved(_SECRET_PARAMS)
    await _set_stored_params(
        request_id, {"name": "port3", "changes": {"alias": "uplink-b", "password": _OTHER_MARKER}}
    )

    await _assert_refused(request_id, fake_dispatch)


@pytest.mark.asyncio
async def test_changed_stored_params_never_run_on_the_person_path(
    fake_dispatch: _FakeDispatch,
) -> None:
    request_id = await _park_approved(_PLAIN_PARAMS)
    await _set_stored_params(request_id, _with_alias(_PLAIN_PARAMS, "uplink-c"))

    await _assert_refused(request_id, fake_dispatch)


@pytest.mark.asyncio
async def test_unchanged_params_run(fake_dispatch: _FakeDispatch) -> None:
    request_id = await _park_approved(_PLAIN_PARAMS)

    result = await _resume(request_id)

    assert result.status == "ok"
    assert [call["params"] for call in fake_dispatch.calls] == [_PLAIN_PARAMS]


@pytest.mark.asyncio
async def test_stored_params_with_mehos_own_marker_never_run(
    fake_dispatch: _FakeDispatch,
) -> None:
    request_id = await _park_approved(_SECRET_PARAMS)
    await _set_stored_params(
        request_id, {"name": "port3", "changes": {"alias": "uplink-b", "password": _MEHO_MARKER}}
    )

    await _assert_refused(request_id, fake_dispatch)


@pytest.mark.asyncio
async def test_a_marker_the_requester_sent_as_a_value_runs_as_sent(
    fake_dispatch: _FakeDispatch,
) -> None:
    request_id = await _park_approved(_SENT_MARKER_PARAMS)

    result = await _resume(request_id)

    assert result.status == "ok"
    assert [call["params"] for call in fake_dispatch.calls] == [_SENT_MARKER_PARAMS]


# ---------------------------------------------------------------------------
# Re-run of a failed run, with no params sent
# ---------------------------------------------------------------------------


async def _failed_run(params: dict[str, Any], fake: _FakeDispatch) -> uuid.UUID:
    fake.status = "error"
    request_id = await _park_approved(params)
    first = await _resume(request_id)
    assert first.status == "error"
    fake.status = "ok"
    return request_id


@pytest.mark.asyncio
async def test_rerun_with_another_mark_text_asks_for_the_params(
    fake_dispatch: _FakeDispatch,
) -> None:
    request_id = await _failed_run(_PLAIN_PARAMS, fake_dispatch)
    await _set_stored_params(request_id, {"name": "port3", "changes": {"alias": _OTHER_MARKER}})

    with pytest.raises(RerunParamsRequiredError):
        await rerun_failed_request(operator=_requester(), request_id=request_id)
    assert len(fake_dispatch.calls) == 1


@pytest.mark.asyncio
async def test_rerun_with_unchanged_params_runs(fake_dispatch: _FakeDispatch) -> None:
    request_id = await _failed_run(_PLAIN_PARAMS, fake_dispatch)

    outcome = await rerun_failed_request(operator=_requester(), request_id=request_id)

    assert outcome.result.status == "ok"
    assert fake_dispatch.calls[1]["params"] == _PLAIN_PARAMS


@pytest.mark.asyncio
async def test_rerun_with_mehos_own_marker_asks_for_the_params(
    fake_dispatch: _FakeDispatch,
) -> None:
    request_id = await _failed_run(_SECRET_PARAMS, fake_dispatch)
    await _set_stored_params(
        request_id, {"name": "port3", "changes": {"alias": "uplink-b", "password": _MEHO_MARKER}}
    )

    with pytest.raises(RerunParamsRequiredError):
        await rerun_failed_request(operator=_requester(), request_id=request_id)
    assert len(fake_dispatch.calls) == 1
