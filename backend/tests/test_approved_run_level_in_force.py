# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An approved call does not run when its level in force rose since the approval.

The whole path: the real ``dispatch`` makes the call wait, an Operator
approves it, an admin then marks the target "high risk", and the call
resumes. The made-up operation is a connector package operation that
declares all nine facts and carries the approval mark. Its level in force
is ``caution``, and its approval card says ``caution``: an Operator
approves it. On a target marked high risk the same call is
``destructive``.

At the resume MEHO stamps the card a call made now would get, with the same
functions as the park, and compares it with the card.

* After the mark, the call does not run on any resume path: the agent's
  own wait, the first run on the REST approve route, and the requester's
  re-run. The answer names the rule ``level_rose_since_approval``, and so
  does the audit row.
* Without the mark, the call runs as before.
* A caution operation that leaves out a fact and has no approval mark runs
  after its approval, when its target has no mark.
* A row whose own level was raised after the approval is refused as before.
* When only a declared step's row rose after the approval, the check of the
  level in force decides: an Operator's approval does not cover
  ``dangerous``, an Admin's does.
* A card with no stamped level is not checked by this rule. It keeps the
  check of the operation's own level: the operation is not
  ``destructive``, so the call runs.
* A step of a multi-step run that waited for its own approval gets the
  same check when the run goes on: after the mark the step does not run.

All names and values are made up.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import respx
from httpx import ASGITransport
from sqlalchemy import select, update

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    AuditLog,
    EndpointDescriptor,
    OperationPolicyOverride,
    Target,
)
from meho_backplane.main import app
from meho_backplane.operations import (
    dispatch,
    register_typed_operation,
    reset_dispatcher_caches,
)
from meho_backplane.operations.approval_queue import (
    ApprovalResultState,
    approval_result_state,
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.approval_rerun import RERUN_AUDIT_PATH
from meho_backplane.operations.composite import enforce_subop_policy
from meho_backplane.operations.deny_reasons import LEVEL_ROSE_SINCE_APPROVAL
from meho_backplane.settings import get_settings
from tests._composite_wait_audit_helpers import EMBEDDING
from tests._declared_rows import store_step_row
from tests._oidc_jwt_helpers import (
    AUDIENCE,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from tests._people_behind_helpers import give_known_person
from tests._step_lists import declare_steps
from tests.test_agent_grant_required import (
    _TENANT,
    _grant,
    _operator,
    _reset_state,
    stub_embedding_service,
)
from tests.test_operations_dispatcher import _NoOpVaultConnector

__all__ = ["_reset_state", "stub_embedding_service"]

_OP = "levelpack.thing.change"
_CONNECTOR = "levelpack-1.x"
_TARGET = "levelpack-target"
_PARAMS: dict[str, Any] = {"name": "thing-1"}
_REVIEWER = "reviewer-1"
#: The nine facts of the operation. It changes rights, so a high-risk target raises it.
_NINE_FACTS: dict[str, Any] = {
    "effect": "change",
    "credential": "none",
    "caller_address": False,
    "deletes": False,
    "cannot_be_undone": False,
    "runs_caller_code": False,
    "turns_off_safeguard": False,
    "interrupts_service": False,
    "changes_rights": True,
}

_ROSE = "the risk level of this call rose since it was approved, from 'caution' to 'destructive'"

#: Every run of the stand-in operation; the first one fails when asked to.
_RUNS: list[dict[str, Any]] = []
_FAIL_FIRST: list[bool] = []


class _PackConnector(_NoOpVaultConnector):
    product = "levelpack"
    version = "1.x"
    impl_id = "levelpack"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.delenv("GIT_SHA", raising=False)
    monkeypatch.delenv("CHART_VERSION", raising=False)
    get_settings.cache_clear()
    clear_jwks_cache()
    _RUNS.clear()
    _FAIL_FIRST.clear()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


async def _handler(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del operator, target
    _RUNS.append(params)
    if _FAIL_FIRST and len(_RUNS) == 1:
        raise RuntimeError("the first run fails on purpose")
    return {"done": True}


@pytest.fixture
async def op(stub_embedding_service: AsyncMock) -> None:
    """A ``caution`` pack operation with the approval mark that declares all nine facts.

    It declares a change of rights, so a high-risk target makes it
    ``destructive``. With every fact declared, no floor lifts it: its card
    says ``caution``.
    """
    register_connector_v2(product="levelpack", version="", impl_id="", cls=_PackConnector)
    await register_typed_operation(
        product="levelpack",
        version="1.x",
        impl_id="levelpack",
        op_id=_OP,
        handler=_handler,
        summary="Made-up pack operation.",
        description="Counts its runs.",
        parameter_schema={"type": "object"},
        safety_level="caution",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        **_NINE_FACTS,
    )


@pytest.fixture
async def client() -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    key = make_rsa_keypair("kid-approved-run-level")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as ac:
            yield ac, key


def _person(sub: str) -> Operator:
    return Operator(
        sub=sub,
        name=sub,
        email=None,
        raw_jwt="<test-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )


def _headers(key: Any, sub: str) -> dict[str, str]:
    token = mint_token(
        key,
        sub=sub,
        tenant_role=TenantRole.OPERATOR.value,
        tenant_id=str(_TENANT),
        fresh_sign_in=True,
    )
    return {"Authorization": f"Bearer {token}"}


async def _seed_target() -> Target:
    async with get_sessionmaker()() as session:
        target = Target(
            tenant_id=_TENANT,
            name=_TARGET,
            aliases=[],
            product="levelpack",
            host="levelpack.test",
            port=443,
            fqdn=None,
            secret_ref=None,
            auth_model="shared_service_account",
            vpn_required=False,
            extras={},
            fingerprint={"version": "1.x"},
            notes="seeded by test_approved_run_level_in_force",
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        session.expunge(target)
        return target


async def _mark_high_risk() -> None:
    """An admin marks the target "high risk" after the approval."""
    async with get_sessionmaker()() as session:
        await session.execute(
            update(Target)
            .where(Target.name == _TARGET)
            .values(high_risk=True, high_risk_source="admin")
        )
        await session.commit()
    reset_dispatcher_caches()


async def _park(requester: Operator) -> uuid.UUID:
    target = await _seed_target()
    await give_known_person(requester)
    parked = await dispatch(
        operator=requester, connector_id=_CONNECTOR, op_id=_OP, target=target, params=_PARAMS
    )
    assert parked.status == "awaiting_approval", parked
    return uuid.UUID(parked.extras["approval_request_id"])


async def _request(request_id: uuid.UUID) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        request = await session.get(ApprovalRequest, request_id)
        assert request is not None
        return request


async def _approve(request_id: uuid.UUID) -> None:
    """An Operator approves."""
    who = _person(_REVIEWER)
    async with get_sessionmaker()() as session:
        await approve_request(session, request_id, operator=who, params=_PARAMS)
        await session.commit()


async def _raise_row(level: str) -> None:
    """The operation's own row gets a higher level after the approval."""
    async with get_sessionmaker()() as session:
        await session.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.op_id == _OP)
            .values(safety_level=level)
        )
        await session.commit()
    reset_dispatcher_caches()


async def _drop_card_levels(request_id: uuid.UUID) -> None:
    """The card as one made before the levels were stamped on it."""
    async with get_sessionmaker()() as session:
        request = await session.get(ApprovalRequest, request_id)
        assert request is not None
        effect = dict(request.proposed_effect or {})
        effect.pop("safety_level", None)
        effect.pop("registered_level", None)
        request.proposed_effect = effect
        await session.commit()


async def _denied_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        rows = await session.execute(select(AuditLog).where(AuditLog.path == _OP))
        return [r for r in rows.scalars() if r.policy_decision == "deny"]


async def _agent_wait(request_id: uuid.UUID) -> dict[str, Any]:
    from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed

    return await _resume_approved_or_already_resumed(
        operator=_operator(),
        call_arguments={
            "connector_id": _CONNECTOR,
            "op_id": _OP,
            "params": _PARAMS,
            "target": _TARGET,
        },
        awaiting_envelope={"op_id": _OP, "extras": {}},
        approval_request_id=request_id,
    )


async def _assert_card_says_caution(request_id: uuid.UUID) -> None:
    """The card holds the level in force of the call and the row's own level: both ``caution``."""
    effect = (await _request(request_id)).proposed_effect or {}
    assert effect["safety_level"] == "caution"
    assert effect["registered_level"] == "caution"


# --- The agent's own wait -------------------------------------------------------------


@pytest.mark.parametrize("mark", [True, False], ids=["marked", "not-marked"])
@pytest.mark.usefixtures("op")
async def test_agent_wait_does_not_run_a_call_whose_level_rose(mark: bool) -> None:
    await _grant(_OP, "needs-approval")
    request_id = await _park(_operator())
    await _assert_card_says_caution(request_id)
    await _approve(request_id)
    if mark:
        await _mark_high_risk()

    envelope = await _agent_wait(request_id)

    if not mark:
        assert envelope["status"] == "ok", envelope
        assert len(_RUNS) == 1
        return
    assert envelope["status"] == "denied", envelope
    assert envelope["extras"]["reason_code"] == LEVEL_ROSE_SINCE_APPROVAL
    assert _ROSE in envelope["extras"]["reason"]
    assert "so this approval does not cover it" in envelope["extras"]["reason"]
    assert _RUNS == []
    (row,) = await _denied_rows()
    assert row.payload["error"]["reason_code"] == LEVEL_ROSE_SINCE_APPROVAL
    assert approval_result_state(await _request(request_id)) is ApprovalResultState.FAILED


async def test_agent_wait_runs_a_caution_operation_with_no_approval_mark(
    stub_embedding_service: AsyncMock,
) -> None:
    """It leaves out a fact, has no approval mark and no floor; its target has no mark."""
    register_connector_v2(product="levelpack", version="", impl_id="", cls=_PackConnector)
    await register_typed_operation(
        product="levelpack",
        version="1.x",
        impl_id="levelpack",
        op_id=_OP,
        handler=_handler,
        summary="Made-up pack operation.",
        description="Counts its runs.",
        parameter_schema={"type": "object"},
        safety_level="caution",
        when_to_use=None,
        embedding_service=stub_embedding_service,
    )
    await _grant(_OP, "needs-approval")
    request_id = await _park(_operator())
    await _assert_card_says_caution(request_id)
    await _approve(request_id)

    envelope = await _agent_wait(request_id)

    assert envelope["status"] == "ok", envelope
    assert len(_RUNS) == 1


@pytest.mark.usefixtures("op")
async def test_agent_wait_does_not_run_a_call_whose_row_was_raised() -> None:
    """The check of the row's own level stays, with its own answer."""
    await _grant(_OP, "needs-approval")
    request_id = await _park(_operator())
    await _approve(request_id)
    await _raise_row("destructive")

    envelope = await _agent_wait(request_id)

    assert envelope["status"] == "denied", envelope
    assert envelope["extras"]["reason_code"] != LEVEL_ROSE_SINCE_APPROVAL
    assert "is now 'destructive', higher than the approved one" in envelope["extras"]["reason"]
    assert _RUNS == []


@pytest.mark.usefixtures("op")
async def test_agent_wait_with_a_card_with_no_level_runs_nothing() -> None:
    """An Admin approves; the card's levels are gone when the call runs: it covers no call."""
    await _grant(_OP, "needs-approval")
    request_id = await _park(_operator())
    admin = _person(_REVIEWER).model_copy(update={"tenant_role": TenantRole.TENANT_ADMIN})
    async with get_sessionmaker()() as session:
        await approve_request(session, request_id, operator=admin, params=_PARAMS)
        await session.commit()
    await _drop_card_levels(request_id)

    envelope = await _agent_wait(request_id)

    assert envelope["status"] == "denied", envelope
    assert envelope["extras"]["reason_code"] == "card_has_no_level"
    assert _RUNS == []


#: A rise after the approval, as main decides it for the row's own level:
#: (level of the card, raised to, approver's role, the call runs).
_RISES = [
    pytest.param("safe", "caution", TenantRole.OPERATOR, True, id="safe-to-caution-operator"),
    pytest.param("safe", "caution", TenantRole.TENANT_ADMIN, True, id="safe-to-caution-admin"),
    pytest.param("caution", "dangerous", TenantRole.OPERATOR, False, id="to-dangerous-operator"),
    pytest.param("caution", "dangerous", TenantRole.TENANT_ADMIN, True, id="to-dangerous-admin"),
    pytest.param(
        "caution", "destructive", TenantRole.OPERATOR, False, id="to-destructive-operator"
    ),
    pytest.param(
        "caution", "destructive", TenantRole.TENANT_ADMIN, False, id="to-destructive-admin"
    ),
]


async def _raise_by_an_install_raise(level: str) -> None:
    """An admin's stored raise of the operation, install-wide, after the approval."""
    async with get_sessionmaker()() as session:
        session.add(
            OperationPolicyOverride(
                tenant_id=None,
                product="levelpack",
                version="1.x",
                impl_id="levelpack",
                op_id=_OP,
                safety_level=level,
                set_by_sub="admin-a",
            )
        )
        await session.commit()
    reset_dispatcher_caches()


@pytest.mark.parametrize(("card", "raised", "role", "runs"), _RISES)
@pytest.mark.usefixtures("op")
async def test_a_rise_after_the_approval_resumes_as_main_decides_it(
    card: str, raised: str, role: TenantRole, runs: bool
) -> None:
    """The rise rule is the one of the row-level check on main.

    A rise to ``caution`` resumes; a rise to ``dangerous`` resumes only after
    an Admin's approval; a rise to ``destructive`` never does.
    """
    if card == "safe":
        await _raise_row("safe")
    await _grant(_OP, "needs-approval")
    request_id = await _park(_operator())
    assert (await _request(request_id)).proposed_effect["safety_level"] == card
    who = _person(_REVIEWER).model_copy(update={"tenant_role": role})
    async with get_sessionmaker()() as session:
        await approve_request(session, request_id, operator=who, params=_PARAMS)
        await session.commit()
    await _raise_by_an_install_raise(raised)

    envelope = await _agent_wait(request_id)

    if runs:
        assert envelope["status"] == "ok", envelope
        assert len(_RUNS) == 1
        return
    assert envelope["status"] == "denied", envelope
    assert _RUNS == []


@pytest.mark.parametrize(
    ("role", "runs"),
    [(TenantRole.OPERATOR, False), (TenantRole.TENANT_ADMIN, True)],
    ids=["operator", "admin"],
)
@pytest.mark.usefixtures("op")
async def test_a_step_raised_after_the_approval_raises_only_the_calls_level(
    monkeypatch: pytest.MonkeyPatch, role: TenantRole, runs: bool
) -> None:
    """The operation declares one step. Its row keeps ``caution``; the step's row rises.

    The step is a declared read, so the operation has no write step and its
    card says ``caution``. The step's stored level goes from ``caution`` to
    ``dangerous`` after the approval. Only the level in force of the call
    rises, so the check of the level in force decides: after an Operator's
    approval the call does not run, after an Admin's approval it runs.
    """
    declare_steps(monkeypatch, _OP, _CONNECTOR, (_STEP,))
    async with get_sessionmaker()() as session:
        session.add(_step_row())
        await session.commit()
    await store_step_row(_CONNECTOR, _STEP, "read")
    await _grant(_OP, "needs-approval")
    request_id = await _park(_operator())
    await _assert_card_says_caution(request_id)
    who = _person(_REVIEWER).model_copy(update={"tenant_role": role})
    async with get_sessionmaker()() as session:
        await approve_request(session, request_id, operator=who, params=_PARAMS)
        await session.commit()
    async with get_sessionmaker()() as session:
        await session.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.op_id == _STEP)
            .values(safety_level="dangerous")
        )
        await session.commit()
    reset_dispatcher_caches()

    envelope = await _agent_wait(request_id)

    if runs:
        assert envelope["status"] == "ok", envelope
        assert len(_RUNS) == 1
        return
    assert envelope["status"] == "denied", envelope
    assert envelope["extras"]["reason_code"] == LEVEL_ROSE_SINCE_APPROVAL
    assert "from 'caution' to 'dangerous'" in envelope["extras"]["reason"]
    assert _RUNS == []
    (row,) = await _denied_rows()
    assert row.payload["error"]["reason_code"] == LEVEL_ROSE_SINCE_APPROVAL


# --- The first run on the REST approve route ------------------------------------------


@pytest.mark.parametrize("mark", [True, False], ids=["marked", "not-marked"])
@pytest.mark.usefixtures("op")
async def test_approve_route_does_not_run_a_call_whose_level_rose(
    client: tuple[httpx.AsyncClient, Any], mark: bool
) -> None:
    """The target gets the mark while the call waits; an Operator approves the caution card."""
    ac, key = client
    request_id = await _park(_person("person-1"))
    if mark:
        await _mark_high_risk()

    response = await ac.post(
        f"/api/v1/approvals/{request_id}/approve",
        json={"params": _PARAMS},
        headers=_headers(key, _REVIEWER),
    )

    assert response.status_code == 200, response.text
    body = response.json()
    if not mark:
        assert body["dispatch_status"] == "ok", body
        assert len(_RUNS) == 1
        return
    assert body["dispatch_status"] == "denied", body
    assert _ROSE in body["dispatch_error"]
    assert _RUNS == []
    (row,) = await _denied_rows()
    assert row.payload["error"]["reason_code"] == LEVEL_ROSE_SINCE_APPROVAL


# --- The requester's re-run -----------------------------------------------------------


@pytest.mark.parametrize("mark", [True, False], ids=["marked", "not-marked"])
@pytest.mark.usefixtures("op")
async def test_rerun_does_not_run_a_call_whose_level_rose(
    client: tuple[httpx.AsyncClient, Any], mark: bool
) -> None:
    ac, key = client
    _FAIL_FIRST.append(True)
    request_id = await _park(_person("person-1"))
    first = await ac.post(
        f"/api/v1/approvals/{request_id}/approve",
        json={"params": _PARAMS},
        headers=_headers(key, _REVIEWER),
    )
    assert first.status_code == 200, first.text
    assert len(_RUNS) == 1
    if mark:
        await _mark_high_risk()

    response = await ac.post(
        f"/api/v1/approvals/{request_id}/rerun", json={}, headers=_headers(key, "person-1")
    )

    if not mark:
        assert response.status_code == 200, response.text
        assert response.json()["dispatch_status"] == "ok"
        assert len(_RUNS) == 2
        return
    assert response.status_code == 409, response.text
    assert response.json()["detail"].startswith("approval_rerun_needs_new_approval")
    assert "rose since it was approved" in response.json()["detail"]
    assert "(rule level_rose_since_approval)" in response.json()["detail"]
    assert len(_RUNS) == 1
    async with get_sessionmaker()() as session:
        rows = await session.execute(select(AuditLog).where(AuditLog.path == RERUN_AUDIT_PATH))
        (row,) = [
            r for r in rows.scalars() if r.payload.get("approval_request_id") == str(request_id)
        ]
    assert row.payload["result_status"] == "refused"
    assert row.payload["refusal"] == LEVEL_ROSE_SINCE_APPROVAL
    assert _ROSE in row.payload["reason"]
    request = await _request(request_id)
    assert request.rerun_count == 0
    assert approval_result_state(request) is ApprovalResultState.FAILED


# --- A step of a multi-step run -------------------------------------------------------

_RUN = "levelpack.run.with_step"
_STEP = "levelpack.step.change"
_STEP_RUNS: list[str] = []


async def step_run(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """A run whose one step is a pack operation with the approval mark."""
    del params
    gated = await enforce_subop_policy(
        operator=operator,
        connector_id=_CONNECTOR,
        op_id=_STEP,
        safety_level="caution",
        requires_approval=True,
        target=target,
        params=_PARAMS,
    )
    if gated is not None:
        return gated
    _STEP_RUNS.append(_STEP)
    return {"done": True}


async def _store_run() -> None:
    register_connector_v2(product="levelpack", version="", impl_id="", cls=_PackConnector)
    async with get_sessionmaker()() as session:
        session.add(
            EndpointDescriptor(
                id=uuid.uuid4(),
                tenant_id=None,
                product="levelpack",
                version="1.x",
                impl_id="levelpack",
                op_id=_RUN,
                source_kind="composite",
                handler_ref=f"{__name__}.step_run",
                summary="The run.",
                description="The run.",
                tags=[],
                parameter_schema={"type": "object"},
                safety_level="safe",
                requires_approval=False,
                is_enabled=True,
                embedding=EMBEDDING,
                changes_rights=False,
            )
        )
        session.add(_step_row())
        await session.commit()


def _step_row() -> EndpointDescriptor:
    """The step's stored row.

    It declares all nine facts, so no floor lifts it: its card says
    ``caution``. It declares a change of rights, so a high-risk target raises it.
    """
    return EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product="levelpack",
        version="1.x",
        impl_id="levelpack",
        op_id=_STEP,
        source_kind="typed",
        summary="The step.",
        description="The step.",
        tags=[],
        parameter_schema={"type": "object"},
        safety_level="caution",
        requires_approval=True,
        is_enabled=True,
        embedding=EMBEDDING,
        **_NINE_FACTS,
    )


@pytest.mark.parametrize("mark", [True, False], ids=["marked", "not-marked"])
async def test_approved_step_does_not_run_when_its_level_rose(mark: bool) -> None:
    """The step waits on its own, an Operator approves its caution card, the run goes on."""
    _STEP_RUNS.clear()
    await _store_run()
    target = await _seed_target()
    person = _person("person-1")
    await give_known_person(person)
    first = await dispatch(
        operator=person, connector_id=_CONNECTOR, op_id=_RUN, target=target, params={}
    )
    assert first.status == "awaiting_approval", first
    request_id = uuid.UUID(first.extras["approval_request_id"])
    request = await _request(request_id)
    assert request.op_id == _STEP
    assert request.resume_parent is not None
    assert (request.proposed_effect or {})["safety_level"] == "caution"
    await _approve(request_id)
    if mark:
        await _mark_high_risk()

    result = await resume_dispatch_after_approval(
        operator=_person(_REVIEWER),
        request=await _request(request_id),
        params=None,
    )

    if not mark:
        assert result.status == "ok", result.error
        assert _STEP_RUNS == [_STEP]
        return
    assert result.status == "denied", result
    assert result.extras["reason_code"] == LEVEL_ROSE_SINCE_APPROVAL
    assert _ROSE in result.extras["reason"]
    assert _STEP_RUNS == []
