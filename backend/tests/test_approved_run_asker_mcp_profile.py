# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A run after an approval sees its target with the MCP profile of the one who asked (#8081).

An MCP session with a connector list sees only the targets of those
connectors. A request of such a session records the profile. When the
approved request runs, MEHO looks at the target with that profile, whoever
runs it: a person in the web console, or the agent's own wait.

These tests go through the real wait, approve and run, with real target
rows and two connectors of one product:

* the target's preferred connector changes, while the request waits, to
  one outside the profile: the run answers like a missing target and
  nothing is sent;
* the control: with no change of the target the call runs;
* a request whose record has no profile (made before the profile was
  recorded) does not run: the caller asks again.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from typing import Any, ClassVar
from unittest.mock import AsyncMock

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select
from sqlalchemy.orm.attributes import flag_modified

from meho_backplane.agent.approval_wait import resume_or_surface_awaiting_approval
from meho_backplane.api.v1.approvals import get_approval_request
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, Tenant
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.flight_recorder.config import reset_flight_recorder_config_cache_for_testing
from meho_backplane.mcp.tools.approvals import _get_handler
from meho_backplane.operations import register_typed_operation, reset_dispatcher_caches
from meho_backplane.operations._errors import result_target_gone_since_approval
from meho_backplane.operations._preview import (
    AGENT_REQUESTER_RECORD_KEY,
    REQUESTER_RECORD_KEY,
    PreviewContext,
    register_permission_preflight,
)
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.approval_rerun import (
    RerunNeedsNewApprovalError,
    RerunRefusal,
    rerun_failed_request,
)
from meho_backplane.operations.approved_run_rights import REQUESTER_RECORD_MISSING
from meho_backplane.operations.composite import approved_run_var
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.operations.secondary_target_policy import (
    MCP_PROFILE_KEY,
    SecondaryTargetWrite,
    requester_policy_preflight,
    requester_subject,
    run_step_caller,
    secondary_target_refusal,
)
from meho_backplane.settings import get_settings
from meho_backplane.ui.routes.approvals.render import project_request_to_view
from tests._people_behind_helpers import give_known_person
from tests._run_after_approval_helpers import asked_by

pytestmark = pytest.mark.asyncio

_PROFILE = "fence-rest-only"
_PROFILES = {_PROFILE: {"tools": "operate", "connectors": ["fence-rest"], "read_only": False}}
_CONNECTOR_ID = "fence-rest-1.0"
_OP = "fence.items.change"
_TARGET = "fence-target"
#: The connector of the profile, and one of the same product outside it.
_INSIDE, _OUTSIDE = "fence-rest", "fence-soap"

#: Every call that reached the handler; a refused run leaves it empty.
_SENT: list[str] = []
#: While it holds a value, the handler fails before it changes anything.
_DOWN: list[bool] = []


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("APPROVAL_HANDOFF_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("MCP_PROFILE_CONNECTOR_LISTS", "true")
    monkeypatch.setenv("MCP_CONNECTOR_PROFILES", json.dumps(_PROFILES))
    get_settings.cache_clear()
    reset_flight_recorder_config_cache_for_testing()
    reset_dispatcher_caches()
    clear_registry()
    _SENT.clear()
    _DOWN.clear()
    yield
    reset_dispatcher_caches()
    clear_registry()
    reset_flight_recorder_config_cache_for_testing()
    get_settings.cache_clear()


class _FenceConnector(Connector):
    product = "fence"
    version = "1.0"
    accepts_ingested_operations: ClassVar[bool] = True

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:
        raise NotImplementedError


class _RestConnector(_FenceConnector):
    impl_id = _INSIDE


class _SoapConnector(_FenceConnector):
    impl_id = _OUTSIDE


async def _change_items(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    if _DOWN:
        raise ValueError("the made-up system refuses the change")
    _SENT.append(target.name)
    return {"changed": True}


async def _seed() -> tuple[uuid.UUID, uuid.UUID]:
    """A tenant, one target that prefers the connector of the profile, and one op that waits."""
    for cls in (_RestConnector, _SoapConnector):
        register_connector_v2(product="fence", version="1.0", impl_id=cls.impl_id, cls=cls)
    tenant_id, target_id = uuid.uuid4(), uuid.uuid4()
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"t-{tenant_id.hex[:8]}", name="t"))
        session.add(
            TargetORM(
                id=target_id,
                tenant_id=tenant_id,
                name=_TARGET,
                aliases=[],
                product="fence",
                host="fence-target.example.test",
                port=443,
                secret_ref="targets/fixture",
                auth_model="shared_service_account",
                preferred_impl_id=_INSIDE,
            )
        )
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    await register_typed_operation(
        product="fence",
        version="1.0",
        impl_id=_INSIDE,
        op_id=_OP,
        handler=_change_items,
        summary="Change the items.",
        description="Changes the items.",
        parameter_schema={"type": "object"},
        safety_level="caution",
        requires_approval=True,
        when_to_use=None,
        embedding_service=embedding,
    )
    return tenant_id, target_id


def _asker(tenant_id: uuid.UUID, kind: PrincipalKind) -> Operator:
    """A login of *kind* in an MCP session of the profile."""
    return Operator(
        sub=f"asker-{kind.value}",
        raw_jwt="header.payload.signature",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=kind,
        mcp_tool_profile=_PROFILE,
    )


def _console_admin(tenant_id: uuid.UUID) -> Operator:
    """A tenant Admin in the web console: no MCP profile, so this person sees every target."""
    return Operator(
        sub="console-admin",
        raw_jwt="header.payload.signature",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        web_session=True,
    )


_ARGS: dict[str, Any] = {
    "connector_id": _CONNECTOR_ID,
    "op_id": _OP,
    "target": _TARGET,
    "params": {},
}


async def _ask(asker: Operator) -> tuple[dict[str, Any], uuid.UUID]:
    """The asker's call waits for a person; give the call's answer and the request id."""
    await give_known_person(asker)
    call = await call_operation(asker, dict(_ARGS))
    assert call["status"] == "awaiting_approval", call
    return call, uuid.UUID(str(call["extras"]["approval_request_id"]))


async def _prefer(target_id: uuid.UUID, impl_id: str) -> None:
    """Change the preferred connector of the target, as an admin does while the request waits."""
    async with get_sessionmaker()() as session, session.begin():
        row = await session.get(TargetORM, target_id)
        assert row is not None
        row.preferred_impl_id = impl_id


async def _approve(request_id: uuid.UUID, approver: Operator) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        request = await approve_request(session, request_id, operator=approver)
        await session.commit()
    return request


async def _record_of(request_id: uuid.UUID) -> dict[str, Any]:
    """The record of who asked that the request stores, under either of its two keys."""
    async with get_sessionmaker()() as session:
        request = await session.get(ApprovalRequest, request_id)
    assert request is not None
    effect = request.proposed_effect or {}
    record = effect.get(AGENT_REQUESTER_RECORD_KEY) or effect.get(REQUESTER_RECORD_KEY)
    assert isinstance(record, dict), effect
    return record


_ABSENT = object()


async def _store_profile(request_id: uuid.UUID, value: Any) -> None:
    """Put *value* in the stored record as its profile; :data:`_ABSENT` takes the key away."""

    def changed(record: dict[str, Any]) -> dict[str, Any]:
        rest = {k: v for k, v in record.items() if k != MCP_PROFILE_KEY}
        return rest if value is _ABSENT else {**rest, MCP_PROFILE_KEY: value}

    async with get_sessionmaker()() as session, session.begin():
        request = await session.get(ApprovalRequest, request_id)
        assert request is not None
        effect = dict(request.proposed_effect or {})
        for key in (AGENT_REQUESTER_RECORD_KEY, REQUESTER_RECORD_KEY):
            if isinstance(effect.get(key), dict):
                effect[key] = changed(effect[key])
        preflight = effect.get("permission_preflight")
        if isinstance(preflight, dict) and isinstance(preflight.get("requester"), dict):
            effect["permission_preflight"] = {
                **preflight,
                "requester": changed(preflight["requester"]),
            }
        request.proposed_effect = effect
        flag_modified(request, "proposed_effect")


async def _forget_the_profile(request_id: uuid.UUID) -> None:
    """Make the stored record as a request made before the profile was recorded has it."""
    await _store_profile(request_id, _ABSENT)


def _missing_target_error(request_id: uuid.UUID, target_id: uuid.UUID) -> str | None:
    """The answer of a run whose target no longer resolves."""
    gone = result_target_gone_since_approval(
        _OP, approval_request_id=request_id, target_id=target_id
    )
    return gone.error


_ASKERS = pytest.mark.parametrize(
    "kind", [PrincipalKind.USER, PrincipalKind.AGENT, PrincipalKind.SERVICE]
)


# ---------------------------------------------------------------------------
# The request records the profile
# ---------------------------------------------------------------------------


@_ASKERS
async def test_the_request_records_the_mcp_profile_of_the_one_who_asked(
    kind: PrincipalKind,
) -> None:
    tenant_id, _ = await _seed()

    _, request_id = await _ask(_asker(tenant_id, kind))

    assert (await _record_of(request_id))[MCP_PROFILE_KEY] == _PROFILE


async def test_a_session_with_no_profile_records_that_it_has_none() -> None:
    tenant_id, _ = await _seed()
    asker = _asker(tenant_id, PrincipalKind.AGENT).model_copy(update={"mcp_tool_profile": None})

    _, request_id = await _ask(asker)

    record = await _record_of(request_id)
    assert MCP_PROFILE_KEY in record
    assert record[MCP_PROFILE_KEY] is None


# ---------------------------------------------------------------------------
# No answer shows the recorded profile
# ---------------------------------------------------------------------------


async def _card_as_read(surface: str, request_id: uuid.UUID, tenant_id: uuid.UUID) -> Any:
    """The card of the request as one approvals read gives it."""
    agent = _asker(tenant_id, PrincipalKind.AGENT)
    if surface == "rest as a person":
        view = await get_approval_request(request_id, operator=_console_admin(tenant_id))
        return view.model_dump(mode="json")["proposed_effect"]
    if surface == "rest as the agent":
        view = await get_approval_request(request_id, operator=agent)
        return view.model_dump(mode="json")["proposed_effect"]
    if surface == "meho_approvals_get":
        got = await _get_handler(agent, {"approval_request_id": str(request_id)})
        return got["proposed_effect"]
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    return project_request_to_view(row, reader=_console_admin(tenant_id))["proposed_effect"]


@pytest.mark.parametrize(
    "surface", ["rest as a person", "rest as the agent", "meho_approvals_get", "web console"]
)
async def test_no_approvals_read_shows_the_recorded_profile(
    surface: str,
) -> None:
    """The stored record keeps the profile for the run; the card a reader gets has none."""
    get_settings.cache_clear()
    tenant_id, _ = await _seed()
    asker = _asker(tenant_id, PrincipalKind.AGENT)
    _, request_id = await _ask(asker)
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    stored = row.proposed_effect or {}
    assert stored["permission_preflight"]["requester"][MCP_PROFILE_KEY] == _PROFILE
    assert stored[AGENT_REQUESTER_RECORD_KEY][MCP_PROFILE_KEY] == _PROFILE

    card = await _card_as_read(surface, request_id, tenant_id)

    assert card["permission_preflight"]["requester"]["sub"] == asker.sub
    assert MCP_PROFILE_KEY not in card["permission_preflight"]["requester"]
    assert MCP_PROFILE_KEY not in json.dumps(card)
    assert _PROFILE not in json.dumps(card)
    assert (await _record_of(request_id))[MCP_PROFILE_KEY] == _PROFILE


# ---------------------------------------------------------------------------
# No text that another login reads names the profile
# ---------------------------------------------------------------------------

#: An operation that writes to a second target, named by its own check.
_COPY_OP = "fence.items.copy"
#: The write on the second target; it belongs to the connector outside the profile.
_STORE_OP = "fence.items.store"
_SECOND_TARGET = "fence-second-target"
_STORE_ON_SECOND = SecondaryTargetWrite(
    connector_id=f"{_OUTSIDE}-1.0", op_ids=(_STORE_OP,), target_label="second target"
)


async def _second_target(tenant_id: uuid.UUID) -> TargetORM:
    async with get_sessionmaker()() as session:
        found = await session.execute(
            select(TargetORM).where(
                TargetORM.tenant_id == tenant_id, TargetORM.name == _SECOND_TARGET
            )
        )
        return found.scalar_one()


async def _copy_items(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Check MEHO's policy for the write on the second target, as such an operation does."""
    second = await _second_target(operator.tenant_id)
    refusal = await secondary_target_refusal(operator, _STORE_ON_SECOND, second)
    if refusal is not None:
        raise ValueError(refusal)
    _SENT.append(second.name)
    return {"copied": True}


async def _copy_card_check(ctx: PreviewContext) -> dict[str, Any] | None:
    second = await _second_target(ctx.operator.tenant_id)
    return await requester_policy_preflight(ctx.operator, _STORE_ON_SECOND, second)


async def _store_items(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    raise AssertionError("the copy checks the policy of this write; it never calls it")


async def _seed_copy() -> uuid.UUID:
    """The seed, and an operation that writes to a second target outside the profile."""
    tenant_id, _ = await _seed()
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            TargetORM(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                name=_SECOND_TARGET,
                aliases=[],
                product="fence",
                host="fence-second.example.test",
                port=443,
                secret_ref="targets/fixture",
                auth_model="shared_service_account",
                preferred_impl_id=_OUTSIDE,
            )
        )
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    for impl_id, op_id, handler in (
        (_INSIDE, _COPY_OP, _copy_items),
        (_OUTSIDE, _STORE_OP, _store_items),
    ):
        await register_typed_operation(
            product="fence",
            version="1.0",
            impl_id=impl_id,
            op_id=op_id,
            handler=handler,
            summary="Copy or store the items.",
            description="Copies or stores the items.",
            parameter_schema={"type": "object"},
            safety_level="caution",
            requires_approval=True,
            when_to_use=None,
            embedding_service=embedding,
        )
    register_permission_preflight(_COPY_OP, _copy_card_check)
    return tenant_id


async def _ask_for_a_copy(asker: Operator) -> uuid.UUID:
    """The asker's copy waits for a person; give the id of the request."""
    await give_known_person(asker)
    call = await call_operation(asker, {**_ARGS, "op_id": _COPY_OP})
    assert call["status"] == "awaiting_approval", call
    return uuid.UUID(str(call["extras"]["approval_request_id"]))


@pytest.mark.parametrize(
    "surface", ["rest as a person", "rest as the agent", "meho_approvals_get", "web console"]
)
async def test_no_approvals_read_names_the_profile_in_a_refusal_reason(surface: str) -> None:
    """The profile of the one who asked refuses the second target; the card says so with no name."""
    tenant_id = await _seed_copy()
    request_id = await _ask_for_a_copy(_asker(tenant_id, PrincipalKind.AGENT))
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    stored = (row.proposed_effect or {})["permission_preflight"]
    assert stored["requester_denied"] is True
    # The stored record that the run uses is as it was.
    assert stored["requester"][MCP_PROFILE_KEY] == _PROFILE

    card = await _card_as_read(surface, request_id, tenant_id)

    shown = card["permission_preflight"]
    assert shown["requester_denied"] is True
    assert "the MCP profile of the session that asked" in shown["requester_reason"]
    assert _SECOND_TARGET in shown["requester_reason"]
    assert _PROFILE not in json.dumps(card)


async def test_the_answer_to_the_one_who_approved_names_no_profile() -> None:
    """The approved run checks the one who asked again; its refusal names no profile."""
    tenant_id = await _seed_copy()
    asker = _asker(tenant_id, PrincipalKind.AGENT)
    request_id = await _ask_for_a_copy(asker)
    approver = _console_admin(tenant_id)

    request = await _approve(request_id, approver)
    ran = await resume_dispatch_after_approval(operator=approver, request=request)

    answer = json.dumps(ran.model_dump(mode="json"))
    assert ran.status == "error", ran
    assert f"policy_denied: requester {asker.sub!r}" in answer
    assert "the MCP profile of the session that asked" in answer
    assert _PROFILE not in answer
    assert _SENT == []


def _admin_asker(tenant_id: uuid.UUID, profile: str | None) -> Operator:
    """A tenant Admin in an MCP session of *profile*; ``None`` is a session with no profile."""
    return _asker(tenant_id, PrincipalKind.USER).model_copy(
        update={"tenant_role": TenantRole.TENANT_ADMIN, "mcp_tool_profile": profile}
    )


async def _approve_the_own_request_in_the_web_console(asker: Operator) -> Any:
    """The person who asked approves the own request in the web console, with no profile there."""
    request_id = await _ask_for_a_copy(asker)
    in_console = asker.model_copy(update={"web_session": True, "mcp_tool_profile": None})
    request = await _approve(request_id, in_console)
    return await resume_dispatch_after_approval(operator=in_console, request=request)


async def test_the_one_who_asked_runs_the_own_request_with_the_saved_record() -> None:
    """The same person has another view in the web console than their MCP session had.

    The saved record of the request counts: the profile of the session that
    asked refuses the second target, so the run is refused and nothing is
    sent.
    """
    tenant_id = await _seed_copy()
    asker = _admin_asker(tenant_id, _PROFILE)

    ran = await _approve_the_own_request_in_the_web_console(asker)

    answer = json.dumps(ran.model_dump(mode="json"))
    assert ran.status == "error", ran
    assert f"policy_denied: requester {asker.sub!r}" in answer
    assert _PROFILE not in answer
    assert _SENT == []


async def test_the_one_who_asked_with_no_profile_runs_the_own_request() -> None:
    """The control: the session that asked had no profile, so the approved copy runs."""
    tenant_id = await _seed_copy()

    ran = await _approve_the_own_request_in_the_web_console(_admin_asker(tenant_id, None))

    assert ran.status == "ok", ran
    assert _SENT == [_SECOND_TARGET]


# ---------------------------------------------------------------------------
# Two sessions of one login with different profiles do not share a request
# ---------------------------------------------------------------------------

_RETRY_KEYS = pytest.mark.parametrize(
    "retry_key", [None, "retry-key-1"], ids=["repeated-call", "retry-key"]
)


@pytest.fixture
def _same_call_reuse(monkeypatch: pytest.MonkeyPatch) -> None:
    """A repeated call gets the request that already waits for the same call."""
    monkeypatch.setenv("APPROVAL_SAME_CALL_REUSE", "true")
    get_settings.cache_clear()


async def _ask_in_session(
    login: Operator, profile: str | None, retry_key: str | None
) -> tuple[uuid.UUID, bool]:
    """*login* sends the call in a session of *profile*: the request id, and if it is reused."""
    session = login.model_copy(update={"mcp_tool_profile": profile})
    await give_known_person(session)
    args = dict(_ARGS) if retry_key is None else {**_ARGS, "idempotency_key": retry_key}
    call = await call_operation(session, args)
    assert call["status"] == "awaiting_approval", call
    reused = call["extras"].get("approval_request_reused") is True
    return uuid.UUID(str(call["extras"]["approval_request_id"])), reused


@_ASKERS
@_RETRY_KEYS
@pytest.mark.parametrize(
    ("first", "second"), [(None, _PROFILE), (_PROFILE, None)], ids=["none-then-limited", "reverse"]
)
@pytest.mark.usefixtures("_same_call_reuse")
async def test_sessions_with_different_profiles_get_two_requests(
    kind: PrincipalKind, retry_key: str | None, first: str | None, second: str | None
) -> None:
    """The same call of the same login, once with no profile and once with a limited one."""
    tenant_id, _ = await _seed()
    login = _asker(tenant_id, kind)

    first_id, _ = await _ask_in_session(login, first, retry_key)
    second_id, reused = await _ask_in_session(login, second, retry_key)

    assert second_id != first_id
    assert not reused
    assert (await _record_of(first_id))[MCP_PROFILE_KEY] == first
    assert (await _record_of(second_id))[MCP_PROFILE_KEY] == second


@_RETRY_KEYS
@pytest.mark.parametrize("profile", [None, _PROFILE], ids=["no-profile", "limited"])
@pytest.mark.usefixtures("_same_call_reuse")
async def test_the_same_session_profile_gets_the_waiting_request_back(
    retry_key: str | None, profile: str | None
) -> None:
    """The control: with the same profile on both calls, the login gets one request."""
    tenant_id, _ = await _seed()
    login = _asker(tenant_id, PrincipalKind.SERVICE)

    first_id, _ = await _ask_in_session(login, profile, retry_key)
    second_id, _ = await _ask_in_session(login, profile, retry_key)

    assert second_id == first_id


@_RETRY_KEYS
@pytest.mark.usefixtures("_same_call_reuse")
async def test_a_third_call_gets_the_request_of_its_own_profile_back(
    retry_key: str | None,
) -> None:
    """Each session finds its own request again, also after the other one asked."""
    tenant_id, _ = await _seed()
    login = _asker(tenant_id, PrincipalKind.SERVICE)
    open_id, _ = await _ask_in_session(login, None, retry_key)
    limited_id, _ = await _ask_in_session(login, _PROFILE, retry_key)

    assert (await _ask_in_session(login, _PROFILE, retry_key))[0] == limited_id
    assert (await _ask_in_session(login, None, retry_key))[0] == open_id


@_RETRY_KEYS
@pytest.mark.usefixtures("_same_call_reuse")
async def test_each_request_runs_with_the_view_of_its_own_session(retry_key: str | None) -> None:
    """The target moves outside the limited profile: only the request of that session sees none."""
    tenant_id, target_id = await _seed()
    admin = _console_admin(tenant_id)
    login = _asker(tenant_id, PrincipalKind.SERVICE)
    open_id, _ = await _ask_in_session(login, None, retry_key)
    limited_id, _ = await _ask_in_session(login, _PROFILE, retry_key)
    await _prefer(target_id, _OUTSIDE)

    limited = await resume_dispatch_after_approval(
        operator=admin, request=await _approve(limited_id, admin)
    )
    assert limited.status == "denied", limited
    assert limited.extras["error_code"] == "target_gone_since_approval"
    assert _SENT == []

    unlimited = await resume_dispatch_after_approval(
        operator=admin, request=await _approve(open_id, admin)
    )
    assert unlimited.status == "ok", unlimited
    assert _SENT == [_TARGET]


@_RETRY_KEYS
@pytest.mark.usefixtures("_same_call_reuse")
async def test_a_request_with_no_recorded_profile_is_not_given_back(
    retry_key: str | None,
) -> None:
    """Such a request does not run, so the same call gets a new request that can."""
    tenant_id, _ = await _seed()
    login = _asker(tenant_id, PrincipalKind.SERVICE)
    old_id, _ = await _ask_in_session(login, None, retry_key)
    await _forget_the_profile(old_id)

    new_id, reused = await _ask_in_session(login, None, retry_key)

    assert new_id != old_id
    assert not reused
    assert (await _record_of(new_id))[MCP_PROFILE_KEY] is None


# ---------------------------------------------------------------------------
# A person approves in the web console
# ---------------------------------------------------------------------------


@_ASKERS
async def test_a_target_outside_the_askers_profile_is_answered_like_a_missing_target(
    kind: PrincipalKind,
) -> None:
    """The preferred connector moved out of the asker's profile while the request waited."""
    tenant_id, target_id = await _seed()
    admin = _console_admin(tenant_id)
    _, request_id = await _ask(_asker(tenant_id, kind))
    await _prefer(target_id, _OUTSIDE)

    result = await resume_dispatch_after_approval(
        operator=admin, request=await _approve(request_id, admin)
    )

    assert result.status == "denied", result
    assert result.extras["error_code"] == "target_gone_since_approval"
    assert result.error == _missing_target_error(request_id, target_id)
    assert _PROFILE not in str(result.model_dump())
    assert _SENT == []


@_ASKERS
async def test_a_target_inside_the_askers_profile_runs(kind: PrincipalKind) -> None:
    """The control: with no change of the target, the approved call runs."""
    tenant_id, _ = await _seed()
    admin = _console_admin(tenant_id)
    _, request_id = await _ask(_asker(tenant_id, kind))

    result = await resume_dispatch_after_approval(
        operator=admin, request=await _approve(request_id, admin)
    )

    assert result.status == "ok", result
    assert _SENT == [_TARGET]


async def test_an_asker_with_no_profile_runs_on_the_changed_target() -> None:
    """A session with no profile sees every target, so the change hides nothing from it."""
    tenant_id, target_id = await _seed()
    admin = _console_admin(tenant_id)
    asker = _asker(tenant_id, PrincipalKind.AGENT).model_copy(update={"mcp_tool_profile": None})
    _, request_id = await _ask(asker)
    await _prefer(target_id, _OUTSIDE)

    result = await resume_dispatch_after_approval(
        operator=admin, request=await _approve(request_id, admin)
    )

    assert result.status == "ok", result
    assert _SENT == [_TARGET]


# ---------------------------------------------------------------------------
# The agent's own wait
# ---------------------------------------------------------------------------


async def _wait_as(asker: Operator, call: dict[str, Any]) -> dict[str, Any]:
    return await resume_or_surface_awaiting_approval(
        operator=asker,
        call_arguments=dict(_ARGS),
        awaiting_envelope=call,
        timeout_seconds=5.0,
    )


async def test_the_agents_own_wait_answers_like_a_missing_target() -> None:
    tenant_id, target_id = await _seed()
    asker = _asker(tenant_id, PrincipalKind.AGENT)
    call, request_id = await _ask(asker)
    await _prefer(target_id, _OUTSIDE)
    await _approve(request_id, _console_admin(tenant_id))

    answer = await _wait_as(asker, call)

    assert answer["status"] == "denied", answer
    assert answer["extras"]["error_code"] == "target_gone_since_approval"
    assert answer["error"] == _missing_target_error(request_id, target_id)
    assert _SENT == []


async def test_the_agents_own_wait_runs_on_a_target_inside_the_profile() -> None:
    """The control for the agent's own wait."""
    tenant_id, _ = await _seed()
    asker = _asker(tenant_id, PrincipalKind.AGENT)
    call, request_id = await _ask(asker)
    await _approve(request_id, _console_admin(tenant_id))

    answer = await _wait_as(asker, call)

    assert answer["status"] == "ok", answer
    assert _SENT == [_TARGET]


async def test_the_agents_own_wait_uses_the_recorded_profile_not_the_one_of_the_wait() -> None:
    """The profile is the one of the session that asked, as it was at the request."""
    tenant_id, target_id = await _seed()
    asker = _asker(tenant_id, PrincipalKind.AGENT)
    call, request_id = await _ask(asker)
    await _prefer(target_id, _OUTSIDE)
    await _approve(request_id, _console_admin(tenant_id))

    answer = await _wait_as(asker.model_copy(update={"mcp_tool_profile": None}), call)

    assert answer["status"] == "denied", answer
    assert answer["extras"]["error_code"] == "target_gone_since_approval"
    assert _SENT == []


# ---------------------------------------------------------------------------
# A request with no recorded profile
# ---------------------------------------------------------------------------


@_ASKERS
async def test_a_request_with_no_recorded_profile_does_not_run_in_the_web_console(
    kind: PrincipalKind,
) -> None:
    tenant_id, _ = await _seed()
    admin = _console_admin(tenant_id)
    _, request_id = await _ask(_asker(tenant_id, kind))
    await _forget_the_profile(request_id)

    result = await resume_dispatch_after_approval(
        operator=admin, request=await _approve(request_id, admin)
    )

    assert result.status == "denied", result
    assert result.extras["reason_code"] == REQUESTER_RECORD_MISSING
    assert "Ask again with a new request" in str(result.error)
    assert _SENT == []


async def test_a_request_with_no_recorded_profile_does_not_run_in_the_agents_own_wait() -> None:
    tenant_id, _ = await _seed()
    asker = _asker(tenant_id, PrincipalKind.AGENT)
    call, request_id = await _ask(asker)
    await _forget_the_profile(request_id)
    await _approve(request_id, _console_admin(tenant_id))

    answer = await _wait_as(asker, call)

    assert answer["status"] == "denied", answer
    assert answer["extras"]["reason_code"] == REQUESTER_RECORD_MISSING
    assert "Ask again with a new request" in str(answer["error"])
    assert _SENT == []


async def test_a_run_that_refused_for_no_recorded_profile_never_runs_later() -> None:
    """The refusal takes the one run of the request, as every refusal before the run does."""
    tenant_id, _ = await _seed()
    admin = _console_admin(tenant_id)
    _, request_id = await _ask(_asker(tenant_id, PrincipalKind.SERVICE))
    await _forget_the_profile(request_id)
    request = await _approve(request_id, admin)
    await resume_dispatch_after_approval(operator=admin, request=request)

    again = await resume_dispatch_after_approval(operator=admin, request=request)

    assert again.status == "already_resumed", again
    assert _SENT == []


async def test_the_refusal_for_no_recorded_profile_is_on_the_audit_row() -> None:
    tenant_id, _ = await _seed()
    admin = _console_admin(tenant_id)
    _, request_id = await _ask(_asker(tenant_id, PrincipalKind.USER))
    await _forget_the_profile(request_id)

    await resume_dispatch_after_approval(operator=admin, request=await _approve(request_id, admin))

    async with get_sessionmaker()() as session:
        rows = (
            (await session.execute(select(AuditLog).where(AuditLog.path == "approval.resume")))
            .scalars()
            .all()
        )
    assert [row.payload.get("reason_code") for row in rows] == [REQUESTER_RECORD_MISSING]
    assert [row.payload.get("result_status") for row in rows] == ["denied"]


async def test_a_recorded_profile_that_the_install_no_longer_has_hides_the_target() -> None:
    """A profile name with no connector list sees no target, so the run finds none."""
    tenant_id, target_id = await _seed()
    admin = _console_admin(tenant_id)
    _, request_id = await _ask(_asker(tenant_id, PrincipalKind.SERVICE))
    await _store_profile(request_id, "a-profile-that-is-gone")

    result = await resume_dispatch_after_approval(
        operator=admin, request=await _approve(request_id, admin)
    )

    assert result.status == "denied", result
    assert result.extras["error_code"] == "target_gone_since_approval"
    assert result.error == _missing_target_error(request_id, target_id)
    assert _SENT == []


@pytest.mark.parametrize(
    "stored",
    [
        7,
        ["fence-rest-only"],
        {"name": "fence-rest-only"},
        "",
        " ",
        "Fence-Rest-Only",
        "a b",
        "x" * 64,
    ],
    ids=["number", "list", "map", "empty", "blank", "upper-case", "with-space", "too-long"],
)
async def test_a_recorded_profile_that_cannot_be_a_profile_name_does_not_run(stored: Any) -> None:
    """Such a record is one MEHO cannot use: the caller asks again."""
    tenant_id, _ = await _seed()
    admin = _console_admin(tenant_id)
    _, request_id = await _ask(_asker(tenant_id, PrincipalKind.USER))
    await _store_profile(request_id, stored)

    result = await resume_dispatch_after_approval(
        operator=admin, request=await _approve(request_id, admin)
    )

    assert result.status == "denied", result
    assert result.extras["reason_code"] == REQUESTER_RECORD_MISSING
    assert "Ask again with a new request" in str(result.error)
    assert _SENT == []


# ---------------------------------------------------------------------------
# The re-run after a failed run
# ---------------------------------------------------------------------------


async def _failed_run(asker: Operator) -> uuid.UUID:
    """An approved request whose first run failed before it changed anything."""
    admin = _console_admin(asker.tenant_id)
    _, request_id = await _ask(asker)
    _DOWN.append(True)
    result = await resume_dispatch_after_approval(
        operator=admin, request=await _approve(request_id, admin)
    )
    _DOWN.clear()
    assert result.status == "error", result
    assert _SENT == []
    return request_id


async def test_the_rerun_answers_like_a_missing_target() -> None:
    tenant_id, target_id = await _seed()
    asker = _asker(tenant_id, PrincipalKind.USER)
    request_id = await _failed_run(asker)
    await _prefer(target_id, _OUTSIDE)

    with pytest.raises(RerunNeedsNewApprovalError) as refused:
        await rerun_failed_request(operator=asker, request_id=request_id)

    assert refused.value.reason is RerunRefusal.TARGET_GONE
    assert _SENT == []


async def test_the_rerun_runs_on_a_target_inside_the_profile() -> None:
    """The control for the re-run."""
    tenant_id, _ = await _seed()
    asker = _asker(tenant_id, PrincipalKind.USER)
    request_id = await _failed_run(asker)

    outcome = await rerun_failed_request(operator=asker, request_id=request_id)

    assert outcome.result.status == "ok", outcome
    assert _SENT == [_TARGET]


async def test_the_rerun_of_a_request_with_no_recorded_profile_needs_a_new_request() -> None:
    tenant_id, _ = await _seed()
    asker = _asker(tenant_id, PrincipalKind.USER)
    request_id = await _failed_run(asker)
    await _forget_the_profile(request_id)

    with pytest.raises(RerunNeedsNewApprovalError) as refused:
        await rerun_failed_request(operator=asker, request_id=request_id)

    assert refused.value.reason is RerunRefusal.REQUESTER_RECORD_MISSING
    assert "no readable record of who asked" in str(refused.value)
    assert _SENT == []


# ---------------------------------------------------------------------------
# A step of the run is judged with the profile too
# ---------------------------------------------------------------------------


async def test_a_step_of_the_run_is_judged_with_the_recorded_profile() -> None:
    tenant_id = uuid.uuid4()
    asker = _asker(tenant_id, PrincipalKind.USER)
    token = approved_run_var.set(True)
    try:
        with asked_by(asker):
            judged = run_step_caller(_console_admin(tenant_id))
    finally:
        approved_run_var.reset(token)

    assert not isinstance(judged, str), judged
    assert judged[0].sub == asker.sub
    assert judged[0].mcp_tool_profile == _PROFILE


@pytest.mark.parametrize("stored", ["absent", 7, ["fence-rest-only"], ""])
async def test_a_step_is_refused_when_the_record_has_no_readable_profile(stored: Any) -> None:
    from meho_backplane.operations.approval_queue import ResumeRequester, resume_requester_var

    tenant_id = uuid.uuid4()
    asker = _asker(tenant_id, PrincipalKind.USER)
    record = requester_subject(asker)
    if stored == "absent":
        del record[MCP_PROFILE_KEY]
    else:
        record[MCP_PROFILE_KEY] = stored
    requester = ResumeRequester(
        sub=asker.sub,
        act=None,
        name=None,
        kind=asker.principal_kind.value,
        subject=record,
        caller_kind="person",
    )
    run_token = approved_run_var.set(True)
    requester_token = resume_requester_var.set(requester)
    try:
        judged = run_step_caller(_console_admin(tenant_id))
    finally:
        resume_requester_var.reset(requester_token)
        approved_run_var.reset(run_token)

    assert isinstance(judged, str), judged
    assert "ask again with a new request" in judged


async def test_a_step_refused_by_the_askers_profile_names_no_profile() -> None:
    """A step on a connector outside the profile of the one who asked is refused.

    The refusal is read by the login that runs the request, so it says that the
    profile of the session that asked does not allow the step, and names no
    profile.
    """
    from meho_backplane.operations.composite import enforce_subop_policy

    tenant_id, _ = await _seed()
    asker = _asker(tenant_id, PrincipalKind.USER)
    token = approved_run_var.set(True)
    try:
        with asked_by(asker):
            refused = await enforce_subop_policy(
                operator=_console_admin(tenant_id),
                connector_id=f"{_OUTSIDE}-1.0",
                op_id=_OP,
                safety_level="caution",
                requires_approval=False,
                target=None,
                params={},
            )
    finally:
        approved_run_var.reset(token)

    assert refused is not None
    assert refused.status == "denied", refused
    shown = json.dumps(refused.model_dump(mode="json"))
    assert "the MCP profile of the session that asked does not allow it" in shown
    assert _PROFILE not in shown
    assert _SENT == []


async def test_every_reader_rebuilds_the_asker_with_the_kind_of_session() -> None:
    """One read order of the record and one rebuild of who asked, for every reader.

    The card holds MEHO's own record of who asked (with the profile) and an
    operation's own ``requester`` block without the profile. The run binds
    MEHO's own record. The rebuilt login has the kind of session the request
    records and the recorded profile.
    """
    from meho_backplane.auth.caller_kind import caller_kind
    from meho_backplane.auth.caller_record import CALLER_KIND_KEY
    from meho_backplane.operations.secondary_target_policy import (
        approved_agent_requester,
        bind_approved_requester,
    )

    tenant_id = uuid.uuid4()
    agent = _asker(tenant_id, PrincipalKind.AGENT)
    record = requester_subject(agent)
    block = {key: value for key, value in record.items() if key != MCP_PROFILE_KEY}
    request = ApprovalRequest(
        tenant_id=tenant_id,
        principal_sub=agent.sub,
        principal_act=None,
        principal_kind=PrincipalKind.AGENT.value,
        op_id=_OP,
        connector_id=_CONNECTOR_ID,
        params_hash="0" * 64,
        proposed_effect={
            REQUESTER_RECORD_KEY: record,
            CALLER_KIND_KEY: caller_kind(agent, None),
            "permission_preflight": {"requester": block},
        },
    )

    with bind_approved_requester(request):
        bound = approved_agent_requester()

    assert bound is not None
    principal, act = bound
    assert principal is not None
    assert act is None
    assert principal.sub == agent.sub
    assert principal.mcp_tool_profile == _PROFILE
    assert principal.in_code_kind == caller_kind(agent, None)
