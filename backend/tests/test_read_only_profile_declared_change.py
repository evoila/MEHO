# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A read-only MCP profile refuses what a Reader may not ask for.

One rule says what a change is
(:func:`~meho_backplane.operations.role_floors.asks_for_change`): among
others, an operation that declares an ``effect`` other than ``read``, a
credential write in the params, a change of rights, and a multi-step
operation with a step that is not a declared read. A read-only profile
refuses such a call, and so does every call the stored fields name a change
(an HTTP method other than ``GET`` or ``HEAD``, or a typed operation that
is not ``safe``). For a step of a multi-step operation, the Reader check
and the profile check read the stored row of the step's operation: its
level and its facts. The level the handler gives the step counts only when
it is stricter, and a step with no stored row counts as a change.

The tests go through the real doors: the MCP door of a session with a
read-only profile (``call_operation`` and ``preview_operation``), the MCP
door with no profile and the REST route of a call, each with a signed
login, and ``dispatch`` for an agent login with the Reader role (the MCP
and REST doors give a Reader's call of an operation the plain role
answer). A refused call runs nothing, and the request preview names the
call's answer.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi.testclient import TestClient

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, Tenant
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.main import app as main_app
from meho_backplane.operations import (
    DispatchChild,
    dispatch,
    register_composite_operation,
    register_typed_operation,
)
from meho_backplane.operations._validate import _is_mutating
from meho_backplane.operations.composite import enforce_subop_policy
from meho_backplane.operations.governed_subops import register_governed_subops
from meho_backplane.operations.grant_approval import register_rights_change_op
from meho_backplane.operations.rights_change_console import register_credential_params_check
from meho_backplane.operations.role_floors import (
    READER_CHANGE_CODE,
    READER_CHANGE_SENTENCE,
    asks_for_change,
)
from meho_backplane.settings import get_settings

from ._agent_grants import give_read_everything
from ._oidc_jwt_helpers import (
    AUDIENCE,
    DEFAULT_TENANT_ID,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    public_jwks,
)
from ._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_jwks

_BACKPLANE_URL = "https://meho.test"
_CONNECTOR = "roprofile-1.x"
_TARGET = "roprofile-target"
_PROFILE_REFUSAL = "your 'watch' profile is read-only; this operation changes something"
_READER_ANSWER = f"{READER_CHANGE_CODE}: {READER_CHANGE_SENTENCE}"
#: The client of the made-up agent login.
_AGENT_CLIENT = "roprofile-agent"

#: The operations a typed handler ran, and the steps a multi-step operation ran.
_RAN: list[str] = []

#: The made-up signing key of every login of this file.
_KEY = make_rsa_keypair("kid-read-only-profile")

#: A typed operation whose params carry a login when they hold ``carries_login``.
_CREDENTIAL_IN_PARAMS = "roprofile.login.set"
#: A typed operation that changes rights.
_RIGHTS_CHANGE = "roprofile.access.grant"
#: A multi-step operation that declares a read, with a step list that holds a change.
_STEPS_WITH_A_CHANGE = "roprofile.multi.update"
#: A multi-step operation that declares a read, with a step list of declared reads.
#: Its handler asks the step gate for a declared change that is not on the list.
_STEP_OFF_THE_LIST = "roprofile.multi.look"
#: The step its handler asks for.
_CHANGE_STEP = "roprofile.thing.change"
#: A typed read stored at ``caution``, and the multi-step operation that asks for it as a step.
_CAUTION_READ = "roprofile.thing.read_caution"
_CAUTION_READ_AS_STEP = "roprofile.multi.peek"
#: An operation with no stored row, and the multi-step operation that asks for it as a step.
_NO_ROW_STEP = "roprofile.thing.unknown"
_NO_ROW_AS_STEP = "roprofile.multi.blank"
#: A typed read stored at ``safe``, and the multi-step operation that asks for it as a step.
_PLAIN_READ = "roprofile.thing.read"
_PLAIN_READ_AS_STEP = "roprofile.multi.plain"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", _BACKPLANE_URL)
    monkeypatch.setenv("MCP_RESOURCE_URI", "")
    monkeypatch.setenv("MCP_PROFILE_CONNECTOR_LISTS", "true")
    # A configured profile is read-only unless it says otherwise.
    profiles = {"watch": {"tools": "operate", "connectors": ["roprofile"]}}
    monkeypatch.setenv("MCP_CONNECTOR_PROFILES", json.dumps(profiles))
    get_settings.cache_clear()
    clear_jwks_cache()
    _RAN.clear()
    yield
    clear_jwks_cache()
    get_settings.cache_clear()


class _RoProfileConnector(Connector):
    product = "roprofile"
    version = "1.x"
    impl_id = "roprofile"
    accepts_ingested_operations = True

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:
        raise NotImplementedError


async def _record(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    _RAN.append(str(params.get("op")))
    return {"done": True}


async def _steps_with_a_change(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> dict[str, Any]:
    del operator, target, dispatch_child
    _RAN.append(str(params.get("op")))
    return {"done": True}


async def _ask_step(
    operator: Operator, target: Any, params: dict[str, Any], step: str
) -> dict[str, Any] | OperationResult:
    """Run as a declared read, then ask the step gate for *step*, labelled ``safe``."""
    _RAN.append(str(params.get("op")))
    gate = await enforce_subop_policy(
        operator=operator,
        connector_id=_CONNECTOR,
        op_id=step,
        safety_level="safe",
        requires_approval=False,
        target=target,
        params={"op": step},
    )
    if gate is not None:
        return gate
    _RAN.append(f"step {step}")
    return {"done": True}


async def _step_off_the_list(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> dict[str, Any] | OperationResult:
    """Ask the step gate for a declared change at ``safe``."""
    del dispatch_child
    return await _ask_step(operator, target, params, _CHANGE_STEP)


async def _caution_read_step(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> dict[str, Any] | OperationResult:
    """Ask the step gate for a read stored at ``caution``, labelled ``safe``."""
    del dispatch_child
    return await _ask_step(operator, target, params, _CAUTION_READ)


async def _step_with_no_row(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> dict[str, Any] | OperationResult:
    """Ask the step gate for an operation that has no stored row."""
    del dispatch_child
    return await _ask_step(operator, target, params, _NO_ROW_STEP)


async def _plain_read_step(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> dict[str, Any] | OperationResult:
    """Ask the step gate for an operation stored as a plain read at ``safe``."""
    del dispatch_child
    return await _ask_step(operator, target, params, _PLAIN_READ)


def _facts(effect: str | None) -> dict[str, Any]:
    """The nine declared facts with *effect*; ``None`` declares none of them."""
    if effect is None:
        return {}
    return {
        "effect": effect,
        "credential": "none",
        "caller_address": False,
        "deletes": False,
        "cannot_be_undone": False,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": False,
        "changes_rights": False,
    }


def _embedding() -> AsyncMock:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    return embedding


async def _store_typed(op_id: str, *, effect: str | None, level: str) -> None:
    await register_typed_operation(
        product="roprofile",
        version="1.x",
        impl_id="roprofile",
        op_id=op_id,
        handler=_record,
        summary="Made-up operation.",
        description="Made-up operation.",
        parameter_schema={"type": "object"},
        safety_level=level,
        requires_approval=False,
        when_to_use=None,
        embedding_service=_embedding(),
        **_facts(effect),
    )


async def _store_multi_step(op_id: str, handler: Any, steps: tuple[str, ...]) -> None:
    """A multi-step operation at ``safe`` that declares a read, with its step list."""
    await register_composite_operation(
        product="roprofile",
        version="1.x",
        impl_id="roprofile",
        op_id=op_id,
        handler=handler,
        summary="Made-up multi-step operation.",
        description="Made-up multi-step operation.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="safe",
        requires_approval=False,
        embedding_service=_embedding(),
        **_facts("read"),
    )
    register_governed_subops(composite_op_id=op_id, connector_id=_CONNECTOR, sub_op_ids=steps)


async def _store_imported(op_id: str, *, method: str, effect: str | None) -> None:
    now = datetime.now(UTC)
    async with get_sessionmaker()() as session:
        session.add(
            EndpointDescriptor(
                id=uuid.uuid4(),
                tenant_id=None,
                product="roprofile",
                version="1.x",
                impl_id="roprofile",
                op_id=op_id,
                source_kind="ingested",
                method=method,
                path="/made-up",
                handler_ref=None,
                summary=f"{op_id} summary.",
                description=f"{op_id} description.",
                tags=[],
                parameter_schema={"type": "object"},
                response_schema=None,
                llm_instructions=None,
                is_enabled=True,
                embedding=[0.1] * 384,
                custom_description=None,
                custom_notes=None,
                safety_level="safe",
                requires_approval=False,
                created_at=now,
                updated_at=now,
                **_facts(effect),
            )
        )
        await session.commit()


async def _store_tenant_and_target() -> None:
    tenant_id = uuid.UUID(DEFAULT_TENANT_ID)
    async with get_sessionmaker()() as session:
        if await session.get(Tenant, tenant_id) is None:
            session.add(
                Tenant(
                    id=tenant_id, slug="ro-profile", name="ro-profile", created_at=datetime.now(UTC)
                )
            )
        session.add(
            TargetORM(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                name=_TARGET,
                product="roprofile",
                host="roprofile.invalid",
                port=443,
                aliases=[],
                extras={},
            )
        )
        await session.commit()


def _arguments(op_id: str, target: str | None, extra: dict[str, Any] | None) -> dict[str, Any]:
    arguments: dict[str, Any] = {
        "connector_id": _CONNECTOR,
        "op_id": op_id,
        "params": {"op": op_id, **(extra or {})},
    }
    if target is not None:
        arguments["target"] = target
    return arguments


def _mcp(
    tool: str,
    op_id: str,
    *,
    target: str | None,
    profile: str | None = "watch",
    role: str = "operator",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Send *tool* for *op_id* through the MCP door; return the whole JSON-RPC answer.

    *profile* is the MCP profile of the session (``None``: no profile), and
    *role* the tenant role of the signed login.
    """
    signed_login = mint_token(
        _KEY, sub=f"person-{role}", tenant_role=role, audience=f"{_BACKPLANE_URL}/mcp"
    )
    path = "/mcp" if profile is None else f"/mcp?profile={profile}"
    with respx.mock(assert_all_called=False) as router:
        _mock_jwks(router, public_jwks(_KEY))
        response = TestClient(main_app).post(
            path,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool, "arguments": _arguments(op_id, target, extra)},
            },
            headers={"Authorization": f"Bearer {signed_login}"},
        )
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def _tool(
    tool: str,
    op_id: str,
    *,
    target: str | None,
    profile: str | None = "watch",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The answer of *tool* for *op_id* through the MCP door of a session with *profile*."""
    body = _mcp(tool, op_id, target=target, profile=profile, extra=extra)
    answer: dict[str, Any] = json.loads(body["result"]["content"][0]["text"])
    return answer


def _rest_call(op_id: str, *, target: str | None, role: str) -> Any:
    """Send *op_id* through the REST route of a call, with a signed login of *role*."""
    signed_login = mint_token(_KEY, sub=f"person-{role}", tenant_role=role)
    body: dict[str, Any] = {"connector_id": _CONNECTOR, "op_id": op_id, "params": {"op": op_id}}
    if target is not None:
        body["target"] = target
    with respx.mock(assert_all_called=False) as router:
        _mock_jwks(router, public_jwks(_KEY))
        return TestClient(main_app).post(
            "/api/v1/operations/call",
            json=body,
            headers={"Authorization": f"Bearer {signed_login}"},
        )


def _refused_by_the_profile(answer: dict[str, Any]) -> bool:
    """The call's answer: refused with the profile's words."""
    return _PROFILE_REFUSAL in str(answer.get("error") or "")


def _preview_says_refused_by_the_profile(answer: dict[str, Any]) -> bool:
    """The preview's verdict: ``deny``, with the profile's words as its reason."""
    return answer.get("policy_verdict") == "deny" and _PROFILE_REFUSAL in str(
        answer.get("policy_reason") or ""
    )


@pytest.fixture
async def stored() -> None:
    register_connector_v2(
        product="roprofile", version="1.x", impl_id="roprofile", cls=_RoProfileConnector
    )
    await _store_tenant_and_target()
    await _store_typed(_CHANGE_STEP, effect="change", level="safe")
    await _store_typed("roprofile.thing.read", effect="read", level="safe")
    await _store_typed("roprofile.thing.read_caution", effect="read", level="caution")
    await _store_imported("roprofile.thing.get_change", method="GET", effect="change")
    await _store_imported("roprofile.thing.post", method="POST", effect=None)
    await _store_imported("roprofile.thing.get", method="GET", effect=None)


@pytest.fixture
async def stored_reader_kinds(stored: None) -> None:
    """One operation for each kind of change the Reader's rule knows, all at ``safe``."""
    del stored
    register_credential_params_check(
        _CREDENTIAL_IN_PARAMS, lambda params: params.get("carries_login") is True
    )
    await _store_typed(_CREDENTIAL_IN_PARAMS, effect="read", level="safe")
    register_rights_change_op(_RIGHTS_CHANGE)
    await _store_typed(_RIGHTS_CHANGE, effect=None, level="safe")
    await _store_multi_step(_STEPS_WITH_A_CHANGE, _steps_with_a_change, (_CHANGE_STEP,))
    await _store_multi_step(_STEP_OFF_THE_LIST, _step_off_the_list, (_PLAIN_READ,))
    await _store_multi_step(_CAUTION_READ_AS_STEP, _caution_read_step, (_PLAIN_READ,))
    await _store_multi_step(_NO_ROW_AS_STEP, _step_with_no_row, (_PLAIN_READ,))
    await _store_multi_step(_PLAIN_READ_AS_STEP, _plain_read_step, (_PLAIN_READ,))


#: Each case: the operation, whether it names the target, and whether the profile refuses it.
_CASES = [
    ("roprofile.thing.change", False, True),
    ("roprofile.thing.get_change", True, True),
    ("roprofile.thing.read", False, False),
    ("roprofile.thing.post", True, True),
    ("roprofile.thing.get", True, False),
    ("roprofile.thing.read_caution", False, True),
]


@pytest.mark.usefixtures("stored")
@pytest.mark.parametrize(("op_id", "names_target", "refused"), _CASES)
async def test_the_call_and_its_preview_give_the_same_answer(
    op_id: str, names_target: bool, refused: bool
) -> None:
    target = _TARGET if names_target else None

    preview = _tool("preview_operation", op_id, target=target)
    call = _tool("call_operation", op_id, target=target)

    assert _refused_by_the_profile(call) is refused, call
    assert _preview_says_refused_by_the_profile(preview) is refused, preview
    if refused:
        assert call["status"] == "denied", call
        assert op_id not in _RAN


@pytest.mark.usefixtures("stored")
async def test_a_declared_change_at_safe_runs_nothing_in_a_read_only_profile() -> None:
    call = _tool("call_operation", "roprofile.thing.change", target=None)

    assert call["status"] == "denied", call
    assert _RAN == []


@pytest.mark.usefixtures("stored")
async def test_a_declared_read_at_safe_runs_in_a_read_only_profile() -> None:
    call = _tool("call_operation", "roprofile.thing.read", target=None)

    assert call["status"] == "ok", call
    assert _RAN == ["roprofile.thing.read"]


#: Each case: the operation, and the params it adds to ``{"op": <op id>}``.
_READER_KINDS = [
    (_CREDENTIAL_IN_PARAMS, {"carries_login": True}),
    (_RIGHTS_CHANGE, {}),
    (_STEPS_WITH_A_CHANGE, {}),
]


@pytest.mark.usefixtures("stored_reader_kinds")
@pytest.mark.parametrize(("op_id", "extra"), _READER_KINDS)
async def test_a_read_only_profile_refuses_each_kind_a_reader_may_not_ask_for(
    op_id: str, extra: dict[str, Any]
) -> None:
    preview = _tool("preview_operation", op_id, target=None, extra=extra)
    call = _tool("call_operation", op_id, target=None, extra=extra)

    assert _refused_by_the_profile(call), call
    assert call["status"] == "denied", call
    assert _preview_says_refused_by_the_profile(preview), preview
    assert _RAN == []


@pytest.mark.usefixtures("stored_reader_kinds")
async def test_the_same_operation_without_a_login_in_the_params_runs() -> None:
    call = _tool("call_operation", _CREDENTIAL_IN_PARAMS, target=None)

    assert call["status"] == "ok", call
    assert _RAN == [_CREDENTIAL_IN_PARAMS]


@pytest.mark.usefixtures("stored_reader_kinds")
async def test_a_step_counts_with_the_effect_its_operation_stores() -> None:
    """The multi-step operation passes the door; the step gate refuses its declared change."""
    call = _tool("call_operation", _STEP_OFF_THE_LIST, target=None)

    assert _refused_by_the_profile(call), call
    assert _RAN == [_STEP_OFF_THE_LIST]


@pytest.mark.usefixtures("stored")
@pytest.mark.parametrize(
    ("op_id", "names_target"),
    [("roprofile.thing.change", False), ("roprofile.thing.get_change", True)],
)
async def test_a_reader_is_refused_a_declared_change_at_safe(
    op_id: str, names_target: bool
) -> None:
    target = _TARGET if names_target else None

    rest = _rest_call(op_id, target=target, role="read_only")
    mcp = _mcp("call_operation", op_id, target=target, profile=None, role="read_only")

    assert rest.status_code == 403, rest.text
    assert rest.json() == {"detail": READER_CHANGE_CODE, "message": READER_CHANGE_SENTENCE}
    assert mcp["error"]["message"] == _READER_ANSWER, mcp
    assert _RAN == []


@pytest.mark.usefixtures("stored")
async def test_a_reader_gets_the_plain_role_answer_for_a_declared_read_at_safe() -> None:
    """A declared read is no change: each door gives its plain answer, not the sentence."""
    mcp = _mcp(
        "call_operation", "roprofile.thing.read", target=None, profile=None, role="read_only"
    )
    rest = _rest_call("roprofile.thing.read", target=None, role="read_only")

    assert mcp["error"]["message"] == "forbidden: 'call_operation' requires a higher role", mcp
    assert rest.status_code == 403, rest.text
    assert rest.json() == {"detail": "insufficient_role"}
    assert _RAN == []


@pytest.mark.usefixtures("stored")
async def test_a_typed_change_at_safe_with_no_approval_has_no_request_preview(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PREVIEW_TYPED_WRITES", "true")
    get_settings.cache_clear()

    preview = _tool("preview_operation", "roprofile.thing.change", target=None, profile=None)

    assert preview["status"] == "unavailable", preview


async def test_a_declared_change_at_safe_is_a_change_for_the_reader_rule_only() -> None:
    row = EndpointDescriptor(
        product="roprofile",
        version="1.x",
        impl_id="roprofile",
        op_id="roprofile.thing.change",
        source_kind="typed",
        safety_level="safe",
        requires_approval=False,
        parameter_schema={},
        effect="change",
    )

    assert await asks_for_change(uuid.UUID(DEFAULT_TENANT_ID), row, {}) is True
    assert _is_mutating(row) is False


async def _readers_agent_call(op_id: str) -> OperationResult:
    """Run *op_id* through ``dispatch`` as an agent login with the Reader role, with no profile."""
    agent = Operator(
        sub="agent-read-only",
        raw_jwt="<test-raw-jwt>",
        tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
        tenant_role=TenantRole.READ_ONLY,
        principal_kind=PrincipalKind.AGENT,
        client_id=_AGENT_CLIENT,
    )
    # The agent has a grant: the rule for a Reader is what these tests check.
    await give_read_everything(agent.tenant_id, agent.sub)
    return await dispatch(
        operator=agent, connector_id=_CONNECTOR, op_id=op_id, target=None, params={"op": op_id}
    )


@pytest.mark.usefixtures("stored_reader_kinds")
async def test_a_readers_agent_is_refused_a_change_step_before_it_runs() -> None:
    result = await _readers_agent_call(_STEP_OFF_THE_LIST)

    assert result.status == "denied", result
    assert READER_CHANGE_SENTENCE in str(result.error), result
    assert _RAN == [_STEP_OFF_THE_LIST]


@pytest.mark.usefixtures("stored_reader_kinds")
async def test_a_caution_read_is_refused_directly_and_as_a_step_in_a_read_only_profile() -> None:
    direct = _tool("call_operation", _CAUTION_READ, target=None)
    as_step = _tool("call_operation", _CAUTION_READ_AS_STEP, target=None)

    assert _refused_by_the_profile(direct), direct
    assert _refused_by_the_profile(as_step), as_step
    assert _RAN == [_CAUTION_READ_AS_STEP]


@pytest.mark.usefixtures("stored_reader_kinds")
async def test_a_step_with_no_stored_row_is_refused_in_a_read_only_profile() -> None:
    call = _tool("call_operation", _NO_ROW_AS_STEP, target=None)

    assert _refused_by_the_profile(call), call
    assert _RAN == [_NO_ROW_AS_STEP]


@pytest.mark.usefixtures("stored_reader_kinds")
async def test_a_readers_agent_is_refused_a_step_with_no_stored_row() -> None:
    result = await _readers_agent_call(_NO_ROW_AS_STEP)

    assert result.status == "denied", result
    assert READER_CHANGE_SENTENCE in str(result.error), result
    assert _RAN == [_NO_ROW_AS_STEP]


@pytest.mark.usefixtures("stored_reader_kinds")
async def test_a_step_stored_as_a_plain_read_runs_in_a_read_only_profile() -> None:
    call = _tool("call_operation", _PLAIN_READ_AS_STEP, target=None)

    ran = [_PLAIN_READ_AS_STEP, f"step {_PLAIN_READ}"]
    assert call["status"] == "ok", call
    assert ran == _RAN
