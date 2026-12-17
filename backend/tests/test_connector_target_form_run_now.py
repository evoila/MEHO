# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The target form route says whether the caller can run the test read now.

Each case calls ``GET /api/v1/connectors/target-form`` with a real token, then
makes the REAL call of the same read through ``POST /api/v1/operations/call``
for the same caller, and checks that the route's answer agrees with the call's
result. The route holds no copy of the rule: it uses the call's own row lookup
and policy (``operations/run_now_check.py``).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.api.v1.connectors_target_form import router as form_router
from meho_backplane.api.v1.operations import router as operations_router
from meho_backplane.audit import AuditMiddleware
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.principal_block import BLOCK_SCOPE_ALL
from meho_backplane.connectors import Connector
from meho_backplane.connectors import registry as connector_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AgentPermission,
    EndpointDescriptor,
    OperationPolicyOverride,
    PrincipalBlock,
    Target,
    Tenant,
    TenantOperationSetting,
    TenantPolicy,
)
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.operations import _left_out, reset_dispatcher_caches, run_now_check
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks

_KEY = make_rsa_keypair("kid-run-now")
_PRODUCT, _VERSION, _IMPL = "runfake", "1.x", "runfake-rest"
_CONNECTOR_ID = f"{_IMPL}-{_VERSION}"
_OP = "runfake.ping"
_FORM = "/api/v1/connectors/target-form"
_CALL = "/api/v1/operations/call"
_TENANT = uuid.UUID("00000000-0000-0000-0000-00000000a701")
_OTHER_TENANT = uuid.UUID("00000000-0000-0000-0000-00000000a702")
_AGENT_SUB = "agent-run-now"


async def _handler(operator: Any, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"pong": True}


class _RunFake(Connector):
    product = _PRODUCT
    version = _VERSION
    impl_id = _IMPL
    test_operation = _OP

    async def fingerprint(self, target: Any, operator: Any = None) -> Any:
        raise NotImplementedError

    async def probe(self, target: Any) -> Any:
        raise NotImplementedError

    async def ping(self, operator: Any, target: Any, params: dict[str, Any]) -> dict[str, Any]:
        return {"pong": True}


_OTHER_PRODUCT, _OTHER_IMPL = "otherrunfake", "otherrunfake-rest"


class _OtherFake(Connector):
    product = _OTHER_PRODUCT
    version = _VERSION
    impl_id = _OTHER_IMPL

    async def fingerprint(self, target: Any, operator: Any = None) -> Any:
        raise NotImplementedError

    async def probe(self, target: Any) -> Any:
        raise NotImplementedError


#: The test read as a method of the connector, so a call of it needs a target.
_METHOD_HANDLER = f"{__name__}._RunFake.ping"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()
    monkeypatch.setitem(connector_registry._REGISTRY_V2, (_PRODUCT, _VERSION, _IMPL), _RunFake)
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()


@pytest.fixture
def made_up() -> str:
    """A made-up value that must never reach an answer, new for each test."""
    return f"made-up-reason-{uuid.uuid4().hex}"


@pytest.fixture
def client() -> Iterator[TestClient]:
    app = FastAPI()
    app.add_middleware(AuditMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(form_router)
    app.include_router(operations_router)
    yield TestClient(app)


def _row(**values: Any) -> EndpointDescriptor:
    fields: dict[str, Any] = {
        "tenant_id": None,
        "product": _PRODUCT,
        "version": _VERSION,
        "impl_id": _IMPL,
        "op_id": _OP,
        "source_kind": "typed",
        "handler_ref": f"{__name__}._handler",
        "summary": "Ping.",
        "description": "Ping.",
        "tags": [],
        "parameter_schema": {"type": "object"},
        "safety_level": "safe",
        "requires_approval": False,
        "is_enabled": True,
        "created_at": datetime.now(UTC),
        "updated_at": datetime.now(UTC),
    }
    fields.update(values)
    return EndpointDescriptor(**fields)


async def _add(*objects: Any) -> None:
    async with get_sessionmaker()() as session, session.begin():
        session.add_all(objects)


def _token(**kwargs: Any) -> str:
    kwargs.setdefault("sub", "op-run-now")
    kwargs.setdefault("tenant_id", str(_TENANT))
    kwargs.setdefault("tenant_role", "operator")
    return mint_token(_KEY, **kwargs)


def _ask(client: TestClient, token: str, target: str | None = None) -> tuple[Any, Any]:
    """The route's answer and the real call's answer, for the same token and target."""
    headers = {"Authorization": f"Bearer {token}"}
    params = {"product": _PRODUCT} if target is None else {"product": _PRODUCT, "target": target}
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(_KEY))
        form = client.get(_FORM, params=params, headers=headers)
        call = client.post(
            _CALL,
            json={"connector_id": _CONNECTOR_ID, "op_id": _OP, "target": target, "params": {}},
            headers=headers,
        )
    return form, call


def _run_answer(form: Any) -> dict[str, Any]:
    assert form.status_code == 200, form.text
    (answer,) = form.json()["classes"]
    assert answer["test_operation"] == _OP
    run: dict[str, Any] = answer["test_operation_run"]
    return run


def _assert_runs(client: TestClient, token: str, target: str | None = None) -> None:
    form, call = _ask(client, token, target)
    assert _run_answer(form) == {"can_run": True, "code": None, "reason": None}
    assert call.status_code == 200, call.text
    assert call.json()["status"] == "ok", call.text


def _assert_refused(client: TestClient, token: str, code: str) -> dict[str, Any]:
    form, call = _ask(client, token)
    run = _run_answer(form)
    assert (run["can_run"], run["code"]) == (False, code)
    assert isinstance(run["reason"], str)
    assert call.status_code == 200, call.text
    body = call.json()
    assert body["status"] == "error", body
    assert body["extras"]["error_code"] == "unknown_op", body
    return run


def _assert_waits(client: TestClient, token: str) -> dict[str, Any]:
    form, call = _ask(client, token)
    run = _run_answer(form)
    assert (run["can_run"], run["code"]) == (False, "waits_for_approval")
    assert call.status_code == 200, call.text
    assert call.json()["status"] == "awaiting_approval", call.text
    return run


@pytest.mark.asyncio
async def test_a_safe_enabled_read_with_no_override_can_run(client: TestClient) -> None:
    await _add(_row())
    _assert_runs(client, _token())


@pytest.mark.asyncio
async def test_a_read_turned_off_for_the_tenant_is_not_enabled(client: TestClient) -> None:
    await _add(
        _row(),
        TenantOperationSetting(
            tenant_id=_TENANT,
            product=_PRODUCT,
            version=_VERSION,
            impl_id=_IMPL,
            op_id=_OP,
            enabled=False,
            set_by_sub="admin",
            set_at=datetime.now(UTC),
        ),
    )
    run = _assert_refused(client, _token(), "not_enabled")
    assert run["reason"].startswith("This test read is not turned on")


@pytest.mark.asyncio
async def test_a_tenant_with_its_own_rows_without_the_read_is_not_enabled(
    client: TestClient,
) -> None:
    await _add(_row(), _row(tenant_id=_TENANT, op_id="runfake.other", source_kind="typed"))
    _assert_refused(client, _token(), "not_enabled")
    # Another tenant has no rows of its own and still runs the built-in read.
    _assert_runs(client, _token(tenant_id=str(_OTHER_TENANT)))


@pytest.mark.asyncio
async def test_a_tenant_can_turn_the_read_on_while_the_install_default_is_off(
    client: TestClient,
) -> None:
    await _add(
        _row(is_enabled=False),
        TenantOperationSetting(
            tenant_id=_TENANT,
            product=_PRODUCT,
            version=_VERSION,
            impl_id=_IMPL,
            op_id=_OP,
            enabled=True,
            set_by_sub="admin",
            set_at=datetime.now(UTC),
        ),
    )
    _assert_runs(client, _token())
    # Another tenant has no setting, so the install default (off) holds for it.
    _assert_refused(client, _token(tenant_id=str(_OTHER_TENANT)), "not_enabled")


@pytest.mark.asyncio
async def test_a_stored_approval_flag_waits_for_approval(client: TestClient) -> None:
    await _add(_row(requires_approval=True))
    run = _assert_waits(client, _token())
    assert run["reason"] == "A call of this test read waits until a person approves it."


@pytest.mark.asyncio
async def test_a_stored_risk_level_above_safe_waits_for_approval(client: TestClient) -> None:
    await _add(_row(safety_level="dangerous", requires_approval=True))
    _assert_waits(client, _token())


@pytest.mark.asyncio
async def test_a_classification_rule_that_raises_the_level_changes_no_answer(
    client: TestClient,
) -> None:
    """The policy model reads no classification entry: the read runs as before."""
    await _add(
        _row(),
        TenantPolicy(
            tenant_id=None,
            document={"classifications": [{"match": {"op": _OP}, "risk": "caution"}]},
            set_by_sub="admin",
        ),
    )
    _assert_runs(client, _token())


@pytest.mark.asyncio
async def test_an_override_of_another_tenant_does_not_change_the_answer(
    client: TestClient, made_up: str
) -> None:
    await _add(
        _row(),
        OperationPolicyOverride(
            tenant_id=_OTHER_TENANT,
            product=_PRODUCT,
            version=_VERSION,
            impl_id=_IMPL,
            op_id=_OP,
            safety_level="dangerous",
            requires_approval=True,
            reason=made_up,
            set_by_sub="admin",
        ),
    )
    _assert_runs(client, _token())
    _assert_waits(client, _token(tenant_id=str(_OTHER_TENANT)))


@pytest.mark.asyncio
async def test_an_override_of_the_callers_tenant_waits_and_shows_no_stored_value(
    client: TestClient, made_up: str
) -> None:
    await _add(
        _row(summary=made_up, description=made_up),
        OperationPolicyOverride(
            tenant_id=_TENANT,
            product=_PRODUCT,
            version=_VERSION,
            impl_id=_IMPL,
            op_id=_OP,
            safety_level="caution",
            requires_approval=True,
            reason=made_up,
            set_by_sub=made_up,
        ),
    )
    form, call = _ask(client, _token())
    run = _run_answer(form)
    assert run == {
        "can_run": False,
        "code": "waits_for_approval",
        "reason": "A call of this test read waits until a person approves it.",
    }
    assert call.json()["status"] == "awaiting_approval"
    assert made_up not in form.text
    assert str(_TENANT) not in form.text
    assert "caution" not in form.text


@pytest.mark.asyncio
async def test_an_agent_with_no_grant_is_not_allowed_while_grants_are_required(
    client: TestClient,
) -> None:
    get_settings.cache_clear()
    await _add(_row())
    form, call = _ask(client, _token(sub=_AGENT_SUB, principal_kind="agent"))
    run = _run_answer(form)
    assert (run["can_run"], run["code"]) == (False, "not_allowed")
    assert run["reason"] == "Your login is not allowed to run this test read."
    assert call.status_code == 200, call.text
    assert call.json()["status"] == "denied", call.text
    # A person is not an agent: the same read runs for them.
    _assert_runs(client, _token())


@pytest.mark.asyncio
async def test_a_reader_gets_403_and_the_call_goes_on_to_the_policy_gate(
    client: TestClient,
) -> None:
    await _add(_row())
    form, call = _ask(client, _token(sub="reader", tenant_role="read_only"))
    assert form.status_code == 403
    assert call.status_code == 200, call.text


@pytest.mark.asyncio
async def test_a_blocked_login_gets_403_and_the_call_is_refused(
    client: TestClient, made_up: str
) -> None:
    await _add(
        _row(),
        PrincipalBlock(
            sub="blocked-run-now",
            scope=BLOCK_SCOPE_ALL,
            reason=made_up,
            blocked_by_sub="admin",
            blocked_at=datetime.now(UTC),
        ),
    )
    form, call = _ask(client, _token(sub="blocked-run-now"))
    assert form.status_code == 403
    assert call.status_code == 403
    assert made_up not in form.text


@pytest.mark.asyncio
async def test_a_class_with_no_test_read_has_no_run_answer(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    none_declared = type("NoTestRead", (_RunFake,), {"test_operation": None})
    monkeypatch.setitem(connector_registry._REGISTRY_V2, (_PRODUCT, _VERSION, _IMPL), none_declared)
    form, _call = _ask(client, _token())
    (answer,) = form.json()["classes"]
    assert answer["test_operation"] is None
    assert answer["test_operation_run"] is None


@pytest.mark.asyncio
async def test_a_left_out_test_read_has_no_test_read_in_the_route(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _add(_row())
    left_out = _left_out.LeftOutOp(_PRODUCT, _VERSION, _IMPL, _OP, None)
    monkeypatch.setattr(_left_out, "_LEFT_OUT", frozenset({left_out}))
    form, call = _ask(client, _token())
    assert form.status_code == 200, form.text
    (answer,) = form.json()["classes"]
    assert answer["test_operation"] is None
    assert answer["test_operation_run"] is None
    assert call.json()["extras"]["error_code"] == "operation_left_out", call.text


async def _target(name: str, product: str = _PRODUCT) -> None:
    async with get_sessionmaker()() as session, session.begin():
        if await session.get(Tenant, _TENANT) is None:
            session.add(Tenant(id=_TENANT, slug="t-run-now", name="Tenant run now"))
        session.add(
            Target(
                tenant_id=_TENANT,
                name=name,
                aliases=[],
                product=product,
                host=f"{name}.test",
                port=443,
                fqdn=None,
                secret_ref=None,
                auth_model="shared_service_account",
                vpn_required=False,
                extras={},
                fingerprint={},
                notes=None,
            )
        )


async def _target_id(name: str) -> str:
    async with get_sessionmaker()() as session:
        target = (await session.execute(select(Target).where(Target.name == name))).scalar_one()
        return str(target.id)


@pytest.mark.asyncio
async def test_an_agent_grant_on_one_target_can_run_on_that_target_only(
    client: TestClient,
) -> None:
    get_settings.cache_clear()
    await _add(_row())
    await _target("covered")
    await _target("uncovered")
    await _add(
        AgentPermission(
            tenant_id=_TENANT,
            principal_sub=_AGENT_SUB,
            op_pattern=_OP,
            verdict="auto-execute",
            target_scope=await _target_id("covered"),
            created_by_sub="admin",
        )
    )
    agent = _token(sub=_AGENT_SUB, principal_kind="agent")
    _assert_runs(client, agent, "covered")
    form, call = _ask(client, agent, "uncovered")
    assert (_run_answer(form)["can_run"], _run_answer(form)["code"]) == (False, "not_allowed")
    assert call.json()["status"] == "denied", call.text
    # With no target the grant row of one target does not cover the call either.
    form, call = _ask(client, agent)
    assert _run_answer(form)["code"] == "not_allowed"
    assert call.json()["status"] == "denied", call.text


@pytest.mark.asyncio
async def test_a_target_name_that_does_not_resolve_gets_the_calls_code(
    client: TestClient,
) -> None:
    await _add(_row())
    form, call = _ask(client, _token(), "no-such-target")
    run = _run_answer(form)
    assert (run["can_run"], run["code"]) == (False, "no_target")
    assert call.json()["extras"]["error_code"] == "no_target", call.text


@pytest.mark.asyncio
async def test_a_destructive_test_read_says_it_needs_a_preview_like_the_real_call(
    client: TestClient,
) -> None:
    await _add(_row(safety_level="destructive", requires_approval=True))
    form, call = _ask(client, _token())
    run = _run_answer(form)
    assert run == {
        "can_run": False,
        "code": "needs_preview",
        "reason": "A call of this test read needs a preview first, so MEHO refuses a call "
        "without one.",
    }
    assert call.json()["extras"]["error_code"] == "preview_binding_required", call.text


@pytest.mark.asyncio
async def test_a_tenant_row_that_needs_an_input_cannot_run_like_the_real_call(
    client: TestClient,
) -> None:
    needs_name = {
        "type": "object",
        "properties": {"name": {"type": "string"}},
        "required": ["name"],
    }
    await _add(_row(), _row(tenant_id=_TENANT, parameter_schema=needs_name))
    form, call = _ask(client, _token())
    run = _run_answer(form)
    assert (run["can_run"], run["code"]) == (False, "fails_input_check")
    assert call.json()["extras"]["error_code"] == "invalid_params", call.text
    # Another tenant has no rows of its own and runs the built-in read.
    _assert_runs(client, _token(tenant_id=str(_OTHER_TENANT)))


@pytest.mark.asyncio
async def test_a_method_test_read_with_no_target_needs_one_like_the_real_call(
    client: TestClient,
) -> None:
    await _add(_row(handler_ref=_METHOD_HANDLER))
    form, call = _ask(client, _token())
    run = _run_answer(form)
    assert run == {
        "can_run": False,
        "code": "target_required",
        "reason": "A call of this test read needs a target, so MEHO refuses a call without one.",
    }
    assert call.json()["extras"]["error_code"] == "target_required", call.text


@pytest.mark.asyncio
async def test_a_method_test_read_on_a_target_of_another_connector_is_refused_like_the_call(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(
        connector_registry._REGISTRY_V2, (_OTHER_PRODUCT, _VERSION, _OTHER_IMPL), _OtherFake
    )
    await _add(_row(handler_ref=_METHOD_HANDLER))
    await _target("other-box", product=_OTHER_PRODUCT)
    form, call = _ask(client, _token(), "other-box")
    run = _run_answer(form)
    assert (run["can_run"], run["code"]) == (False, "target_connector_mismatch")
    assert run["reason"] == "This target belongs to another connector, so MEHO refuses the call."
    assert call.json()["extras"]["error_code"] == "target_connector_mismatch", call.text


@pytest.mark.asyncio
async def test_a_target_error_code_the_route_does_not_know_gives_a_plain_refusal(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _add(_row())

    async def _made_up_error(*_args: Any, **_kwargs: Any) -> tuple[None, dict[str, Any]]:
        return None, {"status": "error", "extras": {"error_code": "made_up_target_error"}}

    monkeypatch.setattr(run_now_check, "_resolve_target_or_error", _made_up_error)
    form, _call = _ask(client, _token(), "any-name")
    assert _run_answer(form) == {
        "can_run": False,
        "code": "cannot_run",
        "reason": "MEHO refuses a call of this test read.",
    }
