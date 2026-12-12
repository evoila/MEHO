# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A step whose operation the tenant may not use is not sent.

A step's operation is found the way a direct call finds it
(:func:`~meho_backplane.operations._lookup.usable_row`): the tenant's view of
the connector, the tenant's on/off setting, an installed package and the code
of the connector. When a stored row of the operation exists but that lookup
does not find it, the call is refused for every caller, the answer names the
step, nothing is sent, and no approval request is made. A step whose
operation has no stored row at all keeps the rule of a step with no stored
row.

The tests drive ``dispatch``. The tenant turns an operation off on the REST
route of the tenant settings, with a signed login of an Admin.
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
from sqlalchemy import func, select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, Tenant
from meho_backplane.main import app as main_app
from meho_backplane.operations import (
    DispatchChild,
    dispatch,
    register_composite_operation,
    register_typed_operation,
    typed_register,
)
from meho_backplane.operations._lookup import PACKAGE_NOT_INSTALLED, TURNED_OFF
from meho_backplane.operations.composite import run_governed_subop
from meho_backplane.operations.governed_subops import register_governed_subops
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import (
    AUDIENCE,
    DEFAULT_TENANT_ID,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    public_jwks,
)
from ._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_jwks

_TENANT = uuid.UUID(DEFAULT_TENANT_ID)
_CONNECTOR = "offstep-1.x"
_READ_STEP = "offstep.thing.read"
_WRITE_STEP = "offstep.thing.remove"
_NO_ROW_STEP = "offstep.thing.unknown"
_READ_MULTI = "offstep.multi.look"
_WRITE_MULTI = "offstep.multi.clean"
_NO_ROW_MULTI = "offstep.multi.blank"
_PACKAGED_STEP = "offstep.thing.packaged"
_PACKAGED_MULTI = "offstep.multi.packaged"
_NOT_AVAILABLE = "is not available"

#: Every step and every direct call that was sent, in order.
_SENT: list[str] = []

#: The made-up signing key of the Admin who changes the tenant settings.
_KEY = make_rsa_keypair("kid-step-not-available")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", "https://meho.test")
    monkeypatch.setenv("MCP_RESOURCE_URI", "")
    monkeypatch.setenv("MCP_PROFILE_CONNECTOR_LISTS", "true")
    # A configured profile is read-only unless it says otherwise.
    profiles = {"watch": {"tools": "operate", "connectors": ["offstep"]}}
    monkeypatch.setenv("MCP_CONNECTOR_PROFILES", json.dumps(profiles))
    get_settings.cache_clear()
    clear_jwks_cache()
    _SENT.clear()
    yield
    clear_jwks_cache()
    get_settings.cache_clear()


class _OffStepConnector(Connector):
    product = "offstep"
    version = "1.x"
    impl_id = "offstep"

    async def fingerprint(self, target: Any, operator: Any = None) -> Any:
        raise NotImplementedError

    async def probe(self, target: Any) -> Any:
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> Any:
        raise NotImplementedError


def _facts(effect: str) -> dict[str, Any]:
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


async def _direct(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    _SENT.append(f"direct {params.get('op')}")
    return {"done": True}


async def _send_step(operator: Any, target: Any, step: str, level: str) -> Any:
    async def _send() -> dict[str, Any]:
        _SENT.append(f"step {step}")
        return {"done": True}

    sent = await run_governed_subop(
        operator=operator,
        connector_id=_CONNECTOR,
        op_id=step,
        safety_level=level,
        requires_approval=False,
        target=target,
        params={"op": step},
        call=_send,
    )
    return sent.stopped if sent.stopped is not None else {"done": True}


async def look(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send the read step."""
    del dispatch_child
    return await _send_step(operator, target, _READ_STEP, "safe")


async def clean(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send the write step."""
    del dispatch_child
    return await _send_step(operator, target, _WRITE_STEP, "dangerous")


async def blank(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send a step whose operation has no stored row."""
    del dispatch_child
    return await _send_step(operator, target, _NO_ROW_STEP, "safe")


async def packaged(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send the step of a connector package."""
    del dispatch_child
    return await _send_step(operator, target, _PACKAGED_STEP, "safe")


async def _store_typed(op_id: str, level: str, effect: str) -> None:
    await register_typed_operation(
        product="offstep",
        version="1.x",
        impl_id="offstep",
        op_id=op_id,
        handler=_direct,
        summary="Made-up operation.",
        description="Made-up operation.",
        parameter_schema={"type": "object"},
        safety_level=level,
        requires_approval=False,
        when_to_use=None,
        embedding_service=_embedding(),
        **_facts(effect),
    )


async def _store_multi(op_id: str, handler: Any, level: str, effect: str, step: str) -> None:
    await register_composite_operation(
        product="offstep",
        version="1.x",
        impl_id="offstep",
        op_id=op_id,
        handler=handler,
        summary="Made-up multi-step operation.",
        description="Made-up multi-step operation.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level=level,
        requires_approval=False,
        embedding_service=_embedding(),
        **_facts(effect),
    )
    register_governed_subops(composite_op_id=op_id, connector_id=_CONNECTOR, sub_op_ids=(step,))


@pytest.fixture
async def stored() -> None:
    register_connector_v2(
        product="offstep", version="1.x", impl_id="offstep", cls=_OffStepConnector
    )
    async with get_sessionmaker()() as session:
        if await session.get(Tenant, _TENANT) is None:
            session.add(
                Tenant(id=_TENANT, slug="offstep", name="offstep", created_at=datetime.now(UTC))
            )
            await session.commit()
    await _store_typed(_READ_STEP, "safe", "read")
    await _store_typed(_WRITE_STEP, "dangerous", "change")
    await _store_multi(_READ_MULTI, look, "safe", "read", _READ_STEP)
    await _store_multi(_WRITE_MULTI, clean, "dangerous", "change", _WRITE_STEP)
    await _store_multi(_NO_ROW_MULTI, blank, "safe", "read", _NO_ROW_STEP)


def _turn(op_id: str, *, enabled: bool, connector_id: str = _CONNECTOR) -> None:
    """The tenant's Admin turns *op_id* of *connector_id* on or off on the REST route."""
    signed = mint_token(
        _KEY,
        sub="admin-person",
        tenant_id=str(_TENANT),
        tenant_role="tenant_admin",
        fresh_sign_in=True,
    )
    clear_jwks_cache()
    with respx.mock(assert_all_called=False) as router:
        _mock_jwks(router, public_jwks(_KEY))
        response = TestClient(main_app).put(
            f"/api/v1/connectors/{connector_id}/tenant-settings/operations/{op_id}",
            json={"enabled": enabled},
            headers={"Authorization": f"Bearer {signed}"},
        )
    assert response.status_code == 200, response.text


def _caller(kind: str) -> Operator:
    common: dict[str, Any] = {"raw_jwt": "<test-raw-jwt>", "tenant_id": _TENANT}
    if kind == "operator":
        return Operator(sub="operator-person", tenant_role=TenantRole.OPERATOR, **common)
    if kind == "readers_agent":
        return Operator(
            sub="agent-reader",
            tenant_role=TenantRole.READ_ONLY,
            principal_kind=PrincipalKind.AGENT,
            client_id="agent-reader",
            **common,
        )
    if kind == "read_only_profile":
        return Operator(
            sub="profile-person",
            tenant_role=TenantRole.OPERATOR,
            mcp_tool_profile="watch",
            **common,
        )
    return Operator(sub="admin-person", tenant_role=TenantRole.TENANT_ADMIN, **common)


_CALLERS = pytest.mark.parametrize(
    "who", ["operator", "readers_agent", "read_only_profile", "admin"]
)


def _refusal(multi: str, step: str, why: str) -> str:
    """The words of a refused multi-step call: it names the step and why."""
    return f"{multi!r} runs nothing, because its step {step!r} is not available: {why}."


async def _call(who: str, op_id: str) -> Any:
    return await dispatch(
        operator=_caller(who),
        connector_id=_CONNECTOR,
        op_id=op_id,
        target=None,
        params={"op": op_id},
    )


async def _approval_requests() -> int:
    async with get_sessionmaker()() as session:
        return int(
            (await session.execute(select(func.count()).select_from(ApprovalRequest))).scalar_one()
        )


@_CALLERS
@pytest.mark.usefixtures("stored")
async def test_a_turned_off_read_step_is_not_sent(who: str) -> None:
    _turn(_READ_STEP, enabled=False)

    result = await _call(who, _READ_MULTI)

    assert result.status == "denied", result
    assert _refusal(_READ_MULTI, _READ_STEP, TURNED_OFF) in str(result.error), result
    assert _SENT == []


@_CALLERS
@pytest.mark.usefixtures("stored")
async def test_a_turned_off_write_step_is_not_sent_and_nothing_waits(who: str) -> None:
    _turn(_WRITE_STEP, enabled=False)

    result = await _call(who, _WRITE_MULTI)

    assert result.status == "denied", result
    assert _refusal(_WRITE_MULTI, _WRITE_STEP, TURNED_OFF) in str(result.error), result
    assert _SENT == []
    assert await _approval_requests() == 0, "no approval request is made"


@_CALLERS
@pytest.mark.usefixtures("stored")
async def test_a_direct_call_of_a_turned_off_operation_finds_no_operation(who: str) -> None:
    _turn(_READ_STEP, enabled=False)

    result = await _call(who, _READ_STEP)

    assert (result.status, (result.extras or {}).get("error_code")) == ("error", "unknown_op")
    assert _SENT == []


@pytest.mark.usefixtures("stored")
async def test_an_operation_turned_back_on_runs_as_a_step_and_directly() -> None:
    _turn(_READ_STEP, enabled=False)
    _turn(_READ_STEP, enabled=True)

    as_step = await _call("operator", _READ_MULTI)
    direct = await _call("operator", _READ_STEP)

    assert (as_step.status, direct.status) == ("ok", "ok"), (as_step, direct)
    assert [f"step {_READ_STEP}", f"direct {_READ_STEP}"] == _SENT


@pytest.mark.usefixtures("stored")
async def test_a_step_with_no_stored_row_keeps_its_rule() -> None:
    """No row at all is not a turned-off row: the call is not refused by this rule."""
    result = await _call("admin", _NO_ROW_MULTI)

    assert _NOT_AVAILABLE not in str(result.error), result


@pytest.mark.usefixtures("stored")
async def test_a_step_of_a_package_that_is_not_installed_is_not_sent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The step's row belongs to a connector package that is not installed."""
    with monkeypatch.context() as patched:
        # The row is written as a row of a package; no package is installed.
        patched.setattr(
            typed_register, "connector_package_of", lambda _path: "meho-connector-made-up"
        )
        await _store_typed(_PACKAGED_STEP, "safe", "read")
    await _store_multi(_PACKAGED_MULTI, packaged, "safe", "read", _PACKAGED_STEP)

    result = await _call("operator", _PACKAGED_MULTI)

    assert result.status == "denied", result
    assert _refusal(_PACKAGED_MULTI, _PACKAGED_STEP, PACKAGE_NOT_INSTALLED) in str(result.error)
    assert _SENT == []
