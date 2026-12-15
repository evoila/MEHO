# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The edit checks before approval is turned off.

Each case is a platform admin with a fresh sign-in who asks over REST
(``PATCH /api/v1/connectors/{id}/operations/{op_id}``) to turn approval
off for one made-up operation, with a reason. That person passes every
other check.

* The edit is refused for a ``destructive`` operation, an address the
  caller gives, and a change of rights. Everywhere else it passes its
  checks and waits for an admin's click.
* An install-wide edit waits too and ends the approval of no tenant's own
  copy of the operation.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterator
from dataclasses import replace
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select

from meho_backplane.api.v1.connectors_ingest import router as connectors_ingest_router
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.connectors.policy.op_edit import register_policy_op_edit_operations
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    AuditLog,
    EndpointDescriptor,
    OperationPolicyOverride,
)
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.op_classes import (
    _CREDENTIAL_CAPABLE,
    _PER_CALL_APPROVAL,
    _ROOT_SHELL,
    declare_credential_capable,
    declare_root_shell,
)
from meho_backplane.operations import op_policy as op_policy_module
from meho_backplane.operations.caller_address import CALLER_ADDRESS_MARKER
from meho_backplane.operations.grant_approval import _RIGHTS_CHANGE_OPS
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.settings import get_settings
from tests._oidc_jwt_helpers import (
    AUDIENCE,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)

_TYPED = {"product": "rulepets", "version": "1.x", "impl_id": "rulepets"}
_CONNECTOR = "rulepets-1.x"
_ADDRESS_SCHEMA = {
    "type": "object",
    "properties": {"url": {"type": "string", CALLER_ADDRESS_MARKER: True}},
}

#: case -> (op id, how it is registered,
#: the error code, or ``None`` when the edit passes its checks).
_CASES: dict[str, tuple[str, dict[str, Any], str | None]] = {
    "credential": ("rulepets.key.rotate", {}, None),
    "caller_address": (
        "rulepets.feed.fetch",
        {"parameter_schema": _ADDRESS_SCHEMA},
        "approval_off_caller_address",
    ),
    "destructive": (
        "rulepets.pet.wipe",
        {"safety_level": "destructive"},
        "approval_off_destructive",
    ),
    "delete": ("rulepets.pet.delete", {}, None),
    "rights_change": ("rulepets.role.give", {}, "approval_off_rights_change"),
    "root_shell": ("rulepets.host.run", {}, None),
    "target_rights": ("rulepets.member.add", {"changes_rights": True}, None),
    "lowered_destructive": (
        "rulepets.pet.shred",
        {"safety_level": "destructive"},
        "approval_off_destructive",
    ),
    "policy_change": ("policy.apply", {}, "approval_off_rights_change"),
}
#: Cases whose effective level is lowered to ``dangerous``; the code's level stays.
_LOWERED = {"lowered_destructive"}
_PLAIN_OP = "rulepets.pet.rename"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_jwks_cache()
    clear_registry()
    declare_credential_capable((_CASES["credential"][0],))
    declare_root_shell((_CASES["root_shell"][0],))
    # A change of rights with no per-call mark of its own.
    _RIGHTS_CHANGE_OPS.add(_CASES["rights_change"][0])
    policy_op = _CASES["policy_change"][0]
    policy_marked = policy_op in _RIGHTS_CHANGE_OPS
    _RIGHTS_CHANGE_OPS.add(policy_op)
    yield
    if not policy_marked:
        _RIGHTS_CHANGE_OPS.discard(policy_op)
    _CREDENTIAL_CAPABLE.discard(_CASES["credential"][0])
    _ROOT_SHELL.discard(_CASES["root_shell"][0])
    _RIGHTS_CHANGE_OPS.discard(_CASES["rights_change"][0])
    _PER_CALL_APPROVAL.discard(_CASES["rights_change"][0])
    clear_registry()
    clear_jwks_cache()
    get_settings.cache_clear()


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target, params
    return {}


def _embedding() -> AsyncMock:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.25] * 384
    embedding.encode.return_value = [[0.25] * 384]
    embedding.dimension = 384
    return embedding


async def _register(op_id: str, **extra: Any) -> None:
    embedding = _embedding()
    kwargs: dict[str, Any] = {
        "parameter_schema": {"type": "object"},
        "safety_level": "caution",
        **extra,
    }
    await register_typed_operation(
        **_TYPED,
        op_id=op_id,
        handler=_handler,
        summary="Change a pet.",
        description="Changes one pet of a made-up product.",
        when_to_use=None,
        requires_approval=True,
        embedding_service=embedding,
        **kwargs,
    )


def _lower_to_dangerous(monkeypatch: pytest.MonkeyPatch, op_id: str) -> None:
    """Make the effective level of *op_id* ``dangerous``, with approval off.

    That is what an admin's lowering of the level would give. The code's own
    level stays ``destructive``.
    """
    real = op_policy_module.effective_policy_map

    async def lowered(*args: Any, **kwargs: Any) -> Any:
        policies = await real(*args, **kwargs)
        return {
            key: replace(policy, safety_level="dangerous", requires_approval=False)
            if key.op_id == op_id
            else policy
            for key, policy in policies.items()
        }

    monkeypatch.setattr(op_policy_module, "effective_policy_map", lowered)


async def _add_tenant_copy(op_id: str, **facts: Any) -> None:
    """Store a tenant's own copy of the built-in row of *op_id*, with *facts* changed."""
    async with get_sessionmaker()() as session, session.begin():
        built_in = (
            await session.scalars(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.op_id == op_id, EndpointDescriptor.tenant_id.is_(None)
                )
            )
        ).one()
        values = {
            attr.key: getattr(built_in, attr.key)
            for attr in inspect(EndpointDescriptor).column_attrs
            if attr.key != "id"
        }
        session.add(EndpointDescriptor(**{**values, "tenant_id": uuid.uuid4(), **facts}))


def _app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(RequestContextMiddleware)
    app.include_router(connectors_ingest_router)
    return app


def _turn_off(op_id: str) -> Any:
    """A platform admin with a fresh sign-in asks over REST to turn approval off."""
    clear_jwks_cache()
    key = make_rsa_keypair(f"kid-{uuid.uuid4()}")
    token = mint_token(
        key,
        sub="platform-admin",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(uuid.uuid4()),
        platform_admin=True,
        extra_claims={"auth_time": int(time.time()) - 5},
    )
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        return TestClient(_app()).patch(
            f"/api/v1/connectors/{_CONNECTOR}/operations/{op_id}",
            json={"requires_approval": False, "reason": "the team checks it by hand"},
            headers={"Authorization": f"Bearer {token}"},
        )


async def _stored(op_id: str) -> tuple[list[OperationPolicyOverride], list[AuditLog]]:
    async with get_sessionmaker()() as session:
        overrides = (
            await session.scalars(
                select(OperationPolicyOverride).where(OperationPolicyOverride.op_id == op_id)
            )
        ).all()
        audit = (
            await session.scalars(select(AuditLog).where(AuditLog.path == "meho_connector_edit_op"))
        ).all()
    edits = [row for row in audit if row.payload.get("op_id") == op_id]
    return list(overrides), edits


async def _assert_waits(response: Any, op_id: str) -> None:
    """The edit waits for approval, and no override and no edit row is written."""
    assert response.status_code == 202, response.text
    assert response.json()["status"] == "awaiting_approval"
    async with get_sessionmaker()() as session:
        waiting = (await session.scalars(select(ApprovalRequest))).all()
    assert [r.status for r in waiting] == ["pending"]
    assert await _stored(op_id) == ([], [])


@pytest.mark.asyncio
@pytest.mark.parametrize("case", sorted(_CASES))
async def test_approval_off_is_refused_only_for_the_fixed_cases(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    op_id, extra, old_code = _CASES[case]
    await _register(op_id, **extra)
    if case in _LOWERED:
        _lower_to_dangerous(monkeypatch, op_id)

    await register_policy_op_edit_operations(embedding_service=_embedding())

    response = _turn_off(op_id)

    if old_code is None:
        # The edit passes its checks and waits; nothing is written before the click.
        await _assert_waits(response, op_id)
        return
    assert response.status_code == 400, response.text
    detail = response.json()["detail"]
    assert detail.startswith(f"{old_code}: ")
    assert "fixed rule" not in detail
    assert await _stored(op_id) == ([], [])


@pytest.mark.asyncio
async def test_an_operation_with_no_fixed_rule_may_still_lose_its_approval() -> None:
    """The edit waits for approval and nothing is written."""
    await _register(_PLAIN_OP)
    await register_policy_op_edit_operations(embedding_service=_embedding())

    await _assert_waits(_turn_off(_PLAIN_OP), _PLAIN_OP)


#: A tenant's own copy of a plain built-in operation -> what the copy changes.
_COPIES: dict[str, dict[str, Any]] = {
    "destructive_tag": {"tags": ["destructive"]},
    "caller_address": {"parameter_schema": _ADDRESS_SCHEMA},
}


@pytest.mark.asyncio
@pytest.mark.parametrize("copy", sorted(_COPIES))
async def test_an_install_wide_approval_off_ends_the_approval_of_no_tenant_copy(
    copy: str,
) -> None:
    """The edit waits and stores no "approval off", so it ends the approval of no tenant copy."""
    await _register(_PLAIN_OP)
    await _add_tenant_copy(_PLAIN_OP, **_COPIES[copy])
    await register_policy_op_edit_operations(embedding_service=_embedding())

    await _assert_waits(_turn_off(_PLAIN_OP), _PLAIN_OP)
