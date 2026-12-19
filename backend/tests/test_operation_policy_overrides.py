# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Operator overrides of risk levels and approval flags (#4711).

What these tests prove:

* A tenant admin raises a typed operation and requires approval; after a
  restart (typed registration runs again) the operation is still stricter.
  The same holds for an ingested operation after its spec is read again.
* A tenant admin's change does not reach another tenant, and it is kept
  on its own: it stays when an install-wide override that said the same
  goes away.
* A platform admin can remove a tenant's override; ending approval that
  way passes the same checks as turning it off.
* An edit can never go below the classification, on any surface.
* Turning approval off needs ``platform_admin``, a reason and a fresh
  sign-in, and is never allowed for a destructive operation.
* The MCP edit tool can only make an operation stricter.
* A REST edit of a risk level or of approval, and the removal of an
  override, ask and wait for a click in the web console: nothing is
  written before the click, whatever the age of the sign-in. A service
  principal and an agent token cannot ask.
* Every edit's audit row holds the old and new values, the scope and the
  reason.
* "Approval on" is stored as a raise to ``destructive``. "Approval off"
  stores no flag; it ends the scope's raise to ``destructive``.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.api.v1.connectors_ingest import _policy_edit_http_error
from meho_backplane.api.v1.connectors_ingest import router as connectors_ingest_router
from meho_backplane.api.v1.operation_overrides import router as overrides_router
from meho_backplane.auth.fresh_sign_in import fresh_sign_in_challenge, has_fresh_sign_in
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.policy.op_edit import (
    OTHER_TENANT_REFUSAL,
    register_policy_op_edit_operations,
)
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    AuditLog,
    EndpointDescriptor,
    OperationPolicyOverride,
)
from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE
from meho_backplane.mcp.server import McpInvalidParamsError
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.operations._lookup import lookup_descriptor
from meho_backplane.operations.change_reason import REASON_HOLDS_SECRET
from meho_backplane.operations.ingest import (
    BuiltinConnectorWriteForbiddenError,
    ConnectorNotFoundError,
    EndpointDescriptorProto,
    ReviewService,
    register_ingested_operations,
)
from meho_backplane.operations.ingest.person_only import CONNECTOR_SETUP_PERSON_ONLY
from meho_backplane.operations.op_policy import OpPolicyEditError, OverrideNotFoundError
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair as _make_rsa_keypair
from ._oidc_jwt_helpers import mint_token as _mint_token
from ._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from ._oidc_jwt_helpers import public_jwks as _public_jwks
from ._secret_reason import assert_no_trace, made_up_key
from .conftest import MehoLogs

_TYPED = {"product": "typedpets", "version": "1.x", "impl_id": "typedpets"}
_TYPED_CONNECTOR = "typedpets-1.x"
_EDIT_OP = "meho_connector_edit_op"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    clear_jwks_cache()
    get_settings.cache_clear()


@pytest.fixture
def embedding() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.25] * 384
    service.encode.return_value = [[0.25] * 384]
    service.dimension = 384
    return service


@pytest.fixture
def _clean_registry() -> Iterator[None]:
    clear_registry()
    yield
    clear_registry()


def _operator(
    tenant_id: uuid.UUID,
    *,
    platform_admin: bool = False,
    kind: PrincipalKind = PrincipalKind.USER,
    auth_time: int | None = None,
) -> Operator:
    return Operator(
        sub=f"sub-{uuid.uuid4()}",
        raw_jwt="header.payload.signature",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        platform_admin=platform_admin,
        principal_kind=kind,
        auth_time=auth_time,
    )


def _now() -> int:
    """A sign-in time of just now: an edit that loosens needs one."""
    return int(time.time())


async def _typed_handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {}


async def _register_typed(
    embedding: AsyncMock,
    *,
    op_id: str = "typedpets.pet.update",
    safety_level: Any = "caution",
    requires_approval: bool = False,
) -> None:
    """Register one typed op, the way every start does."""
    await register_typed_operation(
        **_TYPED,
        op_id=op_id,
        handler=_typed_handler,
        summary="Change a pet.",
        description="Change a pet.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level=safety_level,
        requires_approval=requires_approval,
        embedding_service=embedding,
    )


async def _effective(tenant_id: uuid.UUID, op_id: str = "typedpets.pet.update") -> tuple[str, bool]:
    row = await lookup_descriptor(tenant_id=tenant_id, op_id=op_id, **_TYPED)
    assert row is not None
    return row.safety_level, row.requires_approval


async def _stored_row(op_id: str = "typedpets.pet.update") -> EndpointDescriptor:
    async with get_sessionmaker()() as session:
        return (
            await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.tenant_id.is_(None), EndpointDescriptor.op_id == op_id
                )
            )
        ).scalar_one()


async def _last_edit_audit() -> dict[str, Any]:
    async with get_sessionmaker()() as session:
        rows = (
            (await session.execute(select(AuditLog).where(AuditLog.path == _EDIT_OP)))
            .scalars()
            .all()
        )
    assert rows, "no edit audit row"
    payload: dict[str, Any] = sorted(rows, key=lambda r: r.occurred_at)[-1].payload
    return payload


@pytest.mark.asyncio
async def test_an_edit_back_to_the_code_level_keeps_a_category(embedding: AsyncMock) -> None:
    """An override row that also holds a category or labels is not deleted by an edit."""
    tenant = uuid.uuid4()
    await _register_typed(embedding)
    async with get_sessionmaker()() as session:
        session.add(
            OperationPolicyOverride(
                tenant_id=tenant,
                **_TYPED,
                op_id="typedpets.pet.update",
                safety_level="dangerous",
                category="network",
                labels={"team": "pets"},
                set_by_sub="fixture-admin",
            )
        )
        await session.commit()

    await ReviewService(_operator(tenant, auth_time=_now())).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant, safety_level="caution"
    )

    async with get_sessionmaker()() as session:
        row = (
            await session.execute(
                select(OperationPolicyOverride).where(OperationPolicyOverride.tenant_id == tenant)
            )
        ).scalar_one()
    assert (row.safety_level, row.requires_approval) == (None, None)
    assert (row.category, row.labels) == ("network", {"team": "pets"})
    assert await _effective(tenant) == ("caution", False)


# ---------------------------------------------------------------------------
# Tightening sticks
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_typed_tightening_survives_restart_and_stays_in_tenant(
    embedding: AsyncMock,
) -> None:
    """A tenant admin's stricter typed op stays strict after a restart, for that tenant only."""
    tenant_a, tenant_b = uuid.uuid4(), uuid.uuid4()
    await _register_typed(embedding)

    await ReviewService(_operator(tenant_a)).edit_op(
        _TYPED_CONNECTOR,
        "typedpets.pet.update",
        tenant_id=tenant_a,
        safety_level="dangerous",
        requires_approval=True,
        reason="touches billing",
    )
    await _register_typed(embedding)  # the next start writes the code values again

    assert await _effective(tenant_a) == ("destructive", True)
    assert await _effective(tenant_b) == ("caution", False)
    stored = await _stored_row()
    assert (stored.safety_level, stored.requires_approval) == ("caution", False)


@pytest.mark.asyncio
@pytest.mark.usefixtures("_clean_registry")
async def test_ingested_tightening_survives_reingest(embedding: AsyncMock) -> None:
    """A stricter ingested op stays strict when its spec is read again, changed or not."""
    tenant_id = uuid.uuid4()

    async def ingest(summary: str) -> None:
        await register_ingested_operations(
            product="petstore",
            version="1.0",
            impl_id="petstore-rest",
            spec_source="petstore.yaml",
            operations=[
                EndpointDescriptorProto(
                    op_id="POST:/pets",
                    method="POST",
                    path="/pets",
                    summary=summary,
                    description=summary,
                    tags=["pets"],
                    parameter_schema={"type": "object", "properties": {}},
                    response_schema={"type": "object"},
                    safety_level="caution",
                    requires_approval=False,
                )
            ],
            tenant_id=tenant_id,
            embedding_service=embedding,
        )

    await ingest("Add a pet")
    service = ReviewService(_operator(tenant_id))
    await service.edit_op("petstore-rest-1.0", "POST:/pets", tenant_id=tenant_id, is_enabled=True)
    await service.edit_op(
        "petstore-rest-1.0",
        "POST:/pets",
        tenant_id=tenant_id,
        safety_level="dangerous",
        requires_approval=True,
    )
    await ingest("Add a pet")
    await ingest("Add a new pet to the shop")

    row = await lookup_descriptor(
        tenant_id=tenant_id,
        product="petstore",
        version="1.0",
        impl_id="petstore-rest",
        op_id="POST:/pets",
    )
    assert row is not None
    assert (row.safety_level, row.requires_approval) == ("destructive", True)


@pytest.mark.asyncio
async def test_raise_to_destructive_requires_approval(embedding: AsyncMock) -> None:
    """Raising works for all four levels; destructive always waits for approval."""
    tenant_id = uuid.uuid4()
    await _register_typed(embedding, safety_level="safe")
    await ReviewService(_operator(tenant_id)).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, safety_level="destructive"
    )
    assert await _effective(tenant_id) == ("destructive", True)


@pytest.mark.asyncio
async def test_platform_admin_change_applies_to_whole_install(embedding: AsyncMock) -> None:
    """A platform admin's change to a built-in op applies to every tenant."""
    await _register_typed(embedding)
    await ReviewService(_operator(uuid.uuid4(), platform_admin=True)).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=None, safety_level="dangerous"
    )
    assert (await _effective(uuid.uuid4()))[0] == "dangerous"
    assert (await _last_edit_audit())["scope"] == "install"


# ---------------------------------------------------------------------------
# Lowering is refused
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_lowering_below_classification_is_refused(embedding: AsyncMock) -> None:
    """An edit below the classification is refused with the pull-request message."""
    tenant_id = uuid.uuid4()
    await _register_typed(embedding, safety_level="dangerous", requires_approval=True)
    for operator in (_operator(tenant_id), _operator(tenant_id, platform_admin=True)):
        with pytest.raises(OpPolicyEditError) as caught:
            await ReviewService(operator).edit_op(
                _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, safety_level="safe"
            )
        assert caught.value.code == "risk_level_below_classification"
        assert "pull request" in str(caught.value)
    assert await _effective(tenant_id) == ("dangerous", True)


@pytest.mark.asyncio
@pytest.mark.usefixtures("_clean_registry")
async def test_ingested_delete_cannot_go_below_its_floor(embedding: AsyncMock) -> None:
    """The #3604 case: an ingested delete keeps its minimum level against an edit."""
    tenant_id = uuid.uuid4()
    await register_ingested_operations(
        product="petstore",
        version="1.0",
        impl_id="petstore-rest",
        spec_source="petstore.yaml",
        operations=[
            EndpointDescriptorProto(
                op_id="DELETE:/pets/{id}",
                method="DELETE",
                path="/pets/{id}",
                summary="Delete a pet",
                description="Delete a pet",
                tags=["pets"],
                parameter_schema={"type": "object", "properties": {}},
                response_schema={"type": "object"},
                safety_level="destructive",
                requires_approval=True,
            )
        ],
        tenant_id=tenant_id,
        embedding_service=embedding,
    )
    with pytest.raises(OpPolicyEditError) as caught:
        await ReviewService(_operator(tenant_id, platform_admin=True)).edit_op(
            "petstore-rest-1.0", "DELETE:/pets/{id}", tenant_id=tenant_id, safety_level="caution"
        )
    assert caught.value.code == "risk_level_below_classification"


@pytest.mark.asyncio
async def test_removing_an_override_brings_back_the_code_value(embedding: AsyncMock) -> None:
    """Setting the classification again removes the override; the audit row shows it."""
    tenant_id = uuid.uuid4()
    await _register_typed(embedding)
    service = ReviewService(_operator(tenant_id, auth_time=_now()))
    await service.edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, safety_level="dangerous"
    )
    await service.edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, safety_level="caution"
    )

    assert await _effective(tenant_id) == ("caution", False)
    async with get_sessionmaker()() as session:
        left = (await session.execute(select(OperationPolicyOverride))).scalars().all()
    assert list(left) == []
    payload = await _last_edit_audit()
    assert payload["changes"]["safety_level"] == {"old": "dangerous", "new": "caution"}


@pytest.mark.asyncio
async def test_tenant_risk_choice_stays_when_install_override_goes_away(
    embedding: AsyncMock,
) -> None:
    """A tenant's level is kept even when the install-wide override already meets it."""
    tenant_id = uuid.uuid4()
    await _register_typed(embedding)
    tenant = ReviewService(_operator(tenant_id))
    admin = ReviewService(_operator(uuid.uuid4(), platform_admin=True, auth_time=_now()))
    await tenant.edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, safety_level="dangerous"
    )
    await admin.edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=None, safety_level="destructive"
    )
    await tenant.edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, safety_level="destructive"
    )
    assert await _effective(tenant_id) == ("destructive", True)

    # Setting the install-wide level back ends the approval destructive brought.
    await admin.edit_op(
        _TYPED_CONNECTOR,
        "typedpets.pet.update",
        tenant_id=None,
        safety_level="caution",
        reason="too strict",
    )
    assert await _effective(uuid.uuid4()) == ("caution", False)
    assert await _effective(tenant_id) == ("destructive", True)


@pytest.mark.asyncio
async def test_tenant_approval_choice_stays_when_install_override_goes_away(
    embedding: AsyncMock,
) -> None:
    """A tenant's approval is kept even when the install-wide override already requires it."""
    tenant_id = uuid.uuid4()
    await _register_typed(embedding)
    tenant = ReviewService(_operator(tenant_id))
    admin = ReviewService(_operator(uuid.uuid4(), platform_admin=True, auth_time=_now()))
    await admin.edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=None, requires_approval=True
    )
    await tenant.edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, requires_approval=True
    )
    await admin.edit_op(
        _TYPED_CONNECTOR,
        "typedpets.pet.update",
        tenant_id=None,
        requires_approval=False,
        reason="no longer needed",
    )
    assert await _effective(uuid.uuid4()) == ("caution", False)
    assert await _effective(tenant_id) == ("destructive", True)


# ---------------------------------------------------------------------------
# Turning approval off
# ---------------------------------------------------------------------------


async def _turn_off(operator: Operator, **kwargs: Any) -> None:
    await ReviewService(operator).edit_op(
        _TYPED_CONNECTOR,
        "typedpets.pet.update",
        tenant_id=None if operator.platform_admin else operator.tenant_id,
        requires_approval=False,
        **kwargs,
    )


@pytest.mark.asyncio
async def test_turning_approval_off_rules(embedding: AsyncMock) -> None:
    """Approval off needs platform_admin, a reason and a fresh sign-in; then it is audited.

    The edit stores no "approval off": the policy gate reads only the risk
    level of an edit, so the operation keeps the approval of its code.
    """
    tenant_id = uuid.uuid4()
    await _register_typed(embedding, requires_approval=True)
    admin = _operator(tenant_id, platform_admin=True, auth_time=_now())
    two_hours_ago = _operator(tenant_id, platform_admin=True, auth_time=_now() - 7200)

    cases: list[tuple[Operator, dict[str, Any], str]] = [
        (_operator(tenant_id, auth_time=_now()), {"reason": "x"}, "platform_admin"),
        (admin, {}, "reason"),
        (admin, {"reason": "  "}, "reason"),
        (_operator(tenant_id, platform_admin=True), {"reason": "read-only"}, "fresh_sign_in"),
        (two_hours_ago, {"reason": "read-only in practice"}, "fresh_sign_in"),
    ]
    for operator, kwargs, code_part in cases:
        with pytest.raises(OpPolicyEditError) as caught:
            await _turn_off(operator, **kwargs)
        assert code_part in caught.value.code
    assert await _effective(tenant_id) == ("caution", True)

    await _turn_off(admin, reason="read-only in practice")
    assert await _effective(tenant_id) == ("caution", True)
    assert await _effective(uuid.uuid4()) == ("caution", True)
    async with get_sessionmaker()() as session:
        assert (await session.execute(select(OperationPolicyOverride))).scalars().all() == []

    payload = await _last_edit_audit()
    assert payload["changes"]["requires_approval"] == {"old": True, "new": True}
    assert payload["scope"] == "install"
    assert payload["reason"] == "read-only in practice"

    # A tenant admin may require approval for their own tenant: a raise to destructive.
    await ReviewService(_operator(tenant_id)).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, requires_approval=True
    )
    assert await _effective(tenant_id) == ("destructive", True)
    assert await _effective(uuid.uuid4()) == ("caution", True)


@pytest.mark.asyncio
async def test_destructive_approval_is_never_turned_off(embedding: AsyncMock) -> None:
    """Even a platform admin with a reason and a fresh sign-in cannot do it."""
    await _register_typed(embedding, safety_level="destructive", requires_approval=True)
    with pytest.raises(OpPolicyEditError) as caught:
        await _turn_off(
            _operator(uuid.uuid4(), platform_admin=True, auth_time=_now()), reason="why"
        )
    assert caught.value.code == "approval_off_destructive"


@pytest.mark.asyncio
async def test_tighten_only_refuses_every_loosening(embedding: AsyncMock) -> None:
    """The MCP mode refuses approval off and any level lower than the current one."""
    tenant_id = uuid.uuid4()
    await _register_typed(embedding, requires_approval=True)
    service = ReviewService(_operator(tenant_id, platform_admin=True))
    await service.edit_op(
        _TYPED_CONNECTOR,
        "typedpets.pet.update",
        tenant_id=None,
        safety_level="dangerous",
        tighten_only=True,
    )
    for kwargs in ({"requires_approval": False, "reason": "x"}, {"safety_level": "caution"}):
        with pytest.raises(OpPolicyEditError) as caught:
            await service.edit_op(
                _TYPED_CONNECTOR,
                "typedpets.pet.update",
                tenant_id=None,
                tighten_only=True,
                **kwargs,
            )
        assert caught.value.code == "edit_tool_cannot_loosen"
        assert "console or the CLI" in str(caught.value)
    assert await _effective(tenant_id) == ("dangerous", True)


@pytest.mark.asyncio
async def test_review_payload_shows_effective_and_classified_values(
    embedding: AsyncMock,
) -> None:
    tenant_id = uuid.uuid4()
    await _register_typed(embedding)
    service = ReviewService(_operator(tenant_id))
    await service.edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, safety_level="dangerous"
    )
    payload = await service.get_review_payload(_TYPED_CONNECTOR, tenant_id)
    ops = [*payload.ungrouped_ops, *(op for group in payload.groups for op in group.ops)]
    (op,) = [op for op in ops if op.op_id == "typedpets.pet.update"]
    assert (op.safety_level, op.classified_safety_level) == ("dangerous", "caution")


@pytest.mark.asyncio
async def test_removing_an_approval_override_needs_the_approval_off_rules(
    embedding: AsyncMock,
) -> None:
    """Ending approval by removing an override passes the same checks as turning it off."""
    tenant_id = uuid.uuid4()
    await _register_typed(embedding)  # the code does not require approval
    await ReviewService(_operator(tenant_id)).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, requires_approval=True
    )
    assert await _effective(tenant_id) == ("destructive", True)

    with pytest.raises(OpPolicyEditError) as caught:
        await ReviewService(_operator(tenant_id)).edit_op(
            _TYPED_CONNECTOR,
            "typedpets.pet.update",
            tenant_id=tenant_id,
            requires_approval=False,
            reason="x",
        )
    assert caught.value.code == "approval_off_needs_platform_admin"
    assert await _effective(tenant_id) == ("destructive", True)

    admin = _operator(uuid.uuid4(), platform_admin=True, auth_time=_now())
    no_sign_in_time = _operator(admin.tenant_id, platform_admin=True)
    await ReviewService(admin).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=None, requires_approval=True
    )
    for operator, kwargs, code in (
        (no_sign_in_time, {"reason": "x"}, "needs_fresh_sign_in"),
        (admin, {}, "approval_off_needs_reason"),
        (admin, {"reason": "x", "tighten_only": True}, "edit_tool_cannot_loosen"),
    ):
        with pytest.raises(OpPolicyEditError) as caught:
            await _turn_off(operator, **kwargs)
        assert caught.value.code == code
    assert await _effective(uuid.uuid4()) == ("destructive", True)

    await _turn_off(admin, reason="no longer needed")
    assert await _effective(uuid.uuid4()) == ("caution", False)
    async with get_sessionmaker()() as session:
        left = (
            (
                await session.execute(
                    select(OperationPolicyOverride).where(
                        OperationPolicyOverride.tenant_id.is_(None)
                    )
                )
            )
            .scalars()
            .all()
        )
    assert list(left) == []


async def _remove(operator: Operator, override_tenant_id: uuid.UUID | None, **kwargs: Any) -> None:
    await ReviewService(operator).remove_op_override(
        _TYPED_CONNECTOR,
        "typedpets.pet.update",
        override_tenant_id=override_tenant_id,
        reason=kwargs.get("reason"),
    )


@pytest.mark.asyncio
async def test_platform_admin_removes_a_tenant_approval_override(embedding: AsyncMock) -> None:
    """A platform admin can remove the override a tenant set on a built-in op."""
    tenant_id = uuid.uuid4()
    await _register_typed(embedding)  # the code does not require approval
    await ReviewService(_operator(tenant_id)).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, requires_approval=True
    )
    admin = _operator(uuid.uuid4(), platform_admin=True, auth_time=_now())

    # Who may not: the tenant admin (it ends approval), another tenant, a
    # tenant admin on the install-wide scope.
    with pytest.raises(OpPolicyEditError) as caught:
        await _remove(_operator(tenant_id, auth_time=_now()), tenant_id, reason="x")
    assert caught.value.code == "approval_off_needs_platform_admin"
    with pytest.raises(ConnectorNotFoundError):
        await _remove(_operator(uuid.uuid4(), auth_time=_now()), tenant_id, reason="x")
    with pytest.raises(BuiltinConnectorWriteForbiddenError):
        await _remove(_operator(tenant_id, auth_time=_now()), None, reason="x")
    with pytest.raises(OverrideNotFoundError):
        await _remove(admin, uuid.uuid4(), reason="x")

    # The platform admin needs a reason and a fresh sign-in, like turning approval off.
    for operator, kwargs, code in (
        (_operator(admin.tenant_id, platform_admin=True), {"reason": "x"}, "needs_fresh_sign_in"),
        (admin, {}, "approval_off_needs_reason"),
    ):
        with pytest.raises(OpPolicyEditError) as caught:
            await _remove(operator, tenant_id, **kwargs)
        assert caught.value.code == code
    assert await _effective(tenant_id) == ("destructive", True)

    await _remove(admin, tenant_id, reason="not needed")
    assert await _effective(tenant_id) == ("caution", False)
    async with get_sessionmaker()() as session:
        assert (await session.execute(select(OperationPolicyOverride))).scalars().all() == []
    payload = await _last_edit_audit()
    assert payload["changes"] == {
        "safety_level": {"old": "destructive", "new": "caution"},
        "requires_approval": {"old": True, "new": False},
    }
    assert payload["scope"] == "tenant"
    assert payload["override_removed"] is True
    assert payload["override_tenant_id"] == str(tenant_id)
    assert payload["reason"] == "not needed"


@pytest.mark.asyncio
async def test_tenant_admin_removes_own_risk_override(embedding: AsyncMock) -> None:
    """Removing an override that only raised the level needs no approval-off checks."""
    tenant_id = uuid.uuid4()
    await _register_typed(embedding)
    await ReviewService(_operator(tenant_id)).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, safety_level="dangerous"
    )
    with pytest.raises(OpPolicyEditError) as caught:
        await _remove(_operator(tenant_id), tenant_id)
    assert caught.value.code == "needs_fresh_sign_in"
    assert await _effective(tenant_id) == ("dangerous", False)

    await _remove(_operator(tenant_id, auth_time=_now()), tenant_id)
    assert await _effective(tenant_id) == ("caution", False)
    payload = await _last_edit_audit()
    assert payload["changes"] == {"safety_level": {"old": "dangerous", "new": "caution"}}


async def _ingest_tenant_copy(
    embedding: AsyncMock, tenant_id: uuid.UUID, *, requires_approval: bool
) -> None:
    """Give *tenant_id* its own copy of the typed op, with its own classification."""
    await register_ingested_operations(
        **_TYPED,
        spec_source="typedpets.yaml",
        operations=[
            EndpointDescriptorProto(
                op_id="typedpets.pet.update",
                method="POST",
                path="/pets",
                summary="Change a pet.",
                description="Change a pet.",
                tags=["pets"],
                parameter_schema={"type": "object", "properties": {}},
                response_schema={"type": "object"},
                safety_level="caution",
                requires_approval=requires_approval,
            )
        ],
        tenant_id=tenant_id,
        embedding_service=embedding,
    )
    await ReviewService(_operator(tenant_id)).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, is_enabled=True
    )


async def _install_destructive_over_a_tenant_copy(
    embedding: AsyncMock, tenant_id: uuid.UUID
) -> Operator:
    """The built-in op requires approval, the tenant's copy does not; install-wide destructive."""
    await _register_typed(embedding, requires_approval=True)
    await _ingest_tenant_copy(embedding, tenant_id, requires_approval=False)
    assert await _effective(tenant_id) == ("caution", False)
    admin = _operator(uuid.uuid4(), platform_admin=True)
    await ReviewService(admin).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=None, safety_level="destructive"
    )
    assert await _effective(tenant_id) == ("destructive", True)
    assert await _effective(uuid.uuid4()) == ("destructive", True)
    return admin


@pytest.mark.asyncio
@pytest.mark.usefixtures("_clean_registry")
async def test_removing_an_install_override_checks_every_tenant_it_reaches(
    embedding: AsyncMock,
) -> None:
    """Removal that ends approval for a tenant's own copy needs the approval-off rules."""
    tenant_id = uuid.uuid4()
    admin = await _install_destructive_over_a_tenant_copy(embedding, tenant_id)

    signed_in = admin.model_copy(update={"auth_time": _now()})
    for operator, kwargs, code in (
        (admin, {}, "approval_off_needs_reason"),
        (admin, {"reason": "x"}, "needs_fresh_sign_in"),
        (signed_in, {}, "approval_off_needs_reason"),
    ):
        with pytest.raises(OpPolicyEditError) as caught:
            await _remove(operator, None, **kwargs)
        assert caught.value.code == code
    assert await _effective(tenant_id) == ("destructive", True)

    await _remove(signed_in, None, reason="too strict")
    assert await _effective(tenant_id) == ("caution", False)
    assert await _effective(uuid.uuid4()) == ("caution", True)
    payload = await _last_edit_audit()
    assert payload["changes"] == {"safety_level": {"old": "destructive", "new": "caution"}}
    assert payload["approval_ended_for_tenants"] == [str(tenant_id)]
    assert payload["override_removed"] is True


@pytest.mark.asyncio
@pytest.mark.usefixtures("_clean_registry")
async def test_removing_an_install_override_that_lowers_only_a_tenant_copy_needs_a_sign_in(
    embedding: AsyncMock,
) -> None:
    """The install keeps its level, a tenant's own copy goes down: a fresh sign-in is needed."""
    tenant_id = uuid.uuid4()
    await _register_typed(embedding, safety_level="dangerous")
    await _ingest_tenant_copy(embedding, tenant_id, requires_approval=False)
    async with get_sessionmaker()() as session:
        session.add(
            OperationPolicyOverride(
                tenant_id=None,
                **_TYPED,
                op_id="typedpets.pet.update",
                safety_level="dangerous",
                set_by_sub="fixture-admin",
            )
        )
        await session.commit()
    assert await _effective(tenant_id) == ("dangerous", False)
    admin = _operator(uuid.uuid4(), platform_admin=True)

    with pytest.raises(OpPolicyEditError) as caught:
        await _remove(admin, None)
    assert caught.value.code == "needs_fresh_sign_in"
    assert await _effective(tenant_id) == ("dangerous", False)

    await _remove(admin.model_copy(update={"auth_time": _now()}), None)
    assert await _effective(tenant_id) == ("caution", False)


@pytest.mark.asyncio
@pytest.mark.usefixtures("_clean_registry")
async def test_lowering_an_install_override_checks_every_tenant_it_reaches(
    embedding: AsyncMock,
) -> None:
    """Setting the install-wide level back ends approval for a tenant's copy: same rules."""
    tenant_id = uuid.uuid4()
    admin = await _install_destructive_over_a_tenant_copy(embedding, tenant_id)
    service = ReviewService(admin)
    signed_in = ReviewService(admin.model_copy(update={"auth_time": _now()}))

    async def lower(by: ReviewService = service, **kwargs: Any) -> None:
        await by.edit_op(
            _TYPED_CONNECTOR,
            "typedpets.pet.update",
            tenant_id=None,
            safety_level="caution",
            **kwargs,
        )

    for by, kwargs, code in (
        (service, {}, "approval_off_needs_reason"),
        (service, {"reason": "x"}, "needs_fresh_sign_in"),
        (signed_in, {"reason": "x", "tighten_only": True}, "edit_tool_cannot_loosen"),
    ):
        with pytest.raises(OpPolicyEditError) as caught:
            await lower(by, **kwargs)
        assert caught.value.code == code
    assert await _effective(tenant_id) == ("destructive", True)

    await lower(signed_in, reason="not needed")
    assert await _effective(tenant_id) == ("caution", False)
    assert await _effective(uuid.uuid4()) == ("caution", True)
    payload = await _last_edit_audit()
    assert payload["approval_ended_for_tenants"] == [str(tenant_id)]
    assert payload["scope"] == "install"

    # "Approval on" with a lower level keeps the raise to destructive, so no
    # tenant loses approval and no check is needed.
    await service.edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=None, safety_level="destructive"
    )
    await lower(requires_approval=True)
    assert await _effective(tenant_id) == ("destructive", True)
    assert await _effective(uuid.uuid4()) == ("destructive", True)
    assert (await _last_edit_audit())["approval_ended_for_tenants"] == []
    stored = await _install_override()
    assert (stored.safety_level, stored.requires_approval) == ("destructive", None)


@pytest.mark.asyncio
async def test_lowering_from_destructive_that_ends_approval_needs_the_rules(
    embedding: AsyncMock,
) -> None:
    """Setting the level back from destructive ends its approval; that needs the rules too."""
    tenant_id = uuid.uuid4()
    await _register_typed(embedding)
    service = ReviewService(_operator(tenant_id))
    await service.edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, safety_level="destructive"
    )
    with pytest.raises(OpPolicyEditError) as caught:
        await service.edit_op(
            _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, safety_level="caution"
        )
    assert caught.value.code == "approval_off_needs_platform_admin"
    assert await _effective(tenant_id) == ("destructive", True)

    # Lowering while keeping approval is fine.
    await service.edit_op(
        _TYPED_CONNECTOR,
        "typedpets.pet.update",
        tenant_id=tenant_id,
        safety_level="caution",
        requires_approval=True,
    )
    assert await _effective(tenant_id) == ("destructive", True)


@pytest.mark.asyncio
async def test_audit_records_approval_turned_on_by_destructive(embedding: AsyncMock) -> None:
    """Raising to destructive also turns approval on; the audit row records both."""
    tenant_id = uuid.uuid4()
    await _register_typed(embedding)
    await ReviewService(_operator(tenant_id)).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, safety_level="destructive"
    )
    changes = (await _last_edit_audit())["changes"]
    assert changes == {
        "safety_level": {"old": "caution", "new": "destructive"},
        "requires_approval": {"old": False, "new": True},
    }


async def _install_override() -> OperationPolicyOverride:
    async with get_sessionmaker()() as session:
        return (
            await session.execute(
                select(OperationPolicyOverride).where(OperationPolicyOverride.tenant_id.is_(None))
            )
        ).scalar_one()


# ---------------------------------------------------------------------------
# Fresh sign-in check
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_turning_approval_off_still_needs_a_sign_in_inside_the_per_action_limit(
    embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A dangerous setting keeps its fresh sign-in: at most 300 seconds old.

    An install that still sets the removed approval variable to an hour
    gets the same answer: MEHO does not read it.
    """
    monkeypatch.setenv("FRESH_SIGN_IN_MAX_AGE_SECONDS", "3600")
    get_settings.cache_clear()
    tenant_id = uuid.uuid4()
    await _register_typed(embedding, requires_approval=True)
    now = int(time.time())
    old = _operator(tenant_id, platform_admin=True, auth_time=now - 400)
    newer = _operator(tenant_id, platform_admin=True, auth_time=now - 200)

    with pytest.raises(OpPolicyEditError) as caught:
        await _turn_off(old, reason="read-only in practice")

    assert caught.value.code == "needs_fresh_sign_in"
    refused = _policy_edit_http_error(caught.value)
    assert refused.status_code == 401
    assert refused.headers == {
        "WWW-Authenticate": 'Bearer error="insufficient_user_authentication", max_age=300'
    }
    assert await _effective(tenant_id) == ("caution", True)
    async with get_sessionmaker()() as session:
        edits = (await session.execute(select(AuditLog).where(AuditLog.path == _EDIT_OP))).all()
    assert edits == []

    await _turn_off(newer, reason="read-only in practice")
    payload = await _last_edit_audit()
    assert payload["reason"] == "read-only in practice"


def test_has_fresh_sign_in() -> None:
    now = time.time()
    tenant_id = uuid.uuid4()
    assert has_fresh_sign_in(_operator(tenant_id, auth_time=int(now) - 10), now=now)
    assert not has_fresh_sign_in(_operator(tenant_id, auth_time=int(now) - 3600), now=now)
    assert not has_fresh_sign_in(_operator(tenant_id), now=now)
    for kind in (PrincipalKind.SERVICE, PrincipalKind.AGENT):
        assert not has_fresh_sign_in(_operator(tenant_id, kind=kind, auth_time=int(now)), now=now)


def test_fresh_sign_in_max_age_comes_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` sets the check and the 401 challenge.

    Turning approval off needs a fresh sign-in each time (#5515), so it
    reads the per-action limit. The removed approval variable, still set
    on an older install, changes nothing.
    """
    monkeypatch.setenv("PER_ACTION_SIGN_IN_MAX_AGE_SECONDS", "60")
    monkeypatch.setenv("FRESH_SIGN_IN_MAX_AGE_SECONDS", "900")
    get_settings.cache_clear()
    assert get_settings().per_action_sign_in_max_age_seconds == 60
    now = time.time()
    tenant_id = uuid.uuid4()
    assert has_fresh_sign_in(_operator(tenant_id, auth_time=int(now) - 30), now=now)
    assert not has_fresh_sign_in(_operator(tenant_id, auth_time=int(now) - 120), now=now)
    challenge = fresh_sign_in_challenge("sign in again")
    assert challenge.headers is not None
    assert challenge.headers["WWW-Authenticate"].endswith("max_age=60")


# ---------------------------------------------------------------------------
# REST and MCP surfaces
# ---------------------------------------------------------------------------


def _client() -> TestClient:
    app = FastAPI()
    app.add_middleware(RequestContextMiddleware)
    app.include_router(overrides_router)
    app.include_router(connectors_ingest_router)
    return TestClient(app)


def _patch(
    token_kwargs: dict[str, Any], body: dict[str, Any], *, tenant_id: uuid.UUID | None = None
) -> Any:
    clear_jwks_cache()  # each call signs with a new key
    key = _make_rsa_keypair(f"kid-{uuid.uuid4()}")
    token = _mint_token(
        key,
        sub="admin-sub",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(tenant_id or uuid.uuid4()),
        **token_kwargs,
    )
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        client = _client()
        response = client.patch(
            f"/api/v1/connectors/{_TYPED_CONNECTOR}/operations/typedpets.pet.update",
            json=body,
            headers={"Authorization": f"Bearer {token}"},
        )
        report = client.get(
            "/api/v1/connectors/operation-overrides?reduced_approval=true",
            headers={"Authorization": f"Bearer {token}"},
        )
    return response, report


_OFF = {"requires_approval": False, "reason": "read-only in practice"}
_SERVICE = {"platform_admin": True, "principal_kind": "service", "extra_claims": {"auth_time": 1}}


def _signed_in(seconds_ago: int | None) -> dict[str, Any]:
    """A platform admin whose sign-in is *seconds_ago* old; ``None`` gives no sign-in time."""
    if seconds_ago is None:
        return {"platform_admin": True}
    return {
        "platform_admin": True,
        "extra_claims": {"auth_time": int(time.time()) - seconds_ago},
    }


async def _register_for_rest(embedding: AsyncMock, **kwargs: Any) -> None:
    """The fixture operation, and the two operations an edit over REST or MCP asks through."""
    await _register_typed(embedding, **kwargs)
    await register_policy_op_edit_operations(embedding_service=embedding)


async def _waiting() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(ApprovalRequest))).scalars())


def _assert_waits(response: Any) -> None:
    assert response.status_code == 202, response.text
    assert response.json()["status"] == "awaiting_approval"
    assert response.json()["changed_operations"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("seconds_ago", [5, 400, 3600, None], ids=str)
async def test_rest_approval_off_waits_for_a_click_whatever_the_age_of_the_sign_in(
    embedding: AsyncMock, seconds_ago: int | None
) -> None:
    """The ask needs no fresh sign-in: the click in the web console is the proof.

    Nothing is written before the click, and the report lists nothing.
    """
    await _register_for_rest(embedding, requires_approval=True)
    response, report = _patch(_signed_in(seconds_ago), _OFF)
    _assert_waits(response)
    assert report.json() == {"overrides": []}
    assert await _effective(uuid.uuid4()) == ("caution", True)
    (request,) = await _waiting()
    assert (request.status, request.rights_change) == ("pending", True)
    assert (await _everything_stored_overrides()) == []


@pytest.mark.asyncio
async def test_rest_service_login_cannot_ask_to_turn_approval_off(embedding: AsyncMock) -> None:
    await _register_for_rest(embedding, requires_approval=True)
    response, report = _patch(_SERVICE, _OFF)
    assert response.status_code == 403, response.text
    # The route lets only a person edit an operation, before the edit is checked.
    assert response.json()["detail"] == f"human_principal_required: {CONNECTOR_SETUP_PERSON_ONLY}"
    assert report.json() == {"overrides": []}
    assert await _waiting() == []


@pytest.mark.asyncio
async def test_rest_agent_token_cannot_turn_approval_off(embedding: AsyncMock) -> None:
    """An agent acts with operator rights, so the tenant-admin route refuses it."""
    await _register_for_rest(embedding, requires_approval=True)
    tenant_id = uuid.uuid4()
    response, _ = _patch(
        {"platform_admin": True, "principal_kind": "agent"}, _OFF, tenant_id=tenant_id
    )
    assert response.status_code == 403, response.text
    assert response.json()["detail"] == "insufficient_role"
    assert (await _effective(tenant_id))[1] is True
    assert await _waiting() == []


@pytest.mark.asyncio
async def test_rest_refusals_map_to_400_and_403_and_a_raise_waits(embedding: AsyncMock) -> None:
    """A refused edit makes no request; a raise waits and writes nothing."""
    await _register_for_rest(embedding, requires_approval=True)
    fresh = {"extra_claims": {"auth_time": int(time.time())}}
    lower, _ = _patch({**fresh, "platform_admin": True}, {"safety_level": "safe"})
    assert lower.status_code == 400
    assert "pull request" in lower.json()["detail"]
    tenant_admin, _ = _patch(fresh, _OFF)
    assert tenant_admin.status_code == 403
    assert "approval_off_needs_platform_admin" in tenant_admin.json()["detail"]
    assert await _waiting() == []
    raised, _ = _patch(fresh, {"safety_level": "destructive"})
    _assert_waits(raised)
    assert len(await _waiting()) == 1
    assert (await _everything_stored_overrides()) == []


@pytest.mark.asyncio
async def test_rest_asking_to_end_an_install_approval_override_waits_and_changes_nothing(
    embedding: AsyncMock,
) -> None:
    await _register_for_rest(embedding)  # the code does not require approval
    await ReviewService(_operator(uuid.uuid4(), platform_admin=True)).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=None, requires_approval=True
    )
    service, _ = _patch(_SERVICE, _OFF)
    assert service.status_code == 403, service.text
    assert await _waiting() == []

    for seconds_ago in (3600, 5):
        response, _ = _patch(_signed_in(seconds_ago), _OFF)
        _assert_waits(response)
        assert await _effective(uuid.uuid4()) == ("destructive", True)


@pytest.mark.asyncio
async def test_rest_tenant_admin_cannot_ask_to_end_own_approval_override(
    embedding: AsyncMock,
) -> None:
    """A tenant admin can require approval for their tenant, but not end it again."""
    tenant_id = uuid.uuid4()
    await _register_for_rest(embedding)
    await ReviewService(_operator(tenant_id)).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, requires_approval=True
    )
    fresh = {"extra_claims": {"auth_time": int(time.time())}}
    off, _ = _patch(fresh, _OFF, tenant_id=tenant_id)
    assert off.status_code == 403, off.text
    assert "approval_off_needs_platform_admin" in off.json()["detail"]
    assert await _effective(tenant_id) == ("destructive", True)
    assert await _waiting() == []


def _delete_override(
    token_kwargs: dict[str, Any],
    *,
    override_tenant_id: uuid.UUID | None,
    reason: str | None,
    tenant_id: uuid.UUID | None = None,
) -> Any:
    """DELETE one override; the caller acts in *tenant_id* (a made-up tenant when not given)."""
    clear_jwks_cache()
    key = _make_rsa_keypair(f"kid-{uuid.uuid4()}")
    token = _mint_token(
        key,
        sub="admin-sub",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(tenant_id or uuid.uuid4()),
        **token_kwargs,
    )
    params: dict[str, str] = {}
    if override_tenant_id is not None:
        params["tenant_id"] = str(override_tenant_id)
    if reason is not None:
        params["reason"] = reason
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        return _client().delete(
            f"/api/v1/connectors/{_TYPED_CONNECTOR}/operation-overrides/typedpets.pet.update",
            params=params,
            headers={"Authorization": f"Bearer {token}"},
        )


@pytest.mark.asyncio
async def test_rest_remove_of_a_tenant_override_waits_and_only_in_its_own_tenant(
    embedding: AsyncMock,
) -> None:
    """DELETE asks and waits. An ask from another tenant is refused before anything waits."""
    tenant_id = uuid.uuid4()
    await _register_for_rest(embedding)
    await ReviewService(_operator(tenant_id)).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, requires_approval=True
    )
    old = _signed_in(3600)
    for other in (old, {"extra_claims": {"auth_time": int(time.time())}}):
        elsewhere = _delete_override(other, override_tenant_id=tenant_id, reason="not needed")
        assert elsewhere.status_code == 403, elsewhere.text
        assert elsewhere.json()["detail"] == OTHER_TENANT_REFUSAL
    no_reason = _delete_override(
        old, override_tenant_id=tenant_id, reason=None, tenant_id=tenant_id
    )
    assert no_reason.status_code == 400, no_reason.text
    empty_tenant = uuid.uuid4()
    missing = _delete_override(
        old, override_tenant_id=empty_tenant, reason="not needed", tenant_id=empty_tenant
    )
    assert missing.status_code == 404, missing.text
    assert await _waiting() == []

    asked = _delete_override(
        old, override_tenant_id=tenant_id, reason="not needed", tenant_id=tenant_id
    )
    _assert_waits(asked)
    assert await _effective(tenant_id) == ("destructive", True)
    assert len(await _everything_stored_overrides()) == 1


@pytest.mark.asyncio
async def test_mcp_edit_tool_refuses_to_loosen_and_a_raise_waits(embedding: AsyncMock) -> None:
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    await _register_for_rest(embedding, requires_approval=True)
    admin = _operator(uuid.uuid4(), platform_admin=True, auth_time=int(time.time()))
    base = {"connector_id": _TYPED_CONNECTOR, "op_id": "typedpets.pet.update", "tenant_id": None}
    for patch in ({"requires_approval": False, "reason": "x"}, {"safety_level": "safe"}):
        with pytest.raises(McpInvalidParamsError) as caught:
            await ca_mod._edit_op_handler(admin, {**base, **patch})
        assert "pull request" in str(caught.value)
    assert await _waiting() == []
    result = await ca_mod._edit_op_handler(admin, {**base, "safety_level": "dangerous"})
    assert result["status"] == "awaiting_approval"
    assert result["approval_request_id"]
    assert await _effective(uuid.uuid4()) == ("caution", True)
    assert (await _everything_stored_overrides()) == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("_clean_registry")
async def test_mcp_edit_tool_refuses_an_edit_that_lowers_a_tenant_copy(
    embedding: AsyncMock,
) -> None:
    """The install keeps its level, a tenant's own copy would go down: refused, nothing waits."""
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    tenant_id = uuid.uuid4()
    await _register_for_rest(embedding, safety_level="dangerous")
    await _ingest_tenant_copy(embedding, tenant_id, requires_approval=False)
    async with get_sessionmaker()() as session:
        session.add(
            OperationPolicyOverride(
                tenant_id=None,
                **_TYPED,
                op_id="typedpets.pet.update",
                safety_level="dangerous",
                set_by_sub="fixture-admin",
            )
        )
        await session.commit()
    admin = _operator(uuid.uuid4(), platform_admin=True, auth_time=_now())
    arguments = {
        "connector_id": _TYPED_CONNECTOR,
        "op_id": "typedpets.pet.update",
        "tenant_id": None,
        "safety_level": "dangerous",
    }

    with pytest.raises(McpInvalidParamsError) as caught:
        await ca_mod._edit_op_handler(admin, arguments)

    assert "pull request" in str(caught.value)
    assert caught.value.data == {"error_code": "edit_tool_cannot_loosen"}
    assert await _waiting() == []
    assert await _effective(tenant_id) == ("dangerous", False)
    assert len(await _everything_stored_overrides()) == 1


@pytest.mark.asyncio
async def test_mcp_edit_tool_reports_an_unknown_risk_level_and_nothing_waits(
    embedding: AsyncMock,
) -> None:
    """MCP refuses a risk level it does not know, for a registered operation.

    No check is replaced: the call goes through ``tools/call`` with the
    tool's own input check. The refusal is invalid params, it names the
    field, and nothing waits. The same call with a known level waits.
    """
    from meho_backplane.mcp.handlers import handle_tools_call

    await _register_for_rest(embedding)
    admin = _operator(uuid.uuid4(), platform_admin=True, auth_time=int(time.time())).model_copy(
        update={"scopes": frozenset({MCP_ADMIN_SCOPE})}
    )
    arguments = {"connector_id": _TYPED_CONNECTOR, "op_id": "typedpets.pet.update"}

    def _call(level: str) -> dict[str, Any]:
        return {
            "name": "meho_connector_edit_op",
            "arguments": {**arguments, "safety_level": level},
        }

    with pytest.raises(McpInvalidParamsError) as caught:
        await handle_tools_call(admin, _call("nuclear"))
    message = str(caught.value)
    assert message.startswith("tools/call 'meho_connector_edit_op': arguments failed inputSchema")
    assert "safety_level" in message
    for level in ("safe", "caution", "dangerous", "destructive"):
        assert f'"{level}"' in message
    assert "nuclear" not in message
    assert "KeyError" not in message and "ValueError" not in message
    assert await _waiting() == []
    assert await _everything_stored_overrides() == []

    answer = await handle_tools_call(admin, _call("dangerous"))
    assert answer["isError"] is False
    assert '"status":"awaiting_approval"' in answer["content"][0]["text"]
    assert len(await _waiting()) == 1
    assert await _everything_stored_overrides() == []


# ---------------------------------------------------------------------------
# A reason that looks like a secret is refused on every way in
# ---------------------------------------------------------------------------


async def _everything_stored_overrides() -> list[OperationPolicyOverride]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(OperationPolicyOverride))).scalars())


async def _everything_stored() -> list[Any]:
    """The audit rows and the override rows, as text to search."""
    async with get_sessionmaker()() as session:
        audit = (await session.execute(select(AuditLog))).scalars().all()
        overrides = (await session.execute(select(OperationPolicyOverride))).scalars().all()
    return [[r.payload, r.path] for r in audit] + [vars(o) for o in overrides]


@pytest.mark.asyncio
async def test_the_service_refuses_an_edit_whose_reason_looks_like_a_secret(
    embedding: AsyncMock, meho_logs: MehoLogs
) -> None:
    key = made_up_key()
    tenant_id = uuid.uuid4()
    await _register_typed(embedding, requires_approval=True)
    admin = _operator(tenant_id, platform_admin=True, auth_time=_now())
    with meho_logs.caplog.at_level("DEBUG"), pytest.raises(OpPolicyEditError) as caught:
        await _turn_off(admin, reason=f"ticket {key}")
    assert caught.value.code == "reason_looks_like_secret"
    assert str(caught.value) == REASON_HOLDS_SECRET
    assert await _effective(tenant_id) == ("caution", True)
    assert_no_trace(key, str(caught.value), await _everything_stored(), meho_logs.text())

    # A plain reason is stored in the audit row.
    await _turn_off(admin, reason="ticket CHG-1234")
    assert await _effective(tenant_id) == ("caution", True)
    assert (await _last_edit_audit())["reason"] == "ticket CHG-1234"


@pytest.mark.asyncio
async def test_rest_edit_refuses_a_reason_that_looks_like_a_secret(
    embedding: AsyncMock, meho_logs: MehoLogs
) -> None:
    key = made_up_key()
    await _register_for_rest(embedding, requires_approval=True)
    fresh = {"platform_admin": True, "extra_claims": {"auth_time": int(time.time()) - 5}}
    with meho_logs.caplog.at_level("DEBUG"):
        response, report = _patch(fresh, {"requires_approval": False, "reason": key})
    assert response.status_code == 400, response.text
    assert REASON_HOLDS_SECRET in response.json()["detail"]
    assert report.json() == {"overrides": []}
    assert await _waiting() == []
    assert_no_trace(key, response.text, await _everything_stored(), meho_logs.text())

    plain, report = _patch(fresh, {"requires_approval": False, "reason": "ticket CHG-1234"})
    _assert_waits(plain)
    assert report.json() == {"overrides": []}
    (request,) = await _waiting()
    assert request.proposed_effect["preview"]["reason"] == "ticket CHG-1234"


@pytest.mark.asyncio
async def test_rest_enable_only_edit_refuses_a_reason_that_looks_like_a_secret(
    embedding: AsyncMock, meho_logs: MehoLogs
) -> None:
    key = made_up_key()
    await _register_typed(embedding)
    response, _ = _patch({"platform_admin": True}, {"is_enabled": False, "reason": key})
    assert response.status_code == 400, response.text
    assert REASON_HOLDS_SECRET in response.json()["detail"]
    assert (await _stored_row()).is_enabled is True
    assert_no_trace(key, response.text, await _everything_stored(), meho_logs.text())


@pytest.mark.asyncio
async def test_rest_remove_override_refuses_a_reason_that_looks_like_a_secret(
    embedding: AsyncMock, meho_logs: MehoLogs
) -> None:
    key = made_up_key()
    tenant_id = uuid.uuid4()
    await _register_for_rest(embedding)
    await ReviewService(_operator(tenant_id)).edit_op(
        _TYPED_CONNECTOR, "typedpets.pet.update", tenant_id=tenant_id, requires_approval=True
    )
    fresh = {"platform_admin": True, "extra_claims": {"auth_time": int(time.time()) - 5}}
    with meho_logs.caplog.at_level("DEBUG"):
        refused = _delete_override(
            fresh, override_tenant_id=tenant_id, reason=key, tenant_id=tenant_id
        )
    assert refused.status_code == 400, refused.text
    assert REASON_HOLDS_SECRET in refused.json()["detail"]
    assert await _effective(tenant_id) == ("destructive", True)
    assert await _waiting() == []
    assert_no_trace(key, refused.text, await _everything_stored(), meho_logs.text())

    asked = _delete_override(
        fresh, override_tenant_id=tenant_id, reason="ticket CHG-1234", tenant_id=tenant_id
    )
    _assert_waits(asked)
    (request,) = await _waiting()
    assert request.proposed_effect["preview"]["reason"] == "ticket CHG-1234"


@pytest.mark.asyncio
async def test_mcp_edit_tool_refuses_a_reason_that_looks_like_a_secret(
    embedding: AsyncMock, meho_logs: MehoLogs
) -> None:
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    key = made_up_key()
    await _register_for_rest(embedding, requires_approval=True)
    admin = _operator(uuid.uuid4(), platform_admin=True, auth_time=int(time.time()))
    args = {
        "connector_id": _TYPED_CONNECTOR,
        "op_id": "typedpets.pet.update",
        "tenant_id": None,
        "requires_approval": False,
        "reason": key,
    }
    with pytest.raises(McpInvalidParamsError) as caught:
        await ca_mod._edit_op_handler(admin, args)
    assert REASON_HOLDS_SECRET in str(caught.value)
    assert await _effective(uuid.uuid4()) == ("caution", True)
    assert_no_trace(key, str(caught.value), await _everything_stored(), meho_logs.text())

    # A permitted edit with a plain reason waits; its approval card holds the reason.
    plain = {**args, "requires_approval": None, "safety_level": "dangerous"}
    result = await ca_mod._edit_op_handler(admin, {**plain, "reason": "ticket CHG-1234"})
    assert result["status"] == "awaiting_approval"
    (request,) = await _waiting()
    assert request.proposed_effect["preview"]["reason"] == "ticket CHG-1234"
