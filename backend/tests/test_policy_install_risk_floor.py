# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The stricter of install and tenant, for the risk level and "always wait" of a policy file.

No call reads these entries: they are data. The checks of a file and of
an edit still compare install and tenant entries.

* :func:`~meho_backplane.policy.classification.classify`: an install risk
  level is a floor for every tenant; a tenant can raise it, not lower it.
  A tenant's own "always wait" holds under a more specific install entry
  with ``always_wait: false``.
* The policy file: a tenant entry that decides a lower risk level than a
  matching install entry is refused. The text names the install entry
  and the operation. A more specific tenant entry with the install's
  level or higher makes the wide entry fine. The REST import route
  refuses such a file too.
* A stored tenant entry with a lower level: the export marks only that
  part "Has no effect".
* A standing grant and a run approval clear a call when there is no
  install entry.
* The single edit, on REST and on the admin MCP tool: ``always_wait:
  false`` under an install wait is refused; a category edit is not
  refused.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.policy.apply import register_policy_apply_operation
from meho_backplane.connectors.policy.classify import register_policy_classify_operation
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    PermissionVerdict,
    RunApproval,
    ServicePrincipalGrant,
    TenantPolicy,
)
from meho_backplane.main import app
from meho_backplane.mcp.registry import get_tool
from meho_backplane.operations._audit import work_ref_var
from meho_backplane.operations._lookup import lookup_descriptor
from meho_backplane.operations._validate import policy_gate
from meho_backplane.operations.composite import enforce_subop_policy
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.policy.classification import (
    ClassificationEntry,
    OpCoordinates,
    Taxonomy,
    classify,
)
from meho_backplane.policy.service import build_plan, export_policy
from meho_backplane.policy.store import (
    NO_NEW_RISK_OR_WAIT,
    ClassificationEdit,
    set_classification,
)
from meho_backplane.policy.validate import KnownOp, check_document
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import (
    DEFAULT_TENANT_ID,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from ._vault_fakes import install_fake_vault

_TENANT = uuid.UUID(DEFAULT_TENANT_ID)
_FIX = {"product": "irfix", "version": "1.x", "impl_id": "irfix"}
_CONNECTOR = "irfix-1.x"
_STOP = "irfix.vm.stop"
_LIST = "irfix.vm.list"
_COORDS = OpCoordinates(_CONNECTOR, "vm", _STOP)
_TAX = Taxonomy(categories=("compute", "other"), default="other")
_SERVICE_SUB = "svc:install-floor"
_RUN = "run-install-floor"

_INSTALL_RISK = {"classifications": [{"match": {"op": _STOP}, "risk": "destructive"}]}
_TENANT_LOWER = {"classifications": [{"match": {"op": "irfix.vm.*"}, "risk": "caution"}]}
_RISK_REFUSAL = (
    "sets `risk: caution`, but `install:classifications[0]` sets `irfix.vm.stop` to "
    "`destructive` for the whole install, so `risk: caution` does not count for "
    "`irfix.vm.stop`. The entry still counts for the other operations it matches. Add a "
    "tenant entry for `irfix.vm.stop` of connector `irfix-1.x` with `risk: destructive` "
    "or higher, or leave "
    "`irfix.vm.stop` out of this entry's match."
)
_NARROW_RISK_REFUSAL = (
    "sets `risk: caution`, but `install:classifications[0]` sets `irfix.vm.stop` to "
    "`destructive` for the whole install, so `risk: caution` does not count for "
    "`irfix.vm.stop`. Set `risk: destructive` or higher in this entry; its other fields "
    "can stay."
)
_INSTALL_WAIT = {"classifications": [{"match": {"op": _STOP}, "always_wait": True}]}
_TENANT_UNDO = {"classifications": [{"match": {"op": "irfix.vm.*"}, "always_wait": False}]}


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _install(ref: str, **fields: Any) -> ClassificationEntry:
    return ClassificationEntry(ref=ref, scope="install", **fields)


def _tenant(ref: str, **fields: Any) -> ClassificationEntry:
    return ClassificationEntry(ref=ref, scope="tenant", **fields)


# ---------------------------------------------------------------------------
# classify()
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tenant_entry",
    [
        pytest.param(_tenant("t", op=_STOP, risk="safe"), id="same-rank"),
        pytest.param(_tenant("t", op="irfix.vm.st*", risk="caution"), id="pattern"),
        pytest.param(_tenant("t", connector=_CONNECTOR, risk="dangerous"), id="connector"),
    ],
)
def test_an_install_risk_level_is_a_floor(tenant_entry: ClassificationEntry) -> None:
    install = _install("i", connector="irfix-*", risk="destructive")
    assert classify(_COORDS, [install, tenant_entry], _TAX).risk == "destructive"


def test_a_tenant_can_raise_the_install_level() -> None:
    entries = [
        _install("i", op=_STOP, risk="caution"),
        _tenant("t", connector=_CONNECTOR, risk="dangerous"),
    ]
    assert classify(_COORDS, entries, _TAX).risk == "dangerous"


def test_the_installs_own_more_specific_level_decides_the_floor() -> None:
    entries = [
        _install("broad", connector="irfix-*", risk="destructive"),
        _install("narrow", op=_STOP, risk="caution"),
        _tenant("t", op=_STOP, risk="safe"),
    ]
    assert classify(_COORDS, entries, _TAX).risk == "caution"


def test_a_tenant_can_lower_its_own_level() -> None:
    entries = [
        _tenant("broad", connector=_CONNECTOR, risk="destructive"),
        _tenant("narrow", op=_STOP, risk="caution"),
    ]
    assert classify(_COORDS, entries, _TAX).risk == "caution"


def test_a_tenant_wait_holds_under_a_more_specific_install_false() -> None:
    entries = [
        _install("i", op=_STOP, always_wait=False),
        _tenant("t", connector=_CONNECTOR, always_wait=True),
    ]
    assert classify(_COORDS, entries, _TAX).always_wait is True


def test_a_tenant_can_end_its_own_wait() -> None:
    entries = [
        _tenant("broad", connector=_CONNECTOR, always_wait=True),
        _tenant("narrow", op=_STOP, always_wait=False),
    ]
    assert classify(_COORDS, entries, _TAX).always_wait is False


# ---------------------------------------------------------------------------
# The policy file
# ---------------------------------------------------------------------------


def _op(op_id: str) -> KnownOp:
    return KnownOp(
        coords=OpCoordinates(_CONNECTOR, "vm", op_id),
        safety_level="safe",
        shows_secret=False,
        caller_address=False,
    )


_OPS = [_op(_LIST), _op(_STOP)]


def test_a_tenant_file_with_a_lower_level_is_refused() -> None:
    mistakes = check_document(
        _TENANT_LOWER, scope="tenant", install_document=_INSTALL_RISK, ops=_OPS
    )
    assert mistakes == [f"`classifications[0]` {_RISK_REFUSAL}"]


def test_a_tenant_entry_for_the_one_operation_gets_the_narrow_text() -> None:
    tenant = {"classifications": [{"match": {"op": _STOP}, "risk": "caution"}]}
    mistakes = check_document(tenant, scope="tenant", install_document=_INSTALL_RISK, ops=_OPS)
    assert mistakes == [f"`classifications[0]` {_NARROW_RISK_REFUSAL}"]


@pytest.mark.parametrize("level", ["destructive", "dangerous"])
def test_a_more_specific_tenant_entry_makes_the_wide_entry_fine(level: str) -> None:
    """``dangerous`` is below the install level: then the narrow entry is refused, not the wide."""
    tenant = {
        "classifications": [
            {"match": {"connector": _CONNECTOR}, "risk": "caution"},
            {"match": {"op": _STOP}, "risk": level},
        ]
    }
    mistakes = check_document(tenant, scope="tenant", install_document=_INSTALL_RISK, ops=_OPS)
    if level == "destructive":
        assert mistakes == []
    else:
        assert len(mistakes) == 1
        assert mistakes[0].startswith("`classifications[1]` sets `risk: dangerous`")


def test_an_entry_that_lowers_the_level_and_ends_the_wait_gets_two_mistakes() -> None:
    install = {
        "classifications": [{"match": {"op": _STOP}, "risk": "destructive", "always_wait": True}]
    }
    tenant = {
        "classifications": [
            {"match": {"op": "irfix.vm.*"}, "risk": "caution", "always_wait": False}
        ]
    }
    mistakes = check_document(tenant, scope="tenant", install_document=install, ops=_OPS)
    assert len(mistakes) == 2
    assert "always_wait: false" in mistakes[0]
    assert "risk: caution" in mistakes[1]


@pytest.mark.parametrize(
    "document",
    [
        pytest.param(
            {"classifications": [{"match": {"op": _STOP}, "risk": "destructive"}]}, id="same-level"
        ),
        pytest.param(
            {"classifications": [{"match": {"op": _LIST}, "risk": "caution"}]},
            id="where-the-install-sets-no-level",
        ),
    ],
)
def test_a_tenant_file_with_the_same_level_or_another_operation_is_fine(
    document: dict[str, Any],
) -> None:
    assert check_document(document, scope="tenant", install_document=_INSTALL_RISK, ops=_OPS) == []


def test_the_installs_own_lower_level_is_the_floor_for_the_file() -> None:
    install = {
        "classifications": [
            {"match": {"connector": "irfix-*"}, "risk": "destructive"},
            {"match": {"op": _STOP}, "risk": "caution"},
        ]
    }
    tenant = {"classifications": [{"match": {"op": _STOP}, "risk": "caution"}]}
    assert check_document(tenant, scope="tenant", install_document=install, ops=[_op(_STOP)]) == []


def test_the_install_file_itself_is_not_checked_against_itself() -> None:
    assert check_document(_INSTALL_RISK, scope="install", install_document=None, ops=_OPS) == []


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------


@pytest.fixture
def embedding() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.25] * 384
    service.encode.return_value = [[0.25] * 384]
    service.dimension = 384
    return service


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {}


@pytest.fixture
async def ops(embedding: AsyncMock) -> None:
    """Two ``caution`` operations: a service call waits unless a grant clears it."""
    for op_id in (_LIST, _STOP):
        await register_typed_operation(
            **_FIX,
            op_id=op_id,
            handler=_handler,
            summary="Fixture operation.",
            description="Fixture operation.",
            parameter_schema={"type": "object", "properties": {}},
            group_key="vm",
            when_to_use="Fixture group.",
            safety_level="caution",
            embedding_service=embedding,
        )
    await register_policy_classify_operation(embedding_service=embedding)


async def _store(tenant_id: uuid.UUID | None, document: dict[str, Any]) -> None:
    async with get_sessionmaker()() as session:
        session.add(TenantPolicy(tenant_id=tenant_id, document=document, set_by_sub="fixture"))
        await session.commit()


def _admin(tenant_id: uuid.UUID = _TENANT) -> Operator:
    return Operator(
        sub="admin-a",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        raw_jwt="header.payload.signature",
    )


@pytest.mark.asyncio
@pytest.mark.usefixtures("ops")
async def test_the_export_marks_only_the_part_that_has_no_effect() -> None:
    await _store(None, _INSTALL_RISK)
    await _store(
        _TENANT,
        {
            "classifications": [
                {"match": {"op": "irfix.vm.*"}, "category": "compute", "risk": "caution"},
            ]
        },
    )
    async with get_sessionmaker()() as session:
        text = await export_policy(session, scope="tenant", tenant_id=_TENANT)
        plan = await build_plan(session, scope="tenant", tenant_id=_TENANT, content=text.encode())
    assert text == (
        "policy: v1\n"
        "classifications:\n"
        f"# Has no effect: `classifications[0]` {_RISK_REFUSAL}\n"
        "- match:\n"
        "    op: irfix.vm.*\n"
        "  category: compute\n"
        "  risk: caution\n"
    )
    assert plan.mistakes == [f"`classifications[0]` {_RISK_REFUSAL}"]


# ---------------------------------------------------------------------------
# The REST import route
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_rest_import_refuses_a_lower_level(
    embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_fake_vault(monkeypatch)
    await register_policy_apply_operation(embedding_service=embedding)
    for op_id in (_LIST, _STOP):
        await register_typed_operation(
            **_FIX,
            op_id=op_id,
            handler=_handler,
            summary="Fixture operation.",
            description="Fixture operation.",
            parameter_schema={"type": "object", "properties": {}},
            group_key="vm",
            when_to_use="Fixture group.",
            embedding_service=embedding,
        )
    await _store(None, _INSTALL_RISK)
    key = make_rsa_keypair("kid-install-risk-floor")
    token = mint_token(
        key, sub="admin-a", tenant_id=str(_TENANT), tenant_role=TenantRole.TENANT_ADMIN.value
    )
    content = "policy: v1\nclassifications:\n  - {match: {op: irfix.vm.*}, risk: caution}\n"
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = TestClient(app).post(
            "/api/v1/policy/import",
            content=content.encode(),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/yaml"},
        )
    assert resp.status_code == 422, resp.text
    mistakes = resp.json()["mistakes"]
    assert f"`classifications[0]` {_RISK_REFUSAL}" in mistakes
    assert f"`classifications[0]`: {NO_NEW_RISK_OR_WAIT}" in mistakes
    async with get_sessionmaker()() as session:
        assert list((await session.execute(select(ApprovalRequest))).scalars()) == []


# ---------------------------------------------------------------------------
# Standing grant and run approval
# ---------------------------------------------------------------------------


def _service() -> Operator:
    return Operator(
        sub=_SERVICE_SUB,
        raw_jwt="header.payload.signature",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.SERVICE,
    )


async def _seed_grant_and_run_approval() -> None:
    now = datetime.now(UTC)
    async with get_sessionmaker()() as session:
        session.add(
            ServicePrincipalGrant(
                id=uuid.uuid4(),
                tenant_id=_TENANT,
                principal_sub=_SERVICE_SUB,
                op_id=_STOP,
                connector_id=_CONNECTOR,
                target_id=None,
                reason="fixture: standing grant",
                created_by_sub="fixture-admin",
            )
        )
        session.add(
            RunApproval(
                id=uuid.uuid4(),
                tenant_id=_TENANT,
                principal_sub=_SERVICE_SUB,
                work_ref=_RUN,
                entries=[{"connector_id": _CONNECTOR, "op_id": _STOP}],
                reason="fixture: run approval",
                requested_at=now,
                expires_at=now + timedelta(hours=1),
                approved_at=now,
                approved_by_sub="person-approver",
                approver_role="Platform Admin",
                approver_relation="any_agent",
            )
        )
        await session.commit()


async def _gate() -> PermissionVerdict:
    descriptor = await lookup_descriptor(tenant_id=_TENANT, op_id=_STOP, **_FIX)
    assert descriptor is not None
    verdict, _reason = await policy_gate(
        operator=_service(), descriptor=descriptor, target=None, connector_id=_CONNECTOR
    )
    return verdict


async def _step_status() -> str | None:
    token = work_ref_var.set(_RUN)
    try:
        result = await enforce_subop_policy(
            operator=_service(),
            connector_id=_CONNECTOR,
            op_id=_STOP,
            safety_level="caution",
            requires_approval=False,
            target=None,
            params={"vm": "fixture"},
        )
    finally:
        work_ref_var.reset(token)
    return None if result is None else result.status


@pytest.mark.asyncio
@pytest.mark.usefixtures("ops")
async def test_the_grant_and_run_approval_clear_the_call_without_an_install_policy() -> None:
    """The control case: the same grant and run approval, and no install entry."""
    await _store(_TENANT, _TENANT_UNDO)
    await _seed_grant_and_run_approval()
    assert await _gate() is PermissionVerdict.AUTO_EXECUTE
    assert await _step_status() is None


# ---------------------------------------------------------------------------
# The single edit and the admin MCP tool
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("ops")
async def test_the_rest_single_edit_refuses_ending_an_install_wait(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_fake_vault(monkeypatch)
    await _store(None, _INSTALL_WAIT)
    key = make_rsa_keypair("kid-install-wait-edit")
    token = mint_token(
        key, sub="admin-a", tenant_id=str(_TENANT), tenant_role=TenantRole.TENANT_ADMIN.value
    )
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = TestClient(app).post(
            "/api/v1/policy/classification",
            json={"match": {"op": "irfix.vm.*"}, "always_wait": False},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert resp.status_code == 400, resp.text
    detail = resp.json()["detail"]
    assert detail.startswith("classification_refused: This edit sets `always_wait: false`")
    assert "`install:classifications[0]`" in detail
    assert detail.endswith("Do not send `always_wait: false`.")
    async with get_sessionmaker()() as session:
        assert list((await session.execute(select(ApprovalRequest))).scalars()) == []
        stored = list((await session.execute(select(TenantPolicy))).scalars())
    assert [row.tenant_id for row in stored] == [None]


@pytest.mark.asyncio
@pytest.mark.usefixtures("ops")
async def test_a_category_edit_on_a_stored_lower_level_is_not_refused() -> None:
    """Only a part an edit sets is checked."""
    await _store(None, _INSTALL_RISK)
    await _store(_TENANT, _TENANT_LOWER)
    edit = ClassificationEdit(
        match={"op": "irfix.vm.*"}, category="compute", labels=None, always_wait=None
    )
    async with get_sessionmaker()() as session, session.begin():
        await set_classification(session, tenant_id=_TENANT, set_by_sub="a", edit=edit)


@pytest.mark.asyncio
@pytest.mark.usefixtures("ops")
async def test_the_admin_mcp_tool_asks_for_a_category_under_an_install_floor() -> None:
    await _store(
        None, {"classifications": [{**_INSTALL_RISK["classifications"][0], "always_wait": True}]}
    )
    found = get_tool("meho_connector_edit_op")
    assert found is not None
    _, handler = found
    result = await handler(
        _admin(), {"connector_id": _CONNECTOR, "op_id": _STOP, "category": "compute"}
    )
    assert result["status"] == "awaiting_approval", result
    assert result["approval_request_id"]
