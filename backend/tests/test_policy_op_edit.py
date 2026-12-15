# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A risk level / approval edit with a token waits for an Admin's click.

* A PATCH that sets ``safety_level`` or ``requires_approval`` and the
  DELETE of an override answer ``202`` and write nothing. After a click in
  the web console (``POST /ui/approvals/{id}/approve`` after a fresh
  console sign-in) the edit runs, when the card built again at the click
  equals the stored card; else nothing is written.
* Only a platform admin approves an edit that turns approval off.
* An agent login, a service login and a hosted agent run are refused
  before anything waits; an Operator is refused by the role, as today.
* An agent, a service login and a runner never approve.
* On a default install the edit waits in the same way, and nothing is
  written before the click.

Drives the production ``meho_backplane.main:app``. DB is the autouse
per-test SQLite + ``alembic upgrade head``.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.approval_sign_in import ApprovalAuth
from meho_backplane.auth.approval_sign_in import test_mode_robot_auth as robot_auth
from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.policy.op_edit import (
    EDIT_NEEDS_PERSON,
    OTHER_TENANT_REFUSAL,
    POLICY_CHANGED_REFUSAL,
    POLICY_OP_EDIT_OP_ID,
    POLICY_OP_REMOVE_OVERRIDE_OP_ID,
    PolicyEditAskRefused,
    register_policy_op_edit_operations,
    request_policy_edit,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    AuditLog,
    EndpointDescriptor,
    OperationPolicyOverride,
)
from meho_backplane.mcp.server import McpInvalidParamsError
from meho_backplane.mcp.tools.connector_admin import _edit_op_handler
from meho_backplane.operations._preview import AGENT_REQUESTER_RECORD_KEY, REQUESTER_RECORD_KEY
from meho_backplane.operations.approval_queue import (
    ApprovalSignInTooOldError,
    UnauthorizedApprovalError,
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.ingest import ReviewService
from meho_backplane.operations.typed_register import (
    clear_typed_op_snapshot,
    operation_catalog_write,
    register_typed_operation,
)
from meho_backplane.policy.fixed_rules import fixed_rule_for
from meho_backplane.settings import get_settings
from tests._switches_off import same_call_reuse_off  # noqa: F401 — pytest-discovered fixture

from . import _install_limits_helpers as h
from ._install_limits_helpers import (
    client_fixture,  # noqa: F401
    embedding_fixture,  # noqa: F401
    switch_on_fixture,  # noqa: F401
)
from ._oidc_jwt_helpers import make_rsa_keypair, mock_discovery_and_jwks, public_jwks
from ._secret_reason import assert_no_trace, made_up_key
from ._targets_helpers import (
    _empty_connector_registry,  # noqa: F401
    _isolated_jwks_cache,  # noqa: F401
    _settings_env,  # noqa: F401
)
from .conftest import MehoLogs

_CONNECTOR = "opedit-1.x"
_RESTART = "opedit.vm.restart"  # caution, no approval in code
_STOP = "opedit.vm.stop"  # dangerous, approval in code
_OFF = {"requires_approval": False, "reason": "read-only in practice"}
_TENANT_B = uuid.UUID("00000000-0000-4000-8000-00000000000b")


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"ran": True}


async def _setup(embedding: AsyncMock) -> None:
    await register_policy_op_edit_operations(embedding_service=embedding)
    for op_id, level, approval in ((_RESTART, "caution", False), (_STOP, "dangerous", True)):
        await register_typed_operation(
            product="opedit",
            version="1.x",
            impl_id="opedit",
            op_id=op_id,
            handler=_handler,
            summary="Fixture operation.",
            description="Fixture operation.",
            parameter_schema={"type": "object", "properties": {}},
            group_key="vm",
            when_to_use="Fixture group.",
            safety_level=level,
            requires_approval=approval,
            embedding_service=embedding,
        )


def _token(key: Any, *, sub: str = "admin-a", platform_admin: bool = False, **claims: Any) -> str:
    return h.token(key, sub=sub, platform_admin=platform_admin, **claims)


def _fresh() -> dict[str, Any]:
    return {"extra_claims": {"auth_time": int(time.time())}}


def _patch(client: TestClient, bearer: str, op_id: str, body: dict[str, Any]) -> Any:
    return client.patch(
        f"/api/v1/connectors/{_CONNECTOR}/operations/{op_id}",
        json=body,
        headers={"Authorization": f"Bearer {bearer}"},
    )


def _delete(client: TestClient, bearer: str, op_id: str, **params: str) -> Any:
    return client.delete(
        f"/api/v1/connectors/{_CONNECTOR}/operation-overrides/{op_id}",
        params=params,
        headers={"Authorization": f"Bearer {bearer}"},
    )


async def _overrides(op_id: str) -> list[OperationPolicyOverride]:
    async with get_sessionmaker()() as session:
        rows = await session.execute(
            select(OperationPolicyOverride).where(OperationPolicyOverride.op_id == op_id)
        )
        return list(rows.scalars())


async def _description(op_id: str) -> str | None:
    async with get_sessionmaker()() as session:
        row = (
            await session.execute(
                select(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id)
            )
        ).scalar_one()
    return row.custom_description


async def _raise_now(operator: Operator, op_id: str, level: str) -> None:
    """Write a risk level override at once, as the service does today."""
    await ReviewService(operator).edit_op(
        _CONNECTOR,
        op_id,
        tenant_id=operator.tenant_id,
        safety_level=level,  # type: ignore[arg-type]
    )


def _person_in(tenant_id: uuid.UUID, sub: str, *, platform_admin: bool) -> Operator:
    """A person with a token (no web session) who acts in *tenant_id*."""
    return Operator(
        sub=sub,
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        platform_admin=platform_admin,
        raw_jwt="header.payload.signature",
        acr="1",
        auth_time=int(time.time()),
    )


async def _install_approval_off(op_id: str) -> None:
    """A platform admin turns approval off for the whole install, at once."""
    await ReviewService(h.person("platform-c")).edit_op(_CONNECTOR, op_id, tenant_id=None, **_OFF)


async def _tenant_copy(op_id: str, **facts: Any) -> None:
    """Give the tenant its own copy of the built-in row of *op_id*, with *facts* changed."""
    async with get_sessionmaker()() as session, session.begin():
        built_in = (
            await session.execute(
                select(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id)
            )
        ).scalar_one()
        columns = {
            attr.key: getattr(built_in, attr.key)
            for attr in EndpointDescriptor.__mapper__.column_attrs
            if attr.key not in {"id", "tenant_id"}
        }
        session.add(EndpointDescriptor(**{**columns, **facts}, tenant_id=h.TENANT))


async def _drop_tenant_copy(op_id: str) -> None:
    async with get_sessionmaker()() as session, session.begin():
        copy = (
            await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.op_id == op_id, EndpointDescriptor.tenant_id == h.TENANT
                )
            )
        ).scalar_one()
        await session.delete(copy)


async def _enabled_rows(op_id: str) -> list[tuple[uuid.UUID | None, bool]]:
    async with get_sessionmaker()() as session:
        rows = await session.execute(
            select(EndpointDescriptor.tenant_id, EndpointDescriptor.is_enabled).where(
                EndpointDescriptor.op_id == op_id
            )
        )
        return [(tenant_id, enabled) for tenant_id, enabled in rows.all()]


def _refused_as_changed(request: Any) -> None:
    assert POLICY_CHANGED_REFUSAL in json.dumps(request.resume_result)


def _waits(response: Any) -> uuid.UUID:
    assert response.status_code == 202, response.text
    body = response.json()
    assert set(body) == {
        "status",
        "approval_request_id",
        "message",
        "matched_operations",
        "changed_operations",
    }
    assert body["status"] == "awaiting_approval"
    assert (body["matched_operations"], body["changed_operations"]) == (1, 0)
    return uuid.UUID(body["approval_request_id"])


# ---------------------------------------------------------------------------
# A token asks, an Admin clicks
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_tenant_admins_raise_with_a_token_waits_then_runs_after_a_click(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-raise")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        asked = _patch(client, _token(key), _RESTART, {"safety_level": "dangerous"})
        request_id = _waits(asked)
        assert asked.json()["message"].endswith("An Admin approves it in the web console.")
        assert await _overrides(_RESTART) == []
        (request,) = await h.requests()
        assert request.rights_change is True
        card = request.proposed_effect["preview"]
        assert card["scope"] == "tenant"
        assert card["ends_approval"] is False
        assert card["changes"] == {
            "safety_level": {"old": "caution", "new": "dangerous"},
            "requires_approval": {"old": False, "new": False},
        }
        assert card["row_tenant_id"] is None

        clicked = await h.console_approve(
            client, key, request_id, sub="admin-b", platform_admin=False
        )
        assert clicked.status_code == 200, clicked.text
    (override,) = await _overrides(_RESTART)
    assert (override.tenant_id, override.safety_level) == (h.TENANT, "dangerous")
    (run_row,) = await h.audit_rows("DISPATCH", POLICY_OP_EDIT_OP_ID)
    assert run_row.operator_sub == "admin-b"
    async with get_sessionmaker()() as session:
        descriptor = (
            await session.execute(
                select(EndpointDescriptor).where(EndpointDescriptor.op_id == POLICY_OP_EDIT_OP_ID)
            )
        ).scalar_one()
    assert fixed_rule_for(descriptor, h.person("admin-a", web=False)) == "policy_change_waits"


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_platform_admins_click_keeps_a_tenant_admins_raise_in_the_tenant(
    client: TestClient, embedding: AsyncMock
) -> None:
    """The override goes to the scope on the card, not to the approver's scope."""
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-scope")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        request_id = _waits(_patch(client, _token(key), _RESTART, {"safety_level": "dangerous"}))
        clicked = await h.console_approve(client, key, request_id, sub="platform-b")
        assert clicked.status_code == 200, clicked.text
    (override,) = await _overrides(_RESTART)
    assert (override.tenant_id, override.safety_level) == (h.TENANT, "dangerous")


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_platform_admins_install_raise_needs_a_platform_admins_click(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-install")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = _token(key, sub="platform-a", platform_admin=True)
        request_id = _waits(_patch(client, bearer, _RESTART, {"safety_level": "dangerous"}))
        (request,) = await h.requests()
        assert request.proposed_effect["preview"]["scope"] == "install"
        refused = await h.console_approve(
            client, key, request_id, sub="admin-b", platform_admin=False
        )
        assert "Only a platform admin may approve it." in refused.text
        assert await _overrides(_RESTART) == []
        clicked = await h.console_approve(client, key, request_id, sub="platform-b")
        assert clicked.status_code == 200, clicked.text
    (override,) = await _overrides(_RESTART)
    assert (override.tenant_id, override.safety_level) == (None, "dangerous")


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_raise_from_the_mcp_tool_waits_and_a_looser_edit_is_refused(
    embedding: AsyncMock,
) -> None:
    await _setup(embedding)
    person = h.person("admin-a", platform_admin=False, web=False)
    answer = await _edit_op_handler(
        person, {"connector_id": _CONNECTOR, "op_id": _RESTART, "safety_level": "dangerous"}
    )
    assert answer["status"] == "awaiting_approval"
    assert answer["approval_request_id"]
    assert await _overrides(_RESTART) == []
    with pytest.raises(McpInvalidParamsError, match="can only make an operation stricter"):
        await _edit_op_handler(
            person, {"connector_id": _CONNECTOR, "op_id": _STOP, "requires_approval": False}
        )
    with pytest.raises(McpInvalidParamsError, match="policy_edit_mixed_clear"):
        await _edit_op_handler(
            person,
            {
                "connector_id": _CONNECTOR,
                "op_id": _RESTART,
                "safety_level": "destructive",
                "custom_description": None,
            },
        )
    assert len(await h.requests()) == 1


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_platform_admins_approval_off_from_the_cli_waits_for_a_platform_admin(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-off")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = _token(key, sub="platform-a", platform_admin=True, **_fresh())
        asked = _patch(client, bearer, _STOP, _OFF)
        request_id = _waits(asked)
        assert asked.json()["message"].endswith("A platform admin approves it in the web console.")
        assert await _overrides(_STOP) == []
        (request,) = await h.requests()
        # The edit stores no "approval off", so the card says that approval stays.
        assert request.proposed_effect["preview"]["ends_approval"] is False

        clicked = await h.console_approve(client, key, request_id, sub="platform-b")
        assert clicked.status_code == 200, clicked.text
    assert await _overrides(_STOP) == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_tenant_admins_approve_of_approval_off_is_refused(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-off-tenant")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = _token(key, sub="platform-a", platform_admin=True, **_fresh())
        request_id = _waits(_patch(client, bearer, _STOP, _OFF))
        clicked = await h.console_approve(
            client, key, request_id, sub="admin-b", platform_admin=False
        )
    assert "Only a platform admin may approve it." in clicked.text
    assert [r.id for r in await h.pending_requests()] == [request_id]
    assert await _overrides(_STOP) == []
    with pytest.raises(UnauthorizedApprovalError, match="Only a platform admin"):
        await h.approve(request_id, h.person("admin-b", platform_admin=False))
    assert await _overrides(_STOP) == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_removal_with_a_token_waits_then_the_override_is_gone(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    await _raise_now(h.person("admin-a", platform_admin=False), _RESTART, "dangerous")
    key = make_rsa_keypair("kid-opedit-remove")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        asked = _delete(client, _token(key), _RESTART, tenant_id=str(h.TENANT))
        request_id = _waits(asked)
        assert len(await _overrides(_RESTART)) == 1
        (request,) = await h.requests()
        assert request.proposed_effect["preview"]["override_removed"] is True
        clicked = await h.console_approve(
            client, key, request_id, sub="admin-b", platform_admin=False
        )
        assert clicked.status_code == 200, clicked.text
    assert await _overrides(_RESTART) == []
    (run_row,) = await h.audit_rows("DISPATCH", POLICY_OP_REMOVE_OVERRIDE_OP_ID)
    assert run_row.operator_sub == "admin-b"


# ---------------------------------------------------------------------------
# Taking back a raise: the ask waits, the click needs a recent sign-in
# ---------------------------------------------------------------------------

#: The sign-in of a token: two hours old, no sign-in time, just now.
_ASK_SIGN_INS = pytest.mark.parametrize(
    "sign_in",
    [
        {"extra_claims": {"auth_time": int(time.time()) - 7200}},
        {},
        {"extra_claims": {"auth_time": int(time.time())}},
    ],
    ids=["two-hours-old", "no-sign-in-time", "fresh"],
)


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
@_ASK_SIGN_INS
async def test_taking_back_a_raise_over_rest_waits_whatever_the_sign_in(
    client: TestClient, embedding: AsyncMock, sign_in: dict[str, Any]
) -> None:
    """The ask checks no sign-in: the change and the removal both wait, and nothing changes."""
    await _setup(embedding)
    await _raise_now(h.person("admin-a", platform_admin=False), _RESTART, "dangerous")
    key = make_rsa_keypair("kid-opedit-take-back")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = _token(key, **sign_in)
        _waits(_patch(client, bearer, _RESTART, {"safety_level": "caution"}))
        _waits(_delete(client, bearer, _RESTART, tenant_id=str(h.TENANT)))
    (override,) = await _overrides(_RESTART)
    assert override.safety_level == "dangerous"


async def _ask_removal_of_a_raise(client: TestClient, key: Any) -> uuid.UUID:
    """A tenant admin's raise to dangerous, and a removal of it that waits."""
    await _raise_now(h.person("admin-a", platform_admin=False), _RESTART, "dangerous")
    return _waits(_delete(client, _token(key), _RESTART, tenant_id=str(h.TENANT)))


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_click_from_an_old_console_session_on_a_lowering_runs_nothing(
    client: TestClient, embedding: AsyncMock
) -> None:
    """The removal lowers the level: the Approve click needs a recent sign-in first."""
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-old-click")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        request_id = await _ask_removal_of_a_raise(client, key)
        old = await h.console_approve(
            client, key, request_id, sub="admin-b", platform_admin=False, signed_in_ago=7200
        )
        assert [r.id for r in await h.pending_requests()] == [request_id], old.text
        assert len(await _overrides(_RESTART)) == 1

        fresh = await h.console_approve(
            client, key, request_id, sub="admin-b", platform_admin=False
        )
        assert fresh.status_code == 200, fresh.text
    assert await _overrides(_RESTART) == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_the_approved_run_reads_the_sign_in_of_the_person_who_clicked(
    client: TestClient, embedding: AsyncMock
) -> None:
    """A run with an old sign-in of the clicker writes nothing and says why, not "changed"."""
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-old-run")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        request_id = await _ask_removal_of_a_raise(client, key)
    two_hours_ago = int(time.time()) - 7200
    clicker = h.person("admin-b", platform_admin=False).model_copy(
        update={"auth_time": two_hours_ago}
    )

    await h.approve(request_id, clicker)

    (request,) = [r for r in await h.requests() if r.id == request_id]
    said = json.dumps(request.resume_result)
    assert "needs a person who signed in just now" in said
    assert POLICY_CHANGED_REFUSAL not in said
    assert len(await _overrides(_RESTART)) == 1


def _two_hours_ago(operator: Operator) -> Operator:
    return operator.model_copy(update={"auth_time": int(time.time()) - 7200})


async def _approve_is_refused_for_an_old_sign_in(
    request_id: uuid.UUID, approver: Operator, proof: ApprovalAuth
) -> None:
    """The approve with *proof* is refused, and the request stays pending."""
    async with get_sessionmaker()() as session:
        with pytest.raises(ApprovalSignInTooOldError):
            await approve_request(session, request_id, operator=approver, approval_auth=proof)
        await session.rollback()
    assert [r.id for r in await h.pending_requests()] == [request_id]


def _old_session_proof() -> ApprovalAuth:
    return ApprovalAuth(channel="web", method="session", auth_time=int(time.time()) - 7200)


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_removal_that_lowers_only_a_tenant_copy_waits_for_a_recent_sign_in(
    client: TestClient, embedding: AsyncMock
) -> None:
    """The card shows no lower level for the install; the approve still asks for the sign-in."""
    await _setup(embedding)
    await _tenant_copy(_STOP, safety_level="caution", requires_approval=False)
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            OperationPolicyOverride(
                tenant_id=None,
                product="opedit",
                version="1.x",
                impl_id="opedit",
                op_id=_STOP,
                safety_level="dangerous",
                set_by_sub="fixture",
            )
        )
    key = make_rsa_keypair("kid-opedit-copy-lowered")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = _token(key, sub="platform-a", platform_admin=True)
        request_id = _waits(_delete(client, bearer, _STOP))
    approver = h.person("platform-b")

    await _approve_is_refused_for_an_old_sign_in(
        request_id, _two_hours_ago(approver), _old_session_proof()
    )
    assert len(await _overrides(_STOP)) == 1

    await h.approve(request_id, approver)
    assert await _overrides(_STOP) == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_card_without_the_sign_in_answer_waits_for_a_recent_sign_in(
    client: TestClient, embedding: AsyncMock
) -> None:
    """A stored card of a policy edit with no ``needs_fresh_sign_in`` asks for the sign-in.

    The edit is a raise, whose own card says no fresh sign-in is needed.
    With the field gone from the stored card, the approve asks for it. The
    approve with a fresh sign-in goes on; the run builds the card again,
    with the field, so it differs from the stored one and writes nothing.
    """
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-card-without-answer")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        request_id = _waits(_patch(client, _token(key), _RESTART, {"safety_level": "dangerous"}))
    async with get_sessionmaker()() as session, session.begin():
        request = await session.get(ApprovalRequest, request_id)
        assert request is not None
        effect = dict(request.proposed_effect)
        preview = dict(effect["preview"])
        answer = preview.pop("needs_fresh_sign_in")
        assert answer is False
        request.proposed_effect = {**effect, "preview": preview}
    approver = h.person("admin-b", platform_admin=False)

    await _approve_is_refused_for_an_old_sign_in(
        request_id, _two_hours_ago(approver), _old_session_proof()
    )
    assert await _overrides(_RESTART) == []

    await h.approve(request_id, approver)
    assert await h.pending_requests() == []
    (request,) = await h.requests()
    _refused_as_changed(request)
    assert await _overrides(_RESTART) == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_approval_off_that_the_code_keeps_on_waits_for_a_recent_sign_in(
    client: TestClient, embedding: AsyncMock
) -> None:
    """Approval stays on through the code, so the card ends nothing; the approve still asks."""
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-off-kept")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = _token(key, sub="platform-a", platform_admin=True, **_fresh())
        request_id = _waits(_patch(client, bearer, _STOP, _OFF))
    approver = h.person("platform-b")

    await _approve_is_refused_for_an_old_sign_in(
        request_id, _two_hours_ago(approver), _old_session_proof()
    )

    await h.approve(request_id, approver)
    assert await h.pending_requests() == []
    (run_row,) = await h.audit_rows("DISPATCH", POLICY_OP_EDIT_OP_ID)
    assert run_row.operator_sub == "platform-b"
    assert run_row.status_code == 200


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_the_test_mode_robot_approving_its_own_lowering_needs_a_recent_sign_in(
    client: TestClient, embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test mode lifts the sign-in for the robot's own change of rights, not for a lowering."""
    monkeypatch.setenv("YOLO_MODE", "true")
    monkeypatch.setenv("YOLO_MODE_ROBOT_SUB", "robot-a")
    get_settings.cache_clear()
    await _setup(embedding)
    await _raise_now(h.person("admin-a", platform_admin=False), _RESTART, "dangerous")
    key = make_rsa_keypair("kid-opedit-robot")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = _token(key, sub="robot-a")
        request_id = _waits(_delete(client, bearer, _RESTART, tenant_id=str(h.TENANT)))
    robot = h.person("robot-a", platform_admin=False)

    old = _two_hours_ago(robot)
    await _approve_is_refused_for_an_old_sign_in(request_id, old, robot_auth(old))
    assert len(await _overrides(_RESTART)) == 1

    # A session the robot signed in to just now approves, and the edit runs.
    async with get_sessionmaker()() as session:
        request = await approve_request(
            session, request_id, operator=robot, approval_auth=robot_auth(robot)
        )
        await session.commit()
    await resume_dispatch_after_approval(operator=robot, request=request)
    assert await _overrides(_RESTART) == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_rest_approve_of_a_lowering_is_refused_whatever_the_sign_in(
    client: TestClient, embedding: AsyncMock
) -> None:
    """A policy edit is a change of rights: only the web console approves it, at any sign-in age."""
    await _setup(embedding)
    await _raise_now(h.person("admin-a", platform_admin=False), _RESTART, "dangerous")
    key = make_rsa_keypair("kid-opedit-rest-approve")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        request_id = _waits(_delete(client, _token(key), _RESTART, tenant_id=str(h.TENANT)))
        (request,) = await h.requests()
        for auth_time in (int(time.time()) - 7200, int(time.time())):
            bearer = _token(
                key, sub="admin-b", fresh_sign_in=True, extra_claims={"auth_time": auth_time}
            )
            refused = client.post(
                f"/api/v1/approvals/{request_id}/approve",
                json={"params": request.params},
                headers={"Authorization": f"Bearer {bearer}"},
            )
            assert refused.status_code == 403, refused.text
            assert refused.json()["detail"].startswith("rights_change_required")
    assert [r.id for r in await h.pending_requests()] == [request_id]
    assert len(await _overrides(_RESTART)) == 1


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_click_from_an_old_session_on_an_edit_that_ends_approval_runs_nothing(
    client: TestClient, embedding: AsyncMock
) -> None:
    """The card ends approval: the Approve click needs a recent sign-in first."""
    await _setup(embedding)
    await ReviewService(h.person("platform-c")).edit_op(
        _CONNECTOR, _RESTART, tenant_id=None, requires_approval=True
    )
    key = make_rsa_keypair("kid-opedit-ends-approval")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = _token(key, sub="platform-a", platform_admin=True, **_fresh())
        request_id = _waits(_patch(client, bearer, _RESTART, _OFF))
        (request,) = await h.requests()
        assert request.proposed_effect["preview"]["ends_approval"] is True
        assert request.proposed_effect["preview"]["needs_fresh_sign_in"] is True

        old = await h.console_approve(client, key, request_id, sub="platform-b", signed_in_ago=7200)
        assert [r.id for r in await h.pending_requests()] == [request_id], old.text
        assert len(await _overrides(_RESTART)) == 1

        fresh = await h.console_approve(client, key, request_id, sub="platform-b")
        assert fresh.status_code == 200, fresh.text
    assert await _overrides(_RESTART) == []


# ---------------------------------------------------------------------------
# Who may ask
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
@pytest.mark.parametrize("kind", ["agent", "service"])
async def test_an_agent_or_service_login_gets_403_and_no_request(
    client: TestClient, embedding: AsyncMock, kind: str
) -> None:
    await _setup(embedding)
    await _raise_now(h.person("admin-a", platform_admin=False), _RESTART, "dangerous")
    key = make_rsa_keypair(f"kid-opedit-{kind}")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = _token(key, principal_kind=kind)
        edited = _patch(client, bearer, _RESTART, {"safety_level": "destructive"})
        removed = _delete(client, bearer, _RESTART, tenant_id=str(h.TENANT))
    assert edited.status_code == 403, edited.text
    assert removed.status_code == 403, removed.text
    assert await h.requests() == []
    (override,) = await _overrides(_RESTART)
    assert override.safety_level == "dangerous"


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_hosted_agent_run_is_refused_and_makes_no_request(embedding: AsyncMock) -> None:
    await _setup(embedding)
    person = h.person("admin-a", platform_admin=False, web=False)
    with actor_delegation("agent:example"):
        with pytest.raises(McpInvalidParamsError, match="policy_edit_needs_person"):
            await _edit_op_handler(
                person, {"connector_id": _CONNECTOR, "op_id": _RESTART, "safety_level": "dangerous"}
            )
        with pytest.raises(PolicyEditAskRefused, match="Only a person"):
            await request_policy_edit(
                person,
                POLICY_OP_REMOVE_OVERRIDE_OP_ID,
                {"connector_id": _CONNECTOR, "op_id": _RESTART, "override_tenant_id": None},
            )
    assert await h.requests() == []
    assert EDIT_NEEDS_PERSON.startswith("Only a person")


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_an_operators_edit_is_refused_as_today(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-operator")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = _token(key, tenant_role=TenantRole.OPERATOR.value)
        edited = _patch(client, bearer, _RESTART, {"safety_level": "dangerous"})
    assert edited.status_code == 403, edited.text
    assert await h.requests() == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_description_alone_runs_at_once_and_with_a_level_it_waits_as_a_whole(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-description")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = _token(key, platform_admin=True)
        alone = _patch(client, bearer, _RESTART, {"custom_description": "First text."})
        assert alone.status_code == 200, alone.text
        assert await _description(_RESTART) == "First text."
        assert await h.requests() == []

        both = _patch(
            client,
            bearer,
            _RESTART,
            {"custom_description": "Second text.", "safety_level": "dangerous"},
        )
        request_id = _waits(both)
        assert await _description(_RESTART) == "First text."
        assert await _overrides(_RESTART) == []
        clicked = await h.console_approve(client, key, request_id, sub="platform-b")
        assert clicked.status_code == 200, clicked.text
    assert await _description(_RESTART) == "Second text."
    (override,) = await _overrides(_RESTART)
    assert override.safety_level == "dangerous"


# ---------------------------------------------------------------------------
# Who may approve, and the approved run
# ---------------------------------------------------------------------------


def _machine(kind: PrincipalKind) -> Operator:
    return Operator(
        sub=f"{kind.value}-x",
        tenant_id=h.TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=kind,
        platform_admin=True,
        raw_jwt="header.payload.signature",
        runner_id=uuid.uuid4() if kind is PrincipalKind.RUNNER else None,
        acr="1",
        auth_time=int(time.time()),
    )


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_an_agent_a_service_login_and_a_runner_cannot_approve(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-machines")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        request_id = _waits(_patch(client, _token(key), _RESTART, {"safety_level": "dangerous"}))
    for kind in (PrincipalKind.AGENT, PrincipalKind.SERVICE, PrincipalKind.RUNNER):
        with pytest.raises(UnauthorizedApprovalError):
            await h.approve(request_id, _machine(kind))
    assert [r.id for r in await h.pending_requests()] == [request_id]
    assert await _overrides(_RESTART) == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_the_approved_run_refuses_when_the_policy_changed(
    client: TestClient, embedding: AsyncMock
) -> None:
    """Approval goes on after the request: the click writes nothing."""
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-changed")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        request_id = _waits(_patch(client, _token(key), _RESTART, {"safety_level": "dangerous"}))
        await ReviewService(h.person("admin-c", platform_admin=False)).edit_op(
            _CONNECTOR, _RESTART, tenant_id=h.TENANT, requires_approval=True
        )
        await h.console_approve(client, key, request_id, sub="admin-b", platform_admin=False)
    (override,) = await _overrides(_RESTART)
    # "Approval on" is stored as a raise to ``destructive``.
    assert (override.safety_level, override.requires_approval) == ("destructive", None)
    (request,) = await h.requests()
    _refused_as_changed(request)


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_second_waiting_request_is_refused_after_the_first_is_approved(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-second")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        first = _waits(_patch(client, _token(key), _RESTART, {"safety_level": "dangerous"}))
        second = _waits(_patch(client, _token(key), _RESTART, {"safety_level": "destructive"}))
        clicked = await h.console_approve(client, key, first, sub="admin-b", platform_admin=False)
        assert clicked.status_code == 200, clicked.text
        await h.console_approve(client, key, second, sub="admin-b", platform_admin=False)
    (override,) = await _overrides(_RESTART)
    assert override.safety_level == "dangerous"
    _refused_as_changed(next(r for r in await h.requests() if r.id == second))


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_an_edit_of_a_tenant_copy_is_refused_when_the_copy_goes(
    client: TestClient, embedding: AsyncMock
) -> None:
    """The click does not turn off the install's row, which the card never named."""
    await _setup(embedding)
    await _tenant_copy(_RESTART)
    key = make_rsa_keypair("kid-opedit-copy-gone")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        body = {"safety_level": "dangerous", "is_enabled": False}
        request_id = _waits(_patch(client, _token(key), _RESTART, body))
        (request,) = await h.requests()
        card = request.proposed_effect["preview"]
        assert (card["scope"], card["row_tenant_id"]) == ("tenant", str(h.TENANT))
        await _drop_tenant_copy(_RESTART)
        await h.console_approve(client, key, request_id, sub="platform-b")
    assert await _enabled_rows(_RESTART) == [(None, True)]
    assert await _overrides(_RESTART) == []
    (request,) = await h.requests()
    _refused_as_changed(request)


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_copy_that_goes_after_the_run_starts_is_refused_in_the_write(
    client: TestClient, embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The tenant copy goes after the run starts and before the write: nothing is written."""
    await _setup(embedding)
    await _tenant_copy(_RESTART)
    write = ReviewService.edit_op

    async def drop_then_write(self: ReviewService, *args: Any, **kwargs: Any) -> Any:
        await _drop_tenant_copy(_RESTART)
        return await write(self, *args, **kwargs)

    key = make_rsa_keypair("kid-opedit-copy-race")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        body = {"safety_level": "dangerous", "is_enabled": False}
        request_id = _waits(_patch(client, _token(key), _RESTART, body))
        monkeypatch.setattr(ReviewService, "edit_op", drop_then_write)
        await h.console_approve(client, key, request_id, sub="platform-b")
    assert await _enabled_rows(_RESTART) == [(None, True)]
    assert await _overrides(_RESTART) == []
    (request,) = await h.requests()
    _refused_as_changed(request)


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
@pytest.mark.usefixtures("same_call_reuse_off")
async def test_the_second_of_two_waiting_removals_is_refused_as_changed(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    await _raise_now(h.person("admin-a", platform_admin=False), _RESTART, "dangerous")
    key = make_rsa_keypair("kid-opedit-two-removals")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        first = _waits(_delete(client, _token(key), _RESTART, tenant_id=str(h.TENANT)))
        second = _waits(_delete(client, _token(key), _RESTART, tenant_id=str(h.TENANT)))
        clicked = await h.console_approve(client, key, first, sub="admin-b", platform_admin=False)
        assert clicked.status_code == 200, clicked.text
        assert await _overrides(_RESTART) == []
        await h.console_approve(client, key, second, sub="admin-b", platform_admin=False)
    assert await _overrides(_RESTART) == []
    _refused_as_changed(next(r for r in await h.requests() if r.id == second))


async def _ask_raise(client: TestClient, key: Any, way: str, level: str) -> uuid.UUID:
    """A tenant admin asks to raise ``_RESTART`` to *level* over REST or the MCP tool."""
    if way == "rest":
        return _waits(_patch(client, _token(key), _RESTART, {"safety_level": level}))
    person = h.person("admin-a", platform_admin=False, web=False)
    answer = await _edit_op_handler(
        person, {"connector_id": _CONNECTOR, "op_id": _RESTART, "safety_level": level}
    )
    assert answer["status"] == "awaiting_approval", answer
    return uuid.UUID(answer["approval_request_id"])


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
@pytest.mark.parametrize("way", ["rest", "mcp"])
async def test_a_raise_that_became_a_lowering_is_refused_as_changed(
    client: TestClient, embedding: AsyncMock, way: str
) -> None:
    """Two raises wait; the higher one is approved first; the second writes nothing."""
    await _setup(embedding)
    key = make_rsa_keypair(f"kid-opedit-two-raises-{way}")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        first = await _ask_raise(client, key, way, "destructive")
        second = await _ask_raise(client, key, way, "dangerous")
        clicked = await h.console_approve(client, key, first, sub="admin-b", platform_admin=False)
        assert clicked.status_code == 200, clicked.text
        await h.console_approve(client, key, second, sub="admin-b", platform_admin=False)
    (override,) = await _overrides(_RESTART)
    assert override.safety_level == "destructive"
    _refused_as_changed(next(r for r in await h.requests() if r.id == second))


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_removal_after_an_approved_raise_of_the_same_override_is_refused_as_changed(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    await _raise_now(h.person("admin-a", platform_admin=False), _RESTART, "dangerous")
    key = make_rsa_keypair("kid-opedit-raise-then-remove")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        edit = _waits(_patch(client, _token(key), _RESTART, {"safety_level": "destructive"}))
        removal = _waits(_delete(client, _token(key), _RESTART, tenant_id=str(h.TENANT)))
        clicked = await h.console_approve(client, key, edit, sub="admin-b", platform_admin=False)
        assert clicked.status_code == 200, clicked.text
        await h.console_approve(client, key, removal, sub="admin-b", platform_admin=False)
    (override,) = await _overrides(_RESTART)
    assert override.safety_level == "destructive"
    _refused_as_changed(next(r for r in await h.requests() if r.id == removal))


#: Marks the change "MEHO's own record of who asked, with the kind ``agent``".
_OWN_RECORD_AS_AGENT = "own record as agent"

_AGENT_RECORD: dict[str, Any] = {
    "sub": "admin-a",
    "principal_kind": PrincipalKind.AGENT.value,
    "client_id": None,
    "tenant_role": TenantRole.TENANT_ADMIN.value,
    "act": None,
    "mcp_profile": None,
}


async def _edit_card(request_id: uuid.UUID, change: dict[str, Any]) -> None:
    """Write *change* into the stored card; a ``None`` value removes the key."""
    async with get_sessionmaker()() as session, session.begin():
        request = await session.get(ApprovalRequest, request_id)
        assert request is not None
        effect = dict(request.proposed_effect)
        for key, value in change.items():
            if value is None:
                effect.pop(key, None)
            elif value == _OWN_RECORD_AS_AGENT:
                effect[key] = {**effect[key], "principal_kind": "agent"}
            else:
                effect[key] = value
        request.proposed_effect = effect


async def _own_click_on_a_changed_card(
    client: TestClient, embedding: AsyncMock, kid: str, change: dict[str, Any]
) -> uuid.UUID:
    """The person who asked clicks Approve on their own request after *change* of its card."""
    await _setup(embedding)
    key = make_rsa_keypair(kid)
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        request_id = _waits(_patch(client, _token(key), _RESTART, {"safety_level": "dangerous"}))
        await _edit_card(request_id, change)
        await h.console_approve(client, key, request_id, sub="admin-a", platform_admin=False)
    return request_id


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
@pytest.mark.parametrize(
    ("change", "reason"),
    [
        pytest.param(
            {
                "permission_preflight": None,
                REQUESTER_RECORD_KEY: None,
                AGENT_REQUESTER_RECORD_KEY: None,
            },
            "requester_record_missing",
            id="the own record and the block are gone",
        ),
        pytest.param(
            {REQUESTER_RECORD_KEY: _OWN_RECORD_AS_AGENT},
            EDIT_NEEDS_PERSON,
            id="the own record says an agent",
        ),
    ],
)
async def test_the_person_who_asked_clicks_and_the_record_is_checked(
    client: TestClient, embedding: AsyncMock, change: dict[str, Any], reason: str
) -> None:
    await _own_click_on_a_changed_card(client, embedding, "kid-opedit-own-click-refused", change)
    assert await _overrides(_RESTART) == []
    (request,) = await h.requests()
    assert reason in json.dumps(request.resume_result)


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
@pytest.mark.parametrize(
    "change",
    [
        pytest.param({"permission_preflight": None}, id="the block of the operation is gone"),
        pytest.param(
            {"permission_preflight": {"requester": _AGENT_RECORD}},
            id="the block of the operation says an agent",
        ),
    ],
)
async def test_a_card_whose_own_record_says_a_person_applies_the_edit(
    client: TestClient, embedding: AsyncMock, change: dict[str, Any]
) -> None:
    """MEHO's own record of who asked decides; the block of the operation does not."""
    await _own_click_on_a_changed_card(client, embedding, "kid-opedit-own-click-runs", change)
    (override,) = await _overrides(_RESTART)
    assert (override.tenant_id, override.safety_level) == (h.TENANT, "dangerous")


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_the_person_who_asked_may_click_their_own_request(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-own-click")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        request_id = _waits(_patch(client, _token(key), _RESTART, {"safety_level": "dangerous"}))
        clicked = await h.console_approve(
            client, key, request_id, sub="admin-a", platform_admin=False
        )
        assert clicked.status_code == 200, clicked.text
    (override,) = await _overrides(_RESTART)
    assert (override.tenant_id, override.safety_level) == (h.TENANT, "dangerous")


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_waiting_patch_and_delete_answer_the_five_fields(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    await _raise_now(h.person("admin-a", platform_admin=False), _STOP, "destructive")
    key = make_rsa_keypair("kid-opedit-five-fields")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        patched = _patch(client, _token(key), _RESTART, {"safety_level": "dangerous"})
        deleted = _delete(client, _token(key), _STOP, tenant_id=str(h.TENANT))
    ids = {r.id for r in await h.requests()}
    for answer in (patched, deleted):
        assert answer.status_code == 202, answer.text
        body = answer.json()
        assert uuid.UUID(body["approval_request_id"]) in ids
        assert body == {
            "status": "awaiting_approval",
            "approval_request_id": body["approval_request_id"],
            "message": "The edit waits for approval. An Admin approves it in the web console.",
            "matched_operations": 1,
            "changed_operations": 0,
        }


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_removal_of_another_tenants_override_is_refused_before_it_waits(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    await ReviewService(_person_in(_TENANT_B, "admin-b", platform_admin=False)).edit_op(
        _CONNECTOR, _RESTART, tenant_id=_TENANT_B, safety_level="dangerous"
    )
    key = make_rsa_keypair("kid-opedit-other-tenant")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = _token(key, sub="platform-a", platform_admin=True)
        refused = _delete(client, bearer, _RESTART, tenant_id=str(_TENANT_B))
    assert refused.status_code == 403, refused.text
    assert OTHER_TENANT_REFUSAL in refused.text
    assert await h.requests() == []
    (override,) = await _overrides(_RESTART)
    assert (override.tenant_id, override.safety_level) == (_TENANT_B, "dangerous")

    params = {"connector_id": _CONNECTOR, "op_id": _RESTART, "override_tenant_id": str(_TENANT_B)}
    with pytest.raises(PolicyEditAskRefused, match="another tenant"):
        await request_policy_edit(h.person("platform-a"), POLICY_OP_REMOVE_OVERRIDE_OP_ID, params)
    result, _ = await request_policy_edit(
        _person_in(_TENANT_B, "platform-a", platform_admin=True),
        POLICY_OP_REMOVE_OVERRIDE_OP_ID,
        params,
    )
    assert result["status"] == "awaiting_approval", result
    (request,) = await h.requests()
    assert request.tenant_id == _TENANT_B
    assert len(await _overrides(_RESTART)) == 1


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_reason_that_looks_like_a_secret_is_refused_before_anything_waits(
    client: TestClient, embedding: AsyncMock, meho_logs: MehoLogs
) -> None:
    await _setup(embedding)
    await _raise_now(h.person("admin-a", platform_admin=False), _RESTART, "dangerous")
    secret = made_up_key()
    key = make_rsa_keypair("kid-opedit-secret-reason")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        body = {"safety_level": "destructive", "reason": secret}
        edited = _patch(client, _token(key), _RESTART, body)
        removed = _delete(client, _token(key), _RESTART, tenant_id=str(h.TENANT), reason=secret)
    for refused in (edited, removed):
        assert refused.status_code == 400, refused.text
        assert "reason_looks_like_secret" in refused.text
    assert await h.requests() == []
    (override,) = await _overrides(_RESTART)
    assert override.safety_level == "dangerous"
    async with get_sessionmaker()() as session:
        audit = [row.payload for row in (await session.scalars(select(AuditLog))).all()]
    assert_no_trace(secret, edited.text, removed.text, audit, meho_logs.text())


# ---------------------------------------------------------------------------
# A default install
# ---------------------------------------------------------------------------


@pytest.fixture(name="default_install")
def default_install_fixture(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only the approval sign-in check is eased, for the click."""
    monkeypatch.setenv("APPROVAL_SIGN_IN_LEVEL", "observe")
    get_settings.cache_clear()


@pytest.mark.asyncio
@pytest.mark.usefixtures("default_install")
async def test_on_a_default_install_a_token_raise_waits_and_writes_nothing_before_the_click(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    clear_typed_op_snapshot()
    try:
        async with operation_catalog_write(embedding_service=embedding):
            pass
    finally:
        clear_typed_op_snapshot()
    async with get_sessionmaker()() as session:
        rows = await session.execute(
            select(EndpointDescriptor.op_id).where(
                EndpointDescriptor.op_id.in_(
                    (POLICY_OP_EDIT_OP_ID, POLICY_OP_REMOVE_OVERRIDE_OP_ID)
                )
            )
        )
        assert sorted(rows.scalars()) == [POLICY_OP_EDIT_OP_ID, POLICY_OP_REMOVE_OVERRIDE_OP_ID]
    key = make_rsa_keypair("kid-opedit-default")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        asked = _patch(client, _token(key), _RESTART, {"safety_level": "dangerous"})
        request_id = _waits(asked)
        assert await _overrides(_RESTART) == []
        (request,) = await h.requests()
        assert (request.id, request.status) == (request_id, "pending")

        clicked = await h.console_approve(
            client, key, request_id, sub="admin-b", platform_admin=False
        )
        assert clicked.status_code == 200, clicked.text
    (override,) = await _overrides(_RESTART)
    assert (override.tenant_id, override.safety_level) == (h.TENANT, "dangerous")


@pytest.mark.asyncio
@pytest.mark.usefixtures("default_install")
async def test_on_a_default_install_a_token_removal_waits_and_the_override_stays(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    await _raise_now(h.person("admin-a", platform_admin=False), _RESTART, "dangerous")
    key = make_rsa_keypair("kid-opedit-default-remove")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        _waits(_delete(client, _token(key), _RESTART, tenant_id=str(h.TENANT)))
    (override,) = await _overrides(_RESTART)
    assert override.safety_level == "dangerous"
    (request,) = await h.requests()
    assert request.status == "pending"


@pytest.mark.asyncio
@pytest.mark.usefixtures("default_install")
async def test_on_a_default_install_an_agent_login_is_refused_and_nothing_waits(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    key = make_rsa_keypair("kid-opedit-default-agent")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        refused = _patch(
            client,
            _token(key, principal_kind="agent"),
            _RESTART,
            {"safety_level": "dangerous"},
        )
    assert refused.status_code == 403, refused.text
    assert await h.requests() == []
    assert await _overrides(_RESTART) == []
