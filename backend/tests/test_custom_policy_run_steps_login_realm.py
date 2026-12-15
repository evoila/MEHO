# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A step of an approved run that changes MEHO's own login realm waits for its own approval.

A service login runs a multi-step operation that a person approved. A step
of the run is a Keycloak write
(:func:`~meho_backplane.operations.composite.enforce_subop_policy`). The
steps are on the run's approval card. The run's approval is a real
approval request, approved by a real person, so the decision audit row
says who approved it.

* every Keycloak step waits for its own approval, in every realm and
  whoever approved the run;
* a step in the login realm waits for its own approval, whoever approved
  the run: no run approval covers it, also not a platform admin's. The
  card asks for a platform admin, and a tenant admin's approval of the
  step is refused;
* a step in the login realm whose policy answer lets it run at once waits
  too, on the step gate and for a child call
  (:func:`~meho_backplane.operations.run_step_rules.run_step_wait_reason`);
* a ``secret.move`` with a Keycloak side waits for its own approval;
* the child call of a run asks the same rule.

All names and values are made up.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.keycloak import KeycloakConnector
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor, PermissionVerdict
from meho_backplane.operations.approval_queue import ApprovalRoleFloorError
from meho_backplane.operations.approved_run_rights import bind_approved_run
from meho_backplane.operations.composite import (
    approved_run_var,
    composite_resume_var,
    enforce_subop_policy,
)
from meho_backplane.operations.run_step_rules import LOGIN_REALM_REASON, run_step_wait_reason
from tests._run_after_approval_helpers import as_the_asker
from tests._step_lists import declare_steps
from tests._target_hash_helpers import record_target_hash
from tests.test_api_v1_approvals_fresh_sign_in import (
    _settings_env,  # noqa: F401 -- autouse fixture: pins the env these tests need
)
from tests.test_approval_grant_to_self import (
    _TENANT_A,
    _approve,
    _FakeTarget,
    _park,
    _person,
    _row,
    _status,
)
from tests.test_keycloak_login_realm_every_write import (
    _OTHER_REALM,
    _REALM,
    _FakeKeycloak,
)
from tests.test_keycloak_login_realm_every_write import (
    fake as fake,
)

_RUN_OP = "demo.composite.run"
_GROUP_CREATE = "keycloak.group.create"
_USER_LOGOUT = "keycloak.user.logout"
_SECRET_MOVE = "secret.move"
_VAULT = "vault:secret/meho/example#password"

#: The step's op_id -> (connector, params with ``{realm}`` for the realm).
_STEPS: dict[str, tuple[str, dict[str, Any]]] = {
    _GROUP_CREATE: ("keycloak-1.x", {"name": "ops"}),
    _USER_LOGOUT: ("keycloak-1.x", {"id": "22222222-2222-2222-2222-222222222222"}),
}
_KEYCLOAK_STEPS = list(_STEPS)


@pytest.fixture(autouse=True)
def _steps_on_the_card(monkeypatch: pytest.MonkeyPatch) -> None:
    """The run declares its steps, so they are on its approval card."""
    declare_steps(monkeypatch, _RUN_OP, "keycloak-1.x", (*_KEYCLOAK_STEPS, _SECRET_MOVE))


@pytest.fixture(autouse=True)
def _keycloak_target(fake: _FakeKeycloak, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The step's target resolves to the fake Keycloak, as a Keycloak target does."""
    monkeypatch.setattr(
        "meho_backplane.operations.dispatcher.resolve_connector_or_label",
        lambda _target: (KeycloakConnector, None, None),
    )
    monkeypatch.setattr(
        "meho_backplane.operations.dispatcher.get_or_create_connector_instance",
        lambda _cls: fake.connector(),
    )
    yield


def _service() -> Operator:
    return Operator(
        sub="service:demo-runner",
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.SERVICE,
    )


def _approver(kind: str) -> Operator:
    if kind == "platform-admin":
        return _person("run-approver-pa", platform_admin=True)
    return _person("run-approver-ta")


async def _approved_run(approver: str) -> ApprovalRequest:
    """A run that a person approved: a real request and a real decision."""
    params = {"name": "demo"}
    request_id = await _park(
        params, {"safety_level": "caution", "registered_level": "caution"}, op_id=_RUN_OP
    )
    await _approve(request_id, _approver(approver), params)
    return await _row(request_id)


@dataclass
class _RunTarget:
    """The run's target in a realm: a stand-in with the UUID id of a stored target."""

    extras: dict[str, Any]
    id: uuid.UUID = field(default_factory=uuid.uuid4)
    tenant_id: str = "tenant-1"


async def _step(
    run: ApprovalRequest, op_id: str, realm: str, fake: _FakeKeycloak, target: Any = None
) -> tuple[Any, dict[str, Any]]:
    """Run *op_id* as a step of *run* in *realm*; the gate's answer and the step's params."""
    connector_id, params = _STEPS[op_id]
    fake.realm = realm
    token = approved_run_var.set(True)
    try:
        with bind_approved_run(run):
            result = await as_the_asker(
                enforce_subop_policy,
                operator=_service(),
                connector_id=connector_id,
                op_id=op_id,
                safety_level="dangerous",
                requires_approval=True,
                target=target or _FakeTarget(extras={"managed_realm": realm}),
                params=dict(params),
            )
    finally:
        approved_run_var.reset(token)
    return result, dict(params)


async def _own_request(op_id: str) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        rows = await session.execute(
            select(ApprovalRequest)
            .where(ApprovalRequest.op_id == op_id)
            .order_by(ApprovalRequest.created_at.desc())
        )
        row = rows.scalars().first()
    assert row is not None
    return row


def _asks_platform_admin(request: ApprovalRequest) -> bool:
    preview = (request.proposed_effect or {}).get("preview") or {}
    return (preview.get("grant") or {}).get("platform_admin") is True


async def _assert_waits_for_platform_admin(result: Any, op_id: str, params: dict[str, Any]) -> None:
    assert result is not None
    assert result.status == "awaiting_approval"
    own = await _own_request(op_id)
    assert _asks_platform_admin(own)
    with pytest.raises(ApprovalRoleFloorError):
        await _approve(own.id, _person("step-approver-ta"), params)
    assert await _status(own.id) == "pending"


# ---------------------------------------------------------------------------
# A step in the login realm
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", _KEYCLOAK_STEPS)
async def test_a_login_realm_step_waits_when_a_tenant_admin_approved_the_run(
    fake: _FakeKeycloak, op_id: str
) -> None:
    run = await _approved_run("tenant-admin")

    result, params = await _step(run, op_id, _REALM, fake)

    await _assert_waits_for_platform_admin(result, op_id, params)


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", _KEYCLOAK_STEPS)
async def test_a_master_realm_step_waits_when_a_tenant_admin_approved_the_run(
    fake: _FakeKeycloak, op_id: str
) -> None:
    run = await _approved_run("tenant-admin")

    result, params = await _step(run, op_id, "master", fake)

    await _assert_waits_for_platform_admin(result, op_id, params)


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", _KEYCLOAK_STEPS)
async def test_a_step_waits_when_meho_cannot_read_the_realm(
    fake: _FakeKeycloak, op_id: str
) -> None:
    fake.realm_reads_fail.add(_OTHER_REALM)
    run = await _approved_run("tenant-admin")

    result, _params = await _step(run, op_id, _OTHER_REALM, fake)

    assert result is not None
    assert result.status == "awaiting_approval"


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", _KEYCLOAK_STEPS)
async def test_a_login_realm_step_waits_also_when_a_platform_admin_approved_the_run(
    fake: _FakeKeycloak, op_id: str
) -> None:
    run = await _approved_run("platform-admin")

    result, params = await _step(run, op_id, _REALM, fake)

    await _assert_waits_for_platform_admin(result, op_id, params)


@pytest.mark.asyncio
async def test_a_login_realm_step_that_may_run_at_once_waits_for_a_platform_admin(
    fake: _FakeKeycloak,
) -> None:
    run = await _approved_run("tenant-admin")
    connector_id, params = _STEPS[_GROUP_CREATE]
    fake.realm = _REALM
    token = approved_run_var.set(True)
    try:
        with bind_approved_run(run):
            # A tenant admin in the web console: policy lets a ``caution``
            # step with no approval mark run at once.
            result = await as_the_asker(
                enforce_subop_policy,
                operator=_person("web-runner-ta"),
                connector_id=connector_id,
                op_id=_GROUP_CREATE,
                safety_level="caution",
                requires_approval=False,
                target=_FakeTarget(extras={"managed_realm": _REALM}),
                params=dict(params),
            )
    finally:
        approved_run_var.reset(token)

    await _assert_waits_for_platform_admin(result, _GROUP_CREATE, dict(params))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("realm", "approver", "waits"),
    [
        (_REALM, "tenant-admin", True),
        (_REALM, "platform-admin", True),
        (_OTHER_REALM, "tenant-admin", False),
    ],
)
async def test_a_child_call_that_may_run_at_once_asks_the_login_realm_check(
    fake: _FakeKeycloak, realm: str, approver: str, waits: bool
) -> None:
    run = await _approved_run(approver)
    fake.realm = realm
    row = _typed_row(_GROUP_CREATE)
    row.safety_level = "caution"
    row.requires_approval = False

    token = approved_run_var.set(True)
    try:
        with bind_approved_run(run):
            reason = await run_step_wait_reason(
                PermissionVerdict.AUTO_EXECUTE,
                None,
                [row],
                _service(),
                target=_FakeTarget(extras={"managed_realm": realm}),
                connector_id="keycloak-1.x",
                params={"name": "ops"},
            )
    finally:
        approved_run_var.reset(token)

    if waits:
        assert reason is not None
        assert LOGIN_REALM_REASON in reason
    else:
        assert reason is None


async def _gate(
    op_id: str, caller: Operator, fake: _FakeKeycloak, target: Any = None
) -> tuple[Any, dict[str, Any]]:
    """Run *op_id* in the login realm through the step gate as *caller*; no binding."""
    connector_id, params = _STEPS[op_id]
    fake.realm = _REALM
    result = await as_the_asker(
        enforce_subop_policy,
        operator=caller,
        connector_id=connector_id,
        op_id=op_id,
        safety_level="dangerous",
        requires_approval=True,
        target=target or _FakeTarget(extras={"managed_realm": _REALM}),
        params=dict(params),
    )
    return result, dict(params)


@pytest.mark.asyncio
async def test_a_login_realm_step_waits_in_a_run_no_person_approved(fake: _FakeKeycloak) -> None:
    """A person starts the run in the web console, with no approval: the step waits."""

    result, params = await _gate(_GROUP_CREATE, _person("web-runner-pa", platform_admin=True), fake)

    await _assert_waits_for_platform_admin(result, _GROUP_CREATE, params)


@pytest.mark.asyncio
async def test_the_direct_call_check_decides_the_step_s_own_request(fake: _FakeKeycloak) -> None:
    """A tenant admin's approval of the step's own request is refused; a platform admin's runs it.

    After that approval, a later login realm step of the same run is not on
    its card: it waits for its own approval.
    """
    run = await _approved_run("platform-admin")
    # The steps run on the run's target, which the step's own request records.
    target = _RunTarget(extras={"managed_realm": _REALM})
    result, params = await _step(run, _GROUP_CREATE, _REALM, fake, target)
    await _assert_waits_for_platform_admin(result, _GROUP_CREATE, params)
    own = await _own_request(_GROUP_CREATE)

    await _approve(own.id, _person("step-approver-pa", platform_admin=True), params)
    assert await _status(own.id) == "approved"
    # The target is a stand-in, not a stored row (record_target_hash).
    own = await record_target_hash(own.id, target)

    approved = approved_run_var.set(True)
    cleared = composite_resume_var.set((_GROUP_CREATE, own.params_hash))
    try:
        with bind_approved_run(own):
            ran, _ = await _gate(_GROUP_CREATE, _service(), fake, target)
            later, later_params = await _gate(_USER_LOGOUT, _service(), fake, target)
    finally:
        composite_resume_var.reset(cleared)
        approved_run_var.reset(approved)

    assert ran is None
    await _assert_waits_for_platform_admin(later, _USER_LOGOUT, later_params)


# ---------------------------------------------------------------------------
# Every realm
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("approver", ["tenant-admin", "platform-admin"])
@pytest.mark.parametrize("realm", [_REALM, _OTHER_REALM])
@pytest.mark.parametrize("op_id", _KEYCLOAK_STEPS)
async def test_every_keycloak_step_waits(
    fake: _FakeKeycloak, op_id: str, realm: str, approver: str
) -> None:
    run = await _approved_run(approver)

    result, _params = await _step(run, op_id, realm, fake)

    assert result is not None
    assert result.status == "awaiting_approval"


# ---------------------------------------------------------------------------
# secret.move with a Keycloak side
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_secret_move_step_with_a_keycloak_side_waits(fake: _FakeKeycloak) -> None:
    run = await _approved_run("tenant-admin")
    params = {"from": _VAULT, "to": f"keycloak:kc/{_REALM}/alice#password"}
    fake.realm = _REALM
    token = approved_run_var.set(True)
    try:
        with bind_approved_run(run):
            result = await as_the_asker(
                enforce_subop_policy,
                operator=_service(),
                connector_id="secret-1.x",
                op_id=_SECRET_MOVE,
                safety_level="dangerous",
                requires_approval=True,
                target=None,
                params=dict(params),
            )
    finally:
        approved_run_var.reset(token)

    await _assert_waits_for_platform_admin(result, _SECRET_MOVE, params)


# ---------------------------------------------------------------------------
# The rule as the child call of a run asks it
# ---------------------------------------------------------------------------


def _typed_row(op_id: str) -> EndpointDescriptor:
    return EndpointDescriptor(
        product="keycloak",
        version="26",
        impl_id="keycloak-1.x",
        op_id=op_id,
        source_kind="typed",
        safety_level="dangerous",
        requires_approval=True,
        parameter_schema={},
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("realm", "approver", "keeps"),
    [
        (_REALM, "tenant-admin", True),
        (_REALM, "platform-admin", True),
    ],
)
async def test_a_child_call_asks_the_same_rule(
    fake: _FakeKeycloak, realm: str, approver: str, keeps: bool
) -> None:
    run = await _approved_run(approver)
    fake.realm = realm

    with bind_approved_run(run):
        answer = await run_step_wait_reason(
            PermissionVerdict.NEEDS_APPROVAL,
            None,
            [_typed_row(_GROUP_CREATE)],
            _service(),
            target=_FakeTarget(extras={"managed_realm": realm}),
            connector_id="keycloak-1.x",
            params={"name": "ops"},
        )

    assert (answer is not None) is keeps
