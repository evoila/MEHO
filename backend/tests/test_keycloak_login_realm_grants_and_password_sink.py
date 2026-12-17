# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Two more parts of the login realm rule for Keycloak writes.

* A Keycloak write without a per-call mark (for example
  ``keycloak.group.create``) is never cleared by a standing grant or a run
  approval when it changes MEHO's own login realm. It waits for a person,
  so its approval card asks for a platform admin. In another realm a grant
  clears it.
* A ``secret.move`` that sets a user's password in the login realm names
  that login on its card. The person whose password it sets never approves
  it, also when someone else asked. When MEHO cannot read the login, the
  request cannot be approved; when the name names another login when the
  run starts, the run is refused.

Fixture values are made up.
"""

from __future__ import annotations

import copy
import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from meho_backplane.connectors.keycloak import KeycloakConnector
from meho_backplane.connectors.keycloak.rights_changes import (
    NOT_RIGHTS_CHANGE_OPS,
    RIGHTS_CHANGE_OPS,
)
from meho_backplane.db.models import ApprovalRequestStatus
from meho_backplane.op_classes import needs_per_call_approval
from meho_backplane.operations._preview import build_proposed_effect
from meho_backplane.operations.approval_queue import ApprovalRoleFloorError
from meho_backplane.operations.grant_approval import (
    FOR_LOGIN,
    GRANT_REASON_CHANGED,
    grant_changed_since_request,
    grant_facts,
)
from meho_backplane.operations.grant_cover_check import GRANT_COVER_REFUSAL, grant_cover_refusal
from meho_backplane.policy.fixed_rules import fixed_rule_for
from tests import _approval_address_helpers as _address
from tests.test_api_v1_approvals_fresh_sign_in import (
    _settings_env,  # noqa: F401 -- autouse fixture: pins the env these tests need
)
from tests.test_approval_grant_to_self import (
    _LOGIN_REALMS,
    _OTHER_USER,
    _REALM,
    _REQUESTER,
    _approve,
    _ctx,
    _park,
    _person,
    _row,
    _status,
)
from tests.test_keycloak_login_realm_every_write import (
    _OTHER_REALM,
    _WRITES,
    _FakeKeycloak,
    _fill,
)
from tests.test_keycloak_login_realm_every_write import (
    fake as fake,
)

_APPROVER = "55555555-5555-5555-5555-555555555555"
_GRANT_ID = uuid.UUID("66666666-6666-6666-6666-666666666666")
_SINK = {"from": "vault:secret/meho/example#password", "to": f"keycloak:kc/{_REALM}/alice#password"}

#: The Keycloak writes that a person does not approve call by call everywhere.
_NO_MARK = sorted(
    op_id
    for op_id in (*RIGHTS_CHANGE_OPS, *NOT_RIGHTS_CHANGE_OPS)
    if not needs_per_call_approval(op_id)
)
_PARAMS = {write.op_id: write for write in _WRITES if write.op_id in _NO_MARK}
#: The writes of :data:`_NO_MARK` under a fixed rule (a delete or a credential
#: call): no standing grant and no run approval is looked up for them.
_FIXED_RULE = frozenset(
    {
        "keycloak.client.delete",
        "keycloak.group.delete",
        "keycloak.group.member.remove",
        "keycloak.realm.delete",
        "keycloak.user.check_login",
        "keycloak.user.delete",
    }
)
_GRANTABLE = [op_id for op_id in _NO_MARK if op_id not in _FIXED_RULE]


def test_the_writes_without_a_per_call_mark_are_known() -> None:
    assert set(_PARAMS) == set(_NO_MARK)
    assert "keycloak.group.create" in _NO_MARK


async def _cover_refusal(
    monkeypatch: pytest.MonkeyPatch, fake_keycloak: _FakeKeycloak, op_id: str, realm: str
) -> str | None:
    """What the check of both covers answers for a service login's write in *realm*.

    A standing grant and a run approval both ask
    :func:`~meho_backplane.operations.grant_cover_check.grant_cover_refusal`
    before they cover a call. A sentence means that no cover is looked up;
    ``None`` means that the level of the call decides.
    """

    async def _resolve(_descriptor: Any, _target: Any) -> tuple[Any, None, None]:
        return fake_keycloak.connector(), None, None

    monkeypatch.setattr(
        "meho_backplane.operations.dispatcher._resolve_connector_instance", _resolve
    )
    write = _PARAMS[op_id]
    fake_keycloak.realm = write.target_realm or realm
    params = _fill(copy.deepcopy(write.params), realm)
    descriptor = SimpleNamespace(
        op_id=op_id,
        parameter_schema={},
        op_class=None,
        safety_level="caution",
        policy_always_wait=False,
        method="POST",
        tags=[],
    )
    return await grant_cover_refusal(
        _person("service-login"),
        descriptor,
        _ctx(op_id, {}, realm=fake_keycloak.realm).target,
        "keycloak-1.x",
        params,
    )


@pytest.mark.parametrize("op_id", _NO_MARK)
async def test_in_the_login_realm_no_grant_clears_the_write(
    fake: _FakeKeycloak,
    monkeypatch: pytest.MonkeyPatch,
    op_id: str,
) -> None:
    refusal = await _cover_refusal(monkeypatch, fake, op_id, _REALM)

    assert refusal is not None and GRANT_COVER_REFUSAL in refusal


def test_the_writes_under_a_fixed_rule_are_known() -> None:
    operator = _person("service-login")
    for op_id in _NO_MARK:
        descriptor = SimpleNamespace(
            op_id=op_id,
            parameter_schema={},
            op_class=None,
            safety_level="caution",
            method="POST",
            tags=[],
        )
        rule = fixed_rule_for(descriptor, operator)  # type: ignore[arg-type]
        assert (rule is not None) is (op_id in _FIXED_RULE), op_id


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", _NO_MARK)
async def test_in_another_realm_the_level_of_the_call_decides(
    fake: _FakeKeycloak,
    monkeypatch: pytest.MonkeyPatch,
    op_id: str,
) -> None:
    """Outside MEHO's own login realm the check refuses no cover: the level decides."""
    assert await _cover_refusal(monkeypatch, fake, op_id, _OTHER_REALM) is None


@pytest.mark.asyncio
async def test_when_meho_cannot_read_its_login_realms_no_grant_clears_the_write(
    fake: _FakeKeycloak,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _broken() -> set[str]:
        raise RuntimeError("settings unreadable")

    monkeypatch.setattr(_LOGIN_REALMS, _broken)

    refusal = await _cover_refusal(monkeypatch, fake, "keycloak.group.create", _OTHER_REALM)

    assert refusal is not None and GRANT_COVER_REFUSAL in refusal


# ---------------------------------------------------------------------------
# secret.move that sets a password in the login realm
# ---------------------------------------------------------------------------


def _sink_login(
    monkeypatch: pytest.MonkeyPatch, fake_keycloak: _FakeKeycloak, user_id: str | None
) -> None:
    """The login that the sink ``alice`` names is *user_id*; ``None``: the read fails."""
    connector = fake_keycloak.connector()

    async def _find_user(_t: Any, _realm: str, _username: str, *, operator: Any) -> str:
        if user_id is None:
            raise RuntimeError("keycloak unreachable")
        return user_id

    connector._find_user_uuid = _find_user  # type: ignore[method-assign]
    monkeypatch.setattr(
        "meho_backplane.operations._handler_resolve.get_or_create_connector_instance",
        lambda _cls: connector if _cls is KeycloakConnector else None,
    )


async def _sink_effect(fake_keycloak: _FakeKeycloak) -> dict[str, Any]:
    ctx = _ctx("secret.move", dict(_SINK), realm=_REALM, connector=fake_keycloak.connector())
    effect = await build_proposed_effect(ctx)
    assert effect is not None
    return effect


@pytest.mark.asyncio
async def test_the_card_names_the_login_whose_password_the_move_sets(
    fake: _FakeKeycloak,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _sink_login(monkeypatch, fake, _APPROVER)

    grant = (await _sink_effect(fake))["preview"]["grant"]

    assert grant["user_id"] == _APPROVER
    assert grant[FOR_LOGIN] is True
    assert grant["platform_admin"] is True


@pytest.mark.asyncio
async def test_a_platform_admin_never_approves_a_move_that_sets_their_own_password(
    fake: _FakeKeycloak,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _sink_login(monkeypatch, fake, _APPROVER)
    request_id = await _park(dict(_SINK), await _sink_effect(fake), op_id="secret.move")

    with pytest.raises(ApprovalRoleFloorError) as exc:
        await _approve(request_id, _person(_APPROVER, platform_admin=True), dict(_SINK))

    assert "your own login" in exc.value.reason_text
    assert await _status(request_id) == ApprovalRequestStatus.PENDING.value


@pytest.mark.asyncio
async def test_another_platform_admin_approves_the_move_and_it_runs(
    fake: _FakeKeycloak,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _sink_login(monkeypatch, fake, _APPROVER)
    effect = await _sink_effect(fake)
    request_id = await _park(dict(_SINK), effect, op_id="secret.move")

    await _approve(request_id, _person("person-platform", platform_admin=True), dict(_SINK))

    async def _live_card(_operator: Any, **_kwargs: Any) -> dict[str, Any]:
        return await _sink_effect(fake)

    monkeypatch.setattr("meho_backplane.operations.approval_object_check.live_card", _live_card)
    row = await _row(request_id)
    assert await grant_changed_since_request(_person(_REQUESTER), row, None, dict(_SINK)) is None

    _sink_login(monkeypatch, fake, _OTHER_USER)
    assert (
        await grant_changed_since_request(_person(_REQUESTER), row, None, dict(_SINK))
        == GRANT_REASON_CHANGED
    )


@pytest.mark.asyncio
async def test_a_move_whose_inputs_are_in_the_encrypted_store_keeps_the_own_password_check(
    fake: _FakeKeycloak,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A reason that holds an address with a password moves the inputs off the row."""
    _sink_login(monkeypatch, fake, _APPROVER)
    params = {**_SINK, "reason": "copied from " + _address.with_login(scheme=None, slashes=False)}

    async def _effect() -> dict[str, Any]:
        ctx = _ctx("secret.move", dict(params), realm=_REALM, connector=fake.connector())
        effect = await build_proposed_effect(ctx)
        assert effect is not None
        return effect

    request_id = await _park(dict(params), await _effect(), op_id="secret.move")

    row = await _row(request_id)
    assert row.params is None
    assert row.execution_handle is not None
    assert row.rights_change is True
    assert _address.VALUE not in repr(row.proposed_effect)
    facts = grant_facts(row)
    assert facts is not None
    assert facts.for_login is True
    assert facts.user_id == _APPROVER
    with pytest.raises(ApprovalRoleFloorError) as exc:
        await _approve(request_id, _person(_APPROVER, platform_admin=True), dict(params))
    assert "your own login" in exc.value.reason_text
    assert await _status(request_id) == ApprovalRequestStatus.PENDING.value

    await _approve(request_id, _person("person-platform", platform_admin=True), dict(params))

    async def _live_card(_operator: Any, **_kwargs: Any) -> dict[str, Any]:
        return await _effect()

    monkeypatch.setattr("meho_backplane.operations.approval_object_check.live_card", _live_card)
    row = await _row(request_id)
    assert await grant_changed_since_request(_person(_REQUESTER), row, None, dict(params)) is None
    _sink_login(monkeypatch, fake, _OTHER_USER)
    assert (
        await grant_changed_since_request(_person(_REQUESTER), row, None, dict(params))
        == GRANT_REASON_CHANGED
    )


@pytest.mark.asyncio
async def test_a_move_with_no_keycloak_side_in_the_encrypted_store_is_no_change_of_rights(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = {
        "from": "vault:secret/meho/example#password",
        "to": "vault:secret/meho/copy#password",
        "reason": "copied from " + _address.with_login(scheme=None, slashes=False),
    }

    request_id = await _park(dict(params), None, op_id="secret.move")

    row = await _row(request_id)
    assert row.params is None
    assert row.rights_change is not True
    assert grant_facts(row) is None


@pytest.mark.asyncio
async def test_a_move_whose_login_meho_cannot_read_cannot_be_approved(
    fake: _FakeKeycloak,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _sink_login(monkeypatch, fake, None)
    effect = await _sink_effect(fake)
    assert effect["preview"]["grant"]["user_id"] is None
    request_id = await _park(dict(_SINK), effect, op_id="secret.move")

    with pytest.raises(ApprovalRoleFloorError) as exc:
        await _approve(request_id, _person("person-platform", platform_admin=True), dict(_SINK))

    assert "could not establish which login" in exc.value.reason_text


@pytest.mark.asyncio
async def test_a_move_in_another_realm_names_no_login(
    fake: _FakeKeycloak,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _sink_login(monkeypatch, fake, _APPROVER)
    params = {**_SINK, "to": f"keycloak:kc/{_OTHER_REALM}/alice#password"}
    ctx = _ctx("secret.move", params, realm=_OTHER_REALM, connector=fake.connector())

    effect = await build_proposed_effect(ctx)

    assert effect is not None
    grant = effect["preview"]["grant"]
    assert grant["login_realm"] is False
    assert grant["user_id"] is None
    assert FOR_LOGIN not in grant
