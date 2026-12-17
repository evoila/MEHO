# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Who may approve a waiting change of rights, and when the note shows: every mix.

A waiting change of rights is stored with its approval card. Then the
approve and the "may I approve?" sign run for each approver. The cases are
every mix of 12 request kinds and 8 approvers:

* the request kinds: a member add in another realm (asked by a tenant Admin
  by token and in the web console, by an Operator, by an agent with an Admin
  behind it and by an agent with nobody behind it); a member add in MEHO's
  own login realm (asked by a tenant Admin in the web console, and by a
  platform admin by token and in the web console); a change of the sign-in
  flow of the approval client; ``policy.apply``; a password reset of the
  asker's own login in another realm; a ``secret.move`` into the asker's own
  password in MEHO's own login realm;
* the approvers: the asker in the web console and by token; another tenant
  Admin and another platform admin, each in the web console and by token;
  another platform admin who also has an Operator group in the tenant; an
  Operator.

For each request kind the note of the waiting request is checked with one
admin (the asker), two admins, and "not known". It shows only for a change
in MEHO's own login realm whose asker is the only admin. Fixture values are
made up.
"""

from __future__ import annotations

import importlib
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth import tenant_admins
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    ApprovalError,
    approve_request,
    create_pending_request,
    rights_change_note,
)
from tests import _install_limits_helpers as h
from tests._fresh_sign_in_proof import fresh_proof
from tests.test_people_behind_approve import (
    _AGENT_CLIENT,
    _AGENT_SUB,
    _SETTER_UP,
    _TENANT,
    _load,
    _register_agent,
    _settings_env,  # noqa: F401 -- autouse fixture: pins the env these tests need
    _surfaces_agree,
)

# Loading these modules registers the operations the cases call:
# policy.apply, secret.move and the Keycloak writes.
for _module in (
    "meho_backplane.connectors.policy",
    "meho_backplane.connectors.secret.move_preview",
    "meho_backplane.connectors.keycloak",
):
    importlib.import_module(_module)

_ASKER = "11111111-1111-1111-1111-11111111aaaa"
_UNLINKED_ADMIN = "11111111-1111-1111-1111-11111111bbbb"
_OTHER_TENANT_ADMIN = "11111111-1111-1111-1111-11111111cccc"
_OTHER_PLATFORM_ADMIN = "11111111-1111-1111-1111-11111111dddd"
_GROUP_USER = "22222222-2222-2222-2222-222222222222"
_GROUP = "33333333-3333-3333-3333-333333333333"
_VAULT = "vault:secret/meho/example#password"
_MEMBER_ADD = "keycloak.group.member.add"

_GUIDE = (
    "https://evoila.github.io/meho/latest/guides/approvals-and-break-glass/"
    "#changes-of-rights-need-another-admin"
)
_NOTE = (
    "A platform admin must approve this change. It is in MEHO's own login realm, in "
    "`master` or in the target's admin realm, or MEHO could not make sure that it is not. "
    "A platform admin who asked for it may approve it themselves. "
    f"MEHO found no platform admin in this tenant. See {_GUIDE}"
)
#: The note for a change the person who asked is always refused to approve.
_NOTE_ASKER_REFUSED = (
    "A platform admin must approve this change. It is in MEHO's own login realm, in "
    "`master` or in the target's admin realm, or MEHO could not make sure that it is not. "
    f"MEHO found no other platform admin in this tenant. See {_GUIDE}"
)
#: The kinds whose asker is always refused as the approver.
_ASKER_REFUSED = {
    "secret-move-into-own-password-login-realm-platform-admin-web",
}

#: The refusals, word for word or by the part that names the rule.
_CONSOLE_ONLY = "Approve this change of rights in the web console."
_ONLY_AN_ADMIN = "Only an admin may approve it."
_ONLY_A_PLATFORM_ADMIN = "Only a Platform Admin may approve it."
_PLATFORM_ADMIN = "A person who is a platform admin must approve it"
_OWN_PASSWORD = "this change sets the password of your own login"


def _person(
    sub: str,
    *,
    role: TenantRole = TenantRole.TENANT_ADMIN,
    platform_admin: bool = False,
    web: bool = True,
    kind: PrincipalKind = PrincipalKind.USER,
    client_id: str | None = None,
) -> Operator:
    return Operator(
        sub=sub,
        raw_jwt="<every-approver-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=role,
        principal_kind=kind,
        client_id=client_id,
        platform_admin=platform_admin,
        web_session=web,
    )


def _grant(*, login_realm: bool, user_id: str | None, **more: Any) -> dict[str, Any]:
    return {
        "login_realm": login_realm,
        "platform_admin": login_realm,
        "harmless_keys_only": False,
        "user_id": user_id,
        **more,
    }


@dataclass(frozen=True)
class _Kind:
    name: str
    op_id: str
    asker: Operator
    #: The person the approvers "the asker" stand for (the Admin behind an agent).
    approver_as_asker: Operator
    params: dict[str, Any]
    preview: dict[str, Any] = field(default_factory=dict)
    agent_with_admin_behind: bool = False
    #: The one admin of the tenant is the asker; else another person.
    asker_is_the_admin: bool = True
    #: The note shows with one admin.
    note: bool = False


_MEMBER = {"group_id": _GROUP, "user_id": _GROUP_USER}


def _member_add(*, login_realm: bool) -> dict[str, Any]:
    return {"grant": _grant(login_realm=login_realm, user_id=_GROUP_USER, group_id=_GROUP)}


_TENANT_ADMIN_TOKEN = _person(_ASKER, web=False)
_TENANT_ADMIN_WEB = _person(_ASKER)
_OPERATOR_TOKEN = _person(_ASKER, role=TenantRole.OPERATOR, web=False)
_PLATFORM_TOKEN = _person(_ASKER, platform_admin=True, web=False)
_PLATFORM_WEB = _person(_ASKER, platform_admin=True)
_AGENT = _person(
    _AGENT_SUB,
    role=TenantRole.OPERATOR,
    web=False,
    kind=PrincipalKind.AGENT,
    client_id=_AGENT_CLIENT,
)

_KINDS = [
    _Kind("member-add-other-realm-tenant-admin-token", _MEMBER_ADD, _TENANT_ADMIN_TOKEN,
          _TENANT_ADMIN_WEB, _MEMBER, _member_add(login_realm=False)),
    _Kind("member-add-other-realm-tenant-admin-web", _MEMBER_ADD, _TENANT_ADMIN_WEB,
          _TENANT_ADMIN_WEB, _MEMBER, _member_add(login_realm=False)),
    _Kind("member-add-other-realm-operator-token", _MEMBER_ADD, _OPERATOR_TOKEN,
          _person(_ASKER, role=TenantRole.OPERATOR), _MEMBER, _member_add(login_realm=False),
          asker_is_the_admin=False),
    _Kind("member-add-other-realm-agent-with-admin-behind", _MEMBER_ADD, _AGENT,
          _person(_SETTER_UP), _MEMBER, _member_add(login_realm=False),
          agent_with_admin_behind=True, asker_is_the_admin=False),
    _Kind("member-add-other-realm-agent-with-nobody-behind", _MEMBER_ADD, _AGENT,
          _person(_UNLINKED_ADMIN), _MEMBER, _member_add(login_realm=False),
          asker_is_the_admin=False),
    _Kind("member-add-login-realm-tenant-admin-web", _MEMBER_ADD, _TENANT_ADMIN_WEB,
          _TENANT_ADMIN_WEB, _MEMBER, _member_add(login_realm=True), note=True),
    _Kind("member-add-login-realm-platform-admin-token", _MEMBER_ADD, _PLATFORM_TOKEN,
          _PLATFORM_WEB, _MEMBER, _member_add(login_realm=True), note=True),
    _Kind("member-add-login-realm-platform-admin-web", _MEMBER_ADD, _PLATFORM_WEB,
          _PLATFORM_WEB, _MEMBER, _member_add(login_realm=True), note=True),
    _Kind("approval-sign-in-flow-change-platform-admin-web", "keycloak.client.update",
          _PLATFORM_WEB, _PLATFORM_WEB, {"client_id": "meho-web-approve"},
          {"grant": _grant(login_realm=True, user_id=None), "client_id": "meho-web-approve",
           "new_values": {"authenticationFlowBindingOverrides": {"browser": ""}}}, note=True),
    _Kind("policy-apply-tenant-admin-token", "policy.apply", _TENANT_ADMIN_TOKEN,
          _TENANT_ADMIN_WEB, {"scope": "tenant"}, {"scope": "tenant"}),
    _Kind("own-password-reset-other-realm-tenant-admin-token", "keycloak.user.reset_password",
          _TENANT_ADMIN_TOKEN, _TENANT_ADMIN_WEB, {"id": _ASKER, "password_secret_ref": _VAULT},
          {"grant": _grant(login_realm=False, user_id=_ASKER)}),
    _Kind("secret-move-into-own-password-login-realm-platform-admin-web", "secret.move",
          _PLATFORM_WEB, _PLATFORM_WEB, {"from": _VAULT, "to": "keycloak:kc/meho/alice#password"},
          {"grant": _grant(login_realm=True, user_id=_ASKER, for_login=True)}, note=True),
]  # fmt: skip


async def _park(kind: _Kind) -> uuid.UUID:
    if kind.agent_with_admin_behind:
        await _register_agent()
    params, card = kind.params, kind.preview
    if kind.op_id == "policy.apply":
        params, card = await h.tenant_import(kind.asker.tenant_id)
    effect = {
        "op_id": kind.op_id,
        "safety_level": "dangerous",
        "registered_level": "dangerous",
        "preview": card,
    }
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=kind.asker,
            connector_id="keycloak-admin-26.x",
            op_id=kind.op_id,
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
            proposed_effect=effect,
            rights_change=True,
        )
        await session.commit()
        return request.id


# --- the approvers ---------------------------------------------------------------------


@dataclass(frozen=True)
class _Approver:
    name: str
    #: The approver for a request kind.
    who: Any


def _as_asker(*, web: bool) -> Any:
    return lambda kind: kind.approver_as_asker.model_copy(update={"web_session": web})


_APPROVERS = [
    _Approver("asker-web", _as_asker(web=True)),
    _Approver("asker-token", _as_asker(web=False)),
    _Approver("tenant-admin-web", lambda _k: _person(_OTHER_TENANT_ADMIN)),
    _Approver("tenant-admin-token", lambda _k: _person(_OTHER_TENANT_ADMIN, web=False)),
    _Approver("platform-admin-web", lambda _k: _person(_OTHER_PLATFORM_ADMIN, platform_admin=True)),
    _Approver(
        "platform-admin-token",
        lambda _k: _person(_OTHER_PLATFORM_ADMIN, platform_admin=True, web=False),
    ),
    _Approver(
        "platform-admin-with-an-operator-group-web",
        lambda _k: _person(_OTHER_PLATFORM_ADMIN, role=TenantRole.OPERATOR, platform_admin=True),
    ),
    _Approver("operator-web", lambda _k: _person(_OTHER_TENANT_ADMIN, role=TenantRole.OPERATOR)),
]


async def _outcome(kind: _Kind, request_id: uuid.UUID, approver: Operator) -> str:
    """``approved``, or the class and text of the refusal."""
    try:
        async with get_sessionmaker()() as session:
            stored = await session.get(ApprovalRequest, request_id)
            assert stored is not None
            await approve_request(
                session,
                request_id,
                operator=approver,
                params=stored.params,
                # The cases are about who may approve, not about the age of a sign-in.
                approval_auth=fresh_proof(),
            )
            await session.commit()
    except ApprovalError as exc:
        return f"{type(exc).__name__}: {getattr(exc, 'reason_text', None) or exc}"
    return _APPROVED


async def _self_approved() -> bool:
    """Whether the one decision row of the test records a self-approval."""
    async with get_sessionmaker()() as session:
        (row,) = (
            await session.scalars(select(AuditLog).where(AuditLog.path == "approval.decision"))
        ).all()
    return bool(row.payload["self_approved"])


_APPROVED = "approved"

#: What the asker gets in the web console.
_ASKER_GETS: dict[str, str] = {
    "member-add-other-realm-tenant-admin-token": _APPROVED,
    "member-add-other-realm-tenant-admin-web": _APPROVED,
    "member-add-other-realm-operator-token": _ONLY_AN_ADMIN,
    "member-add-other-realm-agent-with-admin-behind": _APPROVED,
    "member-add-other-realm-agent-with-nobody-behind": _APPROVED,
    "member-add-login-realm-tenant-admin-web": _PLATFORM_ADMIN,
    # One platform admin is enough (#7651): also asked with a token, and also
    # a change of the approval sign-in.
    "member-add-login-realm-platform-admin-token": _APPROVED,
    "member-add-login-realm-platform-admin-web": _APPROVED,
    "approval-sign-in-flow-change-platform-admin-web": _APPROVED,
    "policy-apply-tenant-admin-token": _APPROVED,
    "own-password-reset-other-realm-tenant-admin-token": _APPROVED,
    "secret-move-into-own-password-login-realm-platform-admin-web": _OWN_PASSWORD,
}

#: The kinds where another tenant Admin is refused: a platform admin must approve.
_LOGIN_REALM_KINDS = {k.name for k in _KINDS if k.preview.get("grant", {}).get("login_realm")}


def _expected(kind: _Kind, approver: _Approver) -> str:
    """``approved``, or a part of the refusal text."""
    if approver.name == "asker-web":
        return _ASKER_GETS[kind.name]
    if approver.name == "asker-token":
        return _ONLY_AN_ADMIN if _ASKER_GETS[kind.name] == _ONLY_AN_ADMIN else _CONSOLE_ONLY
    if approver.name == "tenant-admin-web":
        return _PLATFORM_ADMIN if kind.name in _LOGIN_REALM_KINDS else _APPROVED
    if approver.name == "operator-web":
        # The refusal names the lowest role that may approve the request.
        return _ONLY_A_PLATFORM_ADMIN if kind.name in _LOGIN_REALM_KINDS else _ONLY_AN_ADMIN
    return {
        "tenant-admin-token": _CONSOLE_ONLY,
        "platform-admin-web": _APPROVED,
        # A platform admin approves as Platform Admin in every tenant, whatever the group.
        "platform-admin-with-an-operator-group-web": _APPROVED,
        "platform-admin-token": _CONSOLE_ONLY,
    }[approver.name]


@pytest.mark.asyncio
@pytest.mark.parametrize("approver", _APPROVERS, ids=[a.name for a in _APPROVERS])
@pytest.mark.parametrize("kind", _KINDS, ids=[k.name for k in _KINDS])
async def test_who_may_approve(kind: _Kind, approver: _Approver) -> None:
    request_id = await _park(kind)
    operator = approver.who(kind)
    expected = _expected(kind, approver)

    may = await _surfaces_agree(request_id, operator)
    outcome = await _outcome(kind, request_id, operator)

    assert may is (expected == _APPROVED), outcome
    if expected == _APPROVED:
        assert outcome == _APPROVED
        asker = approver.name.startswith("asker") and kind.asker_is_the_admin
        behind = approver.name.startswith("asker") and kind.agent_with_admin_behind
        assert await _self_approved() is (asker or behind)
    else:
        assert expected in outcome, outcome
        assert (await _load(request_id)).status == "pending"


# --- the note of the waiting request ------------------------------------------------------


@pytest.fixture
def admins(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """Set the admins MEHO reads from Keycloak; a fresh cache for every case."""
    monkeypatch.setattr(tenant_admins, "_kept", {})

    def _set(ids: frozenset[str] | None, *, platform: bool = True) -> None:
        async def _read(*_args: object) -> tenant_admins._Admins | None:
            if ids is None:
                return None
            return tenant_admins._Admins(ids, ids if platform else frozenset())

        monkeypatch.setattr(tenant_admins, "_read", _read)

    yield _set


@pytest.mark.asyncio
@pytest.mark.parametrize("count", ["one-admin", "no-platform-admin", "two-admins", "not-known"])
@pytest.mark.parametrize("kind", _KINDS, ids=[k.name for k in _KINDS])
async def test_the_note_of_the_waiting_request(kind: _Kind, count: str, admins: Any) -> None:
    """A platform admin who asked may approve: only a refused asker or no platform admin warns."""
    one = kind.asker.sub if kind.asker_is_the_admin else _UNLINKED_ADMIN
    if kind.agent_with_admin_behind:
        one = _SETTER_UP
    admins(
        {
            "one-admin": frozenset({one}),
            "no-platform-admin": frozenset({one}),
            "two-admins": frozenset({one, _OTHER_PLATFORM_ADMIN}),
            "not-known": None,
        }[count],
        platform=count != "no-platform-admin",
    )
    request_id = await _park(kind)

    note = await rights_change_note(await _load(request_id))

    refused = kind.name in _ASKER_REFUSED
    if count == "no-platform-admin" and kind.note:
        assert note == (_NOTE_ASKER_REFUSED if refused else _NOTE)
    elif count == "one-admin" and kind.note and refused:
        assert note == _NOTE_ASKER_REFUSED
    else:
        assert note is None
    if note is not None:
        assert "web console" not in note
        assert ("approve it themselves" in note) is not refused


def test_the_note_shows_for_five_kinds() -> None:
    assert [k.name for k in _KINDS if k.note] == [
        "member-add-login-realm-tenant-admin-web",
        "member-add-login-realm-platform-admin-token",
        "member-add-login-realm-platform-admin-web",
        "approval-sign-in-flow-change-platform-admin-web",
        "secret-move-into-own-password-login-realm-platform-admin-web",
    ]
    assert len(_KINDS) * len(_APPROVERS) == 96
