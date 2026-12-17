# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The list of who may approve and the approve click ask one function that takes values.

:func:`~meho_backplane.operations.approval_queue.may_decide` takes the
person as values (:class:`~meho_backplane.operations.deciding_person.DecidingPerson`).
The approve and the reject turn the login into these values at the door
(:func:`~meho_backplane.operations.approval_queue.check_may_decide`); the
list of who may approve asks the same function once per role
(:func:`~meho_backplane.operations.approval_deciders.deciders_of`).

The table test: for each level, each relation of a second person, both
policies, and the special requests (a change of rights, a change in MEHO's
own login realm, a change whose card needs a Platform Admin, an operation
with a role floor), the list equals the set of roles whose click goes
through. For every relation, also the person's own, the door and the value
function give the same answer.

The list names no role, and says why, for a request whose status is
``expired`` and for a stored card that is not an object; the web console
window and ``meho policy explain`` both say so. A second tenant's policy
never changes the list of the first tenant's request.

Fixture values are made up.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from dataclasses import replace
from typing import Any, Final

import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.keycloak.ops_write_grant import GRANT_OPS
from meho_backplane.connectors.policy.apply import NO_PLAN_NOBODY_APPROVES, POLICY_APPLY_OP_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, TenantPolicy
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_deciders import CANNOT_TELL, deciders_of, who_may_decide
from meho_backplane.operations.approval_queue import (
    EXPIRED_REASON_MESSAGES,
    ApprovalCardUnreadableError,
    ApprovalExpiredReason,
    ApprovalNotFoundError,
    ApprovalRoleFloorError,
    ApprovePolicy,
    NonHumanApprovalError,
    RightsChangeApprovalError,
    SelfApprovalForbiddenError,
    UnauthorizedApprovalError,
    approve_request,
    check_may_decide,
    deciding_person,
    load_approve_policy,
    may_decide,
    registered_level,
    second_person,
    tenant_role_of,
)
from meho_backplane.operations.approval_rights import (
    ApproveRightReason,
    approve_right,
    approve_right_on_list,
)
from meho_backplane.operations.deciding_person import DecidingPerson
from meho_backplane.policy.approvals_part import ROLES, Role
from meho_backplane.policy.document import document_of, parse_policy_file
from meho_backplane.policy.explain import explain_request
from tests._approve_rule_helpers import (
    CONNECTOR,
    PARAMS,
    TENANT,
    Approver,
    approve_env,
    park,
    status_of,
    store_tenant_policy,
    window_row,
)

_OTHER_TENANT: Final = uuid.UUID("00000000-0000-0000-0000-00000000b0b2")
_OP: Final = "parity.change"
_LEVELS: Final = ("safe", "caution", "dangerous", "destructive")
_STRICTER: Final = "policy: v1\napprovals:\n  levels:\n    dangerous: Admin\n"
_PERSON: Final = "second-person"
_LOGIN: Final = "11111111-1111-1111-1111-111111111111"
_GROUP: Final = "33333333-3333-3333-3333-333333333333"

#: The relation of :data:`_PERSON` to a request, and who asked for it.
_ASKERS: Final[dict[str, tuple[str, str, list[dict[str, str]] | None]]] = {
    "own": (_PERSON, "user", None),
    "own_agent": ("agent:parity", "agent", [{"sub": _PERSON, "why": "registered"}]),
    "any_agent": ("agent:parity", "agent", [{"sub": "another-person", "why": "registered"}]),
    "other_person": ("another-person", "user", None),
    "unknown_requester": ("agent:parity", "agent", None),
}
_SECOND_PERSON: Final = ("any_agent", "other_person", "unknown_requester")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with approve_env(monkeypatch):
        yield


def _request(
    level: str = "dangerous",
    *,
    relation: str = "other_person",
    op_id: str = _OP,
    params: dict[str, Any] | None = None,
    preview: dict[str, Any] | None = None,
    rights_change: bool = False,
) -> ApprovalRequest:
    sub, kind, behind = _ASKERS[relation]
    effect: dict[str, Any] = {"safety_level": level, "registered_level": level}
    if preview is not None:
        effect["preview"] = preview
    return ApprovalRequest(
        id=uuid.uuid4(),
        tenant_id=TENANT,
        principal_sub=sub,
        principal_kind=kind,
        op_id=op_id,
        connector_id="parity-1.x",
        params=params or {},
        proposed_effect=effect,
        people_behind=behind,
        status="pending",
        rights_change=rights_change,
    )


def _policy(stricter: bool) -> ApprovePolicy:
    if not stricter:
        return ApprovePolicy()
    parsed = parse_policy_file(_STRICTER.encode())
    assert parsed.model is not None, parsed.mistakes
    return ApprovePolicy(None, document_of(parsed.model))


def _login(
    role: Role,
    *,
    web: bool = True,
    sub: str = _PERSON,
    approver: bool = False,
    tenant_chosen: bool = True,
) -> Operator:
    return Operator(
        sub=sub,
        raw_jwt="<jwt>",
        tenant_id=TENANT,
        tenant_role=tenant_role_of(role),
        platform_admin=role == "Platform Admin",
        web_session=web,
        approver=approver,
        tenant_chosen=tenant_chosen,
    )


def _click(operator: Operator, request: ApprovalRequest, policy: ApprovePolicy) -> str | None:
    """The rule that allows the click of *operator*, or ``refused:<rule>``."""
    try:
        return check_may_decide(operator, request, policy).rule
    except (UnauthorizedApprovalError, SelfApprovalForbiddenError) as exc:
        return f"refused:{exc.rule}"


def _asked(who: DecidingPerson, request: ApprovalRequest, policy: ApprovePolicy) -> str | None:
    try:
        return may_decide(who, request, policy).rule
    except (UnauthorizedApprovalError, SelfApprovalForbiddenError) as exc:
        return f"refused:{exc.rule}"


def _click_roles(request: ApprovalRequest, policy: ApprovePolicy) -> list[str]:
    """The roles whose click in the web console goes through, for a second person."""
    return [
        role
        for role in ROLES
        if not (_click(_login(role), request, policy) or "refused:").startswith("refused:")
    ]


def _special_requests() -> dict[str, ApprovalRequest]:
    login_realm = {"grant": {"user_id": _LOGIN, "group_id": _GROUP, "login_realm": True}}
    platform_card = {
        "grant": {
            "user_id": _LOGIN,
            "group_id": _GROUP,
            "login_realm": True,
            "platform_admin": True,
            "platform_admin_reason": "It gives platform admin rights.",
        }
    }
    member_add = {"user_id": _LOGIN, "group_id": _GROUP}
    return {
        "rights_change": _request("caution", rights_change=True),
        "login_realm": _request(
            "dangerous", op_id="keycloak.group.member.add", params=member_add, preview=login_realm
        ),
        "platform_admin_card": _request(
            "dangerous",
            op_id="keycloak.group.member.add",
            params=member_add,
            preview=platform_card,
        ),
        "role_floor": _request("caution", op_id="targets.register"),
    }


def _cells() -> list[Any]:
    cells = [
        pytest.param(
            _request(level, relation=relation),
            stricter,
            id=f"{'stricter' if stricter else 'default'}-{level}-{relation}",
        )
        for stricter in (False, True)
        for level in _LEVELS
        for relation in _SECOND_PERSON
    ]
    cells += [
        pytest.param(request, False, id=name) for name, request in _special_requests().items()
    ]
    return cells


@pytest.mark.parametrize(("request_row", "stricter"), _cells())
def test_the_list_names_exactly_the_roles_whose_click_goes_through(
    request_row: ApprovalRequest, stricter: bool
) -> None:
    policy = _policy(stricter)

    listed = list(deciders_of(request_row, policy).roles)

    assert listed == _click_roles(request_row, policy)
    assert listed, "every cell of this table has at least one role that may approve"


def test_the_special_requests_raise_the_lowest_role() -> None:
    """Without the role rules the approve rule alone would let an Operator approve these."""
    assert {"keycloak.group.member.add", "keycloak.user.reset_password"} <= set(GRANT_OPS)
    found = {name: deciders_of(row, ApprovePolicy()) for name, row in _special_requests().items()}

    assert {name: list(d.roles) for name, d in found.items()} == {
        "rights_change": ["Admin", "Platform Admin"],
        "login_realm": ["Platform Admin"],
        "platform_admin_card": ["Platform Admin"],
        "role_floor": ["Admin", "Platform Admin"],
    }
    assert found["rights_change"].rule == "approve:rights_change"
    assert found["role_floor"].rule == "approve:operation_role"


def _door_cells() -> list[Any]:
    return [
        pytest.param(role, relation, web, id=f"{role}-{relation}-{'console' if web else 'token'}")
        for role in ROLES
        for relation in _ASKERS
        for web in (True, False)
    ]


@pytest.mark.parametrize(("role", "relation", "web"), _door_cells())
def test_the_door_and_the_value_function_give_the_same_answer(
    role: Role, relation: str, web: bool
) -> None:
    """For every role and relation, also the person's own, on plain and special requests."""
    policy = _policy(stricter=True)
    login = _login(role, web=web)
    rows = [_request(level, relation=relation) for level in _LEVELS]
    rows += [
        _request("dangerous", relation=relation, rights_change=True),
        _request("caution", relation=relation, op_id="targets.register"),
    ]
    for row in rows:
        assert _click(login, row, policy) == _asked(deciding_person(login, row), row, policy)


def test_the_values_hold_the_relation_and_the_place_of_the_click() -> None:
    row = _request("dangerous", relation="own_agent")
    who = deciding_person(_login("Admin", web=False), row)

    assert (who.role, who.relation, who.web_console, who.platform_admin) == (
        "Admin",
        "own_agent",
        False,
        False,
    )
    assert who.change_is_for_them is False
    assert who.human


def test_a_machine_login_and_a_reader_are_refused_as_values_too() -> None:
    row = _request("safe")
    agent = Operator(
        sub="agent:parity",
        raw_jwt="<jwt>",
        tenant_id=TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.AGENT,
    )
    reader = _login("Reader")

    assert _asked(deciding_person(agent, row), row, ApprovePolicy()) == _click(
        agent, row, ApprovePolicy()
    )
    assert _click(agent, row, ApprovePolicy()) == "refused:floor:agent_never_approves"
    assert _asked(deciding_person(reader, row), row, ApprovePolicy()) == _click(
        reader, row, ApprovePolicy()
    )
    assert (_click(reader, row, ApprovePolicy()) or "").startswith("refused:")


def test_the_login_a_password_change_is_for_never_approves_it() -> None:
    """The same Platform Admin may approve it for another login, not for their own."""
    row = _request(
        "dangerous",
        op_id="keycloak.user.reset_password",
        params={"id": _LOGIN},
        preview={"grant": {"user_id": _LOGIN, "login_realm": True, "for_login": True}},
    )
    for_them = _login("Platform Admin", sub=_LOGIN)
    another = _login("Platform Admin")

    assert deciding_person(for_them, row).change_is_for_them
    with pytest.raises(ApprovalRoleFloorError, match="password of your own login"):
        check_may_decide(for_them, row, ApprovePolicy())
    with pytest.raises(ApprovalRoleFloorError, match="password of your own login"):
        may_decide(deciding_person(for_them, row), row, ApprovePolicy())
    check_may_decide(another, row, ApprovePolicy())
    assert list(deciders_of(row, ApprovePolicy()).roles) == ["Platform Admin"]


# --- No role, with the reason ---------------------------------------------------------------


@pytest.mark.parametrize("card", [[], "not a card", 7])
def test_a_card_that_is_not_an_object_names_no_role(card: Any) -> None:
    row = _request("safe")
    row.proposed_effect = card

    found = deciders_of(row, ApprovePolicy())

    assert (found.roles, found.refusal) == ((), CANNOT_TELL)


_NOT_A_CARD: Final = pytest.mark.parametrize("card", [[], "not a card", 7])


@_NOT_A_CARD
@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_a_card_that_is_not_an_object_refuses_every_click(card: Any, decision: str) -> None:
    """The click says what the list says: MEHO cannot tell, so nobody may decide."""
    rows = [
        _request("safe"),
        _request("safe", relation="own"),
        _request("dangerous", op_id="keycloak.group.member.add", params={"user_id": _LOGIN}),
    ]
    for row in rows:
        row.proposed_effect = card
        for role in ROLES:
            with pytest.raises(ApprovalCardUnreadableError, match=CANNOT_TELL):
                check_may_decide(_login(role), row, ApprovePolicy(), decision=decision)
            with pytest.raises(ApprovalCardUnreadableError, match=CANNOT_TELL):
                may_decide(second_person(role, row), row, ApprovePolicy(), decision=decision)
        assert deciders_of(row, ApprovePolicy()).refusal == CANNOT_TELL


@_NOT_A_CARD
def test_the_may_i_approve_answer_says_cannot_tell_for_a_card_that_is_not_an_object(
    card: Any,
) -> None:
    row = _request("safe")
    row.proposed_effect = card

    for role in ("Operator", "Admin", "Platform Admin"):
        right = approve_right(_login(role), row, policy=ApprovePolicy())
        assert (right.may_approve, right.reason) == (False, ApproveRightReason.CANNOT_TELL)
        assert right.message == CANNOT_TELL


@_NOT_A_CARD
@pytest.mark.parametrize("door", ["rest", "console"])
def test_the_approve_and_the_reject_refuse_a_card_that_is_not_an_object(
    card: Any, door: str
) -> None:
    """No 500 and no approve: the request stays pending."""
    request_id = park("safe", principal_sub="another-person")
    _set_row(request_id, proposed_effect=card)
    admin = Approver("Platform Admin")

    approved = admin.approve(door, request_id)
    rejected = admin.reject(door, request_id)

    for response in (approved, rejected):
        if door == "rest":
            assert response.status_code == 403, response.text
        else:
            # The web console shows the refusal in its dialog.
            assert response.status_code == 200, response.text
            assert CANNOT_TELL in response.text
    assert status_of(request_id) == "pending"


def test_a_card_that_is_not_an_object_in_the_second_tenant_is_not_found_here() -> None:
    theirs = _park_in(_OTHER_TENANT, "safe")
    _set_row(theirs, proposed_effect="not a card")

    response = Approver("Platform Admin").approve("rest", theirs)

    assert response.status_code == 404, response.text


def _park_import(card: Any, tenant: uuid.UUID = TENANT) -> uuid.UUID:
    """A waiting policy import whose stored card is *card*."""
    request_id = _park_in(tenant, "dangerous")
    _set_row(request_id, op_id=POLICY_APPLY_OP_ID, proposed_effect=card)
    return request_id


def _approve_now(request_id: uuid.UUID, operator: Operator) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            await approve_request(session, request_id, operator=operator)

    asyncio.run(_do())


def _load(request_id: uuid.UUID) -> ApprovalRequest:
    async def _do() -> ApprovalRequest:
        async with get_sessionmaker()() as session:
            row = await session.get(ApprovalRequest, request_id)
            assert row is not None
            return row

    return asyncio.run(_do())


@_NOT_A_CARD
def test_an_import_whose_card_is_not_an_object_says_cannot_tell_as_the_list_does(
    card: Any,
) -> None:
    """The import's own "can it still run" check never reads the card: no "no plan" answer."""
    request_id = _park_import(card)
    row = _load(request_id)

    for role in ("Admin", "Platform Admin"):
        with pytest.raises(ApprovalCardUnreadableError, match=CANNOT_TELL) as refused:
            _approve_now(request_id, _login(role))
        assert NO_PLAN_NOBODY_APPROVES not in str(refused.value)
    assert deciders_of(row, ApprovePolicy()).refusal == CANNOT_TELL
    assert asyncio.run(who_may_decide(row, ApprovePolicy())).refusal == CANNOT_TELL
    assert status_of(request_id) == "pending"


@_NOT_A_CARD
def test_the_approvals_list_says_cannot_tell_for_an_import_whose_card_is_not_an_object(
    card: Any,
) -> None:
    row = _load(_park_import(card))
    policy = asyncio.run(load_approve_policy(TENANT))

    right = approve_right_on_list(_login("Platform Admin"), row, policy=policy)

    assert (right.may_approve, right.message) == (False, CANNOT_TELL)
    assert registered_level(row) is None


def test_an_import_whose_card_has_no_plan_still_says_no_plan() -> None:
    """An empty object is a card: the import's own check answers, for the click and the list."""
    request_id = _park_import({})

    with pytest.raises(RightsChangeApprovalError, match=NO_PLAN_NOBODY_APPROVES):
        _approve_now(request_id, _login("Platform Admin"))
    found = asyncio.run(who_may_decide(_load(request_id), ApprovePolicy()))
    assert found.refusal == NO_PLAN_NOBODY_APPROVES


def test_an_import_of_the_second_tenant_whose_card_is_not_an_object_is_not_found_here() -> None:
    theirs = _park_import("not a card", _OTHER_TENANT)

    with pytest.raises(ApprovalNotFoundError):
        _approve_now(theirs, _login("Platform Admin"))
    assert status_of(theirs) == "pending"


def test_the_empty_card_stays_supported_and_counts_as_destructive() -> None:
    row = _request("safe")
    row.proposed_effect = {}

    assert list(deciders_of(row, ApprovePolicy()).roles) == ["Admin", "Platform Admin"]


def test_an_expired_request_names_no_role() -> None:
    row = _request("safe")
    row.status = "expired"

    found = deciders_of(row, ApprovePolicy())

    assert found.roles == ()
    assert found.refusal == EXPIRED_REASON_MESSAGES[ApprovalExpiredReason.DEADLINE_PASSED]


def _set_row(request_id: uuid.UUID, **values: Any) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = await session.get(ApprovalRequest, request_id)
            assert row is not None
            for name, value in values.items():
                setattr(row, name, value)

    asyncio.run(_do())


def _explain(request_id: uuid.UUID, tenant: uuid.UUID = TENANT) -> Any:
    answer = asyncio.run(explain_request(tenant_id=tenant, request_id=request_id))
    assert answer.request is not None
    return answer.request.approvers


def test_explain_and_the_window_name_no_role_for_an_expired_request() -> None:
    request_id = park("safe", principal_sub="another-person")
    _set_row(request_id, status="expired")

    approvers = _explain(request_id)
    response = Approver("Admin").open(request_id)

    assert approvers.roles == []
    assert approvers.reason == EXPIRED_REASON_MESSAGES[ApprovalExpiredReason.DEADLINE_PASSED]
    assert response.status_code == 200, response.text
    assert window_row(response.text, "data-approval-who-can-approve") is None
    assert 'data-approve-right="yes"' not in response.text


def test_explain_and_the_window_name_no_role_for_a_card_that_is_not_an_object() -> None:
    request_id = park("safe", principal_sub="another-person")
    _set_row(request_id, proposed_effect=[])

    approvers = _explain(request_id)
    response = Approver("Admin").open(request_id)

    assert (approvers.roles, approvers.reason) == ([], CANNOT_TELL)
    assert response.status_code == 200, response.text
    assert window_row(response.text, "data-approval-who-can-approve") == f"Nobody. {CANNOT_TELL}"
    assert 'data-approve-right="yes"' not in response.text


# --- A second tenant ------------------------------------------------------------------------


def _park_in(tenant: uuid.UUID, level: str) -> uuid.UUID:
    async def _do() -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            row = ApprovalRequest(
                tenant_id=tenant,
                principal_sub="another-person",
                principal_kind="user",
                op_id=_OP,
                connector_id=CONNECTOR,
                params=PARAMS,
                params_hash=compute_params_hash(PARAMS),
                proposed_effect={"safety_level": level, "registered_level": level},
                status="pending",
            )
            session.add(row)
            await session.flush()
            return row.id

    return asyncio.run(_do())


def _store_policy_in(tenant: uuid.UUID, text: str) -> None:
    parsed = parse_policy_file(text.encode())
    assert parsed.model is not None, parsed.mistakes
    model = parsed.model

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(TenantPolicy(tenant_id=tenant, document=document_of(model), set_by_sub="a"))

    asyncio.run(_do())


def test_each_tenant_list_reads_only_its_own_policy() -> None:
    """A stricter entry of the second tenant does not change the first tenant's list."""
    _store_policy_in(_OTHER_TENANT, _STRICTER)
    ours = _park_in(TENANT, "dangerous")
    theirs = _park_in(_OTHER_TENANT, "dangerous")

    assert _explain(ours).roles == ["Operator", "Admin", "Platform Admin"]
    assert _explain(theirs, _OTHER_TENANT).roles == ["Admin", "Platform Admin"]
    with pytest.raises(ApprovalNotFoundError):
        _explain(theirs, TENANT)


def test_our_stricter_entry_does_not_change_the_second_tenant_list() -> None:
    store_tenant_policy(_STRICTER)
    ours = _park_in(TENANT, "dangerous")
    theirs = _park_in(_OTHER_TENANT, "dangerous")

    assert _explain(ours).roles == ["Admin", "Platform Admin"]
    assert _explain(theirs, _OTHER_TENANT).roles == ["Operator", "Admin", "Platform Admin"]
    with pytest.raises(ApprovalNotFoundError):
        _explain(ours, _OTHER_TENANT)


# --- Only a person decides --------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["agent", "AGENT", "", "User", "robot", "service", "runner"])
def test_only_the_user_kind_counts_as_a_person(kind: str) -> None:
    """An unknown, empty or upper-case kind is no person: it never decides."""
    row = _request("safe")
    who = replace(second_person("Platform Admin", row), principal_kind=kind)

    assert who.human is False
    with pytest.raises(NonHumanApprovalError):
        may_decide(who, row, ApprovePolicy())
    assert second_person("Platform Admin", row).human is True


def test_a_reader_with_the_approver_flag_still_decides_nothing() -> None:
    reader = _login("Reader", approver=True)
    for level in _LEVELS:
        row = _request(level)
        assert (_click(reader, row, ApprovePolicy()) or "").startswith("refused:")
        assert _asked(deciding_person(reader, row), row, ApprovePolicy()) == _click(
            reader, row, ApprovePolicy()
        )
        assert "Reader" not in deciders_of(row, ApprovePolicy()).roles


def test_an_unreadable_policy_leaves_only_the_platform_admin() -> None:
    policy = ApprovePolicy(None, {"approvals": "not a part"})
    row = _request("safe")

    assert list(deciders_of(row, policy).roles) == ["Platform Admin"]
    assert _click_roles(row, policy) == ["Platform Admin"]
    with pytest.raises(UnauthorizedApprovalError, match="cannot be read"):
        check_may_decide(_login("Admin"), row, policy, decision="reject")


# --- MEHO's own login realm -------------------------------------------------------------------

_ASKER: Final = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def _login_realm_asked_by(sub: str) -> ApprovalRequest:
    row = _request(
        "dangerous",
        op_id="keycloak.group.member.add",
        params={"user_id": _LOGIN, "group_id": _GROUP},
        preview={"grant": {"user_id": _LOGIN, "group_id": _GROUP, "login_realm": True}},
    )
    row.principal_sub = sub
    return row


@pytest.mark.parametrize(
    ("asked_as", "clicks_as"), [(_ASKER, _ASKER.upper()), (_ASKER.upper(), _ASKER)]
)
@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_another_spelling_of_the_same_login_id_is_still_the_asker(
    asked_as: str, clicks_as: str, decision: str
) -> None:
    """Upper or lower case, it is one login.

    A platform admin who asked may decide a change in the login realm
    themselves, whatever way they asked. A change that sets the password of
    their own login still needs a second platform admin.
    """
    row = _login_realm_asked_by(asked_as)
    asker = _login("Platform Admin", sub=clicks_as)

    assert deciding_person(asker, row).relation == "own"
    check_may_decide(asker, row, ApprovePolicy(), decision=decision)

    own_password = _request(
        "dangerous",
        op_id="keycloak.user.reset_password",
        params={"id": asked_as},
        preview={"grant": {"user_id": asked_as, "login_realm": True, "for_login": True}},
    )
    own_password.principal_sub = asked_as
    assert deciding_person(asker, own_password).change_is_for_them
    with pytest.raises(ApprovalRoleFloorError, match="password of your own login"):
        check_may_decide(asker, own_password, ApprovePolicy(), decision=decision)
    check_may_decide(_login("Platform Admin"), own_password, ApprovePolicy(), decision=decision)


def test_a_platform_admin_with_no_chosen_tenant_has_no_platform_admin_mark() -> None:
    row = _login_realm_asked_by(_ASKER)
    no_tenant = _login("Platform Admin", tenant_chosen=False)

    assert deciding_person(no_tenant, row).platform_admin is False
    with pytest.raises(ApprovalRoleFloorError):
        check_may_decide(no_tenant, row, ApprovePolicy())
    assert deciding_person(_login("Platform Admin"), row).platform_admin is True
