# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every policy reason a caller can get has its plain part in plain words.

A reason has up to three parts: a machine code at the start (for example
``read_scope_denied:``), the plain part, and the bracket of the level in
force and the rule. Clients read the code and the bracket, so only the plain
part is checked here: no word with ``_`` in it, no role value
(``tenant_admin``, ``read_only``), no issue number, and no words only coders
know (``null``, ``wildcard``, ``dispatch``, ``principal``, ``auto-granted``).
Roles are named as people see them: Reader, Operator, Admin, Platform Admin.

The cases go through the real policy gate as a preview (``decide_only``),
for a person in the web console, an agent login and a service login:
an operation with the approval mark, a credential call, one that runs at
once, one that waits by its level, and one that is refused.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import AsyncIterator, Iterator

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    EndpointDescriptor,
    PermissionVerdict,
    ServicePrincipalGrant,
    Target,
)
from meho_backplane.operations._validate import (
    CREDENTIAL_WAIT_NOTE,
    REFUSALS_BEFORE_MODEL,
    policy_gate,
)
from meho_backplane.operations.decide_call import (
    PROTECTED_REALM_NOTE,
    REALM_NOT_KNOWN,
    ROLE_WAIT_NOTE,
    RULE_TEXTS,
)
from meho_backplane.operations.dispatcher import _no_preview_text
from meho_backplane.operations.grant_cover_check import GRANT_COVER_REFUSAL
from meho_backplane.operations.role_floors import (
    READER_CHANGE_SENTENCE,
    role_floor_denial,
    role_floor_for,
)
from meho_backplane.operations.service_read_scope_schemas import (
    ReadScopeEntry,
    ServiceReadScopeSet,
)
from meho_backplane.operations.service_read_scopes import ServiceReadScopeService
from meho_backplane.operations.typed_register import clear_typed_op_snapshot
from tests._agent_grants import give_read_everything
from tests._grant_rows import seed_grant_row
from tests._hard_to_undo_helpers import TENANT, add_connector, finish, seed_target, start
from tests.test_policy_switch_cells import (
    _CONNECTOR,
    _CREDENTIAL_READ,
    _FACTS,
    _NONE,
    _PRODUCT,
    _SERVICE,
    _built_in,
    _caller,
    _op_id,
    _register,
)

_AGENT_CLIENT = "agent:plain-words"
_OTHER_TENANT = uuid.UUID("00000000-0000-0000-0000-000000007864")

_MACHINE_CODE = re.compile(r"^[a-z_]+: ")
_BRACKETS = re.compile(r"\((?:level in force:|rule) [^)]*\)")
_COMMAND = re.compile(r"`[^`]*`")
_CODE_WORD = re.compile(r"\b[A-Za-z]+_[A-Za-z_]+\b")
_ROLE_NAMES = re.compile(r"\bthe (\w+) role\b|\byour role is (\w+)")
_PEOPLE_ROLES = {"Reader", "Operator", "Admin"}
_JARGON = ("null", "wildcard", "dispatch", "principal", "auto-granted", "auto-approved")


def _plain_part(reason: str, *names: str) -> str:
    """The plain part of *reason*: no machine code, no bracket, no op id or command."""
    text = reason
    for name in names:
        text = text.replace(repr(name), "").replace(name, "")
    text = _MACHINE_CODE.sub("", text)
    text = _COMMAND.sub("", text)
    return _BRACKETS.sub("", text)


def _assert_plain(reason: str | None, *names: str) -> None:
    if reason is None:
        return
    plain = _plain_part(reason, *names)
    assert not _CODE_WORD.findall(plain), reason
    assert not re.search(r"#\d", plain), reason
    for word in _JARGON:
        assert word not in plain.lower(), (word, reason)
    for found in _ROLE_NAMES.finditer(plain):
        role = found.group(1) or found.group(2)
        assert role in _PEOPLE_ROLES, (role, reason)


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    add_connector(_PRODUCT["product"], _PRODUCT["version"], _PRODUCT["impl_id"])
    yield
    finish()


@pytest.fixture
async def box(_env: None) -> AsyncIterator[tuple[dict[str, EndpointDescriptor], Target]]:
    """The made-up operations of each level, a credential read, and one target."""
    await give_read_everything(TENANT, _AGENT_CLIENT)
    for level, facts in _FACTS.items():
        await _register(_op_id(level), level, **facts)
    await _register(
        _CREDENTIAL_READ, "dangerous", **{**_NONE, "effect": "read", "credential": "read"}
    )
    target_id = await seed_target("plain-box-01", product="cellbox", version="1.x")
    async with get_sessionmaker()() as session:
        rows = {
            row.op_id: row
            for row in (
                await session.scalars(
                    select(EndpointDescriptor).where(EndpointDescriptor.impl_id == "cellbox")
                )
            ).all()
        }
        target = await session.get(Target, target_id)
        session.expunge_all()
    assert target is not None
    yield rows, target


async def _targets_register() -> EndpointDescriptor:
    """The stored row of the built-in ``targets.register``, which needs the Admin role."""
    clear_typed_op_snapshot()
    try:
        return await _built_in("targets.register")
    finally:
        clear_typed_op_snapshot()


def _agent(role: str = "Operator") -> Operator:
    return _caller("service_agent", role).model_copy(
        update={"principal_kind": PrincipalKind.AGENT, "client_id": _AGENT_CLIENT}
    )


async def _decide(
    operator: Operator, row: EndpointDescriptor, target: Target | None, connector_id: str
) -> tuple[PermissionVerdict, str | None]:
    return await policy_gate(
        operator=operator,
        descriptor=row,
        target=target,
        connector_id=connector_id,
        params={},
        decide_only=True,
    )


#: (case, operation level or op id) for the made-up operations.
_CASES: tuple[tuple[str, str], ...] = (
    ("runs at once", _op_id("safe")),
    ("waits by its level", _op_id("dangerous")),
    ("has the approval mark", _op_id("destructive")),
    ("credential call", _CREDENTIAL_READ),
)


@pytest.mark.asyncio
@pytest.mark.parametrize("who", ["person", "agent"])
async def test_each_kind_of_answer_has_a_plain_reason(
    box: tuple[dict[str, EndpointDescriptor], Target], who: str
) -> None:
    """A person and an agent get a plain reason for a run, a wait and a refusal."""
    rows, target = box
    caller = _caller("person", "Operator") if who == "person" else _agent()
    expected = {
        "runs at once": PermissionVerdict.AUTO_EXECUTE,
        "waits by its level": PermissionVerdict.NEEDS_APPROVAL,
        "has the approval mark": PermissionVerdict.NEEDS_APPROVAL,
        "credential call": PermissionVerdict.NEEDS_APPROVAL,
    }
    for case, op_id in _CASES:
        verdict, reason = await _decide(caller, rows[op_id], target, _CONNECTOR)
        assert verdict is expected[case], (who, case, reason)
        if verdict is PermissionVerdict.NEEDS_APPROVAL:
            assert reason, (who, case)
        _assert_plain(reason, op_id)

    # The refusal: a person below the operation's role; an agent of a Reader asking a change.
    register = await _targets_register()
    if who == "person":
        verdict, reason = await _decide(caller, register, None, "targets-registry-1.x")
        assert verdict is PermissionVerdict.DENY
        assert reason is not None
        assert reason.startswith("targets.register needs the Admin role; your role is Operator")
        _assert_plain(reason, "targets.register")
    else:
        verdict, reason = await _decide(
            _agent("Reader"), rows[_op_id("caution")], target, _CONNECTOR
        )
        assert verdict is PermissionVerdict.DENY
        _assert_plain(reason, _op_id("caution"))
        # Below the operation's role an agent waits; the reason says who approves.
        verdict, reason = await _decide(caller, register, None, "targets-registry-1.x")
        assert verdict is PermissionVerdict.NEEDS_APPROVAL
        assert reason is not None and ROLE_WAIT_NOTE in reason
        _assert_plain(reason, "targets.register")


@pytest.mark.asyncio
async def test_a_service_login_gets_plain_cover_hint_and_scope_reasons(
    box: tuple[dict[str, EndpointDescriptor], Target],
) -> None:
    """A standing grant's cover, the grant with no target, and the read scope read plainly."""
    rows, target = box
    service = _caller("service_agent", "Operator")
    caution = rows[_op_id("caution")]

    # A grant with no target does not cover a call on a target: the wait says why.
    await seed_grant_row(
        model=ServicePrincipalGrant,
        tenant_id=TENANT,
        principal_sub=_SERVICE,
        op_id=caution.op_id,
        connector_id=_CONNECTOR,
    )
    verdict, reason = await _decide(service, caution, target, _CONNECTOR)
    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None
    assert "this service login has a standing grant with no target" in reason
    _assert_plain(reason, caution.op_id)

    # A grant on this target covers the call: the run says which grant.
    grant_id = await seed_grant_row(
        model=ServicePrincipalGrant,
        tenant_id=TENANT,
        principal_sub=_SERVICE,
        op_id=caution.op_id,
        connector_id=_CONNECTOR,
        target_id=target.id,
    )
    verdict, reason = await _decide(service, caution, target, _CONNECTOR)
    assert verdict is PermissionVerdict.AUTO_EXECUTE
    assert reason == f"standing grant {grant_id} covers this call"
    _assert_plain(reason, str(grant_id))

    # A read outside the read scope is refused.
    await ServiceReadScopeService().set(
        TENANT, _SERVICE, "op-admin", ServiceReadScopeSet(entries=[ReadScopeEntry(no_target=True)])
    )
    verdict, reason = await _decide(service, rows[_op_id("safe")], target, _CONNECTOR)
    assert verdict is PermissionVerdict.DENY
    assert reason is not None
    assert reason.startswith("read_scope_denied: ")
    assert f"read scope of service login {_SERVICE!r}" in reason
    _assert_plain(reason, str(target.id), _SERVICE, target.name)


@pytest.mark.asyncio
async def test_a_grant_of_another_tenant_gives_no_hint_and_no_cover(
    box: tuple[dict[str, EndpointDescriptor], Target],
) -> None:
    """A second tenant's grants, with and without a target, change nothing in this tenant."""
    rows, target = box
    caution = rows[_op_id("caution")]
    for target_id in (None, target.id):
        await seed_grant_row(
            model=ServicePrincipalGrant,
            tenant_id=_OTHER_TENANT,
            principal_sub=_SERVICE,
            op_id=caution.op_id,
            connector_id=_CONNECTOR,
            target_id=target_id,
        )
    verdict, reason = await _decide(
        _caller("service_agent", "Operator"), caution, target, _CONNECTOR
    )
    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None
    assert "standing grant" not in reason
    _assert_plain(reason, caution.op_id)


def test_every_fixed_reason_text_is_plain() -> None:
    """The rule texts and notes that the gate puts into a reason, one by one."""
    texts = [
        *RULE_TEXTS.values(),
        *REFUSALS_BEFORE_MODEL.values(),
        ROLE_WAIT_NOTE,
        CREDENTIAL_WAIT_NOTE,
        GRANT_COVER_REFUSAL,
        PROTECTED_REALM_NOTE,
        REALM_NOT_KNOWN,
        READER_CHANGE_SENTENCE,
        _no_preview_text("cellbox.box.destructive"),
    ]
    for text in texts:
        _assert_plain(text, "cellbox.box.destructive")


def test_the_role_floor_names_roles_as_people_see_them() -> None:
    """Each role below the floor is named as people see it; at or above it, no text."""
    op_id = "targets.register"
    assert role_floor_for(op_id) is TenantRole.TENANT_ADMIN
    assert (
        role_floor_denial(op_id, TenantRole.READ_ONLY)
        == "targets.register needs the Admin role; your role is Reader"
    )
    assert (
        role_floor_denial(op_id, TenantRole.OPERATOR)
        == "targets.register needs the Admin role; your role is Operator"
    )
    assert role_floor_denial(op_id, TenantRole.TENANT_ADMIN) is None
    # An operation with no floor has no text, also for the lowest role.
    assert role_floor_denial("cellbox.box.no-floor", TenantRole.READ_ONLY) is None
    assert role_floor_denial("", TenantRole.READ_ONLY) is None
