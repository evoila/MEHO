# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for ``targets.mark_high_risk`` and ``targets.unmark_high_risk``.

* **Registration** -- both are ``destructive``, with a ``tenant_admin`` role
  floor and a preview that says what else is affected.
* **Set** -- an Operator who asks is refused; an Operator's agent waits, an
  Operator cannot approve, an Admin's approve sets the mark.
* **Take off** -- an Admin who is no Platform Admin is refused; an Admin's
  agent waits, an Admin cannot approve, a Platform Admin's approve in the
  web console takes the mark off.
* **Refused for everyone** -- a take-off on MEHO's own secret store,
  before the call waits and again when it runs.
* **A Keycloak target** -- a take-off reads the target's login keys when it
  runs. MEHO's own keys: refused, and MEHO stores its own mark. Keys MEHO
  cannot read, or a key list that proves nothing: refused. Other keys: the
  target is lowered. An address change during the read: refused. The
  preview and the audit row name the answer. The key lists are answered at
  the HTTP level.
* **Grants** -- no standing grant covers a take-off.
* **Bad input** -- a target of another tenant, a missing target, a missing
  reason and a reason that looks like a secret.
* **A target the caller may not see** -- a hosted agent with a list of
  connectors, and an MCP session whose profile leaves the connector out, get
  the answer of a missing target in the preview, before the call waits and
  when it runs.
* **Policy for the target** -- an agent grant that refuses the operation on
  one target refuses the call before it waits, and the approved run when
  the grant was made while the call waited. When the check ahead of the
  wait finds the block list unreadable, the preview and the call answer
  ``principal_block_check_unavailable``, and no request is stored.
* **Two targets** -- a call that carries a target of its own and names
  another one by id is refused before it waits and when it runs.
* **Approval** -- a target that changed while the call waited is not changed,
  also when the change commits right before the handler locks the row.
* **Platform Admin** -- the role a Platform Admin has in the tenant does not
  limit a take-off, and not the approve of a set.
* **Audit** -- the row of a run names the target in ``target_id``, and so do
  the rows of the request and of a run that MEHO refused.
"""

from __future__ import annotations

import inspect
import json
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import pytest_asyncio
import respx
from sqlalchemy import select

from meho_backplane.api.v1.targets import apply_target_update
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.principal_block import (
    PrincipalBlockedStepError,
    PrincipalBlockUnavailableError,
)
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import deregister_connector_v2, register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.connectors.targets import high_risk_ops
from meho_backplane.connectors.targets.high_risk_ops import (
    MARK_CAN_BE_TAKEN_OFF,
    MARK_CHANGE,
    MARK_OFF_KEYCLOAK_AFTER_KEY_CHECK,
    MARK_STAYS_ON_MEHO_OWN,
    ONLY_PLATFORM_ADMIN_APPROVES,
    TARGETS_MARK_HIGH_RISK_OP_ID,
    TARGETS_UNMARK_HIGH_RISK_OP_ID,
    UNMARK_CAN_BE_SET_AGAIN,
    UNMARK_CHANGE,
    register_targets_high_risk_operations,
)
from meho_backplane.connectors.targets.ops import (
    TARGETS_REGISTRY_CONNECTOR_ID,
    TARGETS_REMOVE_OP_ID,
    register_targets_registry_operations,
)
from meho_backplane.connectors.targets.update import (
    TARGETS_UPDATE_OP_ID,
    register_targets_update_operation,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AgentPermission,
    ApprovalRequest,
    AuditLog,
    EndpointDescriptor,
    ServicePrincipalGrant,
    TenantPolicy,
)
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._preview import has_blast_radius_preview
from meho_backplane.operations._principal_block_gate import UNAVAILABLE_ERROR_CODE
from meho_backplane.operations._target_connector_limit import connector_id_of, connector_limit
from meho_backplane.operations.approval_parent_check import parent_check_value
from meho_backplane.operations.approval_queue import (
    ApprovalGroupForbiddenError,
    ApprovalRoleFloorError,
    RightsChangeApprovalError,
    approve_request,
    composite_resume_binding,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.approved_run_rights import (
    approved_call_refusal_on,
    bind_approved_run,
)
from meho_backplane.operations.change_reason import REASON_HOLDS_SECRET
from meho_backplane.operations.grant_approval import RIGHTS_CHANGE_CONSOLE_ONLY
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from meho_backplane.operations.role_floors import has_requester_check, role_floor_for
from meho_backplane.operations.service_grants import cover_refusal_by_level
from meho_backplane.policy.document import document_of, parse_policy_file
from meho_backplane.settings import get_settings
from meho_backplane.targets.high_risk import is_high_risk
from meho_backplane.targets.schemas import TargetUpdate
from tests._fresh_sign_in_proof import fresh_proof
from tests._grant_rows import seed_grant_row
from tests._people_behind_helpers import give_known_person
from tests._secret_reason import assert_no_trace, made_up_key

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import (
    DEFAULT_TENANT_ID,
    make_rsa_keypair,
    mock_discovery_and_jwks,
    public_jwks,
)
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._targets_helpers import _insert_target

_TENANT_ID = uuid.UUID(DEFAULT_TENANT_ID)
_OTHER_TENANT_ID = uuid.UUID("00000000-0000-4000-8000-0000000000b0")
_MARK = TARGETS_MARK_HIGH_RISK_OP_ID
_UNMARK = TARGETS_UNMARK_HIGH_RISK_OP_ID
_REASON = "the system is a plain test box"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()


@pytest_asyncio.fixture(autouse=True)
async def _registered_ops(_settings_env: None) -> AsyncIterator[None]:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_targets_high_risk_operations(embedding_service=service)
    yield


def _login(
    sub: str,
    *,
    kind: PrincipalKind = PrincipalKind.USER,
    tenant_id: uuid.UUID = _TENANT_ID,
    role: TenantRole = TenantRole.TENANT_ADMIN,
    platform_admin: bool = False,
    web_session: bool = False,
) -> Operator:
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=tenant_id,
        tenant_role=role,
        principal_kind=kind,
        platform_admin=platform_admin,
        web_session=web_session,
    )


def _operator_person(*, web_session: bool = False) -> Operator:
    return _login("p-operator", role=TenantRole.OPERATOR, web_session=web_session)


def _admin(sub: str = "p-admin", *, web_session: bool = True) -> Operator:
    return _login(sub, web_session=web_session)


def _platform_admin(sub: str = "p-platform", *, web_session: bool = True) -> Operator:
    return _login(sub, platform_admin=True, web_session=web_session)


def _agent(role: TenantRole) -> Operator:
    return _login(f"agent:{role.value}", kind=PrincipalKind.AGENT, role=role)


def _args(op_id: str, target_id: uuid.UUID | str, **params: Any) -> dict[str, Any]:
    return {
        "connector_id": TARGETS_REGISTRY_CONNECTOR_ID,
        "op_id": op_id,
        "params": {"target_id": str(target_id), **params},
    }


async def _ask(caller: Operator, op_id: str, target_id: uuid.UUID | str, **params: Any) -> Any:
    """Preview the call, then make it with the preview hash, as every caller must."""
    args = _args(op_id, target_id, **params)
    preview = await preview_operation(caller, args)
    if preview.get("status") != "ok":
        return preview
    return await call_operation(caller, {**args, "preview_hash": preview.get("preview_hash")})


async def _park(caller: Operator, op_id: str, target_id: uuid.UUID, **params: Any) -> uuid.UUID:
    if caller.principal_kind is not PrincipalKind.USER:
        await give_known_person(caller)
    call = await _ask(caller, op_id, target_id, **params)
    assert call["status"] == "awaiting_approval", call
    return uuid.UUID(str(call["extras"]["approval_request_id"]))


async def _approve(request_id: uuid.UUID, approver: Operator) -> Any:
    """Approve as *approver*, signed in just now (their own change of rights needs that)."""
    async with get_sessionmaker()() as session:
        request = await approve_request(
            session, request_id, operator=approver, approval_auth=fresh_proof()
        )
        await session.commit()
    return await resume_dispatch_after_approval(operator=approver, request=request)


async def _refused_approve(request_id: uuid.UUID, approver: Operator) -> Exception:
    async with get_sessionmaker()() as session:
        with pytest.raises(
            (ApprovalRoleFloorError, ApprovalGroupForbiddenError, RightsChangeApprovalError)
        ) as refused:
            await approve_request(session, request_id, operator=approver)
        await session.rollback()
    return refused.value


async def _run_approved(
    caller: Operator, op_id: str, target_id: uuid.UUID | str, **params: Any
) -> Any:
    """Run the handler as MEHO runs it after an approval."""
    return await dispatch(
        operator=caller,
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        op_id=op_id,
        target=None,
        params={"target_id": str(target_id), **params},
        _approved=True,
    )


async def _seed(name: str, *, tenant_id: uuid.UUID = _TENANT_ID, **fields: Any) -> TargetORM:
    values: dict[str, Any] = {"product": "ssh", "host": f"{name}.example.test", **fields}
    return await _insert_target(tenant_id=tenant_id, name=name, **values)


async def _marked(name: str, source: str = "admin", **fields: Any) -> TargetORM:
    return await _seed(name, high_risk=True, high_risk_source=source, **fields)


async def _row(target_id: uuid.UUID) -> TargetORM:
    async with get_sessionmaker()() as session:
        row = await session.get(TargetORM, target_id)
    assert row is not None
    return row


async def _set(target_id: uuid.UUID, field: str, value: Any) -> None:
    async with get_sessionmaker()() as session, session.begin():
        stored = await session.get(TargetORM, target_id)
        assert stored is not None
        setattr(stored, field, value)


async def _mark_of(target_id: uuid.UUID) -> tuple[bool, str | None]:
    row = await _row(target_id)
    return row.high_risk, row.high_risk_source


async def _approval_rows() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(ApprovalRequest))).scalars().all())


async def _audit_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(AuditLog))).scalars().all())


async def _descriptor(op_id: str) -> EndpointDescriptor:
    async with get_sessionmaker()() as session:
        return (
            await session.execute(
                select(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id)
            )
        ).scalar_one()


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("op_id", [_MARK, _UNMARK])
async def test_both_operations_are_destructive_with_the_affected_preview(op_id: str) -> None:
    row = await _descriptor(op_id)

    assert row.source_kind == "typed"
    assert (row.product, row.version, row.impl_id) == ("targets", "1.x", "targets-registry")
    assert row.safety_level == "destructive"
    assert row.requires_approval is True
    assert row.changes_rights is True
    assert row.parameter_schema["additionalProperties"] is False
    assert "name" not in row.parameter_schema["properties"]
    assert has_blast_radius_preview(op_id) is True


async def test_the_set_needs_the_admin_role_and_the_take_off_a_platform_admin() -> None:
    assert role_floor_for(_MARK) is TenantRole.TENANT_ADMIN
    assert role_floor_for(_UNMARK) is TenantRole.TENANT_ADMIN
    # The take-off asks for more than the Admin role, in its own check.
    assert has_requester_check(_UNMARK) is True


async def test_the_take_off_needs_a_reason_and_the_set_does_not() -> None:
    assert (await _descriptor(_MARK)).parameter_schema["required"] == ["target_id"]
    assert (await _descriptor(_UNMARK)).parameter_schema["required"] == ["target_id", "reason"]


# ---------------------------------------------------------------------------
# Set
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("web_session", [True, False])
async def test_an_operator_who_asks_to_set_the_mark_is_refused(web_session: bool) -> None:
    row = await _seed(f"operator-asks-{web_session}")

    call = await _ask(_operator_person(web_session=web_session), _MARK, row.id)

    assert call["status"] == "denied", call
    assert "tenant_admin" in str(call.get("error"))
    assert await _approval_rows() == []
    assert await _mark_of(row.id) == (False, None)


async def test_an_operators_agent_waits_and_only_an_admin_approves_the_set() -> None:
    row = await _seed("agent-sets")

    request_id = await _park(_agent(TenantRole.OPERATOR), _MARK, row.id)
    assert await _mark_of(row.id) == (False, None)

    await _refused_approve(request_id, _operator_person(web_session=True))
    assert await _mark_of(row.id) == (False, None)

    result = await _approve(request_id, _admin())

    assert result.status == "ok", result
    assert result.result["changed"] is True
    assert await _mark_of(row.id) == (True, "admin")


async def test_an_admin_asks_and_approves_the_own_request() -> None:
    row = await _seed("admin-sets")
    admin = _admin()

    request_id = await _park(admin, _MARK, row.id)
    assert await _mark_of(row.id) == (False, None)
    result = await _approve(request_id, admin)

    assert result.status == "ok", result
    assert await _mark_of(row.id) == (True, "admin")


async def test_a_call_with_no_preview_hash_is_refused() -> None:
    row = await _seed("no-preview")

    call = await call_operation(_admin(), _args(_MARK, row.id))

    assert call["status"] == "denied", call
    assert call["extras"]["error_code"] == "preview_binding_required"
    assert await _approval_rows() == []
    assert await _mark_of(row.id) == (False, None)


async def test_a_set_on_a_marked_target_keeps_who_set_the_mark() -> None:
    row = await _marked("kept", source="meho", product="vault")

    result = await _run_approved(_admin(), _MARK, row.id)

    assert result.status == "ok", result
    assert result.result["changed"] is False
    assert await _mark_of(row.id) == (True, "meho")


async def test_a_set_on_one_of_mehos_own_components_stores_mehos_mark() -> None:
    row = await _seed("own-store", product="vault")

    result = await _run_approved(_admin(), _MARK, row.id)

    assert result.status == "ok", result
    assert await _mark_of(row.id) == (True, "meho")


async def test_a_set_on_a_lowered_keycloak_target_marks_it_again() -> None:
    row = await _seed("kc-lowered", product="keycloak", high_risk=False, high_risk_source="admin")

    result = await _run_approved(_admin(), _MARK, row.id)

    assert result.status == "ok", result
    assert await _mark_of(row.id) == (True, "admin")


# ---------------------------------------------------------------------------
# Take off
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("web_session", [True, False])
async def test_an_admin_who_is_no_platform_admin_cannot_ask_for_a_take_off(
    web_session: bool,
) -> None:
    row = await _marked(f"admin-asks-{web_session}")

    call = await _ask(_admin(web_session=web_session), _UNMARK, row.id, reason=_REASON)

    assert call["status"] == "denied", call
    assert "Platform Admin" in str(call.get("error"))
    assert await _approval_rows() == []
    assert await _mark_of(row.id) == (True, "admin")


async def test_an_admins_agent_waits_and_only_a_platform_admin_takes_the_mark_off() -> None:
    row = await _marked("agent-takes-off")

    request_id = await _park(_agent(TenantRole.TENANT_ADMIN), _UNMARK, row.id, reason=_REASON)
    assert await _mark_of(row.id) == (True, "admin")

    refusal = await _refused_approve(request_id, _admin())
    assert isinstance(refusal, RightsChangeApprovalError)
    assert ONLY_PLATFORM_ADMIN_APPROVES in str(refusal)
    assert await _mark_of(row.id) == (True, "admin")

    result = await _approve(request_id, _platform_admin())

    assert result.status == "ok", result
    assert result.result["changed"] is True
    assert await _mark_of(row.id) == (False, None)


async def test_a_platform_admin_asks_and_approves_the_own_take_off() -> None:
    row = await _marked("platform-takes-off")
    platform_admin = _platform_admin()

    request_id = await _park(platform_admin, _UNMARK, row.id, reason=_REASON)
    result = await _approve(request_id, platform_admin)

    assert result.status == "ok", result
    assert await _mark_of(row.id) == (False, None)


async def test_a_platform_admins_approve_outside_the_web_console_is_refused() -> None:
    row = await _marked("token-approve")
    request_id = await _park(_agent(TenantRole.TENANT_ADMIN), _UNMARK, row.id, reason=_REASON)

    refusal = await _refused_approve(request_id, _platform_admin(web_session=False))

    assert RIGHTS_CHANGE_CONSOLE_ONLY in str(refusal)
    assert await _mark_of(row.id) == (True, "admin")


async def test_a_take_off_with_no_mark_changes_nothing() -> None:
    row = await _seed("never-marked")

    result = await _run_approved(_platform_admin(), _UNMARK, row.id, reason=_REASON)

    assert result.status == "ok", result
    assert result.result["changed"] is False
    assert await _mark_of(row.id) == (False, None)


# ---------------------------------------------------------------------------
# Refused for everyone
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("stored", [True, False], ids=["stored_mark", "no_stored_mark"])
@pytest.mark.parametrize("caller", ["platform_admin", "agent"])
async def test_a_take_off_on_mehos_own_secret_store_is_refused_for_everyone(
    stored: bool, caller: str
) -> None:
    fields = {"high_risk": True, "high_risk_source": "meho"} if stored else {}
    row = await _seed(f"own-vault-{stored}-{caller}", product="vault", **fields)
    asker = _platform_admin() if caller == "platform_admin" else _agent(TenantRole.TENANT_ADMIN)
    # The agent has a grant, so the operation's own check is what refuses.
    await give_known_person(asker)

    preview = await preview_operation(asker, _args(_UNMARK, row.id, reason=_REASON))
    call = await call_operation(asker, _args(_UNMARK, row.id, reason=_REASON))

    for answer in (preview, call):
        assert answer["status"] != "ok", answer
        assert answer["status"] != "awaiting_approval", answer
        assert answer["extras"]["error_code"] == "refused_before_approval"
        assert "MEHO's own components" in str(answer.get("error"))
    assert await _approval_rows() == []
    assert is_high_risk(await _row(row.id)) is True


async def test_an_approved_take_off_is_refused_when_meho_marked_the_target_meanwhile() -> None:
    row = await _marked("marked-by-meho-later", source="meho")

    result = await _run_approved(_platform_admin(), _UNMARK, row.id, reason=_REASON)

    assert result.status == "error", result
    assert "MEHO's own components" in str(result.extras.get("exception_message") or result.error)
    assert await _mark_of(row.id) == (True, "meho")


# ---------------------------------------------------------------------------
# A Keycloak target: the take-off reads its login keys
# ---------------------------------------------------------------------------

#: A Keycloak target at a second name: it does not match MEHO's login address.
_KC_HOST = "kc-alias.test"
#: MEHO's own login key (served at MEHO's login address), and another key.
_MEHO_KEYS = public_jwks(make_rsa_keypair("meho-login-kid"))
_OTHER_KEYS = public_jwks(make_rsa_keypair("other-kid"))
#: The cloud metadata address: the address check of a target always refuses it.
_REFUSED_HOST = "169.254.169.254"

KeyAnswer = Callable[[httpx.Request], Any]


def _json(status: int, body: Any) -> KeyAnswer:
    return lambda _request: httpx.Response(status, json=body)


_SERVES_MEHO_KEYS = _json(200, _MEHO_KEYS)
_SERVES_OTHER_KEYS = _json(200, _OTHER_KEYS)
_NO_REALM = _json(404, {"error": "Realm does not exist"})
_NO_ROUTE = _json(404, {"error": "Unable to find matching target resource method"})


def _unreachable(_request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("connection refused")


def _blocked(_request: httpx.Request) -> httpx.Response:
    raise PrincipalBlockedStepError(unavailable=False)


def _certs_url(path: str) -> str:
    return f"https://{_KC_HOST}{path}/realms/meho/protocol/openid-connect/certs"


@contextmanager
def _login_keys(root: KeyAnswer, auth: KeyAnswer = _NO_REALM) -> Iterator[list[httpx.Request]]:
    """Answer MEHO's own key list, and the target's list at the root and at ``/auth``.

    Yields the requests the target got. Any other request fails the test.
    """
    sent: list[httpx.Request] = []

    def keep(answer: KeyAnswer) -> Callable[[httpx.Request], Any]:
        async def side_effect(request: httpx.Request) -> Any:
            sent.append(request)
            result = answer(request)
            return await result if inspect.isawaitable(result) else result

        return side_effect

    with respx.mock(assert_all_called=False) as router:
        mock_discovery_and_jwks(router, _MEHO_KEYS)
        router.get(_certs_url("")).mock(side_effect=keep(root))
        router.get(_certs_url("/auth")).mock(side_effect=keep(auth))
        yield sent


async def _keycloak(name: str, **fields: Any) -> TargetORM:
    values = {"host": _KC_HOST, "extras": {"managed_realm": "apps"}, **fields}
    return await _seed(name, product="keycloak", **values)


def _error_text(result: Any) -> str:
    return str(result.extras.get("exception_message") or result.error)


async def _take_off_audit(target_id: uuid.UUID) -> AuditLog:
    (audit,) = [
        row
        for row in await _audit_rows()
        if (row.payload or {}).get("op_id") == _UNMARK and row.target_id == target_id
    ]
    return audit


#: A Keycloak target as an Admin may leave it: high risk by default, marked
#: by an Admin, and lowered earlier.
_KEYCLOAK_STATES = pytest.mark.parametrize(
    "fields",
    [
        {},
        {"high_risk": True, "high_risk_source": "admin"},
        {"high_risk": False, "high_risk_source": "admin"},
    ],
    ids=["high_risk_by_default", "marked_by_an_admin", "lowered_before"],
)


@_KEYCLOAK_STATES
async def test_a_take_off_on_a_target_with_mehos_login_key_stores_mehos_mark_and_is_refused(
    fields: dict[str, Any],
) -> None:
    row = await _keycloak(f"kc-same-{len(fields)}-{fields.get('high_risk')}", **fields)
    platform_admin = _platform_admin()

    with _login_keys(_SERVES_MEHO_KEYS):
        ran = await _run_approved(platform_admin, _UNMARK, row.id, reason=_REASON)
    with _login_keys(_SERVES_OTHER_KEYS) as sent:
        again = await _run_approved(platform_admin, _UNMARK, row.id, reason=_REASON)

    assert ran.status == "error", ran
    assert "MEHO's own login" in _error_text(ran)
    assert await _mark_of(row.id) == (True, "meho")
    # MEHO's mark stays: a later take-off is refused without a key read.
    assert again.status == "error", again
    assert "MEHO's own components" in _error_text(again)
    assert sent == []
    assert await _mark_of(row.id) == (True, "meho")


async def test_meho_mark_stays_when_the_address_changes_later() -> None:
    row = await _keycloak("kc-same-then-moved")
    with _login_keys(_SERVES_MEHO_KEYS):
        await _run_approved(_platform_admin(), _UNMARK, row.id, reason=_REASON)

    async with get_sessionmaker()() as session, session.begin():
        stored = await session.get(TargetORM, row.id)
        assert stored is not None
        await apply_target_update(stored, TargetUpdate(host="kc-other.test"), _admin(), session)

    assert await _mark_of(row.id) == (True, "meho")


async def test_a_platform_admin_lowers_a_target_with_other_keys_and_a_move_undoes_it() -> None:
    row = await _keycloak("kc-other")
    platform_admin = _platform_admin()

    with _login_keys(_SERVES_OTHER_KEYS, _NO_ROUTE):
        request_id = await _park(_agent(TenantRole.TENANT_ADMIN), _UNMARK, row.id, reason=_REASON)
        result = await _approve(request_id, platform_admin)

    assert result.status == "ok", result
    assert result.result["changed"] is True
    assert await _mark_of(row.id) == (False, "admin")
    assert is_high_risk(await _row(row.id)) is False

    async with get_sessionmaker()() as session, session.begin():
        stored = await session.get(TargetORM, row.id)
        assert stored is not None
        await apply_target_update(stored, TargetUpdate(host="kc-moved.test"), _admin(), session)

    assert is_high_risk(await _row(row.id)) is True


#: Key reads that prove nothing. The take-off is refused for each.
_NOT_CHECKED_READS: dict[str, tuple[KeyAnswer, KeyAnswer]] = {
    "realm-missing-at-both-paths": (_NO_REALM, _NO_REALM),
    "route-404-at-both-paths": (_NO_ROUTE, _NO_ROUTE),
    "unreachable": (_unreachable, _unreachable),
    "server-error": (_json(503, {}), _NO_REALM),
    "not-json": (lambda _r: httpx.Response(200, text="<html></html>"), _NO_REALM),
    "no-key-list": (_json(200, {"items": []}), _NO_REALM),
    "empty-key-list": (_json(200, {"keys": []}), _NO_REALM),
    "malformed-entry": (_json(200, {"keys": [{"kty": "RSA", "kid": "x", "n": "!!"}]}), _NO_REALM),
    "other-keys-and-an-unreachable-path": (_SERVES_OTHER_KEYS, _unreachable),
    "block-list-refusal": (_blocked, _blocked),
}


@pytest.mark.parametrize(
    ("root", "auth"), list(_NOT_CHECKED_READS.values()), ids=list(_NOT_CHECKED_READS)
)
async def test_a_take_off_whose_key_read_proves_nothing_is_refused(
    root: KeyAnswer, auth: KeyAnswer
) -> None:
    row = await _keycloak(f"kc-unproven-{uuid.uuid4().hex[:8]}")

    with _login_keys(root, auth) as sent:
        ran = await _run_approved(_platform_admin(), _UNMARK, row.id, reason=_REASON)

    assert len(sent) == 2
    assert ran.status == "error", ran
    assert "could not prove" in _error_text(ran)
    assert await _mark_of(row.id) == (False, None)
    assert is_high_risk(await _row(row.id)) is True


async def test_a_take_off_whose_key_read_the_address_check_refuses_is_refused() -> None:
    row = await _keycloak("kc-refused-address", host=_REFUSED_HOST)

    with _login_keys(_SERVES_OTHER_KEYS) as sent:
        ran = await _run_approved(_platform_admin(), _UNMARK, row.id, reason=_REASON)

    assert sent == []
    assert ran.status == "error", ran
    assert "could not prove" in _error_text(ran)
    assert is_high_risk(await _row(row.id)) is True


@pytest.mark.parametrize("field", ["host", "port", "tls_server_name"])
async def test_an_address_edit_during_the_key_read_refuses_the_take_off(field: str) -> None:
    row = await _keycloak(f"kc-edited-{field}")
    new_value = 8443 if field == "port" else "kc-elsewhere.test"

    async def edit_then_answer(request: httpx.Request) -> httpx.Response:
        # No lock is held during the read, so this edit commits at once.
        await _set(row.id, field, new_value)
        return _SERVES_OTHER_KEYS(request)

    with _login_keys(edit_then_answer):
        ran = await _run_approved(_platform_admin(), _UNMARK, row.id, reason=_REASON)

    assert ran.status == "error", ran
    assert "run it again" in _error_text(ran)
    assert await _mark_of(row.id) == (False, None)
    assert is_high_risk(await _row(row.id)) is True


@pytest.mark.parametrize(
    ("root", "answer", "result_if_run"),
    [
        (_SERVES_MEHO_KEYS, "same_login_keys", "refused"),
        (_SERVES_OTHER_KEYS, "other_login_keys", "mark taken off"),
        (_unreachable, "not_checked", "refused"),
    ],
    ids=["same", "other", "not_checked"],
)
async def test_the_preview_and_the_audit_row_name_the_key_answer(
    root: KeyAnswer, answer: str, result_if_run: str
) -> None:
    row = await _keycloak(f"kc-named-{answer}", high_risk=True, high_risk_source="admin")
    platform_admin = _platform_admin()

    with _login_keys(root):
        preview = await preview_operation(platform_admin, _args(_UNMARK, row.id, reason=_REASON))
        ran = await _run_approved(platform_admin, _UNMARK, row.id, reason=_REASON)

    body = _shown(preview)
    assert body["login_keys"] == answer
    assert body["result_if_run"] == result_if_run
    assert (ran.status == "ok") is (answer == "other_login_keys"), ran
    assert (await _take_off_audit(row.id)).payload["login_keys"] == answer


@pytest.mark.parametrize(
    ("fields", "result_if_run"),
    [
        ({}, "mark taken off"),
        ({"high_risk": False, "high_risk_source": "admin"}, "no mark to take off"),
    ],
    ids=["high_risk_by_default", "lowered_before"],
)
async def test_the_preview_of_a_keycloak_take_off_names_the_mark_in_force(
    fields: dict[str, Any], result_if_run: str
) -> None:
    row = await _keycloak(f"kc-preview-{len(fields)}", **fields)

    with _login_keys(_SERVES_OTHER_KEYS):
        preview = await preview_operation(_platform_admin(), _args(_UNMARK, row.id, reason=_REASON))

    body = _shown(preview)
    assert body["high_risk_now"] is (not fields)
    assert body["result_if_run"] == result_if_run
    assert body["login_keys"] == "other_login_keys"


async def test_the_preview_of_a_read_only_agent_sends_no_key_read() -> None:
    row = await _keycloak("kc-read-only-agent")
    agent = _agent(TenantRole.READ_ONLY)
    await give_known_person(agent)

    with _login_keys(_SERVES_OTHER_KEYS) as sent:
        preview = await preview_operation(agent, _args(_UNMARK, row.id, reason=_REASON))

    assert sent == []
    assert "login_keys" not in str(preview)


async def test_the_preview_of_an_agent_the_policy_refuses_sends_no_key_read() -> None:
    row = await _keycloak("kc-refused-agent")
    agent = _agent(TenantRole.TENANT_ADMIN)
    await give_known_person(agent)
    await _refuse_agent_on(agent, _UNMARK, row.id)

    with _login_keys(_SERVES_OTHER_KEYS) as sent:
        preview = await preview_operation(agent, _args(_UNMARK, row.id, reason=_REASON))

    assert sent == []
    assert "login_keys" not in str(preview)
    assert await _mark_of(row.id) == (False, None)


async def test_the_key_read_of_one_take_off_is_not_named_in_the_next_audit_row() -> None:
    keycloak = await _keycloak("kc-first")
    plain = await _marked("plain-next")

    with _login_keys(_SERVES_OTHER_KEYS):
        await _run_approved(_platform_admin(), _UNMARK, keycloak.id, reason=_REASON)
    await _run_approved(_platform_admin(), _UNMARK, plain.id, reason=_REASON)

    assert "login_keys" not in (await _take_off_audit(plain.id)).payload


async def test_a_keycloak_take_off_asked_by_an_admin_is_refused_before_any_key_read() -> None:
    row = await _keycloak("kc-admin-asks")

    with _login_keys(_SERVES_OTHER_KEYS) as sent:
        call = await _ask(_admin(), _UNMARK, row.id, reason=_REASON)

    assert call["status"] == "denied", call
    assert "Platform Admin" in str(call.get("error"))
    assert await _approval_rows() == []
    assert await _mark_of(row.id) == (False, None)
    assert sent == []


async def test_a_keycloak_target_of_another_tenant_is_not_read_or_lowered() -> None:
    row = await _keycloak("kc-other-tenant", tenant_id=_OTHER_TENANT_ID)
    platform_admin = _platform_admin()

    with _login_keys(_SERVES_OTHER_KEYS) as sent:
        preview = await preview_operation(platform_admin, _args(_UNMARK, row.id, reason=_REASON))
        ran = await _run_approved(platform_admin, _UNMARK, row.id, reason=_REASON)

    _assert_no_target_shown(preview, row)
    assert ran.status == "error", ran
    assert "no live target" in _error_text(ran)
    assert sent == []
    assert await _mark_of(row.id) == (False, None)
    assert is_high_risk(await _row(row.id)) is True


# ---------------------------------------------------------------------------
# Grants
# ---------------------------------------------------------------------------


async def test_no_standing_grant_covers_a_take_off() -> None:
    row = await _marked("granted")
    service = _login("svc:mark-bot", kind=PrincipalKind.SERVICE)
    await seed_grant_row(
        model=ServicePrincipalGrant,
        tenant_id=_TENANT_ID,
        principal_sub=service.sub,
        op_id=_UNMARK,
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
    )

    refusal = await cover_refusal_by_level(_TENANT_ID, _UNMARK, await _descriptor(_UNMARK))
    call = await _ask(service, _UNMARK, row.id, reason=_REASON)

    assert refusal is not None
    assert call["status"] == "awaiting_approval", call
    assert await _mark_of(row.id) == (True, "admin")


# ---------------------------------------------------------------------------
# Bad input
# ---------------------------------------------------------------------------


def _shown(preview: dict[str, Any]) -> dict[str, Any]:
    """The preview body of a ``preview_operation`` answer."""
    assert preview["status"] == "ok", preview
    assert preview.get("preview_hash")
    body = preview["proposed_effect"]["preview"]
    assert isinstance(body, dict)
    return body


def _assert_no_target_shown(preview: dict[str, Any], row: TargetORM) -> None:
    """The preview says that no target has the id, and names nothing of *row*."""
    body = _shown(preview)
    assert body["target"] is None
    assert body["result_if_run"] == "fails"
    assert "no live target" in body["note"]
    assert "blast_radius" not in body
    for value in (row.name, row.host, row.product):
        assert value not in str(preview)


@pytest.mark.parametrize("op_id", [_MARK, _UNMARK])
async def test_a_target_of_another_tenant_is_not_found(op_id: str) -> None:
    row = await _marked("other-tenant", tenant_id=_OTHER_TENANT_ID, product="vault")
    params = {"reason": _REASON} if op_id == _UNMARK else {}
    platform_admin = _platform_admin()

    preview = await preview_operation(platform_admin, _args(op_id, row.id, **params))
    ran = await _run_approved(platform_admin, op_id, row.id, **params)

    _assert_no_target_shown(preview, row)
    assert ran.status == "error", ran
    assert "no live target" in str(ran.extras.get("exception_message") or ran.error)
    assert await _mark_of(row.id) == (True, "admin")


@pytest.mark.parametrize("target_id", [str(uuid.uuid4()), "not-a-uuid"], ids=["unknown", "no_uuid"])
async def test_the_preview_of_an_id_with_no_target_says_so(target_id: str) -> None:
    preview = await preview_operation(_admin(), _args(_MARK, target_id))

    body = _shown(preview)
    assert body["target"] is None
    assert body["result_if_run"] == "fails"


async def test_a_call_for_an_id_with_no_target_does_not_wait() -> None:
    call = await _ask(_admin(), _MARK, uuid.uuid4())

    assert call["status"] == "denied", call
    assert await _approval_rows() == []


# ---------------------------------------------------------------------------
# A target the caller may not see
# ---------------------------------------------------------------------------

#: A hosted agent with this list may use the target registry, and no target
#: of these tests: their products pick other connectors.
_REGISTRY_ONLY = frozenset({TARGETS_REGISTRY_CONNECTOR_ID})


@pytest.mark.parametrize("op_id", [_MARK, _UNMARK])
async def test_a_hosted_agent_gets_the_answer_of_a_missing_target_for_a_hidden_one(
    op_id: str,
) -> None:
    # MEHO's own secret store: a take-off on it is refused for a caller who sees it.
    row = await _marked(f"hidden-{op_id}", product="vault")
    params = {"reason": _REASON} if op_id == _UNMARK else {}
    agent = _agent(TenantRole.TENANT_ADMIN)
    await give_known_person(agent)
    args = _args(op_id, row.id, **params)

    missing = _args(op_id, uuid.uuid4(), **params)

    seen = await preview_operation(agent, args)
    with connector_limit(_REGISTRY_ONLY):
        preview = await preview_operation(agent, args)
        call = await call_operation(agent, {**args, "preview_hash": preview.get("preview_hash")})
        ran = await _run_approved(agent, op_id, row.id, **params)
        no_target_preview = await preview_operation(agent, missing)
        no_target_call = await call_operation(
            agent, {**missing, "preview_hash": no_target_preview.get("preview_hash")}
        )

    # Without the list the agent sees the target, or the refusal of its take-off.
    assert (row.name if op_id == _MARK else "MEHO's own components") in str(seen)
    # The preview: the same as for an id with no target.
    _assert_no_target_shown(preview, row)
    assert _shown(preview) == _shown(no_target_preview)
    # Before the wait: refused like a call for an id with no target; nothing waits.
    assert call["status"] == no_target_call["status"] == "denied", call
    assert call["error"] == no_target_call["error"]
    assert await _approval_rows() == []
    # The run: no target, and nothing changed.
    assert ran.status == "error", ran
    assert "no live target" in str(ran.extras.get("exception_message") or ran.error)
    assert await _mark_of(row.id) == (True, "admin")


async def test_a_target_id_that_is_no_uuid_is_an_error_that_names_the_field() -> None:
    result = await _run_approved(_admin(), _MARK, "not-a-uuid")

    assert result.status == "error", result
    assert "target_id" in str(result.extras.get("exception_message") or result.error)


@pytest.mark.parametrize("params", [{}, {"reason": "   "}], ids=["missing", "blank"])
async def test_a_take_off_with_no_reason_is_refused(params: dict[str, Any]) -> None:
    row = await _marked(f"no-reason-{len(params)}")

    call = await call_operation(_platform_admin(), _args(_UNMARK, row.id, **params))

    assert call["status"] == "error", call
    assert call["extras"]["error_code"] == "invalid_params"
    assert await _approval_rows() == []
    assert await _mark_of(row.id) == (True, "admin")


async def test_a_reason_that_looks_like_a_secret_is_refused_and_not_stored() -> None:
    row = await _marked("secret-reason")
    key = made_up_key()

    call = await _ask(_platform_admin(), _UNMARK, row.id, reason=key)
    ran = await _run_approved(_platform_admin(), _UNMARK, row.id, reason=key)

    assert call["status"] == "error", call
    assert REASON_HOLDS_SECRET in str(call)
    assert ran.status == "error", ran
    assert await _approval_rows() == []
    assert await _mark_of(row.id) == (True, "admin")
    assert_no_trace(key, call, ran.model_dump(), [row.payload for row in await _audit_rows()])


# ---------------------------------------------------------------------------
# Preview, approval and audit
# ---------------------------------------------------------------------------


def test_the_take_off_text_lifts_only_what_the_mark_adds() -> None:
    """The take-off removes only the mark's extra Admin need, not an operation's own rules.

    A destructive operation on the target, for example a robot delete,
    needs an Admin with or without the mark.
    """
    assert "the extra need for an Admin that the mark adds goes away" in UNMARK_CHANGE
    assert "every operation keeps its own approval rules" in UNMARK_CHANGE
    assert "no longer need an Admin" not in UNMARK_CHANGE


@pytest.mark.parametrize(
    ("op_id", "change", "params"),
    [(_MARK, MARK_CHANGE, {}), (_UNMARK, UNMARK_CHANGE, {"reason": _REASON})],
)
async def test_the_approval_card_names_the_target_and_what_changes(
    op_id: str, change: str, params: dict[str, Any]
) -> None:
    row = await _seed(f"card-{op_id}", fqdn="card.example.test", high_risk=op_id == _UNMARK)
    await _set(row.id, "high_risk_source", "admin" if op_id == _UNMARK else None)

    await _park(_agent(TenantRole.TENANT_ADMIN), op_id, row.id, **params)

    (request,) = await _approval_rows()
    assert request.proposed_effect is not None
    card = request.proposed_effect["preview"]
    target = {
        "id": str(row.id),
        "name": row.name,
        "product": "ssh",
        "host": row.host,
        "fqdn": "card.example.test",
    }
    assert card["target"] == target
    assert card["change"] == change
    assert request.proposed_effect["blast_radius"]["object"] == {"kind": "target", **target}
    assert request.proposed_effect["safety_level"] == "destructive"
    assert bool(request.rights_change) is (op_id == _UNMARK)


@pytest.mark.parametrize(
    ("op_id", "field", "value"),
    [
        (_MARK, "host", "moved-away.example.test"),
        (_UNMARK, "host", "moved-away.example.test"),
        (_UNMARK, "product", "linux"),
        (_UNMARK, "high_risk_source", "meho"),
    ],
)
async def test_a_target_that_changed_while_the_call_waited_is_not_changed(
    op_id: str, field: str, value: str
) -> None:
    row = await _seed(f"moved-{op_id}-{field}", high_risk=op_id == _UNMARK)
    await _set(row.id, "high_risk_source", "admin" if op_id == _UNMARK else None)
    params = {"reason": _REASON} if op_id == _UNMARK else {}
    request_id = await _park(_agent(TenantRole.TENANT_ADMIN), op_id, row.id, **params)
    before = await _mark_of(row.id)
    await _set(row.id, field, value)

    result = await _approve(request_id, _platform_admin())

    assert result.status != "ok", result
    # A target that MEHO marked meanwhile is refused one check earlier.
    earlier = field == "high_risk_source"
    assert result.extras["error_code"] == (
        "preview_changed_since_approval" if earlier else "object_changed_since_approval"
    )
    row_now = await _row(row.id)
    assert row_now.high_risk is before[0]
    assert getattr(row_now, field) == value
    # The audit history of the target: the request, the decision and the refused run.
    history = [r for r in await _audit_rows() if r.target_id == row.id]
    assert sorted(r.path for r in history) == [
        "approval.decision",
        "approval.request",
        "approval.resume",
    ]
    (refused,) = [r for r in history if r.path == "approval.resume"]
    assert refused.payload["result_status"] == result.extras["error_code"]
    assert refused.payload["op_id"] == op_id
    assert result.audit_id == refused.id


async def _make_a_sent_step(request_id: uuid.UUID) -> None:
    """Store a parent that had sent a request, as for a step of a multi-step operation."""
    parent = {"op_id": _MARK, "params": {}, "target": None, "request_sent": True}
    async with get_sessionmaker()() as session, session.begin():
        stored = await session.get(ApprovalRequest, request_id)
        assert stored is not None
        stored.resume_parent = parent
        stored.resume_parent_params_hash = parent_check_value(parent)


@pytest.mark.parametrize(("sent", "outcome"), [(False, "not_started"), (True, "uncertain")])
async def test_a_run_whose_preview_check_cannot_read_the_block_list_has_its_audit_row(
    sent: bool, outcome: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    row = await _seed(f"list-unreadable-run-{sent}")
    request_id = await _park(_agent(TenantRole.TENANT_ADMIN), _MARK, row.id)
    if sent:
        await _make_a_sent_step(request_id)
    before = await _mark_of(row.id)
    async with get_sessionmaker()() as session:
        request = await approve_request(
            session, request_id, operator=_platform_admin(), approval_auth=fresh_proof()
        )
        await session.commit()
    _list_unreadable_in_the_check(monkeypatch)

    result = await resume_dispatch_after_approval(operator=_platform_admin(), request=request)

    extras = result.extras or {}
    assert (result.status, extras.get("error_code"), extras.get("execution_outcome")) == (
        "error",
        UNAVAILABLE_ERROR_CODE,
        outcome,
    ), result
    assert await _mark_of(row.id) == before
    # The audit history of the target: the request, the decision and the stopped run.
    history = [r for r in await _audit_rows() if r.target_id == row.id]
    assert sorted(r.path for r in history) == [
        "approval.decision",
        "approval.request",
        "approval.resume",
    ]
    (stopped,) = [r for r in history if r.path == "approval.resume"]
    assert stopped.payload["result_status"] == UNAVAILABLE_ERROR_CODE
    assert stopped.payload["op_id"] == _MARK
    assert result.audit_id == stopped.id


async def test_the_check_on_the_target_asks_the_approve_rule_of_the_policy_at_the_run() -> None:
    """The check of an approved call on its target, asked directly with the target row.

    No real run reaches this state: the target's mark is on the approval
    card, so the state check refuses a target that changed while the call
    waited, before the handler runs
    (test_a_target_that_changed_while_the_call_waited_is_not_changed). This
    test asks approved_call_refusal_on itself: an Admin approved the set, the
    target got its mark, and then a stored policy lets only a Platform Admin
    approve a destructive change.
    """
    row = await _seed("checked-on-its-target")
    asker = _agent(TenantRole.OPERATOR)
    request_id = await _park(asker, _MARK, row.id)
    async with get_sessionmaker()() as session:
        await approve_request(session, request_id, operator=_admin())
        await session.commit()
    await _set(row.id, "high_risk", True)
    await _set(row.id, "high_risk_source", "admin")

    async def _check() -> Any:
        async with get_sessionmaker()() as session:
            request = await session.get(ApprovalRequest, request_id)
        assert request is not None
        with bind_approved_run(request):
            return await approved_call_refusal_on(
                operator=asker,
                requester_runs=True,
                descriptor=await _descriptor(_MARK),
                connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
                target=await _row(row.id),
                params={"target_id": str(row.id)},
            )

    assert await _check() is None
    stricter = parse_policy_file(
        b"policy: v1\napprovals:\n  levels:\n    destructive: Platform Admin\n"
    )
    assert stricter.model is not None, stricter.mistakes
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            TenantPolicy(
                tenant_id=_TENANT_ID, document=document_of(stricter.model), set_by_sub="fixture"
            )
        )

    refusal = await _check()

    assert refusal is not None
    assert refusal.code == "approver_may_not_approve_now"
    assert await _mark_of(row.id) == (True, "admin")


async def test_an_executed_call_writes_an_audit_row_that_names_the_target() -> None:
    row = await _seed("audited")

    result = await _run_approved(_admin(), _MARK, row.id)

    assert result.status == "ok", result
    (audit,) = [r for r in await _audit_rows() if (r.payload or {}).get("op_id") == _MARK]
    assert audit.method == "DISPATCH"
    assert audit.path == _MARK
    assert audit.payload["result_status"] == "ok"
    assert audit.target_id == row.id


async def test_a_refused_run_writes_an_audit_row_that_names_the_target() -> None:
    row = await _marked("audited-refusal", source="meho")

    result = await _run_approved(_platform_admin(), _UNMARK, row.id, reason=_REASON)

    assert result.status == "error", result
    (audit,) = [r for r in await _audit_rows() if (r.payload or {}).get("op_id") == _UNMARK]
    assert audit.target_id == row.id


async def test_the_audit_row_of_the_next_call_does_not_name_the_target() -> None:
    row = await _seed("audited-first")

    await _run_approved(_admin(), _MARK, row.id)
    await _run_approved(_admin(), _MARK, uuid.uuid4())

    audits = [r for r in await _audit_rows() if (r.payload or {}).get("op_id") == _MARK]
    assert sorted(str(a.target_id) for a in audits) == sorted([str(row.id), "None"])


# ---------------------------------------------------------------------------
# A change that commits right before the handler locks the row
# ---------------------------------------------------------------------------


async def _run_as_approved_request(request: ApprovalRequest, approver: Operator) -> Any:
    """Run the handler with the approval card bound, as the run after an approval does.

    The checks that run before the handler are left out on purpose: the test
    changes the target after them, right before the handler locks the row.
    """
    assert isinstance(request.params, dict)
    with composite_resume_binding(
        subop_op_id=request.op_id,
        subop_params_hash=request.params_hash,
        resume_parent=None,
        proposed_effect=request.proposed_effect,
    ):
        return await dispatch(
            operator=approver,
            connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
            op_id=request.op_id,
            target=None,
            params=dict(request.params),
            _approved=True,
        )


@pytest.mark.parametrize(
    ("op_id", "field", "value"),
    [
        (_MARK, "host", "moved-late.example.test"),
        (_UNMARK, "host", "moved-late.example.test"),
        (_MARK, "product", "linux"),
        (_UNMARK, "tls_server_name", "other.example.test"),
    ],
)
async def test_a_change_that_commits_right_before_the_lock_changes_nothing(
    op_id: str, field: str, value: str
) -> None:
    row = await _seed(f"late-{op_id}-{field}", high_risk=op_id == _UNMARK)
    await _set(row.id, "high_risk_source", "admin" if op_id == _UNMARK else None)
    params = {"reason": _REASON} if op_id == _UNMARK else {}
    await _park(_agent(TenantRole.TENANT_ADMIN), op_id, row.id, **params)
    (request,) = await _approval_rows()
    before = await _mark_of(row.id)
    await _set(row.id, field, value)

    result = await _run_as_approved_request(request, _platform_admin())

    assert result.status == "error", result
    assert "changed after the approval" in str(
        result.extras.get("exception_message") or result.error
    )
    assert await _mark_of(row.id) == before


@pytest.mark.parametrize("op_id", [_MARK, _UNMARK])
async def test_the_handler_runs_on_the_target_of_the_approval_card(op_id: str) -> None:
    row = await _seed(f"same-{op_id}", high_risk=op_id == _UNMARK)
    await _set(row.id, "high_risk_source", "admin" if op_id == _UNMARK else None)
    params = {"reason": _REASON} if op_id == _UNMARK else {}
    await _park(_agent(TenantRole.TENANT_ADMIN), op_id, row.id, **params)
    (request,) = await _approval_rows()

    result = await _run_as_approved_request(request, _platform_admin())

    assert result.status == "ok", result
    assert result.result["changed"] is True


# ---------------------------------------------------------------------------
# What the preview says about bringing the earlier state back
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("fields", "undo", "irreversibility"),
    [
        ({}, MARK_CAN_BE_TAKEN_OFF, "reversible"),
        (
            {"product": "keycloak", "high_risk": False, "high_risk_source": "admin"},
            MARK_OFF_KEYCLOAK_AFTER_KEY_CHECK,
            "reversible",
        ),
        ({"product": "keycloak"}, MARK_OFF_KEYCLOAK_AFTER_KEY_CHECK, "reversible"),
        ({"product": "vault"}, MARK_STAYS_ON_MEHO_OWN, "permanent"),
    ],
    ids=["plain", "keycloak_lowered", "keycloak", "mehos_own"],
)
async def test_the_preview_of_a_set_says_when_the_mark_cannot_be_taken_off_again(
    fields: dict[str, Any], undo: str, irreversibility: str
) -> None:
    row = await _seed(f"undo-{irreversibility}-{len(fields)}", **fields)

    preview = await preview_operation(_admin(), _args(_MARK, row.id))

    body = _shown(preview)
    assert body["undo"] == undo
    assert body["blast_radius"]["irreversibility"] == irreversibility


async def test_the_preview_of_a_take_off_says_that_the_mark_can_be_set_again() -> None:
    row = await _marked("undo-take-off")

    preview = await preview_operation(_platform_admin(), _args(_UNMARK, row.id, reason=_REASON))

    body = _shown(preview)
    assert body["undo"] == UNMARK_CAN_BE_SET_AGAIN
    assert body["blast_radius"]["irreversibility"] == "reversible"


def _platform_admin_with_operator_role(sub: str = "p-platform-operator") -> Operator:
    return _login(sub, role=TenantRole.OPERATOR, platform_admin=True, web_session=True)


async def test_a_platform_admin_with_the_operator_role_asks_for_a_take_off() -> None:
    row = await _marked("pa-operator-asks")

    call = await _ask(_platform_admin_with_operator_role(), _UNMARK, row.id, reason=_REASON)

    assert call["status"] == "awaiting_approval", call
    assert await _mark_of(row.id) == (True, "admin")


async def test_a_platform_admin_with_the_operator_role_approves_another_persons_take_off() -> None:
    row = await _marked("pa-operator-approves")
    request_id = await _park(_platform_admin("p-other-platform"), _UNMARK, row.id, reason=_REASON)

    # The same role without the Platform Admin right is refused, as before.
    await _refused_approve(request_id, _operator_person(web_session=True))
    result = await _approve(request_id, _platform_admin_with_operator_role())

    assert result.status == "ok", result
    assert await _mark_of(row.id) == (False, None)


async def test_an_operator_who_is_no_platform_admin_cannot_ask_for_a_take_off() -> None:
    row = await _marked("operator-asks-take-off")

    call = await _ask(_operator_person(web_session=True), _UNMARK, row.id, reason=_REASON)

    assert call["status"] == "denied", call
    assert "Platform Admin" in str(call.get("error"))
    assert await _approval_rows() == []


async def test_a_platform_admin_with_the_operator_role_asks_for_a_set_and_it_waits() -> None:
    """A Platform Admin counts as Admin in every tenant, so the set's role floor lets them ask."""
    row = await _seed("pa-operator-sets")
    platform_admin = _platform_admin_with_operator_role()

    asked = await _ask(platform_admin, _MARK, row.id)
    admins = await _ask(_admin(), _MARK, row.id)

    assert asked["status"] == "awaiting_approval", asked
    assert admins["status"] == asked["status"], admins
    askers = sorted(request.principal_sub for request in await _approval_rows())
    assert askers == ["p-admin", platform_admin.sub]
    assert await _mark_of(row.id) == (False, None)


def _reader(sub: str, *, platform_admin: bool = False) -> Operator:
    return _login(sub, role=TenantRole.READ_ONLY, platform_admin=platform_admin, web_session=True)


@pytest.mark.parametrize("op_id", [_MARK, _UNMARK])
async def test_a_platform_admin_with_the_reader_role_asks_and_it_waits(op_id: str) -> None:
    row = await (_marked if op_id == _UNMARK else _seed)(f"pa-reader-asks-{op_id}")
    params = {"reason": _REASON} if op_id == _UNMARK else {}
    platform_admin = _reader("p-platform-reader", platform_admin=True)

    call = await _ask(platform_admin, op_id, row.id, **params)

    assert call["status"] == "awaiting_approval", call
    assert [request.principal_sub for request in await _approval_rows()] == [platform_admin.sub]
    assert await _mark_of(row.id) == ((True, "admin") if op_id == _UNMARK else (False, None))


@pytest.mark.parametrize("op_id", [_MARK, _UNMARK])
async def test_a_reader_who_is_no_platform_admin_is_refused_and_nothing_is_stored(
    op_id: str,
) -> None:
    row = await (_marked if op_id == _UNMARK else _seed)(f"reader-asks-{op_id}")
    params = {"reason": _REASON} if op_id == _UNMARK else {}

    call = await _ask(_reader("p-reader"), op_id, row.id, **params)

    assert call["status"] == "denied", call
    assert await _approval_rows() == []
    assert await _mark_of(row.id) == ((True, "admin") if op_id == _UNMARK else (False, None))


async def test_a_platform_admin_with_the_operator_role_approves_another_persons_set() -> None:
    row = await _seed("pa-operator-approves-set")
    request_id = await _park(_admin("p-other-admin"), _MARK, row.id)

    # The same role without the Platform Admin right is refused, as before.
    await _refused_approve(request_id, _operator_person(web_session=True))
    assert await _mark_of(row.id) == (False, None)
    result = await _approve(request_id, _platform_admin_with_operator_role())

    assert result.status == "ok", result
    assert await _mark_of(row.id) == (True, "admin")


# ---------------------------------------------------------------------------
# MEHO's policy for the target the call changes
# ---------------------------------------------------------------------------


async def _refuse_agent_on(agent: Operator, op_id: str, target_id: uuid.UUID) -> None:
    """Store an agent grant that refuses *op_id* on one target."""
    async with get_sessionmaker()() as session:
        session.add(
            AgentPermission(
                tenant_id=_TENANT_ID,
                principal_sub=agent.sub,
                op_pattern=op_id,
                verdict="deny",
                target_scope=str(target_id),
                created_by_sub="p-admin",
            )
        )
        await session.commit()


@pytest.mark.parametrize("op_id", [_MARK, _UNMARK])
async def test_an_agent_grant_that_refuses_one_target_refuses_the_call_before_it_waits(
    op_id: str,
) -> None:
    refused_row = await _seed(f"grant-refuses-{op_id}", high_risk=op_id == _UNMARK)
    other_row = await _seed(f"grant-allows-{op_id}", high_risk=op_id == _UNMARK)
    params = {"reason": _REASON} if op_id == _UNMARK else {}
    agent = _agent(TenantRole.TENANT_ADMIN)
    await give_known_person(agent)
    await _refuse_agent_on(agent, op_id, refused_row.id)
    before = await _mark_of(refused_row.id)

    preview = await preview_operation(agent, _args(op_id, refused_row.id, **params))
    call = await call_operation(agent, _args(op_id, refused_row.id, **params))

    assert preview["status"] == "error", preview
    assert preview["extras"]["error_code"] == "refused_before_approval"
    assert "policy refuses this call on this target" in preview["error"]
    assert call["status"] == "denied", call
    assert await _approval_rows() == []
    assert await _mark_of(refused_row.id) == before
    # The grant names one target: the same call for another target waits.
    await _park(agent, op_id, other_row.id, **params)


@pytest.mark.parametrize("op_id", [_MARK, _UNMARK])
async def test_an_agent_grant_made_while_the_call_waited_refuses_the_approved_run(
    op_id: str,
) -> None:
    row = await _seed(f"grant-late-{op_id}", high_risk=op_id == _UNMARK)
    await _set(row.id, "high_risk_source", "admin" if op_id == _UNMARK else None)
    params = {"reason": _REASON} if op_id == _UNMARK else {}
    agent = _agent(TenantRole.TENANT_ADMIN)
    request_id = await _park(agent, op_id, row.id, **params)
    before = await _mark_of(row.id)
    await _refuse_agent_on(agent, op_id, row.id)

    result = await _approve(request_id, _platform_admin())

    assert result.status == "error", result
    assert "did not run" in str(result.extras.get("exception_message") or result.error)
    assert await _mark_of(row.id) == before
    (run,) = [r for r in await _audit_rows() if r.method == "DISPATCH"]
    assert run.target_id == row.id


def _list_unreadable_in_the_check(monkeypatch: pytest.MonkeyPatch) -> None:
    """The policy gate of the check ahead of the wait finds the block list unreadable."""

    async def _gate(**kwargs: Any) -> Any:
        raise PrincipalBlockUnavailableError("OperationalError")

    monkeypatch.setattr(high_risk_ops, "policy_gate", _gate)


async def _target_for(op_id: str, name: str) -> TargetORM:
    return await (_marked(name) if op_id == _UNMARK else _seed(name))


def _unavailable(answer: dict[str, Any]) -> tuple[str, str | None, str | None]:
    extras = answer.get("extras") or {}
    return answer["status"], extras.get("error_code"), extras.get("execution_outcome")


@pytest.mark.parametrize("op_id", [_MARK, _UNMARK])
async def test_a_preview_whose_check_cannot_read_the_block_list_answers_unavailable(
    op_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    row = await _target_for(op_id, f"list-unreadable-preview-{op_id}")
    params = {"reason": _REASON} if op_id == _UNMARK else {}
    agent = _agent(TenantRole.TENANT_ADMIN)
    await give_known_person(agent)
    _list_unreadable_in_the_check(monkeypatch)

    preview = await preview_operation(agent, _args(op_id, row.id, **params))

    assert _unavailable(preview) == ("error", UNAVAILABLE_ERROR_CODE, "not_started"), preview
    assert await _approval_rows() == []


@pytest.mark.parametrize("op_id", [_MARK, _UNMARK])
async def test_a_call_whose_check_cannot_read_the_block_list_answers_unavailable(
    op_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    row = await _target_for(op_id, f"list-unreadable-call-{op_id}")
    params = {"reason": _REASON} if op_id == _UNMARK else {}
    agent = _agent(TenantRole.TENANT_ADMIN)
    await give_known_person(agent)
    args = _args(op_id, row.id, **params)
    preview = await preview_operation(agent, args)
    assert preview["status"] == "ok", preview
    before = await _mark_of(row.id)
    _list_unreadable_in_the_check(monkeypatch)

    call = await call_operation(agent, {**args, "preview_hash": preview["preview_hash"]})

    assert _unavailable(call) == ("error", UNAVAILABLE_ERROR_CODE, "not_started"), call
    assert await _approval_rows() == []
    assert await _mark_of(row.id) == before


# ---------------------------------------------------------------------------
# A target outside the profile of an MCP session
# ---------------------------------------------------------------------------

_PROFILE = "registry-only"


@pytest.mark.parametrize("op_id", [_MARK, _UNMARK])
async def test_an_mcp_profile_without_the_connector_gets_the_answer_of_a_missing_target(
    op_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    profiles = {_PROFILE: {"tools": "operate", "connectors": ["targets-registry"]}}
    monkeypatch.setenv("MCP_PROFILE_CONNECTOR_LISTS", "true")
    monkeypatch.setenv("MCP_CONNECTOR_PROFILES", json.dumps(profiles))
    get_settings.cache_clear()
    row = await _marked(f"profile-hidden-{op_id}")
    params = {"reason": _REASON} if op_id == _UNMARK else {}
    limited = _platform_admin().model_copy(update={"mcp_tool_profile": _PROFILE})
    args = _args(op_id, row.id, **params)
    missing = _args(op_id, uuid.uuid4(), **params)

    seen = await preview_operation(_platform_admin(), args)
    preview = await preview_operation(limited, args)
    call = await call_operation(limited, {**args, "preview_hash": preview.get("preview_hash")})
    ran = await _run_approved(limited, op_id, row.id, **params)
    no_target_preview = await preview_operation(limited, missing)
    no_target_call = await call_operation(
        limited, {**missing, "preview_hash": no_target_preview.get("preview_hash")}
    )

    # Without the profile the same person sees the target.
    assert row.name in str(seen)
    # With it: the answers of an id with no target, on all three steps.
    _assert_no_target_shown(preview, row)
    assert _shown(preview) == _shown(no_target_preview)
    assert call["status"] == no_target_call["status"] == "denied", call
    assert call["error"] == no_target_call["error"]
    assert await _approval_rows() == []
    assert ran.status == "error", ran
    assert "no live target" in str(ran.extras.get("exception_message") or ran.error)
    assert await _mark_of(row.id) == (True, "admin")


class _FenceConnector(Connector):
    """A connector of the made-up product ``fence``; nothing is sent to it."""

    product = "fence"
    version = "1.0"

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:
        raise NotImplementedError


class _FenceRest(_FenceConnector):
    impl_id = "fence-rest"


class _FenceSoap(_FenceConnector):
    impl_id = "fence-soap"


@pytest.fixture
def _two_fence_connectors(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Two connectors of one product, and a profile that has only the first."""
    connectors = ["targets-registry", "fence-rest"]
    profiles = {_PROFILE: {"tools": "operate", "connectors": connectors, "read_only": False}}
    monkeypatch.setenv("MCP_PROFILE_CONNECTOR_LISTS", "true")
    monkeypatch.setenv("MCP_CONNECTOR_PROFILES", json.dumps(profiles))
    get_settings.cache_clear()
    for cls in (_FenceRest, _FenceSoap):
        register_connector_v2(product="fence", version="1.0", impl_id=cls.impl_id, cls=cls)
    yield
    for cls in (_FenceRest, _FenceSoap):
        deregister_connector_v2(product="fence", version="1.0", impl_id=cls.impl_id)


def _without_ids(ran: Any, request_id: uuid.UUID, target_id: uuid.UUID) -> dict[str, Any]:
    """The answer of a run, with the ids of the request, the target and the audit row cut out."""
    answer = ran.model_dump(mode="json")
    for key in ("audit_id", "duration_ms"):
        answer.pop(key, None)
    text = json.dumps(answer, sort_keys=True)
    for value, name in ((request_id, "<request>"), (target_id, "<target>")):
        text = text.replace(str(value), name)
    shown: dict[str, Any] = json.loads(text)
    return shown


_OLD_NOTE = "the old note"


def _in_profile_session(sub: str = "p-asker") -> Operator:
    """A tenant Admin in an MCP session of the profile."""
    return _admin(sub, web_session=False).model_copy(update={"mcp_tool_profile": _PROFILE})


async def _approved_call_on(
    op_id: str, name: str, change: str, *, previewed: bool = True, **params: Any
) -> tuple[Any, TargetORM, uuid.UUID]:
    """A call of *op_id* that a session of the profile asked for; *change* happens while it waits.

    *previewed* sends the hash of a preview with the call, as a set of the
    mark must. Gives the answer of the run, the target and the id of the
    request.
    """
    row = await _seed(name, product="fence", notes=_OLD_NOTE)
    await _set(row.id, "preferred_impl_id", "fence-rest")
    asker = _in_profile_session()
    if previewed:
        request_id = await _park(asker, op_id, row.id, **params)
    else:
        call = await call_operation(asker, _args(op_id, row.id, **params))
        assert call["status"] == "awaiting_approval", call
        request_id = uuid.UUID(str(call["extras"]["approval_request_id"]))
    if change == "outside the profile":
        await _set(row.id, "preferred_impl_id", "fence-soap")
    elif change == "deleted":
        await _set(row.id, "deleted_at", datetime.now(UTC))
    return await _approve(request_id, _admin("p-approver")), row, request_id


async def _approved_set_on(name: str, change: str) -> tuple[Any, TargetORM, uuid.UUID]:
    """A set of the mark that a session of the profile asked for (:func:`_approved_call_on`)."""
    return await _approved_call_on(_MARK, name, change)


async def test_an_approved_set_on_a_target_inside_the_profile_of_the_one_who_asked_runs(
    _two_fence_connectors: None,
) -> None:
    """The control: a person in the web console runs the request, and the target is marked."""
    ran, row, _ = await _approved_set_on("profile-control", "none")

    assert ran.status == "ok", ran
    assert (await _row(row.id)).high_risk is True


async def test_a_target_outside_the_profile_and_a_deleted_target_give_the_same_answer(
    _two_fence_connectors: None,
) -> None:
    """Every lookup of the approved run is the asker's, also the ones before the handler.

    The preferred connector of one target moves outside the profile of the
    one who asked while the request waits; another target is deleted. A
    person in the web console approves both. The two answers are the same,
    and neither target gets the mark.
    """
    hidden, hidden_row, hidden_request = await _approved_set_on(
        "profile-hidden", "outside the profile"
    )
    gone, gone_row, gone_request = await _approved_set_on("profile-gone", "deleted")

    assert hidden.status != "ok", hidden
    assert _without_ids(hidden, hidden_request, hidden_row.id) == _without_ids(
        gone, gone_request, gone_row.id
    )
    assert hidden_row.name not in json.dumps(hidden.model_dump(mode="json"))
    assert (await _row(hidden_row.id)).high_risk is False


#: A hosted agent with this list may use the target registry and the first fence connector.
_REGISTRY_AND_FENCE_REST = frozenset({TARGETS_REGISTRY_CONNECTOR_ID, connector_id_of(_FenceRest)})


async def _agent_set_on(name: str, change: str) -> tuple[Any, TargetORM, uuid.UUID]:
    """A set of the mark that a hosted agent with a connector list asked for.

    *change* happens while the request waits. A person in the web console
    approves it. Gives the answer of the run, the target and the id of the
    request.
    """
    row = await _seed(name, product="fence", notes=_OLD_NOTE)
    await _set(row.id, "preferred_impl_id", "fence-rest")
    with connector_limit(_REGISTRY_AND_FENCE_REST):
        request_id = await _park(_agent(TenantRole.OPERATOR), _MARK, row.id)
    if change == "outside the list":
        await _set(row.id, "preferred_impl_id", "fence-soap")
    elif change == "deleted":
        await _set(row.id, "deleted_at", datetime.now(UTC))
    return await _approve(request_id, _admin("p-approver")), row, request_id


async def test_an_approved_set_on_a_target_inside_the_agents_connector_list_runs(
    _two_fence_connectors: None,
) -> None:
    """The control: the target stays inside the list, and the approved set marks it."""
    ran, row, _ = await _agent_set_on("agent-list-control", "none")

    assert ran.status == "ok", ran
    assert (await _row(row.id)).high_risk is True


async def test_a_target_outside_the_agents_connector_list_and_a_deleted_target_answer_alike(
    _two_fence_connectors: None,
) -> None:
    """The checks that open the run read targets with the connector list the request stored.

    The preferred connector of one target moves outside the hosted agent's
    connector list while the request waits; another target is deleted. A
    person in the web console approves both. The two answers are the same,
    and neither target gets the mark.
    """
    hidden, hidden_row, hidden_request = await _agent_set_on(
        "agent-list-hidden", "outside the list"
    )
    gone, gone_row, gone_request = await _agent_set_on("agent-list-gone", "deleted")

    assert hidden.status != "ok", hidden
    assert _without_ids(hidden, hidden_request, hidden_row.id) == _without_ids(
        gone, gone_request, gone_row.id
    )
    assert hidden_row.name not in json.dumps(hidden.model_dump(mode="json"))
    assert (await _row(hidden_row.id)).high_risk is False


# ---------------------------------------------------------------------------
# The other operations that find their target from their params
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def _update_and_remove(_two_fence_connectors: None) -> None:
    """``targets.update`` and ``targets.remove``, next to the two fence connectors."""
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_targets_update_operation(embedding_service=service)
    await register_targets_registry_operations(embedding_service=service)


_NEW_NOTE = "a new note"
_FOUND_FROM_PARAMS = pytest.mark.parametrize(
    ("op_id", "params"),
    [(TARGETS_UPDATE_OP_ID, {"notes": _NEW_NOTE}), (TARGETS_REMOVE_OP_ID, {})],
    ids=["update", "remove"],
)
_PREVIEWED = pytest.mark.parametrize(
    "previewed", [False, True], ids=["no-preview-hash", "with-preview-hash"]
)


async def _unchanged(row: TargetORM) -> bool:
    """True when the stored target has its old note and is not removed."""
    stored = await _row(row.id)
    return stored.notes == _OLD_NOTE and stored.deleted_at is None


@_FOUND_FROM_PARAMS
@_PREVIEWED
@pytest.mark.usefixtures("_update_and_remove")
async def test_an_approved_change_leaves_a_target_outside_the_askers_profile_as_it_is(
    op_id: str, params: dict[str, Any], previewed: bool
) -> None:
    """The target moves outside the profile while the request waits; a person approves.

    The run answers as for a deleted target, and the row is unchanged.
    """
    name = f"moved-{op_id}-{previewed}"
    hidden, hidden_row, hidden_request = await _approved_call_on(
        op_id, name, "outside the profile", previewed=previewed, **params
    )
    gone, gone_row, gone_request = await _approved_call_on(
        op_id, f"gone-{op_id}-{previewed}", "deleted", previewed=previewed, **params
    )

    assert await _unchanged(hidden_row), hidden
    assert _without_ids(hidden, hidden_request, hidden_row.id) == _without_ids(
        gone, gone_request, gone_row.id
    )
    assert name not in json.dumps(hidden.model_dump(mode="json"))


@_FOUND_FROM_PARAMS
@_PREVIEWED
@pytest.mark.usefixtures("_update_and_remove")
async def test_an_approved_change_runs_on_a_target_inside_the_askers_profile(
    op_id: str, params: dict[str, Any], previewed: bool
) -> None:
    """The control: with no change of the target, the approved call changes the row."""
    ran, row, _ = await _approved_call_on(
        op_id, f"kept-{op_id}-{previewed}", "none", previewed=previewed, **params
    )

    assert ran.status == "ok", ran
    stored = await _row(row.id)
    if op_id == TARGETS_UPDATE_OP_ID:
        assert stored.notes == _NEW_NOTE
    else:
        assert stored.deleted_at is not None


@_FOUND_FROM_PARAMS
@pytest.mark.usefixtures("_update_and_remove")
async def test_the_preview_shows_no_target_outside_the_profile_of_the_session(
    op_id: str, params: dict[str, Any]
) -> None:
    """A session of the profile gets the preview of an id that names no target."""
    row = await _seed(f"outside-{op_id}", product="fence", notes=_OLD_NOTE)
    await _set(row.id, "preferred_impl_id", "fence-soap")
    limited = _in_profile_session()

    seen = await preview_operation(_admin(), _args(op_id, row.id, **params))
    preview = await preview_operation(limited, _args(op_id, row.id, **params))
    no_target = await preview_operation(limited, _args(op_id, uuid.uuid4(), **params))

    assert row.name in json.dumps(seen)
    assert row.name not in json.dumps(preview)
    assert row.host not in json.dumps(preview)
    assert _shown(preview)["target"] is None
    assert _shown(preview) == _shown(no_target)


def _with_one_target_id(answer: Any, target_id: uuid.UUID) -> dict[str, Any]:
    """The answer of a run, with the id of its target and the fields of the one run cut out."""
    shown = answer.model_dump(mode="json")
    for key in ("audit_id", "duration_ms"):
        shown.pop(key, None)
    text = json.dumps(shown, sort_keys=True).replace(str(target_id), "<target>")
    cut: dict[str, Any] = json.loads(text)
    return cut


@_FOUND_FROM_PARAMS
@pytest.mark.usefixtures("_update_and_remove")
async def test_a_hosted_agent_sees_and_changes_no_target_outside_its_connector_list(
    op_id: str, params: dict[str, Any]
) -> None:
    """A hosted agent that may use only the target registry, in a session with no MCP profile.

    For the id of a target of another connector, the preview and the run
    are those of an id that names no target. Nothing of the target is
    shown, and the row is unchanged.
    """
    row = await _seed(f"listed-out-{op_id}", product="fence", notes=_OLD_NOTE)
    await _set(row.id, "preferred_impl_id", "fence-rest")
    agent = _agent(TenantRole.TENANT_ADMIN)
    assert agent.mcp_tool_profile is None
    await give_known_person(agent)
    args, no_id = _args(op_id, row.id, **params), uuid.uuid4()

    seen = await preview_operation(agent, args)
    with connector_limit(_REGISTRY_ONLY):
        preview = await preview_operation(agent, args)
        no_target = await preview_operation(agent, _args(op_id, no_id, **params))
        ran = await _run_approved(agent, op_id, row.id, **params)
        no_target_ran = await _run_approved(agent, op_id, no_id, **params)

    # Without the list the agent sees the target.
    assert row.name in json.dumps(seen)
    assert row.host in json.dumps(seen)
    # With it: the preview of an id with no target, with no name and no host.
    assert _shown(preview)["target"] is None
    assert _shown(preview) == _shown(no_target)
    for value in (row.name, row.host):
        assert value not in json.dumps(preview)
        assert value not in json.dumps(ran.model_dump(mode="json"))
    # The run: the answer for an id with no target, and the row as it was.
    assert _with_one_target_id(ran, row.id) == _with_one_target_id(no_target_ran, no_id)
    assert await _unchanged(row)


# ---------------------------------------------------------------------------
# A call that names two targets
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("op_id", [_MARK, _UNMARK])
async def test_a_call_that_names_two_targets_is_refused_before_it_waits(op_id: str) -> None:
    # The carried target needs a product with a connector: the run picks it.
    carried = await _seed(f"two-carried-{op_id}", product="vault", high_risk=op_id == _UNMARK)
    named = await _seed(f"two-named-{op_id}", high_risk=op_id == _UNMARK)
    params = {"reason": _REASON} if op_id == _UNMARK else {}
    args = {**_args(op_id, named.id, **params), "target": carried.name}
    before = (await _mark_of(carried.id), await _mark_of(named.id))

    preview = await preview_operation(_platform_admin(), args)
    call = await call_operation(_platform_admin(), args)
    ran = await dispatch(
        operator=_platform_admin(),
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        op_id=op_id,
        target=await _row(carried.id),
        params={"target_id": str(named.id), **params},
        _approved=True,
    )

    assert preview["status"] == "error", preview
    assert preview["extras"]["error_code"] == "refused_before_approval"
    assert "names two targets" in preview["error"]
    assert call["status"] == "denied", call
    assert await _approval_rows() == []
    assert ran.status == "error", ran
    assert "names two targets" in str(ran.extras.get("exception_message") or ran.error)
    assert (await _mark_of(carried.id), await _mark_of(named.id)) == before


async def test_a_call_that_carries_the_named_target_changes_it_and_the_audit_rows_name_it() -> None:
    # A product with a connector: the run picks the connector of a carried target.
    row = await _seed("two-same", product="vault")
    admin = _admin()
    args = {**_args(_MARK, row.id), "target": row.name}

    preview = await preview_operation(admin, args)
    call = await call_operation(admin, {**args, "preview_hash": preview.get("preview_hash")})
    assert call["status"] == "awaiting_approval", call
    result = await _approve(uuid.UUID(str(call["extras"]["approval_request_id"])), admin)

    assert result.status == "ok", result
    assert (await _mark_of(row.id))[0] is True
    assert {r.target_id for r in await _audit_rows()} == {row.id}


async def test_the_audit_rows_of_a_request_name_the_target() -> None:
    row = await _seed("audited-request")
    admin = _admin()

    request_id = await _park(admin, _MARK, row.id)
    result = await _approve(request_id, admin)

    assert result.status == "ok", result
    rows = await _audit_rows()
    assert sorted(r.path for r in rows) == ["approval.decision", "approval.request", _MARK]
    assert {r.target_id for r in rows} == {row.id}
