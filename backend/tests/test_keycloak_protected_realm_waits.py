# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A Keycloak write in a protected realm waits for a person, for every caller.

The protected realms are MEHO's own login realm, ``master`` and the admin
realm of the target. The table below is generated: every kind of caller,
two policies (the default one and one whose agent rules go up to
``dangerous``), a target that is high risk and one whose mark an admin
lowered, four realms and the five Keycloak writes that a person does not
approve call by call everywhere. Each cell goes through the real call path
(REST and MCP ``call_operation``; the web console and a hosted agent run
in process) against a stand-in Keycloak.

* In a protected realm no cell runs, the stand-in gets no write, and every
  audit row of the call names the rule ``model:protected_realm_waits``,
  with both policies.
* In another realm the answer follows the policy: on a lowered target the
  stored agent rules let an Admin's token, service login and hosted agent
  run run a ``dangerous`` write; every other cell waits.
* The card of a policy import that lets an Admin's token run ``dangerous``
  writes names ``keycloak.group.create`` as a write that starts to run in
  an ordinary realm, with the line that it waits in a protected realm.
* The pre-check of a step and the check of a second target ask with no
  params, so they do not know the realm. When the policy lets the write
  run, or a standing grant would cover it, they say "waits" and both cases
  in one line; the step with its params runs in an ordinary realm and
  waits in ``master``.
* A write that names a realm other than the target's managed realm gets
  "a person approves" from the input check, with no request to Keycloak.

Fixture values are made up.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import pytest
import respx
from httpx import ASGITransport
from sqlalchemy import select

from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.keycloak import KeycloakConnector
from meho_backplane.connectors.keycloak.session import (
    KeycloakAdminCredentials,
    KeycloakClientCredentials,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    AuditLog,
    PermissionVerdict,
    ServicePrincipalGrant,
    TenantPolicy,
)
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.main import app
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._lookup import lookup_descriptor, parse_connector_id
from meho_backplane.operations._preview_steps import preview_step_verdict
from meho_backplane.operations._validate import policy_gate
from meho_backplane.operations.composite import enforce_subop_policy
from meho_backplane.operations.decide_call import REALM_NOT_KNOWN
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.grant_cover_check import (
    GRANT_COVER_REFUSAL,
    grant_cover_refusal,
)
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.operations.reducer import PassThroughReducer
from meho_backplane.operations.secondary_target_policy import (
    SecondaryTargetWrite,
    secondary_target_refusal,
)
from meho_backplane.operations.service_read_scope_schemas import (
    ReadScopeEntry,
    ServiceReadScopeSet,
)
from meho_backplane.operations.service_read_scopes import ServiceReadScopeService
from meho_backplane.policy.agent_rules_plan import PROTECTED_REALM_NOTE
from meho_backplane.policy.document import document_of, parse_policy_file
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything
from tests._hard_to_undo_helpers import TENANT
from tests._oidc_jwt_helpers import (
    AUDIENCE,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from tests._step_lists import declare_steps

_CONNECTOR = "keycloak-admin-26.x"
_MCP = "https://testserver/mcp"
_HOST = "kc-protected.example.invalid"
_LOGIN_REALMS = "meho_backplane.connectors.keycloak.ops_write_grant._backplane_login_realms"
_OWN = "meho"
_USER = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
_GROUP = "77777777-7777-7777-7777-777777777777"

#: The five writes and their params.
_WRITES: dict[str, dict[str, Any]] = {
    "keycloak.group.create": {"name": "ops-team"},
    "keycloak.group.member.remove": {"group_id": _GROUP, "user_id": _USER},
    "keycloak.user.check_login": {"username": "alice", "password_secret_ref": "secret/x#v"},
    "keycloak.user.disable": {"id": _USER},
    "keycloak.user.logout": {"id": _USER},
}

#: realm case -> (target extras, protected)
_REALMS: dict[str, tuple[dict[str, str], bool]] = {
    "own_login_realm": ({"managed_realm": _OWN}, True),
    "master": ({"managed_realm": "master"}, True),
    "admin_realm": ({"managed_realm": "ops-admin", "admin_realm": "ops-admin"}, True),
    "normal_realm": ({"managed_realm": "team-realm"}, False),
}

_DEFAULT = "default"
_AGENTS_UP_TO_DANGEROUS = "agents_up_to_dangerous"
_POLICIES: dict[str, tuple[str, str] | None] = {
    _DEFAULT: None,
    _AGENTS_UP_TO_DANGEROUS: (
        "policy: v1\nlimits: {personal_agent: dangerous, service_agent: dangerous}\n",
        "policy: v1\nagents:\n"
        "  - {name: tools, caller: personal_agent, roles: [Admin, Operator], up_to: dangerous}\n"
        "  - {name: bots, caller: service_agent, roles: [Admin, Operator], up_to: dangerous}\n",
    ),
}

#: caller -> door: REST and MCP for a token, in process for the console and a hosted run.
_CALLERS: list[tuple[str, str]] = [
    ("person_token", "rest"),
    ("person_token", "mcp"),
    ("agent_login", "rest"),
    ("agent_login", "mcp"),
    ("service_login", "rest"),
    ("service_login", "mcp"),
    ("person_console", "in_process"),
    ("hosted_run", "in_process"),
]


def _stub_loader(_target: Any, _operator: Any) -> Any:
    async def _load() -> KeycloakAdminCredentials:
        return KeycloakClientCredentials(client_id="meho-admin", client_secret="-".join("ab"))

    return _load()


def _keycloak(request: httpx.Request) -> httpx.Response:
    """The stand-in Keycloak: a realm read names the realm, a write succeeds."""
    path, method = request.url.path, request.method
    if method == "POST" and path.endswith("/token"):
        return httpx.Response(200, json={"access_token": "kc-token", "expires_in": 300})
    if method == "GET":
        realm = re.fullmatch(r"/admin/realms/([^/]+)", path)
        if realm:
            return httpx.Response(200, json={"id": "r", "realm": realm[1], "enabled": True})
        if re.search(r"/users/[^/]+$", path):
            return httpx.Response(200, json={"id": _USER, "username": "alice", "enabled": True})
        if re.search(r"/groups/[^/]+$", path):
            return httpx.Response(200, json={"id": _GROUP, "name": "ops", "path": "/ops"})
        return httpx.Response(200, json=[])
    if method == "POST":
        return httpx.Response(201, headers={"Location": f"https://{_HOST}{path}/new-id"})
    return httpx.Response(204)


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("MCP_RESOURCE_URI", _MCP)
    monkeypatch.setattr(_LOGIN_REALMS, lambda: {_OWN})
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()


@pytest.fixture(autouse=True)
async def _agents_have_a_grant(_env: None) -> None:
    """The agents of these tests have a grant: an agent with no grant is refused."""
    await give_read_everything(TENANT, "agent:realm-agent", "agent:hosted")


@pytest.fixture
async def keycloak() -> AsyncIterator[None]:
    set_default_reducer(PassThroughReducer())
    await KeycloakConnector.register_operations()
    from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE

    instance = KeycloakConnector(credentials_loader=_stub_loader)
    _CONNECTOR_INSTANCE_CACHE[KeycloakConnector] = instance
    yield
    await instance.aclose()


async def _seed_target(name: str, extras: dict[str, str], *, lowered: bool) -> None:
    async with get_sessionmaker()() as session, session.begin():
        row = TargetORM(
            tenant_id=TENANT,
            name=name,
            aliases=[],
            product="keycloak",
            host=_HOST,
            port=443,
            fqdn=None,
            secret_ref="example-site/keycloak/admin",
            auth_model="shared_service_account",
            vpn_required=False,
            extras=dict(extras),
            fingerprint={"version": "26.0.5"},
            notes="seeded by test_keycloak_protected_realm_waits",
        )
        if lowered:
            row.high_risk = False
            row.high_risk_source = "admin"
        session.add(row)


def _doc(text: str) -> dict[str, Any]:
    parsed = parse_policy_file(text.encode())
    assert parsed.model is not None, parsed.mistakes
    return document_of(parsed.model)


async def _store(policy: str) -> None:
    files = _POLICIES[policy]
    if files is None:
        return
    async with get_sessionmaker()() as session, session.begin():
        session.add(TenantPolicy(tenant_id=None, document=_doc(files[0]), set_by_sub="admin"))
        session.add(TenantPolicy(tenant_id=TENANT, document=_doc(files[1]), set_by_sub="admin"))


def _person(*, web: bool) -> Operator:
    return Operator(
        sub="person-admin",
        raw_jwt="header.payload.signature",
        tenant_id=TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        web_session=web,
        token_checked=True,
    )


def _token(key: Any, caller: str, door: str) -> str:
    claims: dict[str, Any] = {
        "tenant_id": str(TENANT),
        "tenant_role": TenantRole.TENANT_ADMIN.value,
    }
    if door == "mcp":
        claims["audience"] = _MCP
    if caller == "agent_login":
        return mint_token(
            key,
            sub="agent:realm-agent",
            principal_kind="agent",
            extra_claims={"client_id": "agent:realm-agent"},
            **claims,
        )
    if caller == "service_login":
        return mint_token(
            key,
            sub="svc:realm-bot",
            principal_kind="service",
            extra_claims={"client_id": "svc-realm-bot"},
            **claims,
        )
    return mint_token(key, sub="person-admin", **claims)


async def _call(
    ac: httpx.AsyncClient, key: Any, caller: str, door: str, body: dict[str, Any]
) -> str:
    """The status of one call: ``ok`` or ``error`` (it ran), ``awaiting_approval``, ``denied``."""
    if door == "in_process":
        if caller == "hosted_run":
            with actor_delegation("agent:hosted"):
                answer = await call_operation(_person(web=False), body)
        else:
            answer = await call_operation(_person(web=True), body)
        return str(answer["status"])
    headers = {"Authorization": f"Bearer {_token(key, caller, door)}"}
    if door == "rest":
        response = await ac.post("/api/v1/operations/call", json=body, headers=headers)
        assert response.status_code == 200, response.text
        return str(response.json()["status"])
    response = await ac.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "call_operation", "arguments": body},
        },
        headers=headers,
    )
    answer = response.json()
    assert "error" not in answer, answer
    return str(answer["result"]["structuredContent"]["status"])


def _expected(op_id: str, policy: str, lowered: bool, protected: bool, caller: str) -> str:
    """``run`` or ``wait`` for one cell."""
    if protected or not lowered or policy == _DEFAULT:
        return "wait"
    if op_id == "keycloak.user.check_login":
        # Its password_secret_ref names a secret MEHO reads, so every call
        # waits (meho_backplane.operations.secret_ref).
        return "wait"
    # A person waits at ``dangerous``; an agent login gets the role limit of an agent.
    return "wait" if caller in ("person_console", "agent_login") else "run"


async def _rules(op_id: str) -> list[str | None]:
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(AuditLog).order_by(AuditLog.occurred_at))).all()
    return [
        r.policy_rule for r in rows if r.path == op_id or (r.payload or {}).get("op_id") == op_id
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("realm", list(_REALMS))
@pytest.mark.parametrize("lowered", [False, True], ids=["high_risk", "lowered"])
@pytest.mark.parametrize("policy", list(_POLICIES))
@pytest.mark.parametrize("op_id", list(_WRITES))
async def test_a_keycloak_write_in_a_protected_realm_waits_for_a_person(
    keycloak: None, op_id: str, policy: str, lowered: bool, realm: str
) -> None:
    del keycloak
    extras, protected = _REALMS[realm]
    target = f"kc-{realm.replace('_', '-')}"
    await _seed_target(target, extras, lowered=lowered)
    await _store(policy)
    params = dict(_WRITES[op_id])
    if op_id == "keycloak.user.check_login":
        params["realm"] = extras["managed_realm"]
    body = {"connector_id": _CONNECTOR, "op_id": op_id, "target": target, "params": params}
    key = make_rsa_keypair("kid-protected-realm")
    got: dict[str, str] = {}
    with respx.mock(assert_all_called=False) as mock:
        mock_discovery_and_jwks(mock, public_jwks(key))
        route = mock.route(host=_HOST).mock(side_effect=_keycloak)
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as ac:
            for caller, door in _CALLERS:
                status = await _call(ac, key, caller, door, body)
                got[f"{caller}/{door}"] = (
                    "wait"
                    if status == "awaiting_approval"
                    else ("refuse" if status == "denied" else "run")
                )
        writes = [
            call.request.url.path
            for call in route.calls
            if call.request.method != "GET" and not call.request.url.path.endswith("/token")
        ]
    expected = {
        f"{caller}/{door}": _expected(op_id, policy, lowered, protected, caller)
        for caller, door in _CALLERS
    }
    assert got == expected
    if protected:
        assert writes == []
        assert set(await _rules(op_id)) == {"model:protected_realm_waits"}


@pytest.mark.asyncio
async def test_an_unreadable_policy_keeps_its_rule_for_a_write_in_a_protected_realm(
    keycloak: None,
) -> None:
    """The unreadable-policy rule names the call; the protected realm is named beside it."""
    del keycloak
    extras, protected = _REALMS["master"]
    assert protected
    await _seed_target("kc-unreadable", extras, lowered=True)
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            TenantPolicy(
                tenant_id=TENANT,
                document={"approvals": {"levels": {"dangerous": 42}}},
                set_by_sub="fixture",
            )
        )
    op_id = "keycloak.group.create"
    body = {
        "connector_id": _CONNECTOR,
        "op_id": op_id,
        "target": "kc-unreadable",
        "params": dict(_WRITES[op_id]),
    }
    with respx.mock(assert_all_called=False) as mock:
        route = mock.route(host=_HOST).mock(side_effect=_keycloak)
        answer = await call_operation(_person(web=True), body)

    assert answer["status"] == "awaiting_approval", answer
    assert set(await _rules(op_id)) == {"model:policy_not_readable_waits"}
    # The stored request carries the rule and its text, as the approval card shows them.
    async with get_sessionmaker()() as session:
        request = await session.get(
            ApprovalRequest, uuid.UUID(answer["extras"]["approval_request_id"])
        )
    assert request is not None and request.policy_rule is not None
    assert request.policy_rule["rule_id"] == "policy_not_readable_waits"
    assert "cannot be read" in request.policy_rule["text"]
    assert "a Keycloak write in a protected realm" in request.policy_rule["text"]
    writes = [
        call.request.url.path
        for call in route.calls
        if call.request.method != "GET" and not call.request.url.path.endswith("/token")
    ]
    assert writes == []


@pytest.mark.asyncio
async def test_the_import_card_names_a_keycloak_write_that_starts_to_run_in_an_ordinary_realm(
    keycloak: None,
) -> None:
    """The install limit at ``dangerous`` and a tenant file whose rule lets a token run it.

    The card lists ``keycloak.group.create`` for an Admin, with the line
    about the protected realms. Once the file is stored, an Admin's token
    runs the write in an ordinary realm of a lowered target, and the same
    call in ``master`` waits under ``model:protected_realm_waits``.
    """
    del keycloak
    files = _POLICIES[_AGENTS_UP_TO_DANGEROUS]
    assert files is not None
    install, tenant = files
    async with get_sessionmaker()() as session, session.begin():
        session.add(TenantPolicy(tenant_id=None, document=_doc(install), set_by_sub="admin"))
    op_id = "keycloak.group.create"
    for realm in ("normal_realm", "master"):
        await _seed_target(f"kc-{realm.replace('_', '-')}", _REALMS[realm][0], lowered=True)
    key = make_rsa_keypair("kid-protected-realm-card")
    with respx.mock(assert_all_called=False) as mock:
        mock_discovery_and_jwks(mock, public_jwks(key))
        route = mock.route(host=_HOST).mock(side_effect=_keycloak)
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as ac:
            planned = await ac.post(
                "/api/v1/policy/import",
                params={"preview": "true"},
                content=tenant.encode(),
                headers={
                    "Authorization": f"Bearer {_token(key, 'person_token', 'rest')}",
                    "Content-Type": "application/yaml",
                },
            )
            assert planned.status_code == 200, planned.text
            admin = planned.json()["diff"]["runs_at_once"]["Admin"]
            (item,) = [entry for entry in admin if entry["op_id"] == op_id]
            assert item["note"] == PROTECTED_REALM_NOTE

            async with get_sessionmaker()() as session, session.begin():
                session.add(TenantPolicy(tenant_id=TENANT, document=_doc(tenant), set_by_sub="a"))
            got: dict[str, str] = {}
            for realm in ("normal_realm", "master"):
                body = {
                    "connector_id": _CONNECTOR,
                    "op_id": op_id,
                    "target": f"kc-{realm.replace('_', '-')}",
                    "params": dict(_WRITES[op_id]),
                }
                got[realm] = await _call(ac, key, "person_token", "rest", body)
        creates = [
            call.request.url.path
            for call in route.calls
            if call.request.method == "POST" and call.request.url.path.endswith("/groups")
        ]
    assert got["normal_realm"] in ("ok", "error"), got
    # The write ran: the stand-in got the group create in the ordinary realm, none in master.
    assert creates == ["/admin/realms/team-realm/groups"], creates
    assert got["master"] == "awaiting_approval", got
    assert "model:protected_realm_waits" in await _rules(op_id)


def _service() -> Operator:
    return Operator(
        sub="svc:realm-bot",
        raw_jwt="header.payload.signature",
        tenant_id=TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.SERVICE,
        client_id="svc-realm-bot",
        token_checked=True,
    )


async def _target(name: str) -> TargetORM:
    async with get_sessionmaker()() as session:
        found = await session.scalar(select(TargetORM).where(TargetORM.name == name))
        session.expunge_all()
    assert found is not None
    return found


#: A made-up multi-step operation whose one write step is a Keycloak write.
_ONBOARD = "keycloak.example.team_onboard"
_STEP = "keycloak.group.create"


@pytest.mark.asyncio
async def test_the_pre_check_of_a_step_says_both_realm_cases_in_one_line(
    keycloak: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step that is a Keycloak write, for a service login of an Admin, on lowered targets.

    With the default policy the step waits by the policy, and the pre-check
    says so as for every other step. With agent rules up to ``dangerous``
    the policy lets the step run, and only the realm decides. The pre-check
    has no params: it says "waits" and both cases in one line. The step
    gate has the params: the step goes ahead in an ordinary realm and waits
    in ``master``.
    """
    del keycloak
    declare_steps(monkeypatch, _ONBOARD, _CONNECTOR, (_STEP,))
    for realm in ("normal_realm", "master"):
        await _seed_target(f"kc-{realm.replace('_', '-')}", _REALMS[realm][0], lowered=True)
    ordinary, master = await _target("kc-normal-realm"), await _target("kc-master")
    with respx.mock(assert_all_called=False) as mock:
        mock.route(host=_HOST).mock(side_effect=_keycloak)

        by_policy = await preview_step_verdict(
            operator=_service(), op_id=_ONBOARD, connector_id=_CONNECTOR, target=ordinary
        )
        assert by_policy is not None and by_policy[0] is PermissionVerdict.NEEDS_APPROVAL
        assert by_policy[1].startswith(f"these steps have no grant: {_STEP}")
        assert REALM_NOT_KNOWN not in by_policy[1]

        await _store(_AGENTS_UP_TO_DANGEROUS)
        for target in (ordinary, master):
            answer = await preview_step_verdict(
                operator=_service(), op_id=_ONBOARD, connector_id=_CONNECTOR, target=target
            )
            assert answer == (
                PermissionVerdict.NEEDS_APPROVAL,
                f"for the steps {_STEP}, {REALM_NOT_KNOWN}",
            )

        step = {
            "operator": _service(),
            "connector_id": _CONNECTOR,
            "op_id": _STEP,
            "safety_level": "dangerous",
            "requires_approval": False,
            "params": dict(_WRITES[_STEP]),
        }
        assert await enforce_subop_policy(**step, target=ordinary) is None
        waits = await enforce_subop_policy(**step, target=master)
    assert waits is not None and waits.status == "awaiting_approval", waits


@pytest.mark.asyncio
async def test_the_check_of_a_second_target_says_both_realm_cases_in_one_line(
    keycloak: None,
) -> None:
    """A Keycloak write on a second target, for a service login whose rules let it run.

    The check has no params, so the write is not let through without an
    approval, and the refusal says both cases in one line.
    """
    del keycloak
    await _seed_target("kc-normal-realm", _REALMS["normal_realm"][0], lowered=True)
    await _store(_AGENTS_UP_TO_DANGEROUS)
    write = SecondaryTargetWrite(
        connector_id=_CONNECTOR, op_ids=(_STEP,), target_label="Keycloak target"
    )
    refusal = await secondary_target_refusal(_service(), write, await _target("kc-normal-realm"))
    assert refusal is not None
    assert "needs approval" in refusal
    assert REALM_NOT_KNOWN in refusal
    assert "rule model:protected_realm_waits" in refusal


@pytest.mark.asyncio
async def test_a_service_login_outside_its_read_scope_is_not_told_that_the_write_runs(
    keycloak: None,
) -> None:
    """The reason without params says what the realm check allows, not that the call runs.

    The service login's read scope names another target. The check of a
    second target (no params) says that the realm check lets the write pass
    and that the other checks still apply; the call itself, with params, in
    an ordinary realm, is refused by the read scope.
    """
    del keycloak
    for realm in ("normal_realm", "master"):
        await _seed_target(f"kc-{realm.replace('_', '-')}", _REALMS[realm][0], lowered=True)
    await _store(_AGENTS_UP_TO_DANGEROUS)
    service = _service()
    other = await _target("kc-master")
    await ServiceReadScopeService().set(
        TENANT,
        service.sub,
        "op-admin",
        ServiceReadScopeSet(entries=[ReadScopeEntry(target_id=other.id)]),
    )
    ordinary = await _target("kc-normal-realm")
    write = SecondaryTargetWrite(
        connector_id=_CONNECTOR, op_ids=(_STEP,), target_label="Keycloak target"
    )
    refusal = await secondary_target_refusal(service, write, ordinary)
    assert refusal is not None
    assert REALM_NOT_KNOWN in refusal
    assert "runs at once" not in refusal
    assert "the other checks of the call still apply" in refusal

    product, version, impl_id = parse_connector_id(_CONNECTOR)
    descriptor = await lookup_descriptor(
        tenant_id=TENANT, product=product, version=version, impl_id=impl_id, op_id=_STEP
    )
    assert descriptor is not None
    with respx.mock(assert_all_called=False) as mock:
        mock.route(host=_HOST).mock(side_effect=_keycloak)
        verdict, reason = await policy_gate(
            operator=service,
            descriptor=descriptor,
            target=ordinary,
            connector_id=_CONNECTOR,
            params=dict(_WRITES[_STEP]),
            decide_only=True,
        )
    assert verdict is PermissionVerdict.DENY, reason
    assert reason is not None and "read_scope_denied" in reason


@pytest.mark.asyncio
async def test_a_realm_that_cannot_be_read_waits_with_a_true_reason(
    keycloak: None,
) -> None:
    """Keycloak does not answer: the write waits, and the reason says MEHO could not read it."""
    del keycloak
    await _seed_target("kc-normal-realm", _REALMS["normal_realm"][0], lowered=True)
    await _store(_AGENTS_UP_TO_DANGEROUS)
    product, version, impl_id = parse_connector_id(_CONNECTOR)
    descriptor = await lookup_descriptor(
        tenant_id=TENANT, product=product, version=version, impl_id=impl_id, op_id=_STEP
    )
    assert descriptor is not None
    with respx.mock(assert_all_called=False) as mock:
        mock.route(host=_HOST).mock(side_effect=httpx.ReadTimeout("no answer"))
        verdict, reason = await policy_gate(
            operator=_service(),
            descriptor=descriptor,
            target=await _target("kc-normal-realm"),
            connector_id=_CONNECTOR,
            params={},
            decide_only=True,
        )
    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None and "rule model:protected_realm_waits" in reason
    assert "or MEHO could not read the realm" in reason


@pytest.mark.asyncio
async def test_an_asker_with_empty_params_gets_the_answer_for_the_realm_of_the_target(
    keycloak: None,
) -> None:
    """``meho policy explain`` asks the gate with empty params, not with none.

    The check then reads the realm of the target: the write runs in an
    ordinary realm and waits in ``master``, with the reason of a call.
    """
    del keycloak
    for realm in ("normal_realm", "master"):
        await _seed_target(f"kc-{realm.replace('_', '-')}", _REALMS[realm][0], lowered=True)
    await _store(_AGENTS_UP_TO_DANGEROUS)
    product, version, impl_id = parse_connector_id(_CONNECTOR)
    descriptor = await lookup_descriptor(
        tenant_id=TENANT, product=product, version=version, impl_id=impl_id, op_id=_STEP
    )
    assert descriptor is not None
    got: dict[str, tuple[PermissionVerdict, str | None]] = {}
    with respx.mock(assert_all_called=False) as mock:
        mock.route(host=_HOST).mock(side_effect=_keycloak)
        for name in ("kc-normal-realm", "kc-master"):
            got[name] = await policy_gate(
                operator=_service(),
                descriptor=descriptor,
                target=await _target(name),
                connector_id=_CONNECTOR,
                params={},
                decide_only=True,
            )
    assert got["kc-normal-realm"][0] is PermissionVerdict.AUTO_EXECUTE, got
    verdict, reason = got["kc-master"]
    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None and "rule model:protected_realm_waits" in reason
    assert REALM_NOT_KNOWN not in reason


async def _seed_grant(op_id: str, target_id: uuid.UUID) -> None:
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            ServicePrincipalGrant(
                id=uuid.uuid4(),
                tenant_id=TENANT,
                principal_sub=_service().sub,
                op_id=op_id,
                connector_id=_CONNECTOR,
                target_id=target_id,
                reason="fixture: a standing grant for the write",
                created_by_sub="fixture-admin",
            )
        )


@pytest.mark.asyncio
async def test_a_check_with_no_params_says_both_realm_cases_when_a_grant_would_cover_the_write(
    keycloak: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The default policy makes the write wait; a standing grant covers it in an ordinary realm.

    The pre-check of a step and the check of a second target have no params.
    They do not say "no grant": they say "waits" and both realm cases. The
    call with its params in the ordinary realm runs under the grant.
    """
    del keycloak
    declare_steps(monkeypatch, _ONBOARD, _CONNECTOR, (_STEP,))
    await _seed_target("kc-normal-realm", _REALMS["normal_realm"][0], lowered=True)
    ordinary = await _target("kc-normal-realm")
    await _seed_grant(_STEP, ordinary.id)
    product, version, impl_id = parse_connector_id(_CONNECTOR)
    descriptor = await lookup_descriptor(
        tenant_id=TENANT, product=product, version=version, impl_id=impl_id, op_id=_STEP
    )
    assert descriptor is not None
    with respx.mock(assert_all_called=False) as mock:
        mock.route(host=_HOST).mock(side_effect=_keycloak)
        step = await preview_step_verdict(
            operator=_service(), op_id=_ONBOARD, connector_id=_CONNECTOR, target=ordinary
        )
        write = SecondaryTargetWrite(
            connector_id=_CONNECTOR, op_ids=(_STEP,), target_label="Keycloak target"
        )
        refusal = await secondary_target_refusal(_service(), write, ordinary)
        verdict, reason = await policy_gate(
            operator=_service(),
            descriptor=descriptor,
            target=ordinary,
            connector_id=_CONNECTOR,
            params=dict(_WRITES[_STEP]),
            decide_only=True,
        )
    assert step == (PermissionVerdict.NEEDS_APPROVAL, f"for the steps {_STEP}, {REALM_NOT_KNOWN}")
    assert refusal is not None and REALM_NOT_KNOWN in refusal
    assert "no grant" not in refusal
    assert verdict is PermissionVerdict.AUTO_EXECUTE, reason
    assert reason is not None and "standing grant" in reason


@pytest.mark.asyncio
async def test_a_write_that_names_another_realm_asks_keycloak_nothing_before_a_person_approves(
    keycloak: None,
) -> None:
    """The input check compares the named realm with the target's managed realm first."""
    del keycloak
    await _seed_target("kc-normal-realm", _REALMS["normal_realm"][0], lowered=True)
    op_id = "keycloak.realm.delete"
    product, version, impl_id = parse_connector_id(_CONNECTOR)
    descriptor = await lookup_descriptor(
        tenant_id=TENANT, product=product, version=version, impl_id=impl_id, op_id=op_id
    )
    assert descriptor is not None
    with respx.mock(assert_all_called=False) as mock:
        route = mock.route(host=_HOST).mock(side_effect=_keycloak)
        refusal = await grant_cover_refusal(
            _service(),
            descriptor,
            await _target("kc-normal-realm"),
            _CONNECTOR,
            {"realm": "another-realm"},
        )
    assert refusal == GRANT_COVER_REFUSAL
    assert refusal.endswith("a person approves it")
    assert route.calls.call_count == 0
