# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``proxmox.api.get`` never reads a secret; ``proxmox.api.get_secret`` does, and says so.

``proxmox.api.get`` declares no credential read, so it refuses every path
whose answer can hold a secret: a read inside a guest, cloud-init data, a
console, and the stored logins of ACME plugins, webhooks, metric servers,
IPAM and DNS servers, auth realms and the subscription. It refuses them in
the params check (before the policy gate) and again in the handler.

``proxmox.api.get_secret`` reads only those paths. Its row declares the
credential read, so the rule table gives it ``dangerous``, every call waits
for a person, and no standing grant, agent grant or run approval covers it.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Iterator
from types import SimpleNamespace
from typing import Any, cast

import pytest
import respx

import meho_backplane.connectors.proxmox  # noqa: F401 -- registry side-effects
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.checks.service import SensorRequiresSafeOperationError, _require_read
from meho_backplane.connectors.proxmox import ProxmoxConnector
from meho_backplane.connectors.proxmox.op_classes import path_reads_guest_or_secret
from meho_backplane.connectors.proxmox.ops import (
    PROXMOX_READ_OPS,
    ProxmoxPathError,
    check_api_get_path,
    check_api_get_secret_path,
)
from meho_backplane.connectors.proxmox.session import ProxmoxCredentials
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.op_classes import CREDENTIAL_OP_CLASSES, declared_op_class
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE
from meho_backplane.operations.attribute_rules import facts_of, lowest_level
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.reducer import PassThroughReducer
from meho_backplane.operations.service_grants import credential_grant_reason
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from meho_backplane.targets.resolver import resolve_target
from tests.test_credential_calls_always_wait import _register_all
from tests.test_guest_reads_and_pod_applies_wait import _LOGINS, _row, _verdict

_CONNECTOR_ID = "proxmox-api-8.x"
_TARGET_NAME = "pve-secret-reads"
_PVE_HOST = "pve-secret-reads.test.invalid"
_PVE_BASE_URL = f"https://{_PVE_HOST}:8006"
_TENANT_A = uuid.UUID("00000000-0000-0000-0000-0000000007a1")
_TENANT_B = uuid.UUID("00000000-0000-0000-0000-0000000007b2")

# A made-up value, built from parts so no scanner reads it as a real one.
_MADE_UP_SECRET = "made-up" + "-acme-api-key-31"

#: Paths whose answer can hold a secret, as the Proxmox VE 8.4 API
#: reference describes them.
_SECRET_PATHS = [
    "nodes/pve1/qemu/100/agent/file-read",
    "nodes/pve1/qemu/100/agent/some-new-read",
    "nodes/pve1/qemu/100/cloudinit/dump",
    "nodes/pve1/qemu/100/vncwebsocket",
    "cluster/acme/plugins",
    "cluster/acme/plugins/dns-a",
    "cluster/notifications/endpoints/webhook/hook-a",
    "cluster/metrics/server/influx-a",
    "cluster/sdn/ipams/ipam-a",
    "cluster/sdn/dns/dns-a",
    "access/domains/ldap-a",
    "nodes/pve1/subscription",
    "NODES/pve1/QEMU/100/AGENT/FILE-READ",
    "nodes/pve1/qemu/100/agent/file-read/",
    "nodes/pve1/qemu/100/./agent/file-read",
]

_PLAIN_PATHS = [
    "version",
    "nodes",
    "cluster/resources",
    "nodes/pve1/qemu/100/status/current",
    "nodes/pve1/qemu/100/agent/get-osinfo",
    "access/domains",
    "cluster/acme/account",
]

#: The three paths whose GET changes something: both operations refuse them.
_STATE_CHANGING_PATHS = [
    "nodes/pve1/qemu/100/agent/exec-status",
    "nodes/pve1/storage/backup/file-restore/list",
    "nodes/pve1/storage/backup/file-restore/download",
]


def _op(op_id: str) -> Any:
    return next(op for op in PROXMOX_READ_OPS if op.op_id == op_id)


def _operator(tenant_id: uuid.UUID) -> Operator:
    return Operator(
        sub=f"proxmox-secret-reads-{tenant_id.hex[-3:]}",
        name="Proxmox Secret Reads Operator",
        email=None,
        raw_jwt="<proxmox-secret-reads-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
    )


def _token_loader(_target: Any, _operator: Operator) -> Any:
    async def _load() -> ProxmoxCredentials:
        return ProxmoxCredentials(
            mode="token",
            token_id="root@pam!mehotest",
            token_secret="00000000-0000-0000-0000-000000000000",
        )

    return _load()


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    reset_dispatcher_caches()
    yield
    reset_dispatcher_caches()
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# Declared facts
# ---------------------------------------------------------------------------


def test_api_get_declares_no_credential_and_is_safe_by_the_rule_table() -> None:
    op = _op("proxmox.api.get")
    assert op.credential == "none"
    assert declared_op_class("proxmox.api.get") not in CREDENTIAL_OP_CLASSES
    assert (op.safety_level, op.requires_approval) == ("safe", False)


def test_get_secret_declares_a_credential_read() -> None:
    op = _op("proxmox.api.get_secret")
    assert (op.effect, op.credential) == ("read", "read")
    assert declared_op_class("proxmox.api.get_secret") == "credential_read"
    assert (op.safety_level, op.requires_approval) == ("dangerous", True)
    # Only GET: the schema takes no method.
    assert "method" not in op.parameter_schema["properties"]


@pytest.mark.asyncio
async def test_stored_rows_give_the_levels_of_the_rule_table() -> None:
    rows = await _register_all()
    plain = lowest_level(facts_of(_row(rows, "proxmox.api.get")))
    secret = lowest_level(facts_of(_row(rows, "proxmox.api.get_secret")))
    assert (plain.level, plain.rule) == ("safe", "read")
    assert (secret.level, secret.rule) == ("dangerous", "credential")
    assert _row(rows, "proxmox.api.get_secret").credential == "read"
    assert _row(rows, "proxmox.api.get").credential == "none"


# ---------------------------------------------------------------------------
# Params checks: which operation reads which path
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", _SECRET_PATHS)
def test_api_get_refuses_a_path_that_can_hold_a_secret(path: str) -> None:
    problem = check_api_get_path({"path": path})
    assert problem is not None
    assert problem["path"] == "path"
    assert "proxmox.api.get_secret" in problem["remediation"]
    assert check_api_get_secret_path({"path": path}) is None


@pytest.mark.parametrize("path", _PLAIN_PATHS)
def test_get_secret_refuses_a_plain_path(path: str) -> None:
    assert check_api_get_path({"path": path}) is None
    problem = check_api_get_secret_path({"path": path})
    assert problem is not None
    assert "proxmox.api.get" in problem["remediation"]


@pytest.mark.parametrize("path", _STATE_CHANGING_PATHS)
def test_both_refuse_a_path_whose_get_changes_something(path: str) -> None:
    for check in (check_api_get_path, check_api_get_secret_path):
        problem = check({"path": path})
        assert problem is not None
        assert "changes nothing" in problem["expected"]


@pytest.mark.parametrize("path", [None, 42, ["nodes"], {"p": 1}])
def test_a_path_of_the_wrong_type_is_left_to_the_schema(path: Any) -> None:
    # The schema check refuses it first; the params checks do not crash on it.
    assert check_api_get_path({"path": path}) is None
    assert check_api_get_secret_path({"path": path}) is None
    assert check_api_get_path({}) is None
    assert check_api_get_secret_path({}) is None


def test_no_path_is_read_by_both_or_by_neither() -> None:
    for path in [*_SECRET_PATHS, *_PLAIN_PATHS]:
        plain_ok = check_api_get_path({"path": path}) is None
        secret_ok = check_api_get_secret_path({"path": path}) is None
        assert plain_ok != secret_ok, path
        assert secret_ok is path_reads_guest_or_secret({"path": path})


# ---------------------------------------------------------------------------
# Handlers check the path again
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["cluster/acme/plugins", "nodes/pve1/qemu/100/agent/file-read"])
async def test_api_get_handler_refuses_a_secret_path_before_any_request(path: str) -> None:
    connector = ProxmoxConnector(credentials_loader=_token_loader)
    try:
        with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
            route = mock.route().respond(200, json={"data": {}})
            with pytest.raises(ProxmoxPathError, match=r"proxmox\.api\.get_secret"):
                await connector.api_get(_operator(_TENANT_A), cast(Any, None), {"path": path})
        assert route.call_count == 0
    finally:
        await connector.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path", ["cluster/resources", "nodes/pve1/qemu/100/agent/exec-status", "a/../b", ""]
)
async def test_get_secret_handler_refuses_other_paths_before_any_request(path: str) -> None:
    connector = ProxmoxConnector(credentials_loader=_token_loader)
    try:
        with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
            route = mock.route().respond(200, json={"data": {}})
            with pytest.raises(ProxmoxPathError):
                await connector.api_get_secret(
                    _operator(_TENANT_A), cast(Any, None), {"path": path}
                )
        assert route.call_count == 0
    finally:
        await connector.aclose()


# ---------------------------------------------------------------------------
# Dispatch: recorded answers, two tenants
# ---------------------------------------------------------------------------


async def _seed_target(tenant_id: uuid.UUID) -> None:
    async with get_sessionmaker()() as session:
        session.add(
            TargetORM(
                tenant_id=tenant_id,
                name=_TARGET_NAME,
                aliases=[],
                product="proxmox",
                host=_PVE_HOST,
                port=8006,
                fqdn=None,
                secret_ref="site/proxmox/token",
                auth_model="shared_service_account",
                vpn_required=False,
                extras={},
                fingerprint={"version": "8.x"},
                preferred_impl_id="proxmox-api",
                notes="seeded by test_proxmox_secret_reads",
            )
        )
        await session.commit()


@pytest.fixture
async def two_tenants() -> AsyncIterator[ProxmoxConnector]:
    set_default_reducer(PassThroughReducer())
    await ProxmoxConnector.register_operations()
    await _seed_target(_TENANT_A)
    await _seed_target(_TENANT_B)
    connector = ProxmoxConnector(credentials_loader=_token_loader)
    _CONNECTOR_INSTANCE_CACHE[ProxmoxConnector] = connector
    yield connector
    await connector.aclose()


async def _dispatch(
    tenant_id: uuid.UUID, op_id: str, params: dict[str, Any], *, approved: bool
) -> dict[str, Any]:
    async with get_sessionmaker()() as session:
        with bound_target_view(WHOLE_TENANT):
            target = await resolve_target(session, tenant_id, _TARGET_NAME)
    result = await dispatch(
        operator=_operator(tenant_id),
        connector_id=_CONNECTOR_ID,
        op_id=op_id,
        target=target,
        params=params,
        _approved=approved,
    )
    dumped: dict[str, Any] = result.model_dump(mode="json")
    return dumped


#: The answer shape of ``GET /cluster/acme/plugins`` (Proxmox VE 8.4): the
#: ``data`` field of a DNS plugin holds its API login.
_ACME_PLUGINS_ANSWER = {
    "data": [
        {
            "plugin": "dns-a",
            "type": "dns",
            "api": "cf",
            "data": f"CF_Token={_MADE_UP_SECRET}",
            "digest": "0123456789abcdef",
        }
    ]
}


@pytest.mark.asyncio
@pytest.mark.parametrize("tenant_id", [_TENANT_A, _TENANT_B], ids=["tenant-a", "tenant-b"])
async def test_api_get_refuses_a_secret_path_at_dispatch_and_sends_nothing(
    two_tenants: ProxmoxConnector, tenant_id: uuid.UUID
) -> None:
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        route = mock.route().respond(200, json=_ACME_PLUGINS_ANSWER)
        result = await _dispatch(
            tenant_id, "proxmox.api.get", {"path": "cluster/acme/plugins"}, approved=True
        )
    assert result["status"] != "ok", result
    assert result["extras"]["error_code"] == "invalid_params", result
    assert route.call_count == 0
    assert _MADE_UP_SECRET not in json.dumps(result)


@pytest.mark.asyncio
@pytest.mark.parametrize("tenant_id", [_TENANT_A, _TENANT_B], ids=["tenant-a", "tenant-b"])
async def test_get_secret_waits_for_a_person_and_sends_nothing(
    two_tenants: ProxmoxConnector, tenant_id: uuid.UUID
) -> None:
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        route = mock.route().respond(200, json=_ACME_PLUGINS_ANSWER)
        result = await _dispatch(
            tenant_id, "proxmox.api.get_secret", {"path": "cluster/acme/plugins"}, approved=False
        )
    assert result["status"] == "awaiting_approval", result
    assert route.call_count == 0
    assert _MADE_UP_SECRET not in json.dumps(result)


@pytest.mark.asyncio
async def test_approved_get_secret_reads_the_path(two_tenants: ProxmoxConnector) -> None:
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        route = mock.get("/api2/json/cluster/acme/plugins").respond(200, json=_ACME_PLUGINS_ANSWER)
        result = await _dispatch(
            _TENANT_A, "proxmox.api.get_secret", {"path": "cluster/acme/plugins"}, approved=True
        )
    assert result["status"] == "ok", result
    assert route.call_count == 1
    assert route.calls.last.request.method == "GET"
    assert result["result"]["data"][0]["plugin"] == "dns-a"


@pytest.mark.asyncio
async def test_plain_path_still_runs_at_once_on_api_get(two_tenants: ProxmoxConnector) -> None:
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        mock.get("/api2/json/cluster/resources").respond(
            200, json={"data": [{"type": "node", "node": "pve1", "status": "online"}]}
        )
        result = await _dispatch(
            _TENANT_B, "proxmox.api.get", {"path": "cluster/resources"}, approved=False
        )
    assert result["status"] == "ok", result
    assert result["result"]["data"][0]["node"] == "pve1"


@pytest.mark.asyncio
async def test_get_secret_refuses_a_plain_path_at_dispatch(two_tenants: ProxmoxConnector) -> None:
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        route = mock.route().respond(200, json={"data": []})
        result = await _dispatch(
            _TENANT_A, "proxmox.api.get_secret", {"path": "cluster/resources"}, approved=True
        )
    assert result["extras"]["error_code"] == "invalid_params", result
    assert route.call_count == 0


# ---------------------------------------------------------------------------
# Policy: no grant covers it; a sensor never runs it
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_secret_waits_for_every_login() -> None:
    rows = await _register_all()
    row: EndpointDescriptor = _row(rows, "proxmox.api.get_secret")
    for operator in _LOGINS:
        verdict, reason = await _verdict(operator, row, {"path": "cluster/acme/plugins"})
        assert verdict is PermissionVerdict.NEEDS_APPROVAL, (operator.principal_kind, reason)


def test_no_grant_and_no_run_approval_can_name_get_secret() -> None:
    reason = credential_grant_reason("proxmox.api.get_secret")
    assert reason is not None
    assert "a person approves each call" in reason
    assert credential_grant_reason("proxmox.api.get") is None


def test_a_sensor_of_get_secret_is_refused() -> None:
    payload = SimpleNamespace(
        connector_id=_CONNECTOR_ID,
        op_id="proxmox.api.get_secret",
        params={"path": "cluster/acme/plugins"},
    )
    descriptor = SimpleNamespace(safety_level="dangerous", op_id="proxmox.api.get_secret")
    with pytest.raises(SensorRequiresSafeOperationError):
        _require_read(payload, descriptor)  # type: ignore[arg-type]
