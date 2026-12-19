# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The old ``Connector.execute`` shim, shared in ``_shared/execute_shim.py``.

Each connector listed here keeps its ``execute`` method; it now calls
``dispatch_as_shim``. These tests pin what the call sends to the
dispatcher, so the move stays a pure refactor: the same system operator
name per connector, the nil tenant, an empty sign-in token, and the same
connector id.
"""

from __future__ import annotations

import importlib
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest

import meho_backplane.operations as operations
from meho_backplane.auth.operator import TenantRole
from meho_backplane.connectors._shared.execute_shim import shim_operator
from meho_backplane.connectors.schemas import OperationResult

# (module, class, operator sub, connector id)
_SHIMS = [
    ("argocd", "ArgoCdConnector", "system:argocd-api-connector-shim", "argocd-api-3.x"),
    ("azure", "AzureConnector", "system:azure-arm-connector-shim", "azure-arm-2026.10"),
    ("entra", "EntraConnector", "system:entra-graph-connector-shim", "entra-graph-1.0"),
    ("freeipa", "FreeipaConnector", "system:freeipa-jsonrpc-connector-shim", "freeipa-jsonrpc-4.x"),
    ("gcloud", "GcloudConnector", "system:gcloud-rest-connector-shim", "gcloud-rest-1.0"),
    ("harbor", "HarborConnector", "system:harbor-rest-connector-shim", "harbor-rest-2.x"),
    (
        "hetzner_robot",
        "HetznerRobotConnector",
        "system:hetzner-rest-connector-shim",
        "hetzner-rest-2026.04",
    ),
    (
        "keycloak",
        "KeycloakConnector",
        "system:keycloak-admin-connector-shim",
        "keycloak-admin-26.x",
    ),
    ("loki", "LokiConnector", "system:loki-api-connector-shim", "loki-api-3.x"),
    ("mongodb", "MongoDbConnector", "system:mongodb-wire-connector-shim", "mongodb-wire-7"),
    ("mssql", "MssqlConnector", "system:mssql-tds-connector-shim", "mssql-tds-2022.x"),
    ("phpipam", "PhpipamConnector", "system:phpipam-rest-connector-shim", "phpipam-rest-1.x"),
    ("postgres", "PostgresConnector", "system:postgres-wire-connector-shim", "postgres-wire-16"),
    (
        "prometheus",
        "PrometheusConnector",
        "system:prometheus-api-connector-shim",
        "prometheus-api-2.x",
    ),
    ("proxmox", "ProxmoxConnector", "system:proxmox-api-connector-shim", "proxmox-api-8.x"),
    (
        "rabbitmq",
        "RabbitMqConnector",
        "system:rabbitmq-management-connector-shim",
        "rabbitmq-management-3.x",
    ),
    ("tempo", "TempoConnector", "system:tempo-api-connector-shim", "tempo-api-2.x"),
    ("vault", "VaultConnector", "system:vault-connector-shim", "vault-1.x"),
    # OpenBao subclasses Vault and keeps Vault's audit name.
    ("vault", "OpenBaoConnector", "system:vault-connector-shim", "vault-openbao-2.x"),
]


def _connector(module: str, cls_name: str) -> Any:
    mod = importlib.import_module(f"meho_backplane.connectors.{module}.connector")
    return getattr(mod, cls_name)()


def _ok(op_id: str) -> OperationResult:
    return OperationResult(status="ok", op_id=op_id, result={"x": 1}, duration_ms=1.0)


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Record each dispatcher call and answer with a fixed result."""
    seen: list[dict[str, Any]] = []

    async def fake_dispatch(**kwargs: Any) -> OperationResult:
        seen.append(kwargs)
        return _ok(kwargs["op_id"])

    monkeypatch.setattr(operations, "dispatch", fake_dispatch)
    return seen


@pytest.mark.parametrize(("module", "cls_name", "sub", "connector_id"), _SHIMS)
async def test_shim_sends_the_same_call_to_the_dispatcher(
    calls: list[dict[str, Any]], module: str, cls_name: str, sub: str, connector_id: str
) -> None:
    """Each connector sends its own operator name and connector id."""
    connector = _connector(module, cls_name)
    target = SimpleNamespace(name="t1")
    params = {"a": 1}

    result = await connector.execute(target, "x.read", params)

    assert result == _ok("x.read")
    assert len(calls) == 1
    call = calls[0]
    assert call["connector_id"] == connector_id
    assert call["op_id"] == "x.read"
    assert call["target"] is target
    assert call["params"] is params
    operator = call["operator"]
    assert operator.sub == sub
    assert operator.tenant_id == UUID(int=0)
    assert operator.raw_jwt == ""
    assert operator.tenant_role == TenantRole.OPERATOR
    assert operator.in_code_kind == "system"
    assert operator.name is None
    assert operator.email is None


async def test_dispatcher_error_is_not_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    """An error from the dispatcher reaches the caller; no ok answer stands in."""

    async def broken_dispatch(**_: Any) -> OperationResult:
        raise RuntimeError("dispatcher down")

    monkeypatch.setattr(operations, "dispatch", broken_dispatch)
    with pytest.raises(RuntimeError, match="dispatcher down"):
        await _connector("harbor", "HarborConnector").execute(SimpleNamespace(), "x.read", {})


async def test_error_answer_comes_back_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    """A refused or failed run comes back as the dispatcher wrote it."""
    refused = OperationResult(status="denied", op_id="x.write", error="no", duration_ms=0.0)

    async def refusing_dispatch(**_: Any) -> OperationResult:
        return refused

    monkeypatch.setattr(operations, "dispatch", refusing_dispatch)
    result = await _connector("loki", "LokiConnector").execute(SimpleNamespace(), "x.write", {})
    assert result is refused


@pytest.mark.parametrize(
    ("target", "op_id", "params"),
    [
        (None, "x.read", {}),
        (SimpleNamespace(), "", {}),
        (SimpleNamespace(), "no.such.op", {"nested": {"list": [None, 0, ""]}}),
    ],
)
async def test_odd_inputs_pass_through_unchanged(
    calls: list[dict[str, Any]], target: Any, op_id: str, params: dict[str, Any]
) -> None:
    """The shim checks nothing itself; the dispatcher sees the inputs as given."""
    await _connector("tempo", "TempoConnector").execute(target, op_id, params)
    assert calls[0]["target"] is target
    assert calls[0]["op_id"] == op_id
    assert calls[0]["params"] == params


async def test_tenant_in_target_or_params_does_not_change_the_operator(
    calls: list[dict[str, Any]],
) -> None:
    """A second tenant named in the target or the parameters stays out of the operator."""
    tenant_b = uuid4()
    target = SimpleNamespace(name="t1", tenant_id=tenant_b)
    await _connector("postgres", "PostgresConnector").execute(
        target, "x.read", {"tenant_id": str(tenant_b)}
    )
    assert calls[0]["operator"].tenant_id == UUID(int=0)


async def test_secret_in_params_stays_out_of_the_operator(calls: list[dict[str, Any]]) -> None:
    """A made-up secret in the parameters lands in no operator field."""
    secret = "made-up-secret-value-4711"
    await _connector("mongodb", "MongoDbConnector").execute(
        SimpleNamespace(), "x.read", {"password": secret}
    )
    assert secret not in repr(calls[0]["operator"].model_dump())


async def test_keycloak_shim_runs_inside_its_own_realm_check_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keycloak starts a fresh run of realm checks around the dispatcher call."""
    from meho_backplane.connectors.keycloak import managed_realm_check

    seen: list[Any] = []

    async def fake_dispatch(**kwargs: Any) -> OperationResult:
        seen.append(managed_realm_check._RUN_CHECKS.get(None))
        return _ok(kwargs["op_id"])

    monkeypatch.setattr(operations, "dispatch", fake_dispatch)
    before = managed_realm_check._RUN_CHECKS.get(None)
    await _connector("keycloak", "KeycloakConnector").execute(SimpleNamespace(), "x.read", {})

    assert seen == [{}]
    assert managed_realm_check._RUN_CHECKS.get(None) is before


def test_shim_operator_uses_the_given_name() -> None:
    """The operator name is built from the name the caller gives."""
    assert shim_operator("demo-api").sub == "system:demo-api-connector-shim"
