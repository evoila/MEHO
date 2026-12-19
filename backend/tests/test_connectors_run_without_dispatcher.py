# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The old ``execute`` shim that runs an operation without the dispatcher.

Ten connectors (kubernetes and the SSH connectors) keep an ``execute``
method that looks up the operation row itself and calls the handler. That
body now lives once in ``run_without_dispatcher``. These tests pin what
each ``execute`` hands to it, and how it answers: a missing, turned-off or
tenant-only row, bad parameters, a handler error, each answer shape, and
when the handler gets an operator.
"""

from __future__ import annotations

import importlib
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors._shared.execute_shim import run_without_dispatcher
from meho_backplane.connectors._shared.system_operator import (
    SYSTEM_OPERATOR_PLACEHOLDER_JWT,
    SYSTEM_OPERATOR_SUB,
)
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.settings import get_settings
from tests._confirmed_facts import confirmed_facts

_MODULE = __name__
_SECRET = "made-up-secret-7Qk2"

# (module, class) of every connector whose ``execute`` uses the shared body.
_CONNECTORS = [
    ("bind9", "Bind9Connector"),
    ("hyperv", "HypervConnector"),
    ("kubernetes", "KubernetesConnector"),
    ("linux", "LinuxSshConnector"),
    ("msad", "MsadConnector"),
    ("pfsense", "PfSenseConnector"),
    ("rke2", "Rke2SshConnector"),
    ("windows_dns", "WindowsDnsConnector"),
    ("winsrv", "WinsrvConnector"),
    ("wsfc", "WsfcConnector"),
]


def _operator(tenant: uuid.UUID) -> Operator:
    return Operator(
        sub="person-1",
        name=None,
        email=None,
        raw_jwt="jwt",
        tenant_id=tenant,
        tenant_role=TenantRole.OPERATOR,
    )


# ---------------------------------------------------------------------------
# Each connector's ``execute`` hands the call to the shared body
# ---------------------------------------------------------------------------


def _record(monkeypatch: pytest.MonkeyPatch, module: str) -> list[tuple[Any, ...]]:
    seen: list[tuple[Any, ...]] = []

    async def _fake(
        connector: Any, target: Any, op_id: str, params: dict[str, Any], **kwargs: Any
    ) -> OperationResult:
        seen.append((connector, target, op_id, params, kwargs))
        return OperationResult(status="ok", op_id=op_id, result={"x": 1}, duration_ms=1.0)

    monkeypatch.setattr(
        f"meho_backplane.connectors.{module}.connector.run_without_dispatcher", _fake
    )
    return seen


def _connector(module: str, cls_name: str) -> Any:
    mod = importlib.import_module(f"meho_backplane.connectors.{module}.connector")
    return getattr(mod, cls_name)()


@pytest.mark.parametrize(("module", "cls_name"), _CONNECTORS)
async def test_execute_hands_the_same_call_to_the_shared_body(
    monkeypatch: pytest.MonkeyPatch, module: str, cls_name: str
) -> None:
    seen = _record(monkeypatch, module)
    connector = _connector(module, cls_name)
    target = SimpleNamespace(name="t1")
    params = {"a": 1}

    result = await connector.execute(target, "x.read", params)

    assert result.status == "ok"
    ((got_connector, got_target, got_op, got_params, kwargs),) = seen
    assert got_connector is connector
    assert got_target is target
    assert got_op == "x.read"
    assert got_params is params
    if module == "kubernetes":
        assert set(kwargs) == {"operator"}
    else:
        # The SSH connectors never pass an operator.
        assert kwargs == {}


async def test_kubernetes_without_an_operator_uses_the_system_stand_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _record(monkeypatch, "kubernetes")
    await _connector("kubernetes", "KubernetesConnector").execute(None, "k8s.pod.list", {})
    operator = seen[0][4]["operator"]
    assert operator.sub == SYSTEM_OPERATOR_SUB
    # The stand-in token is not a real sign-in, so a credential read fails closed.
    assert operator.raw_jwt == SYSTEM_OPERATOR_PLACEHOLDER_JWT
    assert operator.tenant_id == uuid.UUID(int=0)


async def test_kubernetes_passes_the_callers_operator_unchanged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _record(monkeypatch, "kubernetes")
    caller = _operator(uuid.uuid4())
    await _connector("kubernetes", "KubernetesConnector").execute(
        None, "k8s.pod.list", {}, operator=caller
    )
    assert seen[0][4]["operator"] is caller


async def test_an_error_from_the_shared_body_reaches_the_caller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _boom(*_: Any, **__: Any) -> OperationResult:
        raise RuntimeError("database down")

    monkeypatch.setattr("meho_backplane.connectors.linux.connector.run_without_dispatcher", _boom)
    with pytest.raises(RuntimeError, match="database down"):
        await _connector("linux", "LinuxSshConnector").execute(None, "linux.about", {})


# ---------------------------------------------------------------------------
# ``run_without_dispatcher`` against real operation rows
# ---------------------------------------------------------------------------

#: What the handlers below were called with.
_CALLS: list[dict[str, Any]] = []


@pytest.fixture(autouse=True)
def _clear_calls() -> None:
    _CALLS.clear()


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin the settings the database start needs."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


async def _returns_dict(*, target: Any, params: dict[str, Any]) -> Any:
    _CALLS.append({"target": target, "params": params})
    return {"ok": True}


async def _returns_list(*, target: Any, params: dict[str, Any]) -> Any:
    return [1, 2]


async def _returns_text(*, target: Any, params: dict[str, Any]) -> Any:
    return "plain"


async def _returns_none(*, target: Any, params: dict[str, Any]) -> Any:
    return None


async def _raises(*, target: Any, params: dict[str, Any]) -> Any:
    raise RuntimeError("the device refused the login")


async def _names_operator(
    *, target: Any, params: dict[str, Any], operator: Operator | None = None
) -> Any:
    _CALLS.append({"operator": operator})
    return {"ok": True}


class _FakeConnector:
    """Stands in for a typed connector: only the row key matters here."""

    product = "shimtest"
    version = "1"

    def __init__(self) -> None:
        self.impl_id = f"shimtest-{uuid.uuid4().hex[:8]}"

    async def bound(self, *, target: Any, params: dict[str, Any]) -> Any:
        _CALLS.append({"self": self})
        return {"ok": True}


async def _add_row(
    connector: _FakeConnector,
    op_id: str,
    handler: str,
    *,
    tenant_id: uuid.UUID | None = None,
    is_enabled: bool = True,
    parameter_schema: dict[str, Any] | None = None,
) -> None:
    now = datetime.now(UTC)
    async with get_sessionmaker()() as session:
        session.add(
            EndpointDescriptor(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                product=connector.product,
                version=connector.version,
                impl_id=connector.impl_id,
                op_id=op_id,
                source_kind="typed",
                method=None,
                path=None,
                handler_ref=f"{_MODULE}.{handler}",
                summary="Test op.",
                description="Test op for the shared shim.",
                tags=[],
                parameter_schema=parameter_schema or {"type": "object", "properties": {}},
                response_schema=None,
                llm_instructions=None,
                safety_level="safe",
                requires_approval=False,
                is_enabled=is_enabled,
                embedding=[0.1] * 384,
                custom_description=None,
                custom_notes=None,
                created_at=now,
                updated_at=now,
                **confirmed_facts(None),
            )
        )
        await session.commit()


async def _run(connector: Any, op_id: str, params: dict[str, Any], **kw: Any) -> OperationResult:
    return await run_without_dispatcher(connector, SimpleNamespace(name="t1"), op_id, params, **kw)


@pytest.mark.parametrize(
    ("handler", "expected"),
    [
        ("_returns_dict", {"ok": True}),
        ("_returns_list", [1, 2]),
        ("_returns_text", {"value": "plain"}),
        ("_returns_none", {"value": None}),
    ],
)
async def test_each_answer_shape_comes_back_as_ok(handler: str, expected: Any) -> None:
    connector = _FakeConnector()
    await _add_row(connector, "shimtest.read", handler)
    result = await _run(connector, "shimtest.read", {})
    assert result.status == "ok"
    assert result.op_id == "shimtest.read"
    assert result.result == expected
    assert result.duration_ms >= 0


async def test_the_handler_gets_the_target_and_parameters() -> None:
    connector = _FakeConnector()
    await _add_row(connector, "shimtest.read", "_returns_dict")
    target = SimpleNamespace(name="t1")
    await run_without_dispatcher(connector, target, "shimtest.read", {})
    assert [{"target": target, "params": {}}] == _CALLS


async def test_a_handler_on_the_class_runs_bound_to_the_connector() -> None:
    connector = _FakeConnector()
    await _add_row(connector, "shimtest.read", "_FakeConnector.bound")
    result = await _run(connector, "shimtest.read", {})
    assert result.status == "ok"
    assert [{"self": connector}] == _CALLS


@pytest.mark.parametrize("op_id", ["shimtest.missing", "", "  "])
async def test_an_unknown_operation_answers_unknown_op(op_id: str) -> None:
    connector = _FakeConnector()
    await _add_row(connector, "shimtest.read", "_returns_dict")
    result = await _run(connector, op_id, {})
    assert result.status == "error"
    assert result.extras.get("error_code") == "unknown_op"
    # The one global row of this connector is counted.
    assert result.extras.get("known_op_count") == 1
    assert _CALLS == []


async def test_a_turned_off_operation_answers_unknown_op() -> None:
    connector = _FakeConnector()
    await _add_row(connector, "shimtest.read", "_returns_dict", is_enabled=False)
    result = await _run(connector, "shimtest.read", {})
    assert result.extras.get("error_code") == "unknown_op"
    assert _CALLS == []


async def test_a_row_of_one_tenant_is_never_used() -> None:
    """Only global rows run: a tenant's own row is not reachable without a caller tenant."""
    connector = _FakeConnector()
    await _add_row(connector, "shimtest.read", "_returns_dict", tenant_id=uuid.uuid4())
    result = await _run(connector, "shimtest.read", {})
    assert result.extras.get("error_code") == "unknown_op"
    assert result.extras.get("known_op_count") == 0
    assert _CALLS == []


async def test_a_tenant_row_does_not_replace_the_global_row() -> None:
    connector = _FakeConnector()
    await _add_row(connector, "shimtest.read", "_raises", tenant_id=uuid.uuid4())
    await _add_row(connector, "shimtest.read", "_returns_dict")
    # Even with a caller from that tenant, the global row runs.
    result = await _run(connector, "shimtest.read", {}, operator=_operator(uuid.uuid4()))
    assert result.status == "ok"
    assert result.result == {"ok": True}


@pytest.mark.parametrize("params", [{"count": "three"}, {"count": None}, {}, {"extra": 1}])
async def test_bad_parameters_answer_invalid_params_and_skip_the_handler(
    params: dict[str, Any],
) -> None:
    connector = _FakeConnector()
    schema = {
        "type": "object",
        "properties": {"count": {"type": "integer"}},
        "required": ["count"],
        "additionalProperties": False,
    }
    await _add_row(connector, "shimtest.read", "_returns_dict", parameter_schema=schema)
    result = await _run(connector, "shimtest.read", params)
    assert result.status == "error"
    assert result.extras.get("error_code") == "invalid_params"
    assert _CALLS == []


async def test_a_handler_error_answers_connector_error_without_the_secret() -> None:
    connector = _FakeConnector()
    await _add_row(connector, "shimtest.write", "_raises")
    result = await _run(connector, "shimtest.write", {"password": _SECRET})
    assert result.status == "error"
    assert result.extras.get("error_code") == "connector_error"
    assert _SECRET not in result.model_dump_json()


async def test_a_handler_that_names_operator_gets_the_given_one() -> None:
    connector = _FakeConnector()
    await _add_row(connector, "shimtest.read", "_names_operator")
    caller = _operator(uuid.uuid4())
    await _run(connector, "shimtest.read", {}, operator=caller)
    assert [{"operator": caller}] == _CALLS


async def test_without_an_operator_the_handler_gets_none_passed() -> None:
    connector = _FakeConnector()
    await _add_row(connector, "shimtest.read", "_names_operator")
    await _run(connector, "shimtest.read", {})
    # Not passed: the handler's own default stands.
    assert _CALLS == [{"operator": None}]


async def test_a_handler_without_operator_is_called_without_it() -> None:
    connector = _FakeConnector()
    await _add_row(connector, "shimtest.read", "_returns_dict")
    result = await _run(connector, "shimtest.read", {}, operator=_operator(uuid.uuid4()))
    assert result.status == "ok"
