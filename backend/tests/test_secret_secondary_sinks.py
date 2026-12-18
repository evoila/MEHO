# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Made-up secrets stay out of the places a large answer is kept after the call.

A list answer with more than about 50 rows is not sent back in full. The
caller gets a link to the stored result (a handle) and reads it with
``result_query``. A call can also run in the background, and its answer is
then kept on the run row. These tests check those places with a made-up
token and password in every row of the vendor's answer:

* the rows kept in the result store;
* every ``result_query`` read: all columns, one column, and the small form;
* ``result_query`` as a way to guess the value: a filter, an order or an
  aggregate over a hidden column gives the same answer whatever the hidden
  value is, so a caller cannot find it one guess at a time;
* another person and another tenant cannot read the stored result;
* the answer kept on a background run.

Edge inputs: a row whose secret field is empty, ``None``, a number or a
nested object. All names and values are made up.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest

import meho_backplane.operations.result_query as result_query_module
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.jsonflux.query.contract import ResultQuerySpec, SmallFormQuerySpec
from meho_backplane.operations import (
    dispatch,
    meta_tools,
    register_typed_operation,
    reset_dispatcher_caches,
    set_default_reducer,
)
from meho_backplane.operations.jsonflux_reducer import JsonFluxReducer
from meho_backplane.operations.operation_run_service import OperationRunService
from meho_backplane.operations.result_query import ResultHandleNotFoundError
from meho_backplane.settings import get_settings
from tests._result_store_helpers import MemoryResultStore
from tests.test_operation_run_service import _drain, _seed_tenant

pytestmark = pytest.mark.asyncio

#: Made-up values. None of them is a real credential.
_TOKEN_A = "madeUpSideChannelTokenA0123456789"
_TOKEN_B = "madeUpSideChannelTokenZ9876543210"
_PASSWORD = "madeUpSideChannelPassword42"

_TENANT = uuid.UUID("00000000-0000-0000-0000-0000000c1890")
_OTHER_TENANT = uuid.UUID("00000000-0000-0000-0000-0000000c1891")
_PRODUCT = "sidechannel"
_VERSION = "1.0"
_IMPL = "sidechannel-rest"
_CONNECTOR_ID = f"{_IMPL}-{_VERSION}"
_OP_ID = "sidechannel.item.list"
_ROWS = 80

_token: list[str] = [_TOKEN_A]


def _answer() -> dict[str, Any]:
    """A vendor list answer: every row holds the token and the password."""
    token = _token[0]
    items: list[dict[str, Any]] = [
        {
            "name": f"item-{i:03d}",
            "token": token,
            "note": f"connected with password={_PASSWORD}",
        }
        for i in range(_ROWS)
    ]
    # Edge rows: empty, missing, wrong-type and nested secret fields.
    items[1]["token"] = ""
    items[2]["token"] = None
    items[3]["token"] = 12345
    items[4]["token"] = {"value": token, "kind": "made-up"}
    return {"items": items}


async def _handler(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    return _answer()


class _StandIn(Connector):
    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> Any:  # type: ignore[override]
        raise NotImplementedError


def _person(sub: str = "op-side-channel", tenant_id: uuid.UUID = _TENANT) -> Operator:
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )


def _no_secret(value: Any) -> None:
    text = json.dumps(value, default=str)
    for secret in (_TOKEN_A, _TOKEN_B, _PASSWORD):
        assert secret not in text


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    reset_dispatcher_caches()
    clear_registry()
    _token[0] = _TOKEN_A
    yield
    reset_dispatcher_caches()
    clear_registry()
    get_settings.cache_clear()


@pytest.fixture
async def store(monkeypatch: pytest.MonkeyPatch) -> MemoryResultStore:
    """Register the operation; the real reducer stores into memory that result_query reads."""
    memory = MemoryResultStore()
    set_default_reducer(JsonFluxReducer(store=memory))
    monkeypatch.setattr(result_query_module, "get_result_handle_store", lambda: memory)
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    register_connector_v2(product=_PRODUCT, version=_VERSION, impl_id=_IMPL, cls=_StandIn)
    await register_typed_operation(
        product=_PRODUCT,
        version=_VERSION,
        impl_id=_IMPL,
        op_id=_OP_ID,
        handler=_handler,
        summary="Made-up list for the side-channel test.",
        description="Returns rows with a made-up token and password.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=embedding,
        safety_level="safe",
    )
    return memory


async def _call(operator: Operator | None = None) -> OperationResult:
    result = await dispatch(
        operator=operator or _person(),
        connector_id=_CONNECTOR_ID,
        op_id=_OP_ID,
        target=None,
        params={},
    )
    assert result.status == "ok", result.error
    return result


async def _query(result: OperationResult, query: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
    assert result.handle is not None
    spec_type = SmallFormQuerySpec if kwargs.get("small_form") else ResultQuerySpec
    return await result_query_module.run_result_query(
        _person(), result.handle.handle_id, spec_type.model_validate(query), **kwargs
    )


async def test_the_stored_result_holds_no_secret(store: MemoryResultStore) -> None:
    """The answer is a link to a stored result, and the stored rows hide every secret."""
    result = await _call()
    assert result.handle is not None
    _no_secret(result.model_dump(mode="json"))
    assert store.client.values, "the answer was not stored"
    _no_secret([str(value) for value in store.client.values.values()])


@pytest.mark.parametrize(
    "query",
    [
        {},
        {"select": ["name", "token"]},
        {"select": ["note"]},
        {"filter": [{"field": "name", "op": "=", "value": "item-004"}]},
    ],
    ids=["all_columns", "token_column", "note_column", "nested_row"],
)
async def test_result_query_reads_hide_every_secret(
    store: MemoryResultStore, query: dict[str, Any]
) -> None:
    result = await _call()
    answer = await _query(result, query)
    assert answer["rows"]
    _no_secret(answer)


async def test_small_form_contains_finds_no_part_of_a_secret(store: MemoryResultStore) -> None:
    result = await _call()
    answer = await _query(
        result,
        {"filter": [{"field": "note", "op": "contains", "value": _PASSWORD[:12]}]},
        small_form=True,
    )
    assert answer["rows"] == []
    _no_secret(answer)


_GUESSES: list[dict[str, Any]] = [
    {"filter": [{"field": "token", "op": "=", "value": _TOKEN_A}]},
    {"filter": [{"field": "token", "op": ">", "value": "madeUpSideChannelTokenM"}]},
    {"filter": [{"field": "token", "op": "IN", "value": [_TOKEN_A, _TOKEN_B]}]},
    {"select": ["name"], "order_by": [{"field": "token", "direction": "desc"}], "limit": 5},
    {"aggregate": [{"func": "MIN", "field": "token"}, {"func": "MAX", "field": "token"}]},
]


@pytest.mark.parametrize(
    "query", _GUESSES, ids=["equal", "greater_than", "in_list", "order_by", "min_max"]
)
async def test_result_query_cannot_be_used_to_guess_a_hidden_value(
    store: MemoryResultStore, query: dict[str, Any]
) -> None:
    """Two answers that differ only in the hidden token give the same query answer."""
    first = await _query(await _call(), query)
    _token[0] = _TOKEN_B
    second = await _query(await _call(), query)
    _no_secret([first, second])
    assert first["rows"] == second["rows"]


async def test_another_person_and_another_tenant_cannot_read_the_stored_result(
    store: MemoryResultStore,
) -> None:
    result = await _call()
    assert result.handle is not None
    spec = ResultQuerySpec()
    for reader in (_person(sub="op-someone-else"), _person(tenant_id=_OTHER_TENANT)):
        with pytest.raises(ResultHandleNotFoundError):
            await result_query_module.run_result_query(reader, result.handle.handle_id, spec)


async def test_a_background_run_keeps_only_the_hidden_answer(
    store: MemoryResultStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The answer kept on a background run is the answer the caller sees."""

    async def call(operator: Operator, arguments: dict[str, Any]) -> OperationResult:
        return await _call(operator)

    monkeypatch.setattr(meta_tools, "call_operation", call)
    async with get_sessionmaker()() as session:
        tenant_id = await _seed_tenant(session, slug="side-channel-run")
    operator = _person(tenant_id=tenant_id)
    service = OperationRunService()
    run_id = await service.submit_call(
        operator, {"connector_id": _CONNECTOR_ID, "op_id": _OP_ID, "params": {}}
    )
    await _drain(service, run_id)

    row = await service.poll(operator, run_id)
    assert row.status == "succeeded"
    assert row.result is not None
    _no_secret(row.result)
