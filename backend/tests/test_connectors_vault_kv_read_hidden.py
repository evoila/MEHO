# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``vault.kv.read_hidden`` returns key names and metadata, never a value.

* The answer holds no value, also for an entry whose value looks like a
  password.
* A call with ``reveal_secret`` is refused with ``invalid_params``.
* It registers as a ``safe`` read.
* The answer is built only from an allow-list with checked types. Anything
  else in Vault's answer is an error for the whole call: never a partly
  filled answer, never an empty read. Only a deleted or destroyed version
  gives no keys.
"""

from __future__ import annotations

import importlib.util
import json
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from types import CodeType, SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import hvac
import pytest
import requests
from sqlalchemy import select
from structlog.testing import capture_logs

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.store_errors import log_holds_store_text
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
from meho_backplane.connectors.vault import ops as vault_ops
from meho_backplane.connectors.vault import ops_kv_read_hidden
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, EndpointDescriptor
from meho_backplane.operations import (
    _secret_values,
    composite_steps,
    dispatch,
    reset_dispatcher_caches,
)
from meho_backplane.settings import get_settings

#: A made-up value that looks like a password. It is joined when the test
#: runs, so no constant of this module holds it
#: (:func:`test_no_constant_holds_the_whole_password`).
_PASSWORD = "".join(["Pa55-word-", "0123456789abcdef"])
_PAYLOAD: dict[str, Any] = {
    "data": {
        "data": {"password": _PASSWORD, "username": "root", "api_key": "".join(["sk-", "x" * 30])},
        "metadata": {
            "version": 4,
            "created_time": "2026-12-01T10:00:00Z",
            "deletion_time": "",
            "destroyed": False,
            "custom_metadata": {"note": _PASSWORD},
        },
    }
}


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    reset_dispatcher_caches()
    clear_registry()
    yield
    reset_dispatcher_caches()
    clear_registry()
    get_settings.cache_clear()


def _operator() -> Operator:
    return Operator(
        sub="read-hidden-test",
        name="Test Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=UUID("00000000-0000-0000-0000-000000007301"),
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )


@pytest.fixture
def vault(monkeypatch: pytest.MonkeyPatch) -> None:
    """The handler reads ``_PAYLOAD`` from a stand-in Vault client."""
    client = SimpleNamespace(
        secrets=SimpleNamespace(
            kv=SimpleNamespace(v2=SimpleNamespace(read_secret_version=lambda **_: _PAYLOAD))
        )
    )

    @asynccontextmanager
    async def _client(operator: Operator, target: Any) -> AsyncIterator[Any]:
        yield client

    monkeypatch.setattr(ops_kv_read_hidden, "vault_client_for_target", _client)
    monkeypatch.setattr(ops_kv_read_hidden, "enforce_tenant_scope", lambda *a, **k: None)


class _VaultConnector(Connector):
    product = "vault"
    version = "1.x"
    impl_id = "vault"

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:
        raise NotImplementedError


async def _register() -> None:
    register_connector_v2(product="vault", version="", impl_id="", cls=_VaultConnector)
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    await ops_kv_read_hidden.register_vault_kv_read_hidden_operation(
        when_to_use="Work with KV v2 secrets.", embedding_service=embedding
    )


def _string_constants(code: CodeType) -> Iterator[str]:
    for const in code.co_consts:
        if isinstance(const, str):
            yield const
        elif isinstance(const, CodeType):
            yield from _string_constants(const)
        elif isinstance(const, (tuple, frozenset)):
            yield from (item for item in const if isinstance(item, str))


@pytest.mark.parametrize(
    ("module", "password"),
    [
        (Path(__file__), _PASSWORD),
        (
            Path(__file__).parent / "integration" / "test_connectors_vault_dev_e2e.py",
            "".join(["Pa55-", "word-", "hidden-e2e"]),
        ),
    ],
    ids=["unit", "integration"],
)
def test_no_constant_holds_the_whole_password(module: Path, password: str) -> None:
    code = compile(module.read_text(encoding="utf-8"), str(module), "exec")
    assert not [const for const in _string_constants(code) if password in const]


def test_the_answer_holds_key_names_and_metadata_but_no_value() -> None:
    answer = ops_kv_read_hidden.hidden_answer(_PAYLOAD)
    assert answer == {
        "keys": ["api_key", "password", "username"],
        "version": 4,
        "created_time": "2026-12-01T10:00:00Z",
        "deletion_time": None,
        "destroyed": False,
    }
    text = json.dumps(answer)
    assert _PASSWORD not in text
    assert "root" not in text
    assert "sk-" not in text


#: A value that must never reach an answer or an error.
_MARKER = "marker-" + "7749"

_PAST = "2020-01-02T03:04:05Z"
_FUTURE = "2999-01-02T03:04:05Z"

_GOOD_METADATA: dict[str, Any] = {
    "version": 2,
    "created_time": "2026-12-01T10:00:00Z",
    "deletion_time": "",
    "destroyed": False,
}

#: What a good ``_GOOD_METADATA`` gives in the answer.
_GOOD_ANSWER_METADATA: dict[str, Any] = {**_GOOD_METADATA, "deletion_time": None}

#: Forms that fit no part: null, a list, a nested object. Each part adds
#: its own wrong types below.
_BAD_FORMS: list[Any] = [None, [_MARKER], {"inner": _MARKER}]

#: A wrong type for the parts that must be a map.
_NOT_A_MAP: list[Any] = [*_BAD_FORMS, 7749, _MARKER]

#: Texts that are no timestamp: a marker, a date only, a time without a
#: zone, a month 13, a day 30 in February, a space for the ``T``, offsets
#: with hour 24 or minute 60, digits that are not ASCII.
_NO_TIMESTAMPS: list[Any] = [
    _MARKER,
    "2026-12-01",
    "2026-12-01T10:00:00",
    "2026-13-01T10:00:00Z",
    "2026-02-30T10:00:00Z",
    "2026-12-01 10:00:00Z",
    "2026-12-01T10:00:00+24:00",
    "2026-12-01T10:00:00-24:00",
    "2026-12-01T10:00:00+00:60",
    "2026-12-01T10:00:00-23:60",
    "2026-12-01T10:00:00z",
    "\u0662\u0660\u0662\u0666-12-01T10:00:00Z",
    "0001-01-01T00:00:00+01:00",
]

#: For each metadata field, more values of a wrong type or format.
_WRONG_VALUES: dict[str, list[Any]] = {
    "version": ["7749", True, False, 2.5, 0, -1, _MARKER],
    "created_time": [7749, False, "", *_NO_TIMESTAMPS],
    "deletion_time": [7749, True, *_NO_TIMESTAMPS],
    "destroyed": [0, 1, "false", _MARKER],
}

#: Metadata that lets ``data.data`` be missing, for the cases where *field*
#: is the bad one. So the error comes from *field*, not from the missing data.
_GONE_METADATA: dict[str, dict[str, Any]] = {
    "version": {"destroyed": True},
    "created_time": {"destroyed": True},
    "deletion_time": {"destroyed": True},
    "destroyed": {"deletion_time": _PAST},
}


def _payload(**parts: Any) -> dict[str, Any]:
    data: dict[str, Any] = {"data": {"user": _MARKER}, "metadata": dict(_GOOD_METADATA)}
    for name, value in parts.items():
        if name in _GOOD_METADATA:
            data["metadata"][name] = value
        else:
            data[name] = value
    return {"data": data}


def _part_cases(field: str) -> list[Any]:
    forms = [*_BAD_FORMS, *_WRONG_VALUES[field]]
    cases = [
        pytest.param(_payload(**{field: form}), id=f"{field}-{i}") for i, form in enumerate(forms)
    ]
    cases += [
        pytest.param(
            _payload(data=None, **{**_GONE_METADATA[field], field: form}),
            id=f"{field}-{i}-on-gone",
        )
        for i, form in enumerate(forms)
    ]
    missing = _payload()
    del missing["data"]["metadata"][field]
    cases.append(pytest.param(missing, id=f"{field}-missing"))
    return cases


def _bad_cases() -> list[Any]:
    cases: list[Any] = [pytest.param(form, id=f"payload-{i}") for i, form in enumerate(_NOT_A_MAP)]
    cases += [pytest.param({"data": form}, id=f"data-{i}") for i, form in enumerate(_NOT_A_MAP)]
    cases += [
        pytest.param(_payload(metadata=form), id=f"metadata-{i}")
        for i, form in enumerate(_NOT_A_MAP)
    ]
    # data.data is a map; its values are never read, so only a map with a
    # key that is no text is a bad map.
    cases += [
        pytest.param(_payload(data=form), id=f"data.data-{i}")
        for i, form in enumerate([[_MARKER], 7749, _MARKER, True])
    ]
    cases.append(pytest.param(_payload(data={7749: _MARKER}), id="data.data-key-no-text"))
    # A missing data.data is accepted only for a version that is gone.
    cases.append(pytest.param(_payload(data=None), id="data.data-null-not-deleted"))
    cases.append(pytest.param({"data": {"metadata": dict(_GOOD_METADATA)}}, id="data.data-gone"))
    cases.append(
        pytest.param(_payload(data=None, deletion_time=_FUTURE), id="data.data-null-delete-later")
    )
    # Without data and not destroyed, the deletion time must be a timestamp.
    cases.append(
        pytest.param(_payload(data=None, deletion_time=""), id="deletion_time-empty-where-required")
    )
    for field in _GOOD_METADATA:
        cases += _part_cases(field)
    return cases


@pytest.mark.parametrize("payload", _bad_cases())
def test_an_answer_of_another_shape_is_an_error_for_the_whole_call(payload: Any) -> None:
    with pytest.raises(ops_kv_read_hidden.VaultKvAnswerShapeError) as caught:
        ops_kv_read_hidden.hidden_answer(payload)
    message = str(caught.value)
    assert _MARKER not in message
    assert "7749" not in message
    assert "data" in message


@pytest.mark.parametrize(
    ("field", "part"),
    [
        ("version", "data.metadata.version"),
        ("created_time", "data.metadata.created_time"),
        ("deletion_time", "data.metadata.deletion_time"),
        ("destroyed", "data.metadata.destroyed"),
    ],
)
def test_the_error_names_the_part(field: str, part: str) -> None:
    with pytest.raises(ops_kv_read_hidden.VaultKvAnswerShapeError) as caught:
        ops_kv_read_hidden.hidden_answer(_payload(**{field: [_MARKER]}))
    assert repr(part) in str(caught.value)


@pytest.mark.parametrize(
    ("gone", "answer_metadata"),
    [
        ({"deletion_time": _PAST}, {"deletion_time": _PAST}),
        ({"destroyed": True}, {"destroyed": True}),
        (
            {"deletion_time": _PAST, "destroyed": True},
            {"deletion_time": _PAST, "destroyed": True},
        ),
    ],
    ids=["deleted", "destroyed", "deleted-and-destroyed"],
)
def test_a_deleted_or_destroyed_version_has_no_key_names_and_no_error(
    gone: dict[str, Any], answer_metadata: dict[str, Any]
) -> None:
    answer = ops_kv_read_hidden.hidden_answer(_payload(data=None, **gone))
    assert answer == {**_GOOD_ANSWER_METADATA, **answer_metadata, "keys": []}


@pytest.mark.parametrize(
    "gone",
    [{"deletion_time": _PAST}, {"destroyed": True}],
    ids=["deleted", "destroyed"],
)
def test_a_gone_version_with_a_data_map_has_no_key_names(gone: dict[str, Any]) -> None:
    answer = ops_kv_read_hidden.hidden_answer(_payload(data={"username": _MARKER}, **gone))
    assert answer["keys"] == []
    assert "username" not in json.dumps(answer)


@pytest.mark.parametrize("form", [[_MARKER], 7749, _MARKER, True, {7749: _MARKER}])
def test_a_gone_version_with_a_data_part_of_another_shape_is_an_error(form: Any) -> None:
    with pytest.raises(ops_kv_read_hidden.VaultKvAnswerShapeError) as caught:
        ops_kv_read_hidden.hidden_answer(_payload(data=form, destroyed=True))
    assert "'data.data'" in str(caught.value)
    assert _MARKER not in str(caught.value)


def test_a_version_deleted_later_keeps_its_key_names() -> None:
    answer = ops_kv_read_hidden.hidden_answer(_payload(deletion_time=_FUTURE))
    assert answer == {**_GOOD_ANSWER_METADATA, "deletion_time": _FUTURE, "keys": ["user"]}


def test_times_are_written_again_from_the_parsed_value() -> None:
    answer = ops_kv_read_hidden.hidden_answer(
        _payload(
            created_time="2026-12-01T12:00:00.123456789+02:00",
            deletion_time="2999-01-02T03:04:05.5-01:00",
        )
    )
    assert answer["created_time"] == "2026-12-01T10:00:00.123456Z"
    assert answer["deletion_time"] == "2999-01-02T04:04:05.500000Z"


def test_the_answer_holds_only_the_allow_list() -> None:
    payload = _payload()
    payload["data"]["metadata"]["custom_metadata"] = {"note": _MARKER}
    payload["data"]["extra"] = _MARKER
    payload["extra"] = _MARKER
    answer = ops_kv_read_hidden.hidden_answer(payload)
    assert answer == {**_GOOD_ANSWER_METADATA, "keys": ["user"]}
    assert _MARKER not in json.dumps(answer)


@pytest.mark.usefixtures("vault")
async def test_a_call_returns_no_value() -> None:
    await _register()
    result = await dispatch(
        operator=_operator(),
        connector_id="vault-1.x",
        op_id="vault.kv.read_hidden",
        target=None,
        params={"path": "app/db"},
    )
    assert result.status == "ok", result.error
    text = result.model_dump_json()
    assert _PASSWORD not in text
    assert "password" in text


async def test_a_call_on_an_answer_of_another_shape_is_an_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = {"data": {"data": [_PASSWORD], "metadata": {"version": 1}}}
    client = SimpleNamespace(
        secrets=SimpleNamespace(
            kv=SimpleNamespace(v2=SimpleNamespace(read_secret_version=lambda **_: payload))
        )
    )

    @asynccontextmanager
    async def _client(operator: Operator, target: Any) -> AsyncIterator[Any]:
        yield client

    monkeypatch.setattr(ops_kv_read_hidden, "vault_client_for_target", _client)
    monkeypatch.setattr(ops_kv_read_hidden, "enforce_tenant_scope", lambda *a, **k: None)
    await _register()
    result = await dispatch(
        operator=_operator(),
        connector_id="vault-1.x",
        op_id="vault.kv.read_hidden",
        target=None,
        params={"path": "app/db"},
    )
    assert result.status == "error"
    assert result.result is None
    assert _PASSWORD not in result.model_dump_json()


@pytest.mark.usefixtures("vault")
@pytest.mark.parametrize("reveal", [True, False])
async def test_a_call_with_reveal_secret_is_refused_with_invalid_params(reveal: bool) -> None:
    await _register()
    result = await dispatch(
        operator=_operator(),
        connector_id="vault-1.x",
        op_id="vault.kv.read_hidden",
        target=None,
        params={"path": "app/db", "reveal_secret": reveal},
    )
    assert result.status == "error"
    assert result.extras["error_code"] == "invalid_params"
    assert _PASSWORD not in result.model_dump_json()


async def test_it_registers_as_a_safe_read() -> None:
    await _register()
    async with get_sessionmaker()() as session:
        row = (
            await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.op_id == "vault.kv.read_hidden",
                    EndpointDescriptor.tenant_id.is_(None),
                )
            )
        ).scalar_one()
    assert (row.safety_level, row.requires_approval, row.effect) == ("safe", False, "read")


class _NotFoundVault(requests.adapters.BaseAdapter):
    """A stand-in Vault that answers every request with a 404 and *body* (bytes as they are)."""

    def __init__(self, body: Any) -> None:
        super().__init__()
        self.body = body

    def send(self, request: requests.PreparedRequest, **_kwargs: Any) -> requests.Response:
        response = requests.Response()
        response.status_code = 404
        response.headers["Content-Type"] = "application/json"
        body = self.body
        response._content = body if isinstance(body, bytes) else json.dumps(body).encode()
        response.url = str(request.url)
        response.request = request
        return response

    def close(self) -> None:
        return None


async def _read_on_404(monkeypatch: pytest.MonkeyPatch, body: Any) -> Any:
    """A call whose read gets a 404 with *body* through the real hvac client."""

    @asynccontextmanager
    async def _client(operator: Operator, target: Any) -> AsyncIterator[hvac.Client]:
        client = hvac.Client(url="http://vault.test", token="stand-in-token")
        client.adapter.session.mount("http://", _NotFoundVault(body))
        yield client

    monkeypatch.setattr(ops_kv_read_hidden, "vault_client_for_target", _client)
    monkeypatch.setattr(ops_kv_read_hidden, "enforce_tenant_scope", lambda *a, **k: None)
    await _register()
    return await dispatch(
        operator=_operator(),
        connector_id="vault-1.x",
        op_id="vault.kv.read_hidden",
        target=None,
        params={"path": "app/db"},
    )


@pytest.mark.parametrize(
    ("body", "answer_metadata"),
    [
        (_payload(data=None, destroyed=True), {"destroyed": True}),
        ({"data": {"metadata": {**_GOOD_METADATA, "destroyed": True}}}, {"destroyed": True}),
        (_payload(data=None, deletion_time=_PAST), {"deletion_time": _PAST}),
        (
            _payload(data=None, deletion_time=_PAST, destroyed=True),
            {"deletion_time": _PAST, "destroyed": True},
        ),
    ],
    ids=["destroyed", "destroyed-no-data-part", "deleted", "deleted-and-destroyed"],
)
async def test_a_404_for_a_gone_version_has_no_key_names(
    monkeypatch: pytest.MonkeyPatch, body: Any, answer_metadata: dict[str, Any]
) -> None:
    result = await _read_on_404(monkeypatch, body)
    assert result.status == "ok", result.error
    assert result.result == {**_GOOD_ANSWER_METADATA, **answer_metadata, "keys": []}


@pytest.mark.parametrize(
    "body",
    [
        None,
        {"errors": []},
        _payload(data=None),
        _payload(data=None, destroyed="true"),
        _payload(data=None, deletion_time=_FUTURE),
        _payload(data=None, deletion_time=_MARKER),
        _payload(data=None, deletion_time="2020-01-02T03:04:05+00:60"),
        _payload(),
        _payload(deletion_time=_FUTURE),
        _payload(deletion_time=_PAST),
        _payload(destroyed=True),
    ],
    ids=[
        "no-body",
        "no-secret",
        "not-gone",
        "destroyed-no-bool",
        "delete-later",
        "deletion-time-no-timestamp",
        "deletion-time-bad-offset",
        "has-data",
        "has-data-delete-later",
        "has-data-deleted",
        "has-data-destroyed",
    ],
)
async def test_any_other_404_stays_an_error(monkeypatch: pytest.MonkeyPatch, body: Any) -> None:
    result = await _read_on_404(monkeypatch, body)
    assert result.status == "error"
    assert result.result is None
    assert _MARKER not in result.model_dump_json()


#: A key name that must never leave the handler when Vault's 404 is refused.
_HIDDEN_KEY = "hidden-key-name"


def _refused_body(**metadata: Any) -> dict[str, Any]:
    """A 404 body with a data map: it does not prove that the version is gone."""
    return {
        "request_id": "req-hidden-1",
        "data": {
            "data": {_HIDDEN_KEY: _PASSWORD},
            "metadata": {**_GOOD_METADATA, **metadata},
        },
    }


async def _audit_row_text(audit_id: UUID | None) -> str:
    assert audit_id is not None
    async with get_sessionmaker()() as session:
        row = (await session.execute(select(AuditLog).where(AuditLog.id == audit_id))).scalar_one()
    columns = {column.key: getattr(row, column.key) for column in AuditLog.__mapper__.columns}
    return json.dumps(columns, default=str)


@pytest.mark.parametrize(
    "body",
    [_refused_body(deletion_time=_FUTURE), _refused_body()],
    ids=["data-map-delete-later", "data-map-no-deletion-time"],
)
async def test_a_refused_404_leaves_no_part_of_its_body_anywhere(
    monkeypatch: pytest.MonkeyPatch, body: dict[str, Any]
) -> None:
    assert log_holds_store_text()
    with capture_logs() as logs:
        result = await _read_on_404(monkeypatch, body)

    assert result.status == "error"
    assert result.result is None
    failed = [event for event in logs if event["event"] == "vault_request_failed"]
    assert len(failed) == 1, logs
    assert failed[0]["store_status"] == 404
    texts = {
        "log": json.dumps(logs, default=str),
        "caller": result.model_dump_json(),
        "audit": await _audit_row_text(result.audit_id),
    }
    for where, text in texts.items():
        assert _PASSWORD not in text, where
        assert _HIDDEN_KEY not in text, where


def test_the_refused_404_has_no_body_and_no_link_to_hvac_error() -> None:
    def _read(**_kwargs: Any) -> Any:
        raise hvac.exceptions.InvalidPath(
            json.dumps(_refused_body()),
            method="GET",
            url="http://vault.test/v1/secret/data/app/db",
            text=json.dumps(_refused_body()),
            json=_refused_body(),
        )

    client = SimpleNamespace(
        secrets=SimpleNamespace(kv=SimpleNamespace(v2=SimpleNamespace(read_secret_version=_read)))
    )
    with pytest.raises(hvac.exceptions.InvalidPath) as caught:
        ops_kv_read_hidden._read_version(client, path="app/db", mount="secret")
    error = caught.value
    assert type(error) is hvac.exceptions.InvalidPath
    assert (error.method, error.url) == ("GET", "http://vault.test/v1/secret/data/app/db")
    assert (error.text, error.json, error.errors) == (None, None, None)
    assert error.args == ("",)
    assert error.__cause__ is None
    assert error.__context__ is None


async def test_a_refused_404_gives_the_error_of_an_empty_404(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Same class, status and sentence as ``vault.kv.read`` for a 404 with an empty body.

    ``exception_message`` is compared with the same op on an empty body:
    ``vault.kv.read`` has a secret tag, so it withholds that text for any error.
    """
    with capture_logs() as logs:
        hidden = await _read_on_404(monkeypatch, _refused_body())
        clear_registry()
        empty = await _read_on_404(monkeypatch, b"")

        @asynccontextmanager
        async def _client(operator: Operator, target: Any) -> AsyncIterator[hvac.Client]:
            client = hvac.Client(url="http://vault.test", token="stand-in-token")
            client.adapter.session.mount("http://", _NotFoundVault(b""))
            yield client

        monkeypatch.setattr(vault_ops, "vault_client_for_target", _client)
        monkeypatch.setattr(vault_ops, "enforce_tenant_scope", lambda *a, **k: None)
        embedding = AsyncMock()
        embedding.encode_one.return_value = [0.1] * 384
        await vault_ops.register_vault_typed_operations(embedding_service=embedding)
        # vault.kv.read is ``dangerous`` and waits for approval; run it as approved.
        plain = await dispatch(
            operator=_operator(),
            connector_id="vault-1.x",
            op_id="vault.kv.read",
            target=None,
            params={"path": "app/db"},
            _approved=True,
        )

    assert (hidden.status, hidden.error, dict(hidden.extras)) == (
        empty.status,
        empty.error,
        dict(empty.extras),
    )
    assert (hidden.status, hidden.error) == (plain.status, plain.error)
    for key in ("error_code", "exception_class"):
        assert hidden.extras[key] == plain.extras[key]
    failed = [
        (event["op_id"], event["error_class"], event["store_status"], event["store_text"])
        for event in logs
        if event["event"] == "vault_request_failed"
    ]
    assert failed == [
        ("vault.kv.read_hidden", "InvalidPath", 404, ""),
        ("vault.kv.read_hidden", "InvalidPath", 404, ""),
        ("vault.kv.read", "InvalidPath", 404, ""),
    ]


async def test_the_gone_version_still_answers_with_no_key_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = _refused_body(destroyed=True)
    body["data"]["data"] = None
    result = await _read_on_404(monkeypatch, body)
    assert result.status == "ok", result.error
    assert result.result == {**_GOOD_ANSWER_METADATA, "destroyed": True, "keys": []}


async def test_loading_the_module_refuses_reveal_secret_without_the_registrar(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A fresh process: nothing is marked until the module is loaded."""
    await _register()
    refused = await _call_with_reveal_secret(monkeypatch)

    monkeypatch.setattr(_secret_values, "_REVEAL_REFUSED", set())
    spec = importlib.util.spec_from_file_location(
        "_read_hidden_loaded_again", ops_kv_read_hidden.__file__
    )
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(importlib.util.module_from_spec(spec))

    result = await _call_with_reveal_secret(monkeypatch)
    assert result.status == "error"
    assert result.extras["error_code"] == "invalid_params"
    assert result.error == refused.error


async def _call_with_reveal_secret(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(ops_kv_read_hidden, "vault_client_for_target", _fail_if_vault_is_called)
    return await dispatch(
        operator=_operator(),
        connector_id="vault-1.x",
        op_id="vault.kv.read_hidden",
        target=None,
        params={"path": "app/db", "reveal_secret": True},
    )


@asynccontextmanager
async def _fail_if_vault_is_called(operator: Operator, target: Any) -> AsyncIterator[Any]:
    pytest.fail("a call with reveal_secret must not reach Vault")
    yield


def test_a_resume_may_send_the_read_again() -> None:
    """The op only reads and stores nothing, so a resume may send it again."""
    assert "vault.kv.read_hidden" in composite_steps._READS_SAFE_TO_SEND_AGAIN
    assert composite_steps._may_send_again("vault.kv.read_hidden")
