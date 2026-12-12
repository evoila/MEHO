# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Answers hide secret values, only people may reveal them, and the audit stores fingerprints.

* ``vault.kv.read`` and ``vmware.composite.vm.guest.env.read`` return the
  names without the values by default, whatever the key names are.
* Every other operation, built in or from a connector package, hides the
  value of a secret-named field (``password``, ``api_token``,
  ``client_secret``) in its answer and in the rows stored behind a result
  handle. An operation declares the fields that hold no secret although
  their name says so (``register_plain_fields``); they stay.
* ``reveal_secret: true`` returns the raw values to a person in the web
  console, a PEM private key included. Every other call with it (a person's
  token, an agent, a hosted agent run, a service login) does not run and
  makes no approval request: it gets one sentence with the console address,
  and writes one audit row.
* A call that waits for approval keeps the reveal choice: the approved run
  returns the values the person asked for. The choice is stored with the
  params on the approval request, outside the hash that ties the approval
  to the call.
* An operation that makes a new credential still returns it to the caller.
* ``audit_log.raw_payload`` stores a keyed fingerprint in place of every
  hidden value; the same value gives the same fingerprint in two rows.
* The free-text rules catch ``DB_PASSWORD=...`` style text and PEM private
  key blocks.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import httpx
import pytest
from httpx import ASGITransport
from sqlalchemy import select

import meho_backplane.operations._audit as audit_module
from meho_backplane import connector_packages
from meho_backplane.audit_query.policy_replay import _comparable_recorded_manifest
from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.broadcast.events import scrub_secret_named_values
from meho_backplane.connector_packages import record_installed_connector_packages
from meho_backplane.connectors import OperationResult
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor
from meho_backplane.main import app
from meho_backplane.middleware import verify_jwt_and_bind
from meho_backplane.operations import (
    PassThroughReducer,
    _validate,
    approval_rerun,
    dispatch,
    register_plain_fields,
    register_typed_operation,
    reset_dispatcher_caches,
    set_default_reducer,
)
from meho_backplane.operations._secret_values import (
    SECRET_VALUE_PLACEHOLDER,
    fingerprint_hidden_values,
    fingerprinted_paths,
    hide_secret_values,
    plain_fields_of,
    reveal_hidden_values,
)
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.approval_rerun import (
    RerunNotAllowedError,
    rerun_failed_request,
)
from meho_backplane.operations.approved_reveal import (
    WAITING_FOR_REQUESTER,
    RevealFetchRefusedError,
)
from meho_backplane.operations.jsonflux_reducer import JsonFluxReducer
from meho_backplane.operations.reveal_console_only import (
    AGENT_REVEAL_REFUSED_TEXT,
    console_address,
    reveal_refusal_text,
)
from meho_backplane.redaction import redact
from meho_backplane.redaction.resolver import get_default_policy
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything
from tests._result_store_helpers import MemoryResultStore
from tests._reveal_fetch_helpers import fetch_on_value_page

_HIDDEN = SECRET_VALUE_PLACEHOLDER
_HIDDEN_FIELD = "[REDACTED:param_name]"
_FINGERPRINT = "[FINGERPRINT:hmac-sha256:"

# Assembled from fragments so secret scanners do not flag the test source.
_PASSWORD = "planted" + "-password-1"
_TOKEN = "planted" + "-token-value-2"
_PIN = 12345678
_PEM_HEAD = "-----BEGIN " + "RSA PRIVATE KEY-----"
_PEM_TAIL = "-----END " + "RSA PRIVATE KEY-----"
_PEM_BODY = "MIIEplanted" + "keybodyline"
_PRIVATE_KEY = f"{_PEM_HEAD}\n{_PEM_BODY}\n{_PEM_TAIL}\n"

#: Key names that the name check alone does not see as secret.
_PLAIN_NAMES = (
    "key",
    "ssh_key",
    "value",
    "pass",
    "pin",
    "cert",
    "token_value",
    "privkey",
    "pem",
    "tls_key",
    "pat",
    "otp",
    "seed",
    "passcode",
    "pw",
    "community",
)


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    reset_dispatcher_caches()
    clear_registry()
    yield
    reset_dispatcher_caches()
    clear_registry()


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


def _operator(
    principal_kind: PrincipalKind = PrincipalKind.USER,
    *,
    sub: str = "op-secret-values-test",
    web_session: bool = False,
) -> Operator:
    return Operator(
        web_session=web_session,
        sub=sub,
        name="Test Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=UUID("00000000-0000-0000-0000-00000000a5ec"),
        tenant_role=TenantRole.OPERATOR,
        principal_kind=principal_kind,
    )


class _NoOpVaultConnector(Connector):
    product = "vault"
    version = "1.x"
    impl_id = "vault"

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:  # type: ignore[override]
        raise NotImplementedError


async def _planted_secret_handler(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Module-level ``vault.kv.read`` stand-in with planted secrets."""
    data: dict[str, Any] = {name: f"planted-{name}-value" for name in _PLAIN_NAMES}
    data.update(
        {"password": _PASSWORD, "private_key": _PRIVATE_KEY, "token": _TOKEN, "number": _PIN}
    )
    return {"data": data, "version": 7}


async def _guest_env_handler(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Module-level guest environment read stand-in."""
    return {
        "vm": "vm-1",
        "process_manager_moid": "guestOperationsProcessManager",
        "variables": ["PATH=/usr/bin", f"DB_PASSWORD={_PASSWORD}", f"API_PAT={_TOKEN}"],
        "count": 3,
    }


async def _register(
    op_id: str, handler: Any, embedding_service: AsyncMock, *, requires_approval: bool = False
) -> None:
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=op_id,
        handler=handler,
        summary="Read a secret.",
        description="Read a secret.",
        parameter_schema={"type": "object", "properties": {"path": {"type": "string"}}},
        safety_level="safe",
        requires_approval=requires_approval,
        when_to_use=None,
        embedding_service=embedding_service,
    )


async def _read(
    operator: Operator,
    *,
    reveal: bool,
    op_id: str = "vault.kv.read",
    approved: bool = False,
    console_value_page: bool = False,
) -> Any:
    # An agent needs a grant. With it, a ``safe`` read runs at once.
    if operator.principal_kind is PrincipalKind.AGENT:
        await give_read_everything(operator.tenant_id, operator.sub)
    params: dict[str, Any] = {"path": "app/db"}
    if reveal:
        params["reveal_secret"] = True
    return await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id=op_id,
        target=None,
        params=params,
        _approved=approved,
        console_value_page=console_value_page,
    )


async def _audit_rows(op_id: str) -> list[AuditLog]:
    async with get_sessionmaker()() as fresh:
        result = await fresh.execute(
            select(AuditLog).where(AuditLog.path == op_id).order_by(AuditLog.occurred_at)
        )
        return list(result.scalars().all())


def _planted_values() -> list[str]:
    return [_PASSWORD, _TOKEN, _PEM_BODY, str(_PIN)]


# ---------------------------------------------------------------------------
# Default view: names without values
# ---------------------------------------------------------------------------


def test_kv_read_hides_every_value_whatever_the_key_name() -> None:
    answer = {"data": dict.fromkeys(_PLAIN_NAMES, "x") | {"password": 1234}, "version": 2}
    shown = hide_secret_values("vault.kv.read", answer)
    assert shown["data"] == dict.fromkeys([*_PLAIN_NAMES, "password"], _HIDDEN)
    assert shown["version"] == 2


def test_kv_read_of_another_shape_is_hidden_whole() -> None:
    shown = hide_secret_values("vault.kv.read", {"secret": {"a": "x"}, "list": ["y", 3]})
    assert shown == {"secret": {"a": _HIDDEN}, "list": [_HIDDEN, _HIDDEN]}


@pytest.mark.parametrize("version", [3, 0, None], ids=["number", "zero", "null"])
def test_kv_read_of_a_deleted_version_hides_nothing(version: int | None) -> None:
    """A deleted version has ``data: null`` and its version: there is no value to hide."""
    answer = {"data": None, "version": version}
    shown = hide_secret_values("vault.kv.read", answer)
    assert shown == {"data": None, "version": version}
    assert fingerprinted_paths(fingerprint_hidden_values(answer, shown)) == frozenset()


@pytest.mark.parametrize("version", [2, None], ids=["number", "null"])
def test_kv_read_of_a_normal_secret_keeps_the_names_and_the_version(version: int | None) -> None:
    answer = {"data": {"username": "app", "password": _PASSWORD}, "version": version}
    shown = hide_secret_values("vault.kv.read", answer)
    assert shown == {"data": {"username": _HIDDEN, "password": _HIDDEN}, "version": version}


#: A made-up text where a version number belongs.
_ODD_VERSION = "made-up-" + "version-text"


@pytest.mark.parametrize(
    "answer",
    [
        {"data": None, "version": _ODD_VERSION},
        {"data": None, "version": True},
        {"data": None, "version": 3.5},
        {"data": None, "version": [_ODD_VERSION]},
        {"data": None, "version": {"number": _ODD_VERSION}},
        {"data": None, "version": 3, "note": _ODD_VERSION},
        {"data": None, "version": 3, "password": _PASSWORD},
        {"data": None},
        {"data": None, "note": _ODD_VERSION},
    ],
    ids=[
        "null-data-text-version",
        "null-data-boolean-version",
        "null-data-fraction-version",
        "null-data-list-version",
        "null-data-map-version",
        "null-data-one-more-field",
        "null-data-secret-named-field",
        "null-data-no-version",
        "null-data-other-field-no-version",
    ],
)
def test_kv_read_with_no_data_outside_the_exact_shape_is_hidden_whole(
    answer: dict[str, Any],
) -> None:
    """``data: null`` stays only next to a ``version`` that is a whole number or null, alone.

    Every leaf of any other answer with ``data: null`` is the placeholder:
    no version, no text and no ``null`` of the answer is left.
    """
    shown = hide_secret_values("vault.kv.read", answer)

    assert set(shown) == set(answer)
    assert _leaves(shown) == {_HIDDEN}
    assert _ODD_VERSION not in str(shown)
    assert _PASSWORD not in str(shown)
    # The stored copy of the answer holds a fingerprint for each field.
    stored = fingerprint_hidden_values(answer, shown)
    assert _ODD_VERSION not in str(stored)
    assert _PASSWORD not in str(stored)
    assert all(str(leaf).startswith(_FINGERPRINT) for leaf in _leaves(stored))


#: A made-up key and value inside a field of a secret.
_INNER_KEY = "made-up-" + "inner-key"
_INNER_VALUE = "made-up-" + "inner-value"


@pytest.mark.parametrize("version", [3, _ODD_VERSION], ids=["number", "text"])
def test_kv_read_hides_a_map_under_data_as_one_value(version: Any) -> None:
    """A field under ``data`` that holds a map is one hidden value: no key inside it is left."""
    answer = {"data": {"accounts": {_INNER_KEY: _INNER_VALUE}}, "version": version}
    shown = hide_secret_values("vault.kv.read", answer)

    assert set(shown) == {"data", "version"}
    assert shown["data"] == {"accounts": _HIDDEN}
    stored = fingerprint_hidden_values(answer, shown)
    assert set(stored["data"]) == {"accounts"}
    assert str(stored["data"]["accounts"]).startswith(_FINGERPRINT)
    for copy in (shown, stored):
        assert _INNER_KEY not in str(copy)
        assert _INNER_VALUE not in str(copy)


def test_kv_read_of_a_secret_with_no_field_has_no_hidden_value() -> None:
    """``data: {}`` and a version number: nothing is hidden, and no fingerprint is stored."""
    answer: dict[str, Any] = {"data": {}, "version": 3}
    shown = hide_secret_values("vault.kv.read", answer)

    assert shown == {"data": {}, "version": 3}
    assert fingerprinted_paths(fingerprint_hidden_values(answer, shown)) == frozenset()


@pytest.mark.parametrize(
    "fields",
    [{}, {"username": "app", "password": _PASSWORD}],
    ids=["no-field", "two-fields"],
)
@pytest.mark.parametrize(
    "version",
    ["bad", _ODD_VERSION, True, 3.5, [3], {"number": 3}],
    ids=["short-text", "text", "boolean", "fraction", "list", "map"],
)
def test_kv_read_hides_a_version_that_is_not_a_whole_number(
    fields: dict[str, Any], version: Any
) -> None:
    """Such a ``version`` gets the hidden mark, and the stored copy holds its fingerprint."""
    answer = {"data": fields, "version": version}
    shown = hide_secret_values("vault.kv.read", answer)

    assert shown == {"data": dict.fromkeys(fields, _HIDDEN), "version": _HIDDEN}
    stored = fingerprint_hidden_values(answer, shown)
    assert fingerprinted_paths(stored) == {"version", *(f"data.{name}" for name in fields)}
    assert str(stored["version"]).startswith(_FINGERPRINT)
    assert repr(version) not in str(stored)


def _leaves(node: Any) -> set[Any]:
    """Every value of *node* that is not a map or a list."""
    if isinstance(node, dict):
        return set().union(*(_leaves(value) for value in node.values()))
    if isinstance(node, list):
        return set().union(*(_leaves(item) for item in node))
    return {node}


@pytest.mark.parametrize(
    "answer",
    [
        {"version": 3},
        {"data": [_PASSWORD], "version": 3},
        {"data": _PASSWORD, "version": 3},
        {"data": 0, "version": 3},
        {"data": False, "version": 3},
        None,
    ],
    ids=["no-data-key", "data-list", "data-text", "data-zero", "data-false", "no-answer"],
)
def test_kv_read_without_a_data_map_or_null_is_hidden_whole(answer: Any) -> None:
    """Only ``data: null`` means "no value". Every other odd shape stays hidden whole."""
    shown = hide_secret_values("vault.kv.read", answer)
    assert _PASSWORD not in str(shown)
    assert 3 not in (shown.values() if isinstance(shown, dict) else ())
    if isinstance(answer, dict):
        assert set(shown) == set(answer)
        assert shown["version"] == _HIDDEN
    else:
        assert shown == _HIDDEN


def test_guest_env_read_keeps_names_and_hides_values() -> None:
    shown = hide_secret_values(
        "vmware.composite.vm.guest.env.read",
        {"vm": "vm-1", "variables": ["PATH=/usr/bin", "NOEQUALS"], "count": 2},
    )
    assert shown == {
        "vm": "vm-1",
        "variables": [f"PATH={_HIDDEN}", _HIDDEN],
        "count": 2,
    }


def test_guest_env_read_takes_the_names_from_the_raw_answer() -> None:
    """A free-text rule took a whole ``NAME=value`` entry apart; the raw entry has the name."""
    raw = {"vm": "vm-1", "variables": ["PATH=/usr/bin", f"DB_PASSWORD={_PASSWORD}"]}
    redacted = {"vm": "vm-1", "variables": ["PATH=/usr/bin", "[REDACTED:api_key]"]}
    shown = hide_secret_values("vmware.composite.vm.guest.env.read", redacted, raw=raw)
    assert shown["variables"] == [f"PATH={_HIDDEN}", f"DB_PASSWORD={_HIDDEN}"]
    # When the entries do not line up, the redacted entries are used.
    short = {"vm": "vm-1", "variables": ["PATH=/usr/bin"]}
    shown = hide_secret_values("vmware.composite.vm.guest.env.read", redacted, raw=short)
    assert shown["variables"] == [f"PATH={_HIDDEN}", _HIDDEN]


def test_reveal_puts_back_the_hidden_fields_and_keeps_the_other_redaction() -> None:
    raw = {"data": {"private_key": _PRIVATE_KEY, "pin": _PIN}, "note": f"Bearer {_TOKEN}"}
    redacted = {
        "data": {"private_key": "[REDACTED:pem_private_key]\n", "pin": _PIN},
        "note": "Bearer [REDACTED:bearer_token]",
    }
    shown = hide_secret_values("vault.kv.read", redacted, raw=raw)
    revealed = reveal_hidden_values(raw, redacted, shown)
    assert revealed == {
        "data": {"private_key": _PRIVATE_KEY, "pin": _PIN},
        "note": "Bearer [REDACTED:bearer_token]",
    }
    # A hidden subtree comes back whole; a key the raw answer lacks stays as redacted.
    nested = {"a": {"k": _PASSWORD}}
    assert reveal_hidden_values(nested, {"a": {"k": "[REDACTED:x]"}}, {"a": _HIDDEN}) == nested
    assert reveal_hidden_values({}, {"a": "b"}, {"a": "x"}) == {"a": "b"}


def test_name_scrub_hides_numbers_only_when_asked() -> None:
    answer = {"password": 12345678, "pin_set": True, "count": 3}
    unchanged, found = scrub_secret_named_values(answer)
    assert unchanged == answer
    assert found is False
    hidden, found = scrub_secret_named_values(answer, hide_numbers=True)
    assert hidden == {"password": "[REDACTED:param_name]", "pin_set": True, "count": 3}
    assert found is True


def test_other_ops_hide_secret_named_values_including_numbers() -> None:
    shown = hide_secret_values("demo.thing.list", {"password": 1234, "name": "a"})
    assert shown == {"password": "[REDACTED:param_name]", "name": "a"}


def test_other_ops_hide_a_pre_shared_key_and_an_authentication_secret_key() -> None:
    """A VPN session or a routing peer answer, as a vendor file shapes it."""
    answer = {
        "display_name": "site-a",
        "psk": "planted-psk-1",
        "passphrases": ["planted-psk-2", "planted-psk-3"],
        "authentication": {"type": "md5", "secret_key": "planted-key-4", "key_id": 7},
        "env": [{"value_from": {"secret_key_ref": {"name": "db", "key": "url"}}}],
    }
    shown = hide_secret_values("demo.vpn.session.get", answer)
    assert shown == {
        "display_name": "site-a",
        "psk": "[REDACTED:param_name]",
        "passphrases": "[REDACTED:param_name]",
        "authentication": {"type": "md5", "secret_key": "[REDACTED:param_name]", "key_id": 7},
        "env": [{"value_from": {"secret_key_ref": {"name": "db", "key": "url"}}}],
    }


# ---------------------------------------------------------------------------
# Fingerprints for the audit copy
# ---------------------------------------------------------------------------


def test_fingerprint_replaces_hidden_values_and_keeps_the_rest() -> None:
    raw = {"data": {"a": "same", "b": "same", "c": 5}, "version": 1, "items": ["x", "y"]}
    shown = {"data": {"a": _HIDDEN, "b": _HIDDEN, "c": _HIDDEN}, "version": 1, "items": ["x"]}
    stored = fingerprint_hidden_values(raw, shown)
    assert stored["version"] == 1
    assert stored["data"]["a"].startswith(_FINGERPRINT)
    # The same value gives the same fingerprint; a different value does not.
    assert stored["data"]["a"] == stored["data"]["b"]
    assert stored["data"]["c"] != stored["data"]["a"]
    # A list of another length is stored as one fingerprint.
    assert stored["items"].startswith(_FINGERPRINT)
    assert fingerprinted_paths(stored) == {"data.a", "data.b", "data.c", "items"}


def test_policy_replay_leaves_out_entries_inside_a_fingerprinted_subtree() -> None:
    def _entry(path: str) -> dict[str, Any]:
        return {
            "rule": "api_key",
            "pattern": "x",
            "action": "redact",
            "count": 1,
            "span": [0, 1],
            "reason": "r",
            "path": path,
        }

    row = AuditLog(
        raw_payload={"items": _FINGERPRINT + "abc]", "itemsx": "plain", "data": {"a": "x"}},
        redaction_manifest=[_entry("items"), _entry("items.0.token"), _entry("itemsx")],
    )
    kept = _comparable_recorded_manifest(row)
    assert [entry.path for entry in kept] == ["itemsx"]


def test_fingerprint_of_a_key_the_view_does_not_have() -> None:
    stored = fingerprint_hidden_values({"a": "x", "b": "y"}, {"a": "x"})
    assert stored["a"] == "x"
    assert stored["b"].startswith(_FINGERPRINT)


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------


async def test_kv_read_default_answer_has_names_and_no_values(
    stub_embedding_service: AsyncMock,
) -> None:
    await _register("vault.kv.read", _planted_secret_handler, stub_embedding_service)

    result = await _read(_operator(PrincipalKind.AGENT), reveal=False)

    assert result.status == "ok", result.error
    assert set(result.result["data"].values()) == {_HIDDEN}
    assert set(result.result["data"]) >= {*_PLAIN_NAMES, "password", "private_key", "number"}
    dumped = result.model_dump_json()
    assert [value for value in _planted_values() if value in dumped] == []


async def _deleted_version_handler(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Module-level ``vault.kv.read`` stand-in: the answer for a deleted version."""
    return {"data": None, "version": 3}


async def test_kv_read_of_a_deleted_version_answers_with_no_data_and_the_version(
    stub_embedding_service: AsyncMock,
) -> None:
    """The caller sees that the version has no data; the audit row stores no fingerprint."""
    await _register("vault.kv.read", _deleted_version_handler, stub_embedding_service)

    result = await _read(_operator(PrincipalKind.AGENT), reveal=False)

    assert result.status == "ok", result.error
    assert result.result == {"data": None, "version": 3}
    (row,) = await _audit_rows("vault.kv.read")
    assert row.raw_payload == {"data": None, "version": 3}


async def _text_version_handler(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Module-level ``vault.kv.read`` stand-in: no data, and a text where the version belongs."""
    return {"data": None, "version": _ODD_VERSION}


async def test_kv_read_with_no_data_and_a_text_version_is_hidden_whole(
    stub_embedding_service: AsyncMock,
) -> None:
    """The caller gets no field of such an answer, and the audit row stores none of it."""
    await _register("vault.kv.read", _text_version_handler, stub_embedding_service)

    result = await _read(_operator(PrincipalKind.AGENT), reveal=False)

    assert result.status == "ok", result.error
    assert result.result == {"data": _HIDDEN, "version": _HIDDEN}
    assert _ODD_VERSION not in result.model_dump_json()
    (row,) = await _audit_rows("vault.kv.read")
    assert set(row.raw_payload) == {"data", "version"}
    assert all(value.startswith(_FINGERPRINT) for value in row.raw_payload.values())
    assert _ODD_VERSION not in f"{row.raw_payload} {row.payload}"


#: A made-up key name inside a ``version`` that is not a number.
_VERSION_KEY = "private-" + "text"


async def _no_data_map_version_handler(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Module-level ``vault.kv.read`` stand-in: no data, and a map where the version belongs."""
    return {"data": None, "version": {_VERSION_KEY: {}}}


async def test_kv_read_with_no_data_and_a_map_version_keeps_no_key_of_it(
    stub_embedding_service: AsyncMock,
) -> None:
    """The version is one hidden value: no key of it is in the answer or in the audit row."""
    await _register("vault.kv.read", _no_data_map_version_handler, stub_embedding_service)

    result = await _read(_operator(PrincipalKind.AGENT), reveal=False)

    assert result.status == "ok", result.error
    assert result.result == {"data": _HIDDEN, "version": _HIDDEN}
    (row,) = await _audit_rows("vault.kv.read")
    assert set(row.raw_payload) == {"data", "version"}
    assert row.raw_payload["version"].startswith(_FINGERPRINT)
    assert _VERSION_KEY not in f"{result.model_dump_json()} {row.raw_payload} {row.payload}"


@pytest.mark.parametrize(
    "version",
    [{_VERSION_KEY: {}}, [_VERSION_KEY], [{_VERSION_KEY: 1}], []],
    ids=["map", "list", "list-of-maps", "empty-list"],
)
def test_kv_read_with_no_data_hides_a_map_or_list_version_as_one_value(version: Any) -> None:
    answer = {"data": None, "version": version}
    shown = hide_secret_values("vault.kv.read", answer)

    assert shown == {"data": _HIDDEN, "version": _HIDDEN}
    stored = fingerprint_hidden_values(answer, shown)
    assert fingerprinted_paths(stored) == {"data", "version"}
    assert _VERSION_KEY not in f"{shown} {stored}"


async def _empty_secret_text_version_handler(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Module-level ``vault.kv.read`` stand-in: no field, and a text where the version belongs."""
    return {"data": {}, "version": "bad"}


async def test_kv_read_with_no_field_and_a_text_version_keeps_the_text_nowhere(
    stub_embedding_service: AsyncMock,
) -> None:
    """The caller gets the hidden mark for the version; the audit row stores its fingerprint."""
    await _register("vault.kv.read", _empty_secret_text_version_handler, stub_embedding_service)

    result = await _read(_operator(PrincipalKind.AGENT), reveal=False)

    assert result.status == "ok", result.error
    assert result.result == {"data": {}, "version": _HIDDEN}
    (row,) = await _audit_rows("vault.kv.read")
    assert set(row.raw_payload) == {"data", "version"}
    assert row.raw_payload["data"] == {}
    assert row.raw_payload["version"].startswith(_FINGERPRINT)
    assert "'bad'" not in f"{result.result} {row.raw_payload} {row.payload}"


async def _numbered_secret_handler(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Module-level ``vault.kv.read`` stand-in: two fields and a version number."""
    return {"data": {"username": "app", "password": _PASSWORD}, "version": 4}


async def test_kv_read_with_fields_and_a_version_number_keeps_the_number(
    stub_embedding_service: AsyncMock,
) -> None:
    """The fields are hidden and fingerprinted; the version number stays in both places."""
    await _register("vault.kv.read", _numbered_secret_handler, stub_embedding_service)

    result = await _read(_operator(PrincipalKind.AGENT), reveal=False)

    assert result.status == "ok", result.error
    assert result.result == {"data": {"username": _HIDDEN, "password": _HIDDEN}, "version": 4}
    (row,) = await _audit_rows("vault.kv.read")
    assert row.raw_payload["version"] == 4
    assert fingerprinted_paths(row.raw_payload) == {"data.username", "data.password"}
    assert _PASSWORD not in f"{row.raw_payload} {row.payload}"


async def _map_under_data_handler(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Module-level ``vault.kv.read`` stand-in: a field that holds a map, and a text version."""
    return {"data": {"accounts": {_INNER_KEY: _INNER_VALUE}}, "version": _ODD_VERSION}


async def test_kv_read_with_a_map_under_data_shows_and_stores_no_key_inside_it(
    stub_embedding_service: AsyncMock,
) -> None:
    """The caller and the audit row get the name ``accounts`` and one hidden value for it."""
    await _register("vault.kv.read", _map_under_data_handler, stub_embedding_service)

    result = await _read(_operator(PrincipalKind.AGENT), reveal=False)

    assert result.status == "ok", result.error
    assert result.result["data"] == {"accounts": _HIDDEN}
    (row,) = await _audit_rows("vault.kv.read")
    assert set(row.raw_payload["data"]) == {"accounts"}
    assert row.raw_payload["data"]["accounts"].startswith(_FINGERPRINT)
    for copy in (result.model_dump_json(), f"{row.raw_payload} {row.payload}"):
        assert _INNER_KEY not in copy
        assert _INNER_VALUE not in copy


#: Every kind of login outside the web console: (kind, in a hosted agent run).
_CALLERS_OUTSIDE_THE_CONSOLE = pytest.mark.parametrize(
    ("principal_kind", "delegated"),
    [
        pytest.param(PrincipalKind.USER, False, id="person-token"),
        pytest.param(PrincipalKind.USER, True, id="hosted-agent-run"),
        pytest.param(PrincipalKind.AGENT, False, id="agent"),
        pytest.param(PrincipalKind.SERVICE, False, id="service"),
    ],
)


def _assert_refused_outside_the_console(result: Any, *, agent: bool = False) -> None:
    """*result* is the answer to a ``reveal_secret`` call outside the console.

    The shape of every refused call: ``denied``, one reason code, one text.
    An agent keeps the agent refusal of release v0.49.0; every other caller
    gets the fixed sentence with the console address. No new field, no
    target, no tenant.
    """
    code, text = (
        ("agent_reveal_refused", AGENT_REVEAL_REFUSED_TEXT)
        if agent
        else ("reveal_console_only", reveal_refusal_text())
    )
    assert result.status == "denied"
    assert result.result is None
    assert result.error == f"denied: {text}"
    assert dict(result.extras) == {"error_code": "denied", "reason_code": code, "reason": text}
    # No parameter value, no target and no tenant is in the answer.
    assert "app/db" not in result.error
    assert "00000000-0000-0000-0000-00000000a5ec" not in result.model_dump_json()


@_CALLERS_OUTSIDE_THE_CONSOLE
@pytest.mark.parametrize(
    ("op_id", "requires_approval"),
    [("vault.kv.read", False), ("vault.device.list_from_package", True)],
    ids=["secret-read", "waits-for-approval"],
)
async def test_reveal_outside_the_console_is_refused_and_runs_nothing(
    principal_kind: PrincipalKind,
    delegated: bool,
    op_id: str,
    requires_approval: bool,
    stub_embedding_service: AsyncMock,
) -> None:
    """A token call with ``reveal_secret`` does not run and makes no approval request.

    The same answer for a person's token, a hosted agent run, an agent and a
    service login, at a level that would run at once and at one that would
    wait. One audit row, with no value.
    """
    handler = _planted_secret_handler if op_id == "vault.kv.read" else _package_device_list
    await _register(op_id, handler, stub_embedding_service, requires_approval=requires_approval)
    operator = _operator(principal_kind)

    if delegated:
        with actor_delegation("agent:planner"):
            result = await _read(operator, reveal=True, op_id=op_id)
    else:
        result = await _read(operator, reveal=True, op_id=op_id)

    _assert_refused_outside_the_console(
        result, agent=delegated or principal_kind is PrincipalKind.AGENT
    )
    dumped = result.model_dump_json()
    assert [value for value in (*_planted_values(), *_field_values()) if value in dumped] == []
    assert await _approval_requests() == []
    (row,) = await _audit_rows(op_id)
    assert row.payload["result_status"] == "denied"
    assert row.payload["reveal_secret"] is True
    assert row.raw_payload is None


def test_the_console_address_starts_with_the_backplane_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BACKPLANE_URL", "https://meho.example.test/")
    get_settings.cache_clear()

    assert console_address() == "https://meho.example.test/ui/"
    assert reveal_refusal_text().endswith(" https://meho.example.test/ui/")


def test_without_the_backplane_url_the_address_is_the_path_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BACKPLANE_URL", "")
    get_settings.cache_clear()

    assert console_address() == "/ui/"


async def test_reveal_by_a_person_returns_values_and_audit_stores_fingerprints(
    stub_embedding_service: AsyncMock,
) -> None:
    await _register("vault.kv.read", _planted_secret_handler, stub_embedding_service)

    first = await _park_approve_and_run("vault.kv.read", reveal=True)
    second = await _park_approve_and_run("vault.kv.read", reveal=True)

    # The caller gets the secret fields as the handler gave them, the PEM
    # private key included.
    for result in (first, second):
        assert result.status == "ok", result.error
        assert result.result["data"]["password"] == _PASSWORD
        assert result.result["data"]["token"] == _TOKEN
        assert result.result["data"]["number"] == _PIN
        assert result.result["data"]["private_key"] == _PRIVATE_KEY
        assert result.result["version"] == 7

    rows = [
        row
        for row in await _audit_rows("vault.kv.read")
        if row.payload.get("result_status") == "ok"
    ]
    assert len(rows) == 2
    for row in rows:
        stored = json.dumps(row.raw_payload)
        assert [value for value in _planted_values() if value in stored] == []
        assert row.raw_payload["version"] == 7
        assert set(fingerprinted_paths(row.raw_payload)) == {
            f"data.{name}" for name in row.raw_payload["data"]
        }
        assert row.payload["reveal_secret"] is True
    # The same value gives the same fingerprint in two rows.
    assert rows[0].raw_payload["data"] == rows[1].raw_payload["data"]


async def test_reveal_returns_no_value_when_the_audit_row_cannot_commit(
    stub_embedding_service: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _register("vault.kv.read", _planted_secret_handler, stub_embedding_service)
    parked = await _read(
        _operator(PrincipalKind.USER, sub="requester", web_session=True),
        reveal=True,
        console_value_page=True,
    )
    assert parked.status == "awaiting_approval", parked.error
    reviewer = _operator(PrincipalKind.USER, sub="reviewer")
    async with get_sessionmaker()() as session:
        approved = await approve_request(
            session, UUID(parked.extras["approval_request_id"]), operator=reviewer
        )
        await session.commit()

    def _raise_audit_commit(*_args: Any, **_kwargs: Any) -> Any:
        async def _boom() -> None:
            raise RuntimeError("audit DB unavailable")

        return _boom()

    monkeypatch.setattr(audit_module, "write_audit_row", _raise_audit_commit)

    result = await fetch_on_value_page(_operator(PrincipalKind.USER, sub="requester"), approved.id)

    assert result.status == "error"
    assert (result.error or "").startswith("audit_commit_failed:")
    assert result.result is None
    assert [value for value in _planted_values() if value in result.model_dump_json()] == []


async def test_guest_env_read_hides_values_by_default(stub_embedding_service: AsyncMock) -> None:
    op_id = "vmware.composite.vm.guest.env.read"
    await _register(op_id, _guest_env_handler, stub_embedding_service)

    result = await _read(_operator(PrincipalKind.USER), reveal=False, op_id=op_id)

    assert result.status == "ok", result.error
    # The free-text rule took the second entry apart; its name still shows.
    assert result.result["variables"] == [
        f"PATH={_HIDDEN}",
        f"DB_PASSWORD={_HIDDEN}",
        f"API_PAT={_HIDDEN}",
    ]
    assert result.result["vm"] == "vm-1"
    (row,) = await _audit_rows(op_id)
    assert row.payload["reveal_secret"] is False
    assert [value for value in (_PASSWORD, _TOKEN) if value in json.dumps(row.raw_payload)] == []
    assert set(fingerprinted_paths(row.raw_payload)) == {
        "variables.0",
        "variables.1",
        "variables.2",
    }


# ---------------------------------------------------------------------------
# Free-text rules
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        f"DB_PASSWORD={_PASSWORD}",
        f"export GITHUB_TOKEN={_TOKEN}",
        f"x-api-key: {_TOKEN}",
    ],
)
def test_label_after_an_underscore_or_dash_is_redacted(text: str) -> None:
    redacted = redact(text, get_default_policy()).redacted
    assert _PASSWORD not in redacted
    assert _TOKEN not in redacted
    assert "[REDACTED:api_key]" in redacted


def test_label_glued_to_letters_is_not_redacted() -> None:
    text = f"mypassword={_PASSWORD}"
    assert redact(text, get_default_policy()).redacted == text


@pytest.mark.parametrize("kind", ["", "RSA ", "EC ", "ENCRYPTED ", "OPENSSH "])
def test_pem_private_key_block_is_redacted_whole(kind: str) -> None:
    head = "-----BEGIN " + kind + "PRIVATE KEY-----"
    tail = "-----END " + kind + "PRIVATE KEY-----"
    text = f"before\n{head}\n{_PEM_BODY}\nmore{_PEM_BODY}\n{tail}\nafter"
    redacted = redact(text, get_default_policy()).redacted
    assert redacted == "before\n[REDACTED:pem_private_key]\nafter"


def test_pem_private_key_without_end_line_is_redacted_to_the_end() -> None:
    redacted = redact(f"key: {_PEM_HEAD}\n{_PEM_BODY}", get_default_policy()).redacted
    assert _PEM_BODY not in redacted


def test_pem_public_key_and_certificate_are_kept() -> None:
    text = "-----BEGIN " + "PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----"
    cert = "-----BEGIN " + "CERTIFICATE-----\nabc\n-----END CERTIFICATE-----"
    assert redact(text, get_default_policy()).redacted == text
    assert redact(cert, get_default_policy()).redacted == cert


# ---------------------------------------------------------------------------
# Every other operation: secret-named fields are hidden, declared plain fields stay
# ---------------------------------------------------------------------------

_API_TOKEN = "planted" + "-api-token-3"
_CLIENT_SECRET = "planted" + "-client-secret-4"
_EXPIRES_AT = "2027-03-01T00:00:00Z"
_PACKAGE = "example-connectors"
_ROWS = 120


def _device_rows() -> list[dict[str, Any]]:
    return [
        {
            "name": f"device-{index}",
            "password": _PASSWORD,
            "api_token": _API_TOKEN,
            "client_secret": _CLIENT_SECRET,
            "password_expires_at": _EXPIRES_AT,
        }
        for index in range(_ROWS)
    ]


async def _builtin_device_list(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """Module-level stand-in for a built-in ``safe`` read with many rows."""
    return _device_rows()


async def _package_device_list(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """Module-level stand-in for a read a connector package registers."""
    return {"devices": _device_rows()[:3], "count": 3}


async def _mint_handler(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """Module-level stand-in for an operation that makes a new credential."""
    return {"secret_id": _TOKEN, "secret_id_accessor": "accessor-1", "secret_id_ttl": 600}


def _field_values() -> list[str]:
    return [_PASSWORD, _API_TOKEN, _CLIENT_SECRET]


@pytest.fixture
def _plain_fields_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("meho_backplane.operations._secret_values._PLAIN_FIELDS", {})


@pytest.fixture
def _package_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Treat this test module as a folder that the package installed."""
    monkeypatch.setattr(connector_packages, "_CONNECTORS_MODULE_PREFIX", "tests.")
    monkeypatch.setattr(connector_packages, "_installed_folders", {})
    record_installed_connector_packages({"test_secret_values_hidden": _PACKAGE})


async def _owner_package(op_id: str) -> str | None:
    async with get_sessionmaker()() as fresh:
        row = (
            await fresh.execute(select(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id))
        ).scalar_one()
        return row.owner_package


def test_plain_fields_stay_in_the_default_view(_plain_fields_registry: None) -> None:
    register_plain_fields("made_up.read", ("password_expires_at", "token"))
    answer = {
        "password": "x",
        "password_expires_at": _EXPIRES_AT,
        "token": {"path": "/t", "mode": "0600", "token_file_secret": "kept whole"},
        "nested": {"token": {"mode": "0600"}, "api_token": "y"},
    }

    assert plain_fields_of("made_up.read") == {"password_expires_at", "token"}
    assert plain_fields_of("other.read") == frozenset()
    assert hide_secret_values("made_up.read", answer) == {
        "password": _HIDDEN_FIELD,
        "password_expires_at": _EXPIRES_AT,
        "token": {"path": "/t", "mode": "0600", "token_file_secret": "kept whole"},
        "nested": {"token": {"mode": "0600"}, "api_token": _HIDDEN_FIELD},
    }
    assert hide_secret_values("other.read", answer)["password_expires_at"] == _HIDDEN_FIELD


async def test_builtin_read_hides_secret_named_fields_in_the_answer_and_the_stored_rows(
    stub_embedding_service: AsyncMock,
) -> None:
    """A built-in ``safe`` read: no secret field reaches the caller or the stored rows."""
    op_id = "vault.device.list"
    await _register(op_id, _builtin_device_list, stub_embedding_service)
    operator = _operator(PrincipalKind.AGENT)
    store = MemoryResultStore()
    set_default_reducer(JsonFluxReducer(store=store))
    try:
        result = await _read(operator, reveal=False, op_id=op_id)
    finally:
        set_default_reducer(PassThroughReducer())

    assert result.status == "ok", result.error
    assert result.handle is not None
    assert [value for value in _field_values() if value in result.model_dump_json()] == []
    assert operator.tenant_id is not None
    stored = await store.fetch_rows(
        tenant_id=operator.tenant_id, operator_sub=operator.sub, handle_id=result.handle.handle_id
    )
    assert stored is not None
    assert len(stored.rows) == _ROWS
    for row in stored.rows:
        assert row["password"] == _HIDDEN_FIELD
        assert row["api_token"] == _HIDDEN_FIELD
        assert row["client_secret"] == _HIDDEN_FIELD
        assert row["name"].startswith("device-")
    (audit,) = await _audit_rows(op_id)
    assert [value for value in _field_values() if value in json.dumps(audit.raw_payload)] == []
    assert audit.raw_payload[0]["password"].startswith(_FINGERPRINT)
    assert "reveal_secret" not in audit.payload


async def test_package_read_hides_secret_named_fields_and_keeps_its_plain_fields(
    stub_embedding_service: AsyncMock, _package_installed: None, _plain_fields_registry: None
) -> None:
    """A read from a connector package is protected the same way, and can declare plain fields."""
    op_id = "vault.device.list_from_package"
    await _register(op_id, _package_device_list, stub_embedding_service)
    assert await _owner_package(op_id) == _PACKAGE
    # What the package's registrar does for a date that only looks like a secret.
    register_plain_fields(op_id, ("password_expires_at",))

    hidden = await _read(_operator(PrincipalKind.AGENT), reveal=False, op_id=op_id)

    assert hidden.status == "ok", hidden.error
    assert hidden.result["count"] == 3
    for device in hidden.result["devices"]:
        assert device["password"] == _HIDDEN_FIELD
        assert device["api_token"] == _HIDDEN_FIELD
        assert device["client_secret"] == _HIDDEN_FIELD
        assert device["password_expires_at"] == _EXPIRES_AT
    assert [value for value in _field_values() if value in hidden.model_dump_json()] == []

    revealed = await _read(
        _operator(PrincipalKind.USER, web_session=True),
        reveal=True,
        op_id=op_id,
        console_value_page=True,
    )

    assert revealed.status == "ok", revealed.error
    assert revealed.result["devices"][0]["password"] == _PASSWORD
    assert revealed.result["devices"][0]["api_token"] == _API_TOKEN
    rows = await _audit_rows(op_id)
    assert [row.payload.get("reveal_secret") for row in rows] == [None, True]
    for row in rows:
        assert [value for value in _field_values() if value in json.dumps(row.raw_payload)] == []
        assert row.raw_payload["devices"][0]["password_expires_at"] == _EXPIRES_AT


async def test_reveal_by_an_agent_is_refused_on_a_plain_read(
    stub_embedding_service: AsyncMock,
) -> None:
    op_id = "vault.device.list"
    await _register(op_id, _builtin_device_list, stub_embedding_service)

    result = await _read(_operator(PrincipalKind.AGENT), reveal=True, op_id=op_id)

    assert result.status == "denied"
    assert result.result is None
    assert [value for value in _field_values() if value in result.model_dump_json()] == []
    (row,) = await _audit_rows(op_id)
    assert row.payload["result_status"] == "denied"
    assert row.payload["reveal_secret"] is True


async def test_an_operation_that_makes_a_credential_answers_in_the_default_view(
    stub_embedding_service: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A new SecretID in the answer is hidden like any secret field; the accessor stays."""
    op_id = "vault.auth.approle.generate_secret_id"
    # The stand-in takes no store place: the real operation's params check is not under test.
    monkeypatch.delitem(_validate._PARAMS_CHECKS, op_id)
    await _register(op_id, _mint_handler, stub_embedding_service)

    # It waits for a person: this is the run after the approval.
    result = await _read(_operator(PrincipalKind.USER), reveal=False, op_id=op_id, approved=True)

    assert result.status == "ok", result.error
    assert result.result["secret_id"] == _HIDDEN_FIELD
    assert result.result["secret_id_accessor"] == "accessor-1"
    assert _TOKEN not in json.dumps(result.model_dump(mode="json"))
    (row,) = await _audit_rows(op_id)
    assert _TOKEN not in json.dumps(row.raw_payload)
    assert row.raw_payload["secret_id"] == _HIDDEN_FIELD
    assert "reveal_secret" not in row.payload


# ---------------------------------------------------------------------------
# A call that waits for approval keeps the reveal choice
# ---------------------------------------------------------------------------


async def _approval_requests() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as fresh:
        return list((await fresh.execute(select(ApprovalRequest))).scalars().all())


async def _park_approve_and_run(op_id: str, *, reveal: bool) -> Any:
    """A person's call in the console waits for approval; another person approves it."""
    requester = _operator(PrincipalKind.USER, sub="requester")
    parked = await _read(
        requester.model_copy(update={"web_session": True}),
        reveal=reveal,
        op_id=op_id,
        console_value_page=True,
    )
    assert parked.status == "awaiting_approval", parked.error
    request_id = UUID(parked.extras["approval_request_id"])

    reviewer = _operator(PrincipalKind.USER, sub="reviewer")
    async with get_sessionmaker()() as session:
        approved = await approve_request(session, request_id, operator=reviewer)
        await session.commit()
    answer = await resume_dispatch_after_approval(operator=reviewer, request=approved, params=None)
    if answer.status != WAITING_FOR_REQUESTER:
        return answer
    # A request with a reveal runs only when the person who asked fetches it.
    assert answer.result is None
    return await fetch_on_value_page(requester, request_id)


async def test_reveal_choice_survives_the_wait_for_approval(
    stub_embedding_service: AsyncMock,
) -> None:
    """The approved run returns the values the requester asked for, once."""
    op_id = "vault.device.list_from_package"
    await _register(op_id, _package_device_list, stub_embedding_service, requires_approval=True)

    result = await _park_approve_and_run(op_id, reveal=True)

    assert result.status == "ok", result.error
    assert result.result["devices"][0]["password"] == _PASSWORD
    assert result.result["devices"][0]["api_token"] == _API_TOKEN
    (request,) = await _approval_requests()
    # The choice is stored on the request, not in the params or the hash.
    assert request.params == {"path": "app/db"}
    assert request.reveal_secret is True
    assert request.params_hash == compute_params_hash({"path": "app/db"})
    (row,) = await _audit_rows(op_id)
    assert row.payload["reveal_secret"] is True
    assert [value for value in _field_values() if value in json.dumps(row.raw_payload)] == []


async def test_approved_run_without_the_flag_keeps_the_default_view(
    stub_embedding_service: AsyncMock,
) -> None:
    op_id = "vault.device.list_from_package"
    await _register(op_id, _package_device_list, stub_embedding_service, requires_approval=True)

    result = await _park_approve_and_run(op_id, reveal=False)

    assert result.status == "ok", result.error
    assert result.result["devices"][0]["password"] == _HIDDEN_FIELD
    assert [value for value in _field_values() if value in result.model_dump_json()] == []
    (request,) = await _approval_requests()
    assert request.params == {"path": "app/db"}
    assert request.reveal_secret is False
    (row,) = await _audit_rows(op_id)
    assert "reveal_secret" not in row.payload


#: The runs of :func:`_credential_write_fails_once`, one entry per run.
_credential_write_runs: list[int] = []


async def _credential_write_fails_once(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    """Module-level credential write: the first run fails, every later run answers."""
    _credential_write_runs.append(1)
    if len(_credential_write_runs) == 1:
        raise RuntimeError("the vendor did not answer")
    return {"devices": _device_rows()[:1], "count": 1}


@pytest.fixture
def _no_vault_preflight(monkeypatch: pytest.MonkeyPatch) -> None:
    """Take the Vault permission check off ``vault.kv.put``: these tests have no Vault."""
    from meho_backplane.operations import _preview

    monkeypatch.delitem(_preview._PERMISSION_PREFLIGHTS, "vault.kv.put", raising=False)


async def _rerun_over_rest(
    operator: Operator, request_id: UUID, params: dict[str, Any]
) -> httpx.Response:
    """Send a re-run through ``POST /api/v1/approvals/{id}/rerun`` as *operator*."""

    async def _caller() -> Operator:
        return operator

    app.dependency_overrides[verify_jwt_and_bind] = _caller
    try:
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as client:
            return await client.post(
                f"/api/v1/approvals/{request_id}/rerun", json={"params": params}
            )
    finally:
        app.dependency_overrides.pop(verify_jwt_and_bind, None)


async def _register_failing_credential_write(embedding_service: AsyncMock) -> str:
    _credential_write_runs.clear()
    op_id = "vault.kv.put"
    await _register(op_id, _credential_write_fails_once, embedding_service, requires_approval=True)
    return op_id


@pytest.mark.usefixtures("_no_vault_preflight")
async def test_a_failed_credential_write_with_a_reveal_does_not_run_again(
    stub_embedding_service: AsyncMock,
) -> None:
    """A credential write that asked for the values runs once, when the person
    who asked fetches the value. When that run fails, the request does not run
    again, by "run again" or by a second fetch: the person sends a new request."""
    op_id = await _register_failing_credential_write(stub_embedding_service)

    failed = await _park_approve_and_run(op_id, reveal=True)

    assert failed.status == "error", failed.error
    (request,) = await _approval_requests()
    assert request.params is None
    assert request.execution_handle is not None
    assert request.reveal_secret is True
    assert request.resume_result is not None
    assert request.resume_result["status"] == "error"

    requester = _operator(PrincipalKind.USER, sub="requester")
    with pytest.raises(RerunNotAllowedError):
        await rerun_failed_request(
            operator=requester,
            request_id=request.id,
            params={"path": "app/db", "reveal_secret": True},
        )
    with pytest.raises(RevealFetchRefusedError) as refused:
        await fetch_on_value_page(requester, request.id)
    assert refused.value.code == "already_used"
    assert len(_credential_write_runs) == 1


@pytest.mark.usefixtures("_no_vault_preflight")
async def test_a_rerun_with_reveal_secret_is_refused_and_runs_nothing(
    stub_embedding_service: AsyncMock,
) -> None:
    """A person's token sends a failed request again with the flag: refused before the claim."""
    op_id = await _register_failing_credential_write(stub_embedding_service)
    failed = await _park_approve_and_run(op_id, reveal=False)
    assert failed.status == "error", failed.error
    (request,) = await _approval_requests()
    assert request.reveal_secret is False

    response = await _rerun_over_rest(
        _operator(PrincipalKind.USER, sub="requester"),
        request.id,
        {"path": "app/db", "reveal_secret": True},
    )

    assert response.status_code == 403, response.text
    answer = response.json()["detail"]
    assert answer["status"] == "denied"
    assert answer["error"] == f"denied: {reveal_refusal_text()}"
    assert answer["extras"]["reason_code"] == "reveal_console_only"
    # The handler did not run again: one run, the failed first one.
    assert len(_credential_write_runs) == 1
    (still,) = await _approval_requests()
    assert still.rerun_count == request.rerun_count
    rows = await _audit_rows("approval.rerun")
    assert [row.payload["refusal"] for row in rows] == ["reveal_console_only"]
    assert [value for value in _field_values() if value in response.text] == []


@pytest.mark.usefixtures("_no_vault_preflight")
async def test_a_rerun_with_reveal_secret_whose_row_fails_gives_the_audit_error(
    stub_embedding_service: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The refusal leaves only after its row is saved; else the audit failure error."""
    op_id = await _register_failing_credential_write(stub_embedding_service)
    failed = await _park_approve_and_run(op_id, reveal=False)
    assert failed.status == "error", failed.error
    (request,) = await _approval_requests()

    async def _fail(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("audit store down")

    monkeypatch.setattr(approval_rerun, "_write_audit_row", _fail)
    response = await _rerun_over_rest(
        _operator(PrincipalKind.USER, sub="requester"),
        request.id,
        {"path": "app/db", "reveal_secret": True},
    )

    assert response.status_code == 503, response.text
    answer = response.json()["detail"]
    assert answer["status"] == "error"
    assert answer["extras"]["error_code"] == "audit_commit_failed"
    assert answer["extras"]["execution_outcome"] == "not_started"
    assert answer["extras"]["retry"] is True
    assert reveal_refusal_text() not in response.text
    assert len(_credential_write_runs) == 1


async def test_service_principal_read_without_the_flag_still_runs_at_once(
    stub_embedding_service: AsyncMock,
) -> None:
    await _register("vault.kv.read", _planted_secret_handler, stub_embedding_service)

    result = await _read(_operator(PrincipalKind.SERVICE, sub="svc-reader"), reveal=False)

    assert result.status == "ok", result.error
    assert set(result.result["data"].values()) == {_HIDDEN}
    assert await _approval_requests() == []


async def test_person_reveal_on_a_secret_read_waits_for_approval(
    stub_embedding_service: AsyncMock,
) -> None:
    """``vault.kv.read`` runs at once without the flag; a reveal in the console waits."""
    await _register("vault.kv.read", _planted_secret_handler, stub_embedding_service)
    person = _operator(PrincipalKind.USER, web_session=True)

    hidden = await _read(person, reveal=False)
    parked = await _read(person, reveal=True, console_value_page=True)

    assert hidden.status == "ok", hidden.error
    assert parked.status == "awaiting_approval", parked.error
    assert parked.result is None
    assert [value for value in _planted_values() if value in parked.model_dump_json()] == []
    (request,) = await _approval_requests()
    assert request.reveal_secret is True


async def test_person_reveal_on_a_plain_read_still_runs_at_once(
    stub_embedding_service: AsyncMock,
) -> None:
    """The floor is for a credential read; a plain read's reveal runs at once in the console."""
    op_id = "vault.device.list_from_package"
    await _register(op_id, _package_device_list, stub_embedding_service)

    result = await _read(
        _operator(PrincipalKind.USER, web_session=True),
        reveal=True,
        op_id=op_id,
        console_value_page=True,
    )

    assert result.status == "ok", result.error
    assert await _approval_requests() == []
