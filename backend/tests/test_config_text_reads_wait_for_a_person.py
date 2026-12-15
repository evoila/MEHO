# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The reads that return config text declare what their answer can hold.

``pfsense.config.show``, ``pfsense.config.history`` and
``rke2.node.config.get`` replace the secret fields they know by name. Free
text of the file (a description, a note, a command, an entry of a free
list) is returned as it is. So each one declares the credential fact
``read`` and is in the class ``credential_read``. With the shipped policy a
call waits for a person, unless a standing grant or a run approval that a
person gave for this operation covers it
(``test_config_text_reads_who_runs_them.py``).

The made-up texts below are built from parts at run time.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from meho_backplane.broadcast.events import classify_op
from meho_backplane.connectors.pfsense import PFSENSE_OPS, PfSenseConnector
from meho_backplane.connectors.pfsense.redaction import REDACTED
from meho_backplane.connectors.registry import _eager_import_connectors
from meho_backplane.connectors.result_handle_store import (
    ResultHandleStore,
    ResultRecordKindError,
)
from meho_backplane.connectors.rke2.ops import RKE2_OPS
from meho_backplane.connectors.rke2.ops_read import (
    REDACTED_SENTINEL,
    redact_config_content,
)
from meho_backplane.op_classes import returns_no_secret_value
from meho_backplane.operations.attribute_rules import OperationFacts, lowest_level
from meho_backplane.operations.credential_read import has_credential_read_floor
from meho_backplane.operations.dispatcher import (
    _result_objects_from_descriptor,
    _result_scalars_from_descriptor,
)
from meho_backplane.operations.jsonflux_reducer import JsonFluxReducer
from meho_backplane.settings import get_settings

_CONFIG_TEXT_READS = ("pfsense.config.show", "pfsense.config.history", "rke2.node.config.get")

#: A made-up text a person could type into a free-text field.
_TYPED_TEXT = "-".join(("made", "up", "typed", "text", "4711"))
#: A made-up join token.
_JOIN_TOKEN = "::".join(("K10made", "up", "server", "join"))


def _op(op_id: str) -> Any:
    ops = {op.op_id: op for op in (*PFSENSE_OPS, *RKE2_OPS)}
    return ops[op_id]


def _facts(op: Any) -> OperationFacts:
    return OperationFacts(
        effect=op.effect,
        credential=op.credential,
        changes_rights=op.changes_rights,
        caller_address=op.caller_address,
        cannot_be_undone=op.cannot_be_undone,
        runs_caller_code=op.runs_caller_code,
        turns_off_safeguard=op.turns_off_safeguard,
        interrupts_service=op.interrupts_service,
        deletes=op.deletes,
    )


@pytest.fixture(scope="module", autouse=True)
def _connector_classes() -> None:
    """A connector declares its op classes when its package is imported."""
    _eager_import_connectors()


@pytest.mark.parametrize("op_id", _CONFIG_TEXT_READS)
def test_the_read_declares_the_credential_fact_and_waits(op_id: str) -> None:
    op = _op(op_id)
    assert (op.effect, op.credential) == ("read", "read")
    assert (op.safety_level, op.requires_approval) == ("dangerous", True)
    assert "read-only" in op.tags


@pytest.mark.parametrize("op_id", _CONFIG_TEXT_READS)
def test_the_declared_level_is_the_level_of_the_rule_table(op_id: str) -> None:
    op = _op(op_id)
    decision = lowest_level(_facts(op))
    assert (decision.level, decision.rule) == ("dangerous", "credential")
    assert op.safety_level == decision.level


@pytest.mark.parametrize("op_id", _CONFIG_TEXT_READS)
def test_the_read_is_a_credential_read_with_no_mark_for_an_answer_without_values(
    op_id: str,
) -> None:
    assert classify_op(op_id) == "credential_read"
    assert not returns_no_secret_value(op_id)
    assert has_credential_read_floor(op_id)


#: What the texts of the three reads say about who runs a call.
_WHO_RUNS_A_CALL = (
    "with the shipped policy a call waits for a person, unless a standing grant "
    "or a run approval that a person gave for this operation covers it"
)


def _one_line(text: str) -> str:
    return " ".join(text.split()).lower()


@pytest.mark.parametrize("op_id", _CONFIG_TEXT_READS)
def test_the_text_of_the_read_says_who_runs_a_call(op_id: str) -> None:
    op = _op(op_id)
    assert _WHO_RUNS_A_CALL in _one_line(op.description)
    assert _WHO_RUNS_A_CALL in _one_line(op.llm_instructions["preconditions"])
    for text in (op.description, *map(str, op.llm_instructions.values())):
        assert "approves each call" not in text
    assert "safety_level=safe" not in op.description
    assert "safe to call" not in op.description


# ---------------------------------------------------------------------------
# Why the fact is ``read``: free text comes back as it is
# ---------------------------------------------------------------------------


class _Proc:
    def __init__(self, stdout: str) -> None:
        self.stdout = stdout
        self.exit_status = 0


@pytest.mark.asyncio
async def test_pfsense_config_show_returns_free_text_as_it_is_and_hides_named_fields(
    _settings_env: None,
) -> None:
    hidden = "".join(("made", "up", "radius", "value"))
    config = (
        '<?xml version="1.0"?>\n<pfsense>'
        f"<filter><rule><descr>{_TYPED_TEXT}</descr></rule></filter>"
        f"<system><radius_secret>{hidden}</radius_secret></system>"
        "</pfsense>\n"
    )
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new=AsyncMock(return_value=_Proc(config))):
        result = await connector.config_show(object(), {})
    assert _TYPED_TEXT in result["config_xml"]
    assert hidden not in result["config_xml"]
    assert f"<radius_secret>{REDACTED}</radius_secret>" in result["config_xml"]
    assert result["redacted_count"] == 1


def test_rke2_config_read_returns_the_free_lists_as_they_are() -> None:
    entry = f"HTTPS_PROXY=http://proxy.example.test:3128/{_TYPED_TEXT}"
    content = {
        "token": _JOIN_TOKEN,
        "kube-apiserver-extra-env": [entry],
        "kubelet-arg": [f"node-labels=note={_TYPED_TEXT}"],
    }
    redacted, names = redact_config_content(content)
    assert redacted["kube-apiserver-extra-env"] == [entry]
    assert redacted["kubelet-arg"] == [f"node-labels=note={_TYPED_TEXT}"]
    assert redacted["token"] == REDACTED_SENTINEL
    assert names == ["token"]


# ---------------------------------------------------------------------------
# rke2.node.config.get: a key written with a trailing "+" is the same key
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    [
        "token+",
        "agent-token+",
        "etcd-s3-access-key+",
        "etcd-s3-secret-key+",
        "etcd-s3-session-token+",
        "token++",
    ],
)
def test_rke2_config_read_hides_a_secret_key_written_with_a_plus(key: str) -> None:
    redacted, names = redact_config_content({key: _JOIN_TOKEN, "tls-san": ["node.example.test"]})
    assert redacted[key] == REDACTED_SENTINEL
    assert names == [key]
    assert _JOIN_TOKEN not in repr(redacted)
    assert redacted["tls-san"] == ["node.example.test"]


def test_rke2_config_read_hides_the_key_in_both_forms_in_one_file() -> None:
    other = _JOIN_TOKEN + "::second"
    redacted, names = redact_config_content({"token": _JOIN_TOKEN, "token+": other})
    assert redacted == {"token": REDACTED_SENTINEL, "token+": REDACTED_SENTINEL}
    assert names == ["token", "token+"]


def test_rke2_config_read_masks_the_login_of_a_datastore_address_written_with_a_plus() -> None:
    login = ":".join(("dbuser", "made-up-db-word"))
    redacted, names = redact_config_content(
        {"datastore-endpoint+": f"postgres://{login}@db.example.test:5432/kine"}
    )
    assert redacted["datastore-endpoint+"] == (
        f"postgres://{REDACTED_SENTINEL}@db.example.test:5432/kine"
    )
    assert names == ["datastore-endpoint+"]
    assert login not in repr(redacted)


@pytest.mark.parametrize(
    "content",
    [
        {},
        {"+": "x"},
        {"tls-san+": ["node.example.test"]},
        {"Token+": "not-a-flag-of-rke2"},
        {7: "a key that is a number"},
        {None: "a key that is null"},
        {"token-file+": "/etc/rancher/rke2/token"},
    ],
)
def test_rke2_config_read_leaves_other_keys_as_they_are(content: dict[Any, Any]) -> None:
    redacted, names = redact_config_content(content)
    assert redacted == content
    assert names == []


# ---------------------------------------------------------------------------
# A large answer stays complete
#
# For a credential read, a reduced answer keeps only the fields the
# operation names (``result_scalars`` / ``result_objects``). These tests
# reduce a large answer of each operation through the real reducer and the
# real result store, and read every field back.
# ---------------------------------------------------------------------------

_TENANT = "00000000-0000-0000-0000-00000000c0c0"
_SUB = "op-config-text"


class _ValkeyDouble:
    """The two calls of Valkey the result store needs."""

    def __init__(self) -> None:
        self.values: dict[str, Any] = {}

    async def set(self, name: str, value: Any, ex: int | None = None) -> None:
        del ex
        self.values[name] = value

    async def get(self, name: str) -> Any:
        return self.values.get(name)


@pytest.fixture
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


async def _reduce(op_id: str, payload: dict[str, Any]) -> tuple[Any, Any, dict[str, Any], int]:
    """Reduce *payload* as the dispatcher does.

    Returns the summary, the handle, the fields stored next to the rows, and
    the number of stored rows.
    """
    op = _op(op_id)
    row: Any = SimpleNamespace(llm_instructions=op.llm_instructions)
    valkey: Any = _ValkeyDouble()
    store = ResultHandleStore(valkey)
    context: dict[str, Any] = {"op_id": op_id, "operator_sub": _SUB, "tenant_id": _TENANT}
    for key, hint in (
        ("result_scalars", _result_scalars_from_descriptor(row)),
        ("result_objects", _result_objects_from_descriptor(row)),
    ):
        if hint is not None:
            context[key] = hint
    summary, handle = await JsonFluxReducer(store=store).reduce(
        payload, op.response_schema, context
    )
    if handle is None:
        return summary, None, {}, 0
    ids = {"tenant_id": uuid.UUID(_TENANT), "operator_sub": _SUB, "handle_id": handle.handle_id}
    try:
        document = await store.fetch_document(**ids)
    except ResultRecordKindError:
        # The record holds rows only: every other field is in the summary.
        document = None
    rows = await store.fetch_rows(**ids)
    return (
        summary,
        handle,
        dict(document.document) if document is not None else {},
        rows.stored_rows if rows is not None else 0,
    )


@pytest.mark.asyncio
async def test_a_large_pfsense_config_comes_back_whole(_settings_env: None) -> None:
    payload = {
        "config_xml": "<pfsense>" + "<descr>rule</descr>" * 4000 + "</pfsense>",
        "length": 76019,
        "redacted_count": 3,
    }
    summary, handle, _stored, _rows = await _reduce("pfsense.config.show", payload)
    assert handle is None
    assert summary == payload


@pytest.mark.asyncio
async def test_a_long_pfsense_revision_list_keeps_its_counts(_settings_env: None) -> None:
    rows = [
        {
            "time": 1763200000 - index,
            "time_utc": "2025-11-15T09:46:40Z",
            "user": "alice@192.0.2.10 (Local Database)",
            "description": "Firewall: Rules: edited the rule for the web servers",
            "size": 12345,
            "current": index == 0,
        }
        for index in range(31)
    ]
    counts = {"total": 31, "kept": 31, "backup_count": 30, "backup_count_is_default": True}
    summary, handle, _stored, stored_rows = await _reduce(
        "pfsense.config.history", {"rows": rows, **counts}
    )
    assert handle is not None
    assert {key: summary[key] for key in counts} == counts
    assert stored_rows == 31


@pytest.mark.asyncio
async def test_a_long_pfsense_revision_diff_stays_readable(_settings_env: None) -> None:
    diff = "".join(f"+<descr>line {index}</descr>\n" for index in range(2000))
    payload: dict[str, Any] = {
        "revision": 1763200000,
        "revision_utc": "2025-11-15T09:46:40Z",
        "user": "alice@192.0.2.10 (Local Database)",
        "description": "Firewall: Rules: edited",
        "previous_revision": 1763100000,
        "changed_sections": [
            {"section": "filter", "added": 2000, "removed": 0, "only_hidden_values_changed": False}
        ],
        "changed_total": 1,
        "diff": diff,
        "diff_omitted": False,
        "note": "Free-text fields can still hold a secret that someone typed in.",
    }
    summary, handle, stored, stored_rows = await _reduce("pfsense.config.history", payload)
    assert handle is not None
    for key, value in payload.items():
        if key == "changed_sections":
            continue
        assert summary.get(key) == value or stored.get(key) == value, key
    assert stored["diff"] == diff
    assert stored_rows == 1


@pytest.mark.asyncio
async def test_a_large_rke2_config_stays_readable(_settings_env: None) -> None:
    content = {
        "token": REDACTED_SENTINEL,
        "server": "https://rke2.example.test:9345",
        "tls-san": [f"node-{index}.example.test" for index in range(300)],
        "kube-apiserver-arg": ["audit-log-maxage=30"],
    }
    payload = {
        "path": "/etc/rancher/rke2/config.yaml",
        "content": content,
        "redacted_keys": ["token"],
    }
    summary, handle, stored, stored_rows = await _reduce("rke2.node.config.get", payload)
    assert handle is not None
    assert summary["path"] == payload["path"]
    assert stored["content"] == content
    assert summary["content"]["server"] == content["server"]
    assert stored_rows == 1


@pytest.mark.asyncio
async def test_a_large_rke2_config_with_no_hidden_key_comes_back_whole(
    _settings_env: None,
) -> None:
    payload = {
        "path": "/etc/rancher/rke2/config.yaml",
        "content": {"tls-san": [f"node-{index}.example.test" for index in range(300)]},
        "redacted_keys": [],
    }
    summary, handle, _stored, _rows = await _reduce("rke2.node.config.get", payload)
    assert handle is None
    assert summary == payload
