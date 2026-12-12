# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The value page for an approved Vault read that has no data.

A deleted Vault version answers with ``data: null`` and its version
number. An empty secret answers with ``data: {}``, whatever is in
``version``. Neither holds a secret value. So the value page shows no
field of the result and the sentence for "no value", and the one
``secret_value.web_console`` audit row of the try says ``failed`` /
``no_value``.

The read runs through the real fetch of the approved request and the real
dispatcher. Only the handler of ``vault.kv.read`` is a stand-in.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.operations import register_typed_operation
from meho_backplane.retrieval.embedding import EMBEDDING_DIMENSION
from meho_backplane.ui.routes.secret_values.audit import shown_field_names
from tests._reveal_fetch_helpers import READ_OP, SECRET_VALUE, approved_reveal
from tests.test_ui_secret_values import (
    _all_visible_payloads,
    _Console,
    _env,  # noqa: F401 -- the autouse setup of the value page tests
    _outcomes,
    _requester,
    _rows,
    _says_no_store,
)

_NO_VALUE_SENTENCE = "This request has no hidden value, so MEHO shows nothing."


async def _deleted_version(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """What ``vault.kv.read`` answers for a deleted version: no data, the version number."""
    return {"data": None, "version": 3}


async def _empty_secret(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """What ``vault.kv.read`` answers for a secret with no field."""
    return {"data": {}, "version": 3}


#: A made-up text where a version number belongs.
_ODD_VERSION = "made-up-" + "version-text"


async def _no_data_and_a_text_version(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    """An answer that is not the one of a deleted version: a text where the version belongs."""
    return {"data": None, "version": _ODD_VERSION}


async def _empty_secret_and_a_text_version(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    """A secret with no field, and a text where the version belongs."""
    return {"data": {}, "version": _ODD_VERSION}


async def _empty_secret_and_a_short_text_version(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    """A secret with no field, and a short text where the version belongs."""
    return {"data": {}, "version": "bad"}


async def _fields_and_a_text_version(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    """A secret with one field, and a text where the version belongs."""
    return {"data": {"password": SECRET_VALUE}, "version": _ODD_VERSION}


_NO_DATA_READS = pytest.mark.parametrize(
    "handler",
    [
        _deleted_version,
        _empty_secret,
        _empty_secret_and_a_text_version,
        _empty_secret_and_a_short_text_version,
    ],
    ids=[
        "deleted-version",
        "empty-secret",
        "empty-secret-text-version",
        "empty-secret-short-text-version",
    ],
)


def _approved_read_of(handler: Any) -> uuid.UUID:
    """An approved request to see a Vault value; the read will answer as *handler* does."""
    service = AsyncMock()
    service.encode_one.return_value = [0.0] * EMBEDDING_DIMENSION
    service.encode.return_value = [[0.0] * EMBEDDING_DIMENSION]
    service.dimension = EMBEDDING_DIMENSION

    async def _do() -> uuid.UUID:
        await register_typed_operation(
            product="vault",
            version="1.x",
            impl_id="vault",
            op_id=READ_OP,
            handler=handler,
            summary="Read a KV v2 secret.",
            description="Read a secret.",
            parameter_schema={
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
                "additionalProperties": False,
            },
            when_to_use=None,
            embedding_service=service,
        )
        return await approved_reveal(_requester())

    return asyncio.run(_do())


def _read_rows() -> list[dict[str, Any]]:
    """The payloads of the audit rows of the read itself, oldest first."""

    async def _do() -> list[dict[str, Any]]:
        async with get_sessionmaker()() as session:
            rows = await session.execute(
                select(AuditLog.payload)
                .where(AuditLog.path == READ_OP)
                .order_by(AuditLog.occurred_at)
            )
            return [dict(row) for row in rows.scalars()]

    return asyncio.run(_do())


def _all_stored_payloads() -> str:
    """Every audit row as text: its payload and its copy of the answer."""

    async def _do() -> str:
        async with get_sessionmaker()() as session:
            rows = await session.execute(select(AuditLog.payload, AuditLog.raw_payload))
            return " ".join(f"{payload} {raw}" for payload, raw in rows)

    return asyncio.run(_do())


@_NO_DATA_READS
def test_a_vault_read_with_no_data_shows_no_field_and_the_row_says_no_value(handler: Any) -> None:
    """The read runs and has no value: no field on the page, one ``failed`` / ``no_value`` row."""
    request_id = _approved_read_of(handler)
    console = _Console(second_sign_in_age=120)

    answer = console.show(request_id)

    assert answer.status_code == 200, answer.text
    assert _NO_VALUE_SENTENCE in answer.text
    assert "data-secret-value-refused" in answer.text
    # No part of the Vault view: no key row, no version, no "shown once" line.
    for part in (
        "data-vault-secret",
        "data-vault-version",
        "version 3",
        _ODD_VERSION,
        "showed this value once",
    ):
        assert part not in answer.text
    assert "[REDACTED" not in answer.text
    assert _says_no_store(answer)

    rows = _rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("failed", "no_value")]
    assert rows[0]["op_id"] == READ_OP
    assert rows[0]["approval_request_id"] == str(request_id)
    assert "fields" not in rows[0]
    # The read itself ran once, and it ended ``ok``.
    assert [row["result_status"] for row in _read_rows() if row.get("reveal_secret")][-1:] == ["ok"]


@_NO_DATA_READS
def test_a_vault_read_with_no_data_uses_the_approval_up(handler: Any) -> None:
    """The read ran once. A second try runs nothing and says that the request was used."""
    request_id = _approved_read_of(handler)
    console = _Console(second_sign_in_age=120)
    console.show(request_id)
    reads = len(_read_rows())

    again = console.show(request_id)

    assert again.status_code == 200, again.text
    assert _NO_VALUE_SENTENCE not in again.text
    assert "data-secret-value-refused" in again.text
    assert "data-vault-secret" not in again.text
    assert _outcomes() == [("failed", "no_value"), ("refused", "already_used")]
    assert len(_read_rows()) == reads


def test_a_vault_read_with_no_data_and_a_text_version_stores_no_part_of_the_answer() -> None:
    """Such an answer is hidden whole, so no audit row holds the text, also not the page's row."""
    request_id = _approved_read_of(_no_data_and_a_text_version)
    console = _Console(second_sign_in_age=120)

    answer = console.show(request_id)

    assert answer.status_code == 200, answer.text
    # Hidden fields count as fields with a value, so this is not the "no value" case.
    assert _NO_VALUE_SENTENCE not in answer.text
    assert _says_no_store(answer)
    rows = _rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("released", None)]
    assert "fields" not in rows[0]
    assert _ODD_VERSION not in str(rows)
    assert _ODD_VERSION not in _all_stored_payloads()


def test_a_vault_read_with_a_field_and_a_text_version_counts_only_the_field() -> None:
    """The page shows the field under ``data``; ``version`` is not a field with a value."""
    request_id = _approved_read_of(_fields_and_a_text_version)
    console = _Console(second_sign_in_age=120)

    answer = console.show(request_id)

    assert answer.status_code == 200, answer.text
    assert SECRET_VALUE in answer.text
    assert 'data-vault-secret="ok"' in answer.text
    assert _NO_VALUE_SENTENCE not in answer.text
    assert _outcomes() == [("released", None)]
    assert shown_field_names(
        READ_OP, {"data": {"password": SECRET_VALUE}, "version": _ODD_VERSION}
    ) == ["data.password"]
    assert SECRET_VALUE not in _all_visible_payloads()
    assert _ODD_VERSION not in _all_stored_payloads()


def test_a_vault_read_with_data_still_shows_the_value_and_a_released_row() -> None:
    """The normal read next to the two cases above: the value and the version are on the page."""
    request_id = asyncio.run(approved_reveal(_requester()))
    console = _Console(second_sign_in_age=120)

    answer = console.show(request_id)

    assert answer.status_code == 200, answer.text
    assert SECRET_VALUE in answer.text
    assert 'data-vault-secret="ok"' in answer.text
    assert "data-vault-version" in answer.text
    assert _NO_VALUE_SENTENCE not in answer.text
    assert _outcomes() == [("released", None)]
    assert SECRET_VALUE not in _all_visible_payloads()


@pytest.mark.parametrize(
    ("result", "names"),
    [
        ({"data": None, "version": 3}, []),
        ({"data": {}, "version": 3}, []),
        (
            {"data": {"password": SECRET_VALUE, "username": "app"}, "version": 3},
            ["data.password", "data.username"],
        ),
        # A shape that Vault does not send stays hidden whole, so each field
        # counts, except ``version``: it never counts for this read.
        ({"version": 3}, []),
        ({"data": [SECRET_VALUE], "version": 3}, ["data.0"]),
        ({"data": None, "version": _ODD_VERSION}, ["data"]),
        ({"data": None, "version": True}, ["data"]),
        ({"data": None, "version": 3, "note": "x"}, ["data", "note"]),
        # ``data`` with fields: each field directly under ``data`` counts once.
        ({"data": {"password": SECRET_VALUE}, "version": _ODD_VERSION}, ["data.password"]),
        (
            {"data": {"accounts": {"name": SECRET_VALUE}}, "version": _ODD_VERSION},
            ["data.accounts"],
        ),
        ({"data": {}, "version": _ODD_VERSION}, []),
    ],
    ids=[
        "deleted-version",
        "empty-secret",
        "two-fields",
        "no-data-key",
        "data-list",
        "null-data-text-version",
        "null-data-boolean-version",
        "null-data-one-more-field",
        "data-text-version",
        "data-map-field-text-version",
        "empty-secret-text-version",
    ],
)
def test_the_fields_with_a_value_of_a_vault_read(result: Any, names: list[str]) -> None:
    """A deleted version and a secret with no field have no field with a value.

    ``version`` is never a field with a value, also when it is hidden.
    """
    assert shown_field_names(READ_OP, result) == names
