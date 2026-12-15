# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The one reader of a target record answers for every value and never raises.

A target record has exactly two allowed shapes: no target, and a target
with its id, its hash and the host its call named
(:func:`~meho_backplane.operations.approval_resume_checks.recorded_target`).
This table puts every JSON type into every field of a request's record and
of a step's record of its parent. For each value the reader answers; only
the exact shapes are not broken.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest

from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations.approval_resume_checks import (
    BROKEN,
    RecordedTarget,
    recorded_parent_target,
    recorded_request_target,
)

_ID = uuid.UUID("00000000-0000-0000-0000-00000000c0de")
_HASH = "ab" * 32

#: One value of every JSON type, plus a nested object of the wrong shape.
_ANY_VALUE: list[Any] = [
    None,
    True,
    7,
    "text",
    "",
    [],
    [1],
    {},
    {"fqdn": None},
    {"fqdn": {"fqdn": None}},
]


def _request(target_id: Any, target_hash: Any, card: Any) -> ApprovalRequest:
    """A request in memory with this record; the reader reads only these fields."""
    return ApprovalRequest(target_id=target_id, target_hash=target_hash, proposed_effect=card)


def _card(call_target: Any) -> dict[str, Any]:
    return {"op_id": "x.y", "call_target": call_target}


def test_the_two_shapes_are_read() -> None:
    assert recorded_request_target(_request(None, None, _card({"fqdn": None}))) is None
    named = recorded_request_target(_request(_ID, _HASH, _card({"fqdn": "one.invalid"})))
    assert named == RecordedTarget(_ID, "one.invalid", _HASH)
    assert recorded_parent_target(None) is None
    parent = {"id": str(_ID), "fqdn": None, "hash": _HASH}
    assert recorded_parent_target(parent) == RecordedTarget(_ID, None, _HASH)


@pytest.mark.parametrize("card", _ANY_VALUE)
def test_any_card_is_read(card: Any) -> None:
    """The card (``proposed_effect``) of a request with no target."""
    assert recorded_request_target(_request(None, None, card)) is BROKEN


@pytest.mark.parametrize("call_target", _ANY_VALUE)
def test_any_call_target_is_read(call_target: Any) -> None:
    answer = recorded_request_target(_request(None, None, _card(call_target)))
    assert answer is (None if call_target == {"fqdn": None} else BROKEN)


@pytest.mark.parametrize(
    "fqdn", [*_ANY_VALUE, "one.invalid:8443", "user@one.invalid", "one.invalid/path", " "]
)
def test_any_host_is_read(fqdn: Any) -> None:
    """Only no host or a plain host name; a port, a user or a path is broken."""
    answer = recorded_request_target(_request(_ID, _HASH, _card({"fqdn": fqdn})))
    if fqdn is None or fqdn == "text":
        assert answer == RecordedTarget(_ID, fqdn, _HASH)
    else:
        assert answer is BROKEN


@pytest.mark.parametrize(
    "target_id", [*_ANY_VALUE, str(_ID), str(_ID).upper(), _ID.hex, f"{{{_ID}}}"]
)
def test_any_id_is_read(target_id: Any) -> None:
    """A UUID or its exact text; any other form is broken."""
    answer = recorded_request_target(_request(target_id, _HASH, _card({"fqdn": None})))
    if target_id == str(_ID):
        assert answer == RecordedTarget(_ID, None, _HASH)
    else:
        assert answer is BROKEN


@pytest.mark.parametrize("target_hash", _ANY_VALUE)
def test_any_hash_is_read(target_hash: Any) -> None:
    answer = recorded_request_target(_request(_ID, target_hash, _card({"fqdn": None})))
    if target_hash == "text":
        assert answer == RecordedTarget(_ID, None, "text")
    else:
        assert answer is BROKEN


@pytest.mark.parametrize("record", _ANY_VALUE)
def test_any_parent_record_is_read(record: Any) -> None:
    assert recorded_parent_target(record) is (None if record is None else BROKEN)


@pytest.mark.parametrize("field", ["id", "fqdn", "hash"])
@pytest.mark.parametrize("value", _ANY_VALUE)
def test_any_field_of_a_parent_record_is_read(field: str, value: Any) -> None:
    record: dict[str, Any] = {"id": str(_ID), "fqdn": None, "hash": _HASH, field: value}
    answer = recorded_parent_target(record)
    exact = (field == "fqdn" and value in (None, "text")) or (field == "hash" and value == "text")
    if exact:
        assert answer == RecordedTarget(_ID, value if field == "fqdn" else None, record["hash"])
    else:
        assert answer is BROKEN


def test_a_request_with_no_target_and_a_named_host_is_broken() -> None:
    assert recorded_request_target(_request(None, None, _card({"fqdn": "one.invalid"}))) is BROKEN
