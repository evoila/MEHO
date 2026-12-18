# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The scrub of a target's own login secret (:mod:`meho_backplane.redaction.active_secrets`)."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote
from uuid import UUID, uuid4

import pytest

from meho_backplane.connectors import OperationResult
from meho_backplane.redaction.active_secrets import (
    ACTIVE_SECRET_MARK,
    remember_target_secrets,
    scrub_error_result,
    scrub_target_secrets,
)

# Made up for this test; no real login uses it.
_SECRET = 'Made-Up/"Pass" 99'
_TENANT_A = UUID(int=1)
_TENANT_B = UUID(int=2)


@dataclass
class _Target:
    tenant_id: Any
    id: Any


def test_every_form_of_the_secret_is_replaced() -> None:
    target = _Target(_TENANT_A, uuid4())
    remember_target_secrets(target, {"username": "svc", "password": _SECRET})
    answer = {
        "plain": f"x {_SECRET} y",
        "json": json.dumps({"p": _SECRET}),
        "url": f"https://h/?p={quote(_SECRET, safe='')}",
        "html": "<b>Made-Up/&quot;Pass&quot; 99</b>",
        "basic": "Basic " + base64.b64encode(f"svc:{_SECRET}".encode()).decode(),
        "nested": [{"deep": (_SECRET,)}],
        "number": 42,
        "none": None,
    }

    out = scrub_target_secrets(answer, target)

    assert "Made-Up" not in json.dumps(out)
    assert out["nested"] == [{"deep": (ACTIVE_SECRET_MARK,)}]
    assert out["number"] == 42
    assert out["none"] is None


def test_a_short_secret_is_replaced_only_as_a_whole_text() -> None:
    target = _Target(_TENANT_A, uuid4())
    remember_target_secrets(target, {"password": "admin"})

    out = scrub_target_secrets({"a": "admin", "b": "administrator"}, target)

    assert out == {"a": ACTIVE_SECRET_MARK, "b": "administrator"}


@pytest.mark.parametrize(
    "fields",
    [
        {"username": "svc-made-up", "host": "lab.example.test"},
        {"password": ""},
        {"password": None},
        {"password": 12345678},
        {},
    ],
)
def test_fields_without_a_secret_text_keep_nothing(fields: dict[str, Any]) -> None:
    target = _Target(_TENANT_A, uuid4())
    remember_target_secrets(target, fields)

    answer = {"user": "svc-made-up", "host": "lab.example.test", "n": "12345678"}
    assert scrub_target_secrets(answer, target) is answer


@pytest.mark.parametrize("target", [None, object(), _Target(None, uuid4()), _Target(uuid4(), None)])
def test_no_target_key_keeps_and_scrubs_nothing(target: object) -> None:
    remember_target_secrets(target, {"password": "Made-Up-Pass-1"})
    assert scrub_target_secrets("Made-Up-Pass-1", target) == "Made-Up-Pass-1"


def test_values_stay_per_tenant_and_target() -> None:
    shared_id = uuid4()
    tenant_a = _Target(_TENANT_A, shared_id)
    remember_target_secrets(tenant_a, {"api_token": "Made-Up-Token-1"})

    assert scrub_target_secrets("Made-Up-Token-1", tenant_a) == ACTIVE_SECRET_MARK
    assert scrub_target_secrets("Made-Up-Token-1", _Target(_TENANT_B, shared_id)) == (
        "Made-Up-Token-1"
    )
    assert scrub_target_secrets("Made-Up-Token-1", _Target(_TENANT_A, uuid4())) == (
        "Made-Up-Token-1"
    )


def test_an_older_secret_stays_scrubbed_after_a_new_read() -> None:
    target = _Target(_TENANT_A, uuid4())
    remember_target_secrets(target, {"password": "Made-Up-Old-1"})
    remember_target_secrets(target, {"password": "Made-Up-New-2"})

    out = scrub_target_secrets("Made-Up-Old-1 Made-Up-New-2", target)

    assert out == f"{ACTIVE_SECRET_MARK} {ACTIVE_SECRET_MARK}"


def test_an_error_result_is_scrubbed_in_error_extras_and_result() -> None:
    target = _Target(_TENANT_A, uuid4())
    remember_target_secrets(target, {"password": "Made-Up-Pass-1"})
    result = OperationResult(
        op_id="x.read",
        status="error",
        error="refused Made-Up-Pass-1",
        extras={"upstream_message": "bad Made-Up-Pass-1", "error_code": "connector_error"},
        result={"detail": ["Made-Up-Pass-1"]},
        duration_ms=1.0,
    )

    out = scrub_error_result(result, target)

    assert "Made-Up-Pass-1" not in out.model_dump_json()
    assert out.extras["error_code"] == "connector_error"
    assert out.op_id == "x.read"
