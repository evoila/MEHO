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
from meho_backplane.redaction import active_secrets
from meho_backplane.redaction.active_secrets import (
    ACTIVE_SECRET_MARK,
    MAX_READS_PER_TARGET,
    forget_target_secrets,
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


def test_a_short_secret_is_replaced_as_a_word_but_does_not_cut_a_longer_word() -> None:
    target = _Target(_TENANT_A, uuid4())
    remember_target_secrets(target, {"password": "admin"})

    out = scrub_target_secrets(
        {
            "a": "admin",
            "b": "administrator",
            "c": "user admin sent",
            "d": "x_admin",
            "e": "[admin]",
        },
        target,
    )

    assert out == {
        "a": ACTIVE_SECRET_MARK,
        "b": "administrator",
        "c": f"user {ACTIVE_SECRET_MARK} sent",
        "d": "x_admin",
        "e": f"[{ACTIVE_SECRET_MARK}]",
    }


def test_a_short_secret_inside_a_sentence_is_replaced() -> None:
    target = _Target(_TENANT_A, uuid4())
    remember_target_secrets(target, {"password": "s3cr3t"})

    out = scrub_target_secrets("sent s3cr3t upstream", target)

    assert out == f"sent {ACTIVE_SECRET_MARK} upstream"


def test_a_secret_with_a_line_end_is_found_with_and_without_it() -> None:
    """A secret store value often ends with a line end the connector cuts off."""
    target = _Target(_TENANT_A, uuid4())
    remember_target_secrets(target, {"username": "svc\n", "password": "Made-Up-Pass-1\n"})
    stripped_basic = base64.b64encode(b"svc:Made-Up-Pass-1").decode()
    raw_basic = base64.b64encode(b"svc\n:Made-Up-Pass-1\n").decode()

    out = scrub_target_secrets(
        ["used Made-Up-Pass-1 here", "Made-Up-Pass-1\n", f"Basic {stripped_basic}", raw_basic],
        target,
    )

    assert out == [
        f"used {ACTIVE_SECRET_MARK} here",
        ACTIVE_SECRET_MARK,
        f"Basic {ACTIVE_SECRET_MARK}",
        ACTIVE_SECRET_MARK,
    ]


def test_a_key_that_holds_the_secret_is_scrubbed() -> None:
    target = _Target(_TENANT_A, uuid4())
    remember_target_secrets(target, {"password": "Made-Up-Pass-1"})

    out = scrub_target_secrets({"https://u:Made-Up-Pass-1@host/x": {"Made-Up-Pass-1": 1}}, target)

    assert out == {f"https://u:{ACTIVE_SECRET_MARK}@host/x": {ACTIVE_SECRET_MARK: 1}}


def test_two_keys_that_become_the_same_text_both_stay() -> None:
    target = _Target(_TENANT_A, uuid4())
    remember_target_secrets(target, {"password": "Made-Up-Pass-1", "token": "Made-Up-Token-2"})

    out = scrub_target_secrets(
        {"Made-Up-Pass-1": 1, ACTIVE_SECRET_MARK: 2, "Made-Up-Token-2": 3}, target
    )

    assert out == {
        f"{ACTIVE_SECRET_MARK} (2)": 1,
        ACTIVE_SECRET_MARK: 2,
        f"{ACTIVE_SECRET_MARK} (3)": 3,
    }


def test_overlapping_secrets_become_one_mark() -> None:
    """A short secret that starts a longer one does not leave a piece of the longer one."""
    target = _Target(_TENANT_A, uuid4())
    remember_target_secrets(target, {"password": "abc", "token": "c-made-up-token"})

    assert scrub_target_secrets("x abc-made-up-token y", target) == f"x {ACTIVE_SECRET_MARK} y"


def test_a_secret_that_looks_like_the_mark_does_not_break_it() -> None:
    target = _Target(_TENANT_A, uuid4())
    remember_target_secrets(target, {"password": "REDACTED", "token": "target"})

    out = scrub_target_secrets("REDACTED target", target)

    assert out == f"{ACTIVE_SECRET_MARK} {ACTIVE_SECRET_MARK}"


def test_an_operation_result_from_a_connector_is_scrubbed() -> None:
    target = _Target(_TENANT_A, uuid4())
    remember_target_secrets(target, {"password": "Made-Up-Pass-1"})
    audit_id = uuid4()
    result = OperationResult(
        op_id="x.read",
        status="ok",
        result={"Made-Up-Pass-1": ["Made-Up-Pass-1"]},
        error=None,
        extras={"note": "Made-Up-Pass-1"},
        duration_ms=1.0,
        audit_id=audit_id,
        delivery="complete",
    )

    out = scrub_target_secrets([result], target)[0]

    assert isinstance(out, OperationResult)
    assert "Made-Up-Pass-1" not in out.model_dump_json()
    assert (out.status, out.op_id, out.audit_id, out.delivery) == (
        "ok",
        "x.read",
        audit_id,
        "complete",
    )


@pytest.mark.parametrize(
    "fields",
    [
        {"username": "svc-made-up", "host": "lab.example.test"},
        {"password": ""},
        {"password": None},
        {"password": 12345678},
        {"password": "   "},
        {"password": "\n"},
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


def test_only_the_last_reads_of_a_target_are_kept() -> None:
    target = _Target(_TENANT_A, uuid4())
    for n in range(MAX_READS_PER_TARGET + 1):
        remember_target_secrets(target, {"password": f"Made-Up-Pass-{n}"})

    assert scrub_target_secrets("Made-Up-Pass-0", target) == "Made-Up-Pass-0"
    last = f"Made-Up-Pass-{MAX_READS_PER_TARGET}"
    assert scrub_target_secrets(last, target) == ACTIVE_SECRET_MARK


def test_the_same_read_again_does_not_push_out_an_older_one() -> None:
    target = _Target(_TENANT_A, uuid4())
    remember_target_secrets(target, {"password": "Made-Up-Old-1"})
    for _ in range(MAX_READS_PER_TARGET + 1):
        remember_target_secrets(target, {"password": "Made-Up-New-2"})

    assert scrub_target_secrets("Made-Up-Old-1", target) == ACTIVE_SECRET_MARK


def test_the_target_used_longest_ago_is_dropped_first(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(active_secrets, "MAX_TARGETS", 2)
    first, second, third = (_Target(_TENANT_A, uuid4()) for _ in range(3))
    remember_target_secrets(first, {"password": "Made-Up-Pass-1"})
    remember_target_secrets(second, {"password": "Made-Up-Pass-2"})
    # A scrub counts as a use: the first target is now the newest.
    scrub_target_secrets("x", first)
    remember_target_secrets(third, {"password": "Made-Up-Pass-3"})

    assert scrub_target_secrets("Made-Up-Pass-1", first) == ACTIVE_SECRET_MARK
    assert scrub_target_secrets("Made-Up-Pass-2", second) == "Made-Up-Pass-2"
    assert scrub_target_secrets("Made-Up-Pass-3", third) == ACTIVE_SECRET_MARK


def test_forget_drops_only_that_target() -> None:
    gone, other = _Target(_TENANT_A, uuid4()), _Target(_TENANT_A, uuid4())
    remember_target_secrets(gone, {"password": "Made-Up-Pass-1"})
    remember_target_secrets(other, {"password": "Made-Up-Pass-1"})

    forget_target_secrets(gone)
    forget_target_secrets(None)

    assert scrub_target_secrets("Made-Up-Pass-1", gone) == "Made-Up-Pass-1"
    assert scrub_target_secrets("Made-Up-Pass-1", other) == ACTIVE_SECRET_MARK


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
