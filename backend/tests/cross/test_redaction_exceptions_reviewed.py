# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every way an operation steps around the secret hiding is on a reviewed list.

The dispatcher hides each value under a secret-shaped field name in every
answer, and a ``credential_read`` operation waits for a person's approval.
A connector can step around both, in code:

* :func:`~meho_backplane.operations.register_plain_fields` shows a field with
  a secret-shaped name in full (``password_last_set`` is a date);
* :func:`~meho_backplane.op_classes.declare_no_secret_value` lets a
  credential read run at once as a safe read, with no approval (it returns
  key names only, or only "same" or "different").

A mistake in either one sends a secret straight to an agent, with no person
in between. This test loads every connector of the tree and compares what
they declare with :data:`REVIEWED_PLAIN_FIELDS` and
:data:`REVIEWED_NO_SECRET_VALUE`. A new declaration, or a new field on an
old one, fails the test until someone checks it and adds it with a reason.
A list entry that no connector declares any more fails too.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Final

import pytest

from meho_backplane import op_classes
from meho_backplane.connectors.registry import _eager_import_connectors
from meho_backplane.operations import _secret_values, register_plain_fields
from meho_backplane.settings import get_settings

#: Fields shown in full although their name looks like a secret, per operation.
REVIEWED_PLAIN_FIELDS: Final[dict[str, tuple[frozenset[str], str]]] = {
    "k8s.deployment.info": (
        frozenset({"image_pull_secrets"}),
        "The names of the pull secrets, not their content.",
    ),
    "k8s.pod.info": (
        frozenset({"image_pull_secrets"}),
        "The names of the pull secrets, not their content.",
    ),
    "msad.domain.machine-account-quota.set": (
        frozenset({"password_policy"}),
        "The domain's password rules (lengths, ages, lockout), not a password.",
    ),
    "msad.domain.password-policy.set": (
        frozenset({"password_policy"}),
        "The domain's password rules (lengths, ages, lockout), not a password.",
    ),
    "msad.domain.settings": (
        frozenset({"password_policy"}),
        "The domain's password rules (lengths, ages, lockout), not a password.",
    ),
    "msad.user.password-expiry": (
        frozenset({"password_age_days", "password_last_set"}),
        "A number of days and a date.",
    ),
    "msad.user.set-password": (
        frozenset({"password_last_set"}),
        "A date.",
    ),
    "rke2.posture.show": (
        frozenset({"token"}),
        "The mode and owner of the token file, not the token.",
    ),
    "secret.handoff.export": (
        frozenset({"handoff_token"}),
        "A one-time handoff that fetches the value once; no stored copy keeps it.",
    ),
    "vault.auth.approle.generate_secret_id": (
        frozenset({"secret_id_accessor", "secret_id_ttl"}),
        "The accessor names the SecretID but cannot log in; the TTL is seconds.",
    ),
    "vault.auth.approle.read": (
        frozenset({"secret_id_bound_cidrs", "secret_id_num_uses", "secret_id_ttl"}),
        "Settings of the role: address ranges, a count and seconds.",
    ),
    "winsrv.localuser.list": (
        frozenset({"PasswordExpires", "PasswordLastSet"}),
        "Two dates.",
    ),
}

#: Credential reads that run at once as safe reads, and why no secret leaves them.
REVIEWED_NO_SECRET_VALUE: Final[dict[str, str]] = {
    "bind9.config.show": "The redaction replaces every key secret in the config text.",
    "k8s.secret.compare_to_ref": "Reads the values inside MEHO and returns only same or different.",
}


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def plain_field_problems(
    declared: Mapping[str, frozenset[str]],
    reviewed: Mapping[str, tuple[frozenset[str], str]] = REVIEWED_PLAIN_FIELDS,
) -> list[str]:
    """One plain sentence per plain-field declaration that differs from the list."""
    problems: list[str] = []
    for op_id in sorted(set(declared) | set(reviewed)):
        fields = declared.get(op_id, frozenset())
        listed = reviewed[op_id][0] if op_id in reviewed else frozenset()
        for name in sorted(fields - listed):
            problems.append(
                f"{op_id}: the field {name!r} is shown in full, but nobody checked it. "
                "Check that it never holds a secret, then add it to REVIEWED_PLAIN_FIELDS."
            )
        for name in sorted(listed - fields):
            problems.append(
                f"{op_id}: the field {name!r} is on REVIEWED_PLAIN_FIELDS, but no "
                "connector declares it. Take it off the list."
            )
    return problems


def no_secret_value_problems(
    declared: frozenset[str] | set[str],
    reviewed: Mapping[str, str] = REVIEWED_NO_SECRET_VALUE,
) -> list[str]:
    """One plain sentence per no-secret mark that differs from the list."""
    problems = [
        f"{op_id}: the credential read runs at once without approval, but nobody "
        "checked it. Check that its answer holds no secret, then add it to "
        "REVIEWED_NO_SECRET_VALUE."
        for op_id in sorted(set(declared) - set(reviewed))
    ]
    problems += [
        f"{op_id}: on REVIEWED_NO_SECRET_VALUE, but no connector marks it. Take it off the list."
        for op_id in sorted(set(reviewed) - set(declared))
    ]
    return problems


@pytest.fixture(scope="module")
def _connectors_loaded() -> None:
    _eager_import_connectors()


def _declared_plain_fields() -> dict[str, frozenset[str]]:
    return {op_id: fields for op_id, fields in _secret_values._PLAIN_FIELDS.items() if fields}


# --- The connectors of the tree ----------------------------------------------


@pytest.mark.usefixtures("_connectors_loaded")
def test_every_plain_field_is_reviewed() -> None:
    assert plain_field_problems(_declared_plain_fields()) == []


@pytest.mark.usefixtures("_connectors_loaded")
def test_every_no_secret_value_mark_is_reviewed() -> None:
    assert no_secret_value_problems(set(op_classes._NO_SECRET_VALUE)) == []


@pytest.mark.usefixtures("_connectors_loaded")
def test_the_check_sees_the_declarations_of_the_tree() -> None:
    """Not empty: the connectors were loaded and their declarations read."""
    assert "rke2.posture.show" in _declared_plain_fields()
    assert "k8s.secret.compare_to_ref" in op_classes._NO_SECRET_VALUE


@pytest.mark.parametrize("op_id", sorted(REVIEWED_PLAIN_FIELDS))
def test_each_reviewed_entry_has_a_reason(op_id: str) -> None:
    fields, reason = REVIEWED_PLAIN_FIELDS[op_id]
    assert fields and reason.strip()


# --- The test fails on a declaration nobody checked --------------------------


@pytest.mark.usefixtures("_connectors_loaded")
def test_a_new_plain_field_on_a_safe_read_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """A dummy safe read that shows ``password`` in full is caught."""
    monkeypatch.setitem(_secret_values._PLAIN_FIELDS, "dummy.user.show", frozenset())
    register_plain_fields("dummy.user.show", ("password",))
    problems = plain_field_problems(_declared_plain_fields())
    assert problems == [
        "dummy.user.show: the field 'password' is shown in full, but nobody checked it. "
        "Check that it never holds a secret, then add it to REVIEWED_PLAIN_FIELDS."
    ]


@pytest.mark.usefixtures("_connectors_loaded")
def test_a_new_field_on_a_reviewed_operation_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """Adding ``token_value`` next to a reviewed field is caught too."""
    monkeypatch.setitem(
        _secret_values._PLAIN_FIELDS, "rke2.posture.show", frozenset({"token", "token_value"})
    )
    problems = plain_field_problems(_declared_plain_fields())
    assert [p.split(" is ")[0] for p in problems] == ["rke2.posture.show: the field 'token_value'"]


def test_a_reviewed_field_nobody_declares_fails() -> None:
    problems = plain_field_problems({}, {"gone.op": (frozenset({"token"}), "reason")})
    assert problems == [
        "gone.op: the field 'token' is on REVIEWED_PLAIN_FIELDS, but no connector "
        "declares it. Take it off the list."
    ]


def test_a_new_no_secret_value_mark_fails() -> None:
    """A dummy credential read marked to run at once is caught."""
    problems = no_secret_value_problems({*REVIEWED_NO_SECRET_VALUE, "dummy.secret.read"})
    assert len(problems) == 1
    assert problems[0].startswith("dummy.secret.read: the credential read runs at once")


def test_a_stale_no_secret_value_entry_fails() -> None:
    problems = no_secret_value_problems(set(), {"gone.read": "reason"})
    assert problems == [
        "gone.read: on REVIEWED_NO_SECRET_VALUE, but no connector marks it. Take it off the list."
    ]


@pytest.mark.parametrize("declared", [{}, {"empty.op": frozenset()}])
def test_no_declaration_gives_no_problem(declared: dict[str, frozenset[str]]) -> None:
    assert plain_field_problems(declared, {}) == []
    assert no_secret_value_problems(set(), {}) == []
