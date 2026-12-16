# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The proofs of an approve, and the console's second sign-in client.

* A console approve takes the session's own sign-in
  (:func:`~meho_backplane.auth.approval_sign_in.session_auth`): the proof
  records ``channel: web`` and the method ``session``, whatever the age
  and the ``acr`` of the sign-in.
* An approve on the command line or REST needs a person's token of the
  approval client and nothing more
  (:func:`~meho_backplane.auth.approval_sign_in.approval_sign_in_auth`).
* The removal of a person's own block still needs a fresh approval
  sign-in
  (:func:`~meho_backplane.auth.approval_sign_in.check_fresh_approval_sign_in`).
* :func:`~meho_backplane.auth.web_approval_sign_in.is_web_approval_sign_in`
  tells a token of the console's second sign-in client from every other.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterator

import pytest
from fastapi import HTTPException

from meho_backplane.auth.approval_sign_in import (
    approval_sign_in_auth,
    check_fresh_approval_sign_in,
    session_auth,
)
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.web_approval_sign_in import is_web_approval_sign_in
from meho_backplane.settings import Settings, get_settings

_TENANT = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_SUB = "op-42"
_TWO_HOURS = 2 * 3600


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    for name in (
        "PER_ACTION_SIGN_IN_MAX_AGE_SECONDS",
        "KEYCLOAK_CLI_APPROVE_CLIENT_ID",
        "UI_KEYCLOAK_APPROVE_CLIENT_ID",
        "APPROVAL_ONE_TIME_CODE_ACR_VALUES",
    ):
        monkeypatch.delenv(name, raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _settings(**overrides: object) -> Settings:
    return get_settings().model_copy(update=overrides)


def _person(
    *,
    azp: str | None = "meho-web",
    acr: str | None = "1",
    age: int | None = 10,
    kind: PrincipalKind = PrincipalKind.USER,
) -> Operator:
    return Operator(
        sub=_SUB,
        raw_jwt="header.payload.signature",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=kind,
        azp=azp,
        acr=acr,
        auth_time=None if age is None else int(time.time()) - age,
        sid="kc-sid-1",
    )


# ---------------------------------------------------------------------------
# The console: the session's own sign-in
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("acr", ["1", "0", None, "meho-approve"])
def test_a_console_session_two_hours_old_is_the_proof_of_an_approve(acr: str | None) -> None:
    person = _person(acr=acr, age=_TWO_HOURS)

    proof = session_auth(person)

    assert proof.audit_payload(_SUB) == {
        "channel": "web",
        "method": "session",
        "auth_time": person.auth_time,
        "acr": acr,
        "sign_in_key": proof.sign_in_key(_SUB),
    }
    # The session id itself is not stored, only a hash of the sign-in.
    assert "kc-sid-1" not in str(proof.audit_payload(_SUB))


def test_a_console_session_without_a_sign_in_time_records_zero() -> None:
    assert session_auth(_person(age=None)).auth_time == 0


# ---------------------------------------------------------------------------
# The command line and REST: a person's token of the approval client
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("acr", ["1", "0", None])
@pytest.mark.parametrize("age", [5, _TWO_HOURS, None])
def test_an_approval_client_token_approves_whatever_its_age_and_acr(
    acr: str | None, age: int | None
) -> None:
    person = _person(azp="meho-cli-approve", acr=acr, age=age)

    proof = approval_sign_in_auth(person, _settings())

    assert (proof.channel, proof.method) == ("rest", "approval_sign_in")
    assert proof.auth_time == (person.auth_time or 0)
    assert "level_in_force" not in proof.audit_payload(_SUB)


@pytest.mark.parametrize("azp", ["meho-cli", "meho-mcp", "meho-web", "meho-web-approve", None])
def test_any_other_token_gets_the_401_with_the_challenge(azp: str | None) -> None:
    with pytest.raises(HTTPException) as refused:
        approval_sign_in_auth(_person(azp=azp, age=1), _settings())

    assert refused.value.status_code == 401
    assert str(refused.value.detail).startswith("approval_sign_in_required: ")
    assert refused.value.headers == {
        "WWW-Authenticate": 'Bearer error="insufficient_user_authentication", max_age=300'
    }


@pytest.mark.parametrize("kind", [PrincipalKind.AGENT, PrincipalKind.SERVICE])
def test_a_machine_login_with_the_approval_client_is_not_an_approval_sign_in(
    kind: PrincipalKind,
) -> None:
    with pytest.raises(HTTPException) as refused:
        approval_sign_in_auth(_person(azp="meho-cli-approve", kind=kind), _settings())

    assert refused.value.status_code == 401


def test_an_empty_approval_client_setting_means_no_token_approves() -> None:
    settings = _settings(keycloak_cli_approve_client_id="")
    with pytest.raises(HTTPException):
        approval_sign_in_auth(_person(azp=""), settings)


def test_a_one_time_code_acr_is_recorded_when_the_setting_names_it() -> None:
    settings = _settings(approval_one_time_code_acr_values=("otp-step",))
    person = _person(azp="meho-cli-approve", acr="otp-step", age=_TWO_HOURS)

    assert approval_sign_in_auth(person, settings).method == "one_time_code"


# ---------------------------------------------------------------------------
# The removal of a person's own block: a fresh approval sign-in
# ---------------------------------------------------------------------------


def test_a_fresh_approval_sign_in_is_the_proof_of_an_own_unblock() -> None:
    person = _person(azp="meho-cli-approve", age=299)

    proof = check_fresh_approval_sign_in(person, _settings(), remediation="sign in again")

    assert (proof.channel, proof.method, proof.auth_time) == (
        "rest",
        "fresh_sign_in",
        person.auth_time,
    )


@pytest.mark.parametrize(
    "person",
    [
        _person(azp="meho-cli-approve", age=301),
        _person(azp="meho-cli-approve", age=None),
        _person(azp="meho-cli-approve", acr="0"),
        _person(azp="meho-cli-approve", acr=None),
        _person(azp="meho-cli"),
        _person(azp="meho-cli-approve", kind=PrincipalKind.AGENT),
    ],
    ids=["too-old", "no-sign-in-time", "acr-0", "no-acr", "login-token", "agent"],
)
def test_an_own_unblock_refuses_a_sign_in_that_is_not_a_fresh_approval_sign_in(
    person: Operator,
) -> None:
    with pytest.raises(HTTPException) as refused:
        check_fresh_approval_sign_in(person, _settings(), remediation="sign in again")

    assert refused.value.status_code == 401
    assert refused.value.detail == "fresh_sign_in_required: sign in again"
    assert refused.value.headers == {
        "WWW-Authenticate": 'Bearer error="insufficient_user_authentication", max_age=300'
    }


def test_the_own_unblock_limit_follows_the_per_action_setting() -> None:
    settings = _settings(per_action_sign_in_max_age_seconds=60)
    person = _person(azp="meho-cli-approve", age=120)

    with pytest.raises(HTTPException) as refused:
        check_fresh_approval_sign_in(person, settings, remediation="sign in again")

    assert refused.value.headers == {
        "WWW-Authenticate": 'Bearer error="insufficient_user_authentication", max_age=60'
    }
    assert check_fresh_approval_sign_in(
        _person(azp="meho-cli-approve", age=30), settings, remediation="sign in again"
    )


# ---------------------------------------------------------------------------
# The console's second sign-in client
# ---------------------------------------------------------------------------


def test_a_person_with_the_console_approval_client_is_a_console_approval_sign_in() -> None:
    assert is_web_approval_sign_in(_person(azp="meho-web-approve"), _settings())


@pytest.mark.parametrize(
    "person",
    [
        _person(azp="meho-web"),
        _person(azp="meho-cli-approve"),
        _person(azp=None),
        _person(azp="meho-web-approve", kind=PrincipalKind.AGENT),
    ],
    ids=["console-login", "command-line-approval-client", "no-azp", "agent"],
)
def test_every_other_token_is_not_a_console_approval_sign_in(person: Operator) -> None:
    assert not is_web_approval_sign_in(person, _settings())


def test_an_empty_client_setting_means_no_token_is_a_console_approval_sign_in() -> None:
    settings = _settings(ui_keycloak_approve_client_id="")
    assert not is_web_approval_sign_in(_person(azp="meho-web-approve"), settings)
    assert not is_web_approval_sign_in(_person(azp=""), settings)
