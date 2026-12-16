# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""With ``APPROVAL_PRESENCE_TOUCH=required``, only a passkey touch approves in the console (#6216).

A console approve of a ``dangerous`` or ``destructive`` request runs only
after a good touch that names the request. The decision row records the
touch as the proof: method ``passkey_touch``, what Keycloak said
(``presence``) and which requests the touch names (``binding``). A failed
touch approves nothing. The plain approve route and the in-order list
refuse such a request without a touch. The touch card offers no approve
without a passkey. ``safe`` and ``caution`` requests, and every reject,
keep today's check.

The harness is the one of ``test_ui_approvals_touch.py``: a fake Keycloak
and a console session.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from meho_backplane.settings import get_settings
from meho_backplane.ui.routes.approvals.touch_result import TOUCH_NOT_APPROVED_TEXT
from tests.test_ui_approvals_touch import (
    _APPROVED,
    _PENDING,
    _approve_without_a_passkey,
    _bff_env,
    _challenges,
    _decision_approval_auth,
    _request_status,
    _set_challenge,
    _Touch,
    console_app_guard,
)

__all__ = ["_bff_env", "console_app_guard"]


@pytest.fixture(autouse=True)
def _required(_bff_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "required")
    get_settings.cache_clear()


@pytest.mark.parametrize("level", ["dangerous", "destructive"])
def test_a_good_touch_approves_and_the_row_records_the_touch(
    monkeypatch: pytest.MonkeyPatch, level: str
) -> None:
    touch = _Touch(level=level)
    challenge = touch.begin(reason="window agreed")

    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))

    assert response.status_code == 302, response.text
    assert _request_status(touch.rid) == _APPROVED
    touch.resume.assert_awaited_once()
    auth = _decision_approval_auth(touch.rid)
    assert isinstance(auth, dict)
    assert auth["channel"] == "web"
    assert auth["method"] == "passkey_touch"
    assert auth["presence"]["acr"] == "meho-touch"
    assert auth["presence"]["amr"] == ["hwk"]
    assert isinstance(auth["presence"]["auth_time"], int)
    assert auth["binding"]["request_ids"] == [str(touch.rid)]
    assert auth["binding"]["challenge_id"] == str(challenge.id)
    assert auth["binding"]["hash"] == challenge.binding_hash
    assert "presence_observe" not in auth
    (row,) = _challenges()
    assert row.used_at is not None


@pytest.mark.parametrize(
    "changes",
    [
        {"acr": "1"},
        {"amr": ["pwd"]},
        {"nonce": "f" * 64},
        {"sub": "someone-else"},
    ],
    ids=["password-level", "no-passkey-in-amr", "touch-for-another-approval", "other-person"],
)
def test_a_failed_touch_approves_nothing(
    monkeypatch: pytest.MonkeyPatch, changes: dict[str, object]
) -> None:
    touch = _Touch()
    challenge = touch.begin()

    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge, **changes)))

    assert response.status_code == 401, response.text
    assert TOUCH_NOT_APPROVED_TEXT in response.text
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()
    # The challenge is not used up by a failed touch: a new click makes a new one.
    assert all(row.used_at is None for row in _challenges())


def test_keycloak_refusing_the_touch_approves_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    touch = _Touch()
    touch.begin()
    state = touch.query["state"][0]

    response = touch.callback(
        monkeypatch, touch.answer(None), query=f"error=access_denied&state={state}"
    )

    assert response.status_code == 401, response.text
    assert _request_status(touch.rid) == _PENDING


def test_a_touch_that_took_too_long_says_so_and_approves_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A touch that ends after the challenge lifetime is refused with a clear sentence."""
    touch = _Touch()
    challenge = touch.begin()
    # The person touched in time for Keycloak, but the challenge ended before the way back.
    _set_challenge(challenge.id, expires_at=datetime.now(UTC) - timedelta(seconds=1))

    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))

    assert response.status_code == 401, response.text
    assert "The passkey touch took too long." in response.text
    assert _request_status(touch.rid) == _PENDING


@pytest.mark.parametrize("level", ["dangerous", "destructive"])
def test_the_plain_approve_route_refuses_without_a_touch(level: str) -> None:
    """A forged post of the old "Approve without a passkey" form approves nothing."""
    touch = _Touch(level=level)

    response = _approve_without_a_passkey(touch)

    assert "This approval needs your passkey." in response.text
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()
    with pytest.raises(AssertionError, match=r"no approval\.decision audit row"):
        _decision_approval_auth(touch.rid)


def test_the_touch_card_offers_no_approve_without_a_passkey() -> None:
    touch = _Touch()

    card = touch.card(reason="checked")

    assert card.status_code == 200, card.text
    assert 'data-testid="approval-touch-card"' in card.text
    assert 'data-action="approve-without-touch"' not in card.text
    assert "If you cancel on the sign-in page, MEHO does not approve." in card.text
    assert "This approval needs one." in card.text


@pytest.mark.parametrize("level", ["safe", "caution"])
def test_a_lower_level_is_approved_in_the_console_as_today(level: str) -> None:
    touch = _Touch(level=level)

    response = _approve_without_a_passkey(touch)

    assert response.status_code == 200, response.text
    assert _request_status(touch.rid) == _APPROVED
    auth = _decision_approval_auth(touch.rid)
    assert isinstance(auth, dict)
    assert auth["method"] == "session"


@pytest.mark.parametrize("method", ["passkey_touch", "session", "fresh_sign_in"])
def test_approval_method_gives_the_sign_in_of_the_proof(method: str) -> None:
    from meho_backplane.auth.approval_sign_in import ApprovalAuth, approval_method

    proof = ApprovalAuth(channel="web", method=method, auth_time=0)  # type: ignore[arg-type]
    assert approval_method(proof) == method


def test_approval_method_without_a_proof_is_none() -> None:
    from meho_backplane.auth.approval_sign_in import approval_method

    assert approval_method(None) is None
