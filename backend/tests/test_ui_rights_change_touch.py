# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""With the touch required, every change of rights needs a passkey touch in the console (#6220).

A request with the rights-change mark is approved only after a good touch
that names it, at every risk level, also ``safe`` and ``caution``. The
rule that only an admin approves a change of rights stays. With
``observe`` a ``caution`` change of rights shows no touch card, as before.

The harness is the one of ``test_ui_approvals_touch.py``: a fake Keycloak
and a console session.
"""

from __future__ import annotations

import asyncio
import uuid

import pytest

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.settings import get_settings
from tests.test_ui_approvals import _operator
from tests.test_ui_approvals_touch import (
    _APPROVED,
    _PENDING,
    _REVIEWER_SUB,
    _TENANT_A,
    _approve_without_a_passkey,
    _bff_env,
    _challenges,
    _console_admin,
    _decision_approval_auth,
    _modal,
    _request_status,
    _Touch,
    console_app_guard,
)

__all__ = ["_bff_env", "console_app_guard"]


def _switch(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", value)
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _required(_bff_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    _switch(monkeypatch, "required")


def _mark_rights_change(rid: uuid.UUID) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = await session.get(ApprovalRequest, rid)
            assert row is not None
            row.rights_change = True

    asyncio.run(_do())


def _rights_change(level: str) -> _Touch:
    """A change of rights at *level*, by another person, for an admin in the console."""
    touch = _Touch(level=level)
    _mark_rights_change(touch.rid)
    touch.operator = _console_admin()
    return touch


@pytest.mark.parametrize("level", ["safe", "caution"])
def test_the_window_of_a_low_level_change_of_rights_sends_to_the_touch_card(level: str) -> None:
    touch = _rights_change(level)

    html = _modal(touch)

    assert "You will confirm with your passkey" in html
    assert f'hx-post="/ui/approvals/{touch.rid}/touch"' in html
    assert f'hx-post="/ui/approvals/{touch.rid}/approve"' not in html


def test_a_good_touch_approves_a_caution_change_of_rights_and_is_recorded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _rights_change("caution")
    challenge = touch.begin(reason="new admin for the team")

    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))

    assert response.status_code == 302, response.text
    assert _request_status(touch.rid) == _APPROVED
    auth = _decision_approval_auth(touch.rid)
    assert isinstance(auth, dict)
    assert auth["method"] == "passkey_touch"
    assert auth["binding"]["request_ids"] == [str(touch.rid)]
    assert auth["binding"]["hash"] == challenge.binding_hash


def test_a_failed_touch_approves_no_change_of_rights(monkeypatch: pytest.MonkeyPatch) -> None:
    touch = _rights_change("caution")
    challenge = touch.begin()

    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge, acr="1")))

    assert response.status_code == 401, response.text
    assert _request_status(touch.rid) == _PENDING
    assert all(row.used_at is None for row in _challenges())


def test_the_plain_approve_route_refuses_a_caution_change_of_rights() -> None:
    touch = _rights_change("caution")

    response = _approve_without_a_passkey(touch)

    assert "This approval needs your passkey." in response.text
    assert _request_status(touch.rid) == _PENDING


def test_only_an_admin_approves_a_change_of_rights_also_with_a_touch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The touch does not replace the admin rule: an operator's good touch approves nothing."""
    touch = _rights_change("dangerous")
    touch.operator = _operator(
        tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=TenantRole.OPERATOR
    ).model_copy(update={"web_session": True})

    html = _modal(touch)

    assert f'hx-post="/ui/approvals/{touch.rid}/touch"' not in html
    assert _request_status(touch.rid) == _PENDING


def test_with_observe_a_caution_change_of_rights_shows_no_touch_card(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _switch(monkeypatch, "observe")
    touch = _rights_change("caution")

    html = _modal(touch)

    assert "passkey" not in html
    assert f'hx-post="/ui/approvals/{touch.rid}/approve"' in html
    assert _challenges() == []
