# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The console page of a touch link from the command line (#6217).

``GET /ui/approvals/{id}/touch?challenge=<id>`` shows the touch card of a
challenge that ``POST /api/v1/approvals/{id}/touch-link`` made: the same
match code, open on the page, with a field for the reason. Opening it
starts nothing. Only the person who made the link sees the card, and only
while the challenge can be used. Everyone else, and every challenge that
cannot be used, gets the result page.

The harness is the one of ``test_ui_approvals_touch.py``.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalPresenceChallenge
from meho_backplane.operations.approval_presence import start_touch, touch_link_page
from meho_backplane.settings import get_settings
from tests.test_ui_approvals_touch import (
    _AUTHORIZATION_ENDPOINT,
    _PENDING,
    _bff_env,
    _challenges,
    _request_status,
    _run,
    _set_challenge,
    _Touch,
    console_app_guard,
)

__all__ = ["_bff_env", "console_app_guard"]


@pytest.fixture(autouse=True)
def _required(_bff_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "required")
    get_settings.cache_clear()


def _link(touch: _Touch) -> ApprovalPresenceChallenge:
    """The challenge the touch-link route makes for the person of *touch*."""

    async def _do() -> ApprovalPresenceChallenge:
        async with get_sessionmaker()() as session:
            challenge = await start_touch(
                session,
                operator=touch.operator,
                request_ids=[touch.rid],
                channel="cli_link",
                session_kind="cli",
            )
            await session.commit()
            return challenge

    challenge: ApprovalPresenceChallenge = _run(_do())
    return challenge


def _open(touch: _Touch, path: str) -> Any:
    with touch.signed_in():
        return touch.client.get(path)


def test_the_link_shows_the_card_with_the_same_code() -> None:
    touch = _Touch(level="destructive")
    challenge = _link(touch)

    response = _open(touch, touch_link_page(touch.rid, challenge.id))

    assert response.status_code == 200, response.text
    assert 'data-testid="approval-touch-link"' in response.text
    assert challenge.match_code in response.text
    assert f'value="{challenge.id}"' in response.text
    assert 'data-testid="approval-touch-reason"' in response.text
    assert "<dialog" in response.text and " open>" in response.text
    # No approve without the passkey, and opening the page made no new challenge.
    assert 'data-action="approve-without-touch"' not in response.text
    assert [row.id for row in _challenges()] == [challenge.id]
    assert _request_status(touch.rid) == _PENDING


def test_touch_to_approve_from_the_link_page_goes_to_keycloak() -> None:
    touch = _Touch()
    challenge = _link(touch)
    assert _open(touch, touch_link_page(touch.rid, challenge.id)).status_code == 200

    started = touch.start(challenge.id, reason="typed on the phone")

    assert started.status_code == 204, started.text
    assert started.headers["HX-Redirect"].startswith(_AUTHORIZATION_ENDPOINT)
    assert touch.query["nonce"] == [challenge.binding_hash]


@pytest.mark.parametrize(
    "change",
    [
        {"approver_sub": "someone-else"},
        {"tenant_id": uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")},
        {"used_at": datetime.now(UTC)},
        {"expires_at": datetime.now(UTC) - timedelta(seconds=1)},
        {"request_ids": [str(uuid.uuid4())]},
    ],
    ids=["other-person", "other-tenant", "used", "ended", "other-request"],
)
def test_a_link_that_cannot_be_used_shows_the_result_page(change: dict[str, Any]) -> None:
    touch = _Touch()
    challenge = _link(touch)
    _set_challenge(challenge.id, **change)

    response = _open(touch, touch_link_page(touch.rid, challenge.id))

    assert response.status_code == 200, response.text
    assert 'data-testid="approval-touch-result"' in response.text
    assert challenge.match_code not in response.text
    assert 'data-action="touch-to-approve"' not in response.text


def test_an_unknown_or_bad_challenge_shows_the_result_page() -> None:
    touch = _Touch()

    unknown = _open(touch, touch_link_page(touch.rid, uuid.uuid4()))
    bad = _open(touch, f"/ui/approvals/{touch.rid}/touch?challenge=not-a-uuid")

    assert unknown.status_code == 200, unknown.text
    assert 'data-testid="approval-touch-result"' in unknown.text
    assert bad.status_code == 422


def test_with_the_switch_off_the_link_shows_the_result_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = _link(touch)
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "off")
    get_settings.cache_clear()

    response = _open(touch, touch_link_page(touch.rid, challenge.id))

    assert 'data-testid="approval-touch-result"' in response.text
    assert challenge.match_code not in response.text
