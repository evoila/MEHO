# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A passkey touch that could not start is kept in the database (#7979).

When the console cannot send a person to Keycloak for the passkey touch,
MEHO keeps the failed start in the table
``approval_presence_failed_start``. The audit row of an approve without a
passkey then names the failed start and its reason, also after a restart
of MEHO, in the approval window and in the in-order run of a change
ticket. The stored row holds no token, no code of the sign-in and no
cookie. A request that no longer waits keeps no row. With
``APPROVAL_PRESENCE_TOUCH=off`` nothing is written, nothing is read and
the clean-up does not touch the table.
"""

from __future__ import annotations

import importlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError

from meho_backplane.auth.approval_sign_in import ApprovalAuth
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import (
    APPROVAL_PRESENCE_NOT_STARTED_REASONS,
    ApprovalPresenceFailedStart,
    ApprovalRequest,
    ApprovalRequestStatus,
)
from meho_backplane.operations.approval_presence import delete_unused_challenges
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.routes import SESSION_COOKIE_NAME
from meho_backplane.ui.auth.verifier_store import reset_verifier_store_for_testing
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME
from meho_backplane.ui.routes.approvals import touch_attempts
from meho_backplane.ui.routes.approvals.touch_attempts import (
    NOT_STARTED_NOT_CONFIGURED,
    NOT_STARTED_NOT_COUNTED,
    NOT_STARTED_RATE_LIMITED,
    NOT_STARTED_UNAVAILABLE,
    failed_start_note,
    forget_failed_start,
    note_failed_start,
)
from tests._console_app import build_console_app, console_app_guard
from tests.test_ui_approvals import (
    _REVIEWER_SUB,
    _TENANT_A,
    _TENANT_B,
    _bff_env,
    _csrf_token,
    _operator,
    _request_status,
    _seed_session_sync,
    _seed_tenant,
)
from tests.test_ui_approvals_in_order import _REF, _fake_resume, _post, _set_work_ref
from tests.test_ui_approvals_touch import (
    _approve_without_a_passkey,
    _challenges,
    _client,
    _failed_start,
    _observe,
    _run,
    _seed_touch_request,
    _switch_off,
    _Touch,
)

__all__ = ["_bff_env", "_observe", "console_app_guard"]

_APPROVED = ApprovalRequestStatus.APPROVED.value
_PENDING = ApprovalRequestStatus.PENDING.value
_COLUMNS = {
    "id",
    "tenant_id",
    "request_id",
    "session_mark",
    "challenge_id",
    "reason",
    "created_at",
}


def _rows(request_id: uuid.UUID | None = None) -> list[ApprovalPresenceFailedStart]:
    async def _do() -> list[ApprovalPresenceFailedStart]:
        query = select(ApprovalPresenceFailedStart)
        if request_id is not None:
            query = query.where(ApprovalPresenceFailedStart.request_id == request_id)
        async with get_sessionmaker()() as session:
            return list((await session.execute(query)).scalars())

    found: list[ApprovalPresenceFailedStart] = _run(_do())
    return found


def _note(request_id: uuid.UUID) -> None:
    """Keep a failed start of a new console session for *request_id*."""
    _run(
        note_failed_start(
            uuid.uuid4(),
            request_id,
            tenant_id=_TENANT_A,
            challenge_id=uuid.uuid4(),
            reason=NOT_STARTED_UNAVAILABLE,
        )
    )


def _set_request(request_id: uuid.UUID, **values: Any) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session:
            await session.execute(
                update(ApprovalRequest).where(ApprovalRequest.id == request_id).values(**values)
            )
            await session.commit()

    _run(_do())


def _restart(touch: _Touch) -> None:
    """Drop what the process holds in memory, as a restart of MEHO does.

    The module that keeps the failed starts is loaded again, the pending
    sign-in flows and the database connections are dropped, and the
    browser talks to a new app. The database and the cookies stay.
    """
    importlib.reload(touch_attempts)
    reset_verifier_store_for_testing()
    reset_engine_for_testing()
    get_settings.cache_clear()
    client = TestClient(build_console_app(), base_url="https://testserver", follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(touch.session_id))
    client.cookies.set(CSRF_COOKIE_NAME, touch.csrf)
    touch.client = client


def _auth() -> ApprovalAuth:
    return ApprovalAuth(channel="web", method="fresh_sign_in", auth_time=1_700_000_000)


def _step_result(
    session_id: uuid.UUID, request_id: uuid.UUID, tenant_id: uuid.UUID = _TENANT_A
) -> Any:
    """Run the step of an approve and commit; return ``presence_observe`` of the proof."""

    async def _do() -> Any:
        step = failed_start_note(session_id, request_id, tenant_id=tenant_id)
        assert step is not None
        async with get_sessionmaker()() as session:
            auth = await step(session, _auth())
            await session.commit()
        return auth.presence_observe

    return _run(_do())


# ---------------------------------------------------------------------------
# The audit row after a restart
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("without_client_secret", "reason"),
    [(False, NOT_STARTED_UNAVAILABLE), (True, NOT_STARTED_NOT_CONFIGURED)],
)
def test_a_failed_start_is_on_the_audit_row_after_a_restart(
    monkeypatch: pytest.MonkeyPatch, without_client_secret: bool, reason: str
) -> None:
    """The start fails, MEHO restarts, the person approves without a passkey."""
    touch = _Touch()
    if without_client_secret:
        monkeypatch.delenv("UI_KEYCLOAK_CLIENT_SECRET")
        get_settings.cache_clear()
    challenge_id = _failed_start(touch)

    _restart(touch)
    response = _approve_without_a_passkey(touch)

    assert response.status_code == 200, response.text
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {"result": reason, "challenge_id": str(challenge_id)}


def test_a_start_that_works_after_a_restart_drops_the_failed_one() -> None:
    touch = _Touch()
    _failed_start(touch)
    _restart(touch)
    assert touch.start(_challenges()[-1].id).status_code == 204
    assert _rows(touch.rid) == []
    assert _approve_without_a_passkey(touch).status_code == 200
    assert touch.recorded() is None


def test_after_a_restart_the_failed_start_still_belongs_to_its_console_session() -> None:
    touch = _Touch()
    _failed_start(touch)
    _restart(touch)
    other_session = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    touch.client = _client(other_session)
    touch.csrf = _csrf_token(other_session)
    assert _approve_without_a_passkey(touch).status_code == 200
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() is None


def test_an_in_order_approve_names_a_failed_start_of_the_approval_window() -> None:
    """The start fails in the approval window; the person approves the step on its ticket."""
    touch = _Touch()
    _set_work_ref(touch.rid, _REF)
    challenge_id = _failed_start(touch)
    _restart(touch)

    response = _post(touch.session_id, _fake_resume(set()), confirm_id=str(touch.rid))

    assert response.status_code == 200, response.text
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {
        "result": NOT_STARTED_UNAVAILABLE,
        "challenge_id": str(challenge_id),
    }
    assert _rows(touch.rid) == []


def test_an_in_order_approve_does_not_name_a_failed_start_of_another_session() -> None:
    touch = _Touch()
    _set_work_ref(touch.rid, _REF)
    _failed_start(touch)
    other_session = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)

    response = _post(other_session, _fake_resume(set()), confirm_id=str(touch.rid))

    assert response.status_code == 200, response.text
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() is None
    assert _rows(touch.rid) == []


# ---------------------------------------------------------------------------
# What the stored row holds
# ---------------------------------------------------------------------------


def test_the_stored_failed_start_holds_no_token_code_or_cookie() -> None:
    touch = _Touch()
    challenge_id = _failed_start(touch)
    # The card after the failed start made a second challenge.
    challenge, shown_again = _challenges()
    assert challenge.id == challenge_id

    async def _raw() -> list[dict[str, Any]]:
        async with get_sessionmaker()() as session:
            result = await session.execute(text("SELECT * FROM approval_presence_failed_start"))
            return [dict(row) for row in result.mappings()]

    (row,) = _run(_raw())
    assert set(row) == _COLUMNS
    assert row["reason"] == NOT_STARTED_UNAVAILABLE
    assert uuid.UUID(str(row["challenge_id"])) == challenge_id
    assert uuid.UUID(str(row["request_id"])) == touch.rid
    # The session is stored as a keyed hash: 64 hex characters.
    assert len(row["session_mark"]) == 64
    assert int(row["session_mark"], 16) >= 0

    stored = " ".join(str(value) for value in row.values()).lower()
    settings = get_settings()
    not_stored = {
        "the session cookie": str(touch.session_id),
        "the session cookie without dashes": touch.session_id.hex,
        "the CSRF token": touch.csrf,
        "the access token": "access-token-plaintext",
        "the refresh token": "refresh-token-plaintext",
        "the nonce of the sign-in": challenge.binding_hash,
        "the random bytes of the challenge": challenge.server_random,
        "the nonce of the next card": shown_again.binding_hash,
        "the client secret": settings.ui_keycloak_client_secret.get_secret_value(),
        "the session key of the server": settings.ui_session_encryption_key.get_secret_value(),
        "the reason the person typed": "window agreed",
    }
    for name, value in not_stored.items():
        assert value, name
        assert value.lower() not in stored, name


def test_the_database_refuses_a_reason_that_is_not_on_the_list() -> None:
    """Only the two fixed reasons can be stored: no free text reaches the column."""
    _seed_tenant(_TENANT_A, "tenant-a")
    request_id = _seed_touch_request()
    with pytest.raises(IntegrityError):
        _run(
            note_failed_start(
                uuid.uuid4(),
                request_id,
                tenant_id=_TENANT_A,
                challenge_id=None,
                reason="any other text",
            )
        )
    assert _rows() == []


def test_the_list_of_the_database_has_the_reasons_of_the_code() -> None:
    assert set(APPROVAL_PRESENCE_NOT_STARTED_REASONS) == {
        NOT_STARTED_UNAVAILABLE,
        NOT_STARTED_NOT_CONFIGURED,
        NOT_STARTED_NOT_COUNTED,
        NOT_STARTED_RATE_LIMITED,
    }


def test_a_second_failed_start_replaces_the_first() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    request_id = _seed_touch_request()
    session_id, first, second = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    for challenge_id, reason in (
        (first, NOT_STARTED_UNAVAILABLE),
        (second, NOT_STARTED_NOT_CONFIGURED),
    ):
        _run(
            note_failed_start(
                session_id,
                request_id,
                tenant_id=_TENANT_A,
                challenge_id=challenge_id,
                reason=reason,
            )
        )
    (row,) = _rows(request_id)
    assert row.challenge_id == second
    assert _step_result(session_id, request_id) == {
        "result": NOT_STARTED_NOT_CONFIGURED,
        "challenge_id": str(second),
    }


def test_a_failed_start_without_a_challenge_names_only_the_reason() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    request_id = _seed_touch_request()
    session_id = uuid.uuid4()
    _run(
        note_failed_start(
            session_id,
            request_id,
            tenant_id=_TENANT_A,
            challenge_id=None,
            reason=NOT_STARTED_UNAVAILABLE,
        )
    )
    assert _step_result(session_id, request_id) == {"result": NOT_STARTED_UNAVAILABLE}


def test_a_failed_start_of_another_tenant_is_not_read_and_not_deleted() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    request_id = _seed_touch_request()
    session_id = uuid.uuid4()
    _run(
        note_failed_start(
            session_id,
            request_id,
            tenant_id=_TENANT_B,
            challenge_id=uuid.uuid4(),
            reason=NOT_STARTED_UNAVAILABLE,
        )
    )
    assert _step_result(session_id, request_id, _TENANT_A) is None
    assert len(_rows(request_id)) == 1
    _run(forget_failed_start(session_id, request_id, tenant_id=_TENANT_A))
    assert len(_rows(request_id)) == 1


# ---------------------------------------------------------------------------
# When the row goes
# ---------------------------------------------------------------------------


def test_a_console_approve_deletes_every_failed_start_of_its_request() -> None:
    touch = _Touch()
    _failed_start(touch)
    other_request = _seed_touch_request()
    for request_id in (touch.rid, other_request):
        _note(request_id)
    assert len(_rows(touch.rid)) == 2

    assert _approve_without_a_passkey(touch).status_code == 200

    assert _request_status(touch.rid) == _APPROVED
    assert _rows(touch.rid) == []
    # The failed start of a request that still waits stays.
    assert len(_rows(other_request)) == 1


def test_a_refused_approve_keeps_the_failed_start_for_the_next_one() -> None:
    """An Operator may not approve a destructive request: nothing is saved or deleted.

    The one approve rule refuses the Operator (``approve:operator_up_to_dangerous``).
    The Admin's approve after it is taken.
    """
    touch = _Touch(level="destructive")
    challenge_id = _failed_start(touch)
    reviewer = touch.operator
    touch.operator = _operator(tenant_id=_TENANT_A, sub="another-operator")
    refused = _approve_without_a_passkey(touch)
    assert "approval-decided" not in refused.headers.get("HX-Trigger", "")
    assert _request_status(touch.rid) == _PENDING
    assert len(_rows(touch.rid)) == 1

    touch.operator = reviewer
    assert _approve_without_a_passkey(touch).status_code == 200
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {
        "result": NOT_STARTED_UNAVAILABLE,
        "challenge_id": str(challenge_id),
    }


@pytest.mark.parametrize("status", ["approved", "rejected", "expired", "withdrawn"])
def test_the_clean_up_deletes_the_failed_starts_of_a_request_that_no_longer_waits(
    status: str,
) -> None:
    assert status in {member.value for member in ApprovalRequestStatus}
    _seed_tenant(_TENANT_A, "tenant-a")
    waiting, ended, gone = _seed_touch_request(), _seed_touch_request(), uuid.uuid4()
    for request_id in (waiting, ended, gone):
        _note(request_id)

    _set_request(ended, status=status)
    _run(delete_unused_challenges())

    assert [row.request_id for row in _rows()] == [waiting]


def _past_deadline() -> dict[str, Any]:
    return {"expires_at": datetime.now(UTC) - timedelta(minutes=1)}


def _old_with_no_deadline() -> dict[str, Any]:
    """A request from before deadlines were stored, older than the default waiting time."""
    age = timedelta(seconds=get_settings().approval_default_ttl_seconds + 60)
    return {"expires_at": None, "created_at": datetime.now(UTC) - age}


@pytest.mark.parametrize("overdue", [_past_deadline, _old_with_no_deadline])
def test_the_clean_up_deletes_the_failed_start_of_a_pending_request_past_its_deadline(
    monkeypatch: pytest.MonkeyPatch, overdue: Any
) -> None:
    """The expiry run is off, so the status still says ``pending`` after the deadline.

    An approve of such a request is refused, so the clean-up does not keep
    its failed start.
    """
    monkeypatch.setenv("APPROVAL_EXPIRY_ENABLED", "false")
    get_settings.cache_clear()
    touch = _Touch()
    waiting, no_deadline = _seed_touch_request(), _seed_touch_request()
    for request_id in (touch.rid, waiting, no_deadline):
        _note(request_id)
    _set_request(touch.rid, **overdue())
    _set_request(no_deadline, expires_at=None, created_at=datetime.now(UTC))

    refused = _approve_without_a_passkey(touch)
    assert "approval-decided" not in refused.headers.get("HX-Trigger", "")
    assert _request_status(touch.rid) == _PENDING
    _run(delete_unused_challenges())

    assert {row.request_id for row in _rows()} == {waiting, no_deadline}


# ---------------------------------------------------------------------------
# With the switch off
# ---------------------------------------------------------------------------


def test_with_the_switch_off_nothing_is_written(monkeypatch: pytest.MonkeyPatch) -> None:
    """A card that was open before the switch went off: the start writes no row."""
    touch = _Touch()
    touch.card()
    (challenge,) = _challenges()
    _switch_off(monkeypatch)
    assert touch.start(challenge.id).status_code == 200
    assert _approve_without_a_passkey(touch).status_code == 200
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() is None
    assert _rows() == []


def test_with_the_switch_off_a_kept_failed_start_is_not_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed start from before the switch went off: the approve does not touch the row."""
    touch = _Touch()
    _failed_start(touch)
    _switch_off(monkeypatch)
    assert failed_start_note(touch.session_id, touch.rid, tenant_id=_TENANT_A) is None
    assert _approve_without_a_passkey(touch).status_code == 200
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() is None
    assert len(_rows(touch.rid)) == 1


def test_with_the_switch_off_the_clean_up_does_not_touch_the_failed_starts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The clean-up still deletes old touch challenges, and leaves the failed starts."""
    touch = _Touch()
    _failed_start(touch)
    _note(uuid.uuid4())
    _set_request(touch.rid, status="rejected")
    assert len(_challenges()) == 2
    in_15_days = datetime.now(UTC) + timedelta(days=15)

    _switch_off(monkeypatch)
    assert _run(delete_unused_challenges(now=in_15_days)) == 2
    assert _challenges() == []
    assert len(_rows()) == 2

    # With the switch on again, the next run deletes them: no request waits.
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "observe")
    get_settings.cache_clear()
    _run(delete_unused_challenges())
    assert _rows() == []
