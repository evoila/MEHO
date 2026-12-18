# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The passkey touch of a console approve, with ``APPROVAL_PRESENCE_TOUCH=observe`` (#6215).

A console approve of a ``dangerous`` or ``destructive`` request shows the
touch card with the match code, sends the person to Keycloak for the
touch, and comes back. MEHO checks the ID token on the return from
Keycloak. It saves the decision on the next step, a request of the console
itself, which carries the session cookie. The result of the touch goes on
the approval's audit row. The sign-in check of today still decides: a
failed touch never blocks the approval.

The tests use a fake Keycloak: the discovery document and the key set come
from respx, and the token endpoint answers with an ID token the test signs.
"""

from __future__ import annotations

import asyncio
import hashlib
import html
import json
import re
import secrets
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlparse

import httpx2
import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware import Middleware
from structlog.testing import capture_logs

from meho_backplane.audit import AuditMiddleware
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.principal_block import PrincipalBlockUnavailableError
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalPresenceChallenge,
    ApprovalRequest,
    ApprovalRequestStatus,
    AuditLog,
    WebSession,
)
from meho_backplane.features import build_features_block
from meho_backplane.operations import approval_queue
from meho_backplane.operations._secret_values import _CALLER_ONLY_FIELDS
from meho_backplane.operations.requester_run_text import approved_step
from meho_backplane.settings import Settings, get_settings
from meho_backplane.ui.auth import flow as oauth_flow
from meho_backplane.ui.auth.routes import SESSION_COOKIE_NAME
from meho_backplane.ui.auth.session_store import revoke_session
from meho_backplane.ui.auth.touch_token import (
    TOUCH_CLOCK_LEEWAY_SECONDS,
    TOUCH_OK,
    check_touch_claims,
)
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from meho_backplane.ui.error_pages import web_http_exception_handler
from meho_backplane.ui.routes.approvals.touch_result import TOUCH_RESULT_TEXT
from tests._console_app import build_console_app, console_app, console_app_guard
from tests.conftest import make_rsa_keypair, mint_token, public_jwks
from tests.test_ui_approvals import (
    _HX_HEADERS,
    _REQUESTER_SUB,
    _RESOLVE_OPERATOR,
    _RESUME_DISPATCH,
    _REVIEWER_SUB,
    _TENANT_A,
    _TENANT_B,
    _bff_env,
    _csrf_token,
    _decision_approval_auth,
    _dispatch_result,
    _operator,
    _request_status,
    _seed_request,
    _seed_session_sync,
    _seed_tenant,
)
from tests.test_ui_auth_flow import _AUTHORIZATION_ENDPOINT, _mock_oidc_metadata

__all__ = ["_bff_env", "console_app_guard"]

_CALLBACK_URI = "https://meho.test/ui/auth/callback"
#: The token check behind the role check of a console route.
_VERIFY_TOKEN = "meho_backplane.ui.auth.refresh.verify_access_token_with_refresh"
_PENDING = ApprovalRequestStatus.PENDING.value
_APPROVED = ApprovalRequestStatus.APPROVED.value


@pytest.fixture(autouse=True)
def _observe(_bff_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "observe")
    get_settings.cache_clear()


def _seed_touch_request(level: str = "dangerous", tenant_id: uuid.UUID = _TENANT_A) -> uuid.UUID:
    return _seed_request(
        tenant_id=tenant_id,
        principal_sub=_REQUESTER_SUB,
        op_id="vsphere.vm.destroy",
        proposed_effect={
            "op_id": "vsphere.vm.destroy",
            "connector_id": "vsphere-1.x",
            "safety_level": level,
            "registered_level": level,
        },
        preview_hash="preview-hash" if level == "destructive" else None,
    )


def _admin(*, sign_in_age: int = 0) -> Operator:
    """The reviewer: an admin, who may approve another person's dangerous or destructive change."""
    return _operator(
        tenant_id=_TENANT_A,
        sub=_REVIEWER_SUB,
        role=TenantRole.TENANT_ADMIN,
        sign_in_age=sign_in_age,
    )


def _console_admin(*, sign_in_age: int = 0) -> Operator:
    """The reviewer as an Admin in a console session."""
    return _admin(sign_in_age=sign_in_age).model_copy(update={"web_session": True})


def _make_it_the_reviewers_own_change_of_rights(rid: uuid.UUID) -> None:
    """The one request whose approve needs a fresh sign-in: the reviewer's own change of rights."""

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = await session.get(ApprovalRequest, rid)
            assert row is not None
            row.principal_sub = _REVIEWER_SUB
            row.rights_change = True

    asyncio.run(_do())


def _client(session_id: uuid.UUID) -> TestClient:
    """A console client over HTTPS (the cookies are ``Secure``), signed in as *session_id*."""
    client = TestClient(console_app(), base_url="https://testserver", follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    client.cookies.set(CSRF_COOKIE_NAME, _csrf_token(session_id))
    return client


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


def _challenges() -> list[ApprovalPresenceChallenge]:
    async def _do() -> list[ApprovalPresenceChallenge]:
        async with get_sessionmaker()() as session:
            rows = await session.execute(
                select(ApprovalPresenceChallenge).order_by(ApprovalPresenceChallenge.created_at)
            )
            return list(rows.scalars())

    return _run(_do())


def _session_rows() -> list[tuple[uuid.UUID, bytes, bytes]]:
    async def _do() -> list[tuple[uuid.UUID, bytes, bytes]]:
        async with get_sessionmaker()() as session:
            rows = await session.execute(
                select(WebSession.id, WebSession.access_token, WebSession.refresh_token).order_by(
                    WebSession.id
                )
            )
            return [(row[0], row[1], row[2]) for row in rows]

    return _run(_do())


def _patch_token_endpoint(
    monkeypatch: pytest.MonkeyPatch, answer: dict[str, Any] | httpx2.Response | Exception
) -> list[httpx2.Request]:
    """Answer the token request of the fake Keycloak with *answer*."""
    calls: list[httpx2.Request] = []

    async def _handle(request: httpx2.Request) -> httpx2.Response:
        calls.append(request)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, httpx2.Response):
            return answer
        return httpx2.Response(200, json=answer)

    class _TestOAuth2Client(oauth_flow.AsyncOAuth2Client):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            kwargs["transport"] = httpx2.MockTransport(_handle)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(oauth_flow, "AsyncOAuth2Client", _TestOAuth2Client)
    return calls


class _Touch:
    """One touch in progress: the request, the session, the client and the Keycloak query."""

    def __init__(self, *, level: str = "dangerous", sign_in_age: int = 0) -> None:
        _seed_tenant(_TENANT_A, "tenant-a")
        self.key = make_rsa_keypair("test-kid")
        self.rid = _seed_touch_request(level)
        self.session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
        self.csrf = _csrf_token(self.session_id)
        self.operator = _admin(sign_in_age=sign_in_age)
        self.client = _client(self.session_id)
        self.resume = AsyncMock(return_value=_dispatch_result())
        self.query: dict[str, list[str]] = {}

    @contextmanager
    def signed_in(self) -> Iterator[None]:
        """Sign the console session in as ``self.operator``, also for the role check."""

        async def _verify(decrypted: Any, **_kwargs: Any) -> tuple[Any, Operator]:
            return decrypted, self.operator

        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=self.operator),
            patch(_VERIFY_TOKEN, new=_verify),
        ):
            yield

    def card(self, reason: str = "") -> Any:
        """Click "Continue to the passkey touch": the reason goes in the form body."""
        with (
            respx.mock(assert_all_called=False),
            self.signed_in(),
        ):
            return self.client.post(
                f"/ui/approvals/{self.rid}/touch",
                data={"reason": reason},
                headers={**_HX_HEADERS, CSRF_HEADER_NAME: self.csrf},
            )

    def start(self, challenge_id: object, reason: str = "checked", *, csrf: bool = True) -> Any:
        headers = dict(_HX_HEADERS)
        if csrf:
            headers[CSRF_HEADER_NAME] = self.csrf
        with (
            respx.mock(assert_all_called=False) as router,
            self.signed_in(),
        ):
            _mock_oidc_metadata(router, jwks=public_jwks(self.key))
            response = self.client.post(
                f"/ui/approvals/{self.rid}/touch/start",
                data={"challenge_id": str(challenge_id), "reason": reason},
                headers=headers,
            )
        location = response.headers.get("HX-Redirect")
        if location:
            self.query = parse_qs(urlparse(location).query)
        return response

    def begin(self, reason: str = "checked") -> ApprovalPresenceChallenge:
        """Open the card and click "Touch to approve"; return the challenge row."""
        assert self.card(reason).status_code == 200
        challenge = _challenges()[-1]
        started = self.start(challenge.id, reason)
        assert started.status_code == 204, started.text
        assert started.headers["HX-Redirect"].startswith(_AUTHORIZATION_ENDPOINT)
        return challenge

    def id_token(self, challenge: ApprovalPresenceChallenge, **changes: Any) -> str:
        """The ID token a good touch gets; *changes* replace or (``None``) drop claims."""
        claims: dict[str, Any] = {
            "nonce": challenge.binding_hash,
            "acr": "meho-touch",
            "amr": ["hwk"],
            "auth_time": int(time.time()),
            "azp": "meho-web",
        }
        key = changes.pop("key", self.key)
        mint: dict[str, Any] = {
            "sub": changes.pop("sub", _REVIEWER_SUB),
            "audience": changes.pop("audience", "meho-web"),
            "expires_in": changes.pop("expires_in", 300),
        }
        claims.update(changes)
        claims = {name: value for name, value in claims.items() if value is not None}
        return mint_token(key, extra_claims=claims, **mint)

    def back(
        self,
        monkeypatch: pytest.MonkeyPatch,
        answer: dict[str, Any] | httpx2.Response | Exception,
        *,
        query: str | None = None,
        session_cookie: uuid.UUID | None = None,
    ) -> Any:
        """Come back from Keycloak. The session cookie is left out, as a browser does."""
        self.calls = _patch_token_endpoint(monkeypatch, answer)
        self.client.cookies.delete(SESSION_COOKIE_NAME)
        if session_cookie is not None:
            self.client.cookies.set(SESSION_COOKIE_NAME, str(session_cookie))
        state = self.query["state"][0]
        with (
            respx.mock(assert_all_called=False) as router,
            self.signed_in(),
            patch(_RESUME_DISPATCH, self.resume),
        ):
            _mock_oidc_metadata(router, jwks=public_jwks(self.key))
            return self.client.get(f"/ui/auth/callback?{query or f'code=touch-code&state={state}'}")

    def finish(
        self, page: Any, *, session_cookie: uuid.UUID | None = None, signed_out: bool = False
    ) -> Any:
        """Load the next step that the page of the return names, as the browser does.

        This request is one of the console itself, so the browser sends the
        session cookie: the one of the session that started the touch, or
        *session_cookie*, or none (*signed_out*).
        """
        address = _finish_address(page.text)
        self.client.cookies.delete(SESSION_COOKIE_NAME)
        if not signed_out:
            self.client.cookies.set(SESSION_COOKIE_NAME, str(session_cookie or self.session_id))
        with (
            respx.mock(assert_all_called=False) as router,
            self.signed_in(),
            patch(_RESUME_DISPATCH, self.resume),
        ):
            _mock_oidc_metadata(router, jwks=public_jwks(self.key))
            return self.client.get(address)

    def callback(
        self,
        monkeypatch: pytest.MonkeyPatch,
        answer: dict[str, Any] | httpx2.Response | Exception,
        *,
        query: str | None = None,
        session_cookie: uuid.UUID | None = None,
    ) -> Any:
        """Come back from Keycloak and load the next step; the answer of the last request made."""
        page = self.back(monkeypatch, answer, query=query, session_cookie=session_cookie)
        if page.status_code != 200:
            return page
        return self.finish(page)

    def answer(self, id_token: str | None) -> dict[str, Any]:
        body: dict[str, Any] = {
            "access_token": "touch-access-token",
            "refresh_token": "touch-refresh-token",
            "expires_in": 60,
            "token_type": "Bearer",
        }
        if id_token is not None:
            body["id_token"] = id_token
        return body

    def recorded(self) -> object:
        auth = _decision_approval_auth(self.rid)
        assert isinstance(auth, dict)
        return auth.get("presence_observe")


def _match_code(text: str) -> str:
    found = re.search(r'data-testid="approval-touch-match-code">([^<]+)<', text)
    assert found is not None, text
    return found.group(1)


def _finish_address(text: str) -> str:
    """The address the page of the return sends the browser on to."""
    found = re.search(r'<meta http-equiv="refresh" content="0;url=([^"]+)"', text)
    assert found is not None, text
    return html.unescape(found.group(1))


# ---------------------------------------------------------------------------
# The approval window and the touch card
# ---------------------------------------------------------------------------


def _modal(touch: _Touch) -> str:
    with (
        respx.mock(assert_all_called=False),
        touch.signed_in(),
    ):
        response = touch.client.get(f"/ui/approvals/{touch.rid}", headers=_HX_HEADERS)
    assert response.status_code == 200, response.text
    return str(response.text)


def _switch_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """The setting after a restart with ``APPROVAL_PRESENCE_TOUCH=off``."""
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "off")
    get_settings.cache_clear()


@pytest.mark.parametrize("level", ["dangerous", "destructive"])
def test_the_approval_window_sends_these_two_levels_to_the_touch_card(level: str) -> None:
    touch = _Touch(level=level)
    html = _modal(touch)
    assert "You will confirm with your passkey" in html
    assert f'hx-post="/ui/approvals/{touch.rid}/touch"' in html
    assert f'hx-post="/ui/approvals/{touch.rid}/approve"' not in html


@pytest.mark.parametrize("level", ["safe", "caution"])
def test_safe_and_caution_approvals_do_not_change(level: str) -> None:
    touch = _Touch(level=level)
    html = _modal(touch)
    assert "passkey" not in html
    assert f'hx-post="/ui/approvals/{touch.rid}/approve"' in html
    # The card address gives the normal window and makes no challenge.
    card = touch.card()
    assert 'data-testid="approval-touch-card"' not in card.text
    assert f'hx-post="/ui/approvals/{touch.rid}/approve"' in card.text
    assert _challenges() == []


def test_with_the_switch_off_nothing_changes(monkeypatch: pytest.MonkeyPatch) -> None:
    _switch_off(monkeypatch)
    touch = _Touch()
    html = _modal(touch)
    assert "passkey touch" not in html
    assert f'hx-post="/ui/approvals/{touch.rid}/approve"' in html
    card = touch.card()
    assert 'data-testid="approval-touch-card"' not in card.text
    assert _challenges() == []


def test_the_card_shows_the_request_and_the_match_code_of_a_new_challenge() -> None:
    touch = _Touch()
    card = touch.card(reason="window agreed")
    assert card.status_code == 200, card.text
    (challenge,) = _challenges()
    assert _match_code(card.text) == challenge.match_code
    assert challenge.approver_sub == _REVIEWER_SUB
    assert challenge.tenant_id == _TENANT_A
    assert challenge.request_ids == [str(touch.rid)]
    assert challenge.channel == "web"
    assert "vsphere.vm.destroy" in card.text
    assert 'data-testid="approval-touch-risk">dangerous<' in card.text
    assert "Touch to approve" in card.text
    assert 'name="reason" value="window agreed"' in card.text


def test_a_person_with_no_passkey_reads_how_to_add_one_and_approves_as_today() -> None:
    touch = _Touch()
    card = touch.card()
    assert "No passkey yet? Add one on" in card.text
    assert 'href="https://keycloak.test/realms/meho/account/"' in card.text
    assert "Approve without a passkey" in card.text
    with (
        respx.mock(assert_all_called=False),
        touch.signed_in(),
        patch(_RESUME_DISPATCH, touch.resume),
    ):
        response = touch.client.post(
            f"/ui/approvals/{touch.rid}/approve",
            data={"reason": "no passkey yet"},
            headers={CSRF_HEADER_NAME: touch.csrf},
        )
    assert response.status_code == 200, response.text
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() is None


def test_the_card_says_that_a_cancel_on_the_sign_in_page_approves_with_the_sign_in_check() -> None:
    card = _Touch().card()
    assert (
        '<span data-testid="approval-touch-cancel">If you cancel on the sign-in page, '
        "MEHO approves with the sign-in check.</span>"
    ) in card.text


def test_the_card_of_a_person_who_may_not_approve_is_the_normal_window() -> None:
    """An Operator opens the card address of a ``destructive`` change: no challenge is made.

    An Operator approves up to ``dangerous``, so they may not approve it.
    """
    touch = _Touch(level="destructive")
    touch.operator = _operator(tenant_id=_TENANT_A, sub=_REQUESTER_SUB)
    card = touch.card()
    assert 'data-testid="approval-touch-card"' not in card.text
    assert _challenges() == []


def test_the_card_of_an_old_sign_in_is_the_touch_card() -> None:
    """An approve needs only the session, so an old sign-in gets the touch card too."""
    touch = _Touch(sign_in_age=3600)
    card = touch.card()
    assert 'data-testid="approval-touch-card"' in card.text
    assert "Sign in to approve" not in card.text
    assert len(_challenges()) == 1


def test_the_card_of_your_own_change_of_rights_with_an_old_sign_in_is_the_sign_in_link() -> None:
    """The one approve that needs a fresh sign-in gets the normal window with the link."""
    touch = _Touch()
    _make_it_the_reviewers_own_change_of_rights(touch.rid)
    touch.operator = _console_admin(sign_in_age=3600)
    card = touch.card()
    assert 'data-testid="approval-touch-card"' not in card.text
    assert "Sign in to approve" in card.text
    assert _challenges() == []


def test_the_card_of_another_tenants_request_is_404() -> None:
    touch = _Touch()
    _seed_tenant(_TENANT_B, "tenant-b")
    touch.rid = _seed_touch_request(tenant_id=_TENANT_B)
    assert touch.card().status_code == 404
    assert _challenges() == []


def test_the_card_of_a_decided_request_is_the_normal_window() -> None:
    touch = _Touch()
    touch.rid = _seed_request(
        tenant_id=_TENANT_A,
        status_value=_APPROVED,
        proposed_effect={"op_id": "x", "connector_id": "y", "safety_level": "dangerous"},
    )
    card = touch.card()
    assert 'data-testid="approval-touch-card"' not in card.text
    assert _challenges() == []


def test_the_card_of_a_secret_reveal_says_that_the_run_waits_for_the_requester() -> None:
    """Approving a request that reveals a secret runs nothing: the requester fetches the value."""
    touch = _Touch()
    touch.rid = _seed_request(
        tenant_id=_TENANT_A,
        principal_sub=_REQUESTER_SUB,
        op_id="vsphere.vm.destroy",
        proposed_effect={
            "op_id": "vsphere.vm.destroy",
            "connector_id": "vsphere-1.x",
            "safety_level": "dangerous",
        },
        reveal_secret=True,
    )
    card = touch.card()
    assert 'data-testid="approval-touch-card"' in card.text
    assert "at once" not in card.text
    assert 'data-testid="approval-touch-waits-for-requester"' in card.text
    assert "The operation runs when the requester fetches the value, not now." in card.text
    # A request that reveals nothing runs on the approve, and the card says so.
    touch.rid = _seed_touch_request()
    plain = touch.card()
    assert "Approving runs the operation at once." in plain.text
    assert 'data-testid="approval-touch-waits-for-requester"' not in plain.text


def test_the_card_of_a_handoff_export_says_that_the_requester_sends_the_call_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A secret handoff with reveal off: the card names both ways it can run.

    In the wait of a hosted agent run that asked and still waits, or when the
    requester sends the call again. The words are those of the approve answer.
    """
    monkeypatch.setitem(_CALLER_ONLY_FIELDS, "secret.handoff.export", frozenset({"handoff_token"}))
    touch = _Touch()
    touch.rid = _seed_request(
        tenant_id=_TENANT_A,
        principal_sub=_REQUESTER_SUB,
        op_id="secret.handoff.export",
        connector_id="secret-broker-1.x",
        proposed_effect={
            "op_id": "secret.handoff.export",
            "connector_id": "secret-broker-1.x",
            "safety_level": "dangerous",
        },
        reveal_secret=False,
    )
    card = touch.card()
    assert 'data-testid="approval-touch-waits-for-requester"' in card.text
    words = " ".join(
        card.text.split('data-testid="approval-touch-waits-for-requester">')[1]
        .split("</span>")[0]
        .split()
    )
    assert words == (
        "The approve itself runs nothing. When a hosted agent run asked and still waits, "
        "the operation runs in that wait. Else it runs once, when the requester sends "
        "the call again with the approval id."
    )
    # The same words as the approve answer.
    shared = "When a hosted agent run asked and still waits"
    assert shared in approved_step(touch.rid)
    assert shared in words
    assert "The operation runs when the requester sends it again, not now." not in card.text
    assert "fetch" not in card.text
    assert "at once" not in card.text


# ---------------------------------------------------------------------------
# A read-only session: refused on every touch route
# ---------------------------------------------------------------------------


def _reader() -> Operator:
    return _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=TenantRole.READ_ONLY)


def test_a_read_only_session_is_refused_on_the_card_and_the_result_page() -> None:
    touch = _Touch()
    touch.operator = _reader()
    card = touch.card()
    assert card.status_code == 403, card.text
    # The card step is a POST: a read-only session gets the answer of a refused change.
    assert card.json()["detail"] == "insufficient_role"
    with respx.mock(assert_all_called=False), touch.signed_in():
        page = touch.client.get(f"/ui/approvals/{touch.rid}/touch?touch=ok")
    assert page.status_code == 403, page.text
    assert page.json() == {"detail": "operator_required"}
    assert _challenges() == []


def test_a_read_only_session_is_refused_on_the_touch_routes_of_an_unknown_request() -> None:
    """The role is checked before the request is read: 403, not 404."""
    touch = _Touch()
    touch.operator = _reader()
    touch.rid = uuid.uuid4()
    assert touch.card().status_code == 403
    assert touch.start(uuid.uuid4()).status_code == 403
    with respx.mock(assert_all_called=False), touch.signed_in():
        finish = touch.client.get(f"/ui/approvals/{touch.rid}/touch/finish")
    assert finish.status_code == 403, finish.text
    assert finish.json() == {"detail": "operator_required"}


def test_a_read_only_session_cannot_start_the_touch() -> None:
    touch = _Touch()
    touch.card()
    (challenge,) = _challenges()
    touch.operator = _reader()
    response = touch.start(challenge.id)
    assert response.status_code == 403, response.text
    assert response.json()["detail"] == "insufficient_role"
    assert "HX-Redirect" not in response.headers
    assert "set-cookie" not in response.headers


def test_a_callback_of_a_session_that_is_read_only_now_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The person lost the operator role after the start: nothing is checked or approved."""
    touch = _Touch()
    challenge = touch.begin()
    touch.operator = _reader()
    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "operator_required"}
    assert touch.calls == []
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()
    (row,) = _challenges()
    assert row.used_at is None


def test_a_session_that_is_read_only_at_the_next_step_saves_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The person lost the operator role between the return and the next step."""
    touch = _Touch()
    challenge = touch.begin()
    page = touch.back(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert page.status_code == 200, page.text
    touch.operator = _reader()
    response = touch.finish(page)
    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "operator_required"}
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()
    (row,) = _challenges()
    assert row.used_at is None


@pytest.mark.parametrize("role", [TenantRole.OPERATOR, TenantRole.TENANT_ADMIN])
def test_an_operator_and_an_admin_pass_the_role_check_of_the_touch_routes(
    role: TenantRole,
) -> None:
    touch = _Touch()
    touch.operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=role)
    assert touch.card().status_code == 200
    with respx.mock(assert_all_called=False), touch.signed_in():
        assert touch.client.get(f"/ui/approvals/{touch.rid}/touch").status_code == 200


def test_a_platform_admin_in_the_reader_group_passes_the_role_check_of_the_touch_routes() -> None:
    """A platform admin counts as the highest role in every tenant, whatever their group there.

    The role check of the console lets them in, and the approve rule lets
    them approve the ``destructive`` request, so the touch card is shown.
    """
    touch = _Touch(level="destructive")
    reader_group = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=TenantRole.READ_ONLY)
    touch.operator = reader_group.model_copy(update={"platform_admin": True})

    card = touch.card()

    assert card.status_code == 200, card.text
    assert 'data-testid="approval-touch-card"' in card.text
    (challenge,) = _challenges()
    assert _match_code(card.text) == challenge.match_code
    with respx.mock(assert_all_called=False), touch.signed_in():
        assert touch.client.get(f"/ui/approvals/{touch.rid}/touch").status_code == 200
    assert touch.start(challenge.id).status_code != 403


# ---------------------------------------------------------------------------
# The start: the request to Keycloak
# ---------------------------------------------------------------------------


def test_the_start_asks_keycloak_for_the_touch_level_with_the_binding_hash_as_nonce() -> None:
    touch = _Touch()
    challenge = touch.begin()
    query = touch.query
    assert query["client_id"] == ["meho-web"]
    assert query["redirect_uri"] == [_CALLBACK_URI]
    assert query["acr_values"] == ["meho-touch"]
    assert query["nonce"] == [challenge.binding_hash]
    assert query["code_challenge_method"] == ["S256"]
    # max_age=0 would ask for the password again, not for the passkey.
    assert "max_age" not in query
    assert "prompt" not in query


def test_the_start_log_holds_a_hash_of_the_flow_id() -> None:
    touch = _Touch()
    with capture_logs() as logs:
        touch.begin()
    state = touch.query["state"][0]
    (line,) = [entry for entry in logs if entry["event"] == "ui_approval_touch_redirect"]
    assert "state" not in line
    assert line["state_ref"] == hashlib.sha256(state.encode("utf-8")).hexdigest()[:12]
    assert state not in json.dumps(logs, default=str)


def test_the_start_needs_the_csrf_token() -> None:
    touch = _Touch()
    touch.card()
    (challenge,) = _challenges()
    response = touch.start(challenge.id, csrf=False)
    assert response.status_code == 403
    assert "HX-Redirect" not in response.headers


def test_the_start_without_htmx_answers_with_a_redirect() -> None:
    touch = _Touch()
    touch.card()
    (challenge,) = _challenges()
    with (
        respx.mock(assert_all_called=False) as router,
        touch.signed_in(),
    ):
        _mock_oidc_metadata(router, jwks=public_jwks(touch.key))
        response = touch.client.post(
            f"/ui/approvals/{touch.rid}/touch/start",
            data={
                "challenge_id": str(challenge.id),
                "csrf_token": touch.csrf,
                "meho_tenant": str(_TENANT_A),
            },
        )
    assert response.status_code == 303, response.text
    assert response.headers["location"].startswith(_AUTHORIZATION_ENDPOINT)


def _set_challenge(challenge_id: uuid.UUID, **values: Any) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = await session.get(ApprovalPresenceChallenge, challenge_id)
            assert row is not None
            for name, value in values.items():
                setattr(row, name, value)

    _run(_do())


@pytest.mark.parametrize(
    "change",
    [
        {"expires_at": datetime.now(UTC) - timedelta(seconds=1)},
        {"used_at": datetime.now(UTC)},
        {"approver_sub": "someone-else"},
        {"tenant_id": _TENANT_B},
        {"request_ids": [str(uuid.uuid4())]},
    ],
    ids=["ended", "used", "other-person", "other-tenant", "other-request"],
)
def test_the_start_with_a_challenge_that_cannot_be_used_shows_a_new_card(
    change: dict[str, Any],
) -> None:
    touch = _Touch()
    _seed_tenant(_TENANT_B, "tenant-b")
    first = touch.card()
    (challenge,) = _challenges()
    _set_challenge(challenge.id, **change)
    response = touch.start(challenge.id)
    assert response.status_code == 200, response.text
    assert "HX-Redirect" not in response.headers
    assert "That took too long. Here is a new match code." in response.text
    assert _match_code(response.text) != _match_code(first.text)


def test_the_start_with_an_unknown_challenge_shows_a_new_card() -> None:
    touch = _Touch()
    response = touch.start(uuid.uuid4())
    assert response.status_code == 200
    assert 'data-testid="approval-touch-card"' in response.text


def test_the_start_when_keycloak_cannot_be_reached_keeps_the_way_to_approve() -> None:
    touch = _Touch()
    touch.card()
    (challenge,) = _challenges()
    with (
        respx.mock(assert_all_called=False) as router,
        touch.signed_in(),
    ):
        router.get(url__regex=r".*openid-configuration").respond(503)
        response = touch.client.post(
            f"/ui/approvals/{touch.rid}/touch/start",
            data={"challenge_id": str(challenge.id)},
            headers={**_HX_HEADERS, CSRF_HEADER_NAME: touch.csrf},
        )
    assert response.status_code == 200, response.text
    assert "MEHO could not reach Keycloak for the passkey touch." in response.text
    assert "Approve without a passkey" in response.text
    assert _request_status(touch.rid) == _PENDING


def _failed_start(touch: _Touch, *, html_answer: bool = False) -> uuid.UUID:
    """Open the card and click "Touch to approve" while Keycloak is down; the challenge id."""
    touch.card()
    (challenge,) = _challenges()
    with (
        respx.mock(assert_all_called=False) as router,
        touch.signed_in(),
    ):
        discovery = router.get(url__regex=r".*openid-configuration")
        if html_answer:
            discovery.respond(200, html="<html>maintenance</html>")
        else:
            discovery.respond(503)
        response = touch.client.post(
            f"/ui/approvals/{touch.rid}/touch/start",
            data={"challenge_id": str(challenge.id), "reason": "window agreed"},
            headers={**_HX_HEADERS, CSRF_HEADER_NAME: touch.csrf},
        )
    assert response.status_code == 200, response.text
    assert "HX-Redirect" not in response.headers
    assert "Approve without a passkey" in response.text
    challenge_id: uuid.UUID = challenge.id
    return challenge_id


def _approve_without_a_passkey(touch: _Touch) -> Any:
    with (
        respx.mock(assert_all_called=False),
        touch.signed_in(),
        patch(_RESUME_DISPATCH, touch.resume),
    ):
        return touch.client.post(
            f"/ui/approvals/{touch.rid}/approve",
            data={"reason": "keycloak is down"},
            headers={CSRF_HEADER_NAME: touch.csrf},
        )


def test_a_touch_that_could_not_start_is_on_the_audit_row_of_the_approve() -> None:
    """Keycloak is down, so the person approves without a passkey: the audit row says so."""
    touch = _Touch()
    challenge_id = _failed_start(touch)
    response = _approve_without_a_passkey(touch)
    assert response.status_code == 200, response.text
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {
        "result": "not_started_keycloak_unavailable",
        "challenge_id": str(challenge_id),
    }
    # The sign-in check of today made the proof, as for every console approve.
    auth = _decision_approval_auth(touch.rid)
    assert isinstance(auth, dict)
    assert auth["method"] == "session"


def test_a_start_with_a_discovery_answer_that_cannot_be_read_is_on_the_audit_row() -> None:
    touch = _Touch()
    challenge_id = _failed_start(touch, html_answer=True)
    assert _approve_without_a_passkey(touch).status_code == 200
    assert touch.recorded() == {
        "result": "not_started_keycloak_unavailable",
        "challenge_id": str(challenge_id),
    }


def test_a_start_without_the_client_secret_is_on_the_audit_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    monkeypatch.delenv("UI_KEYCLOAK_CLIENT_SECRET")
    get_settings.cache_clear()
    challenge_id = _failed_start(touch)
    assert _approve_without_a_passkey(touch).status_code == 200
    assert touch.recorded() == {
        "result": "not_started_not_configured",
        "challenge_id": str(challenge_id),
    }


def test_a_failed_start_of_another_console_session_is_not_on_the_audit_row() -> None:
    """The failed start belongs to the console session that made it."""
    touch = _Touch()
    _failed_start(touch)
    other_session = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    touch.client = _client(other_session)
    touch.csrf = _csrf_token(other_session)
    assert _approve_without_a_passkey(touch).status_code == 200
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() is None


def test_a_start_that_works_after_a_failed_one_drops_the_failed_one() -> None:
    """Keycloak is back and the next start works: the failed start is no longer the last word."""
    touch = _Touch()
    _failed_start(touch)
    challenge = _challenges()[-1]
    assert touch.start(challenge.id).status_code == 204
    assert _approve_without_a_passkey(touch).status_code == 200
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() is None


def test_with_the_switch_off_an_open_card_starts_no_touch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A card that was open before a restart with the switch off: the normal window comes back."""
    touch = _Touch()
    touch.card()
    (challenge,) = _challenges()
    _switch_off(monkeypatch)
    response = touch.start(challenge.id)
    assert response.status_code == 200, response.text
    assert "HX-Redirect" not in response.headers
    assert touch.query == {}
    assert 'data-testid="approval-touch-card"' not in response.text
    assert "passkey" not in response.text
    assert f'hx-post="/ui/approvals/{touch.rid}/approve"' in response.text
    assert len(_challenges()) == 1
    assert _request_status(touch.rid) == _PENDING


def test_with_the_switch_off_a_failed_start_is_not_on_the_audit_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    _failed_start(touch)
    _switch_off(monkeypatch)
    assert _approve_without_a_passkey(touch).status_code == 200
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() is None


# ---------------------------------------------------------------------------
# The way back: a good touch
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("level", ["dangerous", "destructive"])
def test_a_good_touch_approves_and_is_recorded_ok(
    monkeypatch: pytest.MonkeyPatch, level: str
) -> None:
    touch = _Touch(level=level)
    challenge = touch.begin(reason="window agreed")
    sessions_before = _session_rows()
    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))

    assert response.status_code == 302, response.text
    assert response.headers["location"] == f"/ui/approvals/{touch.rid}/touch"
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {"result": "ok", "challenge_id": str(challenge.id)}
    touch.resume.assert_awaited_once()
    # The code was swapped with the console client and its one return address.
    (call,) = touch.calls
    assert parse_qs(call.content.decode())["redirect_uri"] == [_CALLBACK_URI]
    # The challenge is used.
    (row,) = _challenges()
    assert row.used_at is not None
    # The sign-in check of today still made the proof.
    auth = _decision_approval_auth(touch.rid)
    assert isinstance(auth, dict)
    assert auth["channel"] == "web"
    assert auth["method"] == "session"
    assert "presence" not in auth
    assert "binding" not in auth
    # The callback made no session, replaced none, and stored no token.
    assert _session_rows() == sessions_before
    assert SESSION_COOKIE_NAME not in response.headers.get("set-cookie", "")


def test_the_typed_reason_reaches_the_decision(monkeypatch: pytest.MonkeyPatch) -> None:
    touch = _Touch()
    challenge = touch.begin(reason="window agreed")
    touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))

    async def _reason() -> object:
        async with get_sessionmaker()() as session:
            rows = await session.execute(
                select(AuditLog.payload).where(AuditLog.path == "approval.decision")
            )
            (payload,) = list(rows.scalars())
            return payload.get("reason")

    assert _run(_reason()) == "window agreed"


def test_the_callback_works_when_the_browser_still_sends_the_same_session_cookie(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    response = touch.callback(
        monkeypatch, touch.answer(touch.id_token(challenge)), session_cookie=touch.session_id
    )
    assert response.status_code == 302
    assert _request_status(touch.rid) == _APPROVED


# ---------------------------------------------------------------------------
# The way back: the return saves nothing; the next step proves the session
# ---------------------------------------------------------------------------


def test_the_return_from_keycloak_saves_nothing_and_sends_the_browser_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The return carries no session cookie, so it cannot say which session the browser has."""
    touch = _Touch()
    challenge = touch.begin()
    page = touch.back(monkeypatch, touch.answer(touch.id_token(challenge)))

    assert page.status_code == 200, page.text
    state = touch.query["state"][0]
    assert _finish_address(page.text) == f"/ui/approvals/{touch.rid}/touch/finish?state={state}"
    assert page.headers["cache-control"] == "no-store"
    assert SESSION_COOKIE_NAME not in page.headers.get("set-cookie", "")
    # The code was swapped and the touch checked, but nothing is decided yet.
    assert len(touch.calls) == 1
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()
    (row,) = _challenges()
    assert row.used_at is None


def test_a_second_person_who_signed_in_in_another_tab_approves_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The browser has the session of a second person now: nothing is saved under any name.

    The return from Keycloak carries no session cookie, as in a browser.
    The next step carries the cookie of the second person.
    """
    touch = _Touch()
    challenge = touch.begin()
    second_person = _seed_session_sync(tenant_id=_TENANT_A, operator_sub="op-other")
    page = touch.back(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert _request_status(touch.rid) == _PENDING

    response = touch.finish(page, session_cookie=second_person)

    assert response.status_code == 403, response.text
    assert "approval_touch_other_session" in response.text
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()
    (row,) = _challenges()
    assert row.used_at is None

    async def _decisions() -> int:
        async with get_sessionmaker()() as session:
            rows = await session.execute(
                select(func.count(AuditLog.id)).where(AuditLog.path == "approval.decision")
            )
            return int(rows.scalar_one())

    assert _run(_decisions()) == 0
    # The checked touch is gone: the first person cannot finish it later either.
    again = touch.finish(page)
    assert again.status_code == 400, again.text
    assert _request_status(touch.rid) == _PENDING


def test_the_next_step_without_a_session_goes_to_the_login_and_saves_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    page = touch.back(monkeypatch, touch.answer(touch.id_token(challenge)))
    response = touch.finish(page, signed_out=True)
    assert response.status_code == 302, response.text
    assert response.headers["location"].startswith("/ui/auth/login?return_to=")
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()


def test_the_next_step_needs_the_browser_that_started_the_touch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    page = touch.back(monkeypatch, touch.answer(touch.id_token(challenge)))
    other_browser = _client(touch.session_id)
    with (
        respx.mock(assert_all_called=False),
        touch.signed_in(),
        patch(_RESUME_DISPATCH, touch.resume),
    ):
        response = other_browser.get(_finish_address(page.text))
    assert response.status_code == 400, response.text
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()


def test_the_next_step_of_another_request_saves_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """The address names another request than the touch was made for."""
    touch = _Touch()
    challenge = touch.begin()
    page = touch.back(monkeypatch, touch.answer(touch.id_token(challenge)))
    other_request = _seed_touch_request()
    address = _finish_address(page.text).replace(str(touch.rid), str(other_request))
    with (
        respx.mock(assert_all_called=False),
        touch.signed_in(),
        patch(_RESUME_DISPATCH, touch.resume),
    ):
        touch.client.cookies.set(SESSION_COOKIE_NAME, str(touch.session_id))
        response = touch.client.get(address)
    assert response.status_code == 400, response.text
    assert _request_status(touch.rid) == _PENDING
    assert _request_status(other_request) == _PENDING
    touch.resume.assert_not_awaited()


def test_the_next_step_before_the_return_saves_nothing() -> None:
    """A touch that Keycloak has not answered yet has no result to save."""
    touch = _Touch()
    touch.begin()
    state = touch.query["state"][0]
    with (
        respx.mock(assert_all_called=False),
        touch.signed_in(),
        patch(_RESUME_DISPATCH, touch.resume),
    ):
        response = touch.client.get(f"/ui/approvals/{touch.rid}/touch/finish?state={state}")
        unknown = touch.client.get(f"/ui/approvals/{touch.rid}/touch/finish?state=not-a-state")
        missing = touch.client.get(f"/ui/approvals/{touch.rid}/touch/finish")
    assert (response.status_code, unknown.status_code, missing.status_code) == (400, 400, 400)
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()


def test_a_return_that_is_sent_twice_approves_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """A checked touch does not go through the check of the return again."""
    touch = _Touch()
    challenge = touch.begin()
    answer = touch.answer(touch.id_token(challenge))
    page = touch.back(monkeypatch, answer)
    again = touch.back(monkeypatch, answer)
    assert again.status_code == 400, again.text
    assert touch.calls == []
    assert touch.finish(page).status_code == 400
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()


def test_with_the_switch_off_a_kept_challenge_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """A touch that started in observe comes back after a restart with the switch off."""
    touch = _Touch()
    challenge = touch.begin()
    _switch_off(monkeypatch)
    response = touch.back(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert response.status_code == 400, response.text
    assert "authorization_state_expired" in response.text
    assert touch.calls == []
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()
    (row,) = _challenges()
    assert row.used_at is None


def test_with_the_switch_off_a_checked_touch_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """The switch goes off between the return and the next step: nothing is saved."""
    touch = _Touch()
    challenge = touch.begin()
    page = touch.back(monkeypatch, touch.answer(touch.id_token(challenge)))
    _switch_off(monkeypatch)
    response = touch.finish(page)
    assert response.status_code == 400, response.text
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()
    (row,) = _challenges()
    assert row.used_at is None


_PAGE_LOAD = {"accept": "text/html,application/xhtml+xml", "sec-fetch-dest": "document"}
_EXPIRED_LINE = "This sign-in or touch link expired. Nothing was approved."


def _with_error_pages(touch: _Touch) -> TestClient:
    """The browser of *touch*, on a console app with the error handler of ``main``.

    The shared test console app has no app-level error handler, so the
    page is checked on one that has it. The flows live in the shared
    store, so the cookies of *touch* carry over.
    """
    app = build_console_app()
    app.add_exception_handler(StarletteHTTPException, web_http_exception_handler)
    client = TestClient(app, base_url="https://testserver", follow_redirects=False)
    client.cookies = touch.client.cookies
    return client


def _assert_recovery_page(response: Any) -> None:
    """A browser got the recovery page with both ways back, not raw JSON."""
    assert response.status_code == 400, response.text
    assert response.headers["content-type"].startswith("text/html")
    assert _EXPIRED_LINE in response.text
    assert 'href="/ui/auth/login"' in response.text
    assert 'href="/ui/approvals"' in response.text


def test_an_expired_touch_return_shows_the_recovery_page(monkeypatch: pytest.MonkeyPatch) -> None:
    """The return from Keycloak comes after the flow is gone: a page, and nothing approved."""
    touch = _Touch()
    touch.begin()
    with (
        respx.mock(assert_all_called=False) as router,
        touch.signed_in(),
        patch(_RESUME_DISPATCH, touch.resume),
    ):
        _mock_oidc_metadata(router, jwks=public_jwks(touch.key))
        response = _with_error_pages(touch).get(
            "/ui/auth/callback?code=touch-code&state=gone-state", headers=_PAGE_LOAD
        )
    _assert_recovery_page(response)
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()


def test_a_used_touch_link_shows_the_recovery_page(monkeypatch: pytest.MonkeyPatch) -> None:
    """The next step loaded again after it approved, as a page: the recovery page, nothing twice."""
    touch = _Touch()
    challenge = touch.begin()
    page = touch.back(monkeypatch, touch.answer(touch.id_token(challenge)))
    first = touch.finish(page)
    assert first.status_code == 302, first.text
    assert _request_status(touch.rid) == _APPROVED
    touch.resume.assert_awaited_once()
    address = _finish_address(page.text)
    touch.client.cookies.set(SESSION_COOKIE_NAME, str(touch.session_id))
    with (
        respx.mock(assert_all_called=False),
        touch.signed_in(),
        patch(_RESUME_DISPATCH, touch.resume),
    ):
        browser = _with_error_pages(touch)
        response = browser.get(address, headers=_PAGE_LOAD)
        fetched = browser.get(address, headers={"accept": "application/json"})
    _assert_recovery_page(response)
    # A script that asks for JSON keeps the machine-readable code.
    assert fetched.status_code == 400
    assert fetched.json() == {"detail": "authorization_state_expired"}
    assert _request_status(touch.rid) == _APPROVED
    touch.resume.assert_awaited_once()


def test_a_touch_link_moved_to_another_tenants_request_shows_the_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A touch of tenant A sent to a request of tenant B: the page, and neither is approved."""
    touch = _Touch()
    challenge = touch.begin()
    page = touch.back(monkeypatch, touch.answer(touch.id_token(challenge)))
    _seed_tenant(_TENANT_B, "tenant-b")
    other_tenant_request = _seed_touch_request(tenant_id=_TENANT_B)
    address = _finish_address(page.text).replace(str(touch.rid), str(other_tenant_request))
    touch.client.cookies.set(SESSION_COOKIE_NAME, str(touch.session_id))
    with (
        respx.mock(assert_all_called=False),
        touch.signed_in(),
        patch(_RESUME_DISPATCH, touch.resume),
    ):
        response = _with_error_pages(touch).get(address, headers=_PAGE_LOAD)
    _assert_recovery_page(response)
    assert str(other_tenant_request) not in response.text
    assert _request_status(touch.rid) == _PENDING
    assert _request_status(other_tenant_request) == _PENDING
    touch.resume.assert_not_awaited()


# ---------------------------------------------------------------------------
# The way back: each check fails alone, with its own reason, and never blocks
# ---------------------------------------------------------------------------

_OTHER_KEY = make_rsa_keypair("test-kid")

_FAILED_CLAIMS: list[tuple[str, dict[str, Any]]] = [
    ("other_person", {"sub": "someone-else"}),
    ("nonce_mismatch", {"nonce": "0" * 64}),
    ("nonce_mismatch", {"nonce": None}),
    ("auth_time_before_challenge", {"auth_time": int(time.time()) - 3600}),
    ("auth_time_before_challenge", {"auth_time": None}),
    ("auth_time_before_challenge", {"auth_time": "now"}),
    ("acr_not_touch_level", {"acr": "1"}),
    ("acr_not_touch_level", {"acr": "meho-approve"}),
    ("acr_not_touch_level", {"acr": "MEHO-TOUCH"}),
    ("acr_not_touch_level", {"acr": None}),
    ("amr_without_passkey", {"amr": ["pwd"]}),
    ("amr_without_passkey", {"amr": []}),
    ("amr_without_passkey", {"amr": "hwk"}),
    ("amr_without_passkey", {"amr": None}),
    ("id_token_invalid", {"key": _OTHER_KEY}),
    ("id_token_invalid", {"audience": "meho-cli"}),
    ("id_token_invalid", {"expires_in": -3600}),
]


@pytest.mark.parametrize(
    ("reason", "changes"),
    _FAILED_CLAIMS,
    ids=[
        f"{reason}-{'-'.join(changes)}-{index}"
        for index, (reason, changes) in enumerate(_FAILED_CLAIMS)
    ],
)
def test_each_failed_check_is_recorded_with_its_reason_and_does_not_block(
    monkeypatch: pytest.MonkeyPatch, reason: str, changes: dict[str, Any]
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge, **changes)))

    assert response.status_code == 302, response.text
    assert response.headers["location"] == f"/ui/approvals/{touch.rid}/touch"
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {"result": reason, "challenge_id": str(challenge.id)}
    touch.resume.assert_awaited_once()
    # A touch that failed leaves its challenge unused.
    (row,) = _challenges()
    assert row.used_at is None


def test_a_passkey_in_amr_alone_is_not_a_touch(monkeypatch: pytest.MonkeyPatch) -> None:
    """``amr`` can still name the passkey on a normal login shortly after a touch."""
    touch = _Touch()
    challenge = touch.begin()
    token = touch.id_token(challenge, acr="1", amr=["hwk"])
    touch.callback(monkeypatch, touch.answer(token))
    assert touch.recorded() == {"result": "acr_not_touch_level", "challenge_id": str(challenge.id)}


@pytest.mark.parametrize(
    ("reason", "answer"),
    [
        ("id_token_missing", {"access_token": "a", "refresh_token": "r", "expires_in": 60}),
        ("id_token_missing", {"access_token": "a", "id_token": ""}),
        ("code_exchange_failed", httpx2.Response(400, json={"error": "invalid_grant"})),
        ("keycloak_unreachable", httpx2.ConnectError("no route")),
    ],
    ids=["no-id-token", "empty-id-token", "keycloak-says-no", "keycloak-not-reachable"],
)
def test_a_failed_token_request_is_recorded_and_does_not_block(
    monkeypatch: pytest.MonkeyPatch, reason: str, answer: Any
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    response = touch.callback(monkeypatch, answer)
    assert response.status_code == 302, response.text
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {"result": reason, "challenge_id": str(challenge.id)}


def _not_json_bodies() -> dict[str, bytes]:
    """Token answers that are not a JSON object, built at run time."""
    word = secrets.token_hex(4)
    return {
        "html": f"<html><body>Sign in {word}</body></html>".encode(),
        "empty": b"",
        "json-list": json.dumps(["not", "an", "object"]).encode(),
        "json-null": b"null",
        "json-number": str(secrets.randbelow(1000)).encode(),
        "json-text": json.dumps(word).encode(),
        "cut-off-object": json.dumps({"id_token": word})[:-1].encode(),
        "not-utf8": b"\xff\xfe" + word.encode(),
    }


@pytest.mark.parametrize("body", list(_not_json_bodies().values()), ids=list(_not_json_bodies()))
def test_a_token_answer_that_cannot_be_read_is_recorded_and_does_not_block(
    monkeypatch: pytest.MonkeyPatch, body: bytes
) -> None:
    """Keycloak, or a proxy in front of it, answers ``200`` with no token answer."""
    touch = _Touch()
    challenge = touch.begin()
    response = touch.callback(monkeypatch, httpx2.Response(200, content=body))
    assert response.status_code == 302, response.text
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {"result": "token_not_readable", "challenge_id": str(challenge.id)}
    touch.resume.assert_awaited_once()
    # The sign-in check of today made the proof.
    auth = _decision_approval_auth(touch.rid)
    assert isinstance(auth, dict)
    assert auth["method"] == "session"
    (row,) = _challenges()
    assert row.used_at is None


#: The fields of a token answer that MEHO reads with a type (``_TokenAnswer``).
_TEXT_FIELDS = ("id_token", "access_token", "refresh_token", "token_type", "scope")
_NUMBER_FIELDS = ("expires_in", "refresh_expires_in")


def _wrong_types() -> dict[str, tuple[str, object]]:
    """One token answer field with a value of the wrong type, for each field and type."""
    number = secrets.randbelow(900) + 100
    common: list[object] = [{"seconds": number}, [str(number)], True, number + 0.5]
    cases: dict[str, tuple[str, object]] = {}
    for field in _TEXT_FIELDS:
        for value in [*common, number]:
            cases[f"{field}-{type(value).__name__}"] = (field, value)
    for field in _NUMBER_FIELDS:
        for value in [*common, str(number), float("inf")]:
            label = "inf" if value == float("inf") else type(value).__name__
            cases[f"{field}-{label}"] = (field, value)
    return cases


@pytest.mark.parametrize(
    ("field", "value"), list(_wrong_types().values()), ids=list(_wrong_types())
)
def test_a_token_answer_with_a_field_of_the_wrong_type_is_recorded_and_does_not_block(
    monkeypatch: pytest.MonkeyPatch, field: str, value: object
) -> None:
    """A good touch, but one field of the JSON answer has the wrong type: ``token_not_readable``."""
    touch = _Touch()
    challenge = touch.begin()
    answer = {**touch.answer(touch.id_token(challenge)), field: value}
    body = json.dumps(answer).encode()
    response = touch.callback(
        monkeypatch,
        httpx2.Response(200, content=body, headers={"content-type": "application/json"}),
    )
    assert response.status_code == 302, response.text
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {"result": "token_not_readable", "challenge_id": str(challenge.id)}
    touch.resume.assert_awaited_once()


@pytest.mark.parametrize("field", ["id_token", "access_token", "refresh_token", "expires_in"])
def test_a_token_answer_without_a_field_does_not_block(
    monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    """Only the ID token is needed: without it the reason is ``id_token_missing``."""
    touch = _Touch()
    challenge = touch.begin()
    answer = touch.answer(touch.id_token(challenge))
    del answer[field]
    response = touch.callback(monkeypatch, answer)
    assert response.status_code == 302, response.text
    assert _request_status(touch.rid) == _APPROVED
    result = "id_token_missing" if field == "id_token" else TOUCH_OK
    assert touch.recorded() == {"result": result, "challenge_id": str(challenge.id)}


def test_a_touch_keycloak_refused_is_recorded_and_does_not_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    state = touch.query["state"][0]
    response = touch.callback(
        monkeypatch,
        touch.answer(None),
        query=f"error=access_denied&error_description=cancelled&state={state}",
    )
    assert response.status_code == 302, response.text
    assert touch.calls == []
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {"result": "keycloak_refused", "challenge_id": str(challenge.id)}


@pytest.mark.parametrize("keys_answer", ["503", "html"])
def test_realm_keys_that_cannot_be_loaded_are_recorded_and_do_not_block(
    monkeypatch: pytest.MonkeyPatch, keys_answer: str
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    touch.calls = _patch_token_endpoint(monkeypatch, touch.answer(touch.id_token(challenge)))
    touch.client.cookies.delete(SESSION_COOKIE_NAME)
    state = touch.query["state"][0]
    with (
        respx.mock(assert_all_called=False) as router,
        touch.signed_in(),
        patch(_RESUME_DISPATCH, touch.resume),
    ):
        _mock_oidc_metadata(router)
        if keys_answer == "html":
            router.get(url__regex=r".*/certs").respond(200, html="<html>maintenance</html>")
        else:
            router.get(url__regex=r".*/certs").respond(503)
        page = touch.client.get(f"/ui/auth/callback?code=c&state={state}")
    assert page.status_code == 200, page.text
    response = touch.finish(page)
    assert response.status_code == 302, response.text
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {"result": "keys_unavailable", "challenge_id": str(challenge.id)}


def _change_request(request_id: uuid.UUID) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = await session.get(ApprovalRequest, request_id)
            assert row is not None
            row.params_hash = "f" * 64

    _run(_do())


def test_a_used_challenge_is_recorded_and_does_not_block(monkeypatch: pytest.MonkeyPatch) -> None:
    touch = _Touch()
    challenge = touch.begin()
    _set_challenge(challenge.id, used_at=datetime.now(UTC))
    touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {"result": "used", "challenge_id": str(challenge.id)}


def test_an_ended_challenge_is_recorded_and_does_not_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    _set_challenge(challenge.id, expires_at=datetime.now(UTC) - timedelta(seconds=1))
    touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {"result": "expired", "challenge_id": str(challenge.id)}


def test_a_request_that_changed_after_the_card_is_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    touch = _Touch()
    challenge = touch.begin()
    _change_request(touch.rid)
    touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert touch.recorded() == {"result": "request_changed", "challenge_id": str(challenge.id)}
    (row,) = _challenges()
    assert row.used_at is None


def test_a_challenge_that_is_gone_is_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    touch = _Touch()
    challenge = touch.begin()

    async def _delete() -> None:
        async with get_sessionmaker()() as session, session.begin():
            await session.delete(await session.get(ApprovalPresenceChallenge, challenge.id))

    _run(_delete())
    touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {"result": "not_found", "challenge_id": str(challenge.id)}


# ---------------------------------------------------------------------------
# The way back: what is refused, and the sign-in check that still decides
# ---------------------------------------------------------------------------


def test_a_callback_with_another_persons_console_session_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    other_session = _seed_session_sync(tenant_id=_TENANT_A, operator_sub="op-other")
    response = touch.callback(
        monkeypatch, touch.answer(touch.id_token(challenge)), session_cookie=other_session
    )
    assert response.status_code == 403, response.text
    assert "approval_touch_other_session" in response.text
    assert touch.calls == []
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()
    (row,) = _challenges()
    assert row.used_at is None


def test_a_callback_for_an_ended_console_session_goes_to_the_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()

    async def _revoke() -> None:
        async with get_sessionmaker()() as session, session.begin():
            await revoke_session(session, touch.session_id)

    _run(_revoke())
    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert response.status_code == 302
    assert response.headers["location"].startswith("/ui/auth/login?return_to=")
    assert touch.calls == []
    assert _request_status(touch.rid) == _PENDING


def test_a_callback_from_a_browser_that_did_not_start_the_touch_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    touch.calls = _patch_token_endpoint(monkeypatch, touch.answer(touch.id_token(challenge)))
    other_browser = TestClient(console_app(), base_url="https://testserver", follow_redirects=False)
    state = touch.query["state"][0]
    with respx.mock(assert_all_called=False) as router:
        _mock_oidc_metadata(router, jwks=public_jwks(touch.key))
        response = other_browser.get(f"/ui/auth/callback?code=c&state={state}")
    assert response.status_code == 400
    assert touch.calls == []
    assert _request_status(touch.rid) == _PENDING


def test_a_second_callback_with_the_same_state_approves_nothing_more(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    answer = touch.answer(touch.id_token(challenge))
    page = touch.back(monkeypatch, answer)
    assert touch.finish(page).status_code == 302
    again = touch.back(monkeypatch, answer)
    assert again.status_code == 400
    assert touch.calls == []
    # The next step cannot be loaded a second time either.
    assert touch.finish(page).status_code == 400
    touch.resume.assert_awaited_once()


def test_the_approval_sign_in_callback_refuses_the_state_of_a_touch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    touch.calls = _patch_token_endpoint(monkeypatch, touch.answer(touch.id_token(challenge)))
    state = touch.query["state"][0]
    with respx.mock(assert_all_called=False) as router:
        _mock_oidc_metadata(router, jwks=public_jwks(touch.key))
        response = touch.client.get(f"/ui/auth/approval-callback?code=c&state={state}")
    assert response.status_code == 400
    assert touch.calls == []
    assert _request_status(touch.rid) == _PENDING


def test_the_fresh_sign_in_of_your_own_change_of_rights_still_decides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A good touch does not approve your own change of rights when the sign-in is too old."""
    touch = _Touch()
    _make_it_the_reviewers_own_change_of_rights(touch.rid)
    touch.operator = _console_admin()
    challenge = touch.begin()
    touch.operator = _console_admin(sign_in_age=3600)
    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))
    # The page says at once why nothing was approved; the address carries no result.
    # It has the HTTP status of the refusal.
    assert response.status_code == 401, response.text
    assert 'data-testid="approval-touch-status">pending<' in response.text
    assert "MEHO did not approve the request: your sign-in is too old for an approval." in (
        response.text
    )
    assert "Keycloak confirmed your passkey touch." in response.text
    assert "MEHO approved the request" not in response.text
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()
    # Nothing was approved, so the challenge is not used.
    (row,) = _challenges()
    assert row.used_at is None


def test_a_request_decided_in_the_meantime_is_not_approved_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()

    async def _reject() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = await session.get(ApprovalRequest, touch.rid)
            assert row is not None
            row.status = ApprovalRequestStatus.REJECTED.value

    _run(_reject())
    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert response.status_code == 409, response.text
    assert 'data-testid="approval-touch-status">rejected<' in response.text
    assert "it was already decided, or its time has passed" in response.text
    assert "MEHO approved the request" not in response.text
    assert _request_status(touch.rid) == ApprovalRequestStatus.REJECTED.value
    touch.resume.assert_not_awaited()


#: The sentences of the approve dialog when the check of the login that asked refuses.
_LIST_UNREADABLE_TEXT = (
    "MEHO cannot check the block list at this moment, so this request is not "
    "approved. It waits: try the approve in a moment."
)
_ASKER_BLOCKED_TEXT = (
    "The login that asked is blocked, so this request is not approved. "
    "It waits: approve it when the block is lifted, or reject it."
)


@pytest.mark.parametrize(
    ("unreadable", "text"),
    [
        pytest.param(True, _LIST_UNREADABLE_TEXT, id="list-unreadable"),
        pytest.param(False, _ASKER_BLOCKED_TEXT, id="asker-blocked"),
    ],
)
def test_a_touch_whose_asker_check_refuses_says_why_the_request_waits(
    monkeypatch: pytest.MonkeyPatch, unreadable: bool, text: str
) -> None:
    touch = _Touch()
    challenge = touch.begin()

    async def _asker_check(*_args: Any, **_kwargs: Any) -> bool:
        if unreadable:
            raise PrincipalBlockUnavailableError("OperationalError")
        return True

    monkeypatch.setattr(approval_queue, "is_principal_blocked", _asker_check)
    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert response.status_code == 409, response.text
    assert 'data-testid="approval-touch-status">pending<' in response.text
    assert text in response.text
    assert "it was already decided, or its time has passed" not in response.text
    assert "MEHO approved the request" not in response.text
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()


def _audited_app() -> FastAPI:
    """A console app with the audit middleware, innermost as in production."""
    app = build_console_app()
    app.user_middleware.append(Middleware(AuditMiddleware))
    return app


def _finish_rows(request_id: uuid.UUID) -> list[AuditLog]:
    async def _do() -> list[AuditLog]:
        async with get_sessionmaker()() as session:
            rows = await session.execute(
                select(AuditLog).where(AuditLog.path == f"/ui/approvals/{request_id}/touch/finish")
            )
            return list(rows.scalars())

    return _run(_do())


@pytest.mark.parametrize(
    ("retired", "event_class"),
    [(False, "legacy_request"), (True, "policy_decision")],
    ids=["wrapper-rows-on", "wrapper-rows-retired"],
)
def test_a_refused_approve_of_a_touch_is_a_refusal_row_in_the_audit(
    monkeypatch: pytest.MonkeyPatch, retired: bool, event_class: str
) -> None:
    """Your own change of rights with a sign-in that is too old: the audit keeps the refusal.

    Also with the wrapper rows retired.
    """
    monkeypatch.setenv("REQUEST_USAGE_RETENTION_DAYS", "30")
    monkeypatch.setenv("AUDIT_WRAPPER_ROWS_RETIRED", "true" if retired else "false")
    get_settings.cache_clear()
    touch = _Touch()
    touch.client = TestClient(_audited_app(), base_url="https://testserver", follow_redirects=False)
    touch.client.cookies.set(SESSION_COOKIE_NAME, str(touch.session_id))
    touch.client.cookies.set(CSRF_COOKIE_NAME, touch.csrf)
    _make_it_the_reviewers_own_change_of_rights(touch.rid)
    touch.operator = _console_admin()
    challenge = touch.begin()
    touch.operator = _console_admin(sign_in_age=3600)
    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert response.status_code == 401, response.text
    assert _request_status(touch.rid) == _PENDING
    (row,) = _finish_rows(touch.rid)
    assert (row.event_class, row.status_code, row.operator_sub) == (
        event_class,
        401,
        _REVIEWER_SUB,
    )
    assert row.payload["outcome"] == "refused"


def test_a_normal_console_login_still_makes_a_session(monkeypatch: pytest.MonkeyPatch) -> None:
    """The login callback is unchanged for a ``state`` that is not a touch."""
    _seed_tenant(_TENANT_A, "tenant-a")
    key = make_rsa_keypair("test-kid")
    access = mint_token(key, sub=_REVIEWER_SUB, tenant_id=str(_TENANT_A))
    _patch_token_endpoint(
        monkeypatch, {"access_token": access, "refresh_token": "r", "expires_in": 900}
    )
    client = TestClient(console_app(), base_url="https://testserver", follow_redirects=False)
    with respx.mock(assert_all_called=False) as router:
        _mock_oidc_metadata(router, jwks=public_jwks(key))
        login = client.get("/ui/auth/login?return_to=/ui/approvals")
        query = parse_qs(urlparse(login.headers["location"]).query)
        assert "nonce" not in query
        assert "acr_values" not in query
        response = client.get(f"/ui/auth/callback?code=c&state={query['state'][0]}")
    assert response.status_code == 302, response.text
    assert SESSION_COOKIE_NAME in response.headers["set-cookie"]


# ---------------------------------------------------------------------------
# The result page
# ---------------------------------------------------------------------------


def _page(touch: _Touch, query: str) -> str:
    with respx.mock(assert_all_called=False), touch.signed_in():
        response = touch.client.get(f"/ui/approvals/{touch.rid}/touch{query}")
    assert response.status_code == 200, response.text
    return str(response.text)


@pytest.mark.parametrize(
    "query",
    ["", "?touch=ok", "?touch=expired", "?refused=401&touch=ok", "?touch=%3Cb%3Enot-a-result"],
    ids=["no-query", "touch-ok", "touch-expired", "refused", "unknown"],
)
def test_the_result_page_of_a_waiting_request_takes_nothing_from_the_address(query: str) -> None:
    """A value in the address cannot make the page say that MEHO approved or refused."""
    touch = _Touch()
    page = _page(touch, query)
    assert 'data-testid="approval-touch-status">pending<' in page
    assert 'data-testid="approval-touch-outcome"' not in page
    assert 'data-testid="approval-touch-refused"' not in page
    assert "approved" not in page
    assert "Keycloak confirmed your passkey touch." not in page
    assert "The passkey touch took too long." not in page
    assert "not-a-result" not in page
    assert _challenges() == []


def test_the_result_page_shows_the_stored_result_of_a_good_touch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))
    page = _page(touch, urlparse(response.headers["location"]).query)
    assert 'data-testid="approval-touch-status">approved<' in page
    assert "Keycloak confirmed your passkey touch." in page
    assert "as before" not in page
    # A changed value in the address changes nothing.
    assert _page(touch, "?touch=expired&refused=401") == page


def test_the_result_page_shows_the_stored_result_of_a_failed_touch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    touch.callback(monkeypatch, touch.answer(touch.id_token(challenge, acr="1")))
    page = _page(touch, "?touch=ok")
    assert 'data-testid="approval-touch-status">approved<' in page
    assert "The sign-in did not reach the passkey touch level." in page
    assert "MEHO approved the request with your sign-in, as before." in page
    assert "Keycloak confirmed your passkey touch." not in page


def _second_operator(touch: _Touch) -> None:
    """Open the next pages as another admin of the same tenant, in their own console session."""
    second_sub = f"second-{uuid.uuid4().hex[:8]}"
    other_session = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=second_sub)
    touch.operator = _operator(tenant_id=_TENANT_A, sub=second_sub, role=TenantRole.TENANT_ADMIN)
    touch.client = _client(other_session)


def _result_section(page: str) -> str:
    return page.split('data-testid="approval-touch-result"')[1].split("</section>")[0]


def test_the_result_page_credits_the_touch_only_to_the_person_who_approved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert "Keycloak confirmed your passkey touch." in _page(touch, "")
    _second_operator(touch)
    page = _page(touch, "")
    assert 'data-testid="approval-touch-status">approved<' in page
    assert "Keycloak confirmed the passkey touch of the approver." in page
    assert "your" not in _result_section(page)


def test_the_result_page_of_a_failed_touch_names_no_sign_in_of_another_person(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    challenge = touch.begin()
    touch.callback(monkeypatch, touch.answer(touch.id_token(challenge, acr="1")))
    _second_operator(touch)
    page = _page(touch, "")
    assert "The sign-in did not reach the passkey touch level." in page
    assert "MEHO approved the request with the sign-in of the approver." in page
    assert "your" not in _result_section(page)


def test_the_result_page_of_an_approve_without_a_touch_shows_only_the_status() -> None:
    touch = _Touch()
    touch.card()
    assert _approve_without_a_passkey(touch).status_code == 200
    page = _page(touch, "?touch=ok")
    assert 'data-testid="approval-touch-status">approved<' in page
    assert 'data-testid="approval-touch-outcome"' not in page


def test_the_result_page_of_another_tenants_request_is_404() -> None:
    touch = _Touch()
    _seed_tenant(_TENANT_B, "tenant-b")
    touch.rid = _seed_touch_request(tenant_id=_TENANT_B)
    with respx.mock(assert_all_called=False), touch.signed_in():
        assert touch.client.get(f"/ui/approvals/{touch.rid}/touch").status_code == 404


def test_every_result_has_a_sentence() -> None:
    reasons = {reason for reason, _changes in _FAILED_CLAIMS} | {
        TOUCH_OK,
        "keycloak_refused",
        "code_exchange_failed",
        "keycloak_unreachable",
        "token_not_readable",
        "id_token_missing",
        "keys_unavailable",
        "not_started_keycloak_unavailable",
        "not_started_not_configured",
        "not_started_counter_unavailable",
        "not_started_rate_limited",
        "not_found",
        "used",
        "expired",
        "request_changed",
        "grant_changed",
    }
    assert reasons == set(TOUCH_RESULT_TEXT)


# ---------------------------------------------------------------------------
# The claim checks alone, and the setting
# ---------------------------------------------------------------------------

_CREATED = datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
_GOOD_CLAIMS: dict[str, Any] = {
    "sub": "op-42",
    "nonce": "a" * 64,
    "auth_time": int(_CREATED.timestamp()) + 5,
    "acr": "meho-touch",
    "amr": ["hwk"],
}


def _check(**changes: Any) -> str:
    claims = {**_GOOD_CLAIMS, **changes}
    return check_touch_claims(
        claims, sub="op-42", binding_hash="a" * 64, challenge_created_at=_CREATED
    )


def test_the_claim_checks_pass_a_good_token_and_name_each_failure() -> None:
    assert _check() == TOUCH_OK
    assert _check(sub="op-43") == "other_person"
    assert _check(nonce="b" * 64) == "nonce_mismatch"
    assert _check(nonce=7) == "nonce_mismatch"
    assert _check(acr="2") == "acr_not_touch_level"
    assert _check(amr=["otp", "pwd"]) == "amr_without_passkey"
    assert _check(amr=["pwd", "hwk"]) == TOUCH_OK


def test_a_sign_in_from_before_the_challenge_is_not_a_touch() -> None:
    """The times are compared in whole seconds, with one second of clock leeway (#6216)."""
    created = int(_CREATED.timestamp())
    assert TOUCH_CLOCK_LEEWAY_SECONDS == 1
    assert _check(auth_time=created - 2) == "auth_time_before_challenge"
    assert _check(auth_time=created - 1) == TOUCH_OK
    assert _check(auth_time=created) == TOUCH_OK
    assert _check(auth_time=created + 1) == TOUCH_OK
    assert _check(auth_time=created - 30) == "auth_time_before_challenge"
    assert _check(auth_time=True) == "auth_time_before_challenge"
    assert _check(auth_time=float(created + 5)) == "auth_time_before_challenge"


def test_a_challenge_made_late_in_a_second_takes_a_sign_in_of_that_second() -> None:
    late = _CREATED.replace(microsecond=999_999)
    claims = {**_GOOD_CLAIMS, "auth_time": int(_CREATED.timestamp())}
    assert (
        check_touch_claims(claims, sub="op-42", binding_hash="a" * 64, challenge_created_at=late)
        == TOUCH_OK
    )


@pytest.mark.parametrize(
    ("seconds", "result"),
    [(-2, "auth_time_before_challenge"), (-1, "ok"), (0, "ok"), (1, "ok")],
    ids=["two-seconds-before", "one-second-before", "the-same-second", "one-second-after"],
)
def test_the_sign_in_time_of_the_touch_is_recorded_against_the_challenge(
    monkeypatch: pytest.MonkeyPatch, seconds: int, result: str
) -> None:
    """Through the whole way back: a sign-in two seconds before the challenge is no touch.

    One second before is a clock of Keycloak a little behind the clock of MEHO (#6216).
    """
    touch = _Touch()
    challenge = touch.begin()
    made = int(challenge.created_at.replace(tzinfo=UTC).timestamp())
    token = touch.id_token(challenge, auth_time=made + seconds)
    touch.callback(monkeypatch, touch.answer(token))
    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {"result": result, "challenge_id": str(challenge.id)}


@pytest.mark.parametrize("value", ["on", "require", "observ", "1"])
def test_an_unknown_value_of_the_switch_stops_the_start(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", value)
    get_settings.cache_clear()
    allowed = "off, observe, required"
    with pytest.raises(ValueError, match=f"APPROVAL_PRESENCE_TOUCH must be one of: {allowed}"):
        get_settings()


def test_the_switch_is_off_by_default_and_reads_any_case(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("APPROVAL_PRESENCE_TOUCH")
    get_settings.cache_clear()
    assert get_settings().approval_presence_touch == "off"
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", " Observe ")
    get_settings.cache_clear()
    settings: Settings = get_settings()
    assert settings.approval_presence_touch == "observe"
    assert build_features_block(settings)["approval_queue"]["presence_touch"] == "observe"


def test_no_touch_challenge_is_left_for_a_tenant_that_only_looked() -> None:
    """Opening the approval window alone makes no challenge row."""
    touch = _Touch()
    _modal(touch)

    async def _count() -> int:
        async with get_sessionmaker()() as session:
            return int(
                (
                    await session.execute(select(func.count(ApprovalPresenceChallenge.id)))
                ).scalar_one()
            )

    assert _run(_count()) == 0
