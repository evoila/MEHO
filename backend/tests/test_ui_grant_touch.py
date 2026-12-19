# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""With the touch required, the console changes a standing grant only after a passkey touch (#6220).

On the Permission grants page (``/ui/grants``), issuing a grant (also an
agent grant with an expiry, which raises an agent for a time) or revoking
one shows the touch card first: the grant change and a match code. The
change is made only after a good touch for exactly that change, and its
audit row records the touch (``grant_touch``). A failed touch, a changed
grant change, or the grant of another tenant changes nothing. The agent
grants console sends every grant change to that page. With ``observe``
the page changes a grant at once, as before.

The harness is the one of ``test_ui_approvals_touch.py``: a fake Keycloak
and a console session.
"""

from __future__ import annotations

import asyncio
import html
import json
import re
import uuid
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from typing import Any
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlparse

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AgentPermission,
    ApprovalPresenceChallenge,
    AuditLog,
    ServicePrincipalGrant,
)
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.routes import SESSION_COOKIE_NAME
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from meho_backplane.ui.routes.agents.grants.forms import TOUCH_ON_GRANTS_PAGE
from tests.conftest import public_jwks
from tests.test_ui_agent_grants import _future_iso, _register_principal, _seed_grant
from tests.test_ui_approvals_touch import (
    _HX_HEADERS,
    _TENANT_A,
    _TENANT_B,
    _audited_app,
    _bff_env,
    _challenges,
    _finish_address,
    _Touch,
    console_app_guard,
)
from tests.test_ui_auth_flow import _AUTHORIZATION_ENDPOINT, _mock_oidc_metadata
from tests.test_ui_unified_grants import _seed_service

__all__ = ["_bff_env", "console_app_guard"]

_LIFT = (
    "meho_backplane.ui.routes.grants._lift_operator",
    "meho_backplane.ui.routes.agents.operator._lift_operator",
    "meho_backplane.ui.routes.agents.grants.operator._lift_operator",
)

_SERVICE_FORM = {
    "kind": "service",
    "principal_sub": "service:new",
    "op": "POST:/vcenter/vm?action=start",
    "connector_id": "vmware-rest-9.0",
    "target_ids": "",
    "reason": "needed for inventory",
    "expires_at": "",
}


def _switch(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", value)
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _required(_bff_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    _switch(monkeypatch, "required")


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


def _count(model: Any, *where: Any) -> int:
    async def _do() -> int:
        async with get_sessionmaker()() as session:
            query = select(func.count()).select_from(model).where(*where)
            return int((await session.execute(query)).scalar_one())

    return int(_run(_do()))


def _finish_audit_payloads() -> list[dict[str, Any]]:
    async def _do() -> list[dict[str, Any]]:
        async with get_sessionmaker()() as session:
            rows = await session.execute(
                select(AuditLog.payload).where(AuditLog.path == "/ui/grants/touch/finish")
            )
            return [dict(row) for row in rows.scalars()]

    return list(_run(_do()))


def _card_form(text: str) -> tuple[str, str]:
    """The challenge id and the grant change that the touch card posts."""
    challenge = re.search(r'name="challenge_id" value="([^"]+)"', text)
    card = re.search(r'name="card" value="([^"]+)"', text)
    assert challenge is not None and card is not None, text
    return challenge.group(1), html.unescape(card.group(1))


class _GrantTouch(_Touch):
    """One grant touch in progress, in a console session of an Admin, with the audit on."""

    def __init__(self) -> None:
        super().__init__()
        self.client = TestClient(
            _audited_app(), base_url="https://testserver", follow_redirects=False
        )
        self.client.cookies.set(SESSION_COOKIE_NAME, str(self.session_id))
        self.client.cookies.set(CSRF_COOKIE_NAME, self.csrf)

    @contextmanager
    def signed_in(self) -> Iterator[None]:
        with ExitStack() as stack:
            stack.enter_context(super().signed_in())
            for target in _LIFT:
                stack.enter_context(
                    patch(target, new_callable=AsyncMock, return_value=self.operator)
                )
            yield

    def post(self, path: str, data: dict[str, str] | None = None) -> Any:
        with respx.mock(assert_all_called=False), self.signed_in():
            return self.client.post(
                path, data=data or {}, headers={**_HX_HEADERS, CSRF_HEADER_NAME: self.csrf}
            )

    def start_grant(self, challenge_id: str, card: str) -> Any:
        with respx.mock(assert_all_called=False) as router, self.signed_in():
            _mock_oidc_metadata(router, jwks=public_jwks(self.key))
            response = self.client.post(
                "/ui/grants/touch/start",
                data={"challenge_id": challenge_id, "card": card},
                headers={**_HX_HEADERS, CSRF_HEADER_NAME: self.csrf},
            )
        location = response.headers.get("HX-Redirect")
        if location:
            self.query = parse_qs(urlparse(location).query)
        return response

    def begin_grant(
        self, path: str, data: dict[str, str] | None = None
    ) -> ApprovalPresenceChallenge:
        """Open the touch card of a grant change and click "Touch to confirm"."""
        card = self.post(path, data)
        assert card.status_code == 200, card.text
        assert 'data-testid="grant-touch-card"' in card.text
        challenge_id, grant_card = _card_form(card.text)
        started = self.start_grant(challenge_id, grant_card)
        assert started.status_code == 204, started.text
        assert started.headers["HX-Redirect"].startswith(_AUTHORIZATION_ENDPOINT)
        (challenge,) = [row for row in _challenges() if str(row.id) == challenge_id]
        return challenge


def test_issuing_a_grant_shows_the_touch_card_and_writes_nothing() -> None:
    touch = _GrantTouch()

    response = touch.post("/ui/grants/create", _SERVICE_FORM)

    assert response.status_code == 200, response.text
    assert "Issue this grant with your passkey" in response.text
    for shown in ("service:new", "POST:/vcenter/vm?action=start", "needed for inventory"):
        assert html.escape(shown) in response.text or shown in response.text
    assert re.search(r'data-testid="grant-touch-match-code">[2-9A-Z]{6}<', response.text)
    assert "Approve without" not in response.text
    (challenge,) = _challenges()
    assert challenge.request_ids == []
    assert _count(ServicePrincipalGrant) == 0


def test_a_good_touch_makes_the_shown_grant_and_records_the_touch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _GrantTouch()
    challenge = touch.begin_grant("/ui/grants/create", _SERVICE_FORM)

    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))

    assert response.status_code == 302, response.text
    assert response.headers["location"] == "/ui/grants"
    assert _count(ServicePrincipalGrant, ServicePrincipalGrant.principal_sub == "service:new") == 1
    (payload,) = _finish_audit_payloads()
    assert payload["op_id"] == "service_grant.create"
    proof = payload["grant_touch"]
    assert proof["method"] == "passkey_touch"
    assert proof["presence"]["acr"] == "meho-touch"
    assert proof["binding"]["hash"] == challenge.binding_hash
    assert proof["binding"]["challenge_id"] == str(challenge.id)
    assert challenge.server_random not in json.dumps(payload)
    (row,) = _challenges()
    assert row.used_at is not None


@pytest.mark.parametrize(
    "changes",
    [{"acr": "1"}, {"amr": ["pwd"]}, {"nonce": "f" * 64}, {"sub": "someone-else"}],
    ids=["password-level", "no-passkey-in-amr", "touch-for-another-change", "other-person"],
)
def test_a_failed_touch_makes_no_grant(
    monkeypatch: pytest.MonkeyPatch, changes: dict[str, object]
) -> None:
    touch = _GrantTouch()
    challenge = touch.begin_grant("/ui/grants/create", _SERVICE_FORM)

    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge, **changes)))

    assert response.status_code == 401, response.text
    assert "MEHO did not make the grant change" in response.text
    assert _count(ServicePrincipalGrant) == 0
    assert all(row.used_at is None for row in _challenges())


def test_a_grant_change_that_differs_from_the_card_starts_no_touch() -> None:
    """A card form with other grant fields starts no touch and makes no new challenge."""
    touch = _GrantTouch()
    card = touch.post("/ui/grants/create", _SERVICE_FORM)
    challenge_id, grant_card = _card_form(card.text)
    changed = grant_card.replace("service:new", "service:other")

    response = touch.start_grant(challenge_id, changed)

    assert response.status_code == 200, response.text
    assert "HX-Redirect" not in response.headers
    assert 'data-testid="grant-touch-closed"' in response.text
    assert "service:other" not in response.text
    assert len(_challenges()) == 1
    assert all(row.used_at is None for row in _challenges())
    assert _count(ServicePrincipalGrant) == 0


def test_a_card_form_that_is_not_a_grant_change_is_refused() -> None:
    touch = _GrantTouch()
    card = touch.post("/ui/grants/create", _SERVICE_FORM)
    challenge_id, _grant_card = _card_form(card.text)

    for bad in ("not json", "[]"):
        assert touch.start_grant(challenge_id, bad).status_code == 422


def test_an_agent_grant_with_an_expiry_is_made_after_a_good_touch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Raising an agent for a time is an agent grant with an expiry: it needs the touch."""
    touch = _GrantTouch()
    _register_principal(_TENANT_A, "agent:new")
    form = {
        "kind": "agent",
        "principal_sub": "agent:new",
        "op": "vault.kv.*",
        "target_scope": "*",
        "verdict": "auto-execute",
        "expires_at": _future_iso(),
    }
    challenge = touch.begin_grant("/ui/grants/create", form)
    assert _count(AgentPermission) == 0

    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))

    assert response.status_code == 302, response.text
    assert _count(AgentPermission, AgentPermission.expires_at.is_not(None)) == 1
    (payload,) = _finish_audit_payloads()
    assert payload["op_id"] == "agent.grant.create"
    assert payload["grant_touch"]["binding"]["hash"] == challenge.binding_hash


@pytest.mark.parametrize("kind", ["agent", "service"])
def test_revoking_a_grant_needs_the_touch_and_a_good_touch_revokes_it(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    touch = _GrantTouch()
    grant_id = _seed_grant(tenant_id=_TENANT_A) if kind == "agent" else _seed_service(_TENANT_A)
    challenge = touch.begin_grant(f"/ui/grants/{kind}/{grant_id}/revoke")
    assert _count(AgentPermission) + _count(ServicePrincipalGrant) == 1
    assert _count(ServicePrincipalGrant, ServicePrincipalGrant.revoked_at.is_not(None)) == 0

    response = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))

    assert response.status_code == 302, response.text
    if kind == "agent":
        assert _count(AgentPermission) == 0
    else:
        assert _count(ServicePrincipalGrant, ServicePrincipalGrant.revoked_at.is_not(None)) == 1
    (payload,) = _finish_audit_payloads()
    assert payload["op_id"] == f"{'agent.grant' if kind == 'agent' else 'service_grant'}.revoke"
    assert payload["grant_touch"]["method"] == "passkey_touch"


@pytest.mark.parametrize("kind", ["agent", "service"])
def test_the_revoke_of_another_tenants_grant_is_404_and_starts_no_touch(kind: str) -> None:
    touch = _GrantTouch()
    grant_id = _seed_grant(tenant_id=_TENANT_B) if kind == "agent" else _seed_service(_TENANT_B)

    response = touch.post(f"/ui/grants/{kind}/{grant_id}/revoke")

    assert response.status_code == 404, response.text
    assert _challenges() == []


def test_the_revoke_of_an_unknown_grant_is_404() -> None:
    touch = _GrantTouch()

    assert touch.post(f"/ui/grants/service/{uuid.uuid4()}/revoke").status_code == 404
    assert touch.post(f"/ui/grants/other/{uuid.uuid4()}/revoke").status_code == 404
    assert _challenges() == []


def test_a_grant_touch_does_not_finish_an_approval(monkeypatch: pytest.MonkeyPatch) -> None:
    """The flow of a grant touch is refused on the next step of an approve."""
    touch = _GrantTouch()
    challenge = touch.begin_grant("/ui/grants/create", _SERVICE_FORM)
    page = touch.back(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert _finish_address(page.text).startswith("/ui/grants/touch/finish?state=")
    state = touch.query["state"][0]

    touch.client.cookies.set(SESSION_COOKIE_NAME, str(touch.session_id))
    with respx.mock(assert_all_called=False), touch.signed_in():
        response = touch.client.get(f"/ui/approvals/{touch.rid}/touch/finish?state={state}")

    assert response.status_code == 400, response.text
    assert _count(ServicePrincipalGrant) == 0


def test_the_agent_grants_console_sends_grant_changes_to_the_grants_page() -> None:
    touch = _GrantTouch()
    _register_principal(_TENANT_A, "agent:new")
    grant_id = _seed_grant(tenant_id=_TENANT_A)
    form = {"principal_sub": "agent:new", "op_pattern": "vault.kv.*", "verdict": "deny"}

    created = touch.post("/ui/agents/grants/create", form)
    raised = touch.post("/ui/agents/grants/elevate", {**form, "expires_at": _future_iso()})
    revoked = touch.post(f"/ui/agents/grants/{grant_id}/revoke")

    assert created.status_code == raised.status_code == 422
    assert html.escape(TOUCH_ON_GRANTS_PAGE) in created.text
    assert html.escape(TOUCH_ON_GRANTS_PAGE) in raised.text
    assert revoked.status_code == 200, revoked.text
    assert 'data-testid="grant-touch-on-grants-page"' in revoked.text
    assert _count(AgentPermission) == 1


def test_the_touch_steps_answer_409_when_the_touch_is_not_required(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _GrantTouch()
    card = touch.post("/ui/grants/create", _SERVICE_FORM)
    challenge_id, grant_card = _card_form(card.text)
    _switch(monkeypatch, "observe")

    assert touch.start_grant(challenge_id, grant_card).status_code == 409


@pytest.mark.parametrize("switch", ["off", "observe"])
def test_off_and_observe_change_a_grant_at_once_as_today(
    monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    _switch(monkeypatch, switch)
    touch = _GrantTouch()

    created = touch.post("/ui/grants/create", _SERVICE_FORM)

    assert created.status_code == 204, created.text
    assert created.headers["HX-Redirect"] == "/ui/grants"
    assert _count(ServicePrincipalGrant) == 1
    assert _challenges() == []


def test_the_card_names_each_target_of_the_list() -> None:
    """The touch card shows every target id the grant names; an empty list shows no line."""
    from meho_backplane.ui.routes.grant_touch import _rows

    first, second = str(uuid.uuid4()), str(uuid.uuid4())
    named = _rows({"kind": "service", "action": "create", "grant": {"target_ids": [first, second]}})
    assert ("Targets", f"{first}, {second}") in named
    empty = _rows({"kind": "service", "action": "create", "grant": {"target_ids": []}})
    assert [label for label, _ in empty if label == "Targets"] == []
