# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The console grant touch makes a challenge row only for a counted, valid card.

* ``POST /ui/grants/touch/start`` checks the posted card before anything
  else: it must be a grant change in MEHO's own form (kind, action, keys,
  the checked create fields, a UUID grant id), and a revoke must name a
  grant of the tenant. Else 422 or 404, and no row is made.
* No answer of the start makes a new challenge row: an unknown or ended
  challenge gets a closed window, a start over the limit (429) or one
  MEHO could not count (503) and a Keycloak error show the same card.
* Every new card is counted with the touch start limit first. Over it,
  no row is made.
* Only a person who is a tenant admin starts or finishes a grant touch.
  The finish checks this before it reads ``state``: 403, not 400.
* The flow of an approval touch is refused on the next step of a grant
  touch (400).
* An agent grant whose target is neither ``*`` nor a UUID is refused
  (422) before any challenge row is made, on the create form and on the
  start of the touch, as the grant service refuses it.
* ``_apply_change`` answers a change MEHO does not make with 422, not 500.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
import respx

from meho_backplane.auth.operator import PrincipalKind, TenantRole
from meho_backplane.db.models import AgentPermission, ServicePrincipalGrant
from meho_backplane.operations.grant_touch import grant_card
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.routes import SESSION_COOKIE_NAME
from meho_backplane.ui.paths import templates_dir
from meho_backplane.ui.routes import grants as grants_routes
from meho_backplane.ui.routes.approvals.step_limit import STEP_REFUSED_HEADER
from meho_backplane.ui.routes.grant_touch import GrantChangeError
from tests._runner_enroll_fakes import BrokenValkey
from tests.test_ui_agent_grants import _seed_grant
from tests.test_ui_approvals import _operator
from tests.test_ui_approvals_touch import (
    _TENANT_A,
    _TENANT_B,
    _bff_env,
    _challenges,
    _finish_address,
    _set_challenge,
    console_app_guard,
)
from tests.test_ui_grant_touch import (
    _SERVICE_FORM,
    _card_form,
    _count,
    _GrantTouch,
    _switch,
)
from tests.test_ui_unified_grants import _seed_service

__all__ = ["_bff_env", "console_app_guard"]

_GET_CLIENT = "meho_backplane.operations.approval_rate_limit.get_broadcast_client"


@pytest.fixture(autouse=True)
def _required(_bff_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    _switch(monkeypatch, "required")


def _set(monkeypatch: pytest.MonkeyPatch, **env: str) -> None:
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()


def _open_card(touch: _GrantTouch) -> tuple[str, str]:
    """Open the touch card of a service grant; its challenge id and card."""
    card = touch.post("/ui/grants/create", _SERVICE_FORM)
    assert card.status_code == 200, card.text
    return _card_form(card.text)


def _with(card: str, **changes: Any) -> str:
    """*card* with some keys changed, written the canonical way."""
    value = json.loads(card)
    value.update(changes)
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _without(card: str, key: str) -> str:
    value = json.loads(card)
    value.pop(key)
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


# ---------------------------------------------------------------------------
# A card MEHO did not make
# ---------------------------------------------------------------------------


_CRAFTED: list[tuple[str, Any]] = [
    ("not-json", lambda card: "not json"),
    ("a-list", lambda card: "[]"),
    ("null", lambda card: "null"),
    ("empty-object", lambda card: "{}"),
    ("nested-too-deep", lambda card: "[" * 5000 + "]" * 5000),
    ("other-kind", lambda card: _with(card, kind="runner")),
    ("other-action", lambda card: _with(card, action="elevate")),
    ("extra-key", lambda card: _with(card, note="x")),
    ("no-grant-fields", lambda card: _without(card, "grant")),
    ("grant-id-on-a-create", lambda card: _with(card, grant_id=str(uuid.uuid4()))),
    ("grant-fields-not-an-object", lambda card: _with(card, grant="x")),
    (
        "grant-fields-the-form-refuses",
        lambda card: _with(card, grant={**json.loads(card)["grant"], "principal_sub": ""}),
    ),
    (
        "unknown-grant-field",
        lambda card: _with(card, grant={**json.loads(card)["grant"], "verdict": "auto-execute"}),
    ),
    ("not-canonical-spaces", lambda card: json.dumps(json.loads(card), sort_keys=True)),
    (
        "not-canonical-order",
        lambda card: json.dumps(
            dict(reversed(list(json.loads(card).items()))), separators=(",", ":")
        ),
    ),
    (
        "revoke-with-a-bad-grant-id",
        lambda card: json.dumps(
            {"kind": "service", "action": "revoke", "grant_id": "not-a-uuid"},
            sort_keys=True,
            separators=(",", ":"),
        ),
    ),
    (
        "revoke-with-a-grant-id-that-is-a-number",
        lambda card: json.dumps(
            {"kind": "service", "action": "revoke", "grant_id": 7},
            sort_keys=True,
            separators=(",", ":"),
        ),
    ),
    (
        "revoke-with-a-grant-id-not-written-the-canonical-way",
        lambda card: json.dumps(
            {"kind": "service", "action": "revoke", "grant_id": uuid.uuid4().hex},
            sort_keys=True,
            separators=(",", ":"),
        ),
    ),
]


@pytest.mark.parametrize("craft", [c for _n, c in _CRAFTED], ids=[n for n, _c in _CRAFTED])
def test_a_crafted_card_is_422_and_makes_no_row(craft: Any) -> None:
    touch = _GrantTouch()
    challenge_id, card = _open_card(touch)

    response = touch.start_grant(challenge_id, craft(card))

    assert response.status_code == 422, response.text
    assert "HX-Redirect" not in response.headers
    assert len(_challenges()) == 1
    assert _count(ServicePrincipalGrant) == 0


@pytest.mark.parametrize("kind", ["agent", "service"])
def test_a_revoke_card_for_another_tenants_grant_is_404_and_makes_no_row(kind: str) -> None:
    """A well-formed card that names the grant of tenant B is refused in tenant A."""
    touch = _GrantTouch()
    challenge_id, _card = _open_card(touch)
    grant_id = _seed_grant(tenant_id=_TENANT_B) if kind == "agent" else _seed_service(_TENANT_B)
    card = grant_card(kind, "revoke", grant_id=uuid.UUID(str(grant_id)))

    response = touch.start_grant(challenge_id, card)

    assert response.status_code == 404, response.text
    assert len(_challenges()) == 1


def test_a_revoke_card_for_an_unknown_grant_is_404_and_makes_no_row() -> None:
    touch = _GrantTouch()
    challenge_id, _card = _open_card(touch)

    response = touch.start_grant(
        challenge_id, grant_card("service", "revoke", grant_id=uuid.uuid4())
    )

    assert response.status_code == 404, response.text
    assert len(_challenges()) == 1


# ---------------------------------------------------------------------------
# An agent grant target the grant service refuses
# ---------------------------------------------------------------------------

_AGENT_FORM = {
    "kind": "agent",
    "principal_sub": "agent:recon",
    "op": "vault.kv.*",
    "target_scope": "",
    "verdict": "deny",
    "expires_at": "",
}

#: The checked fields of the agent create form above, as a card carries them.
_AGENT_FIELDS: dict[str, Any] = {
    "principal_sub": "agent:recon",
    "op_pattern": "vault.kv.*",
    "target_scope": None,
    "verdict": "deny",
    "expires_at": None,
}

_BAD_TARGET_SCOPES = ["not-a-uuid", "all", " ", "*,*", "11111111-1111-1111-1111"]


@pytest.mark.parametrize("target_scope", _BAD_TARGET_SCOPES)
def test_an_agent_create_with_a_bad_target_is_422_and_makes_no_row(target_scope: str) -> None:
    touch = _GrantTouch()

    response = touch.post("/ui/grants/create", {**_AGENT_FORM, "target_scope": target_scope})

    assert response.status_code == 422, response.text
    assert "not a valid UUID" in response.text
    assert "grant-touch-match-code" not in response.text
    assert _challenges() == []
    assert _count(AgentPermission) == 0


#: A fixed id, so every xdist worker collects the same test ids.
_A_TARGET_ID = "3f2b8c1e-5a4d-4e6f-9b7a-2c1d0e9f8a7b"


@pytest.mark.parametrize("target_scope", ["", "*", _A_TARGET_ID])
def test_an_agent_create_with_a_good_target_opens_the_card(target_scope: str) -> None:
    touch = _GrantTouch()

    response = touch.post("/ui/grants/create", {**_AGENT_FORM, "target_scope": target_scope})

    assert response.status_code == 200, response.text
    assert "grant-touch-match-code" in response.text
    assert len(_challenges()) == 1
    assert _count(AgentPermission) == 0


@pytest.mark.parametrize("target_scope", _BAD_TARGET_SCOPES)
def test_a_card_with_a_bad_agent_target_is_422_at_the_start_and_makes_no_row(
    target_scope: str,
) -> None:
    touch = _GrantTouch()
    challenge_id, _card = _open_card(touch)
    card = grant_card("agent", "create", fields={**_AGENT_FIELDS, "target_scope": target_scope})

    response = touch.start_grant(challenge_id, card)

    assert response.status_code == 422, response.text
    assert "HX-Redirect" not in response.headers
    assert len(_challenges()) == 1
    assert _count(AgentPermission) == 0


# ---------------------------------------------------------------------------
# Unknown and ended challenges
# ---------------------------------------------------------------------------


def test_repeated_unknown_challenge_ids_make_no_row() -> None:
    touch = _GrantTouch()
    _challenge_id, card = _open_card(touch)

    for _ in range(5):
        response = touch.start_grant(str(uuid.uuid4()), card)
        assert response.status_code == 200, response.text
        assert 'data-testid="grant-touch-closed"' in response.text
        assert "HX-Redirect" not in response.headers

    assert len(_challenges()) == 1


def test_a_challenge_id_that_is_no_uuid_is_422_and_makes_no_row() -> None:
    touch = _GrantTouch()
    _challenge_id, card = _open_card(touch)

    for bad in ("", "not-a-uuid", "1" * 40):
        assert touch.start_grant(bad, card).status_code == 422

    assert len(_challenges()) == 1


def test_an_ended_challenge_gets_the_closed_window_and_no_new_row() -> None:
    touch = _GrantTouch()
    challenge_id, card = _open_card(touch)
    _set_challenge(uuid.UUID(challenge_id), expires_at=datetime.now(UTC) - timedelta(seconds=1))

    response = touch.start_grant(challenge_id, card)

    assert response.status_code == 200, response.text
    assert "This passkey touch ended." in response.text
    assert 'name="challenge_id"' not in response.text
    assert "data-close-dialog" in response.text
    assert len(_challenges()) == 1


def test_a_challenge_of_another_tenant_gets_the_closed_window() -> None:
    """The person of tenant A cannot start the touch of a challenge made in tenant B."""
    touch = _GrantTouch()
    challenge_id, card = _open_card(touch)
    _set_challenge(uuid.UUID(challenge_id), tenant_id=_TENANT_B)

    response = touch.start_grant(challenge_id, card)

    assert response.status_code == 200, response.text
    assert 'data-testid="grant-touch-closed"' in response.text
    assert "HX-Redirect" not in response.headers
    assert len(_challenges()) == 1


# ---------------------------------------------------------------------------
# The limit
# ---------------------------------------------------------------------------


def _assert_refused(response: Any, status_code: int) -> None:
    assert response.status_code == status_code, response.text
    assert response.headers[STEP_REFUSED_HEADER] == "1"
    assert "HX-Redirect" not in response.headers


def test_a_new_card_over_the_limit_is_429_and_makes_no_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1")
    touch = _GrantTouch()
    _open_card(touch)

    for path in ("/ui/grants/create", f"/ui/grants/service/{_seed_service(_TENANT_A)}/revoke"):
        response = touch.post(path, _SERVICE_FORM if path.endswith("create") else None)
        _assert_refused(response, 429)
        assert response.headers["Retry-After"].isdigit()
        assert 'data-testid="grant-touch-closed"' in response.text

    assert len(_challenges()) == 1


def test_a_new_card_that_cannot_be_counted_is_503_and_makes_no_row() -> None:
    touch = _GrantTouch()

    with patch(_GET_CLIENT, BrokenValkey):
        response = touch.post("/ui/grants/create", _SERVICE_FORM)

    _assert_refused(response, 503)
    assert _challenges() == []


def test_a_start_over_the_limit_shows_the_same_card_and_makes_no_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1")
    touch = _GrantTouch()
    challenge_id, card = _open_card(touch)

    response = touch.start_grant(challenge_id, card)

    _assert_refused(response, 429)
    assert _card_form(response.text) == (challenge_id, card)
    assert len(_challenges()) == 1


def test_a_start_that_cannot_be_counted_shows_the_same_card_and_makes_no_row() -> None:
    touch = _GrantTouch()
    challenge_id, card = _open_card(touch)

    with patch(_GET_CLIENT, BrokenValkey):
        response = touch.start_grant(challenge_id, card)

    _assert_refused(response, 503)
    assert _card_form(response.text) == (challenge_id, card)
    assert len(_challenges()) == 1


def test_a_keycloak_error_shows_the_same_card_and_makes_no_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _GrantTouch()
    challenge_id, card = _open_card(touch)
    monkeypatch.delenv("UI_KEYCLOAK_CLIENT_SECRET")
    get_settings.cache_clear()

    response = touch.start_grant(challenge_id, card)

    assert response.status_code == 200, response.text
    assert "MEHO could not reach Keycloak" in response.text
    assert _card_form(response.text) == (challenge_id, card)
    assert len(_challenges()) == 1


# ---------------------------------------------------------------------------
# Who may start and finish
# ---------------------------------------------------------------------------


def _operator_role() -> Any:
    return _operator(tenant_id=_TENANT_A, role=TenantRole.OPERATOR)


def _machine_admin() -> Any:
    return _operator(tenant_id=_TENANT_A, role=TenantRole.TENANT_ADMIN).model_copy(
        update={"principal_kind": PrincipalKind.SERVICE}
    )


@pytest.mark.parametrize("who", [_operator_role, _machine_admin], ids=["operator", "machine"])
def test_only_a_person_who_is_admin_starts_a_grant_touch(who: Any) -> None:
    touch = _GrantTouch()
    challenge_id, card = _open_card(touch)
    touch.operator = who()

    response = touch.start_grant(challenge_id, card)

    assert response.status_code == 403, response.text
    assert "HX-Redirect" not in response.headers
    assert len(_challenges()) == 1


@pytest.mark.parametrize("who", [_operator_role, _machine_admin], ids=["operator", "machine"])
def test_only_a_person_who_is_admin_finishes_a_grant_touch(
    monkeypatch: pytest.MonkeyPatch, who: Any
) -> None:
    touch = _GrantTouch()
    challenge = touch.begin_grant("/ui/grants/create", _SERVICE_FORM)
    page = touch.back(monkeypatch, touch.answer(touch.id_token(challenge)))
    address = _finish_address(page.text)
    assert address.startswith("/ui/grants/touch/finish?state=")
    touch.operator = who()

    touch.client.cookies.set(SESSION_COOKIE_NAME, str(touch.session_id))
    with respx.mock(assert_all_called=False), touch.signed_in():
        response = touch.client.get(address)

    assert response.status_code == 403, response.text
    assert _count(ServicePrincipalGrant) == 0
    assert all(row.used_at is None for row in _challenges())


@pytest.mark.parametrize("who", [_operator_role, _machine_admin], ids=["operator", "machine"])
@pytest.mark.parametrize(
    "query",
    ["", "?state=", "?state=not-a-flow", "?state=" + "x" * 201],
    ids=["no-state", "empty-state", "unknown-state", "too-long-state"],
)
def test_a_non_admin_finish_is_403_before_the_state_is_read(who: Any, query: str) -> None:
    """The admin check comes first: no, an unknown or a too long state is still 403."""
    touch = _GrantTouch()
    touch.operator = who()

    touch.client.cookies.set(SESSION_COOKIE_NAME, str(touch.session_id))
    with respx.mock(assert_all_called=False), touch.signed_in():
        response = touch.client.get(f"/ui/grants/touch/finish{query}")

    assert response.status_code == 403, response.text
    assert _count(ServicePrincipalGrant) == 0


def test_an_approval_touch_sent_to_the_grant_finish_is_400(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The flow of an approval touch carries no grant card: the grant step refuses it."""
    touch = _GrantTouch()
    challenge = touch.begin()
    page = touch.back(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert _finish_address(page.text).startswith(f"/ui/approvals/{touch.rid}/touch/finish")
    state = touch.query["state"][0]

    touch.client.cookies.set(SESSION_COOKIE_NAME, str(touch.session_id))
    with respx.mock(assert_all_called=False), touch.signed_in():
        response = touch.client.get(f"/ui/grants/touch/finish?state={state}")

    assert response.status_code == 400, response.text
    assert _count(ServicePrincipalGrant) == 0


# ---------------------------------------------------------------------------
# The change after a good touch, and the card text
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        {"kind": "agent", "action": "revoke", "grant_id": "not-a-uuid"},
        {"kind": "service", "action": "revoke", "grant_id": None},
        {"kind": "runner", "action": "revoke", "grant_id": str(uuid.uuid4())},
        {"kind": "agent", "action": "elevate", "grant": {}},
        {"kind": "service", "action": "create", "grant": "x"},
        {"kind": "service", "action": "create"},
        {
            "kind": "agent",
            "action": "create",
            "grant": {**_AGENT_FIELDS, "target_scope": "not-a-uuid"},
        },
        {},
    ],
    ids=[
        "bad-uuid",
        "no-grant-id",
        "other-kind",
        "other-action",
        "fields-not-an-object",
        "no-fields",
        "agent-target-not-a-uuid",
        "empty",
    ],
)
async def test_apply_change_answers_a_change_meho_does_not_make_with_422(
    change: dict[str, object],
) -> None:
    with pytest.raises(GrantChangeError) as raised:
        await grants_routes._apply_change(None, None, change)

    assert raised.value.status_code == 422


@pytest.mark.parametrize(
    ("kind", "action"), [("runner", "create"), ("agent", "elevate"), ("", "revoke")]
)
def test_grant_card_refuses_an_unknown_kind_or_action(kind: str, action: str) -> None:
    with pytest.raises(ValueError, match="grant card names"):
        grant_card(kind, action, fields={}, grant_id=None)


def test_the_touch_card_has_no_inline_script() -> None:
    for name in ("_touch.html", "_touch_closed.html"):
        text = (templates_dir() / "grants" / name).read_text()
        assert not re.search(r"\son[a-z]+\s*=", text), name
        assert "data-close-dialog" in text
