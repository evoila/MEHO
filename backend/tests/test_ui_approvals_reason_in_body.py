# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A text a person types in the approval window travels in the request body.

The approval window has two such texts: the reason of a decision (approve,
deny, the passkey touch card, the in-order approve) and the note of an
outcome check. Each one is a form field of a POST. No route of the approval
window takes one from the address of a request.

The tests check this in three ways:

* the routes: which values an approval route takes from the address, and
  which routes take a reason;
* the pages: every form that sends a typed text is a POST, for the page
  script and for the browser itself (``method="post"``);
* the flow: a typed reason is stored with the decision, with the passkey
  touch on (``observe``) and off, and a reason in the address is not read.
"""

from __future__ import annotations

import asyncio
import json
import re
import uuid
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlparse

import pytest
import respx
from sqlalchemy import select

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequestStatus, AuditLog
from meho_backplane.operations.approval_queue import MAX_REASON_LENGTH
from meho_backplane.settings import get_settings
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from meho_backplane.ui.paths import templates_dir
from tests._console_app import console_app, console_app_guard
from tests.conftest import public_jwks
from tests.test_ui_approvals import (
    _HX_HEADERS,
    _RESOLVE_OPERATOR,
    _RESUME_DISPATCH,
    _REVIEWER_SUB,
    _TENANT_A,
    _authenticated_client,
    _bff_env,
    _csrf_token,
    _operator,
    _request_status,
)
from tests.test_ui_approvals_in_order import _REF, _RESUME, _fake_resume, _seed, _session
from tests.test_ui_approvals_touch import _challenges, _finish_address, _modal, _Touch
from tests.test_ui_auth_flow import _mock_oidc_metadata

__all__ = ["_bff_env", "console_app_guard"]

_APPROVED = ApprovalRequestStatus.APPROVED.value
_REJECTED = ApprovalRequestStatus.REJECTED.value

#: A typed reason with a space, a letter outside ASCII and a character that HTML escapes.
_REASON = "Wartungsfenster geprüft & frei"
#: A word of ``_REASON`` that would show in an address as it is.
_REASON_WORD = "Wartungsfenster"

#: The reason a test puts in the address. No route may read it.
_IN_ADDRESS = "from-the-address"

#: Every value an approval route takes from the address: the id of the
#: request, the list controls, the page of a script, the flow id of a
#: passkey touch, and the challenge id of a touch link from the command
#: line. A text a person types is not one of them: it is a form field of
#: a POST.
_ADDRESS_VALUES = frozenset(
    {"request_id", "tab", "work_ref", "offset", "partial", "order", "page", "state", "challenge"}
)

#: The address values that MEHO makes itself and that are a UUID, not a text.
_UUID_ADDRESS_VALUES = frozenset({"request_id", "challenge"})

#: The form fields that hold a text a person types.
_TYPED_FIELDS = frozenset({"reason", "note"})

#: The approval routes that take a reason, all as a form field of a POST.
_REASON_ROUTES = frozenset(
    {
        "/ui/approvals/in-order",
        "/ui/approvals/{request_id}/approve",
        "/ui/approvals/{request_id}/reject",
        "/ui/approvals/{request_id}/touch",
        "/ui/approvals/{request_id}/touch/start",
    }
)


@pytest.fixture(params=["observe", "off"])
def touch_setting(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    """Run the test once with the passkey touch on (``observe``) and once with it off."""
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", request.param)
    get_settings.cache_clear()
    return str(request.param)


@pytest.fixture
def touch_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "observe")
    get_settings.cache_clear()


def _stored_reason(request_id: uuid.UUID) -> object:
    """The reason on the audit row of the decision of *request_id*."""

    async def _do() -> object:
        async with get_sessionmaker()() as session:
            rows = await session.execute(
                select(AuditLog.payload).where(AuditLog.path == "approval.decision")
            )
            for payload in rows.scalars():
                if payload.get("approval_request_id") == str(request_id):
                    return payload.get("reason")
        raise AssertionError("no approval.decision audit row")

    return asyncio.run(_do())


def _audit_rows_with(text: str) -> int:
    """How many audit rows hold *text* anywhere in their payload."""

    async def _do() -> int:
        async with get_sessionmaker()() as session:
            rows = await session.execute(select(AuditLog.payload))
            return sum(text in json.dumps(payload) for payload in rows.scalars())

    return asyncio.run(_do())


class _Forms(HTMLParser):
    """The forms of a rendered page: the attributes of each form and its hidden fields."""

    def __init__(self) -> None:
        super().__init__()
        self.forms: list[tuple[dict[str, str], dict[str, str]]] = []
        self._open = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        if tag == "form":
            self.forms.append((values, {}))
            self._open = True
        elif tag == "input" and self._open and values.get("type") == "hidden":
            self.forms[-1][1][values.get("name", "")] = values.get("value", "")

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._open = False


def _form(page: str, address: str) -> tuple[dict[str, str], dict[str, str]]:
    """The one form of *page* that goes to *address*: its attributes and its hidden fields."""
    parser = _Forms()
    parser.feed(page)
    found = [
        form
        for form in parser.forms
        if address in (form[0].get("hx-post"), form[0].get("hx-get"), form[0].get("action"))
    ]
    assert len(found) == 1, f"{len(found)} forms go to {address}"
    return found[0]


def _decide(touch: _Touch, address: str, data: dict[str, str]) -> Any:
    """POST a decision form of the approval window as the signed-in reviewer."""
    with (
        respx.mock(assert_all_called=False),
        touch.signed_in(),
        patch(_RESUME_DISPATCH, touch.resume),
    ):
        return touch.client.post(address, data=data, headers={CSRF_HEADER_NAME: touch.csrf})


# ---------------------------------------------------------------------------
# The routes
# ---------------------------------------------------------------------------


def _approval_operations() -> list[tuple[str, str, dict[str, Any]]]:
    """Every operation of an approval route: ``(method, path, the OpenAPI entry)``."""
    paths = console_app().openapi()["paths"]
    found = [
        (method, path, entry)
        for path, entries in paths.items()
        if path.startswith("/ui/approvals")
        for method, entry in entries.items()
    ]
    # Not an empty check: the decision routes and the touch routes are there.
    assert {("post", path) for path in _REASON_ROUTES} <= {(m, p) for m, p, _ in found}
    return found


def _form_fields(entry: dict[str, Any]) -> set[str]:
    """The names of the form fields an operation takes in its body."""
    schemas = console_app().openapi()["components"]["schemas"]
    fields: set[str] = set()
    for content in entry.get("requestBody", {}).get("content", {}).values():
        schema = content["schema"]
        if "$ref" in schema:
            schema = schemas[schema["$ref"].rsplit("/", 1)[-1]]
        fields.update(schema.get("properties", {}))
    return fields


def test_no_approval_route_takes_a_typed_text_from_the_address() -> None:
    """A route that reads a new value from the address fails here.

    A text a person types (a reason, a note) goes in the form body of a
    POST. Add a name to ``_ADDRESS_VALUES`` only for a value that is not
    such a text.
    """
    for method, path, entry in _approval_operations():
        from_address = {param["name"] for param in entry.get("parameters", [])}
        assert from_address <= _ADDRESS_VALUES, (
            f"{method.upper()} {path} reads {sorted(from_address - _ADDRESS_VALUES)} "
            "from the address. A text a person types goes in the form body of a POST."
        )
        assert not from_address & _TYPED_FIELDS


def _schema_of(param: dict[str, Any]) -> list[dict[str, Any]]:
    """The schemas a parameter takes: its own, or each choice of an ``anyOf``."""
    schema = param["schema"]
    return [choice for choice in schema.get("anyOf", [schema]) if choice.get("type") != "null"]


def test_the_touch_link_challenge_in_the_address_is_a_uuid() -> None:
    """The ``challenge`` of a touch link is a UUID that MEHO made, never a typed text."""
    seen = set()
    for method, path, entry in _approval_operations():
        for param in entry.get("parameters", []):
            if param["name"] not in _UUID_ADDRESS_VALUES:
                continue
            seen.add((method, path, param["name"]))
            kinds = [(schema.get("type"), schema.get("format")) for schema in _schema_of(param)]
            assert kinds == [("string", "uuid")], (
                f"{method.upper()} {path} takes {param['name']} that is not only a UUID"
            )
    assert ("get", "/ui/approvals/{request_id}/touch", "challenge") in seen


@pytest.mark.usefixtures("touch_on")
@pytest.mark.parametrize("challenge", [_IN_ADDRESS, "", "1 OR 1=1", "not-a-uuid-" + "x" * 300])
def test_a_touch_link_with_a_challenge_that_is_no_uuid_is_refused(challenge: str) -> None:
    touch = _Touch()
    with respx.mock(assert_all_called=False), touch.signed_in():
        page = touch.client.get(
            f"/ui/approvals/{touch.rid}/touch",
            params={"challenge": challenge},
            headers=_HX_HEADERS,
        )
    assert page.status_code == 422, page.text
    assert _challenges() == []
    assert _request_status(touch.rid) == ApprovalRequestStatus.PENDING.value


def test_every_route_that_takes_a_typed_text_is_a_post() -> None:
    with_reason = set()
    with_note = set()
    for method, path, entry in _approval_operations():
        fields = _form_fields(entry)
        if fields & _TYPED_FIELDS:
            assert method == "post", f"{method.upper()} {path} takes {sorted(fields)}"
        if "reason" in fields:
            with_reason.add(path)
        if "note" in fields:
            with_note.add(path)
    # The tests below send a reason in the address of each of these routes.
    assert with_reason == _REASON_ROUTES
    assert with_note == {"/ui/approvals/{request_id}/outcome-check"}


# ---------------------------------------------------------------------------
# The pages
# ---------------------------------------------------------------------------

_ALL_TEMPLATES = templates_dir()
_TEMPLATES = _ALL_TEMPLATES / "approvals"
_FORM = re.compile(r"<form\b(?P<attrs>[^>]*)>(?P<body>.*?)</form>", re.DOTALL)
#: A form sends a typed text when it has a text area or a field with
#: "reason" or "note" in its name, or pulls such a field in.
_SENDS_TYPED_TEXT = re.compile(
    r"""<textarea\b|(?:name|hx-include)=["'][^"']*(?:reason|note)[^"']*["']""", re.IGNORECASE
)
#: A form of another folder is a form of an approval when it sends to an approval route.
_TO_AN_APPROVAL_ROUTE = re.compile(r"""(?:hx-[a-z]+|action)=["']/ui/approvals\b""")
#: The method of the form in HTML. The browser uses it when it sends the
#: form itself, so the fields go in the request body.
_HTML_POST = re.compile(r"""(?:^|\s)method=["']post["'](?:\s|$)""", re.IGNORECASE)


_TEMPLATE_COMMENT = re.compile(r"\{#.*?#\}", re.DOTALL)


def _markup(template: Path) -> str:
    """The text of *template* without its comments, which can name a tag in words."""
    return _TEMPLATE_COMMENT.sub("", template.read_text(encoding="utf-8"))


def _forms_with_a_typed_text() -> list[tuple[str, str]]:
    """``(the template, the attributes of the form)`` for each approval form with a typed text.

    Every console template is read. A form counts when it sends a typed
    text and is in a template of the approval window, or sends to an
    approval route from a template of another folder.
    """
    found = []
    for template in sorted(_ALL_TEMPLATES.rglob("*.html")):
        name = template.relative_to(_ALL_TEMPLATES).as_posix()
        for form in _FORM.finditer(_markup(template)):
            if not _SENDS_TYPED_TEXT.search(form.group(0)):
                continue
            attrs = form.group("attrs")
            if template.parent == _TEMPLATES or _TO_AN_APPROVAL_ROUTE.search(attrs):
                found.append((name, attrs))
    return found


def test_every_form_that_sends_a_typed_text_is_a_post() -> None:
    """A new approval form with a reason or a note and no ``method="post"`` fails here.

    The page script sends the form with ``hx-post``. The HTML method is
    for a submit that the browser sends itself: the typed text is then in
    the request body too.
    """
    forms = _forms_with_a_typed_text()
    for name, attrs in forms:
        assert _HTML_POST.search(attrs), (
            f'a form of {name} sends a typed text and has no method="post": {attrs}'
        )
        assert "hx-get=" not in attrs, f"a form of {name} sends a typed text in the address"
        if "data-passkey-touch" in attrs:
            # The passkey touch: approval-passkey-touch.js posts it with
            # the CSRF header; the hidden field covers a submit without it.
            assert 'action="/ui/approvals/' in attrs, f"the passkey form of {name}: {attrs}"
            continue
        assert "hx-post=" in attrs, f"a form of {name} sends a typed text without a POST: {attrs}"
        assert "X-CSRF-Token" in attrs, f"a POST form of {name} sends no CSRF token"
    # Deny, the touch card step, approve and the outcome check; the three
    # forms of the card (the sign-in page, the passkey touch, without a
    # passkey); the in-order approve.
    assert sorted(name for name, _attrs in forms) == [
        "approvals/_in_order.html",
        *["approvals/_modal.html"] * 4,
        *["approvals/_touch.html"] * 3,
    ]


def test_the_passkey_touch_form_carries_the_csrf_token() -> None:
    """The passkey form sends the CSRF token as a field when the browser sends it itself."""
    markup = _markup(_TEMPLATES / "_touch.html")
    bodies = [
        form.group("body")
        for form in _FORM.finditer(markup)
        if "data-passkey-touch" in form.group("attrs")
    ]
    assert len(bodies) == 1
    assert '<input type="hidden" name="csrf_token" value="{{ csrf_token }}">' in bodies[0]


@pytest.mark.parametrize(
    ("attrs", "is_post"),
    [
        ('method="post" hx-post="/ui/approvals/1/approve"', True),
        ('\n  class="mt-2"\n  method="post"\n  hx-post="/ui/approvals/1/approve"\n', True),
        ("method='POST'", True),
        ('hx-post="/ui/approvals/1/approve"', False),
        ('method="get" hx-post="/ui/approvals/1/approve"', False),
        ('method="dialog"', False),
        ('data-method="post" hx-post="/ui/approvals/1/approve"', False),
    ],
)
def test_the_form_check_reads_the_html_method(attrs: str, is_post: bool) -> None:
    assert bool(_HTML_POST.search(attrs)) is is_post


@pytest.mark.parametrize(
    ("form", "counts"),
    [
        ('<form><input type="hidden" name="reason" value=""></form>', True),
        ("<form><textarea name='note'></textarea></form>", True),
        ('<form><input type="text" name="deny_reason"></form>', True),
        ('<form><textarea name="comment"></textarea></form>', True),
        ('<form hx-include="#meho-approval-reason"><button>Go</button></form>', True),
        ('<form method="dialog"><button>close</button></form>', False),
        ('<form><input type="hidden" name="step_id" value="1"></form>', False),
    ],
)
def test_the_form_check_finds_a_form_with_a_typed_text(form: str, counts: bool) -> None:
    assert bool(_SENDS_TYPED_TEXT.search(form)) is counts


def test_the_shared_reason_field_is_pulled_in_only_by_forms() -> None:
    """No button or link outside a form sends the shared reason field."""
    for template in sorted(_TEMPLATES.glob("*.html")):
        text = _markup(template)
        in_forms = sum(
            form.group(0).count('hx-include="#meho-approval-reason"')
            for form in _FORM.finditer(text)
        )
        assert text.count('hx-include="#meho-approval-reason"') == in_forms, template.name


# ---------------------------------------------------------------------------
# The flow: a typed reason is stored with the decision
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("touch_on")
def test_with_the_touch_on_a_typed_reason_is_stored_and_is_in_no_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    # The approval window sends the reason to the card with a POST.
    to_card, _hidden = _form(_modal(touch), f"/ui/approvals/{touch.rid}/touch")
    assert to_card["hx-post"] == f"/ui/approvals/{touch.rid}/touch"
    assert to_card["method"] == "post"
    assert to_card["hx-include"] == "#meho-approval-reason"
    assert "hx-get" not in to_card

    # The card keeps the reason in a hidden field of its own POST form.
    card = touch.card(_REASON)
    assert card.status_code == 200, card.text
    to_start, hidden = _form(card.text, f"/ui/approvals/{touch.rid}/touch/start")
    assert "hx-post" in to_start
    assert to_start["method"] == "post"
    assert hidden["reason"] == _REASON
    (challenge,) = _challenges()
    assert hidden["challenge_id"] == str(challenge.id)

    started = touch.start(hidden["challenge_id"], hidden["reason"])
    assert started.status_code == 204, started.text
    page = touch.back(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert page.status_code == 200, page.text
    done = touch.finish(page)
    assert done.status_code == 302, done.text

    assert _request_status(touch.rid) == _APPROVED
    assert _stored_reason(touch.rid) == _REASON
    # The addresses MEHO made on the way: to Keycloak, to the next step, to the result page.
    addresses = [
        started.headers["HX-Redirect"],
        _finish_address(page.text),
        done.headers["location"],
    ]
    for address in addresses:
        assert _REASON_WORD not in address
        assert "reason" not in address


@pytest.mark.usefixtures("touch_on")
def test_with_the_touch_on_an_approve_without_a_passkey_stores_the_typed_reason() -> None:
    touch = _Touch()
    card = touch.card(_REASON)
    address = f"/ui/approvals/{touch.rid}/approve"
    to_approve, hidden = _form(card.text, address)
    assert to_approve["hx-post"] == address
    assert to_approve["method"] == "post"
    assert hidden == {"reason": _REASON}
    response = _decide(touch, address, hidden)
    assert response.status_code == 200, response.text
    assert _request_status(touch.rid) == _APPROVED
    assert _stored_reason(touch.rid) == _REASON


def test_with_the_touch_off_a_typed_reason_is_stored_with_the_approve(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "off")
    get_settings.cache_clear()
    touch = _Touch()
    address = f"/ui/approvals/{touch.rid}/approve"
    to_approve, _hidden = _form(_modal(touch), address)
    assert to_approve["hx-post"] == address
    assert to_approve["method"] == "post"
    assert to_approve["hx-include"] == "#meho-approval-reason"
    response = _decide(touch, address, {"reason": _REASON})
    assert response.status_code == 200, response.text
    assert _request_status(touch.rid) == _APPROVED
    assert _stored_reason(touch.rid) == _REASON


def test_a_typed_reason_is_stored_with_a_deny(touch_setting: str) -> None:
    touch = _Touch()
    address = f"/ui/approvals/{touch.rid}/reject"
    to_deny, _hidden = _form(_modal(touch), address)
    assert to_deny["hx-post"] == address
    assert to_deny["method"] == "post"
    assert to_deny["hx-include"] == "#meho-approval-reason"
    response = _decide(touch, address, {"reason": _REASON})
    assert response.status_code == 200, response.text
    assert _request_status(touch.rid) == _REJECTED
    assert _stored_reason(touch.rid) == _REASON


@pytest.mark.usefixtures("touch_on")
def test_a_touch_with_no_typed_reason_stores_no_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    touch = _Touch()
    card = touch.card()
    _to_start, hidden = _form(card.text, f"/ui/approvals/{touch.rid}/touch/start")
    assert hidden["reason"] == ""
    (challenge,) = _challenges()
    assert touch.start(challenge.id, "").status_code == 204
    done = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert done.status_code == 302, done.text
    assert _stored_reason(touch.rid) is None


# ---------------------------------------------------------------------------
# The flow: a reason in the address is not read
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("action", "status"), [("approve", _APPROVED), ("reject", _REJECTED)])
def test_a_decision_does_not_read_a_reason_from_the_address(
    touch_setting: str, action: str, status: str
) -> None:
    touch = _Touch()
    response = _decide(touch, f"/ui/approvals/{touch.rid}/{action}?reason={_IN_ADDRESS}", {})
    assert response.status_code == 200, response.text
    assert _request_status(touch.rid) == status
    assert _stored_reason(touch.rid) is None


@pytest.mark.usefixtures("touch_on")
def test_the_card_does_not_read_a_reason_from_the_address() -> None:
    touch = _Touch()
    with respx.mock(assert_all_called=False), touch.signed_in():
        card = touch.client.post(
            f"/ui/approvals/{touch.rid}/touch?reason={_IN_ADDRESS}",
            headers={**_HX_HEADERS, CSRF_HEADER_NAME: touch.csrf},
        )
    assert card.status_code == 200, card.text
    assert 'data-testid="approval-touch-card"' in card.text
    assert _IN_ADDRESS not in card.text
    for address in (f"/ui/approvals/{touch.rid}/touch/start", f"/ui/approvals/{touch.rid}/approve"):
        assert _form(card.text, address)[1]["reason"] == ""


@pytest.mark.usefixtures("touch_on")
def test_the_start_does_not_read_a_reason_from_the_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    touch.card()
    (challenge,) = _challenges()
    with respx.mock(assert_all_called=False) as router, touch.signed_in():
        _mock_oidc_metadata(router, jwks=public_jwks(touch.key))
        started = touch.client.post(
            f"/ui/approvals/{touch.rid}/touch/start?reason={_IN_ADDRESS}",
            data={"challenge_id": str(challenge.id)},
            headers={**_HX_HEADERS, CSRF_HEADER_NAME: touch.csrf},
        )
    assert started.status_code == 204, started.text
    to_keycloak = started.headers["HX-Redirect"]
    assert _IN_ADDRESS not in to_keycloak
    touch.query = parse_qs(urlparse(to_keycloak).query)
    done = touch.callback(monkeypatch, touch.answer(touch.id_token(challenge)))
    assert done.status_code == 302, done.text
    assert _request_status(touch.rid) == _APPROVED
    assert _stored_reason(touch.rid) is None


@pytest.mark.usefixtures("touch_on")
@pytest.mark.parametrize("headers", [_HX_HEADERS, {}], ids=["htmx", "page-load"])
def test_a_get_of_the_card_address_makes_no_card_and_reads_no_reason(
    headers: dict[str, str],
) -> None:
    """The GET is the result page: no challenge, no card, nothing from the address."""
    touch = _Touch()
    with respx.mock(assert_all_called=False), touch.signed_in():
        page = touch.client.get(
            f"/ui/approvals/{touch.rid}/touch?reason={_IN_ADDRESS}", headers=headers
        )
    assert page.status_code == 200, page.text
    assert 'data-testid="approval-touch-card"' not in page.text
    assert _IN_ADDRESS not in page.text
    assert _challenges() == []
    assert _request_status(touch.rid) == ApprovalRequestStatus.PENDING.value


@pytest.mark.parametrize("step", ["approve", "reject", "touch/start", "outcome-check"])
def test_a_get_of_a_decision_address_with_a_reason_decides_nothing(
    touch_setting: str, step: str
) -> None:
    """The routes that take a reason or a note answer a POST only."""
    touch = _Touch()
    with (
        respx.mock(assert_all_called=False),
        touch.signed_in(),
        patch(_RESUME_DISPATCH, touch.resume),
    ):
        response = touch.client.get(
            f"/ui/approvals/{touch.rid}/{step}?reason={_IN_ADDRESS}&note={_IN_ADDRESS}",
            headers=_HX_HEADERS,
        )
    assert response.status_code == 405, response.status_code
    assert _IN_ADDRESS not in response.text
    assert _request_status(touch.rid) == ApprovalRequestStatus.PENDING.value
    assert _challenges() == []
    assert _audit_rows_with(_IN_ADDRESS) == 0


def test_the_in_order_approve_does_not_read_a_reason_from_the_address(touch_setting: str) -> None:
    session_id = _session()
    rid = _seed(1, "safe")
    csrf = _csrf_token(session_id)
    reviewer = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=TenantRole.TENANT_ADMIN)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=reviewer),
            patch(_RESUME, _fake_resume(set())),
        ):
            response = client.post(
                f"/ui/approvals/in-order?reason={_IN_ADDRESS}",
                data={"work_ref": _REF, "step_id": [str(rid)]},
                headers={CSRF_HEADER_NAME: csrf},
            )
    assert response.status_code == 200, response.text
    assert _request_status(rid) == _APPROVED
    assert _stored_reason(rid) is None
    assert _REF in response.text


# ---------------------------------------------------------------------------
# The card step: the bad cases of the POST
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("touch_on")
def test_the_card_step_needs_the_csrf_token() -> None:
    touch = _Touch()
    with respx.mock(assert_all_called=False), touch.signed_in():
        response = touch.client.post(
            f"/ui/approvals/{touch.rid}/touch", data={"reason": _REASON}, headers=_HX_HEADERS
        )
    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "csrf_token_invalid"}
    assert _challenges() == []


@pytest.mark.usefixtures("touch_on")
def test_the_card_takes_a_reason_of_the_full_length_and_refuses_a_longer_one() -> None:
    touch = _Touch()
    longest = "r" * MAX_REASON_LENGTH
    card = touch.card(longest)
    assert card.status_code == 200, card.text
    assert _form(card.text, f"/ui/approvals/{touch.rid}/touch/start")[1]["reason"] == longest
    assert len(_challenges()) == 1

    refused = touch.card(longest + "r")
    assert refused.status_code == 422, refused.text
    assert len(_challenges()) == 1
