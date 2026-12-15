# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A preview with ``reveal_secret: true`` on the Operations page of the web console.

The page sends the call that may return secret values, so its preview of
that call says what the call does there. The call runs only with a second
sign-in of at most 300 seconds; without one it shows the link to sign in
again. The preview does the same: with a fresh sign-in it shows the request,
without one it shows the same link. Before the sign-in the call checks the
ticket id of the form, and so does the preview. The same preview over REST, with a
token, gets the refusal of the call
(``tests/test_reveal_preview_same_refusal.py``).
"""

from __future__ import annotations

import httpx
import pytest

from meho_backplane.auth.operator import TenantRole
from meho_backplane.operations.reveal_console_only import REVEAL_RULE_TEXT
from meho_backplane.ui.routes.work_ref_form import WORK_REF_REFUSED_HEADER
from meho_backplane.work_ref import WORK_REF_MAX_CHARS
from tests.test_ui_operations import (
    _OP_OPERATOR,
    _TENANT_A,
    _bff_env,
    _build_app,
    _client_with_role_and_csrf,
    _count_audit_rows,
    _csrf_headers,
    _register_recording_gh_connector,
    _seed_gh_target,
    _seed_ingested_op,
    _seed_tenant,
)

_FORM = {
    "connector_id": "gh-rest-3",
    "op_id": "POST:/repos/{owner}/{repo}/issues",
    "target": "gh-prod",
    "params": (
        '{"owner": "evoila", "repo": "meho", "body": {"title": "ok"}, "reveal_secret": true}'
    ),
}

_SIGN_IN_NOTICE = "data-secret-sign-in-needed"

#: Every test of this file runs with the console environment of the Operations page tests.
_BFF_ENV = pytest.mark.usefixtures(_bff_env.__name__)


#: One character more than a ticket id may have.
_LONG_TICKET = "t" * (WORK_REF_MAX_CHARS + 1)

#: The rule text of a ticket id that is too long.
_TOO_LONG = f"work_ref must be at most {WORK_REF_MAX_CHARS} characters"


def _shows_the_rule_text(preview: httpx.Response) -> None:
    """The page gets the rule text as HTML that ``work-ref-refused.js`` swaps in."""
    assert preview.status_code == 422, preview.text
    assert preview.headers[WORK_REF_REFUSED_HEADER] == "1"
    assert preview.headers["content-type"].startswith("text/html")
    assert 'data-preview-status="form_error"' in preview.text
    assert "Cannot preview" in preview.text
    assert _TOO_LONG in preview.text


def _send(
    second_sign_in_age: int | None, *pages: str, form: dict[str, str] | None = None
) -> list[httpx.Response]:
    """Post *form* to each of *pages* (``preview``, ``call``); return the answers.

    The call page needs the audit middleware, which writes a row for each
    request. A test that counts the audit rows of a preview sends only that.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    connector = _register_recording_gh_connector()
    _seed_ingested_op(tenant_id=None)
    _seed_gh_target(tenant_id=_TENANT_A)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=second_sign_in_age,
        app=_build_app(audit="call" in pages),
    )
    with mock:
        answers = [
            client.post(f"/ui/operations/{page}", headers=_csrf_headers(csrf), data=form or _FORM)
            for page in pages
        ]
    # Without a fresh sign-in, or with a refused form, nothing goes to the target.
    if second_sign_in_age != 0 or form is not None:
        assert connector.calls == []
    return answers


def _post(second_sign_in_age: int | None, *pages: str) -> list[str]:
    """Post the form to each of *pages*; each answers 200. Return the texts."""
    answers = _send(second_sign_in_age, *pages)
    for response in answers:
        assert response.status_code == 200, response.text
    return [response.text for response in answers]


@_BFF_ENV
def test_operations_ui_preview_with_reveal_secret_shows_the_request() -> None:
    """With a fresh second sign-in the call runs, so the preview shows its request."""
    audit_before = _count_audit_rows()

    (preview,) = _post(0, "preview")

    assert 'data-preview-status="ok"' in preview
    assert "/repos/evoila/meho/issues" in preview
    assert _SIGN_IN_NOTICE not in preview
    assert "reveal_console_only" not in preview
    assert REVEAL_RULE_TEXT not in preview
    # The flag is a control of the call, not a part of the request.
    assert "reveal_secret" not in preview
    assert _count_audit_rows() == audit_before


@_BFF_ENV
@pytest.mark.parametrize("second_sign_in_age", [None, 301], ids=["none", "too-old"])
def test_operations_ui_preview_without_a_fresh_sign_in_answers_as_the_call(
    second_sign_in_age: int | None,
) -> None:
    """Without a fresh second sign-in the call shows the sign-in link. So does the preview."""
    preview, call = _post(second_sign_in_age, "preview", "call")

    assert _SIGN_IN_NOTICE in preview
    assert preview == call
    assert "data-preview-status" not in preview
    assert "/repos/evoila/meho/issues" not in preview


@_BFF_ENV
def test_operations_ui_preview_and_call_agree_with_a_fresh_sign_in() -> None:
    """With a fresh second sign-in neither the preview nor the call asks for a sign-in."""
    preview, call = _post(0, "preview", "call")

    assert 'data-preview-status="ok"' in preview
    assert _SIGN_IN_NOTICE not in preview
    assert _SIGN_IN_NOTICE not in call


@_BFF_ENV
@pytest.mark.parametrize("second_sign_in_age", [None, 301, 0], ids=["none", "too-old", "fresh"])
def test_operations_ui_preview_checks_the_ticket_before_the_sign_in_as_the_call(
    second_sign_in_age: int | None,
) -> None:
    """A ticket id that is too long: the call answers 422 with any sign-in. So does the preview.

    Both name the same rule with the same text. The preview answers with its
    own piece, which the page shows; the call keeps its own answer (a JSON
    ``detail``). A new sign-in cannot repair the ticket id, so neither page
    shows the link to sign in.
    """
    form = {**_FORM, "work_ref": _LONG_TICKET}

    preview, call = _send(second_sign_in_age, "preview", "call", form=form)

    _shows_the_rule_text(preview)
    assert call.status_code == 422, call.text
    assert call.json() == {"detail": _TOO_LONG}
    assert _SIGN_IN_NOTICE not in preview.text
    assert _SIGN_IN_NOTICE not in call.text


@_BFF_ENV
def test_operations_ui_preview_with_a_good_ticket_and_no_fresh_sign_in_shows_the_link() -> None:
    """A good ticket id passes the first check; the sign-in decides, as in the call."""
    form = {**_FORM, "work_ref": "CHG-1042"}

    preview, call = _send(301, "preview", "call", form=form)

    assert (preview.status_code, call.status_code) == (200, 200)
    assert _SIGN_IN_NOTICE in preview.text
    assert preview.text == call.text


@_BFF_ENV
def test_operations_ui_preview_refuses_a_bad_ticket_as_the_call_does() -> None:
    """A preview without the flag refuses a ticket id that is too long, as the call does."""
    params = '{"owner": "evoila", "repo": "meho", "body": {"title": "ok"}}'
    form = {**_FORM, "params": params, "work_ref": _LONG_TICKET}

    preview, call = _send(None, "preview", "call", form=form)

    _shows_the_rule_text(preview)
    assert call.status_code == 422, call.text
    assert call.json() == {"detail": _TOO_LONG}


@_BFF_ENV
def test_operations_ui_preview_keeps_the_usual_answer_for_another_bad_field() -> None:
    """Only a refused ticket id comes back as the preview piece; another bad field keeps its 422."""
    form = {**_FORM, "connector_id": "c" * 10_000}

    (preview,) = _send(None, "preview", form=form)

    assert preview.status_code == 422, preview.text
    assert WORK_REF_REFUSED_HEADER not in preview.headers
    assert preview.json()["detail"][0]["loc"] == ["body", "connector_id"]
