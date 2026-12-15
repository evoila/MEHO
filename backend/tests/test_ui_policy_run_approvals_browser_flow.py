# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Browser flows of the "Policy" and "Run approvals" console pages.

The backend test env has no Playwright and no browser. So these tests act
as the browser does with the real console app (:data:`meho_backplane.main.app`):
the person signs in through the console's own sign-in routes, opens a page,
and then only uses what the rendered HTML offers. A form is read from the
page (its ``hx-post``, ``hx-target``, ``hx-swap``, ``hx-encoding``, CSRF
header and hidden fields) and sent the way htmx sends it, with the CSRF
header that ``csrf-token.js`` adds from the live cookie. The answer is
swapped into the target, and the next step uses the forms of that answer.

Every page and answer is also checked for the console's CSP posture: the
anti-framing headers, no inline ``<script>``, no ``on…=`` handler, and no
element made from text a person or a file put in.

The single-route checks of the same pages are in
:mod:`tests.test_ui_policy_editor`, :mod:`tests.test_ui_policy_page` and
:mod:`tests.test_ui_run_approvals`.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from typing import Any

import httpx2
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.operator import TenantRole
from meho_backplane.connectors.policy.apply import POLICY_APPLY_OP_ID
from meho_backplane.connectors.policy.classify import POLICY_REGISTRY_CONNECTOR_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, PolicyRevision, RunApproval
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME
from meho_backplane.ui.routes.policy import POLICY_NEEDS_ADMIN
from tests.test_ui_connectors_registry_review import (  # noqa: F401 -- the autouse fixture applies by import
    _CONNECTOR_ID,
    _OP_ADMIN,
    _OP_ID,
    _OP_OPERATOR,
    _TENANT_A,
    _bff_env,
    _edit_headers,
    _seed_connector,
    _seed_tenant,
)
from tests.test_ui_policy_editor import _register_policy_apply, _store_tenant_policy
from tests.test_ui_policy_page import _signed_in

_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_SERVICE = "svc-build-robot"
#: Text that becomes a real element if a page ever forgets to escape it.
_PROBE = '<img src=x data-xss-probe onerror="alert(1)">'
_RULE_FILE = (
    "policy: v1\nagents:\n"
    "  - {name: helper, caller: personal_agent, roles: [Admin, Operator], up_to: safe,"
    " connectors: [harbor-rest-2.x]}\n"
)


# --- the browser -------------------------------------------------------------


@dataclass
class _HxForm:
    """One htmx form as the browser sees it."""

    post: str
    target: str
    swap: str
    encoding: str
    headers: dict[str, str]
    fields: dict[str, str] = field(default_factory=dict)
    file_fields: list[str] = field(default_factory=list)


class _Page(HTMLParser):
    """The ids, links, htmx forms and CSP problems of one HTML page or fragment."""

    def __init__(self, html: str) -> None:
        super().__init__(convert_charrefs=True)
        self.text = html
        self.ids: set[str] = set()
        self.links: list[str] = []
        self.forms: list[_HxForm] = []
        self.problems: list[str] = []
        self._form: _HxForm | None = None
        self._in_inline_script = False
        self._select: str | None = None
        self.feed(html)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "a" and "href" in a:
            self.links.append(a["href"])
        if "data-xss-probe" in a:
            self.problems.append(f"an element made from input text: <{tag}>")
        self.problems += [f"inline handler {k}= on <{tag}>" for k in a if k.startswith("on")]
        if tag == "script":
            self._in_inline_script = "src" not in a
        if tag == "form" and "hx-post" in a:
            self._form = _HxForm(
                post=a["hx-post"],
                target=a.get("hx-target", ""),
                swap=a.get("hx-swap", "innerHTML"),
                encoding=a.get("hx-encoding", ""),
                headers=json.loads(a.get("hx-headers") or "{}"),
            )
            self.forms.append(self._form)
        elif self._form is not None and "name" in a:
            if tag == "input" and a.get("type") == "file":
                self._form.file_fields.append(a["name"])
            elif tag == "select":
                self._select = a["name"]
            elif tag in ("input", "textarea"):
                self._form.fields[a["name"]] = a.get("value", "")
        if tag == "option" and self._form is not None and self._select:
            # A browser sends the first option of a select when nothing is picked.
            self._form.fields.setdefault(self._select, a.get("value", ""))

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None
        elif tag == "select":
            self._select = None
        elif tag == "script":
            self._in_inline_script = False

    def handle_data(self, data: str) -> None:
        if self._in_inline_script and data.strip():
            self.problems.append("an inline <script>")

    def form(self, post_prefix: str) -> _HxForm:
        (found,) = [f for f in self.forms if f.post.startswith(post_prefix)]
        return found


def _clean(response: httpx2.Response) -> _Page:
    """The parsed answer, after the CSP and escaping checks of the module docstring."""
    assert response.headers.get("content-security-policy") == "frame-ancestors 'none'"
    assert response.headers.get("x-frame-options") == "DENY"
    page = _Page(response.text)
    assert page.problems == [], page.problems
    return page


def _open(client: TestClient, path: str) -> _Page:
    response = client.get(path)
    assert response.status_code == 200, response.text
    return _clean(response)


def _submit(
    client: TestClient,
    page: _Page,
    form: _HxForm,
    fields: dict[str, str] | None = None,
    files: dict[str, tuple[str, bytes]] | None = None,
) -> _Page:
    """Send *form* as htmx does, then swap the answer into the target of *page*."""
    assert form.target.startswith("#") and form.target[1:] in page.ids, form
    live = client.cookies.get(CSRF_COOKIE_NAME)
    assert live, "the console set no CSRF cookie"
    if "X-CSRF-Token" in form.headers:
        assert form.headers["X-CSRF-Token"] == live
    data = {**form.fields, **(fields or {})}
    assert set(data) <= set(form.fields), f"the form has no field {set(data) - set(form.fields)}"
    headers = {"HX-Request": "true", "X-CSRF-Token": live}
    if form.encoding == "multipart/form-data":
        parts: dict[str, Any] = {k: (None, v) for k, v in data.items()}
        for name, (filename, content) in (files or {}).items():
            assert name in form.file_fields, name
            parts[name] = (filename, content, "application/yaml")
        response = client.post(form.post, headers=headers, files=parts)
    else:
        response = client.post(form.post, headers=headers, data=data)
    assert response.status_code == 200, response.text
    answer = _clean(response)
    if form.swap == "outerHTML":
        # The answer replaces the target, so it must carry the target's id again.
        assert form.target[1:] in answer.ids, response.text
    answer.ids |= page.ids
    return answer


# --- data --------------------------------------------------------------------


def _rows(model: type) -> list[Any]:
    async def _do() -> list[Any]:
        async with get_sessionmaker()() as session:
            return list((await session.scalars(select(model))).all())

    return list(asyncio.run(_do()))


def _seed_run_approval(
    tenant_id: uuid.UUID = _TENANT_A, *, work_ref: str = "run-0001"
) -> uuid.UUID:
    now = datetime.now(UTC)
    row = RunApproval(
        tenant_id=tenant_id,
        principal_sub=_SERVICE,
        work_ref=work_ref,
        entries=[{"connector_id": _CONNECTOR_ID, "op_id": _OP_ID}],
        reason=f"build one VM {_PROBE}",
        requested_at=now,
        expires_at=now + timedelta(hours=1),
    )

    async def _do() -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            session.add(row)
        return row.id

    return asyncio.run(_do())


def _stored(run_approval_id: uuid.UUID) -> RunApproval:
    (row,) = [r for r in _rows(RunApproval) if r.id == run_approval_id]
    return row


def _audit_count(op_id: str) -> int:
    """The audit rows of *op_id* whose decision was stored (not refused)."""
    return sum(
        1
        for r in _rows(AuditLog)
        if r.payload.get("op_id") == op_id and r.payload.get("outcome") != "refused"
    )


@pytest.fixture
def two_tenants() -> tuple[uuid.UUID, uuid.UUID]:
    """A pending run approval in tenant A and one in tenant B."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    _seed_connector(tenant_id=_TENANT_A, safety_level="caution", enabled=True)
    return _seed_run_approval(_TENANT_A), _seed_run_approval(_TENANT_B, work_ref="run-of-b")


# --- /ui/policy --------------------------------------------------------------


def test_admin_previews_a_file_then_asks_to_import_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """Open the page, show what changes, press "Ask to import": the import waits."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_policy_apply()
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, _csrf):
        page = _open(client, "/ui/policy")
        preview = _submit(
            client,
            page,
            page.form("/ui/policy/file/preview"),
            files={"file": ("policy.yaml", _RULE_FILE.encode())},
        )
        asked = _submit(client, preview, preview.form("/ui/policy/file/import"))
        after = _open(client, "/ui/policy")
    # The 4-cell grid: two kinds of agent by two risk levels; with no rule all wait.
    assert page.text.count('data-policy-cell="wait"') == 4
    assert 'data-policy-diff="agents:added"' in preview.text
    assert "harbor-rest-2.x" in preview.text
    assert "data-policy-file-requested" in asked.text
    (request,) = _rows(ApprovalRequest)
    assert request.status == "pending"
    assert request.tenant_id == _TENANT_A
    assert request.principal_sub == _OP_ADMIN
    # The rule holds only after a second person approves the import.
    assert 'data-policy-agent-rule="helper"' not in after.text


def test_import_with_no_fresh_sign_in_links_back_and_asks_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_policy_apply()
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN, fresh_sign_in=False) as (client, _csrf):
        page = _open(client, "/ui/policy")
        preview = _submit(
            client,
            page,
            page.form("/ui/policy/file/preview"),
            files={"file": ("policy.yaml", _RULE_FILE.encode())},
        )
        refused = _submit(client, preview, preview.form("/ui/policy/file/import"))
    assert "data-policy-file-sign-in" in refused.text
    (sign_in,) = [link for link in refused.links if "/ui/auth/" in link]
    assert "ui%2Fpolicy" in sign_in or "/ui/policy" in sign_in
    assert _rows(ApprovalRequest) == []


@pytest.mark.parametrize(
    ("label", "content"),
    [
        ("empty file", b""),
        ("broken YAML", b"policy: v1\nagents: [\n"),
        ("wrong type for agents", b"policy: v1\nagents: just-a-string\n"),
        ("unknown key", b"policy: v1\nzzunknown: 1\n"),
        ("not UTF-8", b"policy: v1\n\xff\xfe\n"),
        ("too large", b"policy: v1\n#" + b"x" * (2 * 1024 * 1024)),
        (
            "rule above the outer limit",
            b"policy: v1\nagents:\n  - {name: helper, caller: personal_agent, roles: [Admin],"
            b" up_to: caution}\n",
        ),
        ("rule name with markup", f"policy: v1\nagents:\n  - name: '{_PROBE}'\n".encode()),
    ],
)
def test_a_bad_file_offers_no_import_and_asks_nothing(
    monkeypatch: pytest.MonkeyPatch, label: str, content: bytes
) -> None:
    """A bad file fails closed: a reason shows, there is no import form, nothing is stored."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_policy_apply()
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, _csrf):
        page = _open(client, "/ui/policy")
        preview = _submit(
            client,
            page,
            page.form("/ui/policy/file/preview"),
            files={"file": ("policy.yaml", content)},
        )
        # Even sent past the page, the import refuses the same file.
        forced = client.post(
            "/ui/policy/file/import",
            headers=_edit_headers(client.cookies.get(CSRF_COOKIE_NAME) or ""),
            files={"file": ("policy.yaml", content, "application/yaml")},
        )
    assert preview.forms == [], label
    assert "data-policy-file-error" in preview.text or "data-policy-file-mistake" in preview.text
    assert forced.status_code == 200, forced.text
    _clean(forced)
    assert "data-policy-file-requested" not in forced.text
    assert _rows(ApprovalRequest) == []


def test_a_forged_import_field_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """A hidden field that is not base64 is "no file", never a half-read import."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_policy_apply()
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, _csrf):
        page = _open(client, "/ui/policy")
        preview = _submit(
            client,
            page,
            page.form("/ui/policy/file/preview"),
            files={"file": ("policy.yaml", _RULE_FILE.encode())},
        )
        refused = _submit(
            client, preview, preview.form("/ui/policy/file/import"), {"file_b64": "%%not-base64%%"}
        )
    assert "Choose a policy file first." in refused.text
    assert _rows(ApprovalRequest) == []


def test_page_shows_scoped_agent_rules_and_their_grid(monkeypatch: pytest.MonkeyPatch) -> None:
    """A stored rule shows its roles and connectors, and the grid reads it."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _store_tenant_policy(
        _TENANT_A,
        {
            "policy": "v1",
            "agents": [
                {
                    "name": "helper",
                    "caller": "personal_agent",
                    "roles": ["Operator", "Admin"],
                    "up_to": "safe",
                    "connectors": ["harbor-rest-2.x"],
                }
            ],
        },
    )
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, _csrf):
        page = _open(client, "/ui/policy")
    row = page.text.split('data-policy-agent-rule="helper"', 1)[1].split("</tr>", 1)[0]
    assert "Admin, Operator" in row
    assert "harbor-rest-2.x" in row
    assert "<td>safe</td>" in row
    assert page.text.count('data-policy-cell="wait"') == 4
    personal_row = page.text.split('data-policy-grid-row="personal_agent"', 1)[1].split("</tr>", 1)[
        0
    ]
    service_row = page.text.split('data-policy-grid-row="service_agent"', 1)[1].split("</tr>", 1)[0]
    assert personal_row.count('data-policy-cell="wait"') == 2
    assert service_row.count('data-policy-cell="wait"') == 2


def test_explain_form_answers_for_yourself_and_for_groups(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_policy_apply()
    question = {"connector_id": POLICY_REGISTRY_CONNECTOR_ID, "op_id": POLICY_APPLY_OP_ID}
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, _csrf):
        page = _open(client, "/ui/policy")
        form = page.form("/ui/policy/explain")
        mine = _submit(client, page, form, question)
        agent = _submit(
            client, page, form, {**question, "groups": "Operators", "principal": "agent"}
        )
        no_groups = _submit(client, page, form, {**question, "principal": "service"})
        markup = _submit(client, page, form, {"connector_id": _PROBE, "op_id": _PROBE})
    assert form.fields["principal"] == "person"
    assert 'data-policy-explain-answer="wait"' in mine.text, mine.text
    assert 'data-policy-explain-answer="deny"' in agent.text, agent.text
    assert "An agent or a service needs login groups." in no_groups.text
    assert "data-policy-explain-error" in markup.text, markup.text
    # Explain runs nothing and asks for nothing.
    assert _rows(ApprovalRequest) == []


@pytest.mark.parametrize(
    ("role", "sub"),
    [(TenantRole.READ_ONLY, _OP_OPERATOR), (TenantRole.OPERATOR, _OP_OPERATOR)],
)
def test_a_reader_or_operator_gets_no_policy_page_and_no_form(
    monkeypatch: pytest.MonkeyPatch, role: TenantRole, sub: str
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_policy_apply()
    with _signed_in(monkeypatch, role, sub=sub) as (client, csrf):
        page = client.get("/ui/policy")
        posts = [
            client.post(
                "/ui/policy/file/preview",
                headers=_edit_headers(csrf),
                files={"file": ("p.yaml", _RULE_FILE.encode(), "application/yaml")},
            ),
            client.post(
                "/ui/policy/file/import",
                headers=_edit_headers(csrf),
                files={"file": ("p.yaml", _RULE_FILE.encode(), "application/yaml")},
            ),
            client.post(
                "/ui/policy/explain",
                headers=_edit_headers(csrf),
                data={"connector_id": "c", "op_id": "o"},
            ),
        ]
    assert page.status_code == 403
    assert "data-policy-page" not in page.text
    for answer in posts:
        assert answer.status_code == 403, answer.text
        assert "data-policy-file" not in answer.text
    if role is TenantRole.OPERATOR:
        assert POLICY_NEEDS_ADMIN in page.text
    assert _rows(ApprovalRequest) == []


def test_tenant_b_sees_and_asks_only_for_its_own_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tenant A's rules and imported files never show to tenant B; B's import is B's."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    _register_policy_apply()
    rule = {
        "name": "a-only-rule",
        "caller": "service_agent",
        "roles": ["Admin"],
        "up_to": "caution",
    }
    _store_tenant_policy(_TENANT_A, {"policy": "v1", "agents": [rule]})

    async def _history_of_a() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                PolicyRevision(
                    tenant_id=_TENANT_A,
                    imported_by_sub="a-importer",
                    approved_by_sub="a-approver",
                    file_sha256="1" * 64,
                    file_text="policy: v1\n# a-only-file\n",
                    document={"policy": "v1"},
                    diff={},
                )
            )

    asyncio.run(_history_of_a())
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN, tenant_id=_TENANT_B) as (client, _csrf):
        page = _open(client, "/ui/policy")
        preview = _submit(
            client,
            page,
            page.form("/ui/policy/file/preview"),
            files={"file": ("policy.yaml", _RULE_FILE.encode())},
        )
        _submit(client, preview, preview.form("/ui/policy/file/import"))
    for text_of_a in ("a-only-rule", "a-importer", "a-approver", "a-only-file"):
        assert text_of_a not in page.text
        assert text_of_a not in preview.text
    assert "data-policy-agent-rules-empty" in page.text
    assert "data-policy-history-empty" in page.text
    # B's preview compares with B's empty policy, not with A's rule.
    assert "agents:removed" not in preview.text
    (request,) = _rows(ApprovalRequest)
    assert request.tenant_id == _TENANT_B


# --- /ui/run-approvals -------------------------------------------------------


def test_list_open_and_turn_down_a_run_approval(
    monkeypatch: pytest.MonkeyPatch, two_tenants: tuple[uuid.UUID, uuid.UUID]
) -> None:
    """From the list, open the row, turn it down with a reason, see it in "revoked"."""
    own, other = two_tenants
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, _csrf):
        listing = _open(client, "/ui/run-approvals")
        (row_link,) = [link for link in listing.links if link.startswith("/ui/run-approvals/")]
        detail = _open(client, row_link)
        card = _submit(
            client, detail, detail.form(f"/ui/run-approvals/{own}/revoke"), {"reason": _PROBE}
        )
        revoked = _open(client, "/ui/run-approvals?status=revoked")
        pending = _open(client, "/ui/run-approvals?status=pending")
    assert row_link == f"/ui/run-approvals/{own}"
    assert str(other) not in listing.text
    assert {f.post for f in detail.forms} == {
        f"/ui/run-approvals/{own}/approve",
        f"/ui/run-approvals/{own}/revoke",
    }
    assert _OP_ID in detail.text
    assert 'data-run-approval-done="revoked"' in card.text
    assert 'data-status="revoked"' in card.text
    # A revoked card offers no more forms.
    assert card.forms == []
    assert f'data-run-approval-row="{own}"' in revoked.text
    assert "data-run-approvals-empty" in pending.text
    row = _stored(own)
    assert row.revoked_by_sub == _OP_ADMIN
    assert row.revoked_reason == _PROBE
    assert _stored(other).revoked_at is None
    assert _audit_count("run_approval.revoke") == 1


def test_approve_then_take_back_through_the_card(
    monkeypatch: pytest.MonkeyPatch, two_tenants: tuple[uuid.UUID, uuid.UUID]
) -> None:
    own, _other = two_tenants
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, _csrf):
        detail = _open(client, f"/ui/run-approvals/{own}")
        approved = _submit(client, detail, detail.form(f"/ui/run-approvals/{own}/approve"))
        approved_row = _stored(own)
        taken_back = _submit(client, approved, approved.form(f"/ui/run-approvals/{own}/revoke"))
    assert 'data-run-approval-done="approved"' in approved.text
    # An approved card offers only "Take back".
    assert [f.post for f in approved.forms] == [f"/ui/run-approvals/{own}/revoke"]
    assert "Take back" in approved.text
    assert approved_row.approved_by_sub == _OP_ADMIN
    assert 'data-run-approval-done="revoked"' in taken_back.text
    assert _stored(own).revoked_by_sub == _OP_ADMIN
    assert _audit_count("run_approval.approve") == 1
    assert _audit_count("run_approval.revoke") == 1


@pytest.mark.parametrize("case", ["already ended", "no fresh sign-in"])
def test_a_refused_approve_shows_why_and_stores_nothing(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, safety_level="caution", enabled=True)
    own = _seed_run_approval()
    if case == "already ended":

        async def _end() -> None:
            async with get_sessionmaker()() as session, session.begin():
                row = await session.get(RunApproval, own)
                assert row is not None
                row.expires_at = datetime.now(UTC) - timedelta(minutes=1)

        asyncio.run(_end())
    fresh = case != "no fresh sign-in"
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN, fresh_sign_in=fresh) as (client, csrf):
        answer = client.post(f"/ui/run-approvals/{own}/approve", headers=_edit_headers(csrf))
    assert answer.status_code == 200, answer.text
    card = _clean(answer)
    assert "data-run-approval-error" in card.text, card.text
    assert "data-run-approval-done" not in card.text
    assert _stored(own).approved_at is None
    # The audit row of the request says "refused" and holds no sign-in use.
    approve_rows = [
        r.payload for r in _rows(AuditLog) if r.payload.get("op_id") == "run_approval.approve"
    ]
    assert approve_rows, "no audit row for the refused approve"
    assert all(p.get("outcome") == "refused" and "approval_auth" not in p for p in approve_rows)


def test_tenant_b_cannot_read_approve_or_revoke_a_run_approval_of_tenant_a(
    monkeypatch: pytest.MonkeyPatch, two_tenants: tuple[uuid.UUID, uuid.UUID]
) -> None:
    own_of_a, own_of_b = two_tenants
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN, tenant_id=_TENANT_B) as (client, csrf):
        listing = _open(client, "/ui/run-approvals")
        answers = [
            client.get(f"/ui/run-approvals/{own_of_a}"),
            client.post(f"/ui/run-approvals/{own_of_a}/approve", headers=_edit_headers(csrf)),
            client.post(
                f"/ui/run-approvals/{own_of_a}/revoke",
                headers=_edit_headers(csrf),
                data={"reason": "not mine"},
            ),
        ]
    assert f'data-run-approval-row="{own_of_b}"' in listing.text
    assert str(own_of_a) not in listing.text
    assert "run-0001" not in listing.text
    for answer in answers:
        assert answer.status_code == 404, answer.text
        assert "build one VM" not in answer.text
    row = _stored(own_of_a)
    assert row.approved_at is None
    assert row.revoked_at is None


def test_a_reader_gets_no_run_approval_page_and_cannot_decide(
    monkeypatch: pytest.MonkeyPatch, two_tenants: tuple[uuid.UUID, uuid.UUID]
) -> None:
    own, _other = two_tenants
    with _signed_in(monkeypatch, TenantRole.READ_ONLY, sub=_OP_OPERATOR) as (client, csrf):
        answers = [
            client.get("/ui/run-approvals"),
            client.get(f"/ui/run-approvals/{own}"),
            client.post(f"/ui/run-approvals/{own}/approve", headers=_edit_headers(csrf)),
            client.post(f"/ui/run-approvals/{own}/revoke", headers=_edit_headers(csrf)),
        ]
    for answer in answers:
        assert answer.status_code == 403, answer.text
        # The page floor says operator_required; the decide check says insufficient_role.
        assert "operator_required" in answer.text or "insufficient_role" in answer.text
        assert "build one VM" not in answer.text
    row = _stored(own)
    assert row.approved_at is None
    assert row.revoked_at is None


@pytest.mark.parametrize(
    ("path", "status"),
    [
        ("/ui/run-approvals?status=bogus", 422),
        ("/ui/run-approvals?offset=-1", 422),
        ("/ui/run-approvals?offset=abc", 422),
        ("/ui/run-approvals/not-a-uuid", 422),
        (f"/ui/run-approvals/{uuid.UUID(int=7)}", 404),
    ],
)
def test_wrong_inputs_in_the_address_are_refused(
    monkeypatch: pytest.MonkeyPatch,
    two_tenants: tuple[uuid.UUID, uuid.UUID],
    path: str,
    status: int,
) -> None:
    """A wrong filter, page or id is an error, never an empty list."""
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, _csrf):
        answer = client.get(path)
    assert answer.status_code == status, answer.text
    assert "data-run-approvals-empty" not in answer.text
    assert "data-run-approval-row" not in answer.text
