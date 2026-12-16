# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Logins and doors for the policy cells that go through every way in.

One made-up signing key per login signs its token; the switch's own token
helper makes it. The helpers make a login for each of the four roles of the
policy plan (Reader, Operator, Admin, Platform Admin) and each kind of
caller:

* ``person``: a person in the web console, with a real console session;
* ``personal_agent``: a person's own token, as the command line and an AI tool use it;
* ``agent_login``: an agent's own login;
* ``service_login``: a service account.

The doors are the real routes of the app: ``POST /api/v1/operations/call``
and ``/preview`` (what the command line sends), MCP ``call_operation`` and
``preview_operation`` over ``POST /mcp``, ``POST /api/v1/policy/explain``
(``meho policy explain``), and the console's ``POST /ui/operations/call`` and
``/ui/operations/preview``.

Every door gives an :class:`Answer`: ``run``, ``wait`` or ``refuse``, and for
a refusal the reason code of the door, with the HTTP code of the answer.
Only the exact values of the routes count. Every other answer (an error
status, a failed operation, an unknown HTTP code, a value the route does not
define, an MCP result whose ``isError`` flag does not fit its status) comes
back as ``error: ...`` with its text, so it never equals an expected answer.
The console preview page shows the request, not the answer, so that door
gives ``shown``; the audit row of the preview request names the rule that
decided.

:func:`check_call_row` and :func:`check_preview_row` read the audit row of
one request: the row the door names, with the caller, the kind of caller
and the rule.
"""

from __future__ import annotations

import asyncio
import json
import re
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import timedelta
from typing import Any, Final

import pytest
import respx
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import ApprovalRequest, AuditLog, Tenant
from meho_backplane.main import app as main_app
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth import SESSION_COOKIE_NAME
from meho_backplane.ui.auth.flow import clear_discovery_cache, reset_verifier_store_for_testing
from meho_backplane.ui.auth.session_store import create_session, reset_fernet_cache_for_testing
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, mint_csrf_token
from meho_backplane.ui.templating import reset_templating_for_testing
from tests._agent_grants import give_read_everything
from tests._hard_to_undo_helpers import TENANT, finish, start
from tests._oidc_jwt_helpers import make_rsa_keypair, mint_token, public_jwks
from tests._oidc_jwt_helpers import mock_discovery_and_jwks as mock_jwks
from tests.test_policy_switch_cells import _SERVICE
from tests.test_policy_switch_cells_routes import _AGENT, _MCP_RESOURCE, _ROLE_CLAIMS, _token

#: The kind of caller the audit row names for each login.
CALLER_KIND: Final[dict[str, str]] = {
    "person": "person",
    "personal_agent": "personal_agent",
    "agent_login": "service_agent",
    "service_login": "service_agent",
}

#: The doors of each login. A person uses the console; explain is a REST route only.
DOORS: Final[dict[str, tuple[str, ...]]] = {
    "person": ("console_call", "console_preview", "rest_explain"),
    "personal_agent": ("rest_call", "rest_preview", "mcp_call", "mcp_preview", "rest_explain"),
    "agent_login": ("rest_call", "rest_preview", "mcp_call", "mcp_preview", "rest_explain"),
    "service_login": ("rest_call", "rest_preview", "mcp_call", "mcp_preview", "rest_explain"),
}

#: Every door there is. A login has only the doors of :data:`DOORS`.
ALL_DOORS: Final[tuple[str, ...]] = (
    "console_call",
    "console_preview",
    "rest_call",
    "rest_preview",
    "mcp_call",
    "mcp_preview",
    "rest_explain",
)

#: The refusal each door gives a login below the Operator role.
DOOR_ROLE_REFUSAL: Final[dict[str, str]] = {
    "console_call": "operator_required",
    "console_preview": "operator_required",
    "rest_call": "insufficient_role",
    "rest_preview": "insufficient_role",
    "rest_explain": "insufficient_role",
    "mcp_call": "forbidden: 'call_operation' requires a higher role",
    "mcp_preview": "forbidden: 'preview_operation' requires a higher role",
}

#: The HTTP code of a door's refusal by role. An MCP tool refuses inside an HTTP 200 answer.
DOOR_ROLE_REFUSAL_HTTP: Final[dict[str, int]] = {
    "console_call": 403,
    "console_preview": 403,
    "rest_call": 403,
    "rest_preview": 403,
    "rest_explain": 403,
    "mcp_call": 200,
    "mcp_preview": 200,
}

#: How an MCP tool error starts when the tool refuses the caller's role.
_MCP_ROLE_REFUSALS: Final[tuple[str, ...]] = ("forbidden: ", "insufficient_role: ")
#: The statuses of a result that an MCP tool marks as a tool error (``isError``).
_MCP_TOOL_ERRORS: Final[frozenset[str]] = frozenset({"error", "denied", "rate_limited"})
#: The ``sub`` of each machine login; the switch's token helper uses these.
_SUB: Final = {"agent_login": _AGENT, "service_login": _SERVICE}


@dataclass(frozen=True)
class Answer:
    """What one door gave for one request.

    ``answer`` is ``run``, ``wait``, ``refuse`` or ``shown``. Any other text
    starts with ``error:`` and is never an expected answer. ``reason`` is
    the reason code of a refusal. ``audit_id`` is the audit row the door
    names for the call, ``request_id`` the id of the HTTP request and
    ``http_status`` its HTTP code; a call in process has neither.
    """

    answer: str
    reason: str = ""
    audit_id: str | None = None
    request_id: str | None = None
    http_status: int | None = None
    body: Any = field(default=None, repr=False)

    @property
    def preview_hash(self) -> str:
        """The preview hash a preview door gave, or an empty text.

        An error has none, also when its body holds a hash. Only a preview
        whose status is ``ok`` gives one: a preview with the status
        ``unavailable`` (``preview_unavailable``) is an answer, but no hash.
        """
        if self.answer.startswith("error:"):
            return ""
        if isinstance(self.body, dict):
            if self.body.get("status") != "ok":
                return ""
            return str(self.body.get("preview_hash") or "")
        if 'data-preview-status="ok"' not in str(self.body):
            return ""
        found = re.search(r'name="preview_hash" value="([0-9a-f]{64})"', str(self.body))
        return found.group(1) if found is not None else ""

    @property
    def approval_request_id(self) -> str:
        """The id of the approval request a waiting call names, or an empty text."""
        if isinstance(self.body, dict):
            return str((self.body.get("extras") or {}).get("approval_request_id") or "")
        found = re.search(r"data-approval-request-id>([0-9a-f-]{36})<", str(self.body))
        return found.group(1) if found is not None else ""


def _error(what: str, body: Any) -> Answer:
    return Answer(f"error: {what}: {str(body)[:300]}", body=body)


def _reset() -> None:
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    reset_templating_for_testing()
    clear_discovery_cache()
    reset_engine_for_testing()
    finish()


@contextmanager
def doors_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The sign-in, console and MCP settings of every door; every cache cleared before and after.

    A console run answers in its own response, however slow the machine is.
    """
    start(monkeypatch)
    monkeypatch.setenv("BACKPLANE_URL", "https://meho.test")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", "-".join(("made", "up")))
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("MCP_RESOURCE_URI", _MCP_RESOURCE)
    monkeypatch.setattr("meho_backplane.ui.routes.operations.routes.ANSWER_WAIT_SECONDS", 120.0)
    _reset()
    yield
    _reset()


#: The agent of a hosted agent run in the door tests.
HOSTED_AGENT: Final[str] = "agent:cell-helper"


def seed_tenant() -> None:
    """The tenant of the cells, and a grant for its two agents.

    An agent with no matching grant is refused. With the "read everything"
    grant the level decides: ``safe`` runs, every other level waits.
    """

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            if await session.get(Tenant, TENANT) is None:
                session.add(Tenant(id=TENANT, slug="cells", name="Tenant cells"))
        await give_read_everything(TENANT, _AGENT, HOSTED_AGENT)

    asyncio.run(_do())


class Doors:
    """One signing key, one app client, and every door for one login."""

    def __init__(self, column: str, role: str) -> None:
        self.column = column
        self.role = role
        self.sub = _SUB.get(column, f"person-{role.lower().replace(' ', '-')}")
        self.key = make_rsa_keypair(f"kid-doors-{uuid.uuid4().hex[:8]}")
        self.client = TestClient(main_app, follow_redirects=False)
        self._csrf: str | None = None

    # -- tokens ----------------------------------------------------------

    def token(self, *, mcp: bool = False) -> str:
        """The login's token, made by the switch's own token helper."""
        machine = self.column in ("agent_login", "service_login")
        return _token(
            self.key,
            "service_agent" if machine else "person",
            self.role,
            mcp=mcp,
            agent=self.column == "agent_login",
        )

    @contextmanager
    def signed_in(self) -> Iterator[None]:
        """The login system's keys answer while the block runs."""
        clear_jwks_cache()
        with respx.mock(assert_all_called=False) as mock:
            mock_jwks(mock, public_jwks(self.key))
            yield

    def _console(self) -> str:
        """A console session of the person; returns the CSRF token."""
        if self._csrf is not None:
            return self._csrf
        access = self.token()

        async def _do() -> uuid.UUID:
            async with get_sessionmaker()() as session, session.begin():
                made = await create_session(
                    session,
                    operator_sub=self.sub,
                    tenant_id=TENANT,
                    access_token=access,
                    refresh_token="-".join(("refresh", "value")),
                    lifetime=timedelta(hours=1),
                )
                return made.id

        session_id = asyncio.run(_do())
        self.client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
        self._csrf = mint_csrf_token(str(session_id))
        self.client.cookies.set(CSRF_COOKIE_NAME, self._csrf)
        return self._csrf

    # -- doors -----------------------------------------------------------

    def _post(self, path: str, body: dict[str, Any], *, mcp: bool = False) -> Any:
        headers = {"Authorization": f"Bearer {self.token(mcp=mcp)}"}
        return self.client.post(path, json=body, headers=headers)

    def _mcp(
        self, tool: str, arguments: dict[str, Any], read: Callable[[dict[str, Any]], Answer]
    ) -> Answer:
        response = self._post(
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            },
            mcp=True,
        )
        body = _json(response)
        if response.status_code != 200:
            return _of(response, _error(f"mcp http {response.status_code}", body))
        return _of(response, read_mcp(body, read))

    def approve(self, request_id: str) -> tuple[int, Any]:
        """This login approves the stored request over REST, as an approver.

        Gives the HTTP code and the answer.
        """

        async def _params() -> Any:
            async with get_sessionmaker()() as session:
                request = await session.get(ApprovalRequest, uuid.UUID(request_id))
                assert request is not None
                return request.params

        params = asyncio.run(_params())
        token = mint_token(
            self.key,
            sub=f"approver-{self.role.lower().replace(' ', '-')}",
            tenant_id=str(TENANT),
            fresh_sign_in=True,
            approver=True,
            **_ROLE_CLAIMS[self.role],
        )
        with self.signed_in():
            response = self.client.post(
                f"/api/v1/approvals/{request_id}/approve",
                json={"params": params},
                headers={"Authorization": f"Bearer {token}"},
            )
        return int(response.status_code), _json(response)

    def ask(
        self, door: str, body: dict[str, Any], *, extra: dict[str, Any] | None = None
    ) -> Answer:
        """What *door* gives for the call in *body*; *extra* goes only to a call door."""
        with self.signed_in():
            return self._ask(door, body, extra or {})

    def _ask(self, door: str, body: dict[str, Any], extra: dict[str, Any]) -> Answer:
        if door == "rest_call":
            return _rest(self._post("/api/v1/operations/call", {**body, **extra}), read_call)
        if door == "rest_preview":
            return _rest(self._post("/api/v1/operations/preview", body), read_preview)
        if door == "mcp_call":
            return self._mcp("call_operation", {**body, **extra}, read_call)
        if door == "mcp_preview":
            return self._mcp("preview_operation", body, read_preview)
        if door == "rest_explain":
            question: dict[str, Any] = {
                "connector_id": body["connector_id"],
                "op_id": body["op_id"],
                "me": True,
            }
            if body.get("target") is not None:
                question["target"] = body["target"]
            if self.column == "person":
                question["via"] = "web"
            return _rest(self._post("/api/v1/policy/explain", question), read_explain)
        return self._console_door(door, body, extra)

    def _console_door(self, door: str, body: dict[str, Any], extra: dict[str, Any]) -> Answer:
        csrf = self._console()
        form = {
            "connector_id": body["connector_id"],
            "op_id": body["op_id"],
            "target": body.get("target") or "",
            "params": json.dumps(body.get("params") or {}),
            **extra,
        }
        headers = {"X-CSRF-Token": csrf, "HX-Request": "true"}
        path = "/ui/operations/call" if door == "console_call" else "/ui/operations/preview"
        response = self.client.post(path, data=form, headers=headers)
        if response.status_code == 403:
            return _of(response, _door_refusal(_json(response)))
        if response.status_code != 200:
            return _of(response, _error(f"http {response.status_code}", response.text))
        read = _read_run_page if door == "console_call" else _read_preview_page
        answer = replace(read(response.text), audit_id=response.headers.get("meho-audit-id"))
        return _of(response, answer)


def _json(response: Any) -> Any:
    try:
        return response.json()
    except ValueError:
        return response.text


def _of(response: Any, answer: Answer) -> Answer:
    """*answer* with the id and the HTTP code of the request that gave it."""
    return replace(
        answer,
        request_id=response.headers.get("x-request-id"),
        http_status=int(response.status_code),
    )


def _rest(response: Any, read: Callable[[dict[str, Any]], Answer]) -> Answer:
    body = _json(response)
    if response.status_code == 403:
        return _of(response, _door_refusal(body))
    if response.status_code != 200 or not isinstance(body, dict):
        return _of(response, _error(f"http {response.status_code}", body))
    return _of(response, read(body))


def _door_refusal(body: Any) -> Answer:
    """A 403 of a route: its ``detail`` code, with the sentence when the route gives one."""
    if not isinstance(body, dict) or not isinstance(body.get("detail"), str):
        return _error("http 403", body)
    reason = body["detail"]
    if body.get("message"):
        reason = f"{reason}: {body['message']}"
    return Answer("refuse", reason, body=body)


def read_mcp(body: Any, read: Callable[[dict[str, Any]], Answer]) -> Answer:
    """The answer of an MCP ``tools/call``; *read* reads the result of the tool.

    The tool sets ``isError`` for a result with the status ``denied``,
    ``error`` or ``rate_limited``, and for no other. A result whose flag
    does not fit its status is an error, never an answer.
    """
    if not isinstance(body, dict):
        return _error("mcp answer", body)
    if "error" in body:
        error = body["error"]
        message = str(error.get("message", "")) if isinstance(error, dict) else ""
        if message.startswith(_MCP_ROLE_REFUSALS):
            # The tool refuses the role: the same as a 403 on REST.
            return Answer("refuse", message, body=body)
        return _error("mcp error", body)
    result = body.get("result")
    content = result.get("structuredContent") if isinstance(result, dict) else None
    if not isinstance(result, dict) or not isinstance(content, dict):
        return _error("mcp result", body)
    flag = result.get("isError")
    failed = content.get("status") in _MCP_TOOL_ERRORS
    if flag is not failed:
        return _error(f"mcp isError {flag!r} with status {content.get('status')}", body)
    return read(content)


def read_call(body: dict[str, Any]) -> Answer:
    """The answer of a call: only ``ok``, ``awaiting_approval`` and a ``denied`` with its code."""
    status = body.get("status")
    audit_id = body.get("audit_id")
    code = (body.get("extras") or {}).get("error_code")
    if status == "ok":
        return Answer("run", audit_id=audit_id, body=body)
    if status == "awaiting_approval":
        return Answer("wait", audit_id=audit_id, body=body)
    if status == "denied" and code:
        return Answer("refuse", str(code), audit_id=audit_id, body=body)
    return _error(f"status {status}", body)


def read_preview(body: dict[str, Any]) -> Answer:
    """The answer of a preview that was made; a preview that failed is an error."""
    status = body.get("status")
    code = (body.get("extras") or {}).get("error_code")
    # "unavailable" with this code: the operation has no literal request to show.
    if status != "ok" and (status, code) != ("unavailable", "preview_unavailable"):
        return _error(f"preview status {status}", body)
    verdict = body.get("policy_verdict")
    if verdict == "auto-execute":
        return Answer("run", body=body)
    if verdict == "needs-approval":
        return Answer("wait", body=body)
    if verdict == "deny":
        return Answer("refuse", str(body.get("policy_reason") or ""), body=body)
    return _error(f"preview verdict {verdict}", body)


def read_explain(body: dict[str, Any]) -> Answer:
    """The answer of explain: the route gives ``run``, ``wait`` or ``deny``, and no other value."""
    if body.get("status") != "ok" or body.get("error") is not None:
        return _error(f"explain status {body.get('status')}", body)
    answer = body.get("answer")
    if answer in ("run", "wait"):
        return Answer(str(answer), body=body)
    if answer == "deny":
        return Answer("refuse", str((body.get("today") or {}).get("reason") or ""), body=body)
    return _error(f"explain answer {answer}", body)


def _marked(text: str, mark: str) -> str:
    """The value the page marks with *mark*, or an empty text."""
    found = re.search(mark, text)
    return found.group(1) if found is not None else ""


def _read_run_page(text: str) -> Answer:
    status = _marked(text, r'data-run-status="([a-z_]+)"')
    if status == "ok":
        return Answer("run", body=text)
    if status == "awaiting_approval":
        return Answer("wait", body=text)
    code = _marked(text, r"data-run-error-code>([a-z_]+)<")
    if status == "denied" and code:
        return Answer("refuse", code, body=text)
    return _error(f"run status {status or 'none'}", text)


def _read_preview_page(text: str) -> Answer:
    status = _marked(text, r'data-preview-status="([a-z_]+)"')
    code = _marked(text, r"data-preview-error-code>([a-z_]+)<")
    # "unavailable" with this code: the operation has no literal request to show.
    if status == "ok" or (status, code) == ("unavailable", "preview_unavailable"):
        return Answer("shown", body=text)
    return _error(f"preview status {status or 'none'}", text)


def _all_rows() -> list[AuditLog]:
    async def _read() -> list[AuditLog]:
        async with get_sessionmaker()() as session:
            rows = (await session.scalars(select(AuditLog).order_by(AuditLog.occurred_at))).all()
        return list(rows)

    return asyncio.run(_read())


def audit_rows(op_id: str) -> list[AuditLog]:
    """The audit rows about *op_id*: a run, a request or a refusal."""
    return [
        row for row in _all_rows() if row.path == op_id or (row.payload or {}).get("op_id") == op_id
    ]


def _check_who_and_rule(row: AuditLog, sub: str, kind: str, rule: str) -> None:
    found = (row.operator_sub, row.caller_kind, row.policy_rule)
    wanted = (sub, kind, rule)
    assert found == wanted, f"the audit row {row.path} names {found}, not {wanted}"


def _stored_request(request_id: str) -> ApprovalRequest | None:
    async def _read() -> ApprovalRequest | None:
        async with get_sessionmaker()() as session:
            return await session.get(ApprovalRequest, uuid.UUID(request_id))

    return asyncio.run(_read())


def stored_requests(op_id: str) -> list[ApprovalRequest]:
    """The approval requests stored for *op_id*, of every tenant."""

    async def _read() -> list[ApprovalRequest]:
        async with get_sessionmaker()() as session:
            query = select(ApprovalRequest).where(ApprovalRequest.op_id == op_id)
            return list((await session.scalars(query)).all())

    return asyncio.run(_read())


def check_call_row(
    got: Answer, *, op_id: str, sub: str, kind: str, rule: str, preview_hash: str = ""
) -> None:
    """The audit row of the call behind *got* names the caller, the kind and the rule.

    The call wrote one row about *op_id*, and it is the row the door names.
    A call that waits also stored its approval request, with *preview_hash*
    when the call sent one.
    """
    rows = audit_rows(op_id)
    found = [(str(row.id), row.path) for row in rows]
    assert [row_id for row_id, _ in found] == [got.audit_id], (
        f"the call must write one audit row about {op_id}, the row the door names "
        f"({got.audit_id}); found {found}"
    )
    (row,) = rows
    _check_who_and_rule(row, sub, kind, rule)
    shape = (row.method, row.path, row.status_code)
    if got.answer == "run":
        assert shape == ("DISPATCH", op_id, 200), shape
    elif got.answer == "refuse":
        assert shape == ("DISPATCH", op_id, 403), shape
    else:
        assert got.answer == "wait", got
        assert shape == ("APPROVAL", "approval.request", 202), shape
        request_id = got.approval_request_id
        assert request_id, f"a call that waits names its approval request: {got}"
        assert row.payload["approval_request_id"] == request_id, row.payload
        request = _stored_request(request_id)
        assert request is not None, "a call that waits stores an approval request"
        assert request.op_id == op_id, request.op_id
        if preview_hash:
            assert request.preview_hash == preview_hash, request.preview_hash


def check_preview_row(got: Answer, *, sub: str, kind: str, rule: str) -> None:
    """The audit row of the preview request behind *got* names the caller, the kind and the rule."""
    assert got.request_id, got
    wanted = uuid.UUID(got.request_id)
    rows = [
        row
        for row in _all_rows()
        if row.request_id is not None
        and uuid.UUID(str(row.request_id)) == wanted
        and "preview" in (row.path or "")
    ]
    assert len(rows) == 1, f"one audit row of the preview request: {[row.path for row in rows]}"
    (row,) = rows
    _check_who_and_rule(row, sub, kind, rule)
