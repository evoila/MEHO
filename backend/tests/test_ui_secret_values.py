# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The value page of the web console: ``/ui/secret-values/{request_id}``.

The person who asked opens the page of an approved request with
``reveal_secret``. MEHO shows the value only when the person's second
sign-in is at most 300 seconds old, checked when the value is shown. One
fresh sign-in covers every value opened inside the 300 seconds. Each try
writes one ``secret_value.web_console`` audit row that says "web console",
with or without ``AUDIT_CLIENT_IDENTITY``, and no row holds a value. The
fetch keeps its rules: only the person who asked, same tenant, once, within
the fetch time.
"""

from __future__ import annotations

import asyncio
import html
import uuid
import warnings
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from meho_backplane import audit as request_audit
from meho_backplane.audit import AuditMiddleware
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.db.engine import get_engine, get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import ApprovalRequest, AuditLog, Base, Tenant
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.no_store import mark_answer_holds_secret
from meho_backplane.operations import approved_reveal as approved_reveal_texts
from meho_backplane.operations import dispatch, register_typed_operation, reset_dispatcher_caches
from meho_backplane.operations._secret_values import register_caller_only_fields
from meho_backplane.operations.approval_queue import approve_request, resume_dispatch_after_approval
from meho_backplane.operations.approved_reveal import WAITING_FOR_REQUESTER
from meho_backplane.operations.reveal_console_only import reveal_refusal_text
from meho_backplane.retrieval.embedding import EMBEDDING_DIMENSION
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth import SESSION_COOKIE_NAME, UISessionMiddleware
from meho_backplane.ui.auth import build_router as build_ui_auth_router
from meho_backplane.ui.auth.flow import clear_discovery_cache, reset_verifier_store_for_testing
from meho_backplane.ui.auth.session_store import create_session, reset_fernet_cache_for_testing
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, CSRFMiddleware, mint_csrf_token
from meho_backplane.ui.routes import build_router as build_ui_router
from meho_backplane.ui.routes.secret_values import audit as secret_value_audit
from meho_backplane.ui.routes.secret_values import routes as page_routes
from meho_backplane.ui.routes.secret_values.audit import REASONS, RELEASED
from meho_backplane.ui.templating import reset_templating_for_testing
from tests._oidc_jwt_helpers import AUDIENCE, ISSUER, make_rsa_keypair, mint_token, public_jwks
from tests._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from tests._production_log_lines import production_logging
from tests._reveal_fetch_helpers import (
    CONNECTOR_ID,
    SECRET_VALUE,
    approved_reveal,
    parked_reveal,
    register_vault_read,
)
from tests._secret_value_sign_in import (
    audit_write_takes,
    keep_second_sign_in,
    second_sign_in_token,
    sign_in_clock_stopped,
    time_passes_during,
    write_one_released_row,
)

_TENANT = uuid.UUID("76167616-7616-7616-7616-761676167616")
_OTHER_TENANT = uuid.UUID("76160000-0000-0000-0000-000000007616")
_SUB = "requester-7616"

# The fixture of the stopped sign-in clock runs for every test of this module (autouse).
__all__ = ["sign_in_clock_stopped"]

#: One signing key for every console of the module: the JWT check keeps the
#: key set it fetched first.
with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    _KEYPAIR = make_rsa_keypair(f"ui-secret-values-{uuid.uuid4().hex[:8]}")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", "https://meho.test")
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", "test-client-secret")
    _reset()
    for tenant_id, slug in ((_TENANT, "tenant-7616"), (_OTHER_TENANT, "other-7616")):
        _seed_tenant(tenant_id, slug)
    asyncio.run(register_vault_read())
    asyncio.run(_register_other_op())
    yield
    _reset()


def _reset() -> None:
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    reset_templating_for_testing()
    clear_discovery_cache()
    clear_jwks_cache()
    reset_engine_for_testing()
    clear_registry()
    reset_dispatcher_caches()


def _seed_tenant(tenant_id: uuid.UUID, slug: str) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(Tenant(id=tenant_id, slug=slug, name=slug))

    asyncio.run(_do())


#: An operation that is not ``vault.kv.read``: it waits for approval and
#: answers with :data:`SECRET_VALUE` in a secret-named field.
_OTHER_OP = "vault.app.token.show"


async def _other_handler(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"name": "app", "token": SECRET_VALUE}


async def _register_other_op() -> None:
    service = AsyncMock()
    service.encode_one.return_value = [0.0] * EMBEDDING_DIMENSION
    service.encode.return_value = [[0.0] * EMBEDDING_DIMENSION]
    service.dimension = EMBEDDING_DIMENSION
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=_OTHER_OP,
        handler=_other_handler,
        summary="Show the app token.",
        description="Show the app token.",
        parameter_schema={"type": "object", "properties": {}, "additionalProperties": False},
        when_to_use=None,
        embedding_service=service,
        safety_level="caution",
        requires_approval=True,
    )


async def _approved_other_op() -> uuid.UUID:
    """The requester asks for the value of :data:`_OTHER_OP`; an admin approves it."""
    requester = _requester()
    parked = await dispatch(
        operator=_in_console(requester),
        connector_id=CONNECTOR_ID,
        op_id=_OTHER_OP,
        target=None,
        params={"reveal_secret": True},
        console_value_page=True,
    )
    assert parked.status == "awaiting_approval", parked.error
    request_id = uuid.UUID(parked.extras["approval_request_id"])
    reviewer = requester.model_copy(
        update={"sub": "reviewer-7616", "tenant_role": TenantRole.TENANT_ADMIN}
    )
    async with get_sessionmaker()() as session:
        approved = await approve_request(session, request_id, operator=reviewer)
        await session.commit()
    answer = await resume_dispatch_after_approval(operator=reviewer, request=approved, params=None)
    assert answer.status == WAITING_FOR_REQUESTER, answer
    return request_id


def _in_console(operator: Operator) -> Operator:
    """*operator* in a web console session: only there a call with ``reveal_secret`` waits."""
    return operator.model_copy(update={"web_session": True})


def _requester(sub: str = _SUB, tenant_id: uuid.UUID = _TENANT) -> Operator:
    return Operator(
        sub=sub,
        name="Requester",
        raw_jwt="fixture-jwt-not-real",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )


def _build_app() -> FastAPI:
    app = FastAPI()
    # The production audit middleware: it sends each answer, as the last step.
    app.add_middleware(AuditMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(CSRFMiddleware)
    app.add_middleware(UISessionMiddleware)
    app.include_router(build_ui_auth_router())
    app.include_router(build_ui_router())
    return app


class _Console:
    """A console session of one person, with its second sign-in under test control."""

    def __init__(
        self,
        *,
        sub: str = _SUB,
        tenant_id: uuid.UUID = _TENANT,
        second_sign_in_age: int | None = 0,
        principal_kind: str | None = None,
        name: str | None = "Alice",
    ) -> None:
        self.keypair = _KEYPAIR
        self.sub = sub
        self.tenant_id = tenant_id
        access = mint_token(
            self.keypair,
            sub=sub,
            name=name,
            tenant_id=str(tenant_id),
            tenant_role="operator",
            principal_kind=principal_kind,
        )
        self.session_id = asyncio.run(self._session(access))
        if second_sign_in_age is not None:
            self.sign_in_again(second_sign_in_age)
        self.mock = respx.mock(assert_all_called=False)
        _mock_discovery_and_jwks(self.mock, public_jwks(self.keypair))
        self.client = TestClient(_build_app(), follow_redirects=False)
        self.client.cookies.set(SESSION_COOKIE_NAME, str(self.session_id))
        self.csrf = mint_csrf_token(str(self.session_id))
        self.client.cookies.set(CSRF_COOKIE_NAME, self.csrf)

    async def _session(self, access: str) -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            row = await create_session(
                session,
                operator_sub=self.sub,
                tenant_id=self.tenant_id,
                access_token=access,
                refresh_token="refresh-token-plaintext",
                lifetime=timedelta(hours=1),
            )
            return row.id

    def sign_in_again(self, age_seconds: int = 0) -> None:
        """The person does the console's second sign-in, *age_seconds* ago."""
        keep_second_sign_in(
            self.session_id,
            second_sign_in_token(
                self.keypair,
                sub=self.sub,
                tenant_id=self.tenant_id,
                tenant_role="operator",
                age_seconds=age_seconds,
            ),
        )

    def page(self, request_id: uuid.UUID) -> Any:
        with self.mock:
            return self.client.get(f"/ui/secret-values/{request_id}")

    def show(self, request_id: uuid.UUID) -> Any:
        with self.mock:
            return self.client.post(
                f"/ui/secret-values/{request_id}",
                headers={"X-CSRF-Token": self.csrf, "HX-Request": "true"},
            )


def _rows() -> list[dict[str, Any]]:
    """The payloads of the ``secret_value.web_console`` rows, oldest first."""

    async def _do() -> list[dict[str, Any]]:
        async with get_sessionmaker()() as session:
            rows = (
                await session.execute(
                    select(AuditLog.payload)
                    .where(AuditLog.path == "secret_value.web_console")
                    .order_by(AuditLog.occurred_at)
                )
            ).scalars()
            return [dict(row) for row in rows]

    return asyncio.run(_do())


def _outcomes() -> list[tuple[str, str | None]]:
    """The ``(outcome, reason)`` of each ``secret_value.web_console`` row, oldest first."""
    return [(row["outcome"], row["reason"]) for row in _rows()]


def _all_visible_payloads() -> str:
    async def _do() -> str:
        async with get_sessionmaker()() as session:
            rows = (await session.execute(select(AuditLog.payload))).scalars().all()
            return " ".join(str(row) for row in rows)

    return asyncio.run(_do())


def _says_no_store(response: Any) -> bool:
    return (
        response.headers.get("cache-control") == "no-store"
        and response.headers.get("pragma") == "no-cache"
    )


def _keeps_no_history(response: Any) -> bool:
    """The page part with the value tells htmx to keep no page-history copy of it."""
    return 'hx-history="false"' in response.text


@pytest.mark.parametrize("client_identity", [False, True], ids=["switch-off", "switch-on"])
def test_page_shows_the_value_with_a_fresh_sign_in(
    monkeypatch: pytest.MonkeyPatch, client_identity: bool
) -> None:
    """The requester sees the value once; the row says web console, with the switch off and on."""
    monkeypatch.setenv("AUDIT_CLIENT_IDENTITY", "true" if client_identity else "false")
    get_settings.cache_clear()
    request_id = asyncio.run(approved_reveal(_requester()))
    console = _Console(second_sign_in_age=120)

    page = console.page(request_id)
    assert page.status_code == 200, page.text
    assert "data-secret-show-value" in page.text
    assert SECRET_VALUE not in page.text
    assert not _says_no_store(page)

    shown = console.show(request_id)
    assert shown.status_code == 200, shown.text
    assert SECRET_VALUE in shown.text
    assert _says_no_store(shown)
    assert _keeps_no_history(shown)

    rows = _rows()
    assert len(rows) == 1
    row = rows[0]
    assert row["shown_in"] == "web_console"
    assert (row["outcome"], row["reason"]) == ("released", None)
    assert row["op_id"] == "vault.kv.read"
    assert row["approval_request_id"] == str(request_id)
    assert "fields" not in row
    assert ("client" in row) is client_identity
    assert SECRET_VALUE not in _all_visible_payloads()


def _request(request_id: uuid.UUID) -> ApprovalRequest:
    async def _do() -> ApprovalRequest:
        async with get_sessionmaker()() as session:
            return (
                await session.execute(
                    select(ApprovalRequest).where(ApprovalRequest.id == request_id)
                )
            ).scalar_one()

    return asyncio.run(_do())


def test_the_approval_texts_name_the_button_that_runs_the_operation() -> None:
    """Opening the value page runs nothing: "Show value" sends the POST that runs it.

    So the answer to an approve, and the refusal of ``run_approved_request``,
    name the button, and not the opening of the page.
    """
    request_id = asyncio.run(approved_reveal(_requester()))
    console = _Console(second_sign_in_age=120)

    page = console.page(request_id)
    assert page.status_code == 200, page.text
    assert "Show value" in page.text
    assert SECRET_VALUE not in page.text
    opened = _request(request_id)
    assert opened.resumed_at is None
    assert _rows() == []

    button = 'presses "Show value" on its value page in the web console'
    next_step = approved_reveal_texts.result_waiting_for_requester(opened).extras["next_step"]
    assert f"{button} (`/ui/secret-values/{request_id}`)" in next_step
    assert "opens" not in next_step
    # The refusal of run_approved_request names the button too, and promises no value:
    # the page says after the press whether the value can still be seen. The refusal
    # fits a request in any state, so it names the press only for a page with the button.
    refusal = approved_reveal_texts._is_a_reveal_text(opened)
    assert (
        "The value page of the request in the web console "
        f"(`/ui/secret-values/{request_id}`) shows the state of the request. "
        'If it shows "Show value", the person who asked presses "Show value" '
        "in the web console, and the page then says whether the value can "
        "still be seen."
    ) in refusal
    assert "runs once" not in refusal

    shown = console.show(request_id)
    assert SECRET_VALUE in shown.text
    assert _request(request_id).resumed_at is not None
    assert _outcomes() == [("released", None)]


def test_old_sign_in_shows_the_link_then_the_value_after_a_new_sign_in() -> None:
    """Older than 300 seconds: no value, a link back to the page; after the sign-in, the value."""
    request_id = asyncio.run(approved_reveal(_requester()))
    console = _Console(second_sign_in_age=301)

    page = console.page(request_id)
    assert "data-secret-sign-in-needed" in page.text
    link = f"/ui/auth/approval-sign-in?return_to=%2Fui%2Fsecret-values%2F{request_id}"
    assert f'href="{link}"' in page.text
    assert "data-secret-show-value" not in page.text

    refused = console.show(request_id)
    assert refused.status_code == 200, refused.text
    assert "data-secret-sign-in-needed" in refused.text
    assert SECRET_VALUE not in refused.text
    assert not _says_no_store(refused)

    console.sign_in_again()
    shown = console.show(request_id)
    assert SECRET_VALUE in shown.text
    assert _outcomes() == [("refused", "sign_in_too_old"), ("released", None)]


def test_one_fresh_sign_in_covers_two_values() -> None:
    """Inside the 300 seconds, two values are shown with no new sign-in; each has its own row."""
    first = asyncio.run(approved_reveal(_requester()))
    second = asyncio.run(approved_reveal(_requester(), "app/other"))
    console = _Console(second_sign_in_age=10)

    assert SECRET_VALUE in console.show(first).text
    assert SECRET_VALUE in console.show(second).text
    rows = _rows()
    assert [row["outcome"] for row in rows] == ["released", "released"]
    assert {row["approval_request_id"] for row in rows} == {str(first), str(second)}


def test_page_works_for_an_operation_that_is_not_a_vault_read() -> None:
    """A request of another operation shows its value as JSON."""
    request_id = asyncio.run(_approved_other_op())
    console = _Console()

    shown = console.show(request_id)
    assert shown.status_code == 200, shown.text
    assert "data-secret-value-json" in shown.text
    assert SECRET_VALUE in shown.text
    assert _says_no_store(shown)
    assert _keeps_no_history(shown)
    row = _rows()[0]
    assert row["outcome"] == "released"
    assert row["op_id"] == _OTHER_OP
    assert "fields" not in row


def test_another_person_and_another_tenant_get_no_value() -> None:
    """Another person and another tenant get a 404, and one refused row each."""
    request_id = asyncio.run(approved_reveal(_requester()))

    other = _Console(sub="someone-else-7616")
    assert other.page(request_id).status_code == 404
    refused = other.show(request_id)
    assert refused.status_code == 404
    assert SECRET_VALUE not in refused.text

    other_tenant = _Console(tenant_id=_OTHER_TENANT)
    assert other_tenant.page(request_id).status_code == 404
    assert other_tenant.show(request_id).status_code == 404

    assert _outcomes() == [("refused", "not_request_owner"), ("refused", "not_found")]

    assert SECRET_VALUE in _Console().show(request_id).text


def test_second_fetch_and_a_fetch_after_the_time_get_no_value() -> None:
    """The fetch works once, and only within the fetch time after the approval."""
    once = asyncio.run(approved_reveal(_requester()))
    late = asyncio.run(approved_reveal(_requester(), "app/late"))
    console = _Console()

    assert SECRET_VALUE in console.show(once).text
    again = console.show(once)
    assert "data-secret-value-refused" in again.text
    assert SECRET_VALUE not in again.text

    async def _approved_long_ago() -> None:
        async with get_sessionmaker()() as session, session.begin():
            await session.execute(
                update(ApprovalRequest)
                .where(ApprovalRequest.id == late)
                .values(decided_at=datetime.now(UTC) - timedelta(days=1))
            )

    asyncio.run(_approved_long_ago())
    # Opening the page after the time shows the button, as before the time.
    # Only the press says that the time has passed.
    opened_late = console.page(late)
    assert "data-secret-show-value" in opened_late.text
    assert "data-secret-value-refused" not in opened_late.text
    too_late = console.show(late)
    assert "data-secret-value-refused" in too_late.text
    assert SECRET_VALUE not in too_late.text

    assert _outcomes() == [
        ("released", None),
        ("refused", "already_used"),
        ("refused", "window_passed"),
    ]


def _status_codes() -> list[int]:
    """The status code of each ``secret_value.web_console`` row, oldest first."""

    async def _do() -> list[int]:
        async with get_sessionmaker()() as session:
            rows = await session.scalars(
                select(AuditLog.status_code)
                .where(AuditLog.path == "secret_value.web_console")
                .order_by(AuditLog.occurred_at)
            )
            return list(rows)

    return asyncio.run(_do())


@pytest.mark.parametrize(
    ("principal_kind", "reason", "text"),
    [
        ("service", "console_only", reveal_refusal_text),
        ("agent", "agent_refused", lambda: "Only a person can get a secret value."),
    ],
    ids=["service-login", "agent"],
)
def test_a_service_login_and_an_agent_get_no_value_and_the_row_names_the_reason(
    principal_kind: str, reason: str, text: Callable[[], str]
) -> None:
    """The fetch refuses a service login and an agent: the row says which one.

    The caller sees the same refusal as before, and the approval stays
    usable: the person who asked still gets the value on the page.
    """
    request_id = asyncio.run(approved_reveal(_requester()))

    refused = _Console(principal_kind=principal_kind).show(request_id)

    assert refused.status_code == 200, refused.text
    assert "data-secret-value-refused" in refused.text
    assert html.escape(text()) in refused.text
    assert SECRET_VALUE not in refused.text
    assert not _says_no_store(refused)
    assert reason in REASONS
    assert _outcomes() == [("refused", reason)]
    assert _status_codes() == [403]
    assert SECRET_VALUE not in _all_visible_payloads()

    assert SECRET_VALUE in _Console().show(request_id).text
    assert _outcomes() == [("refused", reason), ("released", None)]


def test_page_of_a_waiting_request_shows_its_status() -> None:
    """Before the approval the page says that the request waits, and shows no button."""
    request_id = asyncio.run(parked_reveal(_requester()))
    page = _Console().page(request_id)
    assert page.status_code == 200, page.text
    assert 'data-secret-value-status="pending"' in page.text
    assert "data-secret-show-value" not in page.text


def test_approval_page_links_the_requester_to_the_value_page() -> None:
    """The approval page of an approved reveal links the person who asked to the value page."""
    request_id = asyncio.run(approved_reveal(_requester()))
    console = _Console()
    with console.mock:
        mine = console.client.get(f"/ui/approvals/{request_id}", headers={"HX-Request": "true"})
    assert mine.status_code == 200, mine.text
    assert "data-approval-secret-value-link" in mine.text
    assert f'href="/ui/secret-values/{request_id}"' in mine.text


def _store_error(*args: Any, **kwargs: Any) -> Any:
    raise RuntimeError("the store of approval requests is down")


async def _lookup_error(*args: Any, **kwargs: Any) -> Any:
    raise RuntimeError("the database did not answer")


async def _empty_result(*args: Any, **kwargs: Any) -> OperationResult:
    """An approved read that succeeds with no field in it."""
    mark_answer_holds_secret()
    result = {"data": {}, "version": 1}
    return OperationResult(status="ok", op_id="vault.kv.read", result=result, duration_ms=1.0)


async def _run_error(*args: Any, **kwargs: Any) -> OperationResult:
    """A run that marks its answer as holding a value and ends with an error and a result."""
    mark_answer_holds_secret()
    return OperationResult(
        status="error",
        op_id="vault.kv.read",
        result={"issues": ["step 2"]},
        error="step 2",
        duration_ms=1.0,
    )


async def _run_denied(*args: Any, **kwargs: Any) -> OperationResult:
    """A run that policy denied: no mark and no result."""
    return OperationResult(
        status="denied", op_id="vault.kv.read", error="denied by policy", duration_ms=1.0
    )


@pytest.mark.parametrize(
    ("case", "status_code", "outcome", "reason"),
    [
        ("released", 200, "released", None),
        ("sign-in-too-old", 200, "refused", "sign_in_too_old"),
        ("other-tenant", 404, "refused", "not_found"),
        ("unknown-request", 404, "refused", "not_found"),
        ("lookup-error", 500, "failed", "error"),
        ("store-error", 500, "failed", "error"),
        ("run-error", 200, "failed", "run_error"),
        ("empty-result", 200, "failed", "no_value"),
        # The value page keeps ``refused`` for a denied run; only the Vault
        # and Operations pages write ``failed`` for it.
        ("run-denied", 200, "refused", "run_denied"),
    ],
)
def test_each_try_writes_exactly_one_row_that_says_what_happened(
    monkeypatch: pytest.MonkeyPatch, case: str, status_code: int, outcome: str, reason: str | None
) -> None:
    """One try, one row: ``released`` only when the value is in the answer.

    Another tenant gets the same answer and the same row as an unknown
    request: the row names only the request id that the person sent.
    """
    request_id = asyncio.run(approved_reveal(_requester()))
    console = _Console(
        tenant_id=_OTHER_TENANT if case == "other-tenant" else _TENANT,
        second_sign_in_age=301 if case == "sign-in-too-old" else 0,
    )
    console.client = TestClient(_build_app(), follow_redirects=False, raise_server_exceptions=False)
    console.client.cookies.set(SESSION_COOKIE_NAME, str(console.session_id))
    console.client.cookies.set(CSRF_COOKIE_NAME, console.csrf)
    fetch = {
        "store-error": _store_error,
        "run-error": _run_error,
        "empty-result": _empty_result,
        "run-denied": _run_denied,
    }
    if case in fetch:
        monkeypatch.setattr(page_routes, "fetch_approved_reveal", fetch[case])
    if case == "lookup-error":
        monkeypatch.setattr(page_routes, "get_request", _lookup_error)
    asked = uuid.uuid4() if case == "unknown-request" else request_id

    answer = console.show(asked)

    assert answer.status_code == status_code, answer.text
    assert (SECRET_VALUE in answer.text) is (outcome == "released")
    # An answer marked as holding a value says no-store, also when it shows none.
    assert _says_no_store(answer) is (case in ("released", "run-error", "empty-result"))
    rows = _rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [(outcome, reason)]
    assert rows[0]["approval_request_id"] == str(asked)
    assert "fields" not in rows[0]
    if reason == "not_found":
        assert answer.json() == {"detail": "approval_request_not_found"}
        assert (rows[0]["op_id"], rows[0]["connector_id"], rows[0]["target_id"]) == (None,) * 3
    assert SECRET_VALUE not in _all_visible_payloads()


@pytest.mark.parametrize("slow", ["read", "audit-write", "audit-commit", "request-audit-write"])
def test_a_sign_in_that_gets_too_old_during_the_read_shows_nothing(
    monkeypatch: pytest.MonkeyPatch, slow: str
) -> None:
    """The limit passes during the read, the audit write or its commit: nothing is shown.

    The page shows the link to sign in again and says that the approval was
    used. The one row says refused. When the limit passes during the commit,
    the stored ``released`` row gets a second row of the same try that says the
    value was not sent.
    """
    request_id = asyncio.run(approved_reveal(_requester()))
    console = _Console(second_sign_in_age=290)
    if slow == "read":
        time_passes_during(monkeypatch, page_routes, "fetch_approved_reveal", 20)
    elif slow == "request-audit-write":
        # The request's own row, written by the audit middleware after the route.
        time_passes_during(monkeypatch, request_audit, "_write_audit_row", 20)
    else:
        audit_write_takes(monkeypatch, 20, "commit" if slow == "audit-commit" else "flush")

    answer = console.show(request_id)

    assert answer.status_code == 200, answer.text
    assert SECRET_VALUE not in answer.text
    assert "data-secret-sign-in-link" in answer.text
    text = " ".join(answer.text.split())
    assert "Your sign-in got too old while MEHO read the value" in text
    assert "The approval of this request was used" in text
    assert "send a new request" in text
    if slow in ("audit-commit", "request-audit-write"):
        assert _outcomes() == [("released", None), ("refused", "sign_in_too_old_after_write")]
        assert len({row["try_id"] for row in _rows()}) == 1
    else:
        assert _outcomes() == [("refused", "sign_in_too_old_during_read")]


@pytest.mark.parametrize("sign_in", ["fresh", "too-old-during-the-read"])
def test_a_result_with_no_hidden_field_shows_no_field_at_all(
    monkeypatch: pytest.MonkeyPatch, sign_in: str
) -> None:
    """A one-time token in a plain field is not shown: the page shows no field of the result."""
    request_id = asyncio.run(_approved_other_op())
    token = "one-time-" + "handoff-7616"

    async def _plain_field(*args: Any, **kwargs: Any) -> OperationResult:
        mark_answer_holds_secret()
        return OperationResult(
            status="ok", op_id=_OTHER_OP, result={"name": token}, duration_ms=1.0
        )

    monkeypatch.setattr(page_routes, "fetch_approved_reveal", _plain_field)
    console = _Console(second_sign_in_age=290)
    if sign_in != "fresh":
        time_passes_during(monkeypatch, page_routes, "fetch_approved_reveal", 20)

    answer = console.show(request_id)

    assert answer.status_code == 200, answer.text
    assert token not in answer.text
    assert "This request has no hidden value, so MEHO shows nothing." in answer.text
    assert "showed this value once" not in answer.text
    assert _says_no_store(answer)
    assert [(row["outcome"], row["reason"]) for row in _rows()] == [("failed", "no_value")]
    assert "fields" not in _rows()[0]


def test_the_released_row_is_stored_on_in_memory_sqlite(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On one shared SQLite connection the ``released`` row is stored and read back."""
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    get_settings.cache_clear()
    reset_engine_for_testing()

    async def _do() -> list[dict[str, Any]]:
        async with get_engine().begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        return await write_one_released_row(monkeypatch)

    rows = asyncio.run(_do())
    assert [row["outcome"] for row in rows] == ["released"]
    assert "fields" not in rows[0]


def test_the_rows_have_exactly_three_outcomes(monkeypatch: pytest.MonkeyPatch) -> None:
    """A row says ``released``, ``refused`` or ``failed``, and nothing else.

    Three tries write the rows: one value released, one try with a sign-in
    that is too old, one run with no hidden field. The test reads the stored
    rows back.
    """
    released = asyncio.run(approved_reveal(_requester()))
    refused = asyncio.run(approved_reveal(_requester()))
    failed = asyncio.run(approved_reveal(_requester()))

    assert _Console(second_sign_in_age=0).show(released).status_code == 200
    assert _Console(second_sign_in_age=301).show(refused).status_code == 200
    monkeypatch.setattr(page_routes, "fetch_approved_reveal", _empty_result)
    assert _Console(second_sign_in_age=0).show(failed).status_code == 200

    rows = {row["approval_request_id"]: (row["outcome"], row["reason"]) for row in _rows()}
    assert rows == {
        str(released): ("released", None),
        str(refused): ("refused", "sign_in_too_old"),
        str(failed): ("failed", "no_value"),
    }
    stored = {outcome for outcome, _reason in rows.values()}
    assert stored == {outcome for outcome, _status in REASONS.values()} | {RELEASED}


def test_the_production_app_sends_a_released_value_with_both_no_store_headers() -> None:
    """One request through the real app, with the real order of its middlewares.

    The value goes out with ``Cache-Control: no-store`` and
    ``Pragma: no-cache``, and the one row says ``released``.
    """
    from meho_backplane.main import app as production_app

    request_id = asyncio.run(approved_reveal(_requester()))
    console = _Console(second_sign_in_age=0)
    console.client = TestClient(production_app, follow_redirects=False)
    console.client.cookies.set(SESSION_COOKIE_NAME, str(console.session_id))
    console.client.cookies.set(CSRF_COOKIE_NAME, console.csrf)

    answer = console.show(request_id)

    assert answer.status_code == 200, answer.text
    assert SECRET_VALUE in answer.text
    assert _says_no_store(answer)
    assert _outcomes() == [("released", None)]


def _real_handoff_export(monkeypatch: pytest.MonkeyPatch) -> tuple[uuid.UUID, Any]:
    """An approved ``secret.handoff.export`` of the requester, run by the real operation."""
    from meho_backplane.auth import vault as vault_module
    from meho_backplane.connectors.secret.handoff_ops import register_secret_handoff_operations
    from tests.test_secret_broker_handoff import _FakeStore

    for name, value in {
        "VAULT_OIDC_ROLE": "meho-mcp",
        "VAULT_OIDC_MOUNT_PATH": "jwt",
        "VAULT_KV_TENANT_SCOPE_PREFIX": "secret/tenants/{tenant_id}/",
    }.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()
    store = _FakeStore("a")
    store.kv[f"tenants/{_TENANT}/targets/db"] = {"password": "made-up-" + "moved-7616"}
    monkeypatch.setattr(
        vault_module, "_build_client", lambda _s, *, token=None: store.client(token)
    )
    service = AsyncMock()
    service.encode_one.return_value = [0.0] * EMBEDDING_DIMENSION
    service.encode.return_value = [[0.0] * EMBEDDING_DIMENSION]
    service.dimension = EMBEDDING_DIMENSION
    asyncio.run(register_secret_handoff_operations(embedding_service=service))

    async def _ask_and_approve() -> uuid.UUID:
        requester = _requester()
        parked = await dispatch(
            operator=_in_console(requester),
            connector_id="secret-broker-1.x",
            op_id="secret.handoff.export",
            target=None,
            params={"from": f"vault:tenants/{_TENANT}/targets/db#password", "reveal_secret": True},
            console_value_page=True,
        )
        assert parked.status == "awaiting_approval", parked.error
        request_id = uuid.UUID(parked.extras["approval_request_id"])
        reviewer = requester.model_copy(
            update={"sub": "reviewer-7616", "tenant_role": TenantRole.TENANT_ADMIN}
        )
        async with get_sessionmaker()() as session:
            approved = await approve_request(session, request_id, operator=reviewer)
            await session.commit()
        await resume_dispatch_after_approval(operator=reviewer, request=approved, params=None)
        return request_id

    return asyncio.run(_ask_and_approve()), store


def test_the_real_handoff_export_shows_its_one_time_token_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A caller-only field counts as hidden: shown once, with a stored ``released`` row."""
    request_id, store = _real_handoff_export(monkeypatch)
    console = _Console()

    shown = console.show(request_id)

    assert shown.status_code == 200, shown.text
    (token,) = store.handoffs
    assert token in shown.text
    assert _says_no_store(shown)
    rows = _rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("released", None)]
    assert "fields" not in rows[0]
    assert token not in _all_visible_payloads()
    assert "data-secret-value-refused" in console.show(request_id).text


def test_the_real_handoff_export_with_an_old_sign_in_uses_up_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Too old: refused ahead of the fetch, so the approval still works after a new sign-in."""
    request_id, store = _real_handoff_export(monkeypatch)
    console = _Console(second_sign_in_age=301)

    refused = console.show(request_id)

    assert "data-secret-sign-in-needed" in refused.text
    assert store.handoffs == {}
    assert _outcomes() == [("refused", "sign_in_too_old")]
    console.sign_in_again()
    shown = console.show(request_id)
    (token,) = store.handoffs
    assert token in shown.text
    assert _outcomes()[-1] == ("released", None)


@pytest.mark.parametrize("value", [0, False])
def test_a_caller_only_field_with_zero_or_false_has_a_value(value: object) -> None:
    """A field has a value when it is there and not null, also ``0`` and ``false``."""
    register_caller_only_fields("test.counter.read", ["counter"])
    assert secret_value_audit.shown_field_names("test.counter.read", {"counter": value}) == [
        "counter"
    ]
    assert secret_value_audit.shown_field_names("test.counter.read", {"counter": None}) == []


@pytest.mark.parametrize("fails", ["the-check", "the-callback"])
def test_a_failing_deadline_sends_no_value_and_keeps_the_request_row(
    monkeypatch: pytest.MonkeyPatch, fails: str
) -> None:
    """When the deadline check or its callback raises, no value goes out; the request row stays."""
    request_id = asyncio.run(approved_reveal(_requester()))
    console = _Console()
    console.client = TestClient(_build_app(), follow_redirects=False, raise_server_exceptions=False)
    console.client.cookies.set(SESSION_COOKIE_NAME, str(console.session_id))
    console.client.cookies.set(CSRF_COOKIE_NAME, console.csrf)
    if fails == "the-check":
        checks = {"count": 0}
        check = secret_value_audit.is_fresh_secret_sign_in

        def _check(operator: Any, proof: Any) -> bool:
            checks["count"] += 1
            if checks["count"] > 1:
                raise RuntimeError("the deadline check failed")
            return check(operator, proof)

        monkeypatch.setattr(secret_value_audit, "is_fresh_secret_sign_in", _check)
    else:

        async def _broken(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("the correction row failed")

        monkeypatch.setattr(secret_value_audit, "write_secret_value_row", _broken)
        time_passes_during(monkeypatch, request_audit, "_write_audit_row", 400)

    # The production log setup: no frame locals in a logged error.
    with production_logging():
        answer = console.show(request_id)

    assert answer.status_code == 500
    assert SECRET_VALUE not in answer.text

    async def _request_rows() -> list[str]:
        async with get_sessionmaker()() as session:
            return list((await session.execute(select(AuditLog.path))).scalars())

    assert f"/ui/secret-values/{request_id}" in asyncio.run(_request_rows())
