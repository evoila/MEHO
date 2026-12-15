# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""When the block list cannot be read in a check, the call stops with one answer.

A check reads the block list, for example the cover of a run approval,
which reads it with no copy. When the list cannot be read, MEHO answers in
one of two forms:

* an operation call answers status ``error`` with the code
  ``principal_block_check_unavailable``, also when the check ran for a step
  of a multi-step operation or for an approved run;
* a plain HTTP route (policy explain, the test read of the target form)
  answers 503 with the detail ``principal_block_check_unavailable``. A
  console page opened in the browser gets the console's error page.

No answer and no audit row says that a login is blocked: the list was
only unreadable. The approve of a request whose list cannot be read answers
503 on REST, and a neutral sentence in the console; nothing is stored.

An approved run whose check of the saved preview finds the list unreadable
stores a failed run, and sends nothing. A re-run while the list cannot be
read answers 503 on REST, writes its refused ``approval.rerun`` row, and
leaves the request failed, so a later re-run runs it once.

The tests make the call decision raise the error of an unreadable list
for chosen operations, as the cover of a run approval raises it.
"""

from __future__ import annotations

import importlib
import json
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import respx
import structlog
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from httpx import ASGITransport
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.principal_block import (
    PRINCIPAL_BLOCKED_MESSAGE,
    PrincipalBlockedStepError,
    PrincipalBlockUnavailableError,
)
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus, AuditLog, Tenant
from meho_backplane.main import app as main_app
from meho_backplane.operations import (
    DispatchChild,
    approval_queue,
    dispatch,
    register_composite_operation,
    register_typed_operation,
)
from meho_backplane.operations._principal_block_gate import (
    BLOCKED_ERROR_CODE,
    UNAVAILABLE_ERROR_CODE,
)
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    ApprovalResultState,
    approval_result_state,
    approve_request,
    create_pending_request,
    get_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.approval_rerun import (
    RERUN_AUDIT_PATH,
    RerunNotAllowedError,
    rerun_failed_request,
)
from meho_backplane.operations.composite import run_governed_subop
from meho_backplane.operations.governed_subops import register_governed_subops
from meho_backplane.settings import get_settings
from meho_backplane.ui.routes.approvals.routes import _commit_decision
from meho_backplane.ui.templating import reset_templating_for_testing
from tests._agent_grants import give_read_everything

from ._oidc_jwt_helpers import (
    AUDIENCE,
    DEFAULT_TENANT_ID,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    public_jwks,
)
from ._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_jwks

_TENANT = uuid.UUID(DEFAULT_TENANT_ID)
_PRODUCT = "unreadlist"
_CONNECTOR = "unreadlist-1.x"
_FIRST = "unreadlist.thing.first"
_SECOND = "unreadlist.thing.second"
_ONE_STEP = "unreadlist.multi.one"
_TWO_STEPS = "unreadlist.multi.two"
_CHILD = "unreadlist.multi.child"
_CAUGHT = "unreadlist.multi.caught"
_WRITE = "unreadlist.thing.write"
_AGENT = "agent-unreadlist"
_REVIEWER = "reviewer-person"

#: Every step and direct call that was sent, in order.
_SENT: list[str] = []

#: The operations whose call decision finds the block list unreadable.
_UNREADABLE: set[str] = set()

#: The made-up signing key of the person who calls the REST routes.
_KEY = make_rsa_keypair("kid-block-list-unreadable")

#: The words of the answer to a blocked login. None of them may appear.
_BLOCKED_WORDS = (BLOCKED_ERROR_CODE, PRINCIPAL_BLOCKED_MESSAGE, "is blocked")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", "https://meho.test")
    monkeypatch.setenv("MCP_RESOURCE_URI", "")
    get_settings.cache_clear()
    clear_jwks_cache()
    structlog.contextvars.clear_contextvars()
    _SENT.clear()
    _UNREADABLE.clear()
    yield
    _UNREADABLE.clear()
    structlog.contextvars.clear_contextvars()
    clear_jwks_cache()
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _unreadable_list(monkeypatch: pytest.MonkeyPatch) -> None:
    """The call decision of an operation in :data:`_UNREADABLE` finds the list unreadable."""
    module = importlib.import_module("meho_backplane.operations.decide_call")
    real = module.decide_call

    async def _decide(facts: Any) -> Any:
        if facts.descriptor.op_id in _UNREADABLE:
            raise PrincipalBlockUnavailableError("OperationalError")
        return await real(facts)

    monkeypatch.setattr(module, "decide_call", _decide)


class _UnreadListConnector(Connector):
    product = _PRODUCT
    version = "1.x"
    impl_id = "unreadlist"
    test_operation = _FIRST

    async def fingerprint(self, target: Any, operator: Any = None) -> Any:
        raise NotImplementedError

    async def probe(self, target: Any) -> Any:
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> Any:
        raise NotImplementedError


def _facts() -> dict[str, Any]:
    return {
        "effect": "read",
        "credential": "none",
        "caller_address": False,
        "deletes": False,
        "cannot_be_undone": False,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": False,
        "changes_rights": False,
    }


def _embedding() -> AsyncMock:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    return embedding


async def _direct(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    _SENT.append(f"direct {params.get('op')}")
    return {"done": True}


async def _send_step(operator: Any, target: Any, step: str) -> Any:
    async def _send() -> dict[str, Any]:
        _SENT.append(f"step {step}")
        return {"done": True}

    sent = await run_governed_subop(
        operator=operator,
        connector_id=_CONNECTOR,
        op_id=step,
        safety_level="safe",
        requires_approval=False,
        target=target,
        params={"op": step},
        call=_send,
    )
    return sent.stopped if sent.stopped is not None else {"done": True}


async def one_step(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """The list cannot be read when the first step is checked."""
    del params, dispatch_child
    _UNREADABLE.add(_FIRST)
    await _send_step(operator, target, _FIRST)
    _SENT.append("after the step")
    return {"done": True}


async def two_steps(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """The first step goes out; the list cannot be read when the second step is checked."""
    del params, dispatch_child
    await _send_step(operator, target, _FIRST)
    _UNREADABLE.add(_SECOND)
    await _send_step(operator, target, _SECOND)
    _SENT.append("after the steps")
    return {"done": True}


async def child_step(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """The list cannot be read when the step's own call is checked."""
    del operator, target, params
    _UNREADABLE.add(_FIRST)
    await dispatch_child(connector_id=_CONNECTOR, op_id=_FIRST, params={"op": _FIRST})
    _SENT.append("after the child")
    return {"done": True}


async def caught_step(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """A handler that catches every error of its first step, and goes on to the second."""
    del params, dispatch_child
    _UNREADABLE.add(_FIRST)
    try:
        await _send_step(operator, target, _FIRST)
    except Exception:
        _SENT.append("caught")
    await _send_step(operator, target, _SECOND)
    return {"done": True}


async def _store_typed(op_id: str) -> None:
    await register_typed_operation(
        product=_PRODUCT,
        version="1.x",
        impl_id="unreadlist",
        op_id=op_id,
        handler=_direct,
        summary="Made-up operation.",
        description="Made-up operation.",
        parameter_schema={"type": "object"},
        safety_level="safe",
        requires_approval=False,
        when_to_use=None,
        embedding_service=_embedding(),
        **_facts(),
    )


async def _store_write() -> None:
    """A change that waits for approval, with a preview that the request saves."""
    await register_typed_operation(
        product=_PRODUCT,
        version="1.x",
        impl_id="unreadlist",
        op_id=_WRITE,
        handler=_direct,
        summary="Made-up change.",
        description="Made-up change.",
        parameter_schema={"type": "object"},
        safety_level="caution",
        requires_approval=True,
        when_to_use=None,
        embedding_service=_embedding(),
        **{**_facts(), "effect": "change"},
    )


async def _store_multi(op_id: str, handler: Any, steps: tuple[str, ...]) -> None:
    await register_composite_operation(
        product=_PRODUCT,
        version="1.x",
        impl_id="unreadlist",
        op_id=op_id,
        handler=handler,
        summary="Made-up multi-step operation.",
        description="Made-up multi-step operation.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="safe",
        requires_approval=False,
        embedding_service=_embedding(),
        **_facts(),
    )
    register_governed_subops(composite_op_id=op_id, connector_id=_CONNECTOR, sub_op_ids=steps)


@pytest.fixture
async def stored() -> None:
    register_connector_v2(
        product=_PRODUCT, version="1.x", impl_id="unreadlist", cls=_UnreadListConnector
    )
    async with get_sessionmaker()() as session:
        if await session.get(Tenant, _TENANT) is None:
            made_at = datetime.now(UTC)
            session.add(
                Tenant(id=_TENANT, slug="unreadlist", name="unreadlist", created_at=made_at)
            )
            await session.commit()
    await _store_typed(_FIRST)
    await _store_typed(_SECOND)
    await _store_write()
    await _store_multi(_ONE_STEP, one_step, (_FIRST,))
    await _store_multi(_TWO_STEPS, two_steps, (_FIRST, _SECOND))
    await _store_multi(_CHILD, child_step, (_FIRST,))
    await _store_multi(_CAUGHT, caught_step, (_FIRST, _SECOND))


def _person() -> Operator:
    return Operator(
        sub="operator-person",
        tenant_role=TenantRole.OPERATOR,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
    )


def _agent() -> Operator:
    return Operator(
        sub=_AGENT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
        client_id=_AGENT,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
    )


async def _call(op_id: str, *, operator: Operator | None = None, approved: bool = False) -> Any:
    return await dispatch(
        operator=operator or _person(),
        connector_id=_CONNECTOR,
        op_id=op_id,
        target=None,
        params={"op": op_id},
        _approved=approved,
    )


def _code_and_outcome(result: Any) -> tuple[str, str | None, str | None]:
    extras = result.extras or {}
    return result.status, extras.get("error_code"), extras.get("execution_outcome")


async def _audit_rows() -> list[str]:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog))).scalars().all()
    return [json.dumps(row.payload, default=str) for row in rows]


def test_the_error_of_an_unreadable_list_is_the_unreadable_case_of_a_refused_step() -> None:
    unreadable = PrincipalBlockUnavailableError("OperationalError")

    assert isinstance(unreadable, PrincipalBlockedStepError)
    assert unreadable.unavailable is True
    assert str(unreadable) == "OperationalError"


@pytest.mark.usefixtures("stored")
async def test_a_step_whose_check_cannot_read_the_list_stops_the_whole_operation() -> None:
    result = await _call(_ONE_STEP)

    assert _code_and_outcome(result) == ("error", UNAVAILABLE_ERROR_CODE, "not_started"), result
    assert _SENT == []


@pytest.mark.usefixtures("stored")
async def test_a_later_step_that_cannot_read_the_list_says_an_earlier_step_was_sent() -> None:
    result = await _call(_TWO_STEPS)

    assert _code_and_outcome(result) == ("error", UNAVAILABLE_ERROR_CODE, "uncertain"), result
    assert result.extras["retry"] is False
    assert [f"step {_FIRST}"] == _SENT


@pytest.mark.usefixtures("stored")
async def test_a_step_call_that_cannot_read_the_list_stops_the_whole_operation() -> None:
    result = await _call(_CHILD)

    assert _code_and_outcome(result) == ("error", UNAVAILABLE_ERROR_CODE, "not_started"), result
    assert _SENT == []


@pytest.mark.usefixtures("stored")
async def test_a_handler_that_catches_the_error_of_its_step_does_not_lose_it() -> None:
    result = await _call(_CAUGHT)

    assert _code_and_outcome(result) == ("error", UNAVAILABLE_ERROR_CODE, "not_started"), result
    assert _SENT == ["caught"], "the second step is not sent"


def _reviewer() -> Operator:
    return Operator(
        sub=_REVIEWER,
        name="Reviewer",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        web_session=True,
        token_checked=True,
    )


async def _parked_request(op_id: str) -> uuid.UUID:
    """The agent asks for *op_id*; the request waits. Return the request id."""
    params = {"op": op_id}
    async with get_sessionmaker()() as session:
        parked = await create_pending_request(
            session,
            operator=_agent(),
            connector_id=_CONNECTOR,
            op_id=op_id,
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
            proposed_effect={"safety_level": "safe", "registered_level": "safe"},
        )
        await session.commit()
        return parked.id


async def _approved_request(op_id: str) -> uuid.UUID:
    """The agent asks for *op_id*, and a person approves it. Return the request id."""
    request_id = await _parked_request(op_id)
    async with get_sessionmaker()() as session:
        await approve_request(session, request_id, operator=_reviewer(), params={"op": op_id})
        await session.commit()
    return request_id


async def _request(request_id: uuid.UUID) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        return await get_request(session, tenant_id=_TENANT, request_id=request_id)


async def _escaped(run: Any) -> tuple[Any, BaseException | None]:
    """The answer of *run*, or the error that left it."""
    try:
        return await run, None
    except Exception as escaped:
        return None, escaped


@pytest.mark.usefixtures("stored")
async def test_an_approved_run_whose_check_cannot_read_the_list_does_not_run() -> None:
    await give_read_everything(_TENANT, _AGENT)
    request_id = await _approved_request(_FIRST)
    _UNREADABLE.add(_FIRST)

    result, escaped = await _escaped(
        resume_dispatch_after_approval(operator=_agent(), request=await _request(request_id))
    )

    assert escaped is None, f"the error left the run: {escaped!r}"
    assert _code_and_outcome(result) == ("error", UNAVAILABLE_ERROR_CODE, "not_started"), result
    stored = await _request(request_id)
    assert approval_result_state(stored) is ApprovalResultState.FAILED
    assert stored.resume_result["extras"]["error_code"] == UNAVAILABLE_ERROR_CODE
    assert _SENT == [], "nothing was sent to the target"

    # A re-run goes through the same checks: while the list cannot be read it
    # does not run, and the request stays a failed run.
    _, refused = await _escaped(rerun_failed_request(operator=_agent(), request_id=request_id))
    assert isinstance(refused, PrincipalBlockUnavailableError), refused
    assert approval_result_state(await _request(request_id)) is ApprovalResultState.FAILED
    assert _SENT == []

    _UNREADABLE.clear()
    ran = await rerun_failed_request(operator=_agent(), request_id=request_id)

    assert ran.result.status == "ok", ran.result
    assert [f"direct {_FIRST}"] == _SENT


@pytest.mark.parametrize("op_id", [_ONE_STEP, _TWO_STEPS, _CHILD, _CAUGHT])
@pytest.mark.usefixtures("stored")
async def test_no_answer_and_no_audit_row_says_that_a_login_is_blocked(op_id: str) -> None:
    result = await _call(op_id)
    rows = await _audit_rows()

    answer = result.model_dump_json()
    assert UNAVAILABLE_ERROR_CODE in answer, answer
    assert any(UNAVAILABLE_ERROR_CODE in row for row in rows), rows
    for words in _BLOCKED_WORDS:
        assert words not in answer, answer
        assert all(words not in row for row in rows), rows


def _signed(sub: str = "operator-person", role: str = "operator") -> dict[str, str]:
    token = mint_token(_KEY, sub=sub, tenant_id=str(_TENANT), tenant_role=role, fresh_sign_in=True)
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.usefixtures("stored")
def test_policy_explain_answers_503_when_the_list_cannot_be_read() -> None:
    _UNREADABLE.add(_FIRST)
    clear_jwks_cache()
    with respx.mock(assert_all_called=False) as router:
        _mock_jwks(router, public_jwks(_KEY))
        response = TestClient(main_app, raise_server_exceptions=False).post(
            "/api/v1/policy/explain",
            json={"connector_id": _CONNECTOR, "op_id": _FIRST, "me": True},
            headers=_signed(),
        )

    assert response.status_code == 503, response.text
    assert response.json() == {"detail": UNAVAILABLE_ERROR_CODE}


@pytest.mark.usefixtures("stored")
def test_the_target_form_answers_503_when_its_test_read_cannot_read_the_list() -> None:
    _UNREADABLE.add(_FIRST)
    clear_jwks_cache()
    with respx.mock(assert_all_called=False) as router:
        _mock_jwks(router, public_jwks(_KEY))
        response = TestClient(main_app, raise_server_exceptions=False).get(
            "/api/v1/connectors/target-form", params={"product": _PRODUCT}, headers=_signed()
        )

    assert response.status_code == 503, response.text
    assert response.json() == {"detail": UNAVAILABLE_ERROR_CODE}
    assert "retry-after" not in response.headers


def test_main_answers_an_unreadable_list_with_its_own_handler() -> None:
    assert PrincipalBlockUnavailableError in main_app.exception_handlers


#: The headers of a browser that opens a page.
_NAVIGATION = {"Sec-Fetch-Dest": "document", "Accept": "text/html"}


@pytest.fixture
def small_app() -> Iterator[TestClient]:
    """A route on a console address and one on an API address, with the handler of ``main``.

    With no handler in ``main``, the error leaves the app as a plain 500.
    """
    reset_templating_for_testing()
    app = FastAPI()
    handler = main_app.exception_handlers.get(PrincipalBlockUnavailableError)
    if handler is not None:
        app.add_exception_handler(PrincipalBlockUnavailableError, handler)

    @app.get("/ui/unreadable")
    async def ui_unreadable() -> None:
        raise PrincipalBlockUnavailableError("OperationalError")

    @app.get("/api/v1/unreadable")
    async def api_unreadable() -> None:
        raise PrincipalBlockUnavailableError("OperationalError")

    yield TestClient(app, raise_server_exceptions=False)
    reset_templating_for_testing()


def test_a_console_page_opened_in_the_browser_gets_the_error_page(small_app: TestClient) -> None:
    response = small_app.get("/ui/unreadable", headers=_NAVIGATION)

    assert response.status_code == 500
    assert 'data-error-page="500"' in response.text
    assert UNAVAILABLE_ERROR_CODE not in response.text


def test_a_console_fetch_and_an_api_call_get_the_503_answer(small_app: TestClient) -> None:
    fetched = small_app.get("/ui/unreadable", headers={"HX-Request": "true"})
    api = small_app.get("/api/v1/unreadable", headers=_NAVIGATION)

    for response in (fetched, api):
        assert response.status_code == 503, response.text
        assert response.json() == {"detail": UNAVAILABLE_ERROR_CODE}


@pytest.fixture
def asker_list_unreadable(monkeypatch: pytest.MonkeyPatch) -> None:
    """The approve's check of the login that asked finds the block list unreadable."""

    async def _unreadable(*args: Any, **kwargs: Any) -> bool:
        raise PrincipalBlockUnavailableError("OperationalError")

    monkeypatch.setattr(approval_queue, "is_principal_blocked", _unreadable)


@pytest.fixture
async def rest() -> AsyncIterator[httpx.AsyncClient]:
    clear_jwks_cache()
    with respx.mock(assert_all_called=False) as router:
        _mock_jwks(router, public_jwks(_KEY))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=main_app), base_url="https://testserver"
        ) as client:
            yield client


@pytest.mark.parametrize("door", ["approve", "decide"])
@pytest.mark.usefixtures("stored", "asker_list_unreadable")
async def test_a_rest_approve_that_cannot_read_the_list_answers_503_and_stores_nothing(
    rest: httpx.AsyncClient, door: str
) -> None:
    request_id = await _parked_request(_FIRST)
    body: dict[str, Any] = (
        {"params": {"op": _FIRST}} if door == "approve" else {"decision": "approved"}
    )

    response = await rest.post(
        f"/api/v1/approvals/{request_id}/{door}",
        json=body,
        headers=_signed(_REVIEWER, "tenant_admin"),
    )

    assert response.status_code == 503, response.text
    assert response.json() == {"detail": UNAVAILABLE_ERROR_CODE}
    assert (await _request(request_id)).status == ApprovalRequestStatus.PENDING
    assert _SENT == []


@pytest.mark.usefixtures("stored", "asker_list_unreadable")
async def test_a_console_approve_that_cannot_read_the_list_says_so_in_neutral_words() -> None:
    request_id = await _parked_request(_FIRST)

    _, refused = await _escaped(
        _commit_decision(
            operator=_reviewer(), request_id=request_id, decision="approved", reason="checked"
        )
    )

    assert isinstance(refused, HTTPException), refused
    assert refused.detail == (
        "MEHO cannot check the block list at this moment, so this request is not "
        "approved. It waits: try the approve in a moment."
    )
    assert (await _request(request_id)).status == ApprovalRequestStatus.PENDING
    assert _SENT == []


async def _approved_write(resume_parent: dict[str, Any] | None = None) -> uuid.UUID:
    """The person asks for the change with its saved preview; a reviewer approves it.

    *resume_parent* is the stored parent when the change is a step.
    """
    params = {"op": _WRITE}
    preview = await preview_dispatch(
        operator=_person(), connector_id=_CONNECTOR, op_id=_WRITE, target=None, params=params
    )
    assert preview["status"] == "ok", preview
    async with get_sessionmaker()() as session:
        parked = await create_pending_request(
            session,
            operator=_person(),
            connector_id=_CONNECTOR,
            op_id=_WRITE,
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
            proposed_effect={"safety_level": "caution", "registered_level": "caution"},
            preview_hash=preview["preview_hash"],
            resume_parent=resume_parent,
        )
        await session.commit()
        request_id = parked.id
    async with get_sessionmaker()() as session:
        await approve_request(session, request_id, operator=_reviewer(), params=params)
        await session.commit()
    return request_id


async def _failed_write() -> uuid.UUID:
    """An approved change whose run found the list unreadable in the check of its preview."""
    request_id = await _approved_write()
    _UNREADABLE.add(_WRITE)
    result, escaped = await _escaped(
        resume_dispatch_after_approval(operator=_person(), request=await _request(request_id))
    )
    assert escaped is None, f"the error left the run: {escaped!r}"
    assert _code_and_outcome(result) == ("error", UNAVAILABLE_ERROR_CODE, "not_started"), result
    return request_id


async def _rerun_rows() -> list[tuple[int, Any, Any]]:
    async with get_sessionmaker()() as session:
        query = select(AuditLog).where(AuditLog.path == RERUN_AUDIT_PATH)
        rows = (await session.execute(query)).scalars().all()
    return [
        (row.status_code, row.payload.get("result_status"), row.payload.get("refusal"))
        for row in rows
    ]


@pytest.mark.usefixtures("stored")
async def test_a_run_whose_preview_check_cannot_read_the_list_shows_a_failed_run() -> None:
    request_id = await _failed_write()

    stored = await _request(request_id)
    assert approval_result_state(stored) is ApprovalResultState.FAILED
    assert stored.resume_result["extras"]["error_code"] == UNAVAILABLE_ERROR_CODE
    assert _SENT == [], "nothing was sent to the target"

    _UNREADABLE.clear()
    ran = await rerun_failed_request(operator=_person(), request_id=request_id)

    assert ran.result.status == "ok", ran.result
    assert [f"direct {_WRITE}"] == _SENT


@pytest.mark.usefixtures("stored")
async def test_a_preview_check_that_cannot_read_the_list_after_a_sent_step_is_uncertain() -> None:
    """The parent had sent a request before the step waited: the run is uncertain."""
    parent = {"op_id": _TWO_STEPS, "params": {}, "target": None, "request_sent": True}
    request_id = await _approved_write(resume_parent=parent)
    _UNREADABLE.add(_WRITE)

    result, escaped = await _escaped(
        resume_dispatch_after_approval(operator=_person(), request=await _request(request_id))
    )

    assert escaped is None, f"the error left the run: {escaped!r}"
    assert _code_and_outcome(result) == ("error", UNAVAILABLE_ERROR_CODE, "uncertain"), result
    assert result.extras["retry"] is False
    stored = await _request(request_id)
    assert approval_result_state(stored) is ApprovalResultState.UNCERTAIN
    assert stored.resume_result["extras"]["error_code"] == UNAVAILABLE_ERROR_CODE

    _UNREADABLE.clear()
    _, refused = await _escaped(rerun_failed_request(operator=_person(), request_id=request_id))

    assert isinstance(refused, RerunNotAllowedError), refused
    assert approval_result_state(await _request(request_id)) is ApprovalResultState.UNCERTAIN
    assert _SENT == [], "nothing was sent to the target"


@pytest.mark.usefixtures("stored")
async def test_a_rerun_that_cannot_read_the_list_answers_503_and_writes_its_row(
    rest: httpx.AsyncClient,
) -> None:
    request_id = await _failed_write()

    refused = await rest.post(f"/api/v1/approvals/{request_id}/rerun", json={}, headers=_signed())

    assert refused.status_code == 503, refused.text
    assert refused.json() == {"detail": UNAVAILABLE_ERROR_CODE}
    assert await _rerun_rows() == [(503, "refused", UNAVAILABLE_ERROR_CODE)]
    assert approval_result_state(await _request(request_id)) is ApprovalResultState.FAILED
    assert _SENT == []

    _UNREADABLE.clear()
    ran = await rest.post(f"/api/v1/approvals/{request_id}/rerun", json={}, headers=_signed())

    assert ran.status_code == 200, ran.text
    assert ran.json()["dispatch_status"] == "ok"
    assert [f"direct {_WRITE}"] == _SENT
