# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A connector can say that an answer means "the login session ended".

The dispatcher drops the kept session, also for a 4xx status that is not in
the known set (a product that answers an ended session with 403 and a body
of its own). It signs in again and repeats the call once only when that
cannot send a change twice: a ``safe`` operation, or an ingested operation
with one request. It never loops. A typed write, a multi-step operation and
an approved call that is not ``safe`` are not sent again. A real 403, a 5xx and a connector with
no hook behave as before.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any, ClassVar
from unittest.mock import AsyncMock

import httpx
import pytest
import structlog
import structlog.testing
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors._shared.vcf_auth import AUTH_REASON_MISSING_RIGHT, ConnectorAuthError
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, EndpointDescriptor
from meho_backplane.flight_recorder import capture
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._errors import result_connector_auth_failed
from meho_backplane.operations._handler_resolve import get_or_create_connector_instance
from meho_backplane.operations._session_expired_hook import (
    mark_session_relogin,
    session_expired_by_hook,
)
from meho_backplane.operations.approval_queue import (
    ApprovalResultState,
    result_state_of_envelope,
)
from meho_backplane.operations.failed_call import FailedCallCapture, failed_call_capture_var
from meho_backplane.settings import get_settings
from tests._confirmed_facts import confirmed_facts
from tests.test_operations_connector_auth_failed import (
    _FakeTarget,
    _Http401Connector,
    _make_http_status_error,
    _make_operator,
)

_OP_ID = "GET:/api/v2/events"
_EXPIRED_BODY = {"error": "session-ended", "code": "SESSION_GONE"}
_REAL_403_BODY = {"message": "Resource not accessible by integration"}


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    reset_dispatcher_caches()
    clear_registry()
    yield
    reset_dispatcher_caches()
    clear_registry()


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    async with get_sessionmaker()() as s:
        yield s


class _NoHook403Connector(_Http401Connector):
    """First call: 403 with the product's body. Later calls: ok. No hook."""

    impl_id = "vcfops-rest-nohook"
    first_status: ClassVar[int] = 403
    first_body: ClassVar[dict[str, Any]] = _EXPIRED_BODY
    #: Calls that answer with the status and body above (``None``: every call).
    failing_calls: ClassVar[int | None] = 1
    #: The error the sign-in (the second call) raises instead of answering.
    login_error: ClassVar[ConnectorAuthError | None] = None

    def __init__(self) -> None:
        super().__init__()
        self.calls = 0
        self.invalidations = 0

    def _next(self) -> dict[str, Any]:
        self.calls += 1
        if self.calls == 2 and self.login_error is not None:
            raise self.login_error
        if self.failing_calls is None or self.calls <= self.failing_calls:
            raise _make_http_status_error(
                headers={"Content-Type": "application/json"},
                json_body=self.first_body,
                status_code=self.first_status,
            )
        return {"ok": True}

    async def _request_json(self, *args: Any, **kwargs: Any) -> dict[str, Any]:  # type: ignore[override]
        return self._next()

    async def _post_json(self, *args: Any, **kwargs: Any) -> dict[str, Any]:  # type: ignore[override]
        return self._next()

    async def invalidate_session(self, target: Any, *, rejected: Any = None) -> None:
        self.invalidations += 1


class _HookConnector(_NoHook403Connector):
    """The same, with the hook: the product's body means the session ended."""

    impl_id = "vcfops-rest-hook"

    def is_session_expired(self, response: httpx.Response) -> bool:
        return response.status_code == 403 and response.json().get("code") == "SESSION_GONE"


class _HookRecoversConnector(_HookConnector):
    impl_id = "vcfops-rest-hook-recovers"


class _HookNeverRecoversConnector(_HookConnector):
    impl_id = "vcfops-rest-hook-never"
    failing_calls: ClassVar[int | None] = None


class _HookOtherStatusAfterSignInConnector(_HookConnector):
    """The first call gets 403, the repeat after the fresh sign-in gets 440.

    Both answers carry the product's "session ended" body.
    """

    impl_id = "vcfops-rest-hook-other-status"
    failing_calls: ClassVar[int | None] = None

    def _next(self) -> dict[str, Any]:
        if self.calls >= 1:
            self.calls += 1
            raise _make_http_status_error(
                headers={"Content-Type": "application/json"},
                json_body=self.first_body,
                status_code=440,
            )
        return super()._next()

    def is_session_expired(self, response: httpx.Response) -> bool:
        return response.json().get("code") == "SESSION_GONE"


class _HookLoginRefusedConnector(_HookConnector):
    impl_id = "vcfops-rest-hook-refused"
    login_error: ClassVar[ConnectorAuthError | None] = ConnectorAuthError(
        "login refused",
        status_code=401,
        cause="session_establish_401",
        target_name="lab-target",
    )


class _HookLoginMissingRightConnector(_HookConnector):
    impl_id = "vcfops-rest-hook-missing-right"
    login_error: ClassVar[ConnectorAuthError | None] = ConnectorAuthError(
        "login took the credential, but the account lacks a right",
        status_code=403,
        cause="session_establish_403",
        target_name="lab-target",
        reason=AUTH_REASON_MISSING_RIGHT,
    )


class _HookRealForbiddenConnector(_HookConnector):
    """A real 403: the body is not the product's "session ended" body."""

    impl_id = "vcfops-rest-hook-real403"
    first_body: ClassVar[dict[str, Any]] = _REAL_403_BODY
    failing_calls: ClassVar[int | None] = None


class _HookRaisesConnector(_HookConnector):
    impl_id = "vcfops-rest-hook-raises"
    failing_calls: ClassVar[int | None] = None

    def is_session_expired(self, response: httpx.Response) -> bool:
        raise ValueError("body is not json")


class _NoHookRealForbiddenConnector(_NoHook403Connector):
    impl_id = "vcfops-rest-nohook-real403"
    failing_calls: ClassVar[int | None] = None


class _HookServerErrorConnector(_HookConnector):
    """A hook that says yes to everything, and a 503 answer."""

    impl_id = "vcfops-rest-hook-503"
    first_status: ClassVar[int] = 503
    failing_calls: ClassVar[int | None] = None

    def is_session_expired(self, response: httpx.Response) -> bool:
        return True


class _TypedWriteConnector(_HookConnector):
    """A typed handler that sends a write, then gets "session ended" on a read."""

    impl_id = "vcfops-typed-write"

    def __init__(self) -> None:
        super().__init__()
        self.writes = 0

    async def write_then_read(self, target: Any, params: dict[str, Any]) -> dict[str, Any]:
        self.writes += 1
        return self._next()


class _CompositeWriteConnector(_TypedWriteConnector):
    impl_id = "vcfops-composite-write"


class _Status401Connector(_TypedWriteConnector):
    """The known session-ended status (401): no hook is needed for it."""

    impl_id = "vcfops-status-401"
    first_status: ClassVar[int] = 401


_TYPED_REF = f"{__name__}._TypedWriteConnector.write_then_read"
_COMPOSITE_REF = f"{__name__}._composite_write_then_read"


async def _composite_write_then_read(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    connector: _TypedWriteConnector,
) -> dict[str, Any]:
    """A multi-step operation: a write step, then a read on the same session."""
    return await connector.write_then_read(target, params)


def _web_operator() -> Operator:
    """A person in the web interface: a ``caution`` call runs at once."""
    return _make_operator().model_copy(update={"web_session": True})


def _assert_not_resent(
    result: Any, connector: _NoHook403Connector, *, invalidations: int = 1
) -> None:
    assert result.status == "error"
    assert result.extras["error_code"] == "connector_auth_failed"
    assert result.extras["cause"] == "session_ended_403_not_resent"
    assert result.error is not None
    assert "the login session ended (HTTP 403)" in result.error
    assert "did not send the operation again" in result.error
    assert "auth/permission fault" not in result.error
    assert "may or may not have been made" in result.extras["remediation"]
    assert "A person must check the target first" in result.extras["remediation"]
    assert connector.calls == 1
    assert connector.invalidations == invalidations


async def _insert_descriptor(
    session: AsyncSession,
    impl_id: str,
    embedding: list[float],
    *,
    source_kind: str = "ingested",
    method: str = "GET",
    handler_ref: str | None = None,
    safety_level: str = "safe",
    op_id: str = _OP_ID,
    tags: list[str] | None = None,
) -> None:
    session.add(
        EndpointDescriptor(
            id=uuid.uuid4(),
            tenant_id=None,
            product="vcfops",
            version="9",
            impl_id=impl_id,
            op_id=op_id,
            source_kind=source_kind,
            method=method,
            path="/api/v2/events",
            handler_ref=handler_ref,
            summary="Events.",
            description="Session-ended test op.",
            tags=tags or [],
            parameter_schema={"type": "object", "properties": {}},
            response_schema=None,
            llm_instructions=None,
            safety_level=safety_level,
            requires_approval=False,
            is_enabled=True,
            embedding=embedding,
            custom_description=None,
            custom_notes=None,
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
            # A person confirmed the facts of an imported row, so the call does not wait for that.
            **(confirmed_facts(method) if source_kind == "ingested" else {}),
        )
    )
    await session.commit()


async def _run(
    cls: type[_NoHook403Connector],
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    operator: Operator | None = None,
    *,
    approved: bool = False,
    **descriptor: Any,
) -> tuple[Any, _NoHook403Connector]:
    register_connector_v2(product="vcfops", version="9", impl_id=cls.impl_id, cls=cls)
    await _insert_descriptor(
        session, cls.impl_id, stub_embedding_service.encode_one.return_value, **descriptor
    )
    result = await dispatch(
        operator=operator or _make_operator(),
        connector_id=f"{cls.impl_id}-9",
        op_id=_OP_ID,
        target=_FakeTarget(name="lab-target", host="vcfops.example.test"),
        params={},
        _approved=approved,
    )
    connector = get_or_create_connector_instance(cls)
    assert isinstance(connector, _NoHook403Connector)
    return result, connector


async def _audit_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as fresh:
        rows = (await fresh.execute(select(AuditLog).where(AuditLog.path == _OP_ID))).scalars()
        return list(rows.all())


@pytest.mark.asyncio
async def test_hook_yes_signs_in_once_and_repeats_the_call(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(_HookRecoversConnector, stub_embedding_service, session)

    assert result.status == "ok", result.error
    assert connector.calls == 2
    assert connector.invalidations == 1
    rows = await _audit_rows()
    assert len(rows) == 1
    assert rows[0].payload["result_status"] == "ok"
    assert rows[0].payload["session_relogin"] is True
    assert rows[0].payload["session_resent"] is True
    assert rows[0].payload["result_unknown"] is False
    assert rows[0].payload["session_relogin_status"] == 403


@pytest.mark.asyncio
async def test_hook_yes_and_same_answer_again_stops_with_a_clear_error(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(_HookNeverRecoversConnector, stub_embedding_service, session)

    assert result.status == "error"
    assert connector.calls == 2  # one first call, one repeat, no loop
    assert connector.invalidations == 1
    assert result.extras["error_code"] == "connector_auth_failed"
    assert result.extras["http_status"] == 403
    assert result.extras["cause"] == "session_dispatch_403_after_relogin"
    assert "accepted the new sign-in" in result.extras["remediation"]
    assert 'same "session ended" answer' in result.extras["remediation"]
    assert "refused the sign-in" not in result.extras["remediation"]
    assert "permission" not in result.extras["remediation"].lower()
    rows = await _audit_rows()
    assert len(rows) == 1
    assert rows[0].payload["result_status"] == "error"
    assert rows[0].payload["session_relogin"] is True
    assert rows[0].payload["session_resent"] is True
    assert rows[0].payload["result_unknown"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("cls", "final_status"),
    [(_HookNeverRecoversConnector, 403), (_HookOtherStatusAfterSignInConnector, 440)],
)
async def test_same_answer_after_sign_in_gives_the_check_the_final_status(
    cls: type[_NoHook403Connector],
    final_status: int,
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """A check whose repeat after a fresh sign-in ends the same way gets the repeat's status."""
    capture = FailedCallCapture()
    token = failed_call_capture_var.set(capture)
    try:
        result, connector = await _run(cls, stub_embedding_service, session)
    finally:
        failed_call_capture_var.reset(token)

    assert result.status == "error"
    assert result.extras["cause"].endswith("_after_relogin")
    assert connector.calls == 2
    assert capture.call is not None
    assert capture.call.http_status == final_status
    assert capture.call.phase is None


@pytest.mark.asyncio
async def test_hook_yes_and_refused_sign_in_makes_one_try_and_a_clear_error(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(_HookLoginRefusedConnector, stub_embedding_service, session)

    assert result.status == "error"
    assert connector.calls == 2  # the second call is the refused sign-in
    assert connector.invalidations == 1
    assert result.extras["error_code"] == "connector_auth_failed"
    assert "refused the sign-in" in result.extras["remediation"]
    assert "locked" in result.extras["remediation"]
    assert "permission" not in result.extras["remediation"].lower()
    rows = await _audit_rows()
    assert len(rows) == 1
    assert rows[0].payload["session_relogin"] is True
    assert rows[0].payload["session_resent"] is True
    assert rows[0].payload["result_unknown"] is False
    assert rows[0].payload["session_relogin_status"] == 403


@pytest.mark.asyncio
async def test_hook_yes_and_missing_right_sign_in_gets_the_missing_right_advice(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(_HookLoginMissingRightConnector, stub_embedding_service, session)

    assert result.status == "error"
    assert connector.calls == 2  # the second call is the failed sign-in
    assert connector.invalidations == 1
    assert result.extras["error_code"] == "connector_auth_failed"
    assert result.error is not None
    assert result.error.startswith("connector_auth_failed: the account lacks a right it needs")
    assert "password is wrong" not in result.error
    assert "password is wrong" not in result.extras["remediation"]
    assert "give the account" in result.extras["remediation"]


@pytest.mark.asyncio
async def test_hook_no_keeps_the_insufficient_permission_answer(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(_HookRealForbiddenConnector, stub_embedding_service, session)

    assert result.status == "error"
    assert result.extras["error_code"] == "connector_http_403"
    assert connector.calls == 1
    assert connector.invalidations == 0
    rows = await _audit_rows()
    assert "session_relogin" not in rows[0].payload


@pytest.mark.asyncio
async def test_hook_that_raises_counts_as_no(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(_HookRaisesConnector, stub_embedding_service, session)

    assert result.extras["error_code"] == "connector_http_403"
    assert connector.calls == 1
    assert connector.invalidations == 0


@pytest.mark.asyncio
async def test_connector_without_hook_behaves_as_before(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(_NoHookRealForbiddenConnector, stub_embedding_service, session)

    assert result.extras["error_code"] == "connector_http_403"
    assert connector.calls == 1
    assert connector.invalidations == 0


def test_session_expired_by_hook_edge_inputs() -> None:
    with structlog.testing.capture_logs() as logs:
        _check_hook_edge_inputs(logs)


def _check_hook_edge_inputs(logs: list[Any]) -> None:
    response = httpx.Response(
        403, json=_EXPIRED_BODY, request=httpx.Request("GET", "https://x.test")
    )
    assert session_expired_by_hook(None, response) is False
    assert session_expired_by_hook(object(), response) is False
    assert session_expired_by_hook(_HookConnector(), response) is True
    # Only an exact True counts: a truthy non-bool answer is "no".
    connector = _HookConnector()
    connector.is_session_expired = lambda _r: "yes"  # type: ignore[method-assign, assignment, return-value]
    assert session_expired_by_hook(connector, response) is False
    assert any(
        e["event"] == "session_expired_hook_bad_answer" and e["answer_type"] == "str" for e in logs
    )
    empty = httpx.Response(403, request=httpx.Request("GET", "https://x.test"))
    assert (
        session_expired_by_hook(_HookConnector(), empty) is False
    )  # body is not json -> raises -> no


@pytest.mark.asyncio
async def test_ingested_write_with_one_request_is_repeated_once(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(
        _HookRecoversConnector,
        stub_embedding_service,
        session,
        _web_operator(),
        method="POST",
        safety_level="caution",
    )

    assert result.status == "ok", result.error
    assert connector.calls == 2
    assert connector.invalidations == 1


@pytest.mark.asyncio
async def test_typed_write_is_not_sent_again(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(
        _TypedWriteConnector,
        stub_embedding_service,
        session,
        _web_operator(),
        source_kind="typed",
        handler_ref=_TYPED_REF,
        safety_level="caution",
    )

    _assert_not_resent(result, connector)
    assert isinstance(connector, _TypedWriteConnector)
    assert connector.writes == 1
    rows = await _audit_rows()
    assert len(rows) == 1
    assert rows[0].payload["result_status"] == "error"
    assert rows[0].payload["session_relogin"] is True
    assert rows[0].payload["session_resent"] is False
    assert rows[0].payload["result_unknown"] is True
    assert rows[0].payload["session_relogin_status"] == 403


@pytest.mark.asyncio
async def test_multi_step_operation_is_not_sent_again(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(
        _CompositeWriteConnector,
        stub_embedding_service,
        session,
        _web_operator(),
        source_kind="composite",
        handler_ref=_COMPOSITE_REF,
        safety_level="caution",
    )

    _assert_not_resent(result, connector)
    assert isinstance(connector, _TypedWriteConnector)
    assert connector.writes == 1


@pytest.mark.asyncio
async def test_approved_call_is_not_sent_again(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    """One approval is one run, also for an ingested write with one request."""
    result, connector = await _run(
        _HookRecoversConnector,
        stub_embedding_service,
        session,
        approved=True,
        method="POST",
        safety_level="caution",
    )

    # One drop before the send (fresh login), one after the refusal.
    _assert_not_resent(result, connector, invalidations=2)


@pytest.mark.asyncio
async def test_safe_typed_read_is_repeated_once(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(
        _TypedWriteConnector,
        stub_embedding_service,
        session,
        source_kind="typed",
        handler_ref=_TYPED_REF,
        safety_level="safe",
    )

    assert result.status == "ok", result.error
    assert connector.calls == 2
    assert connector.invalidations == 1


@pytest.mark.asyncio
async def test_server_error_never_asks_the_hook(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    """After a 5xx the call may have run, so it is never repeated."""
    result, connector = await _run(_HookServerErrorConnector, stub_embedding_service, session)

    assert result.status == "error"
    assert result.extras["error_code"] == "connector_error"
    assert connector.calls == 1
    assert connector.invalidations == 0


def _assert_401_not_resent(
    result: Any, connector: _NoHook403Connector, *, invalidations: int = 1
) -> None:
    assert result.status == "error"
    assert result.extras["error_code"] == "connector_auth_failed"
    assert result.extras["cause"] == "session_ended_401_not_resent"
    assert "may or may not have been made" in result.extras["remediation"]
    assert connector.calls == 1
    assert connector.invalidations == invalidations


@pytest.mark.asyncio
async def test_401_on_a_safe_read_is_repeated_once(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(_Status401Connector, stub_embedding_service, session)

    assert result.status == "ok", result.error
    assert connector.calls == 2
    assert connector.invalidations == 1
    rows = await _audit_rows()
    assert len(rows) == 1
    assert rows[0].payload["session_relogin"] is True
    assert rows[0].payload["session_resent"] is True
    assert rows[0].payload["result_unknown"] is False
    assert rows[0].payload["session_relogin_status"] == 401


@pytest.mark.asyncio
async def test_401_on_an_ingested_write_with_one_request_is_repeated_once(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(
        _Status401Connector,
        stub_embedding_service,
        session,
        _web_operator(),
        method="POST",
        safety_level="caution",
    )

    assert result.status == "ok", result.error
    assert connector.calls == 2


@pytest.mark.asyncio
async def test_401_on_a_typed_write_is_not_sent_again(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(
        _Status401Connector,
        stub_embedding_service,
        session,
        _web_operator(),
        source_kind="typed",
        handler_ref=_TYPED_REF,
        safety_level="caution",
    )

    _assert_401_not_resent(result, connector)
    assert isinstance(connector, _TypedWriteConnector)
    assert connector.writes == 1
    rows = await _audit_rows()
    assert len(rows) == 1
    assert rows[0].payload["session_relogin"] is True
    assert rows[0].payload["session_resent"] is False
    assert rows[0].payload["result_unknown"] is True
    assert rows[0].payload["session_relogin_status"] == 401


@pytest.mark.asyncio
async def test_401_on_a_multi_step_operation_is_not_sent_again(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    class _Composite401(_Status401Connector):
        impl_id = "vcfops-composite-401"

    result, connector = await _run(
        _Composite401,
        stub_embedding_service,
        session,
        _web_operator(),
        source_kind="composite",
        handler_ref=_COMPOSITE_REF,
        safety_level="caution",
    )

    _assert_401_not_resent(result, connector)
    assert isinstance(connector, _TypedWriteConnector)
    assert connector.writes == 1


@pytest.mark.asyncio
async def test_401_on_an_approved_call_is_not_sent_again(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(
        _Status401Connector,
        stub_embedding_service,
        session,
        approved=True,
        method="POST",
        safety_level="caution",
    )

    _assert_401_not_resent(result, connector, invalidations=2)


@pytest.mark.asyncio
@pytest.mark.parametrize("cls", [_Status401Connector, _HookRecoversConnector])
async def test_safe_read_in_an_approved_run_is_repeated_once(
    cls: type[_NoHook403Connector], stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    """A ``safe`` read changes nothing, so a run after an approval may repeat it."""
    result, connector = await _run(
        cls, stub_embedding_service, session, approved=True, safety_level="safe"
    )

    assert result.status == "ok", result.error
    assert connector.calls == 2
    assert connector.invalidations == 1
    rows = await _audit_rows()
    assert len(rows) == 1
    assert rows[0].payload["session_resent"] is True
    assert rows[0].payload["result_unknown"] is False


@pytest.mark.parametrize("resent", [True, False])
def test_session_relogin_span(resent: bool) -> None:
    scope = capture._CaptureScope(audit_id=uuid.uuid4(), tenant_id=uuid.uuid4(), target_id=None)
    token = capture._active_capture_var.set(scope)
    try:
        mark_session_relogin(403, resent=resent)
    finally:
        capture._active_capture_var.reset(token)

    assert [(span.span_kind, span.name) for span in scope.spans] == [("typed", "session_relogin")]
    attributes = scope.spans[0].attributes
    assert attributes["rejected_status"] == 403
    assert attributes["resent"] is resent
    assert attributes["session_relogin"] is True


# ---------------------------------------------------------------------------
# An approved change starts with a fresh login; a refusal after the send is
# an outcome MEHO cannot judge.
# ---------------------------------------------------------------------------

_CHILD_OPS = ("POST:/api/v2/child-a", "POST:/api/v2/child-b")


class _SendsOkConnector(_TypedWriteConnector):
    """Every call is accepted: the send itself works."""

    impl_id = "vcfops-sends-ok"
    failing_calls: ClassVar[int | None] = 0


class _SendsOkCompositeConnector(_SendsOkConnector):
    impl_id = "vcfops-sends-ok-composite"


class _SignInRefusedConnector(_SendsOkConnector):
    """The first call raises the refused sign-in, so nothing was sent."""

    impl_id = "vcfops-sign-in-refused"

    def _next(self) -> dict[str, Any]:
        self.calls += 1
        raise ConnectorAuthError(
            "login refused",
            status_code=401,
            cause="session_establish_401",
            target_name="lab-target",
        )


async def _two_child_writes(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    connector: _SendsOkConnector,
) -> dict[str, Any]:
    """A multi-step operation: two write steps, each its own dispatch."""
    for child_op in _CHILD_OPS:
        child = await dispatch(
            operator=operator,
            connector_id=f"{connector.impl_id}-9",
            op_id=child_op,
            target=target,
            params={},
        )
        assert child.status == "ok", child.error
    return {"ok": True}


_TWO_CHILD_REF = f"{__name__}._two_child_writes"


@pytest.mark.asyncio
async def test_approved_ingested_change_logs_in_fresh_and_is_sent_once(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(
        _SendsOkConnector,
        stub_embedding_service,
        session,
        approved=True,
        method="POST",
        safety_level="caution",
    )

    assert result.status == "ok", result.error
    assert connector.invalidations == 1
    assert connector.calls == 1


@pytest.mark.asyncio
async def test_approved_typed_change_logs_in_fresh_and_is_sent_once(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(
        _SendsOkConnector,
        stub_embedding_service,
        session,
        approved=True,
        source_kind="typed",
        handler_ref=_TYPED_REF,
        safety_level="caution",
    )

    assert result.status == "ok", result.error
    assert connector.invalidations == 1
    assert connector.calls == 1


@pytest.mark.asyncio
async def test_approved_multi_step_operation_drops_the_login_once_for_all_steps(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    cls = _SendsOkCompositeConnector
    for child_op in _CHILD_OPS:
        await _insert_descriptor(
            session,
            cls.impl_id,
            stub_embedding_service.encode_one.return_value,
            source_kind="typed",
            handler_ref=_TYPED_REF,
            safety_level="caution",
            op_id=child_op,
        )

    result, connector = await _run(
        cls,
        stub_embedding_service,
        session,
        _web_operator(),
        approved=True,
        source_kind="composite",
        handler_ref=_TWO_CHILD_REF,
        safety_level="caution",
    )

    assert result.status == "ok", result.error
    assert connector.calls == 2  # both steps were sent
    assert connector.invalidations == 1  # one fresh login, not one per step


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("approved", "safety_level"),
    [(True, "safe"), (False, "caution")],
    ids=["approved-read", "change-that-did-not-wait"],
)
async def test_read_and_unapproved_change_keep_the_stored_login(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    approved: bool,
    safety_level: str,
) -> None:
    result, connector = await _run(
        _SendsOkConnector,
        stub_embedding_service,
        session,
        _web_operator(),
        approved=approved,
        method="POST" if safety_level != "safe" else "GET",
        safety_level=safety_level,
    )

    assert result.status == "ok", result.error
    assert connector.invalidations == 0
    assert connector.calls == 1


@pytest.mark.asyncio
async def test_approved_change_refused_after_the_send_is_an_unknown_outcome(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(
        _Status401Connector,
        stub_embedding_service,
        session,
        approved=True,
        source_kind="typed",
        handler_ref=_TYPED_REF,
        safety_level="caution",
    )

    assert connector.calls == 1  # sent once, never again
    assert result.extras["error_code"] == "connector_auth_failed"
    assert result.extras["execution_outcome"] == "uncertain"
    assert result.extras["retry"] is False
    state = result_state_of_envelope(result.model_dump(mode="json"))
    assert state is ApprovalResultState.UNCERTAIN
    text = f"{result.error} {result.extras['remediation']}"
    assert "may or may not have been made" in text
    assert "A person must check the target first" in text
    assert "Then make a new request" in text
    assert "re-run" not in text.lower()
    assert "rerun" not in text.lower()


@pytest.mark.asyncio
async def test_refused_sign_in_before_the_send_stays_a_plain_failure(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    result, connector = await _run(
        _SignInRefusedConnector,
        stub_embedding_service,
        session,
        approved=True,
        source_kind="typed",
        handler_ref=_TYPED_REF,
        safety_level="caution",
    )

    assert connector.calls == 1
    assert result.extras["error_code"] == "connector_auth_failed"
    assert "execution_outcome" not in result.extras
    assert "retry" not in result.extras
    state = result_state_of_envelope(result.model_dump(mode="json"))
    assert state is ApprovalResultState.FAILED


@pytest.mark.asyncio
async def test_failing_drop_hook_does_not_stop_the_send(
    stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    class _DropFails(_SendsOkConnector):
        impl_id = "vcfops-drop-fails"

        async def invalidate_session(self, target: Any, *, rejected: Any = None) -> None:
            raise RuntimeError("cannot drop")

    result, connector = await _run(
        _DropFails,
        stub_embedding_service,
        session,
        approved=True,
        method="POST",
        safety_level="caution",
    )

    assert result.status == "ok", result.error
    assert connector.calls == 1


_RETRY_WORDS = ("retry", "try again", "call again")


def _asks_for_a_retry(text: str) -> bool:
    lowered = text.lower().replace("did not try again", "")
    return any(word in lowered for word in _RETRY_WORDS)


def test_unknown_outcome_after_401_without_a_session_hook_asks_for_no_retry() -> None:
    """A change answered with 401 by a connector without a session hook."""
    target = _FakeTarget(name="lab-target", host="vcfops.example.test")
    target.secret_ref = "kv/lab-target"

    result = result_connector_auth_failed(
        "POST:/api/v1/things", _make_http_status_error(), target, 1.0, changes_target=True
    )

    assert result.extras["execution_outcome"] == "uncertain"
    assert result.extras["retry"] is False
    for text in (result.error or "", result.extras["remediation"]):
        assert not _asks_for_a_retry(text), text
        assert "A person must check the target first" in text
        assert "Then make a new request" in text
    assert "meho vault kv put" in result.extras["remediation"]


@pytest.mark.parametrize(
    "remediation",
    [
        "Check the account on the product, then retry.",
        "Try again. If it fails again, check the account on the product.",
        "Fix the role, then call again.",
    ],
)
def test_unknown_outcome_drops_the_retry_advice_of_the_connector(remediation: str) -> None:
    exc = ConnectorAuthError(
        "refused",
        status_code=401,
        cause="session_dispatch_401",
        target_name="lab-target",
        remediation=remediation,
        stage="call",
    )

    result = result_connector_auth_failed(
        "POST:/api/v1/things", exc, _FakeTarget(), 1.0, changes_target=True
    )

    assert result.extras["execution_outcome"] == "uncertain"
    for text in (result.error or "", result.extras["remediation"]):
        assert not _asks_for_a_retry(text), text
        assert "A person must check the target first" in text


def test_refused_login_before_the_send_keeps_its_retry_advice() -> None:
    exc = ConnectorAuthError(
        "login refused",
        status_code=401,
        cause="session_establish_401",
        target_name="lab-target",
        remediation="Check the account on the product, then retry.",
    )

    result = result_connector_auth_failed(
        "POST:/api/v1/things", exc, _FakeTarget(), 1.0, changes_target=True
    )

    assert "execution_outcome" not in result.extras
    assert result.extras["remediation"] == "Check the account on the product, then retry."
