# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the FreeIPA connector: login, session, errors, fingerprint, registration.

What is covered, with a respx-mocked IPA server and no ingested catalog:

* the login (form fields ``user`` and ``password``, ``Referer`` and
  ``Accept: text/plain``) and, on every JSON-RPC call, the session cookie,
  the ``Referer`` and the API version;
* the ``Referer`` names ``tls_server_name`` when the target sets it;
* the HTTP ``Host`` is ``tls_server_name`` when the target sets it, while the
  connection goes to ``host``; without it the ``Host`` is ``host``;
* one login per credential, also for two targets with different
  ``tls_server_name``; each call sends the ``Host`` and ``Referer`` of its
  own target; a ``401`` logs in again for that credential only;
* a refused login names FreeIPA's reason; a ``400`` names the ``Referer`` rule;
  a command error names the command, FreeIPA's error and its text;
* a call as MEHO's system identity never uses a cached session;
* a session shared by two targets of one credential goes, on the second
  target, only to a caller whose own read of that target's secret passed;
* the fingerprint and the probe; the registration shape;
* no password and no session cookie in a result or a stored trace;
* the wire helpers are tested in ``test_connectors_freeipa_rpc.py``.

Fixture values are made up; no real host, user or id appears here.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock
from urllib.parse import urlencode
from uuid import UUID

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

from meho_backplane.auth.operator import Operator
from meho_backplane.auth.vault import VaultRoleDeniedError
from meho_backplane.connectors._shared.system_operator import synthesise_system_operator
from meho_backplane.connectors.adapters.http import ResponseTooLargeError
from meho_backplane.connectors.freeipa import (
    FREEIPA_CONNECTOR_ID,
    FREEIPA_IMPL_ID,
    FREEIPA_PRODUCT,
    FREEIPA_TYPED_OPS,
    FREEIPA_TYPED_WHEN_TO_USE_BY_GROUP,
    FreeipaConnector,
    register_freeipa_typed_operations,
)
from meho_backplane.connectors.freeipa.connector import request_headers
from meho_backplane.connectors.freeipa.rpc import (
    API_VERSION,
)
from meho_backplane.connectors.registry import (
    all_connectors_v2,
    clear_registry,
    register_connector_v2,
)
from meho_backplane.connectors.resolver import resolve_connector
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AuditLog,
    DispatchTrace,
    DispatchTraceSpan,
    EndpointDescriptor,
    Tenant,
)
from meho_backplane.flight_recorder.config import reset_flight_recorder_config_cache_for_testing
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._handler_resolve import reset_handler_cache
from meho_backplane.settings import get_settings
from tests._freeipa_fixtures import (
    ALL_ANSWERS,
    BASE_URL,
    FREEIPA_VERSION,
    HOST,
    JSON,
    LOGIN,
    PASSWORD,
    PRINCIPAL,
    SESSION_COOKIE,
    USERNAME,
    Target,
    credentials_loader,
    dispatch_op,
    error_answer,
    fake_ipa,
    login_response,
    make_operator,
    ok_answer,
    register,
    run,
)
from tests._secret_echo_forms import echo_forms


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()
    # A test here turns trace capture on for a tenant id that other files use.
    reset_flight_recorder_config_cache_for_testing()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    reset_dispatcher_caches()
    reset_handler_cache()
    clear_registry()
    register_connector_v2(
        product=FREEIPA_PRODUCT,
        version=FREEIPA_VERSION,
        impl_id=FREEIPA_IMPL_ID,
        cls=FreeipaConnector,
    )
    yield
    reset_dispatcher_caches()
    reset_handler_cache()
    clear_registry()


@pytest.fixture
def _stub_embedding(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    monkeypatch.setattr(
        "meho_backplane.operations.typed_register.encode_endpoint_text",
        AsyncMock(return_value=[0.1] * 384),
    )
    monkeypatch.setattr(
        "meho_backplane.operations._search.get_embedding_service",
        lambda: service,
    )
    return service


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    async with get_sessionmaker()() as s:
        yield s


def _rendered(result: Any) -> str:
    return (result.error or "") + json.dumps(result.extras, default=str)


# ---------------------------------------------------------------------------
# Login and session
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_about_logs_in_and_sends_cookie_referer_and_api_version(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register()
    result, calls, login = await run("freeipa.about", {})

    assert result.status == "ok", result.error
    assert login.call_count == 1
    login_request = login.calls[0].request
    assert login_request.headers["referer"] == f"https://{HOST}/ipa"
    assert login_request.headers["accept"] == "text/plain"
    assert login_request.headers["content-type"] == "application/x-www-form-urlencoded"
    assert login_request.content.decode() == urlencode({"user": USERNAME, "password": PASSWORD})

    assert len(calls) == 1
    assert calls[0]["body"] == {
        "method": "ping",
        "params": [[], {"version": API_VERSION}],
        "id": 0,
    }
    headers = calls[0]["headers"]
    assert headers["cookie"] == f"ipa_session={SESSION_COOKIE}"
    assert headers["referer"] == f"https://{HOST}/ipa"
    assert result.result == {
        "server_version": "4.13.4",
        "api_version": "2.257",
        "connector_api_version": API_VERSION,
        "principal": PRINCIPAL,
    }


@pytest.mark.asyncio
async def test_referer_names_the_tls_server_name(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register()
    target = Target(tls_server_name="ipa01.example.test")
    calls: list[dict[str, Any]] = []
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        login = mock.post(LOGIN).mock(return_value=login_response())
        mock.post(JSON).mock(side_effect=fake_ipa(ALL_ANSWERS, calls))
        result = await dispatch_op("freeipa.about", {}, target)

    assert result.status == "ok", result.error
    assert login.calls[0].request.headers["referer"] == "https://ipa01.example.test/ipa"
    assert calls[0]["headers"]["referer"] == "https://ipa01.example.test/ipa"


@pytest.mark.asyncio
async def test_host_header_names_the_tls_server_name_when_host_is_an_address(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register()
    target = Target(tls_server_name="ipa01.example.test")
    target.host = "10.0.0.10"
    calls: list[dict[str, Any]] = []
    async with respx.mock(base_url="https://10.0.0.10", assert_all_called=False) as mock:
        login = mock.post(LOGIN).mock(return_value=login_response())
        mock.post(JSON).mock(side_effect=fake_ipa(ALL_ANSWERS, calls))
        result = await dispatch_op("freeipa.about", {}, target)

    assert result.status == "ok", result.error
    login_request = login.calls[0].request
    assert login_request.url.host == "10.0.0.10"
    assert login_request.headers["host"] == "ipa01.example.test"
    assert len(calls) == 1
    assert calls[0]["url_host"] == "10.0.0.10"
    assert calls[0]["headers"]["host"] == "ipa01.example.test"


def _two_names_on_one_address() -> tuple[Target, Target]:
    """Two targets of one credential and one address, each with its own server name."""
    first = Target(tls_server_name="ipa01.example.test")
    second = Target(tls_server_name="ipa02.example.test")
    first.host = second.host = "10.0.0.10"
    return first, second


@pytest.mark.asyncio
async def test_two_server_names_share_one_login_and_send_their_own_host_and_referer(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register()
    first, second = _two_names_on_one_address()
    calls: list[dict[str, Any]] = []
    async with respx.mock(base_url="https://10.0.0.10", assert_all_called=False) as mock:
        login = mock.post(LOGIN).mock(return_value=login_response("MagBearerToken=one"))
        mock.post(JSON).mock(side_effect=fake_ipa(ALL_ANSWERS, calls))
        assert (await dispatch_op("freeipa.about", {}, first)).status == "ok"
        assert (await dispatch_op("freeipa.about", {}, second)).status == "ok"

    assert login.call_count == 1
    assert login.calls[0].request.headers["host"] == "ipa01.example.test"
    assert [(c["headers"]["host"], c["headers"]["referer"]) for c in calls] == [
        ("ipa01.example.test", "https://ipa01.example.test/ipa"),
        ("ipa02.example.test", "https://ipa02.example.test/ipa"),
    ]
    assert all("MagBearerToken=one" in c["headers"]["cookie"] for c in calls)


@pytest.mark.asyncio
async def test_a_target_with_a_server_name_keeps_its_session(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register()
    target, _ = _two_names_on_one_address()
    calls: list[dict[str, Any]] = []
    async with respx.mock(base_url="https://10.0.0.10", assert_all_called=False) as mock:
        login = mock.post(LOGIN).mock(return_value=login_response())
        mock.post(JSON).mock(side_effect=fake_ipa(ALL_ANSWERS, calls))
        assert (await dispatch_op("freeipa.user.list", {}, target)).status == "ok"
        assert (await dispatch_op("freeipa.group.list", {}, target)).status == "ok"
    assert login.call_count == 1
    assert [c["headers"]["host"] for c in calls] == ["ipa01.example.test"] * 2


@pytest.mark.asyncio
async def test_a_rejected_session_is_dropped_and_the_next_call_logs_in(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register()
    first, second = _two_names_on_one_address()
    calls: list[dict[str, Any]] = []
    ok = fake_ipa(ALL_ANSWERS, calls)

    def _json(request: httpx.Request) -> httpx.Response:
        if "MagBearerToken=old" in request.headers.get("cookie", "") and len(calls) == 1:
            return httpx.Response(401)
        return ok(request)

    async with respx.mock(base_url="https://10.0.0.10", assert_all_called=False) as mock:
        login = mock.post(LOGIN).mock(
            side_effect=[login_response("MagBearerToken=old"), login_response("MagBearerToken=new")]
        )
        mock.post(JSON).mock(side_effect=_json)
        assert (await dispatch_op("freeipa.about", {}, first)).status == "ok"
        assert (await dispatch_op("freeipa.about", {}, second)).status == "ok"
        assert (await dispatch_op("freeipa.about", {}, first)).status == "ok"

    assert login.call_count == 2
    assert [c.request.headers["host"] for c in login.calls] == [
        "ipa01.example.test",
        "ipa02.example.test",
    ]
    assert [(c["headers"]["host"], c["headers"]["cookie"]) for c in calls] == [
        ("ipa01.example.test", "ipa_session=MagBearerToken=old"),
        ("ipa02.example.test", "ipa_session=MagBearerToken=new"),
        ("ipa01.example.test", "ipa_session=MagBearerToken=new"),
    ]


@pytest.mark.asyncio
async def test_host_header_is_the_host_without_tls_server_name(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register()
    result, calls, login = await run("freeipa.about", {})

    assert result.status == "ok", result.error
    assert login.calls[0].request.headers["host"] == HOST
    assert calls[0]["url_host"] == HOST
    assert calls[0]["headers"]["host"] == HOST
    assert request_headers(Target()) == {"Referer": f"https://{HOST}/ipa"}


@pytest.mark.asyncio
async def test_second_call_reuses_the_session(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register()
    target = Target()
    calls: list[dict[str, Any]] = []
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        login = mock.post(LOGIN).mock(return_value=login_response())
        mock.post(JSON).mock(side_effect=fake_ipa(ALL_ANSWERS, calls))
        first = await dispatch_op("freeipa.user.list", {}, target)
        second = await dispatch_op("freeipa.group.list", {}, target)
    assert first.status == second.status == "ok"
    assert login.call_count == 1


@pytest.mark.asyncio
async def test_401_on_a_call_logs_in_again_for_that_credential_only(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register()
    first, second = Target(), Target(secret_ref="targets/op-reads/freeipa-second")
    calls: list[dict[str, Any]] = []
    rejected = {"done": False}
    ok = fake_ipa(ALL_ANSWERS, calls)

    def _json(request: httpx.Request) -> httpx.Response:
        if "MagBearerToken=old" in request.headers.get("cookie", "") and not rejected["done"]:
            rejected["done"] = True
            return httpx.Response(401)
        return ok(request)

    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        login = mock.post(LOGIN).mock(
            side_effect=[
                login_response("MagBearerToken=other"),
                login_response("MagBearerToken=old"),
                login_response("MagBearerToken=new"),
            ]
        )
        mock.post(JSON).mock(side_effect=_json)
        assert (await dispatch_op("freeipa.about", {}, second)).status == "ok"
        result = await dispatch_op("freeipa.about", {}, first)
        again = await dispatch_op("freeipa.about", {}, second)

    assert result.status == "ok", result.error
    assert again.status == "ok"
    assert login.call_count == 3
    cookies = [c["headers"]["cookie"] for c in calls]
    assert any("MagBearerToken=new" in c for c in cookies)
    assert "MagBearerToken=other" in cookies[-1]


@pytest.mark.asyncio
async def test_system_operator_never_uses_a_cached_session() -> None:
    connector = FreeipaConnector(credentials_loader=credentials_loader)
    target = Target()
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        login = mock.post(LOGIN).mock(return_value=login_response())
        await connector.auth_headers(target, make_operator())
        await connector.auth_headers(target, make_operator())
        await connector.auth_headers(target, synthesise_system_operator())
    assert login.call_count == 2
    await connector.aclose()


@pytest.mark.asyncio
async def test_shared_session_on_another_target_needs_a_read_of_that_target() -> None:
    """Two targets of one credential share a session; each target's own read decides."""
    first, second = Target(), Target()
    reads: list[object] = []

    async def _loader(target: object, operator: Operator) -> dict[str, str]:
        reads.append(target)
        if target is second and operator.sub == "op-reads-freeipa":
            raise VaultRoleDeniedError("read refused")
        return {"username": USERNAME, "password": PASSWORD}

    connector = FreeipaConnector(credentials_loader=_loader)
    other = make_operator().model_copy(update={"sub": "second-operator"})
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        login = mock.post(LOGIN).mock(return_value=login_response())
        await connector.auth_headers(first, make_operator())
        with pytest.raises(VaultRoleDeniedError):
            await connector.auth_headers(second, make_operator())
        await connector.auth_headers(second, other)
        await connector.auth_headers(second, other)

    # One login for the shared credential; one read per caller and target.
    assert login.call_count == 1
    assert reads == [first, second, second]
    await connector.aclose()


@pytest.mark.asyncio
async def test_a_hanging_login_does_not_hold_up_another_credential() -> None:
    release = asyncio.Event()
    slow = Target(secret_ref="targets/op-reads/freeipa-slow")
    fast = Target()

    async def _loader(target: object, _operator: object) -> dict[str, str]:
        if target is slow:
            await release.wait()
        return {"username": USERNAME, "password": PASSWORD}

    connector = FreeipaConnector(credentials_loader=_loader)
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        login = mock.post(LOGIN).mock(return_value=login_response())
        await connector.auth_headers(fast, make_operator())
        hanging = asyncio.create_task(connector.auth_headers(slow, make_operator()))
        await asyncio.sleep(0)
        headers = await asyncio.wait_for(connector.auth_headers(fast, make_operator()), 1)
        assert headers["Cookie"] == f"ipa_session={SESSION_COOKIE}"
        assert not hanging.done()
        release.set()
        assert (await hanging)["Cookie"] == f"ipa_session={SESSION_COOKIE}"
    assert login.call_count == 2
    await connector.aclose()


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_refused_login_names_freeipa_reason(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register()
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        mock.post(LOGIN).respond(401, headers={"X-IPA-Rejection-Reason": "password-expired"})
        json_route = mock.post(JSON).mock(return_value=ok_answer({}))
        result = await dispatch_op("freeipa.about", {})

    assert result.status == "error"
    assert json_route.call_count == 0
    rendered = _rendered(result)
    assert "401" in rendered
    assert "password-expired" in rendered
    assert PASSWORD not in rendered


_PASSWORD_ECHOES = echo_forms(PASSWORD)


def _rejected(reason: str) -> list[tuple[bytes, bytes]]:
    """A rejection header as raw bytes, so a non-ASCII letter can be in it."""
    return [(b"X-IPA-Rejection-Reason", reason.encode())]


@pytest.mark.asyncio
@pytest.mark.parametrize("echo", list(_PASSWORD_ECHOES), ids=list(_PASSWORD_ECHOES))
async def test_refused_login_drops_a_reason_that_repeats_the_password(
    _stub_embedding: AsyncMock, session: AsyncSession, echo: str
) -> None:
    await register()
    with capture_logs() as logs:
        async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
            mock.post(LOGIN).respond(
                401, headers=_rejected(f"bad password {_PASSWORD_ECHOES[echo]}")
            )
            result = await dispatch_op("freeipa.about", {})

    assert result.status == "error"
    rendered = _rendered(result)
    assert "401" in rendered
    audit = json.dumps(
        [
            {column.name: getattr(row, column.name) for column in AuditLog.__table__.columns}
            for row in (await session.execute(select(AuditLog))).scalars()
        ],
        default=str,
    )
    spans = json.dumps(
        [
            {column.name: getattr(row, column.name) for column in table.__table__.columns}
            for table in (DispatchTrace, DispatchTraceSpan)
            for row in (await session.execute(select(table))).scalars()
        ],
        default=str,
    )
    for text in (rendered, audit, spans, json.dumps(logs, default=str)):
        assert "bad password" not in text
        assert all(form not in text for form in _PASSWORD_ECHOES.values())


@pytest.mark.asyncio
async def test_refused_login_drops_a_password_cut_at_the_length_limit() -> None:
    """A password that starts right before the 200-character cut is dropped, not half kept."""
    connector = FreeipaConnector(credentials_loader=credentials_loader)
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        mock.post(LOGIN).respond(401, headers=_rejected("x" * 190 + PASSWORD))
        with pytest.raises(RuntimeError) as excinfo:
            await connector.auth_headers(Target(), make_operator())
    await connector.aclose()
    assert "401" in str(excinfo.value)
    assert "xxxx" not in str(excinfo.value)
    assert PASSWORD[:10] not in str(excinfo.value)


@pytest.mark.asyncio
async def test_login_answer_over_the_byte_cap_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A login answer larger than the response byte cap is not read."""
    monkeypatch.setattr("meho_backplane.connectors.adapters.http._MAX_RESPONSE_BYTES", 64)
    connector = FreeipaConnector(credentials_loader=credentials_loader)
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        mock.post(LOGIN).respond(200, text="x" * 500)
        with pytest.raises(ResponseTooLargeError):
            await connector.auth_headers(Target(), make_operator())
    await connector.aclose()


@pytest.mark.asyncio
async def test_refused_login_cuts_a_long_reason() -> None:
    connector = FreeipaConnector(credentials_loader=credentials_loader)
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        mock.post(LOGIN).respond(401, headers={"X-IPA-Rejection-Reason": "x" * 5000})
        with pytest.raises(RuntimeError) as excinfo:
            await connector.auth_headers(Target(), make_operator())
    assert "x" * 200 in str(excinfo.value)
    assert "x" * 201 not in str(excinfo.value)
    await connector.aclose()


@pytest.mark.asyncio
async def test_refused_login_checks_the_password_of_each_tenant() -> None:
    """Two tenants, two passwords: each reason is checked against its own password."""
    other_tenant = UUID("00000000-0000-0000-0000-0000000000e1")
    other_password = "made-up-other-tenant-ipa-password"

    async def _per_tenant(target: Any, _operator: Operator) -> dict[str, str]:
        if target.tenant_id == other_tenant:
            return {"username": USERNAME, "password": other_password}
        return {"username": USERNAME, "password": PASSWORD}

    first, second = Target(), Target()
    second.tenant_id = other_tenant
    connector = FreeipaConnector(credentials_loader=_per_tenant)
    messages = []
    for target, reason in ((first, f"bad {PASSWORD}"), (second, f"bad {other_password}")):
        async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
            mock.post(LOGIN).respond(401, headers=_rejected(reason))
            with pytest.raises(RuntimeError) as excinfo:
                await connector.auth_headers(target, make_operator())
        messages.append(str(excinfo.value))
    await connector.aclose()
    assert all("401" in message and "bad" not in message for message in messages)
    assert PASSWORD not in messages[0]
    assert other_password not in messages[1]


@pytest.mark.asyncio
async def test_400_names_the_referer_rule(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register()
    result, _, _ = await run("freeipa.about", {}, {"ping": httpx.Response(400, text="denied")})
    assert result.status == "error"
    rendered = _rendered(result)
    assert "400" in rendered
    assert "tls_server_name" in rendered


@pytest.mark.asyncio
async def test_400_on_login_names_the_referer_rule() -> None:
    connector = FreeipaConnector(credentials_loader=credentials_loader)
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        mock.post(LOGIN).respond(400, text="denied")
        with pytest.raises(RuntimeError, match="tls_server_name"):
            await connector.auth_headers(Target(), make_operator())
    await connector.aclose()


@pytest.mark.asyncio
async def test_command_error_reaches_the_answer(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register()
    missing = error_answer("NotFound", 4001, "web99.example.test: host not found")
    params = {"fqdn": "web99.example.test"}
    result, _, _ = await run("freeipa.host.show", params, {"host_show": missing})
    assert result.status == "error"
    rendered = _rendered(result)
    assert "host_show" in rendered
    assert "NotFound" in rendered
    assert "host not found" in rendered


@pytest.mark.asyncio
async def test_http_error_reaches_the_answer(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register()
    result, _, _ = await run("freeipa.user.list", {}, {"user_find": httpx.Response(503)})
    assert result.status == "error"
    assert "503" in _rendered(result)


@pytest.mark.asyncio
async def test_login_without_a_cookie_fails() -> None:
    connector = FreeipaConnector(credentials_loader=credentials_loader)
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        mock.post(LOGIN).respond(200, text="")
        with pytest.raises(RuntimeError, match="without a session cookie"):
            await connector.auth_headers(Target(), make_operator())
    await connector.aclose()


@pytest.mark.asyncio
async def test_auth_headers_rejects_other_auth_models() -> None:
    connector = FreeipaConnector(credentials_loader=credentials_loader)
    target = Target()
    target.auth_model = "per_user"
    with pytest.raises(NotImplementedError, match="per_user"):
        await connector.auth_headers(target, make_operator())


# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------


async def _enable_trace_capture(session: AsyncSession) -> None:
    session.add(
        Tenant(
            id=make_operator().tenant_id,
            slug="freeipa-reads",
            name="freeipa-reads",
            flight_recorder_enabled=True,
        )
    )
    await session.commit()
    reset_flight_recorder_config_cache_for_testing()


async def _vendor_call_spans(audit_id: UUID) -> list[DispatchTraceSpan]:
    async with get_sessionmaker()() as s:
        trace = (
            await s.execute(select(DispatchTrace).where(DispatchTrace.audit_id == audit_id))
        ).scalar_one()
        spans = (
            await s.execute(
                select(DispatchTraceSpan)
                .where(DispatchTraceSpan.trace_id == trace.id)
                .order_by(DispatchTraceSpan.seq.asc())
            )
        ).scalars()
        return [span for span in spans if span.span_kind == "vendor_call"]


@pytest.mark.asyncio
async def test_result_and_trace_hold_no_password_or_session_cookie(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register()
    await _enable_trace_capture(session)
    result, calls, _ = await run("freeipa.user.list", {"text": "jdoe"})

    assert result.status == "ok", result.error
    assert result.audit_id is not None
    spans = await _vendor_call_spans(result.audit_id)
    assert len(spans) == len(calls) == 1
    rendered = json.dumps([f"{span.name}|{span.attributes}" for span in spans], default=str)
    rendered += json.dumps(result.result) + json.dumps(result.extras, default=str)
    assert PASSWORD not in rendered
    assert "made-up-session" not in rendered
    assert "login_password" not in rendered


# ---------------------------------------------------------------------------
# Fingerprint and probe
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fingerprint_reports_version_api_version_and_principal() -> None:
    connector = FreeipaConnector(credentials_loader=credentials_loader)
    calls: list[dict[str, Any]] = []
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        mock.post(LOGIN).mock(return_value=login_response())
        mock.post(JSON).mock(side_effect=fake_ipa(ALL_ANSWERS, calls))
        fp = await connector.fingerprint(Target(), make_operator())
    assert (fp.vendor, fp.product, fp.version, fp.reachable) == (
        "freeipa",
        "freeipa",
        "4.13.4",
        True,
    )
    assert fp.extras == {"api_version": "2.257", "principal": PRINCIPAL}
    await connector.aclose()


@pytest.mark.asyncio
async def test_fingerprint_and_probe_report_an_unreachable_target() -> None:
    connector = FreeipaConnector(credentials_loader=credentials_loader)
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        mock.post(LOGIN).respond(401, headers={"X-IPA-Rejection-Reason": "invalid-password"})
        fp = await connector.fingerprint(Target(), make_operator())
        probe = await connector.probe(Target())
    assert fp.reachable is False
    assert fp.reason == "auth_failed"
    assert fp.extras["error"] == "ConnectorAuthError: auth_failed"
    assert probe.ok is False
    await connector.aclose()


@pytest.mark.asyncio
async def test_401_in_the_fingerprint_drops_the_session() -> None:
    connector = FreeipaConnector(credentials_loader=credentials_loader)
    target = Target()
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        login = mock.post(LOGIN).mock(return_value=login_response())
        mock.post(JSON).respond(401)
        first = await connector.fingerprint(target, make_operator())
        second = await connector.fingerprint(target, make_operator())
    assert first.reachable is False and second.reachable is False
    assert login.call_count == 2
    await connector.aclose()


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_registered_ops_are_typed_and_documented_and_writes_need_approval(
    _stub_embedding: AsyncMock, session: AsyncSession
) -> None:
    await register_freeipa_typed_operations()
    rows = (
        (
            await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.product == FREEIPA_PRODUCT,
                    EndpointDescriptor.impl_id == FREEIPA_IMPL_ID,
                )
            )
        )
        .scalars()
        .all()
    )
    assert {r.op_id for r in rows} == {op.op_id for op in FREEIPA_TYPED_OPS}
    assert len(rows) == 43
    for row in rows:
        assert row.source_kind == "typed"
        assert row.handler_ref is not None
        assert row.parameter_schema["additionalProperties"] is False
        assert row.parameter_schema["examples"]
        assert {"when_to_call", "output_shape", "next_step"} <= set(row.llm_instructions)
        if row.safety_level == "safe":
            assert row.requires_approval is False
            assert "read-only" in row.tags
        else:
            assert row.safety_level in {"caution", "dangerous"}
            assert row.requires_approval is True
            assert "write" in row.tags
            assert "preconditions" in row.llm_instructions
    assert sum(row.safety_level == "safe" for row in rows) == 17


def test_every_op_has_a_group_text_and_names_only_its_own_ops() -> None:
    op_ids = {op.op_id for op in FREEIPA_TYPED_OPS}
    assert {op.group_key for op in FREEIPA_TYPED_OPS} == set(FREEIPA_TYPED_WHEN_TO_USE_BY_GROUP)
    texts = [*FREEIPA_TYPED_WHEN_TO_USE_BY_GROUP.values()]
    for op in FREEIPA_TYPED_OPS:
        texts.extend(str(value) for value in (op.llm_instructions or {}).values())
    named = {word.strip(".,;:()'") for text in texts for word in text.split()}
    assert {word for word in named if word.startswith("freeipa.")} <= op_ids


def test_package_registers_versioned_connector_and_wildcard() -> None:
    clear_registry()
    register_connector_v2(
        product=FREEIPA_PRODUCT,
        version=FREEIPA_VERSION,
        impl_id=FREEIPA_IMPL_ID,
        cls=FreeipaConnector,
    )
    register_connector_v2(product=FREEIPA_PRODUCT, version="", impl_id="", cls=FreeipaConnector)
    registry = all_connectors_v2()
    assert registry[(FREEIPA_PRODUCT, FREEIPA_VERSION, FREEIPA_IMPL_ID)] is FreeipaConnector
    assert registry[(FREEIPA_PRODUCT, "", "")] is FreeipaConnector
    assert FREEIPA_CONNECTOR_ID == "freeipa-jsonrpc-4.x"


@pytest.mark.parametrize("version", ["4.9.8", "4.10.2", "4.12.2", "4.13.4"])
def test_each_covered_version_resolves_to_the_connector(version: str) -> None:
    assert resolve_connector(Target(version=version)) is FreeipaConnector
