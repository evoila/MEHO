# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Push messages about requests that wait for approval (web_push/send.py).

A fake push service (an ``httpx.MockTransport``) takes every message. The
tests hold the browsers' private keys, so they decrypt each message and read
what the browser would show.

* A new request goes to the people who may approve it, in its tenant only.
* A decision sends a follow-up with the same tag.
* A push service that answers 404 or 410 removes the subscription; a
  failed delete does not stop the other sends.
* A person gets at most one message per window, then one summary.
* The message holds no operation, parameter or target.
* The message goes out only after the audit row committed; a failed commit
  sends nothing.
* The encryption matches the example of RFC 8291, and the signed token
  matches RFC 8292.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from structlog.testing import capture_logs

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.connectors.targets.ops import TARGETS_REGISTER_OP_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    ApprovalRequestStatus,
    AuditLog,
    Tenant,
)
from meho_backplane.operations import approval_queue, reset_dispatcher_caches
from meho_backplane.operations._preview import _PREVIEW_BUILDERS, register_preview_builder
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from meho_backplane.settings import get_settings
from meho_backplane.web_push import send as send_module
from meho_backplane.web_push.encryption import encrypt, vapid_authorization
from meho_backplane.web_push.keys import (
    b64url_decode,
    b64url_encode,
    new_private_key,
    public_key_for,
    reset_key_cache_for_testing,
)
from meho_backplane.web_push.models import PushSubscription
from meho_backplane.web_push.recipients import login_facts_for
from meho_backplane.web_push.store import refresh_at_sign_in
from tests.test_destructive_preview_binding import (
    _CONNECTOR_ID,
    _OP_ID,
    _PARAMS,
    _TENANT,
    _blast_radius_builder,
    _insert_destructive_descriptor,
    _register_recording_connector,
    _seed_target,
)

_OTHER_TENANT = uuid.UUID("99999999-9999-9999-9999-999999999999")
_PRIVATE_KEY = new_private_key()
_TENANT_NAME = "Tenant push-test"


# ---------------------------------------------------------------------------
# Fixtures: settings, a fake push service, browsers with known keys
# ---------------------------------------------------------------------------


@dataclass
class _Browser:
    endpoint: str
    private_key: ec.EllipticCurvePrivateKey
    auth: bytes

    @property
    def p256dh(self) -> str:
        point = self.private_key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        return b64url_encode(point)


def _browser(name: str, host: str = "fcm.googleapis.com") -> _Browser:
    return _Browser(
        endpoint=f"https://{host}/fcm/send/{name}",
        private_key=ec.generate_private_key(ec.SECP256R1()),
        auth=os.urandom(16),
    )


def _decrypt(body: bytes, browser: _Browser) -> dict[str, Any]:
    """Read a message as the browser does (RFC 8291 section 3, receiver side)."""
    salt, key_len = body[:16], body[20]
    as_public = body[21 : 21 + key_len]
    ciphertext = body[21 + key_len :]
    server_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), as_public)
    ecdh = browser.private_key.exchange(ec.ECDH(), server_key)
    ua_public = b64url_decode(browser.p256dh)

    def mac(key: bytes, data: bytes) -> bytes:
        return hmac.new(key, data, hashlib.sha256).digest()

    ikm = mac(mac(browser.auth, ecdh), b"WebPush: info\x00" + ua_public + as_public + b"\x01")
    prk = mac(salt, ikm)
    cek = mac(prk, b"Content-Encoding: aes128gcm\x00\x01")[:16]
    nonce = mac(prk, b"Content-Encoding: nonce\x00\x01")[:12]
    plain = AESGCM(cek).decrypt(nonce, ciphertext, None)
    assert plain.endswith(b"\x02")
    data = json.loads(plain[:-1])
    assert isinstance(data, dict)
    return data


class _FakePushService:
    """Takes every message; answers with a status per endpoint (201 by default)."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.status: dict[str, int] = {}
        self.fail = False
        self.on_request: Any = None

    async def handle(self, request: httpx.Request) -> httpx.Response:
        if self.on_request is not None:
            await self.on_request(request)
        if self.fail:
            raise httpx.ConnectError("push service down", request=request)
        self.requests.append(request)
        return httpx.Response(self.status.get(str(request.url), 201))

    def to(self, browser: _Browser) -> list[dict[str, Any]]:
        return [
            _decrypt(r.content, browser) for r in self.requests if str(r.url) == browser.endpoint
        ]


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", "https://meho.test")
    monkeypatch.setenv("WEB_PUSH_ENABLED", "true")
    monkeypatch.setenv("WEB_PUSH_VAPID_PRIVATE_KEY", _PRIVATE_KEY)
    get_settings.cache_clear()
    reset_key_cache_for_testing()
    send_module.reset_for_testing()
    builders = dict(_PREVIEW_BUILDERS)
    reset_dispatcher_caches()
    clear_registry()
    yield
    send_module.set_transport_for_testing(None)
    send_module.reset_for_testing()
    get_settings.cache_clear()
    reset_key_cache_for_testing()
    reset_dispatcher_caches()
    clear_registry()
    _PREVIEW_BUILDERS.clear()
    _PREVIEW_BUILDERS.update(builders)


@pytest.fixture
async def push_service() -> AsyncIterator[_FakePushService]:
    service = _FakePushService()
    send_module.set_transport_for_testing(httpx.MockTransport(service.handle))
    async with get_sessionmaker()() as s, s.begin():
        s.add(Tenant(id=_TENANT, slug="push-test", name=_TENANT_NAME))
        s.add(Tenant(id=_OTHER_TENANT, slug="push-other", name="Tenant push-other"))
    yield service
    await send_module.wait_for_sends_for_testing()


class _WindowClock:
    """The clock of the rate limit, set by the test (``window_clock``).

    The rate limit reads ``time.monotonic`` and the summary waits with
    ``asyncio.sleep``. Here the time stands still, and the summary's wait
    ends only when the test calls :meth:`end_window`. So a burst falls into
    one window on a slow machine as on a fast one.
    """

    def __init__(self) -> None:
        self.now = 0.0
        self.waited: list[float] = []
        self._ended = asyncio.Event()

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, delay: float) -> None:
        await self._ended.wait()
        self.waited.append(delay)
        self.now += delay

    async def end_window(self) -> None:
        """Let every step of the burst be handled, then end the window."""
        while steps := [
            task
            for task in send_module._TASKS
            if not task.done() and task.get_name() != "web-push-summary"
        ]:
            await asyncio.wait(steps)
        self._ended.set()


class _AsyncioWithClock:
    """The ``asyncio`` module for send.py, with the sleep of the clock."""

    def __init__(self, clock: _WindowClock) -> None:
        self.sleep = clock.sleep

    def __getattr__(self, name: str) -> Any:
        return getattr(asyncio, name)


@pytest.fixture
def window_clock(monkeypatch: pytest.MonkeyPatch) -> _WindowClock:
    clock = _WindowClock()
    monkeypatch.setattr(send_module, "time", clock)
    monkeypatch.setattr(send_module, "asyncio", _AsyncioWithClock(clock))
    return clock


#: The login facts a subscription keeps, by the kind of person.
_LOGINS: dict[str, dict[str, Any]] = {
    "admin": {"tenant_role": "tenant_admin"},
    # A person of MEHO-SA-Operators: an Operator, no stored flags.
    "sa": {"tenant_role": "operator"},
    # A login with the approver claim of a customer role.
    "approver": {"tenant_role": "read_only", "approver": True},
    "operator": {"tenant_role": "operator"},
    "read_only": {"tenant_role": "read_only"},
}


async def _subscribe(
    browser: _Browser,
    *,
    sub: str,
    login: str,
    tenant_id: uuid.UUID = _TENANT,
    read_at: datetime | None = None,
) -> uuid.UUID:
    row = PushSubscription(
        operator_sub=sub,
        tenant_id=tenant_id,
        endpoint=browser.endpoint,
        p256dh=browser.p256dh,
        auth=b64url_encode(browser.auth),
        created_at=datetime.now(UTC),
        facts_read_at=read_at or datetime.now(UTC),
        **_LOGINS[login],
    )
    async with get_sessionmaker()() as s, s.begin():
        s.add(row)
    return row.id


def _request(
    *,
    requester: str = "op-requester",
    level: str = "caution",
    params: dict[str, Any] | None = None,
    status: str = ApprovalRequestStatus.PENDING.value,
    op_id: str = "POST:/vms/{vm}/power",
    tenant_id: uuid.UUID = _TENANT,
    rights_change: bool | None = None,
) -> ApprovalRequest:
    return ApprovalRequest(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        run_id=None,
        principal_sub=requester,
        op_id=op_id,
        connector_id="gh-rest-3",
        target_id=None,
        params_hash="0" * 64,
        params=params or {"vm": "vm-made-up-name"},
        proposed_effect={"op_id": op_id, "safety_level": level, "registered_level": level},
        status=status,
        rights_change=rights_change,
    )


async def _step(request: ApprovalRequest, decision: str = "pending") -> None:
    await approval_queue.record_approval_step_event(
        tenant_id=request.tenant_id, request=request, decision=decision, audit_id=uuid.uuid4()
    )
    await send_module.wait_for_sends_for_testing()


def _utc(value: datetime | None) -> datetime | None:
    """SQLite gives a time back without its zone; the stored times are UTC."""
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=UTC)


async def _rows() -> list[PushSubscription]:
    async with get_sessionmaker()() as s:
        return list((await s.execute(select(PushSubscription))).scalars())


# ---------------------------------------------------------------------------
# Who gets a message
# ---------------------------------------------------------------------------


async def test_a_new_request_goes_to_the_people_who_may_approve_it(
    push_service: _FakePushService,
) -> None:
    admin, operator, reader, elsewhere = (
        _browser("admin"),
        _browser("operator", host="web.push.apple.com"),
        _browser("reader"),
        _browser("elsewhere"),
    )
    await _subscribe(admin, sub="admin", login="admin")
    await _subscribe(operator, sub="operator", login="operator")
    await _subscribe(reader, sub="reader", login="read_only")
    await _subscribe(elsewhere, sub="admin-b", login="admin", tenant_id=_OTHER_TENANT)

    request = _request(level="caution")
    await _step(request)

    assert [m["title"] for m in push_service.to(admin)] == ["An approval waits"]
    assert [m["title"] for m in push_service.to(operator)] == ["An approval waits"]
    assert push_service.to(reader) == []
    assert push_service.to(elsewhere) == []
    message = push_service.to(admin)[0]
    assert message == {
        "title": "An approval waits",
        "body": f"Tenant {_TENANT_NAME}. Request {request.id}.",
        "tag": f"approval-{request.id}",
        "url": "/ui/approvals",
    }


async def test_a_high_risk_request_goes_only_to_admins(
    push_service: _FakePushService,
) -> None:
    admin, approver = _browser("admin"), _browser("approver")
    await _subscribe(admin, sub="admin", login="admin")
    await _subscribe(approver, sub="approver", login="approver")

    for level in ("dangerous", "destructive"):
        send_module.reset_for_testing()
        await _step(_request(level=level))

    assert len(push_service.to(admin)) == 2
    assert push_service.to(approver) == []


async def test_nothing_is_sent_with_the_setting_off(
    push_service: _FakePushService, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _subscribe(_browser("admin"), sub="admin", login="admin")
    monkeypatch.setenv("WEB_PUSH_ENABLED", "false")
    get_settings.cache_clear()
    reset_key_cache_for_testing()

    await _step(_request())

    assert push_service.requests == []


async def test_an_admin_only_operation_reaches_only_tenant_admins(
    push_service: _FakePushService,
) -> None:
    """``targets.register`` needs the ``tenant_admin`` role from the approver."""
    admin, approver, sa_operator = _browser("admin"), _browser("approver"), _browser("sa")
    await _subscribe(admin, sub="admin", login="admin")
    await _subscribe(approver, sub="approver", login="approver")
    await _subscribe(sa_operator, sub="sa-op", login="sa")

    await _step(_request(op_id=TARGETS_REGISTER_OP_ID, level="caution"))

    assert [m["title"] for m in push_service.to(admin)] == ["An approval waits"]
    assert push_service.to(approver) == []
    assert push_service.to(sa_operator) == []


async def test_a_rights_change_reaches_only_the_admins(
    push_service: _FakePushService,
) -> None:
    """The admin who asked may approve it in the web console, so they get the message too."""
    requester, other_admin, sa_operator = _browser("me"), _browser("other"), _browser("sa")
    await _subscribe(requester, sub="admin", login="admin")
    await _subscribe(other_admin, sub="admin-2", login="admin")
    await _subscribe(sa_operator, sub="sa-op", login="sa")

    await _step(_request(requester="admin", rights_change=True))

    assert [m["title"] for m in push_service.to(requester)] == ["An approval waits"]
    assert [m["title"] for m in push_service.to(other_admin)] == ["An approval waits"]
    assert push_service.to(sa_operator) == []


@pytest.mark.parametrize(
    ("days", "sent"), [(6, True), (8, False)], ids=["read-6-days-ago", "read-8-days-ago"]
)
async def test_a_row_with_old_login_facts_gets_nothing(
    push_service: _FakePushService, days: int, sent: bool
) -> None:
    admin = _browser("admin")
    read_at = datetime.now(UTC) - timedelta(days=days)
    await _subscribe(admin, sub="admin", login="admin", read_at=read_at)

    await _step(_request())

    assert len(push_service.to(admin)) == (1 if sent else 0)


# ---------------------------------------------------------------------------
# Decisions, gone browsers, the rate limit
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("decision", "title"),
    [
        ("approved", "Approval approved"),
        ("rejected", "Approval rejected"),
        ("expired", "Approval expired"),
        ("withdrawn", "Approval withdrawn"),
    ],
)
async def test_a_decision_replaces_the_waiting_message(
    push_service: _FakePushService, decision: str, title: str
) -> None:
    admin = _browser("admin")
    await _subscribe(admin, sub="admin", login="admin")
    request = _request()

    # No rate-limit reset in between: a decision right after the first
    # message must still go out, with the same tag.
    await _step(request)
    request.status = decision
    await _step(request, decision)

    first, second = push_service.to(admin)
    assert first["title"] == "An approval waits"
    assert second["title"] == title
    assert second["tag"] == first["tag"] == f"approval-{request.id}"
    # The push service replaces an undelivered first message too.
    topics = {r.headers["topic"] for r in push_service.requests}
    assert topics == {request.id.hex}


@pytest.mark.parametrize("status", [404, 410])
async def test_a_gone_browser_is_removed(push_service: _FakePushService, status: int) -> None:
    gone, alive = _browser("gone"), _browser("alive")
    await _subscribe(gone, sub="admin", login="admin")
    await _subscribe(alive, sub="admin-2", login="admin")
    push_service.status[gone.endpoint] = status

    with capture_logs() as logs:
        await _step(_request())

    assert [row.endpoint for row in await _rows()] == [alive.endpoint]
    assert any(entry["event"] == "web_push_subscription_gone" for entry in logs)
    assert gone.endpoint not in repr(logs)


@pytest.mark.parametrize(
    "error",
    [
        OperationalError("DELETE", {}, Exception("database is down")),
        ConnectionRefusedError(111, "Connect call failed"),
        TimeoutError(),
    ],
    ids=["OperationalError", "ConnectionRefusedError", "TimeoutError"],
)
async def test_a_failed_delete_of_a_gone_browser_does_not_stop_the_other_sends(
    push_service: _FakePushService, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    gone, alive, other = _browser("gone"), _browser("alive"), _browser("other")
    await _subscribe(gone, sub="admin", login="admin")
    await _subscribe(alive, sub="admin", login="admin")
    await _subscribe(other, sub="admin-2", login="admin")
    push_service.status[gone.endpoint] = 410

    async def _database_down(*_args: Any, **_kwargs: Any) -> None:
        raise error

    monkeypatch.setattr(send_module, "delete_gone", _database_down)

    with capture_logs() as logs:
        await _step(_request())

    assert [m["title"] for m in push_service.to(alive)] == ["An approval waits"]
    assert [m["title"] for m in push_service.to(other)] == ["An approval waits"]
    failed = [entry for entry in logs if entry["event"] == "web_push_gone_not_removed"]
    assert failed and failed[0]["error"] == type(error).__name__
    assert not any(entry["event"] == "web_push_step_failed" for entry in logs)
    assert gone.endpoint not in repr(logs)
    assert len(await _rows()) == 3


async def test_another_error_keeps_the_browser(push_service: _FakePushService) -> None:
    browser = _browser("busy")
    await _subscribe(browser, sub="admin", login="admin")
    push_service.status[browser.endpoint] = 429

    await _step(_request())

    assert len(await _rows()) == 1


async def test_the_rate_limit_holds_and_ends_with_one_summary(
    push_service: _FakePushService, window_clock: _WindowClock
) -> None:
    admin = _browser("admin")
    await _subscribe(admin, sub="admin", login="admin")

    for _ in range(4):
        await approval_queue.record_approval_step_event(
            tenant_id=_TENANT, request=_request(), decision="pending", audit_id=uuid.uuid4()
        )
    await window_clock.end_window()
    await send_module.wait_for_sends_for_testing()

    titles = [m["title"] for m in push_service.to(admin)]
    assert titles == ["An approval waits", "Approvals changed"]
    summary = push_service.to(admin)[1]
    assert summary["body"] == "3 more approval messages. Open the approvals page."
    assert summary["tag"] == "approval-summary"
    # The summary waited for the whole window of the first message.
    assert window_clock.waited == [send_module.RATE_LIMIT_SECONDS]


async def test_a_burst_of_decisions_gives_one_decision_message(
    push_service: _FakePushService, window_clock: _WindowClock
) -> None:
    admin = _browser("admin")
    await _subscribe(admin, sub="admin", login="admin")
    requests = [_request() for _ in range(5)]

    # No reset in between: 5 new requests, then all 5 expire.
    for request in requests:
        await approval_queue.record_approval_step_event(
            tenant_id=_TENANT, request=request, decision="pending", audit_id=uuid.uuid4()
        )
    for request in requests:
        request.status = "expired"
        await approval_queue.record_approval_step_event(
            tenant_id=_TENANT, request=request, decision="expired", audit_id=uuid.uuid4()
        )
    await window_clock.end_window()
    await send_module.wait_for_sends_for_testing()

    messages = push_service.to(admin)
    assert [m["title"] for m in messages] == [
        "An approval waits",
        "Approval expired",
        "Approvals changed",
    ]
    # Only the request whose first message was shown gets its decision at once.
    # The sends run in parallel, so any of the 5 requests can be the shown one.
    assert messages[0]["tag"] == messages[1]["tag"]
    assert messages[0]["tag"] in {f"approval-{r.id}" for r in requests}
    assert messages[2]["body"] == "8 more approval messages. Open the approvals page."


async def test_a_burst_in_one_tenant_gives_no_summary_in_another(
    push_service: _FakePushService, window_clock: _WindowClock
) -> None:
    """The same person, subscribed in two tenants: each tenant has its own limit."""
    in_a, in_b = _browser("tenant-a"), _browser("tenant-b")
    await _subscribe(in_a, sub="admin", login="admin")
    await _subscribe(in_b, sub="admin", login="admin", tenant_id=_OTHER_TENANT)

    for _ in range(4):
        await approval_queue.record_approval_step_event(
            tenant_id=_TENANT, request=_request(), decision="pending", audit_id=uuid.uuid4()
        )
    await window_clock.end_window()
    await send_module.wait_for_sends_for_testing()

    assert [m["title"] for m in push_service.to(in_a)] == [
        "An approval waits",
        "Approvals changed",
    ]
    assert push_service.to(in_b) == []

    # The burst in tenant A does not hold back a request of tenant B.
    await _step(_request(tenant_id=_OTHER_TENANT))
    assert [m["title"] for m in push_service.to(in_b)] == ["An approval waits"]


async def test_the_decision_arrives_after_a_delayed_waiting_message(
    push_service: _FakePushService, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = _browser("admin")
    await _subscribe(admin, sub="admin", login="admin")
    real_subscriptions_for = send_module.subscriptions_for
    calls = 0

    async def _slow_first(db: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 1:
            await asyncio.sleep(0.2)
        return await real_subscriptions_for(db, **kwargs)

    monkeypatch.setattr(send_module, "subscriptions_for", _slow_first)
    request = _request()

    # The decision starts while the waiting message is still on its way.
    await approval_queue.record_approval_step_event(
        tenant_id=_TENANT, request=request, decision="pending", audit_id=uuid.uuid4()
    )
    request.status = "approved"
    await approval_queue.record_approval_step_event(
        tenant_id=_TENANT, request=request, decision="approved", audit_id=uuid.uuid4()
    )
    await send_module.wait_for_sends_for_testing()

    assert [m["title"] for m in push_service.to(admin)] == [
        "An approval waits",
        "Approval approved",
    ]


async def test_waiting_for_sends_ends_when_a_done_task_is_still_listed() -> None:
    """A done task whose callbacks have not run yet must not make the wait spin."""

    async def _nothing() -> None:
        return None

    loop = asyncio.get_running_loop()
    task = loop.create_task(_nothing())
    await asyncio.wait({task})
    send_module._TASKS.add(task)
    loop.call_soon(send_module._TASKS.discard, task)

    await asyncio.wait_for(send_module.wait_for_sends_for_testing(), timeout=5)


def test_the_remembered_requests_stay_bounded() -> None:
    limit = send_module._RateLimit(30.0)
    ids = [uuid.uuid4() for _ in range(send_module._SHOWN_LIMIT + 1)]
    for request_id in ids:
        limit.remember_shown("admin", request_id)

    assert not limit.take_shown("admin", ids[0])
    assert limit.take_shown("admin", ids[-1])
    assert not limit.take_shown("admin", ids[-1])


@pytest.mark.timeout(10, func_only=True)
async def test_waiting_for_sends_returns_when_a_send_has_just_ended() -> None:
    """A task that ended but is still in the set must not make the wait spin.

    A task leaves the set one loop turn after it ended. The wait helper once
    looped on the set itself, so in that turn it never yielded and never
    returned: a test hung until its time limit, only on a busy machine.
    """

    async def _nothing() -> None:
        return None

    task = send_module._spawn(_nothing(), name="web-push-ended")
    await asyncio.sleep(0)  # the task ends now; its done callback has not run yet
    assert task.done()
    assert task in send_module._TASKS

    await send_module.wait_for_sends_for_testing()


def test_the_default_window_is_thirty_seconds() -> None:
    assert send_module.RATE_LIMIT_SECONDS == 30.0


# ---------------------------------------------------------------------------
# What leaves MEHO
# ---------------------------------------------------------------------------


async def test_the_message_holds_no_request_content(push_service: _FakePushService) -> None:
    admin = _browser("admin")
    await _subscribe(admin, sub="admin", login="admin")
    secret_value = "made-up-password-7f3a"
    request = _request(params={"vm": "vm-made-up-name", "password": secret_value})

    await _step(request)

    (sent,) = push_service.requests
    text = json.dumps(_decrypt(sent.content, admin))
    for value in (secret_value, "vm-made-up-name", "password", request.op_id, "gh-rest-3"):
        assert value not in text
    # The body on the wire is encrypted: not even the tenant name is readable.
    assert _TENANT_NAME.encode() not in sent.content
    assert sent.headers["content-encoding"] == "aes128gcm"


async def test_an_endpoint_off_the_allowlist_gets_nothing(push_service: _FakePushService) -> None:
    inside = _Browser(
        endpoint="https://push.example/inside",
        private_key=ec.generate_private_key(ec.SECP256R1()),
        auth=os.urandom(16),
    )
    await _subscribe(inside, sub="admin", login="admin")

    with capture_logs() as logs:
        await _step(_request())

    assert push_service.requests == []
    assert any(entry["event"] == "web_push_endpoint_refused" for entry in logs)
    assert inside.endpoint not in repr(logs)


async def test_a_failed_send_logs_no_endpoint_and_no_key(push_service: _FakePushService) -> None:
    browser = _browser("down")
    await _subscribe(browser, sub="admin", login="admin")
    push_service.fail = True

    with capture_logs() as logs:
        await _step(_request())

    failed = [entry for entry in logs if entry["event"] == "web_push_send_failed"]
    assert failed and failed[0]["error"] == "ConnectError"
    text = repr(logs)
    for secret in (browser.endpoint, browser.p256dh, b64url_encode(browser.auth), _PRIVATE_KEY):
        assert secret not in text
    assert len(await _rows()) == 1


async def test_the_request_is_signed_with_the_push_key(push_service: _FakePushService) -> None:
    admin = _browser("admin", host="updates.push.services.mozilla.com")
    await _subscribe(admin, sub="admin", login="admin")

    await _step(_request())

    (sent,) = push_service.requests
    scheme, _, params = sent.headers["authorization"].partition(" ")
    assert scheme == "vapid"
    fields = dict(part.strip().split("=", 1) for part in params.split(","))
    assert fields["k"] == public_key_for(_PRIVATE_KEY)
    public = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), b64url_decode(fields["k"])
    )
    claims = jwt.decode(
        fields["t"],
        public,
        algorithms=["ES256"],
        audience="https://updates.push.services.mozilla.com",
    )
    assert claims["sub"] == "https://meho.test"
    assert claims["exp"] - time.time() <= 24 * 60 * 60
    assert sent.headers["ttl"]
    assert sent.headers["urgency"] == "high"


def test_vapid_token_has_no_subject_when_the_address_is_unknown() -> None:
    header = vapid_authorization(
        "https://fcm.googleapis.com/fcm/send/x", private_key=_PRIVATE_KEY, subject=None
    )
    token = header.split("t=", 1)[1].split(",", 1)[0]
    assert "sub" not in jwt.decode(token, options={"verify_signature": False})


def test_vapid_audience_is_the_host_only() -> None:
    header = vapid_authorization(
        "https://user@fcm.googleapis.com:443/fcm/send/abc",
        private_key=_PRIVATE_KEY,
        subject=None,
    )
    token = header.split("t=", 1)[1].split(",", 1)[0]
    claims = jwt.decode(token, options={"verify_signature": False})
    assert claims["aud"] == "https://fcm.googleapis.com"


def test_a_message_larger_than_one_record_is_refused() -> None:
    browser = _browser("big")
    auth = b64url_encode(browser.auth)
    assert encrypt(b"x" * 3993, p256dh=browser.p256dh, auth=auth)
    with pytest.raises(ValueError, match="larger than one record"):
        encrypt(b"x" * 3994, p256dh=browser.p256dh, auth=auth)


def test_encryption_matches_the_example_of_rfc_8291() -> None:
    """RFC 8291, Appendix A: fixed keys and salt give the published bytes."""
    server_key = ec.derive_private_key(
        # The public example key of RFC 8291, Appendix A.
        int.from_bytes(
            b64url_decode("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"), "big"
        ),  # gitleaks:allow
        ec.SECP256R1(),
    )
    body = encrypt(
        b64url_decode("V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24"),
        p256dh="BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        auth="BTBZMqHH6r4Tts7J_aSIgg",  # gitleaks:allow (public RFC 8291 example value)
        server_key=server_key,
        salt=b64url_decode("DGv6ra1nlYgDCS1FRnbzlw"),
    )
    header = b64url_decode(
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml"
        "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"
    )
    ciphertext = b64url_decode(
        "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ"
    )
    assert body == header + ciphertext
    assert base64.urlsafe_b64encode(body[:16]).rstrip(b"=") == b"DGv6ra1nlYgDCS1FRnbzlw"


# ---------------------------------------------------------------------------
# What the person may approve
# ---------------------------------------------------------------------------


def _operator(**update: Any) -> Operator:
    base = Operator(
        sub="person",
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
    )
    return base.model_copy(update=update)


@pytest.mark.parametrize(
    ("update", "role"),
    [
        ({"tenant_role": TenantRole.TENANT_ADMIN}, "tenant_admin"),
        ({"tenant_role": TenantRole.READ_ONLY, "approver": True}, "read_only"),
        ({}, "operator"),
        ({"tenant_role": TenantRole.TENANT_ADMIN, "principal_kind": PrincipalKind.AGENT}, None),
        ({"approver": True, "principal_kind": PrincipalKind.SERVICE}, None),
        ({"tenant_chosen": False}, None),
    ],
)
def test_login_facts_follow_the_login(update: dict[str, Any], role: str | None) -> None:
    assert login_facts_for(_operator(**update)).tenant_role == role


def test_login_facts_keep_the_flags() -> None:
    facts = login_facts_for(_operator(approver=True, self_approver=True, platform_admin=True))
    assert (facts.approver, facts.self_approver, facts.platform_admin) == (True, True, True)


def test_login_facts_of_no_login_are_empty() -> None:
    assert login_facts_for(None).tenant_role is None


async def test_a_sign_in_reads_the_login_facts_again(push_service: _FakePushService) -> None:
    """At a console sign-in the rows of that tenant get the new facts and time."""
    old = datetime.now(UTC) - timedelta(days=8)
    here, there = _browser("here"), _browser("there")
    await _subscribe(here, sub="person", login="read_only", read_at=old)
    await _subscribe(there, sub="person", login="read_only", tenant_id=_OTHER_TENANT, read_at=old)

    await refresh_at_sign_in(_operator(tenant_role=TenantRole.TENANT_ADMIN))

    rows = {row.endpoint: row for row in await _rows()}
    assert rows[here.endpoint].tenant_role == "tenant_admin"
    assert _utc(rows[here.endpoint].facts_read_at) > old + timedelta(days=7)
    assert rows[there.endpoint].tenant_role == "read_only"
    assert _utc(rows[there.endpoint].facts_read_at) == old


async def test_a_sign_in_without_a_chosen_tenant_writes_nothing(
    push_service: _FakePushService,
) -> None:
    old = datetime.now(UTC) - timedelta(days=8)
    await _subscribe(_browser("here"), sub="person", login="read_only", read_at=old)

    await refresh_at_sign_in(_operator(tenant_role=TenantRole.TENANT_ADMIN, tenant_chosen=False))

    assert [(row.tenant_role, _utc(row.facts_read_at)) for row in await _rows()] == [
        ("read_only", old)
    ]


# ---------------------------------------------------------------------------
# Only after the audit row committed
# ---------------------------------------------------------------------------


async def _park_destructive(embedding: list[float]) -> dict[str, Any]:
    _register_recording_connector()
    register_preview_builder(_OP_ID, _blast_radius_builder)
    await _seed_target(name="gh-prod")
    await _insert_destructive_descriptor(embedding=embedding)
    requester = Operator(
        sub="op-requester",
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
    )
    args = {"connector_id": _CONNECTOR_ID, "op_id": _OP_ID, "target": "gh-prod", "params": _PARAMS}
    preview = await preview_operation(requester, args)
    result = await call_operation(requester, {**args, "preview_hash": preview["preview_hash"]})
    await send_module.wait_for_sends_for_testing()
    return result


async def test_the_message_goes_out_after_the_audit_row_committed(
    push_service: _FakePushService,
) -> None:
    admin = _browser("admin")
    await _subscribe(admin, sub="admin", login="admin")
    seen_audit_rows: list[int] = []

    async def _check_audit(_: httpx.Request) -> None:
        # A new session sees only committed rows.
        async with get_sessionmaker()() as s:
            rows = await s.execute(select(AuditLog).where(AuditLog.path == "approval.request"))
            seen_audit_rows.append(len(list(rows.scalars())))

    push_service.on_request = _check_audit

    result = await _park_destructive([0.1] * 384)

    assert result["status"] == "awaiting_approval", result
    request_id = UUID(result["extras"]["approval_request_id"])
    assert [m["body"] for m in push_service.to(admin)] == [
        f"Tenant {_TENANT_NAME}. Request {request_id}."
    ]
    assert seen_audit_rows == [1]


async def test_a_failed_commit_sends_nothing(
    push_service: _FakePushService, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _subscribe(_browser("admin"), sub="admin", login="admin")
    real_create = approval_queue.create_pending_request

    async def _create_then_fail_commit(session: Any, **kwargs: Any) -> ApprovalRequest:
        request = await real_create(session, **kwargs)

        async def _refuse() -> None:
            raise RuntimeError("database refused the commit")

        monkeypatch.setattr(session, "commit", _refuse)
        return request

    monkeypatch.setattr(approval_queue, "create_pending_request", _create_then_fail_commit)

    result = await _park_destructive([0.1] * 384)

    assert result["status"] != "awaiting_approval"
    assert push_service.requests == []
