# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Started passkey touches and decision calls are limited per person (#6218).

* A person may start a few touches in a window, and send a number of
  approve, reject and decide calls in a minute. The call after that is
  refused with one plain sentence.
* Two people do not share a counter. Two tenants do not share a counter.
* The first refused call of a window writes one ``approval.rate_limited``
  audit row.
* When Valkey is down, a touch does not start and a decision call goes on.
* With ``APPROVAL_PRESENCE_TOUCH=off`` nothing is counted.
* The three REST decision routes answer 429 with ``Retry-After``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import patch

import pytest
import respx
from fastapi.testclient import TestClient
from pydantic import ValidationError
from redis.exceptions import ConnectionError as ValkeyConnectionError
from redis.exceptions import TimeoutError as ValkeyTimeoutError
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from structlog.testing import capture_logs

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditEventClass, AuditLog
from meho_backplane.main import app
from meho_backplane.operations import approval_rate_limit as limits
from meho_backplane.operations.approval_rate_limit import (
    APPROVAL_RATE_LIMITED_TOTAL,
    RATE_LIMITED_PATH,
    TOO_MANY_APPROVAL_STEPS,
    ApprovalRateLimitError,
    ApprovalRateLimitUnavailableError,
    count_decision,
    count_touch_start,
)
from meho_backplane.settings import Settings, get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks
from ._runner_enroll_fakes import BrokenValkey, FakeValkey
from .test_api_v1_approvals import _request_status, _seed_pending_request

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_GET_CLIENT = "meho_backplane.operations.approval_rate_limit.get_broadcast_client"
_NOW = 1_800_000_030.0  # 30 seconds into a 60 second window


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "observe")
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


def _set(monkeypatch: pytest.MonkeyPatch, **env: str) -> None:
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()


def _person(sub: str = "person-1", tenant_id: uuid.UUID = _TENANT_A) -> Operator:
    return Operator(
        sub=sub,
        raw_jwt="header.payload.signature",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
    )


async def _rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        result = await session.execute(select(AuditLog).where(AuditLog.path == RATE_LIMITED_PATH))
        return list(result.scalars().all())


def _refused(kind: str) -> float:
    return float(APPROVAL_RATE_LIMITED_TOTAL.labels(kind=kind)._value.get())


# ---------------------------------------------------------------------------
# The counters: under, at and over the limit
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_person_may_start_touches_up_to_the_limit_and_the_next_one_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="3", APPROVAL_TOUCH_WINDOW_SECONDS="120")
    person = _person()
    with patch("time.time", return_value=_NOW):
        await count_touch_start(person)  # under the limit
        await count_touch_start(person)
        await count_touch_start(person)  # at the limit
        with pytest.raises(ApprovalRateLimitError) as refused:  # over the limit
            await count_touch_start(person)
    error = refused.value
    assert str(error) == TOO_MANY_APPROVAL_STEPS
    assert str(error) == "Too many approval steps in a short time. Wait a minute."
    assert (error.kind, error.limit, error.window_seconds) == ("touch_start", 3, 120)
    # 1 800 000 030 is 30 seconds into its 120 second window.
    assert error.retry_after_seconds == 90


@pytest.mark.asyncio
async def test_a_person_may_send_decision_calls_up_to_the_limit_and_the_next_one_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="2")
    person = _person()
    with patch("time.time", return_value=_NOW):
        await count_decision(person)
        await count_decision(person)
        with pytest.raises(ApprovalRateLimitError) as refused:
            await count_decision(person)
    error = refused.value
    assert (error.kind, error.limit, error.window_seconds) == ("decision", 2, 60)
    assert error.retry_after_seconds == 30


@pytest.mark.asyncio
async def test_the_defaults_are_ten_touch_starts_and_sixty_decision_calls() -> None:
    person = _person()
    for _ in range(10):
        await count_touch_start(person)
    with pytest.raises(ApprovalRateLimitError):
        await count_touch_start(person)
    for _ in range(60):
        await count_decision(person)
    with pytest.raises(ApprovalRateLimitError):
        await count_decision(person)


@pytest.mark.asyncio
async def test_a_new_window_starts_at_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1", APPROVAL_DECIDE_LIMIT="1")
    person = _person()
    with patch("time.time", return_value=_NOW):
        await count_touch_start(person)
        await count_decision(person)
        with pytest.raises(ApprovalRateLimitError):
            await count_touch_start(person)
        with pytest.raises(ApprovalRateLimitError):
            await count_decision(person)
    with patch("time.time", return_value=_NOW + 30):  # the next 60 second window
        await count_touch_start(person)
        await count_decision(person)


@pytest.mark.asyncio
async def test_two_people_do_not_share_a_counter(monkeypatch: pytest.MonkeyPatch) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1", APPROVAL_DECIDE_LIMIT="1")
    first, second = _person("person-1"), _person("person-2")
    await count_touch_start(first)
    await count_decision(first)
    with pytest.raises(ApprovalRateLimitError):
        await count_touch_start(first)
    with pytest.raises(ApprovalRateLimitError):
        await count_decision(first)
    await count_touch_start(second)
    await count_decision(second)


@pytest.mark.asyncio
async def test_two_tenants_do_not_share_a_counter(monkeypatch: pytest.MonkeyPatch) -> None:
    """One person with the same id in two tenants has one counter in each."""
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1", APPROVAL_DECIDE_LIMIT="1")
    in_a, in_b = _person(tenant_id=_TENANT_A), _person(tenant_id=_TENANT_B)
    await count_touch_start(in_a)
    await count_decision(in_a)
    with pytest.raises(ApprovalRateLimitError):
        await count_touch_start(in_a)
    with pytest.raises(ApprovalRateLimitError):
        await count_decision(in_a)
    await count_touch_start(in_b)
    await count_decision(in_b)


@pytest.mark.asyncio
async def test_touch_starts_and_decision_calls_do_not_share_a_counter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1", APPROVAL_DECIDE_LIMIT="1")
    person = _person()
    await count_touch_start(person)
    await count_decision(person)


@pytest.mark.asyncio
async def test_a_person_id_with_a_colon_or_upper_case_has_its_own_counter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    for sub in ("f:realm:anna", "f:realm:Anna", "f:realm", ""):
        await count_decision(_person(sub))
    with pytest.raises(ApprovalRateLimitError):
        await count_decision(_person("f:realm:anna"))


@pytest.mark.asyncio
async def test_the_counter_key_holds_no_person_id_and_ends_with_its_window(
    monkeypatch: pytest.MonkeyPatch, approval_step_counter: FakeValkey
) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_WINDOW_SECONDS="120")
    with patch("time.time", return_value=_NOW):
        await count_touch_start(_person("anna@example.org"))
        await count_decision(_person("anna@example.org"))
    keys = sorted(approval_step_counter.store)
    assert len(keys) == 2
    assert all("anna" not in key for key in keys)
    assert all(str(_TENANT_A) in key for key in keys)
    by_kind = {key.split(":")[3]: key for key in keys}
    assert approval_step_counter.expires_at[by_kind["touch_start"]] == _NOW + 120
    assert approval_step_counter.expires_at[by_kind["decision"]] == _NOW + 60


# ---------------------------------------------------------------------------
# The switch and the limit of zero
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_with_the_touch_switch_off_nothing_is_counted(
    monkeypatch: pytest.MonkeyPatch, approval_step_counter: FakeValkey
) -> None:
    _set(
        monkeypatch,
        APPROVAL_PRESENCE_TOUCH="off",
        APPROVAL_TOUCH_START_LIMIT="1",
        APPROVAL_DECIDE_LIMIT="1",
    )
    person = _person()
    for _ in range(5):
        await count_touch_start(person)
        await count_decision(person)
    assert approval_step_counter.calls == 0
    assert await _rows() == []


@pytest.mark.asyncio
async def test_a_limit_of_zero_turns_that_one_limit_off(
    monkeypatch: pytest.MonkeyPatch, approval_step_counter: FakeValkey
) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="0", APPROVAL_DECIDE_LIMIT="1")
    person = _person()
    for _ in range(5):
        await count_touch_start(person)
    assert approval_step_counter.calls == 0
    await count_decision(person)
    with pytest.raises(ApprovalRateLimitError):
        await count_decision(person)


def test_the_settings_have_the_documented_defaults_and_bounds() -> None:
    settings = get_settings()
    assert settings.approval_touch_start_limit == 10
    assert settings.approval_touch_window_seconds == 60
    assert settings.approval_decide_limit == 60
    fields = Settings.model_fields
    for name, bad in (
        ("approval_touch_start_limit", -1),
        ("approval_decide_limit", -1),
        ("approval_touch_window_seconds", 9),
        ("approval_touch_window_seconds", 3601),
    ):
        assert name in fields
        with pytest.raises(ValidationError):
            Settings.__pydantic_validator__.validate_assignment(settings.model_copy(), name, bad)


def test_a_limit_that_is_not_a_number_stops_the_start(monkeypatch: pytest.MonkeyPatch) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="many")
    with pytest.raises(ValueError, match="many"):
        get_settings()


# ---------------------------------------------------------------------------
# The audit row
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_first_refused_call_of_a_window_writes_one_audit_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1", APPROVAL_TOUCH_WINDOW_SECONDS="120")
    person = _person("person-audit")
    before = _refused("touch_start")
    with patch("time.time", return_value=_NOW):
        await count_touch_start(person)
        assert await _rows() == []
        for _ in range(3):
            with pytest.raises(ApprovalRateLimitError):
                await count_touch_start(person)
    (row,) = await _rows()
    assert row.operator_sub == "person-audit"
    assert row.tenant_id == _TENANT_A
    assert (row.method, row.path, row.status_code) == ("APPROVAL", "approval.rate_limited", 429)
    assert row.event_class == AuditEventClass.POLICY_DECISION.value
    assert row.payload == {
        "kind": "touch_start",
        "limit": 1,
        "window_seconds": 120,
        "retry_after_seconds": 90,
        "result_status": "rate_limited",
    }
    # Every refused call is counted, also the ones with no row of their own.
    assert _refused("touch_start") == before + 3


@pytest.mark.asyncio
async def test_each_kind_and_each_window_gets_its_own_audit_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1", APPROVAL_DECIDE_LIMIT="1")
    person = _person()
    for now in (_NOW, _NOW + 60):
        with patch("time.time", return_value=now):
            await count_touch_start(person)
            await count_decision(person)
            with pytest.raises(ApprovalRateLimitError):
                await count_touch_start(person)
            with pytest.raises(ApprovalRateLimitError):
                await count_decision(person)
    kinds = sorted(str(row.payload["kind"]) for row in await _rows())
    assert kinds == ["decision", "decision", "touch_start", "touch_start"]


@pytest.mark.asyncio
async def test_a_refused_call_is_logged_with_the_person_and_the_tenant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    person = _person("person-log")
    await count_decision(person)
    with capture_logs() as logs, pytest.raises(ApprovalRateLimitError):
        await count_decision(person)
    (line,) = [entry for entry in logs if entry["event"] == "approval_rate_limited"]
    assert line["kind"] == "decision"
    assert line["operator_sub"] == "person-log"
    assert line["tenant_id"] == str(_TENANT_A)
    assert (line["limit"], line["count"]) == (1, 2)


@pytest.mark.asyncio
async def test_a_call_is_still_refused_when_the_audit_row_cannot_be_written(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    person = _person()

    def _no_database() -> Any:
        raise OperationalError("INSERT", {}, Exception("the database is away"))

    await count_decision(person)
    with (
        patch.object(limits, "get_sessionmaker", _no_database),
        capture_logs() as logs,
        pytest.raises(ApprovalRateLimitError),
    ):
        await count_decision(person)
    assert [entry["event"] for entry in logs if entry["log_level"] == "error"] == [
        "approval_rate_limited_audit_failed"
    ]
    assert await _rows() == []


# ---------------------------------------------------------------------------
# Valkey is down
# ---------------------------------------------------------------------------


class _FailingValkey:
    """A Valkey whose transaction fails with *error* when it runs."""

    def __init__(self, error: Exception) -> None:
        self._error = error

    def pipeline(self, transaction: bool = True) -> _FailingValkey:
        return self

    async def __aenter__(self) -> _FailingValkey:
        return self

    async def __aexit__(self, *exc: object) -> bool:
        return False

    def incr(self, name: str) -> None:
        return None

    def expire(self, name: str, time: int) -> None:
        return None

    async def execute(self) -> list[Any]:
        raise self._error


_DOWN = [
    pytest.param(BrokenValkey(), "ConnectionError", id="no-connection"),
    pytest.param(
        _FailingValkey(ValkeyConnectionError("connection lost")),
        "ConnectionError",
        id="connection-lost",
    ),
    pytest.param(_FailingValkey(ValkeyTimeoutError("no answer")), "TimeoutError", id="timeout"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(("valkey", "error_class"), _DOWN)
async def test_with_valkey_down_a_touch_does_not_start_and_it_is_logged(
    valkey: Any, error_class: str
) -> None:
    with (
        patch(_GET_CLIENT, lambda: valkey),
        capture_logs() as logs,
        pytest.raises(ApprovalRateLimitUnavailableError) as refused,
    ):
        await count_touch_start(_person())
    assert "it did not start" in str(refused.value)
    (line,) = [entry for entry in logs if entry["event"] == "approval_rate_limit_unavailable"]
    assert line["log_level"] == "warning"
    assert (line["kind"], line["error_class"], line["step_refused"]) == (
        "touch_start",
        error_class,
        True,
    )
    # A step that could not be counted is no limit refusal: no audit row.
    assert await _rows() == []


@pytest.mark.asyncio
@pytest.mark.parametrize(("valkey", "error_class"), _DOWN)
async def test_with_valkey_down_a_decision_call_goes_on_and_it_is_logged(
    valkey: Any, error_class: str
) -> None:
    with patch(_GET_CLIENT, lambda: valkey), capture_logs() as logs:
        for _ in range(3):
            await count_decision(_person())
    lines = [entry for entry in logs if entry["event"] == "approval_rate_limit_unavailable"]
    assert len(lines) == 3
    assert (lines[0]["kind"], lines[0]["error_class"], lines[0]["step_refused"]) == (
        "decision",
        error_class,
        False,
    )


@pytest.mark.asyncio
async def test_an_error_that_is_not_from_valkey_is_not_hidden() -> None:
    with (
        patch(_GET_CLIENT, lambda: _FailingValkey(RuntimeError("a bug"))),
        pytest.raises(RuntimeError, match="a bug"),
    ):
        await count_decision(_person())


# ---------------------------------------------------------------------------
# The REST decision routes
# ---------------------------------------------------------------------------

_UNKNOWN = uuid.UUID("99999999-9999-9999-9999-999999999999")

_DECISION_CALLS: tuple[tuple[str, dict[str, Any]], ...] = (
    ("approve", {"params": {}}),
    ("reject", {"reason": ""}),
    ("decide", {"decision": "rejected"}),
)


@pytest.fixture
def client() -> Iterator[TestClient]:
    yield TestClient(app)


def _headers(key: Any, *, sub: str = "rest-person") -> dict[str, str]:
    token = mint_token(
        key,
        sub=sub,
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_A),
        fresh_sign_in=True,
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize(("verb", "body"), _DECISION_CALLS)
def test_a_rest_decision_call_over_the_limit_answers_429_and_decides_nothing(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, verb: str, body: dict[str, Any]
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="2")
    request_id = _seed_pending_request()
    key = make_rsa_keypair("kid-step-limit")
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        headers = _headers(key)
        url = f"/api/v1/approvals/{_UNKNOWN}/{verb}"
        under = client.post(url, headers=headers, json=body)
        at = client.post(url, headers=headers, json=body)
        over = client.post(f"/api/v1/approvals/{request_id}/{verb}", headers=headers, json=body)
    # Under and at the limit the route answers as before: the id is unknown.
    assert (under.status_code, at.status_code) == (404, 404), (under.text, at.text)
    assert over.status_code == 429, over.text
    assert over.json() == {"detail": "Too many approval steps in a short time. Wait a minute."}
    assert 1 <= int(over.headers["Retry-After"]) <= 60
    assert _request_status(request_id) == "pending"


def test_the_three_rest_routes_share_one_counter_and_a_bad_body_counts_too(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="3")
    key = make_rsa_keypair("kid-step-limit-shared")
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        headers = _headers(key)
        answers = [
            client.post(f"/api/v1/approvals/{_UNKNOWN}/approve", headers=headers, json={}),
            client.post(f"/api/v1/approvals/{_UNKNOWN}/reject", headers=headers, json={}),
            client.post(f"/api/v1/approvals/{_UNKNOWN}/decide", headers=headers, content=b"{no"),
            client.post(f"/api/v1/approvals/{_UNKNOWN}/reject", headers=headers, json={}),
        ]
    assert [answer.status_code for answer in answers] == [404, 404, 422, 429]


def test_two_people_do_not_share_a_counter_over_rest(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    key = make_rsa_keypair("kid-step-limit-two")
    url = f"/api/v1/approvals/{_UNKNOWN}/reject"
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        first = _headers(key, sub="rest-person-1")
        second = _headers(key, sub="rest-person-2")
        answers = [
            client.post(url, headers=first, json={}),
            client.post(url, headers=first, json={}),
            client.post(url, headers=second, json={}),
        ]
    assert [answer.status_code for answer in answers] == [404, 429, 404]


@pytest.mark.asyncio
async def test_a_refused_rest_call_writes_the_audit_row_in_the_callers_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    key = make_rsa_keypair("kid-step-limit-audit")
    url = f"/api/v1/approvals/{_UNKNOWN}/decide"
    with respx.mock as router, TestClient(app) as client:
        mock_discovery_and_jwks(router, public_jwks(key))
        headers = _headers(key, sub="rest-audit")
        body = {"decision": "approved"}
        answers = [client.post(url, headers=headers, json=body) for _ in range(3)]
    assert [answer.status_code for answer in answers] == [404, 429, 429]
    (row,) = await _rows()
    assert (row.operator_sub, row.tenant_id) == ("rest-audit", _TENANT_A)
    assert row.payload["kind"] == "decision"


def test_a_call_without_a_login_is_not_counted(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, approval_step_counter: FakeValkey
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    url = f"/api/v1/approvals/{_UNKNOWN}/reject"
    answers = [client.post(url, json={}) for _ in range(3)]
    assert {answer.status_code for answer in answers} == {401}
    assert approval_step_counter.calls == 0


def test_with_valkey_down_a_rest_decision_call_answers_as_before(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    key = make_rsa_keypair("kid-step-limit-down")
    url = f"/api/v1/approvals/{_UNKNOWN}/reject"
    with respx.mock as router, patch(_GET_CLIENT, lambda: BrokenValkey()):
        mock_discovery_and_jwks(router, public_jwks(key))
        headers = _headers(key)
        answers = [client.post(url, headers=headers, json={}) for _ in range(3)]
    assert [answer.status_code for answer in answers] == [404, 404, 404]


def test_with_the_touch_switch_off_the_rest_routes_have_no_limit(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, approval_step_counter: FakeValkey
) -> None:
    _set(monkeypatch, APPROVAL_PRESENCE_TOUCH="off", APPROVAL_DECIDE_LIMIT="1")
    key = make_rsa_keypair("kid-step-limit-off")
    url = f"/api/v1/approvals/{_UNKNOWN}/reject"
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        headers = _headers(key)
        answers = [client.post(url, headers=headers, json={}) for _ in range(3)]
    assert [answer.status_code for answer in answers] == [404, 404, 404]
    assert approval_step_counter.calls == 0
