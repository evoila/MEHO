# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The pending sign-in and passkey-touch flows live in the database.

Every replica reads the same ``ui_pending_flows`` table, so Keycloak may
send the browser back to any replica. A flow is taken once, ends after
the TTL, is encrypted at rest, and a row that cannot be read is no flow.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Iterator
from dataclasses import replace
from datetime import timedelta
from typing import Any

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select, text, update

import meho_backplane.ui.auth.verifier_store as store_mod
from meho_backplane.auth.approval_sign_in import TouchPresence
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.pending_flow_models import UIPendingFlow
from meho_backplane.ui.auth.session_store import (
    EncryptionKeyMissingError,
    _encrypt,
    reset_fernet_cache_for_testing,
)
from meho_backplane.ui.auth.verifier_store import (
    AUTHORIZATION_FLOW_TTL_SECONDS,
    PendingFlow,
    PKCEVerifierStore,
    TouchFlow,
)

# Made-up values; each must never show up in the stored row.
_SECRET_VERIFIER = "made-up-verifier-4c1f9e2a7b"
_SECRET_BINDING = "made-up-binding-81d3a0c6e5"
_STATE = "made-up-state-0b7e5d3c19"

_TENANT_A = uuid.UUID("00000000-0000-0000-0000-00000000000a")
_TENANT_B = uuid.UUID("00000000-0000-0000-0000-00000000000b")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    yield
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()


def _touch(tenant_id: uuid.UUID, **changes: Any) -> TouchFlow:
    return replace(
        TouchFlow(
            challenge_id=uuid.uuid4(),
            request_id=uuid.uuid4(),
            tenant_id=tenant_id,
            reason="disk is full",
        ),
        **changes,
    )


async def _put(store: PKCEVerifierStore, state: str = _STATE, **changes: Any) -> None:
    fields: dict[str, Any] = {
        "code_verifier": _SECRET_VERIFIER,
        "return_to": "/ui/approvals",
        "browser_binding": _SECRET_BINDING,
    }
    fields.update(changes)
    await store.put(state, **fields)


async def _rows() -> list[UIPendingFlow]:
    async with get_sessionmaker()() as session:
        return list((await session.scalars(select(UIPendingFlow))).all())


async def _set_payload(payload: bytes) -> None:
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(update(UIPendingFlow).values(payload=payload))


def _move_clock(monkeypatch: pytest.MonkeyPatch, seconds: int) -> None:
    later = store_mod._now() + timedelta(seconds=seconds)
    monkeypatch.setattr(store_mod, "_now", lambda: later)


# --- several replicas --------------------------------------------------------


async def test_another_replica_finds_the_flow() -> None:
    """The replica that gets the callback is not the one that started the login."""
    await _put(PKCEVerifierStore(), touch=_touch(_TENANT_A), session_id=uuid.uuid4())
    # A new connection pool and a new store: what a second process has.
    reset_engine_for_testing()
    second = PKCEVerifierStore()
    assert await second.is_touch(_STATE) is True
    flow = await second.pop(_STATE)
    assert flow is not None
    assert flow.code_verifier == _SECRET_VERIFIER
    assert flow.browser_binding == _SECRET_BINDING


async def test_two_replicas_taking_one_state_get_the_flow_once() -> None:
    await _put(PKCEVerifierStore())
    results = await asyncio.gather(PKCEVerifierStore().pop(_STATE), PKCEVerifierStore().pop(_STATE))
    assert sum(result is not None for result in results) == 1
    assert await PKCEVerifierStore().size() == 0


# --- encrypted at rest ---------------------------------------------------------


async def test_the_stored_row_holds_no_state_verifier_or_binding() -> None:
    await _put(PKCEVerifierStore(), return_to="/ui/made-up-return-path")
    (row,) = await _rows()
    assert row.state_hash != _STATE
    assert _STATE not in row.state_hash
    for value in (_STATE, _SECRET_VERIFIER, _SECRET_BINDING, "made-up-return-path"):
        assert value.encode() not in row.payload


async def test_a_flow_stored_under_another_key_is_no_flow() -> None:
    store = PKCEVerifierStore()
    await _put(store)
    get_settings.cache_clear()
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
        get_settings.cache_clear()
        assert await store.is_touch(_STATE) is False
        assert await store.pop(_STATE) is None
    # The take still used it up.
    assert await store.size() == 0


async def test_without_a_key_nothing_is_stored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", "")
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    with pytest.raises(EncryptionKeyMissingError):
        await _put(PKCEVerifierStore())
    assert await PKCEVerifierStore().size() == 0


# --- rows that cannot be read --------------------------------------------------


def _good_fields() -> dict[str, Any]:
    return {
        "code_verifier": "v",
        "return_to": "/ui/",
        "browser_binding": "b",
        "session_id": None,
        "touch": {
            "challenge_id": str(uuid.uuid4()),
            "request_id": str(uuid.uuid4()),
            "tenant_id": str(_TENANT_A),
            "reason": "",
            "run_approval": False,
            "result": None,
            "nonce": "",
            "presence": {"acr": "2", "amr": ["hwk"], "auth_time": 1},
            "grant_card": "",
        },
    }


def _with(path: tuple[str, ...], value: object) -> str:
    fields = _good_fields()
    inner: dict[str, Any] = fields
    for key in path[:-1]:
        inner = inner[key]
    if value is KeyError:
        del inner[path[-1]]
    else:
        inner[path[-1]] = value
    return json.dumps(fields)


@pytest.mark.parametrize(
    "plain",
    [
        "not json",
        "",
        "null",
        "[]",
        '"text"',
        "{}",
        _with(("code_verifier",), None),
        _with(("code_verifier",), 7),
        _with(("browser_binding",), KeyError),
        _with(("session_id",), "not-a-uuid"),
        _with(("session_id",), 12),
        _with(("touch",), []),
        _with(("touch", "tenant_id"), "not-a-uuid"),
        _with(("touch", "tenant_id"), None),
        _with(("touch", "run_approval"), "yes"),
        _with(("touch", "result"), 1),
        _with(("touch", "presence"), "ok"),
        _with(("touch", "presence", "amr"), "hwk"),
        _with(("touch", "presence", "amr"), [1]),
        _with(("touch", "presence", "auth_time"), True),
        _with(("touch", "presence", "auth_time"), "1"),
        _with(("touch", "grant_card"), KeyError),
    ],
)
async def test_a_row_with_a_wrong_shape_is_no_flow(plain: str) -> None:
    store = PKCEVerifierStore()
    await _put(store)
    await _set_payload(_encrypt(plain))
    assert await store.is_touch(_STATE) is False
    assert await store.pop(_STATE) is None


async def test_the_good_shape_reads_back() -> None:
    """The control case of the wrong shapes above."""
    store = PKCEVerifierStore()
    await _put(store)
    await _set_payload(_encrypt(json.dumps(_good_fields())))
    assert await store.is_touch(_STATE) is True


async def test_a_changed_row_is_no_flow() -> None:
    store = PKCEVerifierStore()
    await _put(store)
    (row,) = await _rows()
    await _set_payload(row.payload[:-4] + b"AAAA")
    assert await store.pop(_STATE) is None


@pytest.mark.parametrize("state", ["", "unknown", "x" * 5000, "ü"])
async def test_an_unknown_state_is_no_flow(state: str) -> None:
    store = PKCEVerifierStore()
    await _put(store)
    assert await store.is_touch(state) is False
    assert await store.pop(state) is None
    assert await store.size() == 1


# --- passkey touch and tenants -------------------------------------------------


async def test_a_touch_flow_comes_back_whole_and_put_back_keeps_its_start() -> None:
    store = PKCEVerifierStore()
    session_id = uuid.uuid4()
    touch = _touch(
        _TENANT_A,
        run_approval=True,
        result="ok",
        nonce="n-1",
        presence=TouchPresence(acr="2", amr=("hwk", "user"), auth_time=1_765_000_000),
        grant_card="grant card text",
    )
    await _put(store, session_id=session_id, touch=touch)
    first = await store.pop(_STATE)
    assert first is not None
    assert first.session_id == session_id
    assert first.touch == touch
    await store.put_back(_STATE, replace(first, code_verifier=""))
    again = await store.pop(_STATE)
    assert again == replace(first, code_verifier="")
    assert again.created_at == first.created_at


async def test_each_tenant_gets_back_only_its_own_touch() -> None:
    store = PKCEVerifierStore()
    await _put(store, "state-a", touch=_touch(_TENANT_A), session_id=uuid.uuid4())
    await _put(store, "state-b", touch=_touch(_TENANT_B), session_id=uuid.uuid4())
    flow_a = await store.pop("state-a")
    assert flow_a is not None and flow_a.touch is not None
    assert flow_a.touch.tenant_id == _TENANT_A
    assert await store.is_touch("state-a") is False
    assert await store.is_touch("state-b") is True
    flow_b = await store.pop("state-b")
    assert flow_b is not None and flow_b.touch is not None
    assert flow_b.touch.tenant_id == _TENANT_B


async def test_a_login_flow_is_not_a_touch() -> None:
    store = PKCEVerifierStore()
    await _put(store)
    assert await store.is_touch(_STATE) is False
    flow = await store.pop(_STATE)
    assert isinstance(flow, PendingFlow)
    assert flow.touch is None and flow.session_id is None


# --- expiry ----------------------------------------------------------------------


async def test_an_expired_flow_is_no_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    store = PKCEVerifierStore()
    await _put(store, touch=_touch(_TENANT_A), session_id=uuid.uuid4())
    _move_clock(monkeypatch, AUTHORIZATION_FLOW_TTL_SECONDS + 1)
    assert await store.is_touch(_STATE) is False
    assert await store.pop(_STATE) is None
    assert await store.size() == 0


async def test_a_flow_put_back_ends_at_its_first_end(monkeypatch: pytest.MonkeyPatch) -> None:
    store = PKCEVerifierStore()
    await _put(store)
    flow = await store.pop(_STATE)
    assert flow is not None
    await store.put_back(_STATE, flow)
    _move_clock(monkeypatch, AUTHORIZATION_FLOW_TTL_SECONDS + 1)
    assert await store.pop(_STATE) is None


async def test_a_flow_just_inside_the_ttl_still_works(monkeypatch: pytest.MonkeyPatch) -> None:
    store = PKCEVerifierStore()
    await _put(store)
    _move_clock(monkeypatch, AUTHORIZATION_FLOW_TTL_SECONDS - 1)
    assert await store.pop(_STATE) is not None


# --- database errors ---------------------------------------------------------------


async def test_a_database_error_is_raised_not_read_as_no_flow() -> None:
    store = PKCEVerifierStore()
    await _put(store)
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(text("DROP TABLE ui_pending_flows"))
    for call in (store.pop(_STATE), store.is_touch(_STATE), _put(store, "other")):
        with pytest.raises(Exception, match="ui_pending_flows"):
            await call
