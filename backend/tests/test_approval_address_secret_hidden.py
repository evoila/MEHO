# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A waiting call whose inputs hold an address with a secret part.

Such a call keeps its inputs, and the inputs of its parent multi-step
operation, only in the encrypted one-time store. The stored request and
its card hold no secret part of the address, while the call waits and
after it ends. The approved run still gets the address as the caller
sent it. Each test runs the real path (dispatch, wait, approve, run)
against a stand-in target and reads the stored row.

Every address is built from parts when the test runs
(``_approval_address_helpers.py``).
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane import op_classes
from meho_backplane.broadcast import reset_broadcast_client_for_testing
from meho_backplane.connectors import OperationResult
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
from meho_backplane.operations import (
    approval_queue,
    approval_state_pin,
    dispatch,
    grant_approval,
    reset_dispatcher_caches,
)
from meho_backplane.operations._preview import PreviewContext, register_preview_builder
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_card_inputs import STORED_PREVIEW_DIFFERS
from meho_backplane.operations.approval_handoff import (
    ApprovalExecutionPayload,
    ApprovalHandoffMissingError,
)
from meho_backplane.operations.approval_handoff import discard as discard_handoff
from meho_backplane.operations.approval_handoff import store as store_handoff
from meho_backplane.operations.approval_queue import (
    ApprovalNotFoundError,
    approve_request,
    expire_stale_requests,
    expiry_operator,
    reject_request,
    resume_dispatch_after_approval,
    withdraw_request,
)
from meho_backplane.operations.approval_rerun import RerunRefusal, _static_refusal
from meho_backplane.operations.approval_stored_call import (
    STORED_CALL_UNREADABLE,
    stored_call_cannot_run,
)
from meho_backplane.operations.approval_stored_values import hide_values_of_requests_that_cannot_run
from meho_backplane.operations.dispatcher import HANDOFF_KEY_MISSING_REASON
from meho_backplane.redaction.address_secret import ADDRESS_SECRET_MARKER
from meho_backplane.settings import get_settings
from meho_backplane.targets.host_name import is_plain_host_name

from . import _approval_address_helpers as a
from . import _composite_wait_audit_helpers as h

_PARAM_MARKER = "[REDACTED:param_name]"
_OTHER_TENANT_ID = UUID("00000000-0000-0000-0000-00000000427b")
_LOGIN = "reader" + ":" + a.VALUE

#: Each form of an address with a secret part, as the params of one call.
_FORMS: dict[str, Callable[[], dict[str, Any]]] = {
    "login": lambda: {"source_address": a.with_login()},
    "login_other_scheme": lambda: {"source_address": a.with_login(scheme="FTP")},
    "login_two_slashes": lambda: {"source_address": a.with_login(scheme=None)},
    "login_no_scheme": lambda: {"source_address": a.with_login(scheme=None, slashes=False)},
    "query": lambda: {"source_address": a.with_query("token")},
    "query_semicolon": lambda: {"source_address": a.with_query("token", separator=";")},
    "query_signature": lambda: {"source_address": a.with_query("X-Amz-Signature")},
    "nested_list": lambda: {"name": "web", "items": [{"links": ["plain", a.with_login()]}]},
    "map_key": lambda: {"name": "web", "routes": {a.with_login(): "main"}},
    "inside_a_text": lambda: {
        "note": "copy from " + a.with_login(scheme=None, slashes=False) + " to the store"
    },
}


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BROADCAST_REDIS_URL", "redis://broadcast.test:6379")
    get_settings.cache_clear()
    reset_broadcast_client_for_testing()
    reset_dispatcher_caches()
    clear_registry()
    a.received.clear()
    a.states_seen.clear()
    a.previews_seen.clear()
    a.link_to_save[0] = ""
    yield
    a.received.clear()
    a.states_seen.clear()
    a.previews_seen.clear()
    a.link_to_save[0] = ""
    reset_dispatcher_caches()
    clear_registry()
    get_settings.cache_clear()
    reset_broadcast_client_for_testing()


@pytest.fixture
async def ops() -> AsyncIterator[AsyncSession]:
    embedding = AsyncMock()
    embedding.encode_one.return_value = h.EMBEDDING
    embedding.encode.return_value = [h.EMBEDDING]
    embedding.dimension = 384
    await h.register_child(embedding)
    await a.register_download_op(embedding)
    async with get_sessionmaker()() as session:
        for op_id, handler in (
            (a.PARENT_OP_ID, "download_parent_composite"),
            (a.STATE_OP_ID, "saved_link_composite"),
        ):
            await h.register_composite(
                session, op_id, handler, module="tests._approval_address_helpers"
            )
        yield session


async def _call(op_id: str, params: dict[str, Any]) -> OperationResult:
    return await dispatch(
        operator=h.operator(),
        connector_id=h.CONNECTOR_ID,
        op_id=op_id,
        target=None,
        params=params,
    )


async def _wait(op_id: str, params: dict[str, Any]) -> ApprovalRequest:
    result = await _call(op_id, params)
    assert result.status == "awaiting_approval", result.error
    return await h.request(UUID(result.extras["approval_request_id"]))


async def _run(request_id: UUID) -> OperationResult:
    approved = await h.approve(request_id)
    result: OperationResult = await resume_dispatch_after_approval(
        operator=h.operator(sub="op-approver"), request=approved, params=None
    )
    return result


def _assert_row_parent_target(parent: dict[str, Any]) -> None:
    """The parent's target record on the row holds only its id, its host and its hash.

    So the row's parent cannot carry a free text field unseen. The host is a
    plain host name or null; a parent with no target records null.
    """
    record = parent.get("target")
    if record is not None:
        assert set(record) == {"id", "fqdn", "hash"}
        assert is_plain_host_name(record["fqdn"])


def _row_text(row: ApprovalRequest) -> str:
    """Every column of the stored row, the card too, as one text."""
    columns = ApprovalRequest.__table__.columns
    return "\n".join(f"{c.name}={getattr(row, c.name)!r}" for c in columns)


async def _store_entries(request_id: UUID) -> int:
    async with get_sessionmaker()() as s:
        rows = await s.scalars(
            select(ApprovalExecutionPayload).where(
                ApprovalExecutionPayload.request_id == request_id
            )
        )
        return len(list(rows))


async def _end(request_id: UUID, how: str) -> None:
    """End the request: an approved run, or an end without a run."""
    if how == "run":
        result = await _run(request_id)
        assert result.status == "ok", result.error
        return
    async with get_sessionmaker()() as s:
        if how == "reject":
            await reject_request(s, request_id, operator=h.operator(sub="op-approver"), reason="no")
        elif how == "withdraw":
            await withdraw_request(s, request_id, operator=h.operator(), reason="no")
        else:
            row = await s.get(ApprovalRequest, request_id)
            assert row is not None
            row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
            await s.flush()
            await expire_stale_requests(s, operator=expiry_operator(h.TENANT_ID))
        await s.commit()


@pytest.mark.parametrize("how", ["run", "reject", "withdraw", "expire"])
@pytest.mark.parametrize("form", sorted(_FORMS))
async def test_a_secret_part_of_an_address_stays_off_the_stored_request(
    ops: AsyncSession, form: str, how: str
) -> None:
    params = _FORMS[form]()

    row = await _wait(a.DOWNLOAD_OP_ID, params)

    assert row.params is None
    assert row.execution_handle is not None
    assert await _store_entries(row.id) == 1
    assert a.VALUE not in _row_text(row)

    await _end(row.id, how)

    after = await h.request(row.id)
    assert after.params is None
    assert a.VALUE not in _row_text(after)
    assert await _store_entries(row.id) == 0
    assert a.received == ([(a.DOWNLOAD_OP_ID, params)] if how == "run" else [])


async def test_the_card_shows_the_address_with_its_secret_part_replaced(
    ops: AsyncSession,
) -> None:
    login = await _wait(a.DOWNLOAD_OP_ID, {"source_address": a.with_login(), "name": "web"})
    query = await _wait(a.DOWNLOAD_OP_ID, {"source_address": a.with_query("token")})
    no_scheme = await _wait(
        a.DOWNLOAD_OP_ID, {"source_address": a.with_login(scheme=None, slashes=False)}
    )

    assert login.proposed_effect["params_echo"] == {
        "source_address": a.with_login().replace(_LOGIN, ADDRESS_SECRET_MARKER),
        "name": "web",
    }
    shown_query = query.proposed_effect["params_echo"]["source_address"]
    assert shown_query.startswith("".join(["https", "://", a.HOST, "/a/index", "?", "page=1"]))
    assert a.VALUE not in shown_query
    assert no_scheme.proposed_effect["params_echo"] == {
        "source_address": ADDRESS_SECRET_MARKER + "@" + a.HOST + "/a/index"
    }


@pytest.mark.parametrize("how", ["run", "reject", "withdraw"])
async def test_a_secret_in_the_path_of_a_declared_input_stays_off_the_request_and_its_card(
    ops: AsyncSession, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    monkeypatch.setitem(
        op_classes._HIDDEN_STORED_PARAMS,
        a.DOWNLOAD_OP_ID,
        ("source_address", lambda params: True, None),
    )
    params = {"source_address": a.with_path_part(), "name": "web"}

    row = await _wait(a.DOWNLOAD_OP_ID, params)

    assert row.params is None
    assert row.execution_handle is not None
    assert row.proposed_effect["params_echo"] == {
        "source_address": _PARAM_MARKER,
        "name": "web",
    }
    assert a.VALUE not in _row_text(row)

    await _end(row.id, how)

    after = await h.request(row.id)
    assert after.params is None
    assert a.VALUE not in _row_text(after)
    assert a.received == ([(a.DOWNLOAD_OP_ID, params)] if how == "run" else [])


async def test_only_a_declared_input_gets_its_path_part_hidden(
    ops: AsyncSession,
) -> None:
    """A secret in the path of an address is hidden for an input the operation declares."""
    params = {"source_address": a.with_path_part()}

    row = await _wait(a.DOWNLOAD_OP_ID, params)

    assert row.params == params
    assert row.execution_handle is None


@pytest.mark.parametrize("how", ["run", "reject"])
async def test_a_step_keeps_the_address_in_its_parents_params_off_the_request(
    ops: AsyncSession, how: str
) -> None:
    parent_params = {"vm": "vm-1", "source_address": a.with_login()}

    row = await _wait(a.PARENT_OP_ID, parent_params)

    assert row.op_id == h.STEP_A
    assert row.params is None
    assert row.resume_parent is not None
    assert set(row.resume_parent) <= {"op_id", "request_sent", "target"}
    _assert_row_parent_target(row.resume_parent)
    assert row.resume_parent["op_id"] == a.PARENT_OP_ID
    assert row.execution_handle is not None
    assert a.VALUE not in _row_text(row)

    await _end(row.id, how)

    after = await h.request(row.id)
    assert after.resume_parent is not None
    assert set(after.resume_parent) <= {"op_id", "request_sent", "target"}
    _assert_row_parent_target(after.resume_parent)
    assert a.VALUE not in _row_text(after)
    assert await _store_entries(row.id) == 0
    runs = 2 if how == "run" else 1
    assert a.received == [(a.PARENT_OP_ID, parent_params)] * runs


@pytest.mark.parametrize("how", ["run", "withdraw"])
async def test_a_step_keeps_a_link_in_its_parents_saved_state_off_the_request(
    ops: AsyncSession, how: str
) -> None:
    a.link_to_save[0] = a.with_query("sig")

    row = await _wait(a.STATE_OP_ID, {"vm": "vm-1"})

    assert row.op_id == h.STEP_A
    assert row.resume_parent is not None
    assert set(row.resume_parent) <= {"op_id", "request_sent", "target"}
    _assert_row_parent_target(row.resume_parent)
    assert row.execution_handle is not None
    assert a.VALUE not in _row_text(row)

    await _end(row.id, how)

    assert a.VALUE not in _row_text(await h.request(row.id))
    assert a.states_seen == ([{"link": a.with_query("sig")}] if how == "run" else [])


async def test_a_card_text_that_repeats_the_address_shows_it_with_the_secret_part_replaced(
    ops: AsyncSession,
) -> None:
    async def _card(ctx: PreviewContext) -> dict[str, Any]:
        return {
            "item_id": "item-7",
            "from": ctx.params["source_address"],
            "note": "copies " + ctx.params["source_address"] + " to the store",
        }

    register_preview_builder(a.DOWNLOAD_OP_ID, _card)
    params = {"source_address": a.with_login()}
    shown = a.with_login().replace(_LOGIN, ADDRESS_SECRET_MARKER)

    row = await _wait(a.DOWNLOAD_OP_ID, params)

    assert row.proposed_effect["preview"] == {
        "item_id": "item-7",
        "from": shown,
        "note": "copies " + shown + " to the store",
    }
    assert a.VALUE not in _row_text(row)
    result = await _run(row.id)
    assert result.status == "ok", result.error
    assert a.received == [(a.DOWNLOAD_OP_ID, params)]


async def test_a_card_field_that_repeats_an_input_is_shown_hidden_and_the_run_reads_it_as_built(
    ops: AsyncSession,
) -> None:
    looks_like_login = "f:directory-7:" + "person" + "@" + a.HOST
    built = {"user": {"id": looks_like_login}, "grant": {"user_id": looks_like_login}}

    async def _card(ctx: PreviewContext) -> dict[str, Any]:
        return {"user": {"id": ctx.params["user_id"]}, "grant": {"user_id": ctx.params["user_id"]}}

    register_preview_builder(a.DOWNLOAD_OP_ID, _card)

    row = await _wait(a.DOWNLOAD_OP_ID, {"user_id": looks_like_login})

    assert row.proposed_effect["preview"] == {
        "user": {"id": ADDRESS_SECRET_MARKER + "@" + a.HOST},
        "grant": {"user_id": looks_like_login},
    }
    assert row.proposed_effect[STORED_PREVIEW_DIFFERS] is True
    assert row.params is None
    result = await _run(row.id)
    assert result.status == "ok", result.error
    assert a.received == [(a.DOWNLOAD_OP_ID, {"user_id": looks_like_login})]
    assert a.previews_seen == [built]


def _spec(link: str) -> dict[str, Any]:
    return {"source": {"address": link, "path": "apps/web"}, "sync": True}


@pytest.mark.parametrize("how", ["run", "reject", "withdraw", "expire"])
@pytest.mark.parametrize(
    "link",
    [
        a.with_query("sig", separator=";"),
        a.with_login(scheme=None, slashes=False),
        a.two_logins(","),
    ],
    ids=["query_semicolon", "login_no_scheme", "list"],
)
async def test_a_card_that_copies_a_nested_input_holds_no_secret_part(
    ops: AsyncSession, link: str, how: str
) -> None:
    async def _card(ctx: PreviewContext) -> dict[str, Any]:
        return {"before_spec": _spec(a.HOST), "after_spec": ctx.params["spec"]}

    register_preview_builder(a.DOWNLOAD_OP_ID, _card)
    params = {"name": "web", "spec": _spec(link)}

    row = await _wait(a.DOWNLOAD_OP_ID, params)

    assert a.VALUE not in _row_text(row)
    assert a.OTHER_VALUE not in _row_text(row)
    assert row.params is None
    assert row.proposed_effect["preview"]["before_spec"] == _spec(a.HOST)
    assert row.proposed_effect["preview"]["after_spec"]["source"]["path"] == "apps/web"
    assert row.proposed_effect[STORED_PREVIEW_DIFFERS] is True

    await _end(row.id, how)

    after = await h.request(row.id)
    assert a.VALUE not in _row_text(after)
    assert a.OTHER_VALUE not in _row_text(after)
    assert await _store_entries(row.id) == 0
    ran = how == "run"
    assert a.received == ([(a.DOWNLOAD_OP_ID, params)] if ran else [])
    built = {"before_spec": _spec(a.HOST), "after_spec": _spec(link)}
    assert a.previews_seen == ([built] if ran else [])


@pytest.mark.parametrize("moved", [False, True])
async def test_the_checks_before_the_run_compare_with_the_card_as_built(
    ops: AsyncSession, monkeypatch: pytest.MonkeyPatch, moved: bool
) -> None:
    """The real state check compares the live card with the card as built.

    The card shows the address as the object is now (a state pin on its key).
    The stored card hides the secret part of the address; the card as built
    and the live card hold the whole address. So the run goes ahead only when
    the check compares with the card as built. When the object moved after
    the approval, the same check refuses the run.
    """
    live: dict[str, str] = {}

    async def _card(ctx: PreviewContext) -> dict[str, Any]:
        address = live.get("from", ctx.params["source_address"])
        return {"from": address, "from_available": True, "item_id": "item-7"}

    register_preview_builder(a.DOWNLOAD_OP_ID, _card)
    monkeypatch.setattr(approval_state_pin, "_PINNED", dict(approval_state_pin._PINNED))
    approval_state_pin.register_state_pin(a.DOWNLOAD_OP_ID, "from")
    params = {"source_address": a.with_login(scheme=None, slashes=False)}
    row = await _wait(a.DOWNLOAD_OP_ID, params)
    assert row.proposed_effect["preview"]["from"] != params["source_address"]
    if moved:
        live["from"] = a.HOST

    result = await _run(row.id)

    if moved:
        assert (result.extras or {}).get("error_code") == "object_changed_since_approval"
        assert a.received == []
    else:
        assert result.status == "ok", result.error
        assert a.received == [(a.DOWNLOAD_OP_ID, params)]
    assert a.VALUE not in _row_text(await h.request(row.id))


async def test_a_run_that_finds_no_built_preview_in_the_store_does_not_start(
    ops: AsyncSession,
) -> None:
    async def _card(ctx: PreviewContext) -> dict[str, Any]:
        return {"after_spec": ctx.params["spec"]}

    register_preview_builder(a.DOWNLOAD_OP_ID, _card)
    params = {"spec": _spec(a.with_query("sig", separator=";"))}
    row = await _wait(a.DOWNLOAD_OP_ID, params)
    # Approved while the built preview was still stored; it is lost before the run.
    approved = await h.approve(row.id)
    await _replace_store_entry(approved, {"params": params, "resume_parent": None})

    with pytest.raises(ApprovalHandoffMissingError):
        await resume_dispatch_after_approval(
            operator=h.operator(sub="op-approver"),
            request=await h.request(row.id),
            params=None,
        )

    assert a.received == []


async def test_a_second_run_of_a_call_whose_stored_preview_differs_needs_a_new_approval(
    ops: AsyncSession,
) -> None:
    async def _card(ctx: PreviewContext) -> dict[str, Any]:
        return {"from": ctx.params["source_address"]}

    register_preview_builder(a.DOWNLOAD_OP_ID, _card)
    params = {"source_address": a.with_login()}
    plain = {"source_address": a.HOST}
    differs = await h.approve((await _wait(a.DOWNLOAD_OP_ID, params)).id)
    as_built = await h.approve((await _wait(a.DOWNLOAD_OP_ID, plain)).id)

    assert _static_refusal(differs, params) is RerunRefusal.APPROVED_PREVIEW_USED
    assert _static_refusal(as_built, plain) is None


@pytest.mark.parametrize(
    "address",
    [
        "".join(["https", "://", a.HOST, "/a/index"]),
        "".join(["https", "://", a.HOST, "/a/index", "?", "key=7", "&", "auth=basic", "&page=2"]),
        "".join(["https", "://", a.HOST, "/a/index", "?", "token="]),
        "person" + "@" + a.HOST,
        "git" + "@" + a.HOST + ":team/repo.git",
        "web:1.25" + "@" + "sha256:" + "ab12" * 16,
        "",
    ],
    ids=["plain", "plain_query", "empty_value", "mail", "git", "image_digest", "empty"],
)
async def test_an_address_with_no_secret_part_is_stored_and_shown_as_sent(
    ops: AsyncSession, address: str
) -> None:
    params = {"source_address": address, "count": 3, "dry": False, "extra": None}

    row = await _wait(a.DOWNLOAD_OP_ID, params)

    assert row.params == params
    assert row.execution_handle is None
    assert row.proposed_effect["params_echo"]["source_address"] == address
    result = await _run(row.id)
    assert result.status == "ok", result.error
    assert a.received == [(a.DOWNLOAD_OP_ID, params)]


async def test_without_a_store_key_such_a_call_is_refused_and_nothing_is_stored(
    ops: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APPROVAL_HANDOFF_ENCRYPTION_KEY", "")
    get_settings.cache_clear()

    refused = await _call(a.DOWNLOAD_OP_ID, {"source_address": a.with_login()})
    step = await _call(a.PARENT_OP_ID, {"vm": "vm-1", "source_address": a.with_query("token")})
    plain = await _call(a.DOWNLOAD_OP_ID, {"source_address": a.HOST})

    assert refused.status == "denied", refused.error
    assert refused.extras["reason"] == HANDOFF_KEY_MISSING_REASON
    assert step.status == "denied", step.error
    assert step.extras["reason"] == HANDOFF_KEY_MISSING_REASON
    assert plain.status == "awaiting_approval", plain.error
    async with get_sessionmaker()() as s:
        rows = list((await s.execute(select(ApprovalRequest))).scalars())
    assert [r.params for r in rows] == [{"source_address": a.HOST}]


@pytest.mark.parametrize("how", ["run", "reject", "withdraw", "expire"])
async def test_a_request_stored_with_the_address_on_the_row_and_the_card_hides_it_at_its_end(
    ops: AsyncSession, how: str
) -> None:
    params = {"source_address": a.with_login(), "name": "web"}
    shown = {
        "source_address": a.with_login().replace(_LOGIN, ADDRESS_SECRET_MARKER),
        "name": "web",
    }
    row = await _wait(a.DOWNLOAD_OP_ID, {"name": "web"})
    async with get_sessionmaker()() as s:
        stored = await s.get(ApprovalRequest, row.id)
        assert stored is not None
        stored.params = params
        stored.params_hash = compute_params_hash(params)
        stored.proposed_effect = {
            **stored.proposed_effect,
            "params_echo": params,
            "preview": {"from": a.with_login(), "item_id": "item-7"},
        }
        await s.commit()
    assert a.VALUE in _row_text(await h.request(row.id))

    await _end(row.id, how)

    after = await h.request(row.id)
    assert after.params == shown
    assert after.proposed_effect["params_echo"] == shown
    assert after.proposed_effect["preview"] == {
        "from": shown["source_address"],
        "item_id": "item-7",
    }
    assert a.VALUE not in _row_text(after)
    ran = how == "run"
    assert a.received == ([(a.DOWNLOAD_OP_ID, params)] if ran else [])
    assert a.previews_seen == ([{"from": a.with_login(), "item_id": "item-7"}] if ran else [])


async def test_the_clean_up_of_requests_that_cannot_run_hides_the_address_on_the_card(
    ops: AsyncSession,
) -> None:
    params = {"source_address": a.with_login()}
    row = await _wait(a.DOWNLOAD_OP_ID, {"name": "web"})
    async with get_sessionmaker()() as s:
        stored = await s.get(ApprovalRequest, row.id)
        assert stored is not None
        stored.params = params
        stored.proposed_effect = {**stored.proposed_effect, "params_echo": params}
        stored.status = ApprovalRequestStatus.REJECTED.value
        await s.commit()

    count = await hide_values_of_requests_that_cannot_run()

    assert count.params_hidden == 1
    assert a.VALUE not in _row_text(await h.request(row.id))


@pytest.fixture
def checks_seen(monkeypatch: pytest.MonkeyPatch) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """A check of whether a download can run; it records the card preview and params it got."""
    seen: list[tuple[dict[str, Any], dict[str, Any]]] = []

    async def _check(
        preview: dict[str, Any], params: dict[str, Any], tenant_id: UUID, stored: bool
    ) -> str | None:
        if stored:
            seen.append((preview, params))
        return None

    monkeypatch.setitem(grant_approval._NOBODY_APPROVES, a.DOWNLOAD_OP_ID, _check)
    return seen


async def _replace_store_entry(row: ApprovalRequest, payload: dict[str, Any] | None) -> None:
    """Replace the stored copy of *row* with *payload*, or with a text that cannot be read."""
    async with get_sessionmaker()() as s:
        if payload is None:
            entry = (await s.scalars(select(ApprovalExecutionPayload))).one()
            entry.ciphertext = b"not a stored copy"
        else:
            await discard_handoff(s, row.id, row.tenant_id)
            await s.flush()
            handle = store_handoff(s, row.id, row.tenant_id, payload)
            stored = await s.get(ApprovalRequest, row.id)
            assert stored is not None
            stored.execution_handle = handle
        await s.commit()


async def test_the_check_of_a_stored_call_reads_the_call_as_it_was_sent(
    ops: AsyncSession, checks_seen: list[tuple[dict[str, Any], dict[str, Any]]]
) -> None:
    async def _card(ctx: PreviewContext) -> dict[str, Any]:
        return {"after_spec": ctx.params["spec"]}

    register_preview_builder(a.DOWNLOAD_OP_ID, _card)
    params = {"spec": _spec(a.with_query("sig", separator=";"))}
    row = await _wait(a.DOWNLOAD_OP_ID, params)

    assert await stored_call_cannot_run(row) is None

    assert checks_seen == [({"after_spec": params["spec"]}, params)]
    assert await _store_entries(row.id) == 1


@pytest.mark.parametrize("how", ["gone", "unreadable"])
async def test_a_stored_call_whose_stored_copy_cannot_be_read_cannot_run(
    ops: AsyncSession, checks_seen: list[tuple[dict[str, Any], dict[str, Any]]], how: str
) -> None:
    row = await _wait(a.DOWNLOAD_OP_ID, {"source_address": a.with_login()})
    if how == "gone":
        async with get_sessionmaker()() as s:
            await discard_handoff(s, row.id, row.tenant_id)
            await s.commit()
    else:
        await _replace_store_entry(row, None)

    assert await stored_call_cannot_run(row) == STORED_CALL_UNREADABLE

    assert checks_seen == []


@pytest.mark.parametrize("how", ["gone", "unreadable"])
async def test_a_stored_call_of_an_operation_with_no_check_whose_stored_copy_is_lost_cannot_run(
    ops: AsyncSession, how: str
) -> None:
    assert not grant_approval.has_cannot_run_check(a.DOWNLOAD_OP_ID)
    row = await _wait(a.DOWNLOAD_OP_ID, {"source_address": a.with_login()})
    assert row.execution_handle is not None
    assert await stored_call_cannot_run(row) is None
    if how == "gone":
        async with get_sessionmaker()() as s:
            await discard_handoff(s, row.id, row.tenant_id)
            await s.commit()
    else:
        await _replace_store_entry(row, None)

    assert await stored_call_cannot_run(row) == STORED_CALL_UNREADABLE


async def test_a_stored_call_of_an_operation_with_no_check_and_a_lost_built_preview_cannot_run(
    ops: AsyncSession,
) -> None:
    async def _card(ctx: PreviewContext) -> dict[str, Any]:
        return {"after_spec": ctx.params["spec"]}

    assert not grant_approval.has_cannot_run_check(a.DOWNLOAD_OP_ID)
    register_preview_builder(a.DOWNLOAD_OP_ID, _card)
    params = {"spec": _spec(a.with_query("sig", separator=";"))}
    row = await _wait(a.DOWNLOAD_OP_ID, params)
    assert row.proposed_effect[STORED_PREVIEW_DIFFERS] is True
    await _replace_store_entry(row, {"params": params, "resume_parent": None})

    assert await stored_call_cannot_run(await h.request(row.id)) == STORED_CALL_UNREADABLE


async def test_a_call_of_an_operation_with_no_check_and_no_stored_copy_can_run(
    ops: AsyncSession,
) -> None:
    row = await _wait(a.DOWNLOAD_OP_ID, {"name": "web"})
    assert row.execution_handle is None

    assert await stored_call_cannot_run(row) is None


async def test_a_stored_call_whose_built_preview_is_not_in_the_store_cannot_run(
    ops: AsyncSession, checks_seen: list[tuple[dict[str, Any], dict[str, Any]]]
) -> None:
    async def _card(ctx: PreviewContext) -> dict[str, Any]:
        return {"after_spec": ctx.params["spec"]}

    register_preview_builder(a.DOWNLOAD_OP_ID, _card)
    params = {"spec": _spec(a.with_query("sig", separator=";"))}
    row = await _wait(a.DOWNLOAD_OP_ID, params)
    assert row.proposed_effect[STORED_PREVIEW_DIFFERS] is True
    await _replace_store_entry(row, {"params": params, "resume_parent": None})

    assert await stored_call_cannot_run(await h.request(row.id)) == STORED_CALL_UNREADABLE

    assert checks_seen == []


async def test_a_stored_call_with_no_stored_copy_and_a_preview_that_differs_cannot_run(
    ops: AsyncSession, checks_seen: list[tuple[dict[str, Any], dict[str, Any]]]
) -> None:
    row = await _wait(a.DOWNLOAD_OP_ID, {"name": "web"})
    assert row.execution_handle is None
    row.proposed_effect = {**row.proposed_effect, STORED_PREVIEW_DIFFERS: True}

    assert await stored_call_cannot_run(row) == STORED_CALL_UNREADABLE

    assert checks_seen == []


async def test_a_second_tenant_cannot_read_approve_or_run_the_stored_call_of_the_first(
    ops: AsyncSession, checks_seen: list[tuple[dict[str, Any], dict[str, Any]]]
) -> None:
    params = {"source_address": a.with_login()}
    row = await _wait(a.DOWNLOAD_OP_ID, params)
    other = h.operator(sub="op-approver", tenant_id=_OTHER_TENANT_ID)
    # A request of the second tenant that names the stored copy of the first.
    copied = ApprovalRequest(
        **{
            c.name: getattr(row, c.name)
            for c in ApprovalRequest.__table__.columns
            if c.name != "tenant_id"
        },
        tenant_id=_OTHER_TENANT_ID,
    )

    assert await stored_call_cannot_run(copied) == STORED_CALL_UNREADABLE
    assert checks_seen == []
    async with get_sessionmaker()() as s:
        with pytest.raises(ApprovalNotFoundError):
            await approve_request(s, row.id, operator=other, params=None)
    approved = await h.approve(row.id)
    with pytest.raises(ApprovalNotFoundError):
        await resume_dispatch_after_approval(operator=other, request=approved, params=None)

    assert a.received == []
    assert await _store_entries(row.id) == 1
    result = await resume_dispatch_after_approval(
        operator=h.operator(sub="op-approver"), request=approved, params=None
    )
    assert result.status == "ok", result.error
    assert a.received == [(a.DOWNLOAD_OP_ID, params)]


@pytest.mark.parametrize("moved", [False, True])
async def test_the_object_check_reads_the_blast_radius_as_built(
    ops: AsyncSession, monkeypatch: pytest.MonkeyPatch, moved: bool
) -> None:
    """The object check compares the live object with the card as built.

    A federated user id (``f:<directory>:<name>@<host>``) reads like an
    address with a login, so the stored card hides its first part. The
    card also holds the ``blast_radius`` block at its top level, and the
    object check reads it there first. So an unchanged object runs only
    when that block comes back as built too. An object that changed after
    the approval is still refused.
    """
    user_id = "f:directory:person" + "@" + a.HOST
    live: dict[str, str] = {}

    async def _card(ctx: PreviewContext) -> dict[str, Any]:
        obj = {"id": live.get("id", ctx.params["user_id"]), "kind": "user"}
        return {"blast_radius": {"object": obj, "children": [], "irreversibility": "reversible"}}

    register_preview_builder(a.DOWNLOAD_OP_ID, _card)
    params = {"user_id": user_id}
    row = await _wait(a.DOWNLOAD_OP_ID, params)
    assert row.proposed_effect["blast_radius"]["object"]["id"] != user_id
    assert row.proposed_effect[STORED_PREVIEW_DIFFERS] is True
    # The object check runs for a request with a stored preview hash; the
    # preview hash check itself is not what this test is about.
    async with get_sessionmaker()() as s:
        stored = await s.get(ApprovalRequest, row.id)
        assert stored is not None
        stored.preview_hash = "sha256:" + "0" * 64
        await s.commit()

    async def _same_preview(*_args: Any, **_kwargs: Any) -> bool:
        return False

    monkeypatch.setattr(approval_queue, "preview_changed_since_request", _same_preview)
    if moved:
        live["id"] = "f:directory:other" + "@" + a.HOST

    result = await _run(row.id)

    if moved:
        assert (result.extras or {}).get("error_code") == "object_changed_since_approval"
        assert a.received == []
    else:
        assert result.status == "ok", result.error
        assert a.received == [(a.DOWNLOAD_OP_ID, params)]
    stored_card = (await h.request(row.id)).proposed_effect
    assert stored_card["blast_radius"]["object"]["id"] != user_id
