# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A secret-named field inside a text param is not readable on an approval request.

Through the real doors, with signed test logins, on the stored policy of
``test_policy_switch_cells_routes.py``. One rule decides: when the text
step of the default view changes a text param, the call is kept like a
call with a secret-named param.

* A waiting call with such a text param (JSON, YAML or XML): the row holds
  no params, the encrypted one-time store holds them, a second person who
  reads the request does not see the value, and nothing stays on the row
  after the request ends. The approved call gets the full text.
* The card runs the text step after the value-shape engine, so it hides
  all the engine hides and the value of a secret-named field on top. The
  text step also runs over a card that a connector's builder made.
* A text with a character no reader can encode (a lone surrogate) is hidden
  whole on the card and in an answer, and the call is kept in the store.
* The park check and the card read a text param in a worker thread, so
  other work goes on meanwhile.
* Controls: a text with no secret-named field is stored and shown as it is;
  a param named ``password`` is kept as it was.
"""

from __future__ import annotations

import asyncio
import json
import threading
import uuid
from typing import Any
from unittest.mock import AsyncMock

import pytest

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations import _preview, approval_queue, register_typed_operation
from meho_backplane.operations._preview import PreviewContext, register_preview_builder
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.redaction.secret_fields import SECRET_FIELD_MARKER
from tests._hard_to_undo_helpers import service_client
from tests._oidc_jwt_helpers import mint_token
from tests.test_policy_switch_cells import _NONE, _PRODUCT, _caller
from tests.test_policy_switch_cells_routes import (
    _CONNECTOR,
    _TARGET,
    TENANT,
    _env,
    _token,
    stored_policy,
)

__all__ = ["_env", "stored_policy"]

_WRITE = "cellbox.cfg.put"
_COPY = "cellbox.cfg.copy"
_READ = "cellbox.cfg.read"

#: A text with a lone surrogate, which no YAML reader can encode.
_SURROGATE_TEXT = "a: \ud800\npassword: x1madeupS1\n"

_PLAIN_TEXT = "host=db.example.test\nport=5432\n"

#: Each text param of a waiting call, with its made-up value.
_PARAM_TEXTS: dict[str, tuple[str, str]] = {
    "json": ('{"db": {"host": "db", "password": "x1madeupG7"}}', "x1madeupG7"),
    "yaml": ("db:\n  dbPassword: x1madeupH8\n", "x1madeupH8"),
    "xml": ("<db><password>x1madeupJ9</password></db>", "x1madeupJ9"),
}

#: What the write handler got, in order.
_WRITTEN: list[dict[str, Any]] = []


async def cfg_put(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target
    _WRITTEN.append(dict(params))
    return {"done": True}


def _embedding() -> AsyncMock:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    return embedding


async def _register(op_id: str, handler: Any, level: str, effect: str) -> None:
    await register_typed_operation(
        **_PRODUCT,
        op_id=op_id,
        handler=handler,
        summary="Work on the config of a box.",
        description="Reads or writes the config text of one box of a made-up product.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level=level,
        requires_approval=False,
        embedding_service=_embedding(),
        **{**_NONE, "effect": effect},
    )


def _body(op_id: str, params: dict[str, Any]) -> dict[str, Any]:
    return {"connector_id": _CONNECTOR, "op_id": op_id, "target": _TARGET, "params": params}


async def _park(ac: Any, key: Any, params: dict[str, Any]) -> ApprovalRequest:
    called = await ac.post(
        "/api/v1/operations/call",
        json=_body(_WRITE, params),
        headers={"Authorization": f"Bearer {_token(key, 'service_agent', 'Admin')}"},
    )
    assert called.json()["status"] == "awaiting_approval", called.text
    async with get_sessionmaker()() as session:
        row = await session.get(
            ApprovalRequest, uuid.UUID(called.json()["extras"]["approval_request_id"])
        )
    assert row is not None
    return row


async def _read_as_another_person(ac: Any, key: Any, row: ApprovalRequest) -> str:
    reader = mint_token(
        key, sub="person-other-operator", tenant_id=str(TENANT), tenant_role="operator"
    )
    headers = {"Authorization": f"Bearer {reader}"}
    one = await ac.get(f"/api/v1/approvals/{row.id}", headers=headers)
    listed = await ac.get("/api/v1/approvals", headers=headers)
    assert (one.status_code, listed.status_code) == (200, 200)
    return one.text + listed.text


@pytest.mark.asyncio
@pytest.mark.parametrize("form", sorted(_PARAM_TEXTS))
async def test_a_text_param_with_a_secret_named_field_is_kept_off_the_row(
    stored_policy: uuid.UUID, form: str
) -> None:
    del stored_policy
    await _register(_WRITE, cfg_put, "dangerous", "change")
    text, value = _PARAM_TEXTS[form]
    async with service_client() as (ac, key):
        row = await _park(ac, key, {"name": "app", "content": text})
        seen = await _read_as_another_person(ac, key, row)
        withdrawn = await ac.post(
            f"/api/v1/approvals/{row.id}/withdraw",
            json={},
            headers={"Authorization": f"Bearer {_token(key, 'service_agent', 'Admin')}"},
        )

    assert (row.params, row.execution_handle is not None) == (None, True)
    assert value not in json.dumps(row.proposed_effect, default=str)
    assert value not in seen
    assert withdrawn.status_code == 200, withdrawn.text
    async with get_sessionmaker()() as session:
        ended = await session.get(ApprovalRequest, row.id)
    assert ended is not None
    assert value not in json.dumps([ended.params, ended.proposed_effect], default=str)


@pytest.mark.asyncio
async def test_the_approved_call_gets_the_full_text(stored_policy: uuid.UUID) -> None:
    del stored_policy
    await _register(_WRITE, cfg_put, "dangerous", "change")
    _WRITTEN.clear()
    text, _ = _PARAM_TEXTS["yaml"]
    async with service_client() as (ac, key):
        row = await _park(ac, key, {"name": "app", "content": text})
    approver = _caller("person", "Admin")
    async with get_sessionmaker()() as session:
        request = await approve_request(session, row.id, operator=approver, params=None)
        await session.commit()

    result = await resume_dispatch_after_approval(operator=approver, request=request, params=None)

    assert result.status == "ok", result
    assert [{"name": "app", "content": text}] == _WRITTEN


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("params", "kept_off_the_row"),
    [
        pytest.param({"name": "app", "content": _PLAIN_TEXT}, False, id="plain-text"),
        pytest.param({"name": "app", "password": "x1madeupK1"}, True, id="secret-named-param"),
    ],
)
async def test_the_controls_keep_their_answer(
    stored_policy: uuid.UUID, params: dict[str, Any], kept_off_the_row: bool
) -> None:
    del stored_policy
    await _register(_WRITE, cfg_put, "dangerous", "change")
    async with service_client() as (ac, key):
        row = await _park(ac, key, params)
        seen = await _read_as_another_person(ac, key, row)

    if kept_off_the_row:
        assert row.params is None
        assert "x1madeupK1" not in seen
    else:
        assert row.params == params
        assert "db.example.test" in seen


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("content", "kept_off_the_row"),
    [
        pytest.param("secrets:\n  - name: builder-token\n", True, id="a-list-of-references"),
        pytest.param(
            "secrets:\n  name: app\n  primary: x1madeupQ4\n", True, id="a-map-with-a-name"
        ),
        pytest.param("secrets: x1madeupR5\n", True, id="a-text"),
        pytest.param("db:\n  host: db\n# password: x1madeupT7\n", True, id="a-comment-line"),
        pytest.param("snmp:\n  community: x1madeupU8\n", True, id="an-snmp-community"),
        pytest.param(
            "db: {host: db}\n# <password>x1madeupV9</password>\n", True, id="xml-in-a-comment"
        ),
        pytest.param("secrets: {}\n", False, id="an-empty-map"),
        pytest.param("password: true\n", False, id="a-flag"),
    ],
)
async def test_a_text_the_text_step_changes_is_kept_off_the_row(
    stored_policy: uuid.UUID, content: str, kept_off_the_row: bool
) -> None:
    del stored_policy
    await _register(_WRITE, cfg_put, "dangerous", "change")
    async with service_client() as (ac, key):
        row = await _park(ac, key, {"name": "app", "content": content})

    assert (row.params is None) is kept_off_the_row, row.params


#: A private key with no END line: the engine's key rule reads the BEGIN line
#: and the body line after it. The body is made up.
# Joined at run time, as in ``test_capture_secret_scan.py``: the secret scan
# of the repository reads no key marker in this file.
_KEY_LINE = "private_key: -----BEGIN " + "PRIVATE KEY-----"
_KEY_BODY = "x1madeup" * 8


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("content", "shown"),
    [
        # main's card: "private_key: [REDACTED:pem_private_key]"
        pytest.param(
            f"{_KEY_LINE}\n{_KEY_BODY}\n",
            'private_key: "[REDACTED:param_name]"',
            id="one-text",
        ),
        # main's card: ["private_key: [REDACTED:pem_private_key]", "[REDACTED:pem_private_key]"]
        pytest.param(
            [_KEY_LINE, _KEY_BODY],
            ['private_key: "[REDACTED:param_name]"', "[REDACTED:pem_private_key]"],
            id="two-rows",
        ),
    ],
)
async def test_the_card_hides_a_key_body_the_engine_hides(
    stored_policy: uuid.UUID, content: Any, shown: Any
) -> None:
    del stored_policy
    await _register(_WRITE, cfg_put, "dangerous", "change")
    async with service_client() as (ac, key):
        row = await _park(ac, key, {"name": "app", "content": content})
        seen = await _read_as_another_person(ac, key, row)

    assert row.proposed_effect is not None
    assert row.proposed_effect["params_echo"]["content"] == shown
    assert _KEY_BODY not in json.dumps(row.proposed_effect, default=str)
    assert _KEY_BODY not in seen


async def _copy_into_card(ctx: PreviewContext) -> dict[str, Any]:
    return {"description": ctx.params["content"], "steps": [ctx.params["content"]]}


@pytest.mark.asyncio
async def test_a_card_a_connector_builds_hides_a_field_in_a_text(
    stored_policy: uuid.UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    del stored_policy
    # A copy of the table, so the builder of this test leaves with the test.
    monkeypatch.setattr(_preview, "_PREVIEW_BUILDERS", dict(_preview._PREVIEW_BUILDERS))
    register_preview_builder(_COPY, _copy_into_card)
    await _register(_COPY, cfg_put, "dangerous", "change")
    content = '{"db": {"host": "db", "password": "x1madeupW1"}}'
    async with service_client() as (ac, key):
        called = await ac.post(
            "/api/v1/operations/call",
            json=_body(_COPY, {"name": "app", "content": content}),
            headers={"Authorization": f"Bearer {_token(key, 'service_agent', 'Admin')}"},
        )
        assert called.json()["status"] == "awaiting_approval", called.text
        request_id = uuid.UUID(called.json()["extras"]["approval_request_id"])
        async with get_sessionmaker()() as session:
            row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        seen = await _read_as_another_person(ac, key, row)

    assert row.params is None
    assert row.proposed_effect is not None
    assert row.proposed_effect["preview"]["description"] == (
        '{"db": {"host": "db", "password": "[REDACTED:param_name]"}}'
    )
    assert "x1madeupW1" not in json.dumps(row.proposed_effect, default=str)
    assert "x1madeupW1" not in seen


@pytest.mark.asyncio
async def test_a_text_with_a_lone_surrogate_is_kept_in_the_store(
    stored_policy: uuid.UUID,
) -> None:
    del stored_policy
    await _register(_WRITE, cfg_put, "dangerous", "change")
    # Sent as escaped JSON: the reader of the request makes the lone surrogate.
    body = json.dumps(_body(_WRITE, {"name": "app", "content": _SURROGATE_TEXT}))
    async with service_client() as (ac, key):
        called = await ac.post(
            "/api/v1/operations/call",
            content=body,
            headers={
                "Authorization": f"Bearer {_token(key, 'service_agent', 'Admin')}",
                "Content-Type": "application/json",
            },
        )
        assert called.json()["status"] == "awaiting_approval", called.text
        request_id = uuid.UUID(called.json()["extras"]["approval_request_id"])
        async with get_sessionmaker()() as session:
            row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        seen = await _read_as_another_person(ac, key, row)

    assert (row.params, row.execution_handle is not None) == (None, True)
    assert row.proposed_effect is not None
    assert row.proposed_effect["params_echo"]["content"] == SECRET_FIELD_MARKER
    assert "x1madeupS1" not in seen


async def cfg_read(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target, params
    return {"content": _SURROGATE_TEXT}


@pytest.mark.asyncio
async def test_an_answer_text_with_a_lone_surrogate_is_hidden_whole(
    stored_policy: uuid.UUID,
) -> None:
    del stored_policy
    await _register(_READ, cfg_read, "safe", "read")
    async with service_client() as (ac, key):
        answer = await ac.post(
            "/api/v1/operations/call",
            json=_body(_READ, {}),
            headers={"Authorization": f"Bearer {_token(key, 'service_agent', 'Admin')}"},
        )

    assert (answer.status_code, answer.json()["status"]) == (200, "ok"), answer.text
    assert answer.json()["result"]["content"] == SECRET_FIELD_MARKER


@pytest.mark.asyncio
async def test_other_work_goes_on_while_a_text_param_is_read(
    stored_policy: uuid.UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The park check and the card read the text in a worker thread.

    Each read of the text waits for the event loop to answer. On the loop
    thread itself no answer can come, and the wait ends with ``False``.
    """
    del stored_policy
    await _register(_WRITE, cfg_put, "dangerous", "change")
    waiting: list[threading.Event] = []
    answered: list[bool] = []

    def _waits_for_other_work(real: Any) -> Any:
        def read(node: Any, **kwargs: Any) -> Any:
            if "x1madeupT1" in json.dumps(node, default=str):
                event = threading.Event()
                waiting.append(event)
                answered.append(event.wait(5))
            return real(node, **kwargs)

        return read

    for module in (approval_queue, _preview):
        monkeypatch.setattr(
            module,
            "hide_secret_text_leaves",
            _waits_for_other_work(module.hide_secret_text_leaves),
        )

    async def _other_work() -> None:
        while True:
            for event in waiting:
                event.set()
            await asyncio.sleep(0.01)

    other = asyncio.create_task(_other_work())
    try:
        async with service_client() as (ac, key):
            # A JSON text: the value-shape engine leaves it, so the card's
            # text step reads the value too.
            content = '{"db": {"password": "x1madeupT1"}}'
            row = await _park(ac, key, {"name": "app", "content": content})
    finally:
        other.cancel()

    assert row.params is None
    assert len(answered) >= 2
    assert all(answered), answered
