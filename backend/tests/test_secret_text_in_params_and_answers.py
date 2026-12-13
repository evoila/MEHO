# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A secret-named field inside a text is hidden in an answer and on an approval request.

Through the real doors, with signed test logins, on the stored policy of
``test_policy_switch_cells_routes.py``:

* An answer: a read returns texts. A ``key=value`` line, a YAML line and a
  JSON text with a secret-named field reach the caller hidden over REST and
  over MCP, and the raw copy of the audit row holds no value.
* A waiting call: a param that is a text with a secret-named field (JSON,
  YAML or ``key=value``) is kept like a secret-named param. The row holds no
  params, the encrypted one-time store holds them, a second person who reads
  the request does not see the value, and nothing stays on the row after
  the request ends. The approved call gets the full text.
* Controls: a text with no secret-named field is stored and shown as it is;
  a param named ``password`` is kept as it was.
"""

from __future__ import annotations

import json
import uuid
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog
from meho_backplane.operations import register_typed_operation
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from tests._hard_to_undo_helpers import service_client
from tests._oidc_jwt_helpers import mint_token
from tests.test_policy_switch_cells import _NONE, _PRODUCT, _caller
from tests.test_policy_switch_cells_routes import (
    _CONNECTOR,
    _TARGET,
    TENANT,
    _env,
    _mcp,
    _token,
    stored_policy,
)

__all__ = ["_env", "stored_policy"]

_READ = "cellbox.cfg.read"
_WRITE = "cellbox.cfg.put"

#: Each text of the answer, with the made-up value that must not reach the caller.
_ANSWER_TEXTS: dict[str, str] = {
    "dbPassword=x1madeupA1\n": "x1madeupA1",
    "password=ab12cd\n": "ab12cd",
    "aws_secret_access_key = x1madeupB2\n": "x1madeupB2",
    "jwtSecret=x1madeupC3\n": "x1madeupC3",
    "encryptionKey=x1madeupD4\n": "x1madeupD4",
    "db:\n  password: x1madeupE5\n": "x1madeupE5",
    '{"password": "x1madeupF6"}': "x1madeupF6",
}
_PLAIN_TEXT = "host=db.example.test\nport=5432\n"

#: Each text param of a waiting call, with its made-up value.
_PARAM_TEXTS: dict[str, tuple[str, str]] = {
    "json": ('{"db": {"host": "db", "password": "x1madeupG7"}}', "x1madeupG7"),
    "yaml": ("db:\n  dbPassword: x1madeupH8\n", "x1madeupH8"),
    "key-value": ("dbPassword=x1madeupJ9\n", "x1madeupJ9"),
}

#: What the write handler got, in order.
_WRITTEN: list[dict[str, Any]] = []


async def cfg_read(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target, params
    files = [{"name": f"f{i}", "content": text} for i, text in enumerate(_ANSWER_TEXTS)]
    return {"files": [*files, {"name": "plain", "content": _PLAIN_TEXT}]}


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


async def _audit_raw(op_id: str) -> str:
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(AuditLog))).all()
    return " ".join(
        json.dumps([row.payload, row.raw_payload], default=str)
        for row in rows
        if row.path == op_id or (row.payload or {}).get("op_id") == op_id
    )


@pytest.mark.asyncio
async def test_an_answer_hides_each_text_form_over_rest_and_mcp(stored_policy: uuid.UUID) -> None:
    del stored_policy
    await _register(_READ, cfg_read, "safe", "read")
    body = _body(_READ, {})
    async with service_client() as client:
        ac, key = client
        rest = await ac.post(
            "/api/v1/operations/call",
            json=body,
            headers={"Authorization": f"Bearer {_token(key, 'service_agent', 'Admin')}"},
        )
        mcp = await _mcp(
            client, _token(key, "service_agent", "Admin", mcp=True), "call_operation", body
        )

    assert (rest.status_code, rest.json()["status"], mcp["status"]) == (200, "ok", "ok")
    raw = await _audit_raw(_READ)
    for value in _ANSWER_TEXTS.values():
        assert value not in rest.text, value
        assert value not in json.dumps(mcp), value
        assert value not in raw, value
    assert _PLAIN_TEXT in rest.json()["result"]["files"][-1]["content"]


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
    text, _ = _PARAM_TEXTS["key-value"]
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
        pytest.param("secrets:\n  - name: builder-token\n", False, id="a-list-of-references"),
        pytest.param("secrets:\n  builder: token-ref\n", True, id="a-map-of-texts"),
        pytest.param("secrets: {}\n", False, id="an-empty-map"),
        pytest.param("secrets: x1madeupR5\n", True, id="a-text"),
        pytest.param(
            "secrets:\n  - name: builder-token\n  - name: db\n    value: x1madeupS6\n",
            True,
            id="a-list-with-one-value",
        ),
        pytest.param("db:\n  host: db\n# password: x1madeupT7\n", True, id="a-comment-line"),
        pytest.param("snmp:\n  community: x1madeupU8\n", True, id="an-snmp-community"),
    ],
)
async def test_what_cannot_be_told_from_a_name_keeps_a_text_off_the_row(
    stored_policy: uuid.UUID, content: str, kept_off_the_row: bool
) -> None:
    """Under a secret name only a list of references names a secret; the rest counts as a value."""
    del stored_policy
    await _register(_WRITE, cfg_put, "dangerous", "change")
    async with service_client() as (ac, key):
        row = await _park(ac, key, {"name": "app", "content": content})

    assert (row.params is None) is kept_off_the_row, row.params


@pytest.mark.asyncio
async def test_a_map_of_texts_under_a_secret_name_is_kept_off_the_row(
    stored_policy: uuid.UUID,
) -> None:
    del stored_policy
    await _register(_WRITE, cfg_put, "dangerous", "change")
    async with service_client() as (ac, key):
        row = await _park(ac, key, {"name": "app", "content": "secrets:\n  db: x1madeupR5\n"})
        seen = await _read_as_another_person(ac, key, row)

    assert (row.params, row.execution_handle is not None) == (None, True)
    assert "x1madeupR5" not in seen
