# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A value under a secret-named field in a text is hidden whole in the answer.

The answer path hides the secret-named fields of the connector's answer
first, then runs the value-shape rules, then the default view. So a value
whose first word has the shape of a key, and that goes on after a space, is
hidden whole: in YAML, quoted YAML, JSON and XML. A text with no
secret-named field comes back as it is. A person's reveal gives the same
text as the base branch.

Both answer paths are tested: a call through the dispatcher (the caller's
view and the audit copy) and the result of a satellite runner
(:func:`~meho_backplane.runner.result_clean.clean_result`).
"""

from __future__ import annotations

import json
import sys
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.operations import dispatch, register_typed_operation, reset_dispatcher_caches
from meho_backplane.runner.result_clean import clean_result
from meho_backplane.runner.wire import RunnerResult
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything

#: A made-up value whose first word has the shape of a key, then a space.
_WORDS = ("longish" + "value123", "4567", "tail")
_VALUE = " ".join(_WORDS)
_MARKER = "[REDACTED:param_name]"
_FINGERPRINT = "[FINGERPRINT:hmac-sha256:"
_OP_ID = "sample.file.read"

#: Each form: the text the connector returns, and the text the caller gets.
_FORMS = {
    "yaml": (f"db:\n  password: {_VALUE}\n", f'db:\n  password: "{_MARKER}"\n'),
    "yaml-quoted": (f'db:\n  password: "{_VALUE}"\n', f'db:\n  password: "{_MARKER}"\n'),
    "json": (
        json.dumps({"db": {"password": _VALUE}}),
        json.dumps({"db": {"password": _MARKER}}),
    ),
    "xml": (
        f"<db><password>{_VALUE}</password></db>",
        f"<db><password>{_MARKER}</password></db>",
    ),
}
#: A text with no secret-named field: it comes back as it is.
_PLAIN = "db:\n  host: db-1\n  note: 4567 tail\n"

#: The text the stand-in connector returns.
_ANSWER_TEXT: str = _PLAIN


def _shown_words(blob: str) -> list[str]:
    return [word for word in _WORDS if word in blob]


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    reset_dispatcher_caches()
    clear_registry()
    yield
    reset_dispatcher_caches()
    clear_registry()
    get_settings.cache_clear()


class _StubConnector(Connector):
    product = "sample"
    version = "1.x"
    impl_id = "sample"

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:
        raise NotImplementedError


async def _read_file(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"path": "/etc/app/config", "text": _ANSWER_TEXT}


async def _register() -> None:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    register_connector_v2(product="sample", version="", impl_id="", cls=_StubConnector)
    await register_typed_operation(
        product="sample",
        version="1.x",
        impl_id="sample",
        op_id=_OP_ID,
        handler=_read_file,
        summary="Read one file.",
        description="Read one file.",
        parameter_schema={"type": "object", "properties": {"path": {"type": "string"}}},
        safety_level="safe",
        requires_approval=False,
        when_to_use=None,
        embedding_service=embedding,
    )


async def _read(principal_kind: PrincipalKind, *, reveal: bool = False) -> Any:
    operator = Operator(
        sub="op-answer-order-test",
        name="Test Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=UUID("00000000-0000-0000-0000-00000000b196"),
        tenant_role=TenantRole.OPERATOR,
        principal_kind=principal_kind,
        # A person's reveal shows values only in the web console.
        web_session=principal_kind is PrincipalKind.USER,
    )
    if principal_kind is PrincipalKind.AGENT:
        await give_read_everything(operator.tenant_id, operator.sub)
    params: dict[str, Any] = {"path": "/etc/app/config"}
    if reveal:
        params["reveal_secret"] = True
    return await dispatch(
        operator=operator,
        connector_id="sample-1.x",
        op_id=_OP_ID,
        target=None,
        params=params,
        console_value_page=operator.web_session,
    )


async def _audit_row() -> AuditLog:
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(AuditLog).where(AuditLog.path == _OP_ID))).all()
    assert len(rows) == 1
    return rows[0]


@pytest.mark.parametrize("form", list(_FORMS))
async def test_the_answer_hides_the_whole_value_of_a_secret_named_field(
    form: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    text, expected = _FORMS[form]
    monkeypatch.setattr(sys.modules[__name__], "_ANSWER_TEXT", text)
    await _register()

    result = await _read(PrincipalKind.AGENT)

    assert result.status == "ok", result.error
    assert result.result["text"] == expected
    assert _shown_words(result.model_dump_json()) == []
    row = await _audit_row()
    assert row.raw_payload["text"].startswith(_FINGERPRINT)
    assert _shown_words(json.dumps(row.raw_payload)) == []


async def test_a_text_with_no_secret_named_field_comes_back_as_it_is() -> None:
    await _register()

    result = await _read(PrincipalKind.AGENT)

    assert result.status == "ok", result.error
    assert result.result == {"path": "/etc/app/config", "text": _PLAIN}


#: What a person's reveal in the web console gets for each form: the same
#: text as on the base branch. The value-shape rules cut the YAML forms, and
#: the reveal keeps that cut; JSON and XML come back as the connector sent them.
_REVEALED = {
    "yaml": "db:\n  [REDACTED:api_key] 4567 tail\n",
    "yaml-quoted": 'db:\n  [REDACTED:api_key] 4567 tail"\n',
    "json": _FORMS["json"][0],
    "xml": _FORMS["xml"][0],
}


@pytest.mark.parametrize("form", list(_FORMS))
async def test_a_persons_reveal_gives_the_text_of_the_base_branch(
    form: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys.modules[__name__], "_ANSWER_TEXT", _FORMS[form][0])
    await _register()

    result = await _read(PrincipalKind.USER, reveal=True)

    assert result.status == "ok", result.error
    assert result.result["text"] == _REVEALED[form]
    assert _shown_words(json.dumps((await _audit_row()).raw_payload)) == []


def _runner_result(text: str) -> RunnerResult:
    return RunnerResult(
        result_uid="uid-answer-order",
        check_ref="check-answer-order",
        op_id=_OP_ID,
        status="ok",
        result={"path": "/etc/app/config", "text": text},
    )


@pytest.mark.parametrize("form", list(_FORMS))
def test_a_runner_result_hides_the_whole_value_of_a_secret_named_field(form: str) -> None:
    text, expected = _FORMS[form]

    cleaned = clean_result(_runner_result(text), connector_id="sample-1.x", tenant=None)

    assert cleaned.result == {"path": "/etc/app/config", "text": expected}


def test_a_runner_result_with_no_secret_named_field_stays_as_it_is() -> None:
    cleaned = clean_result(_runner_result(_PLAIN), connector_id="sample-1.x", tenant=None)

    assert cleaned.result == {"path": "/etc/app/config", "text": _PLAIN}
