# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``secret_value.web_console`` audit row carries the name of the person.

The row stores ``principal_name`` next to the user id, the same key the
approval rows of the same request use. So an audit search by a part of
the person's name returns the row of a shown value, and the row of a try
that showed nothing. The search stays inside the tenant of the caller.
A login without a name gets a row without the key; a service login gets
its client id. When the name cannot be read, no row is stored and no
value is shown.
"""

from __future__ import annotations

import asyncio
import uuid

import pytest
from fastapi.testclient import TestClient

from meho_backplane.audit_query.query import query_audit
from meho_backplane.audit_query.schemas import AuditEntry, AuditQueryFilters
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditEventClass
from meho_backplane.ui.auth import SESSION_COOKIE_NAME
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME
from meho_backplane.ui.routes.secret_values import audit as secret_value_audit
from meho_backplane.ui.routes.secret_values.audit import (
    SECRET_VALUE_AUDIT_PATH,
    write_secret_value_row,
)
from tests._reveal_fetch_helpers import SECRET_VALUE, approved_reveal
from tests._secret_value_sign_in import sign_in_clock_stopped
from tests.test_ui_secret_values import (
    _OTHER_TENANT,
    _SUB,
    _TENANT,
    _build_app,
    _Console,
    _env,
    _requester,
    _rows,
)

# Two fixtures run for every test of this module (autouse): the setup of
# the value page tests, and the stopped sign-in clock.
__all__ = ["_env", "sign_in_clock_stopped"]

_NAME = "Alice Example"
_OTHER_SUB = "another-person"
_OTHER_NAME = "Bob Sample"


def _found(principal: str, tenant_id: uuid.UUID = _TENANT) -> list[AuditEntry]:
    """The console rows of a secret value that an audit search for *principal* returns."""

    async def _do() -> list[AuditEntry]:
        async with get_sessionmaker()() as session:
            result = await query_audit(
                AuditQueryFilters(principal=principal, event_class=AuditEventClass.SECURITY_EVENT),
                tenant_id=tenant_id,
                session=session,
            )
        return [row for row in result.rows if row.path == SECRET_VALUE_AUDIT_PATH]

    return asyncio.run(_do())


def _outcomes_found(principal: str) -> list[tuple[str, str | None, str | None]]:
    """``(outcome, reason, name)`` of each console row a search for *principal* returns."""
    return [
        (row.payload["outcome"], row.payload["reason"], row.principal_name)
        for row in _found(principal)
    ]


@pytest.mark.parametrize(
    "search",
    [_NAME, "alice example", "ice Exa", _SUB],
    ids=["whole-name", "other-case", "part-of-the-name", "user-id"],
)
def test_a_search_by_the_persons_name_finds_the_row_of_a_shown_value(search: str) -> None:
    """After "Show value", a search by the name returns the ``released`` row."""
    request_id = asyncio.run(approved_reveal(_requester()))
    shown = _Console(name=_NAME).show(request_id)
    assert SECRET_VALUE in shown.text

    found = _found(search)

    assert [(row.payload["outcome"], row.principal_name) for row in found] == [("released", _NAME)]
    row = found[0]
    assert row.principal_sub == _SUB
    assert row.payload["principal_name"] == _NAME
    assert row.payload["approval_request_id"] == str(request_id)
    assert SECRET_VALUE not in str(row.model_dump())


def test_a_try_that_shows_nothing_names_the_person_who_tried() -> None:
    """A refused try carries the name of the person who pressed, not of the person who asked."""
    request_id = asyncio.run(approved_reveal(_requester()))

    refused = _Console(sub=_OTHER_SUB, name=_OTHER_NAME).show(request_id)
    assert refused.status_code == 404
    assert SECRET_VALUE not in refused.text
    old_sign_in = _Console(name=_NAME, second_sign_in_age=301).show(request_id)
    assert SECRET_VALUE not in old_sign_in.text

    assert _outcomes_found(_OTHER_NAME) == [("refused", "not_request_owner", _OTHER_NAME)]
    assert _outcomes_found(_NAME) == [("refused", "sign_in_too_old", _NAME)]
    assert _found(_OTHER_NAME)[0].principal_sub == _OTHER_SUB


def test_a_search_by_the_name_stays_inside_the_tenant() -> None:
    """The same name in another tenant: each tenant finds only its own row."""
    request_id = asyncio.run(approved_reveal(_requester()))
    assert SECRET_VALUE in _Console(name=_NAME).show(request_id).text
    assert _Console(tenant_id=_OTHER_TENANT, name=_NAME).show(request_id).status_code == 404

    assert [row.payload["outcome"] for row in _found(_NAME)] == ["released"]
    assert [
        (row.payload["outcome"], row.payload["reason"]) for row in _found(_NAME, _OTHER_TENANT)
    ] == [("refused", "not_found")]


def test_a_login_without_a_name_still_gets_the_value_and_a_row_without_the_key() -> None:
    """No name in the token: the value is shown, and the row has no ``principal_name``."""
    request_id = asyncio.run(approved_reveal(_requester()))

    shown = _Console(name=None).show(request_id)

    assert SECRET_VALUE in shown.text
    rows = _rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("released", None)]
    assert "principal_name" not in rows[0]
    assert [row.principal_name for row in _found(_SUB)] == [None]


@pytest.mark.parametrize(
    ("reason", "outcome"),
    [("run_awaiting_approval", "refused"), ("run_error", "failed"), ("error", "failed")],
)
def test_the_row_of_a_direct_run_carries_the_name(reason: str, outcome: str) -> None:
    """A try on the Vault or Operations page that released nothing names the person too."""
    person = _requester().model_copy(update={"name": _NAME})

    written = asyncio.run(
        write_secret_value_row(
            person, reason=reason, session_id=uuid.uuid4(), op_id="vault.kv.read"
        )
    )

    assert written == reason
    assert _outcomes_found("alice") == [(outcome, reason, _NAME)]


def test_the_row_of_a_service_login_carries_its_client_id() -> None:
    """A service login has no name: the row names its client id."""
    service = Operator(
        sub="service-account-backup-job",
        raw_jwt="fixture-jwt-not-real",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.SERVICE,
        client_id="backup-job",
    )

    asyncio.run(write_secret_value_row(service, reason="console_only", session_id=uuid.uuid4()))

    assert _outcomes_found("backup-job") == [("refused", "console_only", "backup-job")]


def test_a_name_that_cannot_be_read_shows_no_value_and_stores_no_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The read of the name fails: the answer is an error, with no value and no row."""
    request_id = asyncio.run(approved_reveal(_requester()))
    console = _Console(name=_NAME)
    console.client = TestClient(_build_app(), follow_redirects=False, raise_server_exceptions=False)
    console.client.cookies.set(SESSION_COOKIE_NAME, str(console.session_id))
    console.client.cookies.set(CSRF_COOKIE_NAME, console.csrf)

    async def _no_answer(*args: object, **kwargs: object) -> str | None:
        raise RuntimeError("the database did not answer")

    monkeypatch.setattr(secret_value_audit, "principal_display_name", _no_answer)

    answer = console.show(request_id)

    assert answer.status_code == 500
    assert SECRET_VALUE not in answer.text
    assert _rows() == []
