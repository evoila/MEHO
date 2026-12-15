# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Test steps: the console's second sign-in, kept on a console session.

The web console shows a secret value only when the person's second
sign-in (the console's approval client) is at most 300 seconds old
(:mod:`meho_backplane.ui.routes.secret_values.sign_in`). These steps put
such a sign-in on a session row, as the sign-in callback does.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any

import pytest
from sqlalchemy import func, select
from starlette.responses import Response

from meho_backplane.auth import fresh_sign_in
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.ui.auth.approval_token_store import store_approval_token
from meho_backplane.ui.routes.secret_values import audit
from tests._oidc_jwt_helpers import mint_token

#: The console's approval client (the default of ``UI_KEYCLOAK_APPROVE_CLIENT_ID``).
CONSOLE_APPROVAL_CLIENT = "meho-web-approve"


def second_sign_in_token(
    keypair: Any, *, sub: str, tenant_id: uuid.UUID, tenant_role: str, age_seconds: int = 0
) -> str:
    """A token of the console's second sign-in, made *age_seconds* ago."""
    return mint_token(
        keypair,
        sub=sub,
        tenant_id=str(tenant_id),
        tenant_role=tenant_role,
        extra_claims={
            # The clock of the sign-in check: on the stopped clock of the test
            # (sign_in_clock_stopped), the token is made on that clock.
            "auth_time": int(fresh_sign_in.time.time()) - age_seconds,
            "azp": CONSOLE_APPROVAL_CLIENT,
            "acr": "1",
            "sid": str(uuid.uuid4()),
        },
    )


def keep_second_sign_in(session_id: uuid.UUID, token: str) -> None:
    """Keep *token* on the console session *session_id*, as the sign-in callback does."""

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            assert await store_approval_token(session, session_id, token)

    asyncio.run(_do())


class _StoppedClock:
    """The clock of the sign-in check, stopped at a whole second.

    It moves only by ``passed["seconds"]``. A token stores whole seconds, so
    a sign-in made *n* seconds before the stop is exactly *n* seconds old.
    """

    def __init__(self, at: int) -> None:
        self.at = at
        self.passed = {"seconds": 0.0}

    def time(self) -> float:
        return self.at + self.passed["seconds"]


def _stopped_clock(monkeypatch: pytest.MonkeyPatch) -> dict[str, float]:
    """Stop the clock of the sign-in check, or take the one that is stopped already.

    Returns its ``["seconds"]``: the time that passed for the check. The real
    seconds a test takes, also under the load of a whole run, do not count:
    the sign-in is exactly as old as the test says.
    """
    if isinstance(fresh_sign_in.time, _StoppedClock):
        return fresh_sign_in.time.passed
    clock = _StoppedClock(int(time.time()))
    monkeypatch.setattr(fresh_sign_in, "time", clock)
    return clock.passed


@pytest.fixture(autouse=True)
def sign_in_clock_stopped(monkeypatch: pytest.MonkeyPatch) -> dict[str, float]:
    """The clock of the sign-in check is stopped before a test makes anything.

    A module that imports this fixture makes every second sign-in on the
    stopped clock, also one made before the test says that time passes: the
    order of the steps cannot make a sign-in older than the test says.
    """
    return _stopped_clock(monkeypatch)


def time_passes_during(
    monkeypatch: pytest.MonkeyPatch, owner: Any, name: str, seconds: float
) -> dict[str, float]:
    """While ``owner.name`` runs, *seconds* pass for the sign-in check.

    Returns the shift; set ``["seconds"]`` back to ``0`` to stop it.
    """
    passed = _stopped_clock(monkeypatch)
    run = getattr(owner, name)

    async def _slow(*args: Any, **kwargs: Any) -> Any:
        answer = await run(*args, **kwargs)
        passed["seconds"] = seconds
        return answer

    monkeypatch.setattr(owner, name, _slow)
    return passed


def audit_write_takes(monkeypatch: pytest.MonkeyPatch, seconds: float, step: str = "flush") -> None:
    """The ``secret_value.web_console`` audit *step* (``flush`` or ``commit``) takes *seconds*.

    The seconds pass for the sign-in check, once, from the first such step on.
    """
    passed = _stopped_clock(monkeypatch)
    maker = audit.get_sessionmaker

    def _slow_maker() -> Any:
        make = maker()

        def _session() -> Any:
            session = make()
            run = getattr(session, step)

            async def _slow(*args: Any, **kwargs: Any) -> Any:
                answer = await run(*args, **kwargs)
                passed["seconds"] = seconds
                return answer

            monkeypatch.setattr(session, step, _slow)
            return session

        return _session

    monkeypatch.setattr(audit, "get_sessionmaker", _slow_maker)


async def write_one_released_row(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Write one ``released`` row as the console does; return the stored rows.

    Loading the sign-in reads the database, as the real load does; the
    check itself passes.
    """

    async def _load_sign_in(session_id: uuid.UUID) -> object:
        async with get_sessionmaker()() as db:
            await db.execute(select(func.count()).select_from(AuditLog))
        return object()

    monkeypatch.setattr(audit, "approval_operator", _load_sign_in)
    monkeypatch.setattr(audit, "is_fresh_secret_sign_in", lambda operator, proof: True)
    operator = Operator(
        sub="requester-7616",
        raw_jwt="fixture-jwt-not-real",
        tenant_id=uuid.UUID("11111111-1111-1111-1111-111111111111"),
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )
    reason = await audit.write_secret_value_row(
        operator,
        reason=None,
        session_id=uuid.uuid4(),
        op_id="vault.kv.read",
        late_answer=Response,
    )
    assert reason is None
    async with get_sessionmaker()() as db:
        stored = await db.execute(
            select(AuditLog.payload).where(AuditLog.path == audit.SECRET_VALUE_AUDIT_PATH)
        )
        return [dict(row) for row in stored.scalars()]


def secret_value_row_status_codes() -> list[int]:
    """The status code of each ``secret_value.web_console`` row, oldest first."""

    async def _do() -> list[int]:
        async with get_sessionmaker()() as db:
            stored = await db.scalars(
                select(AuditLog.status_code)
                .where(AuditLog.path == audit.SECRET_VALUE_AUDIT_PATH)
                .order_by(AuditLog.occurred_at)
            )
            return list(stored)

    return asyncio.run(_do())
