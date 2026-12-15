# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A step whose level the run's approver may not approve, in a run a person approved.

The whole path: a service login starts a multi-step operation. Its first
step waits for a person, who approves it with a token
(``POST /api/v1/approvals/{id}/approve``) or in the web console
(``POST /ui/approvals/{id}/approve``). The person is a tenant Admin or an
Operator. An Operator may not approve another person's ``dangerous``
change. The route runs the rest of the run, which reaches the step under
test through the step gate or as a child call.

The step under test is ``dangerous`` and has no approval flag: by an
install-wide override row of a step that declares ``safe``, by its own
level in the code, or (for a step-gate step) by the stored row of its
operation.

The person approves only the first step, so the step under test is not
on that approval's card. Whoever approved, it
waits for its own approval: its own request carries ``dangerous`` and the
handler is not called. When an Admin approves that request, the step runs
once and the earlier step does not run again.

All names and values are made up.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import httpx
import pytest
import respx
from httpx import ASGITransport
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, OperationPolicyOverride
from meho_backplane.main import app
from tests import _composite_wait_audit_helpers as h
from tests import _custom_policy_run_steps_helpers as c
from tests._custom_policy_run_steps_helpers import Step
from tests._oidc_jwt_helpers import (
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)

pytestmark = pytest.mark.asyncio

_GROW = Step("probe.things.grow", "safe", False)
_BIG = Step("probe.things.grow_big", "dangerous", False)
#: A second person, who did not approve the run.
_SECOND_SUB = "person-probe-9"
_BOTH_PATHS = pytest.mark.parametrize("child", [False, True], ids=["step", "child-call"])
_BOTH_APPROVERS = pytest.mark.parametrize(
    "role", [TenantRole.TENANT_ADMIN, TenantRole.OPERATOR], ids=["admin", "operator"]
)


@pytest.fixture(autouse=True)
def _state(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from c.reset(monkeypatch)
    clear_jwks_cache()


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    async with get_sessionmaker()() as s:
        yield s


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = h.EMBEDDING
    service.encode.return_value = [h.EMBEDDING]
    service.dimension = 384
    return service


@pytest.fixture
async def client() -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    clear_jwks_cache()
    key = make_rsa_keypair("kid-probe-raised-level")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as ac:
            yield ac, key


async def _raised_run(session: AsyncSession, stub: AsyncMock, *, child: bool) -> Any:
    """Register the run and the step, raise the step to ``dangerous``, start the run."""
    await c.register(session, stub, _GROW, child=child)
    async with get_sessionmaker()() as s, s.begin():
        s.add(
            OperationPolicyOverride(
                tenant_id=None,
                product="vault",
                version="1.x",
                impl_id="vault",
                op_id=_GROW.op_id,
                safety_level="dangerous",
                set_by_sub="admin-a",
            )
        )
    return await c.start_run(c.run_op(child=child))


def _waits(*, role: TenantRole) -> bool:
    """The step waits for both approvers.

    The person approved only the first step, so the step is not on that card.
    """
    return True


async def _assert(step: Step, *, child: bool, waits: bool) -> ApprovalRequest | None:
    """The step waits for its own request at ``dangerous`` (returned), or it went ahead."""
    own: ApprovalRequest | None = None
    if waits:
        own = await c.assert_waits(step, child=child)
        assert own.proposed_effect["safety_level"] == "dangerous"
    else:
        await c.assert_went_ahead(step, child=child)
    assert c.ran.count(step.op_id) == (0 if waits else 1)
    return own


def _ran_once_after_the_admin(step: Step) -> None:
    """The step ran once; the earlier step did not run again."""
    assert c.ran == [h.STEP_A, step.op_id]


async def _approve_as(
    client: tuple[httpx.AsyncClient, Any], request_id: UUID, role: TenantRole
) -> httpx.Response:
    """A person with *role* who did not approve the run approves *request_id* with a token."""
    async with get_sessionmaker()() as s:
        request = await s.get(ApprovalRequest, request_id)
        assert request is not None
        params = request.params
    token = mint_token(
        client[1],
        sub=_SECOND_SUB,
        tenant_role=role.value,
        tenant_id=str(h.TENANT_ID),
        fresh_sign_in=True,
    )
    return await client[0].post(
        f"/api/v1/approvals/{request_id}/approve",
        json={"params": params},
        headers={"Authorization": f"Bearer {token}"},
    )


@_BOTH_APPROVERS
@_BOTH_PATHS
async def test_a_raised_step_after_an_approval_with_a_token(
    client: tuple[httpx.AsyncClient, Any],
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    role: TenantRole,
    child: bool,
) -> None:
    request_id = await _raised_run(session, stub_embedding_service, child=child)

    response = await c.approve_with_token(client[0], client[1], request_id, role=role)

    waits = _waits(role=role)
    assert response.json()["dispatch_status"] == ("awaiting_approval" if waits else "ok")
    own = await _assert(_GROW, child=child, waits=waits)
    if own is not None:
        admin = await _approve_as(client, own.id, TenantRole.TENANT_ADMIN)
        assert admin.status_code == 200, admin.text
        assert admin.json()["dispatch_status"] == "ok"
        _ran_once_after_the_admin(_GROW)


@_BOTH_APPROVERS
@_BOTH_PATHS
async def test_a_raised_step_after_an_approval_in_the_web_console(
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    role: TenantRole,
    child: bool,
) -> None:
    c.console_env(monkeypatch)
    request_id = await _raised_run(session, stub_embedding_service, child=child)

    await c.approve_in_console(request_id, c.console_person(role=role))

    own = await _assert(_GROW, child=child, waits=_waits(role=role))
    if own is not None:
        admin = c.console_person(sub=_SECOND_SUB, role=TenantRole.TENANT_ADMIN)
        await c.approve_in_console(own.id, admin)
        _ran_once_after_the_admin(_GROW)


@_BOTH_APPROVERS
@_BOTH_PATHS
async def test_a_step_whose_own_level_is_dangerous_after_an_approval(
    client: tuple[httpx.AsyncClient, Any],
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    role: TenantRole,
    child: bool,
) -> None:
    """The check holds for the code's own level too, with no override row."""
    await c.register(session, stub_embedding_service, _BIG, child=child)
    request_id = await c.start_run(c.run_op(child=child))

    response = await c.approve_with_token(client[0], client[1], request_id, role=role)

    waits = _waits(role=role)
    assert response.json()["dispatch_status"] == ("awaiting_approval" if waits else "ok")
    await _assert(_BIG, child=child, waits=waits)


async def test_a_safe_step_with_no_stored_level_above_it_runs_at_once_for_a_person(
    client: tuple[httpx.AsyncClient, Any],
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """The step declares ``safe`` and its stored row is ``safe`` too.

    A person asked for the run, and that person's own ``safe`` call runs at
    once, so the step runs at once in the run after the approval.
    """
    await c.register(session, stub_embedding_service, _GROW, child=False, stored=True)
    first = await h.run(c.run_op(child=False), h.operator(sub="person-probe-1"))
    assert first.status == "awaiting_approval", first.error

    response = await c.approve_with_token(
        client[0], client[1], UUID(first.extras["approval_request_id"])
    )

    assert response.json()["dispatch_status"] == "ok", response.text
    await c.assert_went_ahead(_GROW, child=False)
