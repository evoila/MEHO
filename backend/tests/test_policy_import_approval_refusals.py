# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Refusals around the approval of a policy import.

* The run of an install import refuses a person who clicked and is not a
  platform admin, also when the click got past the checks before it.
* A click that must be refused, sent through
  ``POST /api/v1/approvals/{id}/approve``: the answer names the reason,
  and MEHO records nothing.
* The audit row of a refused console click holds a code in ``error_code``,
  never a sentence.

Two approve clicks at once need real row locks, so that test is in
``tests/integration/test_policy_import_two_clicks_pg.py``.

Drives the production ``meho_backplane.main:app``. DB is the autouse
per-test SQLite + ``alembic upgrade head``.
"""

from __future__ import annotations

import time
import uuid
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi import HTTPException, status
from fastapi.testclient import TestClient

from meho_backplane.connectors.policy.apply import (
    INSTALL_NEEDS_PLATFORM_ADMIN,
    NO_PLAN_NOBODY_APPROVES,
    POLICY_APPLY_OP_ID,
    policy_apply,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations._preview import approved_preview_var
from meho_backplane.operations.approval_handoff import discard as discard_handoff
from meho_backplane.operations.approval_queue import RightsChangeApprovalError
from meho_backplane.operations.secondary_target_policy import bind_approved_requester
from meho_backplane.ui.routes.approvals import routes as approval_routes

from . import _approval_address_helpers as address
from . import _install_limits_helpers as h
from ._install_limits_helpers import (
    client_fixture,  # noqa: F401
    embedding_fixture,  # noqa: F401
    switch_on_fixture,  # noqa: F401
)
from ._oidc_jwt_helpers import (
    APPROVAL_CLIENT_ID,
    make_rsa_keypair,
    mock_discovery_and_jwks,
    public_jwks,
)
from ._targets_helpers import (
    _empty_connector_registry,  # noqa: F401
    _isolated_jwks_cache,  # noqa: F401
    _settings_env,  # noqa: F401
)


async def _install_request(embedding: AsyncMock) -> ApprovalRequest:
    """A platform admin asks for an install import with a token; it waits."""
    await h.setup_ops(embedding)
    asked = await h.dispatch_apply(h.person("platform-a", web=False), h.FILE_L)
    assert asked.status == "awaiting_approval", asked
    (request,) = await h.requests()
    return request


async def _set_card(request_id: uuid.UUID, card: dict[str, Any]) -> None:
    async with get_sessionmaker()() as session, session.begin():
        request = await session.get(ApprovalRequest, request_id)
        assert request is not None
        request.proposed_effect = {**(request.proposed_effect or {}), "preview": card}


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_the_run_of_an_install_import_refuses_a_person_who_is_not_a_platform_admin(
    embedding: AsyncMock,
) -> None:
    """The run checks the person who clicked again, as a second guard, and writes nothing."""
    request = await _install_request(embedding)
    card = request.proposed_effect["preview"]
    bound = approved_preview_var.set((POLICY_APPLY_OP_ID, card))
    try:
        with (
            bind_approved_requester(request),
            pytest.raises(ValueError, match=INSTALL_NEEDS_PLATFORM_ADMIN),
        ):
            await policy_apply(
                h.person("tenant-b", platform_admin=False), None, dict(request.params)
            )
    finally:
        approved_preview_var.reset(bound)
    assert await h.stored_install() is None


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_an_import_whose_inputs_are_in_the_encrypted_store_is_approved_and_runs(
    embedding: AsyncMock,
) -> None:
    """A file with an address that holds a secret part keeps its inputs off the row."""
    await h.setup_ops(embedding)
    content = h.FILE_L + "# copied from " + address.with_query("sig") + "\n"
    asked = await h.dispatch_apply(h.person("platform-a", web=False), content)
    assert asked.status == "awaiting_approval", asked
    (request,) = await h.requests()
    assert request.params is None
    assert request.execution_handle is not None
    assert address.VALUE not in repr(request.proposed_effect)

    result = await h.approve(request.id, h.person("platform-b"))

    assert result.status == "ok", result
    assert await h.limit() == "dangerous"
    assert address.VALUE not in repr((await h.requests())[0].proposed_effect)


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_an_import_whose_stored_inputs_cannot_be_read_is_not_approved(
    embedding: AsyncMock,
) -> None:
    await h.setup_ops(embedding)
    content = h.FILE_L + "# copied from " + address.with_query("sig") + "\n"
    await h.dispatch_apply(h.person("platform-a", web=False), content)
    (request,) = await h.requests()
    async with get_sessionmaker()() as session, session.begin():
        await discard_handoff(session, request.id, request.tenant_id)

    with pytest.raises(RightsChangeApprovalError):
        await h.approve(request.id, h.person("platform-b"))

    assert await h.stored_install() is None


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_refused_click_over_rest_records_nothing(
    client: TestClient, embedding: AsyncMock
) -> None:
    """REST approve of an import that cannot run: 403 with the reason; the request still waits."""
    request = await _install_request(embedding)
    await _set_card(request.id, {})
    key = make_rsa_keypair("kid-import-rest-click")
    token = h.token(
        key,
        sub="platform-b",
        extra_claims={"azp": APPROVAL_CLIENT_ID, "acr": "1", "auth_time": int(time.time())},
    )
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        answer = client.post(
            f"/api/v1/approvals/{request.id}/approve",
            json={"params": request.params},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert answer.status_code == status.HTTP_403_FORBIDDEN, answer.text
    assert answer.json()["detail"] == f"rights_change_required: {NO_PLAN_NOBODY_APPROVES}"
    (pending,) = await h.pending_requests()
    assert (pending.id, pending.reviewed_by, pending.decided_at) == (request.id, None, None)
    assert await h.audit_rows("APPROVAL", "approval.decision") == []
    assert await h.audit_rows("DISPATCH", POLICY_APPLY_OP_ID) == []
    assert await h.stored_install() is None


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
@pytest.mark.parametrize(
    ("detail", "code"),
    [
        ("Your sign-in cannot approve this request.", approval_routes.REFUSED_CLICK_CODE),
        ("The mistakes: one, two.", approval_routes.REFUSED_CLICK_CODE),
        ("fresh_sign_in_required: Sign in again.", "fresh_sign_in_required"),
        ("denied", approval_routes.REFUSED_CLICK_CODE),
        ("unknown_word: Sign in again.", approval_routes.REFUSED_CLICK_CODE),
        ("", approval_routes.REFUSED_CLICK_CODE),
    ],
    ids=["sentence", "sentence-with-colon", "code", "one-word", "unknown-code", "empty"],
)
async def test_the_audit_row_of_a_refused_console_click_holds_a_code(
    client: TestClient,
    embedding: AsyncMock,
    monkeypatch: pytest.MonkeyPatch,
    detail: str,
    code: str,
) -> None:
    """Only a known code and a colon give the code; every other text gets the fixed code."""
    request = await _install_request(embedding)

    def _refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=detail)

    monkeypatch.setattr(approval_routes, "web_approval_auth", _refuse)
    key = make_rsa_keypair("kid-import-console-code")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        await h.console_approve(client, key, request.id, sub="platform-b")
    await h.assert_refused_click(f"/ui/approvals/{request.id}/approve", "platform-b", code)
    assert [r.id for r in await h.pending_requests()] == [request.id]
