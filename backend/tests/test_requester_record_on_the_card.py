# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""MEHO's own record of who asked is the record on a stored approval card.

A request stores MEHO's record of who asked on its card: a person's under
``requester_record``, an agent's under ``agent_requester_record``. The run
after the approval rebuilds the one who asked from that record. These tests
hand ``create_pending_request`` a card that holds both record keys with
other values, and read the stored card and the rebuilt asker.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from cryptography.fernet import Fernet

import meho_backplane.operations.dispatcher as dispatcher_module
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations._preview import AGENT_REQUESTER_RECORD_KEY, REQUESTER_RECORD_KEY
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    create_pending_request,
    requester_of,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.secondary_target_policy import (
    request_asker,
    requester_subject,
    target_viewer,
)
from meho_backplane.settings import get_settings
from tests._run_after_approval_helpers import (
    approve_as_an_admin,
    store_made_up_operation,
    with_card_levels,
)

_TENANT = uuid.UUID("6f2b8c41-9d3e-4a57-b0c8-2e71d5a9f604")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("APPROVAL_HANDOFF_ENCRYPTION_KEY", Fernet.generate_key().decode())
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _caller(kind: PrincipalKind) -> Operator:
    """A caller of *kind*: an operator of the tenant and no Platform Admin."""
    return Operator(
        sub=f"asker-{kind.value}",
        raw_jwt="header.payload.signature",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=kind,
    )


def _other_record(caller: Operator, kind: PrincipalKind) -> dict[str, Any]:
    """A record of the same ``sub`` with other values: a Platform Admin and Admin of the tenant."""
    return {
        **requester_subject(caller),
        "principal_kind": kind.value,
        "tenant_role": TenantRole.TENANT_ADMIN.value,
        "platform_admin": True,
    }


async def _park(caller: Operator, card: dict[str, Any]) -> ApprovalRequest:
    """Store a waiting request of *caller* with *card*, through the real store."""
    params: dict[str, Any] = {"name": "web"}
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=caller,
            connector_id="cardrecord-1.x",
            op_id="cardrecord.item.change",
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
            proposed_effect=card,
        )
        await session.commit()
        stored = await session.get(ApprovalRequest, request.id)
    assert stored is not None
    return stored


@pytest.mark.parametrize("kind", [PrincipalKind.USER, PrincipalKind.AGENT])
async def test_the_stored_card_holds_meho_s_own_record_of_who_asked(kind: PrincipalKind) -> None:
    caller = _caller(kind)
    card = {
        "op_id": "cardrecord.item.change",
        REQUESTER_RECORD_KEY: _other_record(caller, PrincipalKind.USER),
        AGENT_REQUESTER_RECORD_KEY: _other_record(caller, PrincipalKind.AGENT),
    }

    stored = await _park(caller, card)

    effect = stored.proposed_effect or {}
    own = requester_subject(caller)
    if kind is PrincipalKind.AGENT:
        assert effect[AGENT_REQUESTER_RECORD_KEY] == own
        assert REQUESTER_RECORD_KEY not in effect
    else:
        assert effect[REQUESTER_RECORD_KEY] == own
        assert AGENT_REQUESTER_RECORD_KEY not in effect
    assert requester_of(stored).subject == own


@pytest.mark.parametrize("kind", [PrincipalKind.USER, PrincipalKind.AGENT])
async def test_the_approved_run_rebuilds_the_one_who_really_asked(kind: PrincipalKind) -> None:
    caller = _caller(kind)
    card = {
        "op_id": "cardrecord.item.change",
        REQUESTER_RECORD_KEY: _other_record(caller, PrincipalKind.USER),
        AGENT_REQUESTER_RECORD_KEY: _other_record(caller, PrincipalKind.AGENT),
    }

    asker = request_asker(await _park(caller, card))

    assert asker is not None
    assert asker.sub == caller.sub
    assert asker.principal_kind is kind
    assert asker.tenant_role is TenantRole.OPERATOR
    assert asker.platform_admin is False
    assert asker.tenant_id == _TENANT


async def test_an_approved_run_gets_the_one_who_really_asked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A real approval and the operator resume: the run sees the caller as they are."""
    caller = _caller(PrincipalKind.USER)
    await store_made_up_operation("cardrecord-1.x", "cardrecord.item.change")
    card = with_card_levels({REQUESTER_RECORD_KEY: _other_record(caller, PrincipalKind.USER)})
    stored = await _park(caller, card)
    await approve_as_an_admin(stored.id)
    seen: list[Operator | None] = []

    async def _dispatch(**kwargs: Any) -> OperationResult:
        seen.append(target_viewer(kwargs["operator"]))
        return OperationResult(status="ok", op_id=kwargs["op_id"], data={}, duration_ms=1.0)

    monkeypatch.setattr(dispatcher_module, "dispatch", _dispatch)
    async with get_sessionmaker()() as session:
        approved = await session.get(ApprovalRequest, stored.id)
    assert approved is not None

    admin = {"sub": "runner-admin", "tenant_role": TenantRole.TENANT_ADMIN}
    runner = caller.model_copy(update=admin)
    result = await resume_dispatch_after_approval(operator=runner, request=approved)

    assert result.status == "ok", result.error
    (viewer,) = seen
    assert viewer is not None
    assert (viewer.sub, viewer.tenant_role, viewer.platform_admin) == (
        caller.sub,
        TenantRole.OPERATOR,
        False,
    )
