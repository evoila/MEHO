# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The mint of a remote write checks the agent name of the login that asked.

An agent that is blocked by its name (``agent:<name>``) gets no command:
the mint is refused with ``asker_blocked`` and the approval stays unused. A
block of another agent's name changes nothing. The block of the login id
is tested in ``test_gateway_commands.py``.
"""

from __future__ import annotations

import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.principal_block import block_principal, reset_block_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPrincipal
from meho_backplane.operations.gateway_commands import MintRefusalCode

from .test_gateway_commands import (
    _MINTER_SUB,
    _TENANT,
    _approval_resumed_at,
    _caller,
    _mint_caution,
    _seed_committed_approval,
    _seed_tenant,
    _seed_write_allowlist,
    _settings_env,
)

__all__ = ["_settings_env"]

_AGENT = "agent:mint-bot"
_OTHER = "agent:other-bot"


async def _agents() -> None:
    await _seed_tenant()
    async with get_sessionmaker()() as session:
        for name in ("mint-bot", "other-bot"):
            session.add(
                AgentPrincipal(
                    tenant_id=_TENANT,
                    name=name,
                    keycloak_client_id=f"agent:{name}",
                    keycloak_internal_id=f"{name}-internal-id",
                    owner_sub="owner-person",
                    created_by_sub="owner-person",
                    revoked=False,
                )
            )
        await session.commit()


def _agent() -> Operator:
    return Operator(
        sub=_MINTER_SUB,
        raw_jwt="",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
        client_id=_AGENT,
    )


@pytest.mark.parametrize(
    ("blocked", "refused"),
    [pytest.param(_AGENT, True, id="the-agent-name"), pytest.param(_OTHER, False, id="another")],
)
async def test_the_mint_of_an_agent_blocked_by_name_is_refused(
    monkeypatch: pytest.MonkeyPatch, blocked: str, refused: bool
) -> None:
    approval_id = await _seed_committed_approval()
    await _seed_write_allowlist()
    await _agents()
    reset_block_cache()
    await block_principal(
        _caller("admin-person", PrincipalKind.USER, TenantRole.TENANT_ADMIN), blocked, "stop it"
    )
    reset_block_cache()

    result = await _mint_caution(monkeypatch, approval_id=approval_id, operator=_agent())
    reset_block_cache()

    if refused:
        assert not result.minted
        assert result.refusal_code is MintRefusalCode.ASKER_BLOCKED
        assert await _approval_resumed_at(approval_id) is None
    else:
        assert result.minted
