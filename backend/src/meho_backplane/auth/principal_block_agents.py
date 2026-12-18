# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The agent names of the admin block list (``agent:<name>``).

A block text that starts with ``agent:`` names an agent: it must be the
``keycloak_client_id`` of an agent registered in the admin's reach (the
own tenant, or every tenant for a platform admin; a revoked agent counts),
else MEHO refuses it (:class:`UnknownLoginError`). The text is compared
as it is: no trim and no change of letter case. Every other text is a
login id, and MEHO never compares it with a client id.

On a hosted run that a person starts, the run acts as the person and the
agent is the bound actor (:func:`~meho_backplane.auth.delegation.resolve_actor_sub`).
:func:`acting_agent_name` gives that agent name too, so a block of the
agent stops the run and its calls.
"""

from __future__ import annotations

import uuid
from typing import Final

from sqlalchemy import ColumnElement, select, true
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Mapped

from meho_backplane.auth.delegation import resolve_actor_sub
from meho_backplane.auth.operator import Operator, is_human_principal
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPrincipal

__all__ = [
    "AGENT_NAME_PREFIX",
    "UnknownLoginError",
    "acting_agent_name",
    "agent_name_of_token",
    "agents_in_reach",
    "is_agent_name",
    "raise_if_unknown_agent",
    "stored_sentence",
]

#: The start of the name MEHO gives an agent's login (``agent:<name>``).
AGENT_NAME_PREFIX: Final[str] = "agent:"


class UnknownLoginError(Exception):
    """The block names an agent that MEHO does not know. ``str(exc)`` says it in plain words."""


def is_agent_name(text: str | None) -> bool:
    """True when *text* has the form of an agent name (``agent:<name>``)."""
    return text is not None and text.startswith(AGENT_NAME_PREFIX)


def agent_name_of_token(operator: Operator) -> str | None:
    """The agent name of the login's token (``agent:<name>``), or ``None``.

    It is the token's client id when the login is not a person and the
    client id starts with ``agent:``. A person's token gives ``None``, also
    when its client id looks like an agent name.
    """
    if is_human_principal(operator) or not is_agent_name(operator.client_id):
        return None
    return operator.client_id


def acting_agent_name(operator: Operator) -> str | None:
    """The agent name a block check of *operator* compares, or ``None``.

    The agent name of the token (:func:`agent_name_of_token`). For a person,
    the hosted agent that acts for them in this run: the bound actor, when
    it has the form ``agent:<name>``.
    """
    own = agent_name_of_token(operator)
    if own is not None:
        return own
    actor = resolve_actor_sub()
    return actor if is_agent_name(actor) else None


def stored_sentence(sub: str) -> str:
    """What the admin reads when the block of *sub* is stored.

    Each MEHO process keeps the block list for ``BLOCK_CACHE_SECONDS``, so
    the block reaches every process within that time.
    """
    login = "agent" if is_agent_name(sub) else "login"
    return (
        f"The block is stored. MEHO refuses this {login} "
        "within a few seconds on every MEHO process."
    )


def _in_reach(operator: Operator, tenant_column: Mapped[uuid.UUID]) -> ColumnElement[bool]:
    """Every tenant for a platform admin, else the admin's own tenant."""
    return true() if operator.platform_admin else tenant_column == operator.tenant_id


async def raise_if_unknown_agent(session: AsyncSession, operator: Operator, sub: str) -> None:
    """Raise :class:`UnknownLoginError` when *sub* names no agent in the admin's reach.

    A text that does not start with ``agent:`` is a login id and passes.
    """
    if not is_agent_name(sub):
        return
    query = select(AgentPrincipal.id).where(
        AgentPrincipal.keycloak_client_id == sub,
        _in_reach(operator, AgentPrincipal.tenant_id),
    )
    if (await session.execute(query.limit(1))).first() is None:
        raise UnknownLoginError(f"MEHO knows no agent with the login name {sub}.")


async def agents_in_reach(operator: Operator) -> list[str]:
    """The login names of the agents in the admin's reach, revoked ones too.

    Raises :class:`~meho_backplane.auth.principal_block.PrincipalBlockUnavailableError`
    when the agents cannot be read.
    """
    # The block module imports this module, so it is imported here.
    from meho_backplane.auth.principal_block import (
        PrincipalBlockUnavailableError,
        _database_step,
    )

    query = (
        select(AgentPrincipal.keycloak_client_id)
        .where(_in_reach(operator, AgentPrincipal.tenant_id))
        .distinct()
        .order_by(AgentPrincipal.keycloak_client_id)
    )

    async def _read() -> list[str]:
        async with get_sessionmaker()() as session:
            return [str(name) for name in (await session.execute(query)).scalars()]

    return await _database_step(
        _read,
        event="principal_block_read_failed",
        operation="read_agents",
        error=PrincipalBlockUnavailableError,
    )
