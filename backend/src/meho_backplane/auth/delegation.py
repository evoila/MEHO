# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Resource-server-enforced delegation context (G11.2-T2 #816).

When a human triggers an agent run, the synchronous audit row must record
*both* the human initiator and the agent that acted — the RFC 8693
``sub`` (subject) + ``act`` (actor) two-claim shape
(https://datatracker.ietf.org/doc/html/rfc8693#section-1.1). The IdP
cannot mint that token for MEHO. In Keycloak 26.8, delegation (RFC 8693's
second, *actor* token; keycloak#38279) is only a preview feature, and it
is not supported for public clients. The command line (``meho-cli``) and
MCP clients (``meho-mcp``) are public clients. So MEHO builds the
person-and-agent binding itself, **at the resource server** — where it
already records who did what, in the synchronous append-only audit log.

This module is the seam. :func:`actor_delegation` binds the acting agent's
principal into structlog's contextvars for the lifetime of a user-initiated
agent run; :func:`resolve_actor_sub` reads it back at each audit write path
(chassis HTTP, MCP, dispatcher). The agent's tool calls run *in process*
under the human's :class:`~meho_backplane.auth.operator.Operator`
(``operator_sub``=human), so binding the actor here makes every audit row
the run produces carry ``operator_sub``=human + ``actor_sub``=agent without
a second token over the wire.

The agent's tool calls use the person's
:class:`~meho_backplane.auth.operator.Operator` only after
:func:`delegated_operator` has narrowed it to what the agent's own login
would get: the ``operator`` role at most, and no approval or
``platform_admin`` flag. So the run has the stricter of the two identities.

Autonomous (cron / no-human) runs do **not** use this seam: the agent
authenticates as itself via ``client_credentials`` (see
:mod:`meho_backplane.auth.agent_token`), so it is the subject
(``operator_sub``=agent) with no separate actor — ``actor_sub`` stays
``None``.
"""

from collections.abc import Iterator
from contextlib import contextmanager

import structlog

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole

__all__ = [
    "ACTOR_SUB_KEY",
    "acting_agent_login",
    "actor_delegation",
    "delegated_operator",
    "resolve_actor_sub",
]

#: structlog contextvar key carrying the RFC 8693 actor (agent) principal.
#: Shared by the binder (:func:`actor_delegation`) and the readers
#: (:func:`resolve_actor_sub`) so the key never drifts between them.
ACTOR_SUB_KEY = "actor_sub"


@contextmanager
def actor_delegation(actor_sub: str) -> Iterator[None]:
    """Bind *actor_sub* as the RFC 8693 actor for the duration of the block.

    Wrap a user-initiated agent run with this so every audit row the run
    produces records the acting agent alongside the human ``operator_sub``.
    Exception-safe: structlog's :func:`~structlog.contextvars.bound_contextvars`
    restores the prior context on exit (including across an ``await`` inside
    the block, since the run executes in a single asyncio task whose context
    is this one).

    Fails closed: an empty or whitespace-only *actor_sub* raises
    :class:`ValueError` rather than silently running with no usable actor
    recorded — a delegated run must always attribute the agent.
    """
    if not actor_sub or not actor_sub.strip():
        raise ValueError(
            "actor_sub must be a non-empty agent principal reference; "
            "a delegated agent run cannot silently drop the actor"
        )
    with structlog.contextvars.bound_contextvars(**{ACTOR_SUB_KEY: actor_sub}):
        yield


def resolve_actor_sub() -> str | None:
    """Return the bound RFC 8693 actor sub, or ``None`` when unbound.

    ``None`` is the correct value for direct human requests and for
    autonomous agent runs (agent is the subject, no separate actor). A
    present-but-blank contextvar value normalises to ``None``.
    """
    raw = structlog.contextvars.get_contextvars().get(ACTOR_SUB_KEY)
    return raw if isinstance(raw, str) and raw else None


def acting_agent_login(operator: Operator, actor_sub: str) -> Operator:
    """The login of the hosted agent *actor_sub* that acts for *operator*.

    A copy of *operator* with the agent's ``sub`` and ``client_id`` and the
    kind ``agent``. The platform admin fact counts for a person only, so the
    copy never holds it, whatever *operator* holds.
    """
    return operator.model_copy(
        update={
            "sub": actor_sub,
            "principal_kind": PrincipalKind.AGENT,
            "client_id": actor_sub,
            "platform_admin": False,
        }
    )


def delegated_operator(operator: Operator) -> Operator:
    """Return the identity the agent's tool calls use in a direct run.

    The caller who started the run stays the subject: same ``sub``,
    tenant, principal kind and token. But the agent never gets more than
    its own login gives it. An agent login acts with the ``operator`` role
    at most (:func:`meho_backplane.auth.jwt._cap_agent_role`) and never
    approves, so a ``tenant_admin`` caller is narrowed to ``operator``
    here, and the ``approver``, self-approval and ``platform_admin`` flags
    are cleared, and so are the group kind and the categories the bindings
    of the policy file gave the caller. A lower role is kept as it is. The
    role of the run never comes from the platform admin group, so the copy
    has no ``role_from_platform_admin`` either: the audit rows of the
    agent's tool calls carry no ``tenant_role_source`` note.

    The policy gate does the same for grants (the stricter of the caller's
    and the agent's verdict wins), so a direct run may do only what both
    the caller and the agent may do.
    """
    role = operator.tenant_role
    if role is TenantRole.TENANT_ADMIN:
        role = TenantRole.OPERATOR
    return operator.model_copy(
        update={
            "tenant_role": role,
            "approver": False,
            "self_approver": False,
            "old_group": None,
            "platform_admin": False,
            "role_from_platform_admin": False,
            "bound_kind": None,
            "bound_categories": frozenset(),
        }
    )
