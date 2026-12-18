# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The short list of REST routes a paired add-on reaches.

A paired add-on is a service login with a pairing record
(:class:`~meho_backplane.db.models.AddonPairing`). MEHO finds the record by
the login's ``sub``; the client id counts only for a record with no login id.
A token whose client id or ``azp`` has the add-on form (``addon:<name>``,
:data:`ADDON_CLIENT_ID_PREFIX`) and that has no pairing record reaches no
route: MEHO cannot tell its rights, so it refuses. This also holds for the
token of an old login after the same name is paired anew.

* Every paired add-on reaches :data:`ADDON_ROUTES`: its own pairing routes
  and ``GET /api/v1/health/live``.
* An add-on paired with operations access also reaches
  :data:`ADDON_OPERATIONS_ROUTES`.
* Every other route answers 403. The list is default-deny: a route added
  later is closed to an add-on until someone puts it on the list.

An add-on without operations access that calls a route of the operations
list gets ``insufficient_role`` and a plain message. Any other closed route
gets ``addon_route_closed``. The role check of each route still runs after
this check. A person, an agent login, a runner and a service login with no
pairing record are not touched.

The MCP endpoint is on no list. Its sign-in step does not pass through the
REST one, so it runs :func:`reject_addon_on_mcp`: a paired add-on gets
``addon_route_closed`` there too, and an add-on login with no pairing gets
``addon_login_not_paired``.
"""

from __future__ import annotations

from typing import Final

import structlog
from fastapi import Request
from sqlalchemy import and_, or_, select

from meho_backplane.auth.operator import Operator, PrincipalKind
from meho_backplane.auth.role_refusal import RoleRefusedError
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AddonPairing

__all__ = [
    "ADDON_CLIENT_ID_PREFIX",
    "ADDON_OPERATIONS_ROUTES",
    "ADDON_ROUTES",
    "CLOSED_CODE",
    "CLOSED_MESSAGE",
    "NO_OPERATIONS_CODE",
    "NO_OPERATIONS_MESSAGE",
    "UNPAIRED_CODE",
    "UNPAIRED_MESSAGE",
    "is_paired_addon",
    "reject_addon_on_mcp",
    "reject_paired_addon_off_its_routes",
]

#: The client id of every add-on login starts with this text: ``addon:<name>``.
ADDON_CLIENT_ID_PREFIX: Final[str] = "addon:"

#: Routes every paired add-on reaches, as (method, route path).
ADDON_ROUTES: Final[frozenset[tuple[str, str]]] = frozenset(
    {
        ("POST", "/api/v1/addons/pairings/{name}/heartbeat"),
        ("GET", "/api/v1/addons/pairings/{name}/events"),
        ("PUT", "/api/v1/addons/pairings/{name}/capabilities"),
        ("GET", "/api/v1/health/live"),
    }
)

#: Routes only an add-on paired with operations access reaches.
ADDON_OPERATIONS_ROUTES: Final[frozenset[tuple[str, str]]] = frozenset(
    {
        # Health with the secret store check; the role check of the route stays.
        ("GET", "/api/v1/health"),
        ("GET", "/api/v1/operations/groups"),
        ("GET", "/api/v1/operations/search"),
        ("GET", "/api/v1/operations/governed-subops"),
        ("POST", "/api/v1/operations/preview"),
        ("POST", "/api/v1/operations/call"),
        ("POST", "/api/v1/operations/result-query"),
        # Its own runs only (the route answers 404 for another login's run).
        ("GET", "/api/v1/operations/runs/{handle}"),
        ("POST", "/api/v1/operations/runs/{handle}/cancel"),
        # Asking for itself only (``me``).
        ("POST", "/api/v1/policy/explain"),
        ("GET", "/api/v1/targets"),
        ("GET", "/api/v1/targets/{name}"),
        ("POST", "/api/v1/targets/{name}/probe"),
        ("GET", "/api/v1/topology/dependencies/{name}"),
        ("GET", "/api/v1/topology/dependents/{name}"),
        ("GET", "/api/v1/topology/path"),
        ("GET", "/api/v1/topology/edges"),
        ("GET", "/api/v1/topology/history/{name}"),
        ("GET", "/api/v1/topology/timeline"),
        ("GET", "/api/v1/topology/diff"),
        ("POST", "/api/v1/topology/refresh/{target_name}"),
        ("GET", "/api/v1/connectors"),
        # Its own requests only.
        ("POST", "/api/v1/service-principals/run-approvals"),
        ("GET", "/api/v1/service-principals/run-approvals/{run_approval_id}"),
        ("POST", "/api/v1/service-principals/run-approvals/{run_approval_id}/end"),
        ("POST", "/api/v1/approvals/{request_id}/rerun"),
        ("GET", "/api/v1/approvals/{request_id}/result"),
        ("POST", "/api/v1/approvals/{request_id}/withdraw"),
    }
)

NO_OPERATIONS_CODE: Final[str] = "insufficient_role"
NO_OPERATIONS_MESSAGE: Final[str] = (
    "This login has no access to operations. Pair the add-on again with operations access."
)
UNPAIRED_CODE: Final[str] = "addon_login_not_paired"
UNPAIRED_MESSAGE: Final[str] = (
    "This add-on login has no pairing. Pair the add-on to get a new login."
)
CLOSED_CODE: Final[str] = "addon_route_closed"
CLOSED_MESSAGE: Final[str] = (
    "This route is not open to an add-on. A paired add-on reaches only a short list of routes."
)


def _addon_client_id(operator: Operator) -> str | None:
    """The token's client id when it has the add-on form, else ``None``.

    The client id of a person-kind token is ``None``, so the ``azp`` claim
    counts too: a token an add-on client got for a person still has the
    add-on form.
    """
    for value in (operator.client_id, operator.azp):
        if value and value.startswith(ADDON_CLIENT_ID_PREFIX):
            return value
    return None


async def _pairing_of(operator: Operator) -> AddonPairing | None:
    """The current pairing record of *operator*: the row whose login id is the token's ``sub``.

    The client id counts only for a row with no recorded login id. A new
    pairing of the same name keeps the client id and gets a new login, so a
    token of the old login matches no row.
    """
    match = [AddonPairing.service_account_sub == operator.sub]
    client_id = operator.client_id or _addon_client_id(operator)
    if client_id:
        match.append(
            and_(
                AddonPairing.keycloak_client_id == client_id,
                AddonPairing.service_account_sub.is_(None),
            )
        )
    async with get_sessionmaker()() as session:
        return (
            (await session.execute(select(AddonPairing).where(or_(*match)).limit(1)))
            .scalars()
            .first()
        )


def is_paired_addon(request: Request) -> bool:
    """Whether the caller of *request* is a paired add-on (set by the check below)."""
    return getattr(request.state, "paired_addon", False) is True


async def _pairing_or_refuse(operator: Operator) -> AddonPairing | None:
    """The pairing record of a paired add-on, or ``None`` for any other login.

    A token with an add-on client id (or ``azp``) and no pairing record is
    refused, whatever its principal kind.
    """
    addon_client_id = _addon_client_id(operator)
    if operator.principal_kind is not PrincipalKind.SERVICE and addon_client_id is None:
        return None
    pairing = await _pairing_of(operator)
    if pairing is None and addon_client_id is not None:
        structlog.get_logger(__name__).warning(
            "addon_login_without_pairing",
            operator_sub=operator.sub,
            client_id=addon_client_id,
        )
        raise RoleRefusedError(UNPAIRED_CODE, UNPAIRED_MESSAGE)
    return pairing


async def reject_addon_on_mcp(operator: Operator) -> None:
    """Refuse a paired add-on, and an add-on login with no pairing, on ``/mcp``."""
    pairing = await _pairing_or_refuse(operator)
    if pairing is None:
        return
    structlog.get_logger(__name__).warning(
        "addon_route_refused",
        operator_sub=operator.sub,
        addon=pairing.name,
        method="POST",
        path="/mcp",
        code=CLOSED_CODE,
    )
    raise RoleRefusedError(CLOSED_CODE, CLOSED_MESSAGE)


async def reject_paired_addon_off_its_routes(operator: Operator, request: Request) -> None:
    """Refuse a paired add-on on every route that is not on its short list.

    A token with an add-on client id and no pairing record is refused on
    every route.
    """
    pairing = await _pairing_or_refuse(operator)
    if pairing is None:
        return
    request.state.paired_addon = True
    route = (request.method.upper(), getattr(request.scope.get("route"), "path", ""))
    if route in ADDON_ROUTES:
        return
    if route in ADDON_OPERATIONS_ROUTES:
        if pairing.operations_access:
            return
        code, message = NO_OPERATIONS_CODE, NO_OPERATIONS_MESSAGE
    else:
        code, message = CLOSED_CODE, CLOSED_MESSAGE
    structlog.get_logger(__name__).warning(
        "addon_route_refused",
        operator_sub=operator.sub,
        addon=pairing.name,
        method=route[0],
        path=route[1],
        code=code,
    )
    raise RoleRefusedError(code, message)
