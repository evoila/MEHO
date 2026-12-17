# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Admin routes that change data are for people, unless a list says otherwise.

An admin route that changes data (any method but ``GET`` / ``HEAD`` /
``OPTIONS``) and needs the ``tenant_admin`` role must refuse machine logins
(agent, service or runner): it uses
:func:`~meho_backplane.auth.rbac.require_human_admin` (or
:func:`~meho_backplane.auth.rbac.require_human_principal`, or its own check
that calls :func:`~meho_backplane.auth.rbac.ensure_human_principal`). A
route that machine logins must reach is named in ``machine_admin_routes.txt``
under a ``## reason`` line. That list is the reviewed opt-out: a new admin
route on neither fails this test.

The test reads the dependencies of every route of the app. It does not call
the routes. ``tests/test_rbac_require_human_admin.py`` calls the check with
real tokens.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute

from meho_backplane.auth.operator import TenantRole
from meho_backplane.auth.rbac import require_human_admin, require_human_principal
from meho_backplane.main import app
from tests._route_tree_helpers import iter_routes

_OPT_OUT_FILE = Path(__file__).with_name("machine_admin_routes.txt")
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_HUMAN_CHECKS: tuple[Callable[..., Any], ...] = (require_human_admin, require_human_principal)


def _calls(dependant: Dependant) -> Iterator[Callable[..., Any]]:
    for sub in dependant.dependencies:
        if sub.call is not None:
            yield sub.call
        yield from _calls(sub)


def _refuses_machines(call: Callable[..., Any]) -> bool:
    """Whether the dependency *call* is a person check.

    The shared checks, or a route's own check function that calls
    :func:`~meho_backplane.auth.rbac.ensure_human_principal` (with its own
    refusal text). Only dependencies count, not the endpoint: an endpoint
    may call it for some requests only.
    """
    if call in _HUMAN_CHECKS:
        return True
    code = getattr(call, "__code__", None)
    return code is not None and "ensure_human_principal" in code.co_names


def _needs_tenant_admin(calls: list[Callable[..., Any]]) -> bool:
    """Whether a ``require_role(TenantRole.TENANT_ADMIN)`` check is among *calls*."""
    for call in calls:
        if inspect.isfunction(call):
            min_role = inspect.getclosurevars(call).nonlocals.get("min_role")
            if min_role is TenantRole.TENANT_ADMIN:
                return True
    return False


def _admin_change_routes() -> dict[str, bool]:
    """``"METHOD path"`` of every admin route that changes data, and whether it refuses machines."""
    found: dict[str, bool] = {}
    for route in iter_routes(app.routes):
        if not isinstance(route, APIRoute):
            continue
        calls = list(_calls(route.dependant))
        human_only = any(_refuses_machines(call) for call in calls)
        if not (human_only or _needs_tenant_admin(calls)):
            continue
        for method in sorted((route.methods or set()) - _READ_METHODS):
            found[f"{method} {route.path}"] = human_only
    return found


def _opt_outs() -> dict[str, str]:
    """``"METHOD path"`` → reason, from ``machine_admin_routes.txt``."""
    entries: dict[str, str] = {}
    reason = ""
    for raw in _OPT_OUT_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("## "):
            reason = line[3:].strip()
        elif line and not line.startswith("#"):
            assert reason, f"{line!r} in {_OPT_OUT_FILE.name} has no '## reason' line above it"
            assert line not in entries, f"{line!r} is twice in {_OPT_OUT_FILE.name}"
            entries[line] = reason
    return entries


def test_the_walk_finds_admin_routes_of_both_kinds() -> None:
    """The walk sees routes that refuse machines and routes that do not (it is not empty)."""
    routes = _admin_change_routes()
    assert "POST /api/v1/agents/grants/elevate" in routes
    assert routes["POST /api/v1/agents/grants/elevate"] is True
    assert routes["POST /api/v1/targets"] is True
    assert routes["POST /api/v1/conventions"] is False


def test_every_admin_change_route_refuses_machines_or_is_listed() -> None:
    """An admin route that changes data uses ``require_human_admin`` or is in the opt-out list."""
    opt_outs = _opt_outs()
    missing = sorted(
        key
        for key, human_only in _admin_change_routes().items()
        if not human_only and key not in opt_outs
    )
    assert not missing, (
        "These admin routes change data and let machine logins in. Use "
        "Depends(require_human_admin), or name the route under a '## reason' "
        f"line in {_OPT_OUT_FILE.name}:\n" + "\n".join(missing)
    )


def test_the_opt_out_list_names_only_routes_open_to_machines() -> None:
    """Every listed route exists, needs ``tenant_admin`` and does not refuse machines.

    So a route that moves to ``require_human_admin``, or goes away, leaves
    the list in the same change.
    """
    routes = _admin_change_routes()
    stale = sorted(key for key in _opt_outs() if routes.get(key) is not False)
    assert not stale, (
        f"Remove these lines from {_OPT_OUT_FILE.name}: the route is gone, "
        "is not an admin change, or refuses machine logins already:\n" + "\n".join(stale)
    )
