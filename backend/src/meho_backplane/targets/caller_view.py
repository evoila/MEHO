# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The view of the targets that every read of a target row uses.

A caller may see only some targets of its tenant. The MCP profile of a
session with a connector list hides the targets of other connectors, and
so does the connector list of a hosted agent
(:data:`~meho_backplane.operations._target_connector_limit.allowed_connectors_var`).
The resolver (:mod:`~meho_backplane.targets.resolver`) keeps only the rows
inside the bound view (:func:`rows_in_view`) first, and builds any
answer or error text from those rows only: the found row, the rows of an alias, the near-miss names
and the rows of an ambiguous name. So a target outside the view gets the
same answer, field by field, as a name or id that no target has.

Each entrance binds a view on purpose:

* the caller's view (:func:`binds_caller_view`, :func:`caller_view`):
  ``dispatch``, ``call_operation``, ``preview_operation``, the MCP tool
  call and a hosted agent's tool call. In the run of an approved request
  the profile that counts is the one of the session that asked
  (:func:`~meho_backplane.operations.secondary_target_policy.target_viewer`);
* the view the request saved (:func:`asker_view`): the checks that open an
  approved run and the target the run loads. The recorded MCP profile
  and the stored connector list of the hosted agent count;
* :data:`WHOLE_TENANT`: a signed-in console page and a signed-in REST
  call. Neither has an MCP profile or a hosted agent's connector list;
* :data:`SYSTEM`: MEHO's own background work.

A read of a target row with no bound view raises
:class:`NoTargetViewError`: MEHO cannot tell whose view counts, so it
reads nothing.
"""

from __future__ import annotations

import functools
import inspect
from collections.abc import Awaitable, Callable, Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.db.models import ApprovalRequest

__all__ = [
    "SYSTEM",
    "WHOLE_TENANT",
    "NoTargetViewError",
    "TargetView",
    "asker_view",
    "bind_signed_in_rest_view",
    "binds_caller_view",
    "bound_target_view",
    "caller_view",
    "caller_view_of",
    "current_view",
    "rows_in_view",
    "view_hides_rows",
]


@dataclass(frozen=True)
class TargetView:
    """Which targets a read may see.

    *entrance* names who bound the view: ``caller``, ``asker``, ``tenant``
    or ``system``. *profile* is the MCP profile whose connector list
    counts; ``None`` is no profile. *sees_nothing* is true when MEHO cannot
    tell whose view counts (a request with no readable record of who
    asked): then no row is in the view.
    """

    entrance: str
    profile: str | None = None
    sees_nothing: bool = False


#: The view of a signed-in console page and of a signed-in REST call.
WHOLE_TENANT: Final = TargetView("tenant")
#: The view of MEHO's own background work.
SYSTEM: Final = TargetView("system")

_bound_view: ContextVar[TargetView | None] = ContextVar("bound_target_view", default=None)


class NoTargetViewError(RuntimeError):
    """A read of a target row ran with no bound view, so MEHO reads nothing."""

    def __init__(self) -> None:
        super().__init__(
            "a read of a target row ran with no bound view of the targets; "
            "the entrance of this call binds none"
        )


@contextmanager
def bound_target_view(view: TargetView) -> Iterator[None]:
    """Bind *view* while the block runs; the outer view comes back after it."""
    token = _bound_view.set(view)
    try:
        yield
    finally:
        _bound_view.reset(token)


def bind_signed_in_rest_view() -> None:
    """Bind :data:`WHOLE_TENANT` for the rest of a signed-in REST request.

    The REST sign-in step calls it once it knows the caller and the
    tenant. The request runs in its own task, so the view ends with it.
    """
    _bound_view.set(WHOLE_TENANT)


def current_view() -> TargetView:
    """The bound view; :class:`NoTargetViewError` when none is bound."""
    view = _bound_view.get()
    if view is None:
        raise NoTargetViewError
    return view


def caller_view_of(operator: Operator) -> TargetView:
    """The view of the targets that a call of *operator* has.

    Outside the run of an approved request: the MCP profile of *operator*'s
    session. In such a run: the profile the request records for the
    session that asked, whoever runs it; no row when the request has no
    readable record of who asked.
    """
    # Imported here: the operations package imports the target resolver.
    from meho_backplane.operations.secondary_target_policy import target_viewer

    viewer = target_viewer(operator)
    if viewer is None:
        return TargetView("caller", sees_nothing=True)
    return TargetView("caller", profile=viewer.mcp_tool_profile)


@contextmanager
def caller_view(operator: Operator) -> Iterator[None]:
    """Bind the view of *operator*'s call (:func:`caller_view_of`) while the block runs."""
    with bound_target_view(caller_view_of(operator)):
        yield


def binds_caller_view[**P, R](
    entrance: Callable[P, Awaitable[R]],
) -> Callable[P, Awaitable[R]]:
    """Run the entrance *entrance* with the view of its ``operator`` argument bound."""
    signature = inspect.signature(entrance)

    @functools.wraps(entrance)
    async def bound(*args: P.args, **kwargs: P.kwargs) -> R:
        operator = signature.bind_partial(*args, **kwargs).arguments["operator"]
        with caller_view(operator):
            return await entrance(*args, **kwargs)

    return bound


@contextmanager
def asker_view(request: ApprovalRequest) -> Iterator[None]:
    """Bind the view that *request* saved while the block runs.

    The MCP profile the request records for the session that asked, and
    the connector list the request stored for a hosted agent. No row when
    the request has no readable record of who asked.
    """
    # Imported here: the operations package imports the target resolver.
    from meho_backplane.operations._target_connector_limit import restored_connector_limit
    from meho_backplane.operations.secondary_target_policy import request_asker

    asker = request_asker(request)
    view = (
        TargetView("asker", sees_nothing=True)
        if asker is None
        else TargetView("asker", profile=asker.mcp_tool_profile)
    )
    with bound_target_view(view), restored_connector_limit(request.allowed_connectors):
        yield


def view_hides_rows() -> bool:
    """True when the bound view can leave out a row of the tenant.

    A profile counts only when it limits connectors: a built-in profile does
    not. :class:`NoTargetViewError` when no view is bound.
    """
    # Imported here: the operations package imports the target resolver,
    # and the ``mcp`` package imports the dispatcher.
    from meho_backplane.mcp.profiles import profile_connectors
    from meho_backplane.operations._target_connector_limit import allowed_connectors_var

    view = current_view()
    limited = profile_connectors(view.profile) is not None
    return view.sees_nothing or limited or allowed_connectors_var.get() is not None


async def rows_in_view[T](rows: Iterable[T]) -> list[T]:
    """The *rows* inside the bound view, in their order.

    A row is outside the view when its connector is not in the hosted
    agent's connector list, or not in the connector list of the MCP
    profile that counts. :class:`NoTargetViewError` when no view is bound.
    """
    # Imported here: the operations package imports the target resolver,
    # and the ``mcp`` package imports the dispatcher.
    from meho_backplane.mcp.profiles import profile_target_denial
    from meho_backplane.operations._target_connector_limit import targets_within_limit

    view = current_view()
    if view.sees_nothing:
        return []
    kept = await targets_within_limit(rows)
    if view.profile is None:
        return kept
    return [row for row in kept if await profile_target_denial(view.profile, row) is None]
