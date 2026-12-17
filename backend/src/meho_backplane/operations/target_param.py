# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An operation names the param that holds its target (#8039).

Some operations change one target but take it as a param, not as the
call's own target: ``targets.probe`` (``name``) and the high risk mark
(``target_id``). Such an operation declares that param with
:func:`register_target_param`, one registration per operation.

The dispatcher and the preview then find that target before the one
policy check (:func:`declared_target`), with the same checks as for a
call's own target:

* The target is looked up in the caller's tenant only, and only when the
  caller may see it
  (:func:`~meho_backplane.operations.secondary_target_policy.seen_by_caller`):
  a hosted agent's connector list counts, and in the run of an approved
  request the MCP profile of the session that asked, whoever runs it.
  A param that names no such target gets the answer of a missing target
  (``no_target``). Its near-miss names are the resolver's, from the
  targets the caller may see; a hidden target and an id get none.
* A param that is not a text, or for an operation that takes only ids a
  text that is not an id, is refused as ``invalid_params``.
* A call that also carries another target of its own is refused as
  ``invalid_params``. The same target in both places is fine: the run of
  an approved request carries the target the request recorded.

The call, the preview, the wait for approval, the approved run and the
audit row then all use the found target, as for a call that carries its
own target. So the policy gate sees it, and a rule for that one target
counts. The MCP profile check of the gate covers the target's connector.

The handler of such an operation runs in MEHO's own registry: the
dispatcher builds no connector for the target
(:func:`~meho_backplane.operations.dispatcher._resolve_connector_instance`).
When the target goes away, or out of the caller's view, while the handler
runs, the handler raises :class:`DeclaredTargetGoneError`: the answer is
then the one of a new call with the same params, and the audit row of the
run names no target.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import structlog

from meho_backplane.operations._errors import (
    result_ambiguous_target,
    result_invalid_params,
    result_no_target,
)
from meho_backplane.operations._validate import params_problem

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors import OperationResult

__all__ = [
    "DeclaredTargetGoneError",
    "TargetParam",
    "declared_target",
    "declared_target_param",
    "register_target_param",
]


@dataclass(frozen=True)
class TargetParam:
    """The param that names an operation's target, and how it names it."""

    param: str
    #: ``True``: the value is the target's id only. ``False``: a name, an
    #: alias or an id, in this order, as ``POST /api/v1/targets/{name}/probe``.
    ids_only: bool


class DeclaredTargetGoneError(Exception):
    """The target of the call went away, or out of the caller's view, while the handler ran.

    *answer* is the answer of a new call with the same params
    (:func:`gone_answer`).
    """

    def __init__(self, answer: OperationResult) -> None:
        super().__init__(answer.error)
        self.answer = answer


#: op_id -> the param that holds its target.
_TARGET_PARAMS: dict[str, TargetParam] = {}


def register_target_param(op_id: str, param: str, *, ids_only: bool) -> None:
    """Declare that the param *param* of *op_id* names the target the call changes.

    Registering again overwrites, so a re-import (test reload) is safe.
    """
    _TARGET_PARAMS[op_id] = TargetParam(param, ids_only)


def declared_target_param(op_id: str) -> TargetParam | None:
    """The declared target param of *op_id*, or ``None`` for an operation with none."""
    return _TARGET_PARAMS.get(op_id)


def _is_id(value: str) -> bool:
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


async def _lookup(operator: Operator, value: str, *, ids_only: bool) -> Any:
    """The live target of the caller's tenant that *value* names, or ``None`` for an id.

    A name or alias with no target raises the resolver's
    :class:`~meho_backplane.targets.resolver.TargetNotFoundError`, with its
    near-miss names; an ambiguous one its
    :class:`~meho_backplane.targets.resolver.AmbiguousTargetError`.
    """
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.targets.resolver import (
        TargetNotFoundError,
        resolve_target,
        resolve_target_by_id,
    )

    async with get_sessionmaker()() as session:
        if not ids_only:
            try:
                return await resolve_target(session, operator.tenant_id, value)
            except TargetNotFoundError:
                if not _is_id(value):
                    raise
        return await resolve_target_by_id(session, operator.tenant_id, uuid.UUID(value))


def _matches(error: Exception) -> list[Any]:
    """The near-miss names of a resolver error, as the answer for a call's own target has them."""
    detail = getattr(error, "detail", None)
    return list(detail.get("matches", [])) if isinstance(detail, dict) else []


async def declared_target(
    operator: Operator, op_id: str, target: Any, params: dict[str, Any]
) -> tuple[Any, OperationResult | None]:
    """The target of a call of *op_id*: ``(target, None)``, or ``(None, refusal)``.

    For an operation with no declared target param: *target* as it is. For
    one with a declared param: the target that param names, as the caller
    may see it; *target* is the target the call carries, or ``None``. The
    refusal is the answer of a missing target, of an ambiguous name, or
    ``invalid_params`` for a param that is not a text or a call that names
    another target in *target*. Writes no audit row: a call whose own
    target is missing gets none either.
    """
    from meho_backplane.operations.secondary_target_policy import seen_by_caller
    from meho_backplane.targets.resolver import AmbiguousTargetError, TargetNotFoundError

    declared = _TARGET_PARAMS.get(op_id)
    if declared is None:
        return target, None
    value = params.get(declared.param)
    if not isinstance(value, str) or not value or (declared.ids_only and not _is_id(value)):
        expected = "the id (UUID) of one target" if declared.ids_only else "a text"
        problem = params_problem(
            declared.param,
            f"{expected} that names one target",
            f"Name the target in `{declared.param}`, as `list_targets` shows it.",
        )
        structlog.contextvars.unbind_contextvars("target_id", "target_name")
        return None, result_invalid_params(op_id, [problem], 0.0)
    try:
        found = await _lookup(operator, value, ids_only=declared.ids_only)
    except AmbiguousTargetError as ambiguous:
        structlog.contextvars.unbind_contextvars("target_id", "target_name")
        return None, result_ambiguous_target(op_id, value, _matches(ambiguous), 0.0)
    except TargetNotFoundError as not_found:
        structlog.contextvars.unbind_contextvars("target_id", "target_name")
        return None, result_no_target(op_id, value, _matches(not_found), 0.0)
    row = await seen_by_caller(operator, found)
    if row is None:
        # A hidden target gets the answer of a target that is not there.
        structlog.contextvars.unbind_contextvars("target_id", "target_name")
        return None, result_no_target(op_id, value, [], 0.0)
    if target is not None and getattr(target, "id", None) != row.id:
        problem = params_problem(
            "target",
            f"no target of its own, or the target that `{declared.param}` names",
            f"Name the target only in `{declared.param}`. Nothing was changed.",
        )
        structlog.contextvars.unbind_contextvars("target_id", "target_name")
        return None, result_invalid_params(op_id, [problem], 0.0)
    structlog.contextvars.bind_contextvars(target_id=str(row.id), target_name=row.name)
    # The run of an approved request carries the target it recorded: keep it.
    return (target if target is not None else row), None


async def gone_answer(operator: Operator, op_id: str, params: dict[str, Any]) -> OperationResult:
    """The answer of a new call of *op_id* with *params* whose target is not there now.

    The refusal :func:`declared_target` gives; ``no_target`` when the param
    names a target again by now (another one took its name).
    """
    _, refusal = await declared_target(operator, op_id, None, params)
    if refusal is not None:
        return refusal
    structlog.contextvars.unbind_contextvars("target_id", "target_name")
    declared = _TARGET_PARAMS[op_id]
    return result_no_target(op_id, str(params.get(declared.param)), [], 0.0)
