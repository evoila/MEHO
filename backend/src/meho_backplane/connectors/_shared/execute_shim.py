# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The shared body of the old ``Connector.execute`` shim.

Many typed connectors keep an ``execute(target, op_id, params)`` method from
before the dispatcher. MEHO itself never calls it: ``call_operation``, the
REST route and the CLI build a real :class:`Operator` and call
:func:`meho_backplane.operations.dispatch` directly. The method stays so
older tests and callers keep working. It runs the operation through the same
dispatcher, as a stand-in system operator:

* ``sub`` is ``system:<impl_id>-connector-shim``, so its audit row shows
  which connector's shim ran it.
* ``tenant_id`` is the nil UUID. Typed operations are global rows, so the
  operation lookup still finds them; the value lands only on the audit row.
  The shim never takes a tenant from the target or the parameters.
* ``raw_jwt`` is empty, so any credential read for a target fails closed in
  the credential loader. A run that needs the caller's sign-in must call
  ``dispatch`` with the real operator.

Ten older connectors (kubernetes and the SSH connectors) do not go through
the dispatcher. Their shim looks up the operation row itself and calls the
handler: :func:`run_without_dispatcher`. That path has no policy check, no
audit row and no broadcast.
"""

from __future__ import annotations

import inspect
import time
from typing import TYPE_CHECKING, Any
from uuid import UUID

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.schemas import OperationResult

if TYPE_CHECKING:
    from meho_backplane.connectors.base import Connector

__all__ = ["dispatch_as_shim", "run_without_dispatcher", "shim_operator"]


def shim_operator(impl_id: str) -> Operator:
    """Return the stand-in system operator the shim runs as for *impl_id*."""
    return Operator(
        sub=f"system:{impl_id}-connector-shim",
        name=None,
        email=None,
        raw_jwt="",
        tenant_id=UUID(int=0),
        tenant_role=TenantRole.OPERATOR,
        in_code_kind="system",
    )


async def dispatch_as_shim(
    connector: Connector,
    target: Any,
    op_id: str,
    params: dict[str, Any],
    *,
    shim_name: str | None = None,
) -> OperationResult:
    """Run *op_id* on *connector* through the dispatcher as the shim operator.

    The connector id is ``<impl_id>-<version>``, the form
    ``parse_connector_id`` splits back into the connector's key. The
    operator's ``sub`` uses *shim_name*, or the connector's ``impl_id`` when
    it is not given. Errors from the dispatcher are not caught here.
    """
    # Lazy import: the operations package imports the connector registry,
    # which imports every connector module at start.
    from meho_backplane.operations import dispatch

    return await dispatch(
        operator=shim_operator(shim_name or connector.impl_id),
        connector_id=f"{connector.impl_id}-{connector.version}",
        op_id=op_id,
        target=target,
        params=params,
    )


async def run_without_dispatcher(
    connector: Connector,
    target: Any,
    op_id: str,
    params: dict[str, Any],
    *,
    operator: Operator | None = None,
) -> OperationResult:
    """Look up *op_id* for *connector* and call its handler directly.

    Only global rows (``tenant_id IS NULL``) are read: typed operations are
    always global, and this path has no caller tenant. The answers keep the
    dispatcher's shapes: ``unknown_op`` (or the left-out answer) for a
    missing row, ``invalid_params`` for bad parameters and
    ``connector_error`` when the handler raises.

    When *operator* is given and the handler names an ``operator``
    parameter, the handler gets it. Without *operator* the handler is called
    with ``target`` and ``params`` only.
    """
    # Lazy imports: the operations package imports the connector registry,
    # which imports every connector module at start.
    from sqlalchemy import select

    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import EndpointDescriptor
    from meho_backplane.operations._errors import (
        result_connector_error,
        result_if_left_out,
        result_invalid_params,
        result_unknown_op,
    )
    from meho_backplane.operations._handler_resolve import (
        import_handler,
        is_unbound_method,
    )
    from meho_backplane.operations._left_out import left_out_row_clause
    from meho_backplane.operations._lookup import count_known_ops
    from meho_backplane.operations._validate import validate_params

    start = time.monotonic()

    def _elapsed() -> float:
        return (time.monotonic() - start) * 1000.0

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(
            select(EndpointDescriptor).where(
                EndpointDescriptor.tenant_id.is_(None),
                EndpointDescriptor.product == connector.product,
                EndpointDescriptor.version == connector.version,
                EndpointDescriptor.impl_id == connector.impl_id,
                EndpointDescriptor.op_id == op_id,
                EndpointDescriptor.is_enabled.is_(True),
                left_out_row_clause(),
            )
        )
        descriptor = result.scalar_one_or_none()

    if descriptor is None:
        left_out = result_if_left_out(
            product=connector.product,
            version=connector.version,
            impl_id=connector.impl_id,
            op_id=op_id,
            duration_ms=_elapsed(),
        )
        if left_out is not None:
            return left_out
        known_op_count = await count_known_ops(
            tenant_id=None,  # no caller tenant on this path: global rows only
            product=connector.product,
            version=connector.version,
            impl_id=connector.impl_id,
        )
        return result_unknown_op(op_id, known_op_count, _elapsed())

    validation_errors = validate_params(descriptor.parameter_schema, params)
    if validation_errors:
        return result_invalid_params(op_id, validation_errors, _elapsed())

    # ``import_handler`` returns the plain function for a
    # ``module.ClassName.method`` path; bind it to this connector.
    handler = import_handler(descriptor.handler_ref or "")
    if is_unbound_method(handler, type(connector)):
        handler = handler.__get__(connector, type(connector))

    pass_operator = operator is not None and "operator" in inspect.signature(handler).parameters
    try:
        if pass_operator:
            raw = await handler(operator=operator, target=target, params=params)
        else:
            raw = await handler(target=target, params=params)
    except Exception as exc:
        return result_connector_error(op_id, exc, _elapsed())

    return OperationResult(
        status="ok",
        op_id=op_id,
        result=raw if isinstance(raw, (dict, list)) else {"value": raw},
        duration_ms=_elapsed(),
    )
