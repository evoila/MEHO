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
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from uuid import UUID

from meho_backplane.auth.operator import Operator, TenantRole

if TYPE_CHECKING:
    from meho_backplane.connectors.base import Connector
    from meho_backplane.connectors.schemas import OperationResult

__all__ = ["dispatch_as_shim", "shim_operator"]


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
