# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Approvals UI surface: notifications bell + approve/deny modal over a session BFF.

Initiative #1775 (G10.7 Operator-console hardening), Task #1778. The
operator-console face of the approval queue (Goal #800): a bell/badge in
the app-shell fed live by the SSE bridge, opening a modal that approves or
denies a pending :class:`~meho_backplane.db.models.ApprovalRequest`.

* ``GET /ui/approvals/badge`` -- the live pending-count bell badge.
* ``GET /ui/approvals`` -- the pending-requests panel (modal body).
* ``GET /ui/approvals/{id}`` -- the request-detail + approve/deny modal.
* ``GET`` / ``POST /ui/approvals/in-order`` -- approve the requests of one
  change ticket oldest first, stopping at the first failure (#3597).
* ``POST /ui/approvals/{id}/outcome-check`` -- record what a person found on
  the target of an approved run whose outcome MEHO does not know (#5026).
* ``POST`` / ``GET /ui/approvals/{id}/touch`` / ``POST .../touch/start`` /
  ``GET .../touch/finish`` -- the passkey touch of a ``dangerous`` or
  ``destructive`` approve (#6215).
* ``POST /ui/approvals/{id}/approve`` / ``.../reject`` -- the decisions,
  calling the :mod:`~meho_backplane.operations.approval_queue` service
  in-process (session + CSRF gated -- NOT the Bearer ``/api/v1/approvals``
  routes, which a session cookie cannot authenticate).

The router is mounted **before**
:func:`meho_backplane.ui.routes.stubs.build_stubs_router` in
:func:`meho_backplane.ui.routes.build_router`, and the literal ``badge``
segment is registered ahead of the ``/{request_id}`` slug route so it is
never bound as the id parameter.
"""

from __future__ import annotations

from meho_backplane.ui.routes.approvals.in_order import build_in_order_router
from meho_backplane.ui.routes.approvals.outcome_check import build_outcome_check_router
from meho_backplane.ui.routes.approvals.passkey_touch import build_passkey_touch_router
from meho_backplane.ui.routes.approvals.routes import build_approvals_router
from meho_backplane.ui.routes.approvals.touch import build_touch_router

__all__ = [
    "build_approvals_router",
    "build_in_order_router",
    "build_outcome_check_router",
    "build_passkey_touch_router",
    "build_touch_router",
]
