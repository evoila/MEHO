# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The value read of the Vault page: ``GET /ui/vault/read``.

The HTMX read partial of the KV browser
(:mod:`~meho_backplane.ui.routes.vault.routes`). It dispatches
``vault.kv.read`` with ``reveal_secret`` and renders the secret. A read
that shows secret values waits for approval, so the
partial first shows "waiting for approval" with a link to the request.
That link opens the console's value page
(``/ui/secret-values/{request_id}``,
:mod:`~meho_backplane.ui.routes.secret_values`). After the approval it
runs the read once for the person who asked. MEHO stores no value. The
values reach the operator's browser (reveal-on-click + copy), and this
module never logs the envelope ``result``.

The read runs only when the person's second sign-in is at most 5 minutes
old (:mod:`~meho_backplane.ui.routes.secret_values.sign_in`). Without it
the read does not run, and the partial shows a link to sign in again.

One try, one row. A try starts in the route body. From there on, every
try writes exactly one ``secret_value.web_console`` audit row
(:mod:`~meho_backplane.ui.routes.secret_values.audit`), in one place,
after the outcome is known:

* ``released`` when the answer holds the value;
* ``refused`` with ``sign_in_too_old`` when the sign-in is not fresh;
* ``failed`` with the reason from the run status when the read ran and
  released no value, for example a read that waits for approval;
* ``failed`` with ``no_connector`` when no Vault connector is ingested;
* ``failed`` with ``error`` when the try stops on an exception.

Opening the address as a whole page is no try. The route answers with a
redirect (303) to ``/ui/vault`` before anything runs, and writes no row.
"""

from __future__ import annotations

from functools import partial
from typing import Any, Final

from fastapi import APIRouter, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from meho_backplane.auth.operator import Operator
from meho_backplane.no_store import answer_scope, set_no_store
from meho_backplane.ui.auth.middleware import UISessionContext
from meho_backplane.ui.fragment_guard import is_document_navigation
from meho_backplane.ui.roles import lift_ui_operator
from meho_backplane.ui.routes.secret_values.audit import (
    FAILED,
    NO_CONNECTOR,
    SIGN_IN_TOO_OLD,
    DirectTry,
    unmarked_run_reason,
    write_secret_value_row,
)
from meho_backplane.ui.routes.secret_values.sign_in import (
    has_fresh_secret_sign_in,
    secret_sign_in_link,
)
from meho_backplane.ui.routes.vault.routes import (
    _DEFAULT_MOUNT,
    _MAX_MOUNT_LENGTH,
    _MAX_PATH_LENGTH,
    _MAX_TARGET_LENGTH,
    _OP_READ,
    _dispatch,
    _no_connector_error_context,
    _require_operator,
    _vault_connector_id,
)
from meho_backplane.ui.templating import get_templates

__all__ = ["build_vault_value_read_router"]

#: The Vault page: where a whole-page open and the sign-in come back to.
_PAGE: Final[str] = "/ui/vault"
_TEMPLATE: Final[str] = "vault/_secret.html"


def build_vault_value_read_router() -> APIRouter:
    """Construct the ``/ui/vault/read`` :class:`APIRouter`."""
    router = APIRouter(tags=["ui-vault"])

    @router.get(
        "/ui/vault/read",
        response_class=HTMLResponse,
        responses={
            303: {
                "description": (
                    "The address was opened as a whole page. Nothing ran. "
                    "The answer sends the browser to the Vault page."
                )
            }
        },
    )
    async def vault_read(
        request: Request,
        session: UISessionContext = _require_operator,
        target: str = Query(default="", max_length=_MAX_TARGET_LENGTH),
        mount: str = Query(default=_DEFAULT_MOUNT, max_length=_MAX_MOUNT_LENGTH),
        path: str = Query(default="", max_length=_MAX_PATH_LENGTH),
    ) -> Response:
        """Render the secret read partial (``vault.kv.read``), reveal-gated.

        The secret values reach the browser but are reveal-on-click +
        copy-without-logging; the BFF never logs the envelope ``result``.
        Opening this address as a whole page runs no read: the answer is
        a redirect (303) to the Vault page.
        """
        if is_document_navigation(request.scope):
            return RedirectResponse(_PAGE, status_code=status.HTTP_303_SEE_OTHER)
        return await _render_read(request, session, target, mount, path)

    return router


async def _render_read(
    request: Request,
    session: UISessionContext,
    target: str,
    mount: str,
    path: str,
) -> HTMLResponse:
    """One read with ``reveal_secret``: one try. Its one audit row is written here, last.

    The answer holds the value only when the written row says ``released``.
    """
    operator = await lift_ui_operator(session)
    attempt = DirectTry()
    context: dict[str, Any] = {
        "error": None,
        "envelope": None,
        "mount": mount.strip(),
        "path": path.strip(),
        "target": target.strip(),
        "sign_in_url": None,
    }

    def _late() -> HTMLResponse:
        # No value: the sign-in got too old.
        late_context = {**context, "during_read": True, "sign_in_url": secret_sign_in_link(_PAGE)}
        return get_templates().TemplateResponse(request, _TEMPLATE, late_context)

    try:
        response = await _try_read(request, session, operator, attempt, context)
    finally:
        written = await write_secret_value_row(
            operator,
            reason=attempt.reason,
            outcome=attempt.outcome,
            session_id=session.session_id,
            op_id=_OP_READ,
            connector_id=attempt.connector_id,
            target=context["target"] or None,
            late_answer=_late,
        )
    return response if written == attempt.reason else _late()


async def _try_read(
    request: Request,
    session: UISessionContext,
    operator: Operator,
    attempt: DirectTry,
    context: dict[str, Any],
) -> HTMLResponse:
    """Dispatch ``vault.kv.read`` in-process and build the reveal-gated answer.

    *attempt* gets the reason of an exit only after the answer of that
    exit is built, so a try that stops on an exception keeps ``error``. A
    page that releases the value says ``Cache-Control: no-store``
    (:mod:`meho_backplane.no_store`).
    """
    render = partial(get_templates().TemplateResponse, request, _TEMPLATE)
    target, mount, path = context["target"], context["mount"], context["path"]
    connector_id = attempt.connector_id = await _vault_connector_id(operator)
    if connector_id is None:
        return attempt.ends(render(_no_connector_error_context()), NO_CONNECTOR)
    # The read runs only with a fresh second sign-in.
    if not await has_fresh_secret_sign_in(operator, session.session_id):
        sign_in = {**context, "sign_in_url": secret_sign_in_link(_PAGE)}
        return attempt.ends(render(sign_in), SIGN_IN_TOO_OLD)
    with answer_scope() as mark:
        envelope = await _dispatch(
            operator, connector_id, _OP_READ, target, mount, path, reveal_secret=True
        )
    if not mark.holds_secret:
        # The read ran and MEHO put no value back: the row says why, from the status.
        reason = unmarked_run_reason(envelope.get("status"))
        return attempt.ends(render({**context, "envelope": envelope}), reason, FAILED)
    response = render({**context, "envelope": envelope, "holds_secret": True})
    return attempt.ends(set_no_store(response), None)
