# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Account page: "Approval passkeys".

Routes, all for the signed-in person in the session's tenant (never a
person or tenant from the request body):

* ``GET /ui/account/passkeys`` -- the list fragment: label, added date,
  last use.
* ``POST /ui/account/passkeys/register/options`` -- a new ``register``
  challenge; answers the options for ``navigator.credentials.create()``
  as JSON.
* ``POST /ui/account/passkeys/register`` -- JSON body
  ``{"credential": <the browser's answer>, "label": "<name>"}``. Answers
  201 with the new passkey id.
* ``DELETE /ui/account/passkeys/{passkey_id}`` -- removes one passkey of
  the person in this tenant; any other id is 404. Answers the list
  fragment.

The checks live in :mod:`meho_backplane.auth.webauthn_service`. A refused
answer is 422, an unknown passkey 404, and a missing ``BACKPLANE_URL`` or a
database that fails 503, each with one plain sentence. The options answer
is never cached. The routes take the console cookie and CSRF token, so they
stay out of the OpenAPI document (and the CLI and MCP snapshots). The
script ``static/src/app/passkey-register.js`` drives the "Add passkey"
button.
"""

from __future__ import annotations

import json
import uuid
from typing import Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.webauthn_service import (
    PasskeyError,
    PasskeyNotConfiguredError,
    PasskeyNotFoundError,
    PasskeyRefusedError,
    begin_registration,
    finish_registration,
    list_passkeys,
    relying_party,
    revoke_passkey,
)
from meho_backplane.db.engine import get_raw_session
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_session
from meho_backplane.ui.templating import get_templates

__all__ = ["build_account_passkeys_router", "passkeys_ready"]

_require_ui_session_dep = Depends(require_ui_session)
_get_raw_session_dep = Depends(get_raw_session)

#: The largest register body MEHO reads. A browser's answer is a few KiB.
_MAX_BODY_BYTES: Final[int] = 64 * 1024

_NOT_ACCEPTED = "MEHO did not accept this passkey answer. Start again."


def passkeys_ready() -> bool:
    """Whether ``BACKPLANE_URL`` lets this console use passkeys."""
    try:
        relying_party()
    except PasskeyNotConfiguredError:
        return False
    return True


def _error_response(exc: PasskeyError) -> PlainTextResponse:
    if isinstance(exc, PasskeyRefusedError):
        status = 422
    elif isinstance(exc, PasskeyNotFoundError):
        status = 404
    else:
        status = 503
    return PlainTextResponse(exc.message, status_code=status)


async def _render_list(
    request: Request, *, session_ctx: UISessionContext, db_session: AsyncSession
) -> HTMLResponse:
    rows = await list_passkeys(
        db_session, tenant_id=session_ctx.tenant_id, user_sub=session_ctx.operator_sub
    )
    return get_templates().TemplateResponse(
        request, "account/_passkeys_list.html", {"passkeys": rows}
    )


async def _list(
    request: Request,
    session_ctx: UISessionContext = _require_ui_session_dep,
    db_session: AsyncSession = _get_raw_session_dep,
) -> Response:
    try:
        return await _render_list(request, session_ctx=session_ctx, db_session=db_session)
    except PasskeyError as exc:
        return _error_response(exc)


async def _register_options(
    session_ctx: UISessionContext = _require_ui_session_dep,
    db_session: AsyncSession = _get_raw_session_dep,
) -> Response:
    try:
        options = await begin_registration(
            db_session,
            tenant_id=session_ctx.tenant_id,
            user_sub=session_ctx.operator_sub,
            user_name=session_ctx.display_name or session_ctx.operator_sub,
        )
    except PasskeyError as exc:
        return _error_response(exc)
    return Response(
        content=options, media_type="application/json", headers={"Cache-Control": "no-store"}
    )


def _read_register_body(raw: bytes) -> tuple[str, str]:
    """Return the credential as JSON text and the label, or refuse the body."""
    if len(raw) > _MAX_BODY_BYTES:
        raise PasskeyRefusedError(_NOT_ACCEPTED)
    try:
        body = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise PasskeyRefusedError(_NOT_ACCEPTED) from None
    if not isinstance(body, dict):
        raise PasskeyRefusedError(_NOT_ACCEPTED)
    credential = body.get("credential")
    label = body.get("label", "")
    if not isinstance(credential, dict) or not isinstance(label, str):
        raise PasskeyRefusedError(_NOT_ACCEPTED)
    return json.dumps(credential), label


async def _register(
    request: Request,
    session_ctx: UISessionContext = _require_ui_session_dep,
    db_session: AsyncSession = _get_raw_session_dep,
) -> Response:
    try:
        credential_json, label = _read_register_body(await request.body())
        row = await finish_registration(
            db_session,
            tenant_id=session_ctx.tenant_id,
            user_sub=session_ctx.operator_sub,
            credential_json=credential_json,
            label=label,
        )
    except PasskeyError as exc:
        return _error_response(exc)
    return JSONResponse({"id": str(row.id), "label": row.label}, status_code=201)


async def _remove(
    request: Request,
    passkey_id: str,
    session_ctx: UISessionContext = _require_ui_session_dep,
    db_session: AsyncSession = _get_raw_session_dep,
) -> Response:
    try:
        wanted = uuid.UUID(passkey_id)
    except ValueError:
        return PlainTextResponse("No such passkey.", status_code=404)
    try:
        await revoke_passkey(
            db_session,
            tenant_id=session_ctx.tenant_id,
            user_sub=session_ctx.operator_sub,
            passkey_id=wanted,
        )
        return await _render_list(request, session_ctx=session_ctx, db_session=db_session)
    except PasskeyError as exc:
        return _error_response(exc)


def build_account_passkeys_router() -> APIRouter:
    """Construct the passkey routes of the account page."""
    router = APIRouter(tags=["ui-account"], include_in_schema=False)
    router.add_api_route(
        "/ui/account/passkeys",
        _list,
        methods=["GET"],
        name="ui_account_passkeys",
        response_class=HTMLResponse,
    )
    router.add_api_route(
        "/ui/account/passkeys/register/options",
        _register_options,
        methods=["POST"],
        name="ui_account_passkeys_register_options",
        response_class=JSONResponse,
    )
    router.add_api_route(
        "/ui/account/passkeys/register",
        _register,
        methods=["POST"],
        name="ui_account_passkeys_register",
        response_class=JSONResponse,
        status_code=201,
    )
    router.add_api_route(
        "/ui/account/passkeys/{passkey_id}",
        _remove,
        methods=["DELETE"],
        name="ui_account_passkeys_remove",
        response_class=HTMLResponse,
    )
    return router
