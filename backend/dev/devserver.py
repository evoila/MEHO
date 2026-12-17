# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Local-dev wrapper around the backplane app: real app + ``/dev/login``.

The ``/ui/*`` surface is gated by ``UISessionMiddleware`` — a session
row in ``web_session`` referenced by the ``__Host-meho_session`` cookie, minted
by the Keycloak BFF callback. Running a local Keycloak just to look at
templates is absurd, so this wrapper imports the real ``app`` and bolts
on one extra route OUTSIDE the ``/ui/`` prefix (so the middleware never
sees it):

    GET /dev/login  →  inserts a real ``web_session`` row (dev operator,
                       the ``default`` tenant, dummy tokens, the display name
                       "Dev Operator" -- ``?name=Ada%20Lovelace`` picks
                       another, ``?name=`` gives a session with no name,
                       like a login token without a ``name`` claim), sets the
                       ``__Host-meho_session`` cookie, 303-redirects to
                       /ui/. The ``__Host-`` prefix needs ``Secure``, so
                       use a browser that counts http://localhost as a
                       secure origin.

Everything past the cookie check is the production code path — same
templates, same routes, same CSRF middleware.

Run it with ``bash backend/dev/run.sh``. The script needs
``dev/.env.dev``, copied from ``dev/.env.dev.example``; it migrates the
database, starts the Tailwind watcher, then runs (from ``backend/``):

    uv run python -m uvicorn dev.devserver:app --port 8800 --reload

Running that line by hand skips the migration: after a pull with new
migrations, start ``run.sh`` again or run
``uv run python -m meho_backplane.db.migrate`` first.

Never deploy this module; it lives outside ``src/`` so the package
build can't pick it up.
"""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable
from datetime import timedelta

from dev.tenant import dev_tenant_id
from fastapi import Request, Response
from fastapi.responses import RedirectResponse

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.main import app
from meho_backplane.ui.auth.session_cookie import SESSION_COOKIE_NAME
from meho_backplane.ui.auth.session_store import create_session

DEV_OPERATOR_SUB = "dev-operator"
DEV_DISPLAY_NAME = "Dev Operator"

#: A real signed token for the session to carry, when something minted
#: one. The console re-verifies this token to lift the operator's role,
#: and the lift fails soft -- so with the placeholder below the console
#: opens but treats the person as having no role, and every surface that
#: asks for ``operator`` or higher answers 401. That is enough to click
#: around the dashboard and no use at all for walking the whole menu, so
#: the browser tests start an issuer, mint a token against it and hand it
#: over here. The placeholder stays the default: a developer who just
#: wants the console does not have to run an issuer to get one.
DEV_ACCESS_TOKEN_ENV = "MEHO_DEV_ACCESS_TOKEN"
_PLACEHOLDER_ACCESS_TOKEN = "dev-access-token"


@app.middleware("http")
async def _dev_login_instead_of_keycloak(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    """Reroute the BFF login bounce to ``/dev/login``.

    ``UISessionMiddleware`` 302s sessionless ``/ui/*`` requests to
    ``/ui/auth/login``, which raises ``ui_oauth_not_configured`` without
    real Keycloak client credentials. Added LAST via the decorator, this
    middleware sits OUTERMOST — it catches that path before the session
    middleware runs, so opening any ``/ui/...`` URL in a fresh browser
    auto-logs-in instead of erroring.
    """
    if request.url.path == "/ui/auth/login":
        return_to = request.query_params.get("return_to", "/ui/")
        if not return_to.startswith("/ui/"):
            return_to = "/ui/"
        return RedirectResponse(f"/dev/login?return_to={return_to}", status_code=303)
    return await call_next(request)


@app.get("/dev/login", include_in_schema=False)
async def dev_login(return_to: str = "/ui/", name: str = DEV_DISPLAY_NAME) -> RedirectResponse:
    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        sess = await create_session(
            session,
            operator_sub=DEV_OPERATOR_SUB,
            tenant_id=await dev_tenant_id(session),
            access_token=os.environ.get(DEV_ACCESS_TOKEN_ENV) or _PLACEHOLDER_ACCESS_TOKEN,
            refresh_token="dev-refresh-token",
            lifetime=timedelta(days=30),
            display_name=name or None,
        )
    if not return_to.startswith("/ui/"):
        return_to = "/ui/"
    response = RedirectResponse(return_to, status_code=303)
    response.set_cookie(
        SESSION_COOKIE_NAME,
        str(sess.id),
        httponly=True,
        secure=True,
        samesite="lax",
        path="/",
        max_age=30 * 24 * 3600,
    )
    return response
