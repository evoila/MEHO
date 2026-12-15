# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A 503 answer when the block list cannot be read in a route.

A route that calls the policy gate outside an operation call, for example
``POST /api/v1/policy/explain`` or the test read of the target form, cannot
answer while the block list cannot be read: the cover of a run approval
reads the list with no copy. The error
(:class:`~meho_backplane.auth.principal_block.PrincipalBlockUnavailableError`)
then gets the same answer as the sign-in check gives it
(:func:`~meho_backplane.auth.jwt.refuse_blocked_principal`): 503 with
``detail`` ``principal_block_check_unavailable``. A web console page opened
in the browser gets the console's error page, as for any other error.
"""

from __future__ import annotations

from fastapi import status
from fastapi.responses import JSONResponse
from starlette.requests import Request
from starlette.responses import Response

from meho_backplane.operations._principal_block_gate import UNAVAILABLE_ERROR_CODE
from meho_backplane.ui.error_pages import is_web_path, web_server_error_handler
from meho_backplane.ui.fragment_guard import is_document_navigation

__all__ = ["block_list_unreadable_handler"]


async def block_list_unreadable_handler(request: Request, exc: Exception) -> Response:
    """Answer an unreadable block list with 503 ``principal_block_check_unavailable``."""
    if is_web_path(request.url.path) and is_document_navigation(request.scope):
        return await web_server_error_handler(request, exc)
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": UNAVAILABLE_ERROR_CODE},
    )
