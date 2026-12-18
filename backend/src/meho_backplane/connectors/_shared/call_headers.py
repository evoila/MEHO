# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The headers one call may add to a connector request, and the ones it may not.

An imported (OpenAPI) operation can declare ``in: header`` parameters, and
the caller supplies their values. Those values go out next to the headers
the connector sets for sign-in (:meth:`HttpConnector.auth_headers`). A
parameter named ``Authorization``, ``Cookie`` or ``Host`` would replace
MEHO's own sign-in, session or target address with a value the caller
chose. So a call may never set a reserved header, nor any header the
connector already set for this request.

The call's headers travel as :class:`CallHeaders`, built where the imported
request is resolved. A typed connector passes its own headers to the same
``extra_headers=`` seam as a plain dict (an ``Accept`` or a session header
that :meth:`HttpConnector.auth_headers` also set); those are MEHO's own code,
so they still replace the connector header of the same name.
:func:`request_headers` tells the two apart.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

__all__ = ["RESERVED_CALL_HEADERS", "CallHeaders", "merge_call_headers", "request_headers"]

#: Header names (lower case) a call never sets. MEHO sets them itself: the
#: sign-in, the session cookie, the target address, the framing of the
#: request body, and the connection headers that apply to one hop only
#: (RFC 9110 section 7.6.1).
RESERVED_CALL_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "upgrade",
    }
)


class CallHeaders(dict[str, Any]):
    """Headers whose values the caller of one operation chose.

    A plain ``dict`` with a type that marks where it came from. A connector
    override that passes ``extra_headers`` on unchanged keeps the mark.
    """


def merge_call_headers(
    connector_headers: Mapping[str, str],
    call_headers: Mapping[str, str] | None,
) -> dict[str, str]:
    """Add the headers of one call to the headers the connector set.

    Raises:
        ValueError: A call header is reserved, or has the name (in any
            case) of a header the connector already set. The message
            names the headers, never their values.
    """
    merged = dict(connector_headers)
    if not call_headers:
        return merged
    taken = {name.strip().lower() for name in connector_headers} | RESERVED_CALL_HEADERS
    clashes = sorted(name for name in call_headers if name.strip().lower() in taken)
    if clashes:
        raise ValueError(
            f"header parameters {clashes} may not be set by a call: MEHO sets these "
            "headers itself (sign-in, session cookie, target address, body framing, "
            "or connection)"
        )
    merged.update(call_headers)
    return merged


def request_headers(
    connector_headers: Mapping[str, str],
    extra_headers: Mapping[str, str] | None,
) -> dict[str, str]:
    """The headers one request sends: the connector's plus *extra_headers*.

    :class:`CallHeaders` go through :func:`merge_call_headers`, so a
    reserved header or a clash raises :exc:`ValueError`. Any other mapping
    comes from connector code and replaces a connector header of the same
    name, in any case, so the request never carries both.
    """
    if isinstance(extra_headers, CallHeaders):
        return merge_call_headers(connector_headers, extra_headers)
    if not extra_headers:
        return dict(connector_headers)
    replaced = {name.strip().lower() for name in extra_headers}
    kept = {k: v for k, v in connector_headers.items() if k.strip().lower() not in replaced}
    return {**kept, **extra_headers}
