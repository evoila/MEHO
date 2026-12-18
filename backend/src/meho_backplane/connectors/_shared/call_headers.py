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

Connector code also passes headers of its own (a session token, an
``Accept`` version) as ``extra_headers``. Those come from MEHO, not from
the caller, and may replace a header ``auth_headers`` set. The caller's
headers travel as :class:`CallHeaders`, so :func:`request_headers` can
tell the two apart: the same ``extra_headers`` argument carries both, and
a connector that overrides ``_post_json`` passes it on unchanged.
"""

from __future__ import annotations

from collections.abc import Mapping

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


class CallHeaders(dict[str, str]):
    """Header values the caller of an imported operation chose.

    The dispatcher builds one from the ``in: header`` parameters of the
    call. :func:`request_headers` checks it with :func:`merge_call_headers`.
    A plain ``dict`` is connector code's own headers and is not checked.
    ``copy()`` and ``|`` keep the type, so a connector override that copies
    or extends the headers before passing them on keeps the check.
    """

    def copy(self) -> CallHeaders:
        return CallHeaders(self)

    # dict types ``|`` with generic overloads that return a plain dict; this
    # override keeps the CallHeaders type on purpose.
    def __or__(self, other: object) -> CallHeaders:  # type: ignore[override]
        if not isinstance(other, Mapping):
            return NotImplemented
        return CallHeaders({**self, **other})

    def __ror__(self, other: object) -> CallHeaders:  # type: ignore[override]
        if not isinstance(other, Mapping):
            return NotImplemented
        return CallHeaders({**other, **self})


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
    """Return the headers of one request: the connector's, then the extra ones.

    :class:`CallHeaders` come from the caller and go through
    :func:`merge_call_headers`. Any other mapping is connector code's own,
    and its value replaces a header of the same name, in any case, in
    *connector_headers*, so only one of them goes out.

    Raises:
        ValueError: *extra_headers* is :class:`CallHeaders` and one of its
            names may not be set by a call.
    """
    if isinstance(extra_headers, CallHeaders):
        return merge_call_headers(connector_headers, extra_headers)
    if not extra_headers:
        return dict(connector_headers)
    replaced = {name.strip().lower() for name in extra_headers}
    merged = {
        name: value
        for name, value in connector_headers.items()
        if name.strip().lower() not in replaced
    }
    merged.update(extra_headers)
    return merged
