# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The one check of a per-call host (the ``fqdn`` of a call's ``target``).

A per-call host is sent as the HTTP ``Host`` header and the TLS server name,
and an approval records it, so it holds the host name and nothing else.
Every place that takes the value asks :func:`is_plain_host_name`: the
target lookup of every call, preview and check run
(:func:`~meho_backplane.operations.meta_tools._resolve_target_or_error`)
and the create, edit and import of a stored check
(:class:`~meho_backplane.checks.schemas.SensorCreate`).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Final

__all__ = ["TARGET_HOST_INVALID", "TARGET_HOST_RULE", "is_plain_host_name"]

#: The reason code of a refused per-call host, on every place that refuses it.
TARGET_HOST_INVALID: Final[str] = "target_host_invalid"

#: What a per-call host may hold, as the refusal says it.
TARGET_HOST_RULE: Final[str] = (
    "target.fqdn must be a plain host name (letters, digits, hyphens and dots), "
    "an IPv4 address, or an IPv6 address in brackets; nothing else may be in it"
)

#: One label of a host name: letters, digits and hyphens, not at either end.
_HOST_LABEL: Final = re.compile(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)")


def is_plain_host_name(value: Any) -> bool:
    """True for no per-call host, and for a plain host name or an IP address.

    A plain host name is dot-separated labels of letters, digits and hyphens
    (an IPv4 address is one); an IPv6 address is allowed in brackets, with
    no scope suffix. A port, a user or password part, a path or a query is
    refused; the port of a target is on its record.
    """
    if value is None:
        return True
    if not isinstance(value, str) or not value or len(value) > 253:
        return False
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1]
        # A scope suffix (``%eth0``) may hold any text, so it is refused.
        if "%" in inner:
            return False
        try:
            ipaddress.IPv6Address(inner)
        except ValueError:
            return False
        return True
    return all(_HOST_LABEL.fullmatch(label) for label in value.removesuffix(".").split("."))
