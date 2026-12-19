# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Shared helpers for reading settings from environment variables.

Boolean env vars are parsed by :func:`parse_bool_env`, which accepts the
canonical truthy spellings (``1``, ``true``, ``yes``, ``on``,
case-insensitive) and treats every other value (including the empty
string) as ``False``. The accept-list is deliberately tight so a
``MEHO_ENABLE_RBAC_TEST_ROUTE=disabled`` typo doesn't silently mount
the test routes in production -- the documented contract is that
*anything other than the four truthy spellings* is off.
"""

import os
from typing import Any, Final

from pydantic.config import JsonDict

#: The mark of a setting that changes what an AI agent sees. Put it on a
#: ``bool`` field as ``Field(default=False, json_schema_extra=AGENT_FACING)``.
#: ``GET /version`` lists every marked setting with its value
#: (:func:`meho_backplane.version.agent_switches`). Only ``bool`` and ``int``
#: settings may carry it, so no text, address or secret reaches that answer.
AGENT_FACING: Final[JsonDict] = {"agent_facing": True}

#: Truthy spellings accepted by :func:`_parse_bool`. Anything else
#: (including the empty string and "disabled") is treated as ``False``
#: so a misconfigured env var never silently enables a guarded surface.
_TRUTHY_ENV_VALUES: Final[frozenset[str]] = frozenset({"1", "true", "yes", "on"})


def parse_bool_env(value: str | None) -> bool:
    """Return ``True`` only for the canonical truthy spellings.

    Used for env-var-backed boolean :class:`Settings` fields and by
    callers (``main.py``) that need the same parsing rule without
    instantiating :class:`Settings` (which requires every chassis env
    var to be set). The accept-list is intentionally tight: a typo
    like ``MEHO_ENABLE_RBAC_TEST_ROUTE=disabled`` evaluates to
    ``False`` rather than the truthy-by-non-empty default Python's
    ``bool(str)`` would produce.
    """
    if value is None:
        return False
    return value.strip().lower() in _TRUTHY_ENV_VALUES


def _whole_number_env(name: str, default: int) -> int:
    """The whole number in the environment variable *name*; *default* when it is not set.

    A value that is no whole number, also an empty one, stops the start
    with a message that names the setting.
    """
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a whole number. Got: {raw!r}") from exc


def env_kwargs(**values: Any) -> dict[str, Any]:
    """Return the keyword arguments as a dict, so each reader lists one per field."""
    return values
