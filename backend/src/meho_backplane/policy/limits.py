# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``limits`` part of the install's policy file: how far a tenant may go.

The platform admin sets it in the install's policy file only::

    limits:
      personal_agent: caution   # safe, caution or dangerous
      service_agent: safe       # safe, caution or dangerous

Each key is the highest risk level that a tenant's agent rule may let run
at once for that kind of agent. Without a key, the limit is ``safe``.
``destructive`` is never a limit: a ``destructive`` operation always waits.
The old key ``personal_agent_up_to`` still means ``personal_agent``; a file
may not hold both.

The part is accepted on every install, and
the diff and the export always show it. A tenant's file that holds the key
``limits`` is refused.

:func:`agent_limit` reads the stored part for the new policy model
(:mod:`meho_backplane.policy.model`). :func:`personal_agent_limit` is the
reader of the old personal agent rules: with the switch off it answers
``safe``. A stored value that MEHO cannot read (not a mapping, or not a
limit level) never counts as a looser limit: the answer is ``safe``, the
strictest limit, and one warning names the stored place.
:func:`install_personal_agent_limit` reads the install's stored policy.

No call decision reads the part in this version of MEHO.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

import structlog
from pydantic import BaseModel, ConfigDict, field_validator, model_validator
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.policy.classification import Scope
from meho_backplane.policy.store import _documents

__all__ = [
    "DEFAULT_PERSONAL_AGENT_LIMIT",
    "LIMIT_KEYS",
    "LIMIT_LEVELS",
    "PolicyLimits",
    "agent_limit",
    "install_personal_agent_limit",
    "limits_diff",
    "limits_mistakes",
    "not_read_mistake",
    "personal_agent_limit",
]

#: The risk levels a limit can have, lowest first. ``destructive`` always waits.
LIMIT_LEVELS: Final[tuple[str, ...]] = ("safe", "caution", "dangerous")

#: The limit when the install's file has no ``limits`` part.
DEFAULT_PERSONAL_AGENT_LIMIT: Final[str] = "safe"

#: The key of each kind of agent in the ``limits`` part.
LIMIT_KEYS: Final[dict[str, tuple[str, ...]]] = {
    "personal_agent": ("personal_agent", "personal_agent_up_to"),
    "service_agent": ("service_agent",),
}

_log = structlog.get_logger(__name__)


class PolicyLimits(BaseModel):
    """``limits``: the outer limit a tenant's policy stays inside."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    personal_agent: str | None = None
    service_agent: str | None = None
    personal_agent_up_to: str | None = None

    @field_validator("personal_agent", "service_agent", "personal_agent_up_to")
    @classmethod
    def _known_level(cls, value: str | None) -> str | None:
        if value is not None and value not in LIMIT_LEVELS:
            raise ValueError(
                "is not a level a limit can have; use safe, caution or dangerous. "
                "A destructive operation always waits"
            )
        return value

    @model_validator(mode="after")
    def _one_key_for_personal_agents(self) -> PolicyLimits:
        if self.personal_agent is not None and self.personal_agent_up_to is not None:
            raise ValueError(
                "holds both `personal_agent` and the old `personal_agent_up_to`; keep only "
                "`personal_agent`"
            )
        return self


def not_read_mistake(key: str) -> str:
    """The refusal of the reserved top-level *key* in a policy file."""
    return f"This version of MEHO does not read `{key}` in a policy file; remove it."


def limits_mistakes(document: Mapping[str, Any], *, scope: Scope) -> list[str]:
    """The mistakes of the ``limits`` part of *document*, a valid file's stored form.

    The check reads whether the file has the key ``limits``, not whether
    the part has a value: ``limits: {}`` and ``limits: null`` count.
    """
    if "limits" not in document:
        return []
    if scope == "tenant":
        return [
            "`limits` belongs to the install's policy file. Only a platform admin sets "
            "the outer limit; a tenant's file stays inside it."
        ]
    return []


def limits_diff(before: Any, after: Any) -> dict[str, Any]:
    """The ``limits`` part of the import diff: added, changed and removed, one item per key.

    It is ``{}`` when neither side has a limit, so the diff of a policy
    without limits has no ``limits`` section. A side that is not a mapping,
    or a stored value that is not a mapping, counts as no limit.
    """
    old = _mapping(_mapping(before).get("limits"))
    new = _mapping(_mapping(after).get("limits"))
    if not old and not new:
        return {}
    out: dict[str, list[dict[str, Any]]] = {"added": [], "changed": [], "removed": []}
    for key in sorted({*old, *new}):
        if key not in old:
            out["added"].append({"key": key, "value": new[key]})
        elif key not in new:
            out["removed"].append({"key": key, "value": old[key]})
        elif old[key] != new[key]:
            out["changed"].append({"key": key, "before": old[key], "after": new[key]})
    return {"limits": out}


def _mapping(value: Any) -> Mapping[str, Any]:
    """*value* when it is a mapping; a stored value of another type counts as no limit."""
    return value if isinstance(value, Mapping) else {}


def agent_limit(install_document: Any, caller: str) -> str:
    """The outer limit of *caller* (``personal_agent`` or ``service_agent``).

    *install_document* is the install's stored policy. Without the key, the
    answer is ``safe``, the lowest level. A stored value that is not a
    mapping or not a limit level also answers ``safe``, with one warning
    that names the stored place.
    """
    limits = _mapping(install_document).get("limits")
    if limits is None:
        return DEFAULT_PERSONAL_AGENT_LIMIT
    if not isinstance(limits, Mapping):
        _unreadable("install:limits")
        return DEFAULT_PERSONAL_AGENT_LIMIT
    for key in LIMIT_KEYS[caller]:
        level = limits.get(key)
        if level is None:
            continue
        if not isinstance(level, str) or level not in LIMIT_LEVELS:
            _unreadable(f"install:limits.{key}")
            return DEFAULT_PERSONAL_AGENT_LIMIT
        return level
    return DEFAULT_PERSONAL_AGENT_LIMIT


def personal_agent_limit(install_document: Any, *, custom_policy: bool = False) -> str:
    """The highest level a tenant's personal agent rule may let run at once.

    The reader of the old personal agent rules: with the switch off, the
    answer is ``safe``; with it on, :func:`agent_limit` of ``personal_agent``.
    """
    if not custom_policy:
        return DEFAULT_PERSONAL_AGENT_LIMIT
    return agent_limit(install_document, "personal_agent")


def _unreadable(place: str) -> None:
    _log.warning(
        "policy_limit_not_readable",
        place=place,
        used=DEFAULT_PERSONAL_AGENT_LIMIT,
        message=(
            f"MEHO cannot read the stored value at {place}, so the limit is "
            f"{DEFAULT_PERSONAL_AGENT_LIMIT}. Import the install's policy file again."
        ),
    )


async def install_personal_agent_limit(session: AsyncSession, *, custom_policy: bool) -> str:
    """:func:`personal_agent_limit` of the install's stored policy (``tenant_id IS NULL``)."""
    if not custom_policy:
        return DEFAULT_PERSONAL_AGENT_LIMIT
    install, _ = await _documents(session, None)
    return personal_agent_limit(
        None if install is None else install.document, custom_policy=custom_policy
    )
