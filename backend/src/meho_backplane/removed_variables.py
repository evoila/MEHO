# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Install variables that MEHO no longer reads: one start step that says so.

An install that was set up for an older release can still set a variable
that MEHO removed. MEHO does not read such a variable any more, so the
start step :func:`check_removed_variables` reads the environment for the
names in :data:`REMOVED_VARIABLES`:

* For each name that is set, it writes one warning:
  ``<NAME> is no longer read: <what replaces it>``.
* Three names stop the start when they are set to a true value
  (:data:`STOPS_WHEN_TRUE`). Without them, more people could approve, or
  some calls could wait less, than the install expects. The message names
  the variable and the upgrade note, and says: take the variable out, then
  start again. Any other value, also ``false``, passes with the warning.
  A start that stops first writes the warning of every name that is set,
  also of the name that stops it.

This is the one place in MEHO that names these variables. A test fails
when another file under ``meho_backplane`` names one of them.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Final

import structlog

from meho_backplane.settings import parse_bool_env

__all__ = [
    "REMOVED_VARIABLES",
    "STOPS_WHEN_TRUE",
    "UPGRADE_NOTES_URL",
    "RemovedVariableError",
    "check_removed_variables",
    "removed_variable_sentence",
]

_log = structlog.get_logger(__name__)

#: Where the upgrade notes of each release are.
UPGRADE_NOTES_URL: Final[str] = "https://evoila.github.io/meho/latest/install/upgrades/"

_TEST_MODE: Final[str] = (
    "test mode (YOLO_MODE and YOLO_MODE_ROBOT_SUB) is the one switch for a test install"
)

#: Each removed variable, with what replaces it.
REMOVED_VARIABLES: Final[Mapping[str, str]] = {
    "CUSTOM_POLICY": (
        "the policy model is the only model and has no switch; every install answers "
        "like an install that never set this variable"
    ),
    "POLICY_CLASSIFICATION": (
        "a category and labels are stored as data and decide nothing; to make an "
        "operation wait, raise its level or name it under approvals.operations of the "
        "policy file"
    ),
    "POLICY_ENGINE_SHADOW": "the old policy evaluator never runs; nothing replaces it",
    "POLICY_APPROVER_ROUTING": (
        "the one approve rule and the approvals part of the policy file decide who may approve"
    ),
    "APPROVAL_ALLOW_SELF_APPROVAL": (
        "the one approve rule decides whether a person may approve their own request"
    ),
    "APPROVAL_ALLOW_DELEGATED_DECISION": (
        "a delegated decision is allowed only while test mode (YOLO_MODE) is on"
    ),
    "SERVICE_GRANT_DELETE_SHAPED_PATTERNS": (
        "MEHO uses its built-in list of delete names; an install cannot change it"
    ),
    "MEHO_SANDBOX_MODE": _TEST_MODE,
    "MEHO_SANDBOX_MODE_CONFIRM": _TEST_MODE,
    "MEHO_SANDBOX_DELETE_GRANTS_FROM_API": (
        "MEHO makes no delete grant; a standing grant covers a call up to dangerous"
    ),
    "MCP_REVEAL_FETCH": (
        "the person who asked reads an approved secret value on the value page of the web console"
    ),
    "FRESH_SIGN_IN_MAX_AGE_SECONDS": (
        "an approval needs only a normal session; PER_ACTION_SIGN_IN_MAX_AGE_SECONDS is the "
        "limit of each step that still needs a fresh sign-in"
    ),
    "APPROVAL_SIGN_IN_LEVEL": (
        "an approval needs only a normal session; MEHO asks for no sign-in level"
    ),
    "AGENT_GRANT_REQUIRED": (
        "an agent needs a matching grant on every install; nothing replaces this variable"
    ),
}

#: The names that stop the start when set to a true value, with what
#: changes when the variable is taken out.
STOPS_WHEN_TRUE: Final[Mapping[str, str]] = {
    "POLICY_APPROVER_ROUTING": (
        "Without it, the routing section of a policy file no longer limits who may "
        "approve, so more people may approve a request than this install expects."
    ),
    "CUSTOM_POLICY": (
        "Without it, some calls wait less than this install expects: for example, a "
        "standing grant can then cover built-in operations that it could not cover "
        "while the variable was on."
    ),
    "POLICY_CLASSIFICATION": (
        'Without it, an "always wait" entry or a risk level in the classification part '
        "of a stored policy file no longer makes a call wait."
    ),
}


class RemovedVariableError(RuntimeError):
    """MEHO refuses to start: a removed variable that it cannot safely skip is still on."""


def removed_variable_sentence(name: str) -> str:
    """The warning for the removed variable *name*: ``<NAME> is no longer read: ...``."""
    return f"{name} is no longer read: {REMOVED_VARIABLES[name]}."


def _stop_message(name: str) -> str:
    return (
        f"{name} is set to a true value, but MEHO no longer reads it: "
        f"{REMOVED_VARIABLES[name]}. {STOPS_WHEN_TRUE[name]} Read the upgrade note of "
        f"release 0.50.0 for {name} ({UPGRADE_NOTES_URL}), take the variable out of the "
        "install settings, then start again."
    )


def check_removed_variables(environ: Mapping[str, str] | None = None) -> list[str]:
    """Warn about each removed variable that is still set; stop the start for three. Boot only.

    Returns the names that got a warning, in the order of
    :data:`REMOVED_VARIABLES`. Raises :class:`RemovedVariableError` when a
    name of :data:`STOPS_WHEN_TRUE` is set to a true value
    (:func:`~meho_backplane.settings.parse_bool_env`). The message names
    every such name. Every name that is set gets its warning first, also a
    name that stops the start, so the log says what replaces each of them.
    """
    env = os.environ if environ is None else environ
    stops = [name for name in STOPS_WHEN_TRUE if parse_bool_env(env.get(name))]
    found = [name for name in REMOVED_VARIABLES if name in env]
    for name in found:
        _log.warning(
            "removed_install_variable", variable=name, note=removed_variable_sentence(name)
        )
    if stops:
        raise RemovedVariableError(" ".join(_stop_message(name) for name in stops))
    return found
