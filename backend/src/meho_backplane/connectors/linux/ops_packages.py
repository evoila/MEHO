# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""OS package reads of :class:`LinuxSshConnector`: installed packages and pending updates.

Two ``safe`` reads, group ``packages``:

* ``linux.packages.installed`` -- every installed package as
  ``{name, version, arch, manager}`` rows.
* ``linux.packages.updates`` -- the pending updates as
  ``{name, arch, current_version, candidate_version, security, advisory}``
  rows, plus ``reboot_required``.

The scripts and parsers are in
:mod:`~meho_backplane.connectors.linux.packages_parse`. Both reads fail
closed: a failed or unreadable read raises, never an empty list.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final

from meho_backplane.connectors.linux.ops import SSH_TRANSPORT_NOTE, LinuxOp
from meho_backplane.connectors.linux.packages_parse import (
    MANAGERS,
    read_installed_packages,
    read_pending_updates,
)

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.linux.connector import LinuxSshConnector, Target

__all__ = ["PACKAGE_READ_OPS", "linux_packages_installed", "linux_packages_updates"]


async def linux_packages_installed(
    connector: LinuxSshConnector,
    target: Target,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``linux.packages.installed``."""
    return await read_installed_packages(connector, target, operator)


async def linux_packages_updates(
    connector: LinuxSshConnector,
    target: Target,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``linux.packages.updates``."""
    pending = await read_pending_updates(connector, target, operator)
    rows = [update.as_row() for update in pending.updates]
    return {
        "rows": rows,
        "total": len(rows),
        "manager": pending.manager,
        "security_known": pending.security_known,
        "reboot_required": pending.reboot_required,
    }


# ---------------------------------------------------------------------------
# Op definitions
# ---------------------------------------------------------------------------

_READ_FACTS: Final[dict[str, Any]] = {
    "effect": "read",
    "deletes": False,
    "cannot_be_undone": False,
    "runs_caller_code": False,
    "turns_off_safeguard": False,
    "interrupts_service": False,
    "credential": "none",
    "changes_rights": False,
    "caller_address": False,
}

_INSTALLED_OP = LinuxOp(
    op_id="linux.packages.installed",
    handler_attr="packages_installed",
    summary="List the installed OS packages of a Linux host (apt, dnf or zypper).",
    description=(
        "Lists every installed package as {name, version, arch, manager} rows, read with "
        "dpkg-query (apt hosts) or rpm -qa (dnf and zypper hosts). Read-only. A failed or "
        "unreadable read is an error, never an empty list."
    ),
    parameter_schema={
        "type": "object",
        "properties": {},
        "additionalProperties": False,
        "examples": [{}],
    },
    response_schema={
        "type": "object",
        "properties": {
            "rows": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "version": {"type": "string"},
                        "arch": {"type": "string"},
                        "manager": {"type": "string", "enum": list(MANAGERS)},
                    },
                },
            },
            "total": {"type": "integer"},
            "manager": {"type": "string", "enum": list(MANAGERS)},
        },
        "required": ["rows", "total", "manager"],
        "additionalProperties": True,
    },
    group_key="packages",
    tags=("read-only", "packages", "linux"),
    safety_level="safe",
    requires_approval=False,
    llm_instructions={
        "when_to_call": (
            "Call to see which OS packages and versions a Linux host has, for example "
            "to check whether a fixed version of a package is installed. " + SSH_TRANSPORT_NOTE
        ),
        "parameter_hints": {},
        "output_shape": (
            "{rows: [{name, version, arch, manager}], total, manager}. Large lists "
            "spill to a result handle; page it with result_query."
        ),
        "next_step": (
            "Call linux.packages.updates to see which of these packages have a newer "
            "version waiting."
        ),
    },
    **_READ_FACTS,
)

_UPDATES_OP = LinuxOp(
    op_id="linux.packages.updates",
    handler_attr="packages_updates",
    summary="List the pending OS package updates of a Linux host and whether it needs a reboot.",
    description=(
        "Finds the package manager (apt, dnf or zypper) and lists each pending update "
        "with its current and new version, whether it is a security update, and the "
        "advisory. Also says whether the host needs a reboot. Read-only; uses the "
        "host's package cache."
    ),
    parameter_schema={
        "type": "object",
        "properties": {},
        "additionalProperties": False,
        "examples": [{}],
    },
    response_schema={
        "type": "object",
        "properties": {
            "rows": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "arch": {"type": "string"},
                        "current_version": {"type": ["string", "null"]},
                        "candidate_version": {"type": "string"},
                        "security": {"type": ["boolean", "null"]},
                        "advisory": {"type": ["string", "null"]},
                    },
                },
            },
            "total": {"type": "integer"},
            "manager": {"type": "string", "enum": list(MANAGERS)},
            "security_known": {"type": "boolean"},
            "reboot_required": {"type": ["boolean", "null"]},
        },
        "required": ["rows", "total", "manager", "reboot_required"],
        "additionalProperties": True,
    },
    group_key="packages",
    tags=("read-only", "packages", "linux"),
    safety_level="safe",
    requires_approval=False,
    llm_instructions={
        "when_to_call": (
            "Call before patching a Linux host, to see what an upgrade would install, "
            "which updates fix security problems, and whether the host already waits "
            "for a reboot. " + SSH_TRANSPORT_NOTE
        ),
        "parameter_hints": {},
        "output_shape": (
            "{rows: [{name, arch, current_version, candidate_version, security, advisory}], "
            "total, manager, security_known, reboot_required}. security is null when the "
            "host does not say (always on zypper hosts); reboot_required is null when the "
            "host cannot tell. The list comes from the host's package cache, which the "
            "host refreshes on its own schedule."
        ),
        "next_step": (
            "To install the updates, call linux.packages.upgrade (it waits for a "
            "person's approval). After it, call linux.power.reboot when "
            "reboot_required is true."
        ),
    },
    **_READ_FACTS,
)

#: The package reads composed onto ``LINUX_OPS``.
PACKAGE_READ_OPS: tuple[LinuxOp, ...] = (_INSTALLED_OP, _UPDATES_OP)
