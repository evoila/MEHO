# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The reboot of :class:`LinuxSshConnector` (``linux.power.reboot``, group ``power``).

``dangerous``, waits for a person. It schedules the reboot with
``shutdown -r +<minutes>`` under sudo instead of rebooting at once: the
command returns before the host goes down, so the SSH answer is not cut off
and a reboot that was scheduled is never reported as a failure (the
``winsrv.power.reboot`` way). A ``shutdown`` that exits non-zero is an error:
no reboot is scheduled.

The delay is a whole number of minutes in a range, and the reason a small
character set with no quote, ``$`` or backquote; the reason is also
``shlex.quote``d. The sudo password rides on stdin (``_sudo.py``).
"""

from __future__ import annotations

import re
import shlex
from typing import TYPE_CHECKING, Any, Final

from meho_backplane.connectors.linux._sudo import run_remote_bash_with_sudo
from meho_backplane.connectors.linux.ops import SSH_TRANSPORT_NOTE, LinuxOp
from meho_backplane.connectors.linux.ops_write import (
    LinuxWriteError,
    LinuxWriteSafetyError,
    _resolve_sudo_password,
    _target_label,
)

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.linux.connector import LinuxSshConnector, Target

__all__ = ["POWER_OPS", "REBOOT_REASON_PATTERN", "build_reboot_script", "linux_power_reboot"]

#: The reboot reason: a letter or digit first, then letters, digits, spaces
#: and ``. , : ; _ ( ) / + -``. No quote, ``$``, backquote or control
#: character, so it is plain text for the wall message of ``shutdown``. It
#: ends with ``(?![\s\S])``, not ``$``, so a trailing line break fails too.
REBOOT_REASON_PATTERN: Final[str] = r"^[A-Za-z0-9][A-Za-z0-9 .,:;_()/+-]{0,199}(?![\s\S])"
_REBOOT_REASON_RE: Final[re.Pattern[str]] = re.compile(REBOOT_REASON_PATTERN)

_DEFAULT_REBOOT_DELAY_MIN: Final[int] = 1
_MAX_REBOOT_DELAY_MIN: Final[int] = 60
_ERROR_TEXT_CAP: Final[int] = 500


def _bound_delay(raw: Any) -> int:
    if raw is None:
        return _DEFAULT_REBOOT_DELAY_MIN
    if (
        not isinstance(raw, int)
        or isinstance(raw, bool)
        or not _DEFAULT_REBOOT_DELAY_MIN <= raw <= _MAX_REBOOT_DELAY_MIN
    ):
        raise LinuxWriteSafetyError(
            f"delay_minutes must be a whole number from {_DEFAULT_REBOOT_DELAY_MIN} "
            f"to {_MAX_REBOOT_DELAY_MIN}"
        )
    return raw


def _bound_reason(raw: Any) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not _REBOOT_REASON_RE.fullmatch(raw):
        raise LinuxWriteSafetyError(
            "reason must be 1 to 200 characters: a letter or digit first, then letters, "
            "digits, spaces and . , : ; _ ( ) / + -"
        )
    return raw


def build_reboot_script(delay_minutes: int, reason: str | None) -> str:
    """``shutdown -r +<minutes> [reason]``. It returns at once; the host goes down later."""
    message = f" {shlex.quote(reason)}" if reason else ""
    return f"set -e\nshutdown -r +{int(delay_minutes)}{message}\n"


async def linux_power_reboot(
    connector: LinuxSshConnector,
    target: Target,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``linux.power.reboot`` (runs only after approval)."""
    delay = _bound_delay(params.get("delay_minutes"))
    reason = _bound_reason(params.get("reason"))
    sudo_password = await _resolve_sudo_password(connector, target, operator)
    proc = await run_remote_bash_with_sudo(
        connector,
        target,
        build_reboot_script(delay, reason),
        operator=operator,
        sudo_password=sudo_password,
    )
    if getattr(proc, "exit_status", None) != 0:
        stderr = getattr(proc, "stderr", None)
        detail = " ".join(stderr.split())[:_ERROR_TEXT_CAP] if isinstance(stderr, str) else ""
        raise LinuxWriteError(
            f"shutdown exited {getattr(proc, 'exit_status', None)!r}; no reboot is scheduled"
            + (f": {detail}" if detail else "")
        )
    return {
        "target": _target_label(target),
        "scheduled": True,
        "delay_minutes": delay,
        "reason": reason,
    }


_REBOOT_OP = LinuxOp(
    op_id="linux.power.reboot",
    handler_attr="power_reboot",
    summary="Schedule a reboot of a Linux host in 1 to 60 minutes (shutdown -r).",
    description=(
        "Runs shutdown -r +<minutes> under sudo. The command returns at once, so the "
        "answer arrives before the host goes down. Waits for a person. Returns "
        "{target, scheduled, delay_minutes, reason}."
    ),
    parameter_schema={
        "type": "object",
        "properties": {
            "delay_minutes": {
                "type": "integer",
                "minimum": _DEFAULT_REBOOT_DELAY_MIN,
                "maximum": _MAX_REBOOT_DELAY_MIN,
                "description": "Minutes until the reboot (default 1).",
            },
            "reason": {
                "type": "string",
                "minLength": 1,
                "maxLength": 200,
                "pattern": REBOOT_REASON_PATTERN,
                "description": (
                    "Optional text shown to logged-in users. Letters, digits, spaces "
                    "and . , : ; _ ( ) / + - only."
                ),
            },
        },
        "additionalProperties": False,
        "examples": [{"delay_minutes": 5, "reason": "kernel update"}],
    },
    response_schema={
        "type": "object",
        "properties": {
            "target": {"type": "string"},
            "scheduled": {"type": "boolean"},
            "delay_minutes": {"type": "integer"},
            "reason": {"type": ["string", "null"]},
        },
        "required": ["scheduled", "delay_minutes"],
        "additionalProperties": True,
    },
    group_key="power",
    tags=("write", "power", "reboot", "linux"),
    safety_level="dangerous",
    requires_approval=True,
    llm_instructions={
        "when_to_call": (
            "Call to reboot a Linux host, for example after linux.packages.upgrade "
            "reported reboot_required=true. " + SSH_TRANSPORT_NOTE
        ),
        "preconditions": (
            "The call waits for a person. The login needs sudo; the target's secret "
            "holds sudo_password or password."
        ),
        "parameter_hints": {
            "delay_minutes": "1 to 60; default 1.",
            "reason": "Optional short text for logged-in users.",
        },
        "output_shape": "{target, scheduled, delay_minutes, reason}.",
        "next_step": (
            "Wait for the delay plus the boot time, then call linux.about to check the "
            "host is back, and linux.packages.updates to check reboot_required."
        ),
    },
    effect="change",
    deletes=False,
    cannot_be_undone=False,
    runs_caller_code=False,
    turns_off_safeguard=False,
    interrupts_service=True,
    credential="none",
    changes_rights=False,
    caller_address=False,
)


#: The power write composed onto ``LINUX_OPS``.
POWER_OPS: tuple[LinuxOp, ...] = (_REBOOT_OP,)
