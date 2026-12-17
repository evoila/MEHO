# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The OS package upgrade of :class:`LinuxSshConnector` (``linux.packages.upgrade``).

* ``linux.packages.upgrade`` (group ``packages``) -- ``destructive``, waits
  for a person. Installs pending updates with the host's own manager
  (``apt-get``, ``dnf`` or ``zypper``), non-interactive, under sudo. An
  upgrade replaces package files and keeps no copy, and ``dnf`` or
  ``zypper`` may remove a package another one replaces, so the op declares
  ``deletes`` and ``cannot_be_undone``; the rule table gives ``destructive``.
  It never reboots the host; ``linux.power.reboot`` (``ops_power.py``) does.

**The approver sees the exact packages.** The preview of
``linux.packages.upgrade`` reads the pending updates (the same read as
``linux.packages.updates``), applies ``security_only`` and ``packages``, and
lists every package with its current and new version in the "what else is
affected" block. The object of that block holds the sorted
``name:arch=version`` list, so right before the approved run MEHO builds the
card again and refuses the run when the list changed
(``operations/approval_object_check.py``). The run installs exactly the
versions on the card (:func:`~meho_backplane.operations._preview.approved_preview`):
``apt-get install --only-upgrade name:arch=version``, ``dnf upgrade
name-version.arch``, ``zypper install name.arch=version``.

Every caller value is checked before any command is built: a package name
matches :data:`~meho_backplane.connectors.linux.packages_parse.PACKAGE_NAME_PATTERN`,
and every word the command gets is ``shlex.quote``d. The sudo password
rides on stdin (``_sudo.py``).
"""

from __future__ import annotations

import shlex
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, Final

from meho_backplane.connectors.linux._sudo import run_remote_bash_with_sudo
from meho_backplane.connectors.linux.ops import SSH_TRANSPORT_NOTE, LinuxOp
from meho_backplane.connectors.linux.ops_write import (
    LinuxWriteError,
    LinuxWriteSafetyError,
    _resolve_sudo_password,
    _target_label,
)
from meho_backplane.connectors.linux.packages_parse import (
    _ARCH_RE,
    _VERSION_RE,
    MANAGERS,
    PACKAGE_NAME_PATTERN,
    PendingUpdate,
    PendingUpdates,
    read_pending_updates,
    reboot_hint_lines,
    validate_package_name,
)
from meho_backplane.operations._preview import approved_preview, register_preview_builder

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.linux.connector import LinuxSshConnector, Target
    from meho_backplane.operations._preview import PreviewContext

__all__ = [
    "MAX_PACKAGES",
    "PACKAGE_WRITE_OPS",
    "REBOOT_NOTE",
    "UPGRADE_TIMEOUT_S",
    "LinuxPackagesUpgradeError",
    "build_upgrade_script",
    "linux_packages_upgrade",
    "package_spec",
    "select_updates",
]

_UPGRADE_OP_ID: Final[str] = "linux.packages.upgrade"

#: The most package names one call may name.
MAX_PACKAGES: Final[int] = 200

#: Wall-clock cap of one upgrade. On a timeout the host may still be
#: installing: MEHO reports an error and does not wait longer.
UPGRADE_TIMEOUT_S: Final[float] = 1800.0

#: What the preview and the answer say about the reboot.
REBOOT_NOTE: Final[str] = (
    "MEHO does not reboot the host after the upgrade. When reboot_required is true, "
    "call linux.power.reboot."
)

_UPGRADE_EXIT_MARK: Final[str] = "===MEHO_PKG_UPGRADE_EXIT="
_MARK_END: Final[str] = "==="
_OUTPUT_TAIL_LINES: Final[int] = 40
_ERROR_TEXT_CAP: Final[int] = 500

#: The command of each manager. ``apt-get`` keeps the old config files and
#: waits up to two minutes for the package lock; ``--only-upgrade`` never
#: installs a package that is not there.
_UPGRADE_COMMANDS: Final[dict[str, str]] = {
    "apt": (
        "DEBIAN_FRONTEND=noninteractive apt-get install -y -q --only-upgrade"
        " -o DPkg::Lock::Timeout=120"
        " -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
    ),
    "dnf": "dnf -y upgrade",
    "zypper": "zypper --non-interactive install --no-recommends",
}


class LinuxPackagesUpgradeError(LinuxWriteError):
    """The upgrade command failed or its answer is not readable. Nothing is reported as done."""


# ---------------------------------------------------------------------------
# Selection and the upgrade script
# ---------------------------------------------------------------------------


def _bound_packages(raw: Any) -> list[str] | None:
    """The checked ``packages`` list (sorted, no repeats), or ``None`` when absent."""
    if raw is None:
        return None
    if not isinstance(raw, list) or not raw or len(raw) > MAX_PACKAGES:
        raise LinuxWriteSafetyError(f"packages must be a list of 1 to {MAX_PACKAGES} package names")
    try:
        return sorted({validate_package_name(name) for name in raw})
    except ValueError as exc:
        raise LinuxWriteSafetyError(
            "packages holds a value that is not a package name: a letter or digit "
            "first, then letters, digits and + . _ -"
        ) from exc


def _bound_security_only(raw: Any) -> bool:
    if raw is None:
        return False
    if not isinstance(raw, bool):
        raise LinuxWriteSafetyError("security_only must be true or false")
    return raw


def select_updates(
    pending: PendingUpdates, *, security_only: bool, packages: Sequence[str] | None
) -> tuple[list[PendingUpdate], list[str]]:
    """The updates the call installs, and the named packages that have no pending update.

    With ``security_only`` only updates the host marks as security updates
    count. A host that does not say which updates are security updates (a
    ``zypper`` host, or a ``dnf`` host without advisory data) refuses
    ``security_only`` instead of guessing.
    """
    if security_only and not pending.security_known:
        raise LinuxWriteSafetyError(
            f"security_only cannot be used here: the {pending.manager} host does not say "
            "which updates are security updates"
        )
    chosen = [
        update
        for update in pending.updates
        if (packages is None or update.name in packages)
        and (not security_only or update.security is True)
    ]
    pending_names = {update.name for update in pending.updates}
    not_pending = sorted(set(packages or ()) - pending_names)
    return chosen, not_pending


def package_spec(manager: str, update: PendingUpdate) -> str:
    """The exact-version install word of *update* for *manager*."""
    name, arch, version = update.name, update.arch, update.candidate_version
    if manager == "apt":
        return f"{name}={version}" if arch == "all" else f"{name}:{arch}={version}"
    if manager == "dnf":
        return f"{name}-{version}.{arch}"
    return f"{name}.{arch}={version}"


def build_upgrade_script(manager: str, specs: Sequence[str]) -> str:
    """The script that installs *specs* and then prints the exit code and the reboot answer.

    Runs under sudo. Stops with exit 2 when the manager is not there any more.
    """
    if manager not in MANAGERS:
        raise LinuxWriteSafetyError(f"manager must be one of {list(MANAGERS)}")
    words = " ".join(shlex.quote(spec) for spec in specs)
    tool = "apt-get" if manager == "apt" else manager
    lines = [
        "export LC_ALL=C",
        f"m={manager}",
        f"command -v {tool} >/dev/null 2>&1 || exit 2",
        f"{_UPGRADE_COMMANDS[manager]} {words} </dev/null 2>&1",
        "rc=$?",
        f'echo "{_UPGRADE_EXIT_MARK}$rc{_MARK_END}"',
        *reboot_hint_lines(),
    ]
    return "\n".join(lines) + "\n"


def _parse_upgrade_output(stdout: str) -> tuple[int, bool | None, list[str]]:
    """The exit code, the reboot answer and the last output lines of the upgrade script."""
    lines = stdout.splitlines()
    exit_at = next((i for i, line in enumerate(lines) if line.startswith(_UPGRADE_EXIT_MARK)), None)
    if exit_at is None or not lines[exit_at].endswith(_MARK_END):
        raise LinuxPackagesUpgradeError("the upgrade gave no exit code; check the host")
    code_text = lines[exit_at][len(_UPGRADE_EXIT_MARK) : -len(_MARK_END)]
    if not code_text.isdigit():
        raise LinuxPackagesUpgradeError("the upgrade gave no exit code; check the host")
    answers = [line.strip() for line in lines[exit_at + 2 :] if line.strip()]
    reboot = {"yes": True, "no": False}.get(answers[0]) if len(answers) == 1 else None
    return int(code_text), reboot, lines[:exit_at][-_OUTPUT_TAIL_LINES:]


_NO_CARD_LIST: Final[str] = (
    "the approval card holds no package list, so MEHO cannot tell what the "
    "approver saw; send a new request"
)


def _card_updates(card: dict[str, Any]) -> tuple[str, list[PendingUpdate], list[str]]:
    """The manager, the updates and the not-pending names on the approval card.

    Raises when the card has no package list, or a row whose name, arch or
    new version is not one a package manager writes.
    """
    block = card.get("blast_radius")
    obj = block.get("object") if isinstance(block, dict) else None
    children = block.get("children") if isinstance(block, dict) else None
    manager = obj.get("manager") if isinstance(obj, dict) else None
    if manager not in MANAGERS or not isinstance(children, list):
        raise LinuxPackagesUpgradeError(_NO_CARD_LIST)
    updates = []
    for child in children:
        if not isinstance(child, dict):
            raise LinuxPackagesUpgradeError(_NO_CARD_LIST)
        arch, version = child.get("arch"), child.get("to_version")
        if not isinstance(arch, str) or not _ARCH_RE.fullmatch(arch):
            raise LinuxPackagesUpgradeError(_NO_CARD_LIST)
        if not isinstance(version, str) or not _VERSION_RE.fullmatch(version):
            raise LinuxPackagesUpgradeError(_NO_CARD_LIST)
        update = PendingUpdate(
            name=validate_package_name(child.get("name")),
            arch=arch,
            current_version=child.get("from_version"),
            candidate_version=version,
            security=child.get("security"),
            advisory=child.get("advisory"),
        )
        updates.append(update)
    raw_not_pending = card.get("not_pending")
    not_pending = (
        [name for name in raw_not_pending if isinstance(name, str)]
        if isinstance(raw_not_pending, list)
        else []
    )
    return str(manager), updates, not_pending


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------


def _update_row(update: PendingUpdate) -> dict[str, Any]:
    return {
        "name": update.name,
        "arch": update.arch,
        "from_version": update.current_version,
        "to_version": update.candidate_version,
        "security": update.security,
        "advisory": update.advisory,
    }


async def linux_packages_upgrade(
    connector: LinuxSshConnector,
    target: Target,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``linux.packages.upgrade`` (runs only after approval).

    Installs the updates on the approval card. Without a card (a direct
    run in a test) it reads and selects them the way the preview does.
    """
    security_only = _bound_security_only(params.get("security_only"))
    packages = _bound_packages(params.get("packages"))
    card = approved_preview(_UPGRADE_OP_ID)
    if card is not None:
        manager, chosen, not_pending = _card_updates(card)
    else:
        pending = await read_pending_updates(connector, target, operator)
        manager = pending.manager
        chosen, not_pending = select_updates(
            pending, security_only=security_only, packages=packages
        )
    result: dict[str, Any] = {
        "target": _target_label(target),
        "manager": manager,
        "security_only": security_only,
        "upgraded": [_update_row(update) for update in chosen],
        "not_pending": not_pending,
        "reboot_note": REBOOT_NOTE,
    }
    if not chosen:
        return {**result, "ok": True, "reboot_required": None, "output_tail": []}

    specs = [package_spec(manager, update) for update in chosen]
    sudo_password = await _resolve_sudo_password(connector, target, operator)
    proc = await run_remote_bash_with_sudo(
        connector,
        target,
        build_upgrade_script(manager, specs),
        operator=operator,
        sudo_password=sudo_password,
        timeout=UPGRADE_TIMEOUT_S,
    )
    if getattr(proc, "exit_status", None) not in (0, None):
        stderr = getattr(proc, "stderr", None)
        detail = " ".join(stderr.split())[:_ERROR_TEXT_CAP] if isinstance(stderr, str) else ""
        raise LinuxPackagesUpgradeError(
            f"the upgrade script exited {getattr(proc, 'exit_status', None)!r}"
            + (f": {detail}" if detail else "")
        )
    raw_stdout = getattr(proc, "stdout", None)
    stdout = raw_stdout if isinstance(raw_stdout, str) else ""
    exit_code, reboot_required, tail = _parse_upgrade_output(stdout)
    if exit_code != 0:
        detail = " ".join(" ".join(tail[-5:]).split())[:_ERROR_TEXT_CAP]
        raise LinuxPackagesUpgradeError(
            f"{manager} exited {exit_code}; the host may hold some of the new versions: {detail}"
        )
    return {**result, "ok": True, "reboot_required": reboot_required, "output_tail": tail}


# ---------------------------------------------------------------------------
# The preview of linux.packages.upgrade
# ---------------------------------------------------------------------------


async def _linux_packages_upgrade_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """The exact packages the upgrade installs, as a "what else is affected" block.

    Reads the host only when the dispatcher gives the connector (the
    approval request, and the check right before the approved run). The
    agent's own preview gets the plan without the list. A read that fails
    raises, so the request does not wait for approval.
    """
    security_only = _bound_security_only(ctx.params.get("security_only"))
    packages = _bound_packages(ctx.params.get("packages"))
    plan: dict[str, Any] = {
        "target": _target_label(ctx.target),
        "security_only": security_only,
        "packages": packages,
        "reboot_note": REBOOT_NOTE,
    }
    connector = ctx.connector_instance
    if connector is None:
        return {
            **plan,
            "note": (
                "The approval request lists the exact packages and versions. "
                "Call linux.packages.updates to see the pending updates now."
            ),
        }
    pending = await read_pending_updates(connector, ctx.target, ctx.operator)  # type: ignore[arg-type]
    chosen, not_pending = select_updates(pending, security_only=security_only, packages=packages)
    specs = sorted(package_spec(pending.manager, update) for update in chosen)
    return {
        **plan,
        "manager": pending.manager,
        "count": len(chosen),
        "not_pending": not_pending,
        "reboot_required_now": pending.reboot_required,
        "blast_radius": {
            "object": {
                "kind": "package_updates",
                "target": _target_label(ctx.target),
                "manager": pending.manager,
                "packages": specs,
            },
            # No match_count: a count of 0 would read as "absent", and an
            # approved list that empties would then run instead of refusing.
            "children": [{"kind": "package", **_update_row(update)} for update in chosen],
            "irreversibility": "permanent",
        },
    }


register_preview_builder(_UPGRADE_OP_ID, _linux_packages_upgrade_preview, blast_radius=True)


# ---------------------------------------------------------------------------
# Op definitions
# ---------------------------------------------------------------------------

_UPGRADE_OP = LinuxOp(
    op_id=_UPGRADE_OP_ID,
    handler_attr="packages_upgrade",
    summary="Install pending OS package updates on a Linux host (apt, dnf or zypper).",
    description=(
        "Installs the pending updates (all, security only, or the named packages) with "
        "the host's package manager, under sudo, at the exact versions the approver saw. "
        "Waits for a person. It never reboots the host. Returns the installed versions."
    ),
    parameter_schema={
        "type": "object",
        "properties": {
            "security_only": {
                "type": "boolean",
                "description": (
                    "Install only the updates the host marks as security updates (default "
                    "false). Refused on a host that does not say which they are."
                ),
            },
            "packages": {
                "type": "array",
                "minItems": 1,
                "maxItems": MAX_PACKAGES,
                "items": {
                    "type": "string",
                    "pattern": PACKAGE_NAME_PATTERN,
                    "description": "One package name, e.g. openssl.",
                },
                "description": ("Only these packages. Leave out to install every pending update."),
            },
        },
        "additionalProperties": False,
        "examples": [{"security_only": True}, {"packages": ["openssl", "openssh-server"]}],
    },
    response_schema={
        "type": "object",
        "properties": {
            "target": {"type": "string"},
            "manager": {"type": "string", "enum": list(MANAGERS)},
            "security_only": {"type": "boolean"},
            "upgraded": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "arch": {"type": "string"},
                        "from_version": {"type": ["string", "null"]},
                        "to_version": {"type": "string"},
                        "security": {"type": ["boolean", "null"]},
                        "advisory": {"type": ["string", "null"]},
                    },
                },
            },
            "not_pending": {"type": "array", "items": {"type": "string"}},
            "ok": {"type": "boolean"},
            "reboot_required": {"type": ["boolean", "null"]},
            "reboot_note": {"type": "string"},
            "output_tail": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["manager", "upgraded", "ok", "reboot_required"],
        "additionalProperties": True,
    },
    group_key="packages",
    tags=("write", "packages", "patching", "linux"),
    safety_level="destructive",
    requires_approval=True,
    llm_instructions={
        "when_to_call": (
            "Call to patch a Linux host: install all pending updates, only the security "
            "updates, or a few named packages. " + SSH_TRANSPORT_NOTE
        ),
        "preconditions": (
            "Call linux.packages.updates first to see what is pending. Then call "
            "preview_operation and pass its preview_hash to call_operation. The call waits "
            "for a person, who sees every package and version. MEHO refuses the approved "
            "run when the pending list changed since the request. The login needs sudo; "
            "the target's secret holds sudo_password or password."
        ),
        "parameter_hints": {
            "security_only": "true to install only security updates (apt and dnf hosts).",
            "packages": "Optional list of package names, no versions.",
        },
        "output_shape": (
            "{target, manager, security_only, upgraded: [{name, arch, from_version, "
            "to_version, security, advisory}], not_pending, ok, reboot_required, "
            "reboot_note, output_tail}. A failed upgrade is an error, not ok=false."
        ),
        "result_scalars": {
            "keys": ["target", "manager", "security_only", "ok", "reboot_required", "reboot_note"]
        },
        "next_step": (
            "When reboot_required is true, call linux.power.reboot. Then call "
            "linux.packages.updates to check nothing is left."
        ),
    },
    effect="change",
    deletes=True,
    cannot_be_undone=True,
    runs_caller_code=False,
    turns_off_safeguard=False,
    interrupts_service=True,
    credential="none",
    changes_rights=False,
    caller_address=False,
)

#: The package write composed onto ``LINUX_OPS``.
PACKAGE_WRITE_OPS: tuple[LinuxOp, ...] = (_UPGRADE_OP,)
