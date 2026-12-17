# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Scripts and parsers of the Linux OS package reads (``ops_packages.py``).

Two ``safe`` reads, group ``packages``:

* ``linux.packages.installed`` -- every installed package as
  ``{name, version, arch, manager}`` rows (``dpkg-query`` on ``apt`` hosts,
  ``rpm -qa`` on ``dnf`` and ``zypper`` hosts).
* ``linux.packages.updates`` -- the pending updates as
  ``{name, arch, current_version, candidate_version, security, advisory}``
  rows, plus ``reboot_required``.

One fixed script finds the package manager (``apt``, ``dnf`` or
``zypper``, in that order) and runs the read. No caller value reaches the
host. The reads use the host's own package cache and do not refresh it, so
they run as the login user and change nothing.

Both reads fail closed: a host with none of the three managers, a command
that exits non-zero, and a line the parser does not know raise
:class:`LinuxPackagesReadError`. An empty list is an answer only for pending
updates; a host with no installed package is an error.

``security`` is ``true`` or ``false`` only when the host says so: ``apt``
names the ``-security`` suite of each update, ``dnf`` lists advisories.
``zypper``'s update list says nothing about security, so there it is
``null``. ``reboot_required`` is ``null`` when the host cannot tell.

:func:`read_pending_updates` is shared with ``linux.packages.upgrade``
(:mod:`~meho_backplane.connectors.linux.ops_packages_write`): its preview and
its run read the same list the same way.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Literal

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.linux.connector import LinuxSshConnector, Target

__all__ = [
    "MANAGERS",
    "PACKAGES_READ_TIMEOUT_S",
    "PACKAGE_NAME_PATTERN",
    "LinuxPackagesReadError",
    "LinuxPackagesUnsupportedError",
    "PendingUpdate",
    "PendingUpdates",
    "build_installed_script",
    "build_updates_script",
    "parse_installed_output",
    "parse_updates_output",
    "read_installed_packages",
    "read_pending_updates",
    "reboot_hint_lines",
    "validate_package_name",
]

Manager = Literal["apt", "dnf", "zypper"]

#: The package managers MEHO reads, in the order the script looks for them.
MANAGERS: Final[tuple[Manager, ...]] = ("apt", "dnf", "zypper")

#: A package name as ``dpkg`` and ``rpm`` write it: a letter or digit first,
#: then letters, digits and ``+ . _ -``. No shell sign and no space, and never
#: a leading ``-``, so a name can never be read as an option. It ends with
#: ``(?![\s\S])``, not ``$``: a JSON Schema check searches the pattern, and
#: ``$`` also matches before a trailing line break.
PACKAGE_NAME_PATTERN: Final[str] = r"^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}(?![\s\S])"
_PACKAGE_NAME_RE: Final[re.Pattern[str]] = re.compile(PACKAGE_NAME_PATTERN)

#: A version as ``dpkg`` and ``rpm`` write it (epoch ``:``, ``~``, ``+``, and
#: the ``^`` of an RPM snapshot version such as ``0^20230222.g4ddbcb9-2.el9_2``).
_VERSION_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+~:^_-]{0,127}$")

#: An architecture (``amd64``, ``x86_64``, ``noarch``, ``all``). ``rpm``
#: writes ``(none)`` for the ``gpg-pubkey`` entries.
_ARCH_RE: Final[re.Pattern[str]] = re.compile(r"^(?:[A-Za-z0-9_]{1,32}|\(none\))$")

#: Wall-clock cap of one read. ``dnf`` may fetch repository data first.
PACKAGES_READ_TIMEOUT_S: Final[float] = 300.0

#: The exit code of the script on a host with none of the three managers.
_NO_MANAGER_EXIT: Final[int] = 2

#: The longest host error text an error message keeps.
_ERROR_TEXT_CAP: Final[int] = 200

_MARK = "===MEHO_PKG_"
_MANAGER_MARK = f"{_MARK}MANAGER="
_SECTION_MARK = f"{_MARK}SECTION="
_MARK_END = "==="


class LinuxPackagesReadError(RuntimeError):
    """A package read could not give a trustworthy answer.

    A command that exits non-zero, an answer the parser does not know, or an
    empty list of installed packages. The dispatcher reports it as an error,
    so a failed read is never served as an empty list.
    """


class LinuxPackagesUnsupportedError(LinuxPackagesReadError):
    """The host has none of the package managers MEHO reads (apt, dnf, zypper)."""


def validate_package_name(name: Any) -> str:
    """Return *name* if it is a package name (:data:`PACKAGE_NAME_PATTERN`); else ``ValueError``."""
    if not isinstance(name, str) or not _PACKAGE_NAME_RE.fullmatch(name):
        raise ValueError(f"{name!r} is not a package name")
    return name


# ---------------------------------------------------------------------------
# The scripts
# ---------------------------------------------------------------------------

#: Finds the manager, prints it, and stops with exit 2 when there is none.
_DETECT_LINES: Final[tuple[str, ...]] = (
    "export LC_ALL=C",
    "if command -v apt-get >/dev/null 2>&1 && command -v dpkg-query >/dev/null 2>&1; then m=apt",
    "elif command -v dnf >/dev/null 2>&1; then m=dnf",
    "elif command -v zypper >/dev/null 2>&1; then m=zypper",
    "else m=none; fi",
    f'echo "{_MANAGER_MARK}$m{_MARK_END}"',
    f'[ "$m" = none ] && exit {_NO_MANAGER_EXIT}',
)

#: ``rpm -qa`` as ``name<TAB>[epoch:]version-release<TAB>arch``.
_RPM_QA = (
    "rpm -qa --qf '%{NAME}\\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\\t%{ARCH}\\n' || exit 3"
)

#: ``dpkg-query`` as ``status<TAB>name<TAB>version<TAB>arch``.
_DPKG_QUERY = (
    "dpkg-query -W -f='${db:Status-Abbrev}\\t${Package}\\t${Version}\\t${Architecture}\\n'"
    " || exit 3"
)


def _section(name: str) -> str:
    return f'echo "{_SECTION_MARK}{name}{_MARK_END}"'


def reboot_hint_lines() -> list[str]:
    """Shell lines that print the reboot section: ``yes``, ``no`` or ``unknown``.

    * ``apt``: ``/var/run/reboot-required`` is there: ``yes``. It is not, and
      the tool that writes it (``update-notifier``) is installed: ``no``.
      Otherwise ``unknown``: without that tool no one writes the file.
    * ``dnf``: ``needs-restarting -r`` exits 1 (``yes``) or 0 (``no``), only
      when the command is there (a missing plugin also exits 1).
    * ``zypper``: ``needs-rebooting`` exits 102 (``yes``) or 0 (``no``).

    Any other answer is ``unknown``. Needs ``$m`` from the detect lines.
    """
    return [
        _section("reboot"),
        'case "$m" in',
        "apt) if [ -e /var/run/reboot-required ]; then echo yes;"
        " elif [ -x /usr/share/update-notifier/notify-reboot-required ]; then echo no;"
        " else echo unknown; fi ;;",
        "dnf) if dnf -q needs-restarting --help >/dev/null 2>&1; then"
        " dnf -q needs-restarting -r >/dev/null 2>&1; rc=$?;"
        ' if [ "$rc" -eq 1 ]; then echo yes; elif [ "$rc" -eq 0 ]; then echo no;'
        " else echo unknown; fi; else echo unknown; fi ;;",
        "zypper) zypper --quiet needs-rebooting >/dev/null 2>&1; rc=$?;"
        ' if [ "$rc" -eq 102 ]; then echo yes; elif [ "$rc" -eq 0 ]; then echo no;'
        " else echo unknown; fi ;;",
        "esac",
    ]


def build_installed_script() -> str:
    """The fixed script of ``linux.packages.installed``. No caller value is in it."""
    lines = [
        *_DETECT_LINES,
        _section("installed"),
        f'if [ "$m" = apt ]; then {_DPKG_QUERY}; else {_RPM_QA}; fi',
    ]
    return "\n".join(lines) + "\n"


def build_updates_script() -> str:
    """The fixed script of ``linux.packages.updates``. No caller value is in it.

    ``apt list --upgradable`` and ``zypper list-updates`` read the cache
    only. ``dnf repoquery --upgrades`` may fetch repository data into the
    login's own cache when it is out of date; it installs nothing.
    """
    lines = [
        *_DETECT_LINES,
        'case "$m" in',
        f"apt) {_section('upgrades')}; apt list --upgradable 2>/dev/null || exit 3 ;;",
        f"dnf) {_section('upgrades')};"
        " dnf -q repoquery --upgrades --latest-limit=1"
        " --qf '%{name}\\t%{evr}\\t%{arch}\\n' || exit 3;"
        f" {_section('advisories')}; dnf -q updateinfo list --updates || exit 3 ;;",
        f"zypper) {_section('upgrades')};"
        " zypper --non-interactive --quiet --xmlout list-updates || exit 3 ;;",
        "esac",
        _section("installed"),
        f'if [ "$m" = apt ]; then {_DPKG_QUERY}; else {_RPM_QA}; fi',
        *reboot_hint_lines(),
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def _cut(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= _ERROR_TEXT_CAP else text[:_ERROR_TEXT_CAP] + "..."


def _stdout(proc: Any) -> str:
    raw = getattr(proc, "stdout", None)
    return raw if isinstance(raw, str) else ""


def _stderr(proc: Any) -> str:
    raw = getattr(proc, "stderr", None)
    return raw if isinstance(raw, str) else ""


def _check_exit(proc: Any, what: str) -> None:
    """Raise unless the script exited 0. Exit 2 means no known manager."""
    exit_status = getattr(proc, "exit_status", None)
    if exit_status == 0:
        return
    if exit_status == _NO_MANAGER_EXIT:
        raise LinuxPackagesUnsupportedError(
            "unsupported: the host has none of the package managers MEHO reads (apt, dnf, zypper)"
        )
    detail = _cut(_stderr(proc))
    raise LinuxPackagesReadError(
        f"read_failed: the {what} read exited {exit_status!r}" + (f": {detail}" if detail else "")
    )


def _split_sections(stdout: str) -> tuple[Manager, dict[str, list[str]]]:
    """The manager and the lines of each section of the script's answer."""
    lines = stdout.splitlines()
    manager: str | None = None
    sections: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in lines:
        if line.startswith(_MANAGER_MARK) and line.endswith(_MARK_END):
            manager = line[len(_MANAGER_MARK) : -len(_MARK_END)]
            continue
        if line.startswith(_SECTION_MARK) and line.endswith(_MARK_END):
            current = sections.setdefault(line[len(_SECTION_MARK) : -len(_MARK_END)], [])
            continue
        if current is not None:
            current.append(line)
    if manager not in MANAGERS:
        raise LinuxPackagesReadError(
            "malformed: the answer does not name a package manager MEHO reads"
        )
    return manager, sections


def _checked(value: str, pattern: re.Pattern[str], field: str, line_no: int) -> str:
    if not pattern.fullmatch(value):
        raise LinuxPackagesReadError(f"malformed: line {line_no} has no valid {field}")
    return value


#: The ``dpkg`` states that mean "installed" (second letter of the status).
_DPKG_INSTALLED: Final[frozenset[str]] = frozenset({"i", "W", "t"})


def _parse_installed_lines(manager: Manager, lines: list[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        fields = line.split("\t")
        if manager == "apt":
            if len(fields) != 4 or len(fields[0]) < 2:
                raise LinuxPackagesReadError(f"malformed: installed line {line_no} is no package")
            if fields[0][1] not in _DPKG_INSTALLED:
                continue
            fields = fields[1:]
        if len(fields) != 3:
            raise LinuxPackagesReadError(f"malformed: installed line {line_no} is not a package")
        name, version, arch = fields
        rows.append(
            {
                "name": _checked(name, _PACKAGE_NAME_RE, "package name", line_no),
                "version": _checked(version, _VERSION_RE, "version", line_no),
                "arch": _checked(arch, _ARCH_RE, "architecture", line_no),
                "manager": manager,
            }
        )
    return rows


def parse_installed_output(stdout: str) -> dict[str, Any]:
    """Parse the answer of :func:`build_installed_script` into ``{rows, total, manager}``.

    Raises :class:`LinuxPackagesReadError` on a line that is not a package,
    and when no package is listed: every working host has installed packages.
    """
    manager, sections = _split_sections(stdout)
    if "installed" not in sections:
        raise LinuxPackagesReadError("malformed: the answer has no installed section")
    rows = _parse_installed_lines(manager, sections["installed"])
    if not rows:
        raise LinuxPackagesReadError("malformed: the host listed no installed package")
    rows.sort(key=lambda row: (row["name"], row["arch"]))
    return {"rows": rows, "total": len(rows), "manager": manager}


@dataclass(frozen=True)
class PendingUpdate:
    """One pending update."""

    name: str
    arch: str
    current_version: str | None
    candidate_version: str
    security: bool | None
    advisory: str | None

    def as_row(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "arch": self.arch,
            "current_version": self.current_version,
            "candidate_version": self.candidate_version,
            "security": self.security,
            "advisory": self.advisory,
        }


@dataclass(frozen=True)
class PendingUpdates:
    """The pending updates of one host, sorted by name and architecture."""

    manager: Manager
    updates: tuple[PendingUpdate, ...]
    reboot_required: bool | None
    #: ``True`` when the host says for each update whether it is a security
    #: update (``apt``, and ``dnf`` with advisory data).
    security_known: bool


#: ``name/suite[,suite] candidate arch [upgradable from: current]``.
_APT_LINE_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?P<name>[^/\s]+)/(?P<suites>\S+)\s+(?P<cand>\S+)\s+(?P<arch>\S+)"
    r"\s+\[upgradable from: (?P<cur>[^\]\s]+)\]$"
)


def _parse_apt_upgrades(lines: list[str]) -> list[PendingUpdate]:
    updates: list[PendingUpdate] = []
    for line_no, line in enumerate(lines, start=1):
        if not line.strip() or line.startswith("Listing..."):
            continue
        match = _APT_LINE_RE.fullmatch(line.strip())
        if match is None:
            raise LinuxPackagesReadError(f"malformed: update line {line_no} is not a package")
        suites = match["suites"].split(",")
        updates.append(
            PendingUpdate(
                name=_checked(match["name"], _PACKAGE_NAME_RE, "package name", line_no),
                arch=_checked(match["arch"], _ARCH_RE, "architecture", line_no),
                current_version=_checked(match["cur"], _VERSION_RE, "version", line_no),
                candidate_version=_checked(match["cand"], _VERSION_RE, "version", line_no),
                security=any(s == "security" or s.endswith("-security") for s in suites),
                advisory=None,
            )
        )
    return updates


#: A ``name-[epoch:]version-release.arch`` word of the advisory list.
_NEVRA_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9+._-]*)-(?:\d+:)?[^-\s]+-[^-\s]+\.(?P<arch>[A-Za-z0-9_]+)$"
)


def _parse_dnf_advisories(lines: list[str]) -> dict[tuple[str, str], tuple[bool, list[str]]]:
    """``(name, arch)`` -> (has a security advisory, advisory ids) from ``dnf updateinfo list``.

    ``dnf`` 4 prints ``ID TYPE[/SEVERITY] NEVRA``; ``dnf`` 5 prints a header
    line, then ``ID TYPE SEVERITY NEVRA ISSUED``. A line without a package
    word raises.
    """
    found: dict[tuple[str, str], tuple[bool, list[str]]] = {}
    for line_no, line in enumerate(lines, start=1):
        words = line.split()
        if not words or words[:2] == ["Name", "Type"]:
            continue
        position = next(
            (i for i, word in enumerate(words) if i >= 2 and _NEVRA_RE.fullmatch(word)), None
        )
        if position is None:
            raise LinuxPackagesReadError(f"malformed: advisory line {line_no} names no package")
        match = _NEVRA_RE.fullmatch(words[position])
        assert match is not None
        key = (match["name"], match["arch"])
        security = any(
            word.lower() == "security" or word.lower().endswith("/sec.")
            for word in words[1:position]
        )
        was_security, ids = found.get(key, (False, []))
        if words[0] not in ids:
            ids.append(words[0])
        found[key] = (was_security or security, ids)
    return found


def _parse_dnf_upgrades(
    lines: list[str], advisories: list[str], installed: dict[tuple[str, str], str]
) -> tuple[list[PendingUpdate], bool]:
    by_package = _parse_dnf_advisories(advisories)
    updates: list[PendingUpdate] = []
    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) != 3:
            raise LinuxPackagesReadError(f"malformed: update line {line_no} is not a package")
        name, evr, arch = fields
        name = _checked(name, _PACKAGE_NAME_RE, "package name", line_no)
        arch = _checked(arch, _ARCH_RE, "architecture", line_no)
        advisory = by_package.get((name, arch))
        security: bool | None = None
        if advisory is not None:
            security = advisory[0]
        updates.append(
            PendingUpdate(
                name=name,
                arch=arch,
                current_version=installed.get((name, arch)),
                candidate_version=_checked(evr, _VERSION_RE, "version", line_no),
                security=security,
                advisory=", ".join(advisory[1]) if advisory else None,
            )
        )
    # A host with nothing pending has no advisory to list. No update is
    # unmarked, so security_only selects nothing instead of failing.
    return updates, bool(by_package) or not updates


def _parse_zypper_upgrades(
    lines: list[str], installed: dict[tuple[str, str], str]
) -> list[PendingUpdate]:
    text = "\n".join(lines).strip()
    if not text:
        raise LinuxPackagesReadError("malformed: zypper gave no update list")
    try:
        root = ElementTree.fromstring(text)
    except (ElementTree.ParseError, DefusedXmlException) as exc:
        raise LinuxPackagesReadError("malformed: the zypper update list is no XML") from exc
    if root.find(".//update-status") is None:
        raise LinuxPackagesReadError("malformed: zypper gave no update-status block")
    updates: list[PendingUpdate] = []
    for index, element in enumerate(root.iter("update"), start=1):
        if element.get("kind", "package") != "package":
            continue
        name = _checked(element.get("name", ""), _PACKAGE_NAME_RE, "package name", index)
        arch = _checked(element.get("arch", ""), _ARCH_RE, "architecture", index)
        old = element.get("edition-old")
        updates.append(
            PendingUpdate(
                name=name,
                arch=arch,
                current_version=(
                    _checked(old, _VERSION_RE, "version", index)
                    if old
                    else installed.get((name, arch))
                ),
                candidate_version=_checked(
                    element.get("edition", ""), _VERSION_RE, "version", index
                ),
                security=None,
                advisory=None,
            )
        )
    return updates


_REBOOT_ANSWERS: Final[dict[str, bool | None]] = {"yes": True, "no": False, "unknown": None}


def _parse_reboot(lines: list[str] | None) -> bool | None:
    answer = [line.strip() for line in (lines or []) if line.strip()]
    if len(answer) != 1 or answer[0] not in _REBOOT_ANSWERS:
        raise LinuxPackagesReadError("malformed: the reboot check gave no clear answer")
    return _REBOOT_ANSWERS[answer[0]]


def parse_updates_output(stdout: str) -> PendingUpdates:
    """Parse the answer of :func:`build_updates_script`.

    Raises :class:`LinuxPackagesReadError` when a section is missing or a
    line is not what the manager writes.
    """
    manager, sections = _split_sections(stdout)
    for needed in ("upgrades", "installed", "reboot"):
        if needed not in sections:
            raise LinuxPackagesReadError(f"malformed: the answer has no {needed} section")
    installed = {
        (row["name"], row["arch"]): row["version"]
        for row in _parse_installed_lines(manager, sections["installed"])
    }
    security_known = manager == "apt"
    if manager == "apt":
        updates = _parse_apt_upgrades(sections["upgrades"])
    elif manager == "dnf":
        if "advisories" not in sections:
            raise LinuxPackagesReadError("malformed: the answer has no advisories section")
        updates, security_known = _parse_dnf_upgrades(
            sections["upgrades"], sections["advisories"], installed
        )
    else:
        updates = _parse_zypper_upgrades(sections["upgrades"], installed)
    updates.sort(key=lambda update: (update.name, update.arch))
    return PendingUpdates(
        manager=manager,
        updates=tuple(updates),
        reboot_required=_parse_reboot(sections.get("reboot")),
        security_known=security_known,
    )


async def read_pending_updates(
    connector: LinuxSshConnector, target: Target, operator: Operator | None
) -> PendingUpdates:
    """Read the pending updates of *target* as the login user. Raises on any failure."""
    proc = await connector._run_command(
        target, build_updates_script(), operator=operator, timeout=PACKAGES_READ_TIMEOUT_S
    )
    _check_exit(proc, "pending updates")
    return parse_updates_output(_stdout(proc))


async def read_installed_packages(
    connector: LinuxSshConnector, target: Target, operator: Operator | None
) -> dict[str, Any]:
    """Read the installed packages of *target* as the login user. Raises on any failure."""
    proc = await connector._run_command(
        target, build_installed_script(), operator=operator, timeout=PACKAGES_READ_TIMEOUT_S
    )
    _check_exit(proc, "installed packages")
    return parse_installed_output(_stdout(proc))
