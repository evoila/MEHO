# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The OS package reads of the Linux connector: ``linux.packages.installed`` and ``.updates``.

Each case feeds the handler an answer shaped like the real one of ``apt``
(Ubuntu 22.04), ``dnf`` 4 (an EL 9 host), ``dnf`` 5 (Fedora) or ``zypper``
(SUSE). The checks:

* each manager gives the right rows, security marks, advisories and reboot answer;
* a host with no known manager, a non-zero exit, a timeout and a line the
  parser does not know are errors, never an empty list;
* the scripts hold no caller value;
* the ops are safe reads with all nine facts declared.

All host names, versions and advisories are made up.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any
from unittest.mock import MagicMock

import pytest

from meho_backplane.connectors.linux import LinuxSshConnector
from meho_backplane.connectors.linux.ops import LINUX_OPS
from meho_backplane.connectors.linux.ops_packages import (
    PACKAGE_READ_OPS,
    linux_packages_installed,
    linux_packages_updates,
)
from meho_backplane.connectors.linux.packages_parse import (
    PACKAGE_NAME_PATTERN,
    LinuxPackagesReadError,
    LinuxPackagesUnsupportedError,
    build_installed_script,
    build_updates_script,
    parse_updates_output,
    validate_package_name,
)

_M = "===MEHO_PKG_MANAGER={}==="
_S = "===MEHO_PKG_SECTION={}==="


def _answer(manager: str, **sections: str) -> str:
    out = [_M.format(manager)]
    for name, body in sections.items():
        out.append(_S.format(name))
        out.append(body.rstrip("\n"))
    return "\n".join(out) + "\n"


_DPKG = (
    "ii \tlibssl3\t3.0.2-0ubuntu1.15\tamd64\n"
    "ii \topenssl\t3.0.2-0ubuntu1.15\tamd64\n"
    "ii \ttzdata\t2023c-0ubuntu0.22.04.2\tall\n"
    "rc \told-kernel-tools\t5.15.0-1\tamd64\n"
)
_APT_LIST = (
    "Listing...\n"
    "libssl3/jammy-updates,jammy-security 3.0.2-0ubuntu1.18 amd64 "
    "[upgradable from: 3.0.2-0ubuntu1.15]\n"
    "openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.18 amd64 "
    "[upgradable from: 3.0.2-0ubuntu1.15]\n"
    "tzdata/jammy-updates 2024a-0ubuntu0.22.04.1 all [upgradable from: 2023c-0ubuntu0.22.04.2]\n"
)
_RPM = (
    "openssl\t1:3.0.7-25.el9\tx86_64\n"
    "tzdata\t2023c-1.el9\tnoarch\n"
    "curl\t7.76.1-26.el9\tx86_64\n"
    "gpg-pubkey\t3228467c-613798eb\t(none)\n"
)
#: dnf 4 prints a newline after each package on its own; the format adds one more.
_DNF_REPOQUERY = (
    "openssl\t1:3.0.7-27.el9\tx86_64\n\ntzdata\t2024a-1.el9\tnoarch\n\n"
    "curl\t7.76.1-29.el9\tx86_64\n\n"
)
_DNF4_ADVISORIES = (
    "RLSA-2026:0101 Important/Sec. openssl-1:3.0.7-27.el9.x86_64\n"
    "RLBA-2026:0202 bugfix         tzdata-2024a-1.el9.noarch\n"
)
_DNF5_ADVISORIES = (
    "Name               Type        Severity  Package                         Issued\n"
    "FEDORA-2026-0a1b2c security    Moderate  openssl-1:3.0.7-27.el9.x86_64   2026-11-01 01:02:03\n"
)
_ZYPPER_XML = """<?xml version='1.0'?>
<stream>
<update-status version="0.6">
<update-list>
<update kind="package" name="openssl-3" edition="3.1.4-150600.5.15.1" arch="x86_64" \
edition-old="3.1.4-150600.5.10.1">
<summary>Secure Sockets and Transport Layer Security</summary>
<source url="https://updates.example.com/repo" alias="repo-update"/>
</update>
<update kind="package" name="timezone" edition="2024a-150000.75.28.1" arch="x86_64">
<summary>Timezone Descriptions</summary>
</update>
</update-list>
</update-status>
</stream>
"""
_ZYPPER_RPM = "openssl-3\t3.1.4-150600.5.10.1\tx86_64\ntimezone\t2023c-150000.75.23.1\tx86_64\n"


def _proc(stdout: str = "", *, stderr: str = "", exit_status: int | None = 0) -> Any:
    proc = MagicMock()
    proc.stdout = stdout
    proc.stderr = stderr
    proc.exit_status = exit_status
    return proc


class _Host(LinuxSshConnector):
    """A connector whose host gives one fixed answer, and that records each command."""

    def __init__(self, proc: Any = None, *, raises: BaseException | None = None) -> None:
        super().__init__()
        self._proc = proc
        self._raises = raises
        self.commands: list[str] = []

    async def _run_command(self, target: Any, cmd: str, **_kwargs: Any) -> Any:
        self.commands.append(cmd)
        if self._raises is not None:
            raise self._raises
        return self._proc


_TARGET = MagicMock(name="target")
_TARGET.name = "linux-pkg-host"


async def _updates(stdout: str) -> dict[str, Any]:
    return await linux_packages_updates(_Host(_proc(stdout)), _TARGET, {})


# -- apt ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_apt_installed_lists_installed_packages_only() -> None:
    result = await linux_packages_installed(
        _Host(_proc(_answer("apt", installed=_DPKG))), _TARGET, {}
    )
    assert result["manager"] == "apt"
    assert result["total"] == 3
    assert [row["name"] for row in result["rows"]] == ["libssl3", "openssl", "tzdata"]
    assert result["rows"][1] == {
        "name": "openssl",
        "version": "3.0.2-0ubuntu1.15",
        "arch": "amd64",
        "manager": "apt",
    }


@pytest.mark.asyncio
async def test_apt_updates_mark_security_suites_and_read_the_reboot_file() -> None:
    result = await _updates(_answer("apt", upgrades=_APT_LIST, installed=_DPKG, reboot="yes"))
    assert result["manager"] == "apt"
    assert result["security_known"] is True
    assert result["reboot_required"] is True
    by_name = {row["name"]: row for row in result["rows"]}
    assert by_name["openssl"] == {
        "name": "openssl",
        "arch": "amd64",
        "current_version": "3.0.2-0ubuntu1.15",
        "candidate_version": "3.0.2-0ubuntu1.18",
        "security": True,
        "advisory": None,
    }
    assert by_name["tzdata"]["security"] is False
    assert by_name["tzdata"]["arch"] == "all"


@pytest.mark.asyncio
async def test_apt_host_with_nothing_pending_is_an_empty_list_not_an_error() -> None:
    result = await _updates(
        _answer("apt", upgrades="Listing... Done\n", installed=_DPKG, reboot="no")
    )
    assert result["rows"] == []
    assert result["total"] == 0
    assert result["reboot_required"] is False


# -- dnf ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dnf4_updates_read_advisories_and_current_versions() -> None:
    result = await _updates(
        _answer(
            "dnf",
            upgrades=_DNF_REPOQUERY,
            advisories=_DNF4_ADVISORIES,
            installed=_RPM,
            reboot="unknown",
        )
    )
    assert result["manager"] == "dnf"
    assert result["security_known"] is True
    assert result["reboot_required"] is None
    by_name = {row["name"]: row for row in result["rows"]}
    assert by_name["openssl"]["current_version"] == "1:3.0.7-25.el9"
    assert by_name["openssl"]["candidate_version"] == "1:3.0.7-27.el9"
    assert by_name["openssl"]["security"] is True
    assert by_name["openssl"]["advisory"] == "RLSA-2026:0101"
    assert by_name["tzdata"]["security"] is False
    assert by_name["tzdata"]["advisory"] == "RLBA-2026:0202"
    # No advisory names curl: the host does not say, so MEHO does not guess.
    assert by_name["curl"]["security"] is None
    assert by_name["curl"]["advisory"] is None


@pytest.mark.asyncio
async def test_dnf5_advisory_table_with_header_is_read() -> None:
    result = await _updates(
        _answer(
            "dnf",
            upgrades=_DNF_REPOQUERY,
            advisories=_DNF5_ADVISORIES,
            installed=_RPM,
            reboot="no",
        )
    )
    by_name = {row["name"]: row for row in result["rows"]}
    assert by_name["openssl"]["security"] is True
    assert by_name["openssl"]["advisory"] == "FEDORA-2026-0a1b2c"


@pytest.mark.asyncio
async def test_dnf_host_without_advisory_data_says_security_is_unknown() -> None:
    result = await _updates(
        _answer("dnf", upgrades=_DNF_REPOQUERY, advisories="", installed=_RPM, reboot="no")
    )
    assert result["security_known"] is False
    assert {row["security"] for row in result["rows"]} == {None}


@pytest.mark.asyncio
async def test_dnf_reads_an_rpm_snapshot_version_with_a_caret() -> None:
    # Stock EL 9 ships snapshot versions with ``^`` (passt, for one).
    result = await _updates(
        _answer(
            "dnf",
            upgrades="passt\t0^20231204.gb86afe3-1.el9\tx86_64\n\n",
            advisories="",
            installed="passt\t0^20230222.g4ddbcb9-2.el9_2\tx86_64\n",
            reboot="no",
        )
    )
    [row] = result["rows"]
    assert row["current_version"] == "0^20230222.g4ddbcb9-2.el9_2"
    assert row["candidate_version"] == "0^20231204.gb86afe3-1.el9"


@pytest.mark.asyncio
async def test_up_to_date_dnf_host_says_security_is_known() -> None:
    # Nothing pending and so no advisory: no update is unmarked, so
    # security_only must not be refused on a fully patched host.
    result = await _updates(_answer("dnf", upgrades="", advisories="", installed=_RPM, reboot="no"))
    assert result["rows"] == []
    assert result["security_known"] is True


@pytest.mark.asyncio
async def test_up_to_date_zypper_host_still_says_security_is_unknown() -> None:
    xml = "<?xml version='1.0'?><stream><update-status><update-list/></update-status></stream>"
    result = await _updates(_answer("zypper", upgrades=xml, installed=_ZYPPER_RPM, reboot="no"))
    assert result["rows"] == []
    assert result["security_known"] is False


# -- zypper ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_zypper_updates_read_the_xml_list() -> None:
    result = await _updates(
        _answer("zypper", upgrades=_ZYPPER_XML, installed=_ZYPPER_RPM, reboot="yes")
    )
    assert result["manager"] == "zypper"
    assert result["security_known"] is False
    assert result["reboot_required"] is True
    by_name = {row["name"]: row for row in result["rows"]}
    assert by_name["openssl-3"]["current_version"] == "3.1.4-150600.5.10.1"
    assert by_name["openssl-3"]["candidate_version"] == "3.1.4-150600.5.15.1"
    assert by_name["openssl-3"]["security"] is None
    # No edition-old: the current version comes from rpm.
    assert by_name["timezone"]["current_version"] == "2023c-150000.75.23.1"


@pytest.mark.asyncio
async def test_zypper_installed_uses_rpm() -> None:
    result = await linux_packages_installed(
        _Host(_proc(_answer("zypper", installed=_ZYPPER_RPM))), _TARGET, {}
    )
    assert result["manager"] == "zypper"
    assert {row["manager"] for row in result["rows"]} == {"zypper"}


def test_zypper_xml_with_an_entity_bomb_is_refused() -> None:
    bomb = (
        '<?xml version="1.0"?><!DOCTYPE s [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]>'
        "<stream><update-status><update-list>"
        '<update kind="package" name="&b;" edition="1-1" arch="x86_64"/>'
        "</update-list></update-status></stream>"
    )
    with pytest.raises(LinuxPackagesReadError, match="malformed"):
        parse_updates_output(_answer("zypper", upgrades=bomb, installed="", reboot="no"))


# -- fail closed ---------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("handler", [linux_packages_installed, linux_packages_updates])
async def test_host_without_a_known_manager_is_an_error(handler: Any) -> None:
    host = _Host(_proc(_M.format("none") + "\n", exit_status=2))
    with pytest.raises(LinuxPackagesUnsupportedError, match="unsupported"):
        await handler(host, _TARGET, {})


@pytest.mark.asyncio
@pytest.mark.parametrize("handler", [linux_packages_installed, linux_packages_updates])
@pytest.mark.parametrize("exit_status", [3, 1, 255, None])
async def test_non_zero_exit_is_an_error_not_an_empty_list(
    handler: Any, exit_status: int | None
) -> None:
    # A partial answer before the failure must not come back as rows.
    host = _Host(
        _proc(
            _answer("apt", upgrades=_APT_LIST, installed=_DPKG),
            stderr="E: Could not open lock file - open (13: Permission denied)",
            exit_status=exit_status,
        )
    )
    with pytest.raises(LinuxPackagesReadError, match="read_failed"):
        await handler(host, _TARGET, {})


@pytest.mark.asyncio
@pytest.mark.parametrize("handler", [linux_packages_installed, linux_packages_updates])
async def test_ssh_timeout_raises(handler: Any) -> None:
    with pytest.raises(asyncio.TimeoutError):
        await handler(_Host(raises=TimeoutError()), _TARGET, {})


@pytest.mark.parametrize(
    "stdout",
    [
        "",
        "garbage\n",
        _answer("apt"),
        _answer("apt", upgrades=_APT_LIST, installed=_DPKG),
        _answer("apt", upgrades="openssl is new\n", installed=_DPKG, reboot="no"),
        _answer("apt", upgrades=_APT_LIST, installed="ii \tbad name\t1\tamd64\n", reboot="no"),
        _answer("apt", upgrades=_APT_LIST, installed=_DPKG, reboot="maybe"),
        _answer("apt", upgrades=_APT_LIST, installed=_DPKG, reboot="yes\nno"),
        _answer("dnf", upgrades=_DNF_REPOQUERY, installed=_RPM, reboot="no"),
        _answer("dnf", upgrades="openssl 3.0\n", advisories="", installed=_RPM, reboot="no"),
        _answer(
            "dnf",
            upgrades=_DNF_REPOQUERY,
            advisories="RLSA-2026:0101 Important/Sec. no-package-here\n",
            installed=_RPM,
            reboot="no",
        ),
        _answer("zypper", upgrades="not xml", installed=_ZYPPER_RPM, reboot="no"),
        _answer("zypper", upgrades="", installed=_ZYPPER_RPM, reboot="no"),
        _answer("zypper", upgrades="<stream/>", installed=_ZYPPER_RPM, reboot="no"),
        _answer("pacman", upgrades="", installed="", reboot="no"),
    ],
)
def test_malformed_updates_answer_is_an_error(stdout: str) -> None:
    with pytest.raises(LinuxPackagesReadError, match="malformed"):
        parse_updates_output(stdout)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "installed",
    [
        "",
        "rc \tremoved\t1.0\tamd64\n",
        "ii \topenssl\t3.0\n",
        "ii \topenssl\t3.0\tamd64\textra\n",
        "ii \topenssl\t$(reboot)\tamd64\n",
    ],
)
async def test_malformed_or_empty_installed_list_is_an_error(installed: str) -> None:
    host = _Host(_proc(_answer("apt", installed=installed)))
    with pytest.raises(LinuxPackagesReadError, match="malformed"):
        await linux_packages_installed(host, _TARGET, {})


# -- the scripts and the ops -----------------------------------------------------


@pytest.mark.asyncio
async def test_scripts_are_fixed_and_hold_no_caller_value() -> None:
    host = _Host(_proc(_answer("apt", installed=_DPKG)))
    await linux_packages_installed(host, _TARGET, {"ignored": "$(reboot)"})
    assert host.commands == [build_installed_script()]
    assert "$(reboot)" not in host.commands[0]
    assert build_updates_script() == build_updates_script()
    # The reads never use sudo and never refresh the cache.
    for script in (build_installed_script(), build_updates_script()):
        assert "sudo" not in script
        assert "apt-get update" not in script
        assert "refresh" not in script


@pytest.mark.parametrize(
    "bad", ["", "-o", "--allow-downgrades", "a b", "a;reboot", "$(id)", "a`id`", "x" * 129, 7, None]
)
def test_package_name_check_refuses_options_and_shell_signs(bad: Any) -> None:
    with pytest.raises(ValueError):
        validate_package_name(bad)


@pytest.mark.parametrize("good", ["openssl", "libstdc++6", "python3.11", "gpg-pubkey", "Xorg_x11"])
def test_package_name_check_lets_real_names_through(good: str) -> None:
    assert validate_package_name(good) == good


@pytest.mark.parametrize("bad", ["openssl\n", "openssl\r\n"])
def test_package_name_pattern_refuses_a_trailing_line_break(bad: str) -> None:
    # A JSON Schema check searches the pattern; ``$`` would match before "\n".
    assert re.search(PACKAGE_NAME_PATTERN, bad) is None
    with pytest.raises(ValueError):
        validate_package_name(bad)


def test_reads_are_safe_and_declare_all_nine_facts() -> None:
    assert {op.op_id for op in PACKAGE_READ_OPS} <= {op.op_id for op in LINUX_OPS}
    for op in PACKAGE_READ_OPS:
        assert op.safety_level == "safe", op.op_id
        assert op.requires_approval is False, op.op_id
        assert op.group_key == "packages"
        assert op.effect == "read"
        assert op.credential == "none"
        for fact in (
            "deletes",
            "cannot_be_undone",
            "runs_caller_code",
            "turns_off_safeguard",
            "interrupts_service",
            "changes_rights",
            "caller_address",
        ):
            assert getattr(op, fact) is False, (op.op_id, fact)
        assert hasattr(LinuxSshConnector, op.handler_attr)
