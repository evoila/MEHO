# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The OS patching writes of the Linux connector: package upgrade and reboot.

The checks:

* the levels and the nine facts: the upgrade is ``destructive`` (it cannot be
  undone) with a "what else is affected" preview, the reboot ``dangerous``;
  both wait for a person;
* the selection (all, ``security_only``, named packages) and the refusal of
  ``security_only`` on a host that does not mark security updates;
* a package name with a shell sign or a leading ``-`` is refused before any
  command; the reboot reason and delay too;
* the upgrade installs the exact versions of the approval card, never reboots,
  and a failed upgrade is an error;
* the sudo password never shows in the command, the answer or an error;
* through the dispatcher: the upgrade needs a preview first, the reboot waits
  for approval, and a target name resolves only inside the caller's tenant.

All names, hosts and versions are made up.
"""

from __future__ import annotations

import asyncio
import json
import re
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.linux import LinuxSshConnector, _sudo
from meho_backplane.connectors.linux.ops import LINUX_OPS
from meho_backplane.connectors.linux.ops_packages_write import (
    REBOOT_NOTE,
    LinuxPackagesUpgradeError,
    _linux_packages_upgrade_preview,
    build_upgrade_script,
    linux_packages_upgrade,
    package_spec,
    select_updates,
)
from meho_backplane.connectors.linux.ops_power import (
    REBOOT_REASON_PATTERN,
    build_reboot_script,
    linux_power_reboot,
)
from meho_backplane.connectors.linux.ops_write import LinuxWriteError, LinuxWriteSafetyError
from meho_backplane.connectors.linux.packages_parse import (
    PendingUpdate,
    PendingUpdates,
    parse_updates_output,
)
from meho_backplane.op_classes import is_root_shell
from meho_backplane.operations._preview import (
    PreviewContext,
    approved_preview_var,
    blast_radius_missing_reason,
    has_blast_radius_preview,
)
from meho_backplane.settings import get_settings

_SUDO_CANARY = "made-up-sudo-canary-pkg-4471"  # gitleaks:allow -- synthetic
_UPGRADE = "linux.packages.upgrade"
_REBOOT = "linux.power.reboot"

_APT_ANSWER = (
    "===MEHO_PKG_MANAGER=apt===\n"
    "===MEHO_PKG_SECTION=upgrades===\n"
    "Listing...\n"
    "libssl3/jammy-updates,jammy-security 3.0.2-0ubuntu1.18 amd64 "
    "[upgradable from: 3.0.2-0ubuntu1.15]\n"
    "openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.18 amd64 "
    "[upgradable from: 3.0.2-0ubuntu1.15]\n"
    "tzdata/jammy-updates 2024a-0ubuntu0.22.04.1 all [upgradable from: 2023c-0ubuntu0.22.04.2]\n"
    "===MEHO_PKG_SECTION=installed===\n"
    "ii \topenssl\t3.0.2-0ubuntu1.15\tamd64\n"
    "===MEHO_PKG_SECTION=reboot===\n"
    "no\n"
)

#: The same host after someone else patched it: nothing is pending.
_APT_UP_TO_DATE = (
    "===MEHO_PKG_MANAGER=apt===\n"
    "===MEHO_PKG_SECTION=upgrades===\n"
    "Listing...\n"
    "===MEHO_PKG_SECTION=installed===\n"
    "ii \topenssl\t3.0.2-0ubuntu1.18\tamd64\n"
    "===MEHO_PKG_SECTION=reboot===\n"
    "yes\n"
)

_DNF_UP_TO_DATE = (
    "===MEHO_PKG_MANAGER=dnf===\n===MEHO_PKG_SECTION=upgrades===\n"
    "===MEHO_PKG_SECTION=advisories===\n"
    "===MEHO_PKG_SECTION=installed===\nopenssl\t1:3.0.7-27.el9\tx86_64\n"
    "===MEHO_PKG_SECTION=reboot===\nno\n"
)


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _proc(stdout: str = "", *, stderr: str = "", exit_status: int | None = 0) -> Any:
    proc = MagicMock()
    proc.stdout = stdout
    proc.stderr = stderr
    proc.exit_status = exit_status
    return proc


class _Host(LinuxSshConnector):
    """A host: the plain read gives *read_answer*; the sudo run gives *sudo_proc*.

    The sudo run goes through the real ``_sudo.run_remote_bash_with_sudo``; only
    the SSH write (``run_capped``) is faked, so the test sees the exact remote
    command and stdin.
    """

    def __init__(self, read_answer: str = _APT_ANSWER, sudo_proc: Any = None) -> None:
        super().__init__()
        self.read_answer = read_answer
        self.sudo_proc = sudo_proc
        self.reads: list[str] = []
        self.sudo_runs: list[dict[str, Any]] = []
        self._resolve_secret = AsyncMock(  # type: ignore[method-assign]
            return_value={"username": "patcher", "sudo_password": _SUDO_CANARY}
        )

    async def _run_command(self, target: Any, cmd: str, **_kwargs: Any) -> Any:
        self.reads.append(cmd)
        return _proc(self.read_answer)

    async def _connect(self, target: Any, operator: Any = None) -> Any:
        return MagicMock(name="conn")


def _fake_sudo_writes(monkeypatch: pytest.MonkeyPatch, connector: _Host) -> _Host:
    """Fake only the SSH write of the sudo helper, and record its command and stdin."""

    async def fake_run_capped(_conn: Any, cmd: str, **kwargs: Any) -> Any:
        stdin = kwargs.get("stdin") or ""
        connector.sudo_runs.append({"cmd": cmd, "stdin": stdin})
        if isinstance(connector.sudo_proc, BaseException):
            raise connector.sudo_proc
        return connector.sudo_proc

    monkeypatch.setattr(_sudo, "run_capped", fake_run_capped)
    return connector


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch) -> _Host:
    return _fake_sudo_writes(monkeypatch, _Host())


_TARGET = MagicMock(name="target")
_TARGET.name = "patch-host"


def _upgrade_ok(reboot: str = "yes", tail: str = "Setting up openssl ...") -> Any:
    return _proc(
        f"{tail}\n===MEHO_PKG_UPGRADE_EXIT=0===\n===MEHO_PKG_SECTION=reboot===\n{reboot}\n"
    )


def _script(run: dict[str, Any]) -> str:
    """The script part of the stdin (the password is the last line)."""
    stdin: str = run["stdin"]
    return stdin.rsplit(_SUDO_CANARY, 1)[0]


# -- registration ------------------------------------------------------------------


def _op(op_id: str) -> Any:
    return next(op for op in LINUX_OPS if op.op_id == op_id)


def test_upgrade_is_destructive_and_reboot_dangerous_and_both_wait() -> None:
    upgrade, reboot = _op(_UPGRADE), _op(_REBOOT)
    assert (upgrade.safety_level, upgrade.requires_approval) == ("destructive", True)
    assert (reboot.safety_level, reboot.requires_approval) == ("dangerous", True)
    assert has_blast_radius_preview(_UPGRADE)
    assert not has_blast_radius_preview(_REBOOT)
    assert is_root_shell(_UPGRADE) and is_root_shell(_REBOOT)


@pytest.mark.parametrize("op_id", [_UPGRADE, _REBOOT])
def test_all_nine_facts_are_declared(op_id: str) -> None:
    op = _op(op_id)
    for fact in (
        "effect",
        "deletes",
        "cannot_be_undone",
        "runs_caller_code",
        "turns_off_safeguard",
        "interrupts_service",
        "credential",
        "changes_rights",
        "caller_address",
    ):
        assert getattr(op, fact) is not None, (op_id, fact)
    assert op.effect == "change"
    assert op.interrupts_service is True
    assert op.runs_caller_code is False
    assert hasattr(LinuxSshConnector, op.handler_attr)


# -- selection -------------------------------------------------------------------


def _pending(manager: str = "apt", *, security_known: bool = True) -> PendingUpdates:
    def update(name: str, security: bool | None) -> PendingUpdate:
        return PendingUpdate(name, "amd64", "1.0-1", "1.0-2", security, None)

    return PendingUpdates(
        manager=manager,  # type: ignore[arg-type]
        updates=(update("curl", False), update("openssl", True), update("zlib1g", None)),
        reboot_required=False,
        security_known=security_known,
    )


def _names(chosen: list[PendingUpdate]) -> list[str]:
    return [update.name for update in chosen]


def test_select_all_security_only_and_named() -> None:
    names = _names
    assert names(select_updates(_pending(), security_only=False, packages=None)[0]) == [
        "curl",
        "openssl",
        "zlib1g",
    ]
    assert names(select_updates(_pending(), security_only=True, packages=None)[0]) == ["openssl"]
    chosen, not_pending = select_updates(
        _pending(), security_only=False, packages=["curl", "nginx"]
    )
    assert names(chosen) == ["curl"]
    assert not_pending == ["nginx"]


@pytest.mark.parametrize("manager", ["zypper", "dnf"])
def test_security_only_is_refused_where_the_host_does_not_mark_security(manager: str) -> None:
    with pytest.raises(LinuxWriteSafetyError, match="security_only"):
        select_updates(_pending(manager, security_known=False), security_only=True, packages=None)


def test_exact_version_words_per_manager() -> None:
    update = PendingUpdate("openssl", "x86_64", "1:3.0.7-25.el9", "1:3.0.7-27.el9", True, None)
    assert package_spec("dnf", update) == "openssl-1:3.0.7-27.el9.x86_64"
    assert package_spec("zypper", update) == "openssl.x86_64=1:3.0.7-27.el9"
    deb = PendingUpdate("openssl", "amd64", "3.0.2-1", "3.0.2-2", True, None)
    assert package_spec("apt", deb) == "openssl:amd64=3.0.2-2"
    assert package_spec("apt", PendingUpdate("tzdata", "all", "a", "b", False, None)) == "tzdata=b"


@pytest.mark.parametrize("manager", ["apt", "dnf", "zypper"])
def test_upgrade_script_is_non_interactive_and_never_reboots(manager: str) -> None:
    script = build_upgrade_script(manager, ["openssl:amd64=3.0.2-2"])
    assert not re.search(r"(^|[;&|]\s*)(reboot|shutdown|systemctl\s+reboot)\b", script, re.M)
    assert "</dev/null" in script
    assert {"apt": "-y", "dnf": "-y", "zypper": "--non-interactive"}[manager] in script


def test_upgrade_script_refuses_an_unknown_manager() -> None:
    with pytest.raises(LinuxWriteSafetyError):
        build_upgrade_script("pacman", ["x"])


# -- caller values are checked before any command ------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "params",
    [
        {"packages": ["openssl; reboot"]},
        {"packages": ["-o", "APT::Get::AllowUnauthenticated=1"]},
        {"packages": ["$(curl x)"]},
        {"packages": ["open ssl"]},
        {"packages": ["openssl\nreboot"]},
        {"packages": []},
        {"packages": "openssl"},
        {"packages": [7]},
        {"packages": ["p"] * 201},
        {"security_only": "yes"},
    ],
)
async def test_upgrade_refuses_a_bad_value_before_any_command(
    host: _Host, params: dict[str, Any]
) -> None:
    with pytest.raises(LinuxWriteSafetyError):
        await linux_packages_upgrade(host, _TARGET, params)
    ctx = PreviewContext(
        descriptor=MagicMock(op_id=_UPGRADE),
        connector_instance=host,
        operator=MagicMock(),
        target=_TARGET,
        params=params,
    )
    with pytest.raises(LinuxWriteSafetyError):
        await _linux_packages_upgrade_preview(ctx)
    assert host.reads == []
    assert host.sudo_runs == []


# -- the upgrade handler -------------------------------------------------------------


@pytest.mark.asyncio
async def test_upgrade_installs_the_selected_versions_under_sudo(host: _Host) -> None:
    host.sudo_proc = _upgrade_ok(reboot="yes")
    result = await linux_packages_upgrade(host, _TARGET, {"security_only": True})

    assert result["ok"] is True
    assert result["manager"] == "apt"
    assert [row["name"] for row in result["upgraded"]] == ["libssl3", "openssl"]
    assert result["reboot_required"] is True
    assert result["reboot_note"] == REBOOT_NOTE
    assert len(host.sudo_runs) == 1
    script = _script(host.sudo_runs[0])
    assert " libssl3:amd64=3.0.2-0ubuntu1.18 openssl:amd64=3.0.2-0ubuntu1.18 <" in script
    assert "tzdata" not in script


@pytest.mark.asyncio
async def test_sudo_password_stays_on_stdin_and_out_of_the_answer(host: _Host) -> None:
    host.sudo_proc = _upgrade_ok()
    result = await linux_packages_upgrade(host, _TARGET, {})
    run = host.sudo_runs[0]
    assert _SUDO_CANARY not in run["cmd"]
    assert run["stdin"].endswith(f"{_SUDO_CANARY}\n")
    assert _SUDO_CANARY not in json.dumps(result)


@pytest.mark.asyncio
async def test_nothing_pending_sends_no_sudo_command(host: _Host) -> None:
    host.read_answer = _APT_ANSWER.replace("jammy-security", "jammy-backports")
    result = await linux_packages_upgrade(host, _TARGET, {"security_only": True})
    assert result["ok"] is True
    assert result["upgraded"] == []
    assert host.sudo_runs == []


@pytest.mark.asyncio
async def test_security_only_on_an_up_to_date_dnf_host_is_ok_and_sends_nothing(
    host: _Host,
) -> None:
    host.read_answer = _DNF_UP_TO_DATE
    result = await linux_packages_upgrade(host, _TARGET, {"security_only": True})
    assert result["ok"] is True
    assert result["manager"] == "dnf"
    assert result["upgraded"] == []
    assert host.sudo_runs == []


@pytest.mark.asyncio
async def test_named_package_that_is_not_pending_is_reported(host: _Host) -> None:
    host.sudo_proc = _upgrade_ok()
    result = await linux_packages_upgrade(host, _TARGET, {"packages": ["openssl", "nginx"]})
    assert [row["name"] for row in result["upgraded"]] == ["openssl"]
    assert result["not_pending"] == ["nginx"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("sudo_proc", "match"),
    [
        (
            _proc(
                "E: Unable to locate package\n===MEHO_PKG_UPGRADE_EXIT=100===\n"
                "===MEHO_PKG_SECTION=reboot===\nno\n"
            ),
            "exited 100",
        ),
        (_proc("", stderr="sudo: a password is required", exit_status=1), "exited 1"),
        (_proc("", exit_status=None), "no exit code"),
        (_proc("half an answer\n"), "no exit code"),
        (_proc("===MEHO_PKG_UPGRADE_EXIT=x===\n"), "no exit code"),
    ],
)
async def test_failed_upgrade_is_an_error_not_ok_false(
    host: _Host, sudo_proc: Any, match: str
) -> None:
    host.sudo_proc = sudo_proc
    with pytest.raises(LinuxPackagesUpgradeError, match=match) as raised:
        await linux_packages_upgrade(host, _TARGET, {})
    assert _SUDO_CANARY not in str(raised.value)


@pytest.mark.asyncio
async def test_ssh_timeout_of_the_upgrade_raises(host: _Host) -> None:
    host.sudo_proc = TimeoutError()
    with pytest.raises(asyncio.TimeoutError):
        await linux_packages_upgrade(host, _TARGET, {})


@pytest.mark.asyncio
async def test_unknown_reboot_answer_after_upgrade_is_null_not_false(host: _Host) -> None:
    host.sudo_proc = _upgrade_ok(reboot="unknown")
    result = await linux_packages_upgrade(host, _TARGET, {})
    assert result["reboot_required"] is None


@pytest.mark.asyncio
async def test_failed_pending_read_stops_the_upgrade(host: _Host) -> None:
    host.read_answer = "===MEHO_PKG_MANAGER=apt===\nnonsense\n"
    with pytest.raises(Exception, match="malformed"):
        await linux_packages_upgrade(host, _TARGET, {})
    assert host.sudo_runs == []


@pytest.mark.asyncio
async def test_no_sudo_credential_is_an_error(host: _Host) -> None:
    host._resolve_secret = AsyncMock(return_value={"username": "patcher"})  # type: ignore[method-assign]
    with pytest.raises(LinuxWriteError, match="sudo"):
        await linux_packages_upgrade(host, _TARGET, {})
    assert host.sudo_runs == []


# -- the approval card -----------------------------------------------------------------


def _ctx(host: Any, params: dict[str, Any]) -> PreviewContext:
    return PreviewContext(
        descriptor=MagicMock(op_id=_UPGRADE),
        connector_instance=host,
        operator=MagicMock(),
        target=_TARGET,
        params=params,
    )


@pytest.mark.asyncio
async def test_preview_lists_every_package_in_a_valid_block(host: _Host) -> None:
    preview = await _linux_packages_upgrade_preview(_ctx(host, {"security_only": True}))
    assert preview is not None
    assert preview["count"] == 2
    assert preview["reboot_note"] == REBOOT_NOTE
    block = preview["blast_radius"]
    assert blast_radius_missing_reason({"blast_radius": block}) is None
    assert block["object"]["packages"] == [
        "libssl3:amd64=3.0.2-0ubuntu1.18",
        "openssl:amd64=3.0.2-0ubuntu1.18",
    ]
    assert [child["name"] for child in block["children"]] == ["libssl3", "openssl"]
    assert host.sudo_runs == []


@pytest.mark.asyncio
async def test_preview_object_changes_when_the_pending_list_changes(host: _Host) -> None:
    before = await _linux_packages_upgrade_preview(_ctx(host, {}))
    host.read_answer = _APT_ANSWER.replace("3.0.2-0ubuntu1.18", "3.0.2-0ubuntu1.19")
    after = await _linux_packages_upgrade_preview(_ctx(host, {}))
    assert before is not None and after is not None
    assert before["blast_radius"]["object"] != after["blast_radius"]["object"]


@pytest.mark.asyncio
async def test_agent_preview_without_a_connector_reads_nothing() -> None:
    preview = await _linux_packages_upgrade_preview(_ctx(None, {"packages": ["openssl"]}))
    assert preview is not None
    assert "blast_radius" not in preview
    assert preview["packages"] == ["openssl"]


@pytest.mark.asyncio
async def test_preview_read_failure_raises_so_the_request_does_not_wait(host: _Host) -> None:
    host.read_answer = "===MEHO_PKG_MANAGER=none===\n"
    with pytest.raises(Exception, match="malformed"):
        await _linux_packages_upgrade_preview(_ctx(host, {}))


@pytest.mark.asyncio
async def test_approved_run_installs_exactly_the_card_and_reads_nothing(host: _Host) -> None:
    card = await _linux_packages_upgrade_preview(_ctx(host, {"packages": ["openssl"]}))
    assert card is not None
    host.reads.clear()
    # The host now has a newer version: the run still installs what was approved.
    host.read_answer = _APT_ANSWER.replace("3.0.2-0ubuntu1.18", "3.0.2-0ubuntu1.99")
    host.sudo_proc = _upgrade_ok()
    token = approved_preview_var.set((_UPGRADE, card))
    try:
        result = await linux_packages_upgrade(host, _TARGET, {"packages": ["openssl"]})
    finally:
        approved_preview_var.reset(token)
    assert host.reads == []
    assert " openssl:amd64=3.0.2-0ubuntu1.18 <" in _script(host.sudo_runs[0])
    assert [row["to_version"] for row in result["upgraded"]] == ["3.0.2-0ubuntu1.18"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "card",
    [
        {},
        {"blast_radius": {"object": {"manager": "pacman"}, "children": []}},
        {"blast_radius": {"object": {"manager": "apt"}, "children": [{"name": "$(id)"}]}},
        {"blast_radius": {"object": {"manager": "apt"}, "children": ["openssl"]}},
        {"blast_radius": {"object": {"manager": "apt"}, "children": [None]}},
        {"blast_radius": {"object": {"manager": "apt"}, "children": [{"name": "openssl"}]}},
        {
            "blast_radius": {
                "object": {"manager": "apt"},
                "children": [{"name": "openssl", "arch": "amd64;id", "to_version": "3.0.2-2"}],
            }
        },
        {
            "blast_radius": {
                "object": {"manager": "apt"},
                "children": [{"name": "openssl", "arch": "amd64", "to_version": "-o"}],
            }
        },
        {
            "blast_radius": {
                "object": {"manager": "apt"},
                "children": [{"name": "openssl", "arch": "amd64", "to_version": "3.0.2-2\n"}],
            }
        },
        {
            "blast_radius": {
                "object": {"manager": "apt"},
                "children": [{"name": "openssl", "arch": "amd64", "to_version": 3}],
            }
        },
    ],
)
async def test_approved_run_with_a_card_without_a_package_list_is_refused(
    host: _Host, card: dict[str, Any]
) -> None:
    token = approved_preview_var.set((_UPGRADE, card))
    try:
        with pytest.raises((LinuxPackagesUpgradeError, ValueError)):
            await linux_packages_upgrade(host, _TARGET, {})
    finally:
        approved_preview_var.reset(token)
    assert host.sudo_runs == []


@pytest.mark.asyncio
async def test_approved_run_keeps_the_not_pending_names_of_the_card(host: _Host) -> None:
    params = {"packages": ["openssl", "nginx"]}
    card = await _linux_packages_upgrade_preview(_ctx(host, params))
    assert card is not None
    assert card["not_pending"] == ["nginx"]
    host.sudo_proc = _upgrade_ok()
    token = approved_preview_var.set((_UPGRADE, card))
    try:
        result = await linux_packages_upgrade(host, _TARGET, params)
    finally:
        approved_preview_var.reset(token)
    assert result["not_pending"] == ["nginx"]
    assert [row["name"] for row in result["upgraded"]] == ["openssl"]


@pytest.mark.asyncio
async def test_preview_block_has_no_match_count(host: _Host) -> None:
    # A count of 0 reads as "object absent" in the approval check, which
    # would let an approved upgrade run after its list emptied.
    host.read_answer = _APT_UP_TO_DATE
    preview = await _linux_packages_upgrade_preview(_ctx(host, {}))
    assert preview is not None
    assert "match_count" not in preview["blast_radius"]
    assert preview["blast_radius"]["object"]["packages"] == []


# -- the reboot ------------------------------------------------------------------------


def test_reboot_script_schedules_and_quotes_the_reason() -> None:
    assert build_reboot_script(5, "kernel update") == "set -e\nshutdown -r +5 'kernel update'\n"
    assert build_reboot_script(1, None) == "set -e\nshutdown -r +1\n"


@pytest.mark.asyncio
async def test_reboot_schedules_under_sudo(host: _Host) -> None:
    host.sudo_proc = _proc("", stderr="Reboot scheduled for Wed 2026-12-16 18:01:00 UTC")
    result = await linux_power_reboot(host, _TARGET, {"delay_minutes": 2, "reason": "patch day"})
    assert result == {
        "target": "patch-host",
        "scheduled": True,
        "delay_minutes": 2,
        "reason": "patch day",
    }
    run = host.sudo_runs[0]
    assert "shutdown -r +2 'patch day'" in _script(run)
    assert _SUDO_CANARY not in run["cmd"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "params",
    [
        {"reason": "x'; reboot -f; echo '"},
        {"reason": "$(id)"},
        {"reason": "-k"},
        {"reason": "a\nb"},
        {"reason": "`id`"},
        {"reason": ""},
        {"reason": "x" * 201},
        {"delay_minutes": 0},
        {"delay_minutes": 61},
        {"delay_minutes": True},
        {"delay_minutes": "5"},
    ],
)
async def test_reboot_refuses_a_bad_value_before_any_command(
    host: _Host, params: dict[str, Any]
) -> None:
    with pytest.raises(LinuxWriteSafetyError):
        await linux_power_reboot(host, _TARGET, params)
    assert host.sudo_runs == []


@pytest.mark.asyncio
async def test_rejected_reboot_is_an_error(host: _Host) -> None:
    host.sudo_proc = _proc("", stderr="Failed to schedule shutdown", exit_status=1)
    with pytest.raises(LinuxWriteError, match="no reboot is scheduled") as raised:
        await linux_power_reboot(host, _TARGET, {})
    assert _SUDO_CANARY not in str(raised.value)


@pytest.mark.parametrize("bad", ["kernel update\n", "kernel update\r\n"])
def test_reboot_reason_pattern_refuses_a_trailing_line_break(bad: str) -> None:
    # A JSON Schema check searches the pattern; ``$`` would match before "\n".
    assert re.search(REBOOT_REASON_PATTERN, bad) is None
    assert re.search(REBOOT_REASON_PATTERN, "kernel update") is not None


def test_caret_snapshot_version_round_trips_through_the_dnf_word() -> None:
    pending = parse_updates_output(
        "===MEHO_PKG_MANAGER=dnf===\n===MEHO_PKG_SECTION=upgrades===\n"
        "passt\t0^20231204.gb86afe3-1.el9\tx86_64\n\n===MEHO_PKG_SECTION=advisories===\n"
        "RLSA-2026:0303 Moderate/Sec. passt-0^20231204.gb86afe3-1.el9.x86_64\n"
        "===MEHO_PKG_SECTION=installed===\npasst\t0^20230222.g4ddbcb9-2.el9_2\tx86_64\n"
        "===MEHO_PKG_SECTION=reboot===\nno\n"
    )
    chosen, _ = select_updates(pending, security_only=True, packages=None)
    assert [package_spec("dnf", u) for u in chosen] == ["passt-0^20231204.gb86afe3-1.el9.x86_64"]


def test_dnf_answer_round_trips_through_the_exact_version_words() -> None:
    pending = parse_updates_output(
        "===MEHO_PKG_MANAGER=dnf===\n===MEHO_PKG_SECTION=upgrades===\n"
        "openssl\t1:3.0.7-27.el9\tx86_64\n\n===MEHO_PKG_SECTION=advisories===\n"
        "RLSA-2026:0101 Important/Sec. openssl-1:3.0.7-27.el9.x86_64\n"
        "===MEHO_PKG_SECTION=installed===\nopenssl\t1:3.0.7-25.el9\tx86_64\n"
        "===MEHO_PKG_SECTION=reboot===\nno\n"
    )
    chosen, _ = select_updates(pending, security_only=True, packages=None)
    assert [package_spec("dnf", u) for u in chosen] == ["openssl-1:3.0.7-27.el9.x86_64"]


# -- through the dispatcher ------------------------------------------------------------

_TENANT_A = uuid.UUID("00000000-0000-0000-0000-00000000a063")
_TENANT_B = uuid.UUID("00000000-0000-0000-0000-00000000b063")


def _operator(tenant: uuid.UUID) -> Operator:
    return Operator(
        sub=f"op-{tenant.hex[-4:]}",
        name=None,
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )


async def _store_targets() -> None:
    from sqlalchemy import select

    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import Target, Tenant

    async with get_sessionmaker()() as session:
        for tenant, host_name in ((_TENANT_A, "a.test.invalid"), (_TENANT_B, "b.test.invalid")):
            if (await session.execute(select(Tenant).where(Tenant.id == tenant))).first() is None:
                session.add(Tenant(id=tenant, slug=f"t-{tenant.hex[-4:]}", name="Tenant"))
            session.add(
                Target(
                    id=uuid.uuid4(),
                    tenant_id=tenant,
                    name="patch-host",
                    product="linux",
                    host=host_name,
                    port=22,
                    secret_ref="meho/testing/linux/patch-host",
                    auth_model="shared_service_account",
                    verify_tls=True,
                    aliases=[],
                    extras={},
                )
            )
        await session.commit()


@pytest.fixture
async def dispatch_host(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[_Host]:
    from meho_backplane.operations import reset_dispatcher_caches
    from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE

    reset_dispatcher_caches()
    await LinuxSshConnector.register_operations()
    connector = _fake_sudo_writes(monkeypatch, _Host())
    _CONNECTOR_INSTANCE_CACHE[LinuxSshConnector] = connector
    yield connector
    reset_dispatcher_caches()


@pytest.mark.asyncio
async def test_a_target_name_resolves_only_in_the_callers_tenant(dispatch_host: _Host) -> None:
    from meho_backplane.operations.meta_tools import call_operation

    await _store_targets()
    seen: list[str] = []

    async def record(target: Any, cmd: str, **_kwargs: Any) -> Any:
        seen.append(target.host)
        return _proc(_APT_ANSWER)

    dispatch_host._run_command = record  # type: ignore[method-assign]
    args = {
        "connector_id": "linux-ssh-1.x",
        "op_id": "linux.packages.updates",
        "target": "patch-host",
        "params": {},
    }
    answer_a = await call_operation(_operator(_TENANT_A), args)
    answer_b = await call_operation(_operator(_TENANT_B), args)
    assert answer_a["status"] == "ok", answer_a
    assert answer_b["status"] == "ok", answer_b
    assert seen == ["a.test.invalid", "b.test.invalid"]

    other = uuid.UUID("00000000-0000-0000-0000-00000000c063")
    answer_c = await call_operation(_operator(other), args)
    assert answer_c["status"] != "ok"
    assert seen == ["a.test.invalid", "b.test.invalid"]


@pytest.mark.asyncio
async def test_upgrade_without_a_preview_is_refused_and_sends_nothing(dispatch_host: _Host) -> None:
    from meho_backplane.operations import dispatch

    result = await dispatch(
        operator=_operator(_TENANT_A),
        connector_id="linux-ssh-1.x",
        op_id=_UPGRADE,
        target=_TARGET,
        params={"security_only": True},
    )
    assert result.status == "denied", result
    assert result.extras["error_code"] == "preview_binding_required"
    assert dispatch_host.reads == []
    assert dispatch_host.sudo_runs == []


async def _request_upgrade(host: _Host) -> uuid.UUID:
    """Preview, then ask for the upgrade with the preview hash; returns the request id."""
    from meho_backplane.operations.meta_tools import call_operation, preview_operation

    args = {
        "connector_id": "linux-ssh-1.x",
        "op_id": _UPGRADE,
        "target": "patch-host",
        "params": {"security_only": True},
    }
    preview = await preview_operation(_operator(_TENANT_A), args)
    assert preview["status"] == "ok", preview
    call = await call_operation(
        _operator(_TENANT_A), {**args, "preview_hash": preview["preview_hash"]}
    )
    assert call["status"] == "awaiting_approval", call
    assert host.sudo_runs == []
    return uuid.UUID(call["extras"]["approval_request_id"])


async def _approve_and_run(request_id: uuid.UUID) -> Any:
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import ApprovalRequest
    from meho_backplane.operations.approval_queue import (
        approve_request,
        resume_dispatch_after_approval,
    )

    approver = _operator(_TENANT_A).model_copy(
        update={"sub": "op-approver", "tenant_role": TenantRole.TENANT_ADMIN}
    )
    async with get_sessionmaker()() as session:
        await approve_request(session, request_id, operator=approver, params=None)
        await session.commit()
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        card = dict(row.proposed_effect)
        result = await resume_dispatch_after_approval(operator=approver, request=row, params=None)
    return card, result


@pytest.mark.asyncio
async def test_approved_upgrade_installs_what_the_approver_saw(dispatch_host: _Host) -> None:
    await _store_targets()
    dispatch_host.sudo_proc = _upgrade_ok(reboot="yes")
    request_id = await _request_upgrade(dispatch_host)
    card, result = await _approve_and_run(request_id)

    assert card["safety_level"] == "destructive"
    assert card["blast_radius"]["object"]["packages"] == [
        "libssl3:amd64=3.0.2-0ubuntu1.18",
        "openssl:amd64=3.0.2-0ubuntu1.18",
    ]
    assert result.status == "ok", result.error
    assert [row["name"] for row in result.result["upgraded"]] == ["libssl3", "openssl"]
    assert result.result["reboot_required"] is True
    assert len(dispatch_host.sudo_runs) == 1
    assert _SUDO_CANARY not in json.dumps(card)


@pytest.mark.asyncio
async def test_approved_upgrade_is_refused_when_the_pending_list_changed(
    dispatch_host: _Host,
) -> None:
    await _store_targets()
    dispatch_host.sudo_proc = _upgrade_ok()
    request_id = await _request_upgrade(dispatch_host)
    # A newer openssl arrived after the request: the approver never saw it.
    dispatch_host.read_answer = _APT_ANSWER.replace(
        "openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.18",
        "openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.19",
    )
    _card, result = await _approve_and_run(request_id)

    assert result.status == "denied", result
    assert result.extras["error_code"] == "object_changed_since_approval"
    assert dispatch_host.sudo_runs == []


@pytest.mark.asyncio
async def test_approved_upgrade_is_refused_when_nothing_is_pending_any_more(
    dispatch_host: _Host,
) -> None:
    await _store_targets()
    dispatch_host.sudo_proc = _upgrade_ok()
    request_id = await _request_upgrade(dispatch_host)
    # Someone patched the host after the request: the list the approver saw is gone.
    dispatch_host.read_answer = _APT_UP_TO_DATE
    _card, result = await _approve_and_run(request_id)

    assert result.status == "denied", result
    assert result.extras["error_code"] == "object_changed_since_approval"
    assert dispatch_host.sudo_runs == []
