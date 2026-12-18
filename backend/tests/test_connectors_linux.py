# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Unit tests for the linux-ssh connector T1 read floor (#3360).

Coverage matrix (per Task #3360 acceptance criteria):

* :func:`parse_os_release` / :func:`_derive_vendor` /
  :func:`parse_fingerprint_output` -- identity parsing from the single
  fixed fingerprint round-trip.
* :meth:`LinuxSshConnector.fingerprint` -- reachable identity + the #986
  unreachable guard (transport / credential failure → ``reachable=False``
  + ``extras["error"]``, never an unhandled raise).
* :meth:`LinuxSshConnector.probe` -- the five-reason matrix
  (``tcp_unreachable`` / ``ssh_auth_failed`` / ``command_failed`` /
  ``os_release_unreadable`` / ``systemd_absent``).
* :meth:`LinuxSshConnector.about` -- identity snapshot + the #986
  ConnectorUnreachableError on an unreachable target.
* The seven read handlers -- command construction, output parsing, the
  ``{rows, total}`` envelope for set-shaped verbs, the systemctl-absent
  connector error, and the ``dns.lookup`` not-found verdict.
* ``shlex.quote`` injection-safety on every parameterized command, and
  path-confinement (:func:`confine_read_path` / :func:`ensure_path_under_root`).
* ``LINUX_OPS`` registration shape -- op count, all safe / read-only /
  no-approval, namespaced, closed parameter schemas, SSH-transport
  ``when_to_use`` on every op, handler attrs on the class.
* The schema-level secret-hygiene invariant (no ``password`` / ``secret``
  parameter) and group coverage (every declared group has a curated
  ``when_to_use``; registration fails closed without one).
* The registry triple + wildcard, and JSONFlux collection detection over
  the ``{rows, total}`` envelope.
"""

from __future__ import annotations

import shlex
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import asyncssh
import pytest

import meho_backplane.connectors.linux  # noqa: F401 -- import for registry side-effects
from meho_backplane.connectors.adapters.ssh import ConnectorUnreachableError, SshConnector
from meho_backplane.connectors.linux import LINUX_OPS, LinuxSshConnector
from meho_backplane.connectors.linux.connector import (
    _derive_vendor,
    parse_fingerprint_output,
    parse_os_release,
)
from meho_backplane.connectors.linux.ops import (
    LINUX_READ_DENY,
    LINUX_READ_FILES,
    LINUX_READ_ROOTS,
    LINUX_WHEN_TO_USE_BY_GROUP,
    PathConfinementError,
    _is_denied,
    confine_read_path,
    ensure_path_under_root,
    normalise_json_rows,
)
from meho_backplane.connectors.linux.ops_file import (
    LinuxFileReadError,
    ReadOutput,
    build_file_read_command,
    build_log_tail_command,
    parse_read_output,
)
from meho_backplane.connectors.linux.ops_firewall import parse_firewall_output
from meho_backplane.connectors.linux.ops_host import (
    DNS_LOOKUP_TIMEOUT_S,
    LinuxDnsLookupProbeError,
    LinuxServiceStatusProbeError,
    LinuxSysctlProbeError,
    build_dns_lookup_command,
    build_service_status_command,
    build_sysctl_read_command,
    parse_dns_lookup_output,
    validate_host_name,
    validate_sysctl_key,
    validate_unit_name,
)
from meho_backplane.connectors.linux.ops_storage import (
    parse_export_line,
    parse_mount_line,
    parse_mount_table,
)
from meho_backplane.operations.jsonflux_reducer import JsonFluxReducer, _detect_collection
from meho_backplane.redaction import apply_connector_boundary_redaction
from meho_backplane.settings import get_settings
from tests._ssh_vault_stub import stub_ssh_vault_secrets

# ---------------------------------------------------------------------------
# Environment fixture (settings cache requires the env vars to resolve)
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# Stubs
# ---------------------------------------------------------------------------


_CANARY_PASSWORD = "linux-canary-pw-xyz-771"  # gitleaks:allow NOSONAR -- synthetic canary
# Synthetic key-shaped canary that does not trip the detect-private-key hook.
_CANARY_SSH_KEY = "LINUX-CANARY-KEY-MARKER-QWER5678ZX"  # gitleaks:allow -- synthetic canary


@dataclass
class _StubTarget:
    name: str
    host: str
    port: int | None
    secret_ref: str  # a Vault KV-v2 path STRING (#2155)


_TARGET_SECRET_PATH = "meho/testing/linux/host-test"

_TARGET = _StubTarget(
    name="linux-host-test",
    host="linux-host.test.invalid",
    port=22,
    secret_ref=_TARGET_SECRET_PATH,
)


@pytest.fixture(autouse=True)
def _vault_secrets() -> Iterator[None]:
    with stub_ssh_vault_secrets(
        {
            _TARGET_SECRET_PATH: {
                "username": "root",
                "password": _CANARY_PASSWORD,
                "ssh_private_key": _CANARY_SSH_KEY,
            }
        }
    ):
        yield


def _proc(*, stdout: str = "", stderr: str = "", exit_status: int | None = 0) -> Any:
    """Construct an ``SSHCompletedProcess``-shaped stub."""
    proc = MagicMock()
    proc.stdout = stdout
    proc.stderr = stderr
    proc.exit_status = exit_status
    return proc


def _cmd_of(mock: AsyncMock) -> str:
    """Return the command string of the single ``_run_command`` call."""
    return mock.await_args_list[0].args[1]


_OS_RELEASE_UBUNTU = (
    'NAME="Ubuntu"\n'
    'VERSION="22.04.3 LTS (Jammy Jellyfish)"\n'
    "ID=ubuntu\n"
    "ID_LIKE=debian\n"
    'PRETTY_NAME="Ubuntu 22.04.3 LTS"\n'
    'VERSION_ID="22.04"\n'
)


def _fingerprint_stdout(
    *,
    hostname: str = "router01",
    kernel: str = "5.15.0-88-generic",
    init: str = "systemd",
    os_release: str = _OS_RELEASE_UBUNTU,
) -> str:
    return (
        "===MEHO_HOSTNAME===\n"
        f"{hostname}\n"
        "===MEHO_KERNEL===\n"
        f"{kernel}\n"
        "===MEHO_INIT===\n"
        f"{init}\n"
        "===MEHO_OSRELEASE===\n"
        f"{os_release}"
    )


# ---------------------------------------------------------------------------
# parse_os_release / _derive_vendor / parse_fingerprint_output
# ---------------------------------------------------------------------------


def test_parse_os_release_strips_quotes_and_ignores_junk() -> None:
    osr = parse_os_release(_OS_RELEASE_UBUNTU + "# comment\n\nMALFORMED LINE\n")
    assert osr["ID"] == "ubuntu"
    assert osr["VERSION_ID"] == "22.04"
    assert osr["ID_LIKE"] == "debian"
    assert osr["PRETTY_NAME"] == "Ubuntu 22.04.3 LTS"


def test_derive_vendor_prefers_id_like_family() -> None:
    assert _derive_vendor({"ID": "ubuntu", "ID_LIKE": "debian"}) == "debian"
    # Multi-token ID_LIKE (Rocky) → first token.
    assert _derive_vendor({"ID": "rocky", "ID_LIKE": "rhel centos fedora"}) == "rhel"
    # No ID_LIKE → the distro is its own family.
    assert _derive_vendor({"ID": "debian"}) == "debian"
    # Neither present → generic linux.
    assert _derive_vendor({}) == "linux"


def test_parse_fingerprint_output_splits_sections() -> None:
    parsed = parse_fingerprint_output(_fingerprint_stdout())
    assert parsed["hostname"] == "router01"
    assert parsed["kernel"] == "5.15.0-88-generic"
    assert parsed["init_system"] == "systemd"
    assert parsed["os_release"]["VERSION_ID"] == "22.04"


def test_parse_fingerprint_output_missing_sections_are_none() -> None:
    parsed = parse_fingerprint_output("no markers here at all")
    assert parsed["hostname"] is None
    assert parsed["kernel"] is None
    assert parsed["init_system"] is None
    assert parsed["os_release"] == {}


# ---------------------------------------------------------------------------
# fingerprint
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fingerprint_returns_distro_version_kernel() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout=_fingerprint_stdout())
        result = await connector.fingerprint(_TARGET)
    assert result.reachable is True
    assert result.vendor == "debian"
    assert result.product == "linux"
    assert result.version == "22.04"
    assert result.build == "5.15.0-88-generic"
    assert result.probe_method == "ssh: cat /etc/os-release"
    assert result.extras["hostname"] == "router01"
    assert result.extras["os_pretty"] == "Ubuntu 22.04.3 LTS"
    assert result.extras["init_system"] == "systemd"
    assert result.extras["distro_id"] == "ubuntu"
    # A single fixed round-trip.
    assert mock_cmd.await_count == 1


@pytest.mark.asyncio
async def test_fingerprint_version_none_when_os_release_absent() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout=_fingerprint_stdout(os_release="", init="unknown"))
        result = await connector.fingerprint(_TARGET)
    assert result.reachable is True
    assert result.version is None
    assert result.vendor == "linux"
    assert result.extras["init_system"] == "unknown"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "boom",
    [
        OSError("Connection refused"),
        asyncssh.PermissionDenied(reason="publickey auth failed"),
        TimeoutError("fingerprint timed out"),
        ValueError("secret carries neither key nor password"),
    ],
)
async def test_fingerprint_unreachable_maps_to_reachable_false(boom: Exception) -> None:
    """AC (#986): a transport/credential failure → reachable=False + error, no raise."""
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", AsyncMock(side_effect=boom)):
        result = await connector.fingerprint(_TARGET)
    assert result.reachable is False
    assert result.vendor == "linux"
    assert result.product == "linux"
    assert result.probe_method == "ssh: cat /etc/os-release"
    assert "error" in result.extras


# ---------------------------------------------------------------------------
# probe -- the five-reason matrix (AC)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_probe_tcp_unreachable() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_connect", AsyncMock(side_effect=OSError("refused"))):
        result = await connector.probe(_TARGET)
    assert result.ok is False
    assert result.reason == "tcp_unreachable"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "boom",
    [
        asyncssh.PermissionDenied("bad creds"),
        asyncssh.DisconnectError(asyncssh.DISC_PROTOCOL_ERROR, "handshake"),
        ValueError("no usable secret"),
    ],
)
async def test_probe_ssh_auth_failed(boom: Exception) -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_connect", AsyncMock(side_effect=boom)):
        result = await connector.probe(_TARGET)
    assert result.ok is False
    assert result.reason == "ssh_auth_failed"


@pytest.mark.asyncio
async def test_probe_command_failed_after_connect() -> None:
    connector = LinuxSshConnector()
    with (
        patch.object(connector, "_connect", AsyncMock(return_value=MagicMock())),
        patch.object(
            connector, "_run_command", AsyncMock(side_effect=asyncssh.ConnectionLost("x"))
        ),
    ):
        result = await connector.probe(_TARGET)
    assert result.ok is False
    assert result.reason == "command_failed"


@pytest.mark.asyncio
async def test_probe_os_release_unreadable() -> None:
    connector = LinuxSshConnector()
    run_mock = AsyncMock(return_value=_proc(stdout="", exit_status=1))
    with (
        patch.object(connector, "_connect", AsyncMock(return_value=MagicMock())),
        patch.object(connector, "_run_command", run_mock),
    ):
        result = await connector.probe(_TARGET)
    assert result.ok is False
    assert result.reason == "os_release_unreadable"


@pytest.mark.asyncio
async def test_probe_systemd_absent() -> None:
    connector = LinuxSshConnector()
    run_mock = AsyncMock(
        side_effect=[
            _proc(stdout=_OS_RELEASE_UBUNTU, exit_status=0),  # os-release ok
            _proc(stdout="other\n", exit_status=0),  # systemd check → not systemd
        ]
    )
    with (
        patch.object(connector, "_connect", AsyncMock(return_value=MagicMock())),
        patch.object(connector, "_run_command", run_mock),
    ):
        result = await connector.probe(_TARGET)
    assert result.ok is False
    assert result.reason == "systemd_absent"


@pytest.mark.asyncio
async def test_probe_ok_when_reachable_systemd_host() -> None:
    connector = LinuxSshConnector()
    run_mock = AsyncMock(
        side_effect=[
            _proc(stdout=_OS_RELEASE_UBUNTU, exit_status=0),
            _proc(stdout="systemd\n", exit_status=0),
        ]
    )
    with (
        patch.object(connector, "_connect", AsyncMock(return_value=MagicMock())),
        patch.object(connector, "_run_command", run_mock),
    ):
        result = await connector.probe(_TARGET)
    assert result.ok is True
    assert result.reason is None
    assert result.latency_ms is not None and result.latency_ms >= 0.0


# ---------------------------------------------------------------------------
# about shim (identity)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_about_returns_identity_snapshot() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout=_fingerprint_stdout())
        result = await connector.about(_TARGET, {})
    assert result["vendor"] == "debian"
    assert result["product"] == "linux"
    assert result["version"] == "22.04"
    assert result["kernel"] == "5.15.0-88-generic"
    assert result["os_pretty"] == "Ubuntu 22.04.3 LTS"
    assert result["hostname"] == "router01"
    assert result["init_system"] == "systemd"


@pytest.mark.asyncio
async def test_about_unreachable_raises_connector_error() -> None:
    """AC (#986): an unreachable host maps to ConnectorUnreachableError, not a hollow ok."""
    connector = LinuxSshConnector()
    with (
        patch.object(connector, "_run_command", AsyncMock(side_effect=OSError("refused"))),
        pytest.raises(ConnectorUnreachableError),
    ):
        await connector.about(_TARGET, {})


# ---------------------------------------------------------------------------
# file.read
# ---------------------------------------------------------------------------


def _hex_path(real_path: str) -> str:
    """The opened file's path as the read command prints it: readlink's output in hex."""
    return (real_path + "\n").encode("utf-8").hex()


def _opened(real_path: str, content: str, size: int | str = -1) -> Any:
    """The answer of the read command: the opened file's path, its size, then the content."""
    return _proc(stdout=f"{_hex_path(real_path)}\n{size}\n===MEHO_CONTENT===\n{content}")


#: A symlink target that holds line breaks, a size line and the content marker.
_PATH_WITH_MARKER_LINES = "/var/lib/app/public\n1\n===MEHO_CONTENT===\nprivate.key"


@pytest.mark.asyncio
async def test_file_read_returns_content_and_confines_path() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _opened("/var/lib/firstboot.done", "sentinel-ok\n", 42)
        result = await connector.file_read(_TARGET, {"path": "/var/lib/firstboot.done"})
    assert result["path"] == "/var/lib/firstboot.done"
    assert result["content"] == "sentinel-ok\n"
    assert result["size_bytes"] == 42
    assert result["exists"] is True
    assert result["truncated"] is False
    # One command: it opens the file, reports it and reads from the open file.
    assert mock_cmd.await_count == 1
    cmd = _cmd_of(mock_cmd)
    assert cmd == build_file_read_command("/var/lib/firstboot.done", 65536)
    assert f"3<{shlex.quote('/var/lib/firstboot.done')}" in cmd
    assert "readlink /proc/self/fd/3" in cmd
    assert "head -c 65536 <&3" in cmd


@pytest.mark.asyncio
async def test_file_read_missing_file_reports_absent() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout="===MEHO_FILE_MISSING===\n")
        result = await connector.file_read(_TARGET, {"path": "/var/lib/firstboot.done"})
    assert result["exists"] is False
    assert result["content"] == ""
    assert result["size_bytes"] is None
    assert result["truncated"] is False
    assert mock_cmd.await_count == 1


def _run_in(shell: str) -> AsyncMock:
    """A ``_run_command`` stand-in that runs the command in a local *shell*."""

    async def _run(target: Any, cmd: str, operator: Any = None) -> Any:
        done = subprocess.run([shell, "-c", cmd], capture_output=True, text=True, check=False)
        return _proc(stdout=done.stdout, stderr=done.stderr, exit_status=done.returncode)

    return AsyncMock(side_effect=_run)


@pytest.mark.asyncio
@pytest.mark.parametrize("shell", ["bash", "sh"])
async def test_file_read_of_a_file_the_host_says_is_not_there_reports_absent(shell: str) -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", _run_in(shell)):
        result = await connector.file_read(_TARGET, {"path": "/var/lib/meho-no-such-file.done"})
    assert result["exists"] is False
    assert result["content"] == ""


@pytest.mark.asyncio
@pytest.mark.parametrize("shell", ["bash", "sh"])
async def test_file_read_of_a_name_that_is_too_long_is_an_error(shell: str) -> None:
    """The host answers "File name too long", not "no such file": the read is an error."""
    path = "/var/lib/" + "a" * 256
    connector = LinuxSshConnector()
    with (
        patch.object(connector, "_run_command", _run_in(shell)),
        pytest.raises(LinuxFileReadError) as raised,
    ):
        await connector.file_read(_TARGET, {"path": path})
    message = str(raised.value)
    assert message.startswith(f"read_failed: could not read {path!r}. The host could not read it.")
    assert "head: cannot open '/var/lib/aaa" in message


@pytest.mark.parametrize("shell", ["bash", "sh"])
def test_file_read_command_names_the_host_reason_for_a_failed_open(
    shell: str, tmp_path: Path
) -> None:
    """Only the host's "No such file or directory" is read as missing."""
    (tmp_path / "plain").write_text("x")
    cases = {
        tmp_path / "nope": "===MEHO_FILE_MISSING===\n",
        tmp_path / ("a" * 256): "===MEHO_FILE_UNREADABLE===\nread_failed\n",
        tmp_path / "plain" / "x": "===MEHO_FILE_UNREADABLE===\nread_failed\n",
    }
    for path, expected in cases.items():
        cmd = build_file_read_command(str(path), 10)
        done = subprocess.run([shell, "-c", cmd], capture_output=True, text=True, check=False)
        assert (done.returncode, done.stdout) == (0, expected), path


@pytest.mark.asyncio
async def test_file_read_without_the_right_to_read_is_an_error() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(
            stdout="===MEHO_FILE_UNREADABLE===\npermission_denied\n",
            stderr="bash: line 4: /var/lib/app/state: Permission denied\n",
        )
        with pytest.raises(LinuxFileReadError) as raised:
            await connector.file_read(_TARGET, {"path": "/var/lib/app/state"})
    assert str(raised.value) == (
        "permission_denied: could not read '/var/lib/app/state'. "
        "The login may not open it or search its folder. "
        "bash: line 4: /var/lib/app/state: Permission denied"
    )


@pytest.mark.asyncio
async def test_file_read_under_a_folder_the_login_may_not_search_is_an_error() -> None:
    """The host cannot tell such a file is there, but it does not say "no such file"."""
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(
            stdout="===MEHO_FILE_UNREADABLE===\npermission_denied\n",
            stderr="bash: line 4: /var/lib/app/locked/state: Permission denied\n",
        )
        with pytest.raises(LinuxFileReadError) as raised:
            await connector.file_read(_TARGET, {"path": "/var/lib/app/locked/state"})
    message = str(raised.value)
    assert message.startswith("permission_denied: could not read '/var/lib/app/locked/state'.")
    assert message.endswith("bash: line 4: /var/lib/app/locked/state: Permission denied")


@pytest.mark.asyncio
async def test_file_read_reason_comes_from_the_host_check_not_the_error_text() -> None:
    """A long or translated error line does not change the reason the shell gave."""
    long_path = "/var/lib/app/" + "d" * 300 + "/state"
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(
            stdout="===MEHO_FILE_UNREADABLE===\npermission_denied\n",
            stderr=f"bash: Zeile 4: {long_path}: Keine Berechtigung\n",
        )
        with pytest.raises(LinuxFileReadError) as raised:
            await connector.file_read(_TARGET, {"path": long_path})
    assert str(raised.value).startswith("permission_denied: ")


@pytest.mark.asyncio
async def test_file_read_that_fails_after_the_open_is_an_error() -> None:
    """``head`` failed on the open file: the answer is an error with no partial content."""
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        opened = _opened("/var/lib/app/state", "partial-con", 4096)
        mock_cmd.return_value = _proc(
            stdout=opened.stdout,
            stderr="head: error reading 'standard input': Input/output error\n",
            exit_status=21,
        )
        with pytest.raises(LinuxFileReadError) as raised:
            await connector.file_read(_TARGET, {"path": "/var/lib/app/state"})
    assert str(raised.value) == (
        "read_failed: could not read '/var/lib/app/state'. The host could not read it. "
        "head: error reading 'standard input': Input/output error"
    )
    assert "partial-con" not in str(raised.value)


@pytest.mark.asyncio
async def test_file_read_error_cuts_the_host_line_short() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(
            stdout="===MEHO_FILE_UNREADABLE===\nread_failed\n",
            stderr="sh: 1: cannot open " + "x" * 500,
        )
        with pytest.raises(LinuxFileReadError) as raised:
            await connector.file_read(_TARGET, {"path": "/var/lib/app/state"})
    message = str(raised.value)
    assert message.startswith("read_failed: could not read '/var/lib/app/state'.")
    assert message.endswith("sh: 1: cannot open " + "x" * (200 - len("sh: 1: cannot open ")))


@pytest.mark.asyncio
async def test_file_read_of_a_folder_is_an_error() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        opened = _opened("/var/lib/app", "", 4096)
        mock_cmd.return_value = _proc(stdout=opened.stdout, exit_status=20)
        with pytest.raises(LinuxFileReadError) as raised:
            await connector.file_read(_TARGET, {"path": "/var/lib/app"})
    assert str(raised.value) == "not_a_file: could not read '/var/lib/app'. It is a folder."


@pytest.mark.asyncio
async def test_file_read_of_a_link_to_a_folder_outside_the_roots_is_refused() -> None:
    """The reported path is checked before the folder answer."""
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        opened = _opened("/root/.ssh", "", 4096)
        mock_cmd.return_value = _proc(stdout=opened.stdout, exit_status=20)
        with pytest.raises(PathConfinementError):
            await connector.file_read(_TARGET, {"path": "/var/lib/app/link"})


@pytest.mark.asyncio
async def test_log_tail_of_a_link_to_a_folder_outside_the_roots_is_refused() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _opened("/root/.ssh", "", 4096)
        with pytest.raises(PathConfinementError):
            await connector.log_tail(_TARGET, {"path": "/var/log/link"})
    assert "[ -d" not in _cmd_of(mock_cmd)


@pytest.mark.asyncio
async def test_file_read_of_an_empty_file_is_ok_with_empty_content() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _opened("/var/lib/app/state", "", 0)
        result = await connector.file_read(_TARGET, {"path": "/var/lib/app/state"})
    assert result == {
        "path": "/var/lib/app/state",
        "content": "",
        "truncated": False,
        "size_bytes": 0,
        "exists": True,
        "zero_length": False,
    }


@pytest.mark.asyncio
async def test_file_read_truncated_when_size_exceeds_cap() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _opened("/var/log/syslog", "first-chunk", 999999)
        result = await connector.file_read(_TARGET, {"path": "/var/log/syslog", "max_bytes": 10})
    assert result["truncated"] is True
    assert "head -c 10 <&3" in _cmd_of(mock_cmd)


@pytest.mark.asyncio
async def test_file_read_reads_a_symlink_whose_target_passes_the_check() -> None:
    # /etc/resolv.conf is often a symlink into /run; the host reports the opened file.
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _opened("/run/systemd/resolve/stub-resolv.conf", "nameserver\n", 10)
        result = await connector.file_read(_TARGET, {"path": "/etc/resolv.conf"})
    assert result["path"] == "/etc/resolv.conf"
    assert result["content"] == "nameserver\n"
    assert f"3<{shlex.quote('/etc/resolv.conf')}" in _cmd_of(mock_cmd)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "real_path",
    [
        "/root/.ssh/authorized_keys",
        "/home/user/notes.txt",
        "/proc/1/environ",
        "/etc/shadow",
        "/etc/ssh/ssh_host_ed25519_key",
        "/etc/ceph/ceph.client.admin.keyring",
        "/var/lib/app/credentials.json",
        "/etc/bind/keys/Kexample.com.+013+12345.private",
        "/etc/postfix/sasl_passwd",
        "/var/lib/cloud/instance/user-data.txt",
        "/etc/wpa_supplicant/wpa_supplicant.conf",
    ],
)
async def test_file_read_refuses_a_real_path_that_fails_the_check(real_path: str) -> None:
    # The typed path is allowed, but the host opened a symlink to real_path.
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _opened(real_path, "file-body\n", 10)
        with pytest.raises(PathConfinementError):
            await connector.file_read(_TARGET, {"path": "/var/lib/app/link"})
    assert mock_cmd.await_count == 1


@pytest.mark.asyncio
async def test_file_read_checks_the_file_it_opened_not_the_typed_path() -> None:
    """The typed path passes the check, but the file behind it was swapped.

    Models a path that was changed into a symlink to a refused file right
    before the host opened it. The command opens the file once, reports
    the file it opened and reads from that same open file, so there is no
    second lookup a later change could redirect. The reported path fails
    the check, and the content the host already sent never leaves the
    handler.
    """
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _opened("/etc/shadow", "hash-body\n", 10)
        with pytest.raises(PathConfinementError):
            await connector.file_read(_TARGET, {"path": "/var/lib/app/current.log"})
    assert mock_cmd.await_count == 1
    cmd = _cmd_of(mock_cmd)
    assert "readlink /proc/self/fd/3" in cmd
    assert "head -c 65536 <&3" in cmd
    # The path is named only in the open and in the question to the host after a
    # failed open; the read of the open file never names it again.
    assert cmd.count(shlex.quote("/var/lib/app/current.log")) == 2


@pytest.mark.asyncio
async def test_file_read_refuses_a_real_path_with_line_breaks() -> None:
    """A reported path is decoded whole; one with line breaks in it is refused.

    The host prints the path of the opened file as one hex line, so a
    path that holds line breaks, a size line and the content marker stays
    one line. Decoded, it holds control characters and is refused; the
    content the host sent never leaves the handler.
    """
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _opened(_PATH_WITH_MARKER_LINES, "key-body\n", 9)
        with pytest.raises(PathConfinementError):
            await connector.file_read(_TARGET, {"path": "/var/lib/app/link"})
    assert mock_cmd.await_count == 1


@pytest.mark.asyncio
async def test_file_read_refuses_a_file_deleted_while_open() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _opened("/var/lib/app/state (deleted)", "body\n", 5)
        with pytest.raises(PathConfinementError):
            await connector.file_read(_TARGET, {"path": "/var/lib/app/state"})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer",
    [
        _proc(stdout="", exit_status=1),
        _proc(stdout=""),
        _proc(stdout="42\n===MEHO_CONTENT===\nbody\n"),
        _proc(stdout="\n42\n===MEHO_CONTENT===\nbody\n"),
        _proc(
            stdout=f"{_hex_path('/var/lib/a')}\n{_hex_path('/var/lib/b')}\n42\n===MEHO_CONTENT===\nbody\n"
        ),
        _proc(stdout=f"{_hex_path('/var/lib/a')}\n42\n===MEHO_CONTENT===\nbody\n", exit_status=1),
        _proc(stdout="/var/lib/a\n42\n===MEHO_CONTENT===\nbody\n"),
        _proc(stdout=f"{b'/var/lib/a'.hex()}\n42\n===MEHO_CONTENT===\nbody\n"),
        _proc(stdout=f"{_hex_path('')}\n42\n===MEHO_CONTENT===\nbody\n"),
        _proc(stdout=f"{_hex_path('/var/lib/a\tb')}\n42\n===MEHO_CONTENT===\nbody\n"),
        _proc(stdout=f"{_hex_path('/var/lib/a\x7fb')}\n42\n===MEHO_CONTENT===\nbody\n"),
        _proc(stdout=f"{b'/var/lib/\xff\n'.hex()}\n42\n===MEHO_CONTENT===\nbody\n"),
    ],
    ids=[
        "error-exit",
        "empty",
        "no-path",
        "empty-path",
        "two-paths",
        "path-with-error-exit",
        "path-not-hex",
        "path-without-newline",
        "path-only-newline",
        "path-with-tab",
        "path-with-delete-char",
        "path-not-utf8",
    ],
)
async def test_file_read_refuses_when_the_opened_file_is_unclear(answer: Any) -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = answer
        with pytest.raises(PathConfinementError):
            await connector.file_read(_TARGET, {"path": "/var/lib/app/file"})
    assert mock_cmd.await_count == 1


@pytest.mark.asyncio
async def test_file_read_rejects_traversal_before_ssh() -> None:
    connector = LinuxSshConnector()
    run_mock = AsyncMock()
    with patch.object(connector, "_run_command", run_mock), pytest.raises(PathConfinementError):
        await connector.file_read(_TARGET, {"path": "/etc/../../root/.ssh/id_rsa"})
    run_mock.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path",
    [
        "/tmp/evil",
        "/etc/shadow",
        "/etc/ssh/ssh_host_rsa_key",
        "/proc/self/environ",
        "/sys/kernel/debug/x",
        "/var/lib/rancher/rke2/server/token",
    ],
)
async def test_file_read_rejects_path_outside_allowlist(path: str) -> None:
    connector = LinuxSshConnector()
    run_mock = AsyncMock()
    with patch.object(connector, "_run_command", run_mock), pytest.raises(PathConfinementError):
        await connector.file_read(_TARGET, {"path": path})
    run_mock.assert_not_awaited()


# ---------------------------------------------------------------------------
# log.tail
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_log_tail_returns_rows_total_envelope() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _opened("/var/log/cloud-init.log", "line1\nline2\nline3\n", 18)
        result = await connector.log_tail(_TARGET, {"path": "/var/log/cloud-init.log", "lines": 3})
    assert result["rows"] == ["line1", "line2", "line3"]
    assert result["total"] == 3
    assert result["path"] == "/var/log/cloud-init.log"
    assert mock_cmd.await_count == 1
    cmd = _cmd_of(mock_cmd)
    assert cmd == build_log_tail_command("/var/log/cloud-init.log", 3)
    assert "tail -n 3 <&3" in cmd
    assert f"3<{shlex.quote('/var/log/cloud-init.log')}" in cmd


@pytest.mark.asyncio
async def test_log_tail_default_lines_and_confinement() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _opened("/var/log/syslog", "", 0)
        result = await connector.log_tail(_TARGET, {"path": "/var/log/syslog"})
    assert result == {"rows": [], "total": 0, "path": "/var/log/syslog"}
    assert "tail -n 200 <&3" in _cmd_of(mock_cmd)


@pytest.mark.asyncio
async def test_log_tail_missing_file_gives_no_rows() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout="===MEHO_FILE_MISSING===\n")
        result = await connector.log_tail(_TARGET, {"path": "/var/log/none.log"})
    assert result == {"rows": [], "total": 0, "path": "/var/log/none.log"}
    assert mock_cmd.await_count == 1


@pytest.mark.asyncio
async def test_log_tail_refuses_a_real_path_outside_the_roots() -> None:
    # The host opened a symlink to a file outside the roots; its rows are never returned.
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _opened("/root/.bash_history", "history line\n", 13)
        with pytest.raises(PathConfinementError):
            await connector.log_tail(_TARGET, {"path": "/var/log/link.log"})
    assert mock_cmd.await_count == 1


@pytest.mark.asyncio
async def test_log_tail_refuses_a_real_path_with_line_breaks() -> None:
    # The host opened a symlink whose target holds line breaks and the content marker.
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _opened(_PATH_WITH_MARKER_LINES, "key line\n", 9)
        with pytest.raises(PathConfinementError):
            await connector.log_tail(_TARGET, {"path": "/var/log/link.log"})
    assert mock_cmd.await_count == 1


# Built from parts, so no line of this file holds a whole key line.
_KEY_END_ROW = "-----END RSA " + "PRIVATE " + "KEY-----"


@pytest.mark.asyncio
async def test_log_tail_hides_a_key_whose_begin_line_is_before_the_tail() -> None:
    # ``tail -n`` starts inside a key: its body rows and END row are hidden, later rows stay.
    rows = ["made-up-key-body-row-one", "made-up-key-body-row-two", _KEY_END_ROW, "after", "done"]
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _opened("/var/log/app.log", "\n".join(rows) + "\n", 99)
        result = await connector.log_tail(_TARGET, {"path": "/var/log/app.log", "lines": 5})
    redacted = apply_connector_boundary_redaction(
        result, connector_id="linux", tenant=None, op="linux.log.tail"
    ).redacted
    hidden = "[REDACTED:pem_private_key_tail]"
    assert redacted == {
        "rows": [hidden, hidden, hidden, "after", "done"],
        "total": 5,
        "path": "/var/log/app.log",
    }


def test_parse_read_output_decodes_a_hex_path_whole() -> None:
    stdout = f"{_hex_path('/var/log/a b.log')}\n7\n===MEHO_CONTENT===\nline\n"
    output = parse_read_output(stdout, "/var/log/link.log")
    assert output == ReadOutput(
        exists=True, real_path="/var/log/a b.log", size_bytes=7, content="line\n"
    )


def test_parse_read_output_refuses_a_path_with_line_breaks() -> None:
    # Hex keeps the path on one line, so the marker inside it is not the real one.
    stdout = f"{_hex_path(_PATH_WITH_MARKER_LINES)}\n9\n===MEHO_CONTENT===\nkey line\n"
    with pytest.raises(PathConfinementError):
        parse_read_output(stdout, "/var/log/link.log")


@pytest.mark.asyncio
async def test_log_tail_rejects_path_outside_allowlist() -> None:
    connector = LinuxSshConnector()
    run_mock = AsyncMock()
    with patch.object(connector, "_run_command", run_mock), pytest.raises(PathConfinementError):
        await connector.log_tail(_TARGET, {"path": "/home/user/secrets"})
    run_mock.assert_not_awaited()


# ---------------------------------------------------------------------------
# service.status
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_service_status_parses_active_enabled_substate() -> None:
    connector = LinuxSshConnector()
    stdout = "active=active\nenabled=enabled\nsub=running\n"
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout=stdout, exit_status=0)
        result = await connector.service_status(_TARGET, {"unit": "sshd.service"})
    assert result == {
        "unit": "sshd.service",
        "active": "active",
        "enabled": "enabled",
        "sub_state": "running",
    }
    cmd = _cmd_of(mock_cmd)
    assert "systemctl is-active" in cmd
    assert shlex.quote("sshd.service") in cmd


@pytest.mark.asyncio
async def test_service_status_inactive_unit_reports_verdicts() -> None:
    connector = LinuxSshConnector()
    stdout = "active=inactive\nenabled=disabled\nsub=dead\n"
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout=stdout, exit_status=0)
        result = await connector.service_status(_TARGET, {"unit": "nginx"})
    assert result["active"] == "inactive"
    assert result["enabled"] == "disabled"


@pytest.mark.asyncio
async def test_service_status_raises_when_systemctl_absent() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout="", exit_status=127)
        with pytest.raises(LinuxServiceStatusProbeError):
            await connector.service_status(_TARGET, {"unit": "nginx"})


def test_validate_unit_name_rejects_shell_metacharacters() -> None:
    with pytest.raises(ValueError):
        validate_unit_name("nginx; reboot")
    with pytest.raises(ValueError):
        validate_unit_name("$(id)")
    assert validate_unit_name("getty@tty1.service") == "getty@tty1.service"


# ---------------------------------------------------------------------------
# sysctl.read
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sysctl_read_returns_key_value() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout="1\n", exit_status=0)
        result = await connector.sysctl_read(_TARGET, {"key": "net.ipv4.ip_forward"})
    assert result == {"key": "net.ipv4.ip_forward", "value": "1"}
    cmd = _cmd_of(mock_cmd)
    assert "sysctl -n" in cmd
    assert shlex.quote("net.ipv4.ip_forward") in cmd


@pytest.mark.asyncio
async def test_sysctl_read_unknown_key_returns_null_value() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(
            stdout="",
            stderr="sysctl: cannot stat /proc/sys/net/ipv4/does_not_exist: "
            "No such file or directory\n",
            exit_status=255,
        )
        result = await connector.sysctl_read(_TARGET, {"key": "net.ipv4.does_not_exist"})
    assert result == {"key": "net.ipv4.does_not_exist", "value": None}


@pytest.mark.asyncio
async def test_sysctl_read_busybox_unknown_key_returns_null_value() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(
            stderr="sysctl: error: 'net.ipv4.nope' is an unknown key\n", exit_status=1
        )
        result = await connector.sysctl_read(_TARGET, {"key": "net.ipv4.nope"})
    assert result == {"key": "net.ipv4.nope", "value": None}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stderr", "exit_status"),
    [
        ("", 1),
        ("", 255),
        ("sh: 1: sysctl: not found\n", 127),
        ("sysctl: permission denied on key 'kernel.secret-planted-value'\n", 255),
        ("sysctl: reading key \"net.ipv6.conf.all.stable_secret\": Input/output error\n", 255),
    ],
)
async def test_sysctl_read_raises_when_sysctl_fails_for_another_reason(
    stderr: str, exit_status: int
) -> None:
    # Only an unknown key is a "no value" answer; any other failure is not read.
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout="", stderr=stderr, exit_status=exit_status)
        with pytest.raises(LinuxSysctlProbeError) as info:
            await connector.sysctl_read(_TARGET, {"key": "kernel.hostname"})
    assert "secret-planted-value" not in str(info.value)
    assert str(exit_status) in str(info.value)


def test_sysctl_read_command_keeps_the_error_text_in_english() -> None:
    cmd = build_sysctl_read_command("net.ipv4.ip_forward")
    assert cmd == "LC_ALL=C sysctl -n net.ipv4.ip_forward"


def test_validate_sysctl_key_rejects_shell_metacharacters() -> None:
    with pytest.raises(ValueError):
        validate_sysctl_key("net.ipv4.ip_forward; cat /etc/shadow")
    assert validate_sysctl_key("net/ipv4/ip_forward") == "net/ipv4/ip_forward"


@pytest.mark.parametrize(
    "key",
    [
        "kernel/../../../etc/shadow",
        "../etc/passwd",
        "/etc/passwd",
        "net/./ipv4/ip_forward",
        "net//ipv4",
        "net..ipv4",
        "net.ipv4.",
        ".net.ipv4",
        "kernel/..",
        "",
        "net.ipv4.ip_forward\n",
    ],
)
def test_validate_sysctl_key_refuses_a_key_that_leaves_proc_sys(key: str) -> None:
    # procps 3.3 opens /proc/sys/<key> as written, so '..' would reach any file.
    with pytest.raises(ValueError):
        validate_sysctl_key(key)


@pytest.mark.parametrize(
    "key", ["net.ipv4.conf.br-lan.forwarding", "net/ipv4/conf/eth0.1/rp_filter", "vm.swappiness"]
)
def test_validate_sysctl_key_keeps_real_keys(key: str) -> None:
    assert validate_sysctl_key(key) == key


@pytest.mark.asyncio
async def test_sysctl_read_sends_nothing_for_a_dotdot_key() -> None:
    connector = LinuxSshConnector()
    with (
        patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd,
        pytest.raises(ValueError),
    ):
        await connector.sysctl_read(_TARGET, {"key": "kernel/../../../etc/shadow"})
    mock_cmd.assert_not_called()


@pytest.mark.asyncio
async def test_sysctl_read_without_an_exit_code_raises() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout="1\n", exit_status=None)
        with pytest.raises(LinuxSysctlProbeError, match="no exit code"):
            await connector.sysctl_read(_TARGET, {"key": "net.ipv4.ip_forward"})


@pytest.mark.asyncio
@pytest.mark.parametrize("exit_status", [1, 137, 255, None])
async def test_service_status_raises_when_the_probe_did_not_finish(
    exit_status: int | None,
) -> None:
    # The probe ends with printf, so a finished probe exits 0 for every state.
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout="active=active\n", exit_status=exit_status)
        with pytest.raises(LinuxServiceStatusProbeError, match="could not be read"):
            await connector.service_status(_TARGET, {"unit": "nginx"})


@pytest.mark.parametrize("unit", ["--help", "--version", "-.mount"])
def test_service_status_command_puts_the_unit_after_double_dash(unit: str) -> None:
    # 'systemctl is-active --help' exits 0; '-.mount' is the real root mount unit.
    cmd = build_service_status_command(validate_unit_name(unit))
    quoted = shlex.quote(unit)
    assert f"is-active -- {quoted} " in cmd
    assert f"is-enabled -- {quoted} " in cmd
    assert f"--value -- {quoted} " in cmd


# ---------------------------------------------------------------------------
# dns.lookup
# ---------------------------------------------------------------------------

_GETENT_TWO_ADDRESSES = (
    "140.82.121.4    STREAM registry.example.com\n"
    "140.82.121.4    DGRAM  \n"
    "140.82.121.4    RAW    \n"
    "2001:db8::4     STREAM registry.example.com\n"
    "2001:db8::4     DGRAM  \n"
    "2001:db8::4     RAW    \n"
)


@pytest.mark.parametrize(
    "name",
    ["registry.example.com", "localhost", "node-01.internal.", "a", "10.0.0.1"],
)
def test_build_dns_lookup_command_is_exactly_getent_ahosts_quoted(name: str) -> None:
    """AC: a valid name builds exactly ``getent ahosts '<name>'``."""
    assert build_dns_lookup_command(name) == f"getent ahosts '{name}'"


@pytest.mark.parametrize(
    "bad",
    [
        "a b",
        "example.com; reboot",
        "$(id)",
        "`id`",
        "example.com|cat",
        "example.com>x",
        "-h",
        "-example.com",
        ".example.com",
        "exa'mple.com",
        "",
        "a" * 254,
        None,
        42,
    ],
)
def test_validate_host_name_refuses_bad_names_before_any_command(bad: Any) -> None:
    """AC: spaces, ; $ ` | > and a leading '-' are refused before a command is built."""
    with pytest.raises(ValueError):
        validate_host_name(bad)
    with pytest.raises(ValueError):
        build_dns_lookup_command(bad)


def test_validate_host_name_accepts_the_253_character_limit() -> None:
    label = "a" * 63
    name = ".".join([label, label, label, "a" * 61])
    assert len(name) == 253
    assert validate_host_name(name) == name


def test_parse_dns_lookup_output_collects_unique_addresses_in_order() -> None:
    """AC: the parser turns getent output into ``addresses``."""
    result = parse_dns_lookup_output("registry.example.com", _GETENT_TWO_ADDRESSES, 0)
    assert result == {
        "name": "registry.example.com",
        "found": True,
        "addresses": ["140.82.121.4", "2001:db8::4"],
        "exit_code": 0,
    }


def test_parse_dns_lookup_output_not_found_is_a_verdict_not_an_error() -> None:
    """AC: exit code 2 (not found) gives ``found: false``."""
    assert parse_dns_lookup_output("nope.example.com", "", 2) == {
        "name": "nope.example.com",
        "found": False,
        "addresses": [],
        "exit_code": 2,
    }


def test_parse_dns_lookup_output_empty_success_is_not_found() -> None:
    result = parse_dns_lookup_output("x.example.com", "", 0)
    assert result["found"] is False
    assert result["addresses"] == []


@pytest.mark.parametrize("exit_status", [1, 3, 127, None])
def test_parse_dns_lookup_output_other_failures_raise(exit_status: int | None) -> None:
    with pytest.raises(LinuxDnsLookupProbeError):
        parse_dns_lookup_output("x.example.com", "", exit_status)


@pytest.mark.asyncio
async def test_dns_lookup_runs_fixed_command_with_timeout() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout=_GETENT_TWO_ADDRESSES, exit_status=0)
        result = await connector.dns_lookup(_TARGET, {"name": "registry.example.com"})
    assert result["found"] is True
    assert result["addresses"] == ["140.82.121.4", "2001:db8::4"]
    assert _cmd_of(mock_cmd) == "getent ahosts 'registry.example.com'"
    assert mock_cmd.await_args_list[0].kwargs["timeout"] == DNS_LOOKUP_TIMEOUT_S


@pytest.mark.asyncio
async def test_dns_lookup_not_found_returns_found_false() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout="", exit_status=2)
        result = await connector.dns_lookup(_TARGET, {"name": "nope.example.com"})
    assert result == {
        "name": "nope.example.com",
        "found": False,
        "addresses": [],
        "exit_code": 2,
    }


@pytest.mark.asyncio
async def test_dns_lookup_rejects_bad_name_before_ssh() -> None:
    connector = LinuxSshConnector()
    with (
        patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd,
        pytest.raises(ValueError),
    ):
        await connector.dns_lookup(_TARGET, {"name": "example.com; reboot"})
    mock_cmd.assert_not_awaited()


@pytest.mark.asyncio
async def test_dns_lookup_sensor_can_be_created_over_the_registered_op() -> None:
    """AC: a sensor (a scheduled MEHO check) can be created with ``linux.dns.lookup``.

    Registers the real op rows into the test database, then runs the
    sensor service's safe-only create guard against ``linux-ssh-1.x`` /
    ``linux.dns.lookup`` with a ``found`` must-be-true assertion.
    """
    import uuid

    from sqlalchemy import select

    from meho_backplane.checks.schemas import SensorCreate
    from meho_backplane.checks.service import SensorAdminService
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import Tenant

    tenant_id = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        existing = await session.execute(select(Tenant).where(Tenant.id == tenant_id))
        if existing.scalar_one_or_none() is None:
            session.add(Tenant(id=tenant_id, slug="tenant-a", name="Tenant A"))
            await session.commit()
    await LinuxSshConnector.register_operations()

    entry = await SensorAdminService().create(
        tenant_id=tenant_id,
        created_by_sub="op-admin",
        payload=SensorCreate(
            name="node-dns",
            connector_id="linux-ssh-1.x",
            op_id="linux.dns.lookup",
            params={"name": "registry.example.com"},
            assertion={
                "select": {"path": "$.found"},
                "compare": {"type": "bool", "expect": True},
            },
            cadence_kind="interval",
            interval_seconds=300,
        ),
    )
    assert entry.op_id == "linux.dns.lookup"
    assert entry.status.value == "active"


def test_dns_lookup_op_is_safe_read_without_approval() -> None:
    """AC: the operation is ``safe`` and needs no approval."""
    op = next(op for op in LINUX_OPS if op.op_id == "linux.dns.lookup")
    assert op.safety_level == "safe"
    assert op.requires_approval is False
    assert "read-only" in op.tags
    assert op.group_key == "network"
    assert op.parameter_schema["required"] == ["name"]
    assert op.parameter_schema["properties"]["name"]["maxLength"] == 253
    for key in ("when_to_call", "output_shape", "next_step"):
        assert op.llm_instructions[key].strip(), key


# ---------------------------------------------------------------------------
# firewall.show
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_firewall_show_nftables_backend() -> None:
    connector = LinuxSshConnector()
    stdout = "MEHO_BACKEND=nftables\ntable inet filter {\n  chain input { }\n}\n"
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout=stdout)
        result = await connector.firewall_show(_TARGET, {})
    assert result["backend"] == "nftables"
    assert result["total"] == 3
    assert result["rows"][0] == "table inet filter {"


@pytest.mark.asyncio
async def test_firewall_show_none_backend_empty_rows() -> None:
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout="MEHO_BACKEND=none\n")
        result = await connector.firewall_show(_TARGET, {})
    assert result == {"rows": [], "total": 0, "backend": "none"}


def test_parse_firewall_output_iptables() -> None:
    parsed = parse_firewall_output("MEHO_BACKEND=iptables\n*filter\n-A INPUT -j DROP\n")
    assert parsed["backend"] == "iptables"
    assert parsed["rows"] == ["*filter", "-A INPUT -j DROP"]


# ---------------------------------------------------------------------------
# mount.list
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_mount_list_returns_mount_and_export_rows() -> None:
    connector = LinuxSshConnector()
    stdout = (
        "MEHO_SECTION=mounts\n"
        "/dev/sda1 / ext4 rw,relatime\n"
        "tmpfs /run tmpfs rw,nosuid\n"
        "MEHO_SECTION=exports\n"
        "/srv/nfs 10.0.0.0/24(rw,sync)\n"
    )
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout=stdout)
        result = await connector.mount_list(_TARGET, {})
    kinds = [row["kind"] for row in result["rows"]]
    assert kinds == ["mount", "mount", "export"]
    assert result["total"] == 3
    assert result["rows"][0] == {
        "kind": "mount",
        "source": "/dev/sda1",
        "target": "/",
        "fstype": "ext4",
        "options": "rw,relatime",
    }
    assert result["rows"][2] == {
        "kind": "export",
        "path": "/srv/nfs",
        "clients": "10.0.0.0/24(rw,sync)",
    }


def test_parse_mount_line_handles_mount8_format() -> None:
    row = parse_mount_line("/dev/sda1 on / type ext4 (rw,relatime)")
    assert row == {
        "kind": "mount",
        "source": "/dev/sda1",
        "target": "/",
        "fstype": "ext4",
        "options": "rw,relatime",
    }


def test_parse_export_line_skips_showmount_header() -> None:
    assert parse_export_line("Export list for localhost:") is None
    assert parse_export_line("") is None
    assert parse_export_line("/srv/data *") == {
        "kind": "export",
        "path": "/srv/data",
        "clients": "*",
    }


def test_parse_mount_table_sections() -> None:
    rows = parse_mount_table(
        "MEHO_SECTION=mounts\n/dev/sda1 / ext4 rw\nMEHO_SECTION=exports\n/srv x(rw)\n"
    )
    assert [r["kind"] for r in rows] == ["mount", "export"]


# ---------------------------------------------------------------------------
# path confinement (unit)
# ---------------------------------------------------------------------------


def test_ensure_path_under_root_accepts_descendant_rejects_escape() -> None:
    assert ensure_path_under_root("/etc/os-release", "/etc") == "/etc/os-release"
    assert ensure_path_under_root("/etc/../etc/hosts", "/etc") == "/etc/hosts"
    with pytest.raises(PathConfinementError):
        ensure_path_under_root("/etc/../root/.ssh", "/etc")
    # Trailing-slash sentinel: /etc-evil is not under /etc.
    with pytest.raises(PathConfinementError):
        ensure_path_under_root("/etc-evil/x", "/etc")


def test_ensure_path_under_root_rejects_control_bytes() -> None:
    with pytest.raises(PathConfinementError):
        ensure_path_under_root("/etc/x\n/passwd", "/etc")


def test_confine_read_path_tries_every_root() -> None:
    assert confine_read_path("/var/log/syslog") == "/var/log/syslog"
    assert confine_read_path("/run/systemd/resolve/resolv.conf") == (
        "/run/systemd/resolve/resolv.conf"
    )
    with pytest.raises(PathConfinementError):
        confine_read_path("/home/user/x")
    # A relative path is ambiguous across roots → rejected.
    with pytest.raises(PathConfinementError):
        confine_read_path("os-release")


def test_confine_read_path_roots_are_the_documented_set() -> None:
    assert LINUX_READ_ROOTS == ("/etc", "/var/log", "/var/lib", "/run")


def test_confine_read_path_allows_only_named_proc_and_sys_files() -> None:
    assert confine_read_path("/proc/meminfo") == "/proc/meminfo"
    assert confine_read_path("/sys/class/dmi/id/product_uuid") == "/sys/class/dmi/id/product_uuid"
    # The real path of the dmi symlink is on the list too.
    assert confine_read_path("/sys/devices/virtual/dmi/id/product_uuid") == (
        "/sys/devices/virtual/dmi/id/product_uuid"
    )
    # The real path of /etc/os-release on most systemd hosts.
    assert confine_read_path("/usr/lib/os-release") == "/usr/lib/os-release"
    for path in ("/proc/1/cmdline", "/proc/self/environ", "/sys/kernel/x", "/etc/../proc/1/mem"):
        with pytest.raises(PathConfinementError):
            confine_read_path(path)
    with pytest.raises(PathConfinementError):
        confine_read_path("/proc/meminfo\n")


def test_confine_read_path_keeps_the_inventory_reads() -> None:
    # The host inventory reads these files with linux.file.read.
    from meho_backplane.connectors.inventory.source_hosts import LINUX_FILES

    for path in LINUX_FILES.values():
        assert confine_read_path(path) == path
        if path.startswith(("/proc/", "/sys/")):
            assert path in LINUX_READ_FILES


@pytest.mark.parametrize(
    "path",
    [
        "/etc/shadow",
        "/etc/gshadow-",
        "/etc/ssh/ssh_host_ecdsa_key",
        "/etc/ssl/private/server.pem",
        "/etc/kubernetes/admin.conf",
        "/etc/kubernetes/pki/ca.key",
        "/etc/rancher/rke2/rke2.yaml",
        "/var/lib/rancher/rke2/server/node-token",
        "/var/lib/rancher/k3s/server/tls/server-ca.key",
        "/var/lib/kubelet/pki/kubelet-client-current.pem",
        "/var/lib/kubelet/kubeconfig",
        "/var/lib/kubelet/pods/0a1b/volumes/kubernetes.io~secret/db/password",
        "/var/lib/kubelet/pods/0a1b/volumes/kubernetes.io~projected/kube-api-access-x/token",
        "/var/lib/etcd/member/snap/db",
        "/etc/wireguard/wg0.conf",
        "/etc/ipsec.secrets",
        "/etc/ipsec.d/private/host.pem",
        "/etc/sssd/sssd.conf",
        "/var/lib/sss/secrets/secrets.ldb",
        "/var/lib/docker/containers/0a1b/config.v2.json",
        "/var/lib/app/tls/server.key",
        "/var/lib/app/.ssh/id_ed25519",
        "/run/secrets/db-password",
    ],
)
def test_confine_read_path_refuses_key_and_password_files(path: str) -> None:
    with pytest.raises(PathConfinementError, match="keys, tokens or password hashes"):
        confine_read_path(path)


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("/var/lib/postgresql/.pgpass", id="pgpass"),
        pytest.param("/etc/ceph/ceph.client.admin.keyring", id="keyring-suffix"),
        pytest.param("/var/lib/ceph/osd/ceph-0/keyring", id="keyring-bare"),
        pytest.param("/etc/shadow.bak", id="shadow-backup"),
        pytest.param("/var/lib/backup/shadow~", id="shadow-backup-tilde"),
        pytest.param("/etc/gshadow.old", id="gshadow-backup"),
        pytest.param("/etc/app/secrets.yaml", id="secret-in-name"),
        pytest.param("/var/lib/app/db-credentials.json", id="credential-in-name"),
        pytest.param("/etc/app/secret/config.ini", id="secret-in-directory"),
        pytest.param("/etc/SHADOW.BAK", id="upper-case"),
        pytest.param("/var/lib/app/Credential_Store", id="mixed-case"),
        pytest.param(
            "/etc/NetworkManager/system-connections/office.nmconnection",
            id="networkmanager-standard-case",
        ),
        pytest.param(
            "/etc/networkmanager/system-connections/office.nmconnection",
            id="networkmanager-lower-case",
        ),
        pytest.param(
            "/etc/NETWORKMANAGER/System-Connections/Office.nmconnection",
            id="networkmanager-upper-case",
        ),
    ],
)
def test_confine_read_path_refuses_secret_files_by_name(path: str) -> None:
    with pytest.raises(PathConfinementError, match="keys, tokens or password hashes"):
        confine_read_path(path)


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("/etc/bind/keys/Kexample.com.+013+12345.private", id="dnssec-private-key"),
        pytest.param("/var/lib/bind/Kexample.com.+008+54321.private", id="dnssec-private-key-var"),
        pytest.param("/etc/postfix/sasl_passwd", id="postfix-sasl-passwd"),
        pytest.param("/etc/postfix/sasl_passwd.db", id="postfix-sasl-passwd-map"),
        pytest.param("/var/lib/cloud/instance/user-data.txt", id="cloud-init-user-data"),
        pytest.param("/var/lib/cloud/instances/i-1/user-data.txt.i", id="cloud-init-user-data-i"),
        pytest.param("/var/lib/cloud/seed/nocloud/user-data", id="cloud-init-seed-user-data"),
        pytest.param("/var/lib/cloud/instance/vendor-data.txt", id="cloud-init-vendor-data"),
        pytest.param("/var/lib/cloud/instance/cloud-config.txt", id="cloud-init-cloud-config"),
        pytest.param("/var/lib/cloud/instance/obj.pkl", id="cloud-init-obj-pkl"),
        pytest.param("/run/cloud-init/instance-data-sensitive.json", id="cloud-init-sensitive"),
        pytest.param("/etc/wpa_supplicant/wpa_supplicant.conf", id="wpa-supplicant"),
        pytest.param("/etc/wpa_supplicant.conf", id="wpa-supplicant-etc"),
        pytest.param("/etc/nginx/.htpasswd", id="htpasswd"),
        pytest.param("/var/lib/app/.netrc", id="netrc"),
    ],
)
def test_confine_read_path_refuses_more_secret_file_formats(path: str) -> None:
    with pytest.raises(PathConfinementError, match="keys, tokens or password hashes"):
        confine_read_path(path)


def test_confine_read_path_keeps_cloud_init_status_files() -> None:
    # The first-boot checks read these; they hold no secret.
    for path in (
        "/var/lib/cloud/instance/boot-finished",
        "/var/lib/cloud/data/status.json",
        "/var/lib/cloud/data/result.json",
        "/run/cloud-init/instance-data.json",
        "/var/log/cloud-init.log",
        "/etc/postfix/main.cf",
    ):
        assert confine_read_path(path) == path


@pytest.mark.parametrize("pattern", LINUX_READ_DENY)
def test_every_deny_pattern_still_matches_its_own_path(pattern: str) -> None:
    # A pattern with capital letters must not go dead when the path is lowered.
    sample = pattern.replace("*", "x")
    assert _is_denied(sample), f"deny pattern {pattern!r} matches nothing"
    assert _is_denied(sample.upper()), f"deny pattern {pattern!r} misses an upper-case path"


def test_confine_read_path_keeps_public_files_near_the_refused_ones() -> None:
    for path in (
        "/etc/passwd",
        "/etc/group",
        "/etc/ceph/ceph.conf",
        "/var/lib/postgresql/data/pg_hba.conf",
        "/var/log/secure",
        "/etc/security/limits.conf",
        "/etc/pam.d/common-password",
        "/etc/ssh/ssh_host_ed25519_key.pub",
        "/etc/ssh/sshd_config",
        "/etc/ssl/certs/ca-certificates.crt",
        "/var/lib/rancher/rke2/agent/logs/kubelet.log",
        "/var/log/pods/default_web-0_0a1b/web/0.log",
        "/var/lib/docker/containers/0a1b/0a1b-json.log",
    ):
        assert confine_read_path(path) == path


def test_build_file_read_command_opens_once_and_reads_the_open_file() -> None:
    confined = confine_read_path("/var/log/a b.log")
    cmd = build_file_read_command(confined, 100)
    quoted = shlex.quote(confined)
    # The path is used for the open and, when the open fails, to ask the host
    # why; nowhere else.
    assert cmd.count(quoted) == 2
    assert cmd.startswith("{ readlink /proc/self/fd/3")
    assert "if [ -d /proc/self/fd/3 ]; then exit 20; fi;" in cmd
    assert "head -c 100 <&3 || exit 21;" in cmd
    assert f'e="$(LC_ALL=C head -c 0 -- {quoted} 2>&1 >/dev/null)"' in cmd
    assert "*'No such file or directory'*) printf '%s\\n' ===MEHO_FILE_MISSING===" in cmd
    assert f"3<{quoted}" in cmd
    assert "readlink /proc/self/fd/3 | od -An -v -tx1 | tr -d ' \\n'; echo;" in cmd
    assert "stat -L -c %s /proc/self/fd/3" in cmd
    assert "head -c 100 <&3" in cmd
    assert "===MEHO_FILE_UNREADABLE===" in cmd


def test_build_file_read_command_quotes_metacharacter_path() -> None:
    # A path that is lexically under /var/log but carries shell metacharacters.
    confined = confine_read_path("/var/log/a b;rm -rf /.log")
    cmd = build_file_read_command(confined, 100)
    assert shlex.quote(confined) in cmd
    # The raw metacharacter run never appears unquoted.
    assert " b;rm -rf /.log" not in cmd.replace(shlex.quote(confined), "")


def test_build_log_tail_command_quotes_path() -> None:
    confined = confine_read_path("/var/log/a b.log")
    cmd = build_log_tail_command(confined, 50)
    assert shlex.quote(confined) in cmd
    assert "tail -n 50 <&3" in cmd


def test_build_service_status_command_quotes_unit() -> None:
    cmd = build_service_status_command("getty@tty1.service")
    assert shlex.quote("getty@tty1.service") in cmd


def test_build_sysctl_read_command_quotes_key() -> None:
    cmd = build_sysctl_read_command("net.ipv4.ip_forward")
    assert shlex.quote("net.ipv4.ip_forward") in cmd


# ---------------------------------------------------------------------------
# normalise_json_rows
# ---------------------------------------------------------------------------


def test_normalise_json_rows_envelope() -> None:
    assert normalise_json_rows(["a", "b"]) == {"rows": ["a", "b"], "total": 2}
    assert normalise_json_rows([]) == {"rows": [], "total": 0}


# ---------------------------------------------------------------------------
# LINUX_OPS registration shape
# ---------------------------------------------------------------------------


#: The read floor (about + seven read verbs). Every one is ``safe`` +
#: ``requires_approval=False`` + carries the ``read-only`` tag.
_READ_OP_IDS: frozenset[str] = frozenset(
    {
        "linux.about",
        "linux.file.read",
        "linux.log.tail",
        "linux.service.status",
        "linux.sysctl.read",
        "linux.dns.lookup",
        "linux.firewall.show",
        "linux.mount.list",
        "linux.journal.tail",
        "linux.logs.read",
        "linux.fs.usage",
        "linux.dir.list",
        "linux.tool.which",
        "linux.identity.show",
        "linux.user.password_status",
        "linux.packages.installed",
        "linux.packages.updates",
    }
)

#: ``linux.http.head`` takes an address the host connects to, so MEHO's address
#: facts make it dangerous + approval (tested in test_connectors_linux_diagnose.py).
_HTTP_HEAD_OP_ID = "linux.http.head"

#: The T2 governed write verbs.
_WRITE_OP_IDS: frozenset[str] = frozenset(
    {
        "linux.file.write",
        "linux.service.control",
        "linux.script.run",
        "linux.sysctl.write",
        "linux.firewall.load",
        "linux.firewall.confirm",
    }
)

#: The OS patching writes: the package upgrade (``destructive``, its facts say
#: it cannot be undone) and the reboot (``dangerous``). Tested in
#: test_connectors_linux_packages_write.py.
_PATCHING_OP_IDS: frozenset[str] = frozenset({"linux.packages.upgrade", "linux.power.reboot"})

_EXPECTED_OP_IDS: frozenset[str] = (
    _READ_OP_IDS | _WRITE_OP_IDS | _PATCHING_OP_IDS | {_HTTP_HEAD_OP_ID}
)


def test_linux_ops_count_matches_expected() -> None:
    # about + sixteen read verbs + http.head + six write verbs + two patching writes.
    assert len(LINUX_OPS) == len(_EXPECTED_OP_IDS)


def test_linux_ops_about_is_first() -> None:
    assert LINUX_OPS[0].op_id == "linux.about"


def test_linux_ops_covers_expected_op_ids() -> None:
    assert {op.op_id for op in LINUX_OPS} == _EXPECTED_OP_IDS


def test_linux_ops_all_namespaced() -> None:
    for op in LINUX_OPS:
        assert op.op_id.startswith("linux."), f"{op.op_id!r} lacks linux. prefix"


def test_linux_read_ops_all_safe_read_only_no_approval() -> None:
    """AC: every read-floor op is safe-tier, read-only, requires no approval."""
    by_id = {op.op_id: op for op in LINUX_OPS}
    for op_id in _READ_OP_IDS:
        op = by_id[op_id]
        assert op.safety_level == "safe", f"{op.op_id!r} is not safe-tier"
        assert op.requires_approval is False, f"{op.op_id!r} requires approval"
        assert "read-only" in op.tags, f"{op.op_id!r} missing read-only tag"


def test_linux_write_ops_carry_the_correct_tier() -> None:
    """AC: every write is dangerous and requires approval.

    No write op is registered ``destructive`` (so the destructive-tier
    blast-radius builder gate does not apply here), and none carries the
    ``read-only`` tag.
    """
    by_id = {op.op_id: op for op in LINUX_OPS}
    for op_id in _WRITE_OP_IDS:
        op = by_id[op_id]
        assert op.safety_level != "destructive", f"{op.op_id!r} must not be destructive"
        assert "read-only" not in op.tags, f"{op.op_id!r} must not be tagged read-only"

    assert by_id["linux.service.control"].safety_level == "dangerous"
    assert by_id["linux.service.control"].requires_approval is True
    assert by_id["linux.firewall.confirm"].safety_level == "dangerous"
    assert by_id["linux.firewall.confirm"].requires_approval is True

    for op_id in _WRITE_OP_IDS - {"linux.service.control", "linux.firewall.confirm"}:
        op = by_id[op_id]
        assert op.safety_level == "dangerous", f"{op.op_id!r} must be dangerous"
        assert op.requires_approval is True, f"{op.op_id!r} must require approval"


def test_linux_ops_parameter_schemas_closed() -> None:
    for op in LINUX_OPS:
        assert op.parameter_schema.get("additionalProperties") is False, op.op_id


def test_linux_parameterless_ops_declare_no_properties() -> None:
    by_id = {op.op_id: op for op in LINUX_OPS}
    for op_id in ("linux.about", "linux.firewall.show", "linux.mount.list"):
        assert by_id[op_id].parameter_schema.get("properties") == {}, op_id


def test_linux_path_ops_require_path() -> None:
    by_id = {op.op_id: op for op in LINUX_OPS}
    for op_id in ("linux.file.read", "linux.log.tail"):
        schema = by_id[op_id].parameter_schema
        assert schema.get("required") == ["path"], op_id


def test_linux_ops_have_ssh_transport_when_to_use() -> None:
    for op in LINUX_OPS:
        assert op.llm_instructions, f"{op.op_id!r} missing llm_instructions"
        when_to_use = op.llm_instructions.get("when_to_call") or op.llm_instructions.get(
            "when_to_use", ""
        )
        assert when_to_use.strip(), f"{op.op_id!r} empty when_to_use"
        assert "SSH" in when_to_use, f"{op.op_id!r} when_to_use lacks SSH transport note"


def test_linux_ops_handler_attrs_exist_on_connector() -> None:
    for op in LINUX_OPS:
        assert callable(getattr(LinuxSshConnector, op.handler_attr, None)), (
            f"{op.op_id!r}: LinuxSshConnector has no handler {op.handler_attr!r}"
        )


# ---------------------------------------------------------------------------
# secret-hygiene schema guard
# ---------------------------------------------------------------------------


def test_no_op_declares_a_secret_value_parameter() -> None:
    """AC: no op accepts a plaintext secret-value param (the sysctl 'key' is fine)."""
    secret_fields = {
        "password",
        "passwd",
        "secret",
        "credential",
        "token",
        "ssh_private_key",
        "private_key",
        "api_key",
    }
    for op in LINUX_OPS:
        props = op.parameter_schema.get("properties", {})
        leaked = secret_fields & {key.lower() for key in props}
        assert not leaked, (op.op_id, sorted(leaked))


# ---------------------------------------------------------------------------
# group coverage + fail-closed registration
# ---------------------------------------------------------------------------


def test_every_declared_group_has_a_curated_when_to_use() -> None:
    declared = {op.group_key for op in LINUX_OPS if op.group_key is not None}
    assert declared == {
        "system",
        "file",
        "log",
        "logs",
        "service",
        "firewall",
        "storage",
        "exec",
        "network",
        "packages",
        "power",
    }
    for key in declared:
        blurb = LINUX_WHEN_TO_USE_BY_GROUP.get(key)
        assert blurb and blurb.strip(), f"group {key!r} has no curated when_to_use"
        assert "Operations grouped under" not in blurb, key
        assert "SSH" in blurb, key


@pytest.mark.asyncio
async def test_register_operations_fails_closed_on_missing_group_blurb() -> None:
    """AC: registration raises ValueError if a declared group_key has no blurb."""
    incomplete = dict(LINUX_WHEN_TO_USE_BY_GROUP)
    del incomplete["storage"]
    with (
        patch(
            "meho_backplane.connectors.linux.connector.LINUX_WHEN_TO_USE_BY_GROUP",
            incomplete,
        ),
        patch(
            "meho_backplane.operations.typed_register.register_typed_operation",
            new_callable=AsyncMock,
        ),
        pytest.raises(ValueError, match="storage"),
    ):
        await LinuxSshConnector.register_operations()


# ---------------------------------------------------------------------------
# registry triple + wildcard
# ---------------------------------------------------------------------------


def test_linux_connector_registry_triple_and_wildcard() -> None:
    from meho_backplane.connectors.registry import all_connectors_v2

    registry = all_connectors_v2()
    assert registry.get(("linux", "1.x", "linux-ssh")) is LinuxSshConnector
    assert registry.get(("linux", "", "")) is LinuxSshConnector


def test_linux_connector_id_round_trips() -> None:
    """The separator-free product token round-trips through parse_connector_id."""
    from meho_backplane.operations._lookup import parse_connector_id

    product, version, impl_id = parse_connector_id("linux-ssh-1.x")
    assert product == "linux"
    assert impl_id == "linux-ssh"
    assert version == "1.x"


# ---------------------------------------------------------------------------
# transport -- subclass discipline
# ---------------------------------------------------------------------------


def test_linux_connector_subclasses_ssh_base_and_inherits_transport() -> None:
    assert issubclass(LinuxSshConnector, SshConnector)
    # The connector overrides only fingerprint/probe/execute (+about/handlers),
    # never the shared auth / transport / pool seams.
    for inherited in ("_auth_config", "_run_command", "_connect", "aclose"):
        assert getattr(LinuxSshConnector, inherited) is getattr(SshConnector, inherited), (
            f"{inherited} must not be overridden"
        )


# ---------------------------------------------------------------------------
# JSONFlux -- the {rows, total} envelope is a detected collection
# ---------------------------------------------------------------------------


def test_rows_total_envelope_is_a_detected_collection() -> None:
    payload = {"rows": ["a", "b", "c"], "total": 3}
    envelope_key, rows = _detect_collection(payload)
    assert envelope_key == "rows"
    assert rows == ["a", "b", "c"]


def test_rows_total_envelope_spills_over_threshold() -> None:
    reducer = JsonFluxReducer()
    big = {"rows": [f"line-{i}" for i in range(60)], "total": 60}
    small = {"rows": ["a", "b"], "total": 2}
    _, big_rows = _detect_collection(big)
    _, small_rows = _detect_collection(small)
    assert reducer._over_threshold(big_rows, big) is True
    assert reducer._over_threshold(small_rows, small) is False
