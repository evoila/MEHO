# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``linux`` store of ``secret.move``: write a secret to a file on a Linux host.

Three layers:

* the ref and the path checks (no SSH at all);
* the root script, run with the local ``bash`` (owner = the test user, a fake
  ``getent`` for the home directory), to see what it really does on disk;
* the adapter and a full ``secret.move`` with a fake SSH channel, to see that
  the value reaches no place but the SSH standard input.
"""

from __future__ import annotations

import base64
import getpass
import json
import logging
import os
import shlex
import shutil
import stat
import subprocess
import sys
import types
import uuid
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy import select

import meho_backplane.connectors.secret  # noqa: F401 -- registers the linux kind
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.linux import LinuxSshConnector
from meho_backplane.connectors.linux.secret_endpoint import (
    _OWNER_WRITE_SCRIPT,
    LinuxSecretRefError,
    LinuxSecretSinkEndpoint,
    LinuxSecretSinkError,
    build_home_lookup_script,
    build_linux_secret_endpoint,
    build_secret_sink_script,
    parse_linux_secret_ref,
)
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.connectors.secret.endpoints import (
    SECRET_ENDPOINT_REGISTRY,
    SecretMaterial,
    parse_secret_ref,
)
from meho_backplane.connectors.secret.move_preview import build_secret_move_preview
from meho_backplane.connectors.secret.ops import register_secret_broker_operations
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE
from meho_backplane.operations._preview import PreviewContext
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.reducer import PassThroughReducer
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from tests.conftest import MehoLogs

from ._vault_fakes import install_fake_client

_SENTINEL = "linux-sink-secret-DO-NOT-LEAK-zq81"  # gitleaks:allow -- synthetic
_SUDO_CANARY = "linux-sink-sudo-canary-qq42"  # gitleaks:allow -- synthetic
_TARGET_NAME = "seat-host"
_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-0000000000b1")
_OPERATOR = Operator(
    sub="linux-sink-test",
    name=None,
    email=None,
    raw_jwt="<linux-sink-raw-jwt>",
    tenant_id=_TENANT_ID,
    tenant_role=TenantRole.TENANT_ADMIN,
)
_STUB_TARGET = types.SimpleNamespace(
    name=_TARGET_NAME,
    product="linux",
    host="seat-host.test.invalid",
    port=22,
    secret_ref="tenants/x/ssh",
)

_NEEDS_LINUX = pytest.mark.skipif(
    sys.platform != "linux", reason="the sink script uses GNU realpath and install"
)


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    get_settings.cache_clear()
    reset_dispatcher_caches()
    yield
    get_settings.cache_clear()
    reset_dispatcher_caches()


# ---------------------------------------------------------------------------
# Ref and path checks (no SSH)
# ---------------------------------------------------------------------------


def test_linux_kind_is_registered() -> None:
    assert "linux" in SECRET_ENDPOINT_REGISTRY
    spec = parse_secret_ref("linux:seat-host/home/app/.config/key#app")
    assert isinstance(SECRET_ENDPOINT_REGISTRY[spec.kind](spec.ref), LinuxSecretSinkEndpoint)


@pytest.mark.parametrize(
    "ref",
    [
        "seat-host/home/app/.config/key#app",
        "seat-host//home/app/.config/key#app",
        "seat-host/home//app/./.config/key#app",
    ],
)
def test_ref_parses_with_one_or_two_slashes(ref: str) -> None:
    assert parse_linux_secret_ref(ref) == ("seat-host", "/home/app/.config/key", "app")


def test_ref_in_the_owner_home_passes_the_lexical_check() -> None:
    assert parse_linux_secret_ref("seat-host/home/agent/.config/meho/key#agent") == (
        "seat-host",
        "/home/agent/.config/meho/key",
        "agent",
    )
    # A home in another place passes too; the host then says where the home is.
    assert parse_linux_secret_ref("seat-host/data/app/key#app")[1] == "/data/app/key"


@pytest.mark.parametrize(
    "ref",
    [
        "seat-host/home/app/key",  # no owner
        "seat-host/home/app/key#",  # empty owner
        "seat-host/home/app/key#Bad Owner",  # bad owner
        "seat-host/home/app/key#a;b",  # shell character in owner
        "seat-host/home/root/key#root",  # owner root
        "seat-host#app",  # no path
        "seat-host/#app",  # empty path
        "/home/app/key#app",  # no target
        "seat-host/home/app/../../etc/key#app",  # traversal
        "seat-host/home/app/#app",  # a directory
        "seat-host/proc/sys/x#app",  # never a home
        "seat-host/boot/x#app",
        "seat-host/usr/bin/x#app",
        "seat-host/tmp/x#app",
        "seat-host/dev/x#app",
        "seat-host/home/app/a\\nb#app",  # backslash
        "seat-host/home/app/a\tb#app",  # tab
        "seat-host/home/app/a\x1bb#app",  # ESC
        "seat-host/home/app/a\u200fb#app",  # right-to-left mark
    ],
)
def test_bad_refs_are_refused_before_any_ssh(ref: str) -> None:
    with pytest.raises(LinuxSecretRefError):
        parse_linux_secret_ref(ref)
    with pytest.raises(LinuxSecretRefError):
        build_linux_secret_endpoint(ref)


@pytest.mark.parametrize(
    "path",
    [
        # SSH: the folder anywhere in the path, and key files in any folder.
        "/home/agent/.ssh/config",
        "/home/agent/.ssh/sub/key",
        "/home/agent/app/.ssh/key",
        "/home/agent/.ssh",
        "/home/agent/keys/authorized_keys",
        "/home/agent/authorized_keys2",
        # User services and programs started at login.
        "/home/agent/.config/systemd/user/meho.service",
        "/home/agent/.config/autostart/meho.desktop",
        # Shell start and end files.
        "/home/agent/.bashrc",
        "/home/agent/.bash_profile",
        "/home/agent/.bash_login",
        "/home/agent/.bash_logout",
        "/home/agent/.profile",
        "/home/agent/.zshrc",
        "/home/agent/.zshenv",
        "/home/agent/.zprofile",
        "/home/agent/.zlogin",
        "/home/agent/.zlogout",
        # Login settings, mail forwarding and remote login files.
        "/home/agent/.pam_environment",
        "/home/agent/.forward",
        "/home/agent/.rhosts",
        "/home/agent/.shosts",
        "/home/agent/.k5login",
        # More shell start and end files.
        "/home/agent/.bash_aliases",
        "/home/agent/.cshrc",
        "/home/agent/.tcshrc",
        "/home/agent/.login",
        "/home/agent/.logout",
        "/home/agent/.kshrc",
        "/home/agent/.mkshrc",
        # Desktop session start files.
        "/home/agent/.xprofile",
        "/home/agent/.xinitrc",
        "/home/agent/.xsession",
        "/home/agent/.xsessionrc",
        # Mail filters.
        "/home/agent/.procmailrc",
        "/home/agent/.mailfilter",
        "/home/agent/.qmail",
        # Folders a shell, the login or the desktop reads at start.
        "/home/agent/.config/fish/config.fish",
        "/home/agent/.config/environment.d/meho.conf",
        "/home/agent/.local/share/systemd/user/meho.service",
        "/home/agent/.config/plasma-workspace/env/meho.sh",
        # Files and folders that programs run or load at their start.
        "/home/agent/.gitconfig",
        "/home/agent/.config/git/config",
        "/home/agent/.vimrc",
        "/home/agent/.inputrc",
        "/home/agent/.tmux.conf",
        "/home/agent/.bash_completion",
        "/home/agent/.config/nvim/init.lua",
        "/home/agent/.local/bin/tool",
        "/home/agent/bin/tool",
        "/home/agent/.local/share/bash-completion/completions/x",
        "/home/agent/.oh-my-zsh/custom/x.zsh",
        "/home/agent/.local/lib/python3.12/site-packages/x.pth",
        "/home/agent/.local/lib/site-packages/x.pth",
        # Names are compared in lower case.
        "/home/agent/.GitConfig",
        "/home/agent/.BashRC",
        "/home/agent/.SSH/key",
        "/home/agent/.Config/Fish/config.fish",
        "/home/agent/.local/Share/SystemD/user/meho.service",
    ],
)
def test_places_the_system_runs_are_refused_before_any_ssh(path: str) -> None:
    with pytest.raises(LinuxSecretRefError, match="the system runs"):
        parse_linux_secret_ref(f"seat-host{path}#agent")


@pytest.mark.parametrize(
    "path",
    [
        "/home/agent/.config/meho/key",
        "/home/agent/bashrc",
        "/home/agent/.bashrc.bak",
        "/home/agent/.ssh-notes/key",
        "/home/agent/ssh/key",
        "/home/agent/.config/systemd-notes/key",
        "/home/agent/systemd/key",
        "/home/agent/.config/autostarted/key",
        "/home/agent/.config/fish-notes/key",
        "/home/agent/.local/share/meho/key",
        "/home/agent/.login-notes",
        "/home/agent/.qmail.bak",
        "/home/agent/.gitconfig.bak",
        "/home/agent/.config/git/ignore",
        "/home/agent/.config/nvim-notes/key",
        "/home/agent/.local/bin-notes/key",
        "/home/agent/binx/key",
        "/home/agent/.vimrc.bak",
        "/home/agent/.local/lib/python3.12/notes/key",
        "/home/agent/site-packages/key",
        "/home/agent/.local/share/bash-completion-notes/key",
        "/home/agent/.oh-my-zsh-notes/key",
        # Tools keep their own login here: a secret in these files is normal.
        "/home/agent/.netrc",
        "/home/agent/.kube/config",
        "/home/agent/.docker/config.json",
        "/home/agent/.npmrc",
    ],
)
def test_places_next_to_the_refused_ones_stay_allowed(path: str) -> None:
    assert parse_linux_secret_ref(f"seat-host{path}#agent")[1] == path


@pytest.mark.parametrize(
    "path",
    [
        "/etc/app/key",
        "/var/lib/app/key",
        "/run/app/key",
        "/opt/app/key",
        "/srv/app/key",
        "/usr/local/app/key",
        "/etc/ssh/sshd_config",
        "/etc/sudoers.d/meho",
    ],
)
def test_places_outside_a_home_are_refused_before_any_ssh(path: str) -> None:
    with pytest.raises(LinuxSecretRefError, match="outside the owner's home"):
        parse_linux_secret_ref(f"seat-host{path}#app")


def test_the_owner_root_is_refused_before_any_ssh() -> None:
    with pytest.raises(LinuxSecretRefError, match="'root'"):
        parse_linux_secret_ref("seat-host/home/root/.config/key#root")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "ref",
    [
        "seat-host/etc/../root/key#app",
        "seat-host/tmp/key#app",
        "seat-host/proc/x#app",
        "seat-host/etc/app/key#app",
        "seat-host/home/app/.ssh/key#app",
        "seat-host/home/app/key#root",
    ],
)
async def test_a_refused_path_opens_no_ssh_connection(ref: str) -> None:
    connect = AsyncMock()
    with (
        patch.object(LinuxSshConnector, "_connect", connect),
        pytest.raises(LinuxSecretRefError),
    ):
        endpoint = LinuxSecretSinkEndpoint(ref)
        await endpoint.write_secret(_OPERATOR, SecretMaterial(_SENTINEL))
    connect.assert_not_awaited()


@pytest.mark.asyncio
async def test_reading_a_linux_ref_fails_without_a_value() -> None:
    endpoint = LinuxSecretSinkEndpoint("seat-host/home/app/key#app")
    with pytest.raises(NotImplementedError) as excinfo:
        await endpoint.read_secret(_OPERATOR)
    assert "write-only" in str(excinfo.value)
    assert _SENTINEL not in str(excinfo.value)


# ---------------------------------------------------------------------------
# The root script, run locally
# ---------------------------------------------------------------------------


def _fake_tool(fake_bin: Path, name: str, body: str) -> None:
    tool = fake_bin / name
    tool.write_text("#!/bin/sh\n" + body)
    tool.chmod(0o755)


def _run_script(
    script: str,
    *,
    home: Path | None = None,
    owner_uid: str = "4242",
    realpath: str | None = None,
    awk: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run *script* with the local bash.

    A fake ``getent`` answers with *home*. A fake ``runuser`` writes its owner
    argument to ``runuser.log`` next to the home, then runs the command (the
    test user already is the owner). The test user plays root. A fake ``id``
    gives a known owner the user id *owner_uid* and fails for an unknown one.
    *realpath*, when set, is the body of a fake ``realpath``. *awk*, when set,
    is the body of a fake ``awk``, which stands for what ``/etc/login.defs``
    gives (nothing: the file has no such line).
    """
    env = dict(os.environ)
    if home is not None:
        fake_bin = home.parent / f"{home.name}-bin"
        fake_bin.mkdir(exist_ok=True)
        _fake_tool(fake_bin, "getent", f"echo 'x:x:1:1::{home}:/bin/sh'\n")
        _fake_tool(
            fake_bin, "runuser", f'echo "$2" >> "{fake_bin}/runuser.log"\nshift 3\nexec "$@"\n'
        )
        real_id = shutil.which("id")
        _fake_tool(
            fake_bin,
            "id",
            f'[ "$1" = -u ] && [ "$2" = -- ] && {{ {real_id} -u -- "$3" >/dev/null || exit 1; '
            f"echo {owner_uid}; exit 0; }}\n"
            f'exec {real_id} "$@"\n',
        )
        if realpath is not None:
            _fake_tool(fake_bin, "realpath", realpath)
        if awk is not None:
            _fake_tool(fake_bin, "awk", awk)
        env["PATH"] = f"{fake_bin}{os.pathsep}{env['PATH']}"
    return subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, check=False, env=env
    )


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@_NEEDS_LINUX
def test_script_writes_the_file_0600_with_a_0700_parent(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    target = home / ".config" / "meho" / "client-secret"
    owner = getpass.getuser()

    proc = _run_script(build_secret_sink_script(str(target), owner, _SENTINEL.encode()), home=home)

    assert proc.returncode == 0, proc.stderr
    assert "===MEHO_SINK_OK===" in proc.stdout
    assert target.read_bytes() == _SENTINEL.encode()
    assert _mode(target) == 0o600
    assert target.stat().st_uid == os.getuid()
    assert _mode(target.parent) == 0o700
    assert _mode(target.parent.parent) == 0o700
    assert [p.name for p in target.parent.iterdir()] == ["client-secret"]
    assert _SENTINEL not in proc.stdout + proc.stderr


@_NEEDS_LINUX
def test_script_run_twice_writes_the_same_value(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    target = home / "key"
    script = build_secret_sink_script(str(target), getpass.getuser(), b"first-value")
    assert _run_script(script, home=home).returncode == 0
    assert _run_script(script, home=home).returncode == 0
    assert target.read_bytes() == b"first-value"
    assert _mode(target) == 0o600


@_NEEDS_LINUX
def test_script_replaces_an_older_file_and_fixes_its_mode(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    target = home / "key"
    target.write_text("old")
    target.chmod(0o644)
    proc = _run_script(build_secret_sink_script(str(target), getpass.getuser(), b"new"), home=home)
    assert proc.returncode == 0, proc.stderr
    assert target.read_bytes() == b"new"
    assert _mode(target) == 0o600


@_NEEDS_LINUX
def test_script_refuses_a_place_outside_the_home(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    other = tmp_path / "elsewhere" / "key"
    proc = _run_script(build_secret_sink_script(str(other), getpass.getuser(), b"v"), home=home)
    assert proc.returncode == 6
    assert "===MEHO_SINK_ERR:place===" in proc.stderr
    assert not other.exists()
    assert not other.parent.exists()


@_NEEDS_LINUX
def test_script_refuses_a_link_out_of_the_home(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (home / "link").symlink_to(outside)
    owner = getpass.getuser()
    proc = _run_script(build_secret_sink_script(str(home / "link" / "key"), owner, b"v"), home=home)
    assert proc.returncode == 6
    assert "===MEHO_SINK_ERR:link===" in proc.stderr
    assert _runuser_log(home) == [owner]
    assert list(outside.iterdir()) == []


@_NEEDS_LINUX
def test_script_refuses_a_link_into_a_refused_folder(tmp_path: Path) -> None:
    # "services" passes the path check, but it leads to .config/systemd/user.
    home = tmp_path / "home" / "seat"
    units = home / ".config" / "systemd" / "user"
    units.mkdir(parents=True)
    (home / "services").symlink_to(units)
    target = home / "services" / "example.service"
    proc = _run_script(build_secret_sink_script(str(target), getpass.getuser(), b"v"), home=home)
    assert proc.returncode == 6
    assert "===MEHO_SINK_ERR:link===" in proc.stderr
    assert list(units.iterdir()) == []


@_NEEDS_LINUX
def test_script_refuses_a_link_deeper_in_the_path(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    (home / "a").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (home / "a" / "b").symlink_to(outside)
    proc = _run_script(
        build_secret_sink_script(str(home / "a" / "b" / "c" / "key"), getpass.getuser(), b"v"),
        home=home,
    )
    assert proc.returncode == 6
    assert "===MEHO_SINK_ERR:link===" in proc.stderr
    assert list(outside.iterdir()) == []


@_NEEDS_LINUX
def test_script_refuses_a_broken_link_in_the_path(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    missing = tmp_path / "missing"
    (home / "dir").symlink_to(missing)
    proc = _run_script(
        build_secret_sink_script(str(home / "dir" / "key"), getpass.getuser(), b"v"), home=home
    )
    assert proc.returncode == 6
    assert "===MEHO_SINK_ERR:link===" in proc.stderr
    assert not missing.exists()


@_NEEDS_LINUX
def test_script_writes_when_the_home_itself_is_a_link(tmp_path: Path) -> None:
    # The home as the host names it may be a link; only links below it stop.
    real = tmp_path / "data" / "seat"
    real.mkdir(parents=True)
    home = tmp_path / "home" / "seat"
    home.parent.mkdir()
    home.symlink_to(real)
    for path in (home / "a" / "key", real / "b" / "key"):
        proc = _run_script(build_secret_sink_script(str(path), getpass.getuser(), b"v"), home=home)
        assert proc.returncode == 0, proc.stderr
    assert (real / "a" / "key").read_bytes() == b"v"
    assert (real / "b" / "key").read_bytes() == b"v"


@_NEEDS_LINUX
def test_script_writes_inside_the_home_as_the_owner(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    owner = getpass.getuser()
    target = home / "a" / "key"
    proc = _run_script(build_secret_sink_script(str(target), owner, b"v"), home=home)
    assert proc.returncode == 0, proc.stderr
    log = home.parent / f"{home.name}-bin" / "runuser.log"
    assert log.read_text().split() == [owner]


def test_script_writes_only_as_the_owner() -> None:
    script = build_secret_sink_script("/home/seat/key", "seat", b"v")
    assert script.count("runuser -u") == 1
    # The caller's path is used as given: root resolves no link in it.
    assert 'meho-sink "$base" "$rel"' in script
    # Root makes no folder, no temp file, and hands nothing over.
    root_part = script.replace(shlex.quote(_OWNER_WRITE_SCRIPT), "")
    assert "chown" not in root_part
    assert "mkdir" not in root_part
    assert "mktemp" not in root_part


@_NEEDS_LINUX
def test_script_refuses_an_owner_with_user_id_0(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    target = home / "key"
    proc = _run_script(
        build_secret_sink_script(str(target), getpass.getuser(), b"v"), home=home, owner_uid="0"
    )
    assert proc.returncode == 5
    assert "===MEHO_SINK_ERR:root-owner===" in proc.stderr
    assert not target.exists()
    assert _runuser_log(home) == []


@_NEEDS_LINUX
def test_home_lookup_refuses_an_owner_with_user_id_0(tmp_path: Path) -> None:
    home = tmp_path / "data" / "seat"
    home.mkdir(parents=True)
    proc = _run_script(build_home_lookup_script(getpass.getuser()), home=home, owner_uid="0")
    assert proc.returncode == 5
    assert "===MEHO_SINK_ERR:root-owner===" in proc.stderr
    assert "MEHO_SINK_HOME" not in proc.stdout


@_NEEDS_LINUX
def test_script_refuses_a_system_user_as_owner(tmp_path: Path) -> None:
    home = tmp_path / "var" / "www"
    home.mkdir(parents=True)
    target = home / "key"
    proc = _run_script(
        build_secret_sink_script(str(target), getpass.getuser(), b"v"), home=home, owner_uid="33"
    )
    assert proc.returncode == 5
    assert "===MEHO_SINK_ERR:system-owner===" in proc.stderr
    assert not target.exists()
    assert _runuser_log(home) == []


@_NEEDS_LINUX
def test_home_lookup_refuses_a_system_user_as_owner(tmp_path: Path) -> None:
    home = tmp_path / "var" / "www"
    home.mkdir(parents=True)
    proc = _run_script(build_home_lookup_script(getpass.getuser()), home=home, owner_uid="33")
    assert proc.returncode == 5
    assert "===MEHO_SINK_ERR:system-owner===" in proc.stderr
    assert "MEHO_SINK_HOME" not in proc.stdout


@_NEEDS_LINUX
def test_scripts_refuse_an_owner_above_the_normal_user_range(tmp_path: Path) -> None:
    home = tmp_path / "home" / "nobody"
    home.mkdir(parents=True)
    target = home / "key"
    proc = _run_script(
        build_secret_sink_script(str(target), getpass.getuser(), b"v"), home=home, owner_uid="65534"
    )
    assert proc.returncode == 5
    assert "===MEHO_SINK_ERR:system-owner===" in proc.stderr
    assert not target.exists()
    assert _runuser_log(home) == []
    proc = _run_script(build_home_lookup_script(getpass.getuser()), home=home, owner_uid="65534")
    assert proc.returncode == 5
    assert "===MEHO_SINK_ERR:system-owner===" in proc.stderr
    assert "MEHO_SINK_HOME" not in proc.stdout


@_NEEDS_LINUX
def test_script_still_writes_for_the_last_normal_user_id(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    target = home / "key"
    proc = _run_script(
        build_secret_sink_script(str(target), getpass.getuser(), b"v"), home=home, owner_uid="60000"
    )
    assert proc.returncode == 0, proc.stderr


@_NEEDS_LINUX
def test_script_refuses_the_first_id_above_the_default_range(tmp_path: Path) -> None:
    home = tmp_path / "home" / "dirsvc"
    home.mkdir(parents=True)
    target = home / "key"
    # The fake awk prints nothing: the host file has no UID_MAX line.
    script = build_secret_sink_script(str(target), getpass.getuser(), b"v")
    proc = _run_script(script, home=home, owner_uid="60001", awk="exit 0\n")
    assert proc.returncode == 5
    assert "===MEHO_SINK_ERR:system-owner===" in proc.stderr
    assert not target.exists()
    assert _runuser_log(home) == []


@_NEEDS_LINUX
def test_script_uses_the_default_when_the_host_file_has_no_uid_max(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    target = home / "key"
    script = build_secret_sink_script(str(target), getpass.getuser(), b"v")
    proc = _run_script(script, home=home, owner_uid="60000", awk="exit 0\n")
    assert proc.returncode == 0, proc.stderr


@_NEEDS_LINUX
def test_script_allows_an_id_above_the_default_when_the_host_raises_uid_max(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home" / "dirsvc"
    home.mkdir(parents=True)
    target = home / "key"
    script = build_secret_sink_script(str(target), getpass.getuser(), b"v")
    awk = 'case "$*" in *UID_MAX*) echo 70000;; esac\n'
    proc = _run_script(script, home=home, owner_uid="60001", awk=awk)
    assert proc.returncode == 0, proc.stderr


@_NEEDS_LINUX
def test_script_refuses_a_home_that_does_not_exist(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.parent.mkdir()
    proc = _run_script(
        build_secret_sink_script(str(home / "a" / "key"), getpass.getuser(), b"v"), home=home
    )
    assert proc.returncode == 8
    assert "===MEHO_SINK_ERR:no-home===" in proc.stderr
    assert "link" not in proc.stderr
    assert not home.exists()


@_NEEDS_LINUX
def test_home_lookup_refuses_a_home_that_does_not_exist(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.parent.mkdir()
    proc = _run_script(build_home_lookup_script(getpass.getuser()), home=home)
    assert proc.returncode == 8
    assert "===MEHO_SINK_ERR:no-home===" in proc.stderr
    assert "MEHO_SINK_HOME" not in proc.stdout


@_NEEDS_LINUX
def test_script_does_not_follow_a_link_in_the_final_name(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    victim = tmp_path / "victim"
    victim.write_text("keep")
    (home / "key").symlink_to(victim)
    proc = _run_script(
        build_secret_sink_script(str(home / "key"), getpass.getuser(), b"v"), home=home
    )
    assert victim.read_text() == "keep"
    assert proc.returncode in (0, 6)


@_NEEDS_LINUX
def test_script_refuses_an_unknown_owner(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    proc = _run_script(
        build_secret_sink_script(str(home / "key"), "no-such-user-zq", b"v"), home=home
    )
    assert proc.returncode == 5
    assert "===MEHO_SINK_ERR:owner===" in proc.stderr
    assert not (home / "key").exists()


def _runuser_log(home: Path) -> list[str]:
    log = home.parent / f"{home.name}-bin" / "runuser.log"
    return log.read_text().split() if log.exists() else []


@_NEEDS_LINUX
@pytest.mark.skipif(os.getuid() == 0, reason="a root test user can write anywhere")
def test_a_link_from_the_home_into_a_root_only_folder_writes_nothing_as_root(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    secret = tmp_path / "root-only"
    secret.mkdir(mode=0o500)
    (home / "link").symlink_to(secret)
    owner = getpass.getuser()
    script = build_secret_sink_script(str(home / "link" / "key"), owner, b"v")
    proc = _run_script(script, home=home)
    # Only the owner step ran. It refused the link, so nothing was written.
    assert proc.returncode == 6
    assert _runuser_log(home) == [owner]
    assert list(secret.iterdir()) == []
    secret.chmod(0o700)


#: A ``realpath`` that does not work on the host.
_BROKEN_REALPATH = "exit 1\n"
#: A ``realpath`` that works for ``/`` but prints nothing for any other path.
_EMPTY_REALPATH = '[ "$3" = / ] && { echo /; exit 0; }\nexit 0\n'


@_NEEDS_LINUX
def test_script_stops_when_realpath_does_not_work(tmp_path: Path) -> None:
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    target = home / "key"
    proc = _run_script(
        build_secret_sink_script(str(target), getpass.getuser(), b"v"),
        home=home,
        realpath=_BROKEN_REALPATH,
    )
    assert proc.returncode == 7
    assert "===MEHO_SINK_ERR:realpath===" in proc.stderr
    assert not target.exists()
    assert _runuser_log(home) == []


@_NEEDS_LINUX
def test_an_empty_real_home_does_not_match_every_path(tmp_path: Path) -> None:
    # With an empty real home, the pattern "$realhome"/* would be "/*".
    home = tmp_path / "home" / "seat"
    home.mkdir(parents=True)
    target = tmp_path / "other" / "key"
    proc = _run_script(
        build_secret_sink_script(str(target), getpass.getuser(), b"v"),
        home=home,
        realpath=_EMPTY_REALPATH,
    )
    assert proc.returncode == 6
    assert "===MEHO_SINK_ERR:place===" in proc.stderr
    assert not target.exists()
    assert _runuser_log(home) == []


@_NEEDS_LINUX
def test_home_lookup_stops_when_realpath_does_not_work(tmp_path: Path) -> None:
    home = tmp_path / "data" / "seat"
    home.mkdir(parents=True)
    proc = _run_script(
        build_home_lookup_script(getpass.getuser()), home=home, realpath=_BROKEN_REALPATH
    )
    assert proc.returncode == 7
    assert "===MEHO_SINK_ERR:realpath===" in proc.stderr
    assert "MEHO_SINK_HOME" not in proc.stdout


@_NEEDS_LINUX
def test_home_lookup_prints_the_home_from_the_host(tmp_path: Path) -> None:
    home = tmp_path / "data" / "seat"
    home.mkdir(parents=True)
    proc = _run_script(build_home_lookup_script(getpass.getuser()), home=home)
    assert proc.returncode == 0, proc.stderr
    assert f"===MEHO_SINK_HOME:{home}===" in proc.stdout.splitlines()


def test_script_carries_the_value_as_base64_only() -> None:
    script = build_secret_sink_script("/home/app/key", "app", _SENTINEL.encode())
    assert _SENTINEL not in script
    assert base64.b64encode(_SENTINEL.encode()).decode() in script


# ---------------------------------------------------------------------------
# The adapter with a fake SSH channel
# ---------------------------------------------------------------------------


class _Wire:
    """What the fake SSH channel saw."""

    def __init__(
        self, stdout: str, stderr: str = "", exit_status: int = 0, home: str = "/home/seat"
    ) -> None:
        self.commands: list[str] = []
        self.stdin: list[str | None] = []
        self._proc = MagicMock(stdout=stdout, stderr=stderr, exit_status=exit_status)
        self._home = MagicMock(
            stdout=f"===MEHO_SINK_HOME:{home}===\n===MEHO_SINK_HOME:{home}===\n",
            stderr="",
            exit_status=0,
        )

    async def run_capped(self, conn: Any, cmd: str, **kwargs: Any) -> Any:
        self.commands.append(cmd)
        self.stdin.append(kwargs.get("stdin"))
        if "MEHO_SINK_HOME" in (kwargs.get("stdin") or ""):
            return self._home
        return self._proc


def _patch_wire(wire: _Wire) -> Any:
    connector = LinuxSshConnector()
    connector._connect = AsyncMock(return_value=object())  # type: ignore[method-assign]
    connector._resolve_secret = AsyncMock(  # type: ignore[method-assign]
        return_value={"username": "ops", "sudo_password": _SUDO_CANARY}
    )
    stack = [
        patch("meho_backplane.connectors.linux._sudo.run_capped", wire.run_capped),
        patch(
            "meho_backplane.connectors.linux.secret_endpoint.get_or_create_connector_instance",
            return_value=connector,
        ),
        patch(
            "meho_backplane.connectors.linux.secret_endpoint.resolve_target",
            AsyncMock(return_value=_STUB_TARGET),
        ),
        patch("meho_backplane.connectors.linux.secret_endpoint.get_sessionmaker", MagicMock()),
    ]
    return stack


@pytest.mark.asyncio
async def test_write_secret_sends_the_value_only_on_stdin(
    caplog: pytest.LogCaptureFixture, meho_logs: MehoLogs
) -> None:
    wire = _Wire(stdout="===MEHO_SINK_OK===\n")
    endpoint = LinuxSecretSinkEndpoint(f"{_TARGET_NAME}/home/seat/.config/key#seat")
    with caplog.at_level(logging.DEBUG):
        p1, p2, p3, p4 = _patch_wire(wire)
        with p1, p2, p3, p4:
            await endpoint.write_secret(_OPERATOR, SecretMaterial(_SENTINEL))

    # First the home lookup (no secret), then the write.
    assert len(wire.commands) == 2
    assert base64.b64encode(_SENTINEL.encode()).decode() not in (wire.stdin[0] or "")
    for cmd in wire.commands:
        assert _SENTINEL not in cmd
        assert base64.b64encode(_SENTINEL.encode()).decode() not in cmd
        assert _SUDO_CANARY not in cmd
    stdin = wire.stdin[1]
    assert stdin is not None
    assert base64.b64encode(_SENTINEL.encode()).decode() in stdin
    assert "/home/seat/.config/key" in stdin
    assert _SENTINEL not in meho_logs.text()
    assert _SUDO_CANARY not in meho_logs.text()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stderr", "reason"),
    [
        ("===MEHO_SINK_ERR:place===\n", "place"),
        ("===MEHO_SINK_ERR:owner===\n", "owner"),
        (f"boom {_SENTINEL}\n", "unknown"),  # a host message is never passed on
        ("", "unknown"),
    ],
)
async def test_a_failed_write_raises_an_error_without_the_value(stderr: str, reason: str) -> None:
    wire = _Wire(stdout="", stderr=stderr, exit_status=6)
    endpoint = LinuxSecretSinkEndpoint(f"{_TARGET_NAME}/home/seat/key#seat")
    p1, p2, p3, p4 = _patch_wire(wire)
    with p1, p2, p3, p4, pytest.raises(LinuxSecretSinkError) as excinfo:
        await endpoint.write_secret(_OPERATOR, SecretMaterial(_SENTINEL))
    assert f"reason: {reason}" in str(excinfo.value)
    assert _SENTINEL not in str(excinfo.value)


@pytest.mark.asyncio
async def test_a_missing_ok_marker_is_a_failure_even_with_exit_zero() -> None:
    wire = _Wire(stdout="", exit_status=0)
    endpoint = LinuxSecretSinkEndpoint(f"{_TARGET_NAME}/home/seat/key#seat")
    p1, p2, p3, p4 = _patch_wire(wire)
    with p1, p2, p3, p4, pytest.raises(LinuxSecretSinkError):
        await endpoint.write_secret(_OPERATOR, SecretMaterial(_SENTINEL))


@pytest.mark.asyncio
async def test_a_path_outside_the_real_home_is_refused_before_the_secret_is_sent() -> None:
    # The host says the home of "app" is /srv/app, so /home/app is not its home.
    wire = _Wire(stdout="===MEHO_SINK_OK===\n", home="/srv/app")
    endpoint = LinuxSecretSinkEndpoint(f"{_TARGET_NAME}/home/app/key#app")
    p1, p2, p3, p4 = _patch_wire(wire)
    with p1, p2, p3, p4, pytest.raises(LinuxSecretRefError) as excinfo:
        await endpoint.write_secret(_OPERATOR, SecretMaterial(_SENTINEL))
    assert len(wire.commands) == 1  # only the lookup ran
    encoded = base64.b64encode(_SENTINEL.encode()).decode()
    assert all(encoded not in (stdin or "") for stdin in wire.stdin)
    assert _SENTINEL not in str(excinfo.value)


@pytest.mark.asyncio
async def test_a_home_outside_slash_home_is_allowed() -> None:
    wire = _Wire(stdout="===MEHO_SINK_OK===\n", home="/data/app")
    endpoint = LinuxSecretSinkEndpoint(f"{_TARGET_NAME}/data/app/.config/key#app")
    p1, p2, p3, p4 = _patch_wire(wire)
    with p1, p2, p3, p4:
        await endpoint.write_secret(_OPERATOR, SecretMaterial(_SENTINEL))
    assert len(wire.commands) == 2
    assert base64.b64encode(_SENTINEL.encode()).decode() in (wire.stdin[1] or "")


@pytest.mark.asyncio
@pytest.mark.parametrize("home", ["/var/home/app", "/var/users/app"])
async def test_a_home_under_var_is_allowed(home: str) -> None:
    wire = _Wire(stdout="===MEHO_SINK_OK===\n", home=home)
    endpoint = LinuxSecretSinkEndpoint(f"{_TARGET_NAME}{home}/.config/key#app")
    p1, p2, p3, p4 = _patch_wire(wire)
    with p1, p2, p3, p4:
        await endpoint.write_secret(_OPERATOR, SecretMaterial(_SENTINEL))
    assert len(wire.commands) == 2
    assert base64.b64encode(_SENTINEL.encode()).decode() in (wire.stdin[1] or "")


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/var/log/key", "/var/home/app2/key", "/var/key"])
async def test_a_var_path_outside_the_home_is_refused_before_the_secret_is_sent(
    path: str,
) -> None:
    wire = _Wire(stdout="===MEHO_SINK_OK===\n", home="/var/home/app")
    endpoint = LinuxSecretSinkEndpoint(f"{_TARGET_NAME}{path}#app")
    p1, p2, p3, p4 = _patch_wire(wire)
    with p1, p2, p3, p4, pytest.raises(LinuxSecretRefError):
        await endpoint.write_secret(_OPERATOR, SecretMaterial(_SENTINEL))
    assert len(wire.commands) == 1  # only the lookup ran
    encoded = base64.b64encode(_SENTINEL.encode()).decode()
    assert all(encoded not in (stdin or "") for stdin in wire.stdin)


@pytest.mark.asyncio
async def test_an_owner_without_a_home_stops_before_the_secret_is_sent() -> None:
    wire = _Wire(stdout="===MEHO_SINK_OK===\n")
    wire._home = MagicMock(stdout="", stderr="===MEHO_SINK_ERR:owner===\n", exit_status=5)
    endpoint = LinuxSecretSinkEndpoint(f"{_TARGET_NAME}/home/app/key#app")
    p1, p2, p3, p4 = _patch_wire(wire)
    with p1, p2, p3, p4, pytest.raises(LinuxSecretSinkError) as excinfo:
        await endpoint.write_secret(_OPERATOR, SecretMaterial(_SENTINEL))
    assert "reason: owner" in str(excinfo.value)
    assert len(wire.commands) == 1


@pytest.mark.asyncio
async def test_a_target_of_another_kind_is_refused_before_credentials_or_ssh() -> None:
    wire = _Wire(stdout="===MEHO_SINK_OK===\n")
    endpoint = LinuxSecretSinkEndpoint(f"{_TARGET_NAME}/home/seat/key#seat")
    p1, p2, p3, p4 = _patch_wire(wire)
    other = types.SimpleNamespace(**{**vars(_STUB_TARGET), "product": "vcenter"})
    p3 = patch(
        "meho_backplane.connectors.linux.secret_endpoint.resolve_target",
        AsyncMock(return_value=other),
    )
    with p1, p2 as factory, p3, p4:
        connector = factory.return_value
        with pytest.raises(LinuxSecretRefError, match="vcenter") as excinfo:
            await endpoint.write_secret(_OPERATOR, SecretMaterial(_SENTINEL))
    connector._resolve_secret.assert_not_awaited()
    connector._connect.assert_not_awaited()
    assert wire.commands == []
    assert _SENTINEL not in str(excinfo.value)


# ---------------------------------------------------------------------------
# A full secret.move: Vault -> linux
# ---------------------------------------------------------------------------


@pytest.fixture
def stub_embedding_service() -> Any:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


@pytest.fixture
async def move_env(stub_embedding_service: Any) -> AsyncIterator[None]:
    set_default_reducer(PassThroughReducer())
    await register_secret_broker_operations(embedding_service=stub_embedding_service)
    yield
    _CONNECTOR_INSTANCE_CACHE.pop(LinuxSshConnector, None)


async def _dispatch_move(params: dict[str, Any]) -> OperationResult:
    return await dispatch(
        operator=_OPERATOR,
        connector_id="secret-broker-1.x",
        op_id="secret.move",
        target=None,
        params=params,
        _approved=True,
    )


@pytest.mark.asyncio
async def test_vault_to_linux_move_keeps_the_value_out_of_every_output(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    meho_logs: MehoLogs,
    move_env: None,
) -> None:
    install_fake_client(monkeypatch, secret={"client_secret": _SENTINEL})
    wire = _Wire(stdout="===MEHO_SINK_OK===\n")
    params = {
        "from": f"vault:tenants/{_TENANT_ID}/seat#client_secret",
        "to": f"linux:{_TARGET_NAME}/home/seat/.config/meho/client-secret#seat",
        "reason": "place the seat login secret",
    }

    p1, p2, p3, p4 = _patch_wire(wire)
    with caplog.at_level(logging.DEBUG), p1, p2, p3, p4:
        result = await _dispatch_move(params)

    assert result.status == "ok", result.error
    assert set(result.result) == {"status", "value_fingerprint", "length"}
    assert result.result["length"] == len(_SENTINEL)
    stdin = wire.stdin[-1]
    assert stdin is not None and base64.b64encode(_SENTINEL.encode()).decode() in stdin

    assert _SENTINEL not in result.model_dump_json()
    assert _SENTINEL not in json.dumps(params)
    assert _SENTINEL not in meho_logs.text()
    assert all(_SENTINEL not in c for c in wire.commands)

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        rows = (await session.execute(select(AuditLog))).scalars().all()
    move_rows = [r for r in rows if r.path == "secret.move"]
    assert len(move_rows) == 1
    assert _SENTINEL not in json.dumps(move_rows[0].payload)
    assert _SENTINEL not in json.dumps(move_rows[0].raw_payload)


@pytest.mark.asyncio
async def test_the_approval_preview_shows_only_refs() -> None:
    ctx = PreviewContext(
        descriptor=MagicMock(),
        connector_instance=None,
        operator=_OPERATOR,
        connector_id="secret-broker-1.x",
        target=None,
        params={
            "from": "vault:tenants/t/seat#client_secret",
            "to": f"linux:{_TARGET_NAME}/home/seat/key#seat",
        },
    )
    with bound_target_view(WHOLE_TENANT):
        preview = await build_secret_move_preview(ctx)
    assert preview is not None
    assert preview["sink"] == {
        "kind": "linux",
        "ref": f"{_TARGET_NAME}/home/seat/key#seat",
        "target": _TARGET_NAME,  # no such target here, so no id, host or port
        "secret_exists": "not known",  # a linux sink cannot tell
    }
    assert _SENTINEL not in json.dumps(preview)


@pytest.mark.asyncio
async def test_a_move_from_a_linux_ref_fails_without_a_value(move_env: None) -> None:
    params = {
        "from": f"linux:{_TARGET_NAME}/home/app/key#app",
        "to": f"vault:tenants/{_TENANT_ID}/x#y",
    }
    result = await _dispatch_move(params)
    assert result.status != "ok"
    assert "write-only" in json.dumps(result.model_dump(mode="json"))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "to",
    [
        f"linux:{_TARGET_NAME}/etc/app/key#app",
        f"linux:{_TARGET_NAME}/home/app/.ssh/key#app",
        f"linux:{_TARGET_NAME}/home/root/key#root",
    ],
)
async def test_a_refused_linux_place_makes_no_approval_card(to: str, move_env: None) -> None:
    params = {"from": f"vault:tenants/{_TENANT_ID}/seat#client_secret", "to": to}
    ctx = PreviewContext(
        descriptor=MagicMock(),
        connector_instance=None,
        operator=_OPERATOR,
        connector_id="secret-broker-1.x",
        target=None,
        params=params,
    )
    assert await build_secret_move_preview(ctx) is None

    result = await dispatch(
        operator=_OPERATOR,
        connector_id="secret-broker-1.x",
        op_id="secret.move",
        target=None,
        params=params,
    )
    assert result.status != "ok"
    assert result.extras["error_code"] == "invalid_params"
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        approvals = (await session.execute(select(ApprovalRequest))).scalars().all()
    assert approvals == []
