# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""RKE2 connector recorded-fixture / asyncssh fake-shell E2E test (#2221).

Drives ``rke2.about``, ``rke2.posture.show``, the service-state read
``rke2.node.service.status`` (#2852), the redacted config-content read
``rke2.node.config.get``, and the snapshot ops
``rke2.etcd-snapshot.save`` (waits for approval) + the read-only
``rke2.etcd-snapshot.list`` (#2853) through the full ``call_operation``
dispatch stack against an in-process asyncssh fake-shell server that
replays plain-SSH command stubs -- no Docker dependency, no live RKE2
node. The shape mirrors the G3.8 Holodeck recorded-fixture E2E precedent
(``test_connectors_holodeck_e2e.py``).

Acceptance criteria verified (Issue #2221)
==========================================

* A ``rke2.about`` / ``rke2.posture.show`` dispatch via ``call_operation``
  against a registered target returns ``status="ok"`` -- the connector +
  read-posture tier are dispatchable (AC1).
* The posture result reports config-file modes + the join-token presence
  with the token **value never present** (redacted); the ``stat`` probe is
  the only transport touched -- no ``cat`` of the token path (AC1/AC3).
* An undetermined join token (``present: null`` / ``status: unknown``,
  #2698) survives the full dispatch stack -- the widened tri-state result
  contract is neither rejected nor coerced by the reducer or the audit
  write.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import shlex
import types
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from typing import Any
from unittest.mock import AsyncMock

import asyncssh
import pytest

import meho_backplane.connectors.rke2  # noqa: F401 -- import for registry side-effects
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.registry import all_connectors_v2
from meho_backplane.connectors.rke2 import Rke2SshConnector
from meho_backplane.connectors.rke2._rke2_bin import RKE2_VERSION_SCRIPT
from meho_backplane.connectors.rke2.ops_write import _ROTATED_TOKEN_MARKER
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.meta_tools import call_operation, call_operation_with_approval
from meho_backplane.operations.reducer import PassThroughReducer
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view

# ---------------------------------------------------------------------------
# Module-level key material (generated once per session)
# ---------------------------------------------------------------------------

_SERVER_KEY = asyncssh.generate_private_key("ssh-ed25519")
_CLIENT_KEY = asyncssh.generate_private_key("ssh-ed25519")
_CLIENT_PUB = _CLIENT_KEY.convert_to_public()

# ---------------------------------------------------------------------------
# Fixture responses -- minimal pre-recorded RKE2 node output
# ---------------------------------------------------------------------------

_OS_RELEASE_FIXTURE = 'NAME="Ubuntu"\nPRETTY_NAME="Ubuntu 22.04.3 LTS"\nID=ubuntu\n'
_RKE2_VERSION_FIXTURE = "rke2 version v1.29.3+rke2r1 (a1b2c3d)\ngo version go1.21.8\n"
# Posture-probe output on a server node the SSH user can fully read:
# config.yaml + rke2.yaml + on-disk token, each an ``S`` (stat-succeeded)
# marker line. The token line carries its MODE only -- the value is never
# read. The probe's per-path shell semantics (``S`` / ``A`` / ``U``) are
# covered against a real POSIX shell elsewhere; this fake shell replays
# recorded bytes, so it asserts the dispatch stack, not the shell.
_PROBE_FIXTURE = (
    "S|/etc/rancher/rke2/config.yaml|600|root|root\n"
    "S|/etc/rancher/rke2/rke2.yaml|600|root|root\n"
    "S|/var/lib/rancher/rke2/server/token|600|root|root\n"
)
# rke2.node.service.status -- `systemctl show --all` over the fixed unit
# pair: rke2-server active, rke2-agent not installed on this control-plane
# node. One `UNIT=` marker per unit, then that unit's KEY=VALUE block.
_SERVICE_STATUS_FIXTURE = (
    "UNIT=rke2-server\n"
    "LoadState=loaded\n"
    "ActiveState=active\n"
    "SubState=running\n"
    "ExecMainStartTimestamp=Fri 2026-08-01 09:12:03 UTC\n"
    "NRestarts=0\n"
    "UNIT=rke2-agent\n"
    "LoadState=not-found\n"
    "ActiveState=inactive\n"
    "SubState=dead\n"
)
# Precondition-guard sentinel for an embedded-etcd server node.
_SNAPSHOT_GUARD_FIXTURE = "ok\n"
# `rke2 etcd-snapshot save` logs the saved snapshot name to stderr.
_SNAPSHOT_SAVE_FIXTURE = "INFO[0000] Snapshot pre-upgrade-rke2-node-e2e-1754907117 saved.\n"
# `rke2 etcd-snapshot list` prints the Name/Location/Size/Created table to
# stdout (two local snapshots; sizes are the documented raw-byte integers).
# Rows are split across adjacent string literals (real vendor lines exceed the
# 100-col lint limit) that concatenate at compile time.
_SNAPSHOT_LIST_FIXTURE = (
    "Name  Location  Size  Created\n"
    "on-demand-rke2-node-e2e-1754907117  "
    "file:///var/lib/rancher/rke2/server/db/snapshots/on-demand-rke2-node-e2e-1754907117  "
    "52428800  2026-08-06T09:12:03Z\n"
    "on-demand-rke2-node-e2e-1754820717  "
    "file:///var/lib/rancher/rke2/server/db/snapshots/on-demand-rke2-node-e2e-1754820717  "
    "51380224  2026-08-05T09:12:03Z\n"
)

# A canary token value the fixture never emits (posture never reads the
# token content). Asserted absent from every dispatch result.
_TOKEN_VALUE_CANARY = "K10rke2e2ecanarytokenDONOTLEAK::server:zzz999"  # NOSONAR

# rke2.node.config.get (#2854): a config.yaml body whose join token must be
# REDACTED as it flows through the full dispatch stack. The canary value is
# asserted absent from the result; tls-san (a non-secret) survives verbatim.
_CONFIG_TOKEN_CANARY = "K10rke2e2eCONFIGcanaryDONOTLEAK::server:ggg777"  # gitleaks:allow NOSONAR
_CONFIG_YAML_FIXTURE = (
    f"token: {_CONFIG_TOKEN_CANARY}\n"
    "tls-san:\n"
    "  - 10.0.0.5\n"
    "  - rke2.lab.example\n"
    "node-taint:\n"
    "  - dedicated=infra:NoSchedule\n"
)
# A config.yaml.d drop-in the fake node refuses to `cat` (no right to read).
_CONFIG_DENIED_DROPIN = "/etc/rancher/rke2/config.yaml.d/denied.yaml"
# A drop-in behind a folder the login may not enter: the read script cannot
# tell whether it is there.
_CONFIG_UNCHECKED_DROPIN = "/etc/rancher/rke2/config.yaml.d/unchecked.yaml"
# A made-up join token, built from parts so no scanner sees a literal.
_BAD_YAML_TOKEN = "K10" + "made" + "up" + "joinvalue" + "::server:" + "zz9"
# A drop-in whose bytes are not UTF-8 text; it holds the made-up token too.
_CONFIG_NOT_UTF8_DROPIN = "/etc/rancher/rke2/config.yaml.d/not-utf8.yaml"
# Drop-ins whose YAML read step fails: a value that cannot be converted, and
# text that does not parse. Both hold the made-up token.
_CONFIG_BAD_YAML_DROPINS = {
    "/etc/rancher/rke2/config.yaml.d/badint.yaml": f"token: !!int {_BAD_YAML_TOKEN}\n",
    "/etc/rancher/rke2/config.yaml.d/broken.yaml": f"token: [{_BAD_YAML_TOKEN}\n",
}


# ---------------------------------------------------------------------------
# In-process fake-shell SSH server
# ---------------------------------------------------------------------------


class _FakeShellSSHServer(asyncssh.SSHServer):
    """In-process asyncssh server that accepts key auth for the test client key."""

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: Any) -> bool:  # type: ignore[override]
        return bool(key == _CLIENT_PUB)


async def _fake_shell_process_factory(process: Any) -> None:
    """Dispatch by command string (prefix-matched) to pre-recorded bytes."""
    raw: str = process.command or ""
    # The connector sends every command as ``sh -c`` with the script as one word.
    cmd = shlex.split(raw)[2] if raw.startswith("sh -c ") else raw
    if cmd == "cat /etc/os-release":
        response: str | None = _OS_RELEASE_FIXTURE
    elif cmd == RKE2_VERSION_SCRIPT:
        response = _RKE2_VERSION_FIXTURE
    elif cmd.startswith("command -v stat"):
        # rke2.posture.show -- the per-path stat probe (#2698).
        response = _PROBE_FIXTURE
    elif cmd.startswith("command -v systemctl"):
        # rke2.node.service.status -- the systemctl-show service probe (#2852).
        response = _SERVICE_STATUS_FIXTURE
    elif cmd.startswith("if [ -e ") and _CONFIG_DENIED_DROPIN in cmd:
        # rke2.node.config.get on a drop-in the login may not read.
        process.stderr.write(f"cat: {_CONFIG_DENIED_DROPIN}: Permission denied\n")
        process.exit(1)
        return
    elif cmd.startswith("if [ -e ") and _CONFIG_UNCHECKED_DROPIN in cmd:
        # rke2.node.config.get behind a folder the login may not enter.
        process.stderr.write(
            "cannot check whether the file exists: no right to enter /etc/rancher/rke2\n"
        )
        process.exit(3)
        return
    elif cmd.startswith("if [ -e ") and _CONFIG_NOT_UTF8_DROPIN in cmd:
        # rke2.node.config.get on a drop-in with a byte that is not UTF-8:
        # send raw bytes, as `cat` would.
        process.channel.set_encoding(None)
        process.stdout.write(b"tls-san:\n  - node-\xff\ntoken: " + _BAD_YAML_TOKEN.encode() + b"\n")
        process.exit(0)
        return
    elif cmd.startswith("if [ -e ") and any(p in cmd for p in _CONFIG_BAD_YAML_DROPINS):
        # rke2.node.config.get on a drop-in whose YAML read step fails.
        response = next(v for p, v in _CONFIG_BAD_YAML_DROPINS.items() if p in cmd)
    elif cmd.startswith("if [ -e "):
        # rke2.node.config.get -- the bounded `cat` of config.yaml (#2854).
        response = _CONFIG_YAML_FIXTURE
    elif "etcd-snapshot save" in cmd:
        # rke2.etcd-snapshot.save -- run as root over plain SSH (no sudo argv).
        # rke2 logs the saved-snapshot line to stderr; stdout stays empty.
        process.stderr.write(_SNAPSHOT_SAVE_FIXTURE)
        process.exit(0)
        return
    elif "etcd-snapshot list" in cmd:
        # rke2.etcd-snapshot.list -- run as root over plain SSH (no sudo argv).
        # rke2 prints the snapshot table to stdout.
        response = _SNAPSHOT_LIST_FIXTURE
    elif cmd.startswith('if [ "$(id -u)" != 0 ]'):
        # etcd-snapshot precondition guard (plain, as root) -- report an
        # embedded-etcd server node.
        response = _SNAPSHOT_GUARD_FIXTURE
    elif cmd.startswith("set -e; umask 077; f=$(mktemp)"):
        # The safe-sudo wire command streams the script + password on stdin;
        # drain it (the real mktemp pipeline would consume it) so the client
        # write side doesn't break, then simulate a successful
        # `rke2 token rotate` that mints the new token node-side and prints it
        # back behind the read-back marker on stdout (rke2's own chatter would
        # ride stderr). The handler stashes that value in Vault; the audit-row
        # assertions below prove it never lands on the row.
        stdin = ""
        with contextlib.suppress(Exception):
            stdin = await process.stdin.read()
        if stdin.startswith("printf 'ACTIVE="):
            # rke2.token.rotate check before the rotation, run as root: server
            # node, active, rke2 found once, and a version that may rotate.
            process.stdout.write(
                "ACTIVE=active\nUNIT=rke2-server.service\nRKE2_BIN=/usr/local/bin/rke2\n"
                "VERSION=rke2 version v1.29.3+rke2r2 (a1b2c3d)\n"
            )
            process.exit(0)
            return
        process.stdout.write(f"{_ROTATED_TOKEN_MARKER}={_MINTED_TOKEN_CANARY}\n")
        process.exit(0)
        return
    else:
        process.stderr.write(f"fake-shell: unknown command: {cmd!r}\n")
        process.exit(127)
        return
    process.stdout.write(response)
    process.exit(0)


@pytest.fixture(scope="module")
def event_loop_policy() -> asyncio.DefaultEventLoopPolicy:
    """Use the default event loop policy for this module's async tests."""
    return asyncio.DefaultEventLoopPolicy()


@pytest.fixture
async def fake_shell_server() -> AsyncIterator[types.SimpleNamespace]:
    """Yield a running in-process fake-shell asyncssh server."""
    srv = await asyncssh.create_server(
        _FakeShellSSHServer,
        "127.0.0.1",
        0,
        server_host_keys=[_SERVER_KEY],
        process_factory=_fake_shell_process_factory,
    )
    port: int = srv.sockets[0].getsockname()[1]
    yield types.SimpleNamespace(host="127.0.0.1", port=port)
    srv.close()
    await srv.wait_closed()


# ---------------------------------------------------------------------------
# Environment + DB fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    from meho_backplane.settings import get_settings

    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    reset_dispatcher_caches()
    yield
    reset_dispatcher_caches()


# ---------------------------------------------------------------------------
# Operator + target constants
# ---------------------------------------------------------------------------

_OPERATOR_TENANT_ID: uuid.UUID = uuid.UUID("00000000-0000-0000-0000-0000000042ee")

_OPERATOR = Operator(
    sub="rke2-e2e-test",
    name="RKE2 E2E Test Operator",
    email=None,
    raw_jwt="<rke2-e2e-raw-jwt>",
    tenant_id=_OPERATOR_TENANT_ID,
    tenant_role=TenantRole.TENANT_ADMIN,
)

_TARGET_NAME = "rke2-node-e2e"
_CONNECTOR_ID = "rke2-ssh-1.x"


# ---------------------------------------------------------------------------
# Target + connector seeding helpers
# ---------------------------------------------------------------------------


async def _seed_rke2_target(host: str, port: int) -> TargetORM:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        target = TargetORM(
            tenant_id=_OPERATOR_TENANT_ID,
            name=_TARGET_NAME,
            aliases=[],
            product="rke2",
            host=host,
            port=port,
            fqdn=None,
            secret_ref="kv/dev/rke2/e2e",
            auth_model="shared_service_account",
            vpn_required=False,
            extras={},
            fingerprint={"version": "1.x"},
            notes="seeded by test_connectors_rke2_e2e",
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        session.expunge(target)
        return target


@dataclass
class _Rke2E2EBundle:
    target: TargetORM
    connector: Rke2SshConnector


def _wire_seeded_connector() -> Rke2SshConnector:
    """Return a :class:`Rke2SshConnector` with the test client key injected."""
    registry = all_connectors_v2()
    connector_cls = registry.get(("rke2", "1.x", "rke2-ssh"))
    assert connector_cls is Rke2SshConnector, (
        f"Rke2SshConnector not registered for (rke2, 1.x, rke2-ssh); got {connector_cls!r}"
    )

    class _SeededRke2Connector(Rke2SshConnector):  # type: ignore[misc]
        async def _auth_config(self, target: Any, operator: Any = None) -> dict[str, Any]:
            return {
                "username": "root",
                "client_keys": [_CLIENT_KEY],
                "known_hosts": None,
            }

    instance = _SeededRke2Connector()
    from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE

    _CONNECTOR_INSTANCE_CACHE[Rke2SshConnector] = instance  # type: ignore[assignment]
    return instance


@pytest.fixture
async def rke2_e2e(
    fake_shell_server: types.SimpleNamespace,
) -> AsyncIterator[_Rke2E2EBundle]:
    set_default_reducer(PassThroughReducer())
    await Rke2SshConnector.register_operations()

    target = await _seed_rke2_target(
        host=fake_shell_server.host,
        port=fake_shell_server.port,
    )
    connector = _wire_seeded_connector()
    yield _Rke2E2EBundle(target=target, connector=connector)
    await connector.aclose()


# ---------------------------------------------------------------------------
# Tests -- full dispatch path
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rke2_e2e_about_dispatches_ok(
    rke2_e2e: _Rke2E2EBundle,
) -> None:
    """rke2.about returns vendor/product/version/node_os via the fake-shell."""
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": _CONNECTOR_ID,
            "op_id": "rke2.about",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"rke2.about failed: {result.get('error')}"
    payload = result["result"]
    assert payload["vendor"] == "rancher"
    assert payload["product"] == "rke2"
    assert payload["version"] == "v1.29.3+rke2r1"
    assert payload["node_os"] == "Ubuntu 22.04.3 LTS"


@pytest.mark.asyncio
async def test_rke2_e2e_posture_show_dispatches_ok_and_redacts(
    rke2_e2e: _Rke2E2EBundle,
) -> None:
    """rke2.posture.show returns config modes + a redacted token entry."""
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": _CONNECTOR_ID,
            "op_id": "rke2.posture.show",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"rke2.posture.show failed: {result.get('error')}"
    envelope = result["result"]
    cfg = {c["path"]: c for c in envelope["config_files"]}
    assert cfg["/etc/rancher/rke2/config.yaml"]["mode"] == "0600"
    assert cfg["/etc/rancher/rke2/config.yaml"]["present"] is True
    assert cfg["/etc/rancher/rke2/rke2.yaml"]["mode"] == "0600"
    token = envelope["token"]
    assert token["path"] == "/var/lib/rancher/rke2/server/token"
    assert token["present"] is True
    assert token["mode"] == "0600"
    assert token["redacted"] is True
    # Redaction: no token VALUE anywhere in the dispatch result.
    assert _TOKEN_VALUE_CANARY not in repr(result)
    assert "value" not in token


@pytest.mark.asyncio
async def test_rke2_e2e_posture_show_unknown_token_survives_dispatch(
    rke2_e2e: _Rke2E2EBundle,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An undetermined token reaches the caller as null, not false (#2698).

    The reporter's server-A shape: ``rke2.yaml`` stats fine while the token
    sits behind a ``0700 root:root`` parent. Driven through the full
    ``call_operation`` stack because ``present: null`` is a widened result
    contract -- this proves the dispatcher's reducer and the audit write
    tolerate it rather than rejecting or coercing the tri-state.
    """
    monkeypatch.setattr(
        "tests.test_connectors_rke2_e2e._PROBE_FIXTURE",
        "S|/etc/rancher/rke2/config.yaml|600|root|root\n"
        "S|/etc/rancher/rke2/rke2.yaml|600|root|root\n"
        "U|/var/lib/rancher/rke2/server/token\n",
    )
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": _CONNECTOR_ID,
            "op_id": "rke2.posture.show",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"rke2.posture.show failed: {result.get('error')}"
    token = result["result"]["token"]
    assert token["present"] is None
    assert token["status"] == "unknown"
    assert token["detail"]
    assert token["redacted"] is True
    assert _TOKEN_VALUE_CANARY not in repr(result)


@pytest.mark.asyncio
async def test_rke2_e2e_service_status_dispatches_ok(
    rke2_e2e: _Rke2E2EBundle,
) -> None:
    """rke2.node.service.status dispatches safe/non-gated and reports unit state.

    A TENANT_ADMIN dispatch of the safe, non-approval service-status op runs
    to completion through the full ``call_operation`` stack (no approval park)
    and returns the live systemd state of both probed units: rke2-server
    active, rke2-agent not installed on this node.
    """
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": _CONNECTOR_ID,
            "op_id": "rke2.node.service.status",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"rke2.node.service.status failed: {result.get('error')}"
    by_unit = {u["unit"]: u for u in result["result"]["units"]}
    assert by_unit["rke2-server"]["active_state"] == "active"
    assert by_unit["rke2-server"]["sub_state"] == "running"
    assert by_unit["rke2-server"]["since"] == "Fri 2026-08-01 09:12:03 UTC"
    assert by_unit["rke2-server"]["restart_count"] == 0
    # The other unit is not installed here -- not-found nulls its live state.
    assert by_unit["rke2-agent"]["load_state"] == "not-found"
    assert by_unit["rke2-agent"]["active_state"] is None


@pytest.mark.asyncio
async def test_rke2_e2e_config_get_dispatches_ok_and_redacts(
    rke2_e2e: _Rke2E2EBundle,
) -> None:
    """rke2.node.config.get returns parsed config content with the token redacted.

    Proves the redacted config-content read (#2854) is dispatchable end to end:
    the non-secret ``tls-san`` survives verbatim while the join ``token`` is
    masked before it can reach the result envelope (and therefore the audit
    ``raw_payload``, which stores the raw handler result).
    """
    result = await call_operation_with_approval(
        _OPERATOR,
        {
            "connector_id": _CONNECTOR_ID,
            "op_id": "rke2.node.config.get",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"rke2.node.config.get failed: {result.get('error')}"
    payload = result["result"]
    assert payload["path"] == "/etc/rancher/rke2/config.yaml"
    assert payload["content"]["tls-san"] == ["10.0.0.5", "rke2.lab.example"]
    assert payload["content"]["node-taint"] == ["dedicated=infra:NoSchedule"]
    # The connector masks the join token; the default view of every answer
    # hides the ``token`` field once more.
    assert payload["content"]["token"] == "[REDACTED:param_name]"
    assert payload["redacted_keys"] == ["token"]
    # The planted join token never survives the dispatch (result view + audit).
    assert _CONFIG_TOKEN_CANARY not in repr(result)


@pytest.mark.asyncio
async def test_rke2_e2e_config_get_waits_for_a_person(
    rke2_e2e: _Rke2E2EBundle,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A call of rke2.node.config.get waits for approval, and no command runs."""
    ran = AsyncMock(side_effect=AssertionError("no command may run while the call waits"))
    monkeypatch.setattr(Rke2SshConnector, "_run_command", ran)
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": _CONNECTOR_ID,
            "op_id": "rke2.node.config.get",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "awaiting_approval", result
    assert result.get("extras", {}).get("approval_request_id")
    assert result.get("result") is None
    ran.assert_not_called()
    assert _CONFIG_TOKEN_CANARY not in repr(result)


@pytest.mark.asyncio
async def test_rke2_e2e_config_get_read_failure_is_an_error(
    rke2_e2e: _Rke2E2EBundle,
) -> None:
    """A config file the login may not read ends the call as an error, not OK."""
    result = await call_operation_with_approval(
        _OPERATOR,
        {
            "connector_id": _CONNECTOR_ID,
            "op_id": "rke2.node.config.get",
            "target": {"name": _TARGET_NAME},
            "params": {"path": _CONFIG_DENIED_DROPIN},
        },
    )
    assert result["status"] == "error", result
    assert "connector_error" in result["error"]
    message = result["extras"]["exception_message"]
    assert "the login could not read the config file" in message
    assert "Permission denied" in message


@pytest.mark.asyncio
async def test_rke2_e2e_config_get_cannot_check_is_an_error(
    rke2_e2e: _Rke2E2EBundle,
) -> None:
    """A path the login cannot check ends the call as an error, not as an empty answer."""
    result = await call_operation_with_approval(
        _OPERATOR,
        {
            "connector_id": _CONNECTOR_ID,
            "op_id": "rke2.node.config.get",
            "target": {"name": _TARGET_NAME},
            "params": {"path": _CONFIG_UNCHECKED_DROPIN},
        },
    )
    assert result["status"] == "error", result
    assert "connector_error" in result["error"]
    message = result["extras"]["exception_message"]
    assert "the login cannot check whether the config file" in message


@pytest.mark.asyncio
@pytest.mark.parametrize("path", sorted(_CONFIG_BAD_YAML_DROPINS))
async def test_rke2_e2e_config_get_yaml_error_holds_no_token(
    rke2_e2e: _Rke2E2EBundle, path: str
) -> None:
    """A YAML read error ends as an error, and the token is in no part of the answer."""
    result = await call_operation_with_approval(
        _OPERATOR,
        {
            "connector_id": _CONNECTOR_ID,
            "op_id": "rke2.node.config.get",
            "target": {"name": _TARGET_NAME},
            "params": {"path": path},
        },
    )
    assert result["status"] == "error", result
    assert "is not valid YAML" in result["extras"]["exception_message"]
    assert _BAD_YAML_TOKEN not in repr(result)


@pytest.mark.asyncio
async def test_rke2_e2e_config_get_not_utf8_is_invalid_yaml(
    rke2_e2e: _Rke2E2EBundle,
) -> None:
    """Raw output that is not UTF-8 ends as "not valid YAML" with the path, and no file text."""
    result = await call_operation_with_approval(
        _OPERATOR,
        {
            "connector_id": _CONNECTOR_ID,
            "op_id": "rke2.node.config.get",
            "target": {"name": _TARGET_NAME},
            "params": {"path": _CONFIG_NOT_UTF8_DROPIN},
        },
    )
    assert result["status"] == "error", result
    assert "connector_error" in result["error"]
    message = result["extras"]["exception_message"]
    assert message == (
        f"the config file {_CONFIG_NOT_UTF8_DROPIN} is not valid YAML: "
        "it holds bytes that are not UTF-8 text"
    )
    assert _BAD_YAML_TOKEN not in repr(result)
    assert "0xff" not in repr(result)


@pytest.mark.asyncio
async def test_rke2_e2e_etcd_snapshot_save_waits_for_approval(
    rke2_e2e: _Rke2E2EBundle,
) -> None:
    """rke2.etcd-snapshot.save waits for approval on a person's token call.

    The snapshot runs as root and writes all cluster data to a file, so a
    call through the full ``call_operation`` stack parks at
    ``awaiting_approval`` and no command runs.
    """
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": _CONNECTOR_ID,
            "op_id": "rke2.etcd-snapshot.save",
            "target": {"name": _TARGET_NAME},
            "params": {"name": "pre-upgrade"},
        },
    )
    assert result["status"] == "awaiting_approval", result
    assert result.get("extras", {}).get("approval_request_id")


@pytest.mark.asyncio
async def test_rke2_e2e_etcd_snapshot_save_runs_once_approved(
    rke2_e2e: _Rke2E2EBundle,
) -> None:
    """An approved rke2.etcd-snapshot.save runs and returns the snapshot name + path."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        with bound_target_view(WHOLE_TENANT):
            resolved = await resolve_target(session, _OPERATOR.tenant_id, _TARGET_NAME)
    result = (
        await dispatch(
            operator=_OPERATOR,
            connector_id=_CONNECTOR_ID,
            op_id="rke2.etcd-snapshot.save",
            target=resolved,
            params={"name": "pre-upgrade"},
            _approved=True,
        )
    ).model_dump(mode="json")
    assert result["status"] == "ok", f"rke2.etcd-snapshot.save did not run: {result}"
    payload = result["result"]
    assert payload["snapshot_name"] == "pre-upgrade-rke2-node-e2e-1754907117"
    assert payload["path"] == (
        "/var/lib/rancher/rke2/server/db/snapshots/pre-upgrade-rke2-node-e2e-1754907117"
    )
    assert payload["exit_status"] == 0


@pytest.mark.asyncio
async def test_rke2_e2e_etcd_snapshot_list_dispatches_ok_read_only(
    rke2_e2e: _Rke2E2EBundle,
) -> None:
    """rke2.etcd-snapshot.list (safe, read-only) enumerates snapshots via dispatch.

    A TENANT_ADMIN dispatch of the safe, no-approval list op runs through the
    full ``call_operation`` stack (guard -> list over plain SSH) and returns the
    parsed ``{snapshots: [...]}`` rows. The module reducer is the
    ``PassThroughReducer`` here, so the set-shaped payload is asserted inline
    rather than as a handle (the JSONFlux threshold is the reducer's concern,
    covered elsewhere).
    """
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": _CONNECTOR_ID,
            "op_id": "rke2.etcd-snapshot.list",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"rke2.etcd-snapshot.list failed: {result.get('error')}"
    snapshots = result["result"]["snapshots"]
    assert [s["name"] for s in snapshots] == [
        "on-demand-rke2-node-e2e-1754907117",
        "on-demand-rke2-node-e2e-1754820717",
    ]
    assert snapshots[0]["size_bytes"] == 52428800
    assert snapshots[0]["location"].startswith("file:///var/lib/rancher/rke2/server/db/snapshots/")
    assert snapshots[0]["created_at"] == "2026-08-06T09:12:03Z"


# ---------------------------------------------------------------------------
# rke2.token.rotate -- park -> approve -> execute -> audit (#2429)
# ---------------------------------------------------------------------------

from unittest.mock import MagicMock, patch  # noqa: E402

from sqlalchemy import select  # noqa: E402

from meho_backplane.db.models import AuditLog  # noqa: E402
from meho_backplane.operations import dispatch  # noqa: E402
from meho_backplane.targets.resolver import resolve_target  # noqa: E402

# The token the node mints and the handler reads back over the governed SSH
# channel on the approved path. The fake shell emits this fixed canary so the
# audit-row assertion can prove the read-back value never lands on the row.
_MINTED_TOKEN_CANARY = "K10E2Ecanaryminted00000000deadbeefMUSTNOTLEAK"  # gitleaks:allow NOSONAR


def _fake_vault_write(version: int = 3):
    """Patch vault_client_for_operator to a fake async-CM KV-v2 writer."""
    client = MagicMock()
    client.secrets.kv.v2.create_or_update_secret = MagicMock(
        return_value={"data": {"version": version}}
    )

    @contextlib.asynccontextmanager
    async def _fake_client(operator: Any):
        yield client

    return patch("meho_backplane.auth.vault.vault_client_for_operator", _fake_client)


async def _dispatch_rotate(bundle: _Rke2E2EBundle, *, approved: bool) -> dict[str, Any]:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        with bound_target_view(WHOLE_TENANT):
            resolved = await resolve_target(session, _OPERATOR.tenant_id, _TARGET_NAME)
    # The sudo credential resolves off the target's Vault secret; the seeded
    # connector's _auth_config doesn't cover _resolve_secret, so stub it.
    with patch.object(
        bundle.connector,
        "_resolve_secret",
        new=_AsyncReturn({"username": "root", "password": "e2e-sudo-pw"}),
    ):
        result = await dispatch(
            operator=_OPERATOR,
            connector_id=_CONNECTOR_ID,
            op_id="rke2.token.rotate",
            target=resolved,
            params={},
            _approved=approved,
        )
    return result.model_dump(mode="json")


class _AsyncReturn:
    """Minimal awaitable-returning stand-in for an async method patch."""

    def __init__(self, value: Any) -> None:
        self._value = value

    async def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self._value


@pytest.mark.asyncio
async def test_rke2_token_rotate_parks_for_user(
    rke2_e2e: _Rke2E2EBundle,
) -> None:
    """An un-approved USER dispatch parks (not run, not hard-denied)."""
    result = await _dispatch_rotate(rke2_e2e, approved=False)
    assert result["status"] == "awaiting_approval", result
    assert result.get("extras", {}).get("approval_request_id")


@pytest.mark.asyncio
async def test_rke2_token_rotate_approved_audit_row_has_no_token(
    rke2_e2e: _Rke2E2EBundle,
) -> None:
    """AC: approved resume rotates + stashes to Vault; the raw audit row has NO token."""
    op_id = "rke2.token.rotate"
    with _fake_vault_write(version=5):
        result = await _dispatch_rotate(rke2_e2e, approved=True)

    assert result["status"] == "ok", result.get("error")
    payload = result["result"]
    assert payload["rotated"] is True
    assert payload["token_ref"]["backend"] == "vault"
    assert payload["token_ref"]["kv_version"] == 5
    # Caller view carries no token value.
    assert _MINTED_TOKEN_CANARY not in json.dumps(result)

    # THE audit rule: the RAW audit-row payload (persisted pre-redaction) must
    # carry no token value either -- assert against the row, not just the view.
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        rows = await session.execute(
            select(AuditLog)
            .where(AuditLog.method == "DISPATCH", AuditLog.path == op_id)
            .order_by(AuditLog.occurred_at.desc())
            .limit(1)
        )
        row = rows.scalar_one()
    assert row.raw_payload is not None
    assert _MINTED_TOKEN_CANARY not in json.dumps(row.raw_payload)
    assert _MINTED_TOKEN_CANARY not in json.dumps(row.payload)
