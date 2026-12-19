# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the RKE2 approval-gated node-write ops (G-Node/RKE2-T3 #2430).

Coverage matrix (per Task #2430 acceptance criteria):

* ``WRITE_OPS`` registration shape -- three ops (``rke2.token.rotate`` from
  T2 #2429 plus this task's two node ops ``service.restart`` +
  ``config.update``), all ``safety_level='dangerous'`` + ``requires_approval=True``,
  all carrying the ``write`` tag and an SSH transport note. token.rotate is the
  credential-minting op (group ``rke2-token-write``, distinct from the node ops'
  ``rke2-node-write``); its Vault-pointer / no-token-value contract is asserted
  in ``test_connectors_rke2.py``.
* Bounds (pure, no event loop):
  - ``service.restart`` -- rejects any unit outside {rke2-server, rke2-agent}
    at the schema enum AND the handler frozenset re-check.
  - ``config.update`` -- rejects any path outside /etc/rancher/rke2/*.yaml
    (traversal / absolute escape / non-yaml), refuses an empty/bad patch,
    and never leaks the file body in the rejection.
  - backplane-owned merge / replace + changed-key-names.
* Handler-layer (mocked ``_run_command``): the restart health-gates on
  ``is-active``; ``config.update`` reads + merges + writes ``0600 root:root``
  atomically, returns key NAMES only + ``restart_required: true`` and does
  NOT restart; a bound violation fails closed with no SSH traffic.
* Preview builders render the blast-radius shapes with no file body/values.
* Dispatch park -> approve -> execute -> audit (recorded fake-shell SSH):
  an un-approved USER dispatch parks; the ``_approved=True`` resume path runs
  the handler and writes a ``DISPATCH`` audit row; no secret value on the row.
"""

from __future__ import annotations

import asyncio
import shlex
import sys
import types
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import asyncssh
import jsonschema
import pytest
import yaml
from sqlalchemy import select

import meho_backplane.connectors.rke2  # noqa: F401 -- import for registry side-effects
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors._shared.yaml_text import MAX_YAML_TEXT_BYTES
from meho_backplane.connectors.rke2 import Rke2SshConnector
from meho_backplane.connectors.rke2.ops_read import Rke2ConfigReadError
from meho_backplane.connectors.rke2.ops_write import (
    WRITE_OPS,
    ConfigPathRejectedError,
    Rke2WriteError,
    Rke2WriteSafetyError,
    _build_atomic_write_script,
    _rke2_config_update_preview,
    _rke2_service_restart_preview,
    apply_config_patch,
    bound_config_path,
    bound_unit,
    bound_update_config_path,
    changed_config_keys,
    config_key_diff,
    ensure_config_path_under_root,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.reducer import PassThroughReducer
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from meho_backplane.targets.resolver import resolve_target

# ---------------------------------------------------------------------------
# Environment fixture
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
# Stub target for the unit-level handler tests
# ---------------------------------------------------------------------------


@dataclass
class _StubTarget:
    name: str
    host: str
    port: int | None
    secret_ref: str  # a Vault KV-v2 path STRING (#2155); never resolved here.


_TARGET = _StubTarget(
    name="rke2-node-write-test",
    host="rke2-node.test.invalid",
    port=22,
    secret_ref="meho/testing/rke2/node-write-test",
)

#: A token-value canary that must never surface in a result / preview / log.
_TOKEN_CANARY = "K10rke2writecanaryDONOTLEAK::server:qqq123"  # gitleaks:allow NOSONAR


def _proc(*, stdout: str = "", stderr: str = "", exit_status: int = 0) -> Any:
    proc = MagicMock()
    proc.stdout = stdout
    proc.stderr = stderr
    proc.exit_status = exit_status
    return proc


def _op(op_id: str) -> Any:
    return next(op for op in WRITE_OPS if op.op_id == op_id)


# ---------------------------------------------------------------------------
# Registration contract (acceptance criterion 1)
# ---------------------------------------------------------------------------

EXPECTED_WRITE_OP_IDS: frozenset[str] = frozenset(
    {"rke2.token.rotate", "rke2.node.service.restart", "rke2.node.config.update"}
)


def test_write_ops_registration_set() -> None:
    assert {op.op_id for op in WRITE_OPS} == EXPECTED_WRITE_OP_IDS
    assert len(WRITE_OPS) == 3


def test_write_ops_are_dangerous_and_require_approval() -> None:
    for op in WRITE_OPS:
        assert op.safety_level == "dangerous", f"{op.op_id} must be dangerous"
        assert op.requires_approval is True, f"{op.op_id} must require approval"
        assert "write" in op.tags, f"{op.op_id} should carry the write tag"


def test_write_ops_carry_transport_note_and_instructions() -> None:
    for op in WRITE_OPS:
        instr = op.llm_instructions or {}
        assert "SSH" in instr.get("when_to_use", ""), f"{op.op_id} missing SSH transport note"
        assert instr.get("output_shape"), f"{op.op_id} missing output_shape"
        # token.rotate is a credential-write op in its own group; the two node
        # ops share rke2-node-write. Both are valid RKE2 write groups.
        assert op.group_key in {"rke2-node-write", "rke2-token-write"}


def test_token_rotate_is_the_credential_minting_write_op() -> None:
    """The union brought T2 #2429's ``rke2.token.rotate`` into ``WRITE_OPS``.

    Its credential-mint / Vault-pointer contract is exercised in full by
    ``test_connectors_rke2.py``; here we only guard that the distinguishing
    credential identity is not silently dropped from the write set again.
    """
    token_op = _op("rke2.token.rotate")
    assert "credential" in token_op.tags
    assert token_op.group_key == "rke2-token-write"
    assert token_op.safety_level == "dangerous"
    assert token_op.requires_approval is True


# ---------------------------------------------------------------------------
# Bounds -- service.restart unit allow-list (acceptance criterion 1)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("unit", ["rke2-server", "rke2-agent"])
def test_bound_unit_accepts_allowed(unit: str) -> None:
    assert bound_unit({"unit": unit}) == unit


@pytest.mark.parametrize(
    "params",
    [
        {"unit": "rke2-killall"},
        {"unit": "nginx"},
        {"unit": "rke2-server; rm -rf /"},
        {"unit": "RKE2-SERVER"},
        {"unit": ""},
        {},
        {"unit": None},
    ],
)
def test_bound_unit_rejects_others(params: dict[str, Any]) -> None:
    with pytest.raises(Rke2WriteSafetyError):
        bound_unit(params)


@pytest.mark.parametrize("unit", ["rke2-server", "rke2-agent"])
def test_restart_schema_accepts_allowed_unit(unit: str) -> None:
    jsonschema.validate({"unit": unit}, _op("rke2.node.service.restart").parameter_schema)


@pytest.mark.parametrize(
    "params",
    [{"unit": "nginx"}, {"unit": "rke2-killall"}, {}, {"unit": "rke2-server", "extra": 1}],
)
def test_restart_schema_rejects_others(params: dict[str, Any]) -> None:
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(params, _op("rke2.node.service.restart").parameter_schema)


# ---------------------------------------------------------------------------
# Bounds -- config.update path confinement (acceptance criterion 2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "requested,expected",
    [
        ("config.yaml", "/etc/rancher/rke2/config.yaml"),
        ("config.yaml.d/10-extra.yaml", "/etc/rancher/rke2/config.yaml.d/10-extra.yaml"),
        ("/etc/rancher/rke2/config.yaml", "/etc/rancher/rke2/config.yaml"),
    ],
)
def test_ensure_config_path_accepts_inside_tree(requested: str, expected: str) -> None:
    assert ensure_config_path_under_root(requested, "/etc/rancher/rke2") == expected


@pytest.mark.parametrize(
    "requested",
    [
        "/etc/shadow",  # absolute escape
        "../../etc/passwd",  # relative traversal
        "/etc/rancher/rke2/../../etc/passwd",  # traversal via the prefix
        "/etc/rancher/rke2-evil/config.yaml",  # sibling prefix, not under root
        "/etc/rancher/rke2",  # the root dir itself
        "/etc/rancher/rke2/config.conf",  # wrong suffix
        "config.txt",  # relative, wrong suffix
        "",  # empty
        "   ",  # whitespace-only
        "config.yaml\nx",  # control char
    ],
)
def test_ensure_config_path_rejects_escape(requested: str) -> None:
    with pytest.raises(ConfigPathRejectedError):
        ensure_config_path_under_root(requested, "/etc/rancher/rke2")


def test_bound_config_path_defaults_to_config_yaml() -> None:
    assert bound_config_path(None) == "/etc/rancher/rke2/config.yaml"


def test_config_path_rejection_message_carries_no_body() -> None:
    """A rejection names the sanitised candidate, never a file body."""
    try:
        ensure_config_path_under_root("/etc/shadow", "/etc/rancher/rke2")
    except ConfigPathRejectedError as exc:
        assert "root:" not in str(exc)  # no /etc/shadow content shape leaked


# ---------------------------------------------------------------------------
# Bounds -- backplane-owned merge / replace + changed keys
# ---------------------------------------------------------------------------


def test_apply_config_patch_merge_overlays_keys() -> None:
    current = {"a": 1, "token": "OLD"}
    merged = apply_config_patch(current, {"b": 2, "token": "NEW"}, "merge")
    assert merged == {"a": 1, "token": "NEW", "b": 2}
    assert current == {"a": 1, "token": "OLD"}  # input not mutated


def test_apply_config_patch_replace_swaps_whole_config() -> None:
    assert apply_config_patch({"a": 1}, {"x": 9}, "replace") == {"x": 9}


def test_changed_config_keys_is_names_only() -> None:
    before = {"a": 1, "token": "OLD"}
    after = {"a": 1, "token": "NEW", "b": 2}
    assert changed_config_keys(before, after) == ["b", "token"]
    # Replace that drops a key surfaces it as changed.
    assert changed_config_keys({"a": 1, "b": 2}, {"a": 1}) == ["b"]


# ---------------------------------------------------------------------------
# Preview builders (acceptance criterion 4)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_service_restart_preview_shape() -> None:
    ctx = types.SimpleNamespace(
        params={"unit": "rke2-server"}, target=types.SimpleNamespace(name="node-1")
    )
    preview = await _rke2_service_restart_preview(ctx)  # type: ignore[arg-type]
    assert preview == {
        "resource": "systemd_unit",
        "unit": "rke2-server",
        "action": "restart",
        "node": "node-1",
    }


@pytest.mark.asyncio
async def test_service_restart_preview_declines_out_of_list_unit() -> None:
    ctx = types.SimpleNamespace(params={"unit": "nginx"}, target=types.SimpleNamespace(name="n"))
    assert await _rke2_service_restart_preview(ctx) is None  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_config_update_preview_key_names_only_no_values() -> None:
    ctx = types.SimpleNamespace(
        params={
            "path": "/etc/rancher/rke2/config.yaml",
            "patch": {"token": _TOKEN_CANARY, "server": "https://x"},
            "semantics": "merge",
        },
        target=types.SimpleNamespace(name="node-1"),
        connector_instance=None,
    )
    preview = await _rke2_config_update_preview(ctx)  # type: ignore[arg-type]
    assert preview == {
        "resource": "config_file",
        "path": "/etc/rancher/rke2/config.yaml",
        "semantics": "merge",
        "key_names": ["server", "token"],
    }
    assert _TOKEN_CANARY not in repr(preview)  # no value ever


# ---------------------------------------------------------------------------
# Handler-layer -- service.restart (mocked SSH)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_service_restart_happy_path_health_gates() -> None:
    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.side_effect = [_proc(exit_status=0), _proc(stdout="active\n")]
        result = await connector.service_restart(_TARGET, {"unit": "rke2-server"})
    assert result["restarted"] is True
    assert result["unit"] == "rke2-server"
    assert result["is_active"] is True
    cmds = [call.args[1] for call in mock_cmd.await_args_list]
    assert cmds == ["systemctl restart rke2-server", "systemctl is-active rke2-server"]


@pytest.mark.asyncio
async def test_service_restart_reports_inactive_after_restart() -> None:
    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.side_effect = [_proc(exit_status=0), _proc(stdout="activating\n")]
        result = await connector.service_restart(_TARGET, {"unit": "rke2-agent"})
    assert result["restarted"] is True
    assert result["is_active"] is False


@pytest.mark.asyncio
async def test_service_restart_rejects_bad_unit_no_ssh() -> None:
    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        result = await connector.service_restart(_TARGET, {"unit": "nginx"})
        mock_cmd.assert_not_awaited()
    assert result["restarted"] is False
    assert "safety check" in result["error"]


# ---------------------------------------------------------------------------
# Handler-layer -- config.update (mocked SSH)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_config_update_merges_and_writes_atomically() -> None:
    connector = Rke2SshConnector()
    current = "server: https://old\ntoken: " + _TOKEN_CANARY + "\n"
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.side_effect = [
            _proc(stdout=current, exit_status=0),  # read
            _proc(stdout="===RKE2_CONFIG_WRITTEN===\n", exit_status=0),  # write
        ]
        result = await connector.config_update(
            _TARGET,
            {
                "patch": {"server": "https://new", "cluster-cidr": "10.0.0.0/16"},
                "semantics": "merge",
            },
        )
    assert result["updated"] is True
    assert result["path"] == "/etc/rancher/rke2/config.yaml"
    assert result["restart_required"] is True
    # key NAMES only (server changed, cluster-cidr added); token unchanged.
    assert result["changed_keys"] == ["cluster-cidr", "server"]
    # The write script writes 0600 root:root atomically and the merge is
    # backplane-owned (the decoded body carries the preserved token).
    write_call = mock_cmd.await_args_list[1]
    write_cmd = write_call.args[1]
    assert write_cmd.startswith("# meho-rke2-config-update")
    assert "chmod 0600" in write_cmd and "chown root:root" in write_cmd and "mv -f" in write_cmd
    # The new body (with the token) rides on stdin, never in the command:
    # the command is an argument of ``sh -c`` that every login on the node
    # can read in the process list.
    assert _TOKEN_CANARY not in write_cmd
    assert yaml.safe_load(write_call.kwargs["stdin"])["token"] == _TOKEN_CANARY
    # No token value leaks into the result envelope either.
    assert _TOKEN_CANARY not in repr(result)


@pytest.mark.asyncio
async def test_config_update_preserves_existing_token_in_merge() -> None:
    """A merge that doesn't touch the token still writes it back (backplane merge)."""
    connector = Rke2SshConnector()
    current = "token: " + _TOKEN_CANARY + "\n"
    captured: dict[str, str] = {}

    async def _run(target: Any, cmd: str, **kwargs: Any) -> Any:
        if cmd.startswith("if [ -e"):
            return _proc(stdout=current, exit_status=0)
        captured["write"] = kwargs["stdin"]
        return _proc(stdout="===RKE2_CONFIG_WRITTEN===\n", exit_status=0)

    with patch.object(connector, "_run_command", side_effect=_run):
        result = await connector.config_update(_TARGET, {"patch": {"debug": True}})
    assert result["updated"] is True
    assert result["changed_keys"] == ["debug"]
    # The body the backplane composed keeps the pre-existing token key/value.
    parsed = yaml.safe_load(captured["write"])
    assert parsed == {"token": _TOKEN_CANARY, "debug": True}


@pytest.mark.asyncio
async def test_config_update_rejects_out_of_tree_path_no_ssh() -> None:
    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        with pytest.raises(ConfigPathRejectedError):
            await connector.config_update(_TARGET, {"path": "/etc/shadow", "patch": {"a": 1}})
        mock_cmd.assert_not_awaited()


@pytest.mark.asyncio
async def test_config_update_rejects_empty_patch_no_ssh() -> None:
    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        with pytest.raises(Rke2WriteSafetyError, match="patch must be a non-empty object"):
            await connector.config_update(_TARGET, {"patch": {}})
        mock_cmd.assert_not_awaited()


@pytest.mark.asyncio
async def test_config_update_rejects_non_mapping_current_config() -> None:
    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout="- a\n- b\n", exit_status=0)  # a YAML list
        with pytest.raises(Rke2ConfigReadError, match="mapping"):
            await connector.config_update(_TARGET, {"patch": {"a": 1}})
    assert mock_cmd.await_count == 1  # read only, nothing written


@pytest.mark.asyncio
async def test_config_update_absent_file_creates_from_patch() -> None:
    """An absent config (empty read, exit 0) merges onto an empty mapping."""
    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.side_effect = [
            _proc(stdout="", exit_status=0),  # absent -> empty
            _proc(stdout="===RKE2_CONFIG_WRITTEN===\n", exit_status=0),
        ]
        result = await connector.config_update(_TARGET, {"patch": {"server": "https://x"}})
    assert result["updated"] is True
    assert result["changed_keys"] == ["server"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path",
    [
        "/etc/rancher/rke2/rke2.yaml",
        "rke2.yaml",
        "/etc/rancher/rke2/registries.yaml",
        "/etc/rancher/rke2/config.yaml.d/sub/x.yaml",
        "/etc/rancher/rke2/config.yaml.d/../rke2.yaml",
    ],
)
async def test_config_update_refuses_files_other_than_the_server_config(path: str) -> None:
    """RKE2 writes the admin kubeconfig itself; the op may not overwrite it."""
    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        with pytest.raises(ConfigPathRejectedError):
            await connector.config_update(_TARGET, {"path": path, "patch": {"a": 1}})
        mock_cmd.assert_not_awaited()


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (None, "/etc/rancher/rke2/config.yaml"),
        ("config.yaml", "/etc/rancher/rke2/config.yaml"),
        ("config.yaml.d/50-meho.yaml", "/etc/rancher/rke2/config.yaml.d/50-meho.yaml"),
    ],
)
def test_bound_update_config_path_accepts_the_server_config(
    path: str | None, expected: str
) -> None:
    assert bound_update_config_path(path) == expected


@pytest.mark.asyncio
async def test_config_update_invalid_yaml_names_the_line_not_the_token() -> None:
    connector = Rke2SshConnector()
    current = f"server: https://x\ntoken: {_TOKEN_CANARY}: x\n"
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout=current, exit_status=0)
        with pytest.raises(Rke2ConfigReadError, match=r"\(line 2\)") as exc:
            await connector.config_update(_TARGET, {"patch": {"a": 1}})
    assert mock_cmd.await_count == 1  # read only, nothing written
    assert _TOKEN_CANARY not in str(exc.value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("proc", "message"),
    [
        (_proc(stderr="the path leads to /etc/rancher/rke2/rke2.yaml", exit_status=4), "link"),
        (_proc(stderr="no right to list /etc/rancher", exit_status=3), "cannot check"),
        (_proc(stderr="cat: Permission denied", exit_status=1), "could not read"),
        (_proc(stdout="a: 1\n", stderr="partial read", exit_status=0), "could not read"),
    ],
)
async def test_config_update_failed_read_writes_nothing(proc: Any, message: str) -> None:
    """A read that is not known good stops the update: nothing is written."""
    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = proc
        with pytest.raises(Rke2ConfigReadError, match=message):
            await connector.config_update(_TARGET, {"patch": {"a": 1}})
    assert mock_cmd.await_count == 1


def test_atomic_write_script_writes_stdin_into_place(tmp_path: Any) -> None:
    """Run the real script in ``sh`` (``chown`` stubbed: the test is not root)."""
    import os
    import stat
    import subprocess

    folder = tmp_path / "rke2"
    folder.mkdir()
    target_file = folder / "config.yaml"
    target_file.write_text("old: 1\n")
    body = f"token: {_TOKEN_CANARY}\nserver: https://x\n"
    script = "chown() { :; }\n" + _build_atomic_write_script(str(target_file))
    done = subprocess.run(
        ["sh", "-c", script], input=body.encode(), capture_output=True, check=True
    )
    assert done.stdout.decode().strip() == "===RKE2_CONFIG_WRITTEN==="
    assert target_file.read_text() == body
    assert stat.S_IMODE(os.stat(target_file).st_mode) == 0o600
    assert sorted(p.name for p in folder.iterdir()) == ["config.yaml"]  # no temp file left
    assert _TOKEN_CANARY not in script


def test_atomic_write_script_failure_leaves_no_temp_file(tmp_path: Any) -> None:
    import subprocess

    folder = tmp_path / "rke2"
    folder.mkdir()
    target_file = folder / "config.yaml"
    target_file.write_text("old: 1\n")
    script = "chown() { return 1; }\n" + _build_atomic_write_script(str(target_file))
    done = subprocess.run(["sh", "-c", script], input=b"new: 2\n", capture_output=True)
    assert done.returncode != 0
    assert target_file.read_text() == "old: 1\n"
    assert sorted(p.name for p in folder.iterdir()) == ["config.yaml"]


def _preview_ctx(connector: Any, params: dict[str, Any]) -> Any:
    return types.SimpleNamespace(
        params=params,
        target=_TARGET,
        connector_instance=connector,
        operator=None,
    )


@pytest.mark.asyncio
async def test_config_update_preview_reads_the_file_and_names_what_changes() -> None:
    connector = Rke2SshConnector()
    current = f"server: https://old\ntoken: {_TOKEN_CANARY}\ndebug: false\n"
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout=current, exit_status=0)
        preview = await _rke2_config_update_preview(
            _preview_ctx(connector, {"patch": {"server": "https://new", "debug": False, "x": 1}})
        )
    assert mock_cmd.await_args.args[1].startswith("if [ -e ")  # the config.get read
    assert preview == {
        "resource": "config_file",
        "path": "/etc/rancher/rke2/config.yaml",
        "semantics": "merge",
        "key_names": ["debug", "server", "x"],
        "added_keys": ["x"],
        "removed_keys": [],
        "changed_keys": ["server"],
    }
    assert _TOKEN_CANARY not in repr(preview)


@pytest.mark.asyncio
async def test_config_update_preview_shows_replace_dropping_the_token() -> None:
    connector = Rke2SshConnector()
    current = f"server: https://old\ntoken: {_TOKEN_CANARY}\n"
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout=current, exit_status=0)
        preview = await _rke2_config_update_preview(
            _preview_ctx(connector, {"patch": {"server": "https://old"}, "semantics": "replace"})
        )
    assert preview is not None
    assert preview["removed_keys"] == ["token"]
    assert preview["changed_keys"] == []
    assert _TOKEN_CANARY not in repr(preview)


@pytest.mark.asyncio
async def test_config_update_preview_failed_read_raises_not_partial() -> None:

    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout=f"token: {_TOKEN_CANARY}: x\n", exit_status=0)
        with pytest.raises(Rke2ConfigReadError) as exc:
            await _rke2_config_update_preview(_preview_ctx(connector, {"patch": {"a": 1}}))
    assert _TOKEN_CANARY not in str(exc.value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "params",
    [
        {"path": "/etc/rancher/rke2/rke2.yaml", "patch": {"a": 1}},
        {"path": "../../etc/shadow.yaml", "patch": {"a": 1}},
        {"patch": {"a": 1}, "semantics": "append"},
        {"patch": {}},
        {"patch": "a=1"},
    ],
)
async def test_config_update_preview_declines_what_the_run_refuses(params: dict[str, Any]) -> None:
    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        assert await _rke2_config_update_preview(_preview_ctx(connector, params)) is None
        mock_cmd.assert_not_awaited()


@pytest.mark.asyncio
async def test_config_update_preview_names_no_patch_value() -> None:
    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout="server: https://old\n", exit_status=0)
        preview = await _rke2_config_update_preview(
            _preview_ctx(connector, {"patch": {"token": _TOKEN_CANARY}})
        )
    assert preview is not None
    assert preview["added_keys"] == ["token"]
    assert _TOKEN_CANARY not in repr(preview)


def test_config_key_diff_sorts_number_and_text_keys() -> None:
    diff = config_key_diff({1: "a", "b": 2}, {1: "z", "c": 3})
    assert diff == {"added_keys": ["c"], "removed_keys": ["b"], "changed_keys": ["1"]}
    assert changed_config_keys({1: "a", "b": 2}, {1: "z", "c": 3}) == ["1", "b", "c"]


@pytest.mark.asyncio
async def test_config_update_failed_write_raises_with_no_value() -> None:
    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.side_effect = [
            _proc(stdout=f"token: {_TOKEN_CANARY}\n", exit_status=0),
            _proc(stderr="mv: cannot move", exit_status=1),
        ]
        with pytest.raises(Rke2WriteError, match=r"the config write to .* failed: mv") as exc:
            await connector.config_update(_TARGET, {"patch": {"debug": True}})
    assert _TOKEN_CANARY not in str(exc.value)


@pytest.mark.asyncio
async def test_config_update_merge_that_is_not_yaml_raises_before_the_write() -> None:
    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout="", exit_status=0)
        with pytest.raises(Rke2WriteError, match="could not be written as YAML"):
            await connector.config_update(_TARGET, {"patch": {"a": object()}})
    assert mock_cmd.await_count == 1  # read only, nothing written


@pytest.mark.asyncio
async def test_config_update_merge_over_the_size_cap_raises_before_the_write() -> None:
    """A merge the readers would refuse as too large is not written.

    The current file is under 1 MiB, so config.get reads it; the patch makes
    the merged file larger than 1 MiB.
    """
    connector = Rke2SshConnector()
    current = f"token: {_TOKEN_CANARY}\nnote: {'a' * (MAX_YAML_TEXT_BYTES - 1024)}\n"
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout=current, exit_status=0)
        with pytest.raises(
            Rke2WriteError, match=r"is larger than 1 MiB\. Nothing was written"
        ) as exc:
            await connector.config_update(_TARGET, {"patch": {"extra": "b" * 4096}})
    assert mock_cmd.await_count == 1  # read only, nothing written
    assert _TOKEN_CANARY not in str(exc.value)


@pytest.mark.asyncio
async def test_config_update_merge_just_under_the_size_cap_is_written() -> None:
    connector = Rke2SshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.side_effect = [
            _proc(stdout="", exit_status=0),
            _proc(stdout="===RKE2_CONFIG_WRITTEN===\n", exit_status=0),
        ]
        result = await connector.config_update(
            _TARGET, {"patch": {"note": "a" * (MAX_YAML_TEXT_BYTES - 1024)}}
        )
    assert result["updated"] is True
    assert mock_cmd.await_count == 2


@pytest.mark.asyncio
async def test_config_update_merge_the_dump_writes_as_an_alias_raises_before_the_write() -> None:
    """One value used under two keys dumps as an anchor and alias, which the readers refuse."""
    connector = Rke2SshConnector()
    shared = ["10.0.0.1", "10.0.0.2"]
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(stdout="", exit_status=0)
        with pytest.raises(Rke2WriteError, match="anchor or alias"):
            await connector.config_update(
                _TARGET, {"patch": {"tls-san": shared, "node-ip": shared}}
            )
    assert mock_cmd.await_count == 1  # read only, nothing written


_APPROVED_CARD = {
    "resource": "config_file",
    "path": "/etc/rancher/rke2/config.yaml",
    "semantics": "merge",
    "key_names": ["debug"],
    "added_keys": ["debug"],
    "removed_keys": [],
    "changed_keys": [],
}


async def _approved_update(card: dict[str, Any], current: str) -> tuple[Any, AsyncMock]:
    """Run ``config.update`` as the approved run of a request with *card*."""
    from meho_backplane.operations._preview import approved_preview_var

    connector = Rke2SshConnector()
    token = approved_preview_var.set(("rke2.node.config.update", card))
    try:
        with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
            mock_cmd.side_effect = [
                _proc(stdout=current, exit_status=0),
                _proc(stdout="===RKE2_CONFIG_WRITTEN===\n", exit_status=0),
            ]
            try:
                result: Any = await connector.config_update(_TARGET, {"patch": {"debug": True}})
            except Exception as exc:  # the caller checks the error
                result = exc
    finally:
        approved_preview_var.reset(token)
    return result, mock_cmd


@pytest.mark.asyncio
async def test_config_update_approved_run_writes_what_the_card_shows() -> None:
    result, mock_cmd = await _approved_update(_APPROVED_CARD, f"token: {_TOKEN_CANARY}\n")
    assert result["updated"] is True
    assert mock_cmd.await_count == 2


@pytest.mark.asyncio
async def test_config_update_approved_run_refuses_a_file_changed_after_approval() -> None:
    # The file got a debug key after the approval: the run would now change it,
    # not add it, so it is not what the approver saw.
    result, mock_cmd = await _approved_update(
        _APPROVED_CARD, f"token: {_TOKEN_CANARY}\ndebug: false\n"
    )
    assert isinstance(result, Rke2WriteError)
    assert "changed after the approval" in str(result)
    assert _TOKEN_CANARY not in str(result)
    assert mock_cmd.await_count == 1  # read only, nothing written


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "card",
    [
        {},
        {"op_class": "credential_write", "preview_unavailable": True, "preview_error": "x"},
        {**_APPROVED_CARD, "removed_keys": None},
        {k: v for k, v in _APPROVED_CARD.items() if k != "changed_keys"},
    ],
)
async def test_config_update_approved_run_refuses_a_card_with_no_key_lists(
    card: dict[str, Any],
) -> None:
    result, mock_cmd = await _approved_update(card, "server: https://x\n")
    assert isinstance(result, Rke2WriteError)
    assert "does not show which keys" in str(result)
    assert mock_cmd.await_count == 1  # read only, nothing written


@pytest.mark.asyncio
async def test_config_update_card_of_another_op_is_not_read() -> None:
    """A card bound for another op (a composite's sub-op) is not this op's card."""
    from meho_backplane.operations._preview import approved_preview_var

    connector = Rke2SshConnector()
    token = approved_preview_var.set(("rke2.node.service.restart", {}))
    try:
        with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
            mock_cmd.side_effect = [
                _proc(stdout="", exit_status=0),
                _proc(stdout="===RKE2_CONFIG_WRITTEN===\n", exit_status=0),
            ]
            result = await connector.config_update(_TARGET, {"patch": {"debug": True}})
    finally:
        approved_preview_var.reset(token)
    assert result["updated"] is True


def test_config_update_schema_refuses_other_files_before_the_park() -> None:
    op = next(op for op in WRITE_OPS if op.op_id == "rke2.node.config.update")
    validator = jsonschema.Draft202012Validator(op.parameter_schema)
    for path in (
        "/etc/rancher/rke2/rke2.yaml",
        "/etc/rancher/rke2/registries.yaml",
        "/etc/rancher/rke2/config.yaml.d/sub/x.yaml",
    ):
        assert not validator.is_valid({"path": path, "patch": {"a": 1}}), path
    for path in ("/etc/rancher/rke2/config.yaml", "/etc/rancher/rke2/config.yaml.d/50-x.yaml"):
        assert validator.is_valid({"path": path, "patch": {"a": 1}}), path


# ===========================================================================
# Dispatch park -> approve -> execute -> audit (recorded fake-shell SSH)
# ===========================================================================

_SERVER_KEY = asyncssh.generate_private_key("ssh-ed25519")
_CLIENT_KEY = asyncssh.generate_private_key("ssh-ed25519")
_CLIENT_PUB = _CLIENT_KEY.convert_to_public()

_CONNECTOR_ID = "rke2-ssh-1.x"
_TARGET_NAME = "rke2-node-write-e2e"
_OPERATOR_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-0000000024e2")
_OPERATOR = Operator(
    sub="rke2-write-e2e-test",
    name="RKE2 Write E2E Operator",
    email=None,
    raw_jwt="<rke2-write-e2e-raw-jwt>",
    tenant_id=_OPERATOR_TENANT_ID,
    tenant_role=TenantRole.TENANT_ADMIN,
)

_E2E_CURRENT_CONFIG = "server: https://old.example:9345\n"

#: ``(command, stdin)`` of every write script the fake shell ran.
_E2E_WRITES: list[tuple[str, str]] = []


class _FakeShellSSHServer(asyncssh.SSHServer):
    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: Any) -> bool:  # type: ignore[override]
        return bool(key == _CLIENT_PUB)


async def _fake_shell_process_factory(process: Any) -> None:
    raw: str = process.command or ""
    # The connector sends every command as ``sh -c`` with the script as one word.
    cmd = shlex.split(raw)[2] if raw.startswith("sh -c ") else raw
    if cmd.startswith("systemctl restart "):
        process.exit(0)
        return
    if cmd.startswith("systemctl is-active "):
        process.stdout.write("active\n")
        process.exit(0)
        return
    if cmd.startswith("if [ -e "):  # config read
        process.stdout.write(_E2E_CURRENT_CONFIG)
        process.exit(0)
        return
    if cmd.startswith("# meho-rke2-config-update"):  # atomic write script
        # The new body comes on stdin, as the real script reads it.
        _E2E_WRITES.append((cmd, await process.stdin.read()))
        process.stdout.write("===RKE2_CONFIG_WRITTEN===\n")
        process.exit(0)
        return
    process.stderr.write(f"fake-shell: unknown command: {cmd!r}\n")
    process.exit(127)


@pytest.fixture(scope="module")
def event_loop_policy() -> asyncio.DefaultEventLoopPolicy:
    return asyncio.DefaultEventLoopPolicy()


@pytest.fixture
async def fake_shell_server() -> AsyncIterator[types.SimpleNamespace]:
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


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    reset_dispatcher_caches()
    yield
    reset_dispatcher_caches()


async def _seed_target(host: str, port: int) -> TargetORM:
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
            secret_ref="kv/dev/rke2/write-e2e",
            auth_model="shared_service_account",
            vpn_required=False,
            extras={},
            fingerprint={"version": "1.x"},
            notes="seeded by test_connectors_rke2_write",
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        session.expunge(target)
        return target


def _wire_seeded_connector() -> Rke2SshConnector:
    class _SeededRke2Connector(Rke2SshConnector):  # type: ignore[misc]
        async def _auth_config(self, target: Any, operator: Any = None) -> dict[str, Any]:
            return {"username": "root", "client_keys": [_CLIENT_KEY], "known_hosts": None}

    instance = _SeededRke2Connector()
    from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE

    _CONNECTOR_INSTANCE_CACHE[Rke2SshConnector] = instance  # type: ignore[assignment]
    return instance


@pytest.fixture
async def rke2_write_e2e(
    fake_shell_server: types.SimpleNamespace,
) -> AsyncIterator[Rke2SshConnector]:
    set_default_reducer(PassThroughReducer())
    await Rke2SshConnector.register_operations()
    await _seed_target(fake_shell_server.host, fake_shell_server.port)
    connector = _wire_seeded_connector()
    yield connector
    await connector.aclose()


async def _dispatch(op_id: str, params: dict[str, Any], *, approved: bool) -> dict[str, Any]:
    """Dispatch a write op. ``approved=False`` hits the policy gate (parks);
    ``approved=True`` is the approvals-API resume path that runs the handler."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        with bound_target_view(WHOLE_TENANT):
            resolved_target = await resolve_target(session, _OPERATOR.tenant_id, _TARGET_NAME)
    result = await dispatch(
        operator=_OPERATOR,
        connector_id=_CONNECTOR_ID,
        op_id=op_id,
        target=resolved_target,
        params=params,
        _approved=approved,
    )
    dumped: dict[str, Any] = result.model_dump(mode="json")
    return dumped


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "op_id,params",
    [
        ("rke2.node.service.restart", {"unit": "rke2-server"}),
        ("rke2.node.config.update", {"patch": {"debug": True}}),
    ],
)
async def test_write_op_parks_for_user_not_hard_deny(
    rke2_write_e2e: Rke2SshConnector, op_id: str, params: dict[str, Any]
) -> None:
    """An un-approved USER dispatch parks in the approve-queue (not denied, not run)."""
    result = await _dispatch(op_id, params, approved=False)
    assert result["status"] == "awaiting_approval", result
    assert result.get("extras", {}).get("approval_request_id")


@pytest.mark.asyncio
async def test_service_restart_approved_executes_and_audits(
    rke2_write_e2e: Rke2SshConnector,
) -> None:
    op_id = "rke2.node.service.restart"
    sessionmaker = get_sessionmaker()

    async def _count() -> int:
        async with sessionmaker() as session:
            rows = await session.execute(
                select(AuditLog).where(AuditLog.method == "DISPATCH", AuditLog.path == op_id)
            )
            return len(list(rows.scalars().all()))

    baseline = await _count()
    result = await _dispatch(op_id, {"unit": "rke2-server"}, approved=True)
    assert result["status"] == "ok", result.get("error")
    assert result["result"]["restarted"] is True
    assert result["result"]["is_active"] is True
    assert await _count() == baseline + 1


@pytest.mark.asyncio
async def test_config_update_approved_executes_and_redacts(
    rke2_write_e2e: Rke2SshConnector,
) -> None:
    result = await _dispatch(
        "rke2.node.config.update",
        {"patch": {"node-label": ["role=worker"]}, "semantics": "merge"},
        approved=True,
    )
    assert result["status"] == "ok", result.get("error")
    payload = result["result"]
    assert payload["updated"] is True
    assert payload["restart_required"] is True
    assert payload["changed_keys"] == ["node-label"]
    # No file body / value on the returned envelope.
    assert "server" not in payload  # the pre-existing config body is never echoed
    # Over real SSH the body went on stdin, not into the command.
    command, body = _E2E_WRITES[-1]
    assert yaml.safe_load(body) == {
        "server": "https://old.example:9345",
        "node-label": ["role=worker"],
    }
    assert "old.example" not in command


@pytest.mark.asyncio
async def test_config_update_park_shows_the_approver_what_changes(
    rke2_write_e2e: Rke2SshConnector,
) -> None:
    """The stored approval request names the added, changed and removed keys."""
    from uuid import UUID

    from meho_backplane.db.models import ApprovalRequest

    result = await _dispatch(
        "rke2.node.config.update",
        {"patch": {"debug": True}, "semantics": "replace"},
        approved=False,
    )
    assert result["status"] == "awaiting_approval", result
    request_id = UUID(result["extras"]["approval_request_id"])
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        preview = dict(row.proposed_effect)["preview"]
    assert preview["added_keys"] == ["debug"]
    assert preview["removed_keys"] == ["server"]
    assert preview["changed_keys"] == []
    assert "old.example" not in repr(dict(row.proposed_effect))


@pytest.mark.asyncio
async def test_config_update_failed_read_ends_as_an_error_with_an_error_audit_row(
    rke2_write_e2e: Rke2SshConnector, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed update is an error result and an error audit row, never ``ok``."""
    op_id = "rke2.node.config.update"
    monkeypatch.setattr(
        sys.modules[__name__],
        "_E2E_CURRENT_CONFIG",
        f"- {_TOKEN_CANARY}\n",  # a YAML list, not a mapping
    )
    writes_before = len(_E2E_WRITES)

    async def _rows() -> list[AuditLog]:
        async with get_sessionmaker()() as session:
            rows = await session.execute(
                select(AuditLog).where(AuditLog.method == "DISPATCH", AuditLog.path == op_id)
            )
            return list(rows.scalars().all())

    before = {row.id for row in await _rows()}
    result = await _dispatch(op_id, {"patch": {"debug": True}}, approved=True)
    assert result["status"] != "ok", result
    # The op sends a secret, so the answer names the error type, not the host's text.
    assert "Rke2ConfigReadError" in str(result.get("error"))
    assert _TOKEN_CANARY not in repr(result)
    assert len(_E2E_WRITES) == writes_before
    new_rows = [row for row in await _rows() if row.id not in before]
    assert len(new_rows) == 1
    assert new_rows[0].status_code != 200
    assert _TOKEN_CANARY not in repr(new_rows[0].payload)
