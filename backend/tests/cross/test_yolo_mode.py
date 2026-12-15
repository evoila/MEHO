# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Test mode (``YOLO_MODE``) at boot, in the MCP instructions, and the guard.

* **Settings** -- off by default; both values read from the environment.
* **Boot** -- test mode on without a robot login refuses the start; each
  start with test mode on writes one ``test_mode.on`` audit row; a start
  with it off writes none; on, off and on again all start.
* **Robot check** -- only the named login, only while test mode is on.
* **MCP** -- the ``<<TEST_MODE>>`` block is in the server instructions
  only while test mode is on.
* **Guard** -- no REST route, MCP tool or CLI command that approves reads
  test mode. MEHO gets no new way to approve.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.main import app
from meho_backplane.mcp.server import TEST_MODE_BLOCK_START, _test_mode_band
from meho_backplane.settings import get_settings
from meho_backplane.yolo_mode import (
    TEST_MODE_AUDIT_PATH,
    TEST_MODE_BANNER,
    YoloModeConfigError,
    check_yolo_settings,
    is_test_mode_robot,
    start_yolo_mode,
    yolo_mode_label,
)

_REPO = Path(__file__).resolve().parents[3]
_SRC = _REPO / "backend" / "src" / "meho_backplane"
_ROBOT = "robot-sub-1"


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", "https://meho.test")
    monkeypatch.setenv("MCP_RESOURCE_URI", "")
    monkeypatch.delenv("YOLO_MODE", raising=False)
    monkeypatch.delenv("YOLO_MODE_ROBOT_SUB", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _turn_on(monkeypatch: pytest.MonkeyPatch, robot: str = _ROBOT) -> None:
    monkeypatch.setenv("YOLO_MODE", "true")
    monkeypatch.setenv("YOLO_MODE_ROBOT_SUB", robot)
    get_settings.cache_clear()


def _turn_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("YOLO_MODE", raising=False)
    monkeypatch.delenv("YOLO_MODE_ROBOT_SUB", raising=False)
    get_settings.cache_clear()


def _operator(sub: str) -> Operator:
    return Operator(
        sub=sub,
        raw_jwt="header.payload.signature",
        tenant_id=uuid.uuid4(),
        tenant_role=TenantRole.OPERATOR,
    )


async def _start_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        return list(
            (
                await session.execute(select(AuditLog).where(AuditLog.path == TEST_MODE_AUDIT_PATH))
            ).scalars()
        )


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def test_settings_default_off() -> None:
    settings = get_settings()
    assert settings.yolo_mode is False
    assert settings.yolo_mode_robot_sub == ""
    assert yolo_mode_label() == "off"


def test_settings_read_both_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YOLO_MODE", "true")
    monkeypatch.setenv("YOLO_MODE_ROBOT_SUB", f" {_ROBOT} ")
    get_settings.cache_clear()
    settings = get_settings()
    assert settings.yolo_mode is True
    assert settings.yolo_mode_robot_sub == _ROBOT
    assert yolo_mode_label() == "on"


def test_the_delegated_decision_setting_is_gone() -> None:
    assert "approval_allow_delegated_decision" not in type(get_settings()).model_fields
    pattern = re.compile(r"APPROVAL_ALLOW_DELEGATED_DECISION")
    # ``removed_variables`` is the one module that names old variables.
    hits = [
        p
        for p in _SRC.rglob("*.py")
        if p.name != "removed_variables.py" and pattern.search(p.read_text(encoding="utf-8"))
    ]
    assert hits == []


# ---------------------------------------------------------------------------
# Boot
# ---------------------------------------------------------------------------


def test_refuses_test_mode_without_a_robot_login(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YOLO_MODE", "true")
    get_settings.cache_clear()
    with pytest.raises(YoloModeConfigError, match="YOLO_MODE_ROBOT_SUB is not set"):
        check_yolo_settings(get_settings())


def test_lifespan_refuses_test_mode_without_a_robot_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("YOLO_MODE", "true")
    monkeypatch.setenv("YOLO_MODE_ROBOT_SUB", "  ")
    get_settings.cache_clear()
    with pytest.raises(YoloModeConfigError), TestClient(app):
        pass
    assert asyncio.run(_start_rows()) == []


@pytest.mark.asyncio
async def test_start_on_off_on_writes_one_row_per_on_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _turn_on(monkeypatch)
    await start_yolo_mode(get_settings())
    assert len(await _start_rows()) == 1

    _turn_off(monkeypatch)
    await start_yolo_mode(get_settings())
    assert len(await _start_rows()) == 1

    _turn_on(monkeypatch)
    await start_yolo_mode(get_settings())
    rows = await _start_rows()
    assert len(rows) == 2
    for row in rows:
        assert row.payload["yolo_mode"] == "on"
        assert row.payload["host"] == "meho.test"
        assert row.payload["robot_sub"] == _ROBOT
        assert row.operator_sub == "system:test-mode"


@pytest.mark.asyncio
async def test_start_with_test_mode_on_logs_one_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    from structlog.testing import capture_logs

    _turn_on(monkeypatch)
    with capture_logs() as captured:
        await start_yolo_mode(get_settings())
    events = [e for e in captured if e["event"] == "test_mode_on"]
    assert len(events) == 1
    assert events[0]["log_level"] == "warning"


def test_lifespan_with_test_mode_on_starts_and_writes_the_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _turn_on(monkeypatch)
    with TestClient(app):
        pass
    assert len(asyncio.run(_start_rows())) == 1


# ---------------------------------------------------------------------------
# Robot check
# ---------------------------------------------------------------------------


def test_robot_check_needs_test_mode_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YOLO_MODE_ROBOT_SUB", _ROBOT)
    get_settings.cache_clear()
    assert is_test_mode_robot(_operator(_ROBOT)) is False


def test_robot_check_matches_only_the_named_login(monkeypatch: pytest.MonkeyPatch) -> None:
    _turn_on(monkeypatch)
    assert is_test_mode_robot(_operator(_ROBOT)) is True
    assert is_test_mode_robot(_operator("someone-else")) is False
    assert is_test_mode_robot(_operator(_ROBOT.upper())) is False


# ---------------------------------------------------------------------------
# MCP instructions
# ---------------------------------------------------------------------------


def test_mcp_band_only_while_test_mode_is_on(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _test_mode_band() == ""
    _turn_on(monkeypatch)
    band = _test_mode_band()
    assert band.startswith(TEST_MODE_BLOCK_START)
    assert TEST_MODE_BANNER in band


def test_session_instructions_hold_the_band_only_while_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from meho_backplane.mcp import server

    async def _instructions() -> str | None:
        return await server._session_instructions(_operator("agent-1"))

    async def _empty_preamble(_operator: Operator) -> object:
        return SimpleNamespace(
            text="", dropped_slugs=[], kept_slugs=[], oversize_slugs=[], conventions_tokens=0
        )

    async def _no_memory(_operator: Operator) -> str:
        return ""

    monkeypatch.setattr(server, "_session_preamble", _empty_preamble)
    monkeypatch.setattr("meho_backplane.recall.memory_band", _no_memory)
    off = asyncio.run(_instructions()) or ""
    assert TEST_MODE_BLOCK_START not in off
    _turn_on(monkeypatch)
    on = asyncio.run(_instructions()) or ""
    assert on.startswith(TEST_MODE_BLOCK_START)
    assert on.count(TEST_MODE_BLOCK_START) == 1


@pytest.mark.parametrize(("mode", "shown"), [("off", False), ("on", True)])
def test_meho_status_shows_test_mode_only_while_on(
    monkeypatch: pytest.MonkeyPatch, mode: str, shown: bool
) -> None:
    """With test mode off, the agent's ``meho_status`` answer is as before."""
    from meho_backplane.mcp.tools import meho_status

    class _Health:
        def model_dump(self, mode: str) -> dict[str, object]:
            return {"sandbox_mode": "off", "yolo_mode": health_mode}

    health_mode = mode

    async def _build(_operator: Operator) -> _Health:
        return _Health()

    monkeypatch.setattr(meho_status, "build_health_response", _build)
    payload = asyncio.run(meho_status._meho_status_handler(_operator("agent-1"), {}))
    assert ("yolo_mode" in payload) is shown
    assert payload["sandbox_mode"] == "off"


# ---------------------------------------------------------------------------
# Guard: no new way to approve
# ---------------------------------------------------------------------------

#: The REST routes, MCP code and CLI commands that approve or refuse an approve.
_APPROVE_PATHS: tuple[Path, ...] = (
    _SRC / "api" / "v1" / "approvals.py",
    _SRC / "gateway",
    _SRC / "mcp" / "human_only.py",
    _SRC / "mcp" / "handlers.py",
    _SRC / "mcp" / "tools" / "approvals.py",
    _REPO / "cli" / "internal" / "cmd" / "approvals",
)

_TEST_MODE_WORDS = re.compile(r"yolo|test_mode|test-mode|testmode", re.IGNORECASE)


def test_no_approve_path_outside_the_console_reads_test_mode() -> None:
    files: list[Path] = []
    for path in _APPROVE_PATHS:
        assert path.exists(), path
        files.extend([path] if path.is_file() else sorted(path.rglob("*.*")))
    hits = sorted(
        str(f.relative_to(_REPO))
        for f in files
        if f.suffix in {".py", ".go"} and _TEST_MODE_WORDS.search(f.read_text(encoding="utf-8"))
    )
    assert hits == []
