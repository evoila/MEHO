# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Test mode (``YOLO_MODE``): one switch for a whole test install.

When ``YOLO_MODE`` is on, one robot login, named by ``YOLO_MODE_ROBOT_SUB``,
approves and rejects waiting requests in the web console with its session.
No fresh sign-in is asked from it at an approve, also not for its own
change of rights, and the approval row marks its decisions. The robot
login is a person-like Keycloak user that a
robot uses in the console, by the robot's own rules. It keeps its role:
it can do only what its role allows. Every other login keeps every
sign-in rule.

MEHO gets no new way to approve. No MCP tool, REST route or CLI command
reads test mode to approve.

Test mode is off by default. It is read at boot from the settings, and
nothing is stored: a change needs a restart. Each start with test mode on
writes one ``test_mode.on`` audit row and one warning log line.

Where test mode shows:

* the web console shows a red banner on every page (:data:`TEST_MODE_BANNER`,
  :func:`yolo_banner_on`),
* ``/api/v1/health`` shows ``yolo_mode: "on"`` (:func:`yolo_mode_label`),
* the MCP server instructions hold a ``<<TEST_MODE>>`` block,
* ``meho status`` and ``meho login`` print a warning.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Final
from urllib.parse import urlsplit

import structlog

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.settings import Settings

__all__ = [
    "TEST_MODE_AUDIT_PATH",
    "TEST_MODE_BANNER",
    "TEST_MODE_ROBOT_RULE",
    "TEST_MODE_SYSTEM_SUB",
    "YoloModeConfigError",
    "check_yolo_settings",
    "is_test_mode_robot",
    "set_yolo_banner_on",
    "start_yolo_mode",
    "yolo_banner_on",
    "yolo_mode_active",
    "yolo_mode_label",
]

_log = structlog.get_logger(__name__)

#: The sentence of the console banner and of the MCP warning block.
TEST_MODE_BANNER: Final[str] = (
    "Test mode is on. A robot login approves waiting requests on this install. "
    "Do not connect real systems."
)

#: The ``path`` of the audit row written at each start with test mode on.
TEST_MODE_AUDIT_PATH: Final[str] = "test_mode.on"

#: The ``operator_sub`` of that audit row.
TEST_MODE_SYSTEM_SUB: Final[str] = "system:test-mode"

#: The rule named on the decision audit row of a robot approve.
TEST_MODE_ROBOT_RULE: Final[str] = "test_mode:robot_approval"


#: Whether the console shows the red banner. Set once by the boot step.
_banner_on: bool = False


def yolo_banner_on() -> bool:
    """Whether the console shows the test mode banner (set once at boot)."""
    return _banner_on


def set_yolo_banner_on(on: bool) -> None:
    """Set the banner flag. Called by the boot step; also the test seam."""
    global _banner_on
    _banner_on = bool(on)


class YoloModeConfigError(RuntimeError):
    """MEHO refuses to start: the test mode settings are wrong."""


def yolo_mode_active(settings: Settings | None = None) -> bool:
    """Whether test mode is on for this install."""
    if settings is None:
        from meho_backplane.settings import get_settings

        settings = get_settings()
    return settings.yolo_mode is True


def yolo_mode_label(settings: Settings | None = None) -> str:
    """``"on"`` or ``"off"``: the word health and the CLI show."""
    return "on" if yolo_mode_active(settings) else "off"


def is_test_mode_robot(operator: Operator, settings: Settings | None = None) -> bool:
    """Whether *operator* is the robot login of test mode, with test mode on.

    True only when test mode is on, the robot login is set, and the
    login's ``sub`` is exactly that value.
    """
    if settings is None:
        from meho_backplane.settings import get_settings

        settings = get_settings()
    robot_sub = settings.yolo_mode_robot_sub.strip()
    return yolo_mode_active(settings) and bool(robot_sub) and operator.sub == robot_sub


def check_yolo_settings(settings: Settings) -> None:
    """Refuse to start when test mode is on and no robot login is named."""
    if not yolo_mode_active(settings):
        return
    if not settings.yolo_mode_robot_sub.strip():
        raise YoloModeConfigError(
            "YOLO_MODE is on but YOLO_MODE_ROBOT_SUB is not set. Set it to the "
            "sub of the robot login that approves in the web console, or turn "
            "YOLO_MODE off."
        )


def _install_host(settings: Settings) -> str:
    """The host name of the MCP resource URI, lower-cased; empty when unset."""
    from meho_backplane.mcp.auth import mcp_resource_uri

    return (urlsplit(mcp_resource_uri(settings)).hostname or "").lower()


async def _write_start_audit_row(settings: Settings, host: str) -> uuid.UUID:
    """Commit the one ``test_mode.on`` audit row of this start."""
    from meho_backplane.db.engine import get_engine, get_sessionmaker
    from meho_backplane.db.models import AuditEventClass, AuditLog

    audit_id = uuid.uuid4()
    async with get_sessionmaker()() as session:
        session.add(
            AuditLog(
                id=audit_id,
                occurred_at=datetime.now(UTC),
                operator_sub=TEST_MODE_SYSTEM_SUB,
                tenant_id=None,
                event_class=AuditEventClass.SECURITY_EVENT,
                audit_query=False,
                method="INTERNAL",
                path=TEST_MODE_AUDIT_PATH,
                status_code=200,
                duration_ms=Decimal("0"),
                payload={
                    "yolo_mode": "on",
                    "host": host,
                    "robot_sub": settings.yolo_mode_robot_sub.strip(),
                },
            )
        )
        await session.commit()
    # The boot runs before the app serves requests; a test client runs it on
    # its own event loop, so a pooled connection must not be reused across
    # loops. The pool is created again on first use.
    await get_engine().dispose()
    return audit_id


async def start_yolo_mode(settings: Settings) -> None:
    """Check the test mode settings and, with it on, record the start. Boot only.

    With test mode off nothing happens. With it on: the robot login must be
    set (:class:`YoloModeConfigError` otherwise), then one ``test_mode.on``
    audit row and one warning log line are written.
    """
    check_yolo_settings(settings)
    set_yolo_banner_on(yolo_mode_active(settings))
    if not yolo_mode_active(settings):
        return
    host = _install_host(settings)
    audit_id = await _write_start_audit_row(settings, host)
    _log.warning(
        "test_mode_on",
        host=host,
        robot_sub=settings.yolo_mode_robot_sub.strip(),
        audit_id=str(audit_id),
        note=TEST_MODE_BANNER,
    )
