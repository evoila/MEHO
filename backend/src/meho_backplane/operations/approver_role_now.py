# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The role that the person who approved a run approval has at a call.

MEHO reads it from its own sign-in realm with the Keycloak admin client,
the way sign-in gives it. The rules are in ``docs/codebase/run-approvals.md``.
Where MEHO cannot ask, the role stored at the approve counts. A realm that
has MEHO's tenant values only on users, and on no group, reads as a realm
that does not use them, so the stored role counts there.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass
from typing import Final

import structlog

from meho_backplane.auth.jwt import _parse_tenant_entry
from meho_backplane.auth.keycloak_admin import (
    KeycloakAdminClient,
    KeycloakAdminNotConfiguredError,
)
from meho_backplane.auth.operator import group_grant
from meho_backplane.auth.realm_users import has_realm_role, role_values
from meho_backplane.auth.tenant_admins import groups_carry_tenant_values
from meho_backplane.settings import Settings, get_settings

__all__ = ["approver_role_now"]

_log = structlog.get_logger(__name__)

#: The whole read gives up after this many seconds.
_READ_TIMEOUT_S: Final[float] = 2.5

#: A person's answer is kept this many seconds.
_KEEP_S: Final[float] = 60.0

#: A failed read is kept only this many seconds.
_KEEP_FAILED_S: Final[float] = 5.0

#: The answer whether the realm's groups carry MEHO's values is kept this many seconds.
_REALM_KEEP_S: Final[float] = 600.0

_PLATFORM_ADMIN: Final[str] = "Platform Admin"


@dataclass(frozen=True)
class _Answer:
    """The role of the day (``None``: no role); with ``stored``, the stored role counts."""

    role: str | None = None
    stored: bool = False
    failed: bool = False


#: The kept answers: (admin URL, tenant, person, stored role is Platform Admin)
#: -> (when read, in monotonic seconds; the answer).
_kept: dict[tuple[str, uuid.UUID, str, bool], tuple[float, _Answer]] = {}

#: The kept realm answers: admin URL -> (when read; the groups carry the values, or ``None``).
_realm_kept: dict[str, tuple[float, bool | None]] = {}


async def _realm_uses_values(kc: KeycloakAdminClient, admin_url: str) -> bool | None:
    """Whether a group of the realm carries MEHO's values; ``None`` when MEHO cannot know."""
    kept = _realm_kept.get(admin_url)
    if kept is not None and time.monotonic() - kept[0] < (
        _REALM_KEEP_S if kept[1] is not None else _KEEP_FAILED_S
    ):
        return kept[1]
    # A walk that does not end, for example past the time limit, counts as failed.
    _realm_kept[admin_url] = (time.monotonic(), None)
    try:
        answer = await groups_carry_tenant_values(kc)
    except Exception as exc:
        _log.info("run_approval_approver_role_not_read", error_class=type(exc).__name__)
        return None
    _realm_kept[admin_url] = (time.monotonic(), answer)
    return answer


async def _role_of(
    kc: KeycloakAdminClient,
    settings: Settings,
    person: str,
    tenant_id: uuid.UUID,
    stored_platform_admin: bool,
) -> _Answer:
    """The person's role in *tenant_id*, as sign-in gives it."""
    values = await role_values(kc, person)
    if values is None:
        return _Answer()
    if not values.tenant_entries:
        if values.tenant_ids:
            return _Answer(stored=True)
        uses = await _realm_uses_values(kc, settings.keycloak_admin_url)
        return _Answer() if uses else _Answer(stored=True, failed=uses is None)
    entries = {_parse_tenant_entry(entry) for entry in values.tenant_entries}
    mine = [entry for entry in entries if entry is not None and entry.tenant_id == tenant_id]
    if len(mine) > 1:
        return _Answer()
    if values.platform_admin:
        return _Answer(role=_PLATFORM_ADMIN)
    role_name = settings.jwt_platform_admin_role_name
    if stored_platform_admin and role_name and await has_realm_role(kc, person, role_name):
        return _Answer(stored=True)
    if not mine:
        return _Answer()
    from meho_backplane.operations.approval_queue import approver_role_of

    return _Answer(role=approver_role_of(group_grant(mine[0].group).role, platform_admin=False))


async def _read(
    settings: Settings, person: str, tenant_id: uuid.UUID, stored_platform_admin: bool
) -> _Answer:
    """Read the person's role of the day. Never raises."""
    try:
        kc = KeycloakAdminClient.from_settings(settings)
    except KeycloakAdminNotConfiguredError:
        return _Answer(stored=True, failed=True)
    try:
        async with asyncio.timeout(_READ_TIMEOUT_S), kc:
            return await _role_of(kc, settings, person, tenant_id, stored_platform_admin)
    except Exception as exc:
        _log.info("run_approval_approver_role_not_read", error_class=type(exc).__name__)
        return _Answer(stored=True, failed=True)


async def approver_role_now(
    person: str | None, tenant_id: uuid.UUID, stored_role: str | None
) -> str | None:
    """The role the approve rule reads for the person who approved, at a call.

    *person* is their Keycloak user id and *stored_role* the role stored at
    the approve. ``None`` means no role: the run approval covers no call.
    """
    if person is None:
        return stored_role
    settings = get_settings()
    stored_platform_admin = stored_role == _PLATFORM_ADMIN
    key = (settings.keycloak_admin_url, tenant_id, person, stored_platform_admin)
    kept = _kept.get(key)
    if kept is not None and time.monotonic() - kept[0] < (
        _KEEP_FAILED_S if kept[1].failed else _KEEP_S
    ):
        answer = kept[1]
    else:
        answer = await _read(settings, person, tenant_id, stored_platform_admin)
        _kept[key] = (time.monotonic(), answer)
    return stored_role if answer.stored else answer.role
