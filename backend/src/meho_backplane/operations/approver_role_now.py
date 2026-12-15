# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The role that the person who approved a run approval has at a call.

MEHO reads it from its own sign-in realm with the Keycloak admin client,
the way sign-in gives it. The rules are in ``docs/codebase/run-approvals.md``.

* A read answer is kept for one minute per person and tenant.
* When a read fails or is too slow, the last answer MEHO read for that
  person and tenant counts, however old. The role stored at the approve
  counts only when MEHO has read no answer for them since it started, or
  when no admin client is set up.
* Calls that need the same read wait for one read.
"""

from __future__ import annotations

import asyncio
import functools
import time
import uuid
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from typing import Any, Final, Literal

import structlog

from meho_backplane.auth.jwt import parse_tenant_entry, role_groups_of
from meho_backplane.auth.keycloak_admin import (
    KeycloakAdminClient,
    KeycloakAdminNotConfiguredError,
    KeycloakForbiddenError,
)
from meho_backplane.auth.operator import TenantRole, group_grant
from meho_backplane.auth.realm_users import (
    RealmUserNotFoundError,
    RoleValues,
    has_realm_role,
    role_values,
)
from meho_backplane.auth.tenant_admins import groups_carry_tenant_values
from meho_backplane.settings import Settings, get_settings

__all__ = ["RoleAtCall", "approver_role_now", "warn_if_role_is_not_read"]

_log = structlog.get_logger(__name__)

#: The whole read gives up after this many seconds.
_READ_TIMEOUT_S: Final[float] = 2.5

#: A read answer counts as the role of the day for this many seconds.
_KEEP_S: Final[float] = 60.0

#: After a failed read, MEHO reads again only after this many seconds.
_KEEP_FAILED_S: Final[float] = 5.0

#: The answer whether the realm's groups carry MEHO's values is kept this many seconds.
_REALM_KEEP_S: Final[float] = 600.0

_PLATFORM_ADMIN: Final[str] = "Platform Admin"

#: The log line of a role that could not be read; ``reason`` names the kind.
_NOT_READ: Final[str] = "run_approval_approver_role_not_read"


@dataclass(frozen=True)
class RoleAtCall:
    """The role the approve rule reads at a call (``None``: no role), and where it came from.

    ``realm``: read from the sign-in realm within the last minute.
    ``last_read``: the last answer MEHO read, because the newer read failed.
    ``stored``: the role stored at the approve.
    """

    role: str | None
    source: Literal["realm", "last_read", "stored"]


@dataclass(frozen=True)
class _Answer:
    """A read's answer: the role (``None``: no role); with ``stored``, the stored role counts."""

    role: str | None = None
    stored: bool = False


_Key = tuple[str, uuid.UUID, str]

#: The last answer read per (admin URL, tenant, person): (when read, in
#: monotonic seconds; the answer). It stays until MEHO stops.
_kept: dict[_Key, tuple[float, _Answer]] = {}

#: When the last read of a key failed.
_failed: dict[_Key, float] = {}

#: Whether the realm's groups carry MEHO's values, per admin URL: (when read; the answer).
_realm_kept: dict[str, tuple[float, bool]] = {}

#: The reads and the walks of the realm that run now.
_reading: dict[_Key, asyncio.Task[None]] = {}
_walking: dict[str, asyncio.Task[bool]] = {}


def _forget(running: dict[Any, Any], key: Any, task: asyncio.Task[Any]) -> None:
    if running.get(key) is task:
        del running[key]
    if not task.cancelled():
        task.exception()  # A failure is seen by its waiters; this marks it seen.


async def _shared[K, T](
    running: dict[K, asyncio.Task[T]], key: K, start: Callable[[], Coroutine[Any, Any, T]]
) -> T:
    """Wait for the task of *key*; start it when none runs. All callers wait for one task.

    A caller that stops waiting, for example at its time limit, does not
    stop the task for the others.
    """
    task = running.get(key)
    if task is None:
        task = asyncio.create_task(start())
        running[key] = task
        task.add_done_callback(functools.partial(_forget, running, key))
    return await asyncio.shield(task)


async def _walk(kc: KeycloakAdminClient, admin_url: str) -> bool:
    answer = await groups_carry_tenant_values(kc)
    _realm_kept[admin_url] = (time.monotonic(), answer)
    return answer


async def _realm_uses_values(kc: KeycloakAdminClient, admin_url: str) -> bool:
    """Whether a group of the realm carries MEHO's values. A failed walk raises."""
    kept = _realm_kept.get(admin_url)
    if kept is not None and time.monotonic() - kept[0] < _REALM_KEEP_S:
        return kept[1]
    return await _shared(_walking, admin_url, lambda: _walk(kc, admin_url))


async def _platform_admin(
    kc: KeycloakAdminClient, settings: Settings, person: str, values: RoleValues
) -> bool:
    """Whether sign-in makes the person a platform admin: by the value or by the realm role."""
    if values.platform_admin:
        return True
    role_name = settings.jwt_platform_admin_role_name
    if not role_name:
        return False
    return await has_realm_role(kc, person, role_name)


def _one_role(values: frozenset[str]) -> TenantRole | None:
    """The tenant role when the one value that can be the token's is a known role."""
    if len(values) != 1:
        return None
    try:
        return TenantRole(next(iter(values)))
    except ValueError:
        return None


def _all_name(values: frozenset[str], tenant_id: uuid.UUID) -> bool:
    """Whether every value that can be the token's ``tenant_id`` is *tenant_id*."""
    for value in values:
        try:
            if uuid.UUID(value) != tenant_id:
                return False
        except ValueError:
            return False
    return True


async def _role_of(
    kc: KeycloakAdminClient, settings: Settings, person: str, tenant_id: uuid.UUID
) -> _Answer:
    """The person's role in *tenant_id*, as sign-in gives it."""
    from meho_backplane.operations.approval_queue import approver_role_of

    try:
        values = await role_values(kc, person)
    except RealmUserNotFoundError:
        _log.warning(_NOT_READ, reason="person_not_found")
        return _Answer()
    if values is None:
        return _Answer()
    entries = [e for e in map(parse_tenant_entry, values.tenant_entries) if e is not None]
    if entries:
        # Sign-in refuses a login with two role groups in any one tenant.
        if len({entry.tenant_id for entry in entries}) < len(entries):
            return _Answer()
        if await _platform_admin(kc, settings, person, values):
            return _Answer(role=_PLATFORM_ADMIN)
        mine = [entry for entry in entries if entry.tenant_id == tenant_id]
        if not mine:
            return _Answer()
        return _Answer(role=approver_role_of(group_grant(mine[0].group).role, platform_admin=False))
    if not values.tenant_ids:
        uses = await _realm_uses_values(kc, settings.keycloak_admin_url)
        return _Answer() if uses else _Answer(stored=True)
    # A realm without meho_tenant: sign-in reads tenant_id and tenant_role, and
    # refuses a login in two role groups.
    role = _one_role(values.tenant_roles)
    if (
        len(role_groups_of(values.group_names, settings)) > 1
        or not _all_name(values.tenant_ids, tenant_id)
        or role is None
    ):
        return _Answer()
    if await _platform_admin(kc, settings, person, values):
        return _Answer(role=_PLATFORM_ADMIN)
    return _Answer(role=approver_role_of(role, platform_admin=False))


async def _read(settings: Settings, person: str, tenant_id: uuid.UUID) -> _Answer | None:
    """Read the person's role of the day; ``None`` when the read fails. Never raises."""
    error_class = None
    try:
        kc = KeycloakAdminClient.from_settings(settings)
        async with asyncio.timeout(_READ_TIMEOUT_S), kc:
            return await _role_of(kc, settings, person, tenant_id)
    except TimeoutError:
        reason = "too_slow"
    except KeycloakForbiddenError:
        reason = "forbidden"
    except Exception as exc:
        reason, error_class = "failed", type(exc).__name__
    _log.warning(_NOT_READ, reason=reason, error_class=error_class)
    return None


async def _read_and_keep(settings: Settings, key: _Key, person: str, tenant_id: uuid.UUID) -> None:
    answer = await _read(settings, person, tenant_id)
    if answer is None:
        _failed[key] = time.monotonic()
    else:
        _kept[key] = (time.monotonic(), answer)
        _failed.pop(key, None)


def _admin_client_set_up(settings: Settings) -> bool:
    try:
        KeycloakAdminClient.from_settings(settings)
    except KeycloakAdminNotConfiguredError:
        return False
    return True


def warn_if_role_is_not_read(settings: Settings) -> None:
    """At start: one warning line when no Keycloak admin client is set up.

    Then MEHO does not read the role of the person who approved a run
    approval at the call: the role stored at the approve counts.
    """
    if not _admin_client_set_up(settings):
        _log.warning(
            _NOT_READ,
            reason="no_admin_client",
            detail="the role at the call of the person who approved a run approval is not "
            "read, because no Keycloak admin client is set up; the stored role counts",
        )


async def approver_role_now(
    person: str | None, tenant_id: uuid.UUID, stored_role: str | None
) -> RoleAtCall:
    """The role the approve rule reads for the person who approved, at a call.

    *person* is their Keycloak user id and *stored_role* the role stored at
    the approve. A role of ``None`` means no role: the run approval covers
    no call.
    """
    settings = get_settings()
    if person is None or not _admin_client_set_up(settings):
        return RoleAtCall(stored_role, "stored")
    key = (settings.keycloak_admin_url, tenant_id, person)
    kept = _kept.get(key)
    fresh = kept is not None and time.monotonic() - kept[0] < _KEEP_S
    if not fresh:
        failed_at = _failed.get(key)
        if failed_at is None or time.monotonic() - failed_at >= _KEEP_FAILED_S:
            await _shared(_reading, key, lambda: _read_and_keep(settings, key, person, tenant_id))
        newer = _kept.get(key)
        fresh = newer is not None and newer is not kept
        kept = newer
    if kept is None or kept[1].stored:
        return RoleAtCall(stored_role, "stored")
    return RoleAtCall(kept[1].role, "realm" if fresh else "last_read")
