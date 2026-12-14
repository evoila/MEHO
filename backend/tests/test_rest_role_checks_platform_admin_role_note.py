# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The audit rows of a Platform Admin who acts as an Admin over a lower role group.

A Platform Admin whose role group in the tenant is Readers or Operators
gets the answer of an Admin in the role checks of the REST routes
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`).
The role then comes from the platform admin group, so each stored audit
row of the request carries ``tenant_role_source: platform_admin``, as the
user guide says.

The test reads the rows from the database after the real REST request,
for the eight routes whose own role check reads the role helper, in both
audit modes (with and without the request rows). Controls: an Admin, also
one with the platform admin claim, leaves no note: the role comes from the
role group.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.api.v1 import health as health_module
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.operations.ingest.jobs import reset_job_registry_for_tests
from meho_backplane.settings import get_settings
from tests._hard_to_undo_helpers import register_op
from tests._policy_doors_helpers import doors_env, seed_tenant
from tests._shared_role_check_logins import Login, rest
from tests.test_mcp_door_platform_admin import _TEMPLATE, _built_in_ingest_job, _start_run
from tests.test_mcp_tool_meho_status_vault_role import _patch_vault_steps
from tests.test_rest_role_checks_platform_admin import _GRANT, _GRANTS, _OP, _OWN_CALL

_NOTE = "tenant_role_source"
_NOTE_VALUE = "platform_admin"
_RUNS = "/api/v1/runbooks/runs"
_BLOCKS = "/api/v1/principals/blocked"
_BLOCKED = "person-to-block"

#: The request of one login, after the setup of its route.
Request = Callable[[Login], Any]


def _ingest_job() -> Request:
    job_id = _built_in_ingest_job()
    return lambda login: rest(login, "GET", f"/api/v1/connectors/ingest/jobs/{job_id}")


def _status() -> Request:
    return lambda login: rest(login, "GET", "/api/v1/health")


def _explain() -> Request:
    asyncio.run(register_op(_OP, None))
    return lambda login: rest(login, "POST", "/api/v1/policy/explain", json=_OWN_CALL)


def _unblock() -> Request:
    made = rest(Login("Admins"), "POST", _BLOCKS, json={"sub": _BLOCKED, "reason": "left"})
    assert made.status_code == 201, made.text
    return lambda login: rest(login, "DELETE", f"{_BLOCKS}/{_BLOCKED}")


def _end_run() -> Request:
    run_id = _start_run()
    return lambda login: rest(login, "POST", f"{_RUNS}/{run_id}/abort", json={"reason": "taken"})


def _list_runs() -> Request:
    _start_run()
    return lambda login: rest(login, "GET", _RUNS)


def _template() -> Request:
    _start_run()
    return lambda login: rest(login, "GET", f"/api/v1/runbooks/templates/{_TEMPLATE}")


def _grant() -> Request:
    return lambda login: rest(login, "POST", _GRANTS, json=_GRANT)


#: The eight routes, each with whether it changes something.
_ROUTES: dict[str, tuple[bool, Callable[[], Request]]] = {
    "ingest-job": (False, _ingest_job),
    "status-credential-check": (False, _status),
    "policy-explain": (False, _explain),
    "unblock": (True, _unblock),
    "end-run": (True, _end_run),
    "list-runs": (False, _list_runs),
    "template": (False, _template),
    "standing-grant": (True, _grant),
}


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with doors_env(monkeypatch):
        seed_tenant()
        reset_job_registry_for_tests()
        answer = health_module.VaultStatus(reachable=True, read_ok=True, detail="version=3")
        _patch_vault_steps(monkeypatch, answer)
        yield
        reset_job_registry_for_tests()


def _audit_mode(monkeypatch: pytest.MonkeyPatch, *, retired: bool) -> None:
    """``AUDIT_WRAPPER_ROWS_RETIRED`` off or on (on needs a usage retention)."""
    monkeypatch.setenv("REQUEST_USAGE_RETENTION_DAYS", "30")
    monkeypatch.setenv("AUDIT_WRAPPER_ROWS_RETIRED", "true" if retired else "false")
    get_settings.cache_clear()


def _row_ids() -> set[Any]:
    async def _read() -> set[Any]:
        async with get_sessionmaker()() as session:
            return set((await session.execute(select(AuditLog.id))).scalars().all())

    return asyncio.run(_read())


def _rows_of(sub: str, not_in: set[Any]) -> list[tuple[str, dict[str, Any]]]:
    """The stored rows of *sub* that were not there before: path and payload."""

    async def _read() -> list[tuple[str, dict[str, Any]]]:
        async with get_sessionmaker()() as session:
            query = select(AuditLog).where(AuditLog.operator_sub == sub)
            rows = (await session.execute(query)).scalars().all()
            return [(row.path, dict(row.payload or {})) for row in rows if row.id not in not_in]

    return asyncio.run(_read())


def _request_rows(route: str, login: Login) -> list[tuple[str, dict[str, Any]]]:
    send = _ROUTES[route][1]()
    before = _row_ids()

    got = send(login)

    assert got.status_code in {200, 201}, got.text
    return _rows_of(login.sub, before)


@pytest.mark.parametrize("retired", [False, True], ids=["request-rows", "request-rows-retired"])
@pytest.mark.parametrize("group", ["Readers", "Operators"])
@pytest.mark.parametrize("route", sorted(_ROUTES))
def test_every_stored_row_of_a_platform_admin_over_a_lower_group_has_the_note(
    route: str, group: str, retired: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    _audit_mode(monkeypatch, retired=retired)

    rows = _request_rows(route, Login(group, platform_admin=True))

    if _ROUTES[route][0] or not retired:
        assert rows, "the request stored no audit row"
    assert [(path, payload.get(_NOTE)) for path, payload in rows] == [
        (path, _NOTE_VALUE) for path, _ in rows
    ]


@pytest.mark.parametrize("retired", [False, True], ids=["request-rows", "request-rows-retired"])
@pytest.mark.parametrize("platform_admin", [True, False], ids=["platform-admin", "admin"])
@pytest.mark.parametrize("route", sorted(_ROUTES))
def test_an_admin_of_the_tenant_leaves_no_note(
    route: str, platform_admin: bool, retired: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    _audit_mode(monkeypatch, retired=retired)

    rows = _request_rows(route, Login("Admins", platform_admin=platform_admin))

    if _ROUTES[route][0] or not retired:
        assert rows, "the request stored no audit row"
    assert [path for path, payload in rows if _NOTE in payload] == []
