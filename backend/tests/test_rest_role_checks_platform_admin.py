# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The role checks inside the REST routes give a Platform Admin the answer of an Admin.

Some REST routes pass the shared role check of the route and then ask for
the role again in the route function. These checks read the role every
role check reads
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`): a
Platform Admin counts as an Admin in every tenant, whatever their role
group there is.

Each request goes through the real REST route of the app with a signed
token.

* A Platform Admin whose group in the tenant is Readers or Operators gets
  the answer that an Admin of the tenant gets.
* Controls: a person who is no Platform Admin keeps the answer of their
  group. An agent login and a service login keep the answer of their own
  role, also with the platform admin claim.

This file holds the ingest job of a built-in connector, ``policy explain``
for one's own call, the role floor of a standing grant, and the confirm of
the groups of a tenant import. The
other routes are in :mod:`tests.test_rest_role_checks_platform_admin_runbooks`,
:mod:`tests.test_rest_role_checks_platform_admin_unblock` and
:mod:`tests.test_rest_role_checks_platform_admin_status`.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.connectors.topology.ops import (
    TOPOLOGY_CREATE_NODE_OP_ID,
    TOPOLOGY_GRAPH_CONNECTOR_ID,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ServicePrincipalGrant
from meho_backplane.operations.ingest.jobs import reset_job_registry_for_tests
from meho_backplane.operations.role_floors import READER_CHANGE_SENTENCE
from tests._hard_to_undo_helpers import TENANT, register_op
from tests._policy_doors_helpers import doors_env, seed_tenant
from tests._shared_role_check_logins import MACHINE_LOGINS, Login, rest
from tests.test_api_v1_connectors_group_attributes import _CONFIRM, _group, _seed_rows
from tests.test_mcp_door_platform_admin import _built_in_ingest_job

#: ``(role group, platform admin)``: an Admin of the tenant, and the two
#: platform admins who get the Admin's answer.
AS_AN_ADMIN = [("Admins", False), ("Readers", True), ("Operators", True)]
_LOWER_GROUPS = ("Readers", "Operators")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with doors_env(monkeypatch):
        seed_tenant()
        reset_job_registry_for_tests()
        yield
        reset_job_registry_for_tests()


# -- the ingest job of a built-in connector --------------------------------------

_JOBS = "/api/v1/connectors/ingest/jobs"


@pytest.mark.parametrize(("group", "platform_admin"), AS_AN_ADMIN)
def test_a_platform_admin_reads_a_built_in_ingest_job_as_an_admin(
    group: str, platform_admin: bool
) -> None:
    job_id = _built_in_ingest_job()

    got = rest(Login(group, platform_admin=platform_admin), "GET", f"{_JOBS}/{job_id}")

    assert got.status_code == 200, got.text
    assert (got.json()["job_id"], got.json()["status"]) == (job_id, "running")


@pytest.mark.parametrize("group", _LOWER_GROUPS)
def test_a_person_who_is_no_platform_admin_reads_no_built_in_ingest_job(group: str) -> None:
    job_id = _built_in_ingest_job()

    got = rest(Login(group), "GET", f"{_JOBS}/{job_id}")

    assert (got.status_code, got.json()) == (403, {"detail": "insufficient_role"})


@pytest.mark.parametrize("column", MACHINE_LOGINS)
@pytest.mark.parametrize("group", _LOWER_GROUPS)
def test_a_machine_login_with_the_platform_admin_claim_reads_no_built_in_ingest_job(
    group: str, column: str
) -> None:
    job_id = _built_in_ingest_job()

    got = rest(Login(group, column=column, platform_admin=True), "GET", f"{_JOBS}/{job_id}")

    assert (got.status_code, got.json()) == (403, {"detail": "insufficient_role"})


# -- policy explain for one's own call --------------------------------------------

_OP = "undo.widget.restart"
_OWN_CALL = {"connector_id": "undo-api-1.0", "op_id": _OP, "me": True}


def _explain_own_call(login: Login) -> Any:
    return rest(login, "POST", "/api/v1/policy/explain", json=_OWN_CALL)


def _without_the_asker(answer: dict[str, Any]) -> dict[str, Any]:
    """The answer without the block that shows the role group of the one who asks."""
    return {name: value for name, value in answer.items() if name != "asker"}


@pytest.mark.parametrize("group", _LOWER_GROUPS)
def test_a_platform_admin_asks_why_their_own_call_waits_as_an_admin(group: str) -> None:
    asyncio.run(register_op(_OP, None))
    admin = _explain_own_call(Login("Admins"))

    got = _explain_own_call(Login(group, platform_admin=True))

    assert (admin.status_code, got.status_code) == (200, 200), got.text
    assert got.json()["answer"] == "wait"
    assert _without_the_asker(got.json()) == _without_the_asker(admin.json())


def test_a_reader_who_is_no_platform_admin_asks_as_a_reader() -> None:
    asyncio.run(register_op(_OP, None))

    got = _explain_own_call(Login("Readers"))

    assert got.status_code == 200, got.text
    assert got.json()["asker"]["role"] == "read_only"


@pytest.mark.parametrize("column", MACHINE_LOGINS)
def test_a_machine_login_with_the_platform_admin_claim_asks_as_its_group(column: str) -> None:
    asyncio.run(register_op(_OP, None))

    reader = _explain_own_call(Login("Readers", column=column, platform_admin=True))
    operator = _explain_own_call(Login("Operators", column=column, platform_admin=True))

    assert reader.status_code == 200, reader.text
    assert reader.json()["asker"]["role"] == "read_only"
    assert operator.status_code == 200, operator.text
    assert operator.json()["asker"]["role"] == "operator"


# -- the role floor of a standing grant ---------------------------------------------

_GRANTS = "/api/v1/service-principals/grants"
#: A grant for an operation that needs the Admin role from the person who makes it.
_GRANT = {
    "principal_sub": "svc:deploy-bot",
    "op_id": TOPOLOGY_CREATE_NODE_OP_ID,
    "connector_id": TOPOLOGY_GRAPH_CONNECTOR_ID,
    "reason": "unattended build",
}


def _stored_grants() -> list[tuple[str, str]]:
    """The operation and the maker of each stored standing grant."""

    async def _read() -> list[tuple[str, str]]:
        async with get_sessionmaker()() as session:
            rows = (await session.execute(select(ServicePrincipalGrant))).scalars().all()
            return [(row.op_id, row.created_by_sub) for row in rows]

    return asyncio.run(_read())


@pytest.mark.parametrize(("group", "platform_admin"), AS_AN_ADMIN)
def test_a_platform_admin_makes_a_grant_for_an_operation_with_an_admin_floor(
    group: str, platform_admin: bool
) -> None:
    login = Login(group, platform_admin=platform_admin)

    got = rest(login, "POST", _GRANTS, json=_GRANT)

    assert got.status_code == 201, got.text
    assert _stored_grants() == [(TOPOLOGY_CREATE_NODE_OP_ID, login.sub)]


def test_a_person_who_is_no_platform_admin_makes_no_grant_below_the_floor() -> None:
    operator = rest(Login("Operators"), "POST", _GRANTS, json=_GRANT)
    reader = rest(Login("Readers"), "POST", _GRANTS, json=_GRANT)

    assert operator.status_code == 403, operator.text
    assert operator.json()["detail"].startswith("role_floor_required: ")
    assert "needs the tenant_admin role; your role is operator" in operator.json()["detail"]
    assert reader.status_code == 403, reader.text
    assert reader.json() == {"detail": "insufficient_role", "message": READER_CHANGE_SENTENCE}
    assert _stored_grants() == []


@pytest.mark.parametrize("column", MACHINE_LOGINS)
def test_a_machine_login_with_the_platform_admin_claim_makes_no_grant(column: str) -> None:
    got = rest(Login("Operators", column=column, platform_admin=True), "POST", _GRANTS, json=_GRANT)

    assert got.status_code == 403, got.text
    assert got.json()["detail"].startswith("human_principal_required: ")
    assert _stored_grants() == []


# -- the confirm of a tenant import ---------------------------------------------


def _confirmed_by() -> str | None:
    return asyncio.run(_group()).attributes_confirmed_by


def _confirm(login: Login) -> Any:
    return rest(login, "POST", _CONFIRM, json={"as_suggested": True})


@pytest.mark.parametrize(("group", "platform_admin"), AS_AN_ADMIN)
def test_a_platform_admin_confirms_a_group_of_a_tenant_import_as_an_admin(
    group: str, platform_admin: bool
) -> None:
    asyncio.run(_seed_rows(tenant_id=TENANT))
    login = Login(group, platform_admin=platform_admin)

    got = _confirm(login)

    assert got.status_code == 200, got.text
    assert _confirmed_by() == login.sub


_NEEDS_ADMIN = "confirming a group of a tenant import needs the Admin role in that tenant."


@pytest.mark.parametrize(
    ("group", "detail"),
    [
        pytest.param("Readers", "insufficient_role", id="Readers"),
        pytest.param("Operators", _NEEDS_ADMIN, id="Operators"),
    ],
)
def test_a_person_who_is_no_platform_admin_confirms_no_group_of_a_tenant_import(
    group: str, detail: str
) -> None:
    asyncio.run(_seed_rows(tenant_id=TENANT))

    got = _confirm(Login(group))

    assert got.status_code == 403, got.text
    assert got.json()["detail"] == detail
    assert _confirmed_by() is None


@pytest.mark.parametrize("column", MACHINE_LOGINS)
def test_a_machine_login_with_the_platform_admin_claim_confirms_no_group(column: str) -> None:
    asyncio.run(_seed_rows(tenant_id=TENANT))

    got = _confirm(Login("Operators", column=column, platform_admin=True))

    assert got.status_code == 403, got.text
    assert got.json()["detail"].startswith("human_principal_required: ")
    assert _confirmed_by() is None
