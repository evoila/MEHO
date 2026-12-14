# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The runbook routes give a Platform Admin the answer of an Admin of the tenant.

The list of the runbook runs, the end of a run and the read of a runbook
template ask whether the caller is an Admin of the tenant. They read the
role every role check reads
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`).

Each request goes through the real REST route with a signed token.

* A Platform Admin whose group in the tenant is Readers or Operators lists
  and ends the runs of other people and reads a template, as an Admin of
  the tenant does.
* Controls: a person who is no Platform Admin keeps the answer of their
  group. An agent login and a service login keep the answer of their own
  role, also with the platform admin claim. In each control the run goes
  on.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from meho_backplane.operations.role_floors import READER_CHANGE_SENTENCE
from tests._policy_doors_helpers import doors_env, seed_tenant
from tests._shared_role_check_logins import MACHINE_LOGINS, Login, rest
from tests.test_mcp_door_platform_admin import _OTHER_PERSON, _TEMPLATE, _start_run
from tests.test_rest_role_checks_platform_admin import AS_AN_ADMIN

_RUNS = "/api/v1/runbooks/runs"
_TEMPLATE_ROUTE = f"/api/v1/runbooks/templates/{_TEMPLATE}"
_PLATFORM_ADMIN_GROUPS = ("Readers", "Operators")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with doors_env(monkeypatch):
        seed_tenant()
        yield


def _listed(login: Login, **query: str) -> dict[str, str]:
    """The runs the list gives *login*: run id and assignee."""
    got = rest(login, "GET", _RUNS, params=query)
    assert got.status_code == 200, got.text
    return {run["run_id"]: run["assigned_to"] for run in got.json()["items"]}


def _state(run_id: str) -> str:
    """The state of the run, as an Admin of the tenant reads it."""
    got = rest(Login("Admins"), "GET", _RUNS)
    (run,) = [run for run in got.json()["items"] if run["run_id"] == run_id]
    return str(run["state"])


def _end(login: Login, run_id: str) -> Any:
    return rest(login, "POST", f"{_RUNS}/{run_id}/abort", json={"reason": "taken over"})


# -- the list of the runs -------------------------------------------------------


@pytest.mark.parametrize(("group", "platform_admin"), AS_AN_ADMIN)
def test_a_platform_admin_lists_the_runs_of_other_people_as_an_admin(
    group: str, platform_admin: bool
) -> None:
    run_id = _start_run()
    login = Login(group, platform_admin=platform_admin)

    every_run = _listed(login)
    of_the_other_person = _listed(login, assignee=_OTHER_PERSON)
    of_nobody = _listed(login, assignee="person-with-no-run")

    assert every_run == of_the_other_person == {run_id: _OTHER_PERSON}
    assert of_nobody == {}


def test_a_person_who_is_no_platform_admin_lists_only_their_own_runs() -> None:
    _start_run()

    reader = rest(Login("Readers"), "GET", _RUNS)

    assert (reader.status_code, reader.json()) == (403, {"detail": "insufficient_role"})
    assert _listed(Login("Operators")) == {}
    assert _listed(Login("Operators"), assignee=_OTHER_PERSON) == {}


@pytest.mark.parametrize("column", MACHINE_LOGINS)
def test_a_machine_login_with_the_platform_admin_claim_lists_only_its_own_runs(
    column: str,
) -> None:
    _start_run()

    reader = rest(Login("Readers", column=column, platform_admin=True), "GET", _RUNS)
    operator = Login("Operators", column=column, platform_admin=True)

    assert (reader.status_code, reader.json()) == (403, {"detail": "insufficient_role"})
    assert _listed(operator) == {}
    assert _listed(operator, assignee=_OTHER_PERSON) == {}


# -- the end of a run -----------------------------------------------------------


@pytest.mark.parametrize(("group", "platform_admin"), AS_AN_ADMIN)
def test_a_platform_admin_ends_the_run_of_another_person_as_an_admin(
    group: str, platform_admin: bool
) -> None:
    run_id = _start_run()

    got = _end(Login(group, platform_admin=platform_admin), run_id)

    assert got.status_code == 200, got.text
    assert (got.json()["run_id"], got.json()["state"]) == (run_id, "abandoned")
    assert _state(run_id) == "abandoned"


def test_a_person_who_is_no_platform_admin_ends_no_run_of_another_person() -> None:
    run_id = _start_run()

    reader = _end(Login("Readers"), run_id)
    operator = _end(Login("Operators"), run_id)

    assert reader.status_code == 403, reader.text
    assert reader.json() == {"detail": "insufficient_role", "message": READER_CHANGE_SENTENCE}
    assert operator.status_code == 403, operator.text
    assert "is not the assignee of run" in operator.json()["detail"]
    assert _state(run_id) == "in_progress"


@pytest.mark.parametrize("column", MACHINE_LOGINS)
def test_a_machine_login_with_the_platform_admin_claim_ends_no_run_of_another_login(
    column: str,
) -> None:
    run_id = _start_run()

    reader = _end(Login("Readers", column=column, platform_admin=True), run_id)
    operator = _end(Login("Operators", column=column, platform_admin=True), run_id)

    assert reader.status_code == 403, reader.text
    assert reader.json()["detail"] == "insufficient_role"
    assert operator.status_code == 403, operator.text
    assert "is not the assignee of run" in operator.json()["detail"]
    assert _state(run_id) == "in_progress"


# -- the read of a template -----------------------------------------------------


@pytest.mark.parametrize("group", _PLATFORM_ADMIN_GROUPS)
def test_a_platform_admin_reads_a_runbook_template_as_an_admin(group: str) -> None:
    _start_run()
    admin = rest(Login("Admins"), "GET", _TEMPLATE_ROUTE)

    got = rest(Login(group, platform_admin=True), "GET", _TEMPLATE_ROUTE)

    assert (admin.status_code, got.status_code) == (200, 200), got.text
    assert got.json() == admin.json()
    assert [step["id"] for step in got.json()["steps"]] == ["step-1", "step-2"]


def test_a_person_who_is_no_platform_admin_reads_no_template_before_their_run_ends() -> None:
    _start_run()

    reader = rest(Login("Readers"), "GET", _TEMPLATE_ROUTE)
    operator = rest(Login("Operators"), "GET", _TEMPLATE_ROUTE)

    assert (reader.status_code, reader.json()) == (403, {"detail": "insufficient_role"})
    assert (operator.status_code, operator.json()) == (403, {"detail": "opacity_floor"})


@pytest.mark.parametrize("column", MACHINE_LOGINS)
def test_a_machine_login_with_the_platform_admin_claim_reads_no_template(column: str) -> None:
    _start_run()

    reader = rest(Login("Readers", column=column, platform_admin=True), "GET", _TEMPLATE_ROUTE)
    operator = rest(Login("Operators", column=column, platform_admin=True), "GET", _TEMPLATE_ROUTE)

    assert (reader.status_code, reader.json()) == (403, {"detail": "insufficient_role"})
    assert (operator.status_code, operator.json()) == (403, {"detail": "opacity_floor"})
