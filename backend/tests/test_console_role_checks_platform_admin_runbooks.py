# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The runbook pages give a Platform Admin the view of an Admin of the tenant.

The runbook pages ask "is the viewer an Admin of the tenant" in their own
code: whose runs the list shows, the row actions of the templates, the full
template or the restricted view, and who may end a run of another person.
They read the role every role check reads
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`): a
Platform Admin counts as an Admin in every tenant, whatever their role
group there is.

Each request goes through the real console route of the app, with a signed
token and a real console session.

* A Platform Admin whose group in the tenant is Readers or Operators gets
  the view of an Admin of the tenant.
* Controls: a person who is no Platform Admin keeps the view of their
  group. An agent login and a service login keep the view of their own
  role, also with the platform admin claim.
"""

from __future__ import annotations

from typing import Any, Final

import pytest

from tests._console_role_check_logins import (
    AS_AN_ADMIN,
    MACHINE_LOGINS,
    Console,
    console_env,
)
from tests._shared_role_check_logins import Login, rest
from tests.test_mcp_door_platform_admin import _OTHER_PERSON, _TEMPLATE, _start_run

pytestmark = pytest.mark.usefixtures(console_env.__name__)

_RUNS: Final = "/ui/runbooks/runs"
_LIST: Final = "/ui/runbooks/list"
_DETAIL: Final = f"/ui/runbooks/{_TEMPLATE}"
#: The row action of a published template: only an Admin gets it.
_ROW_ACTION: Final = f'hx-post="/ui/runbooks/{_TEMPLATE}/deprecate"'
_EVERY_RUN: Final = "Every run in the tenant."
#: The notice of the template page for a viewer who gets no steps.
_RESTRICTED: Final = "Step details are restricted"
#: What the run page says to a person who is not the assignee and no Admin.
_NOT_YOUR_RUN: Final = "This run was reassigned away from you."
_OWN_RUNS: Final = "The runs assigned to you."
#: The logins with only the Operator role: a person, and the two machine
#: logins with the platform admin claim.
_ONLY_OPERATORS: Final = [("person", False), *((column, True) for column in MACHINE_LOGINS)]


def _operator(column: str, platform_admin: bool) -> Console:
    return Console("Operators", platform_admin=platform_admin, column=column)


def _state(run_id: str) -> str:
    """The state of the run, as an Admin of the tenant reads it over REST."""
    got = rest(Login("Admins"), "GET", "/api/v1/runbooks/runs")
    (run,) = [run for run in got.json()["items"] if run["run_id"] == run_id]
    return str(run["state"])


def _end(login: Console, run_id: str) -> Any:
    return login.post(f"{_RUNS}/{run_id}/abort", {"reason": "taken over"})


# -- the list of the runs -------------------------------------------------------


@pytest.mark.parametrize(("group", "platform_admin"), AS_AN_ADMIN)
def test_a_platform_admin_sees_the_runs_of_other_people(group: str, platform_admin: bool) -> None:
    run_id = _start_run()
    login = Console(group, platform_admin=platform_admin)

    page = login.get(_RUNS)
    filtered = login.get(_RUNS, params={"assignee": "person-with-no-run"})

    assert page.status_code == 200, page.text[:300]
    assert _EVERY_RUN in page.text
    assert run_id in page.text and _OTHER_PERSON in page.text
    assert 'aria-label="Filter by assignee"' in page.text
    assert filtered.status_code == 200, filtered.text[:300]
    assert run_id not in filtered.text


@pytest.mark.parametrize(("column", "platform_admin"), _ONLY_OPERATORS)
def test_a_login_with_only_the_operator_role_sees_only_its_own_runs(
    column: str, platform_admin: bool
) -> None:
    run_id = _start_run()
    login = _operator(column, platform_admin)

    page = login.get(_RUNS)
    filtered = login.get(_RUNS, params={"assignee": _OTHER_PERSON})

    assert page.status_code == 200, page.text[:300]
    assert _OWN_RUNS in page.text
    assert 'aria-label="Filter by assignee"' not in page.text
    assert run_id not in page.text
    assert run_id not in filtered.text


# -- the row actions of the templates, and the template page ----------------------


@pytest.mark.parametrize(("group", "platform_admin"), AS_AN_ADMIN)
def test_a_platform_admin_gets_the_row_actions_and_the_full_template(
    group: str, platform_admin: bool
) -> None:
    _start_run()
    login = Console(group, platform_admin=platform_admin)

    listed = login.get(_LIST)
    detail = login.get(_DETAIL)

    assert listed.status_code == 200, listed.text[:300]
    assert _ROW_ACTION in listed.text
    assert detail.status_code == 200, detail.text[:300]
    assert _RESTRICTED not in detail.text


@pytest.mark.parametrize(("column", "platform_admin"), _ONLY_OPERATORS)
def test_a_login_with_only_the_operator_role_gets_no_row_action_and_the_restricted_view(
    column: str, platform_admin: bool
) -> None:
    _start_run()
    login = _operator(column, platform_admin)

    listed = login.get(_LIST)
    detail = login.get(_DETAIL)

    assert listed.status_code == 200, listed.text[:300]
    assert _TEMPLATE in listed.text
    assert _ROW_ACTION not in listed.text
    assert detail.status_code == 200, detail.text[:300]
    assert _RESTRICTED in detail.text


# -- the end of a run of another person -----------------------------------------


@pytest.mark.parametrize(("group", "platform_admin"), AS_AN_ADMIN)
def test_a_platform_admin_ends_the_run_of_another_person(group: str, platform_admin: bool) -> None:
    run_id = _start_run()

    got = _end(Console(group, platform_admin=platform_admin), run_id)

    assert got.status_code == 200, got.text[:300]
    assert _NOT_YOUR_RUN not in got.text
    assert _state(run_id) == "abandoned"


@pytest.mark.parametrize(("column", "platform_admin"), _ONLY_OPERATORS)
def test_a_login_with_only_the_operator_role_ends_no_run_of_another_person(
    column: str, platform_admin: bool
) -> None:
    run_id = _start_run()

    got = _end(_operator(column, platform_admin), run_id)

    assert got.status_code == 200, got.text[:300]
    assert _NOT_YOUR_RUN in got.text
    assert _state(run_id) == "in_progress"


@pytest.mark.parametrize("column", ["person", *MACHINE_LOGINS])
def test_a_login_with_only_the_reader_role_opens_no_runbook_page(column: str) -> None:
    run_id = _start_run()
    login = Console("Readers", platform_admin=column != "person", column=column)

    pages = [login.get(_RUNS), login.get(_LIST), login.get(_DETAIL)]
    ended = _end(login, run_id)

    assert [(page.status_code, page.json()["detail"]) for page in pages] == [
        (403, "operator_required")
    ] * 3
    assert ended.status_code == 403, ended.text[:300]
    assert _state(run_id) == "in_progress"
