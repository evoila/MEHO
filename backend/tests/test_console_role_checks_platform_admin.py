# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The role checks inside the web console pages give a Platform Admin the answer of an Admin.

Many console pages pass the shared role check of the console and then ask
for the role again in their own code: may the person open a write page or
send a form, and which buttons of an Admin does a read page show. These
checks read the role every role check reads
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`): a
Platform Admin counts as an Admin in every tenant, whatever their role
group there is.

Each request goes through the real console route of the app, with a signed
token and a real console session.

* A Platform Admin whose group in the tenant is Readers or Operators gets
  the answer that an Admin of the tenant gets.
* Controls: a person who is no Platform Admin keeps the answer of their
  group. An agent login and a service login keep the answer of their own
  role, also with the platform admin claim.

This file holds the pages that need no stored data. The pages of a target
are in :mod:`tests.test_console_role_checks_platform_admin_targets`, and the
runbook pages in :mod:`tests.test_console_role_checks_platform_admin_runbooks`.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Any, Final

import pytest

from tests._console_role_check_logins import (
    AS_AN_ADMIN,
    MACHINE_LOGINS,
    PLATFORM_ADMINS,
    Console,
    console_env,
)
from tests._hard_to_undo_helpers import TENANT
from tests.test_ui_references import _seed_audit

pytestmark = pytest.mark.usefixtures(console_env.__name__)

#: The answer of the shared role check of the console to a Reader: a page, and a form.
_NO_READER_PAGE: Final = "operator_required"
_NO_READER_FORM: Final = "insufficient_role"
_TARGET_WRITE: Final = "re-probe requires tenant_admin"
_AGENT_WRITE: Final = "agent_write_requires_tenant_admin"
#: A refusal that is a console page or a part of one, not JSON.
_HTML: Final = ""
_SESSION_ID: Final = "0b0d5a8e-5d3b-4d57-9c0e-1f1f3a8e2c11"


@dataclass(frozen=True)
class Check:
    """One page or form of the console, and what each role group gets from it."""

    #: The row of the work list, and the page or form.
    name: str
    path: str
    #: The HTTP code of the answer of an Admin of the tenant.
    admin: int
    #: The ``detail`` of the ``403`` of a Reader who is no Platform Admin.
    reader: str
    #: The same for an Operator; ``None`` when an Operator gets the page.
    operator: str | None
    form: dict[str, str] | None = None
    #: A text that only the page of an Admin holds.
    shows: str = ""
    #: The ``detail`` of the ``403`` of a machine login, when the page is for
    #: people only; ``None`` when a machine login gets the role answer.
    machine: str | None = None

    def ask(self, login: Console) -> Any:
        """The answer of *login*. ``{sub}`` in a form value is the login's own name."""
        if self.form is None:
            return login.get(self.path)
        form = {name: value.format(sub=login.sub) for name, value in self.form.items()}
        return login.post(self.path, form)

    def refusal_of(self, group: str) -> str | None:
        return self.reader if group == "Readers" else self.operator


def _admin_only(name: str, path: str, detail: str, **more: Any) -> Check:
    """A page or form that only an Admin may use; *detail* is the refusal of everyone else."""
    return Check(name, path, 200, detail, detail, **more)


CHECKS: Final[tuple[Check, ...]] = (
    # Row 1: the write pages and forms behind the target role check.
    _admin_only("1-target-create", "/ui/connectors/create", _TARGET_WRITE),
    _admin_only("1-target-import", "/ui/connectors/import", _TARGET_WRITE),
    _admin_only("1-connector-ingest", "/ui/connectors/registry/ingest", _TARGET_WRITE),
    _admin_only("1-policy-overrides", "/ui/connectors/overrides", _TARGET_WRITE),
    _admin_only("1-scheduler-create", "/ui/scheduler/create", _TARGET_WRITE),
    _admin_only(
        "1-convention-create",
        "/ui/conventions/create",
        _TARGET_WRITE,
        machine="human_principal_required",
    ),
    Check(
        "1-policy",
        "/ui/policy",
        200,
        _NO_READER_PAGE,
        "The policy page needs the tenant_admin role.",
    ),
    _admin_only(
        "1-event-source-new",
        "/ui/event-sources/new",
        _TARGET_WRITE,
        machine="human_principal_required",
    ),
    _admin_only("1-broadcast-overrides", "/ui/broadcast/overrides", _HTML),
    _admin_only(
        "1-scheduler-validate-cron",
        "/ui/scheduler/validate-cron",
        _TARGET_WRITE,
        form={"cron": "* * * * *"},
    ),
    Check(
        "1-corpus-register",
        "/ui/corpus/collections/register",
        200,
        _NO_READER_PAGE,
        _TARGET_WRITE,
    ),
    Check(
        "1-target-probe",
        "/ui/connectors/no-such-target/probe",
        404,
        _TARGET_WRITE,
        _TARGET_WRITE,
        form={},
    ),
    # Row 2: the Admin buttons of the read pages.
    Check("2-targets", "/ui/connectors", 200, _NO_READER_PAGE, None, shows="Create target"),
    Check(
        "2-connectors",
        "/ui/connectors/registry",
        200,
        _NO_READER_PAGE,
        None,
        shows='hx-get="/ui/connectors/registry/ingest"',
    ),
    Check(
        "2-conventions",
        "/ui/conventions",
        200,
        _NO_READER_PAGE,
        None,
        shows='hx-get="/ui/conventions/create"',
    ),
    Check(
        "2-scheduler",
        "/ui/scheduler",
        200,
        _NO_READER_PAGE,
        None,
        shows='hx-get="/ui/scheduler/create"',
    ),
    Check(
        "2-event-sources",
        "/ui/event-sources",
        200,
        _NO_READER_PAGE,
        None,
        shows='href="/ui/event-sources/new"',
    ),
    Check(
        "2-corpus-collections",
        "/ui/corpus/collections",
        200,
        _NO_READER_PAGE,
        None,
        shows='hx-get="/ui/corpus/collections/register"',
    ),
    Check(
        "2-topology",
        "/ui/topology",
        200,
        _NO_READER_PAGE,
        None,
        shows='hx-get="/ui/topology/edges/bulk"',
    ),
    # Row 3: the write pages of Agents, and the Blocked people page.
    Check("3-agent-create", "/ui/agents/create", 200, _NO_READER_PAGE, _AGENT_WRITE),
    Check(
        "3-principal-register",
        "/ui/agents/principals/register",
        200,
        _NO_READER_PAGE,
        _AGENT_WRITE,
    ),
    _admin_only("3-blocked-people", "/ui/blocked-people", _AGENT_WRITE),
    # Row 4: the Admin buttons of the Agents pages.
    Check("4-agents", "/ui/agents", 200, _NO_READER_PAGE, None, shows="+ New agent"),
    Check(
        "4-principals",
        "/ui/agents/principals",
        200,
        _NO_READER_PAGE,
        None,
        shows='hx-get="/ui/agents/principals/register"',
    ),
    # Row 5: the start of an agent run. The form names no input, so it
    # answers 422 after the role check. A run that starts is in
    # tests/test_ui_agent_run_console.py.
    Check(
        "5-agent-run",
        "/ui/agents/no-such-agent/run",
        422,
        _NO_READER_FORM,
        None,
        form={},
    ),
    # Row 6: the grants of the agents.
    _admin_only("6-agent-grants", "/ui/agents/grants", "agent_grants_require_tenant_admin"),
    # Row 9: the replay page of a session, in Audit.
    _admin_only("9-audit-replay", f"/ui/audit/sessions/{_SESSION_ID}/replay", _HTML),
    # Row 10: the recent operations of the home page.
    Check("10-recent-operations", "/ui/dashboard/recent-operations", 200, _HTML, None),
    # Row 16: the button "Register a collection" of the Docs Corpus page.
    Check(
        "16-corpus",
        "/ui/corpus",
        200,
        _NO_READER_PAGE,
        None,
        shows=">Register a collection</a>",
    ),
    # Row 17: a new knowledge entry.
    Check(
        "17-kb-new",
        "/ui/kb/new",
        204,
        _NO_READER_FORM,
        "tenant_admin_required",
        form={"slug": "note-of-{sub}", "title": "A note", "body": "A plain text."},
    ),
    # Rows 18 and 19: the Keycloak forms.
    _admin_only(
        "18-keycloak-user-create",
        "/ui/keycloak/users/create",
        "keycloak user management requires tenant_admin",
    ),
    _admin_only(
        "19-keycloak-client-scope-create",
        "/ui/keycloak/client-scopes/create",
        "keycloak authoring requires tenant_admin",
    ),
    # Row 22: the choice "Fill in the form" of the settings page of a new install.
    _admin_only("22-settings-fill-in-form", "/ui/settings", _HTML, shows="Fill in the form"),
    # Rows 23 and 24: the Topology forms.
    _admin_only(
        "23-topology-annotate",
        "/ui/topology/edges/annotate",
        "curated-edge writes require tenant_admin",
    ),
    _admin_only(
        "23-topology-bulk",
        "/ui/topology/edges/bulk",
        "curated-edge writes require tenant_admin",
    ),
    Check(
        "24-topology-refresh",
        "/ui/topology/refresh/no-such-target",
        404,
        "topology refresh requires operator",
        None,
        form={},
    ),
)
_IDS: Final = [check.name for check in CHECKS]


def _refused(got: Any, detail: str, check: Check) -> None:
    """*got* is the ``403`` with *detail*, and it holds nothing of the Admin's page."""
    assert got.status_code == 403, (check.name, got.status_code, got.text[:300])
    if detail:
        assert got.json()["detail"] == detail, check.name
    if check.shows:
        assert check.shows not in got.text, check.name


def _answered_as(got: Any, group: str, check: Check) -> None:
    """*got* is what a login with only the role of *group* gets from *check*."""
    detail = check.refusal_of(group)
    if detail is not None:
        _refused(got, detail, check)
        return
    assert got.status_code == check.admin, (check.name, got.status_code, got.text[:300])
    if check.shows:
        assert check.shows not in got.text, check.name


@pytest.mark.parametrize("group", PLATFORM_ADMINS)
@pytest.mark.parametrize("check", CHECKS, ids=_IDS)
def test_a_platform_admin_gets_the_page_of_an_admin(check: Check, group: str) -> None:
    admin = check.ask(Console("Admins"))

    got = check.ask(Console(group, platform_admin=True))

    assert admin.status_code == check.admin, (check.name, admin.text[:300])
    assert got.status_code == check.admin, (check.name, got.status_code, got.text[:300])
    if check.shows:
        assert check.shows in admin.text, check.name
        assert check.shows in got.text, check.name


@pytest.mark.parametrize("group", PLATFORM_ADMINS)
@pytest.mark.parametrize("check", CHECKS, ids=_IDS)
def test_a_person_who_is_no_platform_admin_keeps_the_answer_of_the_group(
    check: Check, group: str
) -> None:
    got = check.ask(Console(group))

    _answered_as(got, group, check)


@pytest.mark.parametrize("column", MACHINE_LOGINS)
@pytest.mark.parametrize("group", PLATFORM_ADMINS)
@pytest.mark.parametrize("check", CHECKS, ids=_IDS)
def test_a_machine_login_with_the_platform_admin_claim_keeps_its_own_role(
    check: Check, group: str, column: str
) -> None:
    got = check.ask(Console(group, platform_admin=True, column=column))

    if check.machine is not None:
        _refused(got, check.machine, check)
        return
    _answered_as(got, group, check)


# -- the replay link in the drawer of an audit row (row 11) ---------------------

_REPLAY_LINK: Final = 'aria-label="Replay agent session"'
_NO_REPLAY: Final = "Session replay requires the tenant_admin role"


def _drawer(login: Console) -> Any:
    """The drawer of an audit row that belongs to an agent session, as *login* gets it."""
    row = _seed_audit(tenant_id=TENANT, agent_session_id=uuid.UUID(_SESSION_ID))
    return login.get(f"/ui/audit/show/{row.id}")


@pytest.mark.parametrize(("group", "platform_admin"), AS_AN_ADMIN)
def test_a_platform_admin_gets_the_replay_link_in_the_drawer_of_an_audit_row(
    group: str, platform_admin: bool
) -> None:
    drawer = _drawer(Console(group, platform_admin=platform_admin))

    assert drawer.status_code == 200, drawer.text[:300]
    assert _REPLAY_LINK in drawer.text
    assert f"/ui/audit/sessions/{_SESSION_ID}/replay" in drawer.text
    assert _NO_REPLAY not in drawer.text


@pytest.mark.parametrize("column", ["person", *MACHINE_LOGINS])
def test_a_login_with_only_the_operator_role_gets_no_replay_link_in_the_drawer(
    column: str,
) -> None:
    drawer = _drawer(Console("Operators", platform_admin=column != "person", column=column))

    assert drawer.status_code == 200, drawer.text[:300]
    assert _REPLAY_LINK not in drawer.text
    assert _NO_REPLAY in drawer.text


# -- the role on the account page ------------------------------------------------


def _account_roles(login: Console) -> tuple[str, list[str]]:
    """The badge "role" of the account page, and the roles in its list of tenants."""
    page = login.get("/ui/account")
    assert page.status_code == 200, page.text[:300]
    (badge,) = re.findall(r'data-field="role">([a-z_]+)<', page.text)
    return badge, re.findall(r'data-field="tenant-role">([a-z_]+)<', page.text)


@pytest.mark.parametrize(("group", "role"), [("Readers", "read_only"), ("Operators", "operator")])
def test_the_account_page_shows_the_role_that_meho_decides_with(group: str, role: str) -> None:
    """The list of tenants on the same page keeps the role group of each tenant."""
    platform_admin = _account_roles(Console(group, platform_admin=True))
    person = _account_roles(Console(group))
    machine = _account_roles(Console(group, platform_admin=True, column="service_login"))

    assert platform_admin == ("tenant_admin", [role])
    assert person == (role, [role])
    assert machine == (role, [role])


# -- checks that move to the helper and keep their answers ----------------------

_UNMARK: Final = "/ui/connectors/no-such-target/high-risk/unmark"
_UNMARK_FORM: Final = {"reason": "a plain test box", "target_id": _SESSION_ID}
_UNMARK_REFUSAL: Final = "this needs a tenant admin or a Platform Admin"
_NOT_A_PERSON: Final = "human_principal_required"

#: ``(name, role group, platform admin claim, kind of login)`` of each login.
_LOGINS: Final = (
    ("admin", "Admins", False, "person"),
    ("platform-admin-reader", "Readers", True, "person"),
    ("platform-admin-operator", "Operators", True, "person"),
    ("operator", "Operators", False, "person"),
    ("reader", "Readers", False, "person"),
    ("service-admin-with-the-claim", "Admins", True, "service_login"),
    ("service-reader-with-the-claim", "Readers", True, "service_login"),
    ("agent-reader-with-the-claim", "Readers", True, "agent_login"),
)


def _answers(ask: Any) -> dict[str, tuple[int, str]]:
    """The HTTP code and the ``detail`` (for JSON) of the answer to each login."""
    answers = {}
    for name, group, platform_admin, column in _LOGINS:
        got = ask(Console(group, platform_admin=platform_admin, column=column))
        is_json = got.headers.get("content-type", "").startswith("application/json")
        detail = got.json()["detail"] if is_json else ""
        answers[name] = (got.status_code, detail if isinstance(detail, str) else "")
    return answers


def test_the_take_off_of_the_high_risk_mark_answers_each_login_as_before() -> None:
    """The check "tenant admin or Platform Admin" reads the one role helper (row 25)."""
    answers = _answers(lambda login: login.post(_UNMARK, _UNMARK_FORM))

    # The target is not there, so a login that passes the check gets 404.
    passed = (404, "")
    refused = (403, _UNMARK_REFUSAL)
    assert answers["admin"] == passed
    assert answers["platform-admin-reader"] == passed
    assert answers["platform-admin-operator"] == passed
    assert answers["operator"] == refused
    assert answers["reader"] == refused
    assert answers["service-reader-with-the-claim"] == refused
    assert answers["agent-reader-with-the-claim"] == refused
    status, detail = answers["service-admin-with-the-claim"]
    assert status == 403 and detail.startswith(_NOT_A_PERSON)


def test_the_settings_page_answers_each_login_as_before() -> None:
    """The check "tenant admin or platform admin" reads the one role helper (row 27)."""
    pages = _answers(lambda login: login.get("/ui/settings"))
    exports = _answers(lambda login: login.get("/ui/settings/export"))
    landings = _answers(lambda login: login.get("/ui/"))

    for name in ("admin", "platform-admin-reader", "platform-admin-operator"):
        assert pages[name] == (200, ""), name
        assert exports[name][0] == 200, name
        # A new install sends a settings admin to the settings page.
        assert landings[name][0] == 303, name
    for name in ("operator", "reader"):
        assert pages[name] == (403, ""), name
        assert exports[name] == (403, "insufficient_role"), name
    assert landings["operator"][0] == 200
    for name in (
        "service-admin-with-the-claim",
        "service-reader-with-the-claim",
        "agent-reader-with-the-claim",
    ):
        assert pages[name][0] == 403 and pages[name][1].startswith(_NOT_A_PERSON), name
        assert exports[name][0] == 403 and exports[name][1].startswith(_NOT_A_PERSON), name
        assert landings[name][0] != 303, name
