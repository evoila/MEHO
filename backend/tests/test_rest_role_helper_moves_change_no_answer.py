# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""REST role checks that moved to the role helper and give the answer they gave before.

Four checks inside the REST routes read the one helper now
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`), so
that there is one rule. Their answers are the same:

* the refusal that the re-run of an approved request gives a caller below
  the Operator role: the Reader sentence;
* the three checks that said "an Admin of the tenant, or a platform
  admin": the settings routes, the policy routes and the count of the
  platform admins.

Each request goes through the real REST route with a signed token. Each
test asks as an Admin, as a Platform Admin whose group is Readers, as a
Reader, and as an agent login and a service login with the platform admin
claim.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

from meho_backplane.operations.role_floors import READER_CHANGE_SENTENCE
from tests._hard_to_undo_helpers import TENANT, register_op
from tests._policy_doors_helpers import doors_env, seed_tenant
from tests._shared_role_check_logins import Login, rest
from tests.test_approval_rerun import _park_failed

#: ``(role group, kind of login, platform admin claim)`` of each caller.
_CALLERS: dict[str, tuple[str, str, bool]] = {
    "admin": ("Admins", "personal_agent", False),
    "platform_admin_in_the_readers_group": ("Readers", "personal_agent", True),
    "reader": ("Readers", "personal_agent", False),
    "agent_login_in_the_readers_group": ("Readers", "agent_login", True),
    "service_login_in_the_readers_group": ("Readers", "service_login", True),
    "agent_login_in_the_operators_group": ("Operators", "agent_login", True),
    "service_login_in_the_operators_group": ("Operators", "service_login", True),
}
_ADMINS = {"admin", "platform_admin_in_the_readers_group"}
_READERS = {
    "reader",
    "agent_login_in_the_readers_group",
    "service_login_in_the_readers_group",
}
_REFUSED = (403, {"detail": "insufficient_role"})
_EVERY_CALLER = pytest.mark.parametrize("caller", sorted(_CALLERS))


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with doors_env(monkeypatch):
        seed_tenant()
        yield


def _login(caller: str) -> Login:
    group, column, platform_admin = _CALLERS[caller]
    return Login(group, column=column, platform_admin=platform_admin)


def _answer(response: Any) -> tuple[int, Any]:
    return int(response.status_code), response.json()


# -- the re-run of an approved request --------------------------------------------

_READER_SENTENCE = (403, {"detail": "insufficient_role", "message": READER_CHANGE_SENTENCE})


@_EVERY_CALLER
def test_the_rerun_of_a_request_of_another_login_answers_as_before(caller: str) -> None:
    request_id = asyncio.run(_park_failed(tenant_id=TENANT))
    login = _login(caller)

    of_another_login = rest(login, "POST", f"/api/v1/approvals/{request_id}/rerun", json={})
    not_there = rest(login, "POST", f"/api/v1/approvals/{uuid.uuid4()}/rerun", json={})

    if caller in _READERS:
        # Below the Operator role: the Reader sentence, whether the request is there or not.
        assert _answer(of_another_login) == _READER_SENTENCE
        assert _answer(not_there) == _READER_SENTENCE
    else:
        assert _answer(of_another_login) == (403, {"detail": "not_request_owner"})
        assert _answer(not_there) == (404, {"detail": "approval_request_not_found"})


# -- the settings routes ------------------------------------------------------------


@_EVERY_CALLER
def test_the_settings_routes_answer_as_before(caller: str) -> None:
    login = _login(caller)

    exported = rest(login, "GET", "/api/v1/settings/export")
    history = rest(login, "GET", "/api/v1/settings/history")

    if caller in _ADMINS:
        assert exported.status_code == 200, exported.text
        assert exported.text.startswith("apiVersion: meho.evoila.com/v1")
        assert _answer(history) == (200, [])
    else:
        assert _answer(exported) == _REFUSED
        assert _answer(history) == _REFUSED


# -- the policy routes ----------------------------------------------------------------

_OP = "undo.widget.restart"
_WHAT_IF = {"connector_id": "undo-api-1.0", "op_id": _OP, "groups": ["Operators"]}


@_EVERY_CALLER
def test_the_policy_routes_answer_as_before(caller: str) -> None:
    asyncio.run(register_op(_OP, None))
    login = _login(caller)

    exported = rest(login, "GET", "/api/v1/policy/export")
    history = rest(login, "GET", "/api/v1/policy/history")
    checked = rest(login, "POST", "/api/v1/policy/validate", content=b"policy: v1\n")
    what_if = rest(login, "POST", "/api/v1/policy/explain", json=_WHAT_IF)

    if caller in _ADMINS:
        assert exported.status_code == 200, exported.text
        assert exported.text.startswith("policy: v1")
        assert _answer(history) == (200, [])
        assert _answer(checked) == (
            200,
            {"ok": True, "scope": "tenant", "mistakes": [], "warnings": []},
        )
        assert what_if.status_code == 200, what_if.text
        assert what_if.json()["answer"] == "wait"
    else:
        for response in (exported, history, checked, what_if):
            assert _answer(response) == _REFUSED


# -- the count of the platform admins ---------------------------------------------------


@_EVERY_CALLER
def test_the_count_of_the_platform_admins_answers_as_before(caller: str) -> None:
    got = rest(_login(caller), "GET", "/api/v1/tenants/platform-admins")

    if caller in _ADMINS:
        # The test login system lists no members, so MEHO cannot count them.
        assert _answer(got) == (200, {"platform_admins": None})
    else:
        assert _answer(got) == _REFUSED
