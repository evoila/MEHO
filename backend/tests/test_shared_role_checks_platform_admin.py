# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The shared code behind the doors gives a Platform Admin the answer of an Admin.

Some role checks are in code that the REST routes, the web console and the
MCP tools all call. They read the role every role check reads
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`): a
Platform Admin counts as an Admin in every tenant, whatever their role
group there is.

Each request goes through a real door of the app with a signed token: a
REST route, or ``tools/call`` on ``POST /mcp``.

* A Platform Admin whose group in the tenant is Readers gets the answer
  that an Admin of the tenant gets.
* Controls: a Reader who is no Platform Admin keeps their answer. An agent
  login and a service login keep the answer of their own role, also with
  the platform admin claim.

This file holds the memory scopes and the session store. The other shared
checks are in :mod:`tests.test_shared_role_checks_platform_admin_runs` and
:mod:`tests.test_shared_role_checks_platform_admin_connectors`.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from unittest.mock import patch

import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.memory.rbac import assert_can_promote
from meho_backplane.memory.schemas import MemoryScope
from tests._hard_to_undo_helpers import TENANT
from tests._kb_embedding_stub import fake_embedding_service
from tests._policy_doors_helpers import doors_env, seed_tenant
from tests._shared_role_check_logins import MACHINE_LOGINS, Login, rest

_MEMORY = "/api/v1/memory"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The sign-in settings of the doors, the tenant, and a stand-in for the embedding."""
    with (
        doors_env(monkeypatch),
        patch(
            "meho_backplane.retrieval.indexer.get_embedding_service",
            return_value=fake_embedding_service(),
        ),
    ):
        seed_tenant()
        yield


# -- memory: write and forget ---------------------------------------------------


def _remember(login: Login, scope: str, slug: str, **more: Any) -> Any:
    body = {"scope": scope, "slug": slug, "body": "a note", **more}
    return rest(login, "POST", _MEMORY, json=body)


def _recall(scope: str, slug: str) -> int:
    """The HTTP code an Admin of the tenant gets when they read the memory."""
    return int(rest(Login("Admins"), "GET", f"{_MEMORY}/{scope}/{slug}").status_code)


def test_a_platform_admin_in_the_readers_group_writes_and_forgets_tenant_memory() -> None:
    login = Login("Readers", platform_admin=True)
    admin = _remember(Login("Admins"), "tenant", "note-of-the-admin")

    written = _remember(login, "tenant", "shared-note")
    stored = _recall("tenant", "shared-note")
    forgotten = rest(login, "DELETE", f"{_MEMORY}/tenant/shared-note")

    assert (admin.status_code, written.status_code) == (201, 201), written.text
    assert written.json()["scope"] == "tenant"
    assert stored == 200
    assert forgotten.status_code == 204, forgotten.text
    assert _recall("tenant", "shared-note") == 404


def test_a_reader_who_is_no_platform_admin_writes_and_forgets_no_memory() -> None:
    _remember(Login("Admins"), "tenant", "shared-note")
    login = Login("Readers")

    written = _remember(login, "tenant", "note-of-a-reader")
    forgotten = rest(login, "DELETE", f"{_MEMORY}/tenant/shared-note")

    assert (written.status_code, forgotten.status_code) == (403, 403)
    assert "insufficient_role" in written.text
    assert _recall("tenant", "note-of-a-reader") == 404
    assert _recall("tenant", "shared-note") == 200


@pytest.mark.parametrize("column", MACHINE_LOGINS)
def test_a_machine_login_with_the_platform_admin_claim_writes_memory_as_its_group(
    column: str,
) -> None:
    _remember(Login("Admins"), "tenant", "shared-note")
    operator = Login("Operators", column=column, platform_admin=True)
    reader = Login("Readers", column=column, platform_admin=True)

    tenant_note = _remember(operator, "tenant", "note-of-a-machine")
    forgotten = rest(operator, "DELETE", f"{_MEMORY}/tenant/shared-note")
    reader_note = _remember(reader, "tenant", "note-of-a-machine")

    assert tenant_note.status_code == 403, tenant_note.text
    assert "role=operator cannot write scope=tenant" in tenant_note.json()["detail"]
    assert forgotten.status_code == 403, forgotten.text
    assert "role=operator cannot forget scope=tenant" in forgotten.json()["detail"]
    assert reader_note.status_code == 403
    assert "insufficient_role" in reader_note.text
    assert _recall("tenant", "note-of-a-machine") == 404
    assert _recall("tenant", "shared-note") == 200


# -- memory: promote ------------------------------------------------------------


def _promote(login: Login, scope: str, slug: str, to: str, **more: Any) -> Any:
    return rest(login, "POST", f"{_MEMORY}/{scope}/{slug}/promote", json={"to": to, **more})


#: ``(source scope, target scope, more fields of the promote)``: one case for
#: each role check of the promote.
_PROMOTE_STEPS = (
    ("user", "user-tenant", {}),
    ("user-tenant", "tenant", {}),
    ("user", "user-target", {"target_name": "host-1"}),
)


def _own_note(login: Login, scope: str, slug: str = "my-note") -> None:
    more = {"target_name": "host-1"} if scope == "user-target" else {}
    made = _remember(login, scope, slug, **more)
    assert made.status_code == 201, made.text


@pytest.mark.parametrize(("source", "target", "more"), _PROMOTE_STEPS)
def test_a_platform_admin_in_the_readers_group_promotes_memory_as_an_admin(
    source: str, target: str, more: dict[str, Any]
) -> None:
    admin, login = Login("Admins"), Login("Readers", platform_admin=True)
    _own_note(admin, source, "note-of-the-admin")
    _own_note(login, source)

    of_the_admin = _promote(admin, source, "note-of-the-admin", target, **more)
    got = _promote(login, source, "my-note", target, **more)

    assert of_the_admin.status_code == 200, of_the_admin.text
    assert got.status_code == 200, got.text
    assert got.json()["scope"] == of_the_admin.json()["scope"] == target


@pytest.mark.parametrize("column", MACHINE_LOGINS)
def test_a_machine_login_with_the_platform_admin_claim_promotes_memory_as_its_group(
    column: str,
) -> None:
    login = Login("Operators", column=column, platform_admin=True)
    _own_note(login, "user-tenant")

    got = _promote(login, "user-tenant", "my-note", "tenant")

    assert got.status_code == 403, got.text
    assert got.json()["detail"] == "insufficient_promotion_authority"
    assert _recall("tenant", "my-note") == 404


def _login(group: TenantRole, **fields: Any) -> Operator:
    return Operator(
        sub="p-1",
        name=None,
        email=None,
        raw_jwt="made-up-token",
        tenant_id=TENANT,
        tenant_role=group,
        **fields,
    )


def test_the_promote_to_the_memory_of_a_target_reads_the_same_role() -> None:
    """No door reaches this step today, so the rule itself is asked."""
    step = (MemoryScope.USER_TARGET, MemoryScope.TARGET)
    machine = {"platform_admin": True, "principal_kind": PrincipalKind.AGENT}

    assert_can_promote(_login(TenantRole.TENANT_ADMIN), *step, target_id="host-1")
    assert_can_promote(_login(TenantRole.READ_ONLY, platform_admin=True), *step, target_id="host-1")
    for refused in (_login(TenantRole.OPERATOR), _login(TenantRole.OPERATOR, **machine)):
        with pytest.raises(NotImplementedError):
            assert_can_promote(refused, *step, target_id="host-1")


def test_a_reader_who_is_no_platform_admin_promotes_no_memory() -> None:
    got = _promote(Login("Readers"), "user", "my-note", "user-tenant")

    assert got.status_code == 403
    assert "insufficient_role" in got.text


# -- the session store ----------------------------------------------------------

_SESSIONS = "/api/v1/sessions"
_RETENTION = f"{_SESSIONS}/retention"
_DEFAULT_RETENTION = {"retention_days": 90, "source": "default"}


def test_a_platform_admin_in_the_readers_group_has_the_session_rights_of_an_admin() -> None:
    admin, login = Login("Admins"), Login("Readers", platform_admin=True)
    of_the_admin = rest(admin, "GET", _SESSIONS)

    listed = rest(login, "GET", _SESSIONS)
    changed = rest(login, "PUT", _RETENTION, json={"retention_days": 7})

    assert (of_the_admin.status_code, listed.status_code) == (200, 200), listed.text
    assert listed.json() == of_the_admin.json()
    assert changed.json() == {"retention_days": 7, "source": "tenant"}
    assert rest(admin, "GET", _RETENTION).json() == {"retention_days": 7, "source": "tenant"}


def test_a_reader_who_is_no_platform_admin_lists_no_session_and_sets_no_retention() -> None:
    login = Login("Readers")

    listed = rest(login, "GET", _SESSIONS)
    changed = rest(login, "PUT", _RETENTION, json={"retention_days": 7})

    assert (listed.status_code, changed.status_code) == (403, 403)
    assert listed.json()["detail"] == "insufficient_role"
    assert rest(Login("Admins"), "GET", _RETENTION).json() == _DEFAULT_RETENTION


@pytest.mark.parametrize("column", MACHINE_LOGINS)
def test_a_machine_login_with_the_platform_admin_claim_uses_no_session_store(column: str) -> None:
    login = Login("Operators", column=column, platform_admin=True)

    listed = rest(login, "GET", _SESSIONS)
    changed = rest(login, "PUT", _RETENTION, json={"retention_days": 7})

    assert (listed.status_code, changed.status_code) == (403, 403)
    assert rest(Login("Admins"), "GET", _RETENTION).json() == _DEFAULT_RETENTION
