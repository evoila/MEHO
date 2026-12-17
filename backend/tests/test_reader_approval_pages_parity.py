# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The web console and REST give the same answer when a login reads approval requests.

One person, one signed token, both doors: the console approval pages
(``/ui/approvals*``) and REST (``/api/v1/approvals*``).

* A Reader is refused on both doors with ``403 insufficient_role``: the
  list, the card, the row and the full page. A Reader's approve or reject
  click in the console gets the same refusal, not the dialog again, and the
  request stays pending.
* An Operator and an Admin read the requests of their own tenant on both
  doors. A request of a second tenant is in no list and is ``404`` on both.
* A Reader over the click limit still gets ``403 insufficient_role`` on
  approve, reject and "approve in order", never the refused window.
* The bell badge, which every console page loads, shows a Reader no count.
  When the login cannot be checked, the badge is an error, not a count of 0.
"""

from __future__ import annotations

import asyncio
import uuid
import warnings
from datetime import timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
import respx
from fastapi.testclient import TestClient

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequestStatus, Tenant
from meho_backplane.main import app as rest_app
from meho_backplane.operations.approval_rate_limit import TOO_MANY_APPROVAL_STEPS
from meho_backplane.ui.auth import SESSION_COOKIE_NAME
from meho_backplane.ui.auth.session_store import create_session
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, mint_csrf_token
from meho_backplane.ui.routes.approvals import step_limit
from meho_backplane.ui.routes.approvals.step_limit import StepRefusal
from tests._oidc_jwt_helpers import make_rsa_keypair, mint_token, public_jwks
from tests._oidc_jwt_helpers import mock_discovery_and_jwks as mock_jwks
from tests.test_ui_approvals import _request_status, _seed_request
from tests.test_ui_operator_read_floor import _bff_env, _build_app

__all__ = ["_bff_env"]

_TENANT = uuid.UUID("31810000-0000-0000-0000-00000000000a")
_OTHER_TENANT = uuid.UUID("31810000-0000-0000-0000-00000000000b")
_SUB = "parity-person"
_ROLES = (TenantRole.READ_ONLY, TenantRole.OPERATOR, TenantRole.TENANT_ADMIN)
_REFUSED = (403, {"detail": "insufficient_role"})


class _Person:
    """A login with *role*: a console session and a REST token, from the same signed token."""

    def __init__(self, role: TenantRole) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            self.key = make_rsa_keypair(f"parity-{uuid.uuid4().hex[:8]}")
        self.token = mint_token(self.key, sub=_SUB, tenant_id=str(_TENANT), tenant_role=role.value)
        self.session_id = asyncio.run(self._session())
        self.console = TestClient(_build_app(), follow_redirects=False)
        self.console.cookies.set(SESSION_COOKIE_NAME, str(self.session_id))
        self.rest = TestClient(rest_app)

    async def _session(self) -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            decrypted = await create_session(
                session,
                operator_sub=_SUB,
                tenant_id=_TENANT,
                access_token=self.token,
                refresh_token="made-up-refresh-token",
                lifetime=timedelta(hours=1),
            )
            return decrypted.id

    def rest_get(self, path: str) -> Any:
        return self.rest.get(path, headers={"Authorization": f"Bearer {self.token}"})

    def console_post(self, path: str) -> Any:
        csrf = mint_csrf_token(str(self.session_id))
        self.console.cookies.set(CSRF_COOKIE_NAME, csrf)
        return self.console.post(path, headers={CSRF_HEADER_NAME: csrf}, data={})


def _seed_tenants() -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(Tenant(id=_TENANT, slug="parity-a", name="Tenant parity A"))
            session.add(Tenant(id=_OTHER_TENANT, slug="parity-b", name="Tenant parity B"))

    asyncio.run(_do())


def _answer(response: Any) -> tuple[int, Any]:
    try:
        return response.status_code, response.json()
    except ValueError:
        return response.status_code, None


@pytest.fixture
def requests_of_two_tenants() -> tuple[uuid.UUID, uuid.UUID]:
    """A pending request in the person's tenant and one in a second tenant."""
    _seed_tenants()
    own = _seed_request(tenant_id=_TENANT, op_id="parity.box.restart")
    other = _seed_request(tenant_id=_OTHER_TENANT, op_id="parity.other.restart")
    return own, other


@pytest.mark.parametrize("role", _ROLES, ids=lambda role: role.value)
def test_both_doors_give_the_same_answer_to_each_role(
    requests_of_two_tenants: tuple[uuid.UUID, uuid.UUID], role: TenantRole
) -> None:
    own, other = requests_of_two_tenants
    person = _Person(role)
    with respx.mock(assert_all_called=False) as mock:
        mock_jwks(mock, public_jwks(person.key))
        rest_list = person.rest_get("/api/v1/approvals")
        rest_card = person.rest_get(f"/api/v1/approvals/{own}")
        rest_other = person.rest_get(f"/api/v1/approvals/{other}")
        console = {
            path: person.console.get(path)
            for path in (
                "/ui/approvals",
                "/ui/approvals/list",
                f"/ui/approvals/{own}",
                f"/ui/approvals/{own}/row",
            )
        }
        console_other = person.console.get(f"/ui/approvals/{other}")

    if role is TenantRole.READ_ONLY:
        assert [_answer(r) for r in (rest_list, rest_card, rest_other)] == [_REFUSED] * 3
        assert {p: _answer(r) for p, r in console.items()} == dict.fromkeys(console, _REFUSED)
        assert _answer(console_other) == _REFUSED
        return
    assert (rest_list.status_code, rest_card.status_code) == (200, 200)
    assert [item["id"] for item in rest_list.json()] == [str(own)]
    assert {p: r.status_code for p, r in console.items()} == dict.fromkeys(console, 200)
    assert "parity.box.restart" in console["/ui/approvals/list"].text
    assert "parity.other.restart" not in console["/ui/approvals/list"].text
    # A request of a second tenant: not found on both doors.
    assert (rest_other.status_code, console_other.status_code) == (404, 404)


@pytest.mark.parametrize("action", ["approve", "reject"])
def test_a_reader_s_decide_click_is_refused_and_the_request_waits(
    requests_of_two_tenants: tuple[uuid.UUID, uuid.UUID], action: str
) -> None:
    own, _other = requests_of_two_tenants
    person = _Person(TenantRole.READ_ONLY)
    with respx.mock(assert_all_called=False) as mock:
        mock_jwks(mock, public_jwks(person.key))
        response = person.console_post(f"/ui/approvals/{own}/{action}")

    assert _answer(response) == _REFUSED
    assert "Request approved" not in response.text
    assert _request_status(own) == ApprovalRequestStatus.PENDING.value


@pytest.mark.parametrize(
    ("role", "count"),
    [(TenantRole.READ_ONLY, 0), (TenantRole.OPERATOR, 1), (TenantRole.TENANT_ADMIN, 1)],
    ids=["read_only", "operator", "tenant_admin"],
)
def test_the_bell_shows_a_count_only_to_a_login_that_may_read_the_requests(
    requests_of_two_tenants: tuple[uuid.UUID, uuid.UUID], role: TenantRole, count: int
) -> None:
    del requests_of_two_tenants
    person = _Person(role)
    with respx.mock(assert_all_called=False) as mock:
        mock_jwks(mock, public_jwks(person.key))
        response = person.console.get("/ui/approvals/badge")

    assert response.status_code == 200, response.text
    assert f'data-pending-count="{count}"' in response.text


def test_the_bell_is_an_error_when_the_session_cannot_be_checked(
    requests_of_two_tenants: tuple[uuid.UUID, uuid.UUID],
) -> None:
    """The sign-in service does not answer: an error, never a count of 0 like an empty queue."""
    del requests_of_two_tenants
    person = _Person(TenantRole.OPERATOR)
    person.console = TestClient(_build_app(), follow_redirects=False, raise_server_exceptions=False)
    person.console.cookies.set(SESSION_COOKIE_NAME, str(person.session_id))
    with respx.mock(assert_all_called=False):
        response = person.console.get("/ui/approvals/badge")

    assert response.status_code >= 400, response.text
    assert "data-pending-count" not in response.text


@pytest.mark.parametrize("path", ["{own}/approve", "{own}/reject", "in-order"])
def test_a_reader_over_the_click_limit_still_gets_403_and_no_request(
    requests_of_two_tenants: tuple[uuid.UUID, uuid.UUID], path: str
) -> None:
    """The role check comes before the click count: a Reader never sees the refused window.

    The count is made to refuse every click, as for a person over the
    limit. The Reader still gets ``403 insufficient_role``, with htmx, and
    no part of the request: not its operation, not its change ticket.
    """
    own, _other = requests_of_two_tenants
    person = _Person(TenantRole.READ_ONLY)
    over = StepRefusal(status_code=429, text=TOO_MANY_APPROVAL_STEPS, retry_after_seconds=30)
    counted = AsyncMock(return_value=over)
    csrf = mint_csrf_token(str(person.session_id))
    person.console.cookies.set(CSRF_COOKIE_NAME, csrf)
    with (
        respx.mock(assert_all_called=False) as mock,
        patch(f"{step_limit.__name__}.refuse_decision", counted),
    ):
        mock_jwks(mock, public_jwks(person.key))
        response = person.console.post(
            f"/ui/approvals/{path.format(own=own)}",
            headers={CSRF_HEADER_NAME: csrf, "HX-Request": "true"},
            data={"reason": "checked", "work_ref": "CHG-PARITY-1", "step_id": [str(own)]},
        )

    assert _answer(response) == _REFUSED
    assert counted.await_count == 0
    for shown in (
        "parity.box.restart",
        "CHG-PARITY-1",
        str(own),
        "<dialog",
        TOO_MANY_APPROVAL_STEPS,
    ):
        assert shown not in response.text
    assert _request_status(own) == ApprovalRequestStatus.PENDING.value
