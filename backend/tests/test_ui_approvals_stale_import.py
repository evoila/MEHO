# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approvals list offers no approve for an out-of-date policy import (#8034).

A policy import is planned against the stored policy (``based_on``). When
the stored policy changed after that, the import cannot run, and the
approve refuses the click. The list now says so before the click:

* the row gets no "Waiting for you" badge and is not put first;
* the row says in plain words why nobody can approve it;
* the "approve in order" window counts the step as one the person may not
  approve.

The list reads the stored policy once for the page, never once per row.
The request window still lets a person who may decide the request deny
it, and the click on a stale import is still refused.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
import respx
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.policy.apply import (
    FILE_HASH_DIFFERS,
    INSTALL_POLICY_CHANGED,
    NO_PLAN_NOBODY_APPROVES,
    POLICY_APPLY_OP_ID,
)
from meho_backplane.connectors.policy.apply_card import PLANNED_WITH_INSTALL_KEY
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import (
    ApprovalRequest,
    ApprovalRequestStatus,
    Tenant,
    TenantPolicy,
)
from meho_backplane.operations.approval_deciders import CANNOT_TELL
from meho_backplane.operations.approval_queue import (
    ApprovePolicy,
    RightsChangeApprovalError,
    approve_request,
)
from meho_backplane.operations.approval_rights import (
    ApproveRightReason,
    approve_right,
    approve_right_on_list,
    cannot_run_on_list,
)
from meho_backplane.policy.document import canonical_sha256
from meho_backplane.policy.service import POLICY_CHANGED, limits_sha256_of
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth import SESSION_COOKIE_NAME
from meho_backplane.ui.auth.flow import clear_discovery_cache
from meho_backplane.ui.auth.session_store import create_session, reset_fernet_cache_for_testing
from meho_backplane.ui.auth.verifier_store import reset_verifier_store_for_testing
from meho_backplane.ui.routes.approvals import routes
from meho_backplane.ui.routes.approvals.in_order import _right_if_pending
from meho_backplane.ui.routes.approvals.waiting import WaitingFirstPager
from meho_backplane.ui.templating import reset_templating_for_testing
from tests._console_app import console_app
from tests.conftest import DEFAULT_AUDIENCE, DEFAULT_ISSUER

from ._fresh_sign_in_proof import fresh_proof

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_ADMIN_SUB = "admin-b"
_RESOLVE_OPERATOR = "meho_backplane.ui.routes.approvals.routes.lift_ui_operator"
#: The shared soft lift the Pending tab uses for the "waiting for you" order.
_SOFT_LIFT = "meho_backplane.ui.roles.lift_ui_operator"
_HX_HEADERS = {"HX-Request": "true"}

#: The tenant's stored policy when the import was planned, and after a change.
_PLANNED_ON: dict[str, Any] = {
    "policy": "v1",
    "classifications": [{"match": {"op": "polapi.*"}, "category": "network"}],
}
_CHANGED: dict[str, Any] = {
    "policy": "v1",
    "classifications": [{"match": {"op": "polapi.*"}, "category": "storage"}],
}
_INSTALL: dict[str, Any] = {"policy": "v1", "classifications": []}
_FILE_SHA = "a" * 64


@pytest.fixture(autouse=True)
def _console_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin the console's settings, and start each test from clean caches."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", DEFAULT_ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", DEFAULT_AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", "http://backplane.test")
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", "test-client-secret")
    resets = (
        get_settings.cache_clear,
        reset_fernet_cache_for_testing,
        reset_verifier_store_for_testing,
        reset_templating_for_testing,
        clear_discovery_cache,
        clear_jwks_cache,
        reset_engine_for_testing,
    )
    for reset in resets:
        reset()
    yield
    for reset in resets:
        reset()


def _admin(tenant_id: uuid.UUID = _TENANT_A, **changes: Any) -> Operator:
    """An admin in the web console, signed in just now: they may approve an import."""
    fields: dict[str, Any] = {
        "sub": _ADMIN_SUB,
        "raw_jwt": "header.payload.signature",
        "tenant_id": tenant_id,
        "tenant_role": TenantRole.TENANT_ADMIN,
        "web_session": True,
        "auth_time": int(time.time()),
        "acr": "1",
        "sid": "kc-sid-1",
    }
    fields.update(changes)
    return Operator(**fields)


def _card(**changes: Any) -> dict[str, Any]:
    card: dict[str, Any] = {
        "scope": "tenant",
        "file_sha256": _FILE_SHA,
        "based_on": canonical_sha256(_PLANNED_ON),
        "mistakes": [],
        "no_change": False,
        "diff": {},
        PLANNED_WITH_INSTALL_KEY: limits_sha256_of(_INSTALL),
    }
    card.update(changes)
    return card


def _params() -> dict[str, Any]:
    """The params of an import planned against :data:`_PLANNED_ON`."""
    return {
        "scope": "tenant",
        "file": "policy: v1\n",
        "file_sha256": _FILE_SHA,
        "based_on": canonical_sha256(_PLANNED_ON),
    }


def _import_row(
    *,
    tenant_id: uuid.UUID = _TENANT_A,
    card: dict[str, Any] | None = None,
    params: Any = None,
    created_at: datetime | None = None,
) -> ApprovalRequest:
    """A waiting import, asked by another admin and planned against :data:`_PLANNED_ON`."""
    return ApprovalRequest(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        principal_sub="admin-a",
        principal_kind=PrincipalKind.USER.value,
        op_id=POLICY_APPLY_OP_ID,
        connector_id="policy-1.x",
        params_hash="0" * 64,
        params=params if params is not None else _params(),
        proposed_effect={
            "op_id": POLICY_APPLY_OP_ID,
            "safety_level": "dangerous",
            "registered_level": "dangerous",
            "preview": card if card is not None else _card(),
        },
        status=ApprovalRequestStatus.PENDING.value,
        created_at=created_at or datetime(2026, 6, 15, 12, 0, tzinfo=UTC),
        expires_at=datetime.now(UTC) + timedelta(days=1),
    )


# ---------------------------------------------------------------------------
# The answer for one row, from the policy read once
# ---------------------------------------------------------------------------


def test_a_fresh_import_may_be_approved() -> None:
    policy = ApprovePolicy(_INSTALL, _PLANNED_ON)

    right = approve_right_on_list(_admin(), _import_row(), policy=policy)

    assert right.may_approve is True
    assert right.reason == ApproveRightReason.OK


def test_a_stale_import_may_not_be_approved_and_says_why() -> None:
    policy = ApprovePolicy(_INSTALL, _CHANGED)

    right = approve_right_on_list(_admin(), _import_row(), policy=policy)

    assert right.may_approve is False
    assert right.reason == ApproveRightReason.CANNOT_RUN
    assert right.message == POLICY_CHANGED


def test_the_request_window_answer_stays_so_the_admin_can_still_deny() -> None:
    # The window asks approve_right: the admin may decide, so Deny stays.
    # It shows the stale reason from who_may_decide next to it.
    right = approve_right(_admin(), _import_row(), policy=ApprovePolicy(_INSTALL, _CHANGED))

    assert right.may_approve is True


def test_an_import_whose_install_limits_changed_may_not_be_approved() -> None:
    changed_install = {**_INSTALL, "limits": {"runs_at_once": {"Operator": []}}}
    policy = ApprovePolicy(changed_install, _PLANNED_ON)

    right = approve_right_on_list(_admin(), _import_row(), policy=policy)

    assert right.may_approve is False
    assert right.message == INSTALL_POLICY_CHANGED


def test_an_install_import_compares_the_install_policy() -> None:
    card = _card(scope="install", based_on=canonical_sha256(_INSTALL))
    card.pop(PLANNED_WITH_INSTALL_KEY)
    params = {"scope": "install", "file_sha256": _FILE_SHA, "based_on": canonical_sha256(_INSTALL)}
    row = _import_row(card=card, params=params)
    platform_admin = _admin(platform_admin=True)

    fresh = approve_right_on_list(platform_admin, row, policy=ApprovePolicy(_INSTALL, _CHANGED))
    stale = approve_right_on_list(platform_admin, row, policy=ApprovePolicy(_CHANGED, None))

    assert fresh.may_approve is True
    assert stale.message == POLICY_CHANGED


def test_a_tenant_with_no_stored_policy_counts_as_none() -> None:
    params = {"scope": "tenant", "file_sha256": _FILE_SHA, "based_on": canonical_sha256(None)}

    right = approve_right_on_list(
        _admin(), _import_row(params=params), policy=ApprovePolicy(_INSTALL, None)
    )

    assert right.may_approve is True


@pytest.mark.parametrize(
    ("card", "params", "refusal"),
    [
        ({}, None, NO_PLAN_NOBODY_APPROVES),
        (None, ["not", "a", "mapping"], FILE_HASH_DIFFERS),
        (None, {"scope": "tenant"}, FILE_HASH_DIFFERS),
    ],
    ids=["card-without-plan", "params-a-list", "params-without-hashes"],
)
def test_a_broken_card_or_params_is_refused(card: Any, params: Any, refusal: str) -> None:
    row = _import_row(card=card, params=params)

    right = approve_right_on_list(_admin(), row, policy=ApprovePolicy(_INSTALL, _PLANNED_ON))

    assert right.may_approve is False
    assert right.message == refusal


def test_a_check_that_fails_gives_cannot_tell() -> None:
    row = _import_row(card=_card(mistakes=5))  # not a list: the check raises

    right = approve_right_on_list(_admin(), row, policy=ApprovePolicy(_INSTALL, _PLANNED_ON))

    assert right.may_approve is False
    assert right.message == CANNOT_TELL


def test_a_request_of_another_tenant_is_never_offered() -> None:
    # The policy read is tenant A's: it says nothing about tenant B's import.
    row = _import_row(tenant_id=_TENANT_B)

    assert cannot_run_on_list(row, _TENANT_A, ApprovePolicy(_INSTALL, _PLANNED_ON)) == CANNOT_TELL


def test_a_machine_login_keeps_its_own_refusal() -> None:
    agent = _admin(principal_kind=PrincipalKind.AGENT)

    right = approve_right_on_list(agent, _import_row(), policy=ApprovePolicy(_INSTALL, _CHANGED))

    assert right.reason == ApproveRightReason.NOT_A_PERSON


def test_another_operation_is_not_touched() -> None:
    row = _import_row()
    row.op_id = "polapi.vm.list"

    assert cannot_run_on_list(row, _TENANT_A, ApprovePolicy(_INSTALL, _CHANGED)) is None


def test_the_list_order_and_the_in_order_window_skip_a_stale_import() -> None:
    fresh = _import_row(card=_card(based_on=canonical_sha256(_CHANGED)))
    fresh.params = {**_params(), "based_on": canonical_sha256(_CHANGED)}
    stale = _import_row()
    policy = ApprovePolicy(_INSTALL, _CHANGED)
    pager = WaitingFirstPager(_admin(), offset=0, size=25, policy=policy)

    pager.add([stale, fresh])
    rows, _, waiting = pager.page()
    in_order = _right_if_pending(_admin(), stale, policy)

    assert [row.id for row in rows] == [fresh.id, stale.id]
    assert waiting == {fresh.id}
    assert in_order is not None
    assert in_order.may_approve is False
    assert in_order.message == POLICY_CHANGED


# ---------------------------------------------------------------------------
# The Pending tab of the console
# ---------------------------------------------------------------------------


def _seed(*items: Any) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add_all(items)

    asyncio.run(_do())


def _seed_tenants_and_policies(tenant_a_policy: dict[str, Any]) -> None:
    _seed(
        Tenant(id=_TENANT_A, slug="tenant-a", name="Tenant A"),
        Tenant(id=_TENANT_B, slug="tenant-b", name="Tenant B"),
    )
    now = datetime.now(UTC)
    _seed(
        TenantPolicy(tenant_id=None, document=_INSTALL, set_by_sub="root", set_at=now),
        TenantPolicy(tenant_id=_TENANT_A, document=tenant_a_policy, set_by_sub="x", set_at=now),
        # Tenant B changed its own policy: that says nothing about tenant A's imports.
        TenantPolicy(tenant_id=_TENANT_B, document=_CHANGED, set_by_sub="y", set_at=now),
    )


def _pending_tab(operator: Operator) -> str:
    async def _session() -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            made = await create_session(
                session,
                operator_sub=operator.sub,
                tenant_id=operator.tenant_id,
                access_token="access-token-plaintext",
                refresh_token="refresh-token-plaintext",
                lifetime=timedelta(hours=1),
            )
            return made.id

    session_id = asyncio.run(_session())
    with respx.mock(assert_all_called=False):
        client = TestClient(console_app(), follow_redirects=False)
        client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
        lift = AsyncMock(return_value=operator)
        with patch(_RESOLVE_OPERATOR, new=lift), patch(_SOFT_LIFT, new=lift):
            response = client.get("/ui/approvals/list?tab=pending", headers=_HX_HEADERS)
    assert response.status_code == 200, response.text
    return response.text


def _row_html(body: str, request_id: uuid.UUID) -> str:
    start = body.index(f'id="approval-row-{request_id}"')
    return body[start : body.index("</li>", start)]


def test_pending_tab_shows_a_stale_import_without_an_approve_offer() -> None:
    _seed_tenants_and_policies(_CHANGED)
    stale = _import_row(created_at=datetime(2026, 6, 15, 12, 0, tzinfo=UTC))
    fresh = _import_row(
        card=_card(based_on=canonical_sha256(_CHANGED)),
        params={**_params(), "based_on": canonical_sha256(_CHANGED)},
        created_at=datetime(2026, 6, 15, 11, 0, tzinfo=UTC),
    )
    _seed(stale, fresh)

    body = _pending_tab(_admin())

    stale_row, fresh_row = _row_html(body, stale.id), _row_html(body, fresh.id)
    assert "data-waiting-for-me" not in stale_row
    assert "data-approval-cannot-run" in stale_row
    assert "Nobody can approve" in stale_row
    assert "The policy changed after this import was planned." in stale_row
    assert "data-waiting-for-me" in fresh_row
    assert "data-approval-cannot-run" not in fresh_row
    # The import that may be approved comes first, though it is older.
    assert body.index(str(fresh.id)) < body.index(str(stale.id))


def test_pending_tab_reads_only_the_own_tenant_policy() -> None:
    # Tenant A's import is planned on tenant A's policy, which did not change.
    _seed_tenants_and_policies(_PLANNED_ON)
    mine = _import_row()
    theirs = _import_row(tenant_id=_TENANT_B)
    _seed(mine, theirs)

    body = _pending_tab(_admin())

    assert "data-waiting-for-me" in _row_html(body, mine.id)
    assert "data-approval-cannot-run" not in body
    assert str(theirs.id) not in body


def test_pending_tab_reads_the_policy_once_for_the_page() -> None:
    _seed_tenants_and_policies(_CHANGED)
    _seed(*(_import_row() for _ in range(5)))
    with patch.object(routes, "load_approve_policy", wraps=routes.load_approve_policy) as load:
        body = _pending_tab(_admin())

    assert body.count("data-approval-cannot-run") == 5
    # Once for the order of the Pending tab, once for the row texts.
    assert load.await_count == 2


def test_the_click_on_a_stale_import_is_still_refused() -> None:
    _seed_tenants_and_policies(_CHANGED)
    stale = _import_row()
    _seed(stale)

    async def _click() -> None:
        async with get_sessionmaker()() as session:
            await approve_request(session, stale.id, operator=_admin(), approval_auth=fresh_proof())

    with pytest.raises(RightsChangeApprovalError) as refused:
        asyncio.run(_click())

    assert refused.value.reason_text == POLICY_CHANGED
