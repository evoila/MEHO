# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The "high risk" buttons of the target edit window, and the card line in the console.

* The edit window shows "Mark as high risk" on a plain target and "Remove
  the mark" on a marked one.
* A click asks for the same operation call as every other way in: nothing
  changes at once, the answer links to the approval request, and the mark
  changes only after the approve click of a person who may approve.
* A take-off asked by an Admin who is no Platform Admin is refused with one
  sentence, and so is a take-off with no reason.
* The forms send the id of the shown target. A click from a window whose
  target is no longer the one with that name asks for nothing.
* The link of the answer loads the approval request into the dialog of the
  page.
* A Platform Admin with the Operator role in the tenant can ask for a
  take-off and approve another person's take-off.
* The approval page of a call that its target raised shows
  "Raised: the target is high risk".
"""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.connectors.targets.high_risk_ops import (
    TARGETS_MARK_HIGH_RISK_OP_ID,
    TARGETS_UNMARK_HIGH_RISK_OP_ID,
    register_targets_high_risk_operations,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.main import app
from meho_backplane.operations import register_typed_operation, reset_dispatcher_caches
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth import SESSION_COOKIE_NAME
from meho_backplane.ui.auth.session_store import create_session
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, mint_csrf_token
from meho_backplane.ui.routes.approvals import run_watch
from tests._hard_to_undo_helpers import add_connector

from ._oidc_jwt_helpers import (
    AUDIENCE,
    DEFAULT_TENANT_ID,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from ._targets_helpers import _insert_target
from ._vault_fakes import install_fake_vault

_TENANT = uuid.UUID(DEFAULT_TENANT_ID)
_REASON = "the system is a plain test box"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    install_fake_vault(monkeypatch)
    # The console answers when the run ends: the run is short, the wait is long.
    monkeypatch.setattr(run_watch, "ANSWER_WAIT_SECONDS", 30.0)
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()
    clear_registry()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()
    clear_registry()


@pytest.fixture(name="client")
def client_fixture() -> TestClient:
    return TestClient(app)


def _embedding() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


async def _sign_in(
    client: TestClient,
    key: Any,
    *,
    sub: str,
    role: TenantRole = TenantRole.TENANT_ADMIN,
    platform_admin: bool = False,
) -> dict[str, str]:
    """A fresh console sign-in as *sub*; returns the headers of a console POST."""
    signed_in = mint_token(
        key,
        sub=sub,
        tenant_id=str(_TENANT),
        tenant_role=role.value,
        platform_admin=platform_admin,
        extra_claims={
            "auth_time": int(time.time()),
            "acr": "1",
            "sid": str(uuid.uuid4()),
            "azp": "meho-web",
        },
    )
    async with get_sessionmaker()() as session, session.begin():
        web = await create_session(
            session,
            operator_sub=sub,
            tenant_id=_TENANT,
            access_token=signed_in,
            refresh_token="refresh-token",
            lifetime=timedelta(hours=1),
        )
    csrf = mint_csrf_token(str(web.id))
    client.cookies.clear()
    client.cookies.set(SESSION_COOKIE_NAME, str(web.id))
    client.cookies.set(CSRF_COOKIE_NAME, csrf)
    return {CSRF_HEADER_NAME: csrf}


async def _seed(name: str, **fields: Any) -> TargetORM:
    values: dict[str, Any] = {"product": "ssh", "host": f"{name}.example.test", **fields}
    return await _insert_target(tenant_id=_TENANT, name=name, **values)


async def _mark_of(target_id: uuid.UUID) -> tuple[bool, str | None]:
    async with get_sessionmaker()() as session:
        row = await session.get(TargetORM, target_id)
    assert row is not None
    return row.high_risk, row.high_risk_source


async def _requests() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(ApprovalRequest))).scalars().all())


def _click(
    client: TestClient,
    headers: dict[str, str],
    name: str,
    action: str,
    *,
    shown: uuid.UUID | None = None,
    **data: str,
) -> Any:
    """Send the form of one button; *shown* is the id of the target the window shows."""
    if shown is not None:
        data["target_id"] = str(shown)
    return client.post(f"/ui/connectors/{name}/high-risk/{action}", data=data, headers=headers)


def _approve(client: TestClient, headers: dict[str, str], request_id: uuid.UUID) -> Any:
    return client.post(
        f"/ui/approvals/{request_id}/approve",
        data={"reason": "checked"},
        headers=headers,
        follow_redirects=False,
    )


# ---------------------------------------------------------------------------
# The edit window
# ---------------------------------------------------------------------------


async def test_the_edit_window_shows_the_button_that_fits_the_mark(client: TestClient) -> None:
    plain_row = await _seed("plain-box")
    marked_row = await _seed("marked-box", high_risk=True, high_risk_source="admin")
    key = make_rsa_keypair("kid-high-risk-window")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        await _sign_in(client, key, sub="admin-a")
        plain = client.get("/ui/connectors/plain-box/edit")
        marked = client.get("/ui/connectors/marked-box/edit")

    assert plain.status_code == 200, plain.text
    assert "Mark as high risk" in plain.text
    assert "Remove the mark" not in plain.text
    assert marked.status_code == 200, marked.text
    assert "Remove the mark" in marked.text
    assert "Mark as high risk" not in marked.text
    # Each form sends the id of the target the window shows.
    assert f'name="target_id" value="{plain_row.id}"' in plain.text
    assert f'name="target_id" value="{marked_row.id}"' in marked.text


# ---------------------------------------------------------------------------
# The buttons
# ---------------------------------------------------------------------------


async def test_a_click_on_mark_waits_and_an_admins_approve_sets_the_mark(
    client: TestClient,
) -> None:
    await register_targets_high_risk_operations(embedding_service=_embedding())
    row = await _seed("click-mark")
    key = make_rsa_keypair("kid-high-risk-mark")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = await _sign_in(client, key, sub="admin-a")
        clicked = _click(client, headers, "click-mark", "mark", shown=row.id)

        assert clicked.status_code == 200, clicked.text
        assert 'data-high-risk-status="awaiting_approval"' in clicked.text
        (request,) = await _requests()
        assert request.op_id == TARGETS_MARK_HIGH_RISK_OP_ID
        assert request.params == {"target_id": str(row.id)}
        assert f"/ui/approvals/{request.id}" in clicked.text
        # A person in the console waits like everyone else.
        assert await _mark_of(row.id) == (False, None)

        operator = await _sign_in(client, key, sub="operator-b", role=TenantRole.OPERATOR)
        refused = _approve(client, operator, request.id)
        assert await _mark_of(row.id) == (False, None), refused.text

        admin = await _sign_in(client, key, sub="admin-b")
        approved = _approve(client, admin, request.id)
        assert approved.status_code == 200, approved.text
    assert await _mark_of(row.id) == (True, "admin")


async def test_a_take_off_click_of_an_admin_who_is_no_platform_admin_is_refused(
    client: TestClient,
) -> None:
    await register_targets_high_risk_operations(embedding_service=_embedding())
    row = await _seed("click-unmark-admin", high_risk=True, high_risk_source="admin")
    key = make_rsa_keypair("kid-high-risk-admin")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = await _sign_in(client, key, sub="admin-a")
        clicked = _click(
            client, headers, "click-unmark-admin", "unmark", shown=row.id, reason=_REASON
        )

    assert clicked.status_code == 200, clicked.text
    assert 'data-high-risk-status="refused"' in clicked.text
    assert "Platform Admin" in clicked.text
    assert await _requests() == []
    assert await _mark_of(row.id) == (True, "admin")


async def test_a_take_off_click_waits_and_only_a_platform_admins_approve_runs_it(
    client: TestClient,
) -> None:
    await register_targets_high_risk_operations(embedding_service=_embedding())
    row = await _seed("click-unmark", high_risk=True, high_risk_source="admin")
    key = make_rsa_keypair("kid-high-risk-unmark")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = await _sign_in(client, key, sub="platform-a", platform_admin=True)
        clicked = _click(client, headers, "click-unmark", "unmark", shown=row.id, reason=_REASON)

        assert 'data-high-risk-status="awaiting_approval"' in clicked.text, clicked.text
        (request,) = await _requests()
        assert request.op_id == TARGETS_UNMARK_HIGH_RISK_OP_ID
        assert request.params == {"target_id": str(row.id), "reason": _REASON}
        assert await _mark_of(row.id) == (True, "admin")

        admin = await _sign_in(client, key, sub="admin-b")
        refused = _approve(client, admin, request.id)
        assert await _mark_of(row.id) == (True, "admin"), refused.text

        platform = await _sign_in(client, key, sub="platform-b", platform_admin=True)
        approved = _approve(client, platform, request.id)
        assert approved.status_code == 200, approved.text
    assert await _mark_of(row.id) == (False, None)


async def test_a_take_off_click_with_no_reason_is_refused(client: TestClient) -> None:
    await register_targets_high_risk_operations(embedding_service=_embedding())
    row = await _seed("click-no-reason", high_risk=True, high_risk_source="admin")
    key = make_rsa_keypair("kid-high-risk-reason")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = await _sign_in(client, key, sub="platform-a", platform_admin=True)
        clicked = _click(client, headers, "click-no-reason", "unmark", shown=row.id, reason="  ")

    assert 'data-high-risk-status="refused"' in clicked.text, clicked.text
    assert await _requests() == []
    assert await _mark_of(row.id) == (True, "admin")


async def test_a_click_for_an_unknown_target_is_a_404(client: TestClient) -> None:
    await register_targets_high_risk_operations(embedding_service=_embedding())
    key = make_rsa_keypair("kid-high-risk-404")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = await _sign_in(client, key, sub="admin-a")
        clicked = _click(client, headers, "no-such-target", "mark")

    assert clicked.status_code == 404, clicked.text
    assert await _requests() == []


async def test_an_operator_cannot_use_the_buttons(client: TestClient) -> None:
    await register_targets_high_risk_operations(embedding_service=_embedding())
    row = await _seed("click-operator")
    key = make_rsa_keypair("kid-high-risk-operator")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = await _sign_in(client, key, sub="operator-a", role=TenantRole.OPERATOR)
        clicked = _click(client, headers, "click-operator", "mark", shown=row.id)
        take_off = _click(client, headers, "click-operator", "unmark", shown=row.id, reason=_REASON)

    assert clicked.status_code == 403, clicked.text
    assert take_off.status_code == 403, take_off.text
    assert await _requests() == []
    assert await _mark_of(row.id) == (False, None)


# ---------------------------------------------------------------------------
# The click is for the shown target only
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("action", ["mark", "unmark"])
@pytest.mark.parametrize("shown", ["another_target", "no_id"])
async def test_a_click_from_a_window_of_another_target_asks_for_nothing(
    client: TestClient, action: str, shown: str
) -> None:
    """The window showed a target that was deleted; a new one has its name now."""
    await register_targets_high_risk_operations(embedding_service=_embedding())
    marked = action == "unmark"
    row = await _seed(
        f"renamed-{action}-{shown}", high_risk=marked, high_risk_source="admin" if marked else None
    )
    before = await _mark_of(row.id)
    key = make_rsa_keypair(f"kid-high-risk-shown-{action}-{shown}")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = await _sign_in(client, key, sub="platform-a", platform_admin=True)
        clicked = _click(
            client,
            headers,
            row.name,
            action,
            shown=uuid.uuid4() if shown == "another_target" else None,
            reason=_REASON,
        )

    assert clicked.status_code == 200, clicked.text
    assert 'data-high-risk-status="refused"' in clicked.text
    assert "no longer the target with this name" in clicked.text
    assert await _requests() == []
    assert await _mark_of(row.id) == before


# ---------------------------------------------------------------------------
# The link to the approval request
# ---------------------------------------------------------------------------


async def test_the_link_loads_the_approval_request_into_the_dialog_of_the_page(
    client: TestClient,
) -> None:
    await register_targets_high_risk_operations(embedding_service=_embedding())
    row = await _seed("click-link")
    key = make_rsa_keypair("kid-high-risk-link")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = await _sign_in(client, key, sub="admin-a")
        clicked = _click(client, headers, "click-link", "mark", shown=row.id)
        (request,) = await _requests()
        link = re.search(r"<a\b[^>]*data-approval-request-id[^>]*>", clicked.text, re.DOTALL)
        assert link is not None, clicked.text
        loads = re.search(r'hx-get="([^"]+)"', link.group(0))
        into = re.search(r'hx-target="#([^"]+)"', link.group(0))
        assert loads is not None and into is not None, link.group(0)
        page = client.get(f"/ui/connectors/{row.name}")
        dialog = client.get(loads.group(1), headers={"HX-Request": "true"})

    assert loads.group(1) == f"/ui/approvals/{request.id}"
    assert 'hx-swap="innerHTML"' in link.group(0)
    # The page of the target has the place the link loads into.
    assert page.status_code == 200, page.text
    assert f'id="{into.group(1)}"' in page.text
    # What it loads is the dialog of this request, not a page of its own.
    assert dialog.status_code == 200, dialog.text
    assert "<dialog" in dialog.text
    assert "<html" not in dialog.text
    assert TARGETS_MARK_HIGH_RISK_OP_ID in dialog.text


# ---------------------------------------------------------------------------
# A Platform Admin with a lower role in the tenant
# ---------------------------------------------------------------------------


async def test_a_platform_admin_with_the_operator_role_asks_and_approves_a_take_off(
    client: TestClient,
) -> None:
    await register_targets_high_risk_operations(embedding_service=_embedding())
    own = await _seed("pa-operator-asks", high_risk=True, high_risk_source="admin")
    other = await _seed("pa-operator-approves", high_risk=True, high_risk_source="admin")
    key = make_rsa_keypair("kid-high-risk-pa-operator")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        # Another Platform Admin asks for the take-off of one target.
        asker = await _sign_in(client, key, sub="platform-a", platform_admin=True)
        _click(client, asker, other.name, "unmark", shown=other.id, reason=_REASON)
        (others_request,) = await _requests()

        mixed = await _sign_in(
            client, key, sub="platform-operator", role=TenantRole.OPERATOR, platform_admin=True
        )
        clicked = _click(client, mixed, own.name, "unmark", shown=own.id, reason=_REASON)
        assert 'data-high-risk-status="awaiting_approval"' in clicked.text, clicked.text
        assert {str(req.params["target_id"]) for req in await _requests() if req.params} == {
            str(own.id),
            str(other.id),
        }

        approved = _approve(client, mixed, others_request.id)
        assert approved.status_code == 200, approved.text
    assert await _mark_of(other.id) == (False, None)
    # The own request still waits: nothing ran for it.
    assert await _mark_of(own.id) == (True, "admin")


# ---------------------------------------------------------------------------
# The approval page
# ---------------------------------------------------------------------------


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target, params
    return {"done": True}


async def test_the_approval_page_says_that_the_target_raised_the_level(
    client: TestClient,
) -> None:
    add_connector("riskbox", "1.x", "riskbox")
    await register_typed_operation(
        product="riskbox",
        version="1.x",
        impl_id="riskbox",
        op_id="riskbox.member.add",
        handler=_handler,
        summary="Add a member.",
        description="Adds one member to a group of a made-up product.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="dangerous",
        requires_approval=False,
        effect="change",
        changes_rights=True,
        credential="none",
        caller_address=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        deletes=False,
        cannot_be_undone=False,
        embedding_service=_embedding(),
    )
    asker = Operator(
        sub="admin-a",
        name=None,
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
    )
    pages: dict[str, str] = {}
    for name, marked in (("risk-box", True), ("plain-box", False)):
        await _seed(
            name,
            product="riskbox",
            fingerprint={"version": "1.x"},
            high_risk=marked,
            high_risk_source="admin" if marked else None,
        )
        call = await call_operation(
            asker,
            {
                "connector_id": "riskbox-1.x",
                "op_id": "riskbox.member.add",
                "target": name,
                "params": {},
            },
        )
        assert call["status"] == "awaiting_approval", call
        key = make_rsa_keypair(f"kid-high-risk-page-{name}")
        with respx.mock as r:
            mock_discovery_and_jwks(r, public_jwks(key))
            await _sign_in(client, key, sub="admin-b")
            page = client.get(f"/ui/approvals/{call['extras']['approval_request_id']}")
        assert page.status_code == 200, page.text
        pages[name] = page.text

    assert "Raised: the target is high risk" in pages["risk-box"]
    assert "data-approval-level-raised" in pages["risk-box"]
    assert "data-approval-level-raised" not in pages["plain-box"]
