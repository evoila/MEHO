# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The outer limit in the install's policy file.

* A platform admin imports an install file with ``limits``: with a token it
  waits for a click in the web console (``POST /ui/approvals/{id}/approve``
  after a fresh console sign-in), in the web console it runs at once. The
  export writes ``limits``, and the exported file imports again with "No
  change.".
* An agent login, a service login or a hosted agent run is refused before
  anything waits; a person who is not a platform admin cannot import the
  install's file; a tenant file with ``limits`` is refused. Each refusal
  writes one audit row with the caller and the refused status.
* The audit rows of the import name the platform admins who asked and approved.
* Who may approve a waiting install import: only a platform admin. Any
  other click is refused before an approval is stored, and the request
  keeps waiting.
* Nobody approves an import with no plan; an import whose plan fails does
  not wait. The audit row of each refused click in the web console says
  ``outcome: refused`` and the kind of reason.
* A wrong ``limits`` part gets one sentence with its place.
* A stored value that MEHO cannot read gives the strictest limit and one
  warning, and changes no call's answer.
* With no ``limits`` part the limit is ``safe``, and the approval table is
  the same as the stored snapshot.

Drives the production ``meho_backplane.main:app``. DB is the autouse
per-test SQLite + ``alembic upgrade head``.
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
import structlog
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.operator import PrincipalKind
from meho_backplane.connectors.policy.apply import (
    FILE_HASH_DIFFERS,
    IMPORT_NEEDS_PERSON,
    INSTALL_APPROVE_NEEDS_PLATFORM_ADMIN,
    INSTALL_ASK_NEEDS_PLATFORM_ADMIN,
    INSTALL_POLICY_CHANGED,
    NO_PLAN_NOBODY_APPROVES,
    PLAN_HAS_MISTAKES,
    PLAN_NOT_THE_SAME,
    POLICY_APPLY_OP_ID,
    plan_as_text,
    policy_apply,
)
from meho_backplane.connectors.policy.apply_card import PLANNED_WITH_INSTALL_KEY
from meho_backplane.connectors.policy.op_edit import (
    POLICY_OP_EDIT_OP_ID,
    POLICY_OP_REMOVE_OVERRIDE_OP_ID,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, PolicyRevision, TenantPolicy
from meho_backplane.operations import _preview, grant_approval
from meho_backplane.operations._preview import approved_preview_var
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.approval_queue import RightsChangeApprovalError
from meho_backplane.operations.dispatcher import dispatch
from meho_backplane.operations.typed_register import (
    clear_typed_op_snapshot,
    register_typed_operation,
)
from meho_backplane.policy import service
from meho_backplane.policy.limits import install_personal_agent_limit
from meho_backplane.policy.service import NO_CHANGE, POLICY_CHANGED
from meho_backplane.policy.store import load_classification
from meho_backplane.settings import get_settings
from tests.approval_table import build_rows, register_all_descriptors

from . import _install_limits_helpers as h
from ._install_limits_helpers import (
    client_fixture,  # noqa: F401
    embedding_fixture,  # noqa: F401
    switch_on_fixture,  # noqa: F401
)
from ._oidc_jwt_helpers import make_rsa_keypair, mock_discovery_and_jwks, public_jwks
from ._targets_helpers import (
    _empty_connector_registry,  # noqa: F401
    _isolated_jwks_cache,  # noqa: F401
    _settings_env,  # noqa: F401
)

# ---------------------------------------------------------------------------
# Import, export, import again
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_token_import_waits_then_export_and_import_again_is_no_change(
    client: TestClient, embedding: AsyncMock
) -> None:
    await h.setup_ops(embedding)
    key = make_rsa_keypair("kid-inslim-roundtrip")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        token = h.token(key)
        preview = h.post(client, "import", token, h.FILE_L, scope="install", preview="true")
        asked = h.post(client, "import", token, h.FILE_L, scope="install")
        assert preview.json()["ok"] is True, preview.text
        assert preview.json()["diff"]["limits"]["added"] == [
            {"key": "personal_agent_up_to", "value": "dangerous"}
        ]
        assert asked.status_code == 202, asked.text
        assert await h.stored_install() is None
        (request,) = await h.requests()
        assert request.rights_change is True

        clicked = await h.console_approve(
            client, key, uuid.UUID(asked.json()["approval_request_id"]), sub="admin-b"
        )
        assert clicked.status_code == 200, clicked.text
        (run_row,) = await h.audit_rows("DISPATCH", POLICY_APPLY_OP_ID)
        assert (run_row.operator_sub, run_row.status_code) == ("admin-b", 200)
        assert await h.pending_requests() == []

        exported = h.export(client, token)
        again = h.post(client, "import", token, exported.text, scope="install")
    assert exported.status_code == 200
    assert "personal_agent_up_to: dangerous" in exported.text
    assert again.status_code == 200, again.text
    assert again.json()["message"] == NO_CHANGE
    assert again.json()["diff"]["limits"] == {"added": [], "changed": [], "removed": []}
    assert len(await h.requests()) == 1
    assert await h.limit() == "dangerous"


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_platform_admin_in_the_web_console_approves_the_own_request(
    embedding: AsyncMock,
) -> None:
    """The import waits also in the web console; the platform admin approves it there."""
    await h.setup_ops(embedding)
    admin = h.person("admin-a", web=True)
    asked = await dispatch(
        operator=admin,
        connector_id=h.CONNECTOR,
        op_id=POLICY_APPLY_OP_ID,
        target=None,
        params=await h.apply_params(h.FILE_L),
    )
    assert asked.status == "awaiting_approval", asked
    assert await h.stored_install() is None
    result = await h.approve_own_request(asked, admin)
    assert result.status == "ok", result
    (request,) = await h.requests()
    assert (request.status, request.principal_sub, request.reviewed_by) == (
        "approved",
        "admin-a",
        "admin-a",
    )
    assert (await h.stored_install() or {})["limits"] == {"personal_agent_up_to": "dangerous"}
    assert await h.limit() == "dangerous"


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_the_audit_row_of_the_import_names_the_platform_admin(
    client: TestClient, embedding: AsyncMock
) -> None:
    """Case 14: a token ask, a click in the web console by another platform admin."""
    await h.setup_ops(embedding)
    key = make_rsa_keypair("kid-inslim-audit")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        asked = h.post(client, "import", h.token(key, sub="platform-a"), h.FILE_L, scope="install")
        assert asked.status_code == 202, asked.text
        clicked = await h.console_approve(
            client, key, uuid.UUID(asked.json()["approval_request_id"]), sub="platform-b"
        )
    assert clicked.status_code == 200, clicked.text
    assert (await h.stored_install() or {})["limits"] == {"personal_agent_up_to": "dangerous"}
    (request_row,) = await h.audit_rows("APPROVAL", "approval.request")
    (decision_row,) = await h.audit_rows("APPROVAL", "approval.decision")
    (run_row,) = await h.audit_rows("DISPATCH", POLICY_APPLY_OP_ID)
    assert request_row.operator_sub == "platform-a"
    assert request_row.payload["op_id"] == POLICY_APPLY_OP_ID
    assert decision_row.operator_sub == "platform-b"
    assert decision_row.payload["approval_auth"]["channel"] == "web"
    assert (run_row.operator_sub, run_row.status_code) == ("platform-b", 200)
    async with get_sessionmaker()() as session:
        (revision,) = (await session.execute(select(PolicyRevision))).scalars().all()
    assert (revision.imported_by_sub, revision.approved_by_sub) == ("platform-a", "platform-b")


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_stored_limit_is_kept_and_shown(client: TestClient, embedding: AsyncMock) -> None:
    await h.setup_ops(embedding)
    assert (await h.dispatch_apply(h.person("admin-a", web=True), h.FILE_L)).status == "ok"

    key = make_rsa_keypair("kid-inslim-off-again")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        token = h.token(key)
        exported = h.export(client, token)
        again = h.post(client, "import", token, exported.text, scope="install")
        refused = h.post(client, "validate", token, h.FILE_L, scope="install")
    assert exported.status_code == 200
    assert "limits:\n  personal_agent_up_to: dangerous\n" in exported.text
    assert "inslim-1.x" in exported.text
    assert again.json()["message"] == NO_CHANGE, again.text
    assert refused.json()["mistakes"] == []
    async with get_sessionmaker()() as session:
        taxonomy, entries = await load_classification(session, None)
        off = await install_personal_agent_limit(session, custom_policy=False)
    assert off == "safe"
    assert [entry.category for entry in entries] == ["network"]
    assert "network" in taxonomy.categories
    assert (await h.stored_install() or {})["limits"] == {"personal_agent_up_to": "dangerous"}


# ---------------------------------------------------------------------------
# Who may ask, and who may approve
# ---------------------------------------------------------------------------


async def _assert_refused_row(
    method: str, path: str, sub: str, status: int, actor: str | None = None
) -> None:
    """The refused attempt has one audit row with the caller and the status; nothing waits."""
    (row,) = [r for r in await h.audit_rows(method, path) if r.operator_sub == sub]
    assert (row.status_code, row.actor_sub) == (status, actor)
    assert await h.pending_requests() == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
@pytest.mark.parametrize(
    ("kind", "sub"),
    [(PrincipalKind.AGENT, "example-agent"), (PrincipalKind.SERVICE, "example-service")],
    ids=["9-agent", "10-service"],
)
async def test_an_agent_or_a_service_login_is_refused_before_anything_waits(
    client: TestClient, embedding: AsyncMock, kind: PrincipalKind, sub: str
) -> None:
    await h.setup_ops(embedding)
    key = make_rsa_keypair(f"kid-inslim-{kind.value}")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = h.token(key, sub=sub, principal_kind=kind.value)
        resp = h.post(client, "import", bearer, h.FILE_L, scope="install")
    assert resp.status_code == 403, resp.text
    await _assert_refused_row("POST", "/api/v1/policy/import", sub, 403)
    result = await h.dispatch_apply(h.person(sub, kind=kind, web=False), h.FILE_L)
    assert result.status == "denied", result
    assert IMPORT_NEEDS_PERSON in str(result.error)
    await _assert_refused_row("DISPATCH", POLICY_APPLY_OP_ID, sub, 403)
    assert await h.requests() == []
    assert await h.stored_install() is None


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_hosted_agent_run_is_refused_before_anything_waits(embedding: AsyncMock) -> None:
    """Case 11."""
    await h.setup_ops(embedding)
    with actor_delegation("agent:example"):
        result = await h.dispatch_apply(h.person("example-admin", web=False), h.FILE_L)
    assert result.status == "denied", result
    assert IMPORT_NEEDS_PERSON in str(result.error)
    await _assert_refused_row(
        "DISPATCH", POLICY_APPLY_OP_ID, "example-admin", 403, actor="agent:example"
    )
    assert await h.requests() == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_person_who_is_not_a_platform_admin_cannot_import_the_install_file(
    client: TestClient, embedding: AsyncMock
) -> None:
    """Case 12."""
    await h.setup_ops(embedding)
    sub = "example-tenant-admin"
    key = make_rsa_keypair("kid-inslim-tenant-admin")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = h.token(key, sub=sub, platform_admin=False)
        resp = h.post(client, "import", bearer, h.FILE_L, scope="install")
        export = h.export(client, bearer)
    assert resp.status_code == 403, resp.text
    assert export.status_code == 403
    await _assert_refused_row("POST", "/api/v1/policy/import", sub, 403)
    result = await h.dispatch_apply(h.person(sub, platform_admin=False, web=False), h.FILE_L)
    assert result.status == "denied", result
    assert INSTALL_ASK_NEEDS_PLATFORM_ADMIN in str(result.error)
    await _assert_refused_row("DISPATCH", POLICY_APPLY_OP_ID, sub, 403)
    web = await h.dispatch_apply(h.person(sub, platform_admin=False, web=True), h.FILE_L)
    assert web.status == "denied", web
    assert INSTALL_ASK_NEEDS_PLATFORM_ADMIN in str(web.error)
    assert await h.requests() == []
    assert await h.stored_install() is None


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_only_a_platform_admin_can_approve_a_waiting_install_import(
    embedding: AsyncMock,
) -> None:
    await h.setup_ops(embedding)
    asked = await h.dispatch_apply(h.person("admin-a", web=False), h.FILE_L)
    assert asked.status == "awaiting_approval", asked
    (request,) = await h.requests()

    with pytest.raises(RightsChangeApprovalError) as refused:
        await h.approve(request.id, h.person("tenant-b", platform_admin=False))
    assert refused.value.reason_text == INSTALL_APPROVE_NEEDS_PLATFORM_ADMIN
    assert [r.id for r in await h.pending_requests()] == [request.id]
    assert await h.stored_install() is None


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_tenant_admin_click_on_an_install_import_is_refused_and_the_request_waits(
    client: TestClient, embedding: AsyncMock
) -> None:
    """The click is refused before MEHO stores an approval; a platform admin's click runs it."""
    await h.setup_ops(embedding)
    key = make_rsa_keypair("kid-inslim-tenant-click")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        asked = h.post(client, "import", h.token(key, sub="platform-a"), h.FILE_L, scope="install")
        assert asked.status_code == 202, asked.text
        request_id = uuid.UUID(asked.json()["approval_request_id"])
        refused = await h.console_approve(
            client, key, request_id, sub="tenant-b", platform_admin=False
        )
        assert INSTALL_APPROVE_NEEDS_PLATFORM_ADMIN.replace("'", "&#39;") in refused.text
        (pending,) = await h.pending_requests()
        assert (pending.id, pending.reviewed_by, pending.decided_at) == (request_id, None, None)
        assert await h.audit_rows("APPROVAL", "approval.decision") == []
        assert await h.audit_rows("DISPATCH", POLICY_APPLY_OP_ID) == []
        await h.assert_refused_click(
            f"/ui/approvals/{request_id}/approve", "tenant-b", "RightsChangeApprovalError"
        )
        assert await h.stored_install() is None

        clicked = await h.console_approve(client, key, request_id, sub="platform-b")
    assert clicked.status_code == 200, clicked.text
    assert await h.pending_requests() == []
    (decision_row,) = await h.audit_rows("APPROVAL", "approval.decision")
    assert decision_row.operator_sub == "platform-b"
    assert (await h.stored_install() or {})["limits"] == {"personal_agent_up_to": "dangerous"}


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
@pytest.mark.parametrize(
    ("card", "text"),
    [
        ({}, NO_PLAN_NOBODY_APPROVES),
        ({"scope": "install", "mistakes": ["A mistake."]}, f"{PLAN_HAS_MISTAKES} A mistake."),
    ],
)
async def test_nobody_approves_a_waiting_import_without_a_plan_or_with_mistakes(
    client: TestClient, embedding: AsyncMock, card: dict[str, Any], text: str
) -> None:
    """A request that waits already: every click on Approve is refused, and a reject clears it."""
    await h.setup_ops(embedding)
    key = make_rsa_keypair("kid-inslim-no-plan")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        asked = h.post(client, "import", h.token(key, sub="platform-a"), h.FILE_L, scope="install")
        assert asked.status_code == 202, asked.text
        request_id = uuid.UUID(asked.json()["approval_request_id"])
        async with get_sessionmaker()() as session, session.begin():
            request = await session.get(ApprovalRequest, request_id)
            assert request is not None
            request.proposed_effect = {**(request.proposed_effect or {}), "preview": card}
        for sub, platform_admin in (("tenant-b", False), ("platform-b", True)):
            refused = await h.console_approve(
                client, key, request_id, sub=sub, platform_admin=platform_admin
            )
            assert text in refused.text
            await h.assert_refused_click(
                f"/ui/approvals/{request_id}/approve", sub, "RightsChangeApprovalError"
            )
        (pending,) = await h.pending_requests()
        assert (pending.id, pending.reviewed_by, pending.decided_at) == (request_id, None, None)
        assert await h.audit_rows("APPROVAL", "approval.decision") == []

        rejected = await h.console_approve(
            client, key, request_id, sub="platform-b", action="reject"
        )
    assert rejected.status_code == 200, rejected.text
    assert await h.pending_requests() == []
    assert await h.stored_install() is None


_MISTAKE = "The file must be a mapping that starts with `policy: v1`."

#: Each reason an import cannot run: (a call made now with it, or ``None`` when it
#: depends on the moment of the run; the change to the card of a waiting request;
#: the change to its values; the text).
_CANNOT_RUN: dict[str, tuple[Any, Any, dict[str, str], str]] = {
    "no plan": ("card_fails", lambda c: {}, {}, NO_PLAN_NOBODY_APPROVES),
    "mistakes": (
        "[]",
        lambda c: {**c, "mistakes": [_MISTAKE]},
        {},
        f"{PLAN_HAS_MISTAKES} {_MISTAKE}",
    ),
    "file hash": ({"file_sha256": "a" * 64}, dict, {"file_sha256": "a" * 64}, FILE_HASH_DIFFERS),
    "policy changed": ({"based_on": "0" * 64}, dict, {"based_on": "0" * 64}, POLICY_CHANGED),
    "install changed": (
        None,
        lambda c: {**c, PLANNED_WITH_INSTALL_KEY: "0" * 64},
        {},
        INSTALL_POLICY_CHANGED,
    ),
    "install hash empty": (
        None,
        lambda c: {**c, PLANNED_WITH_INSTALL_KEY: ""},
        {},
        INSTALL_POLICY_CHANGED,
    ),
    "install hash null": (
        None,
        lambda c: {**c, PLANNED_WITH_INSTALL_KEY: None},
        {},
        INSTALL_POLICY_CHANGED,
    ),
    "new operation": (None, dict, {}, PLAN_NOT_THE_SAME),
}


async def _add_stop_op(embedding: AsyncMock) -> str:
    """A new fixture operation that waits for approval; it registers no check."""
    await register_typed_operation(
        product="inslim",
        version="1.x",
        impl_id="inslim",
        op_id="inslim.vm.stop",
        handler=h._handler,
        summary="Fixture operation.",
        description="Fixture operation.",
        parameter_schema={"type": "object", "properties": {}},
        group_key="compute",
        when_to_use="Fixture group.",
        safety_level="dangerous",
        requires_approval=True,
        embedding_service=embedding,
    )
    return "inslim.vm.stop"


async def _card_fails(ctx: Any) -> dict[str, Any]:
    raise RuntimeError("the card failed")


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
@pytest.mark.parametrize("case", sorted(_CANNOT_RUN))
async def test_each_reason_an_import_cannot_run_gives_one_refusal(
    embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """The store, the preview, every approve click and the run give the same refusal."""
    now, change_card, change_params, text = _CANNOT_RUN[case]
    await h.setup_ops(embedding)
    asker = h.person("admin-a", web=False)
    call = {"operator": asker, "connector_id": h.CONNECTOR, "op_id": POLICY_APPLY_OP_ID}
    params = await h.apply_params(h.FILE_L)
    if now is not None:
        with monkeypatch.context() as m:
            if now == "card_fails":
                m.setitem(_preview._PREVIEW_BUILDERS, POLICY_APPLY_OP_ID, _card_fails)
            asked = (
                await h.apply_params(now)
                if now == "[]"
                else {**params, **(now if isinstance(now, dict) else {})}
            )
            preview = await preview_dispatch(**call, target=None, params=asked)
            result = await dispatch(**call, target=None, params=asked)
        assert (result.status, (result.extras or {}).get("reason")) == ("denied", text)
        assert (preview["status"], preview["extras"]["reason"]) == ("error", text)
        assert await h.requests() == []

    assert (await h.dispatch_apply(asker, h.FILE_L)).status == "awaiting_approval"
    async with get_sessionmaker()() as session, session.begin():
        (request,) = (await session.execute(select(ApprovalRequest))).scalars()
        card = change_card(request.proposed_effect["preview"])
        request.proposed_effect = {**request.proposed_effect, "preview": card}
        request.params = values = {**request.params, **change_params}
    if case == "new operation":  # no named check knows it; the plan of now lists it
        await _add_stop_op(embedding)
    for approver in (h.person("tenant-b", platform_admin=False), h.person("platform-b")):
        with pytest.raises(RightsChangeApprovalError) as refused:
            await h.approve(request.id, approver)
        assert refused.value.reason_text == text
    assert [r.id for r in await h.pending_requests()] == [request.id]
    bound = approved_preview_var.set((POLICY_APPLY_OP_ID, card))
    try:
        with pytest.raises(ValueError, match=re.escape(text)):
            await policy_apply(h.person("platform-b"), None, values)
    finally:
        approved_preview_var.reset(bound)
    assert await h.stored_install() is None


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_an_operation_with_no_check_keeps_its_path(embedding: AsyncMock) -> None:
    """With no registered check, the call waits, the preview says so, and a click approves it."""
    op_id = await _add_stop_op(embedding)
    assert op_id not in grant_approval._NOBODY_APPROVES
    call = {
        "operator": h.person("admin-a", web=False),
        "connector_id": "inslim-1.x",
        "op_id": op_id,
    }
    preview = await preview_dispatch(**call, target=None, params={})
    result = await dispatch(**call, target=None, params={})
    assert (preview["status"], preview["policy_verdict"]) == ("ok", "needs-approval")
    assert result.status == "awaiting_approval", result
    (request,) = await h.requests()
    await h.approve(request.id, h.person("admin-b"))
    assert [r.status for r in await h.requests()] == ["approved"]


def test_the_plan_compare_does_not_count_the_order_of_a_list() -> None:
    """The same plan with its rows in another order is equal; a different plan is not."""
    rows = [{"op_id": "inslim.vm.list"}, {"op_id": "inslim.vm.restart"}]
    plan = {"diff": {"operations_changed": rows}, "mistakes": [], "no_change": False}
    other_order = {**plan, "diff": {"operations_changed": rows[::-1]}, "warnings": ["a note"]}
    assert plan_as_text(plan) == plan_as_text(other_order)
    assert plan_as_text(plan) != plan_as_text({**plan, "diff": {"operations_changed": rows[:1]}})
    # The same two rows with their keys in another order, as PostgreSQL may give them back.
    built = [
        {"op_id": "example.a", "level": "dangerous"},
        {"op_id": "example.z", "level": "caution"},
    ]
    stored = [
        {"level": "dangerous", "op_id": "example.a"},
        {"level": "caution", "op_id": "example.z"},
    ]
    assert plan_as_text({**plan, "diff": {"runs_at_once": built}}) == plan_as_text(
        {**plan, "diff": {"runs_at_once": stored}}
    )


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_the_run_saves_only_the_plan_it_compared(
    embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An operation joins the catalog while the run waits for the policy lock: nothing saved."""
    await h.setup_ops(embedding)
    asked = await h.dispatch_apply(h.person("admin-a", web=False), h.FILE_L)
    assert asked.status == "awaiting_approval", asked
    (request,) = await h.requests()
    take_lock = service._lock_tenant_policy

    async def _op_joins_then_lock(session: Any, lock_id: Any) -> None:
        await _add_stop_op(embedding)
        await take_lock(session, lock_id)

    monkeypatch.setattr(service, "_lock_tenant_policy", _op_joins_then_lock)
    result = await h.approve(request.id, h.person("platform-b"))
    assert result.status != "ok", result
    assert PLAN_NOT_THE_SAME in str(result.error) + str(result.extras)
    assert await h.stored_install() is None


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_with_same_call_reuse_a_request_that_cannot_run_is_not_given_out_again(
    client: TestClient, embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An operation joins while an import waits: the same file again gets a new request."""
    monkeypatch.setenv("APPROVAL_SAME_CALL_REUSE", "true")
    get_settings.cache_clear()
    await h.setup_ops(embedding)
    key = make_rsa_keypair("kid-inslim-reuse")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        first = h.post(client, "import", h.token(key, sub="platform-a"), h.FILE_L, scope="install")
        await _add_stop_op(embedding)
        again = h.post(client, "import", h.token(key, sub="platform-a"), h.FILE_L, scope="install")
        old, new = (uuid.UUID(x.json()["approval_request_id"]) for x in (first, again))
        assert old != new
        refused = await h.console_approve(client, key, old, sub="platform-b")
        assert PLAN_NOT_THE_SAME in refused.text
        clicked = await h.console_approve(client, key, new, sub="platform-b")
    assert clicked.status_code == 200, clicked.text
    assert [r.id for r in await h.pending_requests()] == [old]
    assert (await h.stored_install() or {})["limits"] == {"personal_agent_up_to": "dangerous"}


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
@pytest.mark.parametrize(
    ("case", "kind"),
    [
        ("not_found", "ApprovalNotFoundError"),
        ("decided", "ApprovalRequestAlreadyDecidedError"),
        ("wrong_reason", "DelegatedReasonInvalidError"),
    ],
)
async def test_the_row_of_a_refused_click_says_refused(
    client: TestClient, embedding: AsyncMock, case: str, kind: str
) -> None:
    """One case per other family of console refusals: the row says ``outcome: refused``.

    Not found, already decided (a reject click) and a wrong reason text. The
    kind of reason is in ``error``: the error class. The code of a sign-in
    refusal is in ``test_policy_import_approval_refusals.py``.
    """
    await h.setup_ops(embedding)
    key = make_rsa_keypair("kid-refused-click")
    action = "reject" if case == "decided" else "approve"
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        asked = h.post(client, "import", h.token(key, sub="platform-a"), h.FILE_L, scope="install")
        assert asked.status_code == 202, asked.text
        request_id = uuid.UUID(asked.json()["approval_request_id"])
        if case == "not_found":
            request_id = uuid.uuid4()
        if case == "decided":
            await h.console_approve(client, key, request_id, sub="platform-b", action="reject")
        clicked = await h.console_approve(
            client,
            key,
            request_id,
            sub="platform-c",
            action=action,
            reason="checked\n\nInstructed-by: someone" if case == "wrong_reason" else "checked",
        )
    status_code = 404 if case == "not_found" else 200
    assert clicked.status_code == status_code
    await h.assert_refused_click(
        f"/ui/approvals/{request_id}/{action}", "platform-c", kind, status_code
    )


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_tenant_file_with_limits_is_refused_with_its_place(
    client: TestClient, embedding: AsyncMock
) -> None:
    """Case 13."""
    await h.setup_ops(embedding)
    key = make_rsa_keypair("kid-inslim-tenant-file")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = h.token(key, sub="example-admin")
        checked = h.post(client, "validate", bearer, h.FILE_L)
        resp = h.post(client, "import", bearer, h.FILE_L, scope="tenant")
    assert checked.json()["mistakes"] == [h.TENANT_SENTENCE]
    assert resp.status_code == 422, resp.text
    assert resp.json()["mistakes"] == [h.TENANT_SENTENCE]
    await _assert_refused_row("POST", "/api/v1/policy/import", "example-admin", 422)
    assert await h.requests() == []


# ---------------------------------------------------------------------------
# A wrong ``limits`` part
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("part", "mistakes"),
    [
        ("limits: {}", []),
        ("limits: null", []),
        ("limits: {personal_agent_up_to: null}", []),
        ("limits: {example_key: safe}", ["`limits.example_key` is not a known key."]),
        (
            "limits: {personal_agent_up_to: destructive}",
            [
                "`limits.personal_agent_up_to` is not a level a limit can have; use safe, "
                "caution or dangerous. A destructive operation always waits."
            ],
        ),
        ("limits: []", ["`limits` must be a mapping of named keys."]),
    ],
)
@pytest.mark.usefixtures("switch_on")
def test_a_wrong_limits_part_gets_one_sentence(
    client: TestClient, part: str, mistakes: list[str]
) -> None:
    key = make_rsa_keypair("kid-inslim-wrong")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = h.post(client, "validate", h.token(key), f"policy: v1\n{part}\n", scope="install")
        preview = h.post(
            client, "import", h.token(key), f"policy: v1\n{part}\n", scope="install", preview="true"
        )
    assert resp.json()["mistakes"] == mistakes, resp.text
    assert preview.json()["mistakes"] == mistakes, preview.text
    if not mistakes:
        # An empty part means the same as no part: no ``limits`` section in the diff.
        assert "limits" not in preview.json()["diff"]


# ---------------------------------------------------------------------------
# A stored limit that MEHO cannot read
# ---------------------------------------------------------------------------

_UNREADABLE = [
    pytest.param({"limits": ["dangerous"]}, "install:limits", id="list"),
    pytest.param({"limits": "dangerous"}, "install:limits", id="text"),
    pytest.param({"limits": 3}, "install:limits", id="number"),
    pytest.param(
        {"limits": {"personal_agent_up_to": "destructive"}},
        "install:limits.personal_agent_up_to",
        id="unknown-level",
    ),
    pytest.param(
        {"limits": {"personal_agent_up_to": ["dangerous"]}},
        "install:limits.personal_agent_up_to",
        id="level-list",
    ),
]


async def _answers(embedding: AsyncMock) -> list[tuple[str, str, str]]:
    """The answer of each fixture call, for a person's token and an agent login."""
    out = []
    for kind in (PrincipalKind.USER, PrincipalKind.AGENT):
        for op_id in ("inslim.vm.list", "inslim.vm.restart"):
            result = await dispatch(
                operator=h.person("caller", platform_admin=False, web=False, kind=kind),
                connector_id="inslim-1.x",
                op_id=op_id,
                target=None,
                params={},
            )
            out.append((kind.value, op_id, result.status))
    return out


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
@pytest.mark.parametrize(("stored", "place"), _UNREADABLE)
async def test_a_limit_that_cannot_be_read_is_the_strictest_and_changes_no_answer(
    embedding: AsyncMock, stored: dict[str, Any], place: str
) -> None:
    await h.setup_ops(embedding)
    before = await _answers(embedding)
    assert await h.limit() == "safe"

    async with get_sessionmaker()() as session, session.begin():
        await session.execute(TenantPolicy.__table__.delete())
    await h.store_install(stored)
    with structlog.testing.capture_logs() as logs:
        limit = await h.limit()
    after = await _answers(embedding)

    assert limit == "safe"
    warnings = [e for e in logs if e["event"] == "policy_limit_not_readable"]
    assert [(w["log_level"], w["place"]) for w in warnings] == [("warning", place)]
    assert after == before


# ---------------------------------------------------------------------------
# No ``limits`` part: the limit is ``safe`` and the approval table is the same
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_with_no_limits_part_the_limit_is_safe_and_the_table_is_the_same(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tests.cross.test_approval_table_snapshot import _use_built_in_settings

    _use_built_in_settings(monkeypatch)
    get_settings.cache_clear()
    clear_typed_op_snapshot()
    try:
        await h.store_install({"description": "No limits"})
        assert await h.limit() == "safe"
        descriptors = await register_all_descriptors()
        rows = await build_rows(descriptors)
    finally:
        clear_typed_op_snapshot()
        get_settings.cache_clear()
    table = Path(__file__).parent / "snapshots" / "approval_table.json"
    expected = json.loads(table.read_text(encoding="utf-8"))
    # The risk level / approval edit operations are registered on every install,
    # so the table holds them too.
    assert {row["op_id"] for row in rows} >= {POLICY_OP_EDIT_OP_ID, POLICY_OP_REMOVE_OVERRIDE_OP_ID}
    assert rows == expected
