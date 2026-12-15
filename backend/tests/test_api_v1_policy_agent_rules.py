# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Personal agent rules in a tenant's policy file, through the real paths.

Each case asks the way a real caller does: a token over REST
(``POST /api/v1/policy/import``), or the ``policy.apply`` call of a hosted
agent run, and approves with a click in the web console
(``POST /ui/approvals/{request_id}/approve``). The refusals read the audit
row of the refused call and check that nothing waits.

* A tenant file with ``agents`` is checked,
  previewed, imported after an Admin's click, exported and imported again
  with "No change.".
* ``caller: person`` and ``caller: service_agent`` are refused; a rule above
  the outer limit is refused; nothing is stored.
* A stored tenant file that is now above a lowered limit names a mistake on
  the next import, and the install's plan lists the tenant.
* An agent login, a service login and a hosted agent run are refused before
  anything waits.
* The card of a file with ``agents`` shows the rules and, for each role,
  what starts to run at once. A stored part is kept and exported.

Drives the production ``meho_backplane.main:app``. DB is the autouse
per-test SQLite + ``alembic upgrade head``.
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
import respx
from fastapi.testclient import TestClient

from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.operator import PrincipalKind
from meho_backplane.connectors.policy.apply import IMPORT_NEEDS_PERSON, POLICY_APPLY_OP_ID
from meho_backplane.policy.service import NO_CHANGE

from . import _agent_rules_helpers as a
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

_ABOVE = (
    "`agents[0].up_to` is above the outer limit for personal agents: the rule `helper` "
    "allows dangerous, the limit is caution. Only a platform admin raises the limit, in the "
    "install's policy file."
)


async def _assert_refused(method: str, path: str, sub: str, status: int) -> None:
    """The last audit row of *sub* on *path* has the refused status; nothing waits."""
    rows = await h.audit_rows(method, path)
    assert [r.status_code for r in rows if r.operator_sub == sub][-1:] == [status]
    assert await h.pending_requests() == []


# ---------------------------------------------------------------------------
# Import with a token, a click in the web console, export, import again
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_token_import_waits_for_a_click_then_export_and_import_again_is_no_change(
    client: TestClient, embedding: AsyncMock
) -> None:
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    key = make_rsa_keypair("kid-agents-roundtrip")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = a.tenant_admin(key)
        checked = h.post(client, "validate", bearer, a.FILE_BOUND)
        preview = h.post(client, "import", bearer, a.FILE_BOUND, preview="true")
        asked = h.post(client, "import", bearer, a.FILE_BOUND)
        assert checked.json()["mistakes"] == [], checked.text
        diff = preview.json()["diff"]
        assert [item["entry"]["name"] for item in diff["agents"]["added"]] == ["helper"]
        assert {role: a.inslim(items) for role, items in diff["runs_at_once"].items()} == {
            "Reader": [],
            "Operator": ["inslim.vm.restart"],
            "Admin": ["inslim.vm.restart"],
        }
        assert asked.status_code == 202, asked.text
        assert await a.stored_tenant() is None
        (request,) = await h.requests()
        assert request.rights_change is True
        assert request.proposed_effect["preview"]["diff"]["runs_at_once"] == diff["runs_at_once"]
        (asked_row,) = await h.audit_rows("APPROVAL", "approval.request")
        assert (asked_row.operator_sub, asked_row.payload["op_id"]) == (
            "tenant-admin-a",
            POLICY_APPLY_OP_ID,
        )

        clicked = await h.console_approve(
            client, key, request.id, sub="tenant-admin-b", platform_admin=False
        )
        assert clicked.status_code == 200, clicked.text
        (run_row,) = await h.audit_rows("DISPATCH", POLICY_APPLY_OP_ID)
        assert (run_row.operator_sub, run_row.status_code) == ("tenant-admin-b", 200)

        exported = a.export_tenant(client, bearer)
        again = h.post(client, "import", bearer, exported.text)
    assert (await a.stored_tenant() or {})["agents"][0]["name"] == "helper"
    assert "agents:" in exported.text
    assert "name: helper" in exported.text
    assert again.status_code == 200, again.text
    assert again.json()["message"] == NO_CHANGE
    assert again.json()["diff"]["agents"] == {"added": [], "changed": [], "removed": []}
    assert len(await h.requests()) == 1


# ---------------------------------------------------------------------------
# Refused files: callers of later versions, a rule above the limit
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_rule_for_a_person_is_refused_with_its_place(
    client: TestClient, embedding: AsyncMock
) -> None:
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    content = a.FILE_A.replace("personal_agent", "person")
    key = make_rsa_keypair("kid-agents-person")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = h.post(client, "import", a.tenant_admin(key), content)
    assert resp.status_code == 422, resp.text
    (mistake,) = resp.json()["mistakes"]
    assert mistake.startswith("`agents[0].caller` is `person`, which has no rules")
    await _assert_refused("POST", "/api/v1/policy/import", "tenant-admin-a", 422)
    assert await h.requests() == []
    assert await a.stored_tenant() is None


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_rule_above_the_outer_limit_is_refused_and_nothing_is_stored(
    client: TestClient, embedding: AsyncMock
) -> None:
    await h.setup_ops(embedding)
    await a.set_limit("caution")
    key = make_rsa_keypair("kid-agents-above")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = h.post(client, "import", a.tenant_admin(key), a.FILE_A)
    assert resp.status_code == 422, resp.text
    assert resp.json()["mistakes"] == [_ABOVE]
    await _assert_refused("POST", "/api/v1/policy/import", "tenant-admin-a", 422)
    assert await h.requests() == []
    assert await a.stored_tenant() is None


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_stored_file_above_a_lowered_limit_names_a_mistake_and_the_install_plan_lists_it(
    client: TestClient, embedding: AsyncMock
) -> None:
    """The same file again is not "No change.": its rule is above the new limit."""
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    assert (await a.dispatch_tenant_apply(h.person("admin-a"), a.FILE_A)).status == "ok"
    stored = await a.stored_tenant()

    key = make_rsa_keypair("kid-agents-lowered")
    lower = "policy: v1\nclassifications: []\nlimits: {personal_agent_up_to: caution}\n"
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        install = h.post(client, "import", h.token(key), lower, scope="install", preview="true")
        await a.set_limit("caution")
        again = h.post(client, "import", a.tenant_admin(key), a.FILE_A)
    sentence = (
        "`agents[0]` (`helper`) allows dangerous, above the new limit caution. The rule "
        "counts only up to the new limit."
    )
    assert install.json()["diff"]["agents_above_limit"] == [
        {"tenant_id": str(h.TENANT), "entries": [sentence]}
    ]
    assert f"Tenant {h.TENANT}: {sentence}" in install.json()["warnings"]
    assert again.status_code == 422, again.text
    assert again.json()["mistakes"] == [_ABOVE]
    assert again.json()["no_change"] is False
    assert await a.stored_tenant() == stored


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_the_install_plan_has_no_section_when_no_tenant_is_above_the_limit(
    client: TestClient, embedding: AsyncMock
) -> None:
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    assert (await a.dispatch_tenant_apply(h.person("admin-a"), a.FILE_A)).status == "ok"
    key = make_rsa_keypair("kid-agents-install-same")
    same = "policy: v1\nclassifications: []\nlimits: {personal_agent_up_to: dangerous}\n"
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        install = h.post(client, "import", h.token(key), same, scope="install", preview="true")
    assert install.json()["ok"] is True, install.text
    assert "agents_above_limit" not in install.json()["diff"]


# ---------------------------------------------------------------------------
# Who may ask
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
@pytest.mark.parametrize(
    ("kind", "sub"),
    [(PrincipalKind.AGENT, "example-agent"), (PrincipalKind.SERVICE, "example-service")],
    ids=["agent", "service"],
)
async def test_an_agent_or_a_service_login_is_refused_before_anything_waits(
    client: TestClient, embedding: AsyncMock, kind: PrincipalKind, sub: str
) -> None:
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    key = make_rsa_keypair(f"kid-agents-{kind.value}")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = a.tenant_admin(key, sub=sub, principal_kind=kind.value)
        resp = h.post(client, "import", bearer, a.FILE_A)
    assert resp.status_code == 403, resp.text
    await _assert_refused("POST", "/api/v1/policy/import", sub, 403)
    result = await a.dispatch_tenant_apply(h.person(sub, kind=kind, web=False), a.FILE_A)
    assert result.status == "denied", result
    assert IMPORT_NEEDS_PERSON in str(result.error)
    await _assert_refused("DISPATCH", POLICY_APPLY_OP_ID, sub, 403)
    assert await h.requests() == []
    assert await a.stored_tenant() is None


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_hosted_agent_run_is_refused_before_anything_waits(embedding: AsyncMock) -> None:
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    with actor_delegation("agent:example"):
        result = await a.dispatch_tenant_apply(h.person("example-admin", web=False), a.FILE_A)
    assert result.status == "denied", result
    assert IMPORT_NEEDS_PERSON in str(result.error)
    (row,) = await h.audit_rows("DISPATCH", POLICY_APPLY_OP_ID)
    assert (row.operator_sub, row.actor_sub, row.status_code) == (
        "example-admin",
        "agent:example",
        403,
    )
    assert await h.requests() == []
    assert await a.stored_tenant() is None


# ---------------------------------------------------------------------------
# The card and a stored part
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_agents_is_checked_and_the_card_lists_what_starts_to_run(
    client: TestClient, embedding: AsyncMock
) -> None:
    await h.setup_ops(embedding)
    key = make_rsa_keypair("kid-agents-off")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = a.tenant_admin(key)
        above = h.post(client, "validate", bearer, a.FILE_A)
        await a.set_limit("dangerous")
        checked = h.post(client, "validate", bearer, a.FILE_A)
        preview = h.post(client, "import", bearer, a.FILE_A, preview="true")
    assert len(above.json()["mistakes"]) == 1
    assert "above the outer limit for personal agents" in above.json()["mistakes"][0]
    assert checked.json()["mistakes"] == []
    diff = preview.json()["diff"]
    assert [item["entry"]["name"] for item in diff["agents"]["added"]] == ["helper"]
    # The gate reads the stored rules, so the card lists what starts to run.
    assert {role: a.inslim(items) for role, items in diff["runs_at_once"].items()} == {
        "Reader": [],
        "Operator": ["inslim.vm.restart"],
        "Admin": ["inslim.vm.restart"],
    }


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_stored_part_is_kept_and_shown(client: TestClient, embedding: AsyncMock) -> None:
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    assert (await a.dispatch_tenant_apply(h.person("admin-a"), a.FILE_A)).status == "ok"
    stored = await a.stored_tenant()

    key = make_rsa_keypair("kid-agents-off-again")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = a.tenant_admin(key)
        exported = a.export_tenant(client, bearer)
        again = h.post(client, "import", bearer, exported.text)
        edited = h.post(client, "import", bearer, a.FILE_NO_RULES, preview="true")
    assert exported.status_code == 200
    assert "agents:" in exported.text
    assert "inslim-1.x" in exported.text
    assert again.json()["message"] == NO_CHANGE, again.text
    # Nothing new starts to run: each role's list is empty.
    assert not any(again.json()["diff"]["runs_at_once"].values())
    assert [item["entry"]["name"] for item in edited.json()["diff"]["agents"]["removed"]] == [
        "helper"
    ]
    assert await a.stored_tenant() == stored


# ---------------------------------------------------------------------------
# Scoped agent rules at runtime, service_agent plan/warnings & rights_changes
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_scoped_agent_rule_runs_only_for_matching_role_connector_and_tenant(
    embedding: AsyncMock,
) -> None:
    import uuid

    from sqlalchemy import select

    from meho_backplane.auth.operator import Operator, TenantRole
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict
    from meho_backplane.operations.decide_call import CallFacts, decide_call

    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    scoped_file = (
        "policy: v1\n"
        "classifications: []\n"
        "agents:\n"
        "  - name: admin-inslim\n"
        "    caller: personal_agent\n"
        "    roles: [Admin]\n"
        "    connectors: [inslim-1.x]\n"
        "    up_to: caution\n"
    )
    assert (await a.dispatch_tenant_apply(h.person("admin-a"), scoped_file)).status == "ok"

    async with get_sessionmaker()() as session:
        row = (
            await session.execute(
                select(EndpointDescriptor).where(EndpointDescriptor.op_id == "inslim.vm.restart")
            )
        ).scalar_one()

    def _op(tenant_id: uuid.UUID, role: TenantRole, *, platform_admin: bool = False) -> Operator:
        return Operator(
            sub="scoped-caller",
            tenant_id=tenant_id,
            tenant_role=role,
            principal_kind=PrincipalKind.USER,
            raw_jwt="",
            platform_admin=platform_admin,
            in_code_kind="personal_agent",
        )

    # Matching tenant + role (Admin / Platform Admin) + connector -> runs at once
    admin_ok = await decide_call(
        CallFacts(
            operator=_op(h.TENANT, TenantRole.TENANT_ADMIN),
            descriptor=row,
            target=None,
            connector_id="inslim-1.x",
            decide_only=True,
        )
    )
    assert admin_ok.verdict is PermissionVerdict.AUTO_EXECUTE
    assert admin_ok.rule == "model:agent_cell_runs"

    pa_ok = await decide_call(
        CallFacts(
            operator=_op(h.TENANT, TenantRole.READ_ONLY, platform_admin=True),
            descriptor=row,
            target=None,
            connector_id="inslim-1.x",
            decide_only=True,
        )
    )
    assert pa_ok.verdict is PermissionVerdict.AUTO_EXECUTE
    assert pa_ok.rule == "model:agent_cell_runs"

    # Non-matching role (Operator) -> waits
    op_wait = await decide_call(
        CallFacts(
            operator=_op(h.TENANT, TenantRole.OPERATOR),
            descriptor=row,
            target=None,
            connector_id="inslim-1.x",
            decide_only=True,
        )
    )
    assert op_wait.verdict is PermissionVerdict.NEEDS_APPROVAL
    assert op_wait.rule == "model:waits_for_person"

    # Non-matching connector -> waits
    other_conn = await decide_call(
        CallFacts(
            operator=_op(h.TENANT, TenantRole.TENANT_ADMIN),
            descriptor=row,
            target=None,
            connector_id="other-1.x",
            decide_only=True,
        )
    )
    assert other_conn.verdict is PermissionVerdict.NEEDS_APPROVAL
    assert other_conn.rule == "model:waits_for_person"

    # Second tenant (cross-tenant isolation) -> waits
    other_tenant = uuid.UUID("00000000-0000-0000-0000-00000000b0b0")
    tenant_b = await decide_call(
        CallFacts(
            operator=_op(other_tenant, TenantRole.TENANT_ADMIN),
            descriptor=row,
            target=None,
            connector_id="inslim-1.x",
            decide_only=True,
        )
    )
    assert tenant_b.verdict is PermissionVerdict.NEEDS_APPROVAL
    assert tenant_b.rule == "model:waits_for_person"


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_service_agent_rule_appears_in_preview_and_lowered_limit_warning(
    client: TestClient, embedding: AsyncMock
) -> None:
    await h.setup_ops(embedding)
    await h.store_install(
        {
            "classifications": [],
            "limits": {"personal_agent": "safe", "service_agent": "dangerous"},
        }
    )
    svc_file = (
        "policy: v1\n"
        "classifications: []\n"
        "agents:\n"
        "  - name: svc-inslim\n"
        "    caller: service_agent\n"
        "    roles: [Admin]\n"
        "    connectors: [inslim-1.x]\n"
        "    up_to: dangerous\n"
    )
    key = make_rsa_keypair("kid-service-agent-plan")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = a.tenant_admin(key)
        preview = h.post(client, "import", bearer, svc_file, preview="true")
        assert preview.status_code == 200, preview.text
        diff = preview.json()["diff"]
        assert {
            role: a.inslim(items) for role, items in diff["service_agent_runs_at_once"].items()
        } == {
            "Reader": [],
            "Operator": [],
            "Admin": ["inslim.vm.restart"],
        }
        assert "runs_at_once_note" in diff

        # Store the service_agent rule, then preview lowering limits.service_agent.
        assert (await a.dispatch_tenant_apply(h.person("admin-a"), svc_file)).status == "ok"
        lower = "policy: v1\nclassifications: []\nlimits: {service_agent: caution}\n"
        install = h.post(client, "import", h.token(key), lower, scope="install", preview="true")
    sentence = (
        "`agents[0]` (`svc-inslim`) allows dangerous, above the new limit caution. The rule "
        "counts only up to the new limit."
    )
    assert install.json()["diff"]["agents_above_limit"] == [
        {"tenant_id": str(h.TENANT), "entries": [sentence]}
    ]
    assert f"Tenant {h.TENANT}: {sentence}" in install.json()["warnings"]


@pytest.mark.asyncio
async def test_rights_changes_key_is_refused_on_validate_and_import(
    client: TestClient, embedding: AsyncMock
) -> None:
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    bad_file = (
        "policy: v1\n"
        "classifications: []\n"
        "agents:\n"
        "  - name: legacy\n"
        "    caller: personal_agent\n"
        "    roles: [Admin]\n"
        "    connectors: [inslim-1.x]\n"
        "    up_to: caution\n"
        "    rights_changes: allow\n"
    )
    key = make_rsa_keypair("kid-rights-changes-refused")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = a.tenant_admin(key)
        checked = h.post(client, "validate", bearer, bad_file)
        imported = h.post(client, "import", bearer, bad_file)
    assert checked.status_code == 200
    assert checked.json()["ok"] is False
    assert "no longer allowed" in checked.json()["mistakes"][0]
    assert imported.status_code == 422
    assert "no longer allowed" in imported.json()["mistakes"][0]
    await _assert_refused("POST", "/api/v1/policy/import", "tenant-admin-a", 422)
    assert await a.stored_tenant() is None


@pytest.mark.asyncio
async def test_scoped_rule_edge_cases_hosted_run_open_row_destructive_and_connector_fallback(
    embedding: AsyncMock,
) -> None:
    from sqlalchemy import select

    from meho_backplane.auth.operator import Operator, TenantRole
    from meho_backplane.connectors.policy.apply_card import (
        SHORT_LIST_ITEMS,
        diff_as_read,
        policy_card_as_read,
        with_short_lists,
    )
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import AgentPermission, EndpointDescriptor, PermissionVerdict
    from meho_backplane.operations.decide_call import CallFacts, decide_call

    await h.setup_ops(embedding)
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            AgentPermission(
                tenant_id=h.TENANT,
                principal_sub="agent:hosted-1",
                op_pattern="inslim.*",
                target_scope="*",
                verdict=PermissionVerdict.AUTO_EXECUTE.value,
                created_by_sub="admin-a",
            )
        )
    await h.store_install(
        {
            "classifications": [],
            "limits": {"personal_agent": "dangerous", "service_agent": "dangerous"},
        }
    )
    personal_only = (
        "policy: v1\n"
        "classifications: []\n"
        "agents:\n"
        "  - name: admin-inslim\n"
        "    caller: personal_agent\n"
        "    roles: [Admin]\n"
        "    connectors: [inslim-1.x]\n"
        "    up_to: dangerous\n"
    )
    assert (await a.dispatch_tenant_apply(h.person("admin-a"), personal_only)).status == "ok"

    async with get_sessionmaker()() as session:
        caution_row = (
            await session.execute(
                select(EndpointDescriptor).where(EndpointDescriptor.op_id == "inslim.vm.restart")
            )
        ).scalar_one()

    admin_op = Operator(
        sub="edge-admin",
        tenant_id=h.TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        raw_jwt="",
        in_code_kind="personal_agent",
    )

    # 1. Hosted agent run double-check: personal_agent rule alone must WAIT because
    # the service_agent column waits; adding a matching service_agent rule lets it RUN.
    with actor_delegation("agent:hosted-1"):
        hosted_wait = await decide_call(
            CallFacts(
                operator=admin_op,
                descriptor=caution_row,
                target=None,
                connector_id="inslim-1.x",
                decide_only=True,
            )
        )
    assert hosted_wait.verdict is PermissionVerdict.NEEDS_APPROVAL

    both_rules = (
        personal_only + "  - name: svc-inslim\n"
        "    caller: service_agent\n"
        "    roles: [Admin]\n"
        "    connectors: [inslim-1.x]\n"
        "    up_to: dangerous\n"
    )
    assert (await a.dispatch_tenant_apply(h.person("admin-a"), both_rules)).status == "ok"
    with actor_delegation("agent:hosted-1"):
        hosted_run = await decide_call(
            CallFacts(
                operator=admin_op,
                descriptor=caution_row,
                target=None,
                connector_id="inslim-1.x",
                decide_only=True,
            )
        )
    assert hosted_run.verdict is PermissionVerdict.AUTO_EXECUTE
    assert hosted_run.rule == "model:agent_cell_runs"

    # 2. Fallback connector resolution: facts.connector_id=None resolves from descriptor
    # impl_id/version -> runs; empty impl_id/version fails closed -> waits.
    fallback_run = await decide_call(
        CallFacts(
            operator=admin_op,
            descriptor=caution_row,
            target=None,
            connector_id=None,
            decide_only=True,
        )
    )
    assert fallback_run.verdict is PermissionVerdict.AUTO_EXECUTE
    assert fallback_run.rule == "model:agent_cell_runs"

    blank_desc = EndpointDescriptor(
        product=caution_row.product,
        version="",
        impl_id="",
        op_id="synthetic.blank.op",
        safety_level="caution",
        effect=caution_row.effect,
        credential=caution_row.credential,
        changes_rights=caution_row.changes_rights,
        caller_address=caution_row.caller_address,
        cannot_be_undone=caution_row.cannot_be_undone,
        runs_caller_code=caution_row.runs_caller_code,
        turns_off_safeguard=caution_row.turns_off_safeguard,
        interrupts_service=caution_row.interrupts_service,
        deletes=caution_row.deletes,
    )
    blank_wait = await decide_call(
        CallFacts(
            operator=admin_op,
            descriptor=blank_desc,
            target=None,
            connector_id=None,
            decide_only=True,
        )
    )
    assert blank_wait.verdict is PermissionVerdict.NEEDS_APPROVAL

    # 3. Open-row exclusion (missing fact -> no agent rule applies) & destructive hard-wait.
    open_row = EndpointDescriptor(
        product=caution_row.product,
        version=caution_row.version,
        impl_id=caution_row.impl_id,
        op_id="inslim.open.op",
        safety_level="caution",
        effect=None,
    )
    open_wait = await decide_call(
        CallFacts(
            operator=admin_op,
            descriptor=open_row,
            target=None,
            connector_id="inslim-1.x",
            decide_only=True,
        )
    )
    assert open_wait.verdict is PermissionVerdict.NEEDS_APPROVAL

    destructive_row = EndpointDescriptor(
        product=caution_row.product,
        version=caution_row.version,
        impl_id=caution_row.impl_id,
        op_id="inslim.vm.nuke",
        safety_level="destructive",
        effect="change",
        credential="none",
        changes_rights=False,
        caller_address=False,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=True,
        deletes=True,
    )
    destr_wait = await decide_call(
        CallFacts(
            operator=admin_op,
            descriptor=destructive_row,
            target=None,
            connector_id="inslim-1.x",
            decide_only=True,
        )
    )
    assert destr_wait.verdict is PermissionVerdict.NEEDS_APPROVAL
    assert destr_wait.rule == "model:destructive_waits"

    # 4. Below-role exclusion for a service_agent calling an admin-only op.
    low_svc = Operator(
        sub="edge-svc-reader",
        tenant_id=h.TENANT,
        tenant_role=TenantRole.READ_ONLY,
        principal_kind=PrincipalKind.SERVICE,
        raw_jwt="",
        in_code_kind="service_agent",
    )
    below_wait = await decide_call(
        CallFacts(
            operator=low_svc,
            descriptor=caution_row,
            target=None,
            connector_id="inslim-1.x",
            decide_only=True,
        )
    )
    assert below_wait.verdict is PermissionVerdict.NEEDS_APPROVAL

    # 5. Short card views bound service_agent_runs_at_once to SHORT_LIST_ITEMS (50).
    many = [
        {"connector_id": "inslim-1.x", "op_id": f"inslim.op.{i}", "risk": "caution", "rule": ""}
        for i in range(SHORT_LIST_ITEMS + 7)
    ]
    raw_diff = {"runs_at_once": {"Admin": many}, "service_agent_runs_at_once": {"Admin": many}}
    short_diff = diff_as_read(raw_diff, whole=False)
    assert short_diff["service_agent_runs_at_once"]["Admin"]["count"] == SHORT_LIST_ITEMS + 7
    assert len(short_diff["service_agent_runs_at_once"]["Admin"]["items"]) == SHORT_LIST_ITEMS
    assert short_diff["service_agent_runs_at_once"]["Admin"]["more"] == "7 more"
    short_card = with_short_lists({"diff": raw_diff})
    assert len(short_card["diff"]["service_agent_runs_at_once"]["Admin"]["items"]) == (
        SHORT_LIST_ITEMS
    )
    short_effect = policy_card_as_read({"preview": {"diff": raw_diff}}, whole=False)
    assert short_effect["preview"]["diff"]["service_agent_runs_at_once"]["Admin"]["more"] == (
        "7 more"
    )
    # Whole view preserves all items for human REST/console readers.
    whole_diff = diff_as_read(raw_diff, whole=True)
    assert len(whole_diff["service_agent_runs_at_once"]["Admin"]) == SHORT_LIST_ITEMS + 7
