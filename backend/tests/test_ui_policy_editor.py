# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The forms of the "Policy" page: the agent grid, the file import, history and explain.

Each test signs in through the console's own sign-in routes and calls the
real console app, like :mod:`tests.test_ui_policy_page`.
"""

from __future__ import annotations

import asyncio
import base64
import uuid
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import TenantRole
from meho_backplane.connectors.policy.apply import (
    POLICY_APPLY_OP_ID,
    register_policy_apply_operation,
)
from meho_backplane.connectors.policy.classify import POLICY_REGISTRY_CONNECTOR_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, PolicyRevision, TenantPolicy
from meho_backplane.ui.routes.policy import POLICY_NEEDS_ADMIN
from tests.test_ui_connectors_registry_review import (  # noqa: F401 -- the autouse fixture applies by import
    _CONNECTOR_ID,
    _OP_ADMIN,
    _OP_ID,
    _OP_OPERATOR,
    _TENANT_A,
    _bff_env,
    _edit_headers,
    _seed_connector,
    _seed_tenant,
)
from tests.test_ui_policy_page import _signed_in

_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_RULE_FILE = (
    "policy: v1\nagents:\n  - {name: helper, caller: personal_agent, roles: [Admin], up_to: safe}\n"
)


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


def _store_tenant_policy(tenant_id: uuid.UUID, document: dict[str, Any]) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(TenantPolicy(tenant_id=tenant_id, document=document, set_by_sub="seed"))

    _run(_do())


def _approval_requests() -> list[ApprovalRequest]:
    async def _do() -> list[ApprovalRequest]:
        async with get_sessionmaker()() as session:
            return list((await session.scalars(select(ApprovalRequest))).all())

    return list(_run(_do()))


def _register_policy_apply() -> None:
    """Register MEHO's own ``policy.apply`` operation, as the start of MEHO does."""
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.25] * 384
    embedding.encode.return_value = [[0.25] * 384]
    embedding.dimension = 384
    _run(register_policy_apply_operation(embedding_service=embedding))


def _upload(content: str) -> dict[str, Any]:
    return {"files": {"file": ("policy.yaml", content.encode(), "application/yaml")}}


def test_grid_waits_everywhere_with_no_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, _csrf):
        page = client.get("/ui/policy")
    assert page.status_code == 200, page.text
    assert page.text.count('data-policy-cell="wait"') == 4
    assert 'data-policy-cell="run"' not in page.text
    assert "data-policy-agent-rules-empty" in page.text
    assert "data-policy-history-empty" in page.text


def test_grid_and_rules_show_the_tenant_rule_and_not_another_tenants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rule of the tenant shows; the rule of a second tenant never does."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    rule = {"name": "helper", "caller": "personal_agent", "roles": ["Admin"], "up_to": "caution"}
    _store_tenant_policy(_TENANT_A, {"policy": "v1", "agents": [rule]})
    _store_tenant_policy(
        _TENANT_B, {"policy": "v1", "agents": [{**rule, "name": "other-tenant-rule"}]}
    )
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, _csrf):
        page = client.get("/ui/policy")
    assert page.status_code == 200, page.text
    assert 'data-policy-agent-rule="helper"' in page.text
    assert "other-tenant-rule" not in page.text
    assert 'data-policy-grid-row="personal_agent"' in page.text


def test_history_lists_the_imported_file(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                PolicyRevision(
                    tenant_id=_TENANT_A,
                    imported_by_sub="asker-1",
                    approved_by_sub="approver-2",
                    file_sha256="0" * 64,
                    file_text="policy: v1\ndescription: <b>old</b>\n",
                    document={"policy": "v1"},
                    diff={},
                )
            )

    _run(_do())
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, _csrf):
        page = client.get("/ui/policy")
    assert page.status_code == 200, page.text
    assert "imported by asker-1" in page.text
    assert "approved by approver-2" in page.text
    # The file text is escaped, never markup.
    assert "&lt;b&gt;old&lt;/b&gt;" in page.text
    assert "<b>old</b>" not in page.text


def test_preview_shows_the_diff_and_the_import_form(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, csrf):
        answer = client.post(
            "/ui/policy/file/preview", headers=_edit_headers(csrf), **_upload(_RULE_FILE)
        )
    assert answer.status_code == 200, answer.text
    assert 'data-policy-diff="agents:added"' in answer.text
    assert "data-policy-file-import" in answer.text
    assert 'name="file_b64"' in answer.text
    assert _approval_requests() == []


def test_preview_with_a_mistake_has_no_import_form(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, csrf):
        answer = client.post(
            "/ui/policy/file/preview",
            headers=_edit_headers(csrf),
            **_upload("policy: v1\nzzunknown: 1\n"),
        )
    assert answer.status_code == 200, answer.text
    assert "data-policy-file-mistake" in answer.text
    assert "data-policy-file-import" not in answer.text


def test_preview_without_a_file_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, csrf):
        answer = client.post(
            "/ui/policy/file/preview", headers=_edit_headers(csrf), data={"x": "1"}
        )
    assert answer.status_code == 200, answer.text
    assert "Choose a policy file first." in answer.text


def test_import_asks_and_waits_for_approval(monkeypatch: pytest.MonkeyPatch) -> None:
    """The import stores no policy: it makes one request that waits for approval."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_policy_apply()
    encoded = base64.b64encode(_RULE_FILE.encode()).decode()
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, csrf):
        answer = client.post(
            "/ui/policy/file/import",
            headers=_edit_headers(csrf),
            files={"file_b64": (None, encoded)},
        )
        page = client.get("/ui/policy")
    assert answer.status_code == 200, answer.text
    assert "data-policy-file-requested" in answer.text
    (request,) = _approval_requests()
    assert request.status == "pending"
    assert request.tenant_id == _TENANT_A
    assert 'data-policy-agent-rule="helper"' not in page.text


def test_import_without_a_fresh_sign_in_asks_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_policy_apply()
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN, fresh_sign_in=False) as (client, csrf):
        answer = client.post(
            "/ui/policy/file/import", headers=_edit_headers(csrf), **_upload(_RULE_FILE)
        )
    assert answer.status_code == 200, answer.text
    assert "data-policy-file-sign-in" in answer.text
    assert _approval_requests() == []


def test_explain_answers_for_yourself(monkeypatch: pytest.MonkeyPatch) -> None:
    """The import of a policy file waits for a person; explain says so and stores nothing."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_policy_apply()
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, csrf):
        answer = client.post(
            "/ui/policy/explain",
            headers=_edit_headers(csrf),
            data={"connector_id": POLICY_REGISTRY_CONNECTOR_ID, "op_id": POLICY_APPLY_OP_ID},
        )
    assert answer.status_code == 200, answer.text
    assert 'data-policy-explain-answer="wait"' in answer.text, answer.text
    assert _approval_requests() == []


def test_explain_names_a_missing_operation(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, safety_level="caution", enabled=True)
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, csrf):
        answer = client.post(
            "/ui/policy/explain",
            headers=_edit_headers(csrf),
            data={"connector_id": _CONNECTOR_ID, "op_id": "GET:/no/such/op"},
        )
    assert answer.status_code == 200, answer.text
    assert "data-policy-explain-error" in answer.text


def test_explain_for_an_agent_needs_groups(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, csrf):
        answer = client.post(
            "/ui/policy/explain",
            headers=_edit_headers(csrf),
            data={"connector_id": "c", "op_id": "o", "principal": "agent"},
        )
    assert answer.status_code == 200, answer.text
    assert "An agent or a service needs login groups." in answer.text


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/ui/policy/file/preview", {"files": {"file": ("p.yaml", b"policy: v1\n", "text/yaml")}}),
        ("/ui/policy/file/import", {"files": {"file": ("p.yaml", b"policy: v1\n", "text/yaml")}}),
        ("/ui/policy/explain", {"data": {"connector_id": "c", "op_id": "o"}}),
    ],
)
def test_an_operator_may_not_use_the_forms(
    monkeypatch: pytest.MonkeyPatch, path: str, body: dict[str, Any]
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    with _signed_in(monkeypatch, TenantRole.OPERATOR, sub=_OP_OPERATOR) as (client, csrf):
        answer = client.post(path, headers=_edit_headers(csrf), **body)
    assert answer.status_code == 403, answer.text
    assert POLICY_NEEDS_ADMIN in answer.text
    assert _approval_requests() == []


def test_a_form_without_the_csrf_token_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN, sub=_OP_ADMIN) as (client, _csrf):
        answer = client.post(
            "/ui/policy/file/import",
            headers={"HX-Request": "true"},
            **_upload(_RULE_FILE),
        )
    assert answer.status_code == 403, answer.text
    assert "csrf_token_invalid" in answer.text
    assert _approval_requests() == []


def test_corrupt_stored_agent_rules_render_an_error_not_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Malformed stored ``agents`` must fail closed with an explicit error, never 'no rules'."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _store_tenant_policy(_TENANT_A, {"policy": "v1", "agents": "invalid"})
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN) as (client, _csrf):
        page = client.get("/ui/policy")
    assert page.status_code == 200, page.text
    assert "data-policy-agent-rules-error" in page.text
    assert "data-policy-agent-rules-empty" not in page.text
