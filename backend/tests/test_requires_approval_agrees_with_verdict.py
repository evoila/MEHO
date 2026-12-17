# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``requires_approval`` says whether the call waits, as the policy gate does (#8170).

A call made with a token (command line, REST, MCP, an agent, a service
login) runs only ``safe`` operations at once (#3980). Before this fix the
preview, the operation lists and the connector review showed the stored
setting, so a ``caution`` operation said ``requires_approval: false`` while
the call waited for approval.

* The preview: ``requires_approval`` is true exactly when ``policy_verdict``
  is ``needs-approval``, for each kind of caller and in each tenant.
* The lists (``list_operation_groups`` lines, the exact operation of
  ``search_operations``): the answer for the caller who reads them.
* The connector review: ``token_call_waits`` next to the setting.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import pytest

from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationGroup, OperationPolicyOverride
from meho_backplane.operations import register_typed_operation, reset_dispatcher_caches
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.caller_waits import (
    token_call_waits,
    waits_for_caller,
    with_caller_waits,
)
from meho_backplane.operations.ingest.service import _review_op
from meho_backplane.operations.meta_tools import list_operation_groups, search_operations
from meho_backplane.operations.op_policy import EffectivePolicy, OpKey
from meho_backplane.redaction import clear_overrides
from meho_backplane.settings import get_settings
from tests.test_operations_request_preview import (
    _FakeTarget,
    _handler_returning_ok,
    _RecordingHttpConnector,
)

_TENANT_A: UUID = UUID("00000000-0000-0000-0000-0000000081a0")
_TENANT_B: UUID = UUID("00000000-0000-0000-0000-0000000081b0")
_DEMO = {"product": "demo", "version": "1.x", "impl_id": "demo"}
_VAULT = {"product": "vault", "version": "1.x", "impl_id": "vault"}
_CAUTION_OP = "demo.lab.create"


def _caller(kind: str, tenant_id: UUID = _TENANT_A) -> Operator:
    """One caller of each kind: a person in the web console or with a token, an agent, a service."""
    principal = {
        "web": PrincipalKind.USER,
        "token": PrincipalKind.USER,
        "agent": PrincipalKind.AGENT,
        "service": PrincipalKind.SERVICE,
    }[kind]
    return Operator(
        sub=f"{kind}-caller",
        name="Approval Agreement Caller",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=principal,
        client_id=f"agent:{kind}-caller" if principal is not PrincipalKind.USER else None,
        web_session=kind == "web",
        token_checked=kind == "token",
    )


@pytest.fixture(autouse=True)
def _env_and_state(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("PREVIEW_TYPED_WRITES", "true")
    monkeypatch.setenv("GROUP_LISTING_OPERATIONS", "true")
    get_settings.cache_clear()
    reset_dispatcher_caches()
    clear_registry()
    clear_overrides()
    yield
    reset_dispatcher_caches()
    clear_registry()
    clear_overrides()
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# The rule, without a database
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "level", "setting", "waits"),
    [
        ("web", "safe", False, False),
        ("web", "caution", False, False),
        ("web", "caution", True, True),
        ("web", "dangerous", False, True),
        ("web", "destructive", False, True),
        ("web", "safe", True, True),
        ("token", "safe", False, False),
        ("token", "caution", False, True),
        ("agent", "caution", False, True),
        ("service", "caution", False, True),
        ("service", "safe", False, False),
    ],
)
def test_who_waits_by_the_default_policy(kind: str, level: str, setting: bool, waits: bool) -> None:
    assert waits_for_caller(_caller(kind), level, setting) is waits


@pytest.mark.parametrize("level", ["", "unknown", "SAFE", "Caution"])
@pytest.mark.parametrize("kind", ["web", "token", "agent"])
def test_a_level_meho_does_not_know_waits(kind: str, level: str) -> None:
    """Fail closed: a wrong or empty level never reads as "runs at once"."""
    assert waits_for_caller(_caller(kind), level, False) is True
    assert token_call_waits(level, False) is True


def test_a_hosted_agent_run_started_in_the_web_console_waits_at_caution() -> None:
    with actor_delegation("agent:helper"):
        assert waits_for_caller(_caller("web"), "caution", False) is True
    assert waits_for_caller(_caller("web"), "caution", False) is False


@pytest.mark.parametrize(
    ("level", "setting", "waits"),
    [
        ("safe", False, False),
        ("safe", True, True),
        ("caution", False, True),
        ("dangerous", False, True),
        ("destructive", True, True),
    ],
)
def test_token_call_waits(level: str, setting: bool, waits: bool) -> None:
    assert token_call_waits(level, setting) is waits


def test_with_caller_waits_keeps_the_other_fields() -> None:
    line = {"op_id": "x.y", "summary": None, "safety_level": "caution", "requires_approval": False}
    assert with_caller_waits(_caller("token"), line) == {**line, "requires_approval": True}
    assert with_caller_waits(_caller("web"), line) == line
    # The input is not changed.
    assert line["requires_approval"] is False


def test_with_caller_waits_reads_a_null_setting_as_not_set() -> None:
    line = {"safety_level": "safe", "requires_approval": None}
    assert with_caller_waits(_caller("token"), line)["requires_approval"] is False


# ---------------------------------------------------------------------------
# The preview: the two fields give one answer
# ---------------------------------------------------------------------------


async def _register_caution_op() -> None:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    register_connector_v2(product="demo", version="", impl_id="", cls=_RecordingHttpConnector)
    await register_typed_operation(
        **_DEMO,
        op_id=_CAUTION_OP,
        handler=_handler_returning_ok,
        summary="Make a lab.",
        description="Make a lab.",
        parameter_schema={"type": "object"},
        safety_level="caution",
        requires_approval=False,
        when_to_use=None,
        embedding_service=service,
    )


async def _preview(operator: Operator) -> dict[str, Any]:
    return await preview_dispatch(
        operator=operator,
        connector_id="demo-1.x",
        op_id=_CAUTION_OP,
        target=_FakeTarget(product="demo", version="1.x", name="demo-prod"),
        params={"name": "lab-a"},
    )


def _assert_one_answer(preview: dict[str, Any]) -> None:
    assert preview["requires_approval"] is (preview["policy_verdict"] == "needs-approval")


@pytest.mark.parametrize(
    ("kind", "verdict"),
    [
        ("web", "auto-execute"),
        ("token", "needs-approval"),
        # An agent with no grant for the operation is refused: it does not wait.
        ("agent", "deny"),
        ("service", "needs-approval"),
    ],
)
async def test_preview_of_a_caution_operation_agrees_for_each_caller(
    kind: str, verdict: str
) -> None:
    """Before #8170 every one of these said ``requires_approval: false``."""
    await _register_caution_op()

    preview = await _preview(_caller(kind))

    assert preview["status"] == "ok", preview
    assert preview["safety_level"] == "caution"
    assert preview["policy_verdict"] == verdict
    assert preview["requires_approval"] is (verdict == "needs-approval")


async def test_preview_follows_one_tenants_setting_and_not_the_others() -> None:
    """Tenant A sets the operation to always wait; tenant B keeps the default."""
    await _register_caution_op()
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            OperationPolicyOverride(
                tenant_id=_TENANT_A,
                op_id=_CAUTION_OP,
                requires_approval=True,
                set_by_sub="admin-a",
                **_DEMO,
            )
        )

    in_a = await _preview(_caller("web", _TENANT_A))
    in_b = await _preview(_caller("web", _TENANT_B))

    assert (in_a["policy_verdict"], in_a["requires_approval"]) == ("needs-approval", True)
    assert (in_b["policy_verdict"], in_b["requires_approval"]) == ("auto-execute", False)
    _assert_one_answer(in_a)
    _assert_one_answer(in_b)


async def test_preview_of_an_unknown_operation_has_no_approval_answer() -> None:
    await _register_caution_op()

    preview = await preview_dispatch(
        operator=_caller("token"),
        connector_id="demo-1.x",
        op_id="demo.lab.not_there",
        target=_FakeTarget(product="demo", version="1.x", name="demo-prod"),
        params={},
    )

    assert preview["status"] == "error"
    assert "requires_approval" not in preview
    assert "policy_verdict" not in preview


# ---------------------------------------------------------------------------
# The lists: the answer for the caller who reads them
# ---------------------------------------------------------------------------


async def _handler(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Typed handler the seeded rows point at; never run here."""
    return {}


async def _seed_listing() -> None:
    """One group with a ``caution`` and a ``safe`` typed operation on ``vault-1.x``."""
    group_id = uuid.uuid4()
    now = datetime.now(UTC)
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            OperationGroup(
                id=group_id,
                tenant_id=None,
                group_key="library",
                name="Library",
                when_to_use="Use for library.",
                review_status="enabled",
                **_VAULT,
            )
        )
        for op_id, level in (("vault.library.item.tag", "caution"), ("vault.library.list", "safe")):
            session.add(
                EndpointDescriptor(
                    id=uuid.uuid4(),
                    tenant_id=None,
                    op_id=op_id,
                    source_kind="typed",
                    method=None,
                    path=None,
                    handler_ref="tests.test_requires_approval_agrees_with_verdict._handler",
                    summary=f"{op_id}.",
                    description=None,
                    group_id=group_id,
                    tags=[],
                    parameter_schema={"type": "object"},
                    response_schema=None,
                    llm_instructions=None,
                    safety_level=level,
                    requires_approval=False,
                    is_enabled=True,
                    embedding=None,
                    custom_description=None,
                    custom_notes=None,
                    created_at=now,
                    updated_at=now,
                    **_VAULT,
                )
            )


async def _lines(operator: Operator) -> dict[str, bool]:
    answer = await list_operation_groups(operator, {"connector_id": "vault-1.x"})
    return {o["op_id"]: o["requires_approval"] for o in answer["groups"][0]["operations"]}


@pytest.mark.parametrize(
    ("kind", "caution_waits"),
    [("web", False), ("token", True), ("agent", True), ("service", True)],
)
async def test_group_lines_say_whether_the_callers_call_waits(
    kind: str, caution_waits: bool
) -> None:
    await _seed_listing()

    lines = await _lines(_caller(kind))

    assert lines == {"vault.library.item.tag": caution_waits, "vault.library.list": False}


@pytest.mark.parametrize(("kind", "waits"), [("web", False), ("token", True)])
async def test_the_exact_operation_says_whether_the_callers_call_waits(
    kind: str, waits: bool
) -> None:
    await _seed_listing()

    found = await search_operations(
        _caller(kind), {"connector_id": "vault-1.x", "op_id": "vault.library.item.tag"}
    )

    assert found["operation"]["safety_level"] == "caution"
    assert found["operation"]["requires_approval"] is waits


async def test_group_lines_follow_one_tenants_override_only() -> None:
    """Tenant A turns approval on for the safe read; tenant B's person still runs it."""
    await _seed_listing()
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            OperationPolicyOverride(
                tenant_id=_TENANT_A,
                op_id="vault.library.list",
                requires_approval=True,
                set_by_sub="admin-a",
                **_VAULT,
            )
        )

    in_a = await _lines(_caller("web", _TENANT_A))
    in_b = await _lines(_caller("web", _TENANT_B))

    assert in_a["vault.library.list"] is True
    assert in_b["vault.library.list"] is False


# ---------------------------------------------------------------------------
# The connector review: the setting and the answer for a token call
# ---------------------------------------------------------------------------


def _row(level: str, *, setting: bool = False) -> EndpointDescriptor:
    return EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        op_id="POST:/pbm/retrieve",
        source_kind="ingested",
        method="POST",
        path="/pbm/retrieve",
        summary=None,
        description=None,
        custom_description=None,
        tags=[],
        safety_level=level,
        requires_approval=setting,
        is_enabled=True,
        needs_reingest=False,
        **_VAULT,
    )


def test_review_of_a_caution_operation_says_a_token_call_waits() -> None:
    reviewed = _review_op(_row("caution"))
    assert reviewed.requires_approval is False
    assert reviewed.token_call_waits is True


def test_review_of_a_safe_operation_says_a_token_call_runs() -> None:
    reviewed = _review_op(_row("safe"))
    assert (reviewed.requires_approval, reviewed.token_call_waits) == (False, False)


def test_review_reads_the_tenants_override() -> None:
    row = _row("safe")
    policies = {OpKey.of(row): EffectivePolicy(safety_level="safe", requires_approval=True)}
    reviewed = _review_op(row, policies)
    assert (reviewed.requires_approval, reviewed.token_call_waits) == (True, True)
    assert reviewed.classified_requires_approval is False
