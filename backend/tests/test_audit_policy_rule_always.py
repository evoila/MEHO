# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The audit row names the rule of the policy model that decided the call.

Whole-path runs: a person in the web console (``POST /ui/operations/call``),
and a person's or an agent's token over ``POST /api/v1/operations/call``.
Each call goes through the real gate, and the test reads the audit row:

``policy_rule`` is the rule of the model (``model:<rule>``), with no switch
(release 0.50). The stamp helpers keep their own small tests here.

Fixture values are made up.
"""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import replace
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, PermissionVerdict
from meho_backplane.main import app as main_app
from meho_backplane.op_classes import declare_op_classes
from meho_backplane.operations._audit import (
    policy_rule_columns,
    policy_rule_payload,
    policy_rule_var,
)
from meho_backplane.policy.evaluate import (
    Asked,
    Asker,
    Decision,
    Lookups,
    RuleRef,
    Verdict,
    evaluate,
)
from meho_backplane.policy.stamp import RuleStamp, deciding_rule, row_rule
from tests._agent_grants import give_read_everything
from tests._oidc_jwt_helpers import make_rsa_keypair, mint_token, public_jwks
from tests._oidc_jwt_helpers import mock_discovery_and_jwks as mock_jwks
from tests.test_ui_operations import (
    _TENANT_A,
    _bff_env,
    _client_with_role_and_csrf,
    _csrf_headers,
    _register_recording_gh_connector,
    _seed_destructive_op,
    _seed_gh_target,
    _seed_ingested_op,
    _seed_tenant,
    _wait_for_the_answer,
)

__all__ = ["_bff_env", "_wait_for_the_answer"]

_CONNECTOR = "gh-rest-3"
_TARGET = "gh-prod"
_CAUTION_OP = "POST:/repos/{owner}/{repo}/labels"
_CREDENTIAL_OP = "GET:/repos/{owner}/{repo}/deploy-token"
_DESTRUCTIVE_OP = "DELETE:/repos/{owner}/{repo}"
_PARAMS = {"owner": "example-org", "repo": "example-repo", "body": {}}
_EVALUATE = "meho_backplane.policy.shadow.evaluate_call"


def _seed(op_id: str = _CAUTION_OP, *, method: str = "POST", safety_level: str = "caution") -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_ingested_op(
        tenant_id=None,
        op_id=op_id,
        method=method,
        path=op_id.split(":", 1)[1],
        safety_level=safety_level,
    )
    _seed_gh_target(tenant_id=_TENANT_A)


def _rows() -> list[AuditLog]:
    async def _read() -> list[AuditLog]:
        async with get_sessionmaker()() as session:
            query = select(AuditLog).where(AuditLog.policy_decision.is_not(None))
            return list((await session.execute(query)).scalars().all())

    return asyncio.run(_read())


def _one_row() -> AuditLog:
    rows = _rows()
    assert len(rows) == 1, [(row.path, row.policy_rule) for row in rows]
    return rows[0]


def _request() -> ApprovalRequest:
    async def _read() -> list[ApprovalRequest]:
        async with get_sessionmaker()() as session:
            return list((await session.execute(select(ApprovalRequest))).scalars().all())

    requests = asyncio.run(_read())
    assert len(requests) == 1
    return requests[0]


@pytest.fixture
def token_caller() -> Any:
    """Call an operation over REST with a signed token, as a real caller does."""
    key = make_rsa_keypair("kid-policy-rule-always")
    client = TestClient(main_app)

    def _call(op_id: str, *, kind: str | None = None) -> dict[str, Any]:
        claims = {"client_id": "example-agent-client"} if kind == "agent" else None
        token = mint_token(
            key,
            sub="example-agent" if kind == "agent" else "example-person",
            tenant_id=str(_TENANT_A),
            tenant_role=TenantRole.OPERATOR.value,
            principal_kind=kind,
            extra_claims=claims,
        )
        clear_jwks_cache()  # the console run of the same test signs with another key
        with respx.mock(assert_all_called=False) as mock:
            mock_jwks(mock, public_jwks(key))
            response = client.post(
                "/api/v1/operations/call",
                json={
                    "connector_id": _CONNECTOR,
                    "op_id": op_id,
                    "target": _TARGET,
                    "params": _PARAMS,
                },
                headers={"Authorization": f"Bearer {token}"},
            )
        assert response.status_code == 200, response.text
        result: dict[str, Any] = response.json()
        return result

    return _call


def _console_run(op_id: str, *, preview: bool = False, body: bool = True) -> str:
    """Run *op_id* from the web console as an Operator; return the run status."""
    clear_jwks_cache()  # a token call of the same test signs with another key
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub="example-console-person", role=TenantRole.OPERATOR
    )
    form = {
        "connector_id": _CONNECTOR,
        "op_id": op_id,
        "target": _TARGET,
        "params": json.dumps(_PARAMS if body else {"owner": "example-org", "repo": "gone"}),
    }
    with mock:
        if preview:
            answer = client.post("/ui/operations/preview", headers=_csrf_headers(csrf), data=form)
            found = re.search(r'name="preview_hash" value="([0-9a-f]{64})"', answer.text)
            assert found is not None, answer.text
            form["preview_hash"] = found.group(1)
        response = client.post("/ui/operations/call", headers=_csrf_headers(csrf), data=form)
    assert response.status_code == 200, response.text
    status = re.search(r'data-run-status="([a-z_]+)"', response.text)
    assert status is not None, response.text
    return status.group(1)


# ------------------------------------------------------------ the rule decided


def test_a_person_in_the_web_console_runs_caution() -> None:
    _seed()

    assert _console_run(_CAUTION_OP) == "ok"

    row = _one_row()
    assert row.policy_decision == "auto-execute"
    assert row.policy_rule == "model:person_runs_caution"
    assert "policy_rule_shadow" not in row.payload


def test_a_persons_token_caution_call_waits_for_a_person(token_caller: Any) -> None:
    _seed()

    assert token_caller(_CAUTION_OP)["status"] == "awaiting_approval"

    row = _one_row()
    assert (row.path, row.policy_decision) == ("approval.request", "needs-approval")
    assert row.policy_rule == "model:waits_for_person"
    assert "policy_rule_shadow" not in row.payload
    stored = _request().policy_rule
    assert stored is not None
    assert (stored["source"], stored["rule_id"], stored["decided"]) == (
        "model",
        "waits_for_person",
        True,
    )


def test_a_destructive_call_waits() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register_recording_gh_connector()
    _seed_destructive_op()
    _seed_gh_target(tenant_id=_TENANT_A)

    assert _console_run(_DESTRUCTIVE_OP, preview=True, body=False) == "awaiting_approval"

    row = _one_row()
    assert (row.path, row.policy_decision) == ("approval.request", "needs-approval")
    assert row.policy_rule == "model:destructive_waits"


def test_an_agents_credential_read_waits(token_caller: Any) -> None:
    declare_op_classes(credential_read=[_CREDENTIAL_OP])
    _seed(_CREDENTIAL_OP, method="GET", safety_level="safe")
    asyncio.run(give_read_everything(_TENANT_A, "example-agent"))
    # A safe read: only the credential floor makes it wait.
    assert token_caller(_CREDENTIAL_OP, kind="agent")["status"] == "awaiting_approval"

    row = _one_row()
    assert (row.path, row.policy_decision) == ("approval.request", "needs-approval")
    assert row.policy_rule == "model:waits_for_person"


# ------------------------------------------------------------ the gate decided


def _other_answer(**_kwargs: Any) -> Decision:
    rule = RuleRef(source="default", rule_id="person.token.caution", text="made up for the test")
    return Decision(verdict=Verdict.RUN, rule=rule)


def _wait_answer(**_kwargs: Any) -> Decision:
    rule = RuleRef(source="default", rule_id="person.web.caution", text="made up for the test")
    return Decision(verdict=Verdict.WAIT, rule=rule)


# ------------------------------------------------------------- the stamp alone


def _kept(verdict: str) -> RuleStamp:
    return RuleStamp(source="floor", rule_id="destructive_waits", text="t", verdict=verdict)


def test_deciding_rule_keeps_the_evaluators_rule_when_it_agrees() -> None:
    rule = deciding_rule(_kept("wait"), "wait")
    assert (rule.label(), rule.shadow) == ("floor:destructive_waits", None)


@pytest.mark.parametrize("kept", [_kept("run"), None])
def test_deciding_rule_names_the_gate_otherwise(kept: RuleStamp | None) -> None:
    rule = deciding_rule(kept, "deny")
    assert (rule.label(), rule.shadow) == ("gate:deny", kept)


def test_the_floor_order_names_a_tie_by_the_later_floor() -> None:
    roles = frozenset({TenantRole.OPERATOR.value})
    asker = Asker(kind="agent", sub="example-agent", tenant_id=_TENANT_A, roles=roles)
    asked = Asked(
        connector_id=_CONNECTOR,
        op_id=_CREDENTIAL_OP,
        risk="caution",
        op_class=frozenset({"credential_waits"}),
    )
    # The agent has a grant, so the floors decide and not the missing grant.
    decision = evaluate(asker, asked, Lookups(agent_grant=(Verdict.RUN, "row")))
    assert (decision.verdict, decision.rule.rule_id) == (Verdict.WAIT, "token_runs_only_safe")


# ------------------------------------- a check after the gate refuses the call

_RUN_RULE = RuleStamp(source="default", rule_id="agent.safe", text="t", verdict="run")
_WAIT_RULE = RuleStamp(source="floor", rule_id="destructive_waits", text="t", verdict="wait")


def _refused_row(stamp: RuleStamp | None, result_status: str = "denied") -> tuple[Any, ...]:
    """The rule columns and payload key that ``write_audit_row`` writes for *stamp*."""
    token = policy_rule_var.set(stamp)
    try:
        columns = policy_rule_columns(result_status)
        return columns["policy_rule"], policy_rule_payload(result_status).get("policy_rule_shadow")
    finally:
        policy_rule_var.reset(token)


@pytest.mark.parametrize(
    ("kept", "verdict_shadow"),
    [
        (_RUN_RULE, "default:agent.safe (shadow)"),
        (_WAIT_RULE, "floor:destructive_waits (shadow)"),
        (None, None),
    ],
    ids=["evaluator-agrees", "evaluator-disagrees", "shadow-failed"],
)
def test_a_refused_call_whose_gate_said_run_names_gate_deny(
    kept: RuleStamp | None, verdict_shadow: str | None
) -> None:
    """The announce rule, a refused generic operation, a blocked step login and
    a refused step of a multi-step operation all write a ``denied`` row through
    ``write_audit_row`` while the gate's ``run`` rule is bound."""
    stamp = row_rule(kept, PermissionVerdict.AUTO_EXECUTE)

    assert stamp is not None
    assert _refused_row(stamp) == ("gate:deny", verdict_shadow)
    # A row that is not a refusal keeps the rule the gate decided.
    assert _refused_row(stamp, "ok") == (stamp.label(), stamp.shadow and stamp.shadow.label())


@pytest.mark.parametrize(
    "stamp",
    [
        _RUN_RULE,  # the rule did not decide
        replace(_WAIT_RULE, decided=True),  # a wait rule decided
        deciding_rule(_RUN_RULE, "deny"),  # the gate refused
        None,
    ],
    ids=["not-decided", "wait-decided", "gate-deny", "no-rule"],
)
def test_a_refused_row_keeps_every_other_rule(stamp: RuleStamp | None) -> None:
    expected = (stamp.label(), stamp.shadow and stamp.shadow.label()) if stamp else (None, None)
    assert _refused_row(stamp) == expected
