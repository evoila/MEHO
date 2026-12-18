# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``routing`` section of the policy file (``policy/routing.py``).

* The ``routing`` section of the policy file: parse, import checks, diff,
  export. MEHO stores it as data.
* A request that starts to wait stores no group kinds, and the audit rows
  name no routing rule. At the click, the one approve rule decides: stored
  group kinds of an older request are not checked.
* The shipped "separated duties" file is valid.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus, AuditLog, TenantPolicy
from meho_backplane.features import build_features_block
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    approve_request,
    create_pending_request,
)
from meho_backplane.policy.classification import DEFAULT_TAXONOMY, OpCoordinates
from meho_backplane.policy.document import (
    canonical_sha256,
    document_of,
    parse_policy_file,
)
from meho_backplane.policy.routing import routing_mistakes
from meho_backplane.policy.service import _routing_diff, build_plan, export_policy
from meho_backplane.policy.validate import KnownOp, check_document
from meho_backplane.settings import get_settings
from tests.test_api_v1_approvals_fresh_sign_in import (
    _client,  # noqa: F401 -- fixture: the REST test client and its signing key
    _fake_resume,  # noqa: F401 -- fixture: records the re-dispatch after approval
    _settings_env,  # noqa: F401 -- autouse fixture: pins the env these tests need
)
from tests.test_approval_group_rules import _OTHER, _PARAMS, _REQUESTER, _person

_NETWORK_ONLY_ADMINS: dict[str, Any] = {
    "classifications": [],
    "routing": [
        {"match": {"category": "network"}, "approvers": ["Admins"]},
    ],
}


async def _store_policy(document: dict[str, Any], tenant_id: uuid.UUID | None = None) -> None:
    async with get_sessionmaker()() as session:
        session.add(TenantPolicy(tenant_id=tenant_id, document=document, set_by_sub="fixture"))
        await session.commit()


async def _park(
    level: str,
    *,
    rights_change: bool = False,
    op_id: str = "demo.change",
) -> uuid.UUID:
    effect: dict[str, Any] = {"op_id": op_id, "safety_level": level, "registered_level": level}
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=_person(_REQUESTER),
            connector_id="demo-1.x",
            op_id=op_id,
            target=None,
            params=_PARAMS,
            params_hash=compute_params_hash(_PARAMS),
            proposed_effect=effect,
            preview_hash="preview-hash" if level == "destructive" else None,
            rights_change=rights_change,
        )
        await session.commit()
        return request.id


async def _load(request_id: uuid.UUID) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        return row


async def _approve(request_id: uuid.UUID, operator: Operator) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        request = await approve_request(session, request_id, operator=operator, params=_PARAMS)
        await session.commit()
        return request


# ---------------------------------------------------------------------------
# The file: parse, import checks, diff, export
# ---------------------------------------------------------------------------


def test_an_unknown_group_kind_and_a_repeated_match_are_mistakes() -> None:
    unknown = parse_policy_file(
        b"policy: v1\nrouting:\n  - match: {category: network}\n    approvers: [NetTeam]\n"
    )
    repeated = parse_policy_file(
        b"policy: v1\nrouting:\n"
        b"  - match: {category: network}\n    approvers: [Admins]\n"
        b"  - match: {category: network}\n    approvers: [Operators]\n"
    )
    empty_match = parse_policy_file(
        b"policy: v1\nrouting:\n  - match: {}\n    approvers: [Admins]\n"
    )

    assert unknown.model is None
    assert any("routing[0].approvers" in m and "does not exist" in m for m in unknown.mistakes)
    assert repeated.mistakes == [
        "`routing[1].match` repeats `routing[0]`; the first one always wins, so list each "
        "match once."
    ]
    assert any("routing[0].match" in m for m in empty_match.mistakes)


def test_routing_is_stored_in_its_order_and_the_order_counts() -> None:
    text = (
        b"policy: v1\nrouting:\n"
        b"  - match: {category: network}\n    approvers: [Admins]\n"
        b"  - match: {risk: dangerous}\n    approvers: [Operators]\n"
    )
    swapped = (
        b"policy: v1\nrouting:\n"
        b"  - match: {risk: dangerous}\n    approvers: [Operators]\n"
        b"  - match: {category: network}\n    approvers: [Admins]\n"
    )
    first, second = parse_policy_file(text).model, parse_policy_file(swapped).model
    assert first is not None and second is not None

    document = document_of(first)

    assert document["routing"][0] == {"match": {"category": "network"}, "approvers": ["Admins"]}
    assert canonical_sha256(document) != canonical_sha256(document_of(second))


def test_a_file_without_routing_keeps_its_stored_form() -> None:
    parsed = parse_policy_file(b"policy: v1\nclassifications: []\n")
    assert parsed.model is not None

    assert "routing" not in document_of(parsed.model)


@pytest.mark.parametrize(
    "entry",
    [
        {"match": {"category": "network"}, "approvers": ["Readers", "Admins"]},
        {"match": {"category": "network"}, "approvers": ["Operators"]},
        {"match": {"connector": "nsx-*", "risk": "destructive"}, "approvers": ["Readers"]},
        {"match": {"risk": "dangerous"}, "approvers": ["SA-Operators", "Approvers"]},
    ],
)
def test_who_an_entry_asks_is_not_checked(entry: dict[str, Any]) -> None:
    # The section decides nothing, so an entry that asks a kind the approve
    # rule never lets approve is stored as data, not refused.
    assert routing_mistakes([entry], DEFAULT_TAXONOMY) == []


def test_an_unknown_category_or_risk_level_is_a_mistake() -> None:
    mistakes = routing_mistakes(
        [
            {"match": {"category": "nope"}, "approvers": ["Admins"]},
            {"match": {"risk": "extreme"}, "approvers": ["Admins"]},
        ],
        DEFAULT_TAXONOMY,
    )

    assert mistakes[0].startswith("`routing[0].match.category` `nope` is not in the taxonomy")
    assert mistakes[1].startswith("`routing[1].match.risk` `extreme` is not a risk level")


def test_check_document_runs_the_routing_checks() -> None:
    document = {
        "classifications": [],
        "routing": [
            {"match": {"risk": "safe"}, "approvers": ["Readers"]},
            {"match": {"risk": "extreme"}, "approvers": ["Admins"]},
        ],
    }

    mistakes = check_document(document, scope="tenant", install_document=None, ops=[])

    assert len(mistakes) == 1
    assert mistakes[0].startswith("`routing[1].match.risk` `extreme` is not a risk level")


@pytest.mark.parametrize("scope", ["install", "tenant"])
def test_routing_an_admin_only_operation_to_other_kinds_is_not_a_mistake(scope: str) -> None:
    # ``targets.register`` has the ``tenant_admin`` role floor: only Admins
    # approve it, whatever the routing entry says.
    op = KnownOp(
        coords=OpCoordinates("targets-registry-1.x", "targets", "targets.register"),
        safety_level="caution",
        shows_secret=False,
        caller_address=False,
    )
    document = {
        "classifications": [],
        "routing": [{"match": {"risk": "caution"}, "approvers": ["Operators"]}],
    }

    mistakes = check_document(
        document,
        scope=scope,  # type: ignore[arg-type]
        install_document=None,
        ops=[op],
    )

    assert mistakes == []


def test_the_diff_names_added_changed_and_removed_routing_entries() -> None:
    before = [
        {"match": {"category": "network"}, "approvers": ["Admins"]},
        {"match": {"category": "storage"}, "approvers": ["Admins"]},
    ]
    after = [
        {"match": {"category": "network"}, "approvers": ["Operators", "Admins"]},
        {"match": {"category": "identity"}, "approvers": ["Admins"]},
    ]

    diff = _routing_diff(before, after)

    assert diff["added"] == [{"entry": after[1], "index": 1}]
    assert diff["changed"] == [{"before": before[0], "after": after[0], "index": 0, "was": 0}]
    assert diff["removed"] == [{"entry": before[1], "index": 1}]
    assert _routing_diff(before, before) == {"added": [], "changed": [], "removed": []}


@pytest.mark.asyncio
async def test_export_writes_the_routing_back() -> None:
    await _store_policy(_NETWORK_ONLY_ADMINS)

    async with get_sessionmaker()() as session:
        text = await export_policy(session, scope="install", tenant_id=None)

    parsed = parse_policy_file(text.encode())
    assert parsed.model is not None
    assert document_of(parsed.model)["routing"] == _NETWORK_ONLY_ADMINS["routing"]


_CATEGORY_AND_RISK_FILE = (
    "policy: v1\n"
    "routing:\n"
    "  - {match: {category: network}, approvers: [Operators, Admins]}\n"
    "  - {match: {risk: caution}, approvers: [Admins]}\n"
)


async def _import_warnings() -> list[str]:
    async with get_sessionmaker()() as session:
        plan = await build_plan(
            session, scope="install", tenant_id=None, content=_CATEGORY_AND_RISK_FILE.encode()
        )
    assert plan.mistakes == []
    return plan.warnings


@pytest.mark.asyncio
async def test_a_category_entry_gives_no_warning() -> None:
    assert await _import_warnings() == []
    assert "policy" not in build_features_block(get_settings())


# ---------------------------------------------------------------------------
# The shipped "separated duties" file
# ---------------------------------------------------------------------------

_SEPARATED_DUTIES = (
    Path(__file__).resolve().parents[2] / "deploy" / "policy-profiles" / "separated-duties.yaml"
)


def _separated_duties() -> bytes:
    return _SEPARATED_DUTIES.read_bytes()


@pytest.mark.parametrize("scope", ["install", "tenant"])
def test_separated_duties_passes_the_import_checks(scope: str) -> None:
    parsed = parse_policy_file(_separated_duties())
    assert parsed.mistakes == []
    assert parsed.model is not None

    mistakes = check_document(
        document_of(parsed.model),
        scope=scope,  # type: ignore[arg-type]
        install_document=None,
        ops=[],
    )

    assert mistakes == []


# ---------------------------------------------------------------------------
# Park: what the request stores
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_nothing_is_stored() -> None:
    await _store_policy(_NETWORK_ONLY_ADMINS)

    row = await _load(await _park("caution"))

    assert row.approver_roles is None
    assert row.approver_rule is None


async def _audit_rows(path: str) -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        return list(
            (
                await session.scalars(
                    select(AuditLog).where(AuditLog.method == "APPROVAL", AuditLog.path == path)
                )
            ).all()
        )


@pytest.mark.asyncio
async def test_the_audit_rows_name_no_routing_rule() -> None:
    await _store_policy(_NETWORK_ONLY_ADMINS)
    request_id = await _park("caution")

    await _approve(request_id, _person(_OTHER))

    for path in ("approval.request", "approval.decision"):
        (row,) = await _audit_rows(path)
        assert "approver_rule" not in row.payload
        assert "approver_roles" not in row.payload


# ---------------------------------------------------------------------------
# The click
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_an_operator_approves_a_caution_change_as_today() -> None:
    request_id = await _park("caution")

    approved = await _approve(request_id, _person(_OTHER))

    assert approved.status == ApprovalRequestStatus.APPROVED.value


@pytest.mark.asyncio
async def test_an_old_request_without_stored_kinds_keeps_todays_rule() -> None:
    await _store_policy(_NETWORK_ONLY_ADMINS)
    request_id = await _park("caution")

    approved = await _approve(request_id, _person(_OTHER))

    assert approved.status == ApprovalRequestStatus.APPROVED.value


@pytest.mark.asyncio
async def test_stored_kinds_of_an_older_request_are_not_checked() -> None:
    """An older release stored the group kinds on a request. The click does not read them."""
    await _store_policy(_NETWORK_ONLY_ADMINS)
    request_id = await _park("caution")
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        row.approver_roles = ["Admins"]
        row.approver_rule = "install:routing[0]"
        await session.commit()

    approved = await _approve(request_id, _person(_OTHER))

    assert approved.status == ApprovalRequestStatus.APPROVED.value
