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
from meho_backplane.policy.routing import routing_mistakes, today_kinds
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
# The kinds of today's approve rule (no database)
# ---------------------------------------------------------------------------


def test_today_kinds_never_hold_readers() -> None:
    for level in ("safe", "caution", "dangerous", "destructive", None, "unknown"):
        assert "Readers" not in today_kinds(level, "demo.x")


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


def test_a_kind_that_may_approve_none_of_the_changes_is_a_mistake() -> None:
    mistakes = routing_mistakes(
        [{"match": {"category": "network"}, "approvers": ["Readers", "Admins"]}], DEFAULT_TAXONOMY
    )

    assert mistakes == [
        "`routing[0]` asks `Readers`, but `Readers` has no `approve` rule for these changes."
    ]


def test_a_change_nobody_may_approve_is_a_mistake() -> None:
    mistakes = routing_mistakes(
        [{"match": {"category": "network"}, "approvers": ["Operators"]}], DEFAULT_TAXONOMY
    )

    assert mistakes == [
        (
            "A dangerous change in category network can wait, but no role may approve it. "
            "It would wait until it expires."
        ),
        (
            "A destructive change in category network can wait, but no role may approve it. "
            "It would wait until it expires."
        ),
    ]


def test_an_entry_for_one_risk_level_is_checked_on_that_level_only() -> None:
    fine = routing_mistakes(
        [{"match": {"category": "network", "risk": "caution"}, "approvers": ["Operators"]}],
        DEFAULT_TAXONOMY,
    )
    wrong = routing_mistakes(
        [{"match": {"connector": "nsx-*", "risk": "destructive"}, "approvers": ["Readers"]}],
        DEFAULT_TAXONOMY,
    )

    assert fine == []
    assert wrong == [
        "`routing[0]` asks `Readers`, but `Readers` has no `approve` rule for these changes.",
        (
            "A destructive change matched by `routing[0]` can wait, but no role may approve it. "
            "It would wait until it expires."
        ),
    ]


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
        "routing": [{"match": {"risk": "safe"}, "approvers": ["Readers"]}],
    }

    mistakes = check_document(document, scope="tenant", install_document=None, ops=[])

    assert "`routing[0]` asks `Readers`" in mistakes[0]


def _floored_op(level: str = "caution") -> KnownOp:
    """``targets.register``: only Admins may approve it (the ``tenant_admin`` role floor)."""
    return KnownOp(
        coords=OpCoordinates("targets-registry-1.x", "targets", "targets.register"),
        safety_level=level,
        shows_secret=False,
        caller_address=False,
    )


def _check_with_floored_op(routing: list[dict[str, Any]], **kwargs: Any) -> list[str]:
    document = {"classifications": kwargs.pop("classifications", []), "routing": routing}
    mistakes = check_document(
        document, scope="install", install_document=None, ops=[_floored_op(**kwargs)]
    )
    return mistakes


def test_routing_an_admin_only_operation_to_other_kinds_is_a_mistake() -> None:
    mistakes = _check_with_floored_op([{"match": {"risk": "caution"}, "approvers": ["Operators"]}])

    assert mistakes == [
        (
            "`routing[0]` fits `targets.register` of connector `targets-registry-1.x`, but only "
            "MEHO-Admins may approve it and the entry does not ask them. It would wait until it "
            "expires."
        )
    ]


def test_routing_an_admin_only_operation_by_its_category_is_checked() -> None:
    classifications = [{"match": {"connector": "targets-*"}, "category": "identity"}]

    wrong = _check_with_floored_op(
        [{"match": {"category": "identity", "risk": "caution"}, "approvers": ["Operators"]}],
        classifications=classifications,
    )
    other_category = _check_with_floored_op(
        [{"match": {"category": "network", "risk": "caution"}, "approvers": ["Operators"]}],
        classifications=classifications,
    )

    assert len(wrong) == 1 and "`routing[0]` fits `targets.register`" in wrong[0]
    assert other_category == []


def test_an_entry_that_asks_admins_or_does_not_fit_the_operation_is_fine() -> None:
    with_admins = _check_with_floored_op(
        [{"match": {"connector": "targets-*"}, "approvers": ["Operators", "Admins"]}]
    )
    other_connector = _check_with_floored_op(
        [{"match": {"connector": "nsx-*", "risk": "caution"}, "approvers": ["Operators"]}]
    )
    lower_risk = _check_with_floored_op(
        [{"match": {"risk": "caution"}, "approvers": ["Operators"]}], level="dangerous"
    )

    assert with_admins == []
    assert other_connector == []
    assert lower_risk == []


def test_an_earlier_entry_that_always_fits_shadows_a_later_one() -> None:
    mistakes = _check_with_floored_op(
        [
            {"match": {"connector": "targets-*"}, "approvers": ["Admins"]},
            {"match": {"risk": "caution"}, "approvers": ["Operators"]},
        ]
    )

    assert mistakes == []


def test_an_earlier_entry_with_a_risk_level_shadows_a_later_one_at_that_level() -> None:
    mistakes = _check_with_floored_op(
        [
            {"match": {"connector": "targets-*", "risk": "caution"}, "approvers": ["Admins"]},
            {"match": {"risk": "caution"}, "approvers": ["Operators"]},
        ]
    )

    assert mistakes == []


def test_a_later_entry_is_checked_at_the_levels_an_earlier_one_does_not_fit() -> None:
    mistakes = _check_with_floored_op(
        [
            {"match": {"connector": "targets-*", "risk": "caution"}, "approvers": ["Admins"]},
            {"match": {"connector": "targets-*"}, "approvers": ["Operators"]},
        ]
    )

    assert mistakes
    assert all("`routing[1]`" in text and "`routing[0]`" not in text for text in mistakes)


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
