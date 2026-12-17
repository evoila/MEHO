# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The policy file parts the new model reads: ``approvals``, ``limits``, ``agents``.

* ``approvals``: the parser, the checks (never lower than the default, a
  tenant never looser than the install, a known op id or a named action),
  the diff, the export, and the two readers.
* ``limits`` and ``agents`` are accepted on every install.
* No code in ``src/`` calls the new model in a decision yet.
"""

from __future__ import annotations

import ast
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from meho_backplane.api.v1.kb import _KB_OP_IDS
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import TenantPolicy
from meho_backplane.policy.approvals_part import (
    OperationRule,
    Stricter,
    approvals_diff,
    operation_rule_for,
    stricter_approvals,
)
from meho_backplane.policy.classification import OpCoordinates
from meho_backplane.policy.document import canonical_sha256, document_of, parse_policy_file
from meho_backplane.policy.named_actions import NAMED_ACTIONS
from meho_backplane.policy.service import (
    POLICY_TOO_LARGE_TO_EXPORT,
    PolicyExportError,
    apply_policy,
    build_plan,
    export_policy,
)
from meho_backplane.policy.validate import KnownOp, check_document
from meho_backplane.settings import get_settings

_SRC = Path(__file__).resolve().parents[2] / "src" / "meho_backplane"

_KNOWN = [
    KnownOp(
        coords=OpCoordinates("vmware-rest-9.0", "vm", "vm.power.off"),
        safety_level="dangerous",
        shows_secret=False,
        caller_address=False,
    )
]


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _document(text: str) -> dict[str, Any]:
    parsed = parse_policy_file(f"policy: v1\n{text}".encode())
    assert parsed.model is not None, parsed.mistakes
    return document_of(parsed.model)


def _install_mistakes(text: str) -> list[str]:
    document = _document(text)
    return check_document(document, scope="install", install_document=document, ops=_KNOWN)


def _tenant_mistakes(text: str, install: str) -> list[str]:
    return check_document(
        _document(text), scope="tenant", install_document=_document(install), ops=_KNOWN
    )


# ---------------------------------------------------------------------------
# The parser and the checks
# ---------------------------------------------------------------------------


def test_a_valid_part_is_stored_with_only_the_keys_set() -> None:
    document = _document(
        "approvals:\n  levels: {dangerous: Admin}\n"
        "  operations:\n    - {op_id: kb.create, approver: Admin, preview: true}\n"
        "    - {op_id: vm.power.off, approver: Operator}\n"
    )
    assert document["approvals"] == {
        "levels": {"dangerous": "Admin"},
        "operations": [
            {"op_id": "kb.create", "approver": "Admin", "preview": True},
            {"op_id": "vm.power.off", "approver": "Operator", "preview": False},
        ],
    }
    assert check_document(document, scope="install", install_document=document, ops=_KNOWN) == []


def test_an_entry_can_name_a_registered_op_id_of_201_characters() -> None:
    long_id = "vm." + "a" * 198
    known = [
        KnownOp(
            coords=OpCoordinates("vmware-rest-9.0", "vm", long_id),
            safety_level="dangerous",
            shows_secret=False,
            caller_address=False,
        )
    ]
    entry = f"    - {{op_id: {long_id}, approver: Admin}}\n"
    document = _document(f"approvals:\n  operations:\n{entry}")
    assert check_document(document, scope="install", install_document=document, ops=known) == []


def test_the_order_of_the_operations_does_not_count() -> None:
    one = "    - {op_id: kb.create, approver: Admin}\n"
    two = "    - {op_id: kb.delete, approver: Admin}\n"
    first = _document(f"approvals:\n  operations:\n{one}{two}")
    second = _document(f"approvals:\n  operations:\n{two}{one}")
    assert canonical_sha256(first) == canonical_sha256(second)


@pytest.mark.parametrize(
    ("text", "mistake"),
    [
        (
            "approvals:\n  levels: {dangerous: Reader}\n",
            "`approvals.levels.dangerous` is Reader, lower than the default (Operator). An "
            "entry can only raise the role that approves.",
        ),
        (
            "approvals:\n  levels: {destructive: Operator}\n",
            "`approvals.levels.destructive` is Operator, lower than the default (Admin). An "
            "entry can only raise the role that approves.",
        ),
        (
            "approvals:\n  levels: {risky: Admin}\n",
            "`approvals.levels.risky` is not a risk level; use safe, caution, dangerous or "
            "destructive.",
        ),
        (
            "approvals:\n  levels: {caution: Owner}\n",
            "`approvals.levels.caution` `Owner` is not a role; use Operator, Admin, "
            "Platform Admin.",
        ),
        (
            "approvals:\n  operations:\n    - {op_id: kb.create, approver: Reader}\n",
            "`approvals.operations[0].approver` `Reader` is not a role that approves; use "
            "Operator, Admin, Platform Admin.",
        ),
        (
            "approvals:\n  operations:\n    - {op_id: kb.export, approver: Admin}\n",
            "`approvals.operations[0].op_id` `kb.export` is not a registered operation and "
            "not one of MEHO's own named actions (kb.create, kb.delete, kb.ingest, kb.import).",
        ),
        (
            "approvals:\n  operations:\n    - {op_id: kb.create, approver: Admin}\n"
            "    - {op_id: kb.create, approver: Platform Admin}\n",
            "`approvals.operations[1].op_id` repeats `approvals.operations[0]`; list each "
            "operation once.",
        ),
    ],
)
def test_a_wrong_entry_is_one_sentence_with_its_place(text: str, mistake: str) -> None:
    assert _install_mistakes(text) == [mistake]


def test_an_unknown_key_is_refused_by_the_parser() -> None:
    parsed = parse_policy_file(b"policy: v1\napprovals: {approvers: [Admins]}\n")
    assert parsed.mistakes == ["`approvals.approvers` is not a known key."]


_INSTALL = (
    "approvals:\n  levels: {caution: Admin}\n"
    "  operations:\n    - {op_id: kb.create, approver: Admin, preview: true}\n"
)


@pytest.mark.parametrize(
    ("text", "mistake"),
    [
        (
            "approvals:\n  levels: {caution: Operator}\n",
            "`approvals.levels.caution` is Operator, lower than the install's policy (Admin). "
            "A tenant's file can only be stricter.",
        ),
        (
            "approvals:\n  operations:\n    - {op_id: kb.create, approver: Operator, "
            "preview: true}\n",
            "`approvals.operations[0].approver` is Operator, lower than the install's policy "
            "(Admin) for `kb.create`. A tenant's file can only be stricter.",
        ),
        (
            "approvals:\n  operations:\n    - {op_id: kb.create, approver: Admin}\n",
            "`approvals.operations[0].preview` is false, but the install's policy needs a "
            "preview for `kb.create`. A tenant's file can only be stricter.",
        ),
    ],
)
def test_a_tenant_entry_looser_than_the_install_is_refused(text: str, mistake: str) -> None:
    assert _tenant_mistakes(text, _INSTALL) == [mistake]


def test_a_tenant_entry_as_strict_or_stricter_is_accepted() -> None:
    text = (
        "approvals:\n  levels: {caution: Platform Admin, dangerous: Admin}\n"
        "  operations:\n    - {op_id: kb.create, approver: Platform Admin, preview: true}\n"
        "    - {op_id: kb.delete, approver: Admin}\n"
    )
    assert _tenant_mistakes(text, _INSTALL) == []


def test_the_named_actions_are_the_knowledge_writes() -> None:
    assert set(NAMED_ACTIONS) <= set(_KB_OP_IDS.values())
    assert NAMED_ACTIONS == ("kb.create", "kb.delete", "kb.ingest", "kb.import")


# ---------------------------------------------------------------------------
# The readers
# ---------------------------------------------------------------------------


def test_operation_rule_for_reads_a_named_action() -> None:
    install = _document(_INSTALL)
    assert operation_rule_for("kb.create", install, None) == OperationRule(
        "kb.create", "Admin", True
    )
    assert operation_rule_for("kb.delete", install, None) is None


def test_the_readers_take_the_stricter_of_install_and_tenant() -> None:
    install = _document(_INSTALL)
    tenant = _document(
        "approvals:\n  levels: {caution: Platform Admin, dangerous: Admin}\n"
        "  operations:\n    - {op_id: kb.create, approver: Platform Admin}\n"
    )
    assert stricter_approvals(install, tenant) == Stricter(
        levels={"caution": "Platform Admin", "dangerous": "Admin"}
    )
    assert operation_rule_for("kb.create", install, tenant) == OperationRule(
        "kb.create", "Platform Admin", True
    )


def test_a_stored_part_that_is_not_readable_counts_as_the_strictest_part() -> None:
    broken = {"approvals": {"levels": "Admin"}}
    assert stricter_approvals(broken, None) == Stricter(not_readable="the install")
    rule = operation_rule_for("kb.create", broken, None)
    assert rule is not None
    assert (rule.approver, rule.not_readable) == ("Platform Admin", "the install")


def test_the_diff_names_each_entry() -> None:
    before = _document("approvals:\n  levels: {caution: Admin}\n")
    after = _document(
        "approvals:\n  levels: {caution: Platform Admin}\n"
        "  operations:\n    - {op_id: kb.create, approver: Admin}\n"
    )
    assert approvals_diff(before, after) == {
        "approvals": {
            "added": [
                {
                    "key": "operations.kb.create",
                    "value": {"op_id": "kb.create", "approver": "Admin", "preview": False},
                }
            ],
            "changed": [{"key": "levels.caution", "before": "Admin", "after": "Platform Admin"}],
            "removed": [],
        }
    }
    assert approvals_diff({}, {"classifications": []}) == {}


# ---------------------------------------------------------------------------
# The import and the export
# ---------------------------------------------------------------------------


_INSTALL_FILE = (
    "policy: v1\nclassifications: []\n"
    "limits:\n  personal_agent: caution\n  service_agent: dangerous\n" + _INSTALL
)


@pytest.mark.asyncio
async def test_limits_and_approvals_are_imported_and_exported() -> None:
    content = _INSTALL_FILE.encode()
    async with get_sessionmaker()() as session, session.begin():
        plan = await build_plan(session, scope="install", tenant_id=None, content=content)
        assert plan.mistakes == []
        assert plan.diff is not None
        assert [item["key"] for item in plan.diff["approvals"]["added"]] == [
            "levels.caution",
            "operations.kb.create",
        ]
        answer = await apply_policy(
            session,
            scope="install",
            tenant_id=None,
            content=content,
            expected_sha256=plan.file_sha256,
            based_on=plan.based_on,
            imported_by="platform-admin",
            approved_by="platform-admin",
        )
    assert answer["summary"]["approvals_added"] == 2
    assert answer["summary"]["limits_added"] == 2
    async with get_sessionmaker()() as session:
        text = await export_policy(session, scope="install", tenant_id=None)
        again = await build_plan(session, scope="install", tenant_id=None, content=text.encode())
    assert "limits:\n  personal_agent: caution\n  service_agent: dangerous\n" in text
    assert "approvals:\n" in text
    assert again.mistakes == []
    assert again.no_change is True


@pytest.mark.asyncio
async def test_an_approvals_part_with_only_empty_entries_imports_again_with_no_change() -> None:
    content = b"policy: v1\nclassifications: []\napprovals: {operations: []}\n"
    async with get_sessionmaker()() as session, session.begin():
        plan = await build_plan(session, scope="install", tenant_id=None, content=content)
        assert plan.mistakes == []
        await apply_policy(
            session,
            scope="install",
            tenant_id=None,
            content=content,
            expected_sha256=plan.file_sha256,
            based_on=plan.based_on,
            imported_by="platform-admin",
            approved_by="platform-admin",
        )
    async with get_sessionmaker()() as session:
        text = await export_policy(session, scope="install", tenant_id=None)
        again = await build_plan(session, scope="install", tenant_id=None, content=text.encode())
    assert again.mistakes == []
    assert again.no_change is True


@pytest.mark.asyncio
async def test_a_tenant_file_with_agents_is_accepted_and_exported() -> None:
    tenant_id = uuid.uuid4()
    rule = "  - {name: ops-robots, caller: service_agent, roles: [Admin], up_to: dangerous}\n"
    content = f"policy: v1\nclassifications: []\nagents:\n{rule}".encode()
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            TenantPolicy(
                tenant_id=None,
                document=_document("limits: {service_agent: dangerous}\n"),
                set_by_sub="platform-admin",
                set_at=datetime.now(UTC),
            )
        )
    async with get_sessionmaker()() as session:
        plan = await build_plan(session, scope="tenant", tenant_id=tenant_id, content=content)
    assert plan.mistakes == []
    assert plan.document is not None
    assert plan.diff is not None
    assert [item["entry"]["name"] for item in plan.diff["agents"]["added"]] == ["ops-robots"]
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            TenantPolicy(
                tenant_id=tenant_id,
                document=plan.document,
                set_by_sub="tenant-admin",
                set_at=datetime.now(UTC),
            )
        )
    async with get_sessionmaker()() as session:
        text = await export_policy(session, scope="tenant", tenant_id=tenant_id)
    assert "caller: service_agent" in text
    assert "up_to: dangerous" in text


@pytest.mark.asyncio
async def test_an_export_too_large_to_import_is_refused() -> None:
    tenant_id = uuid.uuid4()
    rules = [
        {
            "name": f"robots-{index}",
            "caller": "service_agent",
            "roles": ["Admin"],
            "up_to": "caution",
            "connectors": [f"c{index:03d}-{name:03d}".ljust(40, "x") for name in range(200)],
        }
        for index in range(200)
    ]
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            TenantPolicy(
                tenant_id=tenant_id,
                document={"classifications": [], "agents": rules},
                set_by_sub="tenant-admin",
                set_at=datetime.now(UTC),
            )
        )
    async with get_sessionmaker()() as session:
        with pytest.raises(PolicyExportError) as error:
            await export_policy(session, scope="tenant", tenant_id=tenant_id)
    assert str(error.value) == POLICY_TOO_LARGE_TO_EXPORT
    assert "risk-level" not in str(error.value)


# ---------------------------------------------------------------------------
# Nothing decides with the new model yet
# ---------------------------------------------------------------------------

_NEW_MODEL = {
    "meho_backplane.policy.level",
    "meho_backplane.policy.model",
    "meho_backplane.policy.approve_rule",
}


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
        elif isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
    return found


def test_only_the_decision_of_a_call_imports_the_new_model() -> None:
    """The model decides through ``decide_call`` and ``call_level``, and nowhere else.

    The one approve rule (``approve_rule``) decides who may approve, in the
    approve of a request, of a run approval and in the explain rule,
    and in the check of the person who approved, when the run goes on after an
    approval. The list of who may decide a request (``approval_deciders``),
    which explain and the web console show, asks it too. So does grant
    create (``service_grants``): the maker of a standing grant must be a
    person who may approve the calls it covers. The values of the person
    who decides (``deciding_person``) name the relation type of the rule;
    they decide nothing. The policy page of
    the web console shows the cells of the model (``cells_of``); it decides
    no call.
    """
    users = sorted(
        str(path.relative_to(_SRC))
        for path in _SRC.rglob("*.py")
        if path.stem not in {"level", "model", "approve_rule"} or path.parent.name != "policy"
        if _imports(path) & _NEW_MODEL
    )
    assert users == [
        "operations/approval_deciders.py",
        "operations/approval_queue.py",
        "operations/approved_run_rights.py",
        "operations/call_level.py",
        "operations/decide_call.py",
        "operations/deciding_person.py",
        "operations/run_approvals.py",
        "operations/service_grants.py",
        "ui/routes/policy/page.py",
    ]
