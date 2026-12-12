# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A role check reads the role of a caller through the one helper (#8050).

A platform admin counts as the highest role in every tenant, whatever their
role group there is. The one place of this rule is
:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`. This
guard reads the source of every module of ``backend/src`` and fails when
code reads the raw role group instead: ``x.tenant_role`` or
``getattr(x, "tenant_role")``. Such a read decides when it stands in a
compare (``x.tenant_role is TenantRole.READ_ONLY``), when it is an argument
of a role function (``role_at_least(x.tenant_role, floor)``), or when it
builds a role set or a role field of another object.

The reads that stay are in :data:`ALLOWED`, function by function, each with
its expressions and its reason. An entry is for those expressions only:
another read in the same function fails the guard. Each expression is
allowed at one place; to allow the same expression at two places of one
function, the entry names it twice. The list only gets shorter: an
expression that is not in the code any more fails the guard, and so does a
module that is not there any more.

**Your change fails this guard?** Read ``operator.effective_tenant_role``.
An entry is only for a read that shows or records the group and decides
nothing, or for a read that planning decided to keep.

The scanner itself is in ``tests/_tenant_role_reads.py``.
"""

from __future__ import annotations

import ast
from collections import Counter
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Final

import pytest

import meho_backplane
from tests._tenant_role_reads import FIELD, RoleRead, role_reads

SOURCE_ROOT: Final[Path] = Path(meho_backplane.__file__).resolve().parent

#: The one place that may read the role group to decide: the helper itself.
HELPER: Final[tuple[str, str]] = ("auth/operator.py", "Operator.effective_tenant_role")
_HELPER_NAME: Final = HELPER[1].rpartition(".")[2]


@dataclass(frozen=True)
class Stays:
    """The reads of the role group that stay in one function, and why they stay."""

    module: str
    function: str
    #: The expressions that stay, as ``RoleRead.code`` gives them: one for each place.
    expressions: tuple[str, ...]
    reason: str


_REST_ROUTES: Final = "It stays until the fifth pull request of the Task moves the REST routes."
_CONSOLE_PAGES: Final = (
    "It stays until the sixth pull request of the Task moves the web console pages."
)
_OWN_REQUEST: Final = (
    "Planning decided: a person's own request follows the approve rule for "
    "one's own request; it reads the group on purpose."
)
_BINDING: Final = "A binding belongs to the group; it reads the group on purpose."
_AGENT_RUN: Final = "Planning decides this case: the role of an agent run."
_STORED_ROLE: Final = "Planning decides this case: a stored role."
_NOT_CALLED: Final = "No MEHO code calls it."
_OLD_EVALUATOR: Final = (
    "It reads the asker of the old policy evaluator, which only "
    "policy/shadow.py builds. " + _NOT_CALLED
)
_REFUSAL_TEXT: Final = (
    "It only shows the group: the text of a refusal names it. It decides nothing."
)
_REFUSAL_FIELD: Final = (
    "It only records the group: a field of the refusal that is raised. It decides nothing."
)
_LOG_LINE: Final = "It only records the group: a field of a log line. It decides nothing."

_ADMIN: Final = "operator.tenant_role == TenantRole.TENANT_ADMIN"
_IS_ADMIN: Final = "operator.tenant_role is TenantRole.TENANT_ADMIN"
_NOT_ADMIN: Final = "operator.tenant_role != TenantRole.TENANT_ADMIN"
_AT_LEAST_OPERATOR: Final = "operator.tenant_role in (TenantRole.OPERATOR, TenantRole.TENANT_ADMIN)"
_BELOW_OPERATOR: Final = (
    "operator.tenant_role not in (TenantRole.OPERATOR, TenantRole.TENANT_ADMIN)"
)
_ROLE_TEXT: Final = "operator.tenant_role.value"
_ROLE_FIELD: Final = "role=" + _ROLE_TEXT
_ACTUAL_ROLE_FIELD: Final = "actual_role=" + _ROLE_TEXT
_TENANT_ROLE_FIELD: Final = "tenant_role=" + _ROLE_TEXT

#: The reads of the REST routes: module, function, expressions.
_REST_ROUTE_READS: Final[dict[str, dict[str, tuple[str, ...]]]] = {
    "api/v1/approvals.py": {
        "rerun_approval_request": ("reader_change_refusal(operator.tenant_role, is_change=True)",),
    },
    "api/v1/connectors_ingest.py": {"get_ingest_job_endpoint": (_IS_ADMIN,)},
    "api/v1/health.py": {
        "_operator_identity._entry_role": (
            "role_at_least(operator.tenant_role, role)",
            "operator.tenant_role",
        ),
        "_operator_identity": ("operator.tenant_role",),
        "_federation_status_for": ("role_at_least(operator.tenant_role, _FEDERATION_CHECK_ROLE)",),
    },
    "api/v1/instance_settings.py": {"_require_settings_admin": (_ADMIN, _TENANT_ROLE_FIELD)},
    "api/v1/kb.py": {
        "_require_importer": (_ACTUAL_ROLE_FIELD,),
        "_require_exporter": (_ACTUAL_ROLE_FIELD,),
    },
    "api/v1/policy.py": {
        "_is_policy_admin": (_ADMIN,),
        "_asker": ("operator.tenant_role == TenantRole.READ_ONLY",),
    },
    "api/v1/principal_blocks.py": {"_require_unblock_caller": (_IS_ADMIN,)},
    "api/v1/runbook_runs.py": {"abort_run": (_ADMIN,), "list_runs": (_ADMIN,)},
    "api/v1/runbook_templates.py": {"show_template": (_ADMIN,)},
    "api/v1/service_grants.py": {"create_grant": ("creator_role=operator.tenant_role",)},
    "api/v1/tenants.py": {"_require_admin_or_platform_admin": (_ADMIN,)},
}

#: The reads of the web console pages: module, function, expressions.
_CONSOLE_PAGE_READS: Final[dict[str, dict[str, tuple[str, ...]]]] = {
    "ui/auth/revalidation.py": {"is_menu_admin": (_IS_ADMIN,)},
    "ui/auth/routes.py": {"_persist_session_from_tokens": (_IS_ADMIN,)},
    "ui/roles.py": {
        "is_ui_tenant_admin": (_IS_ADMIN,),
        "is_ui_operator": (_AT_LEAST_OPERATOR,),
    },
    "ui/routes/account.py": {"_lift_identity": ("operator.tenant_role",)},
    "ui/routes/agents/grants/operator.py": {
        "resolve_grants_admin_or_403": (_NOT_ADMIN, _TENANT_ROLE_FIELD),
    },
    "ui/routes/agents/operator.py": {
        "_probe_from_operator": (_ADMIN, _AT_LEAST_OPERATOR),
        "resolve_operator_or_403": (_NOT_ADMIN,),
        "resolve_run_operator_or_403": (_BELOW_OPERATOR,),
    },
    "ui/routes/audit/stored_session.py": {"drawer_rights": (_IS_ADMIN,)},
    "ui/routes/connectors/credential.py": {"_render_card": (_ADMIN,)},
    "ui/routes/connectors/high_risk.py": {"_admin_or_platform_admin": (_NOT_ADMIN,)},
    "ui/routes/connectors/operator.py": {
        "_probe_from_operator": (_ADMIN, _AT_LEAST_OPERATOR),
        "resolve_operator_or_403": (_NOT_ADMIN,),
    },
    "ui/routes/connectors/review_copy.py": {"readable_copies": (_AT_LEAST_OPERATOR,)},
    "ui/routes/connectors/review_drawer.py": {"_require_operator_role": (_AT_LEAST_OPERATOR,)},
    "ui/routes/connectors/review_router.py": {"_can_confirm": (_IS_ADMIN,)},
    "ui/routes/connectors/review_ungrouped_rows.py": {
        "_row_rights": ("operator.tenant_role is not TenantRole.TENANT_ADMIN",),
    },
    "ui/routes/corpus/routes.py": {"_render_corpus_index": (_ADMIN,)},
    "ui/routes/kb/routes.py": {"_require_tenant_admin": (_NOT_ADMIN,)},
    "ui/routes/keycloak/routes.py": {"_resolve_admin_or_403": (_NOT_ADMIN,)},
    "ui/routes/keycloak/write.py": {"_resolve_keycloak_admin_or_403": (_NOT_ADMIN,)},
    "ui/routes/runbooks/routes.py": {"_is_admin": (_ADMIN,), "_render_detail": (_ADMIN,)},
    "ui/routes/settings.py": {
        "_may_use_settings": (_IS_ADMIN,),
        "require_ui_settings_admin": (_TENANT_ROLE_FIELD,),
        "_may_fill_in_form": (_IS_ADMIN,),
        "_page_handler": (_TENANT_ROLE_FIELD,),
    },
    "ui/routes/tenant.py": {"tenant_choices": (_ROLE_FIELD,)},
    "ui/routes/topology/batch.py": {"_require_topology_operator": (_BELOW_OPERATOR,)},
    "ui/routes/topology/edges.py": {"_require_topology_admin": (_NOT_ADMIN,)},
}


def _area(reads: dict[str, dict[str, tuple[str, ...]]], reason: str) -> tuple[Stays, ...]:
    return tuple(
        Stays(module, function, expressions, reason)
        for module, functions in reads.items()
        for function, expressions in functions.items()
    )


_QUEUE: Final = "operations/approval_queue.py"
_REVIEW: Final = "operations/ingest/service.py"
_CONFIRM_WITH_THE_PAGES: Final = (
    "the sixth pull request of the Task (web console pages): planning decided on the "
    "Task that the confirm checks move with the console review pages."
)
_TOOLSET: Final = "agent/toolset.py"

#: The reads that stay. One entry covers the named expressions of one
#: function, each at one place, and no other read.
ALLOWED: Final[tuple[Stays, ...]] = (
    # A person's own request, and a binding of a group.
    Stays(
        "auth/operator.py",
        "Operator.may_self_approve",
        ("self.tenant_role == TenantRole.TENANT_ADMIN",),
        _OWN_REQUEST,
    ),
    Stays(
        "policy/bindings.py",
        "bind",
        ("group_grant(entry.kind).role != operator.tenant_role",),
        _BINDING,
    ),
    Stays("policy/bindings.py", "bind", (_TENANT_ROLE_FIELD,), _LOG_LINE),
    # The role of an agent run that a person starts.
    Stays("auth/delegation.py", "delegated_operator", ("operator.tenant_role",), _AGENT_RUN),
    Stays(
        "agent/hosted_context.py",
        "read_context_resource",
        ("role_at_least(operator.tenant_role, definition.required_role)",),
        _AGENT_RUN,
    ),
    Stays(
        _TOOLSET,
        "_refuse_role_below_floor",
        (
            "role_at_least(operator.tenant_role, meta.required_role)",
            "reader_change_refusal(operator.tenant_role, "
            "is_change=meta.name in WRITE_META_TOOL_NAMES)",
        ),
        _AGENT_RUN,
    ),
    Stays(_TOOLSET, "_refuse_role_below_floor", (_ROLE_TEXT,), _REFUSAL_TEXT),
    Stays(
        _TOOLSET,
        "resolve_agent_toolset",
        ("role_at_least(operator.tenant_role, meta.required_role)",),
        _AGENT_RUN,
    ),
    Stays(_TOOLSET, "resolve_agent_toolset", (_TENANT_ROLE_FIELD,), _LOG_LINE),
    Stays(
        "agent/toolset_discovery.py",
        "_governed_handler._wrapped",
        ("role_at_least(operator.tenant_role, definition.required_role)",),
        _AGENT_RUN,
    ),
    # A stored role.
    Stays(
        "api/v1/checks.py",
        "_principal_from_operator",
        ("tenant_role=operator.tenant_role",),
        "The role of the runner principal of a check. " + _STORED_ROLE,
    ),
    Stays(
        "runner/executor.py",
        "_build_operator",
        ("tenant_role=principal.tenant_role",),
        "The role of the runner principal of a check. " + _STORED_ROLE,
    ),
    Stays(
        "web_push/recipients.py",
        "login_facts_for",
        (_TENANT_ROLE_FIELD,),
        "The role stored with a push subscription. " + _STORED_ROLE,
    ),
    Stays(
        "web_push/recipients.py",
        "_fresh_rows",
        ("PushSubscription.tenant_role.is_not(None)",),
        "The column of the role stored with a push subscription. " + _STORED_ROLE,
    ),
    Stays(
        "web_push/recipients.py",
        "_operator_of",
        ("row.tenant_role is None", "TenantRole(row.tenant_role)"),
        "The role stored with a push subscription. " + _STORED_ROLE,
    ),
    Stays(
        "web_push/store.py",
        "_fact_values",
        ("facts.tenant_role",),
        "The role stored with a push subscription. " + _STORED_ROLE,
    ),
    # Code that no MEHO code calls.
    Stays("policy/shadow.py", "asker_of", (_ROLE_TEXT,), _NOT_CALLED),
    Stays(
        "policy/approve.py",
        "_is_admin",
        ("asker.tenant_role is TenantRole.TENANT_ADMIN",),
        _OLD_EVALUATOR,
    ),
    Stays("policy/approve.py", "_tenant_role", ("asker.tenant_role",), _OLD_EVALUATOR),
    Stays(
        "policy/approve.py",
        "_role",
        ("asker.tenant_role is TenantRole.OPERATOR",),
        _OLD_EVALUATOR,
    ),
    Stays(
        "policy/evaluate.py",
        "_agent",
        ("asker.tenant_role is TenantRole.READ_ONLY",),
        _OLD_EVALUATOR,
    ),
    Stays(
        "policy/evaluate.py",
        "admin_console_rights_change",
        ("asker.tenant_role is TenantRole.TENANT_ADMIN",),
        _OLD_EVALUATOR,
    ),
    Stays(
        "policy/floors.py",
        "reader_change_floor",
        (
            "asker.tenant_role is not TenantRole.READ_ONLY",
            "reader_change_refusal(asker.tenant_role, is_change=ASKS_FOR_CHANGE in asked.op_class)",
        ),
        _OLD_EVALUATOR,
    ),
    Stays(
        "policy/floors.py",
        "call_floors",
        ("role_floor_denial(asked.op_id, asker.tenant_role)",),
        _OLD_EVALUATOR,
    ),
    # The confirm of a group of a tenant import, in the connector review.
    Stays(
        _REVIEW,
        "ReviewService.confirm_group_attributes",
        ("self._operator.tenant_role is not TenantRole.TENANT_ADMIN",),
        _CONFIRM_WITH_THE_PAGES,
    ),
    Stays(
        _REVIEW,
        "ReviewService.confirm_groups_as_suggested",
        ("self._operator.tenant_role is not TenantRole.TENANT_ADMIN",),
        _CONFIRM_WITH_THE_PAGES,
    ),
    # The decision of a call.
    Stays(
        "operations/decide_call.py",
        "model_role",
        ("_ROLE_OF.get(operator.tenant_role, 'Reader')",),
        "It checks the platform admin fact first, so a platform admin never "
        "gets the role of the group here.",
    ),
    Stays(
        "operations/decide_call.py",
        "_inputs",
        ("role_floor_denial(descriptor.op_id, operator.tenant_role) is not None",),
        "It holds for machine logins only, and a machine login keeps its own role.",
    ),
    Stays("operations/decide_call.py", "_person_role_floor", (_ACTUAL_ROLE_FIELD,), _LOG_LINE),
    # Reads that only show or record the group.
    Stays(
        "auth/current_tenant.py",
        "_as_platform_admin",
        ("operator.tenant_role",),
        "It only records the group: the role that the token gives in its own "
        "tenant, kept when a platform admin works in another tenant.",
    ),
    Stays("auth/rbac.py", "require_role._checker", (_ACTUAL_ROLE_FIELD,), _LOG_LINE),
    Stays("auth/rbac.py", "require_operator_for_call", (_ACTUAL_ROLE_FIELD,), _LOG_LINE),
    Stays("auth/rbac.py", "require_approvals_access", (_ACTUAL_ROLE_FIELD,), _LOG_LINE),
    Stays("memory/service.py", "MemoryService.remember", (_ROLE_TEXT,), _REFUSAL_TEXT),
    Stays("memory/service.py", "MemoryService.forget", (_ROLE_TEXT,), _REFUSAL_TEXT),
    Stays(_QUEUE, "_check_reviewer_role", (_ROLE_FIELD,), _REFUSAL_FIELD),
    Stays(_QUEUE, "_check_approve_rule", (_ROLE_FIELD,), _REFUSAL_FIELD),
    Stays(_QUEUE, "_check_approver_role_floor", (_ROLE_FIELD,), _REFUSAL_FIELD),
    Stays(_QUEUE, "_load_pending_for_approval", (_ROLE_FIELD,), _REFUSAL_FIELD),
    Stays("operations/approval_rerun.py", "_check_caller", (_ROLE_TEXT,), _REFUSAL_TEXT),
    Stays(
        "operations/grant_approval.py",
        "check_rights_change_approval",
        (_ROLE_FIELD,),
        _REFUSAL_FIELD,
    ),
    Stays("operations/grant_approval.py", "_refusal", (_ROLE_FIELD,), _REFUSAL_FIELD),
    Stays(
        "operations/secondary_target_policy.py",
        "requester_subject",
        (_ROLE_TEXT,),
        "It only records the group: the record of the one who asked, on the "
        "approval card. The record holds the platform admin fact next to it.",
    ),
    Stays(
        "policy/explain_asker.py",
        "asker_view",
        ("role=asker.tenant_role.value",),
        "It only shows the group: the role of the asker in the answer of "
        "`meho policy explain`. It decides nothing.",
    ),
    *_area(_REST_ROUTE_READS, _REST_ROUTES),
    *_area(_CONSOLE_PAGE_READS, _CONSOLE_PAGES),
)


def modules_of(root: Path) -> tuple[str, ...]:
    """Return every Python module under *root*, as a path from *root*."""
    return tuple(sorted(path.relative_to(root).as_posix() for path in root.rglob("*.py")))


def read_module(root: Path, module: str) -> tuple[RoleRead, ...]:
    """Return the reads of the role group in one module under *root*.

    A module that is not there raises :class:`FileNotFoundError`, and one
    that Python cannot parse raises :class:`SyntaxError`. A module the guard
    could not read never counts as clean.
    """
    return role_reads((root / module).read_text(encoding="utf-8"), module)


@cache
def _source_reads(module: str) -> tuple[RoleRead, ...]:
    return read_module(SOURCE_ROOT, module)


def reads_not_allowed(root: Path) -> list[RoleRead]:
    """Return the reads under *root* that are not in the helper and that no entry covers.

    An entry covers each of its expressions at one place: the first one in
    the function. One more use of the same expression is not covered.
    """
    left: Counter[tuple[str, str, str]] = Counter(
        (entry.module, entry.function, expression)
        for entry in ALLOWED
        for expression in entry.expressions
    )
    found = []
    for module in modules_of(root):
        for read in read_module(root, module):
            key = (read.module, read.function, read.code)
            if (read.module, read.function) == HELPER:
                continue
            if left[key] > 0:
                left[key] -= 1
            else:
                found.append(read)
    return found


def failure_text(reads: list[RoleRead]) -> str:
    lines = [read.message() for read in reads]
    return (
        f"Code reads the role group (.{FIELD}) and not the helper. Read "
        f"operator.{_HELPER_NAME} (see the top of "
        "tests/cross/test_role_checks_read_the_helper.py):\n" + "\n".join(lines)
    )


def test_no_role_check_reads_the_role_group() -> None:
    found = reads_not_allowed(SOURCE_ROOT)
    assert not found, failure_text(found)


def test_the_helper_is_the_one_place_that_reads_the_role_group() -> None:
    """The guard leaves out one function: the helper. It is there, with its one read."""
    module, function = HELPER
    reads = [read for read in _source_reads(module) if read.function == function]
    assert [read.code for read in reads] == [f"self.{FIELD}"]


def expressions_not_needed(root: Path, entry: Stays) -> list[str]:
    """Return the expressions of *entry* that its module under *root* reads less often."""
    in_code = Counter(
        read.code for read in read_module(root, entry.module) if read.function == entry.function
    )
    listed = Counter(
        expression
        for other in ALLOWED
        if (other.module, other.function) == (entry.module, entry.function)
        for expression in other.expressions
    )
    return sorted(code for code in set(entry.expressions) if listed[code] > in_code[code])


@pytest.mark.parametrize(
    "entry",
    ALLOWED,
    ids=[f"{entry.module}:{entry.function}:{number}" for number, entry in enumerate(ALLOWED)],
)
def test_every_allowed_read_is_still_needed(entry: Stays) -> None:
    """The list only gets shorter: an expression with no read behind it goes."""
    assert (SOURCE_ROOT / entry.module).is_file(), (
        f"{entry.module} is in ALLOWED but not in the source. Take the entry out."
    )
    assert entry.expressions, f"{entry.module} in {entry.function}: no expression"
    not_needed = expressions_not_needed(SOURCE_ROOT, entry)
    assert not not_needed, (
        f"{entry.module} in {entry.function} no longer reads {not_needed}. Take it out of ALLOWED."
    )


def test_every_allowed_read_has_a_reason_and_none_is_for_the_helper() -> None:
    for entry in ALLOWED:
        where = f"{entry.module} in {entry.function}"
        assert (entry.module, entry.function) != HELPER, f"{where}: the helper needs no entry"
        assert len(entry.reason.split()) >= 5, f"{where}: no reason"
        assert entry.reason.rstrip().endswith("."), where


#: The old policy evaluator. Its reads are allowed because no MEHO code calls it.
_OLD_EVALUATOR_MODULES: Final[frozenset[str]] = frozenset(
    {"policy/shadow.py", "policy/approve.py", "policy/evaluate.py", "policy/floors.py"}
)


def _imported(source: str, module: str) -> set[str]:
    """The modules that the code of *module* imports, as paths like ``policy/shadow.py``."""
    package = module.split("/")[:-1]
    found: set[str] = set()
    for node in ast.walk(ast.parse(source, filename=module)):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                parts = package[: len(package) - node.level + 1]
                base = ".".join([meho_backplane.__name__, *parts, *filter(None, [node.module])])
            else:
                base = node.module or ""
            names = [base, *(f"{base}.{alias.name}" for alias in node.names)]
        else:
            continue
        prefix = meho_backplane.__name__ + "."
        found.update(
            name.removeprefix(prefix).replace(".", "/") + ".py"
            for name in names
            if name.startswith(prefix)
        )
    return found


def test_no_other_module_imports_the_old_policy_evaluator() -> None:
    """The reason "no MEHO code calls it" holds: only these modules import each other."""
    importers = {
        module
        for module in modules_of(SOURCE_ROOT)
        if module not in _OLD_EVALUATOR_MODULES
        and _OLD_EVALUATOR_MODULES
        & _imported((SOURCE_ROOT / module).read_text(encoding="utf-8"), module)
    }
    listed = {entry.module for entry in ALLOWED if _NOT_CALLED in entry.reason}

    assert importers == set()
    assert listed == _OLD_EVALUATOR_MODULES


def test_an_import_of_the_old_policy_evaluator_is_found() -> None:
    absolute = "from meho_backplane.policy.shadow import asker_of\n"
    by_name = "from meho_backplane.policy import evaluate\n"
    relative = "def late():\n    from .floors import call_floors\n"
    other = "from meho_backplane.policy import fixed_rules\nimport ast\n"

    assert _imported(absolute, "operations/made_up.py") >= {"policy/shadow.py"}
    assert _imported(by_name, "operations/made_up.py") >= {"policy/evaluate.py"}
    assert _imported(relative, "policy/made_up.py") >= {"policy/floors.py"}
    assert not _imported(other, "operations/made_up.py") & _OLD_EVALUATOR_MODULES


def test_a_module_that_is_not_there_fails_the_guard(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        expressions_not_needed(tmp_path, ALLOWED[0])


def test_a_module_that_python_cannot_parse_fails_the_guard(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("def broken(:\n", encoding="utf-8")

    with pytest.raises(SyntaxError):
        reads_not_allowed(tmp_path)


def _copy(tmp_path: Path, module: str, source: str) -> Path:
    copy = tmp_path / module
    copy.parent.mkdir(parents=True, exist_ok=True)
    copy.write_text(source, encoding="utf-8")
    return tmp_path


def _helper_reads(source: str) -> list[int]:
    """The lines of *source* that read the helper."""
    return sorted(
        node.lineno
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Attribute) and node.attr == _HELPER_NAME
    )


#: The modules whose role checks read the helper since the fourth pull
#: request of the Task, each with the number of its reads.
MOVED_READS: Final[dict[str, int]] = {
    "auth/permissions.py": 2,
    "connectors/targets/ops.py": 1,
    "connectors/targets/probe.py": 1,
    "first_start.py": 1,
    "memory/rbac.py": 6,
    "operations/_composite_preview.py": 1,
    "operations/_preview.py": 1,
    "operations/agent_run.py": 1,
    "operations/ingest/service.py": 1,
    "operations/meta_tools.py": 1,
    "operations/operation_run.py": 1,
    "session_store/rights.py": 1,
}


@pytest.mark.parametrize("module", sorted(MOVED_READS))
def test_a_read_that_is_put_back_fails_the_guard_and_names_the_line(
    tmp_path: Path, module: str
) -> None:
    source = (SOURCE_ROOT / module).read_text(encoding="utf-8")
    lines = _helper_reads(source)
    root = _copy(tmp_path, module, source.replace(f".{_HELPER_NAME}", f".{FIELD}"))

    found = reads_not_allowed(root)

    assert len(lines) == MOVED_READS[module]
    assert [read.line for read in found] == lines
    text = failure_text(found)
    assert all(f"{module}:{line} " in text for line in lines)
    assert f"operator.{_HELPER_NAME}" in text


def test_the_two_admin_checks_of_the_login_read_the_helper() -> None:
    """``may_approve_rights_change`` and ``may_stop_run`` read no role group."""
    reads = {read.function for read in _source_reads("auth/operator.py")}
    lines = _helper_reads((SOURCE_ROOT / "auth/operator.py").read_text(encoding="utf-8"))

    assert reads == {"Operator.may_self_approve", HELPER[1]}
    assert len(lines) == 2


def test_one_more_use_of_an_allowed_expression_fails_the_guard(tmp_path: Path) -> None:
    module = "auth/delegation.py"
    source = (SOURCE_ROOT / module).read_text(encoding="utf-8")
    added = "\n\ndef delegated_operator(operator):\n    return operator.tenant_role\n"
    root = _copy(tmp_path, module, source + added)

    found = reads_not_allowed(root)

    assert [(read.function, read.code) for read in found] == [
        ("delegated_operator", "operator.tenant_role")
    ]
    assert found[0].line == (source + added).count("\n")


#: ``(source, line of the read, expression of the read)``: one case for each
#: form of a read that decides.
FORMS: Final[tuple[tuple[str, int, str], ...]] = (
    # A compare with a role.
    (
        "ok = operator.tenant_role is TenantRole.TENANT_ADMIN\n",
        1,
        "operator.tenant_role is TenantRole.TENANT_ADMIN",
    ),
    (
        "if x and caller.tenant_role != TenantRole.READ_ONLY:\n    pass\n",
        1,
        "caller.tenant_role != TenantRole.READ_ONLY",
    ),
    (
        "ok = self._operator.tenant_role in (TenantRole.OPERATOR, TenantRole.TENANT_ADMIN)\n",
        1,
        "self._operator.tenant_role in (TenantRole.OPERATOR, TenantRole.TENANT_ADMIN)",
    ),
    (
        "ok = ORDER.index(operator.tenant_role) >= ORDER.index(floor)\n",
        1,
        "ORDER.index(operator.tenant_role) >= ORDER.index(floor)",
    ),
    ("ok = operator.tenant_role.value == 'tenant_admin'\n", 1, _ROLE_TEXT + " == 'tenant_admin'"),
    # An argument of a role function.
    (
        "ok = role_at_least(operator.tenant_role, floor)\n",
        1,
        "role_at_least(operator.tenant_role, floor)",
    ),
    (
        "def check(operator):\n    return not role_at_least(\n        operator.tenant_role, floor\n"
        "    )\n",
        3,
        "role_at_least(operator.tenant_role, floor)",
    ),
    ("denial = floor_denial(op_id, role=operator.tenant_role)\n", 1, "role=operator.tenant_role"),
    # A value that builds a role set or a role field of another object.
    ("roles = {operator.tenant_role.value}\n", 1, _ROLE_TEXT),
    ("roles = frozenset([operator.tenant_role])\n", 1, "operator.tenant_role"),
    ("role = operator.tenant_role\n", 1, "operator.tenant_role"),
    (
        "agent = Operator(sub=sub, tenant_role=person.tenant_role)\n",
        1,
        "tenant_role=person.tenant_role",
    ),
    ("record = {'tenant_role': operator.tenant_role.value}\n", 1, _ROLE_TEXT),
    ("def role(operator):\n    return operator.tenant_role\n", 2, "operator.tenant_role"),
    # The field read by its name.
    ("role = getattr(operator, 'tenant_role')\n", 1, "getattr(operator, 'tenant_role')"),
    (
        "role = getattr(operator, 'tenant_role', None)\n",
        1,
        "getattr(operator, 'tenant_role', None)",
    ),
    # A text that names the group.
    ("text = f'your role is {operator.tenant_role.value}'\n", 1, _ROLE_TEXT),
)


@pytest.mark.parametrize(
    ("source", "line", "code"), FORMS, ids=[str(number) for number in range(len(FORMS))]
)
def test_the_guard_finds_each_form_of_a_read(
    tmp_path: Path, source: str, line: int, code: str
) -> None:
    found = reads_not_allowed(_copy(tmp_path, "made_up.py", source))

    assert [(read.line, read.code) for read in found] == [(line, code)]
    assert found[0].message().startswith(f"made_up.py:{line} in ")


#: Code that reads no role group.
NO_READ: Final[tuple[str, ...]] = (
    "role = operator.effective_tenant_role\n",
    '"""The check reads operator.tenant_role."""\n',
    "def check(operator):\n    '''Reads operator.tenant_role is TenantRole.READ_ONLY.'''\n",
    "# operator.tenant_role is TenantRole.READ_ONLY\n",
    "login = Operator(sub=sub, tenant_role=TenantRole.OPERATOR)\n",
    "copy = operator.model_copy(update={'tenant_role': TenantRole.OPERATOR})\n",
    "class Login:\n    tenant_role: TenantRole = TenantRole.READ_ONLY\n",
    "login.tenant_role = TenantRole.OPERATOR\n",
    "claim = token['tenant_role']\n",
)


@pytest.mark.parametrize("source", NO_READ, ids=[str(number) for number in range(len(NO_READ))])
def test_a_place_that_reads_no_role_group_passes(tmp_path: Path, source: str) -> None:
    assert reads_not_allowed(_copy(tmp_path, "made_up.py", source)) == []


def test_the_function_of_a_read_names_its_class_and_the_functions_around_it() -> None:
    source = (
        "class Service:\n    def check(self):\n        def inner():\n"
        "            return self.operator.tenant_role\n        return inner()\n"
    )

    (read,) = role_reads(source, "made_up.py")

    assert (read.function, read.line) == ("Service.check.inner", 4)
