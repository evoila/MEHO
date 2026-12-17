# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""End-to-end ``tools/list`` listing-path conformance for the surface split (#3157).

Sibling :mod:`tests.test_mcp_surface_filter` (#3154) pins the surface
partition at *registry state*: it drives
:func:`~meho_backplane.mcp.registry.all_tools_for` and asserts the
working / operator membership as **frozensets**. This file complements
that by pinning the surface split at the *listing wire path* the way a
real MCP client observes it — the exact **sorted** name lists a
``tools/list`` response carries per claim shape — driven through
:func:`~meho_backplane.mcp.handlers.handle_tools_list` (the function the
``/mcp`` JSON-RPC route dispatches to) and, for the transport proof,
through ``POST /mcp`` itself.

It is the #2745/#2774 conformance lineage applied to the surface split:
a single authoritative snapshot of what the wire emits, so a tool added
without a surface classification (caught at construction by #3154's
required-no-default field) or *reclassified* between the two surfaces
fails CI here loudly and visibly rather than surfacing as the next
dogfood finding.

Why this is not a duplicate of #3154:

* #3154 asserts sets off ``all_tools_for`` (pre-wire registry state).
  A regression in ``handle_tools_list`` (it stopped calling
  ``all_tools_for``) or in :meth:`ToolDefinition.to_wire` (it added or
  dropped a name) would pass #3154 and fail here.
* The listing is pinned as an exact **sorted sequence**, not a set —
  the acceptance criterion is "the exact sorted working-surface listing
  and the elevated listing".
* Coverage is **per claim shape** (default working / ``mcp:admin``
  elevated / elevated-without-``meho-docs``) and includes an
  end-to-end transport assertion through the real ``/mcp`` route.

The pinned snapshots are tied to the live registry by
:func:`test_pinned_surfaces_partition_the_live_registry`, so they can
never drift from reality (a reclassification breaks the per-claim-shape
pins; an unclassified addition breaks the partition guard). The
authoritative human-readable enumeration of the same split — name +
one-liner + surface + gating claim for all 82 tools — lives in
``docs/codebase/mcp.md`` (the dual-surface inventory).
"""

from __future__ import annotations

import inspect
import types
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from meho_backplane.api.v1 import approvals as approvals_api
from meho_backplane.api.v1 import (
    connector_tenant_settings,
    run_approvals,
    service_grants,
    service_read_scopes,
)
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.main import app
from meho_backplane.mcp import registry as mcp_registry
from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
from meho_backplane.mcp.handlers import handle_tools_list
from meho_backplane.mcp.human_only import HUMAN_ONLY_MCP_TOOLS, human_only_remediation
from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE
from meho_backplane.mcp.short_texts import ShortText, apply_short_text
from meho_backplane.mcp.tools._short_tool_texts import (
    ADD_TO_KNOWLEDGE_SHORT,
    CALL_OPERATION_SHORT,
    PREVIEW_OPERATION_SHORT,
)
from meho_backplane.operations import approval_queue
from meho_backplane.settings import get_settings
from tests.mcp_test_fixtures import (
    OPERATOR_TENANT_ID,
    isolated_registry,  # noqa: F401 — pytest-discovered autouse fixture
    post_mcp,
    required_settings_env,  # noqa: F401 — pytest-discovered autouse fixture
)

_DOCS_CAPABILITY = "meho-docs"


@pytest.fixture(autouse=True, params=[False, True], ids=["full-texts", "short-texts"])
def short_tool_texts(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> bool:
    """Run every test here with ``MCP_SHORT_TOOL_TEXTS`` off and on (#4172).

    The short texts change only descriptions and leave out output schemas
    (#4714), so the surface must be the same in both states.
    """
    short = bool(request.param)
    monkeypatch.setenv("MCP_SHORT_TOOL_TEXTS", "true" if short else "false")
    get_settings.cache_clear()
    return short


#: The four working-surface docs tools — visible only to a session that
#: ALSO holds the ``meho-docs`` capability (mirrors #3154's set).
_DOCS_WORKING_TOOLS: frozenset[str] = frozenset(
    {"search_docs", "ask_docs", "list_doc_collections", "read_docs"}
)

#: Every ``meho-docs``-capability-gated tool across BOTH surfaces: the
#: four working docs tools plus the three operator-surface doc-collection
#: lifecycle tools. All drop out when the capability is absent, so an
#: elevated session without ``meho-docs`` loses all seven.
_DOCS_CAP_GATED: frozenset[str] = _DOCS_WORKING_TOOLS | {
    "create_doc_collections",
    "delete_doc_collections",
    "update_doc_collections",
}

#: The **pairing-gated** automation family (Task #3029). Unlike the docs
#: capability (a static tenant JWT claim), these tools are gated on live add-on
#: pairing state — absent from every session's listing until a paired,
#: contract-healthy add-on advertises the ``automation`` meta-tool family, so
#: they sit on neither the pinned working nor operator surface (both of which
#: represent a provisioned-but-unpaired session). Their appear-on-pair /
#: disappear-on-unpair behaviour is pinned by ``test_mcp_automation_activation``;
#: here they only complete the registry partition. Kept a separate set so the
#: unpaired working/operator listings stay byte-identical to a build that never
#: carried the family.
_AUTOMATION_GATED_TOOLS: frozenset[str] = frozenset({"meho_automation_list"})

#: Tools gated behind ``TOPOLOGY_ESTATE_GRAPH=true`` (off by default). Absent
#: from both default surfaces while off, completing the registry partition.
_ESTATE_GRAPH_GATED_TOOLS: frozenset[str] = frozenset({"meho_topology_refresh"})

# The broadcast working surface has a one-to-one operator CLI counterpart.
# Keep this explicit manifest beside the MCP listing pin so a broadcast tool
# cannot be added or renamed without its matching `meho broadcast` verb.
_BROADCAST_WORKING_SURFACE_CLI_VERBS: dict[str, str] = {
    "meho_broadcast_recent": "meho broadcast recent",
    "meho_broadcast_announce": "meho broadcast announce",
    "meho_broadcast_watch": "meho broadcast watch",
}

# The service-principal standing-grants plane is REST + CLI only (no MCP
# tool). Every REST route must keep a matching `meho service-principals
# grants` verb. The verbs are checked against the generated CLI reference,
# which CI rebuilds from the cobra command tree, so a missing verb fails here.
_SERVICE_GRANTS_PREFIX = "/api/v1/service-principals/grants"
_SERVICE_GRANTS_CLI_VERBS: dict[tuple[str, str], str] = {
    ("GET", _SERVICE_GRANTS_PREFIX): "meho service-principals grants list",
    ("GET", _SERVICE_GRANTS_PREFIX + "/{grant_id}"): "meho service-principals grants show",
    ("POST", _SERVICE_GRANTS_PREFIX): "meho service-principals grants create",
    ("DELETE", _SERVICE_GRANTS_PREFIX + "/{grant_id}"): "meho service-principals grants revoke",
}

_SERVICE_READ_SCOPES_PREFIX = "/api/v1/service-principals/read-scopes"

#: The read-scope routes (#4992) and their ``meho`` verbs, same contract as
#: the grants table above.
_SERVICE_READ_SCOPES_CLI_VERBS: dict[tuple[str, str], str] = {
    ("PUT", _SERVICE_READ_SCOPES_PREFIX + "/{principal_sub}"): (
        "meho service-principals read-scope set"
    ),
    ("GET", _SERVICE_READ_SCOPES_PREFIX + "/{principal_sub}"): (
        "meho service-principals read-scope show"
    ),
    ("DELETE", _SERVICE_READ_SCOPES_PREFIX + "/{principal_sub}"): (
        "meho service-principals read-scope clear"
    ),
}

_TENANT_SETTINGS_PREFIX = "/api/v1/connectors/{connector_id}/tenant-settings"

#: The per-tenant operation on/off routes (#5029) and their ``meho`` verbs,
#: same contract as the grants table above.
_TENANT_SETTINGS_CLI_VERBS: dict[tuple[str, str], str] = {
    ("GET", _TENANT_SETTINGS_PREFIX): "meho connector tenant-setting show",
    ("PUT", _TENANT_SETTINGS_PREFIX + "/operations/{op_id:path}"): (
        "meho connector tenant-setting set"
    ),
    ("PUT", _TENANT_SETTINGS_PREFIX + "/groups/{group_key}"): (
        "meho connector tenant-setting set-group"
    ),
}

_RUN_APPROVALS_PREFIX = "/api/v1/service-principals/run-approvals"

#: The run-approval routes (#4126) a person uses and their ``meho`` verbs.
#: Asking (``POST``) and ending (``/end``) are the add-on's own calls: a
#: service principal makes them, so they have no CLI verb.
_RUN_APPROVALS_CLI_VERBS: dict[tuple[str, str], str] = {
    ("GET", _RUN_APPROVALS_PREFIX): "meho approvals runs list",
    ("GET", _RUN_APPROVALS_PREFIX + "/{run_approval_id}"): "meho approvals runs show",
    ("POST", _RUN_APPROVALS_PREFIX + "/{run_approval_id}/approve"): "meho approvals runs approve",
    ("POST", _RUN_APPROVALS_PREFIX + "/{run_approval_id}/revoke"): "meho approvals runs revoke",
    # The passkey touch link of a list with a dangerous entry (#6220).
    (
        "POST",
        _RUN_APPROVALS_PREFIX + "/{run_approval_id}/touch-link",
    ): "meho approvals runs approve",
}
_RUN_APPROVALS_ADDON_ONLY: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", _RUN_APPROVALS_PREFIX),
        ("POST", _RUN_APPROVALS_PREFIX + "/{run_approval_id}/end"),
    }
)

# backend/tests/cross/<this> -> parents[3] == repo root
_CLI_REFERENCE = Path(__file__).resolve().parents[3] / "docs-site" / "reference" / "cli.md"

#: The default working surface, as the exact sorted listing a ``tools/list``
#: response carries for a session that clears role + capability but is NOT
#: ``mcp:admin``-elevated. This literal is the conformance snapshot; it is
#: tied to the live registry by ``test_pinned_surfaces_partition_the_live_registry``.
WORKING_SURFACE_SORTED: tuple[str, ...] = (
    "add_to_knowledge",
    "add_to_memory",
    "ask_docs",
    "call_operation",
    "list_doc_collections",
    "list_operation_groups",
    "list_targets",
    "meho_broadcast_announce",
    "meho_broadcast_recent",
    "meho_broadcast_watch",
    "meho_connector_list",
    "meho_runbook_abort",
    "meho_runbook_list_runs",
    "meho_runbook_list_templates",
    "meho_runbook_next",
    "meho_runbook_show_template",
    "meho_runbook_start",
    "meho_status",
    "preview_operation",
    "query_topology",
    "read_docs",
    "result_query",
    "search_docs",
    "search_knowledge",
    "search_memory",
    "search_operations",
)

#: The tools whose ``tools/list`` entry carries ``annotations.readOnlyHint``
#: = true (#4202). A client such as VS Code runs these without asking the user
#: first. Every other tool sends no hints, so it keeps the spec default (may
#: change and may delete things) and the client still asks. ``call_operation``
#: must never be in this set: it can run writes.
READ_ONLY_HINT_TOOLS: frozenset[str] = frozenset(
    {
        "ask_docs",
        "list_doc_collections",
        "list_operation_groups",
        "list_targets",
        "meho_broadcast_recent",
        "meho_broadcast_watch",
        "meho_connector_list",
        "meho_runbook_list_runs",
        "meho_runbook_list_templates",
        "meho_runbook_show_template",
        "meho_status",
        "preview_operation",
        "query_topology",
        "read_docs",
        "result_query",
        "search_docs",
        "search_knowledge",
        "search_memory",
        "search_operations",
    }
)

#: The operator planes an ``mcp:admin``-elevated session additionally
#: lists, as the exact sorted listing. Same snapshot discipline.
OPERATOR_SURFACE_SORTED: tuple[str, ...] = (
    "create_doc_collections",
    "delete_doc_collections",
    "meho_agent_principals_list",
    "meho_agent_principals_register",
    "meho_agent_principals_revoke",
    "meho_agents_create",
    "meho_agents_delete",
    "meho_agents_edit",
    "meho_agents_grant_create",
    "meho_agents_grant_list",
    "meho_agents_grant_revoke",
    "meho_agents_grant_show",
    "meho_agents_list",
    "meho_agents_list_runs",
    "meho_agents_run",
    "meho_agents_run_status",
    "meho_agents_show",
    "meho_approvals_get",
    "meho_approvals_list",
    "meho_audit_replay",
    "meho_broadcast_overrides_list",
    "meho_broadcast_overrides_remove",
    "meho_broadcast_overrides_set",
    "meho_connector_delete",
    "meho_connector_disable",
    "meho_connector_edit_group",
    "meho_connector_edit_op",
    "meho_connector_enable",
    "meho_connector_enable_reads",
    "meho_connector_ingest",
    "meho_connector_ingest_status",
    "meho_connector_review",
    "meho_memory_promote",
    "meho_runbook_deprecate_template",
    "meho_runbook_discard_template",
    "meho_runbook_draft_template",
    "meho_runbook_edit_template",
    "meho_runbook_publish_template",
    "meho_runbook_reassign",
    "meho_scheduler_cancel",
    "meho_scheduler_create",
    "meho_scheduler_list",
    "meho_sensor_create",
    "meho_sensor_delete",
    "meho_sensor_list",
    "meho_sensor_pause",
    "meho_sensor_results",
    "meho_sensor_resume",
    "meho_targets_register",
    "meho_targets_update",
    "meho_topology_annotate",
    "meho_topology_bulk_import",
    "meho_topology_create_node",
    "meho_topology_delete_node",
    "meho_topology_unannotate",
    "query_audit",
    "update_doc_collections",
)

#: The full elevated listing (working + operator), sorted — what an
#: ``mcp:admin`` session holding ``meho-docs`` lists.
FULL_SURFACE_SORTED: tuple[str, ...] = tuple(
    sorted(WORKING_SURFACE_SORTED + OPERATOR_SURFACE_SORTED),
)


def _operator(
    *,
    role: TenantRole = TenantRole.TENANT_ADMIN,
    capabilities: frozenset[str] = frozenset(),
    scopes: frozenset[str] = frozenset(),
) -> Operator:
    """Build a fixture operator with the requested role / capability / scope.

    Role defaults to ``tenant_admin`` so the role gate never masks the
    surface / capability gate under test; each test dials
    ``capabilities`` and ``scopes`` explicitly to isolate the axis it
    pins.
    """
    return Operator(
        sub="op-test",
        name="Test",
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=OPERATOR_TENANT_ID,
        tenant_role=role,
        capabilities=capabilities,
        scopes=scopes,
    )


@contextmanager
def _client_for(operator: Operator) -> Iterator[TestClient]:
    """Yield a ``TestClient`` whose MCP identity is exactly *operator*.

    The shared ``client_with_operator`` fixture always builds an
    ``mcp:admin``-elevated operator with no tenant capabilities, so it
    can't express the non-elevated / capability-holding claim shapes
    this file pins. This local override binds an arbitrary operator and
    runs the FastAPI lifespan (``with TestClient(app)``) so the real
    ``/mcp`` route + dispatcher are exercised end to end.
    """
    app.dependency_overrides[verify_mcp_jwt_and_bind] = lambda: operator
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(verify_mcp_jwt_and_bind, None)


# ---------------------------------------------------------------------------
# Snapshot hygiene + tie to the live registry
# ---------------------------------------------------------------------------


def test_pinned_surfaces_are_sorted_and_unique() -> None:
    """Each pinned listing is strictly sorted with no duplicate names."""
    for pinned in (WORKING_SURFACE_SORTED, OPERATOR_SURFACE_SORTED, FULL_SURFACE_SORTED):
        assert list(pinned) == sorted(pinned)
        assert len(pinned) == len(set(pinned))


def test_broadcast_working_surface_has_cli_parity() -> None:
    """Every broadcast working-surface tool has its documented CLI verb."""
    broadcast_tools = {
        name for name in WORKING_SURFACE_SORTED if name.startswith("meho_broadcast_")
    }
    assert set(_BROADCAST_WORKING_SURFACE_CLI_VERBS) == broadcast_tools
    assert all(
        verb.startswith("meho broadcast ") for verb in _BROADCAST_WORKING_SURFACE_CLI_VERBS.values()
    )


def test_service_grants_rest_plane_has_cli_parity() -> None:
    """Every service-principal grants REST route has its `meho` CLI verb."""
    routes = {
        (method, route.path)
        for route in service_grants.router.routes
        if isinstance(route, APIRoute)
        for method in route.methods or ()
    }
    assert routes == set(_SERVICE_GRANTS_CLI_VERBS)
    cli_reference = _CLI_REFERENCE.read_text(encoding="utf-8")
    for verb in _SERVICE_GRANTS_CLI_VERBS.values():
        assert f"#### `{verb}`" in cli_reference, f"{verb} is missing from the CLI reference"


def test_service_read_scopes_rest_plane_has_cli_parity() -> None:
    """Every service-principal read-scope REST route has its `meho` CLI verb (#4992)."""
    routes = {
        (method, route.path)
        for route in service_read_scopes.router.routes
        if isinstance(route, APIRoute)
        for method in route.methods or ()
    }
    assert routes == set(_SERVICE_READ_SCOPES_CLI_VERBS)
    cli_reference = _CLI_REFERENCE.read_text(encoding="utf-8")
    for verb in _SERVICE_READ_SCOPES_CLI_VERBS.values():
        assert f"#### `{verb}`" in cli_reference, f"{verb} is missing from the CLI reference"


def test_connector_tenant_settings_rest_plane_has_cli_parity() -> None:
    """Every per-tenant operation on/off REST route has its `meho` CLI verb (#5029)."""
    routes = {
        (method, route.path)
        for route in connector_tenant_settings.router.routes
        if isinstance(route, APIRoute)
        for method in route.methods or ()
    }
    assert routes == set(_TENANT_SETTINGS_CLI_VERBS)
    cli_reference = _CLI_REFERENCE.read_text(encoding="utf-8")
    for verb in _TENANT_SETTINGS_CLI_VERBS.values():
        assert f"#### `{verb}`" in cli_reference, f"{verb} is missing from the CLI reference"


def test_run_approvals_rest_plane_has_cli_parity() -> None:
    """Every run-approval route a person uses has its `meho` CLI verb (#4126)."""
    routes = {
        (method, route.path)
        for route in run_approvals.router.routes
        if isinstance(route, APIRoute)
        for method in route.methods or ()
    }
    assert routes == set(_RUN_APPROVALS_CLI_VERBS) | _RUN_APPROVALS_ADDON_ONLY
    cli_reference = _CLI_REFERENCE.read_text(encoding="utf-8")
    for verb in _RUN_APPROVALS_CLI_VERBS.values():
        assert f"#### `{verb}`" in cli_reference, f"{verb} is missing from the CLI reference"


def test_pinned_surfaces_partition_the_live_registry() -> None:
    """The pinned listings partition the whole registry (exhaustive + disjoint).

    This is the tie that keeps the snapshots honest: an unclassified new
    tool (once it clears #3154's construction-time surface requirement)
    lands in the registry but no pinned listing, breaking the
    exhaustiveness check; a reclassified tool breaks the per-claim-shape
    listing pins below. Either way CI fails visibly.

    Three disjoint sets now partition the registry: the working surface, the
    operator surface, and the pairing-gated automation family (#3029) — which
    is on neither default surface because it is absent until an add-on pairs,
    so it is carried separately here rather than folded into the working
    listing (which would break the byte-identical-unpaired pins below).
    """
    working = set(WORKING_SURFACE_SORTED)
    operator = set(OPERATOR_SURFACE_SORTED)
    automation = set(_AUTOMATION_GATED_TOOLS)
    estate_graph = set(_ESTATE_GRAPH_GATED_TOOLS)
    assert working.isdisjoint(operator)
    assert working.isdisjoint(automation)
    assert operator.isdisjoint(automation)
    assert working.isdisjoint(estate_graph)
    assert operator.isdisjoint(estate_graph)
    assert automation.isdisjoint(estate_graph)
    assert working | operator | automation | estate_graph == set(mcp_registry._TOOLS)


def test_full_surface_is_working_plus_operator() -> None:
    """The elevated listing is exactly the union of the two surfaces."""
    assert set(FULL_SURFACE_SORTED) == set(WORKING_SURFACE_SORTED) | set(OPERATOR_SURFACE_SORTED)
    assert len(FULL_SURFACE_SORTED) == len(WORKING_SURFACE_SORTED) + len(OPERATOR_SURFACE_SORTED)


def test_automation_family_absent_from_default_surfaces() -> None:
    """The pairing-gated automation family is on neither pinned default surface (#3029).

    The pinned working / operator listings represent a provisioned-but-unpaired
    session, so the automation family — absent until an add-on pairs — must not
    appear in either. This is the static half of the byte-identical-unpaired
    guarantee; the live-DB half (the wire listing with and without a paired
    add-on) is pinned by ``test_mcp_automation_activation``.
    """
    automation = set(_AUTOMATION_GATED_TOOLS)
    assert automation.isdisjoint(set(WORKING_SURFACE_SORTED))
    assert automation.isdisjoint(set(OPERATOR_SURFACE_SORTED))
    # The family is nonetheless registered — it is a real, gated tool.
    assert automation <= set(mcp_registry._TOOLS)


def test_human_only_verbs_absent_from_both_surfaces() -> None:
    """The de-registered human-only trio (#3155) is on neither pinned surface.

    The working surface must never carry ``meho_approvals_approve`` /
    ``meho_approvals_reject`` / ``meho_agents_grant_elevate`` — they have
    no MCP registration at all, so they cannot appear in any listing.
    """
    human_only = set(HUMAN_ONLY_MCP_TOOLS)
    assert human_only.isdisjoint(set(WORKING_SURFACE_SORTED))
    assert human_only.isdisjoint(set(OPERATOR_SURFACE_SORTED))


#: The three verbs that have no MCP path under any claim set (#3155). The
#: approval groups of #3325 decide which *people* may approve; they never
#: add an MCP path.
_HUMAN_ONLY_VERBS: frozenset[str] = frozenset(
    {"meho_approvals_approve", "meho_approvals_reject", "meho_agents_grant_elevate"}
)

#: The functions that decide an approval or run the approved operation:
#: the queue service and the REST route handlers. An MCP tool handler that
#: uses one of them would give an agent the approve or reject button.
_APPROVAL_DECISION_NAMES: frozenset[str] = frozenset(
    {
        "approve_request",
        "reject_request",
        "resume_dispatch_after_approval",
        "approve_approval_request",
        "reject_approval_request",
        "decide_approval_request",
        "approve_run_approval",
    }
)

#: Name parts that mean a decision verb. No registered tool name may have one.
_DECISION_NAME_PARTS: frozenset[str] = frozenset({"approve", "reject", "decide", "elevate"})


def _code_names(code: types.CodeType) -> set[str]:
    """Return the global and attribute names *code* and its nested code use."""
    names = set(code.co_names)
    for const in code.co_consts:
        if isinstance(const, types.CodeType):
            names |= _code_names(const)
    return names


def _names_reached(handler: Callable[..., Any]) -> set[str]:
    """Return every global and attribute name the handler's code uses.

    Follows the functions of the handler's own module that the handler
    calls (and that they call), so a helper in the same tool module counts
    too. It reads the compiled code only, so a docstring that names a
    decision function does not count.
    """
    start = inspect.unwrap(handler)
    module = getattr(start, "__module__", None)
    seen: set[int] = set()
    names: set[str] = set()
    stack: list[Any] = [start]
    while stack:
        func = inspect.unwrap(stack.pop())
        code = getattr(func, "__code__", None)
        if code is None or id(func) in seen:
            continue
        seen.add(id(func))
        used = _code_names(code)
        names |= used
        for name in used:
            target = func.__globals__.get(name)
            if inspect.isfunction(target) and target.__module__ == module:
                stack.append(target)
    return names


def test_human_only_remediation_answers_for_every_human_only_verb() -> None:
    """``human_only_remediation`` answers for all three verbs and for no registered tool.

    The map holds exactly the three verbs. Each one gets the "no MCP path"
    text that points to the console and the CLI. No registered tool name
    is one of them, so the pre-registry denial in ``tools/call`` and the
    registry never disagree.
    """
    assert set(HUMAN_ONLY_MCP_TOOLS) == _HUMAN_ONLY_VERBS
    for name in _HUMAN_ONLY_VERBS:
        message = human_only_remediation(name)
        assert message is not None, name
        assert "no MCP path" in message, message
        assert "console" in message, message
    for name in mcp_registry._TOOLS:
        assert human_only_remediation(name) is None, name


def test_no_registered_tool_name_is_a_decision_verb() -> None:
    """No registered tool name says approve, reject, decide or elevate (#3155, #3325).

    A new tool with such a name would be a decision verb under another
    name. The read tools ``meho_approvals_list`` / ``meho_approvals_get``
    stay allowed.
    """
    offenders = sorted(
        name for name in mcp_registry._TOOLS if _DECISION_NAME_PARTS & set(name.split("_"))
    )
    assert offenders == [], f"tool names that read as a decision verb: {offenders}"


def test_no_registered_tool_reaches_an_approval_decision() -> None:
    """No registered tool handler uses a function that decides an approval.

    Walks every tool in the live registry, wherever it was registered,
    and reads the names its handler code uses (with the helpers of its
    own module). None may be an approval decision function. This keeps
    approve and reject off MCP even when a new tool gets a harmless name.
    """
    offenders: list[str] = []
    for name, (_definition, handler) in sorted(mcp_registry._TOOLS.items()):
        hits = _names_reached(handler) & _APPROVAL_DECISION_NAMES
        if hits:
            offenders.append(f"{name}: {', '.join(sorted(hits))}")
    assert offenders == [], f"MCP tools that reach an approval decision: {offenders}"


async def _helper_that_approves() -> None:
    """A same-module helper that names an approval decision function (never run)."""
    _ = approval_queue.approve_request


async def _handler_that_reaches_a_decision(arguments: dict[str, Any]) -> None:
    """A tool handler that reaches a decision through a helper (never run)."""
    del arguments
    await _helper_that_approves()


async def _handler_without_a_decision(arguments: dict[str, Any]) -> dict[str, Any]:
    """A tool handler that reaches no decision function (never run)."""
    return dict(arguments)


def test_decision_reach_check_finds_a_decision_behind_a_helper() -> None:
    """The reach check finds a decision function used by a same-module helper.

    The bad case for :func:`test_no_registered_tool_reaches_an_approval_decision`:
    a handler that does not name the function itself, but calls a helper
    that does. A handler without such a helper reaches nothing.
    """
    assert "approve_request" in _names_reached(_handler_that_reaches_a_decision)
    assert "approve_request" in _names_reached(_helper_that_approves)
    assert _names_reached(_handler_without_a_decision) & _APPROVAL_DECISION_NAMES == set()


def test_approval_decision_names_are_real_functions() -> None:
    """Every name in the decision list is still a real function.

    The reach check matches by name. If one of these functions is renamed,
    the old name would match nothing and the check would pass for the
    wrong reason. This test fails first, so the list gets updated.
    """
    modules = (approval_queue, approvals_api, run_approvals)
    missing = [
        name
        for name in sorted(_APPROVAL_DECISION_NAMES)
        if not any(inspect.isfunction(getattr(module, name, None)) for module in modules)
    ]
    assert missing == [], f"decision names that are no longer functions: {missing}"


# ---------------------------------------------------------------------------
# tools/list wire path — per claim shape (handle_tools_list)
# ---------------------------------------------------------------------------


async def _list_names(operator: Operator) -> list[str]:
    """Return the sorted tool names ``handle_tools_list`` emits for *operator*."""
    result = await handle_tools_list(operator, None)
    return sorted(tool["name"] for tool in result["tools"])


async def test_default_session_wire_listing_is_working_surface() -> None:
    """A non-elevated session's ``tools/list`` wire output is exactly the working surface.

    Role held at ``tenant_admin`` and ``meho-docs`` granted so the only
    thing gating the operator planes out is the absent ``mcp:admin``
    scope — isolating the surface filter as the sole cause.
    """
    op = _operator(capabilities=frozenset({_DOCS_CAPABILITY}))
    assert await _list_names(op) == list(WORKING_SURFACE_SORTED)


async def test_elevated_session_wire_listing_is_full_surface() -> None:
    """An ``mcp:admin`` session's wire output is exactly working + operator."""
    op = _operator(
        capabilities=frozenset({_DOCS_CAPABILITY}),
        scopes=frozenset({MCP_ADMIN_SCOPE}),
    )
    assert await _list_names(op) == list(FULL_SURFACE_SORTED)


async def test_elevated_session_without_docs_drops_all_docs_tools() -> None:
    """The surface gate AND-composes with the capability gate on the wire path.

    An elevated session that has not provisioned ``meho-docs`` lists
    everything except the seven docs-capability-gated tools (four working
    + three operator), proving the two gates are independent axes end to
    end — the listing-path analogue of #3154's AC3 registry assertion.
    """
    op = _operator(scopes=frozenset({MCP_ADMIN_SCOPE}))
    expected = sorted(set(FULL_SURFACE_SORTED) - _DOCS_CAP_GATED)
    assert await _list_names(op) == expected


async def test_wire_listing_entries_are_spec_shape_no_surface_leak() -> None:
    """Every listed entry is the MCP wire shape and never leaks ``surface``.

    The listing is what a client consumes, so the per-entry contract
    (spec fields present, internal ``surface`` absent) is pinned on
    the same path as the membership.
    """
    op = _operator(
        capabilities=frozenset({_DOCS_CAPABILITY}),
        scopes=frozenset({MCP_ADMIN_SCOPE}),
    )
    result = await handle_tools_list(op, None)
    for tool in result["tools"]:
        assert {"name", "description", "inputSchema"} <= set(tool)
        assert "surface" not in tool
        assert "required_role" not in tool


async def test_wire_listing_read_only_hints_are_pinned() -> None:
    """Exactly the pinned read tools carry ``readOnlyHint: true`` on the wire.

    Checked on the full elevated listing, so a write tool on either surface
    that wrongly claims the hint also fails here. ``call_operation`` sends no
    hints at all on the normal listing.
    """
    op = _operator(
        capabilities=frozenset({_DOCS_CAPABILITY}),
        scopes=frozenset({MCP_ADMIN_SCOPE}),
    )
    result = await handle_tools_list(op, None)
    tools = {tool["name"]: tool for tool in result["tools"]}
    hinted = {
        name for name, tool in tools.items() if tool.get("annotations", {}).get("readOnlyHint")
    }
    assert hinted == READ_ONLY_HINT_TOOLS
    for name in READ_ONLY_HINT_TOOLS:
        assert tools[name]["annotations"] == {"readOnlyHint": True}
    assert READ_ONLY_HINT_TOOLS.issubset(WORKING_SURFACE_SORTED)
    assert "annotations" not in tools["call_operation"]
    assert "_meta" not in tools["call_operation"]


# ---------------------------------------------------------------------------
# Transport path — the real /mcp JSON-RPC route (end-to-end)
# ---------------------------------------------------------------------------


def test_tools_list_over_mcp_route_default_session() -> None:
    """``POST /mcp`` tools/list for a non-elevated session returns the working surface.

    Proves the transport → dispatch → handler → wire chain, not just the
    handler in isolation.
    """
    op = _operator(capabilities=frozenset({_DOCS_CAPABILITY}))
    with _client_for(op) as client:
        resp = post_mcp(client, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert resp.status_code == 200, resp.text
    names = sorted(tool["name"] for tool in resp.json()["result"]["tools"])
    assert names == list(WORKING_SURFACE_SORTED)


def test_tools_list_over_mcp_route_elevated_session() -> None:
    """``POST /mcp`` tools/list for an ``mcp:admin`` session returns the full surface."""
    op = _operator(
        capabilities=frozenset({_DOCS_CAPABILITY}),
        scopes=frozenset({MCP_ADMIN_SCOPE}),
    )
    with _client_for(op) as client:
        resp = post_mcp(client, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert resp.status_code == 200, resp.text
    names = sorted(tool["name"] for tool in resp.json()["result"]["tools"])
    assert names == list(FULL_SURFACE_SORTED)


# ---------------------------------------------------------------------------
# Tool text that follows a switch (KB_SIMILAR_CHECK, TEAM_KNOWLEDGE_RECALL)
# ---------------------------------------------------------------------------

#: Words that belong to the two switched features. With both switches off,
#: none of them may be in the listing.
_SWITCHED_WORDS: tuple[str, ...] = (
    "create_anyway",
    "similar entries",
    "similar_entries",
    "`similar`",
    "team_knowledge",
)

#: The tools whose listing follows a switch, and the switch each follows.
_SWITCHED_TOOLS: dict[str, str] = {
    "add_to_knowledge": "KB_SIMILAR_CHECK",
    "call_operation": "TEAM_KNOWLEDGE_RECALL",
    "preview_operation": "TEAM_KNOWLEDGE_RECALL",
}

#: The short text of each switched tool, shown with ``MCP_SHORT_TOOL_TEXTS`` on.
_SWITCHED_SHORT_TEXTS: dict[str, ShortText] = {
    "add_to_knowledge": ADD_TO_KNOWLEDGE_SHORT,
    "call_operation": CALL_OPERATION_SHORT,
    "preview_operation": PREVIEW_OPERATION_SHORT,
}


def _set_switches(monkeypatch: pytest.MonkeyPatch, *, similar: bool, recall: bool) -> None:
    """Set the two switches."""
    monkeypatch.setenv("KB_SIMILAR_CHECK", "true" if similar else "false")
    monkeypatch.setenv("TEAM_KNOWLEDGE_RECALL", "true" if recall else "false")
    get_settings.cache_clear()


async def _listed_tools(operator: Operator) -> dict[str, dict[str, Any]]:
    result = await handle_tools_list(operator, None)
    return {tool["name"]: tool for tool in result["tools"]}


def _output_fields(tool: dict[str, Any]) -> dict[str, Any]:
    """Return the output schema properties of a listed tool; none with the short texts."""
    properties: dict[str, Any] = tool.get("outputSchema", {}).get("properties", {})
    return properties


async def test_switches_off_listing_has_no_word_of_the_switched_features(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With both switches off, no listed tool talks about the two features."""
    _set_switches(monkeypatch, similar=False, recall=False)
    tools = await _listed_tools(_operator(capabilities=frozenset({_DOCS_CAPABILITY})))
    for name, tool in tools.items():
        text = str(tool)
        for word in _SWITCHED_WORDS:
            assert word not in text, f"{name} lists {word!r} with its switch off"
    knowledge = tools["add_to_knowledge"]
    assert "create_anyway" not in knowledge["inputSchema"]["properties"]
    assert "dry_run" in knowledge["inputSchema"]["properties"]
    for name in ("call_operation", "preview_operation"):
        assert "team_knowledge" not in _output_fields(tools[name])
    preview_fields = _output_fields(tools["preview_operation"])
    assert "policy_rule" not in preview_fields
    assert "approvers" not in preview_fields


async def test_preview_has_no_policy_rule_and_no_approvers(
    monkeypatch: pytest.MonkeyPatch, short_tool_texts: bool
) -> None:
    """The preview's ``outputSchema`` names neither field.

    With the short texts there is no output schema at all (#4714).
    """
    _set_switches(monkeypatch, similar=True, recall=True)
    tools = await _listed_tools(_operator())
    for name in ("preview_operation", "call_operation"):
        assert ("outputSchema" in tools[name]) is not short_tool_texts, name
        fields = _output_fields(tools[name])
        assert bool(fields) is not short_tool_texts, name
        assert "policy_rule" not in fields, name
        assert "approvers" not in fields, name


async def test_category_and_labels_are_listed_on_every_install(short_tool_texts: bool) -> None:
    """``search_operations`` and the two edit tools name ``category`` and ``labels``.

    With the short texts, ``search_operations`` has no output schema (#4714).
    """
    get_settings.cache_clear()
    admin = _operator(scopes=frozenset({MCP_ADMIN_SCOPE}))
    tools = await _listed_tools(admin)
    assert ("outputSchema" in tools["search_operations"]) is not short_tool_texts
    if not short_tool_texts:
        ranked, exact = tools["search_operations"]["outputSchema"]["oneOf"]
        for fields in (ranked["properties"]["hits"]["items"], exact["properties"]["operation"]):
            assert {"category", "labels"} <= set(fields["properties"])
    for name in ("meho_connector_edit_op", "meho_connector_edit_group"):
        assert {"category", "labels"} <= set(tools[name]["inputSchema"]["properties"]), name
        assert "policy.classify_preview" in tools[name]["description"], name


@pytest.mark.parametrize("switch", sorted(set(_SWITCHED_TOOLS.values())))
async def test_a_switch_on_lists_its_tools_as_registered(
    monkeypatch: pytest.MonkeyPatch, switch: str, short_tool_texts: bool
) -> None:
    """With a switch on, its tools list the same text and schema as registered.

    The registered definition is the full text from before the switch
    existed, so "on" changes nothing. The other switch stays off, so each
    switch is checked on its own. With the short texts on, the expected
    tool is the registered one with its short text.
    """
    # The registered ``preview_operation`` text is the one without the
    # ``k8s.apply`` dry run, so that switch (on by default) is off here.
    monkeypatch.setenv("K8S_APPLY_PREVIEW_DRY_RUN", "false")
    _set_switches(
        monkeypatch, similar=switch == "KB_SIMILAR_CHECK", recall=switch == "TEAM_KNOWLEDGE_RECALL"
    )
    tools = await _listed_tools(_operator())
    for name, tool_switch in _SWITCHED_TOOLS.items():
        registered = mcp_registry._TOOLS[name][0]
        if short_tool_texts:
            registered = apply_short_text(registered, _SWITCHED_SHORT_TEXTS[name])
            registered = registered.model_copy(update={"outputSchema": None})
        if tool_switch == switch:
            assert tools[name] == registered.to_wire()
        elif not (short_tool_texts and tool_switch == "TEAM_KNOWLEDGE_RECALL"):
            # The short texts of the recall tools name recall only in the
            # output schema, and the short texts leave that out (#4714).
            assert tools[name] != registered.to_wire()
    if switch == "KB_SIMILAR_CHECK":
        assert "create_anyway" in tools["add_to_knowledge"]["inputSchema"]["properties"]
        assert "similar entries first" in str(tools["add_to_knowledge"])
    else:
        for name in ("call_operation", "preview_operation"):
            assert ("team_knowledge" in _output_fields(tools[name])) is not short_tool_texts


def test_switches_off_over_mcp_route_and_create_anyway_is_refused_clearly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ``/mcp`` route (also what the CLI reads) lists the off text, and checks calls by it.

    A call that still sends ``create_anyway`` gets an invalid-input answer
    that names the field, not an internal error.
    """
    _set_switches(monkeypatch, similar=False, recall=False)
    with _client_for(_operator()) as client:
        listed = post_mcp(client, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        called = post_mcp(
            client,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "add_to_knowledge",
                    "arguments": {"slug": "new-topic", "body": "Text.", "create_anyway": True},
                },
            },
        )
    assert listed.status_code == 200, listed.text
    tools = {tool["name"]: tool for tool in listed.json()["result"]["tools"]}
    assert "create_anyway" not in str(tools["add_to_knowledge"])
    assert "team_knowledge" not in str(tools["call_operation"])
    error = called.json()["error"]
    assert error["code"] == -32602
    assert "create_anyway" in error["message"]


@pytest.mark.parametrize("on", [False, True], ids=["typed-first-off", "typed-first-on"])
async def test_include_raw_follows_the_typed_first_switch(
    monkeypatch: pytest.MonkeyPatch, on: bool, short_tool_texts: bool
) -> None:
    """``include_raw`` is listed on the two discovery tools only with ``SEARCH_TYPED_FIRST`` on.

    Off: no word of it, so the listing is as before the switch existed. On:
    the input, the ``raw_operations`` output field and the description line,
    also when the short texts replace the description (#4712).
    The short texts send no output schema, so there the output field is
    not checked.
    """
    monkeypatch.setenv("SEARCH_TYPED_FIRST", "true" if on else "false")
    # The other switch of list_operation_groups on, so the full schema shows.
    monkeypatch.setenv("GROUP_LISTING_OPERATIONS", "true")
    get_settings.cache_clear()
    tools = await _listed_tools(_operator())
    for name in ("search_operations", "list_operation_groups"):
        tool = tools[name]
        assert ("include_raw" in tool["inputSchema"]["properties"]) is on, name
        assert ("include_raw" in tool["description"]) is on, name
        if short_tool_texts:
            # The short texts send no output schema at all.
            assert "outputSchema" not in tool, name
        else:
            assert ("raw_operations" in str(tool["outputSchema"])) is on, name
        if on and not short_tool_texts:
            registered = mcp_registry._TOOLS[name][0].to_wire()
            assert tool["inputSchema"] == registered["inputSchema"]
            assert tool["description"] == registered["description"]


@pytest.mark.parametrize("on", [False, True], ids=["group-ops-off", "group-ops-on"])
async def test_group_operations_follow_their_switch(
    monkeypatch: pytest.MonkeyPatch, on: bool, short_tool_texts: bool
) -> None:
    """``list_operation_groups`` lists operation lines only with ``GROUP_LISTING_OPERATIONS`` on.

    Off: no ``group`` input, no ``operations`` / ``operations_more`` field of
    a group, no ``note`` and no description line, so the listing is as before
    the switch existed. On: all of them (#4713). The input field and the
    description line follow the switch also when the short texts replace
    the description. The short texts send no output schema, so there the
    output fields are not checked.
    """
    monkeypatch.setenv("GROUP_LISTING_OPERATIONS", "true" if on else "false")
    # The other switch of the tool on, so the full schema shows.
    monkeypatch.setenv("SEARCH_TYPED_FIRST", "true")
    get_settings.cache_clear()
    tool = (await _listed_tools(_operator()))["list_operation_groups"]
    assert ("group" in tool["inputSchema"]["properties"]) is on
    assert ("`operations_more`" in tool["description"]) is on
    if short_tool_texts:
        assert "outputSchema" not in tool
    else:
        output = tool["outputSchema"]
        group_fields = output["properties"]["groups"]["items"]["properties"]
        assert ("operations" in group_fields) is on
        assert ("operations_more" in group_fields) is on
        assert ("note" in output["properties"]) is on
    if on and not short_tool_texts:
        registered = mcp_registry._TOOLS["list_operation_groups"][0].to_wire()
        assert tool["inputSchema"] == registered["inputSchema"]
        assert tool["outputSchema"] == registered["outputSchema"]
