# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A target outside the view of the caller gets the answer of a target that is not there.

The view of a caller is the connector list of the MCP profile of its
session and the connector list of a hosted agent. These tests go through
the real ``call_operation``, ``preview_operation`` and MCP tool call, with
real target rows and two connectors of one made-up product. Each compares
the whole answer for a target outside the view with the answer for a name
that no target has, field by field, with the two names cut out:

* the name of a target outside the view;
* the start of such a name (the near-miss names);
* an alias of such a target, and an alias that two such targets share;
* the control: a target inside the view is found and named.

The MCP tools that name a target (``meho_connector_list`` and
``meho_topology_refresh``) answer the same way.

A read of a target row with no bound view reads nothing.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import deregister_connector_v2, register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.mcp.handlers import handle_tools_call
from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE
from meho_backplane.mcp.server import McpInvalidParamsError, McpPermissionDeniedError
from meho_backplane.mcp.tools.connector_admin import CONNECTOR_LIST_NAME
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._target_connector_limit import connector_id_of, connector_limit
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import (
    WHOLE_TENANT,
    NoTargetViewError,
    bound_target_view,
)
from meho_backplane.targets.resolver import resolve_target, resolve_target_by_id

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import DEFAULT_TENANT_ID
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._targets_helpers import _insert_target

_TENANT_ID = uuid.UUID(DEFAULT_TENANT_ID)
_PROFILE = "fence-rest-only"
#: The connector of the profile, and one of the same product outside it.
_INSIDE, _OUTSIDE = "fence-rest", "fence-soap"
#: The op the calls name; the target lookup comes first, so any op id does.
_OP_ID = "fence.status.get"


class _FenceConnector(Connector):
    """A connector of the made-up product ``fence``; nothing in these tests runs it."""

    product = "fence"
    version = "1.0"

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:
        raise NotImplementedError


class _FenceRest(_FenceConnector):
    impl_id = _INSIDE


class _FenceSoap(_FenceConnector):
    impl_id = _OUTSIDE


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Two connectors of one product, and a profile that keeps only the first."""
    profile = {"tools": "operate", "connectors": [_INSIDE], "read_only": False}
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("MCP_PROFILE_CONNECTOR_LISTS", "true")
    monkeypatch.setenv("MCP_CONNECTOR_PROFILES", json.dumps({_PROFILE: profile}))
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()
    for cls in (_FenceRest, _FenceSoap):
        register_connector_v2(product="fence", version="1.0", impl_id=cls.impl_id, cls=cls)
    yield
    for cls in (_FenceRest, _FenceSoap):
        deregister_connector_v2(product="fence", version="1.0", impl_id=cls.impl_id)
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()


def _login(*, profile: str | None = None, kind: PrincipalKind = PrincipalKind.USER) -> Operator:
    return Operator(
        sub="p-viewer" if kind is PrincipalKind.USER else "agent:viewer",
        name=None,
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=kind,
        mcp_tool_profile=profile,
    )


async def _seed(name: str, connector: str, *aliases: str) -> Any:
    """A fence target that prefers *connector*."""
    return await _insert_target(
        tenant_id=_TENANT_ID,
        name=name,
        product="fence",
        host=f"{name}.example.test",
        aliases=list(aliases),
        preferred_impl_id=connector,
    )


async def _seed_targets() -> None:
    """One target inside the view, and three outside it."""
    await _seed("edge-seen", _INSIDE, "seen-alias")
    await _seed("edge-hidden-one", _OUTSIDE, "hidden-alias", "shared-alias")
    await _seed("edge-hidden-two", _OUTSIDE, "shared-alias")
    await _seed("other-hidden", _OUTSIDE)


def _args(target: str) -> dict[str, Any]:
    return {"connector_id": f"{_INSIDE}-1.0", "op_id": _OP_ID, "target": target, "params": {}}


def _cut(answer: Any, value: str) -> dict[str, Any]:
    """*answer* with *value* replaced by ``<value>`` and the timing and audit fields left out."""
    shown = dict(answer)
    for key in ("audit_id", "duration_ms"):
        shown.pop(key, None)
    text = json.dumps(shown, sort_keys=True).replace(value, "<value>")
    cut: dict[str, Any] = json.loads(text)
    return cut


#: (a value that names targets outside the view only, a value that names no target)
_HIDDEN_VS_NONE = pytest.mark.parametrize(
    ("hidden", "none"),
    [
        ("edge-hidden-one", "edge-nothing-here"),
        ("edge-hid", "edge-zzz"),
        ("hidden-alias", "unknown-alias"),
        ("shared-alias", "nobody-alias"),
    ],
    ids=["name", "start of a name", "alias", "shared alias"],
)


async def _answers(caller: Operator, hidden: str, none: str) -> list[tuple[Any, Any]]:
    """The call and the preview, each for *hidden* and for *none*."""
    return [
        (await call_operation(caller, _args(hidden)), await call_operation(caller, _args(none))),
        (
            await preview_operation(caller, _args(hidden)),
            await preview_operation(caller, _args(none)),
        ),
    ]


def _assert_the_same(pairs: list[tuple[Any, Any]], hidden: str, none: str) -> None:
    for for_hidden, for_none in pairs:
        assert for_hidden["status"] == "error", for_hidden
        assert _cut(for_hidden, hidden) == _cut(for_none, none)
        # The value the caller typed comes back as the query; nothing else of a hidden target.
        shown = json.dumps(_cut(for_hidden, hidden))
        for name in ("edge-hidden-one", "edge-hidden-two", "other-hidden"):
            assert name not in shown


@_HIDDEN_VS_NONE
async def test_a_session_with_a_profile_gets_the_answer_of_no_target(
    hidden: str, none: str
) -> None:
    await _seed_targets()

    pairs = await _answers(_login(profile=_PROFILE), hidden, none)

    _assert_the_same(pairs, hidden, none)


@_HIDDEN_VS_NONE
async def test_a_hosted_agent_gets_the_answer_of_no_target(hidden: str, none: str) -> None:
    await _seed_targets()
    agent = _login(kind=PrincipalKind.AGENT)

    with connector_limit(frozenset({connector_id_of(_FenceRest), TARGETS_REGISTRY_CONNECTOR_ID})):
        pairs = await _answers(agent, hidden, none)

    _assert_the_same(pairs, hidden, none)


async def test_a_target_inside_the_view_is_found_and_named() -> None:
    """The control: the near-miss names keep a target inside the view, and its alias finds it."""
    await _seed_targets()
    caller = _login(profile=_PROFILE)

    near = await call_operation(caller, _args("edge-se"))
    shared = await call_operation(caller, _args("seen-alias"))

    assert near["extras"]["error_code"] == "no_target", near
    assert [match["name"] for match in near["extras"]["matches"]] == ["edge-seen"]
    assert shared.get("extras", {}).get("error_code") not in ("no_target", "ambiguous_target")


async def test_without_a_view_every_target_is_seen() -> None:
    """A session with no profile sees the targets the profile hides."""
    await _seed_targets()

    near = await call_operation(_login(), _args("edge-hid"))

    assert sorted(match["name"] for match in near["extras"]["matches"]) == [
        "edge-hidden-one",
        "edge-hidden-two",
    ]


async def _connector_list_error(caller: Operator, target: str) -> dict[str, Any]:
    with pytest.raises(McpInvalidParamsError) as refused:
        await handle_tools_call(
            caller, {"name": CONNECTOR_LIST_NAME, "arguments": {"target": target}}
        )
    return {"message": str(refused.value), "data": refused.value.data}


@_HIDDEN_VS_NONE
async def test_the_connector_list_of_a_session_with_a_profile_says_no_target(
    hidden: str, none: str
) -> None:
    await _seed_targets()
    caller = _login(profile=_PROFILE)

    for_hidden = await _connector_list_error(caller, hidden)
    for_none = await _connector_list_error(caller, none)

    assert _cut(for_hidden, hidden) == _cut(for_none, none)
    assert "edge-hidden" not in json.dumps(_cut(for_hidden, hidden))


async def test_a_read_with_no_view_reads_nothing() -> None:
    target = await _seed("edge-seen", _INSIDE)

    async with get_sessionmaker()() as session:
        with pytest.raises(NoTargetViewError):
            await resolve_target(session, _TENANT_ID, "edge-seen")
        with pytest.raises(NoTargetViewError):
            await resolve_target_by_id(session, _TENANT_ID, target.id)
        with bound_target_view(WHOLE_TENANT):
            assert (await resolve_target(session, _TENANT_ID, "edge-seen")).id == target.id


async def _topology_refresh_error(caller: Operator, target: str) -> str:
    with pytest.raises(McpInvalidParamsError) as refused:
        await handle_tools_call(
            caller, {"name": "meho_topology_refresh", "arguments": {"target": target}}
        )
    return str(refused.value)


@_HIDDEN_VS_NONE
async def test_the_topology_refresh_of_a_hosted_agent_says_no_target(
    hidden: str, none: str
) -> None:
    """An admin session with a hosted agent's connector list, through the MCP tool call."""
    await _seed_targets()
    caller = _login().model_copy(update={"scopes": frozenset({MCP_ADMIN_SCOPE})})

    with connector_limit(frozenset({connector_id_of(_FenceRest)})):
        for_hidden = await _topology_refresh_error(caller, hidden)
        for_none = await _topology_refresh_error(caller, none)

    assert for_hidden.replace(hidden, "<value>") == for_none.replace(none, "<value>")
    assert "edge-hidden" not in for_hidden.replace(hidden, "<value>")


@pytest.mark.parametrize("tool", ["call_operation", "preview_operation"])
async def test_through_mcp_a_connector_outside_the_profile_is_refused_for_any_target(
    tool: str,
) -> None:
    """The MCP tool call refuses a connector outside the profile, also with a hidden target."""
    await _seed_targets()
    caller = _login(profile=_PROFILE)
    outside = {"connector_id": f"{_OUTSIDE}-1.0", "op_id": _OP_ID, "params": {}}

    answers = []
    for target in ("edge-hidden-one", "edge-seen"):
        with pytest.raises(McpPermissionDeniedError) as refused:
            await handle_tools_call(
                caller, {"name": tool, "arguments": {**outside, "target": target}}
            )
        answers.append(refused.value.data)

    assert answers == [{"reason": "connector_not_in_profile", "profile": _PROFILE}] * 2


@pytest.mark.parametrize("tool", ["call_operation", "preview_operation"])
async def test_through_mcp_a_hidden_target_with_a_connector_of_the_profile_says_no_target(
    tool: str,
) -> None:
    """The MCP tool call with a connector of the profile: a hidden target is no target."""
    await _seed_targets()
    caller = _login(profile=_PROFILE)

    async def answer(target: str) -> Any:
        response = await handle_tools_call(caller, {"name": tool, "arguments": _args(target)})
        return json.loads(response["content"][0]["text"])

    hidden, none = await answer("edge-hidden-one"), await answer("edge-nothing-here")

    assert hidden["extras"]["error_code"] == "no_target", hidden
    assert _cut(hidden, "edge-hidden-one") == _cut(none, "edge-nothing-here")


async def test_a_near_miss_lookup_reads_a_bounded_number_of_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A short name with a view: MEHO reads pages past hidden rows, up to a fixed number of pages.

    Four hidden names come first by name. With pages of 2 rows, the third
    page holds the visible name; with 2 pages at most, MEHO stops before it.
    """
    for index in range(4):
        await _seed(f"bound-hidden-{index}", _OUTSIDE)
    await _seed("bound-seen", _INSIDE)
    caller = _login(profile=_PROFILE)
    monkeypatch.setattr("meho_backplane.targets.resolver._NEAR_MISS_PAGE_ROWS", 2)

    wide = await call_operation(caller, _args("bound-zz"))
    paged = await call_operation(caller, _args("bound-"))
    monkeypatch.setattr("meho_backplane.targets.resolver._NEAR_MISS_PAGES", 2)
    bounded = await call_operation(caller, _args("bound-"))

    assert wide["extras"]["matches"] == []
    assert [match["name"] for match in paged["extras"]["matches"]] == ["bound-seen"]
    assert bounded["extras"]["matches"] == []


async def test_a_preview_with_recall_and_no_bound_view_fails_loudly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The recall step reads the target: with no view it raises, it does not say ``unavailable``."""
    from meho_backplane.mcp.tools.operations import _preview_operation_handler
    from meho_backplane.targets.caller_view import caller_view

    monkeypatch.setenv("TEAM_KNOWLEDGE_RECALL", "true")
    get_settings.cache_clear()
    await _seed_targets()
    caller = _login()

    with pytest.raises(NoTargetViewError):
        await _preview_operation_handler(caller, _args("edge-seen"))
    with caller_view(caller):
        answer = await _preview_operation_handler(caller, _args("edge-seen"))
    assert isinstance(answer, dict)


async def test_a_call_inside_a_whole_tenant_binding_uses_the_callers_own_view() -> None:
    """Nesting: the entrance of the call binds the caller's view over an outer one.

    A signed-in REST call binds the whole tenant; ``call_operation`` and
    ``dispatch`` inside it bind the caller's own view, and that view holds
    for the lookup and the handler.
    """
    await _seed_targets()
    caller = _login(profile=_PROFILE)

    with bound_target_view(WHOLE_TENANT):
        inside = await call_operation(caller, _args("edge-hidden-one"))
    alone = await call_operation(caller, _args("edge-hidden-one"))

    assert inside["extras"]["error_code"] == "no_target", inside
    assert _cut(inside, "x") == _cut(alone, "x")
