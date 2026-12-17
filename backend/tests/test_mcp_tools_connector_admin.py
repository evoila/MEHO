# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the connector review / state-machine admin MCP tools (G0.7-T7 #407).

Covers the seven ``meho_connector_*`` review / edit / enable /
disable / delete tools. The ingest-pipeline tools
(``meho_connector_ingest`` + ``meho_connector_ingest_status``) split
out into their own handler module (#1531) and are tested in
``test_mcp_tools_connector_ingest.py``.

Coverage matrix:

* ``tools/list`` exposes the right subset of admin tools per role:
  - ``read_only`` operator sees ZERO of these ``meho_connector_*`` tools.
  - ``operator`` operator sees the 2 read tools (``list`` + ``review``).
  - ``tenant_admin`` operator sees all six review / edit tools.
* Each tool's ``inputSchema`` is strict JSON-Schema 2020-12 with
  ``additionalProperties: false`` (#407 AC 4).
* Tool descriptions name when to use / when not to (AI engineering
  anchor, #407 AC 3).
* ``tools/call`` dispatch to a stubbed canonical service layer:
  - ``meho_connector_list`` returns the stubbed ConnectorListItem rows.
  - ``meho_connector_review`` returns the stubbed ConnectorReviewPayload.
  - ``meho_connector_edit_group`` writes via ReviewService and only
    forwards explicitly named fields (PATCH-semantic intent).
  - ``meho_connector_enable`` flips status via ReviewService.
* RBAC enforcement at call time: ``operator``-role calling
  ``meho_connector_enable`` returns a JSON-RPC error (not the success
  envelope) even when guessing the tool name.

Why we stub the canonical service layer rather than spin up a real
:class:`ReviewService`: the production service touches the DB; a unit
test that drives it is the canary on T8 (#408). These tests are about
the MCP handler shim — the contract under test is "the handler converts
MCP arguments into the canonical service-layer call shape correctly".
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any, ClassVar, NoReturn

import pytest
from fastapi.testclient import TestClient

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors import (
    Connector,
    FingerprintResult,
    OperationResult,
    ProbeResult,
)
from meho_backplane.mcp.server import McpInvalidParamsError
from meho_backplane.operations.ingest import (
    AmbiguousConnectorScopeError,
    BuiltinConnectorWriteForbiddenError,
    ConnectorInUseError,
    ConnectorListItem,
    ConnectorNotFoundError,
    ConnectorReviewGroup,
    ConnectorReviewOp,
    ConnectorReviewPayload,
    ConnectorScopeCandidate,
    ConnectorUser,
    DeleteConnectorResult,
    DeleteConnectorWarning,
    EditOpWarning,
    LegacyTenantConnectorCopyError,
)
from meho_backplane.operations.ingest.exceptions import ReadsByVerbRetiredError
from tests.mcp_test_fixtures import (
    build_operator,
    client_with_operator,  # noqa: F401 — pytest-discovered fixture
    isolated_registry,  # noqa: F401 — pytest-discovered autouse fixture
    post_mcp,
    required_settings_env,  # noqa: F401 — pytest-discovered autouse fixture
)

# ---------------------------------------------------------------------------
# Canonical service-layer stubs (T6's #488 surface)
# ---------------------------------------------------------------------------


class _FakeReviewService:
    """Records every call + returns canned responses.

    ``edit_op_warnings`` is a class attribute so a test can
    ``monkeypatch.setattr(_FakeReviewService, "edit_op_warnings", [...])``
    *before* the handler constructs its instance mid-call (the
    ``stubbed_services`` factory creates instances lazily, so there is
    no instance to configure up-front). Default mirrors the real
    service's clean path: no advisories.
    """

    edit_op_warnings: ClassVar[list[EditOpWarning]] = []

    #: Canned :meth:`delete_connector` result — class attribute for the
    #: same lazy-construction reason as ``edit_op_warnings``. Default
    #: mirrors the clean row-bearing path: rows deleted, shim popped,
    #: no advisory.
    delete_result: ClassVar[DeleteConnectorResult] = DeleteConnectorResult(
        connector_id="vmware-rest-9.0",
        groups_deleted=2,
        operations_deleted=8,
        enabled_operations_deleted=0,
        class_deregistered=True,
        registry_only=False,
        warnings=(),
    )

    #: When set, :meth:`get_review_payload` raises
    #: this instead of returning — class attribute for the same lazy-
    #: construction reason as ``edit_op_warnings``, so the ambiguous-scope
    #: mapping (#1910) can be exercised through the real handler. Default
    #: ``None`` keeps the clean path.
    raise_on_resolve: ClassVar[AmbiguousConnectorScopeError | None] = None

    #: When set, every ``connector_id``-taking method raises this instead
    #: of returning — class attribute for the same lazy-construction
    #: reason as ``raise_on_resolve``, so the not-found mapping (#2481)
    #: can be exercised through every real handler (all seven route the
    #: label through the shared resolver, which raises this). Default
    #: ``None`` keeps the clean path.
    raise_not_found: ClassVar[ConnectorNotFoundError | None] = None

    #: When set, :meth:`edit_op` / :meth:`edit_group` raise this instead
    #: of returning — class attribute for the same lazy-construction reason
    #: as ``raise_not_found``, so the edit ValueError → -32602 mapping
    #: (#2488) can be exercised through the real handlers. The real service
    #: raises a plain ``ValueError`` for a no-editable-field call or a bad
    #: ``safety_level`` enum; the fake stands in with a canned one. Default
    #: ``None`` keeps the clean path.
    raise_value_error: ClassVar[ValueError | None] = None

    #: When set, every mutating method (enable / disable / enable_reads /
    #: edit_op / edit_group / delete) raises this instead of returning — class
    #: attribute for the same lazy-construction reason as
    #: ``raise_not_found``, so the built-in-write platform_admin gate
    #: mapping (403 REST / -32602 MCP) can be exercised through the real
    #: handlers. Default ``None`` keeps the clean path.
    raise_forbidden: ClassVar[BuiltinConnectorWriteForbiddenError | None] = None

    #: When set, every ``connector_id``-taking method except
    #: :meth:`delete_connector` raises this instead of returning — the
    #: #4889 old-tenant-copy refusal (delete is the way out, so it never
    #: raises it). Default ``None`` keeps the clean path.
    raise_legacy_copy: ClassVar[LegacyTenantConnectorCopyError | None] = None

    def __init__(self, operator: Operator) -> None:
        self.operator = operator
        self.review_calls: list[tuple[str, Any]] = []
        self.review_kwargs: list[dict[str, Any]] = []
        self.edit_group_calls: list[dict[str, Any]] = []
        self.edit_op_calls: list[dict[str, Any]] = []
        self.enable_calls: list[str] = []
        self.enable_reads_calls: list[dict[str, Any]] = []
        self.disable_calls: list[str] = []
        self.delete_calls: list[dict[str, Any]] = []

    async def get_review_payload(
        self,
        connector_id: str,
        tenant_id: Any,
        **kwargs: Any,
    ) -> ConnectorReviewPayload:
        self.review_calls.append((connector_id, tenant_id))
        self.review_kwargs.append(kwargs)
        if self.raise_legacy_copy is not None:
            raise self.raise_legacy_copy
        if self.raise_not_found is not None:
            raise self.raise_not_found
        if self.raise_on_resolve is not None:
            raise self.raise_on_resolve
        return ConnectorReviewPayload(
            connector_id=connector_id,
            product="vmware",
            version="9.0",
            impl_id="vmware-rest",
            tenant_id=tenant_id,
            groups=[
                ConnectorReviewGroup(
                    group_key="vm-lifecycle",
                    name="VM Lifecycle",
                    when_to_use="Use for VM CRUD ops.",
                    review_status="staged",
                    op_count=0,
                    ops=[],
                ),
            ],
            total_op_count=0,
        )

    async def edit_group(
        self,
        connector_id: str,
        group_key: str,
        **kwargs: Any,
    ) -> None:
        self.edit_group_calls.append(
            {"connector_id": connector_id, "group_key": group_key, **kwargs},
        )
        if self.raise_forbidden is not None:
            raise self.raise_forbidden
        if self.raise_legacy_copy is not None:
            raise self.raise_legacy_copy
        if self.raise_not_found is not None:
            raise self.raise_not_found
        if self.raise_value_error is not None:
            raise self.raise_value_error

    async def edit_op(
        self,
        connector_id: str,
        op_id: str,
        **kwargs: Any,
    ) -> list[EditOpWarning]:
        self.edit_op_calls.append(
            {"connector_id": connector_id, "op_id": op_id, **kwargs},
        )
        if self.raise_forbidden is not None:
            raise self.raise_forbidden
        if self.raise_legacy_copy is not None:
            raise self.raise_legacy_copy
        if self.raise_not_found is not None:
            raise self.raise_not_found
        if self.raise_value_error is not None:
            raise self.raise_value_error
        return list(self.edit_op_warnings)

    async def enable_connector(self, connector_id: str, **_kwargs: Any) -> None:
        self.enable_calls.append(connector_id)
        if self.raise_forbidden is not None:
            raise self.raise_forbidden
        if self.raise_legacy_copy is not None:
            raise self.raise_legacy_copy
        if self.raise_not_found is not None:
            raise self.raise_not_found

    async def enable_reads(self, connector_id: str, **kwargs: Any) -> NoReturn:
        self.enable_reads_calls.append({"connector_id": connector_id, **kwargs})
        raise ReadsByVerbRetiredError

    async def disable_connector(self, connector_id: str, **_kwargs: Any) -> None:
        self.disable_calls.append(connector_id)
        if self.raise_forbidden is not None:
            raise self.raise_forbidden
        if self.raise_legacy_copy is not None:
            raise self.raise_legacy_copy
        if self.raise_not_found is not None:
            raise self.raise_not_found

    async def delete_connector(
        self,
        connector_id: str,
        **kwargs: Any,
    ) -> DeleteConnectorResult:
        self.delete_calls.append({"connector_id": connector_id, **kwargs})
        if self.raise_forbidden is not None:
            raise self.raise_forbidden
        if self.raise_not_found is not None:
            raise self.raise_not_found
        return self.delete_result


@pytest.fixture
def stubbed_services(monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, Any]]:
    """Patch the canonical service classes the MCP handlers construct.

    The handler module resolved :class:`ReviewService` at import time
    from :mod:`meho_backplane.operations.ingest`, and
    :func:`list_ingested_connectors` similarly. Patching those names
    on the handler module's local reference is the cleanest seam —
    subsequent constructor / function calls inside the handlers
    resolve to the fakes for the duration of the fixture.
    """
    captured_review: list[_FakeReviewService] = []
    captured_list_calls: list[dict[str, Any]] = []

    def _review_factory(operator: Operator, **_kwargs: Any) -> _FakeReviewService:
        instance = _FakeReviewService(operator)
        captured_review.append(instance)
        return instance

    async def _fake_list_ingested_connectors(
        **kwargs: Any,
    ) -> list[ConnectorListItem]:
        captured_list_calls.append(kwargs)
        return [
            ConnectorListItem(
                connector_id="vmware-rest-9.0",
                product="vmware",
                version="9.0",
                impl_id="vmware-rest",
                tenant_id=None,
                group_count=3,
                staged_group_count=3,
                enabled_group_count=0,
                disabled_group_count=0,
                operation_count=42,
                enabled_operation_count=7,
            ),
        ]

    import meho_backplane.mcp.tools.connector_admin as ca_mod

    monkeypatch.setattr(ca_mod, "ReviewService", _review_factory)
    monkeypatch.setattr(ca_mod, "list_ingested_connectors", _fake_list_ingested_connectors)

    yield {
        "review": captured_review,
        "list_calls": captured_list_calls,
    }


# ---------------------------------------------------------------------------
# tools/list RBAC visibility tests
# ---------------------------------------------------------------------------


# The review / edit / state-machine tools this module owns. The
# ingest-pipeline tools (``meho_connector_ingest`` +
# ``meho_connector_ingest_status``) moved to
# ``test_mcp_tools_connector_ingest.py`` alongside their handler module
# (#1531); they're asserted there, not here.
_ADMIN_TOOL_NAMES = {
    "meho_connector_list",
    "meho_connector_review",
    "meho_connector_edit_group",
    "meho_connector_edit_op",
    "meho_connector_enable",
    "meho_connector_enable_reads",
    "meho_connector_disable",
    "meho_connector_delete",
}

_READ_ADMIN_TOOL_NAMES = {
    "meho_connector_list",
    "meho_connector_review",
}

_TENANT_ADMIN_ONLY_TOOL_NAMES = _ADMIN_TOOL_NAMES - _READ_ADMIN_TOOL_NAMES


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.READ_ONLY],
    indirect=True,
)
def test_admin_tools_hidden_from_read_only_role(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """AC: a read_only operator sees zero ``meho_connector_*`` tools."""
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    )
    assert response.status_code == 200
    names = {t["name"] for t in response.json()["result"]["tools"]}
    assert _ADMIN_TOOL_NAMES.isdisjoint(names), (
        f"read_only operator saw admin tools: {sorted(_ADMIN_TOOL_NAMES & names)}"
    )


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.OPERATOR],
    indirect=True,
)
def test_admin_read_tools_visible_to_operator_role(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """An operator-role client sees the 2 read tools and only those."""
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    )
    names = {t["name"] for t in response.json()["result"]["tools"]}
    assert _READ_ADMIN_TOOL_NAMES.issubset(names)
    assert _TENANT_ADMIN_ONLY_TOOL_NAMES.isdisjoint(names), (
        f"operator role saw tenant_admin tools: {sorted(_TENANT_ADMIN_ONLY_TOOL_NAMES & names)}"
    )


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.TENANT_ADMIN],
    indirect=True,
)
def test_all_admin_tools_visible_to_tenant_admin_role(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """A tenant_admin client sees all 8 admin tools."""
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    )
    names = {t["name"] for t in response.json()["result"]["tools"]}
    assert _ADMIN_TOOL_NAMES.issubset(names), (
        f"tenant_admin missing admin tools: {sorted(_ADMIN_TOOL_NAMES - names)}"
    )


# ---------------------------------------------------------------------------
# Schema strictness
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.TENANT_ADMIN],
    indirect=True,
)
def test_admin_tool_input_schemas_are_strict_2020_12(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """Every admin tool's inputSchema is JSON-Schema 2020-12 + strict."""
    import jsonschema

    client, _op = client_with_operator
    response = post_mcp(
        client,
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    )
    tools = {t["name"]: t for t in response.json()["result"]["tools"]}

    for name in _ADMIN_TOOL_NAMES:
        schema = tools[name]["inputSchema"]
        # additionalProperties: false (AC 4).
        assert schema["type"] == "object"
        assert schema["additionalProperties"] is False, (
            f"{name}: missing additionalProperties=false"
        )
        # Schema itself validates as Draft 2020-12.
        jsonschema.Draft202012Validator.check_schema(schema)
        # internal fields are stripped from the wire shape.
        assert "required_role" not in tools[name]
        assert "op_class" not in tools[name]


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.TENANT_ADMIN],
    indirect=True,
)
def test_admin_tool_descriptions_name_when_to_use_and_when_not(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """Descriptions follow the AI-engineering anchor: name use + non-use."""
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    )
    tools = {t["name"]: t for t in response.json()["result"]["tools"]}

    # Each admin tool's description must mention a positive use case
    # ("use when") and either a negative ("do not"/"DO NOT") or a
    # complementary pairing nudge (which tool to call before/after).
    negative_tokens = ("do not", "don't", "do-not", "avoid")
    pairing_tokens = ("before", "after", "instead", "pair with")
    for name in _ADMIN_TOOL_NAMES:
        desc = tools[name]["description"]
        desc_lower = desc.lower()
        assert "use" in desc_lower, f"{name} description missing 'use' guidance"
        assert len(desc_lower.split()) >= 30, f"{name} description is too short: {desc!r}"
        has_negative = any(token in desc_lower for token in negative_tokens)
        has_pairing = any(token in desc_lower for token in pairing_tokens)
        assert has_negative or has_pairing, (
            f"{name} description missing both negative-guidance and "
            f"pairing-nudge tokens; description was: {desc!r}"
        )


# ---------------------------------------------------------------------------
# tools/call dispatch
# ---------------------------------------------------------------------------


def _unwrap_text_content(body: dict[str, Any]) -> dict[str, Any]:
    """Pull the JSON payload out of an MCP ``content`` array."""
    contents = body["result"]["content"]
    assert len(contents) == 1
    assert contents[0]["type"] == "text"
    return json.loads(contents[0]["text"])


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.OPERATOR],
    indirect=True,
)
def test_call_meho_connector_list_dispatches_to_list_ingested_connectors(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
) -> None:
    """``tools/call meho_connector_list`` returns the stubbed connector list.

    ``detail="full"`` keeps every ``ConnectorListItem`` field (#4121).
    """
    client, op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_list",
                "arguments": {"status": "staged", "detail": "full"},
            },
        },
    )
    assert response.status_code == 200
    body = response.json()
    payload = _unwrap_text_content(body)

    assert payload["connectors"][0]["connector_id"] == "vmware-rest-9.0"
    assert payload["connectors"][0]["staged_group_count"] == 3
    assert payload["connectors"][0]["operation_count"] == 42
    # MCP rows ride the same ConnectorListItem model_dump as REST, so
    # the enabled-vs-total op split lands here too (G0.23-T5 / #1636).
    assert payload["connectors"][0]["enabled_operation_count"] == 7

    # The stubbed query helper recorded the status filter + operator.
    [call_kwargs] = stubbed_services["list_calls"]
    assert call_kwargs["status"] == "staged"
    assert call_kwargs["operator"] is op


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.OPERATOR],
    indirect=True,
)
def test_call_meho_connector_list_surfaces_scope_twin_fields(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``meho_connector_list`` passes ``scope`` + ``shadowed_by_tenant_scope`` through.

    #2474: with ``detail="full"`` the tool serialises each row via
    ``model_dump(mode="json")``, so the two additive scope-twin fields ride
    the MCP surface identically to REST. Seeds a built-in + tenant twin pair (same ``connector_id``)
    where the built-in copy is shadowed by the tenant-scoped one that
    dispatch resolves first.
    """
    client, op = client_with_operator

    async def _fake_twins(**_kwargs: Any) -> list[ConnectorListItem]:
        return [
            ConnectorListItem(
                connector_id="vmware-rest-9.0",
                product="vmware",
                version="9.0",
                impl_id="vmware-rest",
                tenant_id=None,
                group_count=3,
                staged_group_count=3,
                enabled_group_count=0,
                disabled_group_count=0,
                operation_count=42,
                enabled_operation_count=0,
                scope="builtin",
                shadowed_by_tenant_scope=True,
            ),
            ConnectorListItem(
                connector_id="vmware-rest-9.0",
                product="vmware",
                version="9.0",
                impl_id="vmware-rest",
                tenant_id=op.tenant_id,
                group_count=3,
                staged_group_count=0,
                enabled_group_count=3,
                disabled_group_count=0,
                operation_count=42,
                enabled_operation_count=7,
                scope="tenant",
            ),
        ]

    import meho_backplane.mcp.tools.connector_admin as ca_mod

    monkeypatch.setattr(ca_mod, "list_ingested_connectors", _fake_twins)

    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "meho_connector_list", "arguments": {"detail": "full"}},
        },
    )
    assert response.status_code == 200
    connectors = _unwrap_text_content(response.json())["connectors"]

    by_scope = {c["scope"]: c for c in connectors}
    assert set(by_scope) == {"builtin", "tenant"}
    assert by_scope["builtin"]["shadowed_by_tenant_scope"] is True
    assert by_scope["tenant"]["shadowed_by_tenant_scope"] is False
    # Both twins keep the same connector_id but stay distinguishable by scope.
    assert by_scope["builtin"]["connector_id"] == by_scope["tenant"]["connector_id"]
    pairs = [(c["connector_id"], c["scope"]) for c in connectors]
    assert len(pairs) == len(set(pairs))


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.OPERATOR],
    indirect=True,
)
def test_call_meho_connector_review_dispatches_to_review_service(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
) -> None:
    """``tools/call meho_connector_review`` returns the stubbed review payload."""
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_review",
                "arguments": {"connector_id": "vmware-rest-9.0"},
            },
        },
    )
    assert response.status_code == 200
    payload = _unwrap_text_content(response.json())
    assert payload["connector_id"] == "vmware-rest-9.0"
    assert len(payload["groups"]) == 1
    assert payload["groups"][0]["group_key"] == "vm-lifecycle"

    [review] = stubbed_services["review"]
    assert review.review_calls == [("vmware-rest-9.0", None)]
    # prefer defaults to None when the arg is omitted (#2029).
    assert review.review_kwargs == [{"prefer": None}]


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.TENANT_ADMIN],
    indirect=True,
)
def test_call_meho_connector_edit_group_dispatches(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
) -> None:
    """``edit_group`` threads through to ReviewService with explicit field only."""
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_edit_group",
                "arguments": {
                    "connector_id": "vmware-rest-9.0",
                    "group_key": "vm-lifecycle",
                    "when_to_use": "Use for VM CRUD.",
                },
            },
        },
    )
    assert response.status_code == 200
    payload = _unwrap_text_content(response.json())
    assert payload == {
        "connector_id": "vmware-rest-9.0",
        "group_key": "vm-lifecycle",
        "ok": True,
    }

    [review] = stubbed_services["review"]
    # Key-presence semantics: the omitted ``name`` field is NOT in
    # the forwarded kwargs (the previous shape would have forwarded
    # name=None and conflated "omitted" with "explicit null").
    assert review.edit_group_calls == [
        {
            "connector_id": "vmware-rest-9.0",
            "group_key": "vm-lifecycle",
            "tenant_id": None,
            "when_to_use": "Use for VM CRUD.",
        },
    ]


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.TENANT_ADMIN],
    indirect=True,
)
def test_call_meho_connector_edit_group_distinguishes_omitted_from_null(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
) -> None:
    """PATCH semantics: omitted ``name`` is NOT forwarded; explicit ``null`` IS.

    Two calls with otherwise identical bodies — one omits ``name``,
    the other passes ``name: null``. Only the second forwards ``name``
    to :meth:`ReviewService.edit_group`. This is the load-bearing
    behaviour the M1 CodeRabbit finding flagged: ``arguments.get(...)``
    would have conflated both into ``name=None``, breaking the
    operator's ability to express "leave this field alone".
    """
    client, _op = client_with_operator

    # First call: name field omitted entirely.
    post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_edit_group",
                "arguments": {
                    "connector_id": "vmware-rest-9.0",
                    "group_key": "vm-lifecycle",
                    "when_to_use": "Use for VM CRUD.",
                },
            },
        },
    )
    # Second call: name=None explicit.
    post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_edit_group",
                "arguments": {
                    "connector_id": "vmware-rest-9.0",
                    "group_key": "vm-lifecycle",
                    "when_to_use": "Use for VM CRUD.",
                    "name": None,
                },
            },
        },
    )

    # Two MCP calls → two ReviewService instances (the handler builds
    # one per request). Concatenate their edit_group_calls in order.
    all_calls = [call for review in stubbed_services["review"] for call in review.edit_group_calls]
    omitted_call, explicit_null_call = all_calls
    assert "name" not in omitted_call, (
        f"omitted ``name`` leaked through to service layer: {omitted_call!r}"
    )
    assert "name" in explicit_null_call, (
        f"explicit ``name=None`` lost on the way to service layer: {explicit_null_call!r}"
    )
    assert explicit_null_call["name"] is None


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.TENANT_ADMIN],
    indirect=True,
)
def test_call_meho_connector_edit_op_distinguishes_omitted_from_null(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
) -> None:
    """Same PATCH-semantic discipline as edit_group, on the 4-field ``edit_op``."""
    client, _op = client_with_operator
    post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_edit_op",
                "arguments": {
                    "connector_id": "vmware-rest-9.0",
                    "op_id": "GET:/api/vcenter/cluster",
                    "is_enabled": True,
                },
            },
        },
    )
    post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_edit_op",
                "arguments": {
                    "connector_id": "vmware-rest-9.0",
                    "op_id": "GET:/api/vcenter/cluster",
                    "is_enabled": True,
                    "custom_description": None,
                    "requires_approval": None,
                    "safety_level": None,
                },
            },
        },
    )

    all_calls = [call for review in stubbed_services["review"] for call in review.edit_op_calls]
    omitted_call, explicit_null_call = all_calls
    assert "custom_description" not in omitted_call
    assert "requires_approval" not in omitted_call
    assert "safety_level" not in omitted_call
    assert "custom_description" in explicit_null_call
    assert "requires_approval" in explicit_null_call
    assert "safety_level" in explicit_null_call
    assert explicit_null_call["custom_description"] is None
    assert explicit_null_call["requires_approval"] is None
    assert explicit_null_call["safety_level"] is None


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.TENANT_ADMIN],
    indirect=True,
)
def test_call_meho_connector_edit_op_surfaces_enable_time_warnings(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``edit_op`` mirrors the REST ``warnings`` field (G0.23-T4 #1630).

    The service layer's enable-time advisories must round-trip through
    the MCP envelope as serialized dicts alongside ``ok: True`` — the
    write landed, warnings or not (MCP↔REST parity).
    """
    client, _op = client_with_operator
    warning = EditOpWarning(
        code="unreplaced_auto_shim",
        connector_class="AutoShim_acme_1_2_acme_rest",
        message="register the per-product Connector subclass",
    )
    monkeypatch.setattr(_FakeReviewService, "edit_op_warnings", [warning])
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_edit_op",
                "arguments": {
                    "connector_id": "acme-rest-1.2",
                    "op_id": "GET:/api/v1/group-0/0",
                    "is_enabled": True,
                },
            },
        },
    )
    assert response.status_code == 200
    payload = _unwrap_text_content(response.json())
    assert payload == {
        "connector_id": "acme-rest-1.2",
        "op_id": "GET:/api/v1/group-0/0",
        "ok": True,
        "warnings": [warning.model_dump(mode="json")],
    }


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.TENANT_ADMIN],
    indirect=True,
)
def test_call_meho_connector_enable_dispatches(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
) -> None:
    """``enable`` calls ReviewService.enable_connector."""
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_enable",
                "arguments": {"connector_id": "vmware-rest-9.0"},
            },
        },
    )
    assert response.status_code == 200
    payload = _unwrap_text_content(response.json())
    assert payload == {
        "connector_id": "vmware-rest-9.0",
        "status": "enabled",
        "ok": True,
    }

    [review] = stubbed_services["review"]
    assert review.enable_calls == ["vmware-rest-9.0"]


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.TENANT_ADMIN],
    indirect=True,
)
def test_call_meho_connector_enable_reads_is_refused(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
) -> None:
    """``enable_reads`` answers -32602 ``reads_by_verb_retired`` with the refusal text."""
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_enable_reads",
                "arguments": {"connector_id": "vmware-rest-9.0", "prefer": "builtin"},
            },
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["error"]["code"] == -32602
    assert "MEHO no longer decides by the HTTP verb" in body["error"]["message"]
    assert "meho connector confirm-group" in body["error"]["message"]
    assert body["error"]["data"] == {
        "error_code": "reads_by_verb_retired",
        "connector_id": "vmware-rest-9.0",
    }
    [review] = stubbed_services["review"]
    assert review.enable_reads_calls == [{"connector_id": "vmware-rest-9.0"}]


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.OPERATOR],
    indirect=True,
)
def test_call_meho_connector_review_forwards_prefer(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
) -> None:
    """#2029: ``meho_connector_review`` forwards ``prefer`` to the service."""
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_review",
                "arguments": {"connector_id": "vmware-rest-9.0", "prefer": "tenant"},
            },
        },
    )
    assert response.status_code == 200
    [review] = stubbed_services["review"]
    assert review.review_kwargs == [{"prefer": "tenant"}]


def test_review_tool_schema_advertises_prefer() -> None:
    """#2029: the review + enable_reads tool schemas declare the ``prefer`` enum.

    The closed-set selector is part of the tool contract an agent reads
    off ``tools/list``; assert both scope-resolving tools advertise the
    ``prefer`` property with the closed ``tenant``/``builtin``/``legacy``
    vocabulary (``legacy`` selects the tenant's old copy under a former
    product name, #4889).
    """
    import meho_backplane.mcp.tools.connector_admin  # noqa: F401  (ensure registration)
    from meho_backplane.mcp.registry import get_tool

    for tool_name in ("meho_connector_review", "meho_connector_enable_reads"):
        registered = get_tool(tool_name)
        assert registered is not None, tool_name
        definition, _handler = registered
        prefer = definition.inputSchema["properties"]["prefer"]
        assert prefer["enum"] == ["tenant", "builtin", "legacy", None]
        assert definition.inputSchema["additionalProperties"] is False


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.OPERATOR],
    indirect=True,
)
def test_call_meho_connector_enable_reads_rejected_for_operator_role(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
) -> None:
    """An operator-role caller guessing the tool name gets a JSON-RPC error."""
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_enable_reads",
                "arguments": {"connector_id": "vmware-rest-9.0"},
            },
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert "error" in body, body
    # JSON-RPC -32602 INVALID_PARAMS per the handlers.py "forbidden" mapping.
    assert body["error"]["code"] == -32602
    assert "forbidden" in body["error"]["message"].lower()
    # The handler never ran — no service call was recorded.
    assert not stubbed_services["review"], (
        "operator role bypassed RBAC and reached the service layer"
    )


@pytest.mark.parametrize(
    "client_with_operator",
    [(TenantRole.TENANT_ADMIN, True)],
    indirect=True,
)
def test_call_meho_connector_delete_defaults_to_global_scope(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
) -> None:
    """``delete`` with ``tenant_id`` omitted targets the built-in scope.

    Pins the #1699 tenant-scope contract on the delete tool: an
    omitted ``tenant_id`` forwards ``None`` (global / built-in) to
    :meth:`ReviewService.delete_connector` — the mirror of the REST
    route, which always forwards the operator's own tenant. The caller
    is a platform_admin: the real service refuses the built-in scope to
    a plain tenant_admin (``test_mcp_connector_delete_builtin_scope``).
    """
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_delete",
                "arguments": {"connector_id": "vmware-rest-9.0"},
            },
        },
    )
    assert response.status_code == 200
    payload = _unwrap_text_content(response.json())
    assert payload == {
        "connector_id": "vmware-rest-9.0",
        "ok": True,
        "deleted": {
            "groups_deleted": 2,
            "operations_deleted": 8,
            "enabled_operations_deleted": 0,
            "class_deregistered": True,
            "registry_only": False,
        },
        "warnings": [],
    }

    [review] = stubbed_services["review"]
    assert review.delete_calls == [
        {"connector_id": "vmware-rest-9.0", "tenant_id": None},
    ]


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.TENANT_ADMIN],
    indirect=True,
)
def test_call_meho_connector_delete_surfaces_enabled_ops_warning(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The enabled-operations advisory rides the MCP response body.

    The REST sibling stays ``204 No Content`` per the task contract,
    so this tool is the structured wire home for the advisory — the
    same MCP↔REST split the ``edit_op`` warnings established
    (G0.23-T4 #1630). The explicit tenant UUID also pins the
    tenant-scoped call shape.
    """
    client, op = client_with_operator
    warning = DeleteConnectorWarning(
        code="enabled_operations_deleted",
        enabled_op_count=3,
        message="connector 'vmware-rest-9.0' still had 3 enabled operation(s).",
    )
    monkeypatch.setattr(
        _FakeReviewService,
        "delete_result",
        DeleteConnectorResult(
            connector_id="vmware-rest-9.0",
            groups_deleted=1,
            operations_deleted=3,
            enabled_operations_deleted=3,
            class_deregistered=False,
            registry_only=False,
            warnings=(warning,),
        ),
    )
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_delete",
                "arguments": {
                    "connector_id": "vmware-rest-9.0",
                    "tenant_id": str(op.tenant_id),
                },
            },
        },
    )
    assert response.status_code == 200
    payload = _unwrap_text_content(response.json())
    assert payload["ok"] is True
    assert payload["deleted"]["enabled_operations_deleted"] == 3
    assert payload["warnings"] == [
        {
            "code": "enabled_operations_deleted",
            "enabled_op_count": 3,
            "message": "connector 'vmware-rest-9.0' still had 3 enabled operation(s).",
        },
    ]

    [review] = stubbed_services["review"]
    assert review.delete_calls == [
        {"connector_id": "vmware-rest-9.0", "tenant_id": op.tenant_id},
    ]


# ---------------------------------------------------------------------------
# RBAC at call time (not just at list time)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.OPERATOR],
    indirect=True,
)
def test_operator_role_cannot_call_tenant_admin_mutator(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
) -> None:
    """A client guessing a hidden tool name gets rejected at the dispatcher."""
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_enable",
                "arguments": {"connector_id": "vmware-rest-9.0"},
            },
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert "error" in body, body
    # JSON-RPC -32602 INVALID_PARAMS per the handlers.py "forbidden" mapping.
    assert body["error"]["code"] == -32602
    assert "forbidden" in body["error"]["message"].lower()

    # The fake service was never constructed — the handler short-
    # circuited at the RBAC re-check before reaching dispatch.
    assert not stubbed_services["review"], (
        "operator role bypassed RBAC and reached the service layer"
    )


# ---------------------------------------------------------------------------
# AmbiguousConnectorScopeError → structured -32602 (#1910)
#
# When a connector_id maps to BOTH a tenant-curated row and a built-in
# row, the shared resolver raises AmbiguousConnectorScopeError. The two
# scope-resolving curation tool (review) must surface it
# as a structured JSON-RPC -32602 carrying the candidate scopes on
# error.data — the same envelope the REST 409 carries — rather than
# falling through the dispatcher's generic catch-all to a bare
# -32603 "internal error: AmbiguousConnectorScopeError" (the #1910
# symptom). Mirrors the spec-error -32602 mapping (#777 / #1534).
# ---------------------------------------------------------------------------


def _ambiguous_scope_error() -> AmbiguousConnectorScopeError:
    """Build the two-candidate (built-in + tenant) ambiguous-scope error.

    Matches the shape ``ReviewService._resolve_existing_scope`` raises
    when a label resolves to both a ``tenant_id IS NULL`` built-in row
    and the operator's own tenant-curated row for the same parsed triple.
    """
    return AmbiguousConnectorScopeError(
        connector_id="vrli-rest-9.0.2",
        candidates=[
            ConnectorScopeCandidate(
                product="vrli",
                version="9.0.2",
                impl_id="vrli-rest",
                tenant_id=None,
            ),
            ConnectorScopeCandidate(
                product="vrli",
                version="9.0.2",
                impl_id="vrli-rest",
                tenant_id=build_operator().tenant_id,
            ),
        ],
    )


def _assert_ambiguous_scope_envelope(data: dict[str, Any] | None) -> None:
    """Assert the ``error.data`` envelope carries the disambiguation hint."""
    assert data is not None
    assert data["detail"] == "connector_scope_ambiguous"
    assert data["connector_id"] == "vrli-rest-9.0.2"
    # Both candidate scopes are surfaced so an agent can re-issue with the
    # disambiguating tenant_id (null for built-in, the operator's UUID for
    # the tenant row) — the structured form of the issue's "pass
    # product/scope=X|Y" ask.
    tenant_ids = {candidate["tenant_id"] for candidate in data["candidates"]}
    assert None in tenant_ids
    assert len(data["candidates"]) == 2


async def test_review_handler_maps_ambiguous_scope_to_invalid_params(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``_review_handler`` raises -32602 (not -32603) with the candidate list."""
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    monkeypatch.setattr(
        _FakeReviewService,
        "raise_on_resolve",
        _ambiguous_scope_error(),
    )
    monkeypatch.setattr(ca_mod, "ReviewService", _FakeReviewService)
    op = build_operator(TenantRole.OPERATOR)

    with pytest.raises(McpInvalidParamsError) as caught:
        await ca_mod._review_handler(
            op,
            {"connector_id": "vrli-rest-9.0.2", "tenant_id": str(op.tenant_id)},
        )

    assert "ambiguous" in str(caught.value).lower()
    _assert_ambiguous_scope_envelope(caught.value.data)


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.OPERATOR],
    indirect=True,
)
def test_call_review_ambiguous_scope_returns_invalid_params_over_the_wire(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end: ``tools/call meho_connector_review`` on an ambiguous label.

    The wire response is a JSON-RPC ``-32602`` (not the bare ``-32603``
    the dispatcher catch-all would emit) carrying the candidate scopes on
    ``error.data`` — proving the #1910 regression is closed at the MCP
    boundary, not just at the handler.
    """
    monkeypatch.setattr(
        _FakeReviewService,
        "raise_on_resolve",
        _ambiguous_scope_error(),
    )
    client, op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_review",
                "arguments": {
                    "connector_id": "vrli-rest-9.0.2",
                    "tenant_id": str(op.tenant_id),
                },
            },
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert "error" in body, body
    assert body["error"]["code"] == -32602
    _assert_ambiguous_scope_envelope(body["error"].get("data"))


# ---------------------------------------------------------------------------
# ConnectorNotFoundError → structured -32602 connector_not_found (#2481)
#
# An unknown or cross-tenant connector_id resolves to no visible row, so
# the shared ReviewService resolver raises ConnectorNotFoundError. Every
# one of the seven meho_connector_* connector_id-taking tools (review /
# edit_group / edit_op / enable / enable_reads / disable / delete) must
# surface it as a JSON-RPC -32602 carrying the bare domain message
# "connector_not_found" — NOT the dispatcher's generic
# -32603 "internal error: ConnectorNotFoundError", which is both the
# wrong class (a well-formed request against a nonexistent name is a
# caller-input problem, not a server bug) and a leak of the Python
# exception class name into the wire contract. Matches the family-wide
# -32602 <thing>_not_found convention (agent_not_found /
# approval_request_not_found / ingest_job_not_found). No data envelope:
# existence is not leaked.
# ---------------------------------------------------------------------------


def _connector_not_found_error() -> ConnectorNotFoundError:
    """Build the not-found error the shared resolver raises for a ghost label."""
    return ConnectorNotFoundError(connector_id="ghost-rest-9.9", tenant_id=None)


#: ``(handler-name, minimal-valid-arguments, required-role)`` for each of
#: the seven ``connector_id``-taking handlers. The role matches the
#: tool's ``required_role`` for realism, though calling the handler
#: directly bypasses the registry gate (enforced at dispatch, not in the
#: handler body).
_NOT_FOUND_HANDLER_CASES: list[tuple[str, dict[str, Any], TenantRole]] = [
    ("_review_handler", {"connector_id": "ghost-rest-9.9"}, TenantRole.OPERATOR),
    (
        "_edit_group_handler",
        {"connector_id": "ghost-rest-9.9", "group_key": "g", "when_to_use": "x"},
        TenantRole.TENANT_ADMIN,
    ),
    (
        "_edit_op_handler",
        {"connector_id": "ghost-rest-9.9", "op_id": "GET:/x", "is_enabled": True},
        TenantRole.TENANT_ADMIN,
    ),
    ("_enable_handler", {"connector_id": "ghost-rest-9.9"}, TenantRole.TENANT_ADMIN),
    ("_disable_handler", {"connector_id": "ghost-rest-9.9"}, TenantRole.TENANT_ADMIN),
    ("_delete_handler", {"connector_id": "ghost-rest-9.9"}, TenantRole.TENANT_ADMIN),
]


@pytest.mark.parametrize(
    ("handler_name", "arguments", "role"),
    _NOT_FOUND_HANDLER_CASES,
    ids=[case[0] for case in _NOT_FOUND_HANDLER_CASES],
)
async def test_connector_handler_maps_not_found_to_invalid_params(
    handler_name: str,
    arguments: dict[str, Any],
    role: TenantRole,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every connector_id-taking handler raises -32602 connector_not_found.

    Proves the bare domain message (no Python class-name leak) and the
    absence of a ``data`` envelope on all seven handlers — the shared
    :func:`raise_invalid_params_for_connector_not_found` mapping.
    """
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    monkeypatch.setattr(
        _FakeReviewService,
        "raise_not_found",
        _connector_not_found_error(),
    )
    monkeypatch.setattr(ca_mod, "ReviewService", _FakeReviewService)
    handler = getattr(ca_mod, handler_name)
    op = build_operator(role)

    with pytest.raises(McpInvalidParamsError) as caught:
        await handler(op, arguments)

    # Bare domain code, exactly — neither the "ConnectorNotFoundError"
    # class name nor the rendered "connector 'x' not found (...)" prose
    # leaks into the wire message.
    assert str(caught.value) == "connector_not_found"
    assert "ConnectorNotFoundError" not in str(caught.value)
    # Existence is not leaked, so no structured envelope is attached.
    assert caught.value.data is None


# ---------------------------------------------------------------------------
# BuiltinConnectorWriteForbiddenError → structured -32602 (#3616 parity)
#
# A tenant_admin without platform_admin mutating a built-in (global) row
# is refused by the service. The six mutating tools (enable / disable /
# enable_reads / edit_op / edit_group / delete) must surface it as a
# JSON-RPC -32602 carrying the structured builtin_connector_write_forbidden
# data envelope the REST 403 ships, NOT the dispatcher's bare -32603 with
# the Python class name. The read tool (review) is not gated on the
# built-in platform seat, so it is excluded.
# ---------------------------------------------------------------------------


def _builtin_write_forbidden_error() -> BuiltinConnectorWriteForbiddenError:
    """Build the forbidden error the service raises for a built-in write."""
    return BuiltinConnectorWriteForbiddenError(connector_id="vmware-rest-9.0")


_FORBIDDEN_HANDLER_CASES: list[tuple[str, dict[str, Any]]] = [
    ("_enable_handler", {"connector_id": "vmware-rest-9.0"}),
    ("_disable_handler", {"connector_id": "vmware-rest-9.0"}),
    (
        "_edit_group_handler",
        {"connector_id": "vmware-rest-9.0", "group_key": "g", "when_to_use": "x"},
    ),
    (
        "_edit_op_handler",
        {"connector_id": "vmware-rest-9.0", "op_id": "GET:/x", "is_enabled": True},
    ),
    ("_delete_handler", {"connector_id": "vmware-rest-9.0"}),
]


@pytest.mark.parametrize(
    ("handler_name", "arguments"),
    _FORBIDDEN_HANDLER_CASES,
    ids=[case[0] for case in _FORBIDDEN_HANDLER_CASES],
)
async def test_mutating_handler_maps_builtin_forbidden_to_invalid_params(
    handler_name: str,
    arguments: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every mutating handler maps the built-in platform gate to -32602 + envelope."""
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    monkeypatch.setattr(
        _FakeReviewService,
        "raise_forbidden",
        _builtin_write_forbidden_error(),
    )
    monkeypatch.setattr(ca_mod, "ReviewService", _FakeReviewService)
    handler = getattr(ca_mod, handler_name)
    op = build_operator(TenantRole.TENANT_ADMIN)

    with pytest.raises(McpInvalidParamsError) as caught:
        await handler(op, arguments)

    # Structured data envelope (the same the REST 403 ships), not a bare
    # -32603 class-name leak.
    assert caught.value.data is not None
    assert caught.value.data["error"] == "builtin_connector_write_forbidden"
    assert caught.value.data["connector_id"] == "vmware-rest-9.0"
    assert "BuiltinConnectorWriteForbiddenError" not in str(caught.value)


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.OPERATOR],
    indirect=True,
)
def test_call_review_not_found_returns_invalid_params_over_the_wire(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end: ``tools/call meho_connector_review`` on a ghost label.

    The wire response is a JSON-RPC ``-32602 connector_not_found`` (not
    the bare ``-32603 "internal error: ConnectorNotFoundError"`` the
    dispatcher catch-all would emit) — proving the #2481 gap is closed at
    the MCP boundary, not just at the handler, with no class-name leak
    anywhere in the envelope.
    """
    monkeypatch.setattr(
        _FakeReviewService,
        "raise_not_found",
        _connector_not_found_error(),
    )
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_review",
                "arguments": {"connector_id": "ghost-rest-9.9"},
            },
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert "error" in body, body
    assert body["error"]["code"] == -32602
    assert body["error"]["message"] == "connector_not_found"
    assert body["error"].get("data") is None
    # No Python class name leaks anywhere in the wire response.
    assert "ConnectorNotFoundError" not in json.dumps(body)


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.TENANT_ADMIN],
    indirect=True,
)
def test_call_delete_not_found_returns_invalid_params_over_the_wire(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end: ``tools/call meho_connector_delete`` on a ghost label.

    Covers a write-class handler over the wire (the read path is proven
    by the review case above), closing the mutator half of the #2481 gap.
    """
    monkeypatch.setattr(
        _FakeReviewService,
        "raise_not_found",
        _connector_not_found_error(),
    )
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_delete",
                "arguments": {"connector_id": "ghost-rest-9.9"},
            },
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert "error" in body, body
    assert body["error"]["code"] == -32602
    assert body["error"]["message"] == "connector_not_found"
    assert body["error"].get("data") is None
    assert "ConnectorNotFoundError" not in json.dumps(body)


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.TENANT_ADMIN],
    indirect=True,
)
def test_call_delete_in_use_returns_invalid_params_listing_users(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#5027: a refused delete answers -32602 with the connector_in_use envelope."""
    client, op = client_with_operator
    user = ConnectorUser(
        kind="sensor",
        id=str(uuid.uuid4()),
        name="disk-free",
        op_id="GET:/disks",
        tenant_id=op.tenant_id,
    )
    monkeypatch.setattr(
        _FakeReviewService,
        "raise_not_found",
        ConnectorInUseError(connector_id="vmware-rest-9.0", users=[user]),
    )
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_delete",
                "arguments": {"connector_id": "vmware-rest-9.0"},
            },
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["error"]["code"] == -32602
    assert "sensor 'disk-free'" in body["error"]["message"]
    data = body["error"]["data"]
    assert data["detail"] == "connector_in_use"
    assert data["users"] == [user.as_dict()]
    assert "ConnectorInUseError" not in json.dumps(body)


# ---------------------------------------------------------------------------
# edit_op / edit_group ValueError → structured -32602 (#2488)
#
# A no-editable-field edit_op/edit_group call
# raises a plain ValueError in the service layer. The MCP handlers map it
# to a JSON-RPC -32602 carrying the service message — REST-400 parity —
# instead of falling through the dispatcher's catch-all as a bare
# -32603 "internal error: ValueError" that leaks the Python class name.
# The REST siblings already return 400 for the identical ValueError.
# ---------------------------------------------------------------------------


_EDIT_VALUE_ERROR_HANDLER_CASES: list[tuple[str, dict[str, Any], str]] = [
    (
        "_edit_op_handler",
        {"connector_id": "vmware-rest-9.0", "op_id": "GET:/x"},
        "edit_op requires at least one of custom_description, safety_level, "
        "requires_approval, is_enabled, llm_instructions",
    ),
    (
        "_edit_group_handler",
        {"connector_id": "vmware-rest-9.0", "group_key": "g"},
        "edit_group requires at least one of when_to_use or name",
    ),
]


@pytest.mark.parametrize(
    ("handler_name", "arguments", "message"),
    _EDIT_VALUE_ERROR_HANDLER_CASES,
    ids=["edit_op_no_field", "edit_group_no_field"],
)
async def test_edit_handler_maps_value_error_to_invalid_params(
    handler_name: str,
    arguments: dict[str, Any],
    message: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``edit_op`` / ``edit_group`` map a caller-input ValueError to -32602.

    Proves the service message is forwarded verbatim (it names the
    editable fields, so it is load-bearing) with no ``data`` envelope and
    no ``"ValueError"`` class-name leak — the shared
    :func:`raise_invalid_params_for_edit_value_error` mapping.
    """
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    monkeypatch.setattr(_FakeReviewService, "raise_value_error", ValueError(message))
    monkeypatch.setattr(ca_mod, "ReviewService", _FakeReviewService)
    handler = getattr(ca_mod, handler_name)
    op = build_operator(TenantRole.TENANT_ADMIN)

    with pytest.raises(McpInvalidParamsError) as caught:
        await handler(op, arguments)

    assert str(caught.value) == message
    assert "ValueError" not in str(caught.value)
    assert caught.value.data is None


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.TENANT_ADMIN],
    indirect=True,
)
def test_call_edit_op_no_field_returns_invalid_params_over_the_wire(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end: ``tools/call meho_connector_edit_op`` with no editable field.

    The wire response is a JSON-RPC ``-32602`` whose message names the
    editable fields (not the dispatcher's bare ``-32603 "internal error:
    ValueError"``) — the #2488 gap closed at the MCP boundary, with no
    class-name leak anywhere in the envelope.
    """
    message = (
        "edit_op requires at least one of custom_description, safety_level, "
        "requires_approval, is_enabled, llm_instructions"
    )
    monkeypatch.setattr(_FakeReviewService, "raise_value_error", ValueError(message))
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_edit_op",
                "arguments": {"connector_id": "vmware-rest-9.0", "op_id": "GET:/x"},
            },
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert "error" in body, body
    assert body["error"]["code"] == -32602
    assert "requires at least one" in body["error"]["message"]
    assert body["error"].get("data") is None
    assert "ValueError" not in json.dumps(body)


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.TENANT_ADMIN],
    indirect=True,
)
def test_call_edit_group_no_field_returns_invalid_params_over_the_wire(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    stubbed_services: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end: ``tools/call meho_connector_edit_group`` with no editable field.

    Covers the edit_group half of the #2488 gap over the wire — the same
    -32602 mapping, closing the no-fields leak the task calls out as
    shared between the two edit tools.
    """
    message = "edit_group requires at least one of when_to_use or name"
    monkeypatch.setattr(_FakeReviewService, "raise_value_error", ValueError(message))
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "meho_connector_edit_group",
                "arguments": {"connector_id": "vmware-rest-9.0", "group_key": "g"},
            },
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert "error" in body, body
    assert body["error"]["code"] == -32602
    assert "requires at least one" in body["error"]["message"]
    assert body["error"].get("data") is None
    assert "ValueError" not in json.dumps(body)


# ---------------------------------------------------------------------------
# LegacyTenantConnectorCopyError → structured -32602 (#4889)
#
# The operator's tenant has rows for the connector_id only under a former
# product name. The six review / mutate tools must surface the service's
# refusal as a JSON-RPC -32602 carrying the connector_legacy_tenant_copy
# data envelope the REST 409 ships, with the message that names the old
# copy and the way out. Delete is the way out and never raises it.
# ---------------------------------------------------------------------------


def _legacy_copy_error() -> LegacyTenantConnectorCopyError:
    return LegacyTenantConnectorCopyError(
        connector_id="vrli-rest-9.0",
        legacy_product="vcf-logs",
        product="vrli",
        tenant_id=build_operator().tenant_id,
    )


_LEGACY_COPY_HANDLER_CASES: list[tuple[str, dict[str, Any], TenantRole]] = [
    ("_review_handler", {"connector_id": "vrli-rest-9.0"}, TenantRole.OPERATOR),
    (
        "_edit_group_handler",
        {"connector_id": "vrli-rest-9.0", "group_key": "g", "when_to_use": "x"},
        TenantRole.TENANT_ADMIN,
    ),
    (
        "_edit_op_handler",
        {"connector_id": "vrli-rest-9.0", "op_id": "GET:/x", "is_enabled": True},
        TenantRole.TENANT_ADMIN,
    ),
    ("_enable_handler", {"connector_id": "vrli-rest-9.0"}, TenantRole.TENANT_ADMIN),
    ("_disable_handler", {"connector_id": "vrli-rest-9.0"}, TenantRole.TENANT_ADMIN),
]


@pytest.mark.parametrize(
    ("handler_name", "arguments", "role"),
    _LEGACY_COPY_HANDLER_CASES,
    ids=[case[0] for case in _LEGACY_COPY_HANDLER_CASES],
)
async def test_connector_handler_maps_legacy_tenant_copy_to_invalid_params(
    handler_name: str,
    arguments: dict[str, Any],
    role: TenantRole,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    monkeypatch.setattr(_FakeReviewService, "raise_legacy_copy", _legacy_copy_error())
    monkeypatch.setattr(ca_mod, "ReviewService", _FakeReviewService)
    handler = getattr(ca_mod, handler_name)
    op = build_operator(role)

    with pytest.raises(McpInvalidParamsError) as caught:
        await handler(op, arguments)

    message = str(caught.value)
    assert "vcf-logs" in message
    assert "meho connector delete vrli-rest-9.0" in message
    assert "not yet ingested" not in message
    assert "connector ingest" not in message
    assert "LegacyTenantConnectorCopyError" not in message
    data = caught.value.data
    assert data is not None
    assert data["detail"] == "connector_legacy_tenant_copy"
    assert data["connector_id"] == "vrli-rest-9.0"
    assert data["legacy_product"] == "vcf-logs"
    assert data["product"] == "vrli"


# ---------------------------------------------------------------------------
# meho_connector_list ``target``: which connectors fit one target
# ---------------------------------------------------------------------------


class _FitConnector(Connector):
    """A registry entry for the fit tests; nothing is ever called on it."""

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:  # type: ignore[override]
        raise NotImplementedError


class _Vmware9(_FitConnector):
    product = "vmware"
    supported_version_range = ">=9.0,<10.0"


class _Vmware8(_FitConnector):
    product = "vmware"
    supported_version_range = ">=8.0,<9.0"


class _NsxA(_FitConnector):
    product = "nsx"
    supported_version_range = ">=4.0,<5.0"


class _NsxB(_FitConnector):
    product = "nsx"
    supported_version_range = ">=4.0,<5.0"


class _Argo3(_FitConnector):
    product = "argo"
    supported_version_range = ">=3.0,<4.0"


class _Gitea2(_FitConnector):
    """A connector whose catalog checks the target itself: 2.x only."""

    product = "gitea"
    supported_version_range = ">=2.0,<3.0"
    enforces_catalog_target_compatibility = True

    @classmethod
    def catalog_target_incompatibility(
        cls,
        *,
        descriptor_source_kind: str,
        target_product: str | None,
        target_version: str | None,
        selected_target_connector: type[Connector] | None,
    ) -> str | None:
        if target_version is not None and target_version.startswith("2."):
            return None
        return "this catalog serves gitea 2.x only"


_FIT_REGISTRY: dict[tuple[str, str, str], type[Connector]] = {
    ("vmware", "9.0", "vmware-rest"): _Vmware9,
    ("vmware", "8.0", "vmware-rest"): _Vmware8,
    ("nsx", "4.x", "nsx-a"): _NsxA,
    ("nsx", "4.x", "nsx-b"): _NsxB,
    ("argo", "3.x", "argo-api"): _Argo3,
    # The entry that accepts every version, as many typed connectors have.
    ("argo", "", ""): _Argo3,
    ("gitea", "2.x", "gitea-api"): _Gitea2,
    ("gitea", "", ""): _Gitea2,
}


def _fit_row(product: str, version: str, impl_id: str) -> ConnectorListItem:
    return ConnectorListItem(
        connector_id=f"{impl_id}-{version}",
        product=product,
        version=version,
        impl_id=impl_id,
        tenant_id=None,
        group_count=1,
        staged_group_count=0,
        enabled_group_count=1,
        disabled_group_count=0,
        operation_count=3,
        enabled_operation_count=3,
    )


_FIT_ROWS = [_fit_row(*key) for key in _FIT_REGISTRY if key[1]] + [
    _fit_row("harbor", "2.x", "harbor-rest")
]


def _fit_target(
    name: str,
    product: str,
    *,
    probed: str | None = None,
    asserted: str | None = None,
    preferred_impl_id: str | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        name=name,
        product=product,
        fingerprint={"version": probed} if probed else None,
        version=asserted,
        preferred_impl_id=preferred_impl_id,
    )


_FIT_TARGETS = {
    "vc-new": _fit_target("vc-new", "vmware", probed="9.0.2"),
    "vc-fresh": _fit_target("vc-fresh", "vmware"),
    "fw-one": _fit_target("fw-one", "firewall", asserted="7.2"),
    "nsx-one": _fit_target("nsx-one", "nsx", probed="4.1.2"),
    "nsx-pinned": _fit_target("nsx-pinned", "nsx", probed="4.1.2", preferred_impl_id="nsx-b"),
    "argo-old": _fit_target("argo-old", "argo", probed="2.9.1"),
    "gitea-new": _fit_target("gitea-new", "gitea", probed="2.1.0"),
    "gitea-old": _fit_target("gitea-old", "gitea", probed="1.9.0"),
}


@pytest.fixture
def fit_world(monkeypatch: pytest.MonkeyPatch) -> None:
    """Point the resolver at the fit registry, and the list at the fit rows."""
    import meho_backplane.connectors.resolver as resolver_mod
    import meho_backplane.mcp.tools.connector_admin as ca_mod
    import meho_backplane.operations._catalog_guard as guard_mod

    async def _rows(**_kwargs: Any) -> list[ConnectorListItem]:
        return list(_FIT_ROWS)

    async def _load(_operator: Operator, name: str) -> Any:
        return _FIT_TARGETS[name]

    monkeypatch.setattr(resolver_mod, "connectors_for_tenant", lambda _tenant: dict(_FIT_REGISTRY))
    monkeypatch.setattr(ca_mod, "get_connector_v2", lambda *key: _FIT_REGISTRY.get(key))
    monkeypatch.setattr(guard_mod, "get_connector_v2", lambda *key: _FIT_REGISTRY.get(key))
    monkeypatch.setattr(ca_mod, "list_ingested_connectors", _rows)
    monkeypatch.setattr(ca_mod, "_load_target", _load)


def test_connector_list_schema_target_is_optional() -> None:
    """``target`` is a new optional property; the schema stays strict."""
    from meho_backplane.mcp.registry import get_tool

    entry = get_tool("meho_connector_list")
    assert entry is not None
    definition, _handler = entry
    schema = definition.inputSchema
    assert schema["properties"]["target"]["type"] == "string"
    assert schema["required"] == []
    assert schema["additionalProperties"] is False


async def test_connector_list_without_target_has_no_target_fit(fit_world: None) -> None:
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    result = await ca_mod.list_connector_rows(build_operator(TenantRole.OPERATOR), {})

    assert set(result) == {"connectors"}
    assert len(result["connectors"]) == len(_FIT_ROWS)


@pytest.mark.parametrize(
    ("target", "expected_result", "expected_ids"),
    [
        ("vc-new", "compatible", ["vmware-rest-9.0"]),
        ("vc-fresh", "fingerprint_unknown", ["vmware-rest-9.0", "vmware-rest-8.0"]),
        ("fw-one", "no_connector", []),
        ("nsx-one", "ambiguous", ["nsx-a-4.x", "nsx-b-4.x"]),
    ],
)
async def test_connector_list_target_fit_buckets(
    fit_world: None,
    target: str,
    expected_result: str,
    expected_ids: list[str],
) -> None:
    """One target per resolver outcome; the rows are the candidates."""
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    result = await ca_mod.list_connector_rows(
        build_operator(TenantRole.OPERATOR), {"target": target}
    )

    assert result["target_fit"]["result"] == expected_result
    assert result["target_fit"]["target"] == target
    assert [row["connector_id"] for row in result["connectors"]] == expected_ids


async def test_connector_list_target_fit_versions(fit_world: None) -> None:
    """The summary shows the version MEHO uses, probed before asserted."""
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    op = build_operator(TenantRole.OPERATOR)
    probed = await ca_mod.list_connector_rows(op, {"target": "vc-new"})
    asserted = await ca_mod.list_connector_rows(op, {"target": "fw-one"})
    unknown = await ca_mod.list_connector_rows(op, {"target": "vc-fresh"})

    assert probed["target_fit"]["version"] == "9.0.2"
    assert asserted["target_fit"]["version"] == "7.2"
    assert unknown["target_fit"]["version"] is None
    assert "Probe the target" in unknown["target_fit"]["hint"]


async def test_connector_list_target_fit_selects_nothing(fit_world: None) -> None:
    """The answer lists candidates and never names a chosen connector."""
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    op = build_operator(TenantRole.OPERATOR)
    tied = await ca_mod.list_connector_rows(op, {"target": "nsx-one"})
    pinned = await ca_mod.list_connector_rows(op, {"target": "nsx-pinned"})

    for result in (tied, pinned):
        assert set(result["target_fit"]) == {
            "target",
            "product",
            "version",
            "preferred_impl_id",
            "result",
            "hint",
        }
    assert tied["target_fit"]["preferred_impl_id"] is None
    assert "preferred_impl_id" in tied["target_fit"]["hint"]
    # The pin breaks the tie for a call, but the list still shows both.
    assert pinned["target_fit"]["result"] == "compatible"
    assert pinned["target_fit"]["preferred_impl_id"] == "nsx-b"
    assert [row["connector_id"] for row in pinned["connectors"]] == ["nsx-a-4.x", "nsx-b-4.x"]


async def test_connector_list_target_fit_through_every_version_entry(fit_world: None) -> None:
    """A version outside every range still runs; the rows are never empty.

    The resolver picks the class's entry that accepts every version. No
    listed row is that entry, so the rows are the listed rows of the same
    class, and the hint says the version is outside their range.
    """
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    result = await ca_mod.list_connector_rows(
        build_operator(TenantRole.OPERATOR), {"target": "argo-old"}
    )

    assert result["target_fit"]["result"] == "compatible"
    assert [row["connector_id"] for row in result["connectors"]] == ["argo-api-3.x"]
    assert "outside the version range" in result["target_fit"]["hint"]


@pytest.mark.parametrize("target", ["vc-new", "argo-old"])
async def test_connector_list_target_fit_hidden_by_filter(fit_world: None, target: str) -> None:
    """When a filter hides the connector a call would use, it is not ``compatible``."""
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    result = await ca_mod.list_connector_rows(
        build_operator(TenantRole.OPERATOR), {"target": target, "product": "harbor"}
    )

    assert result["connectors"] == []
    assert result["target_fit"]["result"] == "no_connector"
    assert "filter may hide" in result["target_fit"]["hint"]


async def test_connector_list_target_with_filters(fit_world: None) -> None:
    """``product`` and ``detail`` still apply to the rows that fit."""
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    result = await ca_mod.list_connector_rows(
        build_operator(TenantRole.OPERATOR),
        {"target": "vc-fresh", "product": "harbor", "detail": "full"},
    )

    assert result["connectors"] == []
    assert result["target_fit"]["result"] == "fingerprint_unknown"


async def test_connector_list_target_fit_checks_the_catalog_guard(fit_world: None) -> None:
    """A row whose catalog refuses the target is not shown as fitting.

    ``gitea-old`` is outside the 2.x range, so the resolver picks the entry
    that accepts every version, but the catalog's own check refuses 1.9: a
    call fails with ``unqualified_target_version``. ``gitea-new`` passes.
    """
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    op = build_operator(TenantRole.OPERATOR)
    refused = await ca_mod.list_connector_rows(op, {"target": "gitea-old"})
    accepted = await ca_mod.list_connector_rows(op, {"target": "gitea-new"})

    assert refused["connectors"] == []
    assert refused["target_fit"]["result"] == "no_connector"
    assert "do not accept the target's version" in refused["target_fit"]["hint"]
    assert accepted["target_fit"]["result"] == "compatible"
    assert [row["connector_id"] for row in accepted["connectors"]] == ["gitea-api-2.x"]


async def test_connector_list_unknown_target_is_invalid_params(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A target name that is not in the tenant is -32602 ``no_target``."""
    import meho_backplane.mcp.tools.connector_admin as ca_mod
    from meho_backplane.targets.resolver import TargetNotFoundError

    seen: dict[str, Any] = {}

    async def _rows(**_kwargs: Any) -> list[ConnectorListItem]:
        return list(_FIT_ROWS)

    async def _missing(_session: Any, tenant_id: uuid.UUID, query: str) -> Any:
        seen["tenant_id"] = tenant_id
        raise TargetNotFoundError(query, [])

    class _Session:
        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

    monkeypatch.setattr(ca_mod, "list_ingested_connectors", _rows)
    monkeypatch.setattr(ca_mod, "resolve_target", _missing)
    monkeypatch.setattr(ca_mod, "get_sessionmaker", lambda: _Session)
    op = build_operator(TenantRole.OPERATOR)

    with pytest.raises(McpInvalidParamsError) as caught:
        await ca_mod.list_connector_rows(op, {"target": "no-such-target"})

    assert seen["tenant_id"] == op.tenant_id
    assert caught.value.data is not None
    assert caught.value.data["error_code"] == "no_target"
    assert caught.value.data["query"] == "no-such-target"


async def test_reduced_connector_list_keeps_target_fit(monkeypatch: pytest.MonkeyPatch) -> None:
    """A list long enough for a handle still carries ``target_fit``."""
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    reduced_inputs: list[dict[str, Any]] = []

    class _Handle:
        def model_dump(self, mode: str) -> dict[str, Any]:
            return {"id": "h1"}

    class _Reducer:
        async def reduce(self, rows: dict[str, Any], *_args: Any) -> tuple[dict[str, Any], Any]:
            reduced_inputs.append(rows)
            return {"summary": "many rows"}, _Handle()

    monkeypatch.setattr(ca_mod, "_CONNECTOR_LIST_REDUCER", _Reducer())
    fit = {"result": "compatible"}

    result = await ca_mod.reduce_connector_list(
        build_operator(TenantRole.OPERATOR), {"connectors": [], "target_fit": fit}
    )

    assert reduced_inputs == [{"connectors": []}]
    assert result == {"summary": "many rows", "target_fit": fit, "handle": {"id": "h1"}}


@pytest.mark.parametrize(
    "client_with_operator",
    [TenantRole.OPERATOR],
    indirect=True,
)
def test_call_meho_connector_list_with_target_over_the_wire(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    fit_world: None,
) -> None:
    """``tools/call`` accepts ``target`` and returns ``target_fit``."""
    client, _op = client_with_operator
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "meho_connector_list", "arguments": {"target": "vc-new"}},
        },
    )
    assert response.status_code == 200
    payload = _unwrap_text_content(response.json())
    assert payload["target_fit"]["result"] == "compatible"
    assert [row["connector_id"] for row in payload["connectors"]] == ["vmware-rest-9.0"]


# ---------------------------------------------------------------------------
# The review answer has category and labels on every install
# ---------------------------------------------------------------------------

#: The keys of one op in the review answer before ``category`` / ``labels``.
_REVIEW_OP_KEYS: frozenset[str] = frozenset(
    {
        "op_id",
        "summary",
        "description",
        "custom_description",
        "safety_level",
        "requires_approval",
        "is_enabled",
        "tags",
        "needs_reingest",
        "classified_safety_level",
        "classified_requires_approval",
        "token_call_waits",
        "tenant_enabled",
    },
)


def _classified_op(op_id: str) -> ConnectorReviewOp:
    return ConnectorReviewOp(
        op_id=op_id,
        summary="List the VMs",
        description=None,
        custom_description=None,
        safety_level="safe",
        requires_approval=False,
        is_enabled=True,
        tags=["vm"],
        category="compute",
        labels={"team": "ops"},
    )


def _classified_payload() -> ConnectorReviewPayload:
    """A review payload with one grouped and one ungrouped op, both classified."""
    return ConnectorReviewPayload(
        connector_id="vmware-rest-9.0",
        product="vmware",
        version="9.0",
        impl_id="vmware-rest",
        tenant_id=None,
        groups=[
            ConnectorReviewGroup(
                group_key="vm-lifecycle",
                name="VM Lifecycle",
                when_to_use="Use for VM CRUD ops.",
                review_status="staged",
                op_count=1,
                ops=[_classified_op("vm.list")],
            ),
        ],
        total_op_count=1,
        ungrouped_op_count=1,
        ungrouped_ops=[_classified_op("vm.get")],
    )


class _ClassifiedReviewService:
    def __init__(self, operator: Operator) -> None:
        del operator

    async def get_review_payload(self, *args: Any, **kwargs: Any) -> ConnectorReviewPayload:
        del args, kwargs
        return _classified_payload()


@pytest.fixture
def classified_review(monkeypatch: pytest.MonkeyPatch) -> Iterator[ConnectorReviewPayload]:
    """Stub the review service; yield the payload it answers with."""
    import meho_backplane.mcp.tools.connector_admin as ca_mod
    from meho_backplane.settings import get_settings

    monkeypatch.setattr(ca_mod, "ReviewService", _ClassifiedReviewService)
    yield _classified_payload()
    get_settings.cache_clear()


async def test_review_answer_has_classification_fields_on_every_install(
    classified_review: ConnectorReviewPayload,
) -> None:
    """Each op carries its ``category`` and ``labels``."""
    import meho_backplane.mcp.tools.connector_admin as ca_mod

    answer = await ca_mod._review_handler(
        build_operator(TenantRole.OPERATOR),
        {"connector_id": "vmware-rest-9.0"},
    )

    assert answer == classified_review.model_dump(mode="json")
    for op in [answer["groups"][0]["ops"][0], answer["ungrouped_ops"][0]]:
        assert set(op) == _REVIEW_OP_KEYS | {"category", "labels"}
        assert op["category"] == "compute"
        assert op["labels"] == {"team": "ops"}
