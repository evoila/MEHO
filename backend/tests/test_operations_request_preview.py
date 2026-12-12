# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for the read-only dispatch request preview (#1683).

G0.24 follow-up (#1683) -- the observability counterpart to T5 #1656
(requestBody unwrap) and T4 #1649 (structured 4xx error shape). When an
ingested-L2 **write** dispatch fails upstream, an operator could not read
back what meho put on the wire: the audit row persists only a hashed
``params_hash``. This surface returns the literal would-be HTTP request
(``{method, resolved_path, query, redacted_body}``) WITHOUT dispatching.

Acceptance criteria covered:

* **AC1** -- a read-only preview path resolves an op + params to the
  literal request (method + substituted path + query + redacted body) and
  returns it WITHOUT dispatching. A gh-rest issue-create preview shows
  ``POST`` + ``/repos/{owner}/{repo}/issues`` + body ``{"title": "…"}``.
  Proven the connector's HTTP transport is never called.
* **AC2** -- redaction reuses the existing connector-boundary pipeline: a
  body field the redactor masks (a labelled credential under the
  default-safe policy; a UUID under a registered override) is masked in
  the preview. No new raw-secret surface.
* **AC3** -- the persisted audit row is unchanged: a preview writes **no**
  ``AuditLog`` row (regression).
* **AC4** -- the error-echo option is **deferred** (see the module-level
  note in :mod:`meho_backplane.operations._request_preview` and the PR
  body): the dedicated read-only preview is the diagnosis surface; the
  4xx error's ``extras`` is not extended in this change.

Plus scope boundaries: a ``typed`` / ``composite`` op (no single literal
HTTP request) returns ``status="unavailable"``; ``invalid_params`` /
``unknown_op`` come back as structured envelopes; the previewed request
matches what ``dispatch_ingested`` actually sends (shared-resolver
regression); REST + MCP parity over the shared meta-tool funnel.

Mirrors the sibling #1649 ``test_operations_connector_http_403`` fixtures
(in-memory SQLite via the autouse-migrated engine, connector registry +
dispatcher-cache reset, deterministic embedding stub).
"""

from __future__ import annotations

import textwrap
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.adapters import HttpConnector
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPermission, AuditLog, EndpointDescriptor, Tenant
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import register_typed_operation, reset_dispatcher_caches
from meho_backplane.operations._composite_preview import PLAN_NOT_SHOWN_NOTE
from meho_backplane.operations._handler_resolve import get_or_create_connector_instance
from meho_backplane.operations._preview import (
    _PREVIEW_BUILDERS,
    PreviewContext,
    register_preview_builder,
)
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.meta_tools import preview_operation
from meho_backplane.redaction import clear_overrides, parse_policy, register_policy
from meho_backplane.settings import get_settings
from tests._confirmed_facts import confirmed_facts

_TENANT: UUID = UUID("00000000-0000-0000-0000-0000000016b3")


# ---------------------------------------------------------------------------
# Fixtures (the sibling dispatcher-test pattern)
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` requires for this module."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    """Reset dispatcher caches + connector registry + redaction overrides."""
    reset_dispatcher_caches()
    clear_registry()
    clear_overrides()
    yield
    reset_dispatcher_caches()
    clear_registry()
    clear_overrides()


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    """Deterministic embedding stub so descriptor inserts don't pull ONNX."""
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    """Yield an :class:`AsyncSession` against the autouse-migrated engine."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        yield s


def _make_operator(
    *,
    sub: str = "op-preview",
    principal_kind: PrincipalKind = PrincipalKind.USER,
    client_id: str | None = None,
) -> Operator:
    """Construct an :class:`Operator` directly -- no JWT round-trip.

    Defaults to a person (``PrincipalKind.USER``); pass
    ``principal_kind=PrincipalKind.AGENT`` plus the ``agent:<name>``
    ``client_id`` a grant is keyed on to exercise the agent gate (#4923).
    """
    return Operator(
        sub=sub,
        name="Request-Preview Test Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=principal_kind,
        client_id=client_id,
    )


class _FakeFingerprint:
    """Duck-typed fingerprint for resolver lookups."""

    def __init__(self, version: str | None = None) -> None:
        self.version = version


class _FakeTarget:
    """Minimal target shape the resolver / dispatcher / connectors read."""

    def __init__(
        self,
        *,
        product: str = "gh",
        version: str | None = "3",
        name: str = "gh-target",
        host: str = "api.github.com",
        port: int = 443,
        auth_model: str | None = "shared_service_account",
    ) -> None:
        self.product = product
        self.fingerprint = _FakeFingerprint(version=version)
        self.preferred_impl_id: str | None = None
        self.id: UUID = uuid.uuid4()
        self.name = name
        self.host = host
        self.port = port
        self.auth_model = auth_model
        self.secret_ref: str | None = None
        self.fqdn: str | None = None


class _RecordingHttpConnector(HttpConnector):
    """Connector whose write/read transport records calls instead of sending.

    The preview path must resolve the request WITHOUT touching the HTTP
    transport. These ``_post_json`` / ``_request_json`` overrides append to
    :attr:`calls` and would return a sentinel if ever reached -- a non-empty
    ``calls`` list after a preview is the AC1 failure signal (the preview
    dispatched).
    """

    product = "gh"
    accepts_ingested_operations = True
    version = "3"
    impl_id = "gh-rest"
    supported_version_range = ">=3,<4"
    priority = 1

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[dict[str, Any]] = []

    async def _post_json(
        self,
        target: Any,
        path: str,
        *,
        operator: Operator,
        verb: str = "POST",
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        self.calls.append({"verb": "POST", "path": path, "params": params, "json": json})
        return {"sent": True}

    async def _request_json(
        self,
        target: Any,
        method: str,
        path: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        self.calls.append({"verb": method, "path": path, "params": params, "json": json})
        return {"sent": True}

    async def fingerprint(  # type: ignore[override]
        self,
        target: Any,
        operator: Operator | None = None,
    ) -> FingerprintResult:
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(  # type: ignore[override]
        self,
        target: Any,
        op_id: str,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        raise NotImplementedError


def _register_recording_gh_connector() -> _RecordingHttpConnector:
    """Register :class:`_RecordingHttpConnector` under ``gh-rest-3`` + return the singleton.

    The v2 registry stores the **class**; the dispatcher / preview resolve
    the **cached instance** via :func:`get_or_create_connector_instance`.
    Returning that same singleton lets a test assert on its ``calls`` list
    -- a non-empty ``calls`` after a preview is the AC1 "it dispatched"
    failure signal.
    """
    register_connector_v2(
        product="gh",
        version="3",
        impl_id="gh-rest",
        cls=_RecordingHttpConnector,
    )
    connector = get_or_create_connector_instance(_RecordingHttpConnector)
    assert isinstance(connector, _RecordingHttpConnector)
    return connector


async def _insert_ingested_descriptor(
    *,
    session: AsyncSession,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
    embedding: list[float],
    method: str = "POST",
    path: str = "/repos/{owner}/{repo}/issues",
    parameter_schema: dict[str, Any] | None = None,
    safety_level: str = "safe",
    requires_approval: bool = False,
) -> None:
    """Seed one enabled ``source_kind='ingested'`` descriptor row.

    Default ``parameter_schema`` models a gh-rest issue-create: ``owner`` /
    ``repo`` as ``x-meho-param-loc: path`` and ``body`` as
    ``x-meho-param-loc: body`` (the single requestBody container param
    #1656 unwraps), so the preview substitutes the path and unwraps the
    body exactly as the real dispatch would.
    """
    if parameter_schema is None:
        parameter_schema = {
            "type": "object",
            "properties": {
                "owner": {"type": "string", "x-meho-param-loc": "path"},
                "repo": {"type": "string", "x-meho-param-loc": "path"},
                "body": {"type": "object", "x-meho-param-loc": "body"},
            },
        }
    descriptor = EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
        source_kind="ingested",
        method=method,
        path=path,
        handler_ref=None,
        summary="Create issue.",
        description="Ingested write test op.",
        tags=[],
        parameter_schema=parameter_schema,
        response_schema=None,
        llm_instructions=None,
        safety_level=safety_level,
        requires_approval=requires_approval,
        is_enabled=True,
        embedding=embedding,
        custom_description=None,
        custom_notes=None,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        # A person confirmed its facts, so the call does not wait for that: a
        # read when the test stores the row as ``safe``, else by its method.
        **confirmed_facts("GET" if safety_level == "safe" else method),
    )
    session.add(descriptor)
    await session.commit()


async def _assert_no_audit_rows(path: str) -> None:
    """AC3 regression: the preview wrote no ``AuditLog`` row for *path*."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        rows = (await fresh.execute(select(AuditLog).where(AuditLog.path == path))).scalars().all()
    assert rows == [], f"preview must not persist an audit row; found {len(rows)}"


# ---------------------------------------------------------------------------
# AC1 -- the literal request, without dispatching
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_preview_gh_issue_create_returns_literal_request_without_dispatching(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """AC1: gh-rest issue-create preview -> POST + substituted path + unwrapped body.

    The keystone acceptance criterion: a preview of the gh-rest
    issue-create op resolves to ``POST`` + ``/repos/{owner}/{repo}/issues``
    (placeholders substituted) + body ``{"title": "…"}`` (the requestBody
    container unwrapped, #1656) and returns it WITHOUT calling the
    connector's HTTP transport.
    """
    connector = _register_recording_gh_connector()
    await _insert_ingested_descriptor(
        session=session,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id="POST:/repos/{owner}/{repo}/issues",
        embedding=stub_embedding_service.encode_one.return_value,
    )

    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id="POST:/repos/{owner}/{repo}/issues",
        target=_FakeTarget(name="gh-prod"),
        params={
            "owner": "evoila",
            "repo": "meho",
            "body": {"title": "diagnose me"},
        },
    )

    assert envelope["status"] == "ok"
    assert envelope["op_id"] == "POST:/repos/{owner}/{repo}/issues"
    assert envelope["connector_id"] == "gh-rest-3"
    assert envelope["source_kind"] == "ingested"
    assert envelope["method"] == "POST"
    # Placeholders substituted to the literal path.
    assert envelope["resolved_path"] == "/repos/evoila/meho/issues"
    # requestBody container unwrapped (#1656) -- NOT {"body": {"title": ...}}.
    assert envelope["redacted_body"] == {"title": "diagnose me"}
    assert envelope["query"] is None
    # #3973 / #4923: the descriptor's approval facts and the policy verdict
    # ride along (advisory, unhashed).
    assert envelope["safety_level"] == "safe"
    assert envelope["requires_approval"] is False
    assert envelope["policy_verdict"] == "auto-execute"
    assert envelope["policy_reason"] is None

    # AC1: nothing was dispatched -- the HTTP transport was never reached.
    assert connector.calls == []
    # AC3: no audit row.
    await _assert_no_audit_rows("POST:/repos/{owner}/{repo}/issues")


@pytest.mark.asyncio
async def test_preview_get_op_splits_query_and_path(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """A GET op previews its substituted path + query bucket, no body.

    Pins the read-verb branch: ``x-meho-param-loc: query`` params land in
    ``query`` (the httpx ``params=`` value), a path placeholder is
    substituted, and there is no body. Still no dispatch.
    """
    connector = _register_recording_gh_connector()
    await _insert_ingested_descriptor(
        session=session,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id="GET:/repos/{owner}/{repo}/issues",
        embedding=stub_embedding_service.encode_one.return_value,
        method="GET",
        path="/repos/{owner}/{repo}/issues",
        parameter_schema={
            "type": "object",
            "properties": {
                "owner": {"type": "string", "x-meho-param-loc": "path"},
                "repo": {"type": "string", "x-meho-param-loc": "path"},
                "state": {"type": "string", "x-meho-param-loc": "query"},
            },
        },
    )

    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id="GET:/repos/{owner}/{repo}/issues",
        target=_FakeTarget(name="gh-prod"),
        params={"owner": "evoila", "repo": "meho", "state": "open"},
    )

    assert envelope["status"] == "ok"
    assert envelope["method"] == "GET"
    assert envelope["resolved_path"] == "/repos/evoila/meho/issues"
    assert envelope["query"] == {"state": "open"}
    assert envelope["redacted_body"] is None
    assert connector.calls == []


@pytest.mark.asyncio
async def test_preview_matches_what_dispatch_ingested_sends(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """Shared-resolver regression: the previewed request == the sent request.

    Both :func:`dispatch_ingested` and the preview resolve the literal
    request through :func:`resolve_ingested_request`, so the previewed
    method/path/body must equal what a real dispatch puts on the wire. This
    guards against drift -- the whole point of factoring the resolver.
    """
    from meho_backplane.operations.dispatcher import dispatch

    connector = _register_recording_gh_connector()
    await _insert_ingested_descriptor(
        session=session,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id="POST:/repos/{owner}/{repo}/issues",
        embedding=stub_embedding_service.encode_one.return_value,
    )

    args: dict[str, Any] = {
        "owner": "evoila",
        "repo": "meho",
        "body": {"title": "parity"},
    }
    preview = await preview_dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id="POST:/repos/{owner}/{repo}/issues",
        target=_FakeTarget(name="gh-prod"),
        params=args,
    )
    assert connector.calls == []  # preview did not send

    # Now actually dispatch the same args and compare the recorded wire call.
    await dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id="POST:/repos/{owner}/{repo}/issues",
        target=_FakeTarget(name="gh-prod"),
        params=args,
    )
    assert len(connector.calls) == 1
    sent = connector.calls[0]
    assert sent["verb"] == "POST"
    assert sent["path"] == preview["resolved_path"]
    # The body the connector received equals the previewed (pre-redaction)
    # body -- here nothing is masked, so redacted_body == the sent body.
    assert sent["json"] == preview["redacted_body"] == {"title": "parity"}


# ---------------------------------------------------------------------------
# AC2 -- redaction reuses the existing connector-boundary pipeline
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_preview_masks_credential_body_field_default_policy(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """AC2: a credential-shaped body value is masked by the default-safe policy.

    No override registered -> the conservative default policy fires. The
    Tier-1 engine matches on the **string value shape** (not the dict key
    name), so a bearer token carried in a request-body value is redacted in
    the preview exactly as it would be at the connector response boundary --
    proving the preview is not a new raw-secret surface and reuses the same
    named-pattern library.
    """
    connector = _register_recording_gh_connector()
    await _insert_ingested_descriptor(
        session=session,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id="POST:/repos/{owner}/{repo}/secrets",
        embedding=stub_embedding_service.encode_one.return_value,
        path="/repos/{owner}/{repo}/secrets",
    )

    secret = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig"
    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id="POST:/repos/{owner}/{repo}/secrets",
        target=_FakeTarget(name="gh-prod"),
        params={
            "owner": "evoila",
            "repo": "meho",
            "body": {"title": "visible", "upstream_auth": secret},
        },
    )

    assert envelope["status"] == "ok"
    body = envelope["redacted_body"]
    assert isinstance(body, dict)
    # The non-secret field is preserved verbatim...
    assert body["title"] == "visible"
    # ...the bearer token in the body value is redacted (default-safe policy).
    assert "[REDACTED:bearer_token]" in body["upstream_auth"]
    assert secret not in str(body)
    assert connector.calls == []


@pytest.mark.asyncio
async def test_preview_redaction_honours_registered_override(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """AC2: the preview resolves the per-(connector_id) policy override.

    A UUID-only override registered for ``gh-rest-3`` masks a UUID in the
    body while leaving a bearer token (no rule) untouched -- proving the
    preview routes through the same
    :func:`resolve_policy`-backed pipeline the dispatcher uses, not a
    hard-coded default.
    """
    uuid_only = parse_policy(
        textwrap.dedent(
            """
            id: preview-uuid-only-test
            version: 1
            rules:
              - name: redact-uuid
                pattern: uuid
                action: redact
                reason: "test override"
            """
        ).strip()
    )
    register_policy(uuid_only, connector_id="gh-rest-3")

    _register_recording_gh_connector()
    await _insert_ingested_descriptor(
        session=session,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id="POST:/repos/{owner}/{repo}/issues",
        embedding=stub_embedding_service.encode_one.return_value,
    )

    a_uuid = "123e4567-e89b-12d3-a456-426614174000"
    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id="POST:/repos/{owner}/{repo}/issues",
        target=_FakeTarget(name="gh-prod"),
        params={
            "owner": "evoila",
            "repo": "meho",
            "body": {"ref_id": a_uuid, "token": "Bearer eyJhbGciOi"},
        },
    )

    assert envelope["status"] == "ok"
    serialised = str(envelope["redacted_body"])
    # UUID redacted by the override...
    assert "[REDACTED:uuid]" in serialised
    assert a_uuid not in serialised
    # ...bearer survived (override has no bearer rule -> proves the default
    # was NOT applied; the override fired).
    assert "Bearer eyJhbGciOi" in serialised


# ---------------------------------------------------------------------------
# Scope boundaries / structured envelopes
# ---------------------------------------------------------------------------


async def _handler_returning_ok(
    *, operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """A trivial typed handler (never invoked by the preview path)."""
    return {"ok": True}


@pytest.mark.asyncio
async def test_preview_typed_op_is_unavailable(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """A typed op has no single literal HTTP request -> status=unavailable.

    Scope boundary: ``typed`` / ``composite`` ops run Python handlers
    (which may make zero or many HTTP calls). The preview says so
    explicitly rather than fabricating a request.
    """
    register_connector_v2(
        product="demo",
        version="",
        impl_id="",
        cls=_RecordingHttpConnector,
    )
    await register_typed_operation(
        product="demo",
        version="1.x",
        impl_id="demo",
        op_id="demo.typed.read",
        handler=_handler_returning_ok,
        summary="A typed op.",
        description="Typed.",
        parameter_schema={"type": "object"},
        safety_level="safe",
        when_to_use=None,
        embedding_service=stub_embedding_service,
    )

    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="demo-1.x",
        op_id="demo.typed.read",
        target=_FakeTarget(product="demo", version="1.x", name="demo-prod"),
        params={},
    )

    assert envelope["status"] == "unavailable"
    assert envelope["source_kind"] == "typed"
    assert envelope["extras"]["error_code"] == "preview_unavailable"
    assert envelope["extras"]["reason"] == "not_ingested"
    assert "method" not in envelope
    assert "resolved_path" not in envelope
    # #4923: an unavailable preview still says the risk level and the verdict.
    assert envelope["safety_level"] == "safe"
    assert envelope["requires_approval"] is False
    assert envelope["policy_verdict"] == "auto-execute"
    assert envelope["policy_reason"] is None


# ---------------------------------------------------------------------------
# #3312 -- preview parity for approval-requiring typed ops
# ---------------------------------------------------------------------------


@pytest.fixture
def _preview_builders_snapshot() -> Iterator[None]:
    """Snapshot + restore the global preview-builder registry.

    The parity tests register a bespoke builder against a synthetic op id;
    without this the entry would leak into the process-wide
    :data:`_PREVIEW_BUILDERS` and pollute the destructive-builder conformance
    sweep and every other test that reads it.
    """
    snapshot = dict(_PREVIEW_BUILDERS)
    yield
    _PREVIEW_BUILDERS.clear()
    _PREVIEW_BUILDERS.update(snapshot)


async def _pure_delete_preview(ctx: PreviewContext) -> dict[str, Any]:
    """A pure preview builder (reads only ``ctx.params``) — the vault.kv.delete shape."""
    return {
        "resource": "kv_secret",
        "path": ctx.params.get("path", ""),
        "semantics": "soft_delete",
        "versions": ctx.params.get("versions", []),
    }


@pytest.mark.asyncio
async def test_preview_requires_approval_typed_op_serves_bespoke_proposed_effect(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    _preview_builders_snapshot: None,
) -> None:
    """A dangerous + requires_approval typed op previews ok, carrying proposed_effect (#3312).

    The asymmetry #3312 closes: at park time the approver sees a rich
    ``proposed_effect`` from ``build_proposed_effect``, but pre-dispatch the
    agent's ``preview_operation`` answered ``preview_unavailable``. Modelled on
    ``vault.kv.delete`` (dangerous + requires_approval, a *pure* builder that
    reads only its params). The synthetic preview binds the logical request
    tuple (COMPOSITE method, op_id path, redacted params) AND reuses the
    park-time effect via the same builder path.
    """
    register_connector_v2(product="demo", version="", impl_id="", cls=_RecordingHttpConnector)
    await register_typed_operation(
        product="demo",
        version="1.x",
        impl_id="demo",
        op_id="demo.secret.delete",
        handler=_handler_returning_ok,
        summary="A governed delete.",
        description="Typed, dangerous, requires approval.",
        parameter_schema={"type": "object"},
        safety_level="dangerous",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
    )
    register_preview_builder("demo.secret.delete", _pure_delete_preview)

    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="demo-1.x",
        op_id="demo.secret.delete",
        target=_FakeTarget(product="demo", version="1.x", name="demo-prod"),
        params={"path": "app/db", "versions": [3]},
    )

    # Availability change: status=ok, not unavailable.
    assert envelope["status"] == "ok"
    assert envelope["source_kind"] == "typed"
    # Params-bound projection (the #3198 hash binding, unchanged).
    assert envelope["method"] == "COMPOSITE"
    assert envelope["resolved_path"] == "demo.secret.delete"
    assert envelope["redacted_body"] == {"path": "app/db", "versions": [3]}
    # #4923: the synthetic preview says the call waits for approval.
    assert envelope["safety_level"] == "dangerous"
    assert envelope["requires_approval"] is True
    assert envelope["policy_verdict"] == "needs-approval"
    assert isinstance(envelope["preview_hash"], str)
    # The reused park-time proposed_effect (#3312).
    effect = envelope["proposed_effect"]
    assert effect["op_class"] == "write"  # classify_op(".delete")
    assert effect["preview"] == {
        "resource": "kv_secret",
        "path": "app/db",
        "semantics": "soft_delete",
        "versions": [3],
    }
    assert envelope["plan_shown"] is True
    assert "plan_note" not in envelope
    # No dispatch happened.


async def _live_read_delete_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """A live-read builder: it needs a connector, so it declines offline (#4028)."""
    if ctx.connector_instance is None:
        return None
    return {"blast_radius": {"present": True}}


@pytest.mark.asyncio
async def test_preview_says_plan_not_shown_when_builder_needs_the_target(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    _preview_builders_snapshot: None,
) -> None:
    """A plan that must read the target is not in the preview, and the preview says so (#4028).

    The preview never dials the target, so a live-read builder (DRS rule
    delete, Keycloak deletes, ``windns.record.remove``) declines. The envelope
    must not look like a complete preview: ``plan_shown`` is false and
    ``plan_note`` names where the plan is shown. The hash binding is unchanged.
    """
    register_connector_v2(product="demo", version="", impl_id="", cls=_RecordingHttpConnector)
    await register_typed_operation(
        product="demo",
        version="1.x",
        impl_id="demo",
        op_id="demo.rule.delete",
        handler=_handler_returning_ok,
        summary="A governed delete that reads the target to plan.",
        description="Typed, destructive.",
        parameter_schema={"type": "object"},
        safety_level="destructive",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
    )
    register_preview_builder("demo.rule.delete", _live_read_delete_preview)

    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="demo-1.x",
        op_id="demo.rule.delete",
        target=_FakeTarget(product="demo", version="1.x", name="demo-prod"),
        params={"cluster": "c1", "rule_name": "r1"},
    )

    assert envelope["status"] == "ok"
    assert isinstance(envelope["preview_hash"], str)
    assert "proposed_effect" not in envelope
    assert envelope["plan_shown"] is False
    assert envelope["plan_note"] == PLAN_NOT_SHOWN_NOTE
    assert "approval request" in envelope["plan_note"]


@pytest.mark.asyncio
async def test_preview_proposed_effect_does_not_perturb_the_binding_hash(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    _preview_builders_snapshot: None,
) -> None:
    """Attaching proposed_effect must not change the preview_hash (#3197 binding intact).

    The #3197 caution: the served preview participates in the preview-hash
    contract, so the added ``proposed_effect`` key must stay outside the hashed
    projection. The identical op previewed with and without its builder
    registered must yield the identical hash.
    """
    register_connector_v2(product="demo", version="", impl_id="", cls=_RecordingHttpConnector)
    await register_typed_operation(
        product="demo",
        version="1.x",
        impl_id="demo",
        op_id="demo.secret.delete",
        handler=_handler_returning_ok,
        summary="A governed delete.",
        description="Typed, dangerous, requires approval.",
        parameter_schema={"type": "object"},
        safety_level="dangerous",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
    )
    args = {
        "operator": _make_operator(),
        "connector_id": "demo-1.x",
        "op_id": "demo.secret.delete",
        "target": _FakeTarget(product="demo", version="1.x", name="demo-prod"),
        "params": {"path": "app/db", "versions": [3]},
    }

    # No builder registered: proposed_effect rides the generic params-echo.
    without_builder = await preview_dispatch(**args)  # type: ignore[arg-type]
    register_preview_builder("demo.secret.delete", _pure_delete_preview)
    with_builder = await preview_dispatch(**args)  # type: ignore[arg-type]

    # The bespoke preview differs from the generic echo ...
    assert "preview" in with_builder["proposed_effect"]
    assert "params_echo" in without_builder["proposed_effect"]
    # ... but the binding hash is identical (proposed_effect is unhashed).
    assert with_builder["preview_hash"] == without_builder["preview_hash"]


@pytest.mark.asyncio
async def test_preview_requires_approval_generic_echo_scrubs_secret_param(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    _preview_builders_snapshot: None,
) -> None:
    """The reused proposed_effect applies park-time redaction to a builder-less op (#3312).

    A requires_approval op with no bespoke builder falls to the generic
    params-echo default — the *same* code path the approval-park path runs — so
    a secret-by-key-name param is scrubbed identically to park time. This is the
    "redaction discipline identical to park-time proposed_effect" acceptance.
    """
    register_connector_v2(product="demo", version="", impl_id="", cls=_RecordingHttpConnector)
    await register_typed_operation(
        product="demo",
        version="1.x",
        impl_id="demo",
        op_id="demo.thing.reconfigure",
        handler=_handler_returning_ok,
        summary="A governed reconfigure.",
        description="Typed, dangerous, requires approval, no bespoke builder.",
        parameter_schema={"type": "object"},
        safety_level="dangerous",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
    )

    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="demo-1.x",
        op_id="demo.thing.reconfigure",
        target=_FakeTarget(product="demo", version="1.x", name="demo-prod"),
        params={"host": "h1", "password": "hunter2"},
    )

    assert envelope["status"] == "ok"
    echo = envelope["proposed_effect"]["params_echo"]
    assert echo["host"] == "h1"
    assert echo["password"] == "***REDACTED***"


@pytest.mark.asyncio
async def test_preview_credential_class_requires_approval_op_stays_unavailable(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    _preview_builders_snapshot: None,
) -> None:
    """A credential-class requires_approval op is NOT previewable — no secret leak (#3312).

    The security guard on the #3312 extension. `k8s.secret.create` (and
    `vault.kv.put` etc.) classify as `credential_write`: the secret rides in the
    request params, and the synthetic preview's `redacted_body` slot uses only
    connector-boundary *value-shape* redaction, which does NOT scrub a structured
    secret like `{"data": {"password": …}}`. So making it previewable would
    surface the written secret. The gate excludes credential-class ops (mirroring
    the park-time `build_proposed_effect` credential suppression), keeping the
    `unavailable` contract and never producing a `redacted_body` for them.
    """
    register_connector_v2(product="demo", version="", impl_id="", cls=_RecordingHttpConnector)
    # op_id `k8s.secret.create` classifies as credential_write (allowlisted in
    # broadcast.events), regardless of the demo connector it is registered under.
    await register_typed_operation(
        product="demo",
        version="1.x",
        impl_id="demo",
        op_id="k8s.secret.create",
        handler=_handler_returning_ok,
        summary="A credential-class governed write.",
        description="Typed, dangerous, requires approval, secret in params.",
        parameter_schema={"type": "object"},
        safety_level="dangerous",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
    )

    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="demo-1.x",
        op_id="k8s.secret.create",
        target=_FakeTarget(product="demo", version="1.x", name="demo-prod"),
        params={"name": "db", "data": {"password": "s3cr3tVALUE"}},
    )

    assert envelope["status"] == "unavailable"
    assert envelope["extras"]["reason"] == "not_ingested"
    assert "redacted_body" not in envelope
    assert "proposed_effect" not in envelope
    # Belt-and-suspenders: the secret value appears nowhere in the envelope.
    assert "s3cr3tVALUE" not in str(envelope)


@pytest.mark.asyncio
async def test_preview_invalid_params_returns_structured_error(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """Params failing parameter_schema -> structured invalid_params envelope.

    The preview validates params the same way ``dispatch`` does, so an
    agent that previews a bad shape gets ``extras.validation_errors`` to
    self-correct from -- without ever resolving a request.
    """
    connector = _register_recording_gh_connector()
    await _insert_ingested_descriptor(
        session=session,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id="POST:/repos/{owner}/{repo}/issues",
        embedding=stub_embedding_service.encode_one.return_value,
        parameter_schema={
            "type": "object",
            "properties": {"owner": {"type": "string", "x-meho-param-loc": "path"}},
            "required": ["owner"],
            "additionalProperties": False,
        },
    )

    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id="POST:/repos/{owner}/{repo}/issues",
        target=_FakeTarget(name="gh-prod"),
        params={"unexpected": "field"},  # missing required owner + extra
    )

    assert envelope["status"] == "error"
    assert envelope["error"].startswith("invalid_params:")
    assert envelope["extras"]["error_code"] == "invalid_params"
    assert isinstance(envelope["extras"]["validation_errors"], list)
    assert envelope["extras"]["validation_errors"]
    assert connector.calls == []


@pytest.mark.asyncio
async def test_preview_invalid_op_schema_returns_structured_error(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """A poisoned stored schema -> structured invalid_op_schema envelope (#3095).

    The preview mirrors dispatch Step 3, so a descriptor whose stored
    ``parameter_schema`` carries a dangling ``$ref`` must yield the same
    governed ``invalid_op_schema`` envelope dispatch returns — never an
    unhandled ``PointerToNowhere`` -> 500.
    """
    connector = _register_recording_gh_connector()
    await _insert_ingested_descriptor(
        session=session,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id="POST:/repos/{owner}/{repo}/issues",
        embedding=stub_embedding_service.encode_one.return_value,
        parameter_schema={
            "type": "object",
            "properties": {
                "body": {
                    "$ref": "#/components/schemas/Ghost",
                    "x-meho-param-loc": "body",
                }
            },
        },
    )

    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id="POST:/repos/{owner}/{repo}/issues",
        target=_FakeTarget(name="gh-prod"),
        params={"body": {"title": "hi"}},
    )

    assert envelope["status"] == "error"
    assert envelope["error"].startswith("invalid_op_schema:")
    assert envelope["extras"]["error_code"] == "invalid_op_schema"
    assert envelope["extras"]["missing_ref"] == "#/components/schemas/Ghost"
    assert connector.calls == []


@pytest.mark.asyncio
async def test_preview_unknown_op_returns_structured_error(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """An op id that resolves no descriptor -> structured unknown_op envelope."""
    register_connector_v2(
        product="gh",
        version="3",
        impl_id="gh-rest",
        cls=_RecordingHttpConnector,
    )
    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id="POST:/does/not/exist",
        target=_FakeTarget(name="gh-prod"),
        params={},
    )
    assert envelope["status"] == "error"
    assert envelope["error"].startswith("unknown_op:")
    assert envelope["extras"]["error_code"] == "unknown_op"


# ---------------------------------------------------------------------------
# REST / MCP parity over the shared meta-tool funnel
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_preview_operation_meta_tool_resolves_target_by_name(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """The shared ``preview_operation`` funnel both surfaces call resolves the target.

    ``POST /api/v1/operations/preview`` returns ``await
    preview_operation(...)`` verbatim and the MCP ``preview_operation``
    tool is a thin shim over the same function, so asserting on the
    envelope here covers both surfaces -- the same parity argument the
    ``call_operation`` envelope relies on. Also re-confirms the
    no-dispatch / no-audit contract end-to-end through the funnel.
    """
    connector = _register_recording_gh_connector()
    await _insert_ingested_descriptor(
        session=session,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id="POST:/repos/{owner}/{repo}/issues",
        embedding=stub_embedding_service.encode_one.return_value,
    )
    # Seed a target row resolve_target() can find by name.
    target_id = uuid.uuid4()
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s, s.begin():
        s.add(
            TargetORM(
                id=target_id,
                tenant_id=_TENANT,
                name="gh-prod",
                aliases=[],
                product="gh",
                version="3",
                host="api.github.com",
                port=443,
                fqdn=None,
                secret_ref=None,
                auth_model="shared_service_account",
                vpn_required=False,
                extras={},
                notes=None,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
        )

    envelope = await preview_operation(
        _make_operator(),
        {
            "connector_id": "gh-rest-3",
            "op_id": "POST:/repos/{owner}/{repo}/issues",
            "target": "gh-prod",  # bare-string shape
            "params": {
                "owner": "evoila",
                "repo": "meho",
                "body": {"title": "via-funnel"},
            },
        },
    )

    assert envelope["status"] == "ok"
    assert envelope["method"] == "POST"
    assert envelope["resolved_path"] == "/repos/evoila/meho/issues"
    assert envelope["redacted_body"] == {"title": "via-funnel"}
    assert connector.calls == []
    await _assert_no_audit_rows("POST:/repos/{owner}/{repo}/issues")


@pytest.mark.asyncio
async def test_preview_operation_missing_target_name_returns_target_required_envelope() -> None:
    """#136: a dict target without ``name`` rides the envelope (``target_required``).

    Mirrors ``call_operation``'s target-resolution contract so ``/preview`` and
    ``/call`` behave identically: the failure comes back inside the envelope
    (was a ``ValueError`` the route mapped to 400).
    """
    result = await preview_operation(
        _make_operator(),
        {
            "connector_id": "gh-rest-3",
            "op_id": "POST:/repos/{owner}/{repo}/issues",
            "target": {"fqdn": "no-name-here"},
            "params": {},
        },
    )
    assert result["status"] == "error"
    assert result["extras"]["error_code"] == "target_required"
    assert "call list_targets" in result["error"]


# ---------------------------------------------------------------------------
# RFC6570 {+path} end-to-end: dispatch succeeds + preview never raises (#2066)
# ---------------------------------------------------------------------------
#
# The descriptor shape these tests seed is exactly what the ingest parser now
# produces for an operator-bearing path param ({"name": "+path"} keyed on the
# bare ``path`` -- proven by the parser-level tests in
# tests/test_operations_ingest_openapi.py): template carries the operator
# verbatim, the parameter_schema property is keyed on the bare name. These
# tests close the loop by proving that shape dispatches and previews cleanly.


@pytest.mark.asyncio
async def test_call_operation_dispatches_operator_bearing_path_param(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """``call_operation`` on a ``/v1/{+path}`` op dispatches via reserved expansion.

    The renderer strips the ``+`` operator, looks the value up by the bare
    ``path`` the schema keys, and reserved-expands it so ``/`` stays literal.
    No ``KeyError`` reaches the wire -- the #2066 dead-op is gone.
    """
    from meho_backplane.operations.dispatcher import dispatch

    connector = _register_recording_gh_connector()
    await _insert_ingested_descriptor(
        session=session,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id="GET:/v1/{+path}",
        embedding=stub_embedding_service.encode_one.return_value,
        method="GET",
        path="/v1/{+path}",
        parameter_schema={
            "type": "object",
            "properties": {"path": {"type": "string", "x-meho-param-loc": "path"}},
            "required": ["path"],
        },
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id="GET:/v1/{+path}",
        target=_FakeTarget(name="gh-prod"),
        params={"path": "events/CONTAINS error"},
    )

    assert result.status == "ok", result.error
    assert len(connector.calls) == 1
    sent = connector.calls[0]
    assert sent["verb"] == "GET"
    # Reserved expansion: the slash stays literal, the space is still encoded.
    assert sent["path"] == "/v1/events/CONTAINS%20error"


@pytest.mark.asyncio
async def test_preview_operator_bearing_path_param_resolves_clean(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """Previewing the same ``/v1/{+path}`` op returns the reserved-expanded path."""
    connector = _register_recording_gh_connector()
    await _insert_ingested_descriptor(
        session=session,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id="GET:/v1/{+path}",
        embedding=stub_embedding_service.encode_one.return_value,
        method="GET",
        path="/v1/{+path}",
        parameter_schema={
            "type": "object",
            "properties": {"path": {"type": "string", "x-meho-param-loc": "path"}},
            "required": ["path"],
        },
    )

    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id="GET:/v1/{+path}",
        target=_FakeTarget(name="gh-prod"),
        params={"path": "a/b/c"},
    )

    assert envelope["status"] == "ok"
    assert envelope["resolved_path"] == "/v1/a/b/c"
    assert connector.calls == []


@pytest.mark.asyncio
async def test_preview_unresolvable_path_var_returns_structured_dispatch_error(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """A path template var with no schema property -> structured ``dispatch_error``.

    Restores the preview's never-raises contract (#2066): pre-fix the
    ``KeyError`` ``resolve_ingested_request`` raises for an unsubstituted path
    var escaped the preview path uncaught and surfaced as MCP ``-32603`` /
    HTTP 500. Here the template needs ``{+path}`` but the parameter_schema
    declares no ``path`` property, so ``validate_params`` passes (nothing is
    required) yet the renderer can't resolve the var. The preview must return a
    structured ``status="error"`` envelope -- never an uncaught exception.
    """
    connector = _register_recording_gh_connector()
    await _insert_ingested_descriptor(
        session=session,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id="GET:/v1/{+path}",
        embedding=stub_embedding_service.encode_one.return_value,
        method="GET",
        path="/v1/{+path}",
        # Empty schema: nothing required, so validation passes; the renderer
        # then KeyErrors on the unsatisfiable ``{+path}`` template var.
        parameter_schema={"type": "object", "properties": {}},
    )

    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id="GET:/v1/{+path}",
        target=_FakeTarget(name="gh-prod"),
        params={},
    )

    assert envelope["status"] == "error"
    assert envelope["error"].startswith("dispatch_error:")
    assert envelope["extras"]["error_code"] == "dispatch_error"
    assert "path" in envelope["extras"]["exception_message"]
    assert connector.calls == []


@pytest.mark.asyncio
async def test_preview_operation_meta_tool_missing_path_var_never_raises(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """The shared ``preview_operation`` funnel returns the structured error too.

    Proves the never-raises fix holds through the meta-tool both REST and MCP
    call -- the MCP ``preview_operation`` tool is a thin shim over this
    function, so an uncaught exception here would surface as ``-32603``.
    """
    _register_recording_gh_connector()
    await _insert_ingested_descriptor(
        session=session,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id="GET:/v1/{+path}",
        embedding=stub_embedding_service.encode_one.return_value,
        method="GET",
        path="/v1/{+path}",
        parameter_schema={"type": "object", "properties": {}},
    )
    target_id = uuid.uuid4()
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s, s.begin():
        s.add(
            TargetORM(
                id=target_id,
                tenant_id=_TENANT,
                name="gh-prod",
                aliases=[],
                product="gh",
                version="3",
                host="api.github.com",
                port=443,
                fqdn=None,
                secret_ref=None,
                auth_model="shared_service_account",
                vpn_required=False,
                extras={},
                notes=None,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
        )

    envelope = await preview_operation(
        _make_operator(),
        {
            "connector_id": "gh-rest-3",
            "op_id": "GET:/v1/{+path}",
            "target": "gh-prod",
            "params": {},
        },
    )

    assert envelope["status"] == "error"
    assert envelope["extras"]["error_code"] == "dispatch_error"


@pytest.mark.asyncio
async def test_call_operation_same_name_path_and_query_param_dispatches(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """An op with ``id`` in both path and query dispatches: the path var substitutes.

    End-to-end proof for #2066 review B1 — the legal same-name-across-locations
    shape is dispatchable. Ingest keys the flattened property on ``id`` with
    ``x-meho-param-loc: path`` (path wins), so the caller's ``id`` routes to the
    path bucket and ``/v1/items/{id}`` substitutes with no ``KeyError``.
    """
    from meho_backplane.operations.dispatcher import dispatch

    connector = _register_recording_gh_connector()
    await _insert_ingested_descriptor(
        session=session,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id="GET:/v1/items/{id}",
        embedding=stub_embedding_service.encode_one.return_value,
        method="GET",
        path="/v1/items/{id}",
        # The shape ingest produces for ``id`` in path + query: one property,
        # path location wins (proven by the parser test).
        parameter_schema={
            "type": "object",
            "properties": {"id": {"type": "string", "x-meho-param-loc": "path"}},
            "required": ["id"],
        },
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id="GET:/v1/items/{id}",
        target=_FakeTarget(name="gh-prod"),
        params={"id": "42"},
    )

    assert result.status == "ok", result.error
    assert len(connector.calls) == 1
    assert connector.calls[0]["path"] == "/v1/items/42"


# ---------------------------------------------------------------------------
# #4923 -- risk level + policy verdict on every preview
# ---------------------------------------------------------------------------


_GH_ISSUE_OP = "POST:/repos/{owner}/{repo}/issues"
_GH_ISSUE_PARAMS: dict[str, Any] = {"owner": "evoila", "repo": "meho", "body": {"title": "x"}}


async def _seed_ingested_write(
    *,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    safety_level: str,
    requires_approval: bool,
) -> _RecordingHttpConnector:
    """Register the recording gh connector + seed one ingested write op."""
    connector = _register_recording_gh_connector()
    await _insert_ingested_descriptor(
        session=session,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id=_GH_ISSUE_OP,
        embedding=stub_embedding_service.encode_one.return_value,
        safety_level=safety_level,
        requires_approval=requires_approval,
    )
    return connector


async def _preview_then_call(
    *,
    operator: Operator,
    target: _FakeTarget,
) -> tuple[dict[str, Any], Any]:
    """Preview the gh write, prove nothing was written, then dispatch it.

    Returns ``(preview_envelope, dispatch_result)`` so a test can check the
    preview's ``policy_verdict`` against what the dispatcher then did with
    the identical arguments (#4923 AC5).
    """
    from meho_backplane.operations.dispatcher import dispatch

    envelope = await preview_dispatch(
        operator=operator,
        connector_id="gh-rest-3",
        op_id=_GH_ISSUE_OP,
        target=target,
        params=dict(_GH_ISSUE_PARAMS),
    )
    await _assert_no_audit_rows(_GH_ISSUE_OP)
    result = await dispatch(
        operator=operator,
        connector_id="gh-rest-3",
        op_id=_GH_ISSUE_OP,
        target=target,
        params=dict(_GH_ISSUE_PARAMS),
    )
    return envelope, result


@pytest.mark.asyncio
async def test_preview_caution_op_runs_at_once_for_a_person_in_the_web_interface(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """A ``caution`` op without approval previews ``auto-execute`` in the web interface.

    The lab case (#4923): a disk move rated ``caution`` with no approval
    would run at once from a person's seat, and the preview said nothing.
    Now it says so, and the dispatcher then does exactly that. Since #3980
    only the web interface runs it at once.
    """
    connector = await _seed_ingested_write(
        session=session,
        stub_embedding_service=stub_embedding_service,
        safety_level="caution",
        requires_approval=False,
    )

    envelope, result = await _preview_then_call(
        operator=_make_operator().model_copy(update={"web_session": True}),
        target=_FakeTarget(name="gh-prod"),
    )

    assert envelope["status"] == "ok"
    assert envelope["safety_level"] == "caution"
    assert envelope["requires_approval"] is False
    assert envelope["policy_verdict"] == "auto-execute"
    assert envelope["policy_reason"] is None
    assert result.status == "ok", result.error
    assert len(connector.calls) == 1  # the call sent it; the preview did not


@pytest.mark.asyncio
async def test_preview_caution_op_waits_for_a_person_with_a_token(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """The same ``caution`` op previews ``needs-approval`` for a token call (#3980)."""
    connector = await _seed_ingested_write(
        session=session,
        stub_embedding_service=stub_embedding_service,
        safety_level="caution",
        requires_approval=False,
    )

    envelope, result = await _preview_then_call(
        operator=_make_operator(), target=_FakeTarget(name="gh-prod")
    )

    assert envelope["policy_verdict"] == "needs-approval"
    assert "rule model:waits_for_person" in (envelope["policy_reason"] or "")
    assert result.status == "awaiting_approval", result.error
    assert connector.calls == []


@pytest.mark.asyncio
async def test_preview_dangerous_op_with_approval_waits_for_a_person(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """A ``dangerous`` + ``requires_approval`` op previews ``needs-approval``.

    After the vCenter operation list was reloaded the same move became
    ``dangerous`` with approval (#4923). The preview now shows the
    difference, and the dispatcher parks the call for a second person.
    """
    connector = await _seed_ingested_write(
        session=session,
        stub_embedding_service=stub_embedding_service,
        safety_level="dangerous",
        requires_approval=True,
    )

    envelope, result = await _preview_then_call(
        operator=_make_operator(), target=_FakeTarget(name="gh-prod")
    )

    assert envelope["status"] == "ok"
    assert envelope["safety_level"] == "dangerous"
    assert envelope["requires_approval"] is True
    assert envelope["policy_verdict"] == "needs-approval"
    assert "level in force: dangerous" in envelope["policy_reason"]
    assert "rule model:waits_for_person" in envelope["policy_reason"]
    assert result.status == "awaiting_approval", result.error
    assert connector.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("safety_level", "grant_verdict", "expected_verdict", "expected_status"),
    [
        pytest.param(
            "caution", "auto-execute", "needs-approval", "awaiting_approval", id="caution-grant"
        ),
        pytest.param(
            "dangerous", "auto-execute", "needs-approval", "awaiting_approval", id="dangerous-grant"
        ),
        pytest.param("safe", "auto-execute", "auto-execute", "ok", id="safe-grant"),
        pytest.param("safe", None, "deny", "denied", id="safe-no-grant"),
        pytest.param("caution", "deny", "deny", "denied", id="caution-denied-by-grant"),
    ],
)
async def test_preview_verdict_for_an_agent_follows_its_grants(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    safety_level: str,
    grant_verdict: str | None,
    expected_verdict: str,
    expected_status: str,
) -> None:
    """For an agent the preview verdict is the agent's own gate result (#4923).

    With an ``auto-execute`` grant row a ``safe`` op runs at once and a
    ``caution`` or ``dangerous`` op waits (#3980). With no grant row the
    agent is refused, also on a ``safe`` op; a deny grant row refuses too. In
    every case the dispatcher then does the same thing with the identical
    arguments, so a preview never lies about a call.
    """
    connector = await _seed_ingested_write(
        session=session,
        stub_embedding_service=stub_embedding_service,
        safety_level=safety_level,
        requires_approval=False,
    )
    client_id = "agent:preview-scout"
    if grant_verdict is not None:
        session.add(Tenant(id=_TENANT, slug="t-4923", name="Tenant 4923"))
        await session.flush()
        session.add(
            AgentPermission(
                tenant_id=_TENANT,
                principal_sub=client_id,
                op_pattern="POST:/repos/*",
                verdict=grant_verdict,
                target_scope="*",
                created_by_sub="admin",
            )
        )
        await session.commit()
    agent = _make_operator(
        sub="svc-preview-scout", principal_kind=PrincipalKind.AGENT, client_id=client_id
    )

    envelope, result = await _preview_then_call(operator=agent, target=_FakeTarget(name="gh-prod"))

    assert envelope["status"] == "ok"
    assert envelope["safety_level"] == safety_level
    assert envelope["policy_verdict"] == expected_verdict
    if expected_verdict != "auto-execute":
        assert envelope["policy_reason"]  # a wait and a refusal always say why
    assert result.status == expected_status, result.error
    assert len(connector.calls) == (1 if expected_status == "ok" else 0)


@pytest.mark.asyncio
async def test_preview_invalid_params_still_carries_the_verdict(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """An ``error`` preview whose op resolved carries the three fields too."""
    await _seed_ingested_write(
        session=session,
        stub_embedding_service=stub_embedding_service,
        safety_level="dangerous",
        requires_approval=True,
    )

    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id=_GH_ISSUE_OP,
        target=_FakeTarget(name="gh-prod"),
        params={"owner": 42},
    )

    assert envelope["status"] == "error"
    assert envelope["extras"]["error_code"] == "invalid_params"
    assert envelope["safety_level"] == "dangerous"
    assert envelope["requires_approval"] is True
    assert envelope["policy_verdict"] == "needs-approval"


@pytest.mark.asyncio
async def test_preview_unknown_op_has_no_verdict(
    stub_embedding_service: AsyncMock,
) -> None:
    """With no descriptor there is no risk level to report: the fields are absent."""
    _register_recording_gh_connector()

    envelope = await preview_dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id="POST:/no/such/op",
        target=_FakeTarget(name="gh-prod"),
        params={},
    )

    assert envelope["status"] == "error"
    assert "safety_level" not in envelope
    assert "policy_verdict" not in envelope


# ---------------------------------------------------------------------------
# No policy_rule and no approvers
# ---------------------------------------------------------------------------


async def _preview_gh_write(operator: Operator) -> dict[str, Any]:
    return await preview_dispatch(
        operator=operator,
        connector_id="gh-rest-3",
        op_id=_GH_ISSUE_OP,
        target=_FakeTarget(name="gh-prod"),
        params=dict(_GH_ISSUE_PARAMS),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("web_session", [False, True], ids=["waits", "runs"])
async def test_preview_has_no_policy_rule_and_no_approvers(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    web_session: bool,
) -> None:
    """A preview that waits and one that runs hold neither field."""
    await _seed_ingested_write(
        session=session,
        stub_embedding_service=stub_embedding_service,
        safety_level="caution",
        requires_approval=False,
    )
    operator = _make_operator().model_copy(update={"web_session": web_session})
    envelope = await _preview_gh_write(operator)
    await _assert_no_audit_rows(_GH_ISSUE_OP)
    assert envelope["policy_verdict"] == ("auto-execute" if web_session else "needs-approval")
    assert "policy_rule" not in envelope
    assert "approvers" not in envelope
