# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for :mod:`meho_backplane.operations.dispatcher`.

Coverage matrix (G0.6-T5 / Task #396 acceptance criteria):

* ``dispatch()`` signature -- keyword-only ``operator`` /
  ``connector_id`` / ``op_id`` / ``target`` / ``params``.
* Lookup miss -> ``OperationResult(status='error',
  error='unknown_op: <id>', extras={'known_op_count': int})``.
* Schema validation miss -> ``OperationResult(status='error',
  error='invalid_params: …', extras={'validation_errors': [...]})``.
* Resolver miss -> ``OperationResult(status='error',
  error='no_connector: …', extras={'product', 'version'})``.
* Typed dispatch -- ``register_typed_operation()``-driven path:
  the handler runs, its return value lands as ``result.result``.
* Ingested dispatch -- the dispatcher builds the right httpx
  request (mocked via :meth:`HttpConnector._request_json`).
* Composite dispatch -- the handler receives a callable ``dispatch``
  and uses it to recurse; the recursive call lands a separate audit
  row with ``parent_audit_id`` set on the payload.
* Audit row written synchronously: one row per dispatch with the
  resolved ``op_id`` / ``target_id`` / ``params_hash`` /
  ``result_status``.
* Pass-through reducer: the dispatcher invokes the reducer; the v0.2
  default returns the response unchanged + a ``None`` handle.
* Handler-import error -> ``handler_unreachable`` error code.
* Policy gate -- ``requires_approval=True`` routes a human/service
  principal to the approval queue (``awaiting_approval``), not a
  hard-deny (G11.7-T1 #1401); agents floor to ``needs-approval``.

The audit assertions read the actual ``audit_log`` rows
written by the dispatcher (the conftest autouse fixture runs the
Alembic migration so the table exists).
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import UTC, datetime
from typing import Any, cast
from unittest.mock import AsyncMock, patch
from uuid import UUID

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors import OperationResult
from meho_backplane.connectors.adapters import HttpConnector
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import (
    clear_registry,
    register_connector_v2,
)
from meho_backplane.connectors.result_handle_store import ResultHandleStore
from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPermission, AuditLog, EndpointDescriptor, Tenant
from meho_backplane.operations import (
    PassThroughReducer,
    dispatch,
    import_handler,
    register_typed_operation,
    reset_dispatcher_caches,
    set_default_reducer,
)
from meho_backplane.operations._preview import without_internal_effect_keys
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations._validate import validate_params
from meho_backplane.operations.dispatcher import _handler_requires_target
from meho_backplane.operations.ingest import (
    parse_openapi,
    register_ingested_operations,
)
from meho_backplane.operations.result_document import json_text_bytes
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything
from tests._confirmed_facts import confirmed_facts
from tests._result_store_helpers import MemoryResultStore

# ---------------------------------------------------------------------------
# Settings / fixtures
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
    """Reset dispatcher caches + connector registry around every test."""
    reset_dispatcher_caches()
    clear_registry()
    yield
    reset_dispatcher_caches()
    clear_registry()


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    """Deterministic embedding stub so ``register_typed_operation`` doesn't pull ONNX."""
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    """Yield an :class:`AsyncSession` against the autouse-migrated SQLite engine."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        yield s


def _make_operator(
    *,
    sub: str = "op-test",
    tenant_id: UUID | None = None,
    principal_kind: PrincipalKind = PrincipalKind.USER,
    client_id: str | None = None,
) -> Operator:
    """Construct an :class:`Operator` directly -- no JWT round-trip.

    Defaults to a human (``PrincipalKind.USER``) so the v0.2 default-allow
    contract applies; pass ``principal_kind=PrincipalKind.AGENT`` to
    exercise the G11.2-T3 per-(principal, op, target) resolver path.
    ``client_id`` mirrors the ``agent:<name>`` clientId surfaced from the
    token's ``azp`` claim for an agent principal (#3795).
    """
    return Operator(
        sub=sub,
        name="Test Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id or UUID("00000000-0000-0000-0000-00000000a0a0"),
        tenant_role=TenantRole.OPERATOR,
        principal_kind=principal_kind,
        client_id=client_id,
    )


#: The record of who asked that the card of the default test agent holds.
_TEST_AGENT_RECORD = {
    "sub": "op-test",
    "principal_kind": "agent",
    "client_id": None,
    "tenant_role": "operator",
    "platform_admin": False,
    "act": None,
    "mcp_profile": None,
}


async def _agent_has_a_grant() -> None:
    """Give the default test agent the "read everything" grant.

    An agent with no grant is refused. With this grant a ``safe`` call
    runs, and every other level waits for a person.
    """
    await give_read_everything(UUID("00000000-0000-0000-0000-00000000a0a0"), "op-test")


async def _seed_agent_deny_row(op_pattern: str, *, sub: str = "op-test") -> None:
    """Give the default test agent a ``deny`` row for *op_pattern*."""
    async with get_sessionmaker()() as seed:
        seed.add(
            AgentPermission(
                tenant_id=UUID("00000000-0000-0000-0000-00000000a0a0"),
                principal_sub=sub,
                op_pattern=op_pattern,
                verdict="deny",
                created_by_sub="admin",
            )
        )
        await seed.commit()


class _FakeFingerprint:
    """Duck-typed fingerprint for tests that don't care about full identity."""

    def __init__(self, version: str | None = None) -> None:
        self.version = version


class _FakeTarget:
    """Minimal target the resolver / dispatcher reads from.

    Mirrors the parts of :class:`~meho_backplane.db.models.Target` that
    the substrate touches: ``product``, ``fingerprint.version``,
    ``preferred_impl_id``, plus ``id`` / ``name`` / ``host`` / ``port`` /
    ``auth_model`` for downstream consumers.
    """

    def __init__(
        self,
        *,
        product: str = "test-product",
        version: str | None = None,
        target_id: UUID | None = None,
        tenant_id: UUID | None = None,
        name: str = "test-target",
        host: str = "test.example.com",
        port: int = 443,
        auth_model: str = "shared_service_account",
    ) -> None:
        self.product = product
        self.fingerprint = _FakeFingerprint(version=version)
        self.preferred_impl_id: str | None = None
        self.id: UUID = target_id or uuid.uuid4()
        # The shared HTTP client pool keys on ``target_cache_key``
        # (``(tenant_id, id)``); without ``tenant_id`` any double that
        # reaches the pool hits ``AttributeError`` (evoila/meho#1682).
        self.tenant_id: UUID = tenant_id or UUID("00000000-0000-0000-0000-00000000a0a0")
        self.name = name
        self.host = host
        self.port = port
        self.auth_model = auth_model


# ---------------------------------------------------------------------------
# Module-level handlers used as test fixtures. Defined at module scope so
# ``import_handler`` can round-trip them.
# ---------------------------------------------------------------------------


async def _module_handler_returning_dict(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Module-level typed handler returning a dict result."""
    return {"echo": params, "target_id": str(getattr(target, "id", None))}


async def _module_handler_target_params_only(
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Module-level typed handler without the ``operator`` parameter."""
    return {"echo": params}


async def _module_composite_handler(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    dispatch_child: Any,
) -> dict[str, Any]:
    """Composite handler that recurses into ``vault.kv.list`` then returns.

    Uses the ``dispatch_child`` keyword (per T7 #398's
    :class:`~meho_backplane.operations.composite.DispatchChild`
    Protocol); the callable wraps :func:`dispatch` and handles
    audit-tree linkage + bounded-recursion automatically.
    """
    child_result = await dispatch_child(
        connector_id="vault-1.x",
        op_id="vault.kv.list",
        params={"path": params.get("path", "/")},
    )
    return {"parent": "ok", "child_status": child_result.status}


async def _module_composite_handler_connector(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    connector: Any,
) -> dict[str, Any]:
    """Direct-session composite handler that declares the ``connector`` kwarg.

    The #2251/#2253 shape: a composite that issues its sub-calls on the
    resolved connector instance rather than through ``dispatch_child``. It
    reaches that instance *through* the resolved target, so
    :func:`_handler_requires_target` must treat it like the self-first
    shape and flag ``target=None`` as ``target_required`` (#2253
    carry-forward) rather than forwarding ``connector=None``.
    """
    return {"has_connector": connector is not None}


async def _module_composite_handler_issue_list(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Composite handler returning a terminal-error envelope with many issues.

    ``issue_count`` warnings of ``message_chars`` characters each, padded with
    ``fill`` (ASCII by default), plus one ``error`` entry at ``error_index``
    (#3813 follow-up: the inline result must stay bounded however long this
    list is).
    """
    del operator, target
    count = int(params["issue_count"])
    chars = int(params.get("message_chars", 40))
    fill = str(params.get("fill", "x"))
    error_index = int(params.get("error_index", count - 1))
    issues = [
        {
            "category": "deploy",
            "severity": "warning",
            "message": f"disk {n} skipped ".ljust(chars, fill),
        }
        for n in range(count)
    ]
    issues[error_index] = {
        "category": "deploy",
        "severity": "error",
        "message": "deploy failed: ".ljust(chars, fill),
    }
    return {"status": "deploy_error", "vm_id": None, "issues": issues}


async def _module_composite_handler_terminal_error(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Composite handler that RETURNS a terminal-error envelope (#3809).

    Mirrors the shipped convention: a load-bearing sub-op failed, so the handler
    returns an envelope carrying an ``error``-severity issue instead of raising.
    The dispatcher must map this to ``result_status='error'`` / a synthetic 500,
    not the success path that recorded it as ``ok`` before #3809.
    """
    return {
        "status": "create_error",
        "library_id": None,
        "issues": [
            {
                "category": "connector",
                "severity": "error",
                "message": "create failed: 500 RESOURCE_INACCESSIBLE",
            }
        ],
    }


#: What a refused step names as the next step (#7623).
_REFUSED_READ_GUIDANCE = "Give the login the right 'read' on /srv/app/conf; nothing was changed."


async def _module_composite_handler_read_refused(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Composite whose last step was refused: an ``error`` issue and a ``guidance`` (#7623)."""
    return {
        "status": "read_refused",
        "issues": [
            {"category": "permission", "severity": "error", "message": "read of a file refused"}
        ],
        "guidance": params.get("guidance", _REFUSED_READ_GUIDANCE),
    }


#: Enough same-named folders to push the refusal envelope well past the 4 KB
#: inline byte threshold (#4223).
#: Enough same-named folders to push the refusal envelope well past the 4 KB
#: inline byte threshold (#4223).
_MANY_VM_FOLDER_IDS: list[str] = [f"group-v{i}" for i in range(400)]


def _ambiguous_parent_envelope(candidates: list[str]) -> dict[str, Any]:
    """The refusal envelope a multi-step operation returns when a name is not unique.

    Same shape as a real ``folder.create``: a non-``ok`` ``status``, one
    ``error`` issue, and the matched ids in ``candidate_folders``. The message
    names only the match count; the ids may be many (#4223).
    """
    return {
        "status": "ambiguous_parent",
        "parent_folder": "vm",
        "parent_folder_id": None,
        "datacenter": None,
        "new_folder_name": "X",
        "folder": None,
        "candidate_folders": candidates,
        "issues": [
            {
                "category": "input",
                "severity": "error",
                "message": (f"parent VM folder name 'vm' matched {len(candidates)} VM folders"),
            }
        ],
        "guidance": "pick the intended folder ID from `candidate_folders`; no folder was created",
    }


async def _module_composite_handler_folder_create_ambiguous(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
) -> Any:
    """A multi-step handler that refuses an ambiguous ``vm`` parent (#3588)."""
    del operator, target, params
    return _ambiguous_parent_envelope(["group-v4", "group-v115"])


async def _module_composite_handler_folder_create_many_candidates(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
) -> Any:
    """A multi-step handler that refuses with hundreds of ``vm`` parents (#4223)."""
    del operator, target, params
    return _ambiguous_parent_envelope(list(_MANY_VM_FOLDER_IDS))


class _FakeResultRedis:
    """In-memory async Valkey double for the result-handle store (``set`` / ``get``)."""

    def __init__(self) -> None:
        self.values: dict[str, bytes] = {}

    async def set(self, name: str, value: Any, ex: int | None = None) -> None:
        del ex
        self.values[name] = value if isinstance(value, bytes) else str(value).encode()

    async def get(self, name: str) -> bytes | None:
        return self.values.get(name)


class _RaisingReducer(PassThroughReducer):
    """A reducer that fails on every reduce (the #4223 error-arm fallback)."""

    async def reduce(
        self, payload: Any, schema: dict[str, Any] | None, context: dict[str, Any] | None = None
    ) -> Any:
        raise RuntimeError("reducer exploded")


async def _module_composite_handler_gated_subop(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any] | OperationResult:
    """Composite handler with one approval-gated write step (#3542).

    The step goes through the direct-session sub-op gate
    (``enforce_subop_policy``), like the shipped write composites. When the
    gate returns a result (parked, denied, refused) the handler returns it as
    is and never runs the write.
    """
    from meho_backplane.operations.composite import enforce_subop_policy

    gate = await enforce_subop_policy(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.gated_step",
        safety_level="caution",
        requires_approval=True,
        target=target,
        params={"path": params.get("path", "?")},
    )
    if gate is not None:
        return gate
    return {"parent": "ok", "step": "ran"}


async def _module_composite_handler_reports_refused_step(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Composite that reports a refused follow-on step as a warning (#4646).

    Its main change is done before the gated step runs, so the handler keeps
    its own result and reports the step's refusal as a warning issue. The
    parent then writes its own audit row after the step gate wrote the step's.
    """
    from meho_backplane.operations.composite import enforce_subop_policy

    gate = await enforce_subop_policy(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.gated_step",
        safety_level="caution",
        requires_approval=True,
        target=target,
        params={"path": params.get("path", "?")},
    )
    issues: list[dict[str, Any]] = []
    if gate is not None:
        issues.append({"category": "step", "severity": "warning", "message": gate.status})
    return {"parent": "ok", "issues": issues}


async def _module_composite_handler_warning_only(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Composite handler whose envelope carries only a ``warning`` issue (#3809).

    Success-with-warnings (a deploy that succeeded but whose follow-on power-on
    did not) must stay ``result_status='ok'`` -- only an ``error``-severity
    issue flips a composite envelope to a dispatch error.
    """
    return {
        "status": "deployed",
        "vm_id": "vm-42",
        "issues": [
            {
                "category": "power_on",
                "severity": "warning",
                "message": "deploy succeeded but power-on failed",
            }
        ],
    }


async def _module_handler_raises(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Handler that always raises -- exercises the connector_error path."""
    raise RuntimeError("simulated handler explosion")


async def _module_handler_raises_vault_forbidden(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Handler that raises hvac Forbidden -- the post-approval write denial (#2331)."""
    import hvac.exceptions

    raise hvac.exceptions.Forbidden(
        "1 error occurred:\n\t* permission denied",
        errors=["permission denied"],
        method="POST",
        url="https://vault.test/v1/secret/data/meho/test/x",
    )


async def _module_handler_target_optional(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Module-level typed handler that tolerates ``target=None``.

    No ``self`` parameter, so :func:`_handler_requires_target` returns
    ``False`` and the dispatcher routes it with ``connector_instance=None``
    even when no target is supplied (G0.20-T6 #1506 — the legitimately
    target-less case that must keep dispatching).
    """
    return {"echo": params, "target_is_none": target is None}


class _SelfFirstTypedConnector(Connector):
    """Connector with a self-first typed handler -- exercises target_required.

    ``keycloak.user.list`` is the production shape: a connector-bound
    (``self``-first) typed handler that can only run against a resolved
    connector instance, reached *through* the target. Defined at module
    scope so ``register_typed_operation``'s ``derive_handler_ref`` round-
    trips the dotted path back to the same function object.
    """

    product = "selffirst"
    version = "1.x"
    impl_id = "selffirst"

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(  # type: ignore[override]
        self,
        target: Any,
        op_id: str,
        params: dict[str, Any],
    ) -> OperationResult:
        raise NotImplementedError

    async def list_things(
        self,
        target: Any,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Self-first typed handler -- mirrors ``keycloak_user_list``'s shape."""
        return {"rows": [], "total": 0}


# ---------------------------------------------------------------------------
# import_handler unit tests
# ---------------------------------------------------------------------------


def test_import_handler_resolves_module_level_function() -> None:
    """Module-level function: dotted path resolves to the same callable."""
    ref = "tests.test_operations_dispatcher._module_handler_returning_dict"
    resolved = import_handler(ref)
    assert resolved is _module_handler_returning_dict


def test_import_handler_resolves_bound_class_method() -> None:
    """``module.Class.method`` resolves via the importlib + getattr walk."""

    class _Cls:
        async def m(self) -> dict[str, str]:  # pragma: no cover - method used as identity
            return {}

    # Stash a reference on this module so importlib can walk to it via
    # the dotted path the dispatcher uses.
    import sys

    sys.modules[__name__]._TestCls = _Cls  # type: ignore[attr-defined]
    try:
        resolved = import_handler("tests.test_operations_dispatcher._TestCls.m")
        assert resolved is _Cls.m
    finally:
        del sys.modules[__name__]._TestCls  # type: ignore[attr-defined]


def test_import_handler_raises_importerror_for_missing_module() -> None:
    """No prefix imports -> raise :class:`ImportError`."""
    with pytest.raises(ImportError):
        import_handler("definitely.not.a.real.module.path")


def test_import_handler_raises_importerror_for_missing_attr() -> None:
    """Module imports but symbol missing -> raise :class:`ImportError`."""
    with pytest.raises(ImportError):
        import_handler("tests.test_operations_dispatcher.does_not_exist")


def test_import_handler_raises_typeerror_for_non_callable() -> None:
    """Resolved symbol is non-callable -> raise :class:`TypeError`."""
    import sys

    sys.modules[__name__]._not_callable = 42  # type: ignore[attr-defined]
    try:
        with pytest.raises(TypeError):
            import_handler("tests.test_operations_dispatcher._not_callable")
    finally:
        del sys.modules[__name__]._not_callable  # type: ignore[attr-defined]


def test_import_handler_caches_resolved_handler() -> None:
    """Second call returns the same object without re-walking importlib."""
    ref = "tests.test_operations_dispatcher._module_handler_returning_dict"
    first = import_handler(ref)
    # Mutating the module attribute should not affect the cached value.
    import sys

    original = sys.modules[__name__]._module_handler_returning_dict  # type: ignore[attr-defined]
    sys.modules[__name__]._module_handler_returning_dict = None  # type: ignore[attr-defined]
    try:
        cached = import_handler(ref)
        assert cached is first
    finally:
        sys.modules[__name__]._module_handler_returning_dict = original  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# Lookup-miss path
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatch_returns_unknown_op_when_descriptor_missing(
    stub_embedding_service: AsyncMock,
) -> None:
    """No descriptor -> ``OperationResult.error`` starts with ``"unknown_op:"``."""
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.read",
        handler=_module_handler_returning_dict,
        summary="Read a KV v2 secret.",
        description="Read a secret.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )
    operator = _make_operator()
    target = _FakeTarget(product="vault")

    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.read.notpresent",
        target=target,
        params={},
    )
    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("unknown_op:")
    assert result.extras["error_code"] == "unknown_op"
    assert "known_op_count" in result.extras


# ---------------------------------------------------------------------------
# Param-validation path
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatch_returns_invalid_params_when_schema_violated(
    stub_embedding_service: AsyncMock,
) -> None:
    """Invalid params -> ``invalid_params`` error with ``validation_errors`` list."""
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.read",
        handler=_module_handler_returning_dict,
        summary="Read a KV v2 secret.",
        description="Read a secret.",
        parameter_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": False,
        },
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    operator = _make_operator()
    target = _FakeTarget(product="vault")

    # Missing required 'path' field.
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.read",
        target=target,
        params={},
    )
    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("invalid_params:")
    assert result.extras["error_code"] == "invalid_params"
    validation = result.extras["validation_errors"]
    assert isinstance(validation, list)
    assert validation == [
        {
            "path": "$",
            "validator": "required",
            "expected": 'required property missing: "path"',
            "remediation": "add the missing property to params",
        }
    ]
    assert result.extras["validation_errors_suppressed"] == 0


@pytest.mark.asyncio
async def test_dispatch_invalid_params_never_echoes_the_rejected_value(
    stub_embedding_service: AsyncMock,
) -> None:
    """#3669: a rejected value never rides the ``invalid_params`` envelope.

    jsonschema's own message quotes the bad value. A credential sent to the
    wrong field would then come back in cleartext. The entry is built from
    the schema side only, so the value (here a bearer token, which the
    default redaction policy matches) is absent from the whole envelope.
    """
    secret = "eyJtoken" + "$value!123" + "abcdef"
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.read",
        handler=_module_handler_returning_dict,
        summary="Read a KV v2 secret.",
        description="Read a secret.",
        parameter_schema={
            "type": "object",
            "properties": {
                "version": {"type": "integer"},
                "mode": {"enum": ["latest", "pinned"]},
                "path": {"type": "string", "pattern": "^[a-z/]+$"},
            },
            "additionalProperties": False,
        },
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vault-1.x",
        op_id="vault.kv.read",
        target=_FakeTarget(product="vault"),
        params={
            "version": "Bearer " + secret,
            "mode": "Bearer " + secret,
            "path": "Bearer " + secret,
        },
    )
    assert result.extras["error_code"] == "invalid_params"
    entries = result.extras["validation_errors"]
    assert {e["validator"] for e in entries} == {"type", "enum", "pattern"}
    for entry in entries:
        assert set(entry) == {"path", "validator", "expected", "remediation"}
    dumped = json.dumps(result.model_dump(mode="json"))
    assert secret not in dumped


@pytest.mark.asyncio
async def test_dispatch_invalid_params_caps_the_error_list(
    stub_embedding_service: AsyncMock,
) -> None:
    """#3669: many violations -> a capped list plus a suppressed count."""
    from meho_backplane.operations._errors import _MAX_VALIDATION_ERRORS

    count = _MAX_VALIDATION_ERRORS + 5
    properties = {f"p{i}": {"type": "integer"} for i in range(count)}
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.read",
        handler=_module_handler_returning_dict,
        summary="Read a KV v2 secret.",
        description="Read a secret.",
        parameter_schema={"type": "object", "properties": properties},
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vault-1.x",
        op_id="vault.kv.read",
        target=_FakeTarget(product="vault"),
        params=dict.fromkeys(properties, "x"),
    )
    assert result.extras["error_code"] == "invalid_params"
    assert len(result.extras["validation_errors"]) <= _MAX_VALIDATION_ERRORS
    assert result.extras["validation_errors_suppressed"] == 5
    assert result.error == (
        f"invalid_params: {count} validation error(s); showing the first {_MAX_VALIDATION_ERRORS}"
    )


@pytest.mark.asyncio
async def test_dispatch_ingested_rejects_undeclared_param(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """#293 (S05): an undeclared param on an ingested op -> ``invalid_params``.

    Regression for the generic-connector query-injection gap: an ingested
    descriptor persisted *before* the ingester emitted
    ``additionalProperties: false`` carries a permissive schema, so a param
    the op never declared used to pass validation and get forwarded onto
    the vendor query string. The dispatcher now validates ingested ops
    against a strict schema, so the additive key is rejected here -- before
    any connector is resolved or vendor request built. The descriptor is
    deliberately built WITHOUT ``additionalProperties`` to prove the
    dispatch-seam backstop, not just the freshly-ingested strict schema.
    """
    from datetime import UTC, datetime

    from meho_backplane.db.models import EndpointDescriptor

    descriptor = EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product="demo",
        version="1.0",
        impl_id="demo-rest",
        op_id="GET:/api/things",
        source_kind="ingested",
        method="GET",
        path="/api/things",
        handler_ref=None,
        summary="List things",
        description="Pre-#293 ingested op with a permissive schema.",
        tags=[],
        # No ``additionalProperties`` clause -- the pre-fix persisted shape.
        parameter_schema={
            "type": "object",
            "properties": {"filter": {"type": "string", "x-meho-param-loc": "query"}},
        },
        response_schema=None,
        llm_instructions=None,
        safety_level="safe",
        requires_approval=False,
        is_enabled=True,
        embedding=stub_embedding_service.encode_one.return_value,
        custom_description=None,
        custom_notes=None,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        # A person confirmed its facts, so the call does not wait for that.
        **confirmed_facts("GET"),
    )
    session.add(descriptor)
    await session.commit()

    operator = _make_operator()
    target = _FakeTarget(product="demo", version="1.0")

    result = await dispatch(
        operator=operator,
        connector_id="demo-rest-1.0",
        op_id="GET:/api/things",
        target=target,
        # ``filter`` is declared; ``cascade`` is not -- the injected switch.
        params={"filter": "name=foo", "cascade": "true"},
    )

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("invalid_params:")
    assert result.extras["error_code"] == "invalid_params"
    validation = result.extras["validation_errors"]
    assert isinstance(validation, list)
    assert any(err["validator"] == "additionalProperties" for err in validation)


@pytest.mark.asyncio
async def test_dispatch_returns_invalid_op_schema_for_poisoned_descriptor(
    stub_embedding_service: AsyncMock,
) -> None:
    """A stored schema with a dangling $ref -> structured ``invalid_op_schema``.

    #3095 regression: the live descriptor for the content-library
    update-session file op carried ``$ref:
    "#/components/schemas/Content.Library.Item.TransferEndpoint"`` with
    no such component in the stored document. Validation raised an
    unhandled ``PointerToNowhere`` (``_WrappedReferencingError``) that
    escaped ``/api/v1/operations/call`` as an HTTP 500. The dispatcher
    must return the governed envelope instead — blaming the descriptor,
    not the caller's params — with the missing pointer named.
    """
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.poisoned",
        handler=_module_handler_returning_dict,
        summary="Op with a self-broken stored schema.",
        description="Poisoned descriptor.",
        parameter_schema={
            "type": "object",
            "properties": {
                "body": {"$ref": "#/components/schemas/Content.Library.Item.TransferEndpoint"}
            },
        },
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    operator = _make_operator()
    target = _FakeTarget(product="vault")

    # The params must reach the $ref during validation for the
    # referencing failure to surface (jsonschema resolves lazily).
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.poisoned",
        target=target,
        params={"body": {"uri": "https://x"}},
    )
    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("invalid_op_schema:")
    assert result.extras["error_code"] == "invalid_op_schema"
    assert (
        result.extras["missing_ref"] == "#/components/schemas/Content.Library.Item.TransferEndpoint"
    )
    assert "re-ingest" in result.extras["remediation"]


# ---------------------------------------------------------------------------
# Typed dispatch + audit
# ---------------------------------------------------------------------------


class _NoOpVaultConnector(Connector):
    """Connector class used to satisfy resolver lookups in typed tests."""

    product = "vault"
    version = "1.x"
    impl_id = "vault"

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(  # type: ignore[override]
        self,
        target: Any,
        op_id: str,
        params: dict[str, Any],
    ) -> OperationResult:
        raise NotImplementedError


@pytest.mark.asyncio
async def test_dispatch_typed_invokes_handler_and_returns_result(
    stub_embedding_service: AsyncMock,
) -> None:
    """Typed handler runs; its return value lands in ``result.result``."""
    register_connector_v2(
        product="vault",
        version="",
        impl_id="",
        cls=_NoOpVaultConnector,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.versions",
        handler=_module_handler_returning_dict,
        summary="Read a KV v2 secret.",
        description="Read a secret.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    operator = _make_operator()
    target = _FakeTarget(product="vault")

    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.versions",
        target=target,
        params={"key": "value"},
    )
    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["echo"] == {"key": "value"}
    assert result.result["target_id"] == str(target.id)

    # Audit row written.
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "vault.kv.versions")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    row = rows[0]
    assert row.method == "DISPATCH"
    assert row.path == "vault.kv.versions"
    assert row.status_code == 200
    assert row.operator_sub == operator.sub
    assert row.tenant_id == operator.tenant_id
    assert row.target_id == target.id
    assert row.payload["op_id"] == "vault.kv.versions"
    assert row.payload["source_kind"] == "typed"
    assert row.payload["result_status"] == "ok"
    assert "params_hash" in row.payload


@pytest.mark.asyncio
async def test_dispatch_typed_handler_without_operator_param(
    stub_embedding_service: AsyncMock,
) -> None:
    """A typed handler with signature ``(target, params)`` is also accepted."""
    register_connector_v2(
        product="vault",
        version="",
        impl_id="",
        cls=_NoOpVaultConnector,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.ping",
        handler=_module_handler_target_params_only,
        summary="Ping.",
        description="Ping.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    operator = _make_operator()
    target = _FakeTarget(product="vault")

    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.ping",
        target=target,
        params={"hello": "world"},
    )
    assert result.status == "ok", result.error
    assert result.result == {"echo": {"hello": "world"}}


# ---------------------------------------------------------------------------
# No-connector path (ingested only -- typed handlers don't require resolution)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatch_ingested_returns_no_connector_when_resolver_misses(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """Ingested op with no matching connector -> ``no_connector`` error."""
    # Insert an ingested descriptor directly -- T4 only registers typed
    # rows, so we bypass it for the ingested test row.
    from datetime import UTC, datetime

    from meho_backplane.db.models import EndpointDescriptor

    descriptor = EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product="ghost",
        version="1.0",
        impl_id="ghost",
        op_id="GET:/api/test",
        source_kind="ingested",
        method="GET",
        path="/api/test",
        handler_ref=None,
        summary="Ghost",
        description="Ghost endpoint with no connector registered.",
        tags=[],
        parameter_schema={},
        response_schema=None,
        llm_instructions=None,
        safety_level="safe",
        requires_approval=False,
        is_enabled=True,
        embedding=stub_embedding_service.encode_one.return_value,
        custom_description=None,
        custom_notes=None,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        # A person confirmed its facts, so the call does not wait for that.
        **confirmed_facts("GET"),
    )
    session.add(descriptor)
    await session.commit()

    operator = _make_operator()
    target = _FakeTarget(product="ghost", version="1.0")

    result = await dispatch(
        operator=operator,
        connector_id="ghost-1.0",
        op_id="GET:/api/test",
        target=target,
        params={},
    )
    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("no_connector:")
    assert result.extras["error_code"] == "no_connector"
    # G0.14-T1 (#1142): the resolver's exception message rides under
    # extras.exception_message so operators see the diagnostic
    # without re-fetching the pod log.
    assert "exception_message" in result.extras
    assert "ghost" in result.extras["exception_message"]


@pytest.mark.asyncio
async def test_no_connector_error_names_target_product_not_connector_id(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """#2701: the ``no_connector`` error names the TARGET's product, not the caller's.

    Reproduces the exact reported shape: the ``connector_id`` product
    (``k8s``) resolves a valid descriptor, but the target is registered
    under a *different*, unadvertised product (``kubernetes``) so the
    resolver misses. The error must point at the failing input -- the
    target's ``kubernetes`` -- and must not echo the caller's ``k8s`` as
    the unsupported product (which read as "your connector_id is wrong").

    The sibling ghost/ghost test above cannot catch this: there the
    connector_id product and the target product are identical, so echoing
    either one happens to be correct.
    """
    from datetime import UTC, datetime

    from meho_backplane.db.models import EndpointDescriptor

    # Descriptor lives under product ``k8s`` so the connector_id
    # ``k8s-1.x`` lookup succeeds (Step 2). No connector advertises
    # ``kubernetes``, so resolving the target misses (Step 5).
    descriptor = EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product="k8s",
        version="1.x",
        impl_id="k8s",
        op_id="GET:/api/2701-about",
        source_kind="ingested",
        method="GET",
        path="/api/2701-about",
        handler_ref=None,
        summary="k8s about",
        description="Ingested op under product k8s.",
        tags=[],
        parameter_schema={},
        response_schema=None,
        llm_instructions=None,
        safety_level="safe",
        requires_approval=False,
        is_enabled=True,
        embedding=stub_embedding_service.encode_one.return_value,
        custom_description=None,
        custom_notes=None,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        # A person confirmed its facts, so the call does not wait for that.
        **confirmed_facts("GET"),
    )
    session.add(descriptor)
    await session.commit()

    operator = _make_operator()
    # Target's registered product differs from the connector_id product;
    # no version anywhere, so the resolver sees version=None.
    target = _FakeTarget(product="kubernetes")

    result = await dispatch(
        operator=operator,
        connector_id="k8s-1.x",
        op_id="GET:/api/2701-about",
        target=target,
        params={},
    )

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("no_connector:")
    # Names the target's product (the failing input) ...
    assert "product='kubernetes'" in result.error
    # ... and does NOT present the caller's connector_id product as the
    # unsupported product (the misattribution #2701 is about).
    assert "product='k8s'" not in result.error
    # The version the resolver actually saw was None (no fingerprint,
    # no operator-asserted version), not the connector_id's ``1.x``.
    assert "version=None" in result.error
    assert "version='1.x'" not in result.error
    # Machine-readable extras align to the target, not the connector_id.
    assert result.extras["error_code"] == "no_connector"
    assert result.extras["product"] == "kubernetes"
    assert result.extras["version"] is None


async def test_no_connector_error_names_the_probe_again_fix_for_old_openbao_target(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """An OpenBao target probed before 0.47 is stored as ``vault`` 2.x.

    No connector serves it, and the error names the fix. The resolver test
    in ``test_connectors_vault_version_ranges.py`` covers the target after a
    probe that finds ``openbao``.
    """
    from datetime import UTC, datetime
    from types import SimpleNamespace

    from meho_backplane.db.models import EndpointDescriptor

    descriptor = EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="GET:/v1/openbao-hint",
        source_kind="ingested",
        method="GET",
        path="/v1/openbao-hint",
        handler_ref=None,
        summary="vault op",
        description="Ingested op under product vault.",
        tags=[],
        parameter_schema={},
        response_schema=None,
        llm_instructions=None,
        safety_level="safe",
        requires_approval=False,
        is_enabled=True,
        embedding=stub_embedding_service.encode_one.return_value,
        custom_description=None,
        custom_notes=None,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        # A person confirmed its facts, so the call does not wait for that.
        **confirmed_facts("GET"),
    )
    session.add(descriptor)
    await session.commit()

    target = _FakeTarget(product="vault", version="2.7.1", name="bao-one")
    target.fingerprint = SimpleNamespace(version="2.7.1", product="vault")

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vault-1.x",
        op_id="GET:/v1/openbao-hint",
        target=target,
        params={},
    )

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("no_connector:")
    assert "meho targets probe -- bao-one" in result.error
    assert result.extras["error_code"] == "no_connector"
    assert "meho targets probe -- bao-one" in result.extras["hint"]


# ---------------------------------------------------------------------------
# #4139: an op that needs a target and got none says so in one clear line
# ---------------------------------------------------------------------------

_TARGET_REQUIRED_TEXT = (
    "target_required: this operation needs a target; call list_targets and pass a target name"
)


async def _add_ghost_ingested_op(
    session: AsyncSession,
    embedding: Any,
    *,
    op_id: str = "GET:/api/test",
    safety_level: str = "safe",
    requires_approval: bool = False,
) -> None:
    """Insert one ``ghost-1.0`` ingested descriptor (no connector registered)."""
    session.add(
        EndpointDescriptor(
            id=uuid.uuid4(),
            tenant_id=None,
            product="ghost",
            version="1.0",
            impl_id="ghost",
            op_id=op_id,
            source_kind="ingested",
            method="GET",
            path="/api/test",
            handler_ref=None,
            summary="Ghost",
            description="Ghost endpoint.",
            tags=[],
            parameter_schema={},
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
            # A person confirmed its facts, so the call does not wait for that.
            **confirmed_facts("GET"),
        )
    )
    await session.commit()


@pytest.mark.asyncio
async def test_dispatch_and_preview_ingested_op_without_target_return_target_required(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """An ingested op with ``target=None`` is a missing target, not a connector miss."""
    await _add_ghost_ingested_op(session, stub_embedding_service.encode_one.return_value)
    operator = _make_operator()

    result = await dispatch(
        operator=operator,
        connector_id="ghost-1.0",
        op_id="GET:/api/test",
        target=None,
        params={},
    )
    assert result.status == "error"
    assert result.error == _TARGET_REQUIRED_TEXT
    assert result.extras["error_code"] == "target_required"
    assert result.extras["op_id"] == "GET:/api/test"

    preview = await preview_dispatch(
        operator=operator,
        connector_id="ghost-1.0",
        op_id="GET:/api/test",
        target=None,
        params={},
    )
    assert preview["status"] == "error"
    assert preview["error"] == _TARGET_REQUIRED_TEXT
    assert preview["extras"]["error_code"] == "target_required"
    assert preview["extras"]["op_id"] == "GET:/api/test"


@pytest.mark.asyncio
async def test_dispatch_missing_target_is_checked_before_the_policy_gate(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """A destructive op without a target fails at once: no approval wait, no audit row."""
    await _add_ghost_ingested_op(
        session,
        stub_embedding_service.encode_one.return_value,
        op_id="DELETE:/api/test",
        safety_level="destructive",
        requires_approval=True,
    )

    result = await dispatch(
        operator=_make_operator(principal_kind=PrincipalKind.AGENT),
        connector_id="ghost-1.0",
        op_id="DELETE:/api/test",
        target=None,
        params={},
    )
    assert result.status == "error"
    assert result.extras["error_code"] == "target_required"
    rows = await session.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.path == "DELETE:/api/test")
    )
    assert rows == 0


@pytest.mark.asyncio
async def test_dispatch_and_preview_target_without_product_keep_no_connector(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """A real target that has no product still gets today's ``no_connector`` answer."""
    await _add_ghost_ingested_op(session, stub_embedding_service.encode_one.return_value)
    operator = _make_operator()
    target = _FakeTarget(product="")

    result = await dispatch(
        operator=operator,
        connector_id="ghost-1.0",
        op_id="GET:/api/test",
        target=target,
        params={},
    )
    assert result.extras["error_code"] == "no_connector"
    assert "target has no product slug" in result.extras["exception_message"]

    preview = await preview_dispatch(
        operator=operator,
        connector_id="ghost-1.0",
        op_id="GET:/api/test",
        target=target,
        params={},
    )
    assert preview["extras"]["error_code"] == "no_connector"
    assert "target has no product slug" in preview["error"]


# ---------------------------------------------------------------------------
# G0.14-T1 (#1142): typed/composite resolver miss must surface
# no_connector (matching the ingested branch), and the resolver's
# AmbiguousConnectorResolution must surface ambiguous_connector on
# both branches with the diagnostic message preserved verbatim.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatch_typed_returns_no_connector_when_resolver_misses(
    stub_embedding_service: AsyncMock,
) -> None:
    """Typed branch mirrors the ingested branch's resolver-miss label.

    Pre-G0.14-T1 (#1142) the typed/composite branch silently returned
    ``(None, None)`` on :exc:`NoMatchingConnector`, letting an unbound
    bound-method handler proceed to dispatch and re-surface as the
    misleading ``connector_error: RuntimeError: typed handler ...
    reached dispatch still unbound`` from :mod:`_branches`. After
    #1142 the typed branch returns the explicit ``no_connector``
    label (with the resolver's exception message in
    ``extras["exception_message"]``) so operators see the upstream
    diagnosis, matching ``signals 7`` and ``8`` of
    a consumer dogfood report.
    """
    # Register a typed op for a product, but DON'T register a
    # connector class for it — the resolver must miss.
    await register_typed_operation(
        product="phantom",
        version="1.x",
        impl_id="phantom",
        op_id="phantom.ping",
        handler=_module_handler_returning_dict,
        summary="Phantom op.",
        description="Phantom op for resolver-miss coverage.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
    )

    operator = _make_operator()
    target = _FakeTarget(product="phantom")

    result = await dispatch(
        operator=operator,
        connector_id="phantom-1.x",
        op_id="phantom.ping",
        target=target,
        params={},
    )
    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("no_connector:")
    assert result.extras["error_code"] == "no_connector"
    # Resolver-message passthrough: the operator can read the resolver's
    # exception text right off the OperationResult.
    assert "exception_message" in result.extras
    assert "phantom" in result.extras["exception_message"]


@pytest.mark.asyncio
async def test_dispatch_typed_returns_ambiguous_when_resolver_cant_tiebreak(
    stub_embedding_service: AsyncMock,
) -> None:
    """Typed branch surfaces ``ambiguous_connector`` with the resolver's diagnostic message.

    Mirrors a live Kubernetes target shape from
    a consumer dogfood report, signal 8: the Kubernetes connector
    self-registers under ``('k8s', '', '')`` (v1) AND ``('k8s',
    '1.x', 'k8s')`` (v2), the tie-break ladder treats both as
    equally specific (both have ``supported_version_range=None``),
    and :exc:`AmbiguousConnectorResolution` propagates. Pre-#1142
    that exception bubbled past the dispatcher as a bare 500; after
    #1142 it lands as a structured ``ambiguous_connector`` error
    with the message verbatim in ``extras["exception_message"]``.
    """

    class _ConflictA(Connector):
        product = "kclash"

        async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
            raise NotImplementedError

        async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
            raise NotImplementedError

        async def execute(  # type: ignore[override]
            self, target: Any, op_id: str, params: dict[str, Any]
        ) -> OperationResult:
            raise NotImplementedError

    class _ConflictB(Connector):
        product = "kclash"

        async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
            raise NotImplementedError

        async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
            raise NotImplementedError

        async def execute(  # type: ignore[override]
            self, target: Any, op_id: str, params: dict[str, Any]
        ) -> OperationResult:
            raise NotImplementedError

    # Two connectors for the same product, both with no version range
    # and equal priority (default 0) — the tie-break ladder ends
    # ambiguous after every step.
    from meho_backplane.connectors.registry import register_connector_v2 as _reg

    _reg(product="kclash", version="", impl_id="a", cls=_ConflictA)
    _reg(product="kclash", version="", impl_id="b", cls=_ConflictB)

    # Register a typed op against this product so the dispatcher
    # reaches the connector-resolution step on the typed branch.
    await register_typed_operation(
        product="kclash",
        version="1.x",
        impl_id="kclash",
        op_id="kclash.ping",
        handler=_module_handler_returning_dict,
        summary="Ping.",
        description="Ping.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
    )

    operator = _make_operator()
    target = _FakeTarget(product="kclash")

    result = await dispatch(
        operator=operator,
        connector_id="kclash-1.x",
        op_id="kclash.ping",
        target=target,
        params={},
    )
    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("ambiguous_connector:")
    assert result.extras["error_code"] == "ambiguous_connector"
    # The resolver's exception text — naming the candidates and the
    # remediation step — rides verbatim. Operators see the same
    # diagnostic on the wire that the pod log emits.
    msg = result.extras["exception_message"]
    assert "preferred_impl_id" in msg
    assert "kclash" in msg


# ---------------------------------------------------------------------------
# G0.20-T6 (#1506): a target-requiring typed/composite op invoked with
# ``target=None`` must return a clean ``target_required`` usage error --
# NOT the opaque ``connector_error: RuntimeError`` the self-guard in
# ``dispatch_typed`` emits for a genuine instance-cache fault. The guard
# keys on handler SHAPE (self-first => needs target), so a legitimately
# target-less module-level handler still dispatches unchanged.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatch_self_first_handler_no_target_returns_target_required(
    stub_embedding_service: AsyncMock,
) -> None:
    """Self-first typed op + ``target=None`` -> structured ``target_required``.

    Pre-#1506 the dispatcher short-circuited connector resolution on
    ``target is None`` and let the self-first handler proceed unbound,
    tripping ``dispatch_typed``'s loud self-guard ``RuntimeError`` — which
    the generic ``except Exception`` then mislabelled as
    ``connector_error: RuntimeError`` ("...instance-cache fault..."), an
    internal-looking message for what is an omitted-argument usage error.
    The fix catches the no-target case at resolution time and returns the
    clean ``target_required`` envelope naming the op.
    """
    register_connector_v2(
        product="selffirst",
        version="",
        impl_id="",
        cls=_SelfFirstTypedConnector,
    )
    await register_typed_operation(
        product="selffirst",
        version="1.x",
        impl_id="selffirst",
        op_id="selffirst.thing.list",
        handler=_SelfFirstTypedConnector.list_things,
        summary="List things (self-first).",
        description="Self-first typed op requiring a target.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
    )

    operator = _make_operator()

    result = await dispatch(
        operator=operator,
        connector_id="selffirst-1.x",
        op_id="selffirst.thing.list",
        target=None,
        params={},
    )

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("target_required:")
    assert result.extras["error_code"] == "target_required"
    assert result.extras["op_id"] == "selffirst.thing.list"
    # The misleading internal envelope must NOT surface.
    assert "connector_error" not in (result.error or "")
    assert result.extras["error_code"] != "connector_error"


@pytest.mark.asyncio
async def test_dispatch_module_level_handler_no_target_still_dispatches(
    stub_embedding_service: AsyncMock,
) -> None:
    """A legitimately target-less module-level typed op still dispatches.

    The no-target guard keys on handler SHAPE, not just
    ``source_kind``+``target``: a module-level handler (no ``self``) needs
    no connector instance, so ``target=None`` is valid and the dispatch
    runs with ``connector_instance=None`` (regression guard for #1506's
    second acceptance criterion).
    """
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.targetless",
        handler=_module_handler_target_optional,
        summary="Target-less module-level op.",
        description="Module-level typed op that needs no target.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    operator = _make_operator()

    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.targetless",
        target=None,
        params={"hello": "world"},
    )

    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["echo"] == {"hello": "world"}
    assert result.result["target_is_none"] is True


def test_handler_requires_target_flags_connector_declaring_composite() -> None:
    """A ``connector``-declaring composite needs a target (#2253 carry-forward).

    :func:`_handler_requires_target` keys the no-target guard on handler
    shape. A direct-session composite reaches its connector instance
    through the resolved target (the dispatcher builds the instance from a
    non-None target), so dispatching it with ``target=None`` would forward
    ``connector=None`` and ``AttributeError`` on the first
    ``connector._get_json`` call. The guard must therefore treat it like
    the self-first shape and return ``True`` so the caller surfaces the
    clean ``target_required`` envelope. A ``dispatch_child``-only composite
    and a plain module-level typed handler both stay ``False`` -- neither
    dereferences a per-target connector instance.
    """
    module = "tests.test_operations_dispatcher"
    assert _handler_requires_target(f"{module}._module_composite_handler_connector") is True
    assert _handler_requires_target(f"{module}._module_composite_handler") is False
    assert _handler_requires_target(f"{module}._module_handler_target_optional") is False


@pytest.mark.asyncio
async def test_dispatch_ingested_returns_ambiguous_when_resolver_cant_tiebreak(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """Ingested branch catches ``AmbiguousConnectorResolution`` the same way.

    Both source-kind branches must mirror each other on the
    resolver's two diagnostic exception shapes — pre-#1142 the
    ingested branch caught ``NoMatchingConnector`` only, and any
    ambiguity from the resolver propagated past the dispatcher into
    FastAPI as a bare 500.
    """

    class _AmbA(Connector):
        product = "ghost"

        async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
            raise NotImplementedError

        async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
            raise NotImplementedError

        async def execute(  # type: ignore[override]
            self, target: Any, op_id: str, params: dict[str, Any]
        ) -> OperationResult:
            raise NotImplementedError

    class _AmbB(Connector):
        product = "ghost"

        async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
            raise NotImplementedError

        async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
            raise NotImplementedError

        async def execute(  # type: ignore[override]
            self, target: Any, op_id: str, params: dict[str, Any]
        ) -> OperationResult:
            raise NotImplementedError

    from meho_backplane.connectors.registry import register_connector_v2 as _reg

    _reg(product="ghost", version="", impl_id="a", cls=_AmbA)
    _reg(product="ghost", version="", impl_id="b", cls=_AmbB)

    # Build an ingested descriptor that points at the ambiguous
    # product. Bypasses ``register_typed_operation`` because that
    # helper only writes typed/composite rows.
    from datetime import UTC, datetime

    from meho_backplane.db.models import EndpointDescriptor

    descriptor = EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product="ghost",
        version="1.0",
        impl_id="ghost",
        op_id="GET:/api/probe",
        source_kind="ingested",
        method="GET",
        path="/api/probe",
        handler_ref=None,
        summary="Ghost probe.",
        description="Ghost probe.",
        tags=[],
        parameter_schema={},
        response_schema=None,
        llm_instructions=None,
        safety_level="safe",
        requires_approval=False,
        is_enabled=True,
        embedding=stub_embedding_service.encode_one.return_value,
        custom_description=None,
        custom_notes=None,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        # A person confirmed its facts, so the call does not wait for that.
        **confirmed_facts("GET"),
    )
    session.add(descriptor)
    await session.commit()

    operator = _make_operator()
    target = _FakeTarget(product="ghost")

    result = await dispatch(
        operator=operator,
        connector_id="ghost-1.0",
        op_id="GET:/api/probe",
        target=target,
        params={},
    )
    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("ambiguous_connector:")
    assert result.extras["error_code"] == "ambiguous_connector"
    msg = result.extras["exception_message"]
    assert "preferred_impl_id" in msg
    assert "ghost" in msg


# ---------------------------------------------------------------------------
# Ingested dispatch -- builds the right httpx request (mocked)
# ---------------------------------------------------------------------------


class _FakeHttpConnector(HttpConnector):
    """Ingested-dispatch test fixture: records ``_request_json`` calls."""

    product = "demo"
    accepts_ingested_operations = True
    version = "1.0"
    impl_id = "demo-rest"
    supported_version_range = ">=1.0,<2.0"

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[dict[str, Any]] = []

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(  # type: ignore[override]
        self,
        target: Any,
        op_id: str,
        params: dict[str, Any],
    ) -> OperationResult:
        raise NotImplementedError

    async def _request_json(  # type: ignore[override]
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
        self.calls.append(
            {
                "target": target,
                "method": method,
                "path": path,
                "operator": operator,
                "params": params,
                "json": json,
                "extra_headers": extra_headers,
            }
        )
        return {"ok": True, "method": method, "path": path}


# ---------------------------------------------------------------------------
# #3600 -- sibling-catalog fallback for ingested ops
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatch_ingested_builds_request_via_request_json(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """Ingested dispatch: path vars substituted, query/body split, ``_request_json`` called."""
    from datetime import UTC, datetime

    from meho_backplane.db.models import EndpointDescriptor

    register_connector_v2(
        product="demo",
        version="1.0",
        impl_id="demo-rest",
        cls=_FakeHttpConnector,
    )

    descriptor = EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product="demo",
        version="1.0",
        impl_id="demo-rest",
        op_id="GET:/api/test/{id}",
        source_kind="ingested",
        method="GET",
        path="/api/test/{id}",
        handler_ref=None,
        summary="Test op",
        description="Ingested test op.",
        tags=[],
        parameter_schema={
            "type": "object",
            "properties": {
                "id": {"type": "string", "x-meho-param-loc": "path"},
                "filter": {"type": "string", "x-meho-param-loc": "query"},
            },
        },
        response_schema=None,
        llm_instructions=None,
        safety_level="safe",
        requires_approval=False,
        is_enabled=True,
        embedding=stub_embedding_service.encode_one.return_value,
        custom_description=None,
        custom_notes=None,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        # A person confirmed its facts, so the call does not wait for that.
        **confirmed_facts("GET"),
    )
    session.add(descriptor)
    await session.commit()

    operator = _make_operator()
    target = _FakeTarget(product="demo", version="1.0")

    result = await dispatch(
        operator=operator,
        connector_id="demo-rest-1.0",
        op_id="GET:/api/test/{id}",
        target=target,
        params={"id": "abc-123", "filter": "name=foo"},
    )

    # Recover the connector instance via the resolver to inspect calls.
    from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE

    instance = next(v for k, v in _CONNECTOR_INSTANCE_CACHE.items() if k is _FakeHttpConnector)
    assert isinstance(instance, _FakeHttpConnector)
    assert len(instance.calls) == 1
    call = instance.calls[0]
    assert call["method"] == "GET"
    assert call["path"] == "/api/test/abc-123"
    assert call["params"] == {"filter": "name=foo"}
    assert call["operator"] is operator

    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["method"] == "GET"


# ---------------------------------------------------------------------------
# Ingested write-body round-trip (#1656): the ``loc=="body"`` container
# param's *value* must go on the wire unwrapped. Drives the REAL
# ``HttpConnector._post_json`` httpx transport and captures the outbound
# request with respx, so the assertion is on the actual bytes a vendor API
# (here gh-rest issue-create) would receive — not a mocked transport seam.
# ---------------------------------------------------------------------------


class _RoundTripHttpConnector(HttpConnector):
    """Ingested-dispatch fixture exercising the real httpx ``_post_json``.

    Unlike :class:`_FakeHttpConnector` (which records ``_request_json``
    calls), this connector keeps :class:`HttpConnector`'s real transport so
    the request is genuinely serialized and sent — respx intercepts it at
    the wire. Only ``auth_headers`` and the three ABC methods are
    overridden; ``_base_url`` derives ``https://{target.host}`` from the
    target, which the test mocks via ``respx.mock(base_url=...)``.
    """

    product = "gh"
    accepts_ingested_operations = True
    version = "3.0"
    impl_id = "gh-rest"
    supported_version_range = ">=3.0,<4.0"

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(  # type: ignore[override]
        self,
        target: Any,
        op_id: str,
        params: dict[str, Any],
    ) -> OperationResult:
        raise NotImplementedError

    async def auth_headers(  # type: ignore[override]
        self,
        target: Any,
        operator: Operator,
    ) -> dict[str, str]:
        return {"authorization": "Bearer test-token"}


def _gh_issue_create_descriptor(embedding: Any) -> Any:
    """Build a gh-rest ``POST:/repos/{owner}/{repo}/issues`` ingested descriptor.

    Mirrors the G0.7 ingester's output shape: ``owner``/``repo`` are
    ``x-meho-param-loc='path'`` and the requestBody is a single ``body``
    property tagged ``x-meho-param-loc='body'`` (see ``ingest.openapi``).
    """
    from datetime import UTC, datetime

    from meho_backplane.db.models import EndpointDescriptor

    return EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product="gh",
        version="3.0",
        rules_version="3",  # the import ran the catalog rules of "gh" "3"
        impl_id="gh-rest",
        op_id="POST:/repos/{owner}/{repo}/issues",
        source_kind="ingested",
        method="POST",
        path="/repos/{owner}/{repo}/issues",
        handler_ref=None,
        summary="Create an issue",
        description="Create an issue on a repository.",
        tags=[],
        parameter_schema={
            "type": "object",
            "properties": {
                "owner": {"type": "string", "x-meho-param-loc": "path"},
                "repo": {"type": "string", "x-meho-param-loc": "path"},
                "body": {"type": "object", "x-meho-param-loc": "body"},
            },
            "required": ["owner", "repo", "body"],
        },
        response_schema=None,
        llm_instructions=None,
        safety_level="caution",
        requires_approval=False,
        is_enabled=True,
        embedding=embedding,
        custom_description=None,
        custom_notes=None,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        # A person confirmed its facts, so the call does not wait for that.
        **confirmed_facts("POST"),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "issue_body",
    [
        pytest.param({"title": "X"}, id="title-only"),
        pytest.param({"title": "X", "body": "Y"}, id="title-and-body"),
    ],
)
async def test_dispatch_ingested_post_sends_unwrapped_request_body(
    issue_body: dict[str, Any],
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """gh-rest issue-create sends the body param's *value* (unwrapped) on the wire.

    Regression for #1656: the dispatcher previously serialized
    ``{"body": {"title": "X"}}`` (the ``{name: value}`` bucket) instead of
    ``{"title": "X"}`` (the value), which GitHub 422s. Asserts the captured
    outbound body is exactly the requestBody value and that a recorded 201
    round-trips to ``status='ok'``.
    """
    import json as _json

    import respx

    register_connector_v2(
        product="gh",
        version="3.0",
        impl_id="gh-rest",
        cls=_RoundTripHttpConnector,
    )

    session.add(_gh_issue_create_descriptor(stub_embedding_service.encode_one.return_value))
    await session.commit()

    operator = _make_operator()
    target = _FakeTarget(product="gh", version="3.0", host="api.github.test", port=443)

    with respx.mock(base_url="https://api.github.test", assert_all_called=True) as mock:
        route = mock.post("/repos/octocat/hello/issues").respond(
            201, json={"number": 7, "title": issue_body["title"]}
        )
        result = await dispatch(
            operator=operator,
            connector_id="gh-rest-3.0",
            op_id="POST:/repos/{owner}/{repo}/issues",
            target=target,
            params={"owner": "octocat", "repo": "hello", "body": issue_body},
            # A write sent with a token waits for approval (#3980); this test
            # checks the wire request of the approved run.
            _approved=True,
        )

    assert route.called
    sent = route.calls.last.request
    # The path params substitute into the URL; the body param's *value* is
    # the wire body — never wrapped under the ``"body"`` key.
    assert sent.url.path == "/repos/octocat/hello/issues"
    # Exact-equality is the load-bearing check: a wire body equal to the
    # requestBody value proves the dispatcher did NOT wrap it under "body".
    assert _json.loads(sent.content) == issue_body

    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["number"] == 7


def _gh_update_issue_descriptor(embedding: Any, *, verb: str) -> Any:
    """Build a gh-rest ``{verb}:/repos/{owner}/{repo}/issues/{number}`` descriptor.

    Carries a header-located param (``X-Trace``) alongside the path params and
    the requestBody container, so a dispatch can prove both the real verb and
    the header bucket reach the wire (#1968).
    """
    from datetime import UTC, datetime

    from meho_backplane.db.models import EndpointDescriptor

    return EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product="gh",
        version="3.0",
        rules_version="3",  # the import ran the catalog rules of "gh" "3"
        impl_id="gh-rest",
        op_id=f"{verb}:/repos/{{owner}}/{{repo}}/issues/{{number}}",
        source_kind="ingested",
        method=verb,
        path="/repos/{owner}/{repo}/issues/{number}",
        handler_ref=None,
        summary="Update an issue",
        description="Update an issue on a repository.",
        tags=[],
        parameter_schema={
            "type": "object",
            "properties": {
                "owner": {"type": "string", "x-meho-param-loc": "path"},
                "repo": {"type": "string", "x-meho-param-loc": "path"},
                "number": {"type": "integer", "x-meho-param-loc": "path"},
                "X-Trace": {"type": "string", "x-meho-param-loc": "header"},
                "body": {"type": "object", "x-meho-param-loc": "body"},
            },
            "required": ["owner", "repo", "number", "body"],
        },
        response_schema=None,
        llm_instructions=None,
        safety_level="caution",
        requires_approval=False,
        is_enabled=True,
        embedding=embedding,
        custom_description=None,
        custom_notes=None,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        # A person confirmed its facts, so the call does not wait for that.
        **confirmed_facts(verb),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("verb", ["PUT", "PATCH", "DELETE"])
async def test_dispatch_ingested_honors_verb_and_forwards_header_param(
    verb: str,
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """An ingested PUT/PATCH/DELETE reaches the wire with its real verb + header param.

    Regression for #1968: ``dispatch_ingested`` previously routed every
    non-idempotent verb through a hardcoded-``POST`` ``_post_json`` and dropped
    the header-located params bucket entirely. Drives the real httpx transport
    via respx so the assertion is on the actual outbound request.
    """
    import respx

    register_connector_v2(
        product="gh",
        version="3.0",
        impl_id="gh-rest",
        cls=_RoundTripHttpConnector,
    )

    session.add(
        _gh_update_issue_descriptor(stub_embedding_service.encode_one.return_value, verb=verb)
    )
    await session.commit()

    operator = _make_operator()
    target = _FakeTarget(product="gh", version="3.0", host="api.github.test", port=443)

    with respx.mock(base_url="https://api.github.test", assert_all_called=True) as mock:
        route = mock.request(verb, "/repos/octocat/hello/issues/7").respond(
            200, json={"number": 7, "state": "closed"}
        )
        result = await dispatch(
            operator=operator,
            connector_id="gh-rest-3.0",
            op_id=f"{verb}:/repos/{{owner}}/{{repo}}/issues/{{number}}",
            target=target,
            params={
                "owner": "octocat",
                "repo": "hello",
                "number": 7,
                "X-Trace": "trace-123",
                "body": {"state": "closed"},
            },
            # A write sent with a token waits for approval (#3980); this test
            # checks the wire request of the approved run.
            _approved=True,
        )

    assert route.called
    sent = route.calls.last.request
    # The real declared verb is on the wire — not a downgraded POST.
    assert sent.method == verb
    # The header-located param reached the outgoing request.
    assert sent.headers["x-trace"] == "trace-123"
    # The auth header still rides alongside.
    assert sent.headers["authorization"] == "Bearer test-token"

    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["state"] == "closed"


class _QueryParamRoundTripHttpConnector(_RoundTripHttpConnector):
    """Neutral synthetic connector for the query-on-non-idempotent regression.

    Reuses :class:`_RoundTripHttpConnector`'s real httpx transport +
    ``auth_headers`` / ABC overrides; only the vendor identity differs so the
    descriptor's ``(product, version, impl_id)`` resolves to this class
    without shadowing the gh-rest fixtures above.
    """

    product = "acme"
    version = "1.0"
    impl_id = "acme-rest"
    supported_version_range = ">=1.0,<2.0"


def _acme_thing_action_descriptor(embedding: Any) -> Any:
    """Build an ``POST:/things/{thing_id}/actions`` ingested descriptor.

    Models the latent class #3092 names: a non-idempotent op whose spec
    declares an ``in: query`` parameter (``action``) that is NOT baked into
    the path literal, alongside a path param and the requestBody container.
    """
    from datetime import UTC, datetime

    from meho_backplane.db.models import EndpointDescriptor

    return EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product="acme",
        version="1.0",
        impl_id="acme-rest",
        op_id="POST:/things/{thing_id}/actions",
        source_kind="ingested",
        method="POST",
        path="/things/{thing_id}/actions",
        handler_ref=None,
        summary="Run an action on a thing",
        description="Run a named action on a thing.",
        tags=[],
        parameter_schema={
            "type": "object",
            "properties": {
                "thing_id": {"type": "string", "x-meho-param-loc": "path"},
                "action": {"type": "string", "x-meho-param-loc": "query"},
                "body": {"type": "object", "x-meho-param-loc": "body"},
            },
            "required": ["thing_id", "action", "body"],
        },
        response_schema=None,
        llm_instructions=None,
        safety_level="caution",
        requires_approval=False,
        is_enabled=True,
        embedding=embedding,
        custom_description=None,
        custom_notes=None,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        # A person confirmed its facts, so the call does not wait for that.
        **confirmed_facts("POST"),
    )


@pytest.mark.asyncio
async def test_dispatch_ingested_post_forwards_query_param(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """An ingested POST forwards an ``in: query`` param (not in the path) to the wire.

    Regression for #3092: ``dispatch_ingested`` routed non-idempotent verbs
    through ``_post_json``, which had no ``params=`` seam, so a query-located
    param not baked into the path literal was silently dropped at the wire
    (idempotent verbs were unaffected -- ``_request_json`` already passed
    ``params=``). Drives the real httpx transport via respx and asserts the
    outbound request carries the query string.
    """
    import json as _json

    import respx

    register_connector_v2(
        product="acme",
        version="1.0",
        impl_id="acme-rest",
        cls=_QueryParamRoundTripHttpConnector,
    )

    session.add(_acme_thing_action_descriptor(stub_embedding_service.encode_one.return_value))
    await session.commit()

    operator = _make_operator()
    target = _FakeTarget(product="acme", version="1.0", host="api.acme.test", port=443)

    with respx.mock(base_url="https://api.acme.test", assert_all_called=True) as mock:
        route = mock.post("/things/widget-1/actions").respond(200, json={"status": "queued"})
        result = await dispatch(
            operator=operator,
            connector_id="acme-rest-1.0",
            op_id="POST:/things/{thing_id}/actions",
            target=target,
            params={"thing_id": "widget-1", "action": "start", "body": {"force": True}},
            # A write sent with a token waits for approval (#3980); this test
            # checks the wire request of the approved run.
            _approved=True,
        )

    assert route.called
    sent = route.calls.last.request
    # The path param substitutes into the URL literal ...
    assert sent.url.path == "/things/widget-1/actions"
    # ... and the query-located param reaches the wire as the query string --
    # the #3092 regression: previously dropped on the non-idempotent path.
    assert sent.url.params["action"] == "start"
    # The body param's value still rides unwrapped alongside the query string.
    assert _json.loads(sent.content) == {"force": True}

    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["status"] == "queued"


def test_unwrap_body_returns_value_not_wrapper() -> None:
    """`_unwrap_body` yields the body param's value (unwrapped), or None when empty.

    Locks the serialization contract shared by both body-carrying dispatch
    arms (POST/PUT/PATCH/DELETE *and* GET-with-body): the single
    `x-meho-param-loc='body'` param's value is the request body, never a
    `{name: value}` wrapper (#1656).
    """
    from meho_backplane.operations._branches import _unwrap_body

    # Empty bucket -> no body (httpx omits the request body).
    assert _unwrap_body({}) is None
    # Single body param -> its value, unwrapped (the GitHub issue-create shape).
    assert _unwrap_body({"body": {"title": "X"}}) == {"title": "X"}
    # The param name is irrelevant — the *value* is returned regardless.
    assert _unwrap_body({"payload": [1, 2, 3]}) == [1, 2, 3]


def test_unwrap_body_rejects_multiple_body_params() -> None:
    """More than one `loc=='body'` param is an ingest-modelling fault -> raise.

    A descriptor must carry exactly one requestBody container param. Failing
    loud beats silently picking one and sending a body the caller never
    asked for.
    """
    from meho_backplane.operations._branches import _unwrap_body

    with pytest.raises(RuntimeError, match="multiple 'body' params"):
        _unwrap_body({"body": {"title": "X"}, "extra": {"k": "v"}})


# ---------------------------------------------------------------------------
# Composite dispatch + audit-tree linkage
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatch_composite_receives_dispatch_and_emits_child_row(
    stub_embedding_service: AsyncMock,
) -> None:
    """Composite handler receives ``dispatch`` + child audit row carries ``parent_audit_id``."""
    register_connector_v2(
        product="vault",
        version="",
        impl_id="",
        cls=_NoOpVaultConnector,
    )
    # Register the child op first (typed) and the composite second.
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.list",
        handler=_module_handler_target_params_only,
        summary="List secrets.",
        description="List secrets.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )
    # Composite descriptor: inserted directly because T4's register
    # helper only emits typed rows.
    from datetime import UTC, datetime

    from meho_backplane.db.models import EndpointDescriptor

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        s.add(
            EndpointDescriptor(
                id=uuid.uuid4(),
                tenant_id=None,
                product="vault",
                version="1.x",
                impl_id="vault",
                op_id="vault.composite.audit",
                source_kind="composite",
                method=None,
                path=None,
                handler_ref="tests.test_operations_dispatcher._module_composite_handler",
                summary="Composite audit.",
                description="Composite that lists secrets.",
                tags=[],
                parameter_schema={"type": "object"},
                response_schema=None,
                llm_instructions=None,
                safety_level="safe",
                requires_approval=False,
                is_enabled=True,
                embedding=stub_embedding_service.encode_one.return_value,
                custom_description=None,
                custom_notes=None,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
                # A high-risk target: the made-up operation declares no change of rights.
                changes_rights=False,
            )
        )
        await s.commit()

    operator = _make_operator()
    target = _FakeTarget(product="vault")

    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.composite.audit",
        target=target,
        params={"path": "/"},
    )
    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["parent"] == "ok"
    assert result.result["child_status"] == "ok"

    # Two audit rows -- composite parent + child kv.list.
    async with sessionmaker() as fresh:
        rows = (
            (
                await fresh.execute(
                    select(AuditLog).where(
                        AuditLog.path.in_({"vault.composite.audit", "vault.kv.list"})
                    )
                )
            )
            .scalars()
            .all()
        )
    by_path = {r.path: r for r in rows}
    assert "vault.composite.audit" in by_path
    assert "vault.kv.list" in by_path
    parent = by_path["vault.composite.audit"]
    child = by_path["vault.kv.list"]
    # T7 (#398) ships the real ``audit_log.parent_audit_id`` column;
    # the child row carries the composite parent's id on the column
    # directly. The payload mirror is preserved for the broadcast-
    # event surface.
    assert child.parent_audit_id == parent.id
    assert child.payload.get("parent_audit_id") == str(parent.id)
    # The parent row has no parent of its own.
    assert parent.parent_audit_id is None
    assert "parent_audit_id" not in parent.payload


# ---------------------------------------------------------------------------
# Composite terminal-error envelope -> dispatch error (#3809)
# ---------------------------------------------------------------------------


async def _register_module_composite(
    op_id: str,
    handler_ref: str,
    embedding: Any,
    *,
    tags: list[str] | None = None,
    op_class: str | None = None,
) -> None:
    """Insert a ``source_kind='composite'`` descriptor pointing at a module handler.

    T4's ``register_composite_operation`` helper emits typed rows only, so the
    composite descriptor is inserted directly (the shape the audit-tree test
    above already relies on).
    """
    from datetime import UTC, datetime

    async with get_sessionmaker()() as s:
        s.add(
            EndpointDescriptor(
                id=uuid.uuid4(),
                tenant_id=None,
                product="vault",
                version="1.x",
                impl_id="vault",
                op_id=op_id,
                source_kind="composite",
                method=None,
                path=None,
                handler_ref=handler_ref,
                summary="Composite terminal-error probe.",
                description="Composite returning a structured envelope.",
                tags=tags or [],
                op_class=op_class,
                parameter_schema={"type": "object"},
                response_schema=None,
                llm_instructions=None,
                safety_level="safe",
                requires_approval=False,
                is_enabled=True,
                embedding=embedding,
                custom_description=None,
                custom_notes=None,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
                # A high-risk target: the made-up operation declares no change of rights.
                changes_rights=False,
            )
        )
        await s.commit()


@pytest.mark.asyncio
async def test_dispatch_composite_terminal_error_envelope_audits_error(
    stub_embedding_service: AsyncMock,
) -> None:
    """A composite envelope with an ``error``-severity issue dispatches as an error (#3809).

    Regression for the terminal-error-as-dict bug: before the fix the
    dispatcher recorded any returned dict on the success path
    (``result_status='ok'`` / 200), masking a failed mutation. The dispatch
    boundary must now surface ``status='error'`` + ``extras.error_code`` =
    the envelope's ``status`` sentinel, preserve the upstream detail in the
    returned payload, and write an ``error`` audit row.
    """
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await _register_module_composite(
        "vault.composite.terminal_error",
        "tests.test_operations_dispatcher._module_composite_handler_terminal_error",
        stub_embedding_service.encode_one.return_value,
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vault-1.x",
        op_id="vault.composite.terminal_error",
        target=_FakeTarget(product="vault"),
        params={},
    )

    assert result.status == "error"
    assert result.extras["error_code"] == "create_error"
    # Upstream detail preserved in the caller-facing payload.
    assert isinstance(result.result, dict)
    assert result.result["issues"][0]["message"].endswith("RESOURCE_INACCESSIBLE")
    # A small envelope passes through whole: no bounded view, no handle.
    assert "issues_total" not in result.result
    assert result.handle is None
    assert "RESOURCE_INACCESSIBLE" in (result.error or "")

    async with get_sessionmaker()() as fresh:
        row = (
            (
                await fresh.execute(
                    select(AuditLog).where(AuditLog.path == "vault.composite.terminal_error")
                )
            )
            .scalars()
            .one()
        )
    assert row.payload["result_status"] == "error"
    assert row.status_code == 500
    assert row.payload["error"]["error_code"] == "create_error"


async def _dispatch_read_refused(
    stub_embedding_service: AsyncMock,
    params: dict[str, Any],
    *,
    tags: list[str] | None = None,
    op_class: str | None = None,
) -> tuple[OperationResult, AuditLog]:
    """Dispatch the refused-read composite; return the result and its audit row."""
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await _register_module_composite(
        "vault.composite.read_refused",
        "tests.test_operations_dispatcher._module_composite_handler_read_refused",
        stub_embedding_service.encode_one.return_value,
        tags=tags,
        op_class=op_class,
    )
    result = await dispatch(
        operator=_make_operator(),
        connector_id="vault-1.x",
        op_id="vault.composite.read_refused",
        target=_FakeTarget(product="vault"),
        params=params,
        # A credential-class op waits for approval; run it as approved.
        _approved=True,
    )
    async with get_sessionmaker()() as fresh:
        row = (
            (
                await fresh.execute(
                    select(AuditLog).where(AuditLog.path == "vault.composite.read_refused")
                )
            )
            .scalars()
            .one()
        )
    return result, row


@pytest.mark.asyncio
async def test_dispatch_composite_terminal_error_keeps_its_guidance_as_remediation(
    stub_embedding_service: AsyncMock,
) -> None:
    """The envelope's ``guidance`` is the caller's and the audit row's next step (#7623)."""
    result, row = await _dispatch_read_refused(stub_embedding_service, {})

    assert result.status == "error"
    assert result.extras["error_code"] == "read_refused"
    assert result.extras["remediation"] == _REFUSED_READ_GUIDANCE
    assert row.status_code == 500
    assert row.payload["error"] == {
        "error_code": "read_refused",
        "remediation": _REFUSED_READ_GUIDANCE,
    }


@pytest.mark.parametrize("guidance", [None, "", 42, ["a list"]])
@pytest.mark.asyncio
async def test_dispatch_composite_terminal_error_without_text_guidance_has_no_remediation(
    stub_embedding_service: AsyncMock, guidance: Any
) -> None:
    """A missing, empty or non-text ``guidance`` adds no ``remediation``; the error stays."""
    result, row = await _dispatch_read_refused(stub_embedding_service, {"guidance": guidance})

    assert result.status == "error"
    assert "remediation" not in result.extras
    assert row.payload["error"] == {"error_code": "read_refused"}


@pytest.mark.parametrize(
    ("tags", "op_class"),
    [(["secret"], None), (None, "credential_read")],
    ids=["sends-a-secret", "credential-class"],
)
@pytest.mark.asyncio
async def test_dispatch_composite_terminal_error_of_a_secret_op_keeps_no_remediation(
    stub_embedding_service: AsyncMock, tags: list[str] | None, op_class: str | None
) -> None:
    """An op that sends or handles a secret gets no ``remediation`` from its ``guidance``.

    An older connector could copy vendor text into ``guidance``, and the
    dispatcher never hides a ``remediation`` (#4854).
    """
    result, row = await _dispatch_read_refused(
        stub_embedding_service, {}, tags=tags, op_class=op_class
    )

    assert result.status == "error"
    assert "remediation" not in result.extras
    assert "remediation" not in row.payload["error"]


async def _dispatch_issue_list_error(
    stub_embedding_service: AsyncMock, params: dict[str, Any]
) -> tuple[OperationResult, MemoryResultStore, Operator]:
    """Dispatch the many-issues composite through the real JSONFlux reducer."""
    from meho_backplane.operations import set_default_reducer
    from meho_backplane.operations.jsonflux_reducer import JsonFluxReducer

    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await _register_module_composite(
        "vault.composite.issue_list",
        "tests.test_operations_dispatcher._module_composite_handler_issue_list",
        stub_embedding_service.encode_one.return_value,
    )
    operator = _make_operator()
    store = MemoryResultStore()
    set_default_reducer(JsonFluxReducer(store=store))
    try:
        result = await dispatch(
            operator=operator,
            connector_id="vault-1.x",
            op_id="vault.composite.issue_list",
            target=_FakeTarget(product="vault"),
            params=params,
        )
    finally:
        set_default_reducer(PassThroughReducer())
    return result, store, operator


async def _stored_rows(
    store: MemoryResultStore, operator: Operator, result: OperationResult
) -> list[dict[str, Any]]:
    assert result.handle is not None
    assert operator.tenant_id is not None
    spilled = await store.fetch_rows(
        tenant_id=operator.tenant_id, operator_sub=operator.sub, handle_id=result.handle.handle_id
    )
    assert spilled is not None
    return spilled.rows


@pytest.mark.asyncio
async def test_dispatch_composite_terminal_error_with_many_issues_stays_bounded(
    stub_embedding_service: AsyncMock,
) -> None:
    """A failed composite with 120 issues keeps a bounded view inline (#3813).

    The full list goes behind the result handle. Inline: at most five entries,
    the ``error`` one among them even though it sits deep in the list, plus
    ``issues_total``. The inline result stays under the 4 KB budget.
    """
    result, store, operator = await _dispatch_issue_list_error(
        stub_embedding_service, {"issue_count": 120, "error_index": 100}
    )

    assert result.status == "error"
    assert result.extras["error_code"] == "deploy_error"
    assert result.handle is not None
    assert result.handle.total_rows == 120
    assert isinstance(result.result, dict)
    assert result.result["status"] == "deploy_error"
    assert result.result["issues_total"] == 120
    inline = result.result["issues"]
    assert len(inline) == 5
    assert [item["severity"] for item in inline] == ["warning"] * 4 + ["error"]
    assert inline[-1]["message"].startswith("deploy failed")
    assert json_text_bytes(result.result) < 4096
    assert "deploy failed" in (result.error or "")

    rows = await _stored_rows(store, operator, result)
    assert len(rows) == 120
    assert rows[100]["severity"] == "error"

    async with get_sessionmaker()() as fresh:
        row = (
            (
                await fresh.execute(
                    select(AuditLog).where(AuditLog.path == "vault.composite.issue_list")
                )
            )
            .scalars()
            .one()
        )
    assert row.payload["result_status"] == "error"
    assert row.payload["error"]["error_code"] == "deploy_error"


@pytest.mark.asyncio
async def test_dispatch_composite_terminal_error_with_long_messages_stays_bounded(
    stub_embedding_service: AsyncMock,
) -> None:
    """Three issues with 10 KB messages do not come back inline in full (#3813).

    Few rows, many bytes: the reducer still hands out a handle, and each inline
    message is cut to the text cap. The stored rows keep the full text.
    """
    result, store, operator = await _dispatch_issue_list_error(
        stub_embedding_service, {"issue_count": 3, "message_chars": 10_000, "error_index": 0}
    )

    assert result.status == "error"
    assert result.handle is not None
    assert isinstance(result.result, dict)
    assert result.result["issues_total"] == 3
    inline = result.result["issues"]
    assert len(inline) == 3
    assert all(item["message"].endswith("...<truncated>") for item in inline)
    assert all(len(item["message"]) < 300 for item in inline)
    assert json_text_bytes(result.result) < 4096

    rows = await _stored_rows(store, operator, result)
    assert [len(row["message"]) for row in rows] == [10_000] * 3


@pytest.mark.asyncio
async def test_dispatch_composite_terminal_error_with_non_ascii_messages_stays_bounded(
    stub_embedding_service: AsyncMock,
) -> None:
    """Five long non-ASCII messages stay within the inline byte budget (#3813).

    The transport escapes a non-ASCII character to six bytes, so a cap that
    counted characters let five truncated messages reach 8 KB of JSON text.
    The caps count JSON bytes: each message is at most 256 bytes escaped, the
    list stays under its 2 KB budget, the error stays visible, and the stored
    rows keep the full text.
    """
    result, store, operator = await _dispatch_issue_list_error(
        stub_embedding_service,
        {"issue_count": 5, "message_chars": 2_000, "error_index": 0, "fill": "\u00fc"},
    )

    assert result.status == "error"
    assert result.handle is not None
    assert isinstance(result.result, dict)
    assert result.result["issues_total"] == 5
    inline = result.result["issues"]
    assert inline[0]["severity"] == "error"
    assert inline[0]["message"].startswith("deploy failed: ")
    assert all(item["message"].endswith("...<truncated>") for item in inline)
    assert all(json_text_bytes(item["message"]) - 2 <= 256 for item in inline)
    assert json_text_bytes(inline) <= 2048
    assert json_text_bytes(result.result) < 4096
    assert "deploy failed" in (result.error or "")

    rows = await _stored_rows(store, operator, result)
    assert [len(row["message"]) for row in rows] == [2_000] * 5
    assert rows[0]["message"].endswith("\u00fc")


@pytest.mark.asyncio
async def test_dispatch_folder_create_ambiguous_parent_audits_error(
    stub_embedding_service: AsyncMock,
) -> None:
    """An unresolved ``folder.create`` parent is a failed op, not an ``ok`` no-op (#3588).

    Before the fix the handler returned a bare ``ambiguous_parent`` dict and the
    dispatcher audited it ``ok`` although no folder was created.
    """
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await _register_module_composite(
        "vault.composite.folder_create_ambiguous",
        "tests.test_operations_dispatcher._module_composite_handler_folder_create_ambiguous",
        stub_embedding_service.encode_one.return_value,
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vault-1.x",
        op_id="vault.composite.folder_create_ambiguous",
        target=_FakeTarget(product="vault"),
        params={},
    )

    assert result.status == "error"
    assert result.extras["error_code"] == "ambiguous_parent"
    assert isinstance(result.result, dict)
    assert result.result["candidate_folders"] == ["group-v4", "group-v115"]

    async with get_sessionmaker()() as fresh:
        row = (
            (
                await fresh.execute(
                    select(AuditLog).where(
                        AuditLog.path == "vault.composite.folder_create_ambiguous"
                    )
                )
            )
            .scalars()
            .one()
        )
    assert row.payload["result_status"] == "error"
    assert row.payload["error"]["error_code"] == "ambiguous_parent"


@pytest.mark.asyncio
async def test_dispatch_folder_create_oversized_candidates_land_behind_a_handle(
    stub_embedding_service: AsyncMock,
    result_reducer_cls: type[Any],
) -> None:
    """An oversized refusal envelope ships a handle, not the whole list (#4223).

    Hundreds of same-named parent folders made the ``ambiguous_parent`` envelope
    far larger than the inline limit, and the error arm skipped the reducer. The
    envelope must now take the reducer path: a bounded inline summary, the full
    envelope behind a result handle, and the operation and audit row still
    ``error`` with the ``ambiguous_parent`` code.
    """
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await _register_module_composite(
        "vault.composite.folder_create_many",
        "tests.test_operations_dispatcher._module_composite_handler_folder_create_many_candidates",
        stub_embedding_service.encode_one.return_value,
    )
    redis = _FakeResultRedis()
    store = ResultHandleStore(redis)  # type: ignore[arg-type]
    set_default_reducer(result_reducer_cls(store=store))
    operator = _make_operator()

    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.composite.folder_create_many",
        target=_FakeTarget(product="vault"),
        params={},
    )

    assert result.status == "error"
    assert result.extras["error_code"] == "ambiguous_parent"
    # The error line is short: the match count, never the ids.
    assert result.error == "ambiguous_parent: parent VM folder name 'vm' matched 400 VM folders"
    # The inline result is a bounded summary, and the ids are not in it.
    assert isinstance(result.result, dict)
    assert result.result["result_record"] == "document"
    assert result.result["status"] == "ambiguous_parent"
    inline = json.dumps(result.result)
    assert len(inline) < 4096
    assert "group-v" not in inline
    # The full envelope is behind the handle and readable from the store.
    assert result.handle is not None
    assert result.handle.fetch_more.drill_in.available is True
    assert operator.tenant_id is not None
    stored = await store.fetch_document(
        tenant_id=operator.tenant_id,
        operator_sub=operator.sub,
        handle_id=result.handle.handle_id,
    )
    assert stored is not None
    assert stored.document["candidate_folders"] == _MANY_VM_FOLDER_IDS
    assert stored.document["issues"][0]["severity"] == "error"

    async with get_sessionmaker()() as fresh:
        row = (
            (
                await fresh.execute(
                    select(AuditLog).where(AuditLog.path == "vault.composite.folder_create_many")
                )
            )
            .scalars()
            .one()
        )
    assert row.payload["result_status"] == "error"
    assert row.payload["error"]["error_code"] == "ambiguous_parent"
    assert row.payload["handle_id"] == str(result.handle.handle_id)


@pytest.mark.asyncio
async def test_dispatch_composite_error_envelope_reducer_failure_stays_error(
    stub_embedding_service: AsyncMock,
) -> None:
    """A reducer failure on the error arm keeps the error and drops the envelope (#4223).

    The success arm turns a reducer failure into ``ok`` + ``delivery="unavailable"``
    because the handler already ran. The error arm must not: the operation
    stays ``error`` with its code, the unbounded envelope is not shipped inline,
    and the audit row reads ``error``.
    """
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await _register_module_composite(
        "vault.composite.folder_create_ambiguous",
        "tests.test_operations_dispatcher._module_composite_handler_folder_create_ambiguous",
        stub_embedding_service.encode_one.return_value,
    )
    set_default_reducer(_RaisingReducer())

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vault-1.x",
        op_id="vault.composite.folder_create_ambiguous",
        target=_FakeTarget(product="vault"),
        params={},
    )

    assert result.status == "error"
    assert result.extras["error_code"] == "ambiguous_parent"
    assert result.error == "ambiguous_parent: parent VM folder name 'vm' matched 2 VM folders"
    assert result.result is None
    assert result.handle is None
    assert result.delivery == "unavailable"

    async with get_sessionmaker()() as fresh:
        row = (
            (
                await fresh.execute(
                    select(AuditLog).where(
                        AuditLog.path == "vault.composite.folder_create_ambiguous"
                    )
                )
            )
            .scalars()
            .one()
        )
    assert row.payload["result_status"] == "error"
    assert row.payload["error"]["error_code"] == "ambiguous_parent"


@pytest.mark.asyncio
async def test_dispatch_composite_warning_only_envelope_stays_ok(
    stub_embedding_service: AsyncMock,
) -> None:
    """A composite envelope carrying only a ``warning`` issue stays ``ok`` (#3809).

    Success-with-warnings must not be flipped to an error -- only an
    ``error``-severity issue is the terminal-failure marker.
    """
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await _register_module_composite(
        "vault.composite.warning_only",
        "tests.test_operations_dispatcher._module_composite_handler_warning_only",
        stub_embedding_service.encode_one.return_value,
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vault-1.x",
        op_id="vault.composite.warning_only",
        target=_FakeTarget(product="vault"),
        params={},
    )

    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["status"] == "deployed"

    async with get_sessionmaker()() as fresh:
        row = (
            (
                await fresh.execute(
                    select(AuditLog).where(AuditLog.path == "vault.composite.warning_only")
                )
            )
            .scalars()
            .one()
        )
    assert row.payload["result_status"] == "ok"
    assert row.status_code == 200


# ---------------------------------------------------------------------------
# Reducer is invoked
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatch_invokes_reducer_pass_through_by_default(
    stub_embedding_service: AsyncMock,
) -> None:
    """The pass-through reducer leaves the response shape untouched."""
    register_connector_v2(
        product="vault",
        version="",
        impl_id="",
        cls=_NoOpVaultConnector,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.list",
        handler=_module_handler_target_params_only,
        summary="List secrets.",
        description="List secrets.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )
    operator = _make_operator()
    target = _FakeTarget(product="vault")

    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.list",
        target=target,
        params={"path": "/secret"},
    )
    assert result.status == "ok"
    # Pass-through reducer returns the response verbatim.
    assert result.result == {"echo": {"path": "/secret"}}
    # No result_handle on the pass-through path.
    assert "result_handle" not in result.extras


@pytest.mark.asyncio
async def test_dispatch_uses_swapped_reducer(
    stub_embedding_service: AsyncMock,
) -> None:
    """A non-default reducer (T6 will install one) sees the response."""

    seen: list[Any] = []

    class _RecordingReducer(PassThroughReducer):
        async def reduce(
            self,
            payload: Any,
            schema: dict[str, Any] | None = None,
            context: dict[str, Any] | None = None,
        ) -> tuple[Any, Any]:
            seen.append(payload)
            return await super().reduce(payload, schema, context)

    register_connector_v2(
        product="vault",
        version="",
        impl_id="",
        cls=_NoOpVaultConnector,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.list",
        handler=_module_handler_target_params_only,
        summary="List secrets.",
        description="List secrets.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    operator = _make_operator()
    target = _FakeTarget(product="vault")

    from meho_backplane.operations import set_default_reducer

    set_default_reducer(_RecordingReducer())
    try:
        await dispatch(
            operator=operator,
            connector_id="vault-1.x",
            op_id="vault.kv.list",
            target=target,
            params={"path": "/secret"},
        )
        assert seen == [{"echo": {"path": "/secret"}}]
    finally:
        set_default_reducer(PassThroughReducer())


def test_isolate_global_registries_restores_default_reducer() -> None:
    """The autouse isolation fixture restores the default reducer (#981).

    A test that swaps the dispatcher's module-level default reducer (the
    app lifespan does exactly this in production) must not leak that
    binding into the next test on the same xdist worker. Drive the actual
    conftest fixture as a generator: run its setup, install a sentinel
    reducer mid-"test", then run its teardown and assert the pre-test
    reducer identity is back. Driving the fixture by hand (rather than
    relying on it autouse) makes the assertion observe the *post-teardown*
    state, which a test body otherwise can't see.

    ``@pytest.fixture`` wraps the generator function in a
    ``FixtureFunctionDefinition`` whose original is reachable via
    ``__wrapped__`` (set by the decorator); the type stub omits the
    attribute, so it's read through a typed cast.
    """
    from meho_backplane.operations import dispatcher, set_default_reducer
    from tests import conftest

    isolate_gen_fn = cast(
        "Callable[[], Iterator[None]]",
        conftest._isolate_global_registries.__wrapped__,  # type: ignore[attr-defined]
    )

    pre_test_reducer = dispatcher._DEFAULT_REDUCER

    gen = isolate_gen_fn()
    next(gen)  # setup: snapshot the current bindings

    sentinel = PassThroughReducer()
    set_default_reducer(sentinel)
    assert dispatcher._DEFAULT_REDUCER is sentinel

    with pytest.raises(StopIteration):
        next(gen)  # teardown: restore the snapshot

    assert dispatcher._DEFAULT_REDUCER is pre_test_reducer


# ---------------------------------------------------------------------------
# handler_unreachable + connector_error
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatch_returns_handler_unreachable_when_import_fails(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """``handler_ref`` pointing at a deleted module -> ``handler_unreachable``."""
    from datetime import UTC, datetime

    from meho_backplane.db.models import EndpointDescriptor

    register_connector_v2(
        product="vault",
        version="",
        impl_id="",
        cls=_NoOpVaultConnector,
    )
    session.add(
        EndpointDescriptor(
            id=uuid.uuid4(),
            tenant_id=None,
            product="vault",
            version="1.x",
            impl_id="vault",
            op_id="vault.kv.broken",
            source_kind="typed",
            method=None,
            path=None,
            handler_ref="this.module.does.not.exist.handler",
            summary="Broken.",
            description="Broken handler ref.",
            tags=[],
            parameter_schema={"type": "object"},
            response_schema=None,
            llm_instructions=None,
            safety_level="safe",
            requires_approval=False,
            is_enabled=True,
            embedding=stub_embedding_service.encode_one.return_value,
            custom_description=None,
            custom_notes=None,
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
            # A high-risk target: the made-up operation declares no change of rights.
            changes_rights=False,
        )
    )
    await session.commit()

    operator = _make_operator()
    target = _FakeTarget(product="vault")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.broken",
        target=target,
        params={},
    )
    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("handler_unreachable:")
    assert result.extras["error_code"] == "handler_unreachable"


@pytest.mark.asyncio
async def test_dispatch_returns_connector_error_when_handler_raises(
    stub_embedding_service: AsyncMock,
) -> None:
    """Handler exception -> ``connector_error`` + audit row with ``result_status='error'``."""
    register_connector_v2(
        product="vault",
        version="",
        impl_id="",
        cls=_NoOpVaultConnector,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.boom",
        handler=_module_handler_raises,
        summary="Boom.",
        description="Always raises.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    operator = _make_operator()
    target = _FakeTarget(product="vault")

    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.boom",
        target=target,
        params={},
    )
    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("connector_error:")
    assert result.extras["error_code"] == "connector_error"
    assert result.extras["exception_class"] == "RuntimeError"

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "vault.kv.boom")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    assert rows[0].payload["result_status"] == "error"
    # #3733: a failed run is still an execution record.
    assert rows[0].event_class == "operation_execution"


@pytest.mark.asyncio
async def test_dispatch_kv_write_forbidden_uses_write_identity_error(
    stub_embedding_service: AsyncMock,
) -> None:
    """A denied ``vault.kv.put`` -> ``vault_write_identity_forbidden`` (#2331).

    The post-approval write-identity gap: the op reached the connector and
    Vault answered ``permission denied``. The dispatcher's Forbidden arm
    routes a KV *write* op to the write-specific structured cause naming
    the data path + acting identity + the §6.1 stanza — NOT the
    read-oriented ``connector_vault_forbidden`` (which would talk about a
    target ``secret_ref``).
    """
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.put",
        handler=_module_handler_raises_vault_forbidden,
        summary="Write a KV v2 secret.",
        description="Write a secret; the handler simulates a Vault RBAC denial.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    operator = _make_operator(sub="op-writer")
    target = _FakeTarget(product="vault", name="vault-main")
    target.extras = {"vault_role": "meho-writer"}  # type: ignore[attr-defined]

    # A credential write always waits for a person, so the run is the one
    # after the approval (the approval-queue resume sets ``_approved``).
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.put",
        target=target,
        params={"path": "meho/test/x", "data": {"k": "v"}},
        _approved=True,
    )
    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("vault_write_identity_forbidden:")
    assert result.extras["error_code"] == "vault_write_identity_forbidden"
    # Data path rendered from mount default + params; identity is the caller.
    assert result.extras["path"] == "secret/data/meho/test/x"
    assert result.extras["identity_hint"] == "op-writer"
    # #3716: the acting target and its vault_role are named in the text.
    assert "target 'vault-main' under vault_role 'meho-writer'" in result.error
    # NOT mislabelled as the read-path credential-resolution cause.
    assert "connector_vault_forbidden" not in result.error
    assert result.extras["error_code"] != "connector_vault_forbidden"


# ---------------------------------------------------------------------------
# Policy gate
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatch_denies_dangerous_op_by_agent_deny_row(
    stub_embedding_service: AsyncMock,
) -> None:
    """A ``deny`` row → ``denied`` for an **agent** principal on a ``dangerous`` op.

    Without a row the agent's ``dangerous`` request waits for approval
    (#3980); a ``deny`` row still makes the agent stricter, and the refusal
    writes one ``denied`` audit row.
    """
    await _seed_agent_deny_row("vault.kv.danger")
    register_connector_v2(
        product="vault",
        version="",
        impl_id="",
        cls=_NoOpVaultConnector,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.danger",
        handler=_module_handler_returning_dict,
        summary="Dangerous op.",
        description="Destructive operation requiring explicit permission grant.",
        parameter_schema={"type": "object"},
        safety_level="dangerous",
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    operator = _make_operator(principal_kind=PrincipalKind.AGENT)
    target = _FakeTarget(product="vault")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.danger",
        target=target,
        params={},
    )
    assert result.status == "denied"
    assert result.error is not None
    assert result.error.startswith("denied:")
    assert result.extras["error_code"] == "denied"

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "vault.kv.danger")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    assert rows[0].payload["result_status"] == "denied"
    assert rows[0].status_code == 403


@pytest.mark.asyncio
async def test_dispatch_agent_deny_grant_on_client_id_denies_safe_op(
    stub_embedding_service: AsyncMock,
) -> None:
    """A ``deny`` grant keyed on the agent clientId denies a safe op + audits it (#3795).

    The agent token's ``sub`` is a service-account UUID while the grant is
    keyed on the ``agent:<name>`` clientId (surfaced from ``azp``). Before
    #3795 the grant never matched and the safe op auto-executed; now the
    resolver matches on the clientId, the safe op is ``denied``, and the
    synchronous audit row records ``denied``.
    """
    register_connector_v2(
        product="vault",
        version="",
        impl_id="",
        cls=_NoOpVaultConnector,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.read",
        handler=_module_handler_returning_dict,
        summary="Read a KV secret.",
        description="Safe read of a Vault KV secret.",
        parameter_schema={"type": "object"},
        safety_level="safe",
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    tenant_id = UUID("00000000-0000-0000-0000-00000000d795")
    client_id = "agent:deny-scout"
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as seed:
        seed.add(Tenant(id=tenant_id, slug="t-3795", name="Tenant 3795"))
        await seed.flush()
        # Grant is keyed on the clientId — exactly what AgentGrantService stores.
        seed.add(
            AgentPermission(
                tenant_id=tenant_id,
                principal_sub=client_id,
                op_pattern="vault.*",
                verdict="deny",
                target_scope="*",
                created_by_sub="admin",
            )
        )
        await seed.commit()

    # Agent token: sub is the service-account UUID, client_id is agent:<name>.
    operator = _make_operator(
        sub="11111111-2222-3333-4444-555555555555",
        tenant_id=tenant_id,
        principal_kind=PrincipalKind.AGENT,
        client_id=client_id,
    )
    target = _FakeTarget(product="vault")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.read",
        target=target,
        params={},
    )
    assert result.status == "denied", result.error
    assert result.extras["error_code"] == "denied"

    async with sessionmaker() as fresh:
        rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "vault.kv.read")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    assert rows[0].payload["result_status"] == "denied"
    assert rows[0].status_code == 403
    # #4669: the refused call answers with the id of its own denied row.
    assert result.audit_id == rows[0].id


@pytest.mark.asyncio
async def test_dispatch_pending_caution_op_with_read_everything_grant(
    stub_embedding_service: AsyncMock,
) -> None:
    """``safety_level='caution'`` + the "read everything" grant → ``awaiting_approval`` (agent).

    G11.2-T3: for an **agent** principal with the "read everything" grant
    a ``caution`` call waits for a person (an agent with no grant is
    refused). G11.2-T4: that verdict now routes through the
    durable approval queue — the dispatcher writes an
    :class:`~meho_backplane.db.models.ApprovalRequest` pending row plus a
    synchronous ``approval.request`` audit row and returns an
    ``awaiting_approval`` result (HTTP 202); the op itself does not
    execute. Humans keep auto-execute — see
    ``test_dispatch_human_caution_op_auto_executes``.
    """
    from meho_backplane.db.models import ApprovalRequest

    register_connector_v2(
        product="vault",
        version="",
        impl_id="",
        cls=_NoOpVaultConnector,
    )
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.caution",
        handler=_module_handler_returning_dict,
        summary="Caution op.",
        description="Operation that requires approval by default.",
        parameter_schema={"type": "object"},
        safety_level="caution",
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    await _agent_has_a_grant()
    operator = _make_operator(principal_kind=PrincipalKind.AGENT)
    target = _FakeTarget(product="vault")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.caution",
        target=target,
        params={},
    )
    assert result.status == "awaiting_approval"
    assert result.error is not None
    assert result.error.startswith("awaiting_approval:")
    assert result.extras["error_code"] == "awaiting_approval"
    assert "approval_request_id" in result.extras

    approval_request_id = UUID(result.extras["approval_request_id"])
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        pending_row = await fresh.get(ApprovalRequest, approval_request_id)
        assert pending_row is not None
        assert pending_row.status == "pending"
        assert pending_row.op_id == "vault.kv.caution"
        # The result carries the id of the committed approval.request row.
        assert result.audit_id is not None
        assert result.audit_id == pending_row.request_audit_id
        assert await fresh.get(AuditLog, result.audit_id) is not None

        # The op itself did not execute → no audit row on its own path.
        op_rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "vault.kv.caution")))
            .scalars()
            .all()
        )
        assert len(op_rows) == 0

        # A synchronous "request" audit row landed for the approval.
        request_rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.request")))
            .scalars()
            .all()
        )
    assert len(request_rows) == 1
    assert request_rows[0].status_code == 202


@pytest.mark.asyncio
async def test_audit_row_stamps_policy_decision_per_verdict(
    stub_embedding_service: AsyncMock,
) -> None:
    """#130 AC1: each governed dispatch stamps its gate verdict on ``policy_decision``.

    An ``auto-execute`` dispatch (safe op, human), a ``needs-approval`` park
    (caution op, agent → the ``approval.request`` row), and a ``deny`` (dangerous
    op, agent, ``deny`` row) each land the matching :class:`PermissionVerdict` on the
    ``audit_log`` row — queryable without joining ``method``+``path`` + parsing
    ``payload``.
    """
    from meho_backplane.db.models import ApprovalRequest

    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    for op_id, safety in (
        ("vault.kv.autoexec", "safe"),
        ("vault.kv.needsapproval", "caution"),
        ("vault.kv.deny", "dangerous"),
    ):
        await register_typed_operation(
            product="vault",
            version="1.x",
            impl_id="vault",
            op_id=op_id,
            handler=_module_handler_returning_dict,
            summary=f"{safety} op.",
            description=f"A {safety} operation.",
            parameter_schema={"type": "object"},
            safety_level=safety,
            when_to_use=None,
            embedding_service=stub_embedding_service,
            # A high-risk target: the made-up operation declares no change of rights.
            changes_rights=False,
        )

    target = _FakeTarget(product="vault")
    await _seed_agent_deny_row("vault.kv.deny")

    auto = await dispatch(
        operator=_make_operator(),
        connector_id="vault-1.x",
        op_id="vault.kv.autoexec",
        target=target,
        params={},
    )
    assert auto.status == "ok", auto.error

    await _agent_has_a_grant()
    parked = await dispatch(
        operator=_make_operator(principal_kind=PrincipalKind.AGENT),
        connector_id="vault-1.x",
        op_id="vault.kv.needsapproval",
        target=target,
        params={},
    )
    assert parked.status == "awaiting_approval", parked.error

    denied = await dispatch(
        operator=_make_operator(principal_kind=PrincipalKind.AGENT),
        connector_id="vault-1.x",
        op_id="vault.kv.deny",
        target=target,
        params={},
    )
    assert denied.status == "denied", denied.error

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        by_path = {row.path: row for row in (await fresh.execute(select(AuditLog))).scalars().all()}
        parked_request = await fresh.get(
            ApprovalRequest, UUID(parked.extras["approval_request_id"])
        )
        assert parked_request is not None

    # auto-execute dispatch row.
    assert by_path["vault.kv.autoexec"].policy_decision == "auto-execute"
    # deny dispatch row.
    assert by_path["vault.kv.deny"].policy_decision == "deny"
    # the parked "request" row carries the needs-approval verdict; the op's own
    # path wrote no row (it never executed).
    assert by_path["approval.request"].policy_decision == "needs-approval"
    assert "vault.kv.needsapproval" not in by_path

    # #3733: each writer declares its event class. The executed op is an
    # execution record; the deny and the park are gate decisions.
    assert by_path["vault.kv.autoexec"].event_class == "operation_execution"
    assert by_path["vault.kv.deny"].event_class == "policy_decision"
    assert by_path["approval.request"].event_class == "policy_decision"

    # Every row names the rule of the policy model that decided.
    assert by_path["vault.kv.autoexec"].policy_rule == "model:safe_runs"
    assert by_path["vault.kv.deny"].policy_rule == "model:agent_grant_refused"
    assert by_path["approval.request"].policy_rule == "model:waits_for_person"
    for row in by_path.values():
        assert row.policy_version is None
    rule = parked_request.policy_rule
    assert rule is not None
    assert (rule["source"], rule["rule_id"], rule["decided"]) == ("model", "waits_for_person", True)
    assert parked_request.policy_version is None


async def _register_human_op(
    stub_embedding_service: AsyncMock, *, op_id: str, safety_level: str
) -> None:
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=op_id,
        handler=_module_handler_returning_dict,
        summary=f"{safety_level} op dispatched by a person.",
        description=f"A {safety_level} op.",
        parameter_schema={"type": "object"},
        safety_level=safety_level,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )


@pytest.mark.parametrize("safety_level", ["caution", "dangerous"])
@pytest.mark.asyncio
async def test_dispatch_human_token_non_safe_op_waits(
    stub_embedding_service: AsyncMock, safety_level: str
) -> None:
    """A person's call made with a token runs only ``safe`` ops at once (#3980).

    MCP, the command line and REST all build an Operator without a web
    session. A ``caution`` or ``dangerous`` op then waits for an approval
    click, like it does for an agent.
    """
    op_id = f"vault.kv.human_{safety_level}"
    await _register_human_op(stub_embedding_service, op_id=op_id, safety_level=safety_level)

    result = await dispatch(
        operator=_make_operator(principal_kind=PrincipalKind.USER),
        connector_id="vault-1.x",
        op_id=op_id,
        target=_FakeTarget(product="vault"),
        params={},
    )
    assert result.status == "awaiting_approval", result.error
    assert result.extras["approval_request_id"]


@pytest.mark.asyncio
async def test_dispatch_human_token_caution_park_records_token_reason(
    stub_embedding_service: AsyncMock,
) -> None:
    """The park of a token ``caution`` call says it waits only for the token (#3980)."""
    from meho_backplane.db.models import ApprovalRequest

    await _register_human_op(
        stub_embedding_service, op_id="vault.kv.token_caution", safety_level="caution"
    )
    result = await dispatch(
        operator=_make_operator(principal_kind=PrincipalKind.USER),
        connector_id="vault-1.x",
        op_id="vault.kv.token_caution",
        target=_FakeTarget(product="vault"),
        params={},
    )
    assert result.status == "awaiting_approval", result.error
    async with get_sessionmaker()() as fresh:
        request = await fresh.get(ApprovalRequest, UUID(result.extras["approval_request_id"]))
    assert request is not None
    assert request.proposed_effect is not None
    assert request.proposed_effect["waits_because"] == "token_call"
    assert request.proposed_effect["safety_level"] == "caution"


@pytest.mark.asyncio
async def test_dispatch_human_token_dangerous_park_has_no_token_reason(
    stub_embedding_service: AsyncMock,
) -> None:
    """A ``dangerous`` park would wait in the web interface too: no token reason."""
    from meho_backplane.db.models import ApprovalRequest

    await _register_human_op(
        stub_embedding_service, op_id="vault.kv.token_danger", safety_level="dangerous"
    )
    result = await dispatch(
        operator=_make_operator(principal_kind=PrincipalKind.USER),
        connector_id="vault-1.x",
        op_id="vault.kv.token_danger",
        target=_FakeTarget(product="vault"),
        params={},
    )
    assert result.status == "awaiting_approval", result.error
    async with get_sessionmaker()() as fresh:
        request = await fresh.get(ApprovalRequest, UUID(result.extras["approval_request_id"]))
    assert request is not None
    assert "waits_because" not in (request.proposed_effect or {})


@pytest.mark.asyncio
async def test_dispatch_human_token_safe_op_auto_executes(
    stub_embedding_service: AsyncMock,
) -> None:
    """A ``safe`` op still runs at once for a person's token call."""
    await _register_human_op(
        stub_embedding_service, op_id="vault.kv.human_safe", safety_level="safe"
    )
    result = await dispatch(
        operator=_make_operator(principal_kind=PrincipalKind.USER),
        connector_id="vault-1.x",
        op_id="vault.kv.human_safe",
        target=_FakeTarget(product="vault"),
        params={},
    )
    assert result.status == "ok", result.error


@pytest.mark.parametrize(
    ("safety_level", "expected"),
    [
        ("safe", "ok"),
        ("caution", "ok"),
        ("dangerous", "awaiting_approval"),
    ],
)
@pytest.mark.asyncio
async def test_dispatch_human_web_session_rule(
    stub_embedding_service: AsyncMock, safety_level: str, expected: str
) -> None:
    """In the web interface ``safe`` and ``caution`` run at once; ``dangerous`` waits."""
    op_id = f"vault.kv.web_{safety_level}"
    await _register_human_op(stub_embedding_service, op_id=op_id, safety_level=safety_level)
    operator = _make_operator(principal_kind=PrincipalKind.USER).model_copy(
        update={"web_session": True}
    )
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id=op_id,
        target=_FakeTarget(product="vault"),
        params={},
    )
    assert result.status == expected, result.error


@pytest.mark.asyncio
async def test_dispatch_human_requires_approval_op_queues(
    stub_embedding_service: AsyncMock,
) -> None:
    """``requires_approval=True`` queues a **human**, not hard-deny (G11.7-T1 #1401).

    Pre-G11.7 the policy gate hard-denied a human/service principal on a
    ``requires_approval`` op. G11.7-T1 (#1401) routes them to the
    approval queue instead — ops-team operators are exactly the humans
    Phase C expects to run governed writes, so a hard-deny defeated the
    point. The op is parked + resumable (``awaiting_approval``), not
    ``denied``.
    """
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.human_approval",
        handler=_module_handler_returning_dict,
        summary="Safe op flagged requires_approval.",
        description="requires_approval routes humans to the queue.",
        parameter_schema={"type": "object"},
        safety_level="safe",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    result = await dispatch(
        operator=_make_operator(principal_kind=PrincipalKind.USER),
        connector_id="vault-1.x",
        op_id="vault.kv.human_approval",
        target=_FakeTarget(product="vault"),
        params={},
    )
    assert result.status == "awaiting_approval", result.error
    assert result.status != "denied"
    assert "approval_request_id" in result.extras


@pytest.mark.asyncio
async def test_dispatch_agent_requires_approval_floors_safe_op_to_pending(
    stub_embedding_service: AsyncMock,
) -> None:
    """``requires_approval=True`` floors an agent's ``safe`` op to approval.

    For an agent with the "read everything" grant the resolver would
    auto-execute a ``safe`` op, but ``requires_approval`` folds the verdict
    up to ``needs-approval`` so a connector-flagged op is never
    auto-executed by an agent
    regardless of its ``safety_level`` (Major 5: ``requires_approval``
    stays a live enforcement signal for agents). G11.2-T4 routes that
    verdict to the durable approval queue → ``awaiting_approval``.
    """
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.agent_approval",
        handler=_module_handler_returning_dict,
        summary="Safe op flagged requires_approval, dispatched by an agent.",
        description="Agent path floors requires_approval to needs-approval.",
        parameter_schema={"type": "object"},
        safety_level="safe",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    await _agent_has_a_grant()
    result = await dispatch(
        operator=_make_operator(principal_kind=PrincipalKind.AGENT),
        connector_id="vault-1.x",
        op_id="vault.kv.agent_approval",
        target=_FakeTarget(product="vault"),
        params={},
    )
    assert result.status == "awaiting_approval"
    assert result.extras["error_code"] == "awaiting_approval"
    assert "approval_request_id" in result.extras


@pytest.mark.asyncio
async def test_park_populates_proposed_effect_from_builder(
    stub_embedding_service: AsyncMock,
) -> None:
    """A parked op with a registered preview builder stores its preview.

    G11.7 follow-up (#1437): when the policy gate routes an op to
    ``needs-approval``, the dispatcher invokes the op's opt-in
    ``proposed_effect`` builder and stores the result on the durable
    :class:`ApprovalRequest` row -- so the reviewer reads the preview in
    the approval queue, not just in the post-approval op result.
    """
    from meho_backplane.db.models import ApprovalRequest
    from meho_backplane.operations._preview import (
        _PREVIEW_BUILDERS,
        PreviewContext,
        register_preview_builder,
    )

    async def _preview(ctx: PreviewContext) -> dict[str, Any]:
        return {"would_change": ["deployment/web"], "param_echo": ctx.params}

    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.preview_op",
        handler=_module_handler_returning_dict,
        summary="Op with a registered preview builder.",
        description="Parks for approval and populates proposed_effect.",
        parameter_schema={"type": "object"},
        safety_level="safe",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )
    register_preview_builder("vault.kv.preview_op", _preview)
    try:
        await _agent_has_a_grant()
        result = await dispatch(
            operator=_make_operator(principal_kind=PrincipalKind.AGENT),
            connector_id="vault-1.x",
            op_id="vault.kv.preview_op",
            target=_FakeTarget(product="vault"),
            params={"path": "secret/data/x"},
        )
        assert result.status == "awaiting_approval"
        approval_request_id = UUID(result.extras["approval_request_id"])
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as fresh:
            row = await fresh.get(ApprovalRequest, approval_request_id)
            assert row is not None
            # The builder's preview landed under the {op_class, preview}
            # envelope.
            assert row.proposed_effect["op_class"] == "read"
            assert row.proposed_effect["preview"]["would_change"] == ["deployment/web"]
            # Uniform op-identity envelope (#2681): op_id/connector_id/target_id
            # are stamped onto the built-preview envelope too, so the parked
            # field-set is one schema per connector regardless of the builder
            # outcome (previously they rode only the declines/raises paths).
            assert row.proposed_effect["op_id"] == "vault.kv.preview_op"
            assert row.proposed_effect["connector_id"] == "vault-1.x"
            assert "target_id" in row.proposed_effect
    finally:
        _PREVIEW_BUILDERS.pop("vault.kv.preview_op", None)


@pytest.mark.asyncio
async def test_park_without_builder_uses_identifier_default(
    stub_embedding_service: AsyncMock,
) -> None:
    """An op with no preview builder (and empty params) parks with the identifier-only default.

    G11.7 follow-up (#1437): the hook is opt-in. An op that registers no
    builder — and whose empty params give the generic echo nothing to show —
    parks on the ``{op_id, connector_id, target_id}`` default, now carrying
    the uniform ``op_class`` metadata field too (#2681).
    """
    from meho_backplane.db.models import ApprovalRequest

    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    target = _FakeTarget(product="vault")
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.no_preview_op",
        handler=_module_handler_returning_dict,
        summary="Op without a preview builder.",
        description="Parks for approval; no proposed_effect builder registered.",
        parameter_schema={"type": "object"},
        safety_level="safe",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    await _agent_has_a_grant()
    result = await dispatch(
        operator=_make_operator(principal_kind=PrincipalKind.AGENT),
        connector_id="vault-1.x",
        op_id="vault.kv.no_preview_op",
        target=target,
        params={},
    )
    assert result.status == "awaiting_approval"
    approval_request_id = UUID(result.extras["approval_request_id"])
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        row = await fresh.get(ApprovalRequest, approval_request_id)
        assert row is not None
        # Identifier-only default -- no built-preview envelope -- with the
        # catalog safety_level stamped on by the dispatcher seam (#1855),
        # the reviewer-facing preview provenance (#2332):
        # preview_populated=False + a "connector_did_not_populate" reason so a
        # caller can refuse to auto-approve the blind, op-identity-only
        # request, and the uniform op_class metadata field (#2681).
        # The agent's record stays under an internal key no caller reads.
        assert without_internal_effect_keys(row.proposed_effect) == {
            "op_id": "vault.kv.no_preview_op",
            "connector_id": "vault-1.x",
            "target_id": str(target.id),
            "op_class": "read",
            # The level in force: the floor of an open row raises the call (#7331).
            "safety_level": "dangerous",
            # The level of the operation's own row, next to the level in force.
            "registered_level": "safe",
            "preview_populated": False,
            "preview_reason": "connector_did_not_populate",
            "caller_kind": "service_agent",
            "call_target": {"fqdn": None},
            # The card shows who asked: the record of the agent.
            "permission_preflight": {"requester": _TEST_AGENT_RECORD},
        }
        assert "preview" not in row.proposed_effect


@pytest.mark.asyncio
async def test_park_keeps_the_catalog_risk_level_when_the_preview_build_fails(
    stub_embedding_service: AsyncMock,
) -> None:
    """A preview build that raises still stores the op's risk level and class."""
    from meho_backplane.db.models import ApprovalRequest

    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    target = _FakeTarget(product="vault")
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.failing_preview_op",
        handler=_module_handler_returning_dict,
        summary="Op whose preview build fails.",
        description="Parks for approval; the preview build raises.",
        parameter_schema={"type": "object"},
        safety_level="dangerous",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )

    with patch(
        "meho_backplane.operations.dispatcher.build_proposed_effect",
        new_callable=AsyncMock,
        side_effect=RecursionError("too deep"),
    ):
        await _agent_has_a_grant()
        result = await dispatch(
            operator=_make_operator(principal_kind=PrincipalKind.AGENT),
            connector_id="vault-1.x",
            op_id="vault.kv.failing_preview_op",
            target=target,
            params={"note": "x"},
        )
    assert result.status == "awaiting_approval"
    approval_request_id = UUID(result.extras["approval_request_id"])
    async with get_sessionmaker()() as fresh:
        row = await fresh.get(ApprovalRequest, approval_request_id)
        assert row is not None
        # The agent's record stays under an internal key no caller reads.
        assert without_internal_effect_keys(row.proposed_effect) == {
            "op_id": "vault.kv.failing_preview_op",
            "connector_id": "vault-1.x",
            "target_id": str(target.id),
            "op_class": "write",
            "safety_level": "dangerous",
            "registered_level": "dangerous",
            "preview_populated": False,
            "preview_failed": True,
            "caller_kind": "service_agent",
            "call_target": {"fqdn": None},
            # The card shows who asked: the record of the agent.
            "permission_preflight": {"requester": _TEST_AGENT_RECORD},
        }


@pytest.mark.asyncio
async def test_park_merges_permission_preflight_onto_identifier_default(
    stub_embedding_service: AsyncMock,
) -> None:
    """A parked write with a registered permission preflight stores its result.

    G0.20-T4 (#1504): the capability-only permission preflight runs and is
    merged under ``proposed_effect["permission_preflight"]`` — so the
    reviewer sees whether the write is authorized at park time (a
    will-be-denied verdict refuses the park instead, #3542). Since #1856,
    a non-credential write with no bespoke builder also carries the
    generic params-echo default, so the preflight rides on the
    ``{op_class, params_echo}`` base rather than the bare identifier
    default; the banner is present either way.
    """
    from meho_backplane.db.models import ApprovalRequest
    from meho_backplane.operations._preview import (
        _PERMISSION_PREFLIGHTS,
        PreviewContext,
        register_permission_preflight,
    )

    async def _preflight(ctx: PreviewContext) -> dict[str, Any]:
        return {
            "check": "vault.capabilities-self",
            "path": f"secret/data/{ctx.params.get('path', '?')}",
            "required": ["create", "update"],
            "granted": ["create", "read", "update"],
            "will_be_denied": False,
            "principal_sub": ctx.operator.sub,
        }

    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    target = _FakeTarget(product="vault")
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.preflight_op",
        handler=_module_handler_returning_dict,
        summary="Op with a registered permission preflight.",
        description="Parks for approval; the preflight says the write is authorized.",
        parameter_schema={"type": "object"},
        safety_level="caution",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )
    register_permission_preflight("vault.kv.preflight_op", _preflight)
    try:
        await _agent_has_a_grant()
        result = await dispatch(
            operator=_make_operator(principal_kind=PrincipalKind.AGENT),
            connector_id="vault-1.x",
            op_id="vault.kv.preflight_op",
            target=target,
            params={"path": "meho/test/x"},
        )
        assert result.status == "awaiting_approval"
        approval_request_id = UUID(result.extras["approval_request_id"])
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as fresh:
            row = await fresh.get(ApprovalRequest, approval_request_id)
            assert row is not None
            # Generic params-echo base (#1856) carries the op identity via
            # op_class + the echoed params; the preflight is merged in.
            assert row.proposed_effect["op_class"] == "write"
            assert row.proposed_effect["params_echo"] == {"path": "meho/test/x"}
            preflight = row.proposed_effect["permission_preflight"]
            assert preflight["will_be_denied"] is False
            assert preflight["required"] == ["create", "update"]
            assert preflight["granted"] == ["create", "read", "update"]
            # No raw secret material — only the capability banner.
            assert "data" not in row.proposed_effect
    finally:
        _PERMISSION_PREFLIGHTS.pop("vault.kv.preflight_op", None)


@pytest.mark.asyncio
async def test_park_params_echo_masks_secret_named_params(
    stub_embedding_service: AsyncMock,
) -> None:
    """A parked op's ``params_echo`` never stores a secret-named param value (#3808).

    The params carry secret values under names the old exact-name list
    missed (``vcsa_root_password``, camelCase ``adminPassword``,
    ``sddcManagerApiKey``). The broadcast scrub flags them as secret, and
    the echo on the stored approval row masks the same keys, so the two
    paths agree. Non-secret params stay readable.
    """
    from meho_backplane.broadcast.events import scrub_broadcast_params
    from meho_backplane.db.models import ApprovalRequest

    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    target = _FakeTarget(product="vault")
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.secret_params_op",
        handler=_module_handler_returning_dict,
        summary="Dangerous op whose params carry secret values.",
        description="Parks for approval; the echo must mask the secret values.",
        parameter_schema={"type": "object"},
        safety_level="dangerous",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )
    secret_values = ["FAKE-root-pw-0001", "FAKE-nsx-pw-0002", "FAKE-api-key-0003"]
    params: dict[str, Any] = {
        "appliance": "fake-appliance-01",
        "vcsa_root_password": secret_values[0],
        "nsx": {"adminPassword": secret_values[1], "size": "medium"},
        "sddcManagerApiKey": secret_values[2],
    }
    # The broadcast scrub (the source of ``broadcast_params_secret_detected``)
    # flags these params as secret.
    _scrubbed, secret_detected = scrub_broadcast_params(params)
    assert secret_detected is True

    result = await dispatch(
        operator=_make_operator(principal_kind=PrincipalKind.USER),
        connector_id="vault-1.x",
        op_id="vault.kv.secret_params_op",
        target=target,
        params=params,
    )
    assert result.status == "awaiting_approval"
    approval_request_id = UUID(result.extras["approval_request_id"])
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        row = await fresh.get(ApprovalRequest, approval_request_id)
        assert row is not None
        echo = row.proposed_effect["params_echo"]
        assert echo == {
            "appliance": "fake-appliance-01",
            "vcsa_root_password": "***REDACTED***",
            "nsx": {"adminPassword": "***REDACTED***", "size": "medium"},
            "sddcManagerApiKey": "***REDACTED***",
        }
        stored = repr(row.proposed_effect)
        for value in secret_values:
            assert value not in stored


@pytest.mark.asyncio
@pytest.mark.parametrize("will_be_denied", [True, False])
async def test_park_refused_when_preflight_says_write_will_be_denied(
    stub_embedding_service: AsyncMock,
    will_be_denied: bool,
) -> None:
    """A will-be-denied preflight refuses the park (#3542).

    When the park-time capability probe reports ``will_be_denied: true``,
    no approval row is written: the caller gets ``denied`` /
    ``write_capability_denied`` with ``granted`` / ``required`` and the
    write-policy ``doc_ref``, so no person spends an approval on a write
    that cannot land. The refusal still lands as one ``denied`` audit row
    on the op's own path (with the refusal details under ``error``),
    exactly like a policy denial. When the
    write is authorized the op parks as before, with no
    ``write_capability_warning``.
    """
    from meho_backplane.db.models import ApprovalRequest
    from meho_backplane.operations._preview import (
        _PERMISSION_PREFLIGHTS,
        PreviewContext,
        register_permission_preflight,
    )

    async def _preflight(ctx: PreviewContext) -> dict[str, Any]:
        return {
            "check": "vault.capabilities-self",
            "path": f"secret/data/{ctx.params.get('path', '?')}",
            "required": ["create", "update"],
            "granted": ["read"] if will_be_denied else ["create", "read", "update"],
            "will_be_denied": will_be_denied,
            "principal_sub": ctx.operator.sub,
        }

    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    target = _FakeTarget(product="vault")
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.warn_op",
        handler=_module_handler_returning_dict,
        summary="Op with a registered permission preflight.",
        description="Parks for approval; the preflight may flag a will-be-denied write.",
        parameter_schema={"type": "object"},
        safety_level="caution",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )
    register_permission_preflight("vault.kv.warn_op", _preflight)
    try:
        await _agent_has_a_grant()
        result = await dispatch(
            operator=_make_operator(principal_kind=PrincipalKind.AGENT),
            connector_id="vault-1.x",
            op_id="vault.kv.warn_op",
            target=target,
            params={"path": "meho/test/x"},
        )
        sessionmaker = get_sessionmaker()
        if will_be_denied:
            assert result.status == "denied"
            assert result.extras["error_code"] == "write_capability_denied"
            assert result.extras["path"] == "secret/data/meho/test/x"
            assert result.extras["granted"] == ["read"]
            assert result.extras["required"] == ["create", "update"]
            assert result.extras["doc_ref"] == (
                "docs/cross-repo/connector-vault-policy.md#6-kv-v2-write-surface"
            )
            assert result.error is not None
            assert "did not create an approval request" in result.error
            async with sessionmaker() as fresh:
                count = await fresh.scalar(
                    select(func.count())
                    .select_from(ApprovalRequest)
                    .where(ApprovalRequest.op_id == "vault.kv.warn_op")
                )
                op_rows = (
                    (
                        await fresh.execute(
                            select(AuditLog).where(AuditLog.path == "vault.kv.warn_op")
                        )
                    )
                    .scalars()
                    .all()
                )
                request_rows = (
                    (
                        await fresh.execute(
                            select(AuditLog).where(AuditLog.path == "approval.request")
                        )
                    )
                    .scalars()
                    .all()
                )
            assert count == 0
            assert len(request_rows) == 0
            assert len(op_rows) == 1
            assert op_rows[0].payload["result_status"] == "denied"
            assert op_rows[0].status_code == 403
            assert op_rows[0].payload["error"]["error_code"] == "write_capability_denied"
            assert result.audit_id == op_rows[0].id
            assert op_rows[0].payload["error"]["granted"] == ["read"]
            assert op_rows[0].payload["error"]["required"] == ["create", "update"]
        else:
            assert result.status == "awaiting_approval"
            approval_request_id = UUID(result.extras["approval_request_id"])
            async with sessionmaker() as fresh:
                row = await fresh.get(ApprovalRequest, approval_request_id)
                assert row is not None
                assert "write_capability_warning" not in row.proposed_effect
    finally:
        _PERMISSION_PREFLIGHTS.pop("vault.kv.warn_op", None)


async def _seed_gated_composite(
    embedding: list[float],
    *,
    op_id: str = "vault.composite.gated_write",
    handler: str = "_module_composite_handler_gated_subop",
) -> None:
    """Store a ``safe`` composite whose one step needs approval."""
    async with get_sessionmaker()() as s:
        s.add(
            EndpointDescriptor(
                id=uuid.uuid4(),
                tenant_id=None,
                product="vault",
                version="1.x",
                impl_id="vault",
                op_id=op_id,
                source_kind="composite",
                method=None,
                path=None,
                handler_ref=f"tests.test_operations_dispatcher.{handler}",
                summary="Composite with one gated write step.",
                description="The step parks for approval unless its preflight refuses.",
                tags=[],
                parameter_schema={"type": "object"},
                response_schema=None,
                llm_instructions=None,
                safety_level="safe",
                requires_approval=False,
                is_enabled=True,
                embedding=embedding,
                custom_description=None,
                custom_notes=None,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
                # A high-risk target: the made-up operation declares no change of rights.
                changes_rights=False,
            )
        )
        await s.commit()


def _register_refusing_preflight(op_id: str) -> None:
    """Register a permission check for *op_id* that says the write will be denied."""
    from meho_backplane.operations._preview import PreviewContext, register_permission_preflight

    async def _preflight(ctx: PreviewContext) -> dict[str, Any]:
        return {
            "check": "vault.capabilities-self",
            "path": f"secret/data/{ctx.params.get('path', '?')}",
            "required": ["create", "update"],
            "granted": ["read"],
            "will_be_denied": True,
        }

    register_permission_preflight(op_id, _preflight)


async def _audit_rows(path: str) -> list[AuditLog]:
    async with get_sessionmaker()() as s:
        return list(
            (await s.execute(select(AuditLog).where(AuditLog.path == path))).scalars().all()
        )


@pytest.mark.asyncio
async def test_composite_step_wait_records_needs_approval_on_request_row(
    stub_embedding_service: AsyncMock,
) -> None:
    """A step that waits inside a multi-step operation records its own verdict (#4646).

    The parent composite is ``safe`` and auto-executes; its step needs
    approval. The ``approval.request`` row the step gate writes must say
    ``needs-approval`` (the step's verdict), not ``auto-execute`` (the
    parent's), the same as a top-level call that waits.
    """
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await _seed_gated_composite(stub_embedding_service.encode_one.return_value)

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vault-1.x",
        op_id="vault.composite.gated_write",
        target=_FakeTarget(product="vault"),
        params={"path": "meho/test/x"},
    )
    assert result.status == "awaiting_approval"
    assert result.op_id == "vault.kv.gated_step"

    rows = await _audit_rows("approval.request")
    assert len(rows) == 1
    assert rows[0].policy_decision == "needs-approval"


@pytest.mark.asyncio
async def test_composite_step_refusal_row_records_needs_approval(
    stub_embedding_service: AsyncMock,
) -> None:
    """The ``denied`` row of a refused step wait carries the step's verdict (#4646).

    The permission check says the step's write will be denied, so the step
    gate refuses the wait and writes a ``denied`` row on the step's path.
    That row says ``needs-approval``, the same as the top-level refusal.
    """
    from meho_backplane.operations._preview import _PERMISSION_PREFLIGHTS

    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await _seed_gated_composite(stub_embedding_service.encode_one.return_value)
    _register_refusing_preflight("vault.kv.gated_step")
    try:
        result = await dispatch(
            operator=_make_operator(),
            connector_id="vault-1.x",
            op_id="vault.composite.gated_write",
            target=_FakeTarget(product="vault"),
            params={"path": "meho/test/x"},
        )
    finally:
        _PERMISSION_PREFLIGHTS.pop("vault.kv.gated_step", None)

    assert result.status == "denied"
    assert result.op_id == "vault.kv.gated_step"

    rows = await _audit_rows("vault.kv.gated_step")
    assert len(rows) == 1
    assert rows[0].payload["result_status"] == "denied"
    assert rows[0].policy_decision == "needs-approval"


@pytest.mark.asyncio
async def test_composite_parent_row_keeps_its_own_verdict_after_step_gate(
    stub_embedding_service: AsyncMock,
) -> None:
    """The parent's own audit row keeps the parent's verdict after a step gate (#4646).

    The step gate binds the step's verdict only for its own call. A composite
    that goes on after a refused step and returns its own result gets a row
    with the parent's verdict, ``auto-execute``, while the step's ``denied``
    row says ``needs-approval``.
    """
    from meho_backplane.operations._preview import _PERMISSION_PREFLIGHTS

    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await _seed_gated_composite(
        stub_embedding_service.encode_one.return_value,
        op_id="vault.composite.reports_refused_step",
        handler="_module_composite_handler_reports_refused_step",
    )
    _register_refusing_preflight("vault.kv.gated_step")
    try:
        result = await dispatch(
            operator=_make_operator(),
            connector_id="vault-1.x",
            op_id="vault.composite.reports_refused_step",
            target=_FakeTarget(product="vault"),
            params={"path": "meho/test/x"},
        )
    finally:
        _PERMISSION_PREFLIGHTS.pop("vault.kv.gated_step", None)

    assert result.status == "ok", result.error
    assert result.result["issues"][0]["message"] == "denied"

    step_rows = await _audit_rows("vault.kv.gated_step")
    assert len(step_rows) == 1
    assert step_rows[0].policy_decision == "needs-approval"
    parent_rows = await _audit_rows("vault.composite.reports_refused_step")
    assert len(parent_rows) == 1
    assert parent_rows[0].payload["result_status"] == "ok"
    assert parent_rows[0].policy_decision == "auto-execute"
    assert step_rows[0].parent_audit_id == parent_rows[0].id


@pytest.mark.asyncio
async def test_composite_step_row_names_the_step_rule_and_the_parent_keeps_its_own(
    stub_embedding_service: AsyncMock,
) -> None:
    """The step gate binds the step's rule only for its own rows.

    The step's ``denied`` row names the rule of the policy model that decided
    the step; the parent's row names the parent's.
    """
    from meho_backplane.operations._preview import _PERMISSION_PREFLIGHTS

    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await _seed_gated_composite(
        stub_embedding_service.encode_one.return_value,
        op_id="vault.composite.reports_refused_step",
        handler="_module_composite_handler_reports_refused_step",
    )
    _register_refusing_preflight("vault.kv.gated_step")
    try:
        result = await dispatch(
            operator=_make_operator(),
            connector_id="vault-1.x",
            op_id="vault.composite.reports_refused_step",
            target=_FakeTarget(product="vault"),
            params={"path": "meho/test/x"},
        )
    finally:
        _PERMISSION_PREFLIGHTS.pop("vault.kv.gated_step", None)

    assert result.status == "ok", result.error
    step_rows = await _audit_rows("vault.kv.gated_step")
    parent_rows = await _audit_rows("vault.composite.reports_refused_step")
    assert len(step_rows) == 1
    assert len(parent_rows) == 1
    assert step_rows[0].policy_rule is not None
    assert step_rows[0].policy_rule.startswith("model:")
    assert parent_rows[0].policy_rule == "model:safe_runs"
    assert step_rows[0].policy_rule != parent_rows[0].policy_rule


@pytest.mark.asyncio
async def test_composite_with_refused_step_writes_one_denied_audit_row(
    stub_embedding_service: AsyncMock,
) -> None:
    """A parent operation with a refused step leaves the step's denial record (#3542).

    The composite's gated step has a permission preflight that says the write
    will be denied. The sub-op gate refuses the park and the parent returns
    that result as is. The gate records the refusal itself: exactly one
    ``denied`` decision row on the step's path, linked to the parent
    operation's audit id. Since #4275 the parent operation gets its own
    ``denied`` execution row under that id too. No approval request and no
    approval-request audit row are written.
    """
    from meho_backplane.db.models import ApprovalRequest
    from meho_backplane.operations._preview import (
        _PERMISSION_PREFLIGHTS,
        PreviewContext,
        register_permission_preflight,
    )

    async def _preflight(ctx: PreviewContext) -> dict[str, Any]:
        return {
            "check": "vault.capabilities-self",
            "path": f"secret/data/{ctx.params.get('path', '?')}",
            "required": ["create", "update"],
            "granted": ["read"],
            "will_be_denied": True,
        }

    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    target = _FakeTarget(product="vault")
    sessionmaker = get_sessionmaker()
    await _seed_gated_composite(stub_embedding_service.encode_one.return_value)
    register_permission_preflight("vault.kv.gated_step", _preflight)
    try:
        result = await dispatch(
            operator=_make_operator(),
            connector_id="vault-1.x",
            op_id="vault.composite.gated_write",
            target=target,
            params={"path": "meho/test/x"},
        )
    finally:
        _PERMISSION_PREFLIGHTS.pop("vault.kv.gated_step", None)

    assert result.status == "denied"
    assert result.op_id == "vault.kv.gated_step"
    assert result.extras["error_code"] == "write_capability_denied"
    assert result.extras["granted"] == ["read"]

    async with sessionmaker() as fresh:
        approval_count = await fresh.scalar(select(func.count()).select_from(ApprovalRequest))
        rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.method == "DISPATCH")))
            .scalars()
            .all()
        )
        request_rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.request")))
            .scalars()
            .all()
        )
    assert approval_count == 0
    assert request_rows == []
    # Two rows: the step's decision row and the parent operation's own row (#4275).
    assert len(rows) == 2
    (row,) = [r for r in rows if r.path == "vault.kv.gated_step"]
    (parent,) = [r for r in rows if r.path == "vault.composite.gated_write"]
    assert row.event_class == "policy_decision"
    assert row.status_code == 403
    assert row.payload["result_status"] == "denied"
    assert row.payload["error"]["error_code"] == "write_capability_denied"
    assert row.payload["error"]["required"] == ["create", "update"]
    # The step's row points at the parent operation's row.
    assert row.parent_audit_id == parent.id
    assert parent.event_class == "operation_execution"
    assert parent.status_code == 403
    assert parent.payload["result_status"] == "denied"
    assert parent.payload["error"]["error_code"] == "write_capability_denied"
    assert result.audit_id == parent.id


# ---------------------------------------------------------------------------
# compute_params_hash
# ---------------------------------------------------------------------------


def test_compute_params_hash_is_order_independent() -> None:
    """Param ordering doesn't change the hash -- canonicalisation works."""
    from meho_backplane.operations import compute_params_hash

    a = compute_params_hash({"x": 1, "y": 2})
    b = compute_params_hash({"y": 2, "x": 1})
    assert a == b


def test_compute_params_hash_differs_on_value_change() -> None:
    """Different values -> different hash."""
    from meho_backplane.operations import compute_params_hash

    a = compute_params_hash({"x": 1})
    b = compute_params_hash({"x": 2})
    assert a != b


def test_compute_params_hash_handles_non_json_natives() -> None:
    """``default=str`` lets UUIDs / datetimes flow through without crashing."""
    from meho_backplane.operations import compute_params_hash

    h = compute_params_hash({"id": uuid.UUID("00000000-0000-0000-0000-000000000001")})
    assert isinstance(h, str)
    assert len(h) == 64


# ---------------------------------------------------------------------------
# #3102 -- a pre-#3095 stored row is repaired end-to-end by same-spec re-ingest
# ---------------------------------------------------------------------------

#: Minimal spec whose request body carries a nested component ref -- the
#: exact defect class of the live content-library file-PULL op: the top
#: -level ``UploadSpec`` ref is shallow-inlined at parse time, and the
#: nested ``TransferEndpoint`` ref survives verbatim inside it.
_REPAIR_SPEC_YAML = """\
openapi: 3.0.0
info:
  title: Repair fixture
  version: "1.0"
paths:
  /api/library/upload-file:
    post:
      summary: Upload a file
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/UploadSpec'
      responses:
        '200':
          description: ok
components:
  schemas:
    UploadSpec:
      type: object
      properties:
        file_spec:
          $ref: '#/components/schemas/TransferEndpoint'
    TransferEndpoint:
      type: object
      properties:
        uri:
          type: string
"""


@pytest.mark.asyncio
async def test_reingest_repairs_pre_fix_row_through_dispatch_validation(
    stub_embedding_service: AsyncMock,
) -> None:
    """#3102 end-to-end: flagged pre-fix row -> ``invalid_op_schema``; re-ingest -> repaired.

    The full deploy-then-heal loop the issue demands:

    1. A stored descriptor shaped like a pre-#3095 ingest (nested
       ``$ref``, no ``components`` bundle) and flagged by migration
       0076 refuses dispatch with the structured ``invalid_op_schema``.
    2. A same-spec re-ingest through the fixed parser
       (``parse_openapi`` bundles the closure) upserts the row in
       place: bundled schema, ``needs_reingest`` cleared,
       ``is_enabled`` untouched.
    3. Dispatch validation now accepts the same params -- the op no
       longer fails as ``invalid_op_schema`` (it proceeds to connector
       resolution), and ``validate_params`` returns zero errors against
       the repaired stored schema.
    """
    op_id = "POST:/api/library/upload-file"
    pre_fix_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "body": {
                "type": "object",
                "properties": {
                    "file_spec": {"$ref": "#/components/schemas/TransferEndpoint"},
                },
                "x-meho-param-loc": "body",
            },
        },
        "required": ["body"],
    }
    row_id = uuid.uuid4()
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        session.add(
            EndpointDescriptor(
                id=row_id,
                tenant_id=None,
                product="library",
                version="1.0",
                impl_id="library-rest",
                op_id=op_id,
                source_kind="ingested",
                method="POST",
                path="/api/library/upload-file",
                handler_ref=None,
                summary="Upload a file",
                description=None,
                group_id=None,
                tags=["repair.yaml", "spec:repair.yaml"],
                parameter_schema=pre_fix_schema,
                response_schema=None,
                llm_instructions=None,
                safety_level="caution",
                requires_approval=False,
                is_enabled=True,
                needs_reingest=True,
                embedding=[0.5] * 384,
                custom_description=None,
                custom_notes=None,
                # A person confirmed its facts, so the call does not wait for that.
                **confirmed_facts("POST"),
            )
        )
        await session.commit()

    operator = _make_operator()
    target = _FakeTarget(product="library")
    params = {"body": {"file_spec": {"uri": "https://datastore.example/iso"}}}

    # --- 1. Pre-repair: the stored schema cannot validate any input. ---
    broken = await dispatch(
        operator=operator,
        connector_id="library-rest-1.0",
        op_id=op_id,
        target=target,
        params=params,
    )
    assert broken.status == "error"
    assert broken.extras["error_code"] == "invalid_op_schema"
    assert broken.extras["missing_ref"] == "#/components/schemas/TransferEndpoint"

    # --- 2. Repair: re-ingest the same spec through the fixed parser. ---
    protos = parse_openapi(
        "file:///repair.yaml",
        spec_source="repair.yaml",
        content=_REPAIR_SPEC_YAML,
    )
    assert [proto.op_id for proto in protos] == [op_id]
    await register_ingested_operations(
        product="library",
        version="1.0",
        impl_id="library-rest",
        spec_source="repair.yaml",
        operations=protos,
        embedding_service=stub_embedding_service,
    )

    async with sessionmaker() as fresh:
        row = (
            await fresh.execute(select(EndpointDescriptor).where(EndpointDescriptor.id == row_id))
        ).scalar_one()
    assert row.needs_reingest is False, "the upsert must clear the 0076 flag"
    assert row.is_enabled is True, "repair must not reset the operator's enable decision"
    bundled = row.parameter_schema.get("components")
    assert isinstance(bundled, dict)
    assert "TransferEndpoint" in bundled.get("schemas", {})
    # The repaired stored document validates the same params standalone --
    # exactly what the dispatcher's registry-free validator does.
    assert validate_params(row.parameter_schema, params) == []

    # --- 3. Post-repair dispatch clears schema validation. ---
    repaired = await dispatch(
        operator=operator,
        connector_id="library-rest-1.0",
        op_id=op_id,
        target=target,
        params=params,
    )
    assert (repaired.extras or {}).get("error_code") != "invalid_op_schema", (
        f"the repaired descriptor must pass dispatch-time schema validation; got {repaired.error!r}"
    )


_TOKEN_RULE_SPEC = """
openapi: 3.0.3
info: {title: Widgets, version: "1.0"}
paths:
  /widgets:
    post:
      operationId: createWidget
      requestBody:
        content:
          application/json:
            schema: {type: object, properties: {name: {type: string}}}
      responses: {"201": {description: created}}
  /widgets/{id}:
    delete:
      operationId: removeWidget
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
      responses: {"204": {description: removed}}
"""


@pytest.mark.parametrize(
    ("op_id", "expected_level", "expected_requires_approval", "params"),
    [
        ("POST:/widgets", "caution", False, {"body": {"name": "w1"}}),
        ("DELETE:/widgets/{id}", "dangerous", True, {"id": "w1"}),
    ],
)
@pytest.mark.asyncio
async def test_dispatch_ingested_write_with_person_token_waits(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    op_id: str,
    expected_level: str,
    expected_requires_approval: bool,
    params: dict[str, Any],
) -> None:
    """An ingested ``POST`` / ``DELETE`` sent with a person's token waits (#3980).

    The descriptors come from the real OpenAPI parser: ``POST`` is
    ``caution`` and ``DELETE`` is ``dangerous`` (the parser also marks a
    ``DELETE`` ``requires_approval``, #3827). Before #3980 the ``POST``
    ran at once for a person on every path; a call made with a token now
    waits for an approval click.
    """
    from datetime import UTC, datetime

    from meho_backplane.db.models import EndpointDescriptor
    from meho_backplane.operations.ingest import parse_openapi

    register_connector_v2(
        product="widgets", version="1.0", impl_id="widgets-rest", cls=_RoundTripHttpConnector
    )
    protos = {
        p.op_id: p
        for p in parse_openapi("file:///widgets.yaml", spec_source="test", content=_TOKEN_RULE_SPEC)
    }
    proto = protos[op_id]
    assert proto.safety_level == expected_level
    assert proto.requires_approval is expected_requires_approval
    now = datetime.now(UTC)
    session.add(
        EndpointDescriptor(
            id=uuid.uuid4(),
            tenant_id=None,
            product="widgets",
            version="1.0",
            impl_id="widgets-rest",
            op_id=proto.op_id,
            source_kind="ingested",
            method=proto.method,
            path=proto.path,
            handler_ref=None,
            summary=proto.summary,
            description=proto.description,
            tags=proto.tags,
            parameter_schema=proto.parameter_schema,
            response_schema=proto.response_schema,
            llm_instructions=proto.llm_instructions,
            safety_level=proto.safety_level,
            requires_approval=proto.requires_approval,
            is_enabled=True,
            embedding=stub_embedding_service.encode_one.return_value,
            custom_description=None,
            custom_notes=None,
            created_at=now,
            updated_at=now,
            # A person confirmed its facts, so the call does not wait for that.
            **confirmed_facts(proto.method),
        )
    )
    await session.commit()

    result = await dispatch(
        operator=_make_operator(principal_kind=PrincipalKind.USER),
        connector_id="widgets-rest-1.0",
        op_id=op_id,
        target=_FakeTarget(product="widgets", version="1.0", host="widgets.test", port=443),
        params=params,
    )
    assert result.status == "awaiting_approval", result.error


def test_isolate_global_registries_restores_safety_floors() -> None:
    """The autouse isolation fixture restores the connector safety floors.

    Connector floors register on import. A test that empties the floor store
    (as a registry-clearing test does) must not strip every other connector's
    floors for the rest of the worker. Drive the conftest fixture by hand so
    the assertion sees the state after its teardown.
    """
    from meho_backplane.operations.ingest import safety_floors
    from tests import conftest

    isolate_gen_fn = cast(
        "Callable[[], Iterator[None]]",
        conftest._isolate_global_registries.__wrapped__,  # type: ignore[attr-defined]
    )
    marker = ("isolation-test-product", "isolation-test-impl")
    safety_floors.register_ingest_safety_floor(
        product=marker[0], impl_id=marker[1], floor=lambda _impl, proto: proto
    )
    before = dict(safety_floors._FLOORS)
    try:
        gen = isolate_gen_fn()
        next(gen)  # setup: snapshot

        safety_floors._FLOORS.clear()
        safety_floors.register_ingest_safety_floor(
            product="other-product", impl_id="other-impl", floor=lambda _impl, proto: proto
        )

        with pytest.raises(StopIteration):
            next(gen)  # teardown: restore

        assert dict(safety_floors._FLOORS) == before
        assert marker in safety_floors._FLOORS
        assert ("other-product", "other-impl") not in safety_floors._FLOORS
    finally:
        safety_floors._FLOORS.clear()
        safety_floors._FLOORS.update(before)
