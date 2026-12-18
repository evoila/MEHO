# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Dispatch-level + registration tests for RabbitMqConnector (#2233).

Coverage matrix (per Task #2233 acceptance criteria):

* **Registry resolution (AC #1)** — ``rabbitmq`` resolves via
  ``register_connector_v2`` (versioned + wildcard) and appears in
  ``all_connectors_v2()``.
* **Live dispatch (AC #5)** — representative ops dispatch end to end
  through :func:`~meho_backplane.operations.dispatch` against a RabbitMQ
  target, hitting the right path with an HTTP Basic header and returning
  the payload. The in-process Vault fake exercises the real default
  credential loader (``username`` + ``password``).
* **Redaction end to end (AC #3)** — the ``rabbitmq.shovels`` op returns a
  payload whose ``amqp://u:p@h`` userinfo + ``password`` values are blanked.
* **Vhost scoping** — a topology op forwards ``vhost`` into a
  percent-encoded path segment. A ``vhost`` with a ``.`` or ``..`` part, a
  backslash, a control character, or an encoded dot or slash is refused
  before any request, so it cannot climb out of the scoped path.
* **Registration shape (AC #1/#2)** — every curated op is
  ``safety_level="safe"`` + ``requires_approval=False`` and carries the
  ``read-only`` tag. The ``rabbitmq.request`` passthrough is declared as a
  change: it is ``caution``, needs approval and carries no ``read-only``
  tag. Every op carries a RabbitMQ user tag, and its parameter schema
  disallows additional properties.
* **search_operations visibility (AC #5)** — the topology ops are
  retrievable by connector_id.

Mirrors :mod:`tests.test_connectors_argocd_reads` for the dispatch
lifecycle + Vault fake.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any, Literal
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
import respx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.rabbitmq import (
    RABBITMQ_OPS,
    RABBITMQ_REDACTED_OP_IDS,
    RabbitMqConnector,
)
from meho_backplane.connectors.rabbitmq.ops import RABBITMQ_WHEN_TO_USE_BY_GROUP, _op
from meho_backplane.connectors.registry import (
    all_connectors_v2,
    clear_registry,
    register_connector_v2,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._handler_resolve import reset_handler_cache
from meho_backplane.operations.embed import build_embedding_text
from meho_backplane.operations.meta_tools import search_operations
from meho_backplane.settings import get_settings

from ._vault_fakes import install_fake_client

_PRODUCT = "rabbitmq"
_VERSION = "3.x"
_IMPL_ID = "rabbitmq-management"
_CONNECTOR_ID = "rabbitmq-management-3.x"

_RABBIT_HOST = "rabbitmq-reads.test.invalid"
_RABBIT_BASE_URL = f"https://{_RABBIT_HOST}:15672"

_USERNAME = "monitor"
_PASSWORD = "rabbit-reads-canary-must-not-leak"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin chassis env vars Settings reads (Vault client + dispatcher)."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    """Reset dispatcher/handler caches + connector registry around every test."""
    reset_dispatcher_caches()
    reset_handler_cache()
    clear_registry()
    register_connector_v2(
        product=_PRODUCT, version=_VERSION, impl_id=_IMPL_ID, cls=RabbitMqConnector
    )
    register_connector_v2(product=_PRODUCT, version="", impl_id="", cls=RabbitMqConnector)
    yield
    reset_dispatcher_caches()
    reset_handler_cache()
    clear_registry()


@pytest.fixture
def _stub_embedding(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    """Deterministic embedding stub so registration/search don't pull ONNX."""
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384

    monkeypatch.setattr(
        "meho_backplane.operations.typed_register.encode_endpoint_text",
        AsyncMock(return_value=[0.1] * 384),
    )
    monkeypatch.setattr(
        "meho_backplane.operations._search.get_embedding_service",
        lambda: service,
    )
    return service


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    """AsyncSession against the autouse-migrated per-worker SQLite engine."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        yield s


class _ReadTarget:
    """Target satisfying both ``RabbitMqTargetLike`` and the resolver shape."""

    def __init__(self) -> None:
        self.product = _PRODUCT
        self.fingerprint = type("_FP", (), {"version": "3.13.7"})()
        self.preferred_impl_id: str | None = None
        self.id: UUID = uuid.uuid4()
        self.tenant_id: UUID = uuid.UUID("00000000-0000-0000-0000-0000000000b2")
        self.name = "rabbitmq-reads"
        self.host = _RABBIT_HOST
        self.port = 15672
        self.secret_ref = "targets/op-reads/rabbitmq-reads"
        self.auth_model = "shared_service_account"


def _make_operator() -> Operator:
    return Operator(
        sub="op-reads-rabbitmq",
        name="RabbitMQ Reads Operator",
        email=None,
        raw_jwt="op.reads.rabbitmq.jwt",
        tenant_id=UUID("00000000-0000-0000-0000-00000000b2b4"),
        tenant_role=TenantRole.OPERATOR,
    )


async def _register_ops() -> None:
    await RabbitMqConnector.register_operations()


# ---------------------------------------------------------------------------
# Registry resolution (AC #1)
# ---------------------------------------------------------------------------


def test_rabbitmq_registers_versioned_and_wildcard() -> None:
    """AC: rabbitmq resolves via register_connector_v2 (versioned + wildcard)."""
    registry = all_connectors_v2()
    assert registry[(_PRODUCT, _VERSION, _IMPL_ID)] is RabbitMqConnector
    assert registry[(_PRODUCT, "", "")] is RabbitMqConnector


# ---------------------------------------------------------------------------
# Live dispatch (AC #5)
# ---------------------------------------------------------------------------

_OVERVIEW: dict[str, Any] = {"rabbitmq_version": "3.13.7", "cluster_name": "rabbit@primary"}
_QUEUES: list[dict[str, Any]] = [
    {"name": "events", "vhost": "/", "messages": 42, "consumers": 1, "state": "running"}
]


@pytest.mark.parametrize(
    ("op_id", "params", "method", "path", "payload"),
    [
        ("rabbitmq.overview", {}, "GET", "/api/overview", _OVERVIEW),
        ("rabbitmq.nodes", {}, "GET", "/api/nodes", [{"name": "rabbit@a", "running": True}]),
        ("rabbitmq.queues", {}, "GET", "/api/queues", _QUEUES),
        ("rabbitmq.vhosts", {}, "GET", "/api/vhosts", [{"name": "/"}]),
        ("rabbitmq.connections", {}, "GET", "/api/connections", []),
    ],
)
@pytest.mark.asyncio
async def test_each_read_op_dispatches_live_with_basic_auth(
    _stub_embedding: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    op_id: str,
    params: dict[str, Any],
    method: str,
    path: str,
    payload: Any,
) -> None:
    """AC: each read op dispatches end to end and returns the RabbitMQ payload."""
    await _register_ops()
    install_fake_client(monkeypatch, secret={"username": _USERNAME, "password": _PASSWORD})

    async with respx.mock(base_url=_RABBIT_BASE_URL, assert_all_called=False) as mock:
        route = mock.request(method, path).respond(200, json=payload)
        result = await dispatch(
            operator=_make_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=op_id,
            target=_ReadTarget(),
            params=params,
        )

    assert result.status == "ok", result.error
    assert route.called and route.call_count == 1
    sent = route.calls[0].request.headers.get("authorization")
    assert sent is not None and sent.startswith("Basic ")


@pytest.mark.asyncio
async def test_queues_forwards_vhost_into_encoded_path(
    _stub_embedding: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A vhost-scoped op appends a percent-encoded ``/{vhost}`` segment."""
    await _register_ops()
    install_fake_client(monkeypatch, secret={"username": _USERNAME, "password": _PASSWORD})

    async with respx.mock(base_url=_RABBIT_BASE_URL, assert_all_called=False) as mock:
        # The default vhost '/' percent-encodes to '%2F'.
        route = mock.get("/api/queues/%2F").respond(200, json=_QUEUES)
        result = await dispatch(
            operator=_make_operator(),
            connector_id=_CONNECTOR_ID,
            op_id="rabbitmq.queues",
            target=_ReadTarget(),
            params={"vhost": "/"},
        )

    assert result.status == "ok", result.error
    assert route.called


@pytest.mark.parametrize("op_id", ["rabbitmq.queues", "rabbitmq.shovels", "rabbitmq.policies"])
@pytest.mark.parametrize(
    "vhost",
    [".", "..", "../x", "a/../b", "x/..", "./", "a\\b", "a\nb", "a\x7fb", "%2e%2e", "a%2Fb", "%2E"],
)
@pytest.mark.asyncio
async def test_a_traversal_shaped_vhost_is_refused_before_any_request(
    _stub_embedding: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    op_id: str,
    vhost: str,
) -> None:
    """Percent-encoding keeps dots, so '..' would turn /api/queues/.. into /api.

    The other shapes could become a dot segment at a proxy that decodes or
    rewrites the path.
    """
    await _register_ops()
    install_fake_client(monkeypatch, secret={"username": _USERNAME, "password": _PASSWORD})

    async with respx.mock(base_url=_RABBIT_BASE_URL, assert_all_called=False) as mock:
        route = mock.route().respond(200, json=[])
        result = await dispatch(
            operator=_make_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=op_id,
            target=_ReadTarget(),
            params={"vhost": vhost},
        )

    assert result.status == "error"
    assert result.extras["exception_class"] == "RabbitMqVhostRefusedError"
    assert not route.called


@pytest.mark.parametrize(
    ("vhost", "segment"),
    [("...", "..."), ("a..b", "a..b"), ("/", "%2F"), ("/prod", "%2Fprod"), ("a%20b", "a%2520b")],
)
@pytest.mark.asyncio
async def test_a_normal_vhost_is_kept_and_encoded(
    _stub_embedding: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    vhost: str,
    segment: str,
) -> None:
    await _register_ops()
    install_fake_client(monkeypatch, secret={"username": _USERNAME, "password": _PASSWORD})

    async with respx.mock(base_url=_RABBIT_BASE_URL, assert_all_called=False) as mock:
        route = mock.get(f"/api/queues/{segment}").respond(200, json=_QUEUES)
        result = await dispatch(
            operator=_make_operator(),
            connector_id=_CONNECTOR_ID,
            op_id="rabbitmq.queues",
            target=_ReadTarget(),
            params={"vhost": vhost},
        )

    assert result.status == "ok", result.error
    assert route.called


@pytest.mark.asyncio
async def test_shovels_op_redacts_amqp_credentials_end_to_end(
    _stub_embedding: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC #3: rabbitmq.shovels returns a payload with amqp userinfo + password blanked."""
    await _register_ops()
    install_fake_client(monkeypatch, secret={"username": _USERNAME, "password": _PASSWORD})

    leaky = [
        {
            "name": "to-dr",
            "vhost": "/",
            "value": {"src-uri": "amqp://svc:leaked@primary", "password": "topsecret"},
        }
    ]
    async with respx.mock(base_url=_RABBIT_BASE_URL, assert_all_called=False) as mock:
        mock.get("/api/parameters/shovel").respond(200, json=leaky)
        result = await dispatch(
            operator=_make_operator(),
            connector_id=_CONNECTOR_ID,
            op_id="rabbitmq.shovels",
            target=_ReadTarget(),
            params={},
        )

    assert result.status == "ok", result.error
    blob = repr(result.result)
    assert "leaked" not in blob
    assert "topsecret" not in blob


@pytest.mark.asyncio
async def test_credential_loader_chain_reads_vault_and_never_leaks(
    _stub_embedding: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC #5: the default loader reads Vault under the operator; no secret leaks."""
    await _register_ops()
    fake = install_fake_client(monkeypatch, secret={"username": _USERNAME, "password": _PASSWORD})

    target = _ReadTarget()
    async with respx.mock(base_url=_RABBIT_BASE_URL, assert_all_called=False) as mock:
        mock.get("/api/overview").respond(200, json=_OVERVIEW)
        result = await dispatch(
            operator=_make_operator(),
            connector_id=_CONNECTOR_ID,
            op_id="rabbitmq.overview",
            target=target,
            params={},
        )

    assert result.status == "ok", result.error
    # The default loader read Vault under the operator's identity.
    assert fake.auth.jwt.login_calls[-1]["jwt"] == "op.reads.rabbitmq.jwt"
    assert fake.secrets.kv.v2.read_calls[-1]["path"] == target.secret_ref
    # The password never rides the OperationResult.
    assert _PASSWORD not in repr(result)


# ---------------------------------------------------------------------------
# search_operations visibility (AC #5)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_registered_ops_are_visible_to_search_operations(
    _stub_embedding: AsyncMock,
    session: AsyncSession,
) -> None:
    """AC: the registered ops are retrievable via search_operations."""
    await _register_ops()
    result = await search_operations(
        _make_operator(),
        {"connector_id": _CONNECTOR_ID, "query": "rabbitmq queue depth shovel status", "limit": 50},
    )
    found = {hit["op_id"] for hit in result["hits"]}
    expected = {op.op_id for op in RABBITMQ_OPS}
    assert expected <= found, f"missing from search: {expected - found}"


# ---------------------------------------------------------------------------
# Registration-shape invariants (AC #1 / #2)
# ---------------------------------------------------------------------------

_EXPECTED_OP_IDS = {
    "rabbitmq.overview",
    "rabbitmq.nodes",
    "rabbitmq.exchanges",
    "rabbitmq.queues",
    "rabbitmq.bindings",
    "rabbitmq.vhosts",
    "rabbitmq.connections",
    "rabbitmq.channels",
    "rabbitmq.consumers",
    "rabbitmq.shovels",
    "rabbitmq.shovel_status",
    "rabbitmq.federation_links",
    "rabbitmq.parameters",
    "rabbitmq.policies",
    "rabbitmq.definitions",
    "rabbitmq.request",
}

_USER_TAGS = {"monitoring", "policymaker", "administrator"}


def test_ops_table_is_the_expected_set() -> None:
    assert {op.op_id for op in RABBITMQ_OPS} == _EXPECTED_OP_IDS


@pytest.mark.parametrize("op_id", sorted(_EXPECTED_OP_IDS))
def test_every_op_has_its_level_and_tags(op_id: str) -> None:
    op = next(o for o in RABBITMQ_OPS if o.op_id == op_id)
    # The passthrough declares a change (one GET path declares a queue), so
    # the rule table gives it ``caution``.
    assert op.safety_level == ("caution" if op_id == "rabbitmq.request" else "safe")
    assert op.requires_approval is (op_id == "rabbitmq.request")
    # The tag follows the declared effect: only a declared read carries it.
    assert ("read-only" in op.tags) is (op.effect == "read")
    assert "rabbitmq" in op.tags
    # Exactly one RabbitMQ user tag documents the required broker tag.
    assert len(_USER_TAGS & set(op.tags)) == 1
    assert op.parameter_schema.get("additionalProperties") is False
    assert op.llm_instructions.get("when_to_use", "").strip() != ""
    assert "output_shape" in op.llm_instructions


def test_shovel_federation_param_ops_require_policymaker() -> None:
    """Shovel-definitions / parameters / policies are tagged policymaker."""
    for op_id in ("rabbitmq.shovels", "rabbitmq.parameters", "rabbitmq.policies"):
        op = next(o for o in RABBITMQ_OPS if o.op_id == op_id)
        assert "policymaker" in op.tags


def test_definitions_requires_administrator() -> None:
    op = next(o for o in RABBITMQ_OPS if o.op_id == "rabbitmq.definitions")
    assert "administrator" in op.tags


def test_redacted_op_ids_match_credential_bearing_surfaces() -> None:
    """The redacted-op set is exactly the credential-bearing surfaces + passthrough."""
    assert (
        frozenset(
            {
                "rabbitmq.shovels",
                "rabbitmq.shovel_status",
                "rabbitmq.federation_links",
                "rabbitmq.parameters",
                "rabbitmq.definitions",
                "rabbitmq.request",
            }
        )
        == RABBITMQ_REDACTED_OP_IDS
    )


def test_every_op_has_its_risk_level_and_no_write_tag_or_write_name() -> None:
    """Each op: its risk level, no ``write`` tag, no write word in its name.

    ``rabbitmq.request`` is ``caution``, the 15 curated ops are ``safe``.
    The op id has no ``.create``, ``.delete``, ``.set`` or ``.update`` part.
    """
    for op in RABBITMQ_OPS:
        assert op.safety_level == ("caution" if op.op_id == "rabbitmq.request" else "safe")
        assert "write" not in op.tags
        assert not any(tok in op.op_id for tok in (".create", ".delete", ".set", ".update"))


#: Words a text of ``rabbitmq.request`` must not use: it is not read-only,
#: and its texts name no risk level.
_PASSTHROUGH_FORBIDDEN_TEXT = re.compile(
    r"read-only|read only|never mutate|safety_level|\b(safe|caution|dangerous|destructive)\b",
    re.IGNORECASE,
)


def _passthrough_texts() -> dict[str, str]:
    """Every text of ``rabbitmq.request`` that an agent or an approver reads."""
    op = next(o for o in RABBITMQ_OPS if o.op_id == "rabbitmq.request")
    texts = {
        "summary": op.summary,
        "description": op.description,
        "group": RABBITMQ_WHEN_TO_USE_BY_GROUP[op.group_key],
    }
    for key, value in op.llm_instructions.items():
        texts[f"llm_instructions.{key}"] = str(value)
    for name, prop in op.parameter_schema["properties"].items():
        texts[f"param.{name}"] = str(prop.get("description", ""))
    return texts


def test_passthrough_is_declared_as_a_change_and_no_text_says_read_only() -> None:
    """A GET of the management API can change the broker (the 3.x aliveness test)."""
    op = next(o for o in RABBITMQ_OPS if o.op_id == "rabbitmq.request")
    assert op.effect == "change"
    offending = {
        where: match.group(0)
        for where, text in _passthrough_texts().items()
        if (match := _PASSTHROUGH_FORBIDDEN_TEXT.search(text))
    }
    assert offending == {}
    assert "aliveness test" in op.description


def test_passthrough_is_the_one_op_without_the_read_only_tag() -> None:
    """The tag of an op never says the opposite of its declared effect."""
    without_tag = {op.op_id for op in RABBITMQ_OPS if "read-only" not in op.tags}
    assert without_tag == {"rabbitmq.request"}
    op = next(o for o in RABBITMQ_OPS if o.op_id == "rabbitmq.request")
    assert op.tags == ("rabbitmq", "monitoring")
    # Tags are part of the text that the meaning search ranks.
    search_text = build_embedding_text(
        summary=op.summary, description=op.description, custom_description=None, tags=op.tags
    )
    assert "read-only" not in search_text.lower()


def test_op_helper_gives_the_read_only_tag_to_a_declared_read_only() -> None:
    """An op with no declared effect counts as a change, so it gets no tag."""

    def tags_for(effect: Literal["read", "change"] | None) -> tuple[str, ...]:
        return _op(
            op_id="rabbitmq.example",
            handler_attr="overview",
            summary="Example.",
            description="Example.",
            group_key="rabbitmq-cluster",
            user_tag="monitoring",
            when_to_use="Example.",
            output_shape="Example.",
            safety_level="caution",
            requires_approval=True,
            effect=effect,
        ).tags

    assert tags_for("read") == ("read-only", "rabbitmq", "monitoring")
    assert tags_for("change") == ("rabbitmq", "monitoring")
    assert tags_for(None) == ("rabbitmq", "monitoring")


async def _stored_passthrough_tags() -> list[str]:
    async with get_sessionmaker()() as fresh:
        row = (
            await fresh.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.impl_id == _IMPL_ID,
                    EndpointDescriptor.op_id == "rabbitmq.request",
                )
            )
        ).scalar_one()
        return list(row.tags)


@pytest.mark.asyncio
async def test_start_takes_the_stored_read_only_tag_off_the_passthrough_row(
    _stub_embedding: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A row stored by an older release loses the tag at the next start.

    The row is embedded again, because tags are part of the search text.
    The rows of the other ops are not: their tags did not change.
    """
    await _register_ops()
    assert await _stored_passthrough_tags() == ["rabbitmq", "monitoring"]

    row = (
        await session.execute(
            select(EndpointDescriptor).where(
                EndpointDescriptor.impl_id == _IMPL_ID,
                EndpointDescriptor.op_id == "rabbitmq.request",
            )
        )
    ).scalar_one()
    row.tags = ["read-only", "rabbitmq", "monitoring"]
    await session.commit()
    assert await _stored_passthrough_tags() == ["read-only", "rabbitmq", "monitoring"]

    encode = AsyncMock(return_value=[0.2] * 384)
    monkeypatch.setattr("meho_backplane.operations.typed_register.encode_endpoint_text", encode)
    await _register_ops()

    assert await _stored_passthrough_tags() == ["rabbitmq", "monitoring"]
    assert encode.await_count == 1
    embedded_text = encode.await_args.args[0]
    assert embedded_text.startswith("GET/HEAD an arbitrary Management API path")
    assert "read-only" not in embedded_text.lower()


def test_op_helper_has_no_default_for_safety_level_or_requires_approval() -> None:
    """Every op states both values itself; the helper refuses to fill them in."""
    with pytest.raises(TypeError, match="safety_level"):
        _op(  # type: ignore[call-arg]
            op_id="rabbitmq.example",
            handler_attr="overview",
            summary="Example.",
            description="Example.",
            group_key="rabbitmq-cluster",
            user_tag="monitoring",
            when_to_use="Example.",
            output_shape="Example.",
            requires_approval=False,
        )
    with pytest.raises(TypeError, match="requires_approval"):
        _op(  # type: ignore[call-arg]
            op_id="rabbitmq.example",
            handler_attr="overview",
            summary="Example.",
            description="Example.",
            group_key="rabbitmq-cluster",
            user_tag="monitoring",
            when_to_use="Example.",
            output_shape="Example.",
            safety_level="safe",
        )
