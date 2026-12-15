# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for :mod:`meho_backplane.api.v1.search_docs` (G4.6-T3 #1552).

Coverage matrix (Task #1552 acceptance criteria):

* **Collection scope** -- a request missing / blanking ``collection`` is
  rejected **422** (fail-closed); ``product`` / ``version`` are now optional
  refinements (omitting them still succeeds). An unknown collection key is
  **422**.
* **Collection routing** -- the query reaches the resolved collection's
  backend; the optional product/version refinements arrive as
  ``metadata_filters`` (binary containment, never a weight). The backend id
  is absent from request + response.
* **Per-collection entitlement** -- a tenant lacking
  ``meho-docs:<collection>`` gets **403** on a known collection even though
  it can authenticate; a tenant with it succeeds.
* **Readiness** -- a *transiently* not-ready collection
  (``provisioning`` / ``rebuilding``) → **409** (retryable); a
  ``disabled`` collection → **403** with a structured
  ``detail.error='collection_disabled'`` (terminal), distinguishable from
  the 409 and from the entitlement-miss 403 (#1567).
* **RBAC** -- ``read_only`` → 403; unauthenticated → 401.
* **Central audit** -- one audit row per query, ``op_id="meho.docs.search"``,
  ``op_class="read"``, the raw query stored only as a SHA-256 hash, plus
  ``collection`` / ``product`` / ``version`` / ``hit_count``; the row is
  returned by ``query_audit`` filtered on that ``op_id``.
* **Backend-unavailable** -- a :class:`CorpusUnavailable` from the backend
  → 503 (fail-closed), never an empty 200.

The corpus call is mocked at the ``corpus-http`` backend's transport seam
(``meho_backplane.docs_search.backends.corpus_http.search_corpus``) so the
route tests don't depend on a live corpus; the DB-backed resolve uses the
autouse SQLite engine the chassis tests share, seeded with a global
``vmware`` collection.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch
from uuid import UUID

import pytest
import respx
import structlog
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.api.v1.search_docs import _compute_query_hash
from meho_backplane.api.v1.search_docs import router as search_docs_router
from meho_backplane.audit import AuditMiddleware
from meho_backplane.audit_query import AuditQueryFilters, query_audit
from meho_backplane.auth.corpus import CorpusChunk, CorpusSearchResponse, CorpusUnavailable
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPermission, AuditLog, DocCollection, Tenant
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import DEFAULT_TENANT_ID
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair as _make_rsa_keypair
from ._oidc_jwt_helpers import mint_token as _mint_token
from ._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from ._oidc_jwt_helpers import public_jwks as _public_jwks

#: The corpus-http backend's transport seam — the function the
#: ``corpus-http`` adapter actually calls.
_CORPUS_SEAM = "meho_backplane.docs_search.backends.corpus_http.search_corpus"

#: The capabilities a token carries to search the seeded ``vmware``
#: collection: the base add-on key + the per-collection entitlement.
_ENTITLED_CAPS = ["meho-docs", "meho-docs:vmware"]


# ---------------------------------------------------------------------------
# Settings + JWKS cache fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` reads, around every test."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    monkeypatch.setenv("CORPUS_URL", "https://corpus.test/search")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _isolated_jwks_cache() -> Iterator[None]:
    """Empty the module-level JWKS cache around every test."""
    clear_jwks_cache()
    yield
    clear_jwks_cache()


# ---------------------------------------------------------------------------
# Doc-collection seeding
# ---------------------------------------------------------------------------


async def _seed_global_collection(
    *,
    collection_key: str = "vmware",
    status: str = "ready",
    backend: dict[str, Any] | None = None,
) -> None:
    """Insert a global (``tenant_id IS NULL``) collection for the route tests.

    The default ``backend`` has no ``ref``, so the collection's scope-filter
    gate (#3912) is off; pass :data:`_SCOPE_FILTERS_ON` to forward the
    product/version refinements.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session, session.begin():
        session.add(
            DocCollection(
                tenant_id=None,
                collection_key=collection_key,
                vendor="VMware by Broadcom",
                products=["vsphere", "nsx"],
                description="VMware vendor docs.",
                when_to_use="VMware product questions.",
                backend=backend if backend is not None else {"type": "corpus-http"},
                status=status,
            ),
        )


def _seed_collection_sync(**kwargs: Any) -> None:
    """Seed a global collection from a sync test via a one-shot loop."""
    asyncio.run(_seed_global_collection(**kwargs))


#: A ``corpus-http`` binding whose collection opts into forwarding the
#: product/version refinements as hard filters (#3912).
_SCOPE_FILTERS_ON: dict[str, Any] = {"type": "corpus-http", "ref": {"scope_filters": True}}
#: A ``corpus-http`` binding whose collection opts into the soft scope (#3912).
_SOFT_SCOPE_ON: dict[str, Any] = {"type": "corpus-http", "ref": {"scope": "soft"}}


# ---------------------------------------------------------------------------
# App construction with the search_docs route + audit middleware
# ---------------------------------------------------------------------------


def _build_app() -> FastAPI:
    """Return a :class:`FastAPI` mirroring prod with the route mounted."""
    app = FastAPI()
    app.add_middleware(AuditMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(search_docs_router)
    return app


@pytest.fixture
def client() -> Iterator[TestClient]:
    """``TestClient`` driving a fresh app per test."""
    yield TestClient(_build_app())


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_chunk(chunk_id: str = "c1", content: str = "vSAN disk groups...") -> CorpusChunk:
    """Build a :class:`CorpusChunk` for stub corpus responses."""
    return CorpusChunk(
        chunk_id=chunk_id,
        document_id="doc-7",
        content=content,
        source_url="https://docs.vendor.test/vsan#disk-groups",
        score=0.91,
        metadata={"product": "vmware", "version": "9.0"},
    )


def _mock_corpus(*chunks: CorpusChunk) -> AsyncMock:
    """An ``AsyncMock`` standing in for the backend transport returning *chunks*."""
    return AsyncMock(return_value=CorpusSearchResponse(chunks=list(chunks)))


# ---------------------------------------------------------------------------
# Pure helper coverage
# ---------------------------------------------------------------------------


def test_compute_query_hash_is_deterministic_sha256() -> None:
    """Query hash is SHA-256 of UTF-8 (64 hex chars), matching retrieve."""
    h = _compute_query_hash("vsan disk groups")
    assert len(h) == 64
    assert h == _compute_query_hash("vsan disk groups")
    int(h, 16)  # parses as hex


# ---------------------------------------------------------------------------
# Happy path + collection routing
# ---------------------------------------------------------------------------


def test_search_docs_returns_200_with_cited_chunks(client: TestClient) -> None:
    """``operator`` JWT + entitled collection → 200 with cited chunks."""
    _seed_collection_sync()
    key = _make_rsa_keypair("kid-A")
    tenant_id = UUID("33333333-3333-3333-3333-333333333333")
    token = _mint_token(
        key,
        sub="op-1",
        tenant_role=TenantRole.OPERATOR.value,
        tenant_id=str(tenant_id),
        capabilities=_ENTITLED_CAPS,
    )

    fake_corpus = _mock_corpus(_make_chunk("c1"), _make_chunk("c2", "another"))
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "vsan disk groups", "collection": "vmware", "limit": 5},
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    body = response.json()
    assert len(body["chunks"]) == 2
    assert body["chunks"][0]["chunk_id"] == "c1"
    assert body["chunks"][0]["content"] == "vSAN disk groups..."
    # #133: a query that retrieved chunks signals grounded (AC2).
    assert body["grounded"] is True
    # The backend id never appears in the response.
    assert "backend" not in json.dumps(body)

    fake_corpus.assert_awaited_once()
    call_args = fake_corpus.await_args
    operator_arg = call_args.args[0]
    assert operator_arg.tenant_id == tenant_id
    assert call_args.args[1] == "vsan disk groups"
    assert call_args.kwargs["limit"] == 5


def test_search_docs_out_of_corpus_query_not_grounded(client: TestClient) -> None:
    """#133 AC1 (re-scoped): a query the corpus can't answer signals not-grounded.

    An out-of-corpus query returns no chunks, so ``grounded`` is ``False`` — a
    consumer switches on that single boolean to refuse an ungrounded answer,
    distinguishable from an in-corpus query (``grounded=True``, covered by
    ``test_search_docs_returns_200_with_cited_chunks``).

    Per the Option-1 re-scope of #133, the verdict is presence-based (empty
    retrieval → not grounded), the deterministic determination ``ask_docs``
    already uses. The live "3 noise chunks at deceptively-high scores" case
    (the guitar-string probe) returns chunks and so still reports grounded
    here; separating it needs the deferred Option-A calibrated score floor.
    """
    _seed_collection_sync()
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key,
        sub="op-1",
        tenant_role=TenantRole.OPERATOR.value,
        tenant_id=str(UUID("33333333-3333-3333-3333-333333333333")),
        capabilities=_ENTITLED_CAPS,
    )

    empty_corpus = _mock_corpus()  # no chunks → out-of-corpus
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=empty_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={
                "query": "how do I tune my acoustic guitar strings",
                "collection": "vmware",
                "limit": 5,
            },
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["chunks"] == []
    assert body["grounded"] is False


@pytest.mark.asyncio
async def test_search_docs_grounded_verdict_shared_with_ask_docs() -> None:
    """#133 AC3: search_docs' grounded flag and ask_docs agree via one seam.

    Both surfaces read :func:`retrieval_is_grounded`; ``ask_docs``'s synthesis
    short-circuits to ``NO_GROUNDED_ANSWER`` on exactly the retrievals that
    helper calls not-grounded. Assert the boundary agrees, so the two cannot
    drift to divergent thresholds.
    """
    from meho_backplane.docs_search import (
        NO_GROUNDED_ANSWER,
        DocsChunk,
        DocsSearchResult,
        retrieval_is_grounded,
        synthesize_docs_answer,
    )

    empty = DocsSearchResult(chunks=[])
    assert retrieval_is_grounded(empty.chunks) is False
    # ask_docs short-circuits (no model call) on the same emptiness.
    answer = await synthesize_docs_answer("any question", empty)
    assert answer.answer == NO_GROUNDED_ANSWER
    assert answer.citations == []

    # A non-empty retrieval is grounded by the same shared verdict.
    non_empty = DocsSearchResult(
        chunks=[DocsChunk(chunk_id="c1", content="vSphere maxima", source_url=None, score=0.3)]
    )
    assert retrieval_is_grounded(non_empty.chunks) is True


def test_search_docs_source_url_never_leaks_gs_backend(client: TestClient) -> None:
    """No chunk ``source_url`` exposes the ``gs://`` storage backend (#132, AC1).

    The corpus returns raw ``gs://`` object paths (KB, community, and an
    unrecognised object). The wire ``source_url`` must be backend-agnostic:
    the KB path normalizes to the canonical portal URL, the others to opaque
    ``meho://`` refs — none carry ``gs://`` or the internal bucket/layout.
    """
    _seed_collection_sync()
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key,
        sub="op-1",
        tenant_role=TenantRole.OPERATOR.value,
        tenant_id=str(UUID("33333333-3333-3333-3333-333333333333")),
        capabilities=_ENTITLED_CAPS,
    )
    kb = CorpusChunk(
        chunk_id="kb-1",
        document_id="broadcom-kb-414551",
        content="scaling maximums",
        source_url="gs://example-corpus/kb/broadcom-kb/articles/41/414551.html",
        score=0.9,
    )
    community = CorpusChunk(
        chunk_id="com-1",
        content="community post",
        source_url="gs://example-corpus/community/example-author/blog/post.md",
        score=0.8,
    )
    unknown = CorpusChunk(
        chunk_id="unk-1",
        content="opaque object",
        source_url="gs://example-corpus/misc/blob.bin",
        score=0.7,
    )
    fake_corpus = _mock_corpus(kb, community, unknown)
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "vsan", "collection": "vmware", "limit": 5},
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    chunks = response.json()["chunks"]
    source_urls = [c["source_url"] for c in chunks]
    # AC1: no source_url carries the gs:// backend scheme (nor the bucket name).
    for url in source_urls:
        assert url is not None
        assert not url.startswith("gs://")
        assert "example-corpus" not in url
    # KB -> canonical portal URL; community / unknown -> opaque meho refs.
    assert source_urls[0] == "https://knowledge.broadcom.com/external/article/414551"
    assert source_urls[1] == "meho://docs/vmware/com-1"
    assert source_urls[2] == "meho://docs/vmware/unk-1"
    # The raw gs:// backend path never appears anywhere in the response body.
    assert "gs://" not in json.dumps(response.json())


def test_hits_carry_derived_title_score_kind_and_upstream_link(client: TestClient) -> None:
    """Hits carry a derived title, ``score_kind`` and the upstream link (#3913).

    The corpus sends page identity (``heading_path`` / ``filename``) and no
    ``title``, so the title is derived: the section joined with the page
    name. A hit whose own source is a ``gs://`` path takes the backend's
    ``upstream_url`` as its ``source_url``. ``score_kind`` is passed through
    when sent and is ``null`` (never defaulted) when not. No ``gs://``
    string reaches the response.
    """
    _seed_collection_sync()
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key, sub="op-1", tenant_role=TenantRole.OPERATOR.value, capabilities=_ENTITLED_CAPS
    )
    link = "https://docs.vendor.test/guides/guide.pdf#page=693"
    pdf_hit = CorpusChunk.model_validate(
        {
            "chunk_id": "pdf-1",
            "text": "Pools are capped at 64 per cluster.",
            "source_uri": "gs://example-bucket/docs/guide/guide-part02of03.pdf",
            "score": 0.31,
            "score_kind": "distance",
            "heading_path": ["Planning", "Pool limits"],
            "filename": "guide-part02of03.pdf",
            "upstream_url": link,
            "upstream_page": 693,
        }
    )
    bare_hit = CorpusChunk.model_validate(
        {
            "chunk_id": "bare-1",
            "text": "A chunk with no page identity.",
            "source_uri": "gs://example-bucket/misc/blob.bin",
            "score": 0.9,
        }
    )
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=_mock_corpus(pdf_hit, bare_hit)),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "widget pool limits", "collection": "vmware"},
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200, response.text
    first, second = response.json()["chunks"]
    assert first["chunk_id"] == "pdf-1"
    assert first["title"] == "Pool limits \u2014 guide part02of03"
    assert first["source_url"] == link
    assert first["upstream_url"] == link
    assert first["upstream_page"] == 693
    assert first["score_kind"] == "distance"
    # No identity, no link: no title, the opaque ref, and nothing defaulted.
    assert second["title"] is None
    assert second["source_url"] == "meho://docs/vmware/bare-1"
    assert second["score_kind"] is None
    assert second["upstream_url"] is None
    assert second["upstream_page"] is None
    assert "gs://" not in response.text


def test_optional_refinements_forwarded_as_binary_filter_not_weight(
    client: TestClient,
) -> None:
    """Optional product+version reach the backend as ``metadata_filters``.

    The refinements are a binary containment filter (#1178 / #1177), so they
    must arrive on the backend's ``metadata_filters`` kwarg verbatim -- never
    as a ``weight`` / boost parameter -- once the collection enables scope
    filters (#3912). ``collection`` is the router key and must NOT appear in
    the metadata filters.
    """
    _seed_collection_sync(backend=_SCOPE_FILTERS_ON)
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key, sub="op-2", tenant_role=TenantRole.OPERATOR.value, capabilities=_ENTITLED_CAPS
    )

    fake_corpus = _mock_corpus()
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={
                "query": "esxi upgrade",
                "collection": "vmware",
                "product": "vmware",
                "version": "8.0",
            },
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    call_kwargs = fake_corpus.await_args.kwargs
    assert call_kwargs["metadata_filters"] == {"product": "vmware", "version": "8.0"}
    # The collection routes/entitles; it is not a metadata filter.
    assert "collection" not in call_kwargs["metadata_filters"]
    assert call_kwargs["soft_scope"] is None
    assert "weight" not in call_kwargs
    assert "boost" not in call_kwargs


def test_optional_refinements_forwarded_as_soft_scope_when_collection_opts_in(
    client: TestClient,
) -> None:
    """With ``scope: "soft"`` the refinements travel as the soft scope (#3912).

    The values are passed unchanged (a full release included), with
    ``source: "caller"``, and no ``metadata_filters`` are sent.
    """
    _seed_collection_sync(backend=_SOFT_SCOPE_ON)
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key, sub="op-soft", tenant_role=TenantRole.OPERATOR.value, capabilities=_ENTITLED_CAPS
    )

    fake_corpus = _mock_corpus()
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={
                "query": "esxi upgrade",
                "collection": "vmware",
                "product": "vsphere",
                "version": "8.0.3.00400",
            },
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    call_kwargs = fake_corpus.await_args.kwargs
    assert call_kwargs["metadata_filters"] is None
    assert call_kwargs["soft_scope"] == {
        "product": "vsphere",
        "version": "8.0.3.00400",
        "source": "caller",
    }


def test_collection_only_omits_metadata_filters(client: TestClient) -> None:
    """Product/version are optional: a collection-only query still succeeds.

    With no product/version, ``metadata_filters`` is ``None`` (the collection
    alone scopes the query).
    """
    _seed_collection_sync()
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key, sub="op-co", tenant_role=TenantRole.OPERATOR.value, capabilities=_ENTITLED_CAPS
    )
    fake_corpus = _mock_corpus(_make_chunk())
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "q", "collection": "vmware"},  # no product/version
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    assert fake_corpus.await_args.kwargs["metadata_filters"] is None


# ---------------------------------------------------------------------------
# Collection scope (422 fail-closed)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        {"query": "q"},  # no collection
        {"query": "q", "collection": ""},  # blank collection
        {"query": "q", "collection": "  "},  # blank-after-strip
        {"query": "q", "product": "vmware", "version": "9.0"},  # refinements, no collection
    ],
)
def test_missing_or_blank_collection_rejects_with_422(
    client: TestClient, body: dict[str, str]
) -> None:
    """A missing / blank collection → 422. The backend must NOT be called."""
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key, sub="op-rf", tenant_role=TenantRole.OPERATOR.value, capabilities=_ENTITLED_CAPS
    )
    fake_corpus = _mock_corpus()
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json=body,
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 422
    assert "collection" in json.dumps(response.json()["detail"])
    fake_corpus.assert_not_awaited()


def test_unknown_collection_rejects_with_422(client: TestClient) -> None:
    """A collection key naming no visible collection → 422 (invalid argument)."""
    # No collection seeded.
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key, sub="op-unk", tenant_role=TenantRole.OPERATOR.value, capabilities=_ENTITLED_CAPS
    )
    fake_corpus = _mock_corpus()
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "q", "collection": "nope"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 422
    detail = response.json()["detail"]
    assert detail["error"] == "unknown_collection"
    fake_corpus.assert_not_awaited()


def test_empty_query_rejects_with_422(client: TestClient) -> None:
    """``query=""`` fails Pydantic min_length validation."""
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key, sub="op-eq", tenant_role=TenantRole.OPERATOR.value, capabilities=_ENTITLED_CAPS
    )
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "", "collection": "vmware"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# Per-collection entitlement (403) + readiness (409)
# ---------------------------------------------------------------------------


def test_not_entitled_to_collection_returns_403(client: TestClient) -> None:
    """A tenant lacking ``meho-docs:vmware`` → 403 on a known collection.

    The base ``meho-docs`` capability authenticates the add-on; the
    per-collection entitlement is the finer gate that rejects the query.
    The backend is never called. The 403 is a **structured** body naming the
    missing capability + the identity it checked (T2 #1802) so an operator
    can grant exactly that claim rather than guess at an opaque denial.
    """
    _seed_collection_sync()
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key,
        sub="op-nopriv",
        tenant_role=TenantRole.OPERATOR.value,
        capabilities=["meho-docs"],  # base only, no per-collection key
    )
    fake_corpus = _mock_corpus(_make_chunk())
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "q", "collection": "vmware"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 403
    detail = response.json()["detail"]
    # Structured diagnostic, not a bare string.
    assert isinstance(detail, dict)
    assert detail["error"] == "not_entitled"
    assert detail["collection"] == "vmware"
    assert detail["required_capability"] == "meho-docs:vmware"
    assert detail["operator_sub"] == "op-nopriv"
    # The tenant it checked is named (the DEFAULT_TENANT_ID the minter uses).
    assert detail["tenant_id"]
    # The human message names both the capability and the identity.
    assert "meho-docs:vmware" in detail["message"]
    assert "op-nopriv" in detail["message"]
    fake_corpus.assert_not_awaited()


@pytest.mark.parametrize("status", ["provisioning", "rebuilding"])
def test_transiently_not_ready_collection_returns_409(client: TestClient, status: str) -> None:
    """A known + entitled but transiently not-ready collection → 409 (retryable)."""
    _seed_collection_sync(status=status)
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key, sub="op-nr", tenant_role=TenantRole.OPERATOR.value, capabilities=_ENTITLED_CAPS
    )
    fake_corpus = _mock_corpus(_make_chunk())
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "q", "collection": "vmware"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 409
    assert "not ready" in json.dumps(response.json()["detail"])
    fake_corpus.assert_not_awaited()


def test_disabled_collection_returns_terminal_403(client: TestClient) -> None:
    """A ``disabled`` collection → 403 (terminal), distinct from the 409 a rebuild yields.

    Asserts the operationally load-bearing terminal/retryable split (#1567):
    a disabled collection is a permanent "do not retry" 403 carrying the
    structured ``detail.error='collection_disabled'`` marker, distinguishable
    both from the retryable 409 a ``provisioning`` / ``rebuilding`` collection
    returns and from the plain-string entitlement-miss 403.
    """
    _seed_collection_sync(status="disabled")
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key, sub="op-dis", tenant_role=TenantRole.OPERATOR.value, capabilities=_ENTITLED_CAPS
    )
    fake_corpus = _mock_corpus(_make_chunk())
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "q", "collection": "vmware"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 403
    detail = response.json()["detail"]
    assert detail["error"] == "collection_disabled"
    assert detail["retryable"] is False
    fake_corpus.assert_not_awaited()


# ---------------------------------------------------------------------------
# Backend unavailable (503 fail-closed)
# ---------------------------------------------------------------------------


def test_backend_unavailable_maps_to_503_not_empty_200(client: TestClient) -> None:
    """A :class:`CorpusUnavailable` from the backend → 503, never empty 200."""
    _seed_collection_sync()
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key, sub="op-503", tenant_role=TenantRole.OPERATOR.value, capabilities=_ENTITLED_CAPS
    )
    fake_corpus = AsyncMock(side_effect=CorpusUnavailable("corpus unreachable: ConnectError"))
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "q", "collection": "vmware"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 503
    assert "chunks" not in response.json()


# ---------------------------------------------------------------------------
# RBAC (401 / 403)
# ---------------------------------------------------------------------------


def test_unauthenticated_request_returns_401(client: TestClient) -> None:
    """No Authorization header → 401."""
    response = client.post(
        "/api/v1/search_docs",
        json={"query": "q", "collection": "vmware"},
    )
    assert response.status_code == 401


def test_read_only_role_returns_403(client: TestClient) -> None:
    """``read_only`` JWT → 403 (route gated on OPERATOR)."""
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key, sub="op-ro", tenant_role=TenantRole.READ_ONLY.value, capabilities=_ENTITLED_CAPS
    )
    with respx.mock as mock_router, structlog.testing.capture_logs() as cap_logs:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "q", "collection": "vmware"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 403
    assert response.json() == {"detail": "insufficient_role"}
    insufficient = [e for e in cap_logs if e.get("event") == "insufficient_role"]
    assert len(insufficient) == 1
    assert insufficient[0]["operator_sub"] == "op-ro"


def test_admin_role_returns_200(client: TestClient) -> None:
    """``tenant_admin`` JWT passes the operator gate (admin >= operator)."""
    _seed_collection_sync()
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key,
        sub="op-admin",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        capabilities=_ENTITLED_CAPS,
    )
    fake_corpus = _mock_corpus()
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "q", "collection": "vmware"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 200


# ---------------------------------------------------------------------------
# Central audit contract
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_audit_row_carries_op_id_hash_and_collection_not_raw_query(
    client: TestClient,
) -> None:
    """One audit row: ``op_id=meho.docs.search``, ``op_class=read``, hash + collection.

    The raw query MUST NOT appear anywhere in the payload -- only its
    SHA-256 digest. ``collection`` / ``product`` / ``version`` and
    ``hit_count`` are recorded -- the requested product/version even though
    the collection does not enable scope filters, so the backend saw none
    (#3912).
    """
    await _seed_global_collection()
    key = _make_rsa_keypair("kid-A")
    raw_query = "how do I expand a vsan disk group"
    token = _mint_token(
        key, sub="op-audit", tenant_role=TenantRole.OPERATOR.value, capabilities=_ENTITLED_CAPS
    )
    fake_corpus = _mock_corpus(_make_chunk("c1"), _make_chunk("c2"))
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={
                "query": raw_query,
                "collection": "vmware",
                "product": "vmware",
                "version": "9.0",
            },
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 200

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(
            select(AuditLog).where(AuditLog.path == "/api/v1/search_docs")
        )
        rows = result.scalars().all()

    assert len(rows) == 1
    payload = rows[0].payload
    assert payload["op_id"] == "meho.docs.search"
    assert payload["op_class"] == "read"
    assert payload["query_hash"] == _compute_query_hash(raw_query)
    assert payload["collection"] == "vmware"
    assert payload["product"] == "vmware"
    assert payload["version"] == "9.0"
    assert payload["hit_count"] == 2
    assert fake_corpus.await_args.kwargs["metadata_filters"] is None
    assert fake_corpus.await_args.kwargs["soft_scope"] is None

    serialised = json.dumps(payload)
    assert raw_query not in serialised
    assert len(payload["query_hash"]) == 64


@pytest.mark.asyncio
async def test_query_audit_finds_row_by_op_id(client: TestClient) -> None:
    """The audit row is returned by ``query_audit`` filtered on the op_id."""
    await _seed_global_collection()
    key = _make_rsa_keypair("kid-A")
    tenant_id = UUID("44444444-4444-4444-4444-444444444444")
    token = _mint_token(
        key,
        sub="op-qa",
        tenant_role=TenantRole.OPERATOR.value,
        tenant_id=str(tenant_id),
        capabilities=_ENTITLED_CAPS,
    )
    fake_corpus = _mock_corpus(_make_chunk())
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "vsan", "collection": "vmware"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 200

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await query_audit(
            AuditQueryFilters(op_id="meho.docs.search"),
            tenant_id=tenant_id,
            session=session,
        )

    assert len(result.rows) == 1
    assert result.rows[0].op_id == "meho.docs.search"
    assert result.rows[0].op_class == "read"


@pytest.mark.asyncio
async def test_audit_row_written_on_backend_503(client: TestClient) -> None:
    """A 503 still produces an audit row with the query identity + collection scope.

    The contextvars are bound *before* the backend call, so the fail-closed
    path is still attributable. ``hit_count`` is absent (bound only after a
    successful return).
    """
    await _seed_global_collection()
    key = _make_rsa_keypair("kid-A")
    raw_query = "esxi boot loop"
    token = _mint_token(
        key, sub="op-503-audit", tenant_role=TenantRole.OPERATOR.value, capabilities=_ENTITLED_CAPS
    )
    fake_corpus = AsyncMock(side_effect=CorpusUnavailable("corpus returned HTTP 502", status=502))
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={
                "query": raw_query,
                "collection": "vmware",
                "product": "vmware",
                "version": "8.0",
            },
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 503

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(
            select(AuditLog).where(AuditLog.path == "/api/v1/search_docs")
        )
        rows = result.scalars().all()

    assert len(rows) == 1
    payload = rows[0].payload
    assert payload["op_id"] == "meho.docs.search"
    assert payload["query_hash"] == _compute_query_hash(raw_query)
    assert payload["collection"] == "vmware"
    assert payload["product"] == "vmware"
    assert payload["version"] == "8.0"
    assert "hit_count" not in payload
    assert raw_query not in json.dumps(payload)


# ---------------------------------------------------------------------------
# Cross-collection fan-out + RRF (G4.6-T5 #1554)
# ---------------------------------------------------------------------------


#: Capabilities entitling the tenant to both fan-out collections.
_FANOUT_CAPS = ["meho-docs", "meho-docs:vmware", "meho-docs:netapp"]


def test_fanout_all_sentinel_queries_entitled_collections_and_tags_provenance(
    client: TestClient,
) -> None:
    """``collection='all'`` fans out across the entitled, ready collections.

    Both collections route to the ``corpus-http`` backend (the seam is mocked
    once), so the seam is awaited once per collection and every returned
    chunk is tagged with its source ``collection``.
    """
    _seed_collection_sync(collection_key="vmware")
    _seed_collection_sync(collection_key="netapp")
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key, sub="op-fan", tenant_role=TenantRole.OPERATOR.value, capabilities=_FANOUT_CAPS
    )
    fake_corpus = _mock_corpus(_make_chunk("c1"), _make_chunk("c2", "second"))
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "how to configure", "collection": "all"},
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    body = response.json()
    # Each entitled collection's backend was queried independently.
    assert fake_corpus.await_count == 2
    # Every chunk carries its source-collection provenance tag.
    seen_collections = {c["collection"] for c in body["chunks"]}
    assert seen_collections == {"vmware", "netapp"}
    # #133: the fan-out branch computes `grounded` off the RRF-merged chunks
    # via the same shared seam as the single-collection path.
    assert body["grounded"] is True
    assert "backend" not in json.dumps(body)


def test_fanout_explicit_list_audit_collection_is_sorted_set(client: TestClient) -> None:
    """``audit_collection`` records the sorted, comma-joined queried set."""
    _seed_collection_sync(collection_key="vmware")
    _seed_collection_sync(collection_key="netapp")
    key = _make_rsa_keypair("kid-A")
    raw_query = "shared question"
    token = _mint_token(
        key, sub="op-fan2", tenant_role=TenantRole.OPERATOR.value, capabilities=_FANOUT_CAPS
    )
    fake_corpus = _mock_corpus(_make_chunk("c1"))
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": raw_query, "collections": ["netapp", "vmware"]},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 200

    sessionmaker = get_sessionmaker()

    async def _read_audit() -> AuditLog:
        async with sessionmaker() as session:
            result = await session.execute(
                select(AuditLog).where(AuditLog.path == "/api/v1/search_docs")
            )
            rows = result.scalars().all()
        assert len(rows) == 1
        return rows[0]

    payload = asyncio.run(_read_audit()).payload
    assert payload["op_id"] == "meho.docs.search"
    # Sorted, comma-joined queried set so who-touched attributes the fan-out.
    assert payload["collection"] == "netapp,vmware"
    assert payload["query_hash"] == _compute_query_hash(raw_query)
    assert raw_query not in json.dumps(payload)


def test_fanout_and_single_collection_are_mutually_exclusive(client: TestClient) -> None:
    """Supplying both ``collection`` and ``collections`` → 422 (no backend call)."""
    _seed_collection_sync(collection_key="vmware")
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key, sub="op-fan3", tenant_role=TenantRole.OPERATOR.value, capabilities=_FANOUT_CAPS
    )
    fake_corpus = _mock_corpus(_make_chunk("c1"))
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "q", "collection": "vmware", "collections": ["netapp"]},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 422
    fake_corpus.assert_not_awaited()


def test_fanout_drops_non_entitled_collection_from_all(client: TestClient) -> None:
    """``all`` never contributes a non-entitled collection.

    Two collections are seeded but the tenant is entitled to only ``vmware``;
    ``netapp`` is dropped silently-but-logged, so the fan-out queries exactly
    one backend.
    """
    _seed_collection_sync(collection_key="vmware")
    _seed_collection_sync(collection_key="netapp")
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key,
        sub="op-fan4",
        tenant_role=TenantRole.OPERATOR.value,
        capabilities=["meho-docs", "meho-docs:vmware"],  # netapp NOT entitled
    )
    fake_corpus = _mock_corpus(_make_chunk("c1"))
    with (
        respx.mock as mock_router,
        patch(_CORPUS_SEAM, new=fake_corpus),
    ):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "q", "collection": "all"},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert response.status_code == 200
    # Only the entitled collection's backend was queried.
    assert fake_corpus.await_count == 1
    body = response.json()
    assert {c["collection"] for c in body["chunks"]} == {"vmware"}


# ---------------------------------------------------------------------------
# The default scope from a named target (#3920)
# ---------------------------------------------------------------------------

_TARGET_HOST = "vcenter-01.example.test"


async def _seed_target(*, tenant_id: str = DEFAULT_TENANT_ID) -> UUID:
    """Seed a probed ``vcenter-01`` target in *tenant_id* (its tenant row too); return its id."""
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=UUID(tenant_id), slug=f"t-{tenant_id[-4:]}", name="Tenant"))
        target = TargetORM(
            tenant_id=UUID(tenant_id),
            name="vcenter-01",
            aliases=[],
            product="vcenter",
            host=_TARGET_HOST,
            port=443,
            secret_ref="targets/vcenter-01",
            auth_model="shared_service_account",
            fingerprint={
                "vendor": "vmware",
                "product": "vcenter",
                "version": "8.0.3.00400",
                "reachable": True,
                "probed_at": "2026-10-01T00:00:00Z",
                "probe_method": "vimServiceVersions.xml",
            },
        )
        session.add(target)
        await session.flush()
        return target.id


async def _deny_target(target_id: UUID, *, principal_sub: str, verdict: str = "deny") -> None:
    """Insert a *verdict* permission row (default ``deny``) for every op on *target_id*."""
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            AgentPermission(
                tenant_id=UUID(DEFAULT_TENANT_ID),
                principal_sub=principal_sub,
                op_pattern="*",
                verdict=verdict,
                target_scope=str(target_id),
                created_by_sub="admin:docs-test",
            )
        )


def _post_search(
    client: TestClient, body: dict[str, Any], *, principal_kind: str | None = None
) -> tuple[Any, AsyncMock]:
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(
        key,
        sub="op-target",
        tenant_role=TenantRole.OPERATOR.value,
        capabilities=_ENTITLED_CAPS,
        principal_kind=principal_kind,
    )
    fake_corpus = _mock_corpus(_make_chunk("c1"))
    with respx.mock as mock_router, patch(_CORPUS_SEAM, new=fake_corpus):
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.post(
            "/api/v1/search_docs",
            json={"query": "upgrade pre-check fails", "collection": "vmware", **body},
            headers={"Authorization": f"Bearer {token}"},
        )
    return response, fake_corpus


@pytest.mark.asyncio
async def test_target_default_forwarded_as_soft_scope_and_audited(client: TestClient) -> None:
    """``target`` and no product/version: the fingerprint is the soft scope.

    No filters are sent, even with the hard-filter gate also on. The audit
    row names the scope source and the target, never its address.
    """
    await _seed_global_collection(
        backend={"type": "corpus-http", "ref": {"scope": "soft", "scope_filters": True}}
    )
    await _seed_target()
    response, fake_corpus = _post_search(client, {"target": "vcenter-01"})

    assert response.status_code == 200, response.text
    assert fake_corpus.await_args.kwargs["metadata_filters"] is None
    assert fake_corpus.await_args.kwargs["soft_scope"] == {
        "product": "vcenter",
        "release": "8.0.3.00400",
        "source": "default",
    }
    async with get_sessionmaker()() as session:
        rows = (
            (await session.execute(select(AuditLog).where(AuditLog.path == "/api/v1/search_docs")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    payload = rows[0].payload
    assert payload["scope_source"] == "default"
    assert payload["target"] == "vcenter-01"
    assert _TARGET_HOST not in json.dumps(payload)


@pytest.mark.asyncio
async def test_explicit_version_ignores_the_target_default(client: TestClient) -> None:
    """With an explicit ``version`` the caller's value is sent (``source: caller``)."""
    await _seed_global_collection(backend=_SOFT_SCOPE_ON)
    await _seed_target()
    response, fake_corpus = _post_search(client, {"target": "vcenter-01", "version": "9.1"})

    assert response.status_code == 200, response.text
    assert fake_corpus.await_args.kwargs["soft_scope"] == {"version": "9.1", "source": "caller"}


@pytest.mark.asyncio
async def test_target_in_another_tenant_is_404_no_target(client: TestClient) -> None:
    """A target the caller's tenant does not hold is the target routes' 404."""
    await _seed_global_collection(backend=_SOFT_SCOPE_ON)
    await _seed_target(tenant_id="00000000-0000-0000-0000-00000000beef")
    response, fake_corpus = _post_search(client, {"target": "vcenter-01"})

    assert response.status_code == 404, response.text
    assert response.json()["detail"]["error"] == "no_target"
    fake_corpus.assert_not_awaited()


@pytest.mark.asyncio
async def test_denied_target_in_own_tenant_is_403_denied(client: TestClient) -> None:
    """An agent whose permission rows deny it the target gets ``call_operation``'s denial.

    The target is in the agent's tenant, so the lookup succeeds; the shared
    permission check refuses it as 403 ``{"error": "denied", "query",
    "reason"}``. No corpus call runs, and the audit row names the target.
    """
    await _seed_global_collection(backend=_SOFT_SCOPE_ON)
    target_id = await _seed_target()
    await _deny_target(target_id, principal_sub="op-target")
    response, fake_corpus = _post_search(client, {"target": "vcenter-01"}, principal_kind="agent")

    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    assert detail["error"] == "denied"
    assert detail["query"] == "vcenter-01"
    assert detail["reason"].startswith("verdict=deny")
    fake_corpus.assert_not_awaited()

    async with get_sessionmaker()() as session:
        rows = (
            (await session.execute(select(AuditLog).where(AuditLog.path == "/api/v1/search_docs")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    assert rows[0].payload["target"] == "vcenter-01"
    assert _TARGET_HOST not in json.dumps(rows[0].payload)


@pytest.mark.asyncio
async def test_needs_approval_target_is_403_denied(client: TestClient) -> None:
    """A ``needs-approval`` row refuses the docs call: only ``auto-execute`` proceeds.

    ``call_operation`` would park this verdict for an operator's decision.
    The docs tools have no approval path, so the call is refused as 403
    ``denied`` with a reason naming the verdict, and the target's product
    and version never reach the corpus.
    """
    await _seed_global_collection(backend=_SOFT_SCOPE_ON)
    target_id = await _seed_target()
    await _deny_target(target_id, principal_sub="op-target", verdict="needs-approval")
    response, fake_corpus = _post_search(client, {"target": "vcenter-01"}, principal_kind="agent")

    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    assert detail["error"] == "denied"
    assert detail["query"] == "vcenter-01"
    assert detail["reason"].startswith("verdict=needs-approval")
    fake_corpus.assert_not_awaited()


@pytest.mark.asyncio
async def test_agent_with_no_matching_row_is_403_denied(client: TestClient) -> None:
    """An agent with no matching row is refused, also for a docs lookup, which is a safe read."""
    await _seed_global_collection(backend=_SOFT_SCOPE_ON)
    await _seed_target()
    response, fake_corpus = _post_search(client, {"target": "vcenter-01"}, principal_kind="agent")

    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    assert detail["error"] == "denied"
    assert detail["query"] == "vcenter-01"
    assert detail["reason"].startswith("agent_no_grant:")
    fake_corpus.assert_not_awaited()


@pytest.mark.asyncio
async def test_agent_with_an_auto_execute_row_uses_the_target_default(client: TestClient) -> None:
    """An agent whose row runs the call at once is allowed, and the target sets the scope."""
    await _seed_global_collection(backend=_SOFT_SCOPE_ON)
    target_id = await _seed_target()
    await _deny_target(target_id, principal_sub="op-target", verdict="auto-execute")
    response, fake_corpus = _post_search(client, {"target": "vcenter-01"}, principal_kind="agent")

    assert response.status_code == 200, response.text
    assert fake_corpus.await_args.kwargs["soft_scope"]["source"] == "default"
