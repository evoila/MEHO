# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Knowledge and docs hardening: YAML aliases, tenant ingest folder, corpus cap, person-only writes.

* A knowledge file header with a YAML anchor or alias is refused, so a
  small file cannot stand for a huge value (an alias bomb).
* Bulk ingest reads only from ``<KB_INGEST_ROOT>/<tenant_id>``: a tenant
  admin cannot ingest another tenant's folder or the shared root.
* A corpus answer is read within a byte cap, on the wire and decoded, and
  an answer with more than one ``Content-Encoding`` is refused.
* Knowledge entry writes, bulk ingest and doc-collection writes need a
  person login; a machine login cannot mark a lesson ``confirmed``.
"""

from __future__ import annotations

import gzip
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from meho_backplane.auth import corpus as corpus_mod
from meho_backplane.auth.corpus import CorpusUnavailable
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.kb import KbIngestionResult, KbIngestRootError, KbService
from meho_backplane.kb.directory_ingest import tenant_ingest_root
from meho_backplane.kb.file_walker import KbFileParseError, parse_front_matter, walk_kb_directory
from meho_backplane.kb.page_import import KbImportResult
from meho_backplane.lesson_header import may_confirm
from meho_backplane.main import app
from meho_backplane.mcp.registry import get_tool
from meho_backplane.mcp.server import McpPermissionDeniedError
from meho_backplane.mcp.tools.knowledge import _add_to_knowledge_handler
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks
from ._vault_fakes import install_fake_vault

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_DENIED = "human_principal_required:"
_KEY = make_rsa_keypair("kid-kb-docs-hardening")
_MACHINE_KINDS = ("service", "runner", "agent")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("KB_INGEST_ROOT", str(tmp_path / "kb-ingest"))
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


# ---------------------------------------------------------------------------
# YAML anchors and aliases in a knowledge header
# ---------------------------------------------------------------------------

_ALIAS_BOMB = """---
a: &a ["x", "x", "x", "x", "x", "x", "x", "x", "x"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
d: [*c, *c, *c, *c, *c, *c, *c, *c, *c]
---
Body.
"""


def test_header_alias_bomb_is_refused() -> None:
    with pytest.raises(KbFileParseError, match="aliases"):
        parse_front_matter(_ALIAS_BOMB, "bomb.md")


def test_header_with_only_an_anchor_is_refused() -> None:
    with pytest.raises(KbFileParseError, match="line 2"):
        parse_front_matter("---\ntitle: &t Hello\n---\nBody.\n", "anchor.md")


def test_header_without_aliases_still_parses() -> None:
    header, body = parse_front_matter(
        "---\ntitle: 'Uses * and & as text'\nversion: 3.10\n---\nBody.\n", "ok.md"
    )
    assert header == {"title": "Uses * and & as text", "version": "3.10"}
    assert body == "Body."


def test_walker_counts_an_alias_bomb_and_keeps_the_other_files(tmp_path: Path) -> None:
    (tmp_path / "bomb.md").write_text(_ALIAS_BOMB, encoding="utf-8")
    (tmp_path / "good.md").write_text("Plain body.", encoding="utf-8")
    errors: list[str] = []
    records = list(walk_kb_directory(tmp_path, errors=errors))
    assert [r.slug for r in records] == ["good"]
    assert len(errors) == 1
    assert errors[0].startswith("bomb.md:")


def test_deeply_nested_header_is_refused_not_a_crash() -> None:
    raw = "---\nx: " + "[" * 500 + "]" * 500 + "\n---\nBody.\n"
    with pytest.raises(KbFileParseError, match="nested more than 32 levels"):
        parse_front_matter(raw, "deep.md")


def test_header_nested_32_levels_still_parses() -> None:
    # The mapping is level 1, so 31 lists fit under the limit.
    header, _body = parse_front_matter("---\nx: " + "[" * 31 + "]" * 31 + "\n---\nB\n", "ok.md")
    assert "x" in header


def test_header_with_too_many_values_is_refused() -> None:
    raw = "---\nx: [" + ", ".join(["1"] * 2500) + "]\n---\nBody.\n"
    with pytest.raises(KbFileParseError, match="more than 2000 values"):
        parse_front_matter(raw, "many.md")


def test_oversized_header_is_refused() -> None:
    raw = "---\ntitle: '" + "x" * (65 * 1024) + "'\n---\nBody.\n"
    with pytest.raises(KbFileParseError, match="larger than 65536 bytes"):
        parse_front_matter(raw, "big.md")


def test_deeply_nested_json_header_is_refused_not_a_crash() -> None:
    # A JSON header is a `{` line, the fields, and a `}` line.
    raw = '{\n"x": ' + "[" * 100_000 + "]" * 100_000 + "\n}\nBody.\n"
    with pytest.raises(KbFileParseError, match=r"front-matter parse error in deep\.md"):
        parse_front_matter(raw, "deep.md")


def test_walker_counts_a_deep_header_and_keeps_the_other_files(tmp_path: Path) -> None:
    (tmp_path / "deep.md").write_text("---\nx: " + "[" * 500 + "\n---\nB\n", encoding="utf-8")
    (tmp_path / "good.md").write_text("Plain body.", encoding="utf-8")
    errors: list[str] = []
    records = list(walk_kb_directory(tmp_path, errors=errors))
    assert [r.slug for r in records] == ["good"]
    assert len(errors) == 1
    assert errors[0].startswith("deep.md:")


# ---------------------------------------------------------------------------
# Each tenant ingests only from its own folder
# ---------------------------------------------------------------------------


def _corpus(folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "note.md").write_text("A note about ingress.", encoding="utf-8")
    return folder


def test_tenant_ingest_root_is_the_tenant_folder() -> None:
    assert tenant_ingest_root(_TENANT_A) == Path(get_settings().kb_ingest_root) / str(_TENANT_A)


@pytest.mark.asyncio
async def test_ingest_reads_from_the_own_tenant_folder() -> None:
    folder = _corpus(tenant_ingest_root(_TENANT_A) / "wiki")
    result = await KbService().ingest_directory(folder, _TENANT_A, dry_run=True)
    assert result.inserted_count == 1
    assert result.error_count == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("dry_run", [True, False])
async def test_ingest_of_another_tenants_folder_is_refused(dry_run: bool) -> None:
    folder = _corpus(tenant_ingest_root(_TENANT_B) / "wiki")
    with pytest.raises(KbIngestRootError, match="kb_ingest_path_outside_root"):
        await KbService().ingest_directory(folder, _TENANT_A, dry_run=dry_run)


@pytest.mark.asyncio
async def test_ingest_of_the_shared_root_is_refused() -> None:
    root = _corpus(Path(get_settings().kb_ingest_root))
    with pytest.raises(KbIngestRootError):
        await KbService().ingest_directory(root, _TENANT_A, dry_run=True)


@pytest.mark.asyncio
async def test_ingest_through_a_link_to_another_tenants_folder_is_refused() -> None:
    other = _corpus(tenant_ingest_root(_TENANT_B) / "wiki")
    own = tenant_ingest_root(_TENANT_A)
    own.mkdir(parents=True)
    (own / "borrowed").symlink_to(other, target_is_directory=True)
    with pytest.raises(KbIngestRootError):
        await KbService().ingest_directory(own / "borrowed", _TENANT_A, dry_run=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("dry_run", [True, False])
async def test_tenant_folder_that_is_a_link_to_another_tenant_is_refused(dry_run: bool) -> None:
    """``<root>/<tenant-A>`` linked to ``<root>/<tenant-B>`` does not open B's files to A."""
    other = tenant_ingest_root(_TENANT_B)
    _corpus(other / "wiki")
    tenant_ingest_root(_TENANT_A).symlink_to(other, target_is_directory=True)
    with pytest.raises(KbIngestRootError, match="is a link"):
        await KbService().ingest_directory(
            tenant_ingest_root(_TENANT_A) / "wiki", _TENANT_A, dry_run=dry_run
        )


@pytest.mark.asyncio
async def test_tenant_folder_that_is_a_link_out_of_the_root_is_refused(tmp_path: Path) -> None:
    outside = _corpus(tmp_path / "elsewhere")
    tenant_ingest_root(_TENANT_A).parent.mkdir(parents=True)
    tenant_ingest_root(_TENANT_A).symlink_to(outside, target_is_directory=True)
    with pytest.raises(KbIngestRootError, match="is a link"):
        await KbService().ingest_directory(tenant_ingest_root(_TENANT_A), _TENANT_A, dry_run=True)


@pytest.mark.asyncio
async def test_ingest_root_that_is_a_link_still_works(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A link as the shared ``KB_INGEST_ROOT`` is fine; only the tenant folder may not be one."""
    real_root = tmp_path / "real-root"
    real_root.mkdir()
    linked_root = tmp_path / "linked-root"
    linked_root.symlink_to(real_root, target_is_directory=True)
    monkeypatch.setenv("KB_INGEST_ROOT", str(linked_root))
    get_settings.cache_clear()
    folder = _corpus(tenant_ingest_root(_TENANT_A) / "wiki")
    result = await KbService().ingest_directory(folder, _TENANT_A, dry_run=True)
    assert result.inserted_count == 1


@pytest.mark.asyncio
async def test_ingest_by_traversal_out_of_the_tenant_folder_is_refused() -> None:
    _corpus(tenant_ingest_root(_TENANT_B) / "wiki")
    own = tenant_ingest_root(_TENANT_A)
    own.mkdir(parents=True)
    traversal = own / ".." / str(_TENANT_B) / "wiki"
    with pytest.raises(KbIngestRootError):
        await KbService().ingest_directory(traversal, _TENANT_A, dry_run=True)


@pytest.mark.asyncio
async def test_tenant_folder_with_a_prefix_name_is_not_inside() -> None:
    """``<root>/<tenant>-old`` is not inside ``<root>/<tenant>``."""
    sibling = _corpus(Path(get_settings().kb_ingest_root) / f"{_TENANT_A}-old")
    with pytest.raises(KbIngestRootError):
        await KbService().ingest_directory(sibling, _TENANT_A, dry_run=True)


# ---------------------------------------------------------------------------
# Corpus answers are read within a byte cap
# ---------------------------------------------------------------------------


def _answer_with(
    monkeypatch: pytest.MonkeyPatch,
    status: int,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
) -> None:
    """Make the corpus answer *status* with the raw *body* bytes, not yet decoded."""

    def _respond(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, headers=headers, stream=httpx.ByteStream(body))

    def _client(timeout: httpx.Timeout) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(_respond), timeout=timeout)

    monkeypatch.setattr(corpus_mod, "_corpus_client", _client)


async def _dial() -> httpx.Response:
    return await corpus_mod._dial_corpus(
        "POST",
        "https://corpus.test/v1/search",
        timeout=httpx.Timeout(5.0),
        headers={},
        event="corpus_unreachable",
        json={"query": "q"},
    )


@pytest.mark.asyncio
async def test_corpus_gzip_answer_is_decoded_once(monkeypatch: pytest.MonkeyPatch) -> None:
    body = b'{"chunks": []}'
    _answer_with(monkeypatch, 200, gzip.compress(body), {"Content-Encoding": "gzip"})
    response = await _dial()
    assert response.status_code == 200
    assert response.json() == {"chunks": []}
    assert "content-encoding" not in response.headers


@pytest.mark.asyncio
async def test_corpus_plain_and_empty_answers_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    _answer_with(monkeypatch, 204)
    assert (await _dial()).content == b""
    _answer_with(monkeypatch, 503, b"busy", {"Retry-After": "7"})
    response = await _dial()
    assert response.status_code == 503
    assert response.headers["retry-after"] == "7"


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ["gzip, gzip", "gzip, deflate", "deflate,gzip"])
async def test_corpus_answer_with_stacked_encodings_is_refused(
    monkeypatch: pytest.MonkeyPatch, encoding: str
) -> None:
    body = gzip.compress(gzip.compress(b"{}"))
    _answer_with(monkeypatch, 200, body, {"Content-Encoding": encoding})
    with pytest.raises(CorpusUnavailable, match="more than one content encoding"):
        await _dial()


@pytest.mark.asyncio
async def test_corpus_compression_bomb_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(corpus_mod, "_MAX_CORPUS_RESPONSE_BYTES", 64 * 1024)
    bomb = gzip.compress(b"\0" * (1024 * 1024))
    assert len(bomb) < 64 * 1024
    _answer_with(monkeypatch, 200, bomb, {"Content-Encoding": "gzip"})
    with pytest.raises(CorpusUnavailable, match="larger than MEHO accepts"):
        await _dial()


@pytest.mark.asyncio
async def test_corpus_answer_over_the_cap_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(corpus_mod, "_MAX_CORPUS_RESPONSE_BYTES", 1024)
    _answer_with(monkeypatch, 200, b"x" * 2048)
    with pytest.raises(CorpusUnavailable, match="larger than MEHO accepts"):
        await _dial()


@pytest.mark.asyncio
async def test_corpus_answer_declaring_a_large_length_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(corpus_mod, "_MAX_CORPUS_RESPONSE_BYTES", 1024)
    _answer_with(monkeypatch, 200, b"{}", {"Content-Length": "999999"})
    with pytest.raises(CorpusUnavailable, match="larger than MEHO accepts"):
        await _dial()


@pytest.mark.asyncio
async def test_corpus_broken_gzip_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    _answer_with(monkeypatch, 200, b"not gzip at all", {"Content-Encoding": "gzip"})
    with pytest.raises(CorpusUnavailable):
        await _dial()


class _CountingStream(httpx.AsyncByteStream):
    """Yield *chunks* one by one and count how many were read."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks
        self.read = 0

    async def __aiter__(self) -> Any:
        for chunk in self.chunks:
            self.read += 1
            yield chunk


@pytest.mark.asyncio
async def test_corpus_bomb_in_one_small_chunk_never_decodes_past_the_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 32 KiB on the wire stands for 32 MiB decoded. Each decode step may give
    # at most the bytes left under the cap, so the largest piece MEHO holds
    # is the cap plus one byte.
    monkeypatch.setattr(corpus_mod, "_MAX_CORPUS_RESPONSE_BYTES", 64 * 1024)
    bomb = gzip.compress(b"\0" * (32 * 1024 * 1024))
    assert len(bomb) < 64 * 1024
    sizes: list[int] = []
    real = corpus_mod.zlib.decompressobj

    class _Spy:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def decompress(self, data: bytes, max_length: int = 0) -> bytes:
            assert max_length > 0
            out = self._inner.decompress(data, max_length)
            sizes.append(len(out))
            return out

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

    monkeypatch.setattr(corpus_mod.zlib, "decompressobj", lambda *a: _Spy(real(*a)))
    _answer_with(monkeypatch, 200, bomb, {"Content-Encoding": "gzip"})
    with pytest.raises(CorpusUnavailable, match="larger than MEHO accepts"):
        await _dial()
    assert max(sizes) <= 64 * 1024 + 1


@pytest.mark.asyncio
async def test_corpus_raw_bytes_over_the_cap_stop_the_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(corpus_mod, "_MAX_CORPUS_RESPONSE_BYTES", 1024)
    stream = _CountingStream([b"x" * 600] * 10)

    def _client(timeout: httpx.Timeout) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _r: httpx.Response(200, stream=stream)),
            timeout=timeout,
        )

    monkeypatch.setattr(corpus_mod, "_corpus_client", _client)
    with pytest.raises(CorpusUnavailable, match="larger than MEHO accepts"):
        await _dial()
    assert stream.read == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("cut", [1, 4, 8])
async def test_corpus_gzip_without_its_end_is_unavailable(
    monkeypatch: pytest.MonkeyPatch, cut: int
) -> None:
    whole = gzip.compress(b'{"chunks": []}')
    _answer_with(monkeypatch, 200, whole[:-cut], {"Content-Encoding": "gzip"})
    with pytest.raises(CorpusUnavailable, match="stops before the end"):
        await _dial()


@pytest.mark.asyncio
async def test_corpus_data_after_the_gzip_end_is_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = gzip.compress(b'{"chunks": []}') + b"extra"
    _answer_with(monkeypatch, 200, body, {"Content-Encoding": "gzip"})
    with pytest.raises(CorpusUnavailable, match="after the end"):
        await _dial()


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ["deflate", "br", "zstd", "compress"])
async def test_corpus_answer_with_another_encoding_is_refused(
    monkeypatch: pytest.MonkeyPatch, encoding: str
) -> None:
    _answer_with(monkeypatch, 200, b"{}", {"Content-Encoding": encoding})
    with pytest.raises(CorpusUnavailable, match="does not accept"):
        await _dial()


@pytest.mark.asyncio
async def test_corpus_gzip_split_over_many_chunks_is_decoded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = gzip.compress(b'{"chunks": ["a", "b"]}')
    stream = _CountingStream([body[i : i + 3] for i in range(0, len(body), 3)])

    def _client(timeout: httpx.Timeout) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _r: httpx.Response(200, headers={"Content-Encoding": "gzip"}, stream=stream)
            ),
            timeout=timeout,
        )

    monkeypatch.setattr(corpus_mod, "_corpus_client", _client)
    response = await _dial()
    assert response.json() == {"chunks": ["a", "b"]}
    assert "content-encoding" not in response.headers


def test_corpus_client_asks_for_gzip_only() -> None:
    client = corpus_mod._corpus_client(httpx.Timeout(1.0))
    assert client.headers["accept-encoding"] == "gzip"


# ---------------------------------------------------------------------------
# Knowledge and doc-collection writes need a person
# ---------------------------------------------------------------------------


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    install_fake_vault(monkeypatch)
    yield TestClient(app)


def _call(
    client: TestClient,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    kind: str | None = None,
    tenant_id: uuid.UUID = _TENANT_A,
    role: TenantRole = TenantRole.TENANT_ADMIN,
    **extra: Any,
) -> httpx.Response:
    claims: dict[str, Any] = {"principal_kind": kind, "extra_claims": extra or None}
    if kind == "runner":
        claims["runner_id"] = str(uuid.uuid4())
    token = mint_token(
        _KEY,
        sub=f"{kind or 'person'}-admin",
        tenant_role=role.value,
        tenant_id=str(tenant_id),
        **claims,
    )
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(_KEY))
        return client.request(method, path, json=body, headers={"Authorization": f"Bearer {token}"})


_KB_WRITES: list[tuple[str, str, dict[str, Any] | None]] = [
    ("POST", "/api/v1/kb", {"slug": "ingress-notes", "body": "A body"}),
    ("DELETE", "/api/v1/kb/ingress-notes", None),
    ("POST", "/api/v1/kb/ingest", {"directory": "/tmp/anything", "dry_run": True}),
]

_COLLECTION_WRITES: list[tuple[str, str, dict[str, Any] | None]] = [
    (
        "POST",
        "/api/v1/doc_collections",
        {
            "collection_key": "vendor-docs",
            "vendor": "Vendor",
            "backend": {"type": "corpus-http", "ref": {"endpoint": "https://corpus.test/v1"}},
        },
    ),
    ("PATCH", "/api/v1/doc_collections/vendor-docs", {"vendor": "Other"}),
    ("POST", "/api/v1/doc_collections/vendor-docs/probe", None),
    ("POST", "/api/v1/doc_collections/vendor-docs/enable", None),
    ("POST", "/api/v1/doc_collections/vendor-docs/disable", None),
    ("DELETE", "/api/v1/doc_collections/vendor-docs", None),
]


@pytest.mark.parametrize("kind", _MACHINE_KINDS)
@pytest.mark.parametrize(("method", "path", "body"), _KB_WRITES + _COLLECTION_WRITES)
def test_machine_login_is_refused_on_knowledge_writes(
    client: TestClient, kind: str, method: str, path: str, body: dict[str, Any] | None
) -> None:
    create = AsyncMock()
    delete = AsyncMock(return_value=True)
    ingest = AsyncMock()
    with (
        patch.object(KbService, "create_entry", create),
        patch.object(KbService, "delete_entry", delete),
        patch.object(KbService, "ingest_directory", ingest),
    ):
        response = _call(client, method, path, body=body, kind=kind)
    assert response.status_code == 403, response.text
    if kind == "service":
        # Agent and runner logins are capped below tenant_admin, so the role
        # check refuses them first; a service login reaches the person check.
        assert response.json()["detail"].startswith(_DENIED)
    create.assert_not_awaited()
    delete.assert_not_awaited()
    ingest.assert_not_awaited()


def test_person_still_writes_knowledge_entries(client: TestClient) -> None:
    delete = AsyncMock(return_value=False)
    ingest = AsyncMock(
        return_value=KbIngestionResult(
            inserted_count=0,
            updated_count=0,
            skipped_count=0,
            error_count=0,
            conflict_count=0,
            errors=[],
            conflicts=[],
        )
    )
    with (
        patch.object(KbService, "delete_entry", delete),
        patch.object(KbService, "ingest_directory", ingest),
    ):
        assert _call(client, "DELETE", "/api/v1/kb/ingress-notes").status_code == 204
        response = _call(
            client, "POST", "/api/v1/kb/ingest", body={"directory": "/tmp/x", "dry_run": True}
        )
    assert response.status_code == 200, response.text
    assert delete.await_args.kwargs["tenant_id"] == _TENANT_A
    assert ingest.await_args.kwargs["tenant_id"] == _TENANT_A


def test_person_of_a_second_tenant_works_only_in_their_tenant(client: TestClient) -> None:
    delete = AsyncMock(return_value=False)
    with patch.object(KbService, "delete_entry", delete):
        assert (
            _call(client, "DELETE", "/api/v1/kb/ingress-notes", tenant_id=_TENANT_B).status_code
            == 204
        )
    assert delete.await_args.kwargs["tenant_id"] == _TENANT_B


def _operator(kind: PrincipalKind, role: TenantRole = TenantRole.TENANT_ADMIN) -> Operator:
    return Operator(
        sub=f"{kind.value}-admin",
        name=None,
        email=None,
        raw_jwt="<test-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=role,
        principal_kind=kind,
    )


@pytest.mark.parametrize(
    "tool", ["create_doc_collections", "update_doc_collections", "delete_doc_collections"]
)
def test_mcp_doc_collection_writes_refuse_a_machine_login(tool: str) -> None:
    entry = get_tool(tool)
    assert entry is not None
    check = entry[0].caller_check
    assert check is not None
    for kind in (PrincipalKind.SERVICE, PrincipalKind.RUNNER, PrincipalKind.AGENT):
        with pytest.raises(McpPermissionDeniedError, match=_DENIED):
            check(_operator(kind))
    check(_operator(PrincipalKind.USER))


@pytest.mark.parametrize("kind", [PrincipalKind.SERVICE, PrincipalKind.RUNNER, PrincipalKind.AGENT])
def test_machine_tenant_admin_may_not_confirm_a_lesson(kind: PrincipalKind) -> None:
    assert may_confirm(_operator(kind)) is False


def test_person_may_confirm_by_role_or_approver() -> None:
    assert may_confirm(_operator(PrincipalKind.USER)) is True
    assert may_confirm(_operator(PrincipalKind.USER, TenantRole.OPERATOR)) is True
    read_only = _operator(PrincipalKind.USER, TenantRole.READ_ONLY)
    assert may_confirm(read_only) is False
    assert may_confirm(read_only.model_copy(update={"approver": True})) is True


# ---------------------------------------------------------------------------
# Page import and add_to_knowledge: machine tenant_admin gets no person rights
# ---------------------------------------------------------------------------

_IMPORT_BODY = {
    "pages": [{"path": "notes/ingress.md", "content": "---\nstatus: confirmed\n---\nB"}]
}


def _import_result() -> KbImportResult:
    return KbImportResult(
        dry_run=False,
        created_count=1,
        updated_count=0,
        unchanged_count=0,
        skipped_count=0,
        pages=[],
        conflicts=[],
    )


@pytest.mark.parametrize("kind", _MACHINE_KINDS)
def test_machine_tenant_admin_may_not_import_pages(client: TestClient, kind: str) -> None:
    fake = AsyncMock(return_value=_import_result())
    with patch("meho_backplane.api.v1.kb.import_pages", fake):
        response = _call(client, "POST", "/api/v1/kb/import", body=_IMPORT_BODY, kind=kind)
    assert response.status_code == 403, response.text
    if kind == "service":
        assert response.json()["detail"].startswith(_DENIED)
    fake.assert_not_awaited()


def test_import_login_and_person_admin_may_import_pages(client: TestClient) -> None:
    fake = AsyncMock(return_value=_import_result())
    with patch("meho_backplane.api.v1.kb.import_pages", fake):
        ci = _call(
            client,
            "POST",
            "/api/v1/kb/import",
            body=_IMPORT_BODY,
            kind="service",
            role=TenantRole.READ_ONLY,
            kb_import_only=True,
        )
        person = _call(client, "POST", "/api/v1/kb/import", body=_IMPORT_BODY, tenant_id=_TENANT_B)
    assert ci.status_code == 200, ci.text
    assert person.status_code == 200, person.text
    assert [c.kwargs["tenant_id"] for c in fake.await_args_list] == [_TENANT_A, _TENANT_B]


class _StopError(Exception):
    pass


async def _curation_flags(operator: Operator) -> tuple[bool, bool]:
    """Run add_to_knowledge as *operator*; return the curation flag of the check and the save."""
    check = AsyncMock(return_value=None)
    create = AsyncMock(side_effect=_StopError)
    with (
        patch("meho_backplane.mcp.tools.knowledge.check_new_entry", check),
        patch.object(KbService, "create_entry", create),
        pytest.raises(_StopError),
    ):
        await _add_to_knowledge_handler(
            operator, {"slug": "ingress-notes", "body": "B", "metadata": {"shared": True}}
        )
    return (
        check.await_args.kwargs["may_set_curation_keys"],
        create.await_args.kwargs["may_set_curation_keys"],
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", [PrincipalKind.SERVICE, PrincipalKind.RUNNER, PrincipalKind.AGENT])
async def test_mcp_machine_tenant_admin_may_not_set_curation_keys(kind: PrincipalKind) -> None:
    assert await _curation_flags(_operator(kind)) == (False, False)


@pytest.mark.asyncio
async def test_mcp_person_tenant_admin_may_set_curation_keys() -> None:
    assert await _curation_flags(_operator(PrincipalKind.USER)) == (True, True)
    operator = _operator(PrincipalKind.USER, TenantRole.OPERATOR)
    assert await _curation_flags(operator) == (False, False)
