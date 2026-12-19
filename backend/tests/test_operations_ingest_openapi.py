# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Unit tests for :mod:`meho_backplane.operations.ingest.openapi`.

Fixture specs live next to this file at ``tests/fixtures/openapi/``.
Each fixture exercises one or two parser concerns so the failures
point at a specific contract violation rather than a soup of issues.

Since G0.16-T8 (#95) the spec fetcher only accepts ``https://`` URIs
on the network-facing path. Tests that formerly exercised the parser
via local file paths now serve fixture content through respx-mocked
HTTPS endpoints so the same parsing assertions remain valid.
"""

from __future__ import annotations

import datetime
import gzip
import json
import socket
import tracemalloc
from collections.abc import Generator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
import respx
import yaml
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from meho_backplane.operations.ingest import (
    EndpointDescriptorProto,
    InvalidSchemaError,
    InvalidSpecError,
    UnsupportedSpecError,
    UpstreamNotSpecError,
    detect_spec_format,
    parse_openapi,
    read_spec_info_version,
)
from meho_backplane.operations.ingest.openapi import (
    _INLINE_SPEC_ONRAMP_REMEDIATION,
    _MAX_REDIRECTS,
    _assert_fetchable_remote_url,
    _collect_component_schema_closure,
    _decode_spec,
    _json_chars,
    _pin_fetch_addresses,
    _screen_fetch_host,
    _server_base_path,
)
from meho_backplane.operations.ingest.refs import (
    find_unresolvable_local_refs,
    iter_schema_refs,
)

FIXTURES = Path(__file__).parent / "fixtures" / "openapi"
PETSTORE_30 = FIXTURES / "petstore_30.yaml"
PETSTORE_31_YAML = FIXTURES / "petstore_31.yaml"
PETSTORE_31_JSON = FIXTURES / "petstore_31.json"
PARAMETER_REFS_30 = FIXTURES / "parameter_refs_30.yaml"
RESPONSE_REFS_30 = FIXTURES / "response_refs_30.yaml"
REQUEST_BODY_REFS_30 = FIXTURES / "request_body_refs_30.yaml"
HANDAUTHORED_MINIMAL_30 = FIXTURES / "handauthored_minimal_30.yaml"
TIMESTAMP_EXAMPLES_30 = FIXTURES / "timestamp_examples_30.yaml"
NONSERIALIZABLE_EXAMPLE_30 = FIXTURES / "nonserializable_example_30.yaml"
METASCHEMA_INVALID_RESPONSES_30 = FIXTURES / "metaschema_invalid_responses_30.yaml"

# Stable HTTPS URL prefix used by tests that serve fixture content through
# respx. Using a dedicated subdomain makes it easy to route all fixture
# fetches in a single mock block when tests need multiple specs.
_FIXTURE_HOST = "https://specs.example.test"

# A stable public IP returned by the ``getaddrinfo`` patch for every test
# domain used in this module. ``93.184.216.34`` is IANA's example.com
# address — public and non-special per RFC 5737 / the ipaddress module.
_PUBLIC_TEST_IP = "93.184.216.34"

# Hostnames that appear in test HTTPS URLs and need a mocked getaddrinfo
# response so the SSRF destination guard passes without real DNS lookups.
_TEST_HOSTS = frozenset(
    {
        "specs.example.test",
        "example.test",
        "developer.broadcom.com",
        "public.example.test",
        "cdn.example.test",
        "public-looking.example.test",
    }
)


def _getaddrinfo_for_tests(
    host: str, port: object, **kwargs: object
) -> list[tuple[int, int, int, str, tuple[str, int]]]:
    """Mock ``socket.getaddrinfo`` for the SSRF guard used in test calls.

    Returns a public IP for all known test hostnames so the destination
    guard passes; delegates to the real ``getaddrinfo`` for everything
    else (private/metadata IPs tested via their own per-test patches).
    """
    if host in _TEST_HOSTS:
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (_PUBLIC_TEST_IP, 443))]
    return socket.getaddrinfo(host, port, **kwargs)  # type: ignore[arg-type]


@pytest.fixture(autouse=True)
def _mock_getaddrinfo_for_test_hosts() -> Generator[None]:
    """Patch ``socket.getaddrinfo`` for the SSRF guard so test HTTPS URLs
    resolve to a public IP without real DNS, and the guard passes.

    Tests that need specific IP outcomes (private/metadata ranges) apply
    their own ``patch`` context inside the test body, which overrides
    this fixture's patch for that block.
    """
    with patch(
        "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
        side_effect=_getaddrinfo_for_tests,
    ):
        yield


def _by_op_id(rows: list[EndpointDescriptorProto]) -> dict[str, EndpointDescriptorProto]:
    return {r.op_id: r for r in rows}


def _mock_yaml_spec(
    router: respx.MockRouter,
    path: str,
    content: bytes,
) -> str:
    """Register ``content`` at ``_FIXTURE_HOST/<path>`` and return the URL."""
    url = f"{_FIXTURE_HOST}/{path}"
    router.get(url).mock(
        return_value=httpx.Response(
            200,
            content=content,
            headers={"content-type": "application/yaml"},
        )
    )
    return url


def _mock_json_spec(
    router: respx.MockRouter,
    path: str,
    content: bytes,
) -> str:
    """Register ``content`` at ``_FIXTURE_HOST/<path>`` and return the URL."""
    url = f"{_FIXTURE_HOST}/{path}"
    router.get(url).mock(
        return_value=httpx.Response(
            200,
            content=content,
            headers={"content-type": "application/json"},
        )
    )
    return url


# -- detect_spec_format -----------------------------------------------------


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (b"{", "json"),
        (b"  \n {", "json"),
        (b'["x"]', "json"),
        (b"openapi: 3.0.3", "yaml"),
        (b"# leading comment\nopenapi: 3.1.0", "yaml"),
        (b"\xef\xbb\xbf{", "json"),  # UTF-8 BOM
        (b"", "yaml"),
        (b"   \n\t  ", "yaml"),
    ],
)
def test_detect_spec_format(content: bytes, expected: str) -> None:
    assert detect_spec_format(content) == expected


# -- parse_openapi: happy paths --------------------------------------------


def test_parse_petstore_30_yields_expected_ops() -> None:
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "petstore_30.yaml", PETSTORE_30.read_bytes())
        rows = parse_openapi(url, spec_source="spec:petstore_30.yaml")
    ops = _by_op_id(rows)
    expected_ids = {
        "GET:/pets",
        "POST:/pets",
        "GET:/pets/{petId}",
        "DELETE:/pets/{petId}",
        "PUT:/pets/{petId}/photos",
        "HEAD:/pets/{petId}/photos",
    }
    assert set(ops) == expected_ids


def test_parse_petstore_30_safety_heuristic() -> None:
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "petstore_30.yaml", PETSTORE_30.read_bytes())
        rows = parse_openapi(url)
    ops = _by_op_id(rows)
    assert ops["GET:/pets"].safety_level == "safe"
    assert ops["POST:/pets"].safety_level == "caution"
    assert ops["DELETE:/pets/{petId}"].safety_level == "dangerous"
    assert ops["PUT:/pets/{petId}/photos"].safety_level == "caution"
    assert ops["HEAD:/pets/{petId}/photos"].safety_level == "safe"


def test_parse_vim_destructive_actions_raise_tier_and_require_approval() -> None:
    """VIM's POST-shaped destructive methods cannot rely on HTTP verb alone."""
    rows = parse_openapi(
        "file:///vi-json-safety.yaml",
        content="""
openapi: 3.1.0
info: {title: VIM safety fixture, version: '1.0'}
paths:
  /VirtualMachine/{moId}/Destroy_Task:
    post:
      operationId: VirtualMachine.Destroy_Task
      responses: {'200': {description: accepted}}
  /Datastore/{moId}/DeleteDatastoreFile_Task:
    post:
      operationId: DeleteDatastoreFile_Task
      responses: {'200': {description: accepted}}
  /VirtualMachine/{moId}/RemoveSnapshot_Task:
    post:
      operationId: VirtualMachine.RemoveSnapshot_Task
      responses: {'200': {description: accepted}}
  /VirtualMachine/{moId}/Unregister:
    post:
      responses: {'200': {description: accepted}}
  /VirtualMachine/{moId}/Reset_Task:
    post:
      operationId: VirtualMachine.Reset_Task
      responses: {'200': {description: accepted}}
  /VirtualMachine/{moId}/Destroyer_Task:
    post:
      operationId: VirtualMachine.Destroyer_Task
      responses: {'200': {description: accepted}}
""",
    )
    ops = _by_op_id(rows)

    for op_id in (
        "POST:/VirtualMachine/{moId}/Destroy_Task",
        "POST:/Datastore/{moId}/DeleteDatastoreFile_Task",
        "POST:/VirtualMachine/{moId}/RemoveSnapshot_Task",
        "POST:/VirtualMachine/{moId}/Unregister",
    ):
        assert ops[op_id].safety_level == "dangerous"
        assert ops[op_id].requires_approval is True

    assert ops["POST:/VirtualMachine/{moId}/Reset_Task"].safety_level == "caution"
    assert ops["POST:/VirtualMachine/{moId}/Reset_Task"].requires_approval is False
    assert ops["POST:/VirtualMachine/{moId}/Destroyer_Task"].safety_level == "caution"


# -- parse_openapi: YAML 1.1 timestamp typing (#2272) ----------------------


def test_parse_unquoted_yaml_timestamps_stay_strings() -> None:
    """Unquoted date / date-time ``example:`` scalars persist as raw text.

    Stock PyYAML 1.1 implicit resolvers would construct ``datetime`` /
    ``date`` objects the descriptor INSERT cannot JSON-encode (#2272). The
    ingest loader overrides the timestamp constructor so the author's
    exact spelling survives into ``parameter_schema`` / ``response_schema``.
    """
    rows = parse_openapi(
        "file:///timestamp_examples_30.yaml",
        content=TIMESTAMP_EXAMPLES_30.read_text(),
    )
    op = _by_op_id(rows)["GET:/events"]

    params = op.parameter_schema["properties"]
    assert params["since"]["example"] == "2000-01-23T04:56:07.000+00:00"
    assert isinstance(params["since"]["example"], str)
    assert params["on_date"]["example"] == "2024-01-15"
    assert isinstance(params["on_date"]["example"], str)

    assert op.response_schema is not None
    resp = op.response_schema["properties"]
    assert resp["observed_on"]["example"] == "2024-01-15"
    assert resp["observed_at"]["example"] == "2000-01-23T04:56:07.000+00:00"
    # A quoted timestamp keeps round-tripping as a string (no regression).
    assert resp["quoted_at"]["example"] == "2019-07-21T17:32:28Z"

    # The whole proto is now JSON-serializable — the exact property the
    # descriptor INSERT relies on and the bug violated.
    json.dumps(op.parameter_schema)
    json.dumps(op.response_schema)


def test_ingest_timestamp_override_leaves_shared_safe_loader_unmutated() -> None:
    """The ingest loader override must not leak to other ``yaml.safe_load`` sites.

    ``add_constructor`` copies the constructor table onto the ingest
    subclass (PyYAML copy-on-write), so ``yaml.safe_load`` — used by the
    catalog / kubeconfig / topology-import parsers that are out of scope
    for #2272 — must still apply the stock YAML 1.1 timestamp resolver.
    """
    assert isinstance(yaml.safe_load("d: 2024-01-15\n")["d"], datetime.date)


def test_parse_non_serializable_example_raises_invalid_schema() -> None:
    """A proto value stdlib json cannot encode fails at parse time (#2272).

    The proto-build boundary asserts serializability so the effectful
    ingest leg and the parse-only ``dry_run`` leg fail identically,
    instead of the real run crashing at ``session.flush()`` while dry-run
    green-lights the spec.
    """
    with pytest.raises(InvalidSchemaError) as excinfo:
        parse_openapi(
            "file:///nonserializable_example_30.yaml",
            content=NONSERIALIZABLE_EXAMPLE_30.read_text(),
        )
    assert "GET:/blobs" in str(excinfo.value)
    assert "not JSON-serializable" in str(excinfo.value)


def test_parse_petstore_30_path_and_query_param_locations() -> None:
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "petstore_30.yaml", PETSTORE_30.read_bytes())
        rows = parse_openapi(url)
    list_pets = _by_op_id(rows)["GET:/pets"]
    props = list_pets.parameter_schema["properties"]
    assert isinstance(props, dict)
    # Path-level X-Tenant header propagates onto the GET.
    assert props["X-Tenant"]["x-meho-param-loc"] == "header"
    # Operation-level limit query param.
    assert props["limit"]["x-meho-param-loc"] == "query"
    # No body on a list endpoint.
    assert "body" not in props
    # X-Tenant is optional so it must NOT be required; limit is also optional.
    assert (
        "required" not in list_pets.parameter_schema or list_pets.parameter_schema["required"] == []
    )


def test_parse_petstore_30_path_param_is_required() -> None:
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "petstore_30.yaml", PETSTORE_30.read_bytes())
        rows = parse_openapi(url)
    get_pet = _by_op_id(rows)["GET:/pets/{petId}"]
    props = get_pet.parameter_schema["properties"]
    assert props["petId"]["x-meho-param-loc"] == "path"
    assert "petId" in get_pet.parameter_schema["required"]


# -- RFC6570 operator-bearing path-param names (#2003 / #2066) --------------

# A minimal spec whose path parameter declares a leading RFC6570 reserved-
# expansion operator in its ``name`` -- the shape VCF Operations-for-Logs
# uses for ``/events/{+path}``. Built inline (not a fixture file) so the
# operator-bearing name is right next to the assertion that the parser keys
# the property on the *bare* name.
_PLUS_PATH_SPEC = yaml.safe_dump(
    {
        "openapi": "3.0.3",
        "info": {"title": "plus-path", "version": "1.0.0"},
        "paths": {
            "/v1/{+path}": {
                "get": {
                    "operationId": "readPath",
                    "parameters": [
                        {
                            "name": "+path",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string"},
                        }
                    ],
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
).encode()


def test_parse_operator_bearing_path_param_keyed_on_bare_name() -> None:
    """A ``{"name": "+path", "in": "path"}`` param is keyed on the bare ``path``.

    The ingest half of #2003 (#2066): the renderer strips the RFC6570
    operator from the ``{+path}`` template and looks the value up by ``path``,
    so the parser must register the JSON-Schema property under the same bare
    name -- not ``+path`` -- or the op is undispatchable.
    """
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "plus_path.yaml", _PLUS_PATH_SPEC)
        rows = parse_openapi(url)
    op = _by_op_id(rows)["GET:/v1/{+path}"]
    props = op.parameter_schema["properties"]
    assert isinstance(props, dict)
    # Keyed on the bare name -- the operator is gone from the property key.
    assert "path" in props
    assert "+path" not in props
    assert props["path"]["x-meho-param-loc"] == "path"
    # Required under the bare name too.
    assert "path" in op.parameter_schema["required"]
    assert "+path" not in op.parameter_schema["required"]
    # The template keeps the operator verbatim -- the renderer needs it to
    # select reserved expansion so the value's ``/`` stays literal.
    assert op.path == "/v1/{+path}"


def test_parse_path_param_without_operator_unchanged() -> None:
    """A plain ``{"name": "cluster"}`` path param keeps its name verbatim."""
    spec = yaml.safe_dump(
        {
            "openapi": "3.0.3",
            "info": {"title": "plain-path", "version": "1.0.0"},
            "paths": {
                "/v1/{cluster}": {
                    "get": {
                        "operationId": "readCluster",
                        "parameters": [
                            {
                                "name": "cluster",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "string"},
                            }
                        ],
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
    ).encode()
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "plain_path.yaml", spec)
        rows = parse_openapi(url)
    op = _by_op_id(rows)["GET:/v1/{cluster}"]
    props = op.parameter_schema["properties"]
    assert props["cluster"]["x-meho-param-loc"] == "path"
    assert "cluster" in op.parameter_schema["required"]


# -- relative server base fold (#1796) -------------------------------------


def _server_base_spec(server_url: object, op_path: str = "/version") -> bytes:
    """Build a minimal one-op spec whose ``servers`` is ``server_url``.

    ``server_url`` is placed verbatim into ``servers:[{url: ...}]`` so a
    test can pass a relative base, ``"/"``, an absolute URL, or omit
    ``servers`` entirely (pass ``None``).
    """
    spec: dict[str, object] = {
        "openapi": "3.0.3",
        "info": {"title": "server-base", "version": "1.0.0"},
        "paths": {
            op_path: {
                "get": {
                    "operationId": "op",
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    if server_url is not None:
        spec["servers"] = [{"url": server_url}]
    return yaml.safe_dump(spec).encode()


def test_parse_relative_server_base_folded_into_path() -> None:
    """A relative ``servers:[{url:"/api/v2"}]`` is folded onto each op path.

    The vRLI / VCF-Operations-for-Logs case (#1796): without the fold the
    dispatcher builds ``host:port/version`` and 404s; with it the persisted
    ``path`` / ``op_id`` carry ``/api/v2/version``, which the dispatcher
    puts on the wire verbatim against the operator-configured target host.
    """
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "server_base.yaml", _server_base_spec("/api/v2"))
        rows = parse_openapi(url)
    ops = _by_op_id(rows)
    # The folded path is the natural key the dispatcher resolves against:
    # descriptor.path -> request path -> host:port + path on the wire.
    assert "GET:/api/v2/version" in ops
    assert "GET:/version" not in ops
    assert ops["GET:/api/v2/version"].path == "/api/v2/version"


def test_parse_relative_server_base_regression_dispatched_url_contains_base() -> None:
    """AC regression: ``servers:[{url:"/base"}]`` + path ``/x`` -> ``/base/x``.

    Asserts on the descriptor ``path`` -- the exact string the dispatcher
    feeds httpx as the request path, so ``base_url(host:port) + /base/x``
    lands on the real endpoint.
    """
    rows = parse_openapi(
        "file:///x.yaml",
        content=_server_base_spec("/base", op_path="/x").decode(),
    )
    op = _by_op_id(rows)["GET:/base/x"]
    assert op.path == "/base/x"
    assert "/base/x" in op.path


def test_parse_relative_server_base_with_trailing_slash_no_double_slash() -> None:
    """``servers:[{url:"/api/v2/"}]`` + ``/version`` joins as ``/api/v2/version``.

    The OpenAPI spec leaves slash normalisation implementation-defined;
    #1796 requires collapsing the double slash a trailing-slash base would
    otherwise produce.
    """
    rows = parse_openapi(
        "file:///x.yaml",
        content=_server_base_spec("/api/v2/").decode(),
    )
    assert "GET:/api/v2/version" in _by_op_id(rows)


def test_parse_relative_server_base_folds_before_rfc6570_template() -> None:
    """The fold prefixes the base without disturbing a ``{+path}`` suffix.

    ``/api/v2`` + ``/events/{+path}`` -> ``/api/v2/events/{+path}``; the
    RFC6570 operator stays on the template so #2066's renderer still
    selects reserved expansion.
    """
    spec = yaml.safe_dump(
        {
            "openapi": "3.0.3",
            "info": {"title": "base-plus-path", "version": "1.0.0"},
            "servers": [{"url": "/api/v2"}],
            "paths": {
                "/events/{+path}": {
                    "get": {
                        "operationId": "readEvents",
                        "parameters": [
                            {
                                "name": "+path",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "string"},
                            }
                        ],
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
    ).encode()
    rows = parse_openapi("file:///x.yaml", content=spec.decode())
    op = _by_op_id(rows)["GET:/api/v2/events/{+path}"]
    assert op.path == "/api/v2/events/{+path}"
    # The bare-name param keying (#2066) is unaffected by the prefix.
    assert "path" in op.parameter_schema["properties"]


@pytest.mark.parametrize("server_url", [None, "/", ""])
def test_parse_absent_or_root_server_base_no_regression(server_url: object) -> None:
    """No ``servers``, ``"/"``, or empty base ingests exactly as today.

    The bare spec path is kept verbatim -- no fold -- so existing
    single-base-less specs are unchanged.
    """
    rows = parse_openapi(
        "file:///x.yaml",
        content=_server_base_spec(server_url).decode(),
    )
    assert "GET:/version" in _by_op_id(rows)


def test_parse_absolute_server_base_not_folded_out_of_scope() -> None:
    """An absolute ``servers[].url`` host is out of scope -- path is untouched.

    meho dispatches against the operator-configured target host, not a
    spec-declared one (SSRF / topology boundary, #1796 out-of-scope).
    Folding only the path component of an absolute base would silently
    diverge the op key from the operator's target, so absolute bases are
    left entirely alone -- the bare spec path is kept.
    """
    rows = parse_openapi(
        "file:///x.yaml",
        content=_server_base_spec("https://other-host.example/api/v2").decode(),
    )
    assert "GET:/version" in _by_op_id(rows)
    assert "GET:/api/v2/version" not in _by_op_id(rows)


@pytest.mark.parametrize(
    ("server_url", "expected"),
    [
        ("/api/v2", "/api/v2"),
        ("/api/v2/", "/api/v2"),
        ("api/v2", "/api/v2"),  # missing leading slash -> normalised
        ("/", ""),
        ("", ""),
        ("https://h/api", ""),  # absolute -> no fold
        ("//host/api", ""),  # protocol-relative authority -> no fold
    ],
)
def test_server_base_path_normalisation(server_url: str, expected: str) -> None:
    """``_server_base_path`` normalises the relative base and rejects absolutes."""
    assert _server_base_path([{"url": server_url}]) == expected


@pytest.mark.parametrize("servers", [None, [], [{}], [{"url": 123}], "not-a-list"])
def test_server_base_path_malformed_yields_empty(servers: object) -> None:
    """Absent / empty / malformed ``servers`` yields no base (no-op fold)."""
    assert _server_base_path(servers) == ""


def test_parse_bare_and_operator_path_param_collision_raises() -> None:
    """A spec declaring both ``path`` and ``+path`` path params fails loudly.

    Both collapse onto the bare property key ``path``; silently keeping one
    would drop a parameter the renderer still needs, so ingest of that op
    raises :class:`InvalidSchemaError` rather than half-building it.
    """
    spec = yaml.safe_dump(
        {
            "openapi": "3.0.3",
            "info": {"title": "collision", "version": "1.0.0"},
            "paths": {
                "/v1/{path}/{+path}": {
                    "get": {
                        "operationId": "collide",
                        "parameters": [
                            {
                                "name": "path",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "string"},
                            },
                            {
                                "name": "+path",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "string"},
                            },
                        ],
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
    ).encode()
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "collision.yaml", spec)
        with pytest.raises(InvalidSchemaError, match="normalises to property key 'path'"):
            parse_openapi(url)


def _same_name_path_query_spec(*, path_first: bool) -> bytes:
    """A legal OpenAPI op declaring ``id`` in BOTH path and query.

    OpenAPI permits the same parameter ``name`` in different ``in`` locations.
    The two are emitted in *path_first* or query-first order to prove the
    flatten result is order-independent.
    """
    path_param = {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}
    query_param = {"name": "id", "in": "query", "required": False, "schema": {"type": "string"}}
    params = [path_param, query_param] if path_first else [query_param, path_param]
    return yaml.safe_dump(
        {
            "openapi": "3.0.3",
            "info": {"title": "same-name-diff-loc", "version": "1.0.0"},
            "paths": {
                "/v1/items/{id}": {
                    "get": {
                        "operationId": "getItem",
                        "parameters": params,
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
    ).encode()


@pytest.mark.parametrize("path_first", [True, False])
def test_parse_same_name_path_and_query_param_ingests_path_wins(path_first: bool) -> None:
    """``id`` in path AND query is legal: it ingests, and the path location wins.

    Regression for the over-broad collision guard (#2066 review B1): the guard
    must fire only on path-vs-path bare-name collisions, never on the legal
    same-name-across-different-``in`` shape. The flattened single property keeps
    ``x-meho-param-loc: path`` regardless of declaration order so the path
    template var ``{id}`` stays substitutable (the op stays dispatchable); a
    query twin can't shadow it into an undispatchable op.
    """
    spec = _same_name_path_query_spec(path_first=path_first)
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "same_name.yaml", spec)
        rows = parse_openapi(url)  # must NOT raise
    op = _by_op_id(rows)["GET:/v1/items/{id}"]
    props = op.parameter_schema["properties"]
    assert "id" in props
    # Path location wins (order-independent) so the path var is satisfiable.
    assert props["id"]["x-meho-param-loc"] == "path"
    # Path params are implicitly required.
    assert "id" in op.parameter_schema["required"]


def test_parse_petstore_30_request_body_inlined_with_param_loc() -> None:
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "petstore_30.yaml", PETSTORE_30.read_bytes())
        rows = parse_openapi(url)
    post = _by_op_id(rows)["POST:/pets"]
    props = post.parameter_schema["properties"]
    body = props["body"]
    assert body["x-meho-param-loc"] == "body"
    # $ref to #/components/schemas/Pet got inlined one level deep.
    assert body["type"] == "object"
    assert set(body["properties"].keys()) == {"id", "name", "tag"}
    # Nested $ref to Tag is preserved verbatim...
    assert body["properties"]["tag"] == {"$ref": "#/components/schemas/Tag"}
    # ...and its target is bundled into the stored document (#3095) so
    # the dispatcher's registry-free validator can resolve the pointer.
    assert "Tag" in post.parameter_schema["components"]["schemas"]
    # Body required because requestBody.required == true.
    assert "body" in post.parameter_schema["required"]


def test_parse_petstore_30_optional_body_not_required() -> None:
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "petstore_30.yaml", PETSTORE_30.read_bytes())
        rows = parse_openapi(url)
    put = _by_op_id(rows)["PUT:/pets/{petId}/photos"]
    assert put.parameter_schema["properties"]["body"]["x-meho-param-loc"] == "body"
    # requestBody.required omitted → not required.
    assert "body" not in put.parameter_schema.get("required", [])


def test_parse_petstore_30_response_schema_extracted() -> None:
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "petstore_30.yaml", PETSTORE_30.read_bytes())
        rows = parse_openapi(url)
    list_pets = _by_op_id(rows)["GET:/pets"]
    # PetPage was inlined; nested $ref to Pet preserved.
    assert list_pets.response_schema is not None
    assert list_pets.response_schema["type"] == "object"
    items_schema = list_pets.response_schema["properties"]["items"]
    assert items_schema["items"] == {"$ref": "#/components/schemas/Pet"}


def test_parse_petstore_30_204_response_yields_none() -> None:
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "petstore_30.yaml", PETSTORE_30.read_bytes())
        rows = parse_openapi(url)
    delete = _by_op_id(rows)["DELETE:/pets/{petId}"]
    assert delete.response_schema is None


def test_parse_petstore_30_tags_include_spec_source() -> None:
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "petstore_30.yaml", PETSTORE_30.read_bytes())
        rows = parse_openapi(url, spec_source="spec:petstore_30.yaml")
    list_pets = _by_op_id(rows)["GET:/pets"]
    assert "pets" in list_pets.tags
    assert "spec:petstore_30.yaml" in list_pets.tags


def test_parse_petstore_30_without_spec_source_omits_tag() -> None:
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "petstore_30.yaml", PETSTORE_30.read_bytes())
        rows = parse_openapi(url)
    list_pets = _by_op_id(rows)["GET:/pets"]
    assert list_pets.tags == ["pets"]
    # No accidental injection of an empty string or None.
    assert "" not in list_pets.tags


def test_parse_petstore_31_yaml_wildcard_2xx_response() -> None:
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "petstore_31.yaml", PETSTORE_31_YAML.read_bytes())
        rows = parse_openapi(url)
    ops = _by_op_id(rows)
    list_vets = ops["GET:/vets"]
    assert list_vets.response_schema is not None
    # Wildcard 2XX response picked up.
    assert list_vets.response_schema["type"] == "array"


def test_parse_petstore_31_json_route() -> None:
    with respx.mock(assert_all_called=False) as router:
        url = _mock_json_spec(router, "petstore_31.json", PETSTORE_31_JSON.read_bytes())
        rows = parse_openapi(url)
    assert {r.op_id for r in rows} == {"GET:/zoos"}
    assert rows[0].response_schema == {"type": "array", "items": {"type": "string"}}


# -- hand-authored minimal spec (#1533 / ci-07 on-ramp) --------------------


def test_parse_handauthored_minimal_spec_via_https() -> None:
    """A hand-authored minimal OpenAPI 3.x ingests via an ``https://`` URL.

    #1533 / ci-07: for a product whose vendor publishes no OpenAPI doc
    at all (VCF Fleet / vRSLCM, Hetzner Robot), the supported on-ramp is
    to author a minimal OpenAPI 3.x covering just the needed ops and
    serve it over https to ``meho connector ingest``. A hand-authored
    spec is identical to a downloaded one once it reaches the parser;
    this test is the worked example proving the end-to-end parse,
    matching the workflow documented in
    ``docs/cross-repo/connector-ingestion.md`` §"Product publishes no
    OpenAPI spec".

    The G0.16-T8 (#95) SSRF guard makes the backend https-only, so the
    hand-authored spec reaches the parser over the same vetted transport
    a downloaded one does.
    """
    content = HANDAUTHORED_MINIMAL_30.read_bytes()
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "handauthored_minimal.yaml", content)
        rows = parse_openapi(url, spec_source="spec:hetzner-robot.yaml")
    ops = _by_op_id(rows)

    assert set(ops) == {"GET:/server", "POST:/reset/{server_ip}"}

    list_servers = ops["GET:/server"]
    assert list_servers.summary == "List dedicated servers"
    assert list_servers.safety_level == "safe"
    # The hand-authored source tag threads through unchanged so an
    # operator can audit which spec a row came from in review.
    assert "spec:hetzner-robot.yaml" in list_servers.tags

    reset = ops["POST:/reset/{server_ip}"]
    # POST is a write → "caution" under the same heuristic a downloaded
    # spec gets; the path param is required.
    assert reset.safety_level == "caution"
    assert reset.parameter_schema["properties"]["server_ip"]["x-meho-param-loc"] == "path"
    assert "server_ip" in reset.parameter_schema["required"]


# -- spec_source merging ---------------------------------------------------


def test_spec_source_threads_distinctly_across_two_specs() -> None:
    """vCenter ingests vcenter.yaml + vi-json.yaml under one connector;
    rows from each spec must carry distinguishable ``spec:<source>`` tags."""
    with respx.mock(assert_all_called=False) as router:
        url_a = _mock_yaml_spec(router, "vcenter.yaml", PETSTORE_30.read_bytes())
        url_b = _mock_yaml_spec(router, "vi-json.yaml", PETSTORE_31_YAML.read_bytes())
        rows_a = parse_openapi(url_a, spec_source="spec:vcenter.yaml")
        rows_b = parse_openapi(url_b, spec_source="spec:vi-json.yaml")
    all_tags_a = {tag for row in rows_a for tag in row.tags}
    all_tags_b = {tag for row in rows_b for tag in row.tags}
    assert "spec:vcenter.yaml" in all_tags_a
    assert "spec:vi-json.yaml" in all_tags_b
    assert "spec:vcenter.yaml" not in all_tags_b


# -- failure modes ---------------------------------------------------------


def test_unsupported_swagger_2_raises() -> None:
    content = b"swagger: '2.0'\ninfo: {title: x, version: '1'}\npaths: {}\n"
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "swagger.yaml", content)
        with pytest.raises(UnsupportedSpecError, match=r"Swagger 2\.0") as excinfo:
            parse_openapi(url)
    # The rejection must be *actionable* -- it names the conversion path
    # so a 2.0-only surface such as Harbor 2.x can be onboarded without an
    # opaque dead end (#1532). The CLI path comes first (#5028): the CLI
    # converts a file:// spec locally. No hosted converter is named.
    message = str(excinfo.value)
    assert "meho connector ingest" in message
    assert "file://" in message
    assert message.index("meho connector ingest") < message.index("swagger2openapi")
    assert "converter.swagger.io" not in message
    assert "'2.0'" in message


def test_unsupported_openapi_4_raises() -> None:
    content = b"openapi: '4.0.0'\ninfo: {title: x, version: '1'}\npaths: {}\n"
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "v4.yaml", content)
        with pytest.raises(UnsupportedSpecError, match=r"4\.0\.0"):
            parse_openapi(url)


def test_invalid_spec_missing_paths_raises() -> None:
    """A 3.1 doc that is metaschema-valid but path-less is still refused.

    OpenAPI 3.1 permits a document that declares ``webhooks`` (or
    ``components``) with no ``paths`` — such a doc passes the structural
    metaschema gate (#2292) — but meho only ingests path operations, so
    the bespoke ``no 'paths' key`` check behind the gate still rejects it.
    This pins the layering: the metaschema gate does not shadow meho's
    narrower path-required contract for the specs the metaschema allows.
    """
    content = (
        b"openapi: '3.1.0'\ninfo: {title: x, version: '1'}\n"
        b"webhooks:\n  newPet:\n    post:\n      responses:\n"
        b"        '200':\n          description: ok\n"
    )
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "broken.yaml", content)
        with pytest.raises(InvalidSpecError, match="no 'paths' key"):
            parse_openapi(url)


def test_invalid_spec_non_mapping_root_raises() -> None:
    content = b"- not\n- a\n- mapping\n"
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "list.yaml", content)
        with pytest.raises(InvalidSpecError, match="must parse to a mapping"):
            parse_openapi(url)


def test_metaschema_invalid_spec_refused_naming_pointer() -> None:
    """A 3.x doc that violates the OpenAPI metaschema is refused (#2292).

    The fixture is well-formed everywhere except its operation's
    ``responses``, which is a list where the metaschema requires a
    Responses Object. The version gate and the ``paths``-is-a-mapping
    check both pass, so the *only* reason to refuse it is the structural
    metaschema gate. The rejection is actionable: it names the failing
    JSON path and points at the error-shape convention doc.
    """
    content = METASCHEMA_INVALID_RESPONSES_30.read_text()
    with pytest.raises(InvalidSpecError, match="metaschema") as excinfo:
        parse_openapi("docs:widgets/spec.yaml", content=content)
    message = str(excinfo.value)
    # Names the failing pointer (the operation's responses slot) ...
    assert "$.paths['/widgets'].get.responses" in message
    # ... and carries the house remediation anchor.
    assert "docs/codebase/error-message-shape.md" in message


def test_metaschema_invalid_spec_dry_run_and_effectful_refuse_identically() -> None:
    """The gate lives at parse, so ``dry_run`` and the real run refuse alike.

    ``dry_run`` differs from the effectful ingest only in whether the
    parsed rows are persisted; both legs call :func:`parse_openapi`. A
    spec_source tag is threaded on the effectful leg and absent on a bare
    probe, so exercise both call shapes and assert the same structured
    refusal — there is no leg on which a metaschema-invalid spec slips
    through to a partial catalog write.
    """
    content = METASCHEMA_INVALID_RESPONSES_30.read_text()
    with pytest.raises(InvalidSpecError, match="metaschema") as effectful:
        parse_openapi("docs:widgets/spec.yaml", spec_source="spec:widgets.yaml", content=content)
    with pytest.raises(InvalidSpecError, match="metaschema") as dry_run:
        parse_openapi("docs:widgets/spec.yaml", content=content)
    assert str(effectful.value) == str(dry_run.value)


def test_metaschema_valid_path_without_operations_still_tolerated() -> None:
    """The gate does not disturb the parser's tolerant-skip of empty paths.

    A path item carrying only a ``description`` (no verbs) is legal per
    the metaschema, so the gate lets it through; the parser then yields no
    operation for it (existing skip behavior). Guards the boundary that
    the structural gate refuses *metaschema* violations only, not
    otherwise-valid specs whose sub-documents the parser deliberately
    skips.
    """
    content = yaml.safe_dump(
        {
            "openapi": "3.0.3",
            "info": {"title": "sparse", "version": "1.0.0"},
            "paths": {
                "/described-but-empty": {"description": "no operations here"},
                "/real": {
                    "get": {
                        "operationId": "getReal",
                        "responses": {"200": {"description": "ok"}},
                    }
                },
            },
        }
    )
    rows = parse_openapi("docs:sparse/spec.yaml", content=content)
    assert [r.op_id for r in rows] == ["GET:/real"]


def test_non_https_scheme_raises_invalid_spec() -> None:
    """Any non-https scheme (http, file://, bare path) raises InvalidSpecError.

    This is the top-level smoke test for the G0.16-T8 (#95) SSRF guard:
    even a scheme that looks harmless (``http``) is rejected because the
    guard cannot protect the transport and ``http`` is indistinguishable
    from a redirect-bypass target after a single 30x hop.
    """
    with pytest.raises(InvalidSpecError, match="https"):
        parse_openapi("http://example.test/spec.yaml")


def test_spec_response_over_size_cap_streams_and_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 2xx body larger than ``_MAX_SPEC_BYTES`` raises ``InvalidSpecError``
    naming the size limit.

    Regression guard for the M1 streaming fix: the cap is enforced while the
    body streams in (``client.stream`` + ``iter_bytes``), so an oversized
    response aborts the read instead of being fully buffered into pod memory
    first.
    """
    monkeypatch.setattr("meho_backplane.operations.ingest.openapi._MAX_SPEC_BYTES", 1024)
    oversized = b"x" * 4096
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "oversized.yaml", oversized)
        with pytest.raises(InvalidSpecError, match="size limit"):
            parse_openapi(url)


def test_redirect_chain_over_cap_raises_invalid_spec() -> None:
    """A redirect chain longer than ``_MAX_REDIRECTS`` raises
    ``InvalidSpecError`` naming the redirect cap.

    Each hop's destination is re-validated by the SSRF guard (the autouse
    ``getaddrinfo`` patch keeps the test hosts public); the loop exhausts its
    hop budget before any 2xx body is served.
    """
    with respx.mock(assert_all_called=False) as router:
        for i in range(_MAX_REDIRECTS + 1):
            router.get(f"{_FIXTURE_HOST}/r{i}").mock(
                return_value=httpx.Response(302, headers={"location": f"{_FIXTURE_HOST}/r{i + 1}"})
            )
        with pytest.raises(InvalidSpecError, match="followed more than"):
            parse_openapi(f"{_FIXTURE_HOST}/r0")


def test_uploaded_content_skips_fetch_and_scheme_guard() -> None:
    """When the CLI uploads inline spec content for a docs:/file:// source,
    ``parse_openapi`` uses it verbatim -- no fetch, no scheme guard -- so a
    ``docs:`` / ``file://`` uri label parses without the https-only guard
    firing (#102: this is what keeps the local-spec on-ramp working under
    the #95 guard).
    """
    spec_text = HANDAUTHORED_MINIMAL_30.read_text()
    rows = parse_openapi("docs:hetzner-robot/spec.yaml", content=spec_text)
    assert rows, "uploaded content should parse to operations"
    assert read_spec_info_version("file:///irrelevant.yaml", content=spec_text) == "1.0"


def test_uploaded_content_over_size_cap_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Uploaded content larger than ``_MAX_SPEC_BYTES`` raises
    ``InvalidSpecError`` naming the size limit -- the cap applies to the
    content channel exactly as it does to a fetched body.
    """
    monkeypatch.setattr("meho_backplane.operations.ingest.openapi._MAX_SPEC_BYTES", 16)
    with pytest.raises(InvalidSpecError, match="size limit"):
        parse_openapi("file:///x.yaml", content="x" * 64)


def test_relative_redirect_location_resolved_and_followed() -> None:
    """A 30x with a relative ``Location`` is resolved against the current URL
    (``urljoin``) so the https-only guard does not wrongly reject a valid
    relative redirect (M1).
    """
    spec = (
        b"openapi: 3.0.3\n"
        b"info: {title: t, version: '1'}\n"
        b"paths:\n  /x:\n    get:\n      responses:\n"
        b"        '200':\n          description: ok\n"
    )
    with respx.mock(assert_all_called=False) as router:
        router.get(f"{_FIXTURE_HOST}/redir.yaml").mock(
            return_value=httpx.Response(302, headers={"location": "/real.yaml"})
        )
        router.get(f"{_FIXTURE_HOST}/real.yaml").mock(
            return_value=httpx.Response(
                200, content=spec, headers={"content-type": "application/yaml"}
            )
        )
        rows = parse_openapi(f"{_FIXTURE_HOST}/redir.yaml")
    assert rows, "relative redirect should be resolved and followed"


def test_malformed_yaml_bubbles_up() -> None:
    content = b"openapi: '3.0.3'\npaths:\n  /x:\n   get:\n   summary: oops\n  : bad\n"
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "bad.yaml", content)
        with pytest.raises(yaml.YAMLError):
            parse_openapi(url)


def test_docs_scheme_rejected_unsupported_naming_scheme() -> None:
    """A bare ``docs:`` URI is a CLI-side shorthand the backend never
    resolves; it must reject with :exc:`UnsupportedSpecError` that names
    the scheme + the ``$CLAUDE_RDC_DOCS`` remedy, not fall through to a
    generic ``InvalidSpecError`` that reads like a missing file (#1535).

    The typed class matters beyond the message: the MCP ingest envelope
    (#1534) maps every ``SpecError`` sibling onto ``-32602`` with
    structured detail, so reusing ``UnsupportedSpecError`` here makes the
    docs-scheme rejection a clean agent-facing error instead of a bare
    ``-32603``.
    """
    with pytest.raises(UnsupportedSpecError, match=r"docs:") as excinfo:
        parse_openapi("docs:vcenter-9.0/vcenter.yaml")
    # The remedy must name the env var the CLI resolves against.
    assert "CLAUDE_RDC_DOCS" in str(excinfo.value)
    # Regression guard: it must NOT be the opaque file-read error.
    assert "could not read spec" not in str(excinfo.value)


def test_malformed_json_bubbles_up() -> None:
    content = b'{"openapi": "3.0.3", broken'
    with respx.mock(assert_all_called=False) as router:
        url = _mock_json_spec(router, "bad.json", content)
        with pytest.raises(json.JSONDecodeError):
            parse_openapi(url)


def test_external_ref_raises() -> None:
    content = b"""openapi: '3.0.3'
info: {title: x, version: '1'}
paths:
  /x:
    get:
      parameters:
        - $ref: 'other.yaml#/components/schemas/X'
      responses:
        "200":
          description: ok
"""
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "ext.yaml", content)
        with pytest.raises(UnsupportedSpecError, match="cross-document"):
            parse_openapi(url)


def test_component_parameter_ref_resolves() -> None:
    """``$ref: '#/components/parameters/<name>'`` resolves to the shared parameter.

    The pre-T11 contract rejected this with ``UnsupportedSpecError`` —
    every vi-json.yaml operation uses this shape so the rejection
    blocked the entire ~2,195-op spec. The new contract inlines the
    referenced parameter the same way it inlines schema refs.
    """
    content = b"""openapi: '3.0.3'
info: {title: x, version: '1'}
paths:
  /x:
    get:
      parameters:
        - $ref: '#/components/parameters/Shared'
      responses:
        "200":
          description: ok
components:
  parameters:
    Shared:
      name: shared
      in: query
      required: true
      schema:
        type: string
"""
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "param_ref.yaml", content)
        rows = parse_openapi(url)
    assert len(rows) == 1
    properties = rows[0].parameter_schema["properties"]
    assert isinstance(properties, dict)
    assert "shared" in properties
    assert properties["shared"]["x-meho-param-loc"] == "query"
    assert properties["shared"]["type"] == "string"
    assert rows[0].parameter_schema["required"] == ["shared"]


def test_component_parameter_ref_missing_name_raises() -> None:
    """A ref to an unknown parameter component raises ``InvalidSchemaError``.

    Mirrors the existing schema-bucket missing-component behaviour;
    the symmetry keeps the parser failure mode predictable across
    both component kinds.
    """
    content = b"""openapi: '3.0.3'
info: {title: x, version: '1'}
paths:
  /x:
    get:
      parameters:
        - $ref: '#/components/parameters/Missing'
      responses:
        "200":
          description: ok
components:
  parameters:
    Other:
      name: other
      in: query
      schema:
        type: string
"""
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "param_ref_dangling.yaml", content)
        with pytest.raises(InvalidSchemaError, match="missing component"):
            parse_openapi(url)


def test_component_parameter_ref_drilldown_raises() -> None:
    """A ref into a parameter component's subpath raises ``InvalidSchemaError``.

    Symmetric with the schema-bucket drill-down rejection. The
    OpenAPI spec only declares fragment refs to *named* components.
    """
    content = b"""openapi: '3.0.3'
info: {title: x, version: '1'}
paths:
  /x:
    get:
      parameters:
        - $ref: '#/components/parameters/Shared/schema'
      responses:
        "200":
          description: ok
components:
  parameters:
    Shared:
      name: shared
      in: query
      schema:
        type: string
"""
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "param_ref_drilldown.yaml", content)
        with pytest.raises(InvalidSchemaError, match="drill-down"):
            parse_openapi(url)


def test_unsupported_component_bucket_ref_raises() -> None:
    """Refs to component buckets the parser doesn't inline stay rejected.

    Headers refs are the canonical example: OpenAPI 3.x defines them
    as a component bucket, but the parser pipeline doesn't traverse
    ``responses.<code>.headers.<Name>`` slots (the slot's payload is
    metadata about the response envelope, not the operation's
    schema). A spec that puts a headers ref in a position the parser
    *does* traverse — e.g. inside the response slot itself, which is
    a malformed shape per OpenAPI 3.0 §4.7.16 (the response slot
    accepts only Response Object or a ref to one) — surfaces the
    residual ``UnsupportedSpecError`` envelope. The envelope shape is
    asserted here so future bucket gaps stay diagnosable.
    """
    content = b"""openapi: '3.0.3'
info: {title: x, version: '1'}
paths:
  /x:
    get:
      responses:
        "200":
          $ref: '#/components/headers/X-Rate-Limit'
components:
  headers:
    X-Rate-Limit:
      schema:
        type: integer
"""
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "headers_ref.yaml", content)
        with pytest.raises(UnsupportedSpecError, match="unsupported component bucket"):
            parse_openapi(url)


def test_resolve_shallow_ref_parameter_ref_opt_in() -> None:
    """Direct-call contract: parameter refs require ``component_parameters`` to opt in.

    ``parse_openapi`` always passes the dict (even when empty), so the
    full pipeline never trips this branch. The function is exported
    so T2 / future multi-spec merge can call it directly; this test
    locks the opt-in semantics for those callers.
    """
    from meho_backplane.operations.ingest.refs import resolve_shallow_ref

    ref = {"$ref": "#/components/parameters/X"}
    parameters = {"X": {"name": "x", "in": "query", "schema": {"type": "string"}}}

    # Opt-in: resolves cleanly.
    resolved = resolve_shallow_ref(ref, {}, parameters)
    assert resolved == parameters["X"]

    # Opt-out (None): legacy behaviour, rejected.
    with pytest.raises(UnsupportedSpecError, match="component_parameters"):
        resolve_shallow_ref(ref, {}, None)


def test_parse_parameter_refs_30_fixture() -> None:
    """End-to-end: a vi-json-shaped fixture parses cleanly.

    Locks the cross-op resolution path: one shared ``moId`` parameter
    is referenced by three operations and reassembled identically each
    time, including ``x-meho-param-loc="path"`` and required-by-default
    path-parameter semantics.
    """
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "parameter_refs_30.yaml", PARAMETER_REFS_30.read_bytes())
        rows = parse_openapi(url)
    op_ids = {row.op_id for row in rows}
    assert op_ids == {
        "POST:/vm/{moId}/PowerOn_Task",
        "POST:/vm/{moId}/PowerOff_Task",
        "POST:/host/{moId}/EnterMaintenanceMode_Task",
    }
    for row in rows:
        properties = row.parameter_schema["properties"]
        assert isinstance(properties, dict)
        assert "moId" in properties, f"{row.op_id}: missing moId after ref resolution"
        assert properties["moId"]["x-meho-param-loc"] == "path"
        assert properties["moId"]["type"] == "string"
        assert "moId" in row.parameter_schema["required"]
    # The host op carries an inlined ``timeout`` query param alongside
    # the resolved ``moId`` — the ref doesn't clobber the inlined param.
    host_op = next(r for r in rows if r.op_id == "POST:/host/{moId}/EnterMaintenanceMode_Task")
    properties = host_op.parameter_schema["properties"]
    assert isinstance(properties, dict)
    assert "timeout" in properties
    assert properties["timeout"]["x-meho-param-loc"] == "query"


def test_resolve_shallow_ref_response_ref_opt_in() -> None:
    """Direct-call contract: response refs require ``component_responses`` to opt in.

    Mirrors :func:`test_resolve_shallow_ref_parameter_ref_opt_in` for
    the response bucket. ``parse_openapi`` always threads the dict
    (even when empty), so the full pipeline never trips the opt-out
    branch — but the function is exported and the contract must be
    explicit for direct callers.
    """
    from meho_backplane.operations.ingest.refs import resolve_shallow_ref

    ref = {"$ref": "#/components/responses/Accepted"}
    responses = {
        "Accepted": {
            "description": "Accepted",
            "content": {"application/json": {"schema": {"type": "object"}}},
        }
    }

    resolved = resolve_shallow_ref(ref, {}, component_responses=responses)
    assert resolved == responses["Accepted"]

    with pytest.raises(UnsupportedSpecError, match="component_responses"):
        resolve_shallow_ref(ref, {})


def test_resolve_shallow_ref_request_body_ref_opt_in() -> None:
    """Direct-call contract: requestBody refs require ``component_request_bodies``."""
    from meho_backplane.operations.ingest.refs import resolve_shallow_ref

    ref = {"$ref": "#/components/requestBodies/CreateBody"}
    request_bodies = {
        "CreateBody": {
            "required": True,
            "content": {"application/json": {"schema": {"type": "object"}}},
        }
    }

    resolved = resolve_shallow_ref(ref, {}, component_request_bodies=request_bodies)
    assert resolved == request_bodies["CreateBody"]

    with pytest.raises(UnsupportedSpecError, match="component_request_bodies"):
        resolve_shallow_ref(ref, {})


def test_parse_response_refs_30_fixture() -> None:
    """End-to-end: GitHub-shaped response refs splice through cleanly.

    Models the GitHub REST spec's shape: shared response envelopes
    under ``components.responses`` referenced from operations via
    ``$ref: '#/components/responses/<name>'``. The success response's
    schema must end up extracted on each row — the splice happens
    transparently, the rest of the parser sees the resolved
    Response Object.
    """
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "response_refs_30.yaml", RESPONSE_REFS_30.read_bytes())
        rows = parse_openapi(url)
    by_op = _by_op_id(rows)
    assert set(by_op) == {"GET:/widgets", "GET:/widgets/{id}"}

    # List op: response ref resolves to an array of Widget; the
    # inner ``items`` $ref stays unresolved (shallow) — the
    # dispatcher walks nested refs lazily.
    list_op = by_op["GET:/widgets"]
    list_schema = list_op.response_schema
    assert isinstance(list_schema, dict)
    assert list_schema["type"] == "array"
    assert list_schema["items"] == {"$ref": "#/components/schemas/Widget"}

    # Single op: response ref resolves through to the Widget schema
    # via two-hop ($ref → content schema $ref). The parser inlines one
    # ref level per slot; the resolved response's
    # content.<media>.schema field itself carries a ref, which the
    # media-type extractor's existing schema-ref resolution handles.
    one_op = by_op["GET:/widgets/{id}"]
    one_schema = one_op.response_schema
    assert isinstance(one_schema, dict)
    assert one_schema["type"] == "object"
    assert "id" in one_schema["properties"]
    assert "name" in one_schema["properties"]


def test_parse_request_body_refs_30_fixture() -> None:
    """End-to-end: requestBody refs splice through cleanly.

    First-class component bucket per OpenAPI 3.x §4.7.10. Resolved
    request body's ``content.<media>.schema`` becomes the operation's
    ``body`` property with ``x-meho-param-loc='body'`` and
    ``required=True`` because the resolved Request Body Object's
    ``required`` field is ``True``.
    """
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(
            router, "request_body_refs_30.yaml", REQUEST_BODY_REFS_30.read_bytes()
        )
        rows = parse_openapi(url)
    by_op = _by_op_id(rows)
    assert set(by_op) == {"POST:/widgets", "PUT:/widgets/{id}"}

    for op_id in ("POST:/widgets", "PUT:/widgets/{id}"):
        op = by_op[op_id]
        properties = op.parameter_schema["properties"]
        assert isinstance(properties, dict), f"{op_id}: properties must be dict"
        assert "body" in properties, f"{op_id}: body missing after requestBody ref resolution"
        body = properties["body"]
        assert body["x-meho-param-loc"] == "body"
        # Resolved body schema is the WidgetCreate envelope (name only).
        assert body["type"] == "object"
        assert "name" in body["properties"]
        required = op.parameter_schema["required"]
        assert "body" in required, f"{op_id}: body must be required (requestBody.required=True)"


def test_parse_github_shaped_response_ref_with_inline_schema() -> None:
    """Tightest reproduction of the GitHub spec's `responses/accepted` shape.

    GitHub's spec defines ``components.responses.accepted`` with a
    bare ``schema: {type: object}`` inside ``content.application/json``
    — no nested ``$ref``. Locks the simplest case so future
    refactors don't lose it.
    """
    content = b"""openapi: '3.0.3'
info: {title: x, version: '1'}
paths:
  /op:
    post:
      summary: trigger an async op
      responses:
        "202":
          $ref: '#/components/responses/accepted'
components:
  responses:
    accepted:
      description: Accepted
      content:
        application/json:
          schema:
            type: object
"""
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "gh_accepted.yaml", content)
        rows = parse_openapi(url)
    assert len(rows) == 1
    assert rows[0].response_schema == {"type": "object"}


def test_missing_response_ref_raises() -> None:
    """A ref to an unknown response component raises ``InvalidSchemaError``."""
    content = b"""openapi: '3.0.3'
info: {title: x, version: '1'}
paths:
  /x:
    get:
      responses:
        "200":
          $ref: '#/components/responses/Missing'
components:
  responses:
    Present:
      description: Present
      content:
        application/json:
          schema:
            type: string
"""
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "dangling_response.yaml", content)
        with pytest.raises(InvalidSchemaError, match="missing component"):
            parse_openapi(url)


def test_missing_request_body_ref_raises() -> None:
    """A ref to an unknown requestBody component raises ``InvalidSchemaError``."""
    content = b"""openapi: '3.0.3'
info: {title: x, version: '1'}
paths:
  /x:
    post:
      requestBody:
        $ref: '#/components/requestBodies/Missing'
      responses:
        "201":
          description: ok
components:
  requestBodies:
    Present:
      content:
        application/json:
          schema:
            type: string
"""
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "dangling_requestbody.yaml", content)
        with pytest.raises(InvalidSchemaError, match="missing component"):
            parse_openapi(url)


def test_missing_schema_ref_raises() -> None:
    content = b"""openapi: '3.0.3'
info: {title: x, version: '1'}
paths:
  /x:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/Missing'
      responses:
        "200":
          description: ok
"""
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "dangling.yaml", content)
        with pytest.raises(InvalidSchemaError, match="missing component"):
            parse_openapi(url)


def test_non_list_tags_raises() -> None:
    """A spec with ``tags: "admin"`` is refused by the structural gate.

    ``tags`` must be an array per the OpenAPI metaschema, so the #2292
    structural gate now catches this scalar-tags mistake at parse with a
    pointer to ``$.paths['/x'].get.tags`` — earlier than, and superseding,
    the parser's own defensive ``tags must be a list`` check (which stays
    as belt-and-suspenders for any input that reaches ``_build_proto``).
    """
    content = b"""openapi: '3.0.3'
info: {title: x, version: '1'}
paths:
  /x:
    get:
      tags: admin
      responses:
        "200":
          description: ok
"""
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "bad_tags.yaml", content)
        with pytest.raises(InvalidSpecError, match="metaschema") as excinfo:
            parse_openapi(url)
        assert "$.paths['/x'].get.tags" in str(excinfo.value)


def test_openapi_31_boolean_parameter_schema() -> None:
    """OpenAPI 3.1 allows ``schema: true`` / ``schema: false`` on parameters."""
    content = b"""openapi: '3.1.0'
info: {title: x, version: '1'}
paths:
  /any:
    get:
      parameters:
        - {name: anything, in: query, schema: true}
        - {name: nothing, in: query, schema: false}
      responses:
        "200":
          description: ok
"""
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "bool_param.yaml", content)
        rows = parse_openapi(url)
    props = rows[0].parameter_schema["properties"]
    assert isinstance(props, dict)
    # true → {} (matches anything)
    assert props["anything"] == {"x-meho-param-loc": "query"}
    # false → {"not": {}} (matches nothing) + the loc keyword
    assert props["nothing"] == {"not": {}, "x-meho-param-loc": "query"}


def test_openapi_31_boolean_body_and_response_schema() -> None:
    """Boolean body / response schemas survive the parser pipeline."""
    content = b"""openapi: '3.1.0'
info: {title: x, version: '1'}
paths:
  /any:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: true
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema: false
"""
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "bool_body.yaml", content)
        rows = parse_openapi(url)
    body = rows[0].parameter_schema["properties"]["body"]
    assert body == {"x-meho-param-loc": "body"}  # true → {} merged with loc keyword
    assert rows[0].response_schema == {"not": {}}  # false → {"not": {}}


def test_drilldown_schema_ref_raises() -> None:
    content = b"""openapi: '3.0.3'
info: {title: x, version: '1'}
paths:
  /x:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/X/properties/y'
      responses:
        "200":
          description: ok
components:
  schemas:
    X:
      type: object
      properties:
        y: {type: string}
"""
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "drilldown.yaml", content)
        with pytest.raises(InvalidSchemaError, match="drill-down"):
            parse_openapi(url)


# -- model behaviour -------------------------------------------------------


def test_proto_is_frozen() -> None:
    proto = EndpointDescriptorProto(op_id="GET:/x", method="GET", path="/x")
    with pytest.raises(ValidationError):
        proto.op_id = "POST:/x"  # type: ignore[misc]


def test_proto_safety_level_literal_rejects_garbage() -> None:
    with pytest.raises(ValidationError):
        EndpointDescriptorProto(
            op_id="GET:/x",
            method="GET",
            path="/x",
            safety_level="extreme",  # type: ignore[arg-type]
        )


# -- HTTP fetch ------------------------------------------------------------


def test_http_fetch_round_trip() -> None:
    """``https://`` URLs are fetched via httpx."""
    with respx.mock(assert_all_called=False) as mock_router:
        mock_router.get("https://example.test/spec.yaml").mock(
            return_value=httpx.Response(
                200,
                content=PETSTORE_31_YAML.read_bytes(),
                headers={"content-type": "application/yaml"},
            )
        )
        rows = parse_openapi("https://example.test/spec.yaml", spec_source="http")
    op_ids = {r.op_id for r in rows}
    assert op_ids == {"GET:/vets", "POST:/vets"}


def test_http_fetch_gzip_encoded_spec_decodes_once() -> None:
    """A gzip-compressed spec response is decoded once and parses.

    The fetch keeps the decoded bytes (``iter_bytes``) and never reads the
    response again, so a retained ``Content-Encoding`` header cannot make
    httpx decode a second time.
    """
    with respx.mock(assert_all_called=False) as mock_router:
        mock_router.get("https://example.test/spec.yaml").mock(
            return_value=httpx.Response(
                200,
                content=gzip.compress(PETSTORE_31_YAML.read_bytes()),
                headers={
                    "content-type": "application/yaml",
                    "content-encoding": "gzip",
                },
            )
        )
        rows = parse_openapi("https://example.test/spec.yaml", spec_source="http")
    assert {r.op_id for r in rows} == {"GET:/vets", "POST:/vets"}


def test_http_fetch_404_raises() -> None:
    with respx.mock(assert_all_called=False) as mock_router:
        mock_router.get("https://example.test/missing.yaml").mock(
            return_value=httpx.Response(404, content=b"not found")
        )
        with pytest.raises(httpx.HTTPStatusError):
            parse_openapi("https://example.test/missing.yaml")


def test_http_fetch_html_content_type_raises_upstream_not_spec() -> None:
    """G0.15-T2 (#1211): a 2xx response carrying ``text/html`` (Broadcom
    Developer Portal) raises :exc:`UpstreamNotSpecError` instead of
    falling through to the YAML decoder.

    The carried ``upstream_url`` + ``content_type`` attributes are what
    the route layer builds the structured 422 envelope from; they must
    survive the exception flight intact.
    """
    portal_url = "https://developer.broadcom.com/xapis/vsphere-automation-api/latest/"
    with respx.mock(assert_all_called=False) as mock_router:
        mock_router.get(portal_url).mock(
            return_value=httpx.Response(
                200,
                content=b"<!doctype html><html></html>",
                headers={"content-type": "text/html; charset=utf-8"},
            )
        )
        with pytest.raises(UpstreamNotSpecError) as exc_info:
            parse_openapi(portal_url)
    assert exc_info.value.upstream_url == portal_url
    assert exc_info.value.content_type == "text/html"


def test_http_fetch_missing_content_type_raises_upstream_not_spec() -> None:
    """G0.15-T2 (#1211): a 2xx response that omits ``Content-Type`` is
    treated as non-spec.

    Every legitimate spec host sets the header; absence is the
    fingerprint of a misconfigured upstream (or a default file server),
    so the guard fires fail-closed rather than guessing at the body.
    """
    url = "https://example.test/no-content-type.yaml"
    with respx.mock(assert_all_called=False) as mock_router:
        # ``httpx.Response(200, content=...)`` does not synthesize a
        # ``Content-Type`` header at transport time -- the receiving
        # side sees ``None``, which is exactly the missing-header case
        # the guard fails closed on.
        mock_router.get(url).mock(
            return_value=httpx.Response(200, content=b"openapi: 3.0.3\n"),
        )
        with pytest.raises(UpstreamNotSpecError) as exc_info:
            parse_openapi(url)
    assert exc_info.value.upstream_url == url
    assert exc_info.value.content_type is None


def test_http_fetch_application_yaml_content_type_accepted() -> None:
    """G0.15-T2 (#1211): a 2xx response with ``application/yaml`` proceeds
    through the parser unchanged.

    Regression guard against the content-type allow-list being too
    narrow. The companion happy-path test
    :func:`test_http_fetch_round_trip` already pins this for
    ``application/yaml``; the parametrised variants below pin the rest
    of the allow-list so a future tightening of the allow-list can't
    silently break a working spec host.
    """
    url = "https://example.test/spec.yaml"
    with respx.mock(assert_all_called=False) as mock_router:
        mock_router.get(url).mock(
            return_value=httpx.Response(
                200,
                content=PETSTORE_31_YAML.read_bytes(),
                headers={"content-type": "application/yaml; charset=utf-8"},
            )
        )
        rows = parse_openapi(url)
    assert rows  # any non-empty result is enough — happy path is covered elsewhere


@pytest.mark.parametrize(
    "content_type",
    [
        "application/json",
        "application/yaml",
        "application/x-yaml",
        "text/yaml",
        "text/x-yaml",
        "text/plain",  # raw.githubusercontent.com
        "Application/JSON",  # case-insensitivity
    ],
)
def test_http_fetch_accepted_content_types_proceed(content_type: str) -> None:
    """G0.15-T2 (#1211): every entry in the accepted content-type allow-list
    survives the guard.

    A YAML body with a varying ``Content-Type`` header proves the guard
    only branches on the header value, not on the bytes -- the existing
    sniffer in ``detect_spec_format`` handles the bytes downstream.
    """
    url = f"https://example.test/spec-{content_type.replace('/', '-')}.yaml"
    with respx.mock(assert_all_called=False) as mock_router:
        mock_router.get(url).mock(
            return_value=httpx.Response(
                200,
                content=PETSTORE_31_YAML.read_bytes(),
                headers={"content-type": content_type},
            )
        )
        rows = parse_openapi(url)
    assert rows


# -- SSRF / local-file guard (G0.16-T8, #95) --------------------------------


def test_ssrf_file_uri_rejected_before_any_read() -> None:
    """AC-3: ``file:///etc/passwd`` raises ``InvalidSpecError`` before any file read.

    The guard fires at the scheme check in ``_assert_fetchable_remote_url``
    before any network or filesystem activity. The exception message must
    not contain the path string so the response is not a filesystem oracle.
    """
    with pytest.raises(InvalidSpecError) as exc_info:
        parse_openapi("file:///etc/passwd")
    msg = str(exc_info.value)
    assert "/etc/passwd" not in msg
    assert "OSError" not in msg and "FileNotFoundError" not in msg


def test_ssrf_file_uri_rejected_via_read_spec_info_version() -> None:
    """AC-3 end-to-end: same guard fires through ``read_spec_info_version``."""
    with pytest.raises(InvalidSpecError) as exc_info:
        read_spec_info_version("file:///etc/passwd")
    msg = str(exc_info.value)
    assert "/etc/passwd" not in msg


def test_ssrf_bare_path_rejected() -> None:
    """A bare filesystem path (no scheme) is rejected as non-https."""
    with pytest.raises(InvalidSpecError, match="https"):
        parse_openapi("/etc/passwd")


def test_ssrf_http_scheme_rejected() -> None:
    """``http://`` is rejected; only ``https://`` is permitted on the ingest path."""
    with pytest.raises(InvalidSpecError, match="https"):
        parse_openapi("http://example.com/spec.yaml")


def test_ssrf_metadata_ip_rejected_before_connect() -> None:
    """AC-4: ``http://169.254.169.254/...`` is rejected before any socket connect.

    The guard resolves the hostname and checks every returned address
    against the private/link-local/reserved ranges before opening a
    connection. With the scheme check firing first (``http`` is not
    ``https``), the rejection happens even before DNS is attempted.
    This test also exercises the HTTPS variant by patching ``getaddrinfo``
    to return the metadata IP directly, proving the IP check fires.
    """
    # Scheme check fires first for ``http``.
    with pytest.raises(InvalidSpecError, match="https"):
        parse_openapi("http://169.254.169.254/latest/meta-data/")

    # For the HTTPS variant, mock getaddrinfo to return the metadata IP
    # so the IP-range check fires without a real DNS lookup.
    import socket

    with (
        patch(
            "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("169.254.169.254", 443))],
        ),
        respx.mock(assert_all_called=False) as router,
    ):
        # Register a route but assert it is never called — the guard
        # must fire before the transport opens a connection.
        router.get("https://169.254.169.254/latest/meta-data/").mock(
            return_value=httpx.Response(200, content=b"", headers={"content-type": "text/plain"})
        )
        with pytest.raises(InvalidSpecError, match="non-public"):
            parse_openapi("https://169.254.169.254/latest/meta-data/")
        assert router.calls.call_count == 0


def test_ssrf_private_ip_rejected_before_connect() -> None:
    """AC-4 variant: RFC-1918 private IPs are rejected before any socket connect.

    Patches ``getaddrinfo`` to return a 10.x.x.x address so the IP
    check fires even for a hostname that looks public in the URL.
    """
    import socket

    with (
        patch(
            "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("10.0.0.5", 443))],
        ),
        respx.mock(assert_all_called=False) as router,
    ):
        router.get("https://public-looking.example.test/spec.yaml").mock(
            return_value=httpx.Response(200, content=b"", headers={"content-type": "text/plain"})
        )
        with pytest.raises(InvalidSpecError, match="non-public"):
            parse_openapi("https://public-looking.example.test/spec.yaml")
        assert router.calls.call_count == 0


def test_ssrf_redirect_to_private_ip_rejected() -> None:
    """AC-5: a 30x redirect from an allowlisted public host to a private IP is rejected.

    The guard re-validates every redirect hop before following it.
    The private-target route must never be called.
    """
    import socket

    public_url = "https://public.example.test/spec.yaml"
    private_redirect_url = "https://10.0.0.5/spec.yaml"

    # First call (public host) resolves to a real public IP.
    public_addrs = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 443))]
    # Second call (private redirect target) returns a private IP.
    private_addrs = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("10.0.0.5", 443))]

    call_count = 0

    def _mock_getaddrinfo(hostname: str, port: object, **kwargs: object) -> list:
        nonlocal call_count
        call_count += 1
        if hostname == "public.example.test":
            return public_addrs
        return private_addrs

    with (
        patch(
            "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
            side_effect=_mock_getaddrinfo,
        ),
        respx.mock(assert_all_called=False) as router,
    ):
        router.get(public_url).mock(
            return_value=httpx.Response(302, headers={"location": private_redirect_url})
        )
        private_route = router.get(private_redirect_url).mock(
            return_value=httpx.Response(
                200,
                content=PETSTORE_31_YAML.read_bytes(),
                headers={"content-type": "application/yaml"},
            )
        )
        with pytest.raises(InvalidSpecError, match="non-public"):
            parse_openapi(public_url)
        # The private-target route must not have been called.
        assert not private_route.called


def test_ssrf_public_https_spec_fetch_succeeds() -> None:
    """AC-6: a ``https`` URL resolving to a public IP returns spec bytes unchanged.

    Proves the guard does not block legitimate catalog/CDN fetches.
    Patches ``getaddrinfo`` to return a stable public IP so the test
    is not sensitive to external DNS.
    """
    import socket

    url = "https://cdn.example.test/spec.yaml"
    with (
        patch(
            "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 443))],
        ),
        respx.mock(assert_all_called=False) as router,
    ):
        router.get(url).mock(
            return_value=httpx.Response(
                200,
                content=PETSTORE_31_YAML.read_bytes(),
                headers={"content-type": "application/yaml"},
            )
        )
        rows = parse_openapi(url)
    assert rows  # guard did not block; parsing succeeded


# -- _assert_fetchable_remote_url unit tests --------------------------------


def test_assert_fetchable_remote_url_rejects_http_scheme() -> None:
    with pytest.raises(InvalidSpecError, match="https"):
        _assert_fetchable_remote_url("http://example.com/spec.yaml")


def test_assert_fetchable_remote_url_rejects_file_scheme() -> None:
    with pytest.raises(InvalidSpecError, match="https"):
        _assert_fetchable_remote_url("file:///etc/passwd")


def test_assert_fetchable_remote_url_rejects_missing_hostname() -> None:
    with pytest.raises(InvalidSpecError, match="hostname"):
        _assert_fetchable_remote_url("https:///no-host/spec.yaml")


@pytest.mark.parametrize(
    "private_ip",
    [
        "127.0.0.1",  # loopback
        "10.0.0.1",  # RFC-1918
        "172.16.0.1",  # RFC-1918
        "192.168.1.1",  # RFC-1918
        "169.254.169.254",  # cloud metadata (link-local)
        "100.64.1.1",  # carrier-grade NAT (shared address space)
        "::1",  # IPv6 loopback
        "fc00::1",  # ULA (unique local)
        "fe80::1",  # IPv6 link-local
    ],
)
def test_assert_fetchable_remote_url_rejects_private_ips(private_ip: str) -> None:
    """Every address family in the private/reserved ranges is blocked."""
    import socket

    with (
        patch(
            "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 0, "", (private_ip, 443))],
        ),
        pytest.raises(InvalidSpecError, match="non-public"),
    ):
        _assert_fetchable_remote_url("https://any.example.test/spec.yaml")


def test_assert_fetchable_remote_url_accepts_public_ip() -> None:
    """A hostname resolving to a public IP passes the guard without error."""
    import socket

    with patch(
        "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 443))],
    ):
        # Should not raise.
        _assert_fetchable_remote_url("https://example.com/spec.yaml")


# -- SSRF rejection names the inline on-ramp (#2070) -----------------------
#
# The guard stays default-deny; #2070 only enriches the rejection text so a
# self-hosted operator with an internal-only spec discovers the inline
# ``file:///`` / ``docs:`` upload path instead of publishing the spec to the
# public internet. The remedy must be named but stay path-free (no resolved
# IP / hostname echoed) so the rejection is not a network-topology oracle.


def test_non_https_rejection_names_inline_onramp() -> None:
    """The non-https scheme rejection names the inline ``file:///`` / ``docs:``
    upload remedy (#2070) while keeping the https-only guard intact.
    """
    with pytest.raises(InvalidSpecError, match="https") as exc_info:
        _assert_fetchable_remote_url("http://internal-host.corp/spec.yaml")
    msg = str(exc_info.value)
    assert _INLINE_SPEC_ONRAMP_REMEDIATION in msg
    assert "file:///" in msg and "docs:" in msg


def test_non_public_rejection_names_inline_onramp() -> None:
    """The non-public-address rejection names the inline upload remedy (#2070)
    while keeping the destination guard intact.
    """
    with (
        patch(
            "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("10.0.0.5", 443))],
        ),
        pytest.raises(InvalidSpecError, match="non-public") as exc_info,
    ):
        _assert_fetchable_remote_url("https://looks-public.example.test/spec.yaml")
    msg = str(exc_info.value)
    assert _INLINE_SPEC_ONRAMP_REMEDIATION in msg
    assert "file:///" in msg and "docs:" in msg


def test_ssrf_rejection_messages_stay_path_free() -> None:
    """Both enriched rejections remain topology-oracle-safe: the remedy text
    is generic and the message never echoes the supplied path, the resolved
    IP, or the hostname (#2070 keeps the #95 oracle-free invariant).
    """
    # Non-https path: the operator-supplied path/host must not be reflected.
    with pytest.raises(InvalidSpecError) as scheme_exc:
        _assert_fetchable_remote_url("http://secret-internal-host.corp/private/spec.yaml")
    scheme_msg = str(scheme_exc.value)
    assert "secret-internal-host.corp" not in scheme_msg
    assert "/private/spec.yaml" not in scheme_msg

    # Non-public path: neither the resolved private IP nor the hostname leaks.
    with (
        patch(
            "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("10.1.2.3", 443))],
        ),
        pytest.raises(InvalidSpecError) as ip_exc,
    ):
        _assert_fetchable_remote_url("https://looks-public.example.test/spec.yaml")
    ip_msg = str(ip_exc.value)
    assert "10.1.2.3" not in ip_msg
    assert "looks-public.example.test" not in ip_msg


def test_inline_onramp_happy_path_bypasses_fetch_guard() -> None:
    """AC happy path (#2070 / #1535): an internal-only spec ingests via the
    inline-content channel with no fetch and no public-internet exposure.

    A ``file:///`` source label that would otherwise trip the https-only
    guard parses cleanly because the CLI uploads the bytes as ``content``,
    which ``_load_spec_bytes`` uses verbatim — the path the SSRF rejection
    now points operators toward.
    """
    spec_text = HANDAUTHORED_MINIMAL_30.read_text()
    with patch(
        "meho_backplane.operations.ingest.openapi._fetch_spec_bytes",
        side_effect=AssertionError("inline content must not trigger a remote fetch"),
    ):
        rows = parse_openapi("file:///srv/specs/internal-only.yaml", content=spec_text)
        version = read_spec_info_version("file:///srv/specs/internal-only.yaml", content=spec_text)
    assert rows, "inline internal-only spec should parse to operations"
    assert version == "1.0"


# -- read_spec_info_version ------------------------------------------------


def test_read_spec_info_version_returns_string() -> None:
    """Happy path — the spec's ``info.version`` is returned verbatim."""
    content = b"openapi: '3.0.3'\ninfo: {title: t, version: '9.0.3'}\npaths: {}\n"
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "spec.yaml", content)
        assert read_spec_info_version(url) == "9.0.3"


def test_read_spec_info_version_missing_info_returns_none() -> None:
    """Specs without an ``info`` block return ``None`` — the cross-check skips."""
    content = b"openapi: '3.0.3'\npaths: {}\n"
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "spec.yaml", content)
        assert read_spec_info_version(url) is None


def test_read_spec_info_version_missing_version_field_returns_none() -> None:
    """``info`` present but no ``version`` field → ``None``."""
    content = b"openapi: '3.0.3'\ninfo: {title: t}\npaths: {}\n"
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "spec.yaml", content)
        assert read_spec_info_version(url) is None


def test_read_spec_info_version_non_string_version_returns_none() -> None:
    """A non-string ``info.version`` (e.g. an integer) → ``None``."""
    content = b"openapi: '3.0.3'\ninfo: {title: t, version: 1}\npaths: {}\n"
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "spec.yaml", content)
        assert read_spec_info_version(url) is None


def test_read_spec_info_version_empty_version_returns_none() -> None:
    """An empty ``info.version`` string is treated as missing."""
    content = b"openapi: '3.0.3'\ninfo: {title: t, version: ''}\npaths: {}\n"
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "spec.yaml", content)
        assert read_spec_info_version(url) is None


def test_read_spec_info_version_rejects_swagger_2() -> None:
    """Swagger 2.0 specs surface the same gate :func:`parse_openapi` enforces.

    The cross-check helper shares ``_validate_openapi_version`` with the
    parser, so the same actionable conversion-path remedy reaches the
    operator on the spec-vs-label fast path (#1532).
    """
    content = b"swagger: '2.0'\ninfo: {title: t, version: '9.0.3'}\npaths: {}\n"
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "spec.yaml", content)
        with pytest.raises(UnsupportedSpecError, match=r"Swagger 2\.0") as excinfo:
            read_spec_info_version(url)
    assert "meho connector ingest" in str(excinfo.value)


def test_read_spec_info_version_non_https_scheme_raises_invalid_spec() -> None:
    """Non-https schemes raise ``InvalidSpecError`` from read_spec_info_version too."""
    with pytest.raises(InvalidSpecError, match="https"):
        read_spec_info_version("file:///tmp/nope.yaml")


# ---------------------------------------------------------------------------
# Nested $ref bundling (#3095)
# ---------------------------------------------------------------------------


def _nested_refs_spec(*, transfer_endpoint_defined: bool = True) -> bytes:
    """A spec whose body schema transitively refs components two hops deep.

    Models the live #3095 shape: the update-session file op's body refs
    ``AddSpec`` (inlined at parse), whose ``source_endpoint`` refs
    ``TransferEndpoint`` (hop 1), whose ``uri`` refs ``Uri`` (hop 2) and
    whose ``node`` refs the self-recursive ``Node``. With
    *transfer_endpoint_defined* False the hop-1 component is absent —
    the descriptor could never validate a body, which must fail ingest.
    """
    components: dict[str, object] = {
        "AddSpec": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "source_endpoint": {"$ref": "#/components/schemas/TransferEndpoint"},
            },
            "required": ["name"],
        },
        "Uri": {"type": "string"},
        "Node": {
            "type": "object",
            "properties": {"parent": {"$ref": "#/components/schemas/Node"}},
        },
    }
    if transfer_endpoint_defined:
        components["TransferEndpoint"] = {
            "type": "object",
            "properties": {
                "uri": {"$ref": "#/components/schemas/Uri"},
                "node": {"$ref": "#/components/schemas/Node"},
            },
            "required": ["uri"],
        }
    return yaml.safe_dump(
        {
            "openapi": "3.0.3",
            "info": {"title": "nested-refs", "version": "1.0.0"},
            "paths": {
                "/library/item/update-session/{sessionId}/file": {
                    "post": {
                        "parameters": [
                            {
                                "name": "sessionId",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "string"},
                            }
                        ],
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/AddSpec"}
                                }
                            },
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                },
                "/flat": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"name": {"type": "string"}},
                                    }
                                }
                            }
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                },
            },
            "components": {"schemas": components},
        }
    ).encode()


def test_parse_nested_refs_bundled_and_schema_validates_standalone() -> None:
    """AC (#3095): a two-hop-deep ref chain yields a standalone-validating schema.

    The stored ``parameter_schema`` must carry every transitively
    referenced component under its own ``components.schemas`` key so the
    dispatcher's registry-free ``Draft202012Validator`` resolves the
    nested refs as same-document JSON Pointers — a conforming payload
    validates, a violation reports its deep path, and no
    ``PointerToNowhere`` escapes.
    """
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "nested_refs.yaml", _nested_refs_spec())
        rows = parse_openapi(url)
    op = _by_op_id(rows)["POST:/library/item/update-session/{sessionId}/file"]
    schema = op.parameter_schema

    bundle = schema["components"]["schemas"]
    assert set(bundle.keys()) == {"Node", "TransferEndpoint", "Uri"}
    # Nested refs are preserved verbatim — bundling adds targets, never
    # rewrites pointers.
    body = schema["properties"]["body"]
    assert body["properties"]["source_endpoint"] == {
        "$ref": "#/components/schemas/TransferEndpoint"
    }

    validator = Draft202012Validator(schema)
    conforming = {
        "sessionId": "s-1",
        "body": {
            "name": "disk.iso",
            "source_endpoint": {"uri": "https://x", "node": {"parent": {}}},
        },
    }
    assert list(validator.iter_errors(conforming)) == []
    violations = [
        (err.json_path, err.message)
        for err in validator.iter_errors(
            {"sessionId": "s-1", "body": {"name": "disk.iso", "source_endpoint": {"uri": 42}}}
        )
    ]
    assert violations == [("$.body.source_endpoint.uri", "42 is not of type 'string'")]


def test_parse_nested_ref_cycle_terminates_and_bundle_is_sorted() -> None:
    """Mutually-recursive components bundle once each; keys are sorted.

    ``Node`` refs itself — deep-inlining would never terminate, the
    closure walk must. Sorted bundle keys keep re-ingests of the same
    spec byte-deterministic.
    """
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "nested_refs.yaml", _nested_refs_spec())
        rows = parse_openapi(url)
    op = _by_op_id(rows)["POST:/library/item/update-session/{sessionId}/file"]
    bundle = op.parameter_schema["components"]["schemas"]
    assert list(bundle.keys()) == sorted(bundle.keys())
    assert bundle["Node"]["properties"]["parent"] == {"$ref": "#/components/schemas/Node"}


def test_parse_nested_ref_to_missing_component_fails_ingest() -> None:
    """AC (#3095): a nested ref to an undefined component refuses the ingest.

    Before #3095 the dangling ref was stored silently and every dispatch
    of the op crashed with an unhandled ``PointerToNowhere`` → 500. The
    ingest-time lint now fails the parse — same posture as a dangling
    top-level ref — naming the operation and the missing component.
    """
    spec = _nested_refs_spec(transfer_endpoint_defined=False)
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "nested_refs_missing.yaml", spec)
        with pytest.raises(InvalidSchemaError, match="missing component") as excinfo:
            parse_openapi(url)
    message = str(excinfo.value)
    assert "TransferEndpoint" in message
    assert "/library/item/update-session/{sessionId}/file" in message


def test_parse_schema_without_nested_refs_gains_no_components_key() -> None:
    """AC (#3095): descriptors with no nested refs persist byte-identically.

    The bundle key is added only when a closure exists, so every
    well-formed pre-#3095 descriptor re-ingests to the exact same
    ``parameter_schema`` bytes.
    """
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "nested_refs.yaml", _nested_refs_spec())
        rows = parse_openapi(url)
    flat = _by_op_id(rows)["POST:/flat"]
    assert flat.parameter_schema == {
        "type": "object",
        "properties": {
            "body": {
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "x-meho-param-loc": "body",
            }
        },
        # #293: the top-level ingested schema fails closed on undeclared params.
        "additionalProperties": False,
    }


def test_build_parameter_schema_fails_closed_on_undeclared_params() -> None:
    """AC (#293 / S05): every built ingested schema carries ``additionalProperties: false``.

    JSON Schema 2020-12 defaults ``additionalProperties`` to ``true``, so
    without the clause a param the op never declared passes
    ``validate_params`` and the dispatcher forwards it verbatim onto the
    vendor query string. The ingester now emits the clause on every
    built ``parameter_schema`` so the generic-connector dispatch surface
    is confined to its declared params.
    """
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "petstore_30.yaml", PETSTORE_30.read_bytes())
        rows = parse_openapi(url)

    # Every ingested op's built schema fails closed on additive keys.
    for proto in rows:
        assert proto.parameter_schema["additionalProperties"] is False, proto.op_id

    # The clause is load-bearing: a strict validator over the built schema
    # rejects an undeclared param with an ``additionalProperties`` error,
    # while a declared param validates clean at the additive-key layer.
    list_pets = _by_op_id(rows)["GET:/pets"]
    validator = Draft202012Validator(list_pets.parameter_schema)
    undeclared = [
        err
        for err in validator.iter_errors({"undeclared_switch": "on"})
        if err.validator == "additionalProperties"
    ]
    assert undeclared, "undeclared param must raise an additionalProperties error"
    declared_only = [
        err
        for err in validator.iter_errors({"limit": 5})
        if err.validator == "additionalProperties"
    ]
    assert declared_only == []


def test_response_schema_is_not_strict_additional_properties() -> None:
    """Only the top-level *parameter* schema fails closed -- responses stay open.

    ``additionalProperties: false`` on a response schema would make the
    JSONFlux reducer choke on any vendor field the spec under-declares;
    #293 hardens the request contract only, so ``response_schema`` never
    gains the clause.
    """
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "petstore_30.yaml", PETSTORE_30.read_bytes())
        rows = parse_openapi(url)
    page = _by_op_id(rows)["GET:/pets"].response_schema
    assert page is not None
    assert "additionalProperties" not in page


def test_parse_response_schema_bundles_the_shared_schemas_it_uses() -> None:
    """``response_schema`` holds the shared schemas its nested refs use (#6485).

    A connector's safety floor reads them. Nothing validates the answer
    schema at dispatch, so the bundle is only there to be read.
    """
    with respx.mock(assert_all_called=False) as router:
        url = _mock_yaml_spec(router, "petstore_30.yaml", PETSTORE_30.read_bytes())
        rows = parse_openapi(url)
    page = _by_op_id(rows)["GET:/pets"].response_schema
    assert page is not None
    bundled = page["components"]["schemas"]  # type: ignore[index]
    assert sorted(bundled) == ["Pet", "Tag"]
    assert page["properties"]["items"]["items"] == {"$ref": "#/components/schemas/Pet"}  # type: ignore[index]


def test_iter_schema_refs_walks_schema_positions_only() -> None:
    """Refs in data positions (enum/const/default/example[s], x-*) are not refs.

    A ``$ref``-shaped object inside an example is literal payload data
    the validator never dereferences — collecting it would fail ingests
    over pointers that can never be resolved at dispatch. Named-map
    keywords (``properties``) recurse through their values even when a
    property is literally named ``enum``.
    """
    schema = {
        "type": "object",
        "properties": {
            "real": {"$ref": "#/components/schemas/Real"},
            "enum": {"$ref": "#/components/schemas/PropertyNamedEnum"},
        },
        "default": {"$ref": "#/components/schemas/NotARef"},
        "examples": [{"$ref": "#/components/schemas/NotARef"}],
        "x-vendor": {"$ref": "#/components/schemas/NotARef"},
        "allOf": [{"$ref": "#/components/schemas/InAllOf"}],
    }
    assert sorted(iter_schema_refs(schema)) == [
        "#/components/schemas/InAllOf",
        "#/components/schemas/PropertyNamedEnum",
        "#/components/schemas/Real",
    ]


def test_find_unresolvable_local_refs_reports_only_dangling_pointers() -> None:
    """The lint resolves pointers against the stored document itself."""
    schema = {
        "type": "object",
        "properties": {
            "ok": {"$ref": "#/components/schemas/Present"},
            "bad": {"$ref": "#/components/schemas/Absent"},
            "defs": {"$ref": "#/$defs/nowhere"},
        },
        "components": {"schemas": {"Present": {"type": "string"}}},
    }
    assert find_unresolvable_local_refs(schema) == [
        "#/$defs/nowhere",
        "#/components/schemas/Absent",
    ]
    assert find_unresolvable_local_refs({"$ref": "#"}) == []
    # A non-ASCII "digit" index is flagged as unresolvable, never crashes
    # (str.isdigit accepts "²" but int() rejects it).
    assert find_unresolvable_local_refs({"$ref": "#/allOf/²", "allOf": [{}]}) == ["#/allOf/²"]
    assert find_unresolvable_local_refs({"$ref": "#/allOf/0", "allOf": [{}]}) == []


# -- Spec-fetch address pinning (F13) ----------------------------------------


def test_screen_fetch_host_returns_public_addresses() -> None:
    with patch(
        "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 443)),
            (socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("2001:4860:4860::8888", 443)),
        ],
    ):
        assert _screen_fetch_host("cdn.example.test") == [
            "93.184.216.34",
            "2001:4860:4860::8888",
        ]


def test_screen_fetch_host_fails_closed_on_unresolvable() -> None:
    with (
        patch(
            "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
            side_effect=socket.gaierror("no such host"),
        ),
        pytest.raises(InvalidSpecError, match="could not be resolved"),
    ):
        _screen_fetch_host("nowhere.invalid")


def test_screen_fetch_host_rejects_private_address() -> None:
    with (
        patch(
            "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("10.0.0.5", 443))],
        ),
        pytest.raises(InvalidSpecError, match="non-public"),
    ):
        _screen_fetch_host("public-looking.example.test")


def test_pin_fetch_addresses_delegates_to_screen() -> None:
    # The pinning resolver returns exactly the screened public address set,
    # and raises identically on a blocked answer.
    with patch(
        "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 443))],
    ):
        assert _pin_fetch_addresses("cdn.example.test") == ["93.184.216.34"]
    with (
        patch(
            "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", 443))],
        ),
        pytest.raises(InvalidSpecError, match="non-public"),
    ):
        _pin_fetch_addresses("public-looking.example.test")


def test_fetch_pins_and_blocks_resolver_flip_to_loopback() -> None:
    """A resolver that flips public→loopback between screen and connect is refused.

    The bounded resolver-change test for the ingest path (acceptance
    criteria 2 + 6). The pre-fetch guard screens the public answer; the
    pinning transport re-screens inside ``connect_tcp`` and sees the
    loopback answer, so the fetch is refused before the socket opens — no
    respx here, so the real transport (and the pin) is exercised.
    """
    import socket as _socket

    calls = {"n": 0}

    def _flip(hostname: str, port: object, **kwargs: object) -> list:
        calls["n"] += 1
        # 1st call: the pre-fetch guard screens a public answer (passes).
        # 2nd call: the connect-time pin screens the loopback answer.
        ip = "93.184.216.34" if calls["n"] == 1 else "127.0.0.1"
        return [(_socket.AF_INET, _socket.SOCK_STREAM, 0, "", (ip, 443))]

    with (
        patch(
            "meho_backplane.operations.ingest.openapi.socket.getaddrinfo",
            side_effect=_flip,
        ),
        pytest.raises(InvalidSpecError, match="non-public"),
    ):
        parse_openapi("https://spec.example.test/openapi.yaml")
    # Both the pre-fetch screen and the connect-time pin resolved the name.
    assert calls["n"] >= 2


# ---------------------------------------------------------------------------
# YAML alias expansion cap
# ---------------------------------------------------------------------------

_ALIAS_HEAVY_YAML = b"""\
openapi: 3.0.0
a: &a [x, x, x, x, x, x, x, x, x, x]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
d: [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
"""


def test_yaml_spec_with_many_aliases_is_refused() -> None:
    """A small file that expands to many nodes through aliases is refused."""
    with pytest.raises(InvalidSpecError, match="too many YAML aliases"):
        _decode_spec(_ALIAS_HEAVY_YAML)


_MERGE_HEAVY_YAML = b"""\
openapi: 3.0.0
a: &a {k0: v, k1: v, k2: v, k3: v, k4: v, k5: v, k6: v, k7: v, k8: v, k9: v}
b: &b {<<: [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]}
c: &c {<<: [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]}
d: {<<: [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]}
"""


def test_yaml_spec_with_many_merge_aliases_is_refused() -> None:
    """A chain of ``<<`` merge aliases is refused before the mapping is built.

    The merge keys copy every merged entry into the mapping while the
    nodes are turned into objects, and the duplicate keys collapse in the
    result (``d`` would end up with ten keys). The cap must fire on the
    composed nodes, before that copy happens.
    """
    with pytest.raises(InvalidSpecError, match="too many YAML aliases"):
        _decode_spec(_MERGE_HEAVY_YAML)


_RECURSIVE_ALIAS_YAML = b"openapi: 3.0.0\na: &a [" + b", ".join([b"*a"] * 600) + b"]\n"


def test_yaml_spec_with_a_recursive_alias_is_refused() -> None:
    """A sequence whose items are aliases to itself is refused as recursive.

    Such a document never finishes expanding. The check must refuse it
    the first time the alias points back at an ancestor, not after the
    node cap, because every visit of the list queued another 600 items
    and the check itself grew to tens of megabytes before it stopped.
    """
    with pytest.raises(InvalidSpecError, match="recursive YAML alias"):
        _decode_spec(_RECURSIVE_ALIAS_YAML)


def test_yaml_spec_recursive_alias_check_holds_little_memory() -> None:
    """Refusing the recursive document costs kilobytes, not megabytes."""
    tracemalloc.start()
    try:
        with pytest.raises(InvalidSpecError, match="recursive YAML alias"):
            _decode_spec(_RECURSIVE_ALIAS_YAML)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 1024 * 1024


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(b"openapi: 3.0.0\na: &a {b: *a}\n", id="mapping-value"),
        pytest.param(b"openapi: 3.0.0\na: &a {b: {c: [*a]}}\n", id="nested-two-levels-down"),
        pytest.param(b"openapi: 3.0.0\na: &a {<<: *a, k: v}\n", id="merge-key"),
    ],
)
def test_yaml_spec_with_a_recursive_alias_in_a_mapping_is_refused(content: bytes) -> None:
    """A mapping that refers to itself, directly or through a merge key, is refused."""
    with pytest.raises(InvalidSpecError, match="recursive YAML alias"):
        _decode_spec(content)


_SPEC_HEAD = "openapi: 3.0.3\ninfo: {title: t, version: '1'}\n"


@pytest.mark.parametrize(
    "content",
    [
        pytest.param("[" * 100_000 + "]" * 100_000, id="json"),
        pytest.param(_SPEC_HEAD + "paths: " + "[" * 100_000 + "]" * 100_000, id="yaml"),
    ],
)
def test_spec_nested_too_deep_is_refused_as_invalid(content: str) -> None:
    """Deep nesting is a clean refusal (400), not a RecursionError (500).

    The ingest pipeline reads ``info.version`` first, so that read must refuse it too.
    """
    with pytest.raises(InvalidSpecError, match="nested too deep"):
        parse_openapi("fuzz.yaml", content=content)
    with pytest.raises(InvalidSpecError, match="nested too deep"):
        read_spec_info_version("fuzz.yaml", content=content)


@pytest.mark.parametrize(
    "content",
    [
        pytest.param('{"openapi": "3.0.3", "x": ' + "1" * 5000 + "}", id="json"),
        pytest.param(_SPEC_HEAD + "paths: {}\nx: " + "1" * 5000 + "\n", id="yaml"),
    ],
)
def test_spec_with_a_number_too_long_to_read_is_refused_as_invalid(content: str) -> None:
    """Python refuses to read a number with more than 4300 digits (ValueError, a 500)."""
    for read in (parse_openapi, read_spec_info_version):
        with pytest.raises(InvalidSpecError, match="value that cannot be read"):
            read("fuzz.yaml", content=content)


def test_spec_with_malformed_json_still_raises_the_decode_error() -> None:
    """Only the errors above become InvalidSpecError; a JSON syntax error keeps its type."""
    with pytest.raises(json.JSONDecodeError):
        read_spec_info_version("fuzz.json", content='{"openapi": ')


def test_spec_with_an_unquoted_response_code_is_refused_with_the_fix() -> None:
    """YAML reads ``200:`` as a number; the refusal says to quote it."""
    content = _SPEC_HEAD + "paths:\n  /a:\n    get:\n      responses:\n"
    content += "        200: {description: ok}\n"
    with pytest.raises(InvalidSpecError, match="Put the key in quotes"):
        parse_openapi("fuzz.yaml", content=content)
    quoted = content.replace("200:", "'200':")
    assert [proto.op_id for proto in parse_openapi("fuzz.yaml", content=quoted)]


def test_metaschema_refusal_keeps_its_shape_when_jsonschema_rs_is_picked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """openapi-spec-validator can switch to jsonschema-rs; MEHO's check does not.

    jsonschema-rs comes with the ``fuzz`` dependency group. Its errors have no
    ``json_path``, and a number key raises ``ValueError``: both were a 500.
    """
    monkeypatch.setenv("OPENAPI_SPEC_VALIDATOR_SCHEMA_VALIDATOR_BACKEND", "jsonschema-rs")
    with pytest.raises(InvalidSpecError, match="metaschema") as excinfo:
        parse_openapi("docs:widgets/spec.yaml", content=METASCHEMA_INVALID_RESPONSES_30.read_text())
    assert "$.paths['/widgets'].get.responses" in str(excinfo.value)
    content = _SPEC_HEAD + "paths:\n  /a:\n    get:\n      responses:\n"
    content += "        200: {description: ok}\n"
    with pytest.raises(InvalidSpecError, match="Put the key in quotes"):
        parse_openapi("fuzz.yaml", content=content)


def test_yaml_spec_with_a_shared_anchor_is_not_recursive() -> None:
    """An anchor used in several places, but not inside itself, still loads."""
    parsed = _decode_spec(
        b"openapi: 3.0.0\nbase: &base {type: object}\none: *base\ntwo: {inner: *base}\n"
    )
    assert parsed["one"] == {"type": "object"}
    assert parsed["two"] == {"inner": {"type": "object"}}


def test_yaml_spec_with_a_small_merge_key_still_merges() -> None:
    """An ordinary ``<<`` merge inside the cap keeps its merge semantics."""
    parsed = _decode_spec(
        b"openapi: 3.0.0\n"
        b"base: &base {type: object, required: [id]}\n"
        b"thing: {<<: *base, properties: {id: {type: string}}}\n"
    )
    assert parsed["thing"] == {
        "type": "object",
        "required": ["id"],
        "properties": {"id": {"type": "string"}},
    }


def test_yaml_spec_without_aliases_passes_the_expansion_cap() -> None:
    """A plain document has at most one node per byte, so it passes."""
    parsed = _decode_spec(b"openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths: {}\n")
    assert parsed["openapi"] == "3.0.0"


def test_yaml_spec_keeps_the_timestamp_scalar_as_text_after_the_two_step_parse() -> None:
    """Composing and constructing in two steps keeps the loader's date handling."""
    parsed = _decode_spec(b"openapi: 3.0.0\nexample: 2024-01-15\n")
    assert parsed["example"] == "2024-01-15"


# ---------------------------------------------------------------------------
# Fetch: one content coding at most, and a cap on the bytes on the wire
# ---------------------------------------------------------------------------


class _ChunkStream(httpx.SyncByteStream):
    """A response body sent in fixed chunks, counting how many were read."""

    def __init__(self, data: bytes, size: int) -> None:
        self.chunks = [data[i : i + size] for i in range(0, len(data), size)]
        self.sent = 0

    def __iter__(self) -> Generator[bytes]:
        for chunk in self.chunks:
            self.sent += 1
            yield chunk


@pytest.mark.parametrize(
    "headers",
    [
        pytest.param([("content-encoding", "gzip, gzip")], id="one-header"),
        pytest.param(
            [("content-encoding", "gzip"), ("content-encoding", "gzip")], id="two-headers"
        ),
        pytest.param([("content-encoding", "deflate, GZIP")], id="mixed-case"),
    ],
)
def test_spec_response_with_stacked_content_codings_is_refused(
    headers: list[tuple[str, str]],
) -> None:
    """Two codings would let one wire chunk expand twice before the size cap runs."""
    body = gzip.compress(gzip.compress(PETSTORE_31_YAML.read_bytes()))
    stream = _ChunkStream(body, 65536)
    with respx.mock(assert_all_called=False) as router:
        router.get(f"{_FIXTURE_HOST}/stacked.yaml").mock(
            return_value=httpx.Response(
                200,
                stream=stream,
                headers=[("content-type", "application/yaml"), *headers],
            )
        )
        with pytest.raises(InvalidSpecError, match=r"2 content codings.*at most one"):
            parse_openapi(f"{_FIXTURE_HOST}/stacked.yaml")
    assert stream.sent == 0


def test_spec_response_shows_only_plain_coding_names() -> None:
    """An odd coding name from the other server is shown as ``unknown``."""
    with respx.mock(assert_all_called=False) as router:
        router.get(f"{_FIXTURE_HOST}/odd.yaml").mock(
            return_value=httpx.Response(
                200,
                stream=_ChunkStream(b"x", 1),
                headers={"content-type": "application/yaml", "content-encoding": "gzip, <b>x</b>"},
            )
        )
        with pytest.raises(InvalidSpecError) as excinfo:
            parse_openapi(f"{_FIXTURE_HOST}/odd.yaml")
    assert "(gzip, unknown)" in str(excinfo.value)
    assert "<b>" not in str(excinfo.value)


def test_spec_response_with_identity_and_one_coding_still_parses() -> None:
    """``identity`` is no coding, so ``identity, gzip`` is one coding and parses."""
    with respx.mock(assert_all_called=False) as router:
        router.get(f"{_FIXTURE_HOST}/one.yaml").mock(
            return_value=httpx.Response(
                200,
                content=gzip.compress(PETSTORE_31_YAML.read_bytes()),
                headers={"content-type": "application/yaml", "content-encoding": "identity, gzip"},
            )
        )
        rows = parse_openapi(f"{_FIXTURE_HOST}/one.yaml")
    assert {r.op_id for r in rows} == {"GET:/vets", "POST:/vets"}


def test_spec_response_wire_bytes_that_decode_to_nothing_still_count(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Padding after the end of a gzip stream decodes to nothing but is counted.

    The decoded body stays tiny, so only the cap on bytes on the wire can
    stop the read, and it stops it before the rest of the padding is read.
    """
    monkeypatch.setattr("meho_backplane.operations.ingest.openapi._MAX_SPEC_BYTES", 1024)
    stream = _ChunkStream(gzip.compress(b"openapi: 3.0.0\n") + b"\0" * 8000, 256)
    with respx.mock(assert_all_called=False) as router:
        router.get(f"{_FIXTURE_HOST}/padded.yaml").mock(
            return_value=httpx.Response(
                200,
                stream=stream,
                headers={"content-type": "application/yaml", "content-encoding": "gzip"},
            )
        )
        with pytest.raises(InvalidSpecError, match="size limit on bytes on the wire"):
            parse_openapi(f"{_FIXTURE_HOST}/padded.yaml")
    assert stream.sent == 1024 // 256 + 1
    assert stream.sent < len(stream.chunks)


def test_spec_response_compression_bomb_is_refused_on_decoded_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A small gzip body that expands past the cap is refused, not buffered whole."""
    monkeypatch.setattr("meho_backplane.operations.ingest.openapi._MAX_SPEC_BYTES", 64 * 1024)
    body = gzip.compress(b"a" * (4 * 1024 * 1024))
    assert len(body) < 64 * 1024
    with respx.mock(assert_all_called=False) as router:
        router.get(f"{_FIXTURE_HOST}/bomb.yaml").mock(
            return_value=httpx.Response(
                200,
                stream=_ChunkStream(body, 65536),
                headers={"content-type": "application/yaml", "content-encoding": "gzip"},
            )
        )
        with pytest.raises(InvalidSpecError, match="size limit"):
            parse_openapi(f"{_FIXTURE_HOST}/bomb.yaml")


# ---------------------------------------------------------------------------
# YAML: a cap on the text that aliases repeat
# ---------------------------------------------------------------------------


def test_yaml_spec_with_one_long_text_repeated_by_aliases_is_refused() -> None:
    """One anchored long text, repeated by a few aliases, passes the node cap.

    It has few nodes, but each alias copies the whole text again, so the
    cap on text characters refuses it.
    """
    content = (
        b"openapi: 3.0.0\na: &a '" + b"x" * 4000 + b"'\nb: [" + b", ".join([b"*a"] * 20) + b"]\n"
    )
    with pytest.raises(InvalidSpecError, match="characters of text"):
        _decode_spec(content)


def test_yaml_spec_with_a_long_text_used_twice_still_loads() -> None:
    """One extra use of a long anchored text stays inside the cap."""
    parsed = _decode_spec(b"openapi: 3.0.0\na: &a '" + b"x" * 4000 + b"'\nb: *a\n")
    assert parsed["b"] == "x" * 4000


def test_yaml_spec_with_empty_texts_passes_the_text_cap() -> None:
    """Empty scalars add no text, so a short file of them still loads."""
    assert _decode_spec(b"openapi: ''\na: ''\nx: &x ''\ny: *x\n") == {
        "openapi": "",
        "a": "",
        "x": "",
        "y": "",
    }


@pytest.mark.parametrize("content", [b"''", b"[]"])
def test_yaml_spec_that_is_one_empty_scalar_or_list_is_refused(content: bytes) -> None:
    """A document that is no mapping is still refused after the caps pass."""
    with pytest.raises(InvalidSpecError, match="must parse to a mapping"):
        _decode_spec(content)


# ---------------------------------------------------------------------------
# $ref: a cap on the schema text all operations store together
# ---------------------------------------------------------------------------


def _shared_schema_spec(*, op_count: int, text_size: int) -> str:
    """A spec whose *op_count* small operations all name one large shared schema."""
    lines = [_SPEC_HEAD.rstrip("\n"), "paths:"]
    for i in range(op_count):
        lines += [
            f"  /items/{i}:",
            "    post:",
            "      requestBody:",
            "        content:",
            "          application/json:",
            "            schema:",
            "              properties: {big: {$ref: '#/components/schemas/Big'}}",
            "      responses: {'200': {description: ok}}",
        ]
    lines += [
        "components:",
        "  schemas:",
        "    Big:",
        "      type: object",
        f"      description: '{'d' * text_size}'",
    ]
    return "\n".join(lines) + "\n"


def test_spec_whose_operations_copy_one_large_shared_schema_too_often_is_refused() -> None:
    """Each operation stores its own copy of the shared schema; too many copies are refused."""
    content = _shared_schema_spec(op_count=400, text_size=100_000)
    with pytest.raises(InvalidSpecError, match=r"characters of schema text .*\$ref copies"):
        parse_openapi("ref-copies.yaml", content=content)


def test_spec_with_a_few_copies_of_a_large_shared_schema_still_parses() -> None:
    """The same shape with a few operations stays far below the cap."""
    rows = parse_openapi(
        "ref-copies.yaml", content=_shared_schema_spec(op_count=5, text_size=20_000)
    )
    assert len(rows) == 5
    assert all("Big" in r.parameter_schema["components"]["schemas"] for r in rows)


def test_stored_schema_text_has_an_upper_limit_whatever_the_spec_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The absolute limit holds even when the size of the spec allows more."""
    monkeypatch.setattr("meho_backplane.operations.ingest.openapi._MAX_STORED_SCHEMA_CHARS", 100)
    with pytest.raises(InvalidSpecError, match="more than 100 characters of schema text"):
        parse_openapi("petstore.yaml", content=PETSTORE_30.read_text())


# ---------------------------------------------------------------------------
# Header parameters with a reserved name get no property
# ---------------------------------------------------------------------------


def test_reserved_header_parameters_are_left_out_of_the_stored_schema() -> None:
    """``Authorization``, ``Cookie``, ``Host`` header params get no property.

    MEHO sets these headers itself. An ordinary header parameter and a
    query parameter that shares a reserved name stay.
    """
    content = _SPEC_HEAD + (
        "paths:\n"
        "  /items:\n"
        "    get:\n"
        "      parameters:\n"
        "        - {name: Authorization, in: header, required: true, schema: {type: string}}\n"
        "        - {name: cookie, in: header, schema: {type: string}}\n"
        "        - {name: HOST, in: header, schema: {type: string}}\n"
        "        - {name: Content-Length, in: header, schema: {type: integer}}\n"
        "        - {name: Upgrade, in: header, schema: {type: string}}\n"
        "        - {name: te, in: header, schema: {type: string}}\n"
        "        - {name: X-Request-Id, in: header, schema: {type: string}}\n"
        "        - {name: host, in: query, schema: {type: string}}\n"
        "      responses: {'200': {description: ok}}\n"
    )
    [row] = parse_openapi("headers.yaml", content=content)
    props = row.parameter_schema["properties"]
    assert set(props) == {"X-Request-Id", "host"}
    assert props["X-Request-Id"]["x-meho-param-loc"] == "header"
    assert props["host"]["x-meho-param-loc"] == "query"
    assert "required" not in row.parameter_schema
    assert row.parameter_schema["additionalProperties"] is False


# ---------------------------------------------------------------------------
# One operation that repeats a large shared schema in many parameters
# ---------------------------------------------------------------------------


def _many_params_spec(*, param_count: int, big_schema: str) -> str:
    """One operation whose *param_count* query parameters all name one shared schema."""
    params = "".join(
        f"        - {{name: p{i}, in: query, schema: {{$ref: '#/components/schemas/Big'}}}}\n"
        for i in range(param_count)
    )
    return _SPEC_HEAD + (
        "paths:\n"
        "  /items:\n"
        "    get:\n"
        "      parameters:\n"
        f"{params}"
        "      responses: {'200': {description: ok}}\n"
        "components:\n"
        "  schemas:\n"
        f"    Big: {big_schema}\n"
    )


_LONG_TEXT_SCHEMA = "{type: string, description: '" + "d" * 200_000 + "'}"
_MANY_KEYS_SCHEMA = (
    "{type: object, properties: {"
    + ", ".join(f"k{i}: {{type: string}}" for i in range(10_000))
    + "}}"
)


@pytest.mark.parametrize(
    "big_schema",
    [
        pytest.param(_LONG_TEXT_SCHEMA, id="long-text"),
        pytest.param(_MANY_KEYS_SCHEMA, id="many-keys"),
    ],
)
def test_one_operation_with_many_parameters_naming_a_large_schema_is_refused_early(
    big_schema: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each parameter copies the shared schema; the operation is refused as they add up.

    The refusal comes while the parameters are added, before the whole
    parameter schema is walked or encoded as one JSON text.
    """
    content = _many_params_spec(param_count=2_000, big_schema=big_schema)
    longest: list[int] = []
    real_dumps = json.dumps

    def counting_dumps(value: object, *args: Any, **kwargs: Any) -> str:
        text = real_dumps(value, *args, **kwargs)
        longest.append(len(text))
        return text

    monkeypatch.setattr("meho_backplane.operations.ingest.openapi.json.dumps", counting_dumps)
    walked = []
    real_closure = _collect_component_schema_closure
    monkeypatch.setattr(
        "meho_backplane.operations.ingest.openapi._collect_component_schema_closure",
        lambda *a, **k: walked.append(1) or real_closure(*a, **k),
    )
    with pytest.raises(InvalidSpecError, match=r"GET:/items: .*characters of schema text"):
        parse_openapi("many-params.yaml", content=content)
    assert not walked
    assert max(longest) < 2 * len(content)


def test_one_operation_with_a_few_parameters_naming_a_large_schema_still_parses() -> None:
    """A few parameters that name one large shared schema stay below the cap."""
    content = _many_params_spec(param_count=5, big_schema=_LONG_TEXT_SCHEMA)
    [row] = parse_openapi("few-params.yaml", content=content)
    assert {f"p{i}" for i in range(5)} == set(row.parameter_schema["properties"])


@pytest.mark.parametrize(
    "value",
    [
        {},
        [],
        "",
        None,
        {"a": 1, "b": [1, 2], "c": {"d": {"e": {"f": 'x\u00e9"y'}}}},
        {1: "x", False: None, 2.5: {}},
        {"properties": {f"p{i}": {"type": "string"} for i in range(3)}},
    ],
)
def test_measured_json_length_matches_the_encoded_text(value: object) -> None:
    """Measuring in parts gives the same length as ``json.dumps``."""
    seen: list[int] = []
    assert _json_chars(value, check=seen.append) == len(json.dumps(value))
    assert seen == sorted(seen)


def test_measured_json_length_refuses_keys_json_cannot_hold() -> None:
    """A key that ``json.dumps`` refuses is refused while measuring too."""
    with pytest.raises(TypeError):
        _json_chars({("a",): 1}, check=lambda n: None)


@pytest.mark.parametrize("length", ["20971521", " 99999999999 "])
def test_spec_response_with_an_oversize_content_length_is_refused_unread(length: str) -> None:
    """An honest ``Content-Length`` over the cap is refused before the body is read."""
    stream = _ChunkStream(b"openapi: 3.0.0\n", 4)
    with respx.mock(assert_all_called=False) as router:
        router.get(f"{_FIXTURE_HOST}/huge.yaml").mock(
            return_value=httpx.Response(
                200,
                stream=stream,
                headers={"content-type": "application/yaml", "content-length": length},
            )
        )
        with pytest.raises(InvalidSpecError, match=r"size limit \(Content-Length\)"):
            parse_openapi(f"{_FIXTURE_HOST}/huge.yaml")
    assert stream.sent == 0


@pytest.mark.parametrize("length", ["", "abc", "1e9", "-1", "1" * 30])
def test_spec_response_with_an_odd_content_length_is_left_to_the_wire_cap(length: str) -> None:
    """A missing or odd ``Content-Length`` is not trusted; the body still parses."""
    headers = {"content-type": "application/yaml"}
    if length:
        headers["content-length"] = length
    with respx.mock(assert_all_called=False) as router:
        router.get(f"{_FIXTURE_HOST}/odd-length.yaml").mock(
            return_value=httpx.Response(
                200,
                stream=_ChunkStream(PETSTORE_31_YAML.read_bytes(), 4096),
                headers=headers,
            )
        )
        rows = parse_openapi(f"{_FIXTURE_HOST}/odd-length.yaml")
    assert {r.op_id for r in rows} == {"GET:/vets", "POST:/vets"}
