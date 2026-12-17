# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Fuzz the parsers that read text from outside MEHO.

Each test feeds a parser made-up input and checks that it fails closed:
it answers, or it raises an error its callers turn into a clean refusal
(``assert_fails_closed``). Any other error would reach the caller as a crash.

The pull request run uses the small ``ci`` profile; the nightly workflow
runs the same tests with many more inputs (see ``_profile.py``).
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, cast

import pytest
import yaml
from defusedxml import DefusedXmlException
from hypothesis import example, given
from hypothesis import strategies as st
from pydantic import ValidationError

from meho_backplane.connectors._shared.soap_fault import parse_soap_fault
from meho_backplane.events.ingest.service import (
    IngestPayloadError,
    ResolvedSource,
    _normalise,
    _parse_json_or_fail,
)
from meho_backplane.events.normalizers import registered_kinds, synthesize_event_prompt
from meho_backplane.jsonflux.query.contract import QueryContractError, ResultQuerySpec
from meho_backplane.jsonflux.query.json_pointer import JsonPointerError, parse_json_pointer
from meho_backplane.operations.ingest.exceptions import (
    InvalidSchemaError,
    InvalidSpecError,
    UnsupportedSpecError,
)
from meho_backplane.operations.ingest.openapi import parse_openapi
from meho_backplane.operations.result_query import _query_pipeline_sync, _WorkerGuard
from meho_backplane.ui.safe_yaml import load_yaml_no_alias

from ._fuzz_checks import assert_fails_closed
from ._profile import FUZZ_PROFILE

# Any JSON value, small enough to run fast.
json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=20),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=8), inner),
    max_leaves=20,
)


def _joined(pieces: list[str]) -> st.SearchStrategy[str]:
    """Text made of *pieces* and random text, in any order."""
    return st.lists(st.sampled_from(pieces) | st.text(max_size=6), max_size=40).map("".join)


def _deep(opener: str, closer: str) -> st.SearchStrategy[str]:
    """Text nested very deep, like ``[[[...]]]``."""
    depths = st.sampled_from([2, 1_000, 100_000]) | st.integers(1, 200_000)
    return depths.map(lambda depth: opener * depth + closer * depth)


# YAML made of the pieces that break loaders: tags, aliases, odd dates.
_YAML_SYNTAX = ["a: ", "- ", "[", "]", "{", "}", ", ", "\n", "  ", "? ", "'", '"']
_YAML_ALIASES = ["&x ", "*x", "<<: "]
_YAML_VALUES = ["2001-02-30", "!!timestamp ", "!!binary ", "!!python/object:os.system ", "1e400"]
yaml_texts = _joined([*_YAML_SYNTAX, *_YAML_ALIASES, *_YAML_VALUES]) | _deep("[", "]") | st.text()


# --- OpenAPI files (the connector import, up to 20 MiB) -----------------------

_OPENAPI_ERRORS = (
    InvalidSpecError,
    UnsupportedSpecError,
    InvalidSchemaError,
    yaml.YAMLError,
    json.JSONDecodeError,
)
_operation = st.fixed_dictionaries(
    {"responses": st.just({"200": {"description": "ok"}}) | json_values},
    optional={
        "operationId": st.text(max_size=12) | json_values,
        "parameters": st.lists(
            st.fixed_dictionaries(
                {
                    "name": st.text(max_size=8),
                    "in": st.sampled_from(["query", "path", "header", "cookie", "body"]),
                },
                optional={"schema": json_values, "required": st.booleans()},
            ),
            max_size=3,
        ),
        "requestBody": json_values,
    },
)
_openapi_docs = st.fixed_dictionaries(
    {
        "openapi": st.sampled_from(["3.0.3", "3.1.0", "2.0", "3.2.0"]) | json_values,
        "info": st.just({"title": "t", "version": "1"}) | json_values,
        "paths": st.dictionaries(
            st.text(max_size=12).map(lambda path: "/" + path) | st.integers(),
            st.dictionaries(st.sampled_from(["get", "post", "put", "x"]), _operation) | json_values,
            max_size=3,
        )
        | json_values,
    },
    optional={
        "servers": json_values,
        "components": st.fixed_dictionaries({"schemas": json_values}) | json_values,
    },
)
openapi_texts = (
    _openapi_docs.map(lambda doc: yaml.safe_dump(doc, allow_unicode=True))
    | _openapi_docs.map(json.dumps)
    | _deep("a: [", "]")
    | yaml_texts
)


# Each @example is an input an earlier run found that crashed the parser.
@FUZZ_PROFILE
@given(openapi_texts)
@example("[" * 100_000 + "]" * 100_000)
@example("openapi: 3.0.3\ninfo: {title: t, version: '1'}\npaths:\n  0: {}\n")
@example("openapi: 3.0.3\nx: " + "1" * 5000 + "\n")
def test_openapi_parser_fails_closed(text: str) -> None:
    assert_fails_closed(
        lambda content: parse_openapi("fuzz.yaml", content=content), text, _OPENAPI_ERRORS
    )


# --- YAML (the target import and the topology rows in the web console) -------


@FUZZ_PROFILE
@given(yaml_texts)
@example("a: 2001-02-30")
@example("!!timestamp ")
@example("[" * 5_000 + "]" * 5_000)
def test_yaml_loader_fails_closed(text: str) -> None:
    assert_fails_closed(load_yaml_no_alias, text, (yaml.YAMLError,))


# --- XML (the SOAP fault answers of vendor APIs) ------------------------------

_XML_SYNTAX = ["<", ">", "</", "/>", "=", '"', "<?xml ", "?>", "<![CDATA[", "&a;"]
_XML_SOAP = ["soapenv:", "Envelope", "Body", "Fault", "detail", "faultcode", "faultstring"]
_XML_ATTRIBUTES = [
    'xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"',
    'xsi:type="x:Y"',
    '<!DOCTYPE x [<!ENTITY a "b">]>',
]
xml_texts = _joined([*_XML_SYNTAX, *_XML_SOAP, *_XML_ATTRIBUTES]) | st.text()


@FUZZ_PROFILE
@given(xml_texts)
def test_soap_fault_parser_fails_closed(text: str) -> None:
    # A body with entities is refused (defusedxml); that is a clean refusal too.
    assert_fails_closed(parse_soap_fault, text, (DefusedXmlException,))


# --- Webhook bodies (event sources) -------------------------------------------

webhook_bodies = (
    json_values.map(lambda value: json.dumps(value).encode())
    | st.fixed_dictionaries(
        {"status": json_values, "alerts": st.lists(json_values, max_size=3)},
        optional={"commonLabels": json_values, "type": json_values, "event_data": json_values},
    ).map(lambda value: json.dumps(value).encode())
    | _deep("[", "]").map(str.encode)
    | st.binary()
)


@pytest.mark.parametrize("kind", sorted(registered_kinds()))
@FUZZ_PROFILE
@given(body=webhook_bodies)
def test_webhook_body_fails_closed(kind: str, body: bytes) -> None:
    """A body is refused with ``IngestPayloadError``, or becomes a stored event and a prompt."""
    source = cast("ResolvedSource", SimpleNamespace(slug="fuzz", kind=kind, id=uuid.uuid4()))

    def ingest(raw: bytes) -> None:
        event_kind, envelope = _normalise(source, _parse_json_or_fail(raw), datetime.now(UTC))
        json.dumps(envelope)
        synthesize_event_prompt(event_kind, envelope)

    assert_fails_closed(ingest, body, (IngestPayloadError,))


# --- JSONFlux queries (result_query on a stored result) -----------------------

_ROWS: list[dict[str, Any]] = [
    {"name": "vm-1", "cpu": 2, "on": True, "ratio": 0.5, "tags": ["a"], "meta": {"x": 1}},
    {"name": None, "cpu": "two", "on": False, "ratio": 1, "tags": [], "meta": None},
    {"name": "vm-3", "cpu": 9_223_372_036_854_775_807, "extra": "only here"},
]
_fields = st.sampled_from(["name", "cpu", "on", "ratio", "tags", "meta", "extra"]) | st.text(
    max_size=6
)
query_specs = st.fixed_dictionaries(
    {},
    optional={
        "filter": st.lists(
            st.fixed_dictionaries(
                {
                    "field": _fields,
                    "op": st.sampled_from(["=", "!=", "<", ">=", "IN", "IS NULL", "LIKE"]),
                },
                optional={"value": json_values},
            ),
            max_size=3,
        ),
        "select": st.lists(_fields, max_size=3),
        "group_by": st.lists(_fields, max_size=2),
        "aggregate": st.lists(
            st.fixed_dictionaries(
                {"func": st.sampled_from(["COUNT", "SUM", "MIN", "MAX", "AVG", "DROP"])},
                optional={"field": _fields | st.none()},
            ),
            max_size=2,
        ),
        "order_by": st.lists(
            st.fixed_dictionaries(
                {"field": _fields}, optional={"direction": st.sampled_from(["asc", "desc", "x"])}
            ),
            max_size=2,
        ),
        "limit": st.integers(-5, 10**12) | json_values,
        "path": st.text(max_size=12),
    },
)


@FUZZ_PROFILE
@given(query_specs)
def test_result_query_fails_closed(raw: dict[str, Any]) -> None:
    """A query is refused before it runs, or runs on the stored rows."""

    def run(spec_input: dict[str, Any]) -> None:
        spec = ResultQuerySpec.model_validate(spec_input)
        if spec.path is None:
            _query_pipeline_sync(_WorkerGuard(), _ROWS, spec, 50)

    assert_fails_closed(run, raw, (ValidationError, QueryContractError))


@FUZZ_PROFILE
@given(_joined(["/", "~", "~0", "~1", "~2", "0", "-", "01"]) | st.text())
def test_json_pointer_parser_fails_closed(pointer: str) -> None:
    assert_fails_closed(parse_json_pointer, pointer, (JsonPointerError,))
